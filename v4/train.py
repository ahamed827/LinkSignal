"""Fit three offline URL-only candidates and lock decisions before test scoring."""

import json
import os
import sys
from tempfile import TemporaryDirectory

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from threadpoolctl import threadpool_limits

from evaluation.evaluate import digest, guard_network
from phase5.evaluate import load_frozen
from v3.train import THREADS, choose_threshold, evaluate_scores, latency, model_scores
from v4.features import HybridFeatures, LexicalFeatures, ProtocolPenalty
from v4.fetch import BASE, SEED
from v4.prepare import PREPARED


RESULTS = BASE / "results"
ARTIFACT = BASE / "artifacts" / "phishing_model_v4.joblib"
MAX_FPR = 0.05
RECALL_TOLERANCE = 0.02


def scheme_weights(table):
    https = table["url"].str.lower().str.startswith("https://").to_numpy()
    label = table["target"].to_numpy()
    objective = float(https.mean())
    weights, rows = np.ones(len(table)), []
    for class_id in (0, 1):
        belongs = label == class_id
        observed = https[belongs].mean()
        if not 0 < observed < 1:
            raise ValueError("Both protocols are required for each training class")
        weights[belongs & https] = np.clip(objective / observed, 0.4, 4.0)
        weights[belongs & ~https] = np.clip((1 - objective) / (1 - observed), 0.4, 4.0)
        # Keep the summed class weights unchanged.
        weights[belongs] /= weights[belongs].mean()
        rows.append({
            "target": class_id, "training_rows": int(belongs.sum()), "https_share": observed,
            "effective_https_share": np.average(https[belongs], weights=weights[belongs]),
            "min_weight": weights[belongs].min(), "max_weight": weights[belongs].max(),
        })
    return weights, rows


def scheme_variant(url):
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    if parts.port is not None:
        return None
    return parts._replace(scheme="http" if parts.scheme == "https" else "https").geturl()


def scheme_sensitivity(model, pairs, *, positive=1):
    original = model_scores(model, pairs["url"], positive)
    changed = model_scores(model, pairs["variant"], positive)
    differences = np.abs(changed - original)
    return {
        "protocol_probe_pairs": len(pairs),
        "protocol_mean_absolute_score_change": float(differences.mean()),
        "protocol_p95_absolute_score_change": float(np.percentile(differences, 95)),
    }


def validation_row(name, model, scores, validation, pairs, timing):
    threshold = choose_threshold(validation["target"], scores)
    metrics = evaluate_scores(validation["target"], scores, threshold)
    metrics.update(scheme_sensitivity(model, pairs))
    metrics.update(latency(model, timing))
    print(name, "recall", round(metrics["recall"], 4), "FPR", round(metrics["fpr"], 4),
          "protocol shift", round(metrics["protocol_mean_absolute_score_change"], 4), flush=True)
    return {"candidate": name, **metrics}, model


def fit_candidates(train, validation, lightgbm):
    training, held = train["url"].tolist(), validation["url"].tolist()
    target = train["target"]
    weights, weight_rows = scheme_weights(train)
    pd.DataFrame(weight_rows).to_csv(RESULTS / "training_scheme_weights.csv", index=False)
    benign = validation.loc[validation["target"].eq(0), ["url"]]
    pairs = benign.assign(variant=benign["url"].map(scheme_variant)).dropna()
    pairs = pairs.sample(n=min(300, len(pairs)), random_state=SEED)
    timing = validation.sample(n=min(256, len(validation)), random_state=SEED)["url"]

    lexical = LexicalFeatures()
    booster = lightgbm.LGBMClassifier(
        n_estimators=210, learning_rate=0.07, num_leaves=31, min_child_samples=45,
        n_jobs=THREADS, deterministic=True, force_col_wise=True, random_state=SEED, verbosity=-1,
    ).fit(lexical.transform(training), target, sample_weight=weights)
    lexical_model = Pipeline([("features", lexical), ("classifier", booster)])
    candidates = [validation_row(
        "weighted_lexical_lightgbm", lexical_model, model_scores(lexical_model, held), validation, pairs, timing,
    )]
    print("Fitting shared hybrid features", flush=True)
    feature_map = HybridFeatures()
    training_features = feature_map.fit_transform(training)
    held_features = feature_map.transform(held)
    for name, factor, sample_weight in (
        ("rich_hybrid_unweighted", 1.0, None),
        ("rich_hybrid_protocol_regularized", 0.22, weights),
    ):
        print("Fitting", name, flush=True)
        penalty = ProtocolPenalty(factor)
        model = LogisticRegression(solver="liblinear", C=0.8, tol=1e-3, max_iter=140, random_state=SEED)
        model.fit(penalty.transform(training_features), target, sample_weight=sample_weight)
        pipeline = Pipeline([("features", feature_map), ("protocol_penalty", penalty), ("classifier", model)])
        scores = model.predict_proba(penalty.transform(held_features))[:, 1]
        candidates.append(validation_row(name, pipeline, scores, validation, pairs, timing))
    return candidates


def select_candidate(candidates):
    admissible = [(row, model) for row, model in candidates if row["fpr"] < MAX_FPR]
    if not admissible:
        raise ValueError("No feasible cutoff was found on validation")
    ceiling = max(row["recall"] for row, _ in admissible)
    near_best = [(row, model) for row, model in admissible if row["recall"] >= ceiling - RECALL_TOLERANCE]
    return min(near_best, key=lambda item: (
        item[0]["protocol_mean_absolute_score_change"],
        -item[0]["precision"], -item[0]["recall"], item[0]["fpr"],
    ))


def main():
    sys.addaudithook(guard_network)
    RESULTS.mkdir(parents=True, exist_ok=True)
    ARTIFACT.parent.mkdir(parents=True, exist_ok=True)
    lock = json.loads((PREPARED / "split_lock.json").read_text(encoding="utf-8"))
    for name in ("train", "validation"):
        if digest(PREPARED / f"{name}.parquet") != lock[name]["parquet_sha256"]:
            raise ValueError("A frozen development file has changed")
    training = pd.read_parquet(PREPARED / "train.parquet")
    validation = pd.read_parquet(PREPARED / "validation.parquet")
    with TemporaryDirectory(prefix="phishing-v4-fit-") as cache:
        os.environ.setdefault("MPLCONFIGDIR", cache)
        import lightgbm

        with threadpool_limits(limits=THREADS):
            candidates = fit_candidates(training, validation, lightgbm)
            winner, model = select_candidate(candidates)
            baseline_rows = []
            matched = {}
            for name, baseline, positive, saved in load_frozen():
                if name == "v2_matched":
                    continue
                score = model_scores(baseline, validation["url"], positive)
                selected_cutoff = choose_threshold(validation["target"], score)
                matched[name] = selected_cutoff
                baseline_rows.append({"candidate": name, **evaluate_scores(validation["target"], score, saved)})
                baseline_rows.append({"candidate": name + "_november_matched",
                                      **evaluate_scores(validation["target"], score, selected_cutoff)})
    rows = pd.DataFrame([row for row, _ in candidates] + baseline_rows)
    rows["selected"] = rows["candidate"].eq(winner["candidate"])
    rows.to_csv(RESULTS / "validation_candidates.csv", index=False)
    joblib.dump({
        "model": model, "model_version": "4.0", "candidate": winner["candidate"],
        "threshold": winner["threshold"], "positive_class": 1,
        "label_mapping": {0: "Likely legitimate", 1: "Phishing"},
        "classify_phishing_if": "phishing_score >= threshold",
    }, ARTIFACT, compress=3)
    selection = {
        "candidate": winner["candidate"], "threshold": winner["threshold"],
        "threshold_rule": "Maximize validation phishing recall at FPR < 5%.",
        "candidate_rule": "Within two recall points of the best feasible candidate, prefer minimum benign protocol score shift.",
        "artifact_sha256": digest(ARTIFACT),
        "splits_sha256": digest(PREPARED / "split_lock.json"),
        "baseline_validation_matched_cutoffs": matched,
    }
    (RESULTS / "selection.json").write_text(json.dumps(selection, indent=2), encoding="utf-8")
    print("V4 validation selection locked", selection, flush=True)


if __name__ == "__main__":
    main()
