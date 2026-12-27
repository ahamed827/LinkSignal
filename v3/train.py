"""Fit four candidates and lock the winning model and cutoff using validation."""

import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_curve
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from threadpoolctl import threadpool_limits

from evaluation.evaluate import MODEL_SHA256, digest, guard_network, metrics, rankings
from phishing_inference import DEFAULT_MODEL_PATH
from v3.features import LexicalFeatures, character_input, named_lexical
from v3.prepare import PREPARED, SEED


V3_DIR = Path(__file__).parent
RESULTS = V3_DIR / "results"
ARTIFACT = V3_DIR / "artifacts" / "phishing_model_v3.joblib"
MAX_FPR = 0.05
THREADS = 4


def model_scores(model, urls, positive=1):
    index = list(model.classes_).index(positive)
    return model.predict_proba(list(urls))[:, index]


def choose_threshold(target, scores):
    fpr, recall, thresholds = roc_curve(target, scores, drop_intermediate=False)
    eligible = np.flatnonzero((fpr < MAX_FPR) & np.isfinite(thresholds))
    if not len(eligible):
        return float(np.nextafter(1.0, np.inf))
    best = max(eligible, key=lambda index: (recall[index], -fpr[index], thresholds[index]))
    return float(thresholds[best])


def evaluate_scores(target, scores, threshold):
    frame = pd.DataFrame({"target": np.asarray(target), "score": scores})
    return metrics(frame, threshold, rankings(frame["target"], frame["score"]))


def latency(model, urls, positive=1):
    batch = list(urls)
    repeats, singles = [], []
    model_scores(model, batch, positive)
    for _ in range(7):
        started = perf_counter()
        model_scores(model, batch, positive)
        repeats.append((perf_counter() - started) * 1000 / len(batch))
    for value in batch[:50]:
        started = perf_counter()
        model_scores(model, [value], positive)
        singles.append((perf_counter() - started) * 1000)
    return {
        "batch_size": len(batch),
        "batch_ms_per_url_p50": float(np.median(repeats)),
        "batch_ms_per_url_p95": float(np.percentile(repeats, 95)),
        "single_ms_p50": float(np.median(singles)),
        "single_ms_p95": float(np.percentile(singles, 95)),
    }


def train_candidates(train, validation, lightgbm):
    training_urls, validation_urls = train["url"].tolist(), validation["url"].tolist()
    target = train["target"]
    features = LexicalFeatures()
    lexical_train = features.transform(training_urls)
    lexical_validation = features.transform(validation_urls)
    latency_urls = validation.sample(n=min(256, len(validation)), random_state=SEED)["url"]
    candidates = []

    def register(name, model, scores):
        threshold = choose_threshold(validation["target"], scores)
        result = {"candidate": name, **evaluate_scores(validation["target"], scores, threshold)}
        result.update(latency(model, latency_urls))
        print(name, f"validation recall {result['recall']:.4f} at FPR {result['fpr']:.4f}", flush=True)
        candidates.append((result, model))

    start = perf_counter()
    logistic = Pipeline([
        ("scale", StandardScaler()),
        ("classifier", LogisticRegression(solver="liblinear", max_iter=250, random_state=SEED)),
    ]).fit(lexical_train, target)
    register("lexical_logistic",
             Pipeline([("lexical", features), *logistic.steps]),
             logistic.predict_proba(lexical_validation)[:, 1])
    print(f"Lexical logistic completed in {perf_counter() - start:.1f} s", flush=True)

    start = perf_counter()
    forest = RandomForestClassifier(
        n_estimators=100, max_depth=22, min_samples_leaf=4, n_jobs=THREADS, random_state=SEED,
    ).fit(lexical_train, target)
    register("lexical_random_forest", Pipeline([("lexical", features), ("classifier", forest)]),
             forest.predict_proba(lexical_validation)[:, 1])
    print(f"Random forest completed in {perf_counter() - start:.1f} s", flush=True)

    start = perf_counter()
    columns = FunctionTransformer(named_lexical)
    booster = lightgbm.LGBMClassifier(
        n_estimators=260, learning_rate=0.07, num_leaves=31, min_child_samples=45,
        subsample=1.0, n_jobs=THREADS, deterministic=True, force_col_wise=True,
        random_state=SEED, verbosity=-1,
    ).fit(columns.transform(lexical_train), target)
    register("lexical_lightgbm", Pipeline([
        ("lexical", features), ("columns", columns), ("classifier", booster),
    ]), booster.predict_proba(columns.transform(lexical_validation))[:, 1])
    print(f"LightGBM completed in {perf_counter() - start:.1f} s", flush=True)

    start = perf_counter()
    union = FeatureUnion([
        ("lexical", Pipeline([("lexical", features), ("scale", StandardScaler())])),
        ("character", TfidfVectorizer(
            analyzer="char", ngram_range=(3, 5), preprocessor=character_input,
            lowercase=False, min_df=4, max_features=60_000,
            dtype=np.float32, sublinear_tf=True,
        )),
    ])
    hybrid_train = union.fit_transform(training_urls, target)
    hybrid = LogisticRegression(solver="liblinear", C=1.0, max_iter=250, random_state=SEED)
    hybrid.fit(hybrid_train, target)
    del hybrid_train
    register("hybrid_char_lexical", Pipeline([("features", union), ("classifier", hybrid)]),
             hybrid.predict_proba(union.transform(validation_urls))[:, 1])
    print(f"Hybrid completed in {perf_counter() - start:.1f} s", flush=True)
    return candidates


def main():
    sys.addaudithook(guard_network)
    with TemporaryDirectory(prefix="phishing-v3-training-") as cache:
        os.environ.setdefault("MPLCONFIGDIR", cache)
        import lightgbm

        RESULTS.mkdir(parents=True, exist_ok=True)
        ARTIFACT.parent.mkdir(parents=True, exist_ok=True)
        if digest(DEFAULT_MODEL_PATH) != MODEL_SHA256:
            raise ValueError("V2 baseline artifact hash mismatch")
        train = pd.read_parquet(PREPARED / "train.parquet")
        validation = pd.read_parquet(PREPARED / "validation.parquet")
        print(f"Training with {len(train):,} URLs; validating on {len(validation):,}.", flush=True)
        with threadpool_limits(limits=THREADS):
            candidates = train_candidates(train, validation, lightgbm)
            eligible = [(row, model) for row, model in candidates if row["fpr"] < MAX_FPR]
            if not eligible:
                raise ValueError("No candidate satisfies the validation FPR limit")
            winner, model = max(
                eligible, key=lambda item: (
                    item[0]["recall"], item[0]["precision"], -item[0]["fpr"], item[0]["pr_auc"],
                ),
            )

            baseline = joblib.load(DEFAULT_MODEL_PATH)["model"]
            baseline_scores = model_scores(baseline, validation["url"], positive=0)
            baseline_threshold = choose_threshold(validation["target"], baseline_scores)
            baseline_results = [
                {"candidate": "v2_default", **evaluate_scores(validation["target"], baseline_scores, 0.50)},
                {"candidate": "v2_validation_matched_policy",
                 **evaluate_scores(validation["target"], baseline_scores, baseline_threshold)},
            ]
        table = pd.DataFrame([row for row, _ in candidates] + baseline_results)
        table["selected"] = table["candidate"].eq(winner["candidate"])
        table.to_csv(RESULTS / "validation_models.csv", index=False)
        joblib.dump({
            "model": model, "model_version": "3.0", "candidate": winner["candidate"],
            "threshold": winner["threshold"], "positive_class": 1,
            "label_mapping": {0: "Likely legitimate", 1: "Phishing"},
            "classify_phishing_if": "phishing_score >= threshold",
        }, ARTIFACT, compress=3)
        selection = {
            "candidate": winner["candidate"],
            "v3_threshold": winner["threshold"],
            "v2_default_threshold": 0.50,
            "v2_matched_policy_threshold": baseline_threshold,
            "validation_fpr_cap_exclusive": MAX_FPR,
            "policy": "Maximize phishing recall under FPR < 5%, then precision, lower FPR and PR-AUC",
            "artifact_sha256": digest(ARTIFACT),
        }
        (RESULTS / "selection.json").write_text(json.dumps(selection, indent=2), encoding="utf-8")
        print("Locked selection:", selection, flush=True)


if __name__ == "__main__":
    main()
