"""Score locked models on identical fresh and retrospective input strings."""

import json
import os
import sys
from tempfile import TemporaryDirectory

import joblib
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.metrics import precision_recall_curve, roc_curve
from threadpoolctl import threadpool_limits

from evaluation.evaluate import digest, guard_network
from evaluation.url_keys import fingerprint
from phase5.evaluate import load_frozen
from url_validation import validate_url
from v3.compare import build_pairs
from v3.train import THREADS, evaluate_scores, latency, model_scores
from v4.features import BASE_LEXICAL, LEXICAL_WIDTH
from v4.fetch import SEED
from v4.prepare import PREPARED
from v4.train import ARTIFACT, RESULTS, scheme_variant


def pair_changes(name, scope, rows, settings):
    report = []
    for model_name, model, positive, cutoff in settings:
        initial = model_scores(model, rows["url"], positive)
        variant = model_scores(model, rows["variant"], positive)
        before, after = initial >= cutoff, variant >= cutoff
        delta = np.abs(initial - variant)
        report.append({
            "setting": model_name, "probe": name, "scope": scope, "pairs": len(rows),
            "mean_absolute_score_change": delta.mean(), "maximum_absolute_score_change": delta.max(),
            "original_flagged": int(before.sum()), "variant_flagged": int(after.sum()),
            "label_flips": int((before != after).sum()),
        })
    return report


def robustness(test, settings):
    report = []
    for name, scope, rows in build_pairs(test):
        report.extend(pair_changes(name, scope, rows, settings))
    good = test.loc[test["target"].eq(0), ["url"]]
    scheme = good.assign(variant=good["url"].map(scheme_variant)).dropna()
    scheme = scheme.loc[scheme["variant"].map(validate_url).isna()]
    scheme = scheme.sample(n=min(300, len(scheme)), random_state=SEED)
    if len(scheme):
        report.extend(pair_changes("protocol_counterfactual", "external_legitimate", scheme, settings))
    return pd.DataFrame(report)


def _feature_views(model, test, training=None):
    transformer = model.named_steps["features"]
    matrix = transformer.transform(test["url"])
    if "protocol_penalty" in model.named_steps:
        return model.named_steps["protocol_penalty"].transform(matrix), None, transformer.character_width_
    sampled = training.sample(n=min(5_000, len(training)), random_state=SEED)["url"]
    center = transformer.transform(sampled).median()
    return matrix, center, 0


def _neutralize(features, columns, center):
    changed = features.copy()
    if sparse.issparse(features):
        changed.data[np.isin(changed.indices, columns)] = 0
    else:
        for col in columns:
            name = changed.columns[col]
            changed[name] = center[name]
    return changed


def ablations(model, tests, cutoff, training=None):
    rows = []
    for name, test in tests.items():
        matrix, center, char_width = _feature_views(model, test, training)
        classifier = model.named_steps["classifier"]
        groups = {
            "none": (),
            "protocol_indicator": (0,),
            "hostname_lexical": (*range(5, 14), *range(BASE_LEXICAL, BASE_LEXICAL + 3)),
            "path_lexical": (*range(14, 26), BASE_LEXICAL + 3),
            "query_and_fragment": (*range(28, 34), *range(BASE_LEXICAL + 4, LEXICAL_WIDTH),
                                   *range(LEXICAL_WIDTH + char_width, matrix.shape[1])),
        }
        if char_width:
            groups["host_path_character"] = tuple(range(LEXICAL_WIDTH, LEXICAL_WIDTH + char_width))
        for group, columns in groups.items():
            changed = _neutralize(matrix, columns, center) if columns else matrix
            scores = classifier.predict_proba(changed)[:, 1]
            if not columns:
                np.testing.assert_allclose(scores, model_scores(model, test["url"]), rtol=0, atol=1e-8)
            rows.append({"dataset": name, "neutralized": group,
                         **evaluate_scores(test["target"], scores, cutoff)})
    return pd.DataFrame(rows)


def group_errors(test, scores, settings, dataset):
    rows = []
    parsed = test["url"].map(lambda url: url.lower().startswith("https://"))
    for name, _, _, threshold in settings:
        for scope, mask in (("http", ~parsed), ("https", parsed)):
            if not mask.any():
                continue
            selected = test.loc[mask, "target"].to_numpy()
            labels = scores[name][mask.to_numpy()] >= threshold
            negative, positive = selected == 0, selected == 1
            rows.append({
                "dataset": dataset, "setting": name, "scheme": scope,
                "legitimate": int(negative.sum()), "phishing": int(positive.sum()),
                "false_positives": int((negative & labels).sum()),
                "false_negatives": int((positive & ~labels).sum()),
                "fpr": (negative & labels).sum() / negative.sum() if negative.any() else np.nan,
                "recall": (positive & labels).sum() / positive.sum() if positive.any() else np.nan,
            })
    return rows


def charts(test, scores, report, probes):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    palette = {"v2_default": "#6787a7", "v3_locked": "#a06042", "v4_selected": "#218a78"}
    names = {"v2_default": "V2.0", "v3_locked": "V3.0", "v4_selected": "V4.0"}
    fig, (roc_ax, pr_ax) = plt.subplots(1, 2, figsize=(10, 4.5), layout="constrained")
    for name, color in palette.items():
        fpr, tpr, _ = roc_curve(test["target"], scores[name])
        precision, recall, _ = precision_recall_curve(test["target"], scores[name])
        comparison = report.loc[report["setting"].eq(name)].iloc[0]
        roc_ax.plot(fpr, tpr, label=f"{names[name]}  {comparison.roc_auc:.3f}", color=color)
        pr_ax.plot(recall, precision, label=f"{names[name]}  {comparison.pr_auc:.3f}", color=color)
    roc_ax.plot([0, 1], [0, 1], "--", color="0.65")
    pr_ax.axhline(test["target"].mean(), linestyle="--", color="0.65")
    roc_ax.set(title="December external ROC", xlabel="False positive rate", ylabel="Phishing recall")
    pr_ax.set(title="December external precision–recall", xlabel="Phishing recall", ylabel="Phishing precision")
    for axis in (roc_ax, pr_ax):
        axis.set(xlim=(0, 1), ylim=(0, 1.03))
        axis.legend(loc="lower right")
        axis.grid(alpha=0.22)
    fig.savefig(RESULTS / "external_curves.png", dpi=180)
    plt.close(fig)

    subset = probes.loc[probes.scope.eq("external_legitimate") & probes.setting.isin(palette)]
    reference = subset.loc[subset.setting.eq("v4_selected")]
    fig, ax = plt.subplots(figsize=(9.2, 4.8), layout="constrained")
    positions = np.arange(len(reference))
    for index, (name, color) in enumerate(palette.items()):
        rows = subset.loc[subset.setting.eq(name)]
        ax.barh(positions + (index - 1) * 0.24, rows.label_flips / rows.pairs,
                color=color, height=0.22, label=names[name])
    ax.set(yticks=positions,
           yticklabels=[f"{row.probe.replace('_', ' ')} ({row.pairs})" for row in reference.itertuples()],
           xlim=(0, 1), xlabel="Share of paired labels that flipped", title="Benign URL sensitivity")
    ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1))
    ax.invert_yaxis()
    ax.grid(axis="x", alpha=0.22)
    ax.legend(loc="lower right", ncol=3)
    fig.savefig(RESULTS / "robustness.png", dpi=180)
    plt.close(fig)


def main():
    sys.addaudithook(guard_network)
    lock_path = PREPARED / "split_lock.json"
    locked = json.loads((RESULTS / "selection.json").read_text(encoding="utf-8"))
    if digest(ARTIFACT) != locked["artifact_sha256"] or digest(lock_path) != locked["splits_sha256"]:
        raise ValueError("The artifact or split lock has changed")
    audit = json.loads(lock_path.read_text(encoding="utf-8"))
    for name in ("test", "historical_stress"):
        if digest(PREPARED / f"{name}.parquet") != audit[name]["parquet_sha256"]:
            raise ValueError(f"Frozen evaluation cohort changed: {name}")
    v4 = joblib.load(ARTIFACT)
    baseline = [model for model in load_frozen() if model[0] in ("v2_default", "v3_locked")]
    settings = [*baseline, ("v4_selected", v4["model"], 1, locked["threshold"])]
    matched = [
        (name + "_november_matched", model, positive, locked["baseline_validation_matched_cutoffs"][name])
        for name, model, positive, _ in baseline
    ]
    tests = {name: pd.read_parquet(PREPARED / f"{name}.parquet") for name in ("test", "historical_stress")}
    base_names = [name for name, _, _, _ in settings]
    report, error_rows = [], []
    with TemporaryDirectory(prefix="phishing-v4-evaluate-") as cache:
        os.environ.setdefault("MPLCONFIGDIR", cache)
        with threadpool_limits(limits=THREADS):
            timing = tests["test"].sample(n=min(256, len(tests["test"])), random_state=SEED)["url"]
            durations = {name: latency(model, timing, positive) for name, model, positive, _ in settings}
            for dataset, table in tests.items():
                scores = {name: model_scores(model, table["url"], positive) for name, model, positive, _ in settings}
                for setting, origin in zip(matched, base_names, strict=False):
                    scores[setting[0]] = scores[origin]
                evidence = table[["target", "source", "record_id", "observed"]].assign(
                    url_sha256=table["url"].map(fingerprint), domain_sha256=table["domain"].map(fingerprint),
                )
                for name, _, _, cutoff in (*settings, *matched):
                    measures = evaluate_scores(table["target"], scores[name], cutoff)
                    duration_key = name.removesuffix("_november_matched")
                    report.append({"dataset": dataset, "setting": name, **measures, **durations[duration_key]})
                    evidence[name + "_score"] = scores[name]
                    evidence[name + "_decision"] = scores[name] >= cutoff
                error_rows.extend(group_errors(table, scores, settings, dataset))
                evidence.to_csv(RESULTS / f"{dataset}_predictions.csv", index=False)
                if dataset == "test":
                    fresh_scores = scores
            probes = robustness(tests["test"], settings)
            if "protocol_penalty" in v4["model"].named_steps:
                train = None
            else:
                if digest(PREPARED / "train.parquet") != audit["train"]["parquet_sha256"]:
                    raise ValueError("Frozen training data changed")
                train = pd.read_parquet(PREPARED / "train.parquet")
            ablations(v4["model"], tests, locked["threshold"], train).to_csv(
                RESULTS / "frozen_v4_ablations.csv", index=False
            )
        comparison = pd.DataFrame(report)
        comparison.to_csv(RESULTS / "comparison.csv", index=False)
        pd.DataFrame(error_rows).to_csv(RESULTS / "scheme_errors.csv", index=False)
        probes.to_csv(RESULTS / "robustness.csv", index=False)
        fresh = comparison.loc[comparison["dataset"].eq("test")]
        charts(tests["test"], fresh_scores, fresh, probes)
        print(fresh[["setting", "n", "precision", "recall", "fpr", "roc_auc"]].to_string(index=False))


if __name__ == "__main__":
    main()
