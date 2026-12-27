"""Run the locked V2 and V3 comparison on the untouched external benchmark."""

import json
from importlib.metadata import version
import os
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import precision_recall_curve, roc_curve
from threadpoolctl import threadpool_limits

from evaluation.evaluate import (
    MODEL_SHA256, add_fragment, add_query, alternate_idn, digest, guard_network, replace_dns_host,
)
from evaluation.url_keys import fingerprint
from phishing_inference import DEFAULT_MODEL_PATH
from url_validation import validate_url
from v3.prepare import PREPARED, SEED
from v3.train import ARTIFACT, RESULTS, THREADS, evaluate_scores, latency, model_scores


def build_pairs(test):
    benign = test.loc[test["target"].eq(0), ["url"]]
    variants = {
        "hostname_capitalization": lambda url: replace_dns_host(
            url, lambda host: host.upper() if host.isascii() else host
        ),
        "unicode_punycode": lambda url: replace_dns_host(url, alternate_idn),
        "ordinary_fragment": add_fragment,
        "query_padding_128": lambda url: add_query(url, 128),
        "query_padding_512": lambda url: add_query(url, 512),
    }
    for name, transform in variants.items():
        candidates = benign.assign(variant=benign["url"].map(transform)).dropna()
        candidates = candidates.loc[candidates["variant"].map(validate_url).isna()]
        if len(candidates):
            pairs = candidates.sample(n=min(500, len(candidates)), random_state=SEED)
            yield name, "external_legitimate", pairs
    examples = pd.DataFrame({"url": [
        "https://bücher.example/", "https://café.example/", "https://mañana.example/",
    ]})
    examples["variant"] = examples["url"].map(variants["unicode_punycode"])
    yield "unicode_punycode", "reserved_examples", examples


def robustness_rows(settings, test):
    rows = []
    for probe, cohort, pairs in build_pairs(test):
        for name, model, positive, threshold in settings:
            original = model_scores(model, pairs["url"], positive)
            variant = model_scores(model, pairs["variant"], positive)
            before, after = original >= threshold, variant >= threshold
            difference = variant - original
            rows.append({
                "setting": name, "probe": probe, "cohort": cohort, "pairs": len(pairs),
                "mean_score_change": float(np.mean(difference)),
                "mean_absolute_score_change": float(np.mean(np.abs(difference))),
                "max_absolute_score_change": float(np.max(np.abs(difference))),
                "original_flagged": int(before.sum()), "variant_flagged": int(after.sum()),
                "label_flips": int((before != after).sum()),
                "added_false_positives": int((~before & after).sum()),
            })
    return pd.DataFrame(rows)


def diagnose_v2(model):
    pairs = [
        ("hostname_capitalization", "https://example.com/Case", "https://EXAMPLE.COM/Case"),
        ("unicode_punycode", "https://bücher.example/", "https://xn--bcher-kva.example/"),
        ("map_fragment", "https://www.openstreetmap.org/", "https://www.openstreetmap.org/#map=4/38.00/-98.00"),
        ("ordinary_query_padding", "https://example.org/", add_query("https://example.org/", 128)),
    ]
    union = model.named_steps["featureunion"]
    classifier = model.named_steps["logisticregression"]
    text_width = len(union.transformer_list[0][1].vocabulary_)
    weights = -classifier.coef_[0]
    rows = []
    for name, original, variant in pairs:
        transformed = union.transform([original, variant])
        char_logits = transformed[:, :text_width] @ weights[:text_width]
        lexical_logits = transformed[:, text_width:] @ weights[text_width:]
        scores = model_scores(model, [original, variant], positive=0)
        rows.append({
            "probe": name, "original_phishing_score": scores[0], "variant_phishing_score": scores[1],
            "character_phishing_logit_delta": char_logits[1] - char_logits[0],
            "lexical_phishing_logit_delta": lexical_logits[1] - lexical_logits[0],
        })
    return pd.DataFrame(rows)


def external_cohorts(test, scores, settings):
    parsed = test["url"].map(urlsplit)
    cohorts = {
        "deep_link": parsed.map(lambda parts: parts.path not in ("", "/")),
        "query": parsed.map(lambda parts: bool(parts.query)),
        "fragment": parsed.map(lambda parts: bool(parts.fragment)),
        "length_over_100": test["url"].str.len().gt(100),
    }
    rows = []
    for cohort, mask in cohorts.items():
        for membership in (False, True):
            members = mask.eq(membership).to_numpy()
            target = test.loc[members, "target"].to_numpy()
            if not len(target):
                continue
            for name, _, _, cutoff in settings:
                prediction = scores[name][members] >= cutoff
                negatives, positives = target == 0, target == 1
                fp = int((negatives & prediction).sum())
                fn = int((positives & ~prediction).sum())
                rows.append({
                    "setting": name, "cohort": cohort, "present": membership,
                    "legitimate": int(negatives.sum()), "phishing": int(positives.sum()),
                    "false_positives": fp, "false_negatives": fn,
                    "fpr": fp / negatives.sum() if negatives.any() else np.nan,
                    "recall": 1 - fn / positives.sum() if positives.any() else np.nan,
                })
    return pd.DataFrame(rows)


def charts(test, scores, comparison, robustness):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    colors = {"v2_default": "#74869b", "v2_matched": "#385c85", "v3_selected": "#198773"}
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.5), layout="constrained")
    for name in ("v2_matched", "v3_selected"):
        fpr, recall, _ = roc_curve(test["target"], scores[name])
        precision, pr_recall, _ = precision_recall_curve(test["target"], scores[name])
        label = "V2.0" if name.startswith("v2") else "V3.0"
        axes[0].plot(fpr, recall, label=label, color=colors[name])
        axes[1].plot(pr_recall, precision, label=label, color=colors[name])
    axes[0].plot([0, 1], [0, 1], "--", color="0.6", linewidth=1)
    axes[1].axhline(test["target"].mean(), linestyle="--", color="0.6", linewidth=1)
    axes[0].set(title="ROC on fresh external data", xlabel="False positive rate", ylabel="Phishing recall")
    axes[1].set(title="Precision–recall on fresh external data", xlabel="Phishing recall", ylabel="Phishing precision")
    for axis in axes:
        axis.set(xlim=(0, 1), ylim=(0, 1.02))
        axis.grid(alpha=0.25)
        axis.legend(loc="lower right")
    fig.savefig(RESULTS / "external_curves.png", dpi=180)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(8.8, 4.8), layout="constrained")
    columns, display = ["precision", "recall", "f1", "fpr"], ["Precision", "Recall", "F1", "FPR"]
    positions = np.arange(len(columns))
    for i, row in enumerate(comparison.to_dict("records")):
        name = row["setting"]
        label = {"v2_default": "V2.0 default", "v2_matched": "V2.0 matched policy", "v3_selected": "V3.0 selected"}[name]
        ax.bar(positions + (i - 1) * 0.24, [row[key] for key in columns], width=0.22,
               label=label, color=colors[name])
    ax.set(xticks=positions, xticklabels=display, ylim=(0, 1.07), ylabel="Rate",
           title="Fresh external test at locked cutoffs")
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1))
    ax.grid(axis="y", alpha=0.25)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=3)
    fig.savefig(RESULTS / "external_operating_points.png", dpi=180)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(9, 4.8), layout="constrained")
    paired = robustness.loc[robustness["cohort"].eq("external_legitimate")]
    examples = paired.loc[paired.setting.eq("v3_selected")]
    positions = np.arange(len(examples))
    for offset, name, label in ((-0.17, "v2_matched", "V2.0 matched policy"), (0.17, "v3_selected", "V3.0 selected")):
        rows = paired.loc[paired.setting.eq(name)]
        ax.barh(positions + offset, rows.label_flips / rows.pairs, height=0.30, label=label, color=colors[name])
    labels = [f"{row.probe.replace('_', ' ')} ({row.pairs})" for row in examples.itertuples()]
    ax.set(yticks=positions, yticklabels=labels, xlim=(0, 1.03),
           xlabel="Share of pairs whose label changed", title="Benign URL robustness on the external set")
    ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1))
    ax.invert_yaxis()
    ax.grid(axis="x", alpha=0.25)
    ax.legend(loc="lower right")
    fig.savefig(RESULTS / "external_robustness.png", dpi=180)
    plt.close(fig)

    validation = pd.read_csv(RESULTS / "validation_models.csv")
    candidates = validation.loc[~validation["candidate"].str.startswith("v2_")]
    names = {
        "lexical_logistic": "Lexical logistic",
        "lexical_random_forest": "Lexical random forest",
        "lexical_lightgbm": "Lexical LightGBM",
        "hybrid_char_lexical": "Hybrid character + lexical",
    }
    fig, ax = plt.subplots(figsize=(8.8, 4.4), layout="constrained")
    positions = np.arange(len(candidates))
    for offset, metric, label in ((-0.17, "recall", "Phishing recall"), (0.17, "precision", "Phishing precision")):
        ax.barh(positions + offset, candidates[metric], height=0.30, label=label)
    ax.set(yticks=positions, yticklabels=[names[name] for name in candidates["candidate"]],
           xlim=(0, 1.03), title="Validation candidates at FPR below 5%")
    ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1))
    ax.axvline(0.95, color="0.5", linewidth=1, linestyle="--")
    ax.invert_yaxis()
    ax.grid(axis="x", alpha=0.25)
    ax.legend(loc="lower right")
    fig.savefig(RESULTS / "validation_candidates.png", dpi=180)
    plt.close(fig)


def main():
    sys.addaudithook(guard_network)
    selection = json.loads((RESULTS / "selection.json").read_text(encoding="utf-8"))
    if digest(DEFAULT_MODEL_PATH) != MODEL_SHA256 or digest(ARTIFACT) != selection["artifact_sha256"]:
        raise ValueError("Model hash differs from the locked comparison")
    with TemporaryDirectory(prefix="phishing-v3-comparison-") as cache:
        os.environ.setdefault("MPLCONFIGDIR", cache)
        # Reading test scores begins only after loading and verifying the validation lock.
        baseline = joblib.load(DEFAULT_MODEL_PATH)["model"]
        selected = joblib.load(ARTIFACT)
        test = pd.read_parquet(PREPARED / "test.parquet")
        settings = (
            ("v2_default", baseline, 0, selection["v2_default_threshold"]),
            ("v2_matched", baseline, 0, selection["v2_matched_policy_threshold"]),
            ("v3_selected", selected["model"], 1, selection["v3_threshold"]),
        )
        scores, rows = {}, []
        timing_urls = test.sample(n=min(256, len(test)), random_state=SEED)["url"]
        output_rows = test[["record_id", "target"]].assign(
            url_sha256=test["url"].map(fingerprint),
            domain_sha256=test["domain"].map(fingerprint),
        )
        with threadpool_limits(limits=THREADS):
            scores["v2_default"] = model_scores(baseline, test["url"], positive=0)
            scores["v2_matched"] = scores["v2_default"]
            scores["v3_selected"] = model_scores(selected["model"], test["url"])
            baseline_timing = latency(baseline, timing_urls, positive=0)
            v3_timing = latency(selected["model"], timing_urls)
            for name, _, _, threshold in settings:
                row = {"setting": name, **evaluate_scores(test["target"], scores[name], threshold)}
                row.update(v3_timing if name == "v3_selected" else baseline_timing)
                rows.append(row)
                output_rows[f"{name}_phishing_score"] = scores[name]
                output_rows[f"{name}_phishing_label"] = (scores[name] >= threshold).astype(int)
            robust = robustness_rows(settings, test)
            diagnose_v2(baseline).to_csv(RESULTS / "v2_branch_diagnostics.csv", index=False)
        comparison = pd.DataFrame(rows)
        comparison.to_csv(RESULTS / "external_comparison.csv", index=False)
        output_rows.to_csv(RESULTS / "external_predictions.csv", index=False)
        robust.to_csv(RESULTS / "external_robustness.csv", index=False)
        external_cohorts(test, scores, settings).to_csv(RESULTS / "external_cohorts.csv", index=False)
        runtime = {
            "python": sys.version.split()[0],
            "logical_processors": os.cpu_count(),
            "thread_limit": THREADS,
            "versions": {name: version(name) for name in (
                "numpy", "scipy", "pandas", "scikit-learn", "joblib", "lightgbm", "idna",
            )},
        }
        (RESULTS / "runtime.json").write_text(json.dumps(runtime, indent=2), encoding="utf-8")
        charts(test, scores, comparison, robust)
        print(comparison[["setting", "threshold", "precision", "recall", "fpr", "roc_auc"]].to_string(index=False))


if __name__ == "__main__":
    main()
