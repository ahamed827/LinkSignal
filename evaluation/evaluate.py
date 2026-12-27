"""Evaluate the saved V2.0 URL classifier using local, labeled files."""

import argparse
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import idna
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score, auc, average_precision_score, confusion_matrix, f1_score,
    precision_recall_curve, precision_score, recall_score, roc_auc_score, roc_curve,
)
from sklearn.model_selection import StratifiedGroupKFold

from evaluation.url_keys import audit_keys, fingerprint
from phishing_inference import DEFAULT_MODEL_PATH, PhishingPredictor
from url_validation import validate_url


EVALUATION_DIR = Path(__file__).parent
LABELS = {"legitimate": 0, "phishing": 1}
THRESHOLDS = (0.30, 0.39, 0.50, 0.60, 0.70)
SEED = 20261227
MODEL_SHA256 = "63d7707eb6392fa73f571a76589a50ad1576e17f43c5c3d4f3202d71975f9529"


def guard_network(event, args):
    if event.startswith("socket.") and event != "socket.gethostname":
        raise RuntimeError(f"Network access is disabled during evaluation ({event})")


def digest(path, *, decompressed=False):
    open_file = gzip.open if decompressed else open
    checksum = sha256()
    with open_file(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(block)
    return checksum.hexdigest()


def label_counts(series):
    return {str(key): int(count) for key, count in series.value_counts().items()}


def read_reference(path):
    keys, domains, urls = set(), set(), set()
    unkeyed = 0
    with gzip.open(path, "rt", encoding="utf-8", newline="") as stream:
        reference = pd.read_csv(stream, dtype=str, keep_default_na=False)
    if set(reference["label"]) != {"benign", "phish"}:
        raise ValueError("Unexpected class labels in public PhreshPhish reference")
    for url in reference["url"]:
        urls.add(fingerprint(url))
        pair = audit_keys(url)
        if pair is None:
            unkeyed += 1
            continue
        key, domain = pair
        keys.add(fingerprint(key))
        domains.add(fingerprint(domain))
    dates = reference.loc[reference["date"].ne(""), "date"]
    audit = {
        "rows": len(reference), "class_counts": label_counts(reference["label"]),
        "unique_exact_urls": len(urls), "unique_canonical_urls": len(keys),
        "unique_domains": len(domains), "unkeyed_rows": unkeyed,
        "earliest_date": dates.min(), "latest_date": dates.max(),
    }
    return urls, keys, domains, audit


def prepare_dataset(path, reference_path):
    raw = pd.read_csv(path, sep=";", usecols=["url", "label"], dtype=str, keep_default_na=False)
    if set(raw["label"]) != LABELS.keys():
        raise ValueError(f"Unexpected source labels: {label_counts(raw['label'])}")
    raw["record_id"] = np.arange(1, len(raw) + 1)
    raw["target"] = raw["label"].map(LABELS)
    errors = raw["url"].map(validate_url)
    valid = raw.loc[errors.isna()].copy()
    valid[["canonical", "domain"]] = pd.DataFrame(
        valid["url"].map(audit_keys).tolist(), index=valid.index,
    )
    reference_urls, reference_keys, reference_domains, reference_audit = read_reference(reference_path)
    valid["reference_exact"] = valid["url"].map(lambda url: fingerprint(url) in reference_urls)
    valid["reference_canonical"] = valid["canonical"].map(lambda key: fingerprint(key) in reference_keys)
    valid["reference_domain"] = valid["domain"].map(lambda key: fingerprint(key) in reference_domains)
    conflicts = valid.groupby("canonical")["target"].transform("nunique").gt(1)
    clean = valid.loc[~conflicts].drop_duplicates("canonical").copy()
    overlap = clean["reference_exact"] | clean["reference_canonical"]
    eligible = clean.loc[~overlap].copy()
    eligible["url_length"] = eligible["url"].str.len()
    shapes = eligible["url"].map(urlsplit)
    eligible["has_query"] = shapes.map(lambda parts: bool(parts.query))
    eligible["has_fragment"] = shapes.map(lambda parts: bool(parts.fragment))
    eligible["has_nonroot_path"] = shapes.map(lambda parts: parts.path not in ("", "/"))
    audit = {
        "source_rows": len(raw),
        "source_class_counts": label_counts(raw["label"]),
        "blank_urls": int(raw["url"].str.strip().eq("").sum()),
        "raw_duplicate_rows_beyond_first": int(raw["url"].duplicated().sum()),
        "raw_conflicting_label_urls": int(raw.groupby("url")["target"].nunique().gt(1).sum()),
        "invalid_rows": int(errors.notna().sum()),
        "invalid_by_reason": label_counts(errors),
        "invalid_by_class": label_counts(raw.loc[errors.notna(), "label"]),
        "canonical_conflict_rows": int(conflicts.sum()),
        "canonical_conflict_groups": int(valid.loc[conflicts, "canonical"].nunique()),
        "same_label_canonical_duplicates_removed": int((~conflicts).sum() - len(clean)),
        "public_train_reference": reference_audit,
        "exact_reference_matches_before_filter": int(valid["reference_exact"].sum()),
        "canonical_reference_matches_before_filter": int(valid["reference_canonical"].sum()),
        "rows_with_shared_reference_domain_before_filter": int(valid["reference_domain"].sum()),
        "unique_shared_reference_domains_before_filter": int(valid.loc[valid["reference_domain"], "domain"].nunique()),
        "overlap_rows_excluded_after_dedup": int(overlap.sum()),
        "overlap_excluded_by_class": label_counts(clean.loc[overlap, "label"]),
        "eligible_rows": len(eligible),
        "eligible_class_counts": label_counts(eligible["label"]),
        "eligible_domains": int(eligible["domain"].nunique()),
    }
    return eligible, audit


def score_frame(predictor, table):
    table = table.copy()
    scores = []
    for start in range(0, len(table), 2048):
        rows = predictor.predict_batch(table["url"].iloc[start:start + 2048])
        for result in rows:
            if result.validation_errors:
                raise ValueError("A rejected URL unexpectedly reached the scoring stage")
            scores.append(result.class_scores["Phishing"])
    table["score"] = scores
    return table


def rankings(target, score):
    precision, recall, _ = precision_recall_curve(target, score)
    return {
        "roc_auc": roc_auc_score(target, score),
        "pr_auc": auc(recall, precision),
        "average_precision": average_precision_score(target, score),
    }


def metrics(table, threshold, rank_metrics=None):
    target = table["target"]
    prediction = table["score"].ge(threshold)
    tn, fp, fn, tp = confusion_matrix(target, prediction, labels=[0, 1]).ravel()
    return {
        "threshold": threshold,
        "n": len(table),
        "phishing_prevalence": target.mean(),
        "accuracy": accuracy_score(target, prediction),
        "precision": precision_score(target, prediction, zero_division=0),
        "recall": recall_score(target, prediction, zero_division=0),
        "f1": f1_score(target, prediction, zero_division=0),
        "fpr": fp / (fp + tn) if fp + tn else np.nan,
        "fnr": fn / (fn + tp) if fn + tp else np.nan,
        "tn": tn, "fp": fp, "fn": fn, "tp": tp,
        **(rank_metrics or {}),
    }


def cohorts(test, threshold):
    length = pd.cut(test["url_length"], [0, 50, 100, 200, np.inf], labels=[
        "1-50", "51-100", "101-200", "201+",
    ])
    rows = []
    for feature, values in {
        "length": length,
        "has_query": test["has_query"],
        "has_fragment": test["has_fragment"],
        "has_nonroot_path": test["has_nonroot_path"],
        "shared_public_train_domain": test["reference_domain"],
    }.items():
        for value in values.dropna().unique():
            group = test.loc[values.eq(value)]
            rows.append({"feature": feature, "value": value, **metrics(group, threshold)})
    return pd.DataFrame(rows)


def replace_dns_host(url, change):
    parsed = urlsplit(url)
    userinfo, separator, authority = parsed.netloc.rpartition("@")
    original, colon, port = authority.partition(":")
    if authority.startswith("["):
        return None
    replaced = change(original)
    if replaced == original:
        return None
    return parsed._replace(netloc=f"{userinfo}{separator}{replaced}{colon}{port}").geturl()


def alternate_idn(host):
    try:
        if not host.isascii():
            return idna.encode(host, uts46=True).decode("ascii")
        if any(label.lower().startswith("xn--") for label in host.split(".")):
            return idna.decode(host, uts46=True)
    except idna.IDNAError:
        pass
    return host


def add_fragment(url):
    parsed = urlsplit(url)
    return parsed._replace(fragment="section").geturl() if not parsed.fragment else None


def add_query(url, size):
    parsed = urlsplit(url)
    if parsed.query:
        return None
    return parsed._replace(query="sample=" + "a" * size).geturl()


def robustness(predictor, test, threshold):
    benign = test.loc[test["target"].eq(0)]
    probes = {
        "hostname_uppercase": lambda url: replace_dns_host(url, str.upper),
        "unicode_punycode": lambda url: replace_dns_host(url, alternate_idn),
        "append_fragment": add_fragment,
        "append_query_128": lambda url: add_query(url, 128),
        "append_query_512": lambda url: add_query(url, 512),
    }
    results = []
    for name, transform in probes.items():
        candidates = benign.assign(variant=benign["url"].map(transform))
        pairs = candidates.loc[candidates["variant"].notna()]
        pairs = pairs.loc[pairs["variant"].map(validate_url).isna()]
        if len(pairs) > 500:
            pairs = pairs.sample(500, random_state=SEED)
        if len(pairs):
            results.append(summarize_pairs(predictor, pairs, threshold, name, "held_out_legitimate"))

    examples = pd.DataFrame({"url": [
        "https://bücher.example/", "https://café.example/", "https://mañana.example/",
    ]})
    examples["variant"] = examples["url"].map(probes["unicode_punycode"])
    examples["score"] = [
        row.class_scores["Phishing"] for row in predictor.predict_batch(examples["url"])
    ]
    results.append(summarize_pairs(predictor, examples, threshold, "unicode_punycode", "reserved_examples"))
    return pd.DataFrame(results)


def summarize_pairs(predictor, pairs, threshold, name, cohort):
    base = pairs["score"].to_numpy()
    changed = np.array([
        row.class_scores["Phishing"] for row in predictor.predict_batch(pairs["variant"])
    ])
    before, after = base >= threshold, changed >= threshold
    return {
        "probe": name, "cohort": cohort, "pairs": len(pairs),
        "mean_score_change": float(np.mean(changed - base)),
        "mean_absolute_score_change": float(np.mean(np.abs(changed - base))),
        "median_absolute_score_change": float(np.median(np.abs(changed - base))),
        "max_absolute_score_change": float(np.max(np.abs(changed - base))),
        "base_phishing_decisions": int(before.sum()),
        "variant_phishing_decisions": int(after.sum()),
        "benign_to_phishing": int((~before & after).sum()),
        "phishing_to_benign": int((before & ~after).sum()),
        "decision_flips": int((before != after).sum()),
    }


def write_predictions(table, output, threshold):
    decisions = table["score"].ge(threshold)
    frame = pd.DataFrame({
        "record_id": table["record_id"],
        "url_sha256": table["url"].map(fingerprint),
        "domain_sha256": table["domain"].map(fingerprint),
        "actual_label": table["label"],
        "phishing_score": table["score"],
        "legitimate_score": 1 - table["score"],
        "predicted_label": np.where(decisions, "phishing", "legitimate"),
        "outcome": np.select(
            [table["target"].eq(1) & decisions, table["target"].eq(0) & decisions, table["target"].eq(1)],
            ["TP", "FP", "FN"], default="TN",
        ),
        "url_length": table["url_length"],
        "has_query": table["has_query"],
        "has_fragment": table["has_fragment"],
        "has_nonroot_path": table["has_nonroot_path"],
        "shared_public_train_domain": table["reference_domain"],
    })
    frame.to_csv(output / "test_predictions.csv", index=False)
    errors = frame.loc[frame["outcome"].isin(["FP", "FN"])]
    errors.to_csv(output / "test_errors.csv", index=False)
    summary = []
    for outcome, rows in errors.groupby("outcome"):
        summary.append({
            "outcome": outcome,
            "rows": len(rows),
            "unique_domains": rows["domain_sha256"].nunique(),
            "largest_error_domain_count": rows["domain_sha256"].value_counts().max(),
            "median_url_length": rows["url_length"].median(),
            "median_phishing_score": rows["phishing_score"].median(),
            "score_at_least_0_90": rows["phishing_score"].ge(0.90).sum(),
            "score_below_0_10": rows["phishing_score"].lt(0.10).sum(),
            "nonroot_path": rows["has_nonroot_path"].sum(),
            "shared_public_train_domain": rows["shared_public_train_domain"].sum(),
        })
    pd.DataFrame(summary).to_csv(output / "test_error_summary.csv", index=False)


def main():
    sys.addaudithook(guard_network)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=EVALUATION_DIR / "data/zenodo_23477065.csv")
    parser.add_argument("--reference", type=Path, default=EVALUATION_DIR / "data/phreshphish_public_train.csv.gz")
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL_PATH)
    parser.add_argument("--output", type=Path, default=EVALUATION_DIR / "results")
    args = parser.parse_args()
    model_hash = digest(args.model)
    if model_hash != MODEL_SHA256:
        raise ValueError("The supplied file does not match the evaluated V2.0 artifact")
    output = args.output
    output.mkdir(parents=True, exist_ok=True)
    eligible, audit = prepare_dataset(args.dataset, args.reference)
    splitter = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=SEED)
    # Use the first grouped fold for cutoff selection and reserve the others for testing.
    test_idx, validation_idx = next(splitter.split(eligible, eligible["target"], eligible["domain"]))
    validation = eligible.iloc[validation_idx]
    test = eligible.iloc[test_idx]
    if set(validation["domain"]) & set(test["domain"]):
        raise ValueError("Validation and test groups overlap")
    audit.update({
        "dataset_sha256": digest(args.dataset),
        "reference_csv_sha256": digest(args.reference, decompressed=True),
        "model_sha256": model_hash,
        "split_seed": SEED,
        "validation": {"rows": len(validation), "labels": label_counts(validation["label"]),
                       "domains": int(validation["domain"].nunique())},
        "test": {"rows": len(test), "labels": label_counts(test["label"]),
                 "domains": int(test["domain"].nunique())},
        "cross_split_shared_domains": 0,
    })
    (output / "dataset_audit.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
    pd.concat([
        validation[["record_id", "label"]].assign(split="validation"),
        test[["record_id", "label"]].assign(split="test"),
    ]).sort_values("record_id").to_csv(output / "split_manifest.csv", index=False)

    predictor = PhishingPredictor.from_file(args.model)
    validation = score_frame(predictor, validation)
    validation_ranking = rankings(validation["target"], validation["score"])
    sweep = [metrics(validation, cutoff, validation_ranking) for cutoff in THRESHOLDS]
    selected = max(sweep, key=lambda row: (row["f1"], -row["fpr"], row["threshold"]))["threshold"]
    pd.DataFrame(sweep).assign(selected=lambda rows: rows["threshold"].eq(selected)).to_csv(
        output / "validation_thresholds.csv", index=False
    )
    (output / "threshold_selection.json").write_text(json.dumps({
        "selected_phishing_score_threshold": selected,
        "selection_rule": "Maximize validation phishing F1, then minimize FPR, then prefer higher threshold",
        "classification_rule": "phishing_score >= threshold",
        "test_baseline": 0.50,
    }, indent=2), encoding="utf-8")

    test = score_frame(predictor, test)
    test_ranking = rankings(test["target"], test["score"])
    cutoffs = [("selected", selected)]
    if selected != 0.50:
        cutoffs.append(("baseline", 0.50))
    test_metrics = [{"setting": name, **metrics(test, cutoff, test_ranking)} for name, cutoff in cutoffs]
    pd.DataFrame(test_metrics).to_csv(output / "test_metrics.csv", index=False)
    cohorts(test, selected).to_csv(output / "test_cohorts.csv", index=False)
    probes = robustness(predictor, test, selected)
    probes.to_csv(output / "robustness.csv", index=False)
    write_predictions(test, output, selected)

    with TemporaryDirectory(prefix="phishing-evaluation-") as chart_cache:
        use_temporary_cache = "MPLCONFIGDIR" not in os.environ
        os.environ.setdefault("MPLCONFIGDIR", chart_cache)
        try:
            from evaluation.plots import save_charts
            save_charts(output, sweep, selected, test, test_metrics[0], probes)
        finally:
            if use_temporary_cache:
                os.environ.pop("MPLCONFIGDIR")
    print(f"Selected {selected:.2f} on validation, evaluated {len(test):,} held-out URLs.")


if __name__ == "__main__":
    main()
