"""Audit the sources and lock domain-disjoint development and external test data."""

from hashlib import sha256
import json
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

from evaluation.evaluate import digest, guard_network
from evaluation.url_keys import audit_keys, fingerprint
from url_validation import validate_url
from v3.features import normalize_url
from v3.fetch_test import TEST_FILE


ROOT = Path(__file__).resolve().parents[1]
PREPARED = Path(__file__).parent / "data" / "prepared"
SEED = 20261227
TRAIN_LIMIT = 150_000
VALIDATION_LIMIT = 45_000
SOURCES = (
    ("phreshphish", ROOT / "evaluation/data/phreshphish_public_train.csv.gz",
     ",", "label", {"benign": 0, "phish": 1},
     "e1c420962845fd529d5b522091a767c079d2d91878639a2f9f64d85d7a28667f"),
    ("zenodo", ROOT / "evaluation/data/zenodo_23477065.csv",
     ";", "label", {"legitimate": 0, "phishing": 1},
     "83bca273fd7f3a778d3c83f0cba2085998231c258081c37253f9f2f56adf06ac"),
    ("hannousse", TEST_FILE, ",", "status", {"legitimate": 0, "phishing": 1},
     "21093e2902e5441c86a6daf95e86e7c332046e477fdf109a579d7bd81e586d6c"),
    ("publisher_references", Path(__file__).parent / "data" / "publisher_references.csv",
     ",", "label", {"legitimate": 0},
     "a698fd791d1179dc543d3fb6fd5f811203b037fd45430d5fd132f51f9bb38c08"),
)


def class_counts(table):
    counts = table["target"].value_counts()
    return {"legitimate": int(counts.get(0, 0)), "phishing": int(counts.get(1, 0))}


def load_source(specification):
    name, path, separator, label, mapping, expected = specification
    actual = digest(path, decompressed=path.suffix == ".gz")
    if actual != expected:
        raise ValueError(f"Pinned input hash differs for {name}")
    frame = pd.read_csv(path, sep=separator, usecols=["url", label], dtype=str, keep_default_na=False)
    if set(frame[label]) != set(mapping):
        raise ValueError(f"Unexpected labels for {name}")
    frame["target"] = frame.pop(label).map(mapping)
    frame["source"] = name
    frame["record_id"] = frame.index + 1
    report = {
        "rows": len(frame), "labels": class_counts(frame), "csv_sha256": actual,
        "literal_duplicates": int(frame["url"].duplicated().sum()),
    }
    error = frame["url"].map(validate_url)
    report["invalid_by_class"] = class_counts(frame.loc[error.notna()])
    report["invalid_reasons"] = error.value_counts().to_dict()
    frame = frame.loc[error.isna()].copy()
    frame[["key", "domain"]] = pd.DataFrame(
        [audit_keys(normalize_url(url)) for url in frame["url"]], index=frame.index,
    )
    return frame, report


def deduplicate(table):
    conflicts = table.groupby("key")["target"].transform("nunique").gt(1)
    clean = table.loc[~conflicts].drop_duplicates("key").copy()
    return clean, {
        "conflicting_rows": int(conflicts.sum()),
        "same_label_duplicates": int((~conflicts).sum() - len(clean)),
    }


def separate_external(development, external):
    overlap = external["key"].isin(development["key"])
    test, duplicate_audit = deduplicate(external.loc[~overlap])
    shared_domain = development["domain"].isin(test["domain"])
    remaining, development_audit = deduplicate(development.loc[~shared_domain])
    return remaining, test, {
        "external_url_matches_removed": class_counts(external.loc[overlap]),
        "external_deduplication": duplicate_audit,
        "development_rows_removed_for_test_domains": class_counts(development.loc[shared_domain]),
        "development_deduplication": development_audit,
    }


def describe(table):
    parsed = table["url"].map(urlsplit)
    return {
        "rows": len(table),
        "labels": class_counts(table),
        "domains": int(table["domain"].nunique()),
        "sources": {name: class_counts(group) for name, group in table.groupby("source")},
        "legitimate_deep_links": int((table["target"].eq(0) & parsed.map(
            lambda parts: parts.path not in ("", "/"))).sum()),
        "legitimate_queries": int((table["target"].eq(0) & parsed.map(lambda parts: bool(parts.query))).sum()),
        "legitimate_fragments": int((table["target"].eq(0) & parsed.map(lambda parts: bool(parts.fragment))).sum()),
    }


def main():
    import sys
    sys.addaudithook(guard_network)
    PREPARED.mkdir(parents=True, exist_ok=True)
    sources = [load_source(spec) for spec in SOURCES]
    for spec, (_, details) in zip(SOURCES, sources, strict=True):
        print(spec[0], details["rows"], "source rows", flush=True)
    development = pd.concat([sources[3][0], sources[0][0], sources[1][0]], ignore_index=True)
    development, test, separation = separate_external(development, sources[2][0])
    publisher_domains = set(development.loc[development["source"].eq("publisher_references"), "domain"])
    reserved = development.loc[development["domain"].isin(publisher_domains)]
    grouped = development.loc[~development["domain"].isin(publisher_domains)]
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=SEED)
    train_index, validation_index = next(splitter.split(grouped, groups=grouped["domain"]))
    train_pool = pd.concat([grouped.iloc[train_index], reserved])
    validation_pool = grouped.iloc[validation_index]
    supplement = train_pool.loc[train_pool["source"].eq("publisher_references")]
    remaining = train_pool.loc[~train_pool["source"].eq("publisher_references")]
    if len(supplement) >= TRAIN_LIMIT:
        raise ValueError("The train-only supplement exceeds the training cap")
    sampled = remaining.sample(n=min(TRAIN_LIMIT - len(supplement), len(remaining)), random_state=SEED)
    train = pd.concat([sampled, supplement])
    validation = validation_pool.sample(n=min(VALIDATION_LIMIT, len(validation_pool)), random_state=SEED)
    splits = {"train": train, "validation": validation, "test": test}
    seen_groups = set()
    seen_keys = set()
    report = {
        "seed": SEED, "training_cap": TRAIN_LIMIT, "validation_cap": VALIDATION_LIMIT,
        "train_pool_rows": len(train_pool), "validation_pool_rows": len(validation_pool),
        "publisher_domain_groups_reserved_for_training": len(publisher_domains),
        "sources": {spec[0]: item[1] for spec, item in zip(SOURCES, sources, strict=True)},
        **separation,
    }
    manifests = []
    for name, table in splits.items():
        if seen_groups & set(table["domain"]) or seen_keys & set(table["key"]):
            raise ValueError(f"Cross-split leakage detected in {name}")
        if set(table["target"]) != {0, 1}:
            raise ValueError(f"Both classes are required in {name}")
        seen_groups.update(table["domain"])
        seen_keys.update(table["key"])
        report[name] = describe(table)
        table[["url", "target", "source", "record_id", "domain"]].to_parquet(PREPARED / f"{name}.parquet", index=False)
        manifest = table[["source", "record_id", "target"]].assign(
            split=name, url_sha256=table["url"].map(fingerprint),
            domain_sha256=table["domain"].map(fingerprint),
        )
        manifests.append(manifest)
    pd.concat(manifests).to_csv(PREPARED / "split_manifest.csv", index=False)
    report["split_manifest_sha256"] = sha256((PREPARED / "split_manifest.csv").read_bytes()).hexdigest()
    (PREPARED / "data_audit.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print({name: len(table) for name, table in splits.items()}, flush=True)


if __name__ == "__main__":
    main()
