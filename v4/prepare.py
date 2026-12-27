"""Freeze prior-period development and later domain-disjoint evaluation cohorts."""

import argparse
import json

import numpy as np
import pandas as pd

from evaluation.evaluate import digest, guard_network
from evaluation.url_keys import fingerprint
from phase5.audit import prepare_recent
from phase5.sources import read_recent
from url_validation import validate_url
from v3.prepare import SOURCES, deduplicate, load_source
from v4.fetch import BASE, DATA, PLAN, SEED


PREPARED = BASE / "prepared"
TRAIN_LAST_DATE = pd.Timestamp("2026-11-11")
CAPS = {
    "phreshphish": 48_000, "zenodo": 9_000, "hannousse": 10_000,
    "ramadhan_adijono": 30_000, "melef_commoncrawl_openphish": 1_000,
}


def counts(table):
    return {str(key): int(value) for key, value in table["target"].value_counts().items()}


def source_profile(data):
    https = data["url"].str.lower().str.startswith("https://")
    rows = []
    for label in (0, 1):
        for secure in (False, True):
            cohort = data.loc[data["target"].eq(label) & https.eq(secure)]
            rows.append({"target": label, "scheme": "https" if secure else "http",
                         "rows": len(cohort), "domains": int(cohort["domain"].nunique())})
    return rows


def development():
    PREPARED.mkdir(parents=True, exist_ok=True)
    prior = []
    sources = {}
    for spec in SOURCES[:3]:
        source = spec[0]
        data, audit = load_source(spec)
        if source == "phreshphish":
            dates = pd.read_csv(spec[1], usecols=["date"], dtype=str)["date"]
            data["observed"] = pd.to_datetime(dates.reindex(data["record_id"].to_numpy() - 1).to_numpy())
            data["time_basis"] = "publisher_observation"
        else:
            # Use documented release/collection bounds, never an invented row capture date.
            boundary = "2026-10-19" if source == "zenodo" else "2020-05-31"
            data["observed"] = pd.Timestamp(boundary)
            data["time_basis"] = (
                "release_upper_bound" if source == "zenodo" else "collection_month_upper_bound"
            )
        sources[source] = audit
        prior.append(data)
        print(source, len(data), "eligible prior-period rows", flush=True)

    for name, raw in read_recent().items():
        data, audit = prepare_recent(raw)
        data["source"] = name
        data["record_id"] = data["source_row"]
        data["observed"] = data["observed"].dt.normalize()
        data["time_basis"] = data["observation_kind"]
        sources[name] = audit
        prior.append(data)
    combined = pd.concat(prior, ignore_index=True)
    if combined["observed"].isna().any() or not combined["observed"].le(TRAIN_LAST_DATE).all():
        raise ValueError("Development observation bounds are outside the training period")
    columns = ["url", "target", "source", "record_id", "key", "domain", "observed", "time_basis"]
    combined[columns].to_parquet(PREPARED / "development_pool.parquet", index=False)
    (PREPARED / "development_sources.json").write_text(json.dumps(sources, indent=2), encoding="utf-8")
    print("Prior-period rows prepared:", len(combined), flush=True)


def load_fresh(name):
    path = DATA / f"{name}_published.csv"
    metadata = json.loads((DATA / f"{name}_provenance.json").read_text(encoding="utf-8"))
    if digest(path) != metadata["snapshot_sha256"]:
        raise ValueError("A frozen publisher snapshot has changed")
    raw = pd.read_csv(path, keep_default_na=False)
    if set(raw["target"]) != {0, 1}:
        raise ValueError("Both expected published classes are required")
    raw["observed"] = pd.to_datetime(raw["observed"], format="%Y-%m-%d")
    start, end = (pd.Timestamp(PLAN[name][key]) for key in ("start", "end"))
    if not raw["observed"].between(start, end).all():
        raise ValueError(f"{name} contains an out-of-window observation")
    table, audit = prepare_recent(raw)
    table["record_id"] = table["source_row"]
    table["time_basis"] = np.where(table["target"].eq(1), "feed_snapshot", "archive_capture")
    return table, {**audit, "publisher_snapshot_sha256": metadata["snapshot_sha256"]}


def separate_dates(pool, validation, test):
    known = set(pool["key"])
    val_overlap = validation["key"].isin(known)
    earlier_test_key = test["key"].isin(known | set(validation["key"]))
    earlier_test_domain = test["domain"].isin(validation["domain"])
    remaining_test = test.loc[~(earlier_test_key | earlier_test_domain)].copy()
    remaining_validation = validation.loc[~val_overlap].copy()
    held_domains = set(remaining_validation["domain"]) | set(remaining_test["domain"])
    overlapping_pool = pool["domain"].isin(held_domains)
    return pool.loc[~overlapping_pool], remaining_validation, remaining_test, {
        "validation_prior_exact_canonical_excluded": counts(validation.loc[val_overlap]),
        "test_earlier_canonical_excluded": counts(test.loc[earlier_test_key]),
        "test_november_domain_excluded_additional": counts(test.loc[earlier_test_domain & ~earlier_test_key]),
        "prior_rows_in_heldout_domains_excluded": counts(pool.loc[overlapping_pool]),
    }


def train_sample(table):
    # The caps affect training only, before any model has been scored.
    shuffled = table.sample(frac=1, random_state=SEED)
    clipped = shuffled.loc[shuffled.groupby(["domain", "target"]).cumcount().lt(35)]
    chosen = []
    for name, group in clipped.groupby("source", sort=True):
        chosen.append(group.sample(n=min(len(group), CAPS[name]), random_state=SEED))
    return pd.concat(chosen).sample(frac=1, random_state=SEED), len(table) - len(clipped)


def finalize():
    pool = pd.read_parquet(PREPARED / "development_pool.parquet")
    validation, validation_audit = load_fresh("validation")
    test, test_audit = load_fresh("test")
    pool, validation, test, leakage = separate_dates(pool, validation, test)

    historical = pool.loc[pool["source"].eq("hannousse")]
    historical = historical.loc[historical["domain"].map(
        lambda value: int(fingerprint(value)[:8], 16) % 5 == 0
    )]
    historical, historical_dedup = deduplicate(historical)
    pool = pool.loc[~pool["domain"].isin(historical["domain"])]
    # Preserve newer matching labels when combining development sources.
    pool, duplicates = deduplicate(pool.sort_values("observed", ascending=False, kind="stable"))
    train, removed_by_cap = train_sample(pool)
    splits = {"train": train, "validation": validation, "test": test, "historical_stress": historical}
    if not train["observed"].max() < validation["observed"].min() <= validation["observed"].max() < test["observed"].min():
        raise ValueError("The frozen chronological windows overlap")

    all_keys, all_domains = set(), set()
    report = {
        "training_end_inclusive": str(TRAIN_LAST_DATE.date()), "training_caps": CAPS, "seed": SEED,
        "validation_source_audit": validation_audit, "test_source_audit": test_audit,
        "domain_cap_removed_from_training_pool": removed_by_cap,
        "prior_deduplication": duplicates, "historical_deduplication": historical_dedup,
        **leakage,
    }
    manifests = []
    for name, table in splits.items():
        if set(table["target"]) != {0, 1} or not table["key"].is_unique:
            raise ValueError(f"Unexpected labels or duplicate keys in {name}")
        if set(table["key"]) & all_keys or set(table["domain"]) & all_domains:
            raise ValueError(f"Cross-split overlap in {name}")
        all_keys.update(table["key"])
        all_domains.update(table["domain"])
        columns = ["url", "target", "source", "record_id", "domain", "observed", "time_basis"]
        path = PREPARED / f"{name}.parquet"
        table[columns].to_parquet(path, index=False)
        manifests.append(table[["target", "source", "record_id", "observed"]].assign(
            split=name, url_sha256=table["url"].map(fingerprint),
            domain_sha256=table["domain"].map(fingerprint),
        ))
        report[name] = {
            "rows": len(table), "labels": counts(table), "domains": int(table["domain"].nunique()),
            "from": str(table["observed"].min().date()), "to": str(table["observed"].max().date()),
            "sources": {source: counts(group) for source, group in table.groupby("source")},
            "scheme_by_label": source_profile(table), "parquet_sha256": digest(path),
        }
        print(name, report[name]["rows"], report[name]["labels"], flush=True)
    pd.concat(manifests).to_csv(PREPARED / "split_manifest.csv", index=False)
    report["split_manifest_sha256"] = digest(PREPARED / "split_manifest.csv")
    (PREPARED / "split_lock.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


def main():
    import sys
    sys.addaudithook(guard_network)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("development", "finalize", "all"))
    args = parser.parse_args()
    if args.stage in ("development", "all"):
        development()
    if args.stage in ("finalize", "all"):
        finalize()


if __name__ == "__main__":
    main()
