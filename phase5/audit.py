"""Profile the datasets and build leakage-aware audit cohorts without fitting a model."""

import json
from urllib.parse import urlsplit

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from evaluation.evaluate import guard_network
from evaluation.url_keys import audit_keys, fingerprint
from phase5.sources import HERE, RESULTS, read_recent
from url_validation import validate_url
from v3.features import normalize_url
from v3.prepare import PREPARED, ROOT, SEED, SOURCES, load_source


WORK = HERE / "work"
STRUCTURE = [
    "length", "https", "deep_path", "path_depth", "query", "query_delimiters",
    "fragment", "fragment_route", "userinfo", "nondefault_port",
]


def url_structure(url):
    parts = urlsplit(url)
    return (
        len(url), parts.scheme == "https", parts.path not in ("", "/"),
        sum(bool(segment) for segment in parts.path.split("/")),
        bool(parts.query), parts.query.count("&"),
        bool(parts.fragment), parts.fragment.startswith(("/", "!/")),
        parts.username is not None,
        parts.port not in (None, 443 if parts.scheme == "https" else 80),
    )


def with_structure(table):
    values = pd.DataFrame(
        [url_structure(url) for url in table["url"]], columns=STRUCTURE, index=table.index,
    )
    return pd.concat([table, values], axis=1)


def labels(table):
    return {str(key): int(val) for key, val in table["target"].value_counts().sort_index().items()}


def prepare_recent(frame):
    frame = frame.copy()
    frame["source_row"] = np.arange(1, len(frame) + 1)
    invalid = frame["url"].map(validate_url).notna()
    valid = frame.loc[~invalid].copy()
    keys = [audit_keys(normalize_url(url)) for url in valid["url"]]
    valid[["key", "domain"]] = pd.DataFrame(keys, index=valid.index)
    conflict = valid.groupby("key")["target"].transform("nunique").gt(1)
    clean = valid.loc[~conflict].drop_duplicates("key").copy()
    audit = {
        "raw_rows": len(frame),
        "raw_labels": labels(frame),
        "exact_duplicate_rows_beyond_first": int(frame["url"].duplicated().sum()),
        "invalid_labels": labels(frame.loc[invalid]),
        "canonical_conflicting_rows_excluded": int(conflict.sum()),
        "canonical_same_label_duplicates_excluded": int((~conflict).sum() - len(clean)),
        "scoreable_deduplicated_rows": len(clean),
    }
    return clean, audit


def profile(name, table):
    table = with_structure(table)
    class_rows, associations = [], []
    for label, group in table.groupby("target"):
        counts = group["domain"].value_counts()
        dated = group["observed"].dropna() if "observed" in group else pd.Series(dtype="datetime64[ns]")
        class_rows.append({
            "dataset": name, "target": int(label), "n": len(group),
            "domains": len(counts), "single_row_domains": int(counts.eq(1).sum()),
            "largest_domain_share": counts.iloc[0] / len(group),
            "top_ten_domain_share": counts.head(10).sum() / len(group),
            "effective_domain_count": 1 / ((counts / len(group)) ** 2).sum(),
            "length_p25": group["length"].quantile(0.25),
            "length_p50": group["length"].median(),
            "length_p75": group["length"].quantile(0.75),
            "dated_rows": len(dated),
            "earliest_observation": str(dated.min().date()) if len(dated) else "",
            "latest_observation": str(dated.max().date()) if len(dated) else "",
            **{f"mean_{key}": group[key].mean() for key in STRUCTURE},
        })
    if table["target"].nunique() == 2:
        for name_feature in STRUCTURE:
            associations.append({
                "dataset": name,
                "feature": name_feature,
                "univariate_phishing_auc": roc_auc_score(table["target"], table[name_feature]),
            })
    cross_label_domains = table.groupby("domain")["target"].nunique().gt(1)
    return class_rows, associations, {
        "rows": len(table), "labels": labels(table),
        "domains": len(cross_label_domains),
        "domains_with_both_labels": int(cross_label_domains.sum()),
    }


def temporal_split(dated, forbidden_domains):
    """Compare historical windows; the late cohort excludes early and fit domains."""
    unrelated = dated.loc[~dated["domain"].isin(forbidden_domains)].copy()
    early = unrelated.loc[unrelated["observed"].between("2025-01-01", "2025-04-30")]
    late = unrelated.loc[unrelated["observed"].between("2025-05-01", "2025-09-30")]
    late_new_domains = late.loc[~late["domain"].isin(early["domain"])]
    return early, late, late_new_domains


def overlap_table(raw):
    rows = []
    for index, (left_name, left) in enumerate(raw):
        for right_name, right in raw[index + 1:]:
            mapping = left[["key", "target"]].drop_duplicates()
            other = right[["key", "target"]].drop_duplicates()
            overlap = mapping.merge(other, on="key", suffixes=("_left", "_right"))
            rows.append({
                "source_a": left_name, "source_b": right_name,
                "shared_canonical_urls": int(overlap["key"].nunique()),
                "shared_with_disagreeing_labels": int(overlap.loc[
                    overlap["target_left"].ne(overlap["target_right"]), "key"
                ].nunique()),
                "shared_domains": len(set(left["domain"]) & set(right["domain"])),
            })
    return pd.DataFrame(rows)


def main():
    import sys
    sys.addaudithook(guard_network)
    RESULTS.mkdir(parents=True, exist_ok=True)
    WORK.mkdir(parents=True, exist_ok=True)
    profiles, associations, source_frames = [], [], []
    records = {}

    def record(name, frame, audit=None):
        rows, related, status = profile(name, frame)
        profiles.extend(rows)
        associations.extend(related)
        records[name] = {**(audit or {}), **status}
        print(name, status, flush=True)

    for spec in SOURCES:
        name = spec[0]
        frame, source_audit = load_source(spec)
        if name == "phreshphish":
            dates = pd.read_csv(spec[1], usecols=["date"], dtype=str)["date"]
            frame["observed"] = pd.to_datetime(dates.reindex(frame["record_id"].to_numpy() - 1).to_numpy())
        record("raw_" + name, frame, source_audit)
        source_frames.append((name, frame))

    splits = {}
    for split in ("train", "validation", "test"):
        frame = pd.read_parquet(PREPARED / f"{split}.parquet")
        reference_dates = source_frames[0][1].set_index("record_id")["observed"]
        frame["observed"] = pd.NaT
        phresh_mask = frame["source"].eq("phreshphish")
        frame.loc[phresh_mask, "observed"] = frame.loc[phresh_mask, "record_id"].map(reference_dates)
        record(f"v3_{split}", frame)
        splits[split] = frame

    zenodo = source_frames[1][1]
    manifest = pd.read_csv(ROOT / "evaluation/results/split_manifest.csv", usecols=["record_id", "split"])
    for name, ids in manifest.groupby("split")["record_id"]:
        record(f"phase3_zenodo_{name}", zenodo.loc[zenodo["record_id"].isin(ids)])

    fitted_domains = set(splits["train"]["domain"]) | set(splits["validation"]["domain"])
    early, late, late_novel = temporal_split(source_frames[0][1], fitted_domains)
    records["temporal_protocol"] = {
        "early_pool": len(early), "late_pool_before_domain_purge": len(late),
        "late_pool_after_domain_purge": len(late_novel),
        "early_window": ["2025-01-01", "2025-04-30"],
        "late_window": ["2025-05-01", "2025-09-30"],
        "uniform_cap_per_window": 12000,
        "excluded_v3_fit_and_validation_domains": len(fitted_domains),
    }
    for name, frame in (("temporal_early", early), ("temporal_late_novel", late_novel)):
        selected = frame.sample(n=min(12000, len(frame)), random_state=SEED)
        record(name, selected)
        selected[["url", "target", "domain", "observed"]].to_parquet(WORK / f"{name}.parquet", index=False)

    known_keys = set().union(*(set(frame["key"]) for _, frame in source_frames))
    # Earlier labeled public reference domains provide a stricter sensitivity analysis.
    all_reference_domains = set().union(*(set(frame["domain"]) for _, frame in source_frames))
    for name, raw in read_recent().items():
        frame, summary = prepare_recent(raw)
        frame["known_url"] = frame["key"].isin(known_keys)
        frame["v3_fit_domain"] = frame["domain"].isin(fitted_domains)
        frame["known_public_domain"] = frame["domain"].isin(all_reference_domains)
        summary.update({
            "canonical_reference_overlap_by_class": labels(frame.loc[frame["known_url"]]),
            "v3_fit_domain_overlap_by_class": labels(frame.loc[frame["v3_fit_domain"]]),
            "known_public_domain_overlap_by_class": labels(frame.loc[frame["known_public_domain"]]),
        })
        if "confirmed_2src" in frame:
            summary["publisher_provenance_flags_by_label"] = {
                str(label): {key: {str(flag): int(count) for flag, count in rows[key].value_counts().items()}
                             for key in ("confirmed_2src", "in_phishtank")}
                for label, rows in frame.groupby("target")
            }
        record(name, frame, summary)
        fields = [
            "url", "target", "domain", "observed", "observation_kind", "source", "source_row",
            "known_url", "v3_fit_domain", "known_public_domain",
        ]
        frame[fields].to_parquet(WORK / f"{name}.parquet", index=False)
        source_frames.append((name, frame))

    overlap_table(source_frames).to_csv(RESULTS / "cross_source_overlap.csv", index=False)
    pd.DataFrame(profiles).to_csv(RESULTS / "class_profiles.csv", index=False)
    pd.DataFrame(associations).to_csv(RESULTS / "shortcut_associations.csv", index=False)
    (RESULTS / "data_quality.json").write_text(json.dumps(records, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
