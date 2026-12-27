"""Evaluate frozen V2 and V3 on fixed cross-source, temporal and grouped cohorts."""

import json
import sys

import numpy as np
import pandas as pd
import joblib
from sklearn.metrics import roc_curve
from threadpoolctl import threadpool_limits

from evaluation.evaluate import MODEL_SHA256, digest, guard_network, metrics, rankings
from evaluation.url_keys import fingerprint
from phase5.audit import WORK, with_structure
from phase5.sources import RESULTS
from phishing_inference import DEFAULT_MODEL_PATH
from v3.prepare import PREPARED
from v3.train import ARTIFACT, RESULTS as V3_RESULTS, THREADS, model_scores


def load_frozen():
    selection = json.loads((V3_RESULTS / "selection.json").read_text(encoding="utf-8"))
    if digest(DEFAULT_MODEL_PATH) != MODEL_SHA256 or digest(ARTIFACT) != selection["artifact_sha256"]:
        raise ValueError("A frozen artifact does not match its recorded checksum")
    v2 = joblib.load(DEFAULT_MODEL_PATH)["model"]
    v3 = joblib.load(ARTIFACT)["model"]
    return (
        ("v2_default", v2, 0, selection["v2_default_threshold"]),
        ("v2_matched", v2, 0, selection["v2_matched_policy_threshold"]),
        ("v3_locked", v3, 1, selection["v3_threshold"]),
    )


def score_dataset(table, settings):
    columns = {}
    for name, model, positive, cutoff in settings:
        if name == "v2_matched":
            columns[name] = columns["v2_default"]
            continue
        columns[name] = np.concatenate([
            model_scores(model, table["url"].iloc[start:start + 2048], positive)
            for start in range(0, len(table), 2048)
        ])
    return table.assign(**columns)


def summarize(table, name, cutoff):
    scored = table.rename(columns={name: "score"})
    target = scored["target"]
    ranking = rankings(target, scored["score"]) if target.nunique() == 2 else None
    report = metrics(scored, cutoff, ranking)
    report["unique_domains"] = int(table["domain"].nunique())
    if ranking:
        fpr, recall, _ = roc_curve(target, scored["score"], drop_intermediate=False)
        # A descriptive ceiling for the frozen score ordering, never a selected cutoff.
        report["oracle_recall_at_fpr_below_5pct"] = float(recall[fpr < 0.05].max())
    return report


def summarize_cohorts(name, selectors, settings, output):
    for cohort, subset in selectors.items():
        if subset.empty:
            continue
        for model_name, _, _, cutoff in settings:
            output.append({"dataset": name, "cohort": cohort, "setting": model_name,
                           **summarize(subset, model_name, cutoff)})


def grouped_folds(name, table, settings):
    fold = table["domain"].map(lambda value: int(fingerprint(value)[:8], 16) % 5)
    rows = []
    for k in range(5):
        subset = table.loc[fold.eq(k)]
        if subset.empty:
            continue
        for model_name, _, _, cutoff in settings:
            rows.append({"dataset": name, "fold": k, "setting": model_name,
                         **summarize(subset, model_name, cutoff)})
    return rows


def _flag_slices(table):
    flags = {
        "deep_path": table["deep_path"],
        "query": table["query"],
        "fragment": table["fragment"],
        "fragment_route": table["fragment_route"],
        "https": table["https"],
        "length_over_100": table["length"].gt(100),
    }
    for name, flag in flags.items():
        yield name, True, table.loc[flag]
        yield name, False, table.loc[~flag]


def errors(table, name, cutoff):
    flagged = table["v3_locked"].ge(cutoff)
    status = np.where(table["target"].eq(1), np.where(flagged, "TP", "FN"), np.where(flagged, "FP", "TN"))
    table = table.assign(outcome=status)
    rows, slices = [], []
    for outcome, subset in table.groupby("outcome"):
        rows.append({
            "dataset": name, "outcome": outcome, "n": len(subset),
            "domains": int(subset["domain"].nunique()),
            "median_score": float(subset["v3_locked"].median()),
            "median_url_length": float(subset["length"].median()),
            "has_query": int(subset["query"].sum()),
            "has_fragment": int(subset["fragment"].sum()),
            "has_routed_fragment": int(subset["fragment_route"].sum()),
            "has_deep_path": int(subset["deep_path"].sum()),
            "score_at_least_0_90": int(subset["v3_locked"].ge(0.90).sum()),
            "score_below_0_10": int(subset["v3_locked"].lt(0.10).sum()),
        })
    for feature, present, subset in _flag_slices(table):
        if subset.empty:
            continue
        counts = subset["outcome"].value_counts()
        fp, tn, fn, tp = (int(counts.get(key, 0)) for key in ("FP", "TN", "FN", "TP"))
        slices.append({
            "dataset": name, "feature": feature, "present": present,
            "fp": fp, "tn": tn, "fn": fn, "tp": tp,
            "fpr": fp / (fp + tn) if fp + tn else None,
            "fnr": fn / (fn + tp) if fn + tp else None,
        })
    return rows, slices


def main():
    sys.addaudithook(guard_network)
    RESULTS.mkdir(parents=True, exist_ok=True)
    results, folds, error_profiles, slice_errors = [], [], [], []
    with threadpool_limits(limits=THREADS):
        settings = load_frozen()
        cutoff = settings[-1][-1]
        inputs = {
            "hannousse_external": PREPARED / "test.parquet",
            **{name: WORK / f"{name}.parquet" for name in (
                "ramadhan_adijono", "melef_commoncrawl_openphish", "temporal_early", "temporal_late_novel",
            )},
        }
        for name, path in inputs.items():
            table = score_dataset(pd.read_parquet(path), settings)
            groups = {"eligible_all": table}
            main_cohort = table
            if "known_url" in table:
                disjoint = table.loc[~(table["known_url"] | table["v3_fit_domain"])]
                strict = disjoint.loc[~disjoint["known_public_domain"]]
                groups["v3_fit_domain_and_public_url_disjoint"] = disjoint
                groups["all_known_public_domains_disjoint"] = strict
                main_cohort = disjoint
                if name == "ramadhan_adijono":
                    for label, selection in (
                        ("november_2026_disjoint", disjoint),
                        ("november_2026_strict", strict),
                    ):
                        groups[label] = selection.loc[selection["observed"].between("2026-11-01", "2026-11-15")]
            summarize_cohorts(name, groups, settings, results)
            folds.extend(grouped_folds(name, main_cohort, settings))
            structured = with_structure(main_cohort)
            if name in ("hannousse_external", "ramadhan_adijono", "melef_commoncrawl_openphish"):
                counts, slices = errors(structured, name, cutoff)
                error_profiles.extend(counts)
                slice_errors.extend(slices)
            hashed = table.drop(columns=["url", "domain"]).assign(
                url_sha256=table["url"].map(fingerprint), domain_sha256=table["domain"].map(fingerprint)
            )
            hashed.to_csv(RESULTS / f"scores_{name}.csv", index=False)
            print(name, len(table), "scored; domain and URL disjoint cohort", len(main_cohort), flush=True)

    pd.DataFrame(results).to_csv(RESULTS / "generalization_metrics.csv", index=False)
    pd.DataFrame(folds).to_csv(RESULTS / "domain_fold_metrics.csv", index=False)
    pd.DataFrame(error_profiles).to_csv(RESULTS / "v3_error_patterns.csv", index=False)
    pd.DataFrame(slice_errors).to_csv(RESULTS / "v3_error_slices.csv", index=False)


if __name__ == "__main__":
    main()
