"""Describe scheme composition shift using unchanged V3 predictions."""

import sys

import pandas as pd
from threadpoolctl import threadpool_limits

from evaluation.evaluate import guard_network
from phase5.audit import with_structure
from phase5.evaluate import load_frozen, score_dataset
from phase5.sources import RESULTS
from v3.prepare import PREPARED
from v3.train import THREADS


def scheme_statistics(name, table, scores, threshold):
    table = with_structure(table).assign(flag=scores >= threshold)
    legitimate = table.loc[table["target"].eq(0)]
    rows = []
    for https, subset in legitimate.groupby("https"):
        rows.append({
            "dataset": name,
            "scheme": "https" if https else "http",
            "legitimate_rows": len(subset),
            "legitimate_share": len(subset) / len(legitimate),
            "false_positives": int(subset["flag"].sum()),
            "fpr": float(subset["flag"].mean()),
        })
    return rows


def main():
    sys.addaudithook(guard_network)
    settings = load_frozen()
    cutoff = settings[-1][-1]
    with threadpool_limits(limits=THREADS):
        validation = pd.read_parquet(PREPARED / "validation.parquet")
        validation = score_dataset(validation, [settings[-1]])
    external = pd.read_parquet(PREPARED / "test.parquet")
    scored = pd.read_csv(RESULTS / "scores_hannousse_external.csv")
    if not scored["record_id"].reset_index(drop=True).equals(external["record_id"].reset_index(drop=True)):
        raise ValueError("External prediction rows must match the frozen test manifest")
    external_scores = scored["v3_locked"]
    rows = scheme_statistics("v3_validation", validation, validation["v3_locked"].to_numpy(), cutoff)
    rows.extend(scheme_statistics("hannousse_external", external, external_scores.to_numpy(), cutoff))
    summary = pd.DataFrame(rows)
    summary.to_csv(RESULTS / "scheme_strata.csv", index=False)
    valid = summary.loc[summary["dataset"].eq("v3_validation")].set_index("scheme")
    test = summary.loc[summary["dataset"].eq("hannousse_external")].set_index("scheme")
    # An arithmetic attribution of the original FPR gap, using external stratum rates.
    # No predictions, thresholds, or reported benchmark denominators are changed.
    delta_mix = ((test["legitimate_share"] - valid["legitimate_share"]) * test["fpr"]).sum()
    delta_rates = (valid["legitimate_share"] * (test["fpr"] - valid["fpr"])).sum()
    pd.DataFrame([{
        "validation_observed_fpr": (valid["legitimate_share"] * valid["fpr"]).sum(),
        "external_observed_fpr": (test["legitimate_share"] * test["fpr"]).sum(),
        "composition_component_using_external_stratum_rates": delta_mix,
        "within_scheme_component_at_validation_mix": delta_rates,
    }]).to_csv(RESULTS / "scheme_gap_decomposition.csv", index=False)


if __name__ == "__main__":
    main()
