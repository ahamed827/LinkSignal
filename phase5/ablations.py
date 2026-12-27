"""Explain the frozen V3 linear scorer; never fit or tune a classifier."""

import sys

import numpy as np
import pandas as pd
from scipy.special import expit
from sklearn.metrics import roc_auc_score
from threadpoolctl import threadpool_limits

from evaluation.evaluate import guard_network
from phase5.audit import WORK
from phase5.evaluate import load_frozen, summarize
from phase5.sources import RESULTS, read_recent
from url_validation import validate_url
from v3.features import _lexical, named_lexical, parse_url
from v3.prepare import PREPARED, SEED
from v3.train import THREADS, model_scores


LEXICAL_GROUPS = {
    "authority_protocol": (0, 1, 2, 3, 4, 26, 27),
    "hostname_lexical": tuple(range(5, 14)),
    "path_lexical": tuple(range(14, 26)),
    "query_structure": (28, 29, 30),
    "fragment_route": (31, 32, 33),
}
LEXICAL_WIDTH = 34


def frozen_contributions(model, urls):
    features = model.named_steps["features"]
    linear = model.named_steps["classifier"]
    if list(linear.classes_) != [0, 1] or linear.coef_.shape[0] != 1:
        raise ValueError("Expected the locked binary V3 linear pipeline")
    weights = linear.coef_[0]
    lexical_parts, character_parts = [], []
    for start in range(0, len(urls), 2048):
        matrix = features.transform(urls[start:start + 2048])
        if matrix.shape[1] != len(weights):
            raise ValueError("Feature and coefficient shapes differ")
        lexical_parts.append(matrix[:, :LEXICAL_WIDTH].toarray() * weights[:LEXICAL_WIDTH])
        character_parts.append(matrix[:, LEXICAL_WIDTH:] @ weights[LEXICAL_WIDTH:])
    individual = np.vstack(lexical_parts)
    grouped = {group: individual[:, columns].sum(axis=1) for group, columns in LEXICAL_GROUPS.items()}
    grouped["character_host_path"] = np.concatenate(character_parts)
    grouped = pd.DataFrame(grouped)
    logits = float(linear.intercept_[0]) + grouped.sum(axis=1).to_numpy()
    np.testing.assert_allclose(expit(logits), model_scores(model, urls), rtol=0, atol=2e-7)
    feature_names = list(named_lexical(np.empty((0, LEXICAL_WIDTH))).columns)
    return logits, grouped, pd.DataFrame(individual, columns=feature_names)


def diagnostic_rows(name, table, model, threshold):
    logits, grouped, individual = frozen_contributions(model, table["url"].tolist())
    baseline = expit(logits)
    target = table["target"].to_numpy()
    flag = baseline >= threshold
    outcome = np.where(target == 1, np.where(flag, "TP", "FN"), np.where(flag, "FP", "TN"))
    observations = table[["target", "domain"]].copy()
    observations["score"] = baseline
    baseline_metrics = summarize(observations, "score", threshold)
    rows = [{"dataset": name, "neutralized": "none", **baseline_metrics}]

    groups = {column: grouped[column].to_numpy() for column in grouped}
    groups["https_indicator"] = individual["https"].to_numpy()
    groups["query_and_fragment"] = groups["query_structure"] + groups["fragment_route"]
    groups["all_lexical"] = grouped.drop(columns="character_host_path").sum(axis=1).to_numpy()
    for group, contribution in groups.items():
        neutralized = observations.assign(score=expit(logits - contribution))
        rows.append({"dataset": name, "neutralized": group, **summarize(neutralized, "score", threshold)})

    rng = np.random.default_rng(SEED)
    auc = roc_auc_score(target, baseline)
    importance = []
    for group, contribution in groups.items():
        permuted = expit(logits - contribution + rng.permutation(contribution))
        for label in ("all", "FP", "TN", "FN", "TP"):
            values = contribution if label == "all" else contribution[outcome == label]
            if len(values):
                importance.append({
                    "dataset": name, "group": group, "outcome": label, "n": len(values),
                    "mean_signed_logit": float(values.mean()),
                    "mean_absolute_logit": float(np.abs(values).mean()),
                    "percent_nonzero_contribution": float(np.mean(np.abs(values) > 1e-12)),
                    "permutation_roc_auc_loss": auc - roc_auc_score(target, permuted) if label == "all" else None,
                })
    table_features = []
    for feature in individual:
        column = individual[feature].to_numpy()
        table_features.append({
            "dataset": name, "feature": feature,
            "mean_absolute_logit": np.abs(column).mean(),
            "fp_mean_signed_logit": column[outcome == "FP"].mean() if (outcome == "FP").any() else None,
            "tn_mean_signed_logit": column[outcome == "TN"].mean() if (outcome == "TN").any() else None,
            "fn_mean_signed_logit": column[outcome == "FN"].mean() if (outcome == "FN").any() else None,
            "tp_mean_signed_logit": column[outcome == "TP"].mean() if (outcome == "TP").any() else None,
        })
    return rows, importance, table_features


def collision_audit(name, raw):
    # Group on identical full authority/path and identical lexical inputs. Character
    # inputs are then also identical. This is sufficient, not necessary, equality.
    groups = {}
    for url, label in raw[["url", "target"]].drop_duplicates().itertuples(index=False, name=None):
        if validate_url(url) is not None:
            continue
        parts = parse_url(url)
        key = (parts.scheme, parts.authority, parts.path, _lexical(parts))
        groups.setdefault(key, []).append((parts.query, parts.fragment, label))
    varying = [
        rows for rows in groups.values() if len({(query, fragment) for query, fragment, _ in rows}) > 1
    ]
    return {
        "dataset": name,
        "same_host_and_path_same_features_different_query_or_fragment_groups": len(varying),
        "rows_in_these_groups": sum(map(len, varying)),
        "query_variation_groups": sum(len({query for query, _, _ in rows}) > 1 for rows in varying),
        "fragment_variation_groups": sum(len({fragment for _, fragment, _ in rows}) > 1 for rows in varying),
        "groups_with_both_labels": sum(len({label for _, _, label in rows}) > 1 for rows in varying),
    }


def main():
    sys.addaudithook(guard_network)
    RESULTS.mkdir(parents=True, exist_ok=True)
    inputs = {"hannousse_external": pd.read_parquet(PREPARED / "test.parquet")}
    for name in ("ramadhan_adijono", "melef_commoncrawl_openphish"):
        data = pd.read_parquet(WORK / f"{name}.parquet")
        inputs[name] = data.loc[~(data["known_url"] | data["v3_fit_domain"])]
    ablations, importances, lexical = [], [], []
    with threadpool_limits(limits=THREADS):
        _, model, _, threshold = load_frozen()[-1]
        for name, table in inputs.items():
            if table["target"].nunique() < 2:
                continue
            measures, group_rows, feature_rows = diagnostic_rows(name, table, model, threshold)
            ablations.extend(measures)
            importances.extend(group_rows)
            lexical.extend(feature_rows)
            print(name, len(table), "frozen decompositions verified", flush=True)
    pd.DataFrame(ablations).to_csv(RESULTS / "frozen_v3_ablations.csv", index=False)
    pd.DataFrame(importances).to_csv(RESULTS / "frozen_v3_group_importance.csv", index=False)
    pd.DataFrame(lexical).to_csv(RESULTS / "frozen_v3_lexical_contributions.csv", index=False)
    inputs = {"hannousse_external": inputs["hannousse_external"], **read_recent()}
    pd.DataFrame([collision_audit(name, raw) for name, raw in inputs.items()]).to_csv(
        RESULTS / "query_fragment_collisions.csv", index=False,
    )


if __name__ == "__main__":
    main()
