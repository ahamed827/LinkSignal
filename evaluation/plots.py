"""Create figures from the locked cutoff and held-out scores."""

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import precision_recall_curve, roc_curve


def save_charts(output, sweep, threshold, test, selected_metrics, probes):
    cutoffs = [row["threshold"] for row in sweep]
    fig, ax = plt.subplots(figsize=(8, 4.6), layout="constrained")
    for name, label in (("precision", "Precision"), ("recall", "Recall"), ("f1", "F1")):
        ax.plot(cutoffs, [row[name] for row in sweep], "o-", label=label)
    ax.axvline(threshold, linestyle="--", color="0.4", label=f"Selected {threshold:.2f}")
    ax.set(title="Validation threshold sweep", xlabel="Phishing score cutoff", ylabel="Metric",
           xticks=cutoffs, ylim=(0, 1.03))
    ax.grid(alpha=0.25)
    ax.legend(loc="lower left")
    fig.savefig(output / "validation_thresholds.png", dpi=180)
    plt.close(fig)

    fig, (roc_ax, pr_ax) = plt.subplots(1, 2, figsize=(10, 4.5), layout="constrained")
    fpr, tpr, _ = roc_curve(test["target"], test["score"])
    precision, recall, _ = precision_recall_curve(test["target"], test["score"])
    prevalence = test["target"].mean()
    roc_ax.plot(fpr, tpr, label=f"AUC {selected_metrics['roc_auc']:.3f}")
    roc_ax.plot([0, 1], [0, 1], "--", color="0.55", label="Chance")
    roc_ax.set(title="Held-out ROC", xlabel="False positive rate", ylabel="True positive rate")
    pr_ax.plot(recall, precision, label=f"PR-AUC {selected_metrics['pr_auc']:.3f}")
    pr_ax.axhline(prevalence, linestyle="--", color="0.55", label=f"Prevalence {prevalence:.3f}")
    pr_ax.set(title="Held-out precision–recall", xlabel="Recall", ylabel="Precision")
    pr_ax.legend(loc="lower left")
    roc_ax.legend(loc="lower right")
    for ax in (roc_ax, pr_ax):
        ax.set(xlim=(0, 1), ylim=(0, 1.03))
        ax.grid(alpha=0.25)
    fig.savefig(output / "test_curves.png", dpi=180)
    plt.close(fig)

    matrix = np.array([[selected_metrics["tn"], selected_metrics["fp"]],
                       [selected_metrics["fn"], selected_metrics["tp"]]])
    rate = matrix / matrix.sum(axis=1, keepdims=True)
    fig, ax = plt.subplots(figsize=(5.6, 4.8), layout="constrained")
    ax.imshow(rate, cmap="Blues", vmin=0, vmax=1)
    for actual, predicted in np.ndindex(matrix.shape):
        value = rate[actual, predicted]
        ax.text(predicted, actual, f"{matrix[actual, predicted]:,}\n{value:.1%}",
                ha="center", va="center", color="white" if value >= 0.55 else "#182230")
    ax.set(xticks=[0, 1], yticks=[0, 1], xticklabels=["Legitimate", "Phishing"],
           yticklabels=["Legitimate", "Phishing"], xlabel="Predicted", ylabel="Actual",
           title=f"Held-out confusion matrix at {threshold:.2f}")
    fig.savefig(output / "test_confusion.png", dpi=180)
    plt.close(fig)

    names = {
        "hostname_uppercase": "Hostname capitalization",
        "unicode_punycode": "Unicode/Punycode",
        "append_fragment": "Added fragment",
        "append_query_128": "Query padding, 128 characters",
        "append_query_512": "Query padding, 512 characters",
    }
    observed = probes.loc[probes["cohort"].eq("held_out_legitimate")]
    if len(observed):
        fig, ax = plt.subplots(figsize=(8.5, 4.7), layout="constrained")
        positions = np.arange(len(observed))
        for offset, column, label in (
            (-0.17, "base_phishing_decisions", "Original"),
            (0.17, "variant_phishing_decisions", "Variant"),
        ):
            ax.barh(positions + offset, observed[column] / observed["pairs"],
                    height=0.32, label=label)
        labels = [f"{names[row.probe]} ({row.pairs:,})" for row in observed.itertuples()]
        ax.set(yticks=positions, yticklabels=labels, xlim=(0, 1.03),
               xlabel="Share flagged as phishing", title=f"Paired benign URL probes at {threshold:.2f}")
        ax.invert_yaxis()
        ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1))
        ax.grid(axis="x", alpha=0.25)
        ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.14), ncol=2)
        fig.savefig(output / "robustness.png", dpi=180)
        plt.close(fig)
