"""Build figures from the verified Phase 5 CSV evidence."""

import os
from tempfile import TemporaryDirectory

import numpy as np
import pandas as pd

from phase5.sources import RESULTS


def main():
    with TemporaryDirectory(prefix="phishing-phase5-figures-") as cache:
        os.environ.setdefault("MPLCONFIGDIR", cache)
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from matplotlib.ticker import PercentFormatter

        scheme = pd.read_csv(RESULTS / "scheme_strata.csv")
        data = scheme.pivot(index="scheme", columns="dataset", values="legitimate_share")
        rates = scheme.pivot(index="scheme", columns="dataset", values="fpr")
        colors = ("#36817d", "#bc6343")
        columns = ("v3_validation", "hannousse_external")
        labels = ("V3 validation", "Hannousse test")
        fig, axes = plt.subplots(1, 2, figsize=(9.4, 4.7), layout="constrained")
        positions = np.arange(2)
        for index, (column, label, color) in enumerate(zip(columns, labels, colors, strict=True)):
            offset = (index - 0.5) * 0.34
            for panel, table in zip(axes, (data, rates), strict=True):
                bars = panel.bar(positions + offset, table.loc[["http", "https"], column],
                                 color=color, width=0.30, label=label)
                panel.bar_label(bars, labels=[f"{box.get_height():.1%}" for box in bars], padding=3)
        axes[0].set_title("Scheme mix of legitimate URLs")
        axes[1].set_title("False positive rate within scheme")
        for axis in axes:
            axis.set(xticks=positions, xticklabels=["HTTP", "HTTPS"], ylim=(0, 1.14))
            axis.set_yticks(np.arange(0, 1.01, 0.2))
            axis.yaxis.set_major_formatter(PercentFormatter(1))
            axis.grid(axis="y", alpha=0.22)
            axis.set_axisbelow(True)
        axes[1].legend(loc="upper right", frameon=False)
        fig.savefig(RESULTS / "scheme_shift.png", dpi=180)
        plt.close(fig)

        values = pd.read_csv(RESULTS / "generalization_metrics.csv")
        scenarios = [
            ("hannousse_external", "eligible_all", "Hannousse 2020"),
            ("ramadhan_adijono", "v3_fit_domain_and_public_url_disjoint", "Ramadhan–Adijono"),
            ("melef_commoncrawl_openphish", "v3_fit_domain_and_public_url_disjoint", "Common Crawl + OpenPhish"),
        ]
        fig, axes = plt.subplots(1, 2, figsize=(10.7, 4.8), layout="constrained")
        positions = np.arange(len(scenarios))
        for index, (setting, label, color) in enumerate(zip(
            ("v2_default", "v3_locked"), ("V2 default", "V3 locked"), colors, strict=True
        )):
            selected = [
                values.loc[values.dataset.eq(dataset) & values.cohort.eq(cohort) & values.setting.eq(setting)].iloc[0]
                for dataset, cohort, _ in scenarios
            ]
            for axis, metric in zip(axes, ("fpr", "recall"), strict=True):
                axis.barh(positions + (index - 0.5) * 0.34, [row[metric] for row in selected],
                          height=0.30, label=label, color=color)
        for axis, label, target in zip(axes, ("False positive rate", "Phishing recall"), (0.05, 0.95), strict=True):
            axis.set(yticks=positions, yticklabels=[item[2] for item in scenarios], xlim=(0, 1.01), title=label)
            axis.invert_yaxis()
            axis.xaxis.set_major_formatter(PercentFormatter(1))
            axis.axvline(target, color="0.40", linestyle="--", linewidth=1)
            axis.grid(axis="x", alpha=0.22)
            axis.set_axisbelow(True)
        axes[1].legend(loc="lower right", frameon=False)
        fig.savefig(RESULTS / "cross_dataset_transfer.png", dpi=180)
        plt.close(fig)


if __name__ == "__main__":
    main()
