# V2.0 independent URL evaluation

**Recommendation — retain V2.0 as an advisory baseline and plan a retraining phase before using it to block URLs.** The model ranks phishing URLs well on this benchmark, but even the validation-selected cutoff missed 22.31% of held-out phishing rows. Benign hostname case changes, fragments, and added query text also produced large shifts. Keep the existing inference cutoff pending an operating objective and a more representative benchmark.

## Dataset and overlap audit

The evaluation used `merged_features_final.csv` from Yadav et al., *Phishing and Legitimate Websites Dataset*, Zenodo record 23477065, published October 19, 2026 under CC BY 4.0. The authors identify PhishTank as the phishing source and Tranco as the legitimate source. The CSV contained exactly the published **31,641 phishing** and **28,359 legitimate** rows. Evaluation used the raw URL and published label columns. The positive evaluation label means **phishing**, which is saved model class **0**. [Zenodo dataset and attribution](https://doi.org/10.5281/zenodo.23477065)

The external release and the model's documented training source are separate publications with shared underlying feed provenance. I compared all evaluation URLs with all **498,255** rows in the public PhreshPhish train split at revision `eca603e0ecd4f698f8d4d226c088659e72681239`. The reference labels are `phish` and `benign`, and its dates span July 2024 to September 2025. The exact list of 78,873 training records for this artifact is unavailable. Residual overlap with its actual training examples or related campaigns remains possible. The Zenodo CSV lacks URL observation timestamps, so the release date cannot establish temporal independence. [Pinned PhreshPhish train reference](https://huggingface.co/datasets/phreshphish/phreshphish/tree/eca603e0ecd4f698f8d4d226c088659e72681239) · [V2.0 model card](../MODEL_CARD.md)

| Check | Result |
|---|---:|
| Blank URLs or exact duplicates in the benchmark | 0 |
| Rows rejected by URL validation | 28, all labeled phishing |
| Rows removed from canonical groups with conflicting labels | 4 in 2 groups |
| Extra same-label canonical duplicates removed | 69 |
| Exact matches with public training URLs before exclusions | 9,957 |
| Canonical matches with public training URLs before exclusions | 10,146 |
| Public reference matches excluded after deduplication | 10,124 |
| Eligible rows after all exclusions | 49,775, including 21,580 phishing |

The canonical audit key standardizes hostname case, IDNA spelling, default ports and the empty path, and ignores fragments. It retains the scheme, user information, path and query. These keys are used for auditing and splitting. The saved model scores the original URL strings. The public reference contained 4,190 rows with no canonical key; those still participated in exact matching. Domain overlap also remained after URL-level exclusions. On the held-out test, 12,295 URLs shared a domain group with the public reference and 18,638 did not. The input labels are publisher annotations, with content and current ownership left unverified. [Dataset audit](results/dataset_audit.json)

## Validation and held-out test

I used a deterministic registrable-domain group split with the bundled public suffix list, including private suffixes, and seed `20261227`. Validation contained **18,842** URLs (9,415 phishing and 9,427 legitimate). The held-out test contained **30,933** (12,165 phishing and 18,768 legitimate). The two sets share zero domain groups. The test threshold was recorded before scoring the test rows. Local split manifest (`results/split_manifest.csv`) · [Threshold selection](results/threshold_selection.json)

For each cutoff, the experimental rule is **phishing score ≥ cutoff**. The model bundle stores a value of `0.39` without sufficient evidence for its intended rule. The experimental `0.39` result below uses the same explicitly defined phishing-score rule as the other candidates. Selection maximized phishing F1 on validation, with lower FPR and then a higher cutoff as tie-breaks.

| Validation cutoff | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---:|---:|---:|---:|---:|---:|---:|
| 0.30 | 82.11% | 75.21% | 95.77% | 84.26% | 31.53% | 4.23% |
| 0.39 | 85.63% | 80.38% | 94.25% | 86.77% | 22.98% | 5.75% |
| 0.50 | 88.08% | 85.21% | 92.13% | 88.54% | 15.96% | 7.87% |
| 0.60 | 89.28% | 89.14% | 89.45% | 89.30% | 10.88% | 10.55% |
| **0.70** | **90.06%** | **92.81%** | **86.84%** | **89.73%** | **6.71%** | **13.16%** |

Validation ROC-AUC was **0.9565** and PR-AUC was **0.9662**. The selected `0.70` sits at the top of the five-value search grid. The held-out test was used to measure this choice and the prespecified `0.50` comparison. [Validation CSV](results/validation_thresholds.csv) · [Validation chart](results/validation_thresholds.png)

| Held-out test metric | Selected 0.70 | Baseline 0.50 |
|---|---:|---:|
| Accuracy | 87.00% | 83.92% |
| Phishing precision | 87.84% | 77.31% |
| Phishing recall | 77.69% | 83.68% |
| Phishing F1 | 82.46% | 80.37% |
| False positive rate | 6.97% | 15.92% |
| False negative rate | 22.31% | 16.32% |
| ROC-AUC | 0.9233 | 0.9233 |
| PR-AUC (trapezoidal) | 0.9133 | 0.9133 |
| Average precision | 0.9133 | 0.9133 |
| True negatives | 17,460 | 15,780 |
| False positives | 1,308 | 2,988 |
| False negatives | 2,714 | 1,985 |
| True positives | 9,451 | 10,180 |

The selected cutoff produced **1,680 fewer false positives and 729 more false negatives** than the baseline on these same rows. Ranking metrics use the continuous phishing score and are shared across thresholds. Phishing prevalence was 50.0% on validation and 39.3% on test. Precision and PR-AUC depend on prevalence and this dataset's composition. [Held-out metrics CSV](results/test_metrics.csv) · [Confusion matrix](results/test_confusion.png) · [ROC and precision–recall charts](results/test_curves.png)

## Robustness and error analysis

Paired probes ran on held-out source-labeled legitimate URLs at the locked `0.70` cutoff. For transformations with more than 500 eligible pairs, I chose 500 with the fixed seed. The query probes add inert padding and change both length and query structure. Their labels come from the original legitimate benchmark entries; the variants were never visited. Unicode/Punycode results include a small real cohort and three reservation-domain examples. [Robustness CSV](results/robustness.csv) · [Robustness chart](results/robustness.png)

| Probe | Pairs | Original → variant flagged as phishing | Decision flips | Mean absolute score change |
|---|---:|---:|---:|---:|
| Uppercase hostname | 500 | 35 → 498 | 465 | 0.7134 |
| Unicode/Punycode equivalent hostname | 22 | 10 → 16 | 8 | 0.2178 |
| Add a benign fragment | 500 | 35 → 500 | 465 | 0.7374 |
| Query padding of 128 characters | 500 | 35 → 500 | 465 | 0.7295 |
| Query padding of 512 characters | 500 | 35 → 500 | 465 | 0.7366 |
| Reserved-domain Unicode/Punycode examples | 3 | 0 → 0 | 0 | 0.2158 |

- **False positives.** All 18,768 held-out legitimate examples were at their host root, at most 49 characters long, and had no query or fragment. The 1,308 false positives had a median URL length of 18 and a median phishing score of 0.823. Of these, 328 scored at least 0.90. The FPR was **9.66%** on legitimate URLs with no domain in the public training reference and **1.49%** on legitimate URLs with a shared domain. The dataset's legitimate URL shape is a major limitation for extrapolating its FPR to normal browsing.
- **False negatives.** Of 2,714 misses, 1,870 had a non-root path and 173 scored below 0.10. At the selected cutoff, phishing URLs with a non-root path had a **27.94%** miss rate versus **15.42%** at the host root. The largest error group accounted for 245 misses. Related URLs can make errors cluster, and these counts describe rows rather than distinct campaigns.
- **Natural URL length.** The held-out miss rate was 23.60% for phishing URLs up to 50 characters, 19.44% at 51–100, 19.48% at 101–200, and 1.03% above 200. The longer bins contain only phishing rows, so their FPR is undefined. Length, path and query effects cannot be isolated from the original corpus alone.

The per-row CSVs use source record IDs and SHA-256 fingerprints. A record ID is the one-based data row number after the header in the source CSV. [Error summary CSV](results/test_error_summary.csv) · local error rows (`results/test_errors.csv`) · [Cohort metrics CSV](results/test_cohorts.csv) · local test predictions (`results/test_predictions.csv`)

## Decision and reproducibility

Keep V2.0 available for advisory comparison. Before another model is trained, assemble a time-stamped benchmark with ordinary legitimate deep links, query strings, fragments, and internationalized hostnames alongside newly collected verified phishing examples. Require a documented train manifest, domain- and time-based separation, and a clear acceptable false-positive rate. Then evaluate a preprocessing revision and retraining against the locked baseline. The `0.70` result is specific to the current F1 objective and benchmark composition.

From the project root in PowerShell, use the existing Python 3.13.18 verification environment or a compatible virtual environment. Package installation and data retrieval need network access. The evaluator blocks Python socket operations and reads the downloaded archives locally.

```powershell
.\.venv\Scripts\python.exe -m pip install -r evaluation/requirements.txt
.\.venv\Scripts\python.exe -B evaluation/fetch_data.py all
.\.venv\Scripts\python.exe -B -m evaluation.evaluate
```

Skip the retrieval command to reuse the two files in `evaluation/data`. The fetcher reads the CSV member from the Zenodo ZIP and projects only URL, label and date columns from the pinned train Parquet files. The audit records the CSV content hashes and model hash. The original model checksum is verified before load. The scripts fetch archive data from Zenodo and Hugging Face, and no dataset URL destinations are visited. [Data acquisition script](fetch_data.py) · [Evaluation script](evaluate.py) · [Dataset and model checksums](results/dataset_audit.json)
