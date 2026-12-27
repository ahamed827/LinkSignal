# V3.0 comparison report

**Recommendation — keep V2.0 and V3.0 as research baselines and continue model development before promotion.** The chosen V3.0 hybrid was markedly more stable under the tested benign rewrites and improved held-out ROC-AUC from 0.8480 to 0.8609. At its locked cutoff it still flagged 40.85% of legitimate external rows and missed 11.24% of phishing rows. It met the tested robustness goal and missed all four numerical performance targets.

## Why V2.0 was unstable

V2.0's character vectorizer supplies the project's own normalizer. That custom preprocessor preserves hostname capitalization, so the vectorizer's `lowercase=True` setting never transforms the hostname. A controlled case-only change moved the Phishing score from **0.0742 to 0.7367**. Decomposing the fitted logistic regression decision showed a **+3.5534** phishing-logit change from the character branch and **0.0000** from the numerical branch.

The OpenStreetMap fragment probe moved the Phishing score from **0.0237 to 0.9998**. The numerical branch contributed **+12.3970** phishing logits, while the character branch contributed **−0.0283**. Appending a benign long query in another probe added **+7.2037** numerical logits and **+0.8606** character logits. The Unicode/Punycode pair changed both branches. These are direct measurements from the fitted V2.0 model. [Branch diagnostics](results/v2_branch_diagnostics.csv)

The Phase 3 benchmark also contained no legitimate deep paths, queries or fragments in its held-out legitimate rows. Its 1,308 false positives and 2,714 false negatives therefore describe a structurally narrow corpus. Its count of 1,870 phishing misses with non-root paths makes path coverage a priority, and the public V2.0 card cannot establish the cause of each missed campaign. [Phase 3 error analysis](../evaluation/REPORT.md#robustness-and-error-analysis)

## Data and design

V3.0 used phishing and legitimate URLs from the pinned PhreshPhish public train release and the separate Zenodo PhishTank/Tranco release. An additional train-only supplement came from actual same-host links published on known documentation and government sites. The acquisition script fetched the trusted source pages and collected link strings without following them. The original local snapshot is fixed by SHA-256. [PhreshPhish release](https://huggingface.co/datasets/phreshphish/phreshphish/tree/eca603e0ecd4f698f8d4d226c088659e72681239) · [Zenodo dataset](https://doi.org/10.5281/zenodo.23477065) · [Publisher references acquisition](fetch_references.py)

The external test dataset was Hannousse and Yahiouche's *Web page phishing detection*, version 3, collected in May 2020. The downloaded CSV matched a second pinned mirror byte-for-byte. It is fresh to this evaluation and represents historical phishing patterns. After excluding malformed rows, 46 matching URLs and 14 canonical duplicate rows, the test retained **11,345** URLs. Its 5,679 source-labeled legitimate entries include **3,491 deep links, 191 queries, and 24 fragments**. [Publisher dataset](https://doi.org/10.17632/c2gw7fy2j4.3) · [Pinned data mirror](https://github.com/mnnsolanki/webpage-phishing-detection/blob/733fdee3acb2062f50b6703a2e9da5ea1912d535/dataset_B_05_2020.csv)

| Split | URLs | Phishing | Legitimate | Domain groups | Legitimate deep links | Legitimate queries | Legitimate fragments |
|---|---:|---:|---:|---:|---:|---:|---:|
| Train | 150,000 | 71,339 | 78,661 | 83,297 | 63,685 | 37 | 52 |
| Validation | 45,000 | 19,038 | 25,962 | 24,736 | 21,255 | 2 | 0 |
| Fresh external test | 11,345 | 5,666 | 5,679 | 7,224 | 3,491 | 191 | 24 |

All three splits are disjoint by canonical URL and registrable domain, using private suffixes as part of the domain grouping. The pipeline held retained test domain groups out of development, removed both labels in conflicting canonical groups, and used one representative per same-label duplicate group. The canonical audit key ignores fragments conservatively to keep related URLs together. Train and validation used fixed-seed uniform caps for computation. All 85 eligible deduplicated publisher references were included in training only, with their four domain groups excluded from validation. The audit removed 8 conflicting development rows and 7,321 same-label duplicates after the external-domain exclusion. [Data audit](data/prepared/data_audit.json) · Local split manifest (`data/prepared/split_manifest.csv`)

The URL normalizer lowercases and IDNA-standardizes the hostname, folds default ports and empty root paths, and uppercases percent-escape hex digits. It retains user information, non-default ports, IP literals, case-sensitive paths, escaped delimiters, query order and case, and fragments. Features focus on the host and path. Queries contribute bounded structural signals such as encoded delimiters, nested URLs and separator counts. Ordinary document anchors are ignored by the model, while fragment routes can contribute routing signals. The hybrid adds case-sensitive character n-grams over the canonical hostname and path. [Normalization and features](features.py)

The development sources share some provenance with V2.0's training source. The exact V2.0 training manifest is unavailable. V2.0's matched-policy cutoff uses the same validation data as V3.0, while its original `0.50` rule is shown separately. The shared external test rows and scores are the primary comparison. Thin validation coverage of legitimate queries and fragments, sampled publisher domains, the external benchmark's age, and unknown campaign overlap limit deployment conclusions.

## Validation and model selection

Every candidate used the same 150,000 training and 45,000 validation rows. The cutoff search considered the validation score breakpoints. It maximized phishing recall with FPR strictly below 5%, breaking threshold ties by lower FPR then higher cutoff. Candidate ties used precision, lower FPR, and PR-AUC. The hybrid combined standardized lexical features with up to 60,000 TF-IDF character 3–5-grams in a logistic regression. The tree candidates used the same lexical feature set as the lexical logistic regression.

| Candidate | Cutoff | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|
| Lexical logistic regression | 0.66357 | 89.88% | 60.55% | 72.36% | 4.9996% | 0.8803 | 0.8691 |
| Lexical random forest | 0.48328 | 92.69% | 86.42% | 89.44% | 4.9958% | 0.9538 | 0.9524 |
| Lexical LightGBM | 0.55400 | 92.66% | 86.06% | 89.24% | 4.9996% | 0.9558 | 0.9557 |
| **Hybrid character + lexical** | **0.34950** | **92.77%** | **87.37%** | **89.99%** | **4.9958%** | **0.9795** | **0.9744** |
| V2.0 default | 0.50000 | 95.28% | 90.88% | 93.03% | 3.3010% | 0.9838 | 0.9813 |
| V2.0 same cutoff-selection policy | 0.39873 | 93.18% | 93.09% | 93.14% | 4.9958% | 0.9838 | 0.9813 |

The hybrid had the highest recall among the four V3.0 candidates. It was saved before external scoring at a full-precision cutoff of **0.349501712995274**. V2.0's matched-policy cutoff is a fresh validation result that treats its class `0` score as the phishing score. The bundle's stored `0.39` still has unverified semantics. [Validation metrics and latency CSV](results/validation_models.csv) · [Candidate chart](results/validation_candidates.png) · [Selection lock](results/selection.json)

## Fresh external comparison

Phishing is the positive class throughout. These are the three locked operating points evaluated on the same 11,345 original input strings after a shared syntax and overlap audit. PR-AUC is the trapezoidal area under the precision–recall curve. The CSV also records average precision.

| Metric | V2.0 default | V2.0 matched policy | V3.0 selected |
|---|---:|---:|---:|
| Phishing-score cutoff | 0.50000 | 0.39873 | 0.34950 |
| Accuracy | 73.77% | 71.77% | **73.94%** |
| Phishing precision | 68.05% | 65.47% | **68.43%** |
| Phishing recall | 89.50% | **91.99%** | 88.76% |
| Phishing F1 | **77.31%** | 76.50% | 77.28% |
| False positive rate | 41.93% | 48.41% | **40.85%** |
| False negative rate | 10.50% | **8.01%** | 11.24% |
| ROC-AUC | 0.8480 | 0.8480 | **0.8609** |
| PR-AUC | 0.8412 | 0.8412 | **0.8591** |
| True negatives | 3,298 | 2,930 | 3,359 |
| False positives | 2,381 | 2,749 | 2,320 |
| False negatives | 595 | 454 | 637 |
| True positives | 5,071 | 5,212 | 5,029 |

V3.0 produced **61 fewer false positives and 42 more false negatives** than the V2.0 default operating point. Its validation FPR of **4.9958%** rose to **40.85%** on the external benchmark. The validation constraint is therefore an in-sample operating-point constraint, with a large observed change on this domain-disjoint historical source. I kept the cutoff fixed. [External metrics](results/external_comparison.csv) · Local hashed predictions (`results/external_predictions.csv`) · [ROC and PR curves](results/external_curves.png) · [Locked operating points](results/external_operating_points.png)

| V3.0 target | Observed on fresh test | Result |
|---|---:|---|
| Phishing recall ≥ 95% | 88.76% | Missed |
| Phishing precision ≥ 95% | 68.43% | Missed |
| False positive rate < 5% | 40.85% | Missed |
| ROC-AUC ≥ 0.95 | 0.8609 | Missed |
| Improved stability under equivalent URL variations | Zero score shifts in measured V3.0 pairs | Achieved on these probes |

### Latency

Latency includes fitted preprocessing and probability scoring for already-valid URLs on the same warmed inputs. It excludes model loading, syntax validation and other application overhead. The comparison used seven 256-URL batch runs and 50 single-URL runs, with a four-thread numerical limit on a 12-logical-processor Windows host. The two V2.0 cutoffs share the same inference work.

| Model | Batch p50 per URL | Batch p95 per URL | Single p50 | Single p95 |
|---|---:|---:|---:|---:|
| V2.0 | 0.342 ms | 0.391 ms | 7.136 ms | 8.398 ms |
| V3.0 | 0.450 ms | 0.476 ms | 5.280 ms | 12.421 ms |

These timings characterize this run and hardware. Candidate-specific validation timings and package versions are available in the supporting files. [Candidate timings](results/validation_models.csv) · [Runtime versions](results/runtime.json)

### Robustness and errors

Each probe used the same paired external legitimate inputs for both models at their locked cutoffs. ASCII hostname capitalization and the IDNA pair test equivalent spellings. Ordinary fragments are local anchors. Query probes add one inert key with a fixed value of the indicated length and measure sensitivity to simple length and query changes together.

| Paired probe | Pairs | V2.0 default flips | V2.0 matched-policy flips | V3.0 flips |
|---|---:|---:|---:|---:|
| Hostname capitalization | 500 | 176 | 158 | **0** |
| Ordinary fragment | 500 | 285 | 253 | **0** |
| Query padding, 128 characters | 500 | 307 | 274 | **0** |
| Query padding, 512 characters | 500 | 307 | 274 | **0** |
| Real Unicode/Punycode hostname | 1 | 0 | 1 | **0** |
| Reserved Unicode/Punycode examples | 3 | 0 | 0 | **0** |

V3.0 produced identical scores within every measured pair. All three reserved IDNA examples were consistently flagged as phishing by V3.0, so invariance does not establish correctness. The real IDNA cohort has one pair and supports an engineering check rather than a population estimate. [Paired robustness CSV](results/external_robustness.csv) · [Robustness chart](results/external_robustness.png)

- For the **191 legitimate URLs with queries**, false positives dropped from 188 under the V2.0 default to 106 under V3.0. In the same query-present cohort, phishing misses rose from 8 to 182 of 1,335. Reducing dependence on query shape improved legitimate acceptance but traded away phishing recall in this cohort.
- Among **24 legitimate URLs with fragments**, V3.0 flagged 19 and the V2.0 default flagged all 24. For the **3,491 legitimate deep links**, false positives stayed high across all operating points. V3.0 flagged 1,252 compared with 1,234 at the V2.0 default.
- For URLs longer than 100 characters, V3.0 flagged 30 of 196 legitimate rows and missed 136 of 1,173 phishing rows. The V2.0 default flagged 36 legitimate rows and missed 46 phishing rows. These length cohorts also differ in path and query composition. [External cohort errors](results/external_cohorts.csv)

Keep the V3.0 normalization and robustness tests for the next iteration. Improve source diversity and obtain recent, independently labeled legitimate navigations and phishing URLs across comparable domains, paths and queries. Use a representative validation set to choose an operational cutoff against the acceptable false-positive rate, and reserve a new campaign- and time-disjoint test. The current external results support advisory research use only.

## Reproduction

Use the existing Python 3.13.18 verification environment and the pinned V3 requirements. The training stage reads only train and validation files. The comparison verifies both model digests and loads the recorded cutoff before scoring the test rows. Both stages run with Python socket operations blocked. [Training and evaluation commands](README.md) · [Pinned dependencies](requirements.txt)

The V2.0 artifact matched its original SHA-256. The V3.0 artifact was saved separately, and all 24 V2.0 and V3.0 tests passed, including the saved-model load, equivalence, leakage, and cutoff checks. [Local artifact setup](../README.md#run-locally) · [V3.0 model card](MODEL_CARD.md)
