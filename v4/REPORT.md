# V4.0 offline phishing URL evaluation

## Phase 6 completion

The interrupted implementation already contained acquisition, dataset preparation, features, three candidate models, comparison, inference, and regression tests. It also left two complete dated publisher snapshots and the prior-period development pool. Completion reused those inputs and the existing code, finalized the splits, fit the candidates, locked the selected cutoff, evaluated the frozen models, and exercised the saved artifact. This workspace has no Git metadata, so the review used the working files, recorded run outputs, and baseline hashes.

## Design and data

Phase 5 found that V3.0 flagged 66.34% of legitimate HTTP URLs in the historical external benchmark, compared with 8.72% for its HTTPS rows. Neutralizing HTTPS helped that source but hurt recall and worsened transfer on newer URLs. V4.0 tests genuine protocol diversity and a weaker scheme coefficient while retaining the signal. It adds explicit hostname and tenant structure, case-sensitive path head and tail, bounded query-key and value-shape signals, and a distinct client-side route view. Raw query values and routed-fragment segment strings are excluded from the token representation. Ordinary anchors produce the same features as a URL with no anchor. [Phase 5 root-cause report](../phase5/REPORT.md) · [V4 feature implementation](features.py)

| Frozen split | Rows | Legitimate | Phishing | Domain groups | Observation window or documented bounds |
|---|---:|---:|---:|---:|---|
| Training | 93,135 | 51,380 | 41,755 | 66,442 | May 2020 through November 11, 2026 |
| November validation | 1,499 | 301 | 1,198 | 1,328 | November 12–19, 2026 |
| December external test | 1,352 | 265 | 1,087 | 1,241 | December 1–14, 2026 |
| Historical stress | 2,150 | 1,133 | 1,017 | 1,415 | May 2020 Hannousse domain holdout |

Training reused PhreshPhish, the published Zenodo corpus, the historical Hannousse corpus, and both Phase 5 sources. It capped each registrable domain at 35 retained rows per class and sampled within fixed source caps before scoring. The publisher-reference links acquired after the holdout period were excluded. Training retained 38,149 legitimate deep links, 972 legitimate URLs with a query, and four legitimate URLs with a fragment. December had 228 legitimate deep links, 42 legitimate URLs with a query, 27 legitimate HTTP URLs, and no legitimate fragments. These small slices limit what can be concluded about routing and protocol behavior on real December traffic. [Split audit](prepared/split_lock.json) · Local hashed split manifest (`prepared/split_manifest.csv`) · [Development source audit](prepared/development_sources.json)

Legitimate HTTP rows make up **5.29%** of V4.0 training negatives versus about **0.68%** in V3.0. Phishing HTTP prevalence also rose with the new sources, so the raw class-conditioned HTTPS gap widened. The two weighted candidates preserve each class's total weight while bringing the effective HTTPS share to **83.26% in each class**. The regularized hybrid additionally scales the standardized protocol coordinate by `0.22` during fitting and inference, increasing its effective L2 penalty. Whole-split evaluation preserves the observed source mix. [Training weights CSV](results/training_scheme_weights.csv)

### External provenance and leakage controls

Legitimate proxies are successful archived HTML captures on a fixed Tranco ranked-domain sample. The scripts select captures from Common Crawl index metadata without opening the original URLs. OpenPhish supplied four archived snapshots in each window. The commit timestamp is the time the feed snapshot was observed and does not establish when a URL first appeared. OpenPhish also contributed to some older development sources, so the December split is independent by row, domain and observation window, with shared upstream labeling provenance. Tranco rank and an HTML capture do not independently verify legitimacy. [December Common Crawl release](https://commoncrawl.org/blog/december-2026-crawl-archive-now-available) · [Tranco list 8P8NV](https://tranco-list.eu/list/8P8NV) · [OpenPhish publisher archive](https://github.com/openphish/public_feed) · [November provenance](data/validation_provenance.json) · [December provenance](data/test_provenance.json)

Some archive requests failed. The November acquisition recovered 302 benign captures from 720 seeds, with 132 unavailable index blocks. December recovered 267 from 720 seeds, with 190 unavailable blocks. The split audit excluded three prior canonical matches from November, one duplicate from December, 15 prior canonical matches from December, and 99 additional December positives on domains observed in the November snapshot. The final evaluation uses all remaining eligible rows. Training removed all domains present in either final holdout. Canonical URL keys and registrable domains are disjoint across all four frozen splits. Development ended by November 11, validation ended on November 19, and December starts on December 1. The historical stress subset is domain-disjoint from V4 fitting but comes from a known older corpus. It is reported separately as a retrospective diagnostic.

## Selection and comparison protocol

Three offline candidates use the same frozen development rows:

- Weighted lexical LightGBM.
- Unweighted rich hybrid logistic regression over lexical features, character TF-IDF, and bounded hashed query and route tokens.
- Rich hybrid logistic regression with the same representation, scheme weights, and stronger protocol regularization.

Each candidate's threshold maximizes phishing recall with FPR strictly below 5% on November validation. Among feasible candidates within two percentage points of the best validation recall, the selector prefers lower mean absolute score movement after a protocol-only rewrite of a valid benign URL. That paired rewrite measures reliance on the scheme. It does not claim HTTP and HTTPS access the same resource. V2.0 and V3.0 are compared at their frozen cutoffs and at separate November-matched cutoffs, which are also locked before December scoring. Phishing is positive for every row, with class `0` used for V2.0 and class `1` for V3.0 and V4.0. [Training implementation](train.py) · [Comparison implementation](compare.py)

| November candidate | Cutoff | Precision | Recall | FPR | ROC-AUC | Mean absolute protocol score change |
|---|---:|---:|---:|---:|---:|---:|
| **Weighted lexical LightGBM** | **0.85109** | **98.54%** | **78.96%** | **4.65%** | **0.9579** | **0.0635** |
| Unweighted rich hybrid | 0.87959 | 98.45% | 79.80% | 4.98% | 0.9616 | 0.2816 |
| Protocol-regularized rich hybrid | 0.84078 | 98.37% | 75.54% | 4.98% | 0.9547 | 0.0230 |

LightGBM was within **0.84 recall points** of the highest-recall candidate and was more stable under the protocol probe. The regularized hybrid was more stable still, but sat outside the two-point recall window. Both Liblinear fits reached their configured iteration limit and emitted a convergence warning. Their rows describe the returned fits. The selected LightGBM fit completed without a convergence warning. The December test was subsequently opened for the locked selection, with no refit or retuning. The delivered model uses the 50 lexical features, including the added hostname, path, query and route summaries. The character TF-IDF and hashed-token features were evaluated in the hybrid alternatives. [Validation candidates and timings](results/validation_candidates.csv) · [Selection lock](results/selection.json)

## December external results

| Metric | V2.0 default | V3.0 locked | **V4.0 selected** |
|---|---:|---:|---:|
| Phishing score cutoff | 0.50000 | 0.34950 | **0.85109** |
| Accuracy | 90.16% | 93.64% | 81.80% |
| Phishing precision | 93.68% | 95.46% | **97.41%** |
| Phishing recall | 94.11% | **96.69%** | 79.48% |
| Phishing F1 | 93.90% | **96.07%** | 87.54% |
| False-positive rate | 26.04% | 18.87% | **8.68%** |
| False-negative rate | 5.89% | **3.31%** | 20.52% |
| ROC-AUC | 0.9022 | 0.9455 | **0.9478** |
| PR-AUC | 0.9602 | 0.9651 | **0.9853** |
| True negatives | 196 | 215 | **242** |
| False positives | 69 | 50 | **23** |
| False negatives | 64 | **36** | 223 |
| True positives | 1,023 | **1,051** | 864 |

Against V3.0 at its frozen cutoff, V4.0 had **27 fewer false positives and 187 more missed phishing URLs**. Against the baselines adjusted by the same November cutoff policy, the comparison exposes a different tradeoff. V3.0's matched cutoff of `0.98829` gave **4.53% FPR and 70.01% recall**. V4.0 recovered **103 more phishing URLs** at the cost of **11 additional false positives**. V2.0's matched cutoff of `0.99641` gave **5.28% FPR and 46.83% recall**. These cutoffs serve the comparison and leave the stored baseline behaviors intact. [All test and baseline metrics](results/comparison.csv) · [ROC and precision–recall charts](results/external_curves.png) · Local hashed test decisions (`results/test_predictions.csv`)

V4.0 met the **95% precision** target on this sample and missed the **95% recall**, **below 5% FPR**, and **0.95 ROC-AUC** targets. December is **80.40% phishing** by construction, so precision and PR-AUC cannot be taken as expected values for a general browsing population. Its legitimate URLs are archive-based proxies and the raw HTTP negative slice is small. V4.0 flagged 7 of 27 legitimate HTTP examples and 16 of 238 HTTPS examples. The corresponding V3.0 counts were 25 and 25. [Scheme-specific errors](results/scheme_errors.csv)

### Latency

Timing used the same warmed valid URLs on the local CPU, a four-thread numerical limit, seven 256-URL batch runs, and 50 single-URL runs. It includes feature extraction and scoring, excluding syntax validation and disk loading.

| Model | Batch p50 per URL | Batch p95 per URL | Single p50 | Single p95 |
|---|---:|---:|---:|---:|
| V2.0 | 0.099 ms | 0.104 ms | 1.791 ms | 2.681 ms |
| V3.0 | 0.115 ms | 0.129 ms | 1.287 ms | 1.959 ms |
| V4.0 | 0.111 ms | 0.163 ms | 1.131 ms | 1.559 ms |

### Historical stress

On the separately reserved May 2020 cohort, V4.0's FPR was **1.41%** and recall **46.41%**, versus **39.63%** and **92.04%** for V3.0's frozen cutoff. V4.0 had **7 false positives among 650 legitimate HTTP URLs**, compared with **391** under V3.0. It also missed **428 of 759 HTTP phishing URLs**, compared with **8** under V3.0. The held-out domains were excluded from V4 fitting, but other domains from the same historical corpus informed training. Local historical cohort predictions (`results/historical_stress_predictions.csv`) · [Historical scheme errors](results/scheme_errors.csv)

## Robustness and frozen ablations

The paired perturbation probes used source-labeled legitimate inputs. Scoring the original test rows provided the primary benchmark. The feature ablations replace the identified lexical coordinates with their medians from a fixed training sample and rescore at the same locked cutoff. These diagnostic scores do not change the released artifact.

| Probe | Pairs | V2.0 label flips | V3.0 label flips | V4.0 label flips |
|---|---:|---:|---:|---:|
| Host capitalization | 265 | 38 | 0 | **0** |
| Ordinary fragment | 265 | 196 | 0 | **0** |
| Unicode/Punycode, reserved examples | 3 | 0 | 0 | **0** |
| Inert query padding, 128 characters | 223 | 196 | 0 | 61 |
| Inert query padding, 512 characters | 223 | 196 | 0 | 69 |
| HTTP/HTTPS counterfactual | 264 | 147 | 155 | **9** |

Mean absolute score movement on the protocol probe fell from **0.4178 for V3.0 to 0.0705 for V4.0**. Canonical hostname case and ordinary-anchor stability carried over. The richer query representation introduced sensitivity to changing ordinary query text. The IDNA result comes from three reserved-domain pairs since the December cohort offered no real pair. [Robustness results](results/robustness.csv) · [Robustness chart](results/robustness.png)

| V4.0 group set to its training median | December FPR / recall | Historical FPR / recall |
|---|---:|---:|
| None, saved model | 8.68% / 79.48% | 1.41% / 46.41% |
| Protocol indicator | 8.68% / 82.70% | 3.53% / 42.97% |
| Hostname lexical | 4.15% / 1.47% | 0.18% / 14.06% |
| Path lexical | 2.64% / 77.92% | 1.94% / 23.50% |
| Query and fragment | 5.66% / 78.93% | 1.41% / 40.02% |

The protocol ablation leaves December FPR unchanged and harms both historical rates. Together with the paired probe, this supports reduced protocol dependence while retaining useful signal. Hostname and path evidence still matter in transfer. Query and fragment evidence increased false positives on December, while removing it costs more recall in the historical cohort. These findings apply to the frozen artifact at its existing cutoff. [Ablation results](results/frozen_v4_ablations.csv)

## Recommendation and verification

Use **V4.0 at its locked cutoff for advisory triage with analyst review**, with the understanding that it missed about one in five December phishing URLs and more than half on historical stress. V3.0's frozen configuration remains the higher-recall benchmark. The November-matched V3.0 operating point returned the lowest December FPR among the reported settings and also missed 30.0% of December phishing. None of these configurations supports automatic blocking under the stated targets.

All **37 regression tests passed**, including dated domain separation, saved V4.0 loading, input rejection, and normalization equivalence. Dependency checking passed. V2.0 and V3.0 artifacts matched their pre-phase hashes. All model training and scoring ran offline, and no URL destination from the datasets was visited. [Local artifact setup](../README.md#run-locally) · [Model card](MODEL_CARD.md) · [Reproduction and local inference](README.md)
