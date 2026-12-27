# Phase 5 dataset quality and generalization audit

## Decision

**V3.0 shows a strong protocol shortcut. Keep the frozen models in advisory use and require a more representative evaluation before approving V4.0.** At the locked cutoff, 2,101 of the 2,320 false positives on the historical external set were legitimate HTTP URLs. The two newer, domain-disjoint benchmarks put V3.0's false positive rate at **23.73%** and **12.38%**. The historical **40.85%** rate is strongly affected by source and period, and the lower contemporary rates still miss the **below 5%** target.

V2.0 and V3.0 were scored at their existing cutoffs. All new scores were computed offline. The model files, inference code, and previous evaluation artifacts remain intact. Feature experiments removed contributions in memory for diagnostic purposes. The audit fitted no models and selected no test-set cutoff.

## Dataset quality and coverage

The table reports syntax-valid rows for raw sources, frozen rows for prepared sets, and the deduplicated scoreable population for the two recent external sources. Phishing is the positive class everywhere.

| Dataset or split | Rows | Phishing | Domains | Age, labels, coverage |
|---|---:|---:|---:|---|
| Public PhreshPhish training reference | 493,967 | 221,445 | 192,141 | Public train CSV had 498,255 rows. Valid observations span July 2024 to September 2025. Publisher labels are `phish` and `benign`. This is a reference for V2.0, whose exact 78,873 training records remain unavailable. |
| Zenodo PhishTank/Tranco | 59,972 | 31,613 | 36,393 | 60,000-row October 2026 publication. Its evaluated CSV lacks row-level capture dates. Legitimate entries are Tranco host roots, so rank and URL shape can act as label shortcuts. |
| Publisher references | 1,318 | 0 | 7 | Legitimate, same-host links collected from selected publisher documentation. Useful for queries and anchors, with only 85 retained in V3.0 training. Publisher provenance supports the label but does not adjudicate every page. |
| V3.0 train | 150,000 | 71,339 | 83,297 | 47.56% phishing. The largest domain accounts for 11.37% of training phishing rows. Only 37 legitimate URLs have a query and 52 have a fragment. |
| V3.0 validation | 45,000 | 19,038 | 24,736 | 42.31% phishing. Of 25,962 legitimate rows, two have a query and zero have a fragment. This offers very little evidence for bounding false positives on those URL types. |
| Hannousse–Yahiouche external | 11,345 | 5,666 | 7,224 | Collected May 2020, published 2021. The original 11,430 rows were balanced and the input CSV includes raw URLs and publisher labels. No row-level observation dates are present. |
| Ramadhan–Adijono recent external | 29,142 | 14,564 | 16,429 | OpenPhish first-seen dates span October 2024 through November 2026. Legitimate Tranco and Indonesian-site crawl is dated November 9, 2026. The recorded crawl category is internal link or homepage. |
| MELEF recent external | 900 | 300 | 840 | 600 Tranco-selected Common Crawl deep links with October 5–18, 2026 HTML capture timestamps, and 300 URLs from a November 11, 2026 OpenPhish snapshot. The snapshot date records collection, not first sighting. |

V3.0's train, validation, and original test have zero cross-split shared domain groups. Phase 3's Zenodo validation and test have 18,842 and 30,933 rows, respectively, with no queries, fragments, or non-root paths among their labeled legitimate rows. They characterize a different class of benign traffic from the recent crawled benchmarks. The original V2.0 model card documents sample counts and its source, but the exact examples, split manifest, and sample-weighting export are unavailable. [Class profiles](results/class_profiles.csv) · [Quality audit](results/data_quality.json) · [V2.0 model card](../MODEL_CARD.md) · [V3.0 source and split audit](../v3/data/prepared/data_audit.json)

### Label confidence and overlap

- **PhreshPhish and Zenodo share 10,124 canonical URLs and 11,974 registrable-domain groups** after syntax checks. Two shared canonical URLs have conflicting labels. PhreshPhish and Ramadhan–Adijono share 401 canonical URLs, also with two conflicting labels. They can reflect changed content, different timing, or differences in annotation. The locations are counted without exposing URL destinations. [Cross-source overlap](results/cross_source_overlap.csv) · [Pinned PhreshPhish dataset](https://huggingface.co/datasets/phreshphish/phreshphish/tree/eca603e0ecd4f698f8d4d226c088659e72681239) · [Zenodo benchmark](https://doi.org/10.5281/zenodo.23477065)
- **Ramadhan–Adijono** provides first-seen dates and source-agreement flags. Of 14,564 usable publisher-labeled phishing URLs, 7,149 are marked as corroborated by two sources and 191 carry the PhishTank flag. These flags are publisher metadata. The legitimate class comes from a controlled crawl, so label origin, date, and class are entangled. For example, all legitimate observations occurred on the same day. Twenty-six of the published 29,168 rows failed the common syntax check. [Dataset publication](https://doi.org/10.5281/zenodo.24246699)
- **MELEF** has more realistic deep links than a popularity list alone. Each negative is a Common Crawl HTTP 200 HTML capture on a Tranco-selected domain, with a non-root path. This supports a substantially better benign benchmark than bare domains, while availability-based replacement and the required deep path introduce selection effects. OpenPhish and the publishers provide the positive annotations. Neither corpus is evidence of a page's current state or an independent human adjudication of every row. [Peer-reviewed dataset methods and limitations](https://www.mdpi.com/2079-9292/15/23/5453) · [Pinned MELEF archive](https://github.com/PromptForge/melef-paper-Open-Datasets-Cybersecurity/tree/453755866c4777f6b13623a54fc1eb2cc6dce579)

## Root cause of the historical false positives

**The dominant measured shift is the mix of HTTP and HTTPS URLs.** Legitimate validation traffic was 99.39% HTTPS. The historical test was 44.23% HTTPS, leaving 3,167 legitimate HTTP URLs. The model flagged **2,101 of those 3,167 (66.34%)**, compared with **219 of 2,512 HTTPS URLs (8.72%)**. Those HTTP rows account for **90.56% of all 2,320 false positives**. The inverse error shows up on the phishing side. The model missed 588 of 1,889 HTTPS phishing URLs (31.13%) and 49 of 3,777 HTTP phishing URLs (1.30%).

A descriptive decomposition accounts for **31.78 percentage points** of the **35.86-point** validation-to-external FPR gap by shifting the *scheme mix* while holding the observed external scheme-specific rates fixed. The remaining **4.07 points** are within-scheme rate differences evaluated at the validation mix. This accounting depends on the reference rates and does not prove causation. Validation only had 158 legitimate HTTP URLs, 112 of which were already flagged. [Scheme strata](results/scheme_strata.csv) · [Gap decomposition](results/scheme_gap_decomposition.csv) · [Scheme comparison chart](results/scheme_shift.png)

The strongest controlled support is the score-only HTTPS ablation. Holding the model, source rows, and cutoff fixed, neutralizing the centered HTTPS contribution reduced historical FPR from **40.85% to 11.38%** and recall from **88.76% to 70.58%**. On the domain-and-URL-disjoint Ramadhan–Adijono cohort, FPR instead rose from **23.73% to 27.18%** and recall fell from **89.91% to 85.48%**. The MELEF rates changed from **12.38% FPR / 91.49% recall** to **12.57% / 90.43%**. Removing this feature is therefore an explanation of the historical failure, not a safe universal repair.

### Recurring errors and source shortcuts

| Cohort and error | Rows | Median URL length | Median phishing score | Observed pattern |
|---|---:|---:|---:|---|
| Hannousse false positive | 2,320 | 37 | 0.689 | 2,101 HTTP, 1,252 deep paths, and 487 scored at least 0.90. |
| Hannousse false negative | 637 | 57 | 0.127 | 588 HTTPS, 579 deep paths, 182 queries, and 258 scored below 0.10. |
| Ramadhan disjoint false positive | 2,285 | 31 | 0.544 | 1,478 deep paths and 203 queries. These errors span 1,096 domains. |
| MELEF disjoint false positive | 66 | 53 | 0.811 | All have deep paths by construction. Half have queries, versus 47 of 467 true negatives. |

URL length's univariate phishing ROC-AUC reverses from **0.374** in V3.0 training to **0.663** on Hannousse. Non-root paths reverse from **0.355** to **0.595**. Query presence is near neutral in Ramadhan (**0.502**), reverses slightly on MELEF (**0.473**), and looks predictive on Hannousse (**0.601**). These are source-dependent associations rather than transferable risk rules. Scheme, URL shape, feed, collection period, and sampling frame should become explicit audit strata during data selection. [Univariate shortcut associations](results/shortcut_associations.csv) · [Error patterns](results/v3_error_patterns.csv) · [Error slices](results/v3_error_slices.csv)

## What happens to queries and fragments

V3.0's canonical form **retains the query, fragment, parameter order, and case-sensitive path**. Information is lost later in the **feature view**. Character TF-IDF sees only the hostname and the first 512 path characters. Query features retain bounded separator counts, encoded delimiter counts, and a nested-URL indicator. Individual parameter names and most values are absent. Ordinary anchors contribute no features, while routed fragments contribute a small set of structural cues.

I found **113** Hannousse groups and **98** Ramadhan groups where URLs with different query text have the same authority, path, and V3.0 feature inputs. One Hannousse group contains both publisher labels. That proves a representational collision under the annotations, while leaving open whether the labels reflect a genuine content difference or a labeling problem. No different-fragment groups were observed under this exact test; the recent sources have effectively no fragment data for legitimate pages. The audit therefore establishes limited fragment evidence, not a reason to drop or prioritize all fragment signals. [Collision counts](results/query_fragment_collisions.csv)

### Frozen-model importance and ablation

The fitted linear classifier is additive in its scaled lexical and TF-IDF inputs. I reconstructed each original probability from its intercept and per-group contributions. Then I set one contribution group to zero, or permuted that block across the same rows, preserving labels and the locked cutoff. Zeroing a centered contribution is an off-model diagnostic. These experiments do not estimate a retrained architecture or select a production change.

| Neutralized V3.0 group | Hannousse FPR / recall | Ramadhan disjoint FPR / recall | MELEF disjoint FPR / recall |
|---|---:|---:|---:|
| None, original model | 40.85% / 88.76% | 23.73% / 89.91% | 12.38% / 91.49% |
| HTTPS indicator | 11.38% / 70.58% | 27.18% / 85.48% | 12.57% / 90.43% |
| Hostname lexical | 51.17% / 90.13% | 42.63% / 91.06% | 18.57% / 90.78% |
| Query structure | 41.19% / 87.40% | 23.62% / 89.98% | 9.57% / 90.07% |
| Fragment route | 40.87% / 88.83% | 23.82% / 89.94% | 12.38% / 91.13% |
| Host and path character features | 76.05% / 91.19% | 31.72% / 90.60% | 31.33% / 90.07% |

Character features were the strongest tested ranking block. Permuting their aggregate contribution lowered Hannousse ROC-AUC by **0.204**. Hostname lexical features also consistently reduced false positives at this cutoff. The query structure block helps on Hannousse and increases false positives on MELEF. A useful next experiment is a bounded, typed query representation evaluated on independently labeled query-bearing benign and phishing examples, with an ordinary-anchor branch distinguished from the client routing branch. [Ablations](results/frozen_v3_ablations.csv) · [Group importance](results/frozen_v3_group_importance.csv) · [Lexical contributions](results/frozen_v3_lexical_contributions.csv)

## Grouped, temporal, and cross-dataset results

I used five deterministic registrable-domain folds to describe variation in the frozen models. No fold was used to fit a model. V3.0 FPR ranged from **35.86–47.72%** on Hannousse, **22.53–25.70%** on disjoint Ramadhan, and **9.52–13.73%** on disjoint MELEF. These fold ranges describe heterogeneous domain composition; they are not confidence intervals. [Grouped fold CSV](results/domain_fold_metrics.csv)

For PhreshPhish I compared a January–April 2025 observation window with May–September 2025. I excluded actual V3.0 fit and validation domains and purged early-window domains from the late window. Each window was capped at a deterministic uniform sample of 12,000 rows for runtime. The eligible early sample contains **only phishing**. Its recall was **83.07%** and its FPR and ROC-AUC are undefined. The later sample had **91.06% recall, 3.18% FPR, and 0.9881 ROC-AUC**. This is a frozen, within-publisher date comparison. The models were fitted later and neither window is a prospective deployment test. [Temporal protocol and row counts](results/data_quality.json)

The recent external comparison reports both full syntax-valid cohorts and strict subsets. The main disjoint cohorts exclude V3.0 fit/validation domains and canonical URL matches to the public reference or previous datasets. A separate sensitivity column also excludes all known public-reference domains. No filtering used model outcomes. The exact V2.0 training manifest remains unknown.

| Disjoint cohort | Rows | V2 default FPR / recall | V3 locked FPR / recall | V3 precision | V3 ROC-AUC | V3 recall ceiling below 5% FPR |
|---|---:|---:|---:|---:|---:|---:|
| Hannousse, 2020 | 11,345 | 41.93% / 89.50% | 40.85% / 88.76% | 68.43% | 0.8609 | 49.03% |
| Ramadhan–Adijono, all dated records | 22,944 | 24.02% / 83.10% | 23.73% / 89.91% | 83.97% | 0.9309 | 76.43% |
| Ramadhan–Adijono, November 2026 only | 9,753 | 24.02% / 75.20% | 23.73% / 88.00% | 4.59% | 0.9205 | 69.60% |
| MELEF, October captures and November feed | 815 | 21.95% / 91.13% | 12.38% / 91.49% | 79.63% | 0.9530 | 75.53% |

The ceiling is the maximum recall along the existing score ordering with FPR below 5% on each cohort. It is a diagnostic upper bound for that score ordering and supplies no cutoff for use. The November-only Ramadhan subset contains 125 phishing and 9,628 legitimate rows. Its low precision illustrates sensitivity to base rate and source design, not a measured production phishing rate. With all known public-reference domains removed, V3.0 FPR rises to **29.73%** on Ramadhan and **13.09%** on MELEF. [All metrics and support](results/generalization_metrics.csv) · [Cross-dataset comparison chart](results/cross_dataset_transfer.png)

## Implications for V4.0

**The current URL-only score ordering cannot reach the requested recall and FPR together on any of the independent cohorts.** A better URL representation and a better dataset could improve the ranking, so this is not a universal limit on URL-only classification. The combination of source sensitivity, equivalent-feature collisions, and case examples with different page behavior under similar URL shapes gives a concrete reason to test timestamped reputation and registration signals. Retain a controlled URL-only comparator to measure what those signals add.

Use the acquired cohorts as frozen transfer checks. For future development, prioritize time-matched recent, verified phishing reports from distinct feeds; real legitimate navigations from authorized telemetry or independently sampled Common Crawl captures; and a manually reviewed audit sample of genuine deep links, queries, and client-side routes. Match collection windows and stratify by scheme, host popularity, region, and path shape without balancing or removing rows from the final test after scoring. Keep hard negatives such as sign-in pages and new legitimate domains. Record unknown, conflict, first-seen, verification and capture times separately. Reserve another later two-class source for the final approval gate.

Until that gate is met, keep V2.0 and V3.0 advisory and require independent evidence before automated blocking. The proposed V4.0 design and approval criteria are documented separately. [V4.0 proposal](V4_PROPOSAL.md) · [Reproduction and artifact guide](README.md)
