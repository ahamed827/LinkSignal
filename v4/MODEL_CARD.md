# Phishing URL Detection V4.0

## Intended use

V4.0 is a frozen, offline URL-only model for advisory triage. It reads absolute HTTP and HTTPS URL text. The reusable predictor validates each input, returns error details for rejected rows, and applies the recorded decision rule. Use the scores with analyst review and additional evidence for consequential decisions.

- **Estimator** is weighted LightGBM over 50 lexical features.
- **Labels** are `0` Likely legitimate and `1` Phishing.
- **Decision rule** is to flag phishing when the class `1` score is at least **0.8510928626290349**.
- **Artifact SHA-256** is `711b92a41aaabd19112ebc72789fc41b49f42b562e4e2c1da0fcc1a53e04cdc2`.
- **Runtime** uses Python 3.13.18 and the pinned project dependencies. Inference uses local feature extraction and the saved estimator.

## Features

Features summarize protocol, hostname and tenant structure, case-sensitive path, bounded query structure and value shapes, and client-side route fragments. Hostname case and equivalent Unicode/Punycode representations normalize consistently. Ordinary anchors contribute no features. The delivered model uses numeric lexical summaries for queries and fragments. Character TF-IDF and hashed query/route tokens were evaluated in the hybrid candidates.

## Development and evidence

The training set contains 93,135 rows through November 11, 2026. The threshold was selected on 1,499 later November rows, and the winner was selected using recall under the FPR constraint and protocol sensitivity. The 1,352-row December test is later and domain-disjoint from both. It combines archived positive snapshots with archive-captured benign proxies. Source-dependent labeling, the 80.40% positive test share, and limited real benign route coverage constrain interpretation. [Split and source audit](prepared/split_lock.json)

| Metric | November validation | December test |
|---|---:|---:|
| Accuracy | 82.25% | 81.80% |
| Phishing precision | 98.54% | 97.41% |
| Phishing recall | 78.96% | 79.48% |
| False-positive rate | 4.65% | 8.68% |
| ROC-AUC | 0.9579 | 0.9478 |

December F1 was **87.54%** and PR-AUC **0.9853**. Historical held-out recall was **46.41%**. V4.0 improved protocol robustness and met the requested precision target on December. It missed the recall, FPR, and ROC-AUC targets. The scores have no verified probability calibration. Equivalent hostname and anchor probes were stable, while ordinary query padding still changed some predictions. [Full comparison and limitations](REPORT.md) · [Local artifact setup](../README.md#run-locally) · [Local use](README.md)
