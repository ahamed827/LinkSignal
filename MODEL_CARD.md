
# Phishing URL Detection — Model V2.0

## Model Architecture
Weighted Logistic Regression combining:
- 16 numerical URL features
- Character-level TF-IDF features
- URL normalization
- Sample weighting

## Configuration
- Decision threshold: 0.39
- Python version: 3.13.18
- Label 0: Phishing
- Label 1: Likely legitimate

## Training Data
PhreshPhish dataset
- Training records: 78,873
- Validation records: 20,326

## Unseen-Domain Test Performance
- Test records: 106,722
- Accuracy: 91.33%
- Precision: 97.03%
- Recall: 88.52%
- F1-score: 92.58%

## Cross-Dataset Stress Tests
- PhiUSIIL accuracy: 90.33%
- LegitPhish accuracy: 93.77%

## Limitations
- URL text analysis only.
- Does not visit or scan websites.
- Can incorrectly flag legitimate websites.
- Can fail to detect phishing websites.
- Scores are not verified calibrated probabilities.
- Dataset bias and subgroup weaknesses remain.
- Production performance depends on incoming data distribution.
- Designed as an advisory prototype, not a standalone
  website safety guarantee.
