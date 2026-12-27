# Phishing URL Detection V3.0

## Intended use

V3.0 is a URL-text research classifier for offline advisory scoring. Use `v3.predict.V3Predictor` to validate inputs and apply the selected threshold. The saved artifact maps class `0` to **Likely legitimate** and class `1` to **Phishing**. The operating score is the probability-like output for class `1`, with phishing assigned at or above the locked cutoff. The scores have no verified probability calibration.

The selected artifact is a logistic regression over standardized lexical features and 60,000-or-fewer TF-IDF character 3–5-grams. The full-precision phishing-score cutoff is **0.349501712995274**. The artifact SHA-256 is `d46b8b9ce80abf4b78cb8f9aecba32f603e1994c60976908a50d36f6fd1e7ef4`. [Local artifact setup](../README.md#run-locally)

## Inputs and limitations

The model takes an absolute HTTP or HTTPS URL as text. Validation reports malformed inputs separately. The model has access to canonical hostname, path, and bounded lexical cues from the supplied URL string. It cannot observe historical ownership, redirect destinations, rendered page content, or whether a domain is currently compromised. Both phases of the holdout evaluation and robustness tests used published labels and offline scoring.

Hostname casing, default ports, equivalent Unicode/Punycode representations, and escape-hex case have explicit canonicalization. Path case, distinct path octets, query order, user information, non-default ports, and optional routing fragments remain available. Ordinary anchors contribute no features. The primary character representation uses the canonical host and case-sensitive path.

## Data and operating rule

Training used 150,000 URLs from PhreshPhish, the Zenodo PhishTank/Tranco release, and a small train-only publisher supplement. Validation used 45,000 development URLs. The external Hannousse holdout includes 11,345 URLs collected in 2020. Canonical URL and registrable domain groups are disjoint across splits. The cutoff was selected on validation to maximize recall with a false positive rate strictly below 5%. Historical data, sparse legitimate queries and fragments in development, and the missing exact V2.0 train manifest limit deployment conclusions.

## Performance

Validation recall was 87.37% at 4.9958% FPR. On the untouched external split, accuracy was **73.94%**, phishing precision **68.43%**, recall **88.76%**, F1 **77.28%**, FPR **40.85%**, FNR **11.24%**, ROC-AUC **0.8609**, and PR-AUC **0.8591**. No numerical deployment target was met. Equivalent hostname representations and benign rewrites produced identical scores on the measured pairs. [External metrics](results/external_comparison.csv) · [Robustness probes](results/external_robustness.csv)

The artifact, hyperparameter definitions, input checksums, validation lock, and comparison outputs are linked in the [V3.0 report](REPORT.md) and [reproduction guide](README.md).
