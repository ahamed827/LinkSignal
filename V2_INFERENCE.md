# V2.0 baseline inference

The saved V2.0 classifier scores URL text locally. Use `PhishingPredictor` to validate each URL before scoring it. Load the model once and reuse the predictor for single or batch requests.

## Install

From the project folder in PowerShell, create a Python 3.13 environment and install the pinned libraries. The saved model records Python 3.13.18.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements_ml.txt
```

Keep the saved model and its Python modules together. `PhishingPredictor.from_file()` loads the model beside the Python module by default. It also accepts a path to a trusted Joblib bundle.

## Predict

```python
from dataclasses import asdict

from phishing_inference import PhishingPredictor

predictor = PhishingPredictor.from_file()

print(asdict(predictor.predict("https://example.com/")))

for result in predictor.predict_batch([
    "https://example.org/docs",
    "https://example.org:abc/",
    None,
]):
    print(asdict(result))
```

Each result contains these fields.

| Field | Meaning |
|---|---|
| `url` | Original input, including an invalid or non-string value. |
| `predicted_label` | `Phishing` (class `0`), `Likely legitimate` (class `1`), or `None` for a rejected input. |
| `class_scores` | A dictionary keyed by both class labels, or `None` for a rejected input. |
| `validation_errors` | An empty tuple on success or a tuple with the first validation error. |

`predict_batch()` takes an iterable of inputs and returns results in the same order, including duplicates. Invalid entries receive their own result. An empty iterable returns `[]`. Use `predict()` for a single string. Unexpected model or loading errors propagate to the caller.

Validation requires a nonempty, absolute HTTP or HTTPS URL with a valid hostname. Explicit ports must be from 1 to 65535. The validator rejects whitespace, invalid control characters and percent escapes, malformed hosts and IP addresses, and unsupported protocols. Validation is a local syntax check. A Unicode hostname is checked using its ASCII IDNA representation, while the model receives the original URL text.

## Model behavior

Predicted labels use the saved classifier's default `predict()` rule with the standard **0.5** decision boundary. The artifact records **0.39**, and its target class, comparison direction, and tie handling are undocumented. The prediction module leaves that value unapplied.

The fitted URL preprocessing runs on each accepted URL as supplied. Hostname case, Unicode and Punycode spellings, and fragments can affect scores. The class scores are advisory and have no verified probability calibration.

## Run the tests

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
```

For the existing verification environment, use `.\.verification\.venv\Scripts\python.exe` in the same command. The suite covers validation, single and mixed batches, and comparisons with the saved model on the Phase 1 fixtures.
