# LinkSignal

LinkSignal is a local phishing URL screening tool. Paste a single URL or a batch into the dashboard to get a phishing score, an advisory label, and any input errors. The application uses the frozen V4.0 LightGBM model and analyzes URL text offline. It never opens submitted URLs or resolves their hostnames.

**Predictions are advisory.** A low score gives no guarantee that a site is safe. A high score can also flag a legitimate URL.

## Architecture

```mermaid
flowchart LR
    Browser["Dashboard · HTML, CSS, JavaScript"] <-->|"Same-origin HTTP"| API["FastAPI · Uvicorn"]
    API --> Validate["Validate each URL"]
    Validate -->|Valid| Features["Normalize URL and extract lexical features"]
    Validate -->|Invalid| Error["Return a validation error"]
    Features --> Model["V4.0 LightGBM · local Joblib artifact"]
    Model --> Result["Score and label at the locked cutoff"]
    Metrics["Frozen comparison CSV"] --> API
    Error --> API
    Result --> API
```

At startup the server verifies the model's SHA-256, loads it once, and checks its cutoff against the recorded benchmark. Batch responses preserve input order and return validation errors alongside predictions for valid entries.

```mermaid
flowchart LR
    Sources["Pinned URL record sources"] --> Split["Deduplicate and group by domain and date"]
    Split --> Fit["Fit candidates · development data"]
    Split --> Validate["Select model and cutoff · November validation"]
    Fit --> Validate
    Validate --> Lock["Freeze model and cutoff"]
    Lock --> Test["Compare V2.0, V3.0 and V4.0 · December holdout"]
    Split --> Test
```

| Layer | Technologies |
|---|---|
| Dashboard | HTML, CSS, JavaScript |
| API | Python 3.13, FastAPI, Pydantic, Uvicorn |
| URL processing and inference | Python URL parsing, IDNA, bundled public suffix data via tldextract, NumPy, pandas, LightGBM, scikit-learn, Joblib |
| Evaluation and tests | scikit-learn, PyArrow, Matplotlib, Python unittest |

## Model comparison

All three models scored the same December 2026 external holdout of **1,352 URLs**. Phishing is the positive class and accounts for **1,087 rows (80.40%)**. The holdout is domain- and time-disjoint from V4.0 development. Phishing labels come from archived OpenPhish snapshots. The 265 legitimate proxies are successful Common Crawl HTML captures on ranked Tranco domains.

| Model | Features and classifier | Cutoff | Accuracy | Precision | Recall | F1 | FPR | FNR | ROC-AUC | PR-AUC |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| V2.0 | Lexical features + character TF-IDF, weighted logistic regression | 0.50 | 90.16% | 93.68% | 94.11% | 93.90% | 26.04% | 5.89% | 0.9022 | 0.9602 |
| V3.0 | Normalized lexical features + character TF-IDF, logistic regression | 0.34950 | 93.64% | 95.46% | 96.69% | 96.07% | 18.87% | 3.31% | 0.9455 | 0.9651 |
| **V4.0** | **50 lexical features, weighted LightGBM** | **0.85109** | **81.80%** | **97.41%** | **79.48%** | **87.54%** | **8.68%** | **20.52%** | **0.9478** | **0.9853** |

At these cutoffs, V4.0 incorrectly flagged 23 of 265 legitimate URLs and missed 223 of 1,087 phishing URLs. It produced the lowest false positive rate of the three rows and traded away recall. V4.0 met the 95% precision target. Its recall, false positive rate, and ROC-AUC missed their targets. V2.0 uses its default prediction rule because the meaning of the saved `0.39` value remains unverified.

See the [full V4.0 comparison and limitations](v4/REPORT.md), [recorded metrics CSV](v4/results/comparison.csv), and [ROC and precision–recall charts](v4/results/external_curves.png). The [V4.0 model card](v4/MODEL_CARD.md), [V3.0 model card](v3/MODEL_CARD.md), and [V2.0 model card](MODEL_CARD.md) describe each model and its original evaluation.

## Run locally

Use **Python 3.13**. The clean installation was verified on Windows with Python 3.13.18. The application requires a trusted copy of the frozen V4.0 model at the path shown below. Dependency installation requires package-index access. Startup and prediction run offline after setup.

| Artifact | Local path | Distribution |
|---|---|---|
| V2.0 | `phishing_model.joblib` | Included for baseline inference |
| V3.0 | `v3/artifacts/phishing_model_v3.joblib` | Local artifact. Used for baseline comparison and related tests. |
| V4.0 | `v4/artifacts/phishing_model_v4.joblib` | Local artifact. Required for the dashboard and API. |

### Set up the required V4.0 model

**A fresh clone needs a local V4.0 model before the dashboard can start.** The artifact is excluded because permission to redistribute weights trained with OpenPhish feed records remains unconfirmed. The original project workspace already contains the required file. For a fresh clone, copy your authorized original or backup to `v4/artifacts/phishing_model_v4.joblib`, creating the directory if needed. LinkSignal provides no public download for this artifact. See the [V4.0 guide](v4/README.md#local-artifact-setup) for a verified copy command and the [third-party notices](THIRD_PARTY_NOTICES.md#v40-redistribution-review) for the source terms.

The server checks SHA-256 `711b92a41aaabd19112ebc72789fc41b49f42b562e4e2c1da0fcc1a53e04cdc2` before loading the file and stops if it is missing or altered. The [V4.0 research reproduction guide](v4/README.md#research-reproduction) lists the pinned inputs and commands for an authorized rebuild. A rebuilt file is suitable for this release only if its checksum matches.

### Start the application

From the repository root, run these commands in PowerShell.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements_app.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

On macOS or Linux, use the equivalent commands below.

```bash
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements_app.txt
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open the [local dashboard](http://127.0.0.1:8000) when startup completes. The [application guide](app/README.md) covers input limits and request examples.

| Method | Route | Purpose |
|---|---|---|
| GET | `/api/health` | Readiness and model version |
| GET | `/api/model` | Active cutoff, benchmark metrics, and input limits |
| POST | `/api/predict` | Analyze an object with a `url` string |
| POST | `/api/predict/batch` | Analyze an object with a `urls` array of 1–100 entries |
| GET | `/openapi.json` | OpenAPI schema |

### Tests

With the virtual environment active and V4.0 provisioned, run `python -m unittest discover -s app/tests -v`. The suite starts the service on a loopback port and tests served assets, live inference, the offline constraint, and response handling.

For all research and application suites, provide the saved V3.0 and V4.0 models and install the research dependencies with `python -m pip install -r v4/requirements.txt`. Run the following from the root in PowerShell, or run the same `unittest discover` command individually for each directory with your virtual environment's Python.

```powershell
foreach ($suite in 'tests', 'v3/tests', 'phase5/tests', 'v4/tests', 'app/tests') {
    python -m unittest discover -s $suite -v
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
```

The dated split regression additionally needs prepared data at the paths recorded in the research guides. Raw data and per-record outputs are kept local. Inference and the app tests do not require them.

## Limitations

- URL text alone cannot establish who owns a site, inspect content or redirects, or detect a compromised page with an ordinary URL. A model score is not a calibrated probability.
- Performance varies by source and time window. V4.0 recall fell to 46.41% on the May 2020 stress cohort. December precision and PR-AUC reflect a phishing-heavy benchmark and cannot predict typical browsing results.
- V4.0 kept scores stable in the tested hostname capitalization and ordinary fragment probes. Benign query padding still changed labels on 61 of 223 pairs for the 128-character probe and 69 of 223 pairs for the 512-character probe.
- The published metrics come from offline evaluations. Use LinkSignal as one input to a security decision.

## Project layout

| Path | Contents |
|---|---|
| `app/` | API, static dashboard, and live integration tests |
| `phishing_inference.py`, `phishing_features.py`, `url_validation.py` | V2.0 inference, fitted feature definitions, and shared input validation |
| `evaluation/` | Independent V2.0 evaluation and aggregate results |
| `phase5/` | Dataset quality and model generalization analysis |
| `v3/`, `v4/` | Model-specific training, inference, provenance, and evaluation reports |

See the [V2.0 baseline inference guide](V2_INFERENCE.md), [V3.0 reproduction guide](v3/README.md), [Phase 5 root-cause report](phase5/REPORT.md), and [V4.0 reproduction guide](v4/README.md).

