# LinkSignal

LinkSignal is a local phishing URL advisory dashboard served by FastAPI. It loads the saved V4.0 LightGBM artifact once at startup and uses its locked cutoff. The dashboard is plain HTML, CSS, and JavaScript. Prediction runs on the submitted text and never opens or resolves the URL.

## Install and run

Provide the trusted V4.0 artifact at the path in the [root setup guide](../README.md#run-locally). From the project root in PowerShell, use Python 3.13.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements_app.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

If you already have the project verification environment, substitute `.\.verification\.venv\Scripts\python.exe` for the executable in the last two commands. Open [http://127.0.0.1:8000](http://127.0.0.1:8000). FastAPI serves the dashboard and API from the same address. The app uses the locally supplied model and the repository's recorded benchmark CSV.

## REST API

| Method | Route | Purpose |
|---|---|---|
| GET | `/api/health` | Return readiness and model version. |
| GET | `/api/model` | Return the loaded cutoff, benchmark metrics, and input limits. |
| POST | `/api/predict` | Analyze a JSON object with a `url` string. |
| POST | `/api/predict/batch` | Analyze a JSON object with a `urls` array. |
| GET | `/openapi.json` | Read the machine-readable API schema. |

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/predict -ContentType 'application/json' -Body '{"url":"https://example.com/"}'
```

Each prediction includes the model version, predicted label, phishing score from 0 to 1, and validation errors. An invalid single URL returns HTTP 422. A batch of 1 to 100 entries returns one ordered result per row, including errors and null scores for rejected rows. Each URL is limited to 4,096 characters. The API rejects oversized request bodies with HTTP 413.

The dashboard shows V4.0's recorded December 2026 held-out metrics. Scores are advisory and do not guarantee website safety. See the [V4.0 report](../v4/REPORT.md) for the benchmark composition and tradeoffs.

## Verify

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s app/tests -v
```

These tests start Uvicorn on a temporary loopback port and exercise the live model, served assets, single and batch endpoints, validation, and error handling.
