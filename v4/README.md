# Offline V4.0 URL classifier

V4.0 is stored independently of the V2.0 and V3.0 classifiers. The scoring pipeline runs locally on validated URL text. No reputation lookup, DNS query, or site visit is part of prediction.

## Local artifact setup

The original project workspace already contains `v4/artifacts/phishing_model_v4.joblib`. In a fresh checkout, use a trusted original or backup you are authorized to use. The following PowerShell commands prompt for its path, verify the original, and copy it into a fresh checkout. They also verify a file already present at the expected path.

```powershell
$modelPath = 'v4/artifacts/phishing_model_v4.joblib'
$expected = '711b92a41aaabd19112ebc72789fc41b49f42b562e4e2c1da0fcc1a53e04cdc2'
if (-not (Test-Path -LiteralPath $modelPath -PathType Leaf)) {
    $source = Read-Host 'Absolute path to your authorized V4.0 model copy'
    if ((Get-FileHash -LiteralPath $source -Algorithm SHA256 -ErrorAction Stop).Hash -ne $expected) {
        throw 'The source is not the frozen LinkSignal V4.0 artifact.'
    }
    New-Item -ItemType Directory -Path 'v4/artifacts' -Force -ErrorAction Stop | Out-Null
    Copy-Item -LiteralPath $source -Destination $modelPath -ErrorAction Stop
}
if ((Get-FileHash -LiteralPath $modelPath -Algorithm SHA256 -ErrorAction Stop).Hash -ne $expected) {
    throw 'The local V4.0 artifact does not match the expected checksum.'
}
Write-Output 'The frozen V4.0 artifact is ready.'
```

On macOS or Linux, copy your authorized original to the same relative path and run `shasum -a 256 v4/artifacts/phishing_model_v4.joblib` to compare against the expected checksum. Then follow the [application startup instructions](../README.md#start-the-application).

## Research reproduction

Use these commands in a separate research checkout if you have permission to use all the original inputs. Training writes the model and selection files in that checkout. Use the frozen original whenever it is available.

Create a Python 3.13.18 environment and install `v4/requirements.txt`. The training script uses the original V2.0 and V3.0 baselines for matched validation results. The V2.0 artifact is in the repository. Supply the authorized V3.0 artifact at `v3/artifacts/phishing_model_v3.joblib` with the checksum in its [model card](../v3/MODEL_CARD.md).

If you have the original prepared files, restore `v4/prepared/train.parquet` and `v4/prepared/validation.parquet`. The [frozen split lock](prepared/split_lock.json) records both SHA-256 values and is checked by the training command. With those files available, skip directly to training.

To rebuild those splits from the authorized publisher archives, first restore the original PhreshPhish gzip file at `evaluation/data/phreshphish_public_train.csv.gz`. Its SHA-256 is `e1c420962845fd529d5b522091a767c079d2d91878639a2f9f64d85d7a28667f`. The PhreshPhish fetcher pins the upstream revision and creates a gzip file with a new timestamp, so a fresh download can contain the same rows and fail the original file checksum. Then activate the environment and run these commands from the checkout root.

```text
python -B -m evaluation.fetch_data zenodo
python -B -m v3.fetch_test
python -B -m phase5.sources
python -B -m v4.fetch all
```

The acquisition scripts fetch archive records from the publishers. They never visit the destinations in those records. They fetch the Yadav et al. archive, the Hannousse dataset, the Ramadhan–Adijono and MELEF inputs, and the dated OpenPhish and Tranco/Common Crawl snapshots. The first three acquisition commands produce files checked by the preparation code against pinned hashes. The final acquisition command writes dated CSVs and regenerates their provenance files. Check the CSVs against these original values.

| File | Frozen SHA-256 |
|---|---|
| `v4/data/validation_published.csv` | `8904b6a42a13950fb107179b1cf3443455d200ca1cb576404186d230ce3602aa` |
| `v4/data/test_published.csv` | `40c305f1df44dbff6ac5ec27848d452969548c22a3b21e7a299630a9e9223111` |

Archive availability can change. If either checksum differs, use your authorized original frozen snapshot for that window. With the matching inputs, run `python -B -m v4.prepare all` and compare the resulting training and validation Parquet hashes against the original split lock. Preparation uses the December cohort only to enforce the locked date and domain separation.

Run `python -B -m v4.train` to generate `v4/artifacts/phishing_model_v4.joblib`. The fit uses only training and validation data. The published selection is `weighted_lexical_lightgbm` with cutoff `0.8510928626290349`. Exact binary reproduction depends on the pinned inputs and software build. Compare the result with the [frozen model checksum](#local-artifact-setup). Only a matching file can start this release of the app. For research comparison after selection, `python -B -m v4.compare` uses the separate December and historical cohorts.

## Local inference

Complete the [local artifact setup](#local-artifact-setup) before loading the predictor.

```python
from dataclasses import asdict
from v4.predict import V4Predictor

predictor = V4Predictor.from_file()
for result in predictor.predict_batch(["https://example.com/docs", "https://example.com:abc/"]):
    print(asdict(result))
```

The predictor returns the original input, both class scores, its locked label or the validation error. Load the trusted artifact only. See the [evaluation report](REPORT.md) and [model card](MODEL_CARD.md).
