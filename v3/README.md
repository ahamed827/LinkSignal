# V3 offline URL classifier

V3 has its own model artifact, validation cutoff, training code, and results. The V2 inference entry point remains available for baseline comparisons.

## Reproduce the evaluation

From the project root in PowerShell:

```powershell
$python = ".\.venv\Scripts\python.exe"
& $python -m pip install -r v3/requirements.txt
& $python -B -m v3.prepare
& $python -B -m v3.train
& $python -B -m v3.compare
& $python -B -m unittest discover -s v3/tests -v
```

The prepare step checks the content hashes of the four input snapshots before splitting them. It uses the Phase 3 Zenodo and PhreshPhish files in `evaluation/data`, the pinned external benchmark in `v3/data`, and the local publisher-reference CSV. To reacquire the archive datasets, run `python -B evaluation/fetch_data.py all` and `python -B -m v3.fetch_test`. The live publisher pages can change. Reproduction of this evaluation uses the original local publisher snapshot, and `v3.fetch_references` documents how it was collected.

Preparation excludes matching external URLs and holds all retained external domain groups out of development. Training reads the training and validation splits and records its model and cutoff in `results/selection.json`. The comparison loads that lock and scores the external split. Training and comparison block network socket operations.

## Use the V3 artifact

Place a trusted copy of the frozen V3.0 artifact at `v3/artifacts/phishing_model_v3.joblib`. See the [root setup guide](../README.md#run-locally) for distribution details.

```python
from dataclasses import asdict
from v3.predict import V3Predictor

predictor = V3Predictor.from_file()
for result in predictor.predict_batch([
    "https://example.com/docs",
    "https://example.com:abc/",
]):
    print(asdict(result))
```

The predictor validates each input, applies the locked V3 cutoff to class `1` (phishing), and returns both class scores for accepted inputs. This artifact is a research candidate. Its scores have no verified calibration.
