# Frozen model generalization audit

The scripts in this folder inspect the existing V2.0 and V3.0 models and leave their files unchanged. No training is part of this phase. [Root-cause report](REPORT.md) · [V4.0 proposal](V4_PROPOSAL.md)

The input datasets are the pinned Phase 3 and Phase 4 snapshots provided locally, plus the November 2026 Ramadhan–Adijono and MELEF snapshots in `phase5/data`. The new published archive files can be reacquired with `python -B -m phase5.sources`. Acquisition contacts publisher archives for fixed data members only. The records may contain active phishing destinations, so use them only as data.

Run from the project root using a Python 3.13 virtual environment with `v4/requirements.txt` installed.

```powershell
$python = ".\.venv\Scripts\python.exe"
& $python -B -m phase5.audit
& $python -B -m phase5.evaluate
& $python -B -m phase5.ablations
& $python -B -m phase5.scheme_shift
& $python -B -m phase5.plots
& $python -B -m unittest discover -s phase5/tests -v
```

`audit` verifies source hashes, profiles syntax-valid rows, measures overlaps, and writes cohort files under `phase5/work`. The primary metrics use original, accepted URL text and the locked cutoffs. The separate ablation tables use centered score contributions from the same frozen V3.0 model. They describe sensitivity and do not replace the primary results. The schemes decomposition is an arithmetic comparison of observed group rates. Inference scripts block socket operations.

The results include class-conditional profiles, overlap and label conflicts, fixed-cutoff transfer results, per-domain fold metrics, error cohorts, hashed prediction evidence, exact feature-collision counts, and charts. Data labels are publisher annotations. Observation dates in the snapshots distinguish archival capture, publisher crawl, feed first-seen, and feed download.
