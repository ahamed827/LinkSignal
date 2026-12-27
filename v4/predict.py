"""Validated local inference with the locked V4 decision rule."""

from pathlib import Path

from v3.predict import V3Predictor


DEFAULT_V4_ARTIFACT = Path(__file__).parent / "artifacts" / "phishing_model_v4.joblib"


class V4Predictor(V3Predictor):
    @classmethod
    def from_file(cls, path: str | Path = DEFAULT_V4_ARTIFACT):
        return super().from_file(path)
