"""Validated local inference for the separately saved V3 model."""

from collections.abc import Iterable
from pathlib import Path

import joblib

from phishing_inference import PredictionResult
from url_validation import validate_url


DEFAULT_V3_ARTIFACT = Path(__file__).parent / "artifacts" / "phishing_model_v3.joblib"


class V3Predictor:
    def __init__(self, bundle):
        self.model = bundle["model"]
        self.threshold = bundle["threshold"]
        self.label_mapping = bundle["label_mapping"]
        self.class_ids = tuple(self.model.classes_)
        self.positive_index = self.class_ids.index(bundle["positive_class"])

    @classmethod
    def from_file(cls, path: str | Path = DEFAULT_V3_ARTIFACT):
        """Load a trusted V3 artifact once for repeated offline predictions."""
        return cls(joblib.load(path))

    def predict(self, url: object) -> PredictionResult:
        return self.predict_batch([url])[0]

    def predict_batch(self, urls: Iterable[object]) -> list[PredictionResult]:
        if isinstance(urls, (str, bytes)):
            raise TypeError("Use predict() for a single URL or pass an iterable of inputs.")
        inputs = [(url, validate_url(url)) for url in urls]
        accepted = [url for url, error in inputs if error is None]
        score_rows = iter(self.model.predict_proba(accepted)) if accepted else iter(())
        results = []
        for url, error in inputs:
            if error is not None:
                results.append(PredictionResult(url, validation_errors=(error,)))
                continue
            scores = next(score_rows)
            phishing = scores[self.positive_index] >= self.threshold
            results.append(PredictionResult(
                url,
                self.label_mapping[int(phishing)],
                {self.label_mapping[label]: float(score)
                 for label, score in zip(self.class_ids, scores, strict=True)},
            ))
        return results
