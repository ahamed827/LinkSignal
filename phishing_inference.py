from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

import joblib

from url_validation import validate_url


DEFAULT_MODEL_PATH = Path(__file__).with_name("phishing_model.joblib")


@dataclass(frozen=True)
class PredictionResult:
    """One input's model scores or validation errors."""

    url: object
    predicted_label: str | None = None
    class_scores: dict[str, float] | None = None
    validation_errors: tuple[str, ...] = ()


class PhishingPredictor:
    """Validate and score URLs with the saved classifier's default decision rule."""

    def __init__(self, model, label_mapping: Mapping[int, str]):
        self._model = model
        self._label_mapping = dict(label_mapping)
        self._class_labels = tuple(self._label_mapping[label] for label in model.classes_)

    @classmethod
    def from_file(cls, path: str | Path = DEFAULT_MODEL_PATH) -> "PhishingPredictor":
        """Load a trusted Joblib bundle for reuse across prediction calls."""
        bundle = joblib.load(path)
        return cls(bundle["model"], bundle["label_mapping"])

    def predict(self, url: object) -> PredictionResult:
        """Validate and predict for one URL."""
        return self.predict_batch([url])[0]

    def predict_batch(self, urls: Iterable[object]) -> list[PredictionResult]:
        """Return one ordered result per input and score only valid URLs."""
        if isinstance(urls, (str, bytes)):
            raise TypeError("Use predict() for a single URL or pass an iterable of inputs.")

        results = []
        valid_positions = []
        valid_urls = []
        for position, url in enumerate(urls):
            error = validate_url(url)
            if error is not None:
                results.append(PredictionResult(url, validation_errors=(error,)))
            else:
                results.append(PredictionResult(url))
                valid_positions.append(position)
                valid_urls.append(url)

        if not valid_urls:
            return results

        predictions = self._model.predict(valid_urls)
        scores = self._model.predict_proba(valid_urls)
        for position, url, label, row in zip(
            valid_positions, valid_urls, predictions, scores, strict=True
        ):
            results[position] = PredictionResult(
                url=url,
                predicted_label=self._label_mapping[label],
                class_scores={
                    name: float(score)
                    for name, score in zip(self._class_labels, row, strict=True)
                },
            )
        return results
