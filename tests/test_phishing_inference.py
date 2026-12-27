import unittest
from dataclasses import asdict
from unittest.mock import Mock, patch

import joblib
import numpy as np

from phishing_inference import DEFAULT_MODEL_PATH, PhishingPredictor, PredictionResult


LEGITIMATE_URLS = (
    "https://www.w3.org/TR/WCAG22/",
    "https://www.rfc-editor.org/rfc/rfc9110",
    "https://developer.mozilla.org/en-US/docs/Web/HTTP",
    "https://www.wikipedia.org/",
    "https://www.iana.org/domains/reserved",
    "https://www.nasa.gov/",
    "https://www.gov.uk/",
    "https://accounts.google.com/",
    "https://support.microsoft.com/en-us/windows",
    "https://www.openstreetmap.org/#map=4/38.00/-98.00",
)
SYNTHETIC_URLS = (
    "https://account-review.test/sign-in",
    "https://login.verify-session.test/account/confirm",
    "http://billing-alert.test/update-payment",
    "https://secure-mail-check.test/webmail/verify",
    "https://parcel-notice.test/redelivery?case=983184",
    "https://identity-check-2026.test/session/unlock",
    "http://192.0.2.25/credential-check",
    "https://employee-portal.test/password/reset?request=77231",
    "https://payment-confirmation.test/invoice/verify",
    "https://document-share.test/auth",
)
INVALID_URLS = (
    "example.com",
    "ftp://example.com/file",
    "https:///sign-in",
    "https://[::1",
    "https://example.com:abc/",
    "https://example.com:70000/",
    "https://exa mple.com/",
    "https://example.com/a b",
    "https://example.com/\tpath",
    "",
)


class PredictionUnitTests(unittest.TestCase):
    def setUp(self):
        self.model = Mock()
        self.model.classes_ = [0, 1]
        self.predictor = PhishingPredictor(
            self.model, {0: "Phishing", 1: "Likely legitimate"}
        )

    def test_single_valid_url_returns_default_label_and_both_scores(self):
        url = "https://EXAMPLE.COM/Case#section"
        self.model.predict.return_value = [1]
        self.model.predict_proba.return_value = [[0.49, 0.51]]

        result = self.predictor.predict(url)

        self.assertEqual(asdict(result), {
            "url": url,
            "predicted_label": "Likely legitimate",
            "class_scores": {"Phishing": 0.49, "Likely legitimate": 0.51},
            "validation_errors": (),
        })
        self.model.predict.assert_called_once_with([url])
        self.model.predict_proba.assert_called_once_with([url])

    def test_mixed_iterable_keeps_order_and_only_sends_valid_rows(self):
        first = "https://bücher.example/"
        second = "https://xn--bcher-kva.example/"
        inputs = [None, first, "https://[::1", second, first]
        self.model.predict.return_value = [1, 0, 1]
        self.model.predict_proba.return_value = [[0.25, 0.75], [0.75, 0.25], [0.25, 0.75]]

        results = self.predictor.predict_batch(iter(inputs))

        self.assertEqual([result.url for result in results], inputs)
        self.assertEqual([result.predicted_label for result in results], [
            None, "Likely legitimate", None, "Phishing", "Likely legitimate",
        ])
        self.assertEqual(results[1], results[4])
        for index in (0, 2):
            self.assertIsNone(results[index].class_scores)
            self.assertTrue(results[index].validation_errors)
        self.model.predict.assert_called_once_with([first, second, first])
        self.model.predict_proba.assert_called_once_with([first, second, first])

    def test_all_invalid_and_empty_batches_skip_the_model(self):
        invalid = self.predictor.predict_batch([None, 0, "", "https://example.com:abc"])
        self.assertEqual(len(invalid), 4)
        for result in invalid:
            self.assertIsNone(result.predicted_label)
            self.assertIsNone(result.class_scores)
            self.assertTrue(result.validation_errors)
        self.assertEqual(self.predictor.predict_batch([]), [])
        self.model.predict.assert_not_called()
        self.model.predict_proba.assert_not_called()

    def test_single_non_string_retains_original_input(self):
        supplied = object()
        result = self.predictor.predict(supplied)
        self.assertIs(result.url, supplied)
        self.assertIsNone(result.predicted_label)
        self.assertIsNone(result.class_scores)
        self.assertEqual(result.validation_errors, ("URL must be a string.",))
        self.model.predict.assert_not_called()
        self.model.predict_proba.assert_not_called()

    def test_batch_rejects_a_string_as_the_whole_collection(self):
        for value in ("https://example.com/", b"https://example.com/"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(TypeError, "Use predict"):
                    self.predictor.predict_batch(value)
        self.model.predict.assert_not_called()
        self.model.predict_proba.assert_not_called()

    def test_scores_follow_model_class_order(self):
        self.model.classes_ = [1, 0]
        self.model.predict.return_value = [1]
        self.model.predict_proba.return_value = [[0.8, 0.2]]
        predictor = PhishingPredictor(
            self.model, {0: "Phishing", 1: "Likely legitimate"}
        )
        result = predictor.predict("https://example.com/")
        self.assertEqual(result.predicted_label, "Likely legitimate")
        self.assertEqual(result.class_scores, {"Likely legitimate": 0.8, "Phishing": 0.2})

    def test_saved_cutoff_leaves_default_labels_in_effect(self):
        self.model.predict.return_value = [0, 1]
        self.model.predict_proba.return_value = [[0.55, 0.45], [0.45, 0.55]]
        bundle = {
            "model": self.model,
            "label_mapping": {0: "Phishing", 1: "Likely legitimate"},
            "threshold": 0.39,
        }
        with patch("phishing_inference.joblib.load", return_value=bundle):
            predictor = PhishingPredictor.from_file()
        results = predictor.predict_batch(["https://example.com/", "https://example.org/"])
        self.assertEqual([result.predicted_label for result in results], [
            "Phishing", "Likely legitimate",
        ])


class SavedModelRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.predictor = PhishingPredictor.from_file()
        bundle = joblib.load(DEFAULT_MODEL_PATH)
        cls.baseline = bundle["model"]
        cls.labels = bundle["label_mapping"]

    def test_phase_one_cases_preserve_valid_scores_and_reject_invalid_inputs(self):
        valid_urls = LEGITIMATE_URLS + SYNTHETIC_URLS
        received = self.predictor.predict_batch(valid_urls + INVALID_URLS)
        before_labels = self.baseline.predict(valid_urls)
        before_scores = self.baseline.predict_proba(valid_urls)
        self.assertEqual([result.url for result in received], list(valid_urls + INVALID_URLS))

        for result, label, scores in zip(
            received[:len(valid_urls)], before_labels, before_scores, strict=True
        ):
            with self.subTest(url=result.url):
                self.assertEqual(result.predicted_label, self.labels[label])
                self.assertEqual(result.validation_errors, ())
                np.testing.assert_allclose(
                    [result.class_scores["Phishing"], result.class_scores["Likely legitimate"]],
                    scores,
                    rtol=0,
                    atol=1e-12,
                )

        for result in received[len(valid_urls):]:
            with self.subTest(url=result.url):
                self.assertIsNone(result.predicted_label)
                self.assertIsNone(result.class_scores)
                self.assertTrue(result.validation_errors)

    def test_regressions_for_mixed_batches_and_single_scoring(self):
        url = "https://example.com/"
        single = self.predictor.predict(url)
        mixed = self.predictor.predict_batch([url, "https://[::1", None, url])
        self.assertIsInstance(single, PredictionResult)
        self.assertEqual(mixed[0], single)
        self.assertEqual(mixed[3], single)
        self.assertTrue(mixed[1].validation_errors)
        self.assertTrue(mixed[2].validation_errors)
        self.assertEqual(self.predictor.predict_batch([]), [])

    def test_preprocessing_sensitive_inputs_keep_their_original_scores(self):
        urls = (
            "https://example.com",
            "https://example.com/",
            "https://example.com/?#",
            "https://example.com/Case",
            "https://EXAMPLE.COM/Case",
            "https://bücher.example/",
            "https://xn--bcher-kva.example/",
            "https://www.openstreetmap.org/",
            "https://www.openstreetmap.org/#map=4/38.00/-98.00",
        )
        received = self.predictor.predict_batch(urls)
        scores = [result.class_scores["Phishing"] for result in received]
        np.testing.assert_allclose(scores, self.baseline.predict_proba(urls)[:, 0], rtol=0, atol=1e-12)
        self.assertEqual(scores[:3], [scores[0]] * 3)
        self.assertNotEqual(received[3].predicted_label, received[4].predicted_label)
        self.assertNotEqual(scores[5], scores[6])
        self.assertNotEqual(received[7].predicted_label, received[8].predicted_label)


if __name__ == "__main__":
    unittest.main()
