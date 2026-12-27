import json
import unittest

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix

from evaluation.evaluate import MODEL_SHA256, digest
from phishing_inference import DEFAULT_MODEL_PATH
from v3.features import LexicalFeatures, character_input, named_lexical, normalize_url
from v3.prepare import PREPARED, deduplicate, separate_external
from v3.predict import V3Predictor
from v3.train import ARTIFACT, RESULTS, choose_threshold, model_scores


class NormalizationTests(unittest.TestCase):
    def test_hostname_idna_default_ports_and_percent_case_are_canonical(self):
        variants = (
            "HTTPS://BÜCHER.Example.:443/Case%2f?K=A%2b#Title",
            "https://xn--bcher-kva.example/Case%2F?K=A%2B#Title",
        )
        expected = "https://xn--bcher-kva.example/Case%2F?K=A%2B#Title"
        for url in variants:
            self.assertEqual(normalize_url(url), expected)
        matrix = LexicalFeatures().transform(variants)
        np.testing.assert_array_equal(matrix[0], matrix[1])
        self.assertEqual(character_input(variants[0]), character_input(variants[1]))
        self.assertEqual(named_lexical(matrix).shape, matrix.shape)

    def test_security_signals_and_case_sensitive_components_are_retained(self):
        normalized = normalize_url("https://User:Pass@Example.com:8443/Login%2f?Key=A&Key=b#!/Check")
        self.assertEqual(normalized, "https://User:Pass@example.com:8443/Login%2F?Key=A&Key=b#!/Check")
        self.assertNotEqual(
            character_input("https://example.com/Login"),
            character_input("https://example.com/login"),
        )
        features = LexicalFeatures().transform([
            "https://example.com/", "https://User@example.com:8443/",
        ])
        self.assertFalse(np.array_equal(features[0], features[1]))

    def test_fragments_and_ordinary_query_value_length_are_bounded(self):
        urls = [
            "https://example.com/docs", "https://example.com/docs#section",
            "https://example.com/docs?sample=" + "a" * 512,
            "https://example.com/docs#!/signin",
        ]
        features = LexicalFeatures().transform(urls)
        np.testing.assert_array_equal(features[0], features[1])
        np.testing.assert_array_equal(features[0], features[2])
        self.assertFalse(np.array_equal(features[0], features[3]))
        self.assertEqual(len(set(map(character_input, urls))), 1)


class TrainingPolicyTests(unittest.TestCase):
    def test_conflicting_duplicate_labels_are_all_removed(self):
        frame = pd.DataFrame({"key": ["a", "a", "b", "b", "c"], "target": [0, 1, 0, 0, 1]})
        result, audit = deduplicate(frame)
        self.assertEqual(result["key"].tolist(), ["b", "c"])
        self.assertEqual(audit, {"conflicting_rows": 2, "same_label_duplicates": 1})

    def test_external_key_and_domain_separation(self):
        development = pd.DataFrame({
            "key": ["overlap", "dev_path", "untouched_dev"], "domain": ["a", "b", "c"],
            "target": [0, 1, 0],
        })
        test = pd.DataFrame({
            "key": ["overlap", "fresh_path", "fresh_host"], "domain": ["a", "b", "d"],
            "target": [0, 1, 0],
        })
        train, external, audit = separate_external(development, test)
        self.assertEqual(train["key"].tolist(), ["overlap", "untouched_dev"])
        self.assertEqual(external["key"].tolist(), ["fresh_path", "fresh_host"])
        self.assertEqual(audit["external_url_matches_removed"], {"legitimate": 1, "phishing": 0})
        self.assertFalse(set(train.domain) & set(external.domain))

    def test_cutoff_maximizes_recall_below_strict_fpr_limit(self):
        targets = np.array([0] * 20 + [1] * 4)
        scores = np.array([0.8] + [0.1] * 19 + [0.95, 0.90, 0.85, 0.79])
        cutoff = choose_threshold(targets, scores)
        self.assertEqual(cutoff, 0.85)
        self.assertEqual(confusion_matrix(targets, scores >= cutoff).ravel().tolist(), [20, 0, 1, 3])


class SavedArtifactTests(unittest.TestCase):
    def test_v2_checksum(self):
        self.assertEqual(digest(DEFAULT_MODEL_PATH), MODEL_SHA256)

    @unittest.skipUnless((PREPARED / "test.parquet").exists(), "Prepare the datasets first")
    def test_real_splits_are_disjoint(self):
        tables = {
            name: pd.read_parquet(PREPARED / f"{name}.parquet", columns=["domain"])
            for name in ("train", "validation", "test")
        }
        for left, right in (("train", "validation"), ("train", "test"), ("validation", "test")):
            self.assertFalse(set(tables[left]["domain"]) & set(tables[right]["domain"]))

    @unittest.skipUnless(ARTIFACT.exists(), "Fit and lock a V3 artifact first")
    def test_saved_v3_matches_lock_and_preserves_equivalent_scores(self):
        lock = json.loads((RESULTS / "selection.json").read_text(encoding="utf-8"))
        self.assertEqual(digest(ARTIFACT), lock["artifact_sha256"])
        bundle = joblib.load(ARTIFACT)
        self.assertEqual(bundle["positive_class"], 1)
        self.assertEqual(bundle["threshold"], lock["v3_threshold"])
        scores = model_scores(bundle["model"], [
            "https://BÜCHER.example:443/Case#part",
            "https://xn--bcher-kva.example/Case",
        ])
        np.testing.assert_allclose(scores[0], scores[1], rtol=0, atol=1e-12)
        predictor = V3Predictor.from_file()
        good, bad = predictor.predict_batch(["https://example.com/", "https://example.com:abc/"])
        expect_phishing = good.class_scores["Phishing"] >= lock["v3_threshold"]
        self.assertEqual(good.predicted_label, bundle["label_mapping"][int(expect_phishing)])
        self.assertTrue(bad.validation_errors)
        self.assertIsNone(bad.class_scores)


if __name__ == "__main__":
    unittest.main()
