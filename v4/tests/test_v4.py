import json
import unittest

import numpy as np
import pandas as pd
from scipy import sparse

from evaluation.evaluate import digest
from phase5.evaluate import load_frozen
from v4.features import LEXICAL_WIDTH, ProtocolPenalty, _url_row
from v4.predict import V4Predictor
from v4.prepare import PREPARED, separate_dates
from v4.train import ARTIFACT, RESULTS, scheme_weights, select_candidate


class FeatureTests(unittest.TestCase):
    def test_canonical_host_and_ordinary_fragment_stay_equivalent(self):
        left = _url_row("HTTPS://BÜCHER.example:443/Case%2f?Key=A#section")
        right = _url_row("https://xn--bcher-kva.example/Case%2F?Key=A")
        self.assertEqual(len(left[0]), LEXICAL_WIDTH)
        self.assertEqual(left, right)
        self.assertNotEqual(left[1], _url_row("https://xn--bcher-kva.example/case%2F?Key=A")[1])

    def test_distinct_query_keys_and_router_are_visible_without_values(self):
        first = _url_row("https://example.com/docs?chapter=uniqueprivatevalue")
        second = _url_row("https://example.com/docs?section=uniqueprivatevalue")
        routed = _url_row("https://example.com/docs?chapter=uniqueprivatevalue#!/manual")
        self.assertNotEqual(first[2], second[2])
        self.assertNotEqual(first[0], routed[0])
        self.assertEqual(first[1], second[1])
        self.assertNotIn("uniqueprivatevalue", repr(first))

    def test_protocol_penalty_touches_only_the_first_coordinate(self):
        reference = sparse.csr_matrix([[1.0, 2.0, 0.0], [-1.0, 0.0, 3.0]])
        changed = ProtocolPenalty(0.22).transform(reference)
        np.testing.assert_allclose(changed.toarray(), [[0.22, 2, 0], [-0.22, 0, 3]])
        np.testing.assert_array_equal(reference.toarray(), [[1, 2, 0], [-1, 0, 3]])


class DevelopmentPolicyTests(unittest.TestCase):
    def test_scheme_weights_reduce_imbalance_and_preserve_class_mass(self):
        rows = pd.DataFrame({
            "url": ["https://one.example"] * 9 + ["http://one.example"]
                   + ["https://two.example"] * 6 + ["http://two.example"] * 4,
            "target": [0] * 10 + [1] * 10,
        })
        weights, report = scheme_weights(rows)
        self.assertAlmostEqual(float(weights[:10].sum()), 10)
        self.assertAlmostEqual(float(weights[10:].sum()), 10)
        self.assertLess(abs(report[0]["effective_https_share"] - report[1]["effective_https_share"]), 0.3)

    def test_test_domains_set_aside_and_prior_keys_excluded(self):
        pool = pd.DataFrame({
            "key": ["old", "different", "train"], "domain": ["x.example", "fresh.example", "train.example"],
            "target": [0, 1, 0],
        })
        nov = pd.DataFrame({
            "key": ["old", "new"], "domain": ["x.example", "nov.example"], "target": [0, 1],
        })
        dec = pd.DataFrame({
            "key": ["seen_nov_domain", "new_dec"], "domain": ["nov.example", "fresh.example"], "target": [1, 0],
        })
        train, validation, test, _ = separate_dates(pool, nov, dec)
        self.assertEqual(test["key"].tolist(), ["new_dec"])
        self.assertEqual(validation["key"].tolist(), ["new"])
        self.assertNotIn("fresh.example", train["domain"].tolist())

    def test_selection_prefers_stability_only_near_best_feasible_recall(self):
        def item(name, recall, fpr, movement):
            return ({"candidate": name, "recall": recall, "fpr": fpr,
                     "protocol_mean_absolute_score_change": movement, "precision": 0.95}, name)
        options = [item("high", 0.90, 0.04, 0.30), item("stable", 0.89, 0.04, 0.04),
                   item("too_low", 0.85, 0.04, 0.0), item("over_limit", 0.99, 0.05, 0.0)]
        self.assertEqual(select_candidate(options)[1], "stable")


DATED_SPLITS = ("train", "validation", "test")


class FrozenArtifactsTests(unittest.TestCase):
    def test_v2_and_v3_checksums(self):
        self.assertEqual(len(load_frozen()), 3)

    @unittest.skipUnless(
        any((PREPARED / f"{name}.parquet").is_file() for name in DATED_SPLITS),
        "Prepared dated datasets are unavailable",
    )
    def test_prepared_files_are_chronological_and_group_disjoint(self):
        tables = [pd.read_parquet(PREPARED / f"{name}.parquet", columns=["domain", "observed"])
                  for name in DATED_SPLITS]
        self.assertLess(tables[0].observed.max(), tables[1].observed.min())
        self.assertLess(tables[1].observed.max(), tables[2].observed.min())
        for left, right in ((0, 1), (0, 2), (1, 2)):
            self.assertFalse(set(tables[left].domain) & set(tables[right].domain))

    @unittest.skipUnless(ARTIFACT.exists(), "Train the V4 artifact first")
    def test_saved_v4_locked_inference_and_mixed_validation(self):
        selection = json.loads((RESULTS / "selection.json").read_text())
        self.assertEqual(digest(ARTIFACT), selection["artifact_sha256"])
        predictor = V4Predictor.from_file()
        first, bad, second = predictor.predict_batch([
            "https://BÜCHER.example:443/Case#part", "https://example.com:abc/",
            "https://xn--bcher-kva.example/Case",
        ])
        self.assertEqual(first.predicted_label, second.predicted_label)
        np.testing.assert_allclose(list(first.class_scores.values()), list(second.class_scores.values()), atol=1e-12)
        self.assertEqual(first.predicted_label, "Phishing" if first.class_scores["Phishing"] >= selection["threshold"]
                         else "Likely legitimate")
        self.assertTrue(bad.validation_errors)
        self.assertIsNone(bad.class_scores)


if __name__ == "__main__":
    unittest.main()
