import math
import unittest

import pandas as pd

from phase5.ablations import collision_audit
from phase5.audit import prepare_recent, temporal_split
from phase5.evaluate import summarize


class AuditProtocolTests(unittest.TestCase):
    def test_temporal_groups_do_not_cross_forward(self):
        table = pd.DataFrame({
            "domain": ["early.example", "early.example", "new.example", "fit.example"],
            "observed": pd.to_datetime(["2025-02-01", "2025-06-01", "2025-07-01", "2025-08-01"]),
        })
        early, late, novel = temporal_split(table, {"fit.example"})
        self.assertEqual(early.domain.tolist(), ["early.example"])
        self.assertEqual(late.domain.tolist(), ["early.example", "new.example"])
        self.assertEqual(novel.domain.tolist(), ["new.example"])

    def test_audit_removes_conflicting_labels_and_counts_invalid_rows(self):
        table = pd.DataFrame({
            "url": ["https://example.com", "https://EXAMPLE.com/#section",
                    "https://unique.example", "bad input"],
            "target": [0, 1, 1, 0],
        })
        clean, audit = prepare_recent(table)
        self.assertEqual(clean.target.tolist(), [1])
        self.assertEqual(audit["canonical_conflicting_rows_excluded"], 2)
        self.assertEqual(audit["invalid_labels"], {"0": 1})

    def test_positive_only_temporal_slice_has_no_fpr_or_auc(self):
        table = pd.DataFrame({
            "target": [1, 1], "snapped": [0.9, 0.1], "domain": ["one.example", "two.example"],
        })
        result = summarize(table, "snapped", 0.5)
        self.assertTrue(math.isnan(result["fpr"]))
        self.assertNotIn("roc_auc", result)
        self.assertEqual(result["recall"], 0.5)

    def test_collision_audit_counts_differences_without_exporting_urls(self):
        records = pd.DataFrame({
            "url": ["https://example.com/doc?x=one", "https://example.com/doc?y=two",
                    "https://example.com/doc#section"],
            "target": [0, 1, 0],
        })
        result = collision_audit("example", records)
        self.assertEqual(result["rows_in_these_groups"], 3)
        self.assertEqual(result["groups_with_both_labels"], 1)
        self.assertNotIn("url", result)


if __name__ == "__main__":
    unittest.main()
