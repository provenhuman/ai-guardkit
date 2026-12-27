#!/usr/bin/env python3
"""Unit tests for tools/train_classifier.py."""

import json
import tempfile
import unittest
from pathlib import Path

import train_classifier as tc


class TrainClassifierTests(unittest.TestCase):
    def test_extract_features_preserves_missingness_mask(self):
        # HTTP-only unverified request: tls, timing, nav, js must be unobserved (mask=0)
        row = {
            "method": "GET",
            "ja4": None,
            "signals": [],
            "unknowns": ["session_unverified", "tls_unterminated", "js_unobserved", "timing_insufficient"],
        }
        vec, obs = tc.extract_features(row)
        self.assertEqual(len(vec), tc.INPUT_DIM)
        self.assertEqual(obs, 3)  # ua_automated, missing_accept_lang, missing_sec_fetch
        self.assertEqual(vec[1], 0.0)  # tls mask=0
        self.assertEqual(vec[13], 0.0)  # js_automated mask=0

    def test_train_and_calibrate_respects_fpr_cap_and_pins_mask_weights_zero(self):
        rows = []
        for _ in range(30):
            rows.append({
                "label": "benign",
                "method": "GET",
                "ja4": "t13d_chrome",
                "signals": [],
                "unknowns": ["js_unobserved", "timing_insufficient"],
            })
        for _ in range(30):
            rows.append({
                "label": "bot",
                "method": "GET",
                "ja4": "t13d_python",
                "signals": ["ua_suspicious", "missing_accept_language", "no_sec_fetch", "ja4_mismatch"],
                "unknowns": ["js_unobserved", "timing_insufficient"],
            })
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "labeled.ndjson"
            p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            xs, ys, skipped = tc.load_labeled_ndjson(p, min_observed=3)
            self.assertEqual(len(xs), 60)
            self.assertEqual(skipped, 0)
            w, b = tc.train_logistic(xs, ys, epochs=300)
            # All observed-mask weights (odd indices) MUST stay strictly 0.0
            for j in range(1, tc.INPUT_DIM, 2):
                self.assertEqual(w[j], 0.0)
            cal = tc.calibrate_threshold(xs, ys, w, b, max_fpr=0.01)
            self.assertEqual(cal["fpr_pct"], 0.0)
            self.assertEqual(cal["tpr_pct"], 100.0)


if __name__ == "__main__":
    unittest.main()
