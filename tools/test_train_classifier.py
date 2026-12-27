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
            "path": "/docs",
            "ja4": None,
            "signals": [],
            "unknowns": ["session_unverified", "tls_unterminated", "js_unobserved", "timing_insufficient"],
        }
        vec, obs = tc.extract_features(row)
        self.assertEqual(len(vec), tc.INPUT_DIM)
        self.assertEqual(obs, 3)  # ua_automated, missing_accept_lang, missing_sec_fetch
        self.assertEqual(vec[1], 0.0)  # tls mask=0
        self.assertEqual(vec[13], 0.0)  # js_automated mask=0

    def test_verified_post_without_tls_or_js_matches_core_mask(self):
        # Verified POST without TLS and JS: missing_sec_fetch (GET-only) and nav_velocity (GET-only)
        # must both remain unobserved, leaving only 2 observed features (ua_automated, missing_accept_lang).
        row = {
            "method": "POST",
            "path": "/api/submit",
            "ja4": None,
            "signals": [],
            "unknowns": ["tls_unterminated", "js_unobserved", "timing_insufficient"],
        }
        vec, obs = tc.extract_features(row)
        self.assertEqual(obs, 2)
        self.assertEqual(vec[7], 0.0)   # missing_sec_fetch mask=0
        self.assertEqual(vec[11], 0.0)  # nav_velocity_ratio mask=0

    def test_js_env_and_clock_availability_are_independent(self):
        row = {
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_chrome",
            "signals": [],
            "unknowns": ["timing_insufficient", "js_env_unobserved"],
        }
        vec, obs = tc.extract_features(row)
        self.assertEqual(vec[13], 0.0)  # js_automated unobserved
        self.assertEqual(vec[15], 1.0)  # js_clock_skew observed
        self.assertEqual(obs, 6)

    def test_no_feasible_threshold_refuses_to_export_model(self):
        # 1 benign and 199 bots with identical GET features -> p ~ 0.99, no threshold can hit FPR <= 1%
        rows = [{"label": "benign", "method": "GET", "path": "/", "ja4": "t13d_x", "signals": [], "unknowns": ["js_unobserved", "timing_insufficient"]}]
        for _ in range(199):
            rows.append({"label": "bot", "method": "GET", "path": "/", "ja4": "t13d_x", "signals": [], "unknowns": ["js_unobserved", "timing_insufficient"]})
        with tempfile.TemporaryDirectory() as td:
            logs_p = Path(td) / "infeasible.ndjson"
            out_p = Path(td) / "model.json"
            logs_p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            xs, ys, _ = tc.load_labeled_ndjson(logs_p, min_observed=3)
            w, b = tc.train_logistic(xs, ys, epochs=400)
            cal = tc.calibrate_threshold(xs, ys, w, b, max_fpr=0.01)
            self.assertFalse(cal["feasible"])
            self.assertEqual(cal["status"], "no_feasible_threshold")
            self.assertIsNone(cal["recommended_threshold"])
            self.assertEqual(cal["min_observed_fpr_pct"], 100.0)

            rc = tc.main(["--logs", str(logs_p), "--out", str(out_p), "--max-fpr", "0.01", "--holdout-frac", "0"])
            self.assertEqual(rc, 3)
            self.assertFalse(out_p.exists())

    def test_train_and_calibrate_respects_fpr_cap_holdout_and_pins_mask_weights_zero(self):
        rows = []
        for _ in range(30):
            rows.append({
                "label": "benign",
                "method": "GET",
                "path": "/docs",
                "ja4": "t13d_chrome",
                "action": "allow",
                "signals": [],
                "unknowns": ["js_unobserved", "timing_insufficient"],
            })
        for _ in range(30):
            rows.append({
                "label": "bot",
                "method": "GET",
                "path": "/docs",
                "ja4": "t13d_python",
                "action": "block",
                "signals": ["ua_suspicious", "missing_accept_language", "no_sec_fetch", "ja4_mismatch"],
                "unknowns": ["js_unobserved", "timing_insufficient"],
            })
        with tempfile.TemporaryDirectory() as td:
            logs_p = Path(td) / "labeled.ndjson"
            out_p = Path(td) / "model.json"
            logs_p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            rc = tc.main(["--logs", str(logs_p), "--out", str(out_p), "--max-fpr", "0.01"])
            self.assertEqual(rc, 0)
            self.assertTrue(out_p.exists())
            saved = json.loads(out_p.read_text(encoding="utf-8"))
            for j in range(1, tc.INPUT_DIM, 2):
                self.assertEqual(saved["weights"][j], 0.0)

            xs, ys, acts, _ = tc.load_labeled_ndjson_with_actions(logs_p, min_observed=3)
            ev = tc.evaluate_exported_f32(xs, ys, saved["weights"], saved["bias"], 0.75, actions=acts)
            self.assertEqual(ev["ml_fpr_pct"], 0.0)
            self.assertEqual(ev["ml_tpr_pct"], 100.0)
            self.assertEqual(ev["benign_existing_enforced_pct"], 0.0)

    def test_explicit_eval_logs_rejects_empty_sparse_zero_benign_and_unrounded_fpr_boundary(self):
        benign_row = {
            "label": "benign",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_chrome",
            "signals": [],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        bot_row = {
            "label": "bot",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_python",
            "signals": ["ua_suspicious", "missing_accept_language", "no_sec_fetch", "ja4_mismatch"],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        fp_benign_row = {**bot_row, "label": "benign"}  # benign that triggers bot features -> FP

        with tempfile.TemporaryDirectory() as td:
            tr_p = Path(td) / "train.ndjson"
            tr_p.write_text(
                "\n".join(json.dumps(r) for r in ([benign_row] * 30 + [bot_row] * 30)) + "\n",
                encoding="utf-8",
            )

            # 1) Empty --eval-logs must fail closed (exit 4, no model written)
            empty_ev = Path(td) / "empty.ndjson"
            empty_ev.write_text("", encoding="utf-8")
            out_empty = Path(td) / "m_empty.json"
            self.assertEqual(
                tc.main(["--logs", str(tr_p), "--eval-logs", str(empty_ev), "--out", str(out_empty), "--max-fpr", "0.01"]),
                4,
            )
            self.assertFalse(out_empty.exists())

            # 2) All-null ml_features sparse --eval-logs must fail closed
            sparse_ev = Path(td) / "sparse.ndjson"
            sparse_ev.write_text(
                "\n".join(json.dumps({"label": "benign", "ml_features": [None] * 8}) for _ in range(10)) + "\n",
                encoding="utf-8",
            )
            out_sparse = Path(td) / "m_sparse.json"
            self.assertEqual(
                tc.main(["--logs", str(tr_p), "--eval-logs", str(sparse_ev), "--out", str(out_sparse), "--max-fpr", "0.01"]),
                4,
            )
            self.assertFalse(out_sparse.exists())

            # 3) Eval set with only bots (0 benign) must fail closed
            bots_only_ev = Path(td) / "bots_only.ndjson"
            bots_only_ev.write_text("\n".join(json.dumps(bot_row) for _ in range(10)) + "\n", encoding="utf-8")
            out_bots = Path(td) / "m_bots.json"
            self.assertEqual(
                tc.main(["--logs", str(tr_p), "--eval-logs", str(bots_only_ev), "--out", str(out_bots), "--max-fpr", "0.01"]),
                4,
            )
            self.assertFalse(out_bots.exists())

            # 4) Exact unrounded FPR boundary at 1%: 3/299 (1.0033%) -> REJECT; 3/300 (1.0%) -> OK; 3/301 (0.9967%) -> OK
            for total_b, expected_rc in [(299, 4), (300, 0), (301, 0)]:
                ev_p = Path(td) / f"ev_{total_b}.ndjson"
                ev_rows = [fp_benign_row] * 3 + [benign_row] * (total_b - 3) + [bot_row] * 10
                ev_p.write_text("\n".join(json.dumps(r) for r in ev_rows) + "\n", encoding="utf-8")
                out_p = Path(td) / f"m_{total_b}.json"
                rc = tc.main(["--logs", str(tr_p), "--eval-logs", str(ev_p), "--out", str(out_p), "--max-fpr", "0.01"])
                self.assertEqual(rc, expected_rc, f"failed exact boundary for 3/{total_b}")
                self.assertEqual(out_p.exists(), expected_rc == 0)


if __name__ == "__main__":
    unittest.main()
