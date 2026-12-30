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

    def test_direct_shadow_feature_export_v1_exact_and_order_independent(self):
        # Mirror GuardCore's `guardkit.features.v1` JSONL shape including fractional nav_velocity_ratio,
        # missing_accept_lang/missing_sec_fetch=1, null unobserved slots, and permuted dict key order.
        base_obs = {
            "tls_non_browser": 0.0,
            "ua_automated": 0.0,
            "missing_accept_lang": 1.0,
            "missing_sec_fetch": 1.0,
            "timing_regularity": None,
            "nav_velocity_ratio": 0.125,
            "js_automated": None,
            "js_clock_skew": None,
        }
        reversed_obs = dict(reversed(list(base_obs.items())))
        row_a = {
            "schema": "guardkit.features.v1",
            "label": 0,
            "method": "GET",
            "path": "/docs/start",
            "signals": [],
            "unknowns": ["js_unobserved", "timing_insufficient"],
            "observed_features": base_obs,
        }
        row_b = {**row_a, "observed_features": reversed_obs}
        sparse_post = {
            "schema": "guardkit.features.v1",
            "label": 0,
            "method": "POST",
            "path": "/docs/start",
            "signals": [],
            "unknowns": ["tls_unterminated", "js_unobserved", "timing_insufficient"],
            "observed_features": {
                "tls_non_browser": None,
                "ua_automated": 0.0,
                "missing_accept_lang": 0.0,
                "missing_sec_fetch": None,
                "timing_regularity": None,
                "nav_velocity_ratio": None,
                "js_automated": None,
                "js_clock_skew": None,
            },
        }
        vec_a, obs_a = tc.extract_features(row_a)
        vec_b, obs_b = tc.extract_features(row_b)
        self.assertEqual(vec_a, vec_b)
        self.assertEqual(obs_a, 5)
        self.assertEqual(obs_b, 5)
        # Ensure exact values (no heuristic fallback zeroing missing_accept_lang/missing_sec_fetch/nav_velocity_ratio)
        self.assertEqual(vec_a[4:6], [1.0, 1.0])     # missing_accept_lang
        self.assertEqual(vec_a[6:8], [1.0, 1.0])     # missing_sec_fetch
        self.assertEqual(vec_a[8:10], [0.0, 0.0])    # timing_regularity = null
        self.assertEqual(vec_a[10:12], [0.125, 1.0]) # nav_velocity_ratio
        self.assertEqual(vec_a[12:14], [0.0, 0.0])   # js_automated = null
        self.assertEqual(vec_a[14:16], [0.0, 0.0])   # js_clock_skew = null

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "v1.jsonl"
            p.write_text("\n".join(json.dumps(r) for r in [row_a, row_b, sparse_post]) + "\n", encoding="utf-8")
            xs0, ys0, _, skip0 = tc.load_labeled_ndjson_with_actions(p, min_observed=0)
            self.assertEqual((len(xs0), ys0, skip0), (3, [0, 0, 0], 0))
            xs3, _, _, skip3 = tc.load_labeled_ndjson_with_actions(p, min_observed=3)
            self.assertEqual((len(xs3), skip3), (2, 1))

    def test_shadow_feature_export_validation_rejects_bad_rows_without_fallback(self):
        valid_obs = {name: 0.0 for name in tc.FEATURE_NAMES}
        valid_obs["js_automated"] = None

        bad_rows = [
            # Unknown schema version
            {"schema": "guardkit.features.v2", "label": 0, "observed_features": valid_obs},
            # Missing schema with observed_features
            {"label": 0, "observed_features": valid_obs},
            # Missing key
            {
                "schema": "guardkit.features.v1",
                "label": 0,
                "observed_features": {k: v for k, v in valid_obs.items() if k != "js_clock_skew"},
            },
            # Extra key
            {
                "schema": "guardkit.features.v1",
                "label": 0,
                "observed_features": {**valid_obs, "extra_field": 0.0},
            },
            # Non-dict observed_features
            {"schema": "guardkit.features.v1", "label": 0, "observed_features": [0.0] * 8},
            # Conflict between observed_features and ml_features
            {
                "schema": "guardkit.features.v1",
                "label": 0,
                "observed_features": valid_obs,
                "ml_features": [0.0] * 8,
            },
            # Bool value rejected
            {"schema": "guardkit.features.v1", "label": 0, "observed_features": {**valid_obs, "ua_automated": True}},
            # String value rejected
            {"schema": "guardkit.features.v1", "label": 0, "observed_features": {**valid_obs, "ua_automated": "0.5"}},
            # Non-finite values rejected
            {"schema": "guardkit.features.v1", "label": 0, "observed_features": {**valid_obs, "ua_automated": float("nan")}},
            {"schema": "guardkit.features.v1", "label": 0, "observed_features": {**valid_obs, "ua_automated": float("inf")}},
            # Out-of-range values rejected
            {"schema": "guardkit.features.v1", "label": 0, "observed_features": {**valid_obs, "ua_automated": -0.01}},
            {"schema": "guardkit.features.v1", "label": 0, "observed_features": {**valid_obs, "ua_automated": 1.01}},
            # Malformed ml_features (no silent heuristic fallback)
            {"label": 0, "ml_features": [0.0] * 7, "signals": ["ua_suspicious"]},
            {"label": 0, "ml_features": "bad", "signals": ["ua_suspicious"]},
        ]

        for idx, bad in enumerate(bad_rows):
            with self.subTest(case=idx):
                with self.assertRaises(ValueError):
                    tc.extract_features(bad)

        # CLI must fail closed with exit code 2 and write no model file
        with tempfile.TemporaryDirectory() as td:
            bad_p = Path(td) / "bad.jsonl"
            out_p = Path(td) / "model.json"
            bad_p.write_text(
                json.dumps({"schema": "guardkit.features.v9", "label": 0, "observed_features": valid_obs}) + "\n",
                encoding="utf-8",
            )
            rc = tc.main(["--logs", str(bad_p), "--out", str(out_p)])
            self.assertEqual(rc, 2)
            self.assertFalse(out_p.exists())

    def test_summary_out_writes_machine_readable_candidate_bundle(self):
        import hashlib

        benign = {
            "label": "benign",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_chrome",
            "signals": [],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        bot = {
            "label": "bot",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_python",
            "signals": ["ua_suspicious", "missing_accept_language", "no_sec_fetch", "ja4_mismatch"],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        with tempfile.TemporaryDirectory() as td:
            tr_p = Path(td) / "train.ndjson"
            ev_p = Path(td) / "eval.ndjson"
            out_p = Path(td) / "model.json"
            sum_p = Path(td) / "candidate-summary.json"
            tr_p.write_text("\n".join(json.dumps(r) for r in ([benign] * 10 + [bot] * 10)) + "\n", encoding="utf-8")
            ev_p.write_text("\n".join(json.dumps(r) for r in ([benign] * 4 + [bot] * 4)) + "\n", encoding="utf-8")

            rc = tc.main([
                "--logs", str(tr_p),
                "--eval-logs", str(ev_p),
                "--out", str(out_p),
                "--summary-out", str(sum_p),
                "--max-fpr", "0.01",
                "--min-observed", "3",
            ])
            self.assertEqual(rc, 0)
            model_bytes = out_p.read_bytes()
            model_obj = json.loads(model_bytes.decode("utf-8"))
            self.assertEqual(set(model_obj.keys()), {"kind", "weights", "bias"})

            summary = json.loads(sum_p.read_text(encoding="utf-8"))
            self.assertEqual(summary["schema"], "guardkit.classifier_candidate.v1")
            self.assertEqual(summary["model_sha256"], hashlib.sha256(model_bytes).hexdigest())
            self.assertEqual(summary["min_observed_features"], 3)
            self.assertEqual(summary["recommended_threshold"], summary["classifier_config_snippet"]["threshold"])
            self.assertIsNotNone(summary["holdout"])
            self.assertEqual(summary["holdout"]["benign_samples"], 4)
            self.assertEqual(summary["holdout"]["bot_samples"], 4)
            self.assertEqual(summary["holdout_status"], "ok")
            self.assertTrue(summary["usable_for_detection"])
            self.assertEqual(summary["export_status"], "exported")
            self.assertEqual(summary["candidate_suitability"], "candidate")
            self.assertEqual(summary["train"]["skipped_sparse"], 0)
            self.assertEqual(summary["holdout"]["skipped_sparse"], 0)

    def test_holdout_enforced_accounting_separates_unknown_enforced_action_and_legacy_action(self):
        base_benign = {
            "label": "benign",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_chrome",
            "signals": [],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        bot = {
            "label": "bot",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_python",
            "signals": ["ua_suspicious", "missing_accept_language", "no_sec_fetch", "ja4_mismatch"],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        # 4 benign rows:
        # 1) missing both action and enforced_action -> unknown
        # 2) action=block, enforced_action=none (shadow mode!) -> observed via enforced_action, NOT enforced
        # 3) action=allow (legacy) -> observed via legacy action, NOT enforced
        # 4) enforced_action=block -> observed via enforced_action, enforced
        ev_rows = [
            dict(base_benign),
            {**base_benign, "action": "block", "enforced_action": "none"},
            {**base_benign, "action": "allow"},
            {**base_benign, "action": "block", "enforced_action": "block"},
            bot,
        ]
        with tempfile.TemporaryDirectory() as td:
            tr_p = Path(td) / "train.ndjson"
            ev_p = Path(td) / "eval.ndjson"
            out_p = Path(td) / "model.json"
            sum_p = Path(td) / "summary.json"
            tr_p.write_text("\n".join(json.dumps(r) for r in ([base_benign] * 10 + [bot] * 10)) + "\n", encoding="utf-8")
            ev_p.write_text("\n".join(json.dumps(r) for r in ev_rows) + "\n", encoding="utf-8")

            rc = tc.main([
                "--logs", str(tr_p),
                "--eval-logs", str(ev_p),
                "--out", str(out_p),
                "--summary-out", str(sum_p),
                "--max-fpr", "0.01",
            ])
            self.assertEqual(rc, 0)
            s = json.loads(sum_p.read_text(encoding="utf-8"))
            h = s["holdout"]
            self.assertIsNone(h["benign_existing_enforced_pct"])
            self.assertEqual(h["benign_existing_enforced"], 1)
            self.assertEqual(h["benign_existing_observed"], 3)
            self.assertEqual(h["benign_existing_unknown"], 1)
            self.assertEqual(h["benign_existing_observed_enforced_action"], 2)
            self.assertEqual(h["benign_existing_observed_legacy_action"], 1)
            self.assertEqual(h["benign_existing_enforced_observed_pct"], 33.33)
            self.assertEqual(h["benign_existing_enforced_interval_pct"], [25.0, 50.0])
            em = h["enforced_measures"]
            self.assertEqual(em["total"], 4)
            self.assertEqual(em["observed"], 3)
            self.assertEqual(em["unknown"], 1)

    def test_holdout_no_detections_skipped_sparse_and_optional_min_tpr(self):
        benign = {
            "label": "benign",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_chrome",
            "signals": [],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        bot_obvious = {
            "label": "bot",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_python",
            "signals": ["ua_suspicious", "missing_accept_language", "no_sec_fetch", "ja4_mismatch"],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        # Holdout bot looks identical to benign -> tp=0, holdout_status='no_detections'
        bot_evasive = {**benign, "label": "bot"}
        sparse_row = {"label": "benign", "ml_features": [None] * 8}

        with tempfile.TemporaryDirectory() as td:
            tr_p = Path(td) / "train.ndjson"
            ev_p = Path(td) / "eval.ndjson"
            out_warn = Path(td) / "model_warn.json"
            sum_warn = Path(td) / "summary_warn.json"
            tr_p.write_text(
                "\n".join(json.dumps(r) for r in ([benign] * 10 + [bot_obvious] * 10 + [sparse_row] * 2)) + "\n",
                encoding="utf-8",
            )
            ev_p.write_text(
                "\n".join(json.dumps(r) for r in ([benign] * 4 + [bot_evasive] * 2 + [sparse_row] * 3)) + "\n",
                encoding="utf-8",
            )

            # Without --min-tpr: exports with explicit warning metadata
            rc = tc.main([
                "--logs", str(tr_p),
                "--eval-logs", str(ev_p),
                "--out", str(out_warn),
                "--summary-out", str(sum_warn),
                "--max-fpr", "0.01",
            ])
            self.assertEqual(rc, 0)
            s = json.loads(sum_warn.read_text(encoding="utf-8"))
            self.assertEqual(s["holdout_status"], "no_detections")
            self.assertFalse(s["usable_for_detection"])
            self.assertEqual(s["export_status"], "exported_with_warning")
            self.assertEqual(s["candidate_suitability"], "no_detections")
            self.assertEqual(s["train"]["skipped_sparse"], 2)
            self.assertEqual(s["holdout"]["skipped_sparse"], 3)

            # With --min-tpr 0.5: refuses export (exit 4)
            out_fail = Path(td) / "model_fail.json"
            rc_fail = tc.main([
                "--logs", str(tr_p),
                "--eval-logs", str(ev_p),
                "--out", str(out_fail),
                "--max-fpr", "0.01",
                "--min-tpr", "0.5",
            ])
            self.assertEqual(rc_fail, 4)
            self.assertFalse(out_fail.exists())

            # Invalid --min-tpr exits 2
            rc_bad = tc.main([
                "--logs", str(tr_p),
                "--eval-logs", str(ev_p),
                "--out", str(out_fail),
                "--min-tpr", "1.5",
            ])
            self.assertEqual(rc_bad, 2)

    def test_min_tpr_without_holdout_refuses_export(self):
        benign = {
            "label": "benign",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_chrome",
            "signals": [],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        bot = {
            "label": "bot",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_python",
            "signals": ["ua_suspicious", "missing_accept_language", "no_sec_fetch", "ja4_mismatch"],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        with tempfile.TemporaryDirectory() as td:
            # 1) 3 per class with default --holdout-frac 0.25 -> _temporal_split yields empty holdout
            p3 = Path(td) / "small3.ndjson"
            p3.write_text("\n".join(json.dumps(r) for r in ([benign] * 3 + [bot] * 3)) + "\n", encoding="utf-8")
            out3 = Path(td) / "m3.json"
            sum3 = Path(td) / "s3.json"
            rc3 = tc.main([
                "--logs", str(p3),
                "--out", str(out3),
                "--summary-out", str(sum3),
                "--max-fpr", "0.01",
                "--min-observed", "3",
                "--min-tpr", "1.0",
            ])
            self.assertEqual(rc3, 4)
            self.assertFalse(out3.exists())
            self.assertFalse(sum3.exists())

            # 2) 4 per class with --holdout-frac 0 -> empty holdout
            p4 = Path(td) / "small4.ndjson"
            p4.write_text("\n".join(json.dumps(r) for r in ([benign] * 4 + [bot] * 4)) + "\n", encoding="utf-8")
            out4 = Path(td) / "m4.json"
            sum4 = Path(td) / "s4.json"
            rc4 = tc.main([
                "--logs", str(p4),
                "--out", str(out4),
                "--summary-out", str(sum4),
                "--max-fpr", "0.01",
                "--min-observed", "3",
                "--holdout-frac", "0",
                "--min-tpr", "0.5",
            ])
            self.assertEqual(rc4, 4)
            self.assertFalse(out4.exists())
            self.assertFalse(sum4.exists())

            # 3) Same without --min-tpr preserves existing exported_no_holdout behavior
            out_ok = Path(td) / "m_ok.json"
            sum_ok = Path(td) / "s_ok.json"
            rc_ok = tc.main([
                "--logs", str(p4),
                "--out", str(out_ok),
                "--summary-out", str(sum_ok),
                "--max-fpr", "0.01",
                "--min-observed", "3",
                "--holdout-frac", "0",
            ])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(out_ok.exists())
            s_ok = json.loads(sum_ok.read_text(encoding="utf-8"))
            self.assertEqual(s_ok["export_status"], "exported_no_holdout")
            self.assertIsNone(s_ok["holdout"])
            self.assertIsNone(s_ok["usable_for_detection"])
            self.assertFalse(s_ok["auto_promote_allowed"])

    def test_threshold_comparison_and_ties_reported_per_class(self):
        # Zero weights + zero bias => sigmoid_f32(0.0) == 0.5 == to_f32(0.5) (exact tie)
        zero_w = [0.0] * tc.INPUT_DIM
        xs = [[0.0] * tc.INPUT_DIM for _ in range(5)]
        ys = [0, 0, 1, 1, 1]
        ev = tc.evaluate_exported_f32(xs, ys, zero_w, 0.0, 0.5)
        self.assertEqual(ev["threshold_comparison"], ">=")
        self.assertEqual(ev["threshold_precision"], "exported_f32")
        self.assertEqual(ev["threshold_f32"], tc.to_f32(0.5))
        self.assertEqual(ev["threshold_ties"], {
            "benign": 2,
            "bot": 3,
            "total": 5,
            "fp_if_strict_gt": 0,
            "tp_if_strict_gt": 0,
        })
        self.assertEqual(ev["fp"], 2)
        self.assertEqual(ev["tp"], 3)

        benign = {
            "label": "benign",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_chrome",
            "signals": [],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        bot = {
            "label": "bot",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_python",
            "signals": ["ua_suspicious", "missing_accept_language", "no_sec_fetch", "ja4_mismatch"],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        with tempfile.TemporaryDirectory() as td:
            tr_p = Path(td) / "tr.ndjson"
            ev_p = Path(td) / "ev.ndjson"
            out_p = Path(td) / "m.json"
            sum_p = Path(td) / "s.json"
            tr_p.write_text("\n".join(json.dumps(r) for r in ([benign] * 10 + [bot] * 10)) + "\n", encoding="utf-8")
            ev_p.write_text("\n".join(json.dumps(r) for r in ([benign] * 3 + [bot] * 3)) + "\n", encoding="utf-8")
            rc = tc.main([
                "--logs", str(tr_p),
                "--eval-logs", str(ev_p),
                "--out", str(out_p),
                "--summary-out", str(sum_p),
                "--max-fpr", "0.01",
            ])
            self.assertEqual(rc, 0)
            s = json.loads(sum_p.read_text(encoding="utf-8"))
            self.assertEqual(s["threshold_comparison"], ">=")
            self.assertEqual(s["threshold_precision"], "exported_f32")
            self.assertEqual(s["train"]["threshold_comparison"], ">=")
            self.assertIn("threshold_ties", s["train"])
            self.assertEqual(s["holdout"]["threshold_comparison"], ">=")
            self.assertIn("threshold_ties", s["holdout"])

    def test_per_group_transfer_paired_diff_insufficient_groups_and_no_pooled_mean_autoselect(self):
        benign = {
            "label": "benign",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_chrome",
            "signals": [],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        bot = {
            "label": "bot",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_python",
            "signals": ["ua_suspicious", "missing_accept_language", "no_sec_fetch", "ja4_mismatch"],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        fp_benign = {**bot, "label": "benign"}

        with tempfile.TemporaryDirectory() as td:
            tr_p = Path(td) / "tr.ndjson"
            tr_p.write_text("\n".join(json.dumps(r) for r in ([benign] * 10 + [bot] * 10)) + "\n", encoding="utf-8")

            # Baseline model always predicts p=0.5 (never flags at threshold 0.9, flags all at 0.4)
            base_p = Path(td) / "base.json"
            base_p.write_text(json.dumps({"kind": "logistic", "weights": [0.0] * tc.INPUT_DIM, "bias": 0.0}), encoding="utf-8")

            # 1) Only 2 comparable groups with default --min-groups 3 -> insufficient_data
            ev2_p = Path(td) / "ev2.ndjson"
            ev2_rows = [
                {**benign, "env": "env_a"},
                {**bot, "env": "env_a"},
                {**benign, "env": "env_b"},
                {**bot, "env": "env_b"},
            ]
            ev2_p.write_text("\n".join(json.dumps(r) for r in ev2_rows) + "\n", encoding="utf-8")
            out2 = Path(td) / "m2.json"
            sum2 = Path(td) / "s2.json"
            rc2 = tc.main([
                "--logs", str(tr_p),
                "--eval-logs", str(ev2_p),
                "--out", str(out2),
                "--summary-out", str(sum2),
                "--max-fpr", "0.01",
                "--group-field", "env",
            ])
            self.assertEqual(rc2, 0)
            s2 = json.loads(sum2.read_text(encoding="utf-8"))
            self.assertEqual(s2["transfer"]["transfer_status"], "insufficient_data")
            self.assertFalse(s2["transfer"]["sufficient_groups"])
            self.assertEqual(s2["transfer"]["comparable_groups"], 2)
            self.assertEqual(s2["candidate_suitability"], "insufficient_transfer_data")
            self.assertFalse(s2["auto_promote_allowed"])
            self.assertFalse(s2["transfer"]["selection_policy"]["auto_select_by_pooled_mean"])

            # 2) 3 groups + baseline where pooled FPR = 1/100 (1.0% <= cap),
            #    yet env_c regresses (1/10 = 10% FPR & flags_added=1) and 1 row misses group field.
            ev3_reg = Path(td) / "ev3_reg.ndjson"
            rows_reg = (
                [{**benign, "env": "env_a"} for _ in range(45)]
                + [{**bot, "env": "env_a"} for _ in range(2)]
                + [{**benign, "env": "env_b"} for _ in range(45)]
                + [{**bot, "env": "env_b"} for _ in range(2)]
                + [{**benign, "env": "env_c"} for _ in range(9)]
                + [{**fp_benign, "env": "env_c"}]
                + [{**bot, "env": "env_c"} for _ in range(2)]
                + [benign]  # missing env -> counted as incomparable_pairs, not pooled
            )
            ev3_reg.write_text("\n".join(json.dumps(r) for r in rows_reg) + "\n", encoding="utf-8")
            out3r = Path(td) / "m3r.json"
            sum3r = Path(td) / "s3r.json"
            rc3r = tc.main([
                "--logs", str(tr_p),
                "--eval-logs", str(ev3_reg),
                "--out", str(out3r),
                "--summary-out", str(sum3r),
                "--max-fpr", "0.01",
                "--group-field", "env",
                "--baseline-model", str(base_p),
                "--baseline-threshold", "0.9",
            ])
            self.assertEqual(rc3r, 0)
            s3r = json.loads(sum3r.read_text(encoding="utf-8"))
            self.assertEqual(s3r["holdout"]["ml_fpr_pct"], 0.99)
            self.assertEqual(s3r["transfer"]["transfer_status"], "per_group_regression")
            self.assertIn("env_c", s3r["transfer"]["regressed_groups"])
            self.assertEqual(s3r["transfer"]["missing_group_rows"], 1)
            self.assertEqual(s3r["transfer"]["incomparable_pairs"], 1)
            self.assertEqual(s3r["transfer"]["groups"]["env_c"]["paired_vs_baseline"]["flags_added"], 1)
            self.assertEqual(s3r["transfer"]["groups"]["env_c"]["paired_vs_baseline"]["flags_removed"], 0)
            self.assertEqual(s3r["transfer"]["groups"]["env_c"]["paired_vs_baseline"]["detections_gained"], 2)
            self.assertEqual(s3r["transfer"]["groups"]["env_c"]["paired_vs_baseline"]["detections_lost"], 0)
            self.assertEqual(s3r["candidate_suitability"], "per_group_regression")
            self.assertFalse(s3r["auto_promote_allowed"])
            self.assertFalse(s3r["transfer"]["selection_policy"]["auto_select_by_pooled_mean"])
            self.assertEqual(s3r["holdout"]["paired_vs_baseline"]["detections_gained"], 6)
            self.assertEqual(s3r["holdout"]["paired_vs_baseline"]["flags_added"], 1)

            # 3) 3 clean comparable groups with baseline -> transfer_status='ok', auto_promote_allowed=True
            ev3_ok = Path(td) / "ev3_ok.ndjson"
            rows_ok = []
            for g in ("env_a", "env_b", "env_c"):
                rows_ok.append({**benign, "env": g})
                rows_ok.append({**bot, "env": g})
            ev3_ok.write_text("\n".join(json.dumps(r) for r in rows_ok) + "\n", encoding="utf-8")
            out3o = Path(td) / "m3o.json"
            sum3o = Path(td) / "s3o.json"
            rc3o = tc.main([
                "--logs", str(tr_p),
                "--eval-logs", str(ev3_ok),
                "--out", str(out3o),
                "--summary-out", str(sum3o),
                "--max-fpr", "0.01",
                "--group-field", "env",
                "--baseline-model", str(base_p),
                "--baseline-threshold", "0.9",
            ])
            self.assertEqual(rc3o, 0)
            s3o = json.loads(sum3o.read_text(encoding="utf-8"))
            self.assertEqual(s3o["transfer"]["transfer_status"], "ok")
            self.assertEqual(s3o["transfer"]["regressed_groups"], [])
            self.assertEqual(s3o["candidate_suitability"], "candidate")
            self.assertTrue(s3o["auto_promote_allowed"])

    def test_ungrouped_paired_regression_blocks_auto_promote_and_distinguishes_transfer_not_requested(self):
        benign = {
            "label": "benign",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_chrome",
            "signals": [],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        bot = {
            "label": "bot",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_python",
            "signals": ["ua_suspicious", "missing_accept_language", "no_sec_fetch", "ja4_mismatch"],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        # Evasive bot has benign features -> candidate misses it while baseline(th=0.4) catches it => detections_lost=1
        evasive_bot = {**benign, "label": "bot"}

        with tempfile.TemporaryDirectory() as td:
            tr_p = Path(td) / "tr.ndjson"
            tr_p.write_text("\n".join(json.dumps(r) for r in ([benign] * 10 + [bot] * 10)) + "\n", encoding="utf-8")
            base_p = Path(td) / "base.json"
            base_p.write_text(json.dumps({"kind": "logistic", "weights": [0.0] * tc.INPUT_DIM, "bias": 0.0}), encoding="utf-8")

            base_3x2 = []
            for g in ("env_a", "env_b", "env_c"):
                base_3x2.append({**benign, "env": g})
                base_3x2.append({**bot, "env": g})

            def run_case(name, ev_rows, use_group_field=True):
                ev_p = Path(td) / f"{name}.ndjson"
                out_p = Path(td) / f"{name}.json"
                sum_p = Path(td) / f"{name}.summary.json"
                ev_p.write_text("\n".join(json.dumps(r) for r in ev_rows) + "\n", encoding="utf-8")
                argv = [
                    "--logs", str(tr_p),
                    "--eval-logs", str(ev_p),
                    "--out", str(out_p),
                    "--summary-out", str(sum_p),
                    "--max-fpr", "0.01",
                    "--baseline-model", str(base_p),
                    "--baseline-threshold", "0.4",
                ]
                if use_group_field:
                    argv.extend(["--group-field", "env"])
                rc = tc.main(argv)
                self.assertEqual(rc, 0)
                return json.loads(sum_p.read_text(encoding="utf-8"))

            # 1) 7th evasive bot in env_c -> per_group_regression
            s_c = run_case("ev_c", base_3x2 + [{**evasive_bot, "env": "env_c"}])
            self.assertEqual(s_c["transfer_status"], "per_group_regression")
            self.assertFalse(s_c["auto_promote_allowed"])
            self.assertEqual(s_c["promotion_basis"], "none")

            # 2) Same 7th evasive bot WITHOUT env -> ungrouped_regression blocks auto_promote_allowed
            s_u = run_case("ev_u", base_3x2 + [evasive_bot])
            self.assertEqual(s_u["holdout"]["paired_vs_baseline"]["detections_lost"], 1)
            self.assertEqual(s_u["transfer"]["ungrouped"]["row_count"], 1)
            self.assertEqual(s_u["transfer"]["ungrouped"]["paired_vs_baseline"]["detections_lost"], 1)
            self.assertTrue(s_u["transfer"]["ungrouped_regressed"])
            self.assertFalse(s_u["transfer"]["group_coverage_complete"])
            self.assertEqual(s_u["transfer_status"], "ungrouped_regression")
            self.assertEqual(s_u["transfer"]["transfer_status"], "ungrouped_regression")
            self.assertEqual(s_u["candidate_suitability"], "ungrouped_regression")
            self.assertFalse(s_u["auto_promote_allowed"])
            self.assertEqual(s_u["promotion_basis"], "none")

            # 3) Clean 3/3 with --group-field -> holdout_and_transfer_paired
            s_ok_t = run_case("ok_t", base_3x2, use_group_field=True)
            self.assertEqual(s_ok_t["transfer_status"], "ok")
            self.assertTrue(s_ok_t["transfer"]["group_coverage_complete"])
            self.assertTrue(s_ok_t["auto_promote_allowed"])
            self.assertFalse(s_ok_t["manual_review_required"])
            self.assertEqual(s_ok_t["promotion_basis"], "holdout_and_transfer_paired")

            # 4) Clean 3/3 WITHOUT --group-field -> not_requested, manual review required
            s_ok_h = run_case("ok_h", base_3x2, use_group_field=False)
            self.assertIsNone(s_ok_h["transfer"])
            self.assertEqual(s_ok_h["transfer_status"], "not_requested")
            self.assertFalse(s_ok_h["auto_promote_allowed"])
            self.assertTrue(s_ok_h["manual_review_required"])
            self.assertEqual(s_ok_h["promotion_basis"], "manual_review_transfer_not_requested")

            # 5) Evasive 7th row WITHOUT --group-field -> not_requested + baseline_regression blocks auto_promote
            s_br = run_case("br_h", base_3x2 + [evasive_bot], use_group_field=False)
            self.assertEqual(s_br["transfer_status"], "not_requested")
            self.assertEqual(s_br["candidate_suitability"], "baseline_regression")
            self.assertFalse(s_br["auto_promote_allowed"])
            self.assertTrue(s_br["manual_review_required"])
            self.assertEqual(s_br["promotion_basis"], "none")

    def test_per_group_no_detections_and_unverified_baseline_require_manual_review(self):
        benign = {
            "label": "benign",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_chrome",
            "signals": [],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        bot = {
            "label": "bot",
            "method": "GET",
            "path": "/docs",
            "ja4": "t13d_python",
            "signals": ["ua_suspicious", "missing_accept_language", "no_sec_fetch", "ja4_mismatch"],
            "unknowns": ["js_unobserved", "timing_insufficient"],
        }
        evasive_bot = {**benign, "label": "bot"}

        with tempfile.TemporaryDirectory() as td:
            tr_p = Path(td) / "tr.ndjson"
            tr_p.write_text("\n".join(json.dumps(r) for r in ([benign] * 10 + [bot] * 10)) + "\n", encoding="utf-8")
            base_p = Path(td) / "base.json"
            base_p.write_text(json.dumps({"kind": "logistic", "weights": [0.0] * tc.INPUT_DIM, "bias": 0.0}), encoding="utf-8")

            def run_case(name, ev_rows, with_baseline=False, min_tpr=None):
                ev_p = Path(td) / f"{name}.ndjson"
                out_p = Path(td) / f"{name}.json"
                sum_p = Path(td) / f"{name}.summary.json"
                ev_p.write_text("\n".join(json.dumps(r) for r in ev_rows) + "\n", encoding="utf-8")
                argv = [
                    "--logs", str(tr_p),
                    "--eval-logs", str(ev_p),
                    "--out", str(out_p),
                    "--summary-out", str(sum_p),
                    "--max-fpr", "0.01",
                    "--group-field", "env",
                ]
                if with_baseline:
                    argv.extend(["--baseline-model", str(base_p), "--baseline-threshold", "0.4"])
                if min_tpr is not None:
                    argv.extend(["--min-tpr", str(min_tpr)])
                rc = tc.main(argv)
                self.assertEqual(rc, 0)
                return json.loads(sum_p.read_text(encoding="utf-8"))

            # 1) env_a 1/1, env_b 1/1, env_c 0/1 with --min-tpr 0.6 and NO baseline
            rows_nd = [
                {**benign, "env": "env_a"}, {**bot, "env": "env_a"},
                {**benign, "env": "env_b"}, {**bot, "env": "env_b"},
                {**benign, "env": "env_c"}, {**evasive_bot, "env": "env_c"},
            ]
            s_nd = run_case("nd", rows_nd, with_baseline=False, min_tpr=0.6)
            self.assertEqual(s_nd["holdout_status"], "ok")
            self.assertEqual(s_nd["transfer_status"], "per_group_no_detections")
            self.assertEqual(s_nd["transfer"]["no_detection_groups"], ["env_c"])
            self.assertEqual(s_nd["transfer"]["checks"], {
                "group_coverage": "complete",
                "sufficient_groups": "pass",
                "per_group_fpr_cap": "pass",
                "per_group_detection": "no_detections",
                "paired_non_regression": "not_checked_no_baseline",
            })
            self.assertFalse(s_nd["auto_promote_allowed"])
            self.assertTrue(s_nd["manual_review_required"])
            self.assertEqual(s_nd["promotion_basis"], "none")

            # 2) Clean 1/1 in all 3 groups WITHOUT baseline -> ok_without_baseline, manual review
            rows_clean = [
                {**benign, "env": "env_a"}, {**bot, "env": "env_a"},
                {**benign, "env": "env_b"}, {**bot, "env": "env_b"},
                {**benign, "env": "env_c"}, {**bot, "env": "env_c"},
            ]
            s_nb = run_case("nb", rows_clean, with_baseline=False)
            self.assertEqual(s_nb["transfer_status"], "ok_without_baseline")
            self.assertEqual(s_nb["transfer"]["checks"]["paired_non_regression"], "not_checked_no_baseline")
            self.assertFalse(s_nb["auto_promote_allowed"])
            self.assertTrue(s_nb["manual_review_required"])
            self.assertEqual(s_nb["promotion_basis"], "manual_review_no_baseline")

            # 3) Clean 1/1 in all 3 groups WITH baseline + 1 ungrouped benign (0 regressions) -> incomplete_group_coverage
            s_ic = run_case("ic", rows_clean + [benign], with_baseline=True)
            self.assertEqual(s_ic["transfer_status"], "incomplete_group_coverage")
            self.assertEqual(s_ic["transfer"]["checks"]["group_coverage"], "incomplete")
            self.assertFalse(s_ic["auto_promote_allowed"])
            self.assertTrue(s_ic["manual_review_required"])
            self.assertEqual(s_ic["promotion_basis"], "manual_review_incomplete_coverage")

            # 4) Clean 1/1 in all 3 groups WITH baseline + complete coverage -> auto_promote_allowed=True
            s_ok = run_case("ok", rows_clean, with_baseline=True)
            self.assertEqual(s_ok["transfer_status"], "ok")
            self.assertTrue(s_ok["auto_promote_allowed"])
            self.assertFalse(s_ok["manual_review_required"])
            self.assertEqual(s_ok["promotion_basis"], "holdout_and_transfer_paired")


if __name__ == "__main__":
    unittest.main()
