#!/usr/bin/env python3
"""Unit tests for lab/eval_suite.py reporting & statistical edge cases."""

import unittest

import eval_suite as es


class EvalSuiteReportingTests(unittest.TestCase):
    def test_empty_series_returns_none_and_zero_denominators(self):
        s = es.summarize_category([])
        self.assertIsNone(s["by_attempt_pct"])
        self.assertIsNone(s["by_group_equal_weight_pct"])
        self.assertIsNone(s["unknowns_pct"])
        self.assertEqual(s["total_attempts"], 0)
        self.assertEqual(s["groups"], 0)
        self.assertEqual(s["unknowns_measured"], 0)

    def test_all_skip_returns_none_rates(self):
        rows = [
            es.ScenarioResult(
                name="s1",
                category="adversarial",
                group="g1",
                status="SKIP",
                expected="",
                observed="skipped",
                latency_ms=0.0,
                attempts=0,
                flagged=0,
                unknowns_status="not_applicable",
            )
        ]
        s = es.summarize_category(rows)
        self.assertIsNone(s["by_attempt_pct"])
        self.assertIsNone(s["by_group_equal_weight_pct"])
        self.assertIsNone(s["unknowns_pct"])
        self.assertEqual(s["unknowns_not_applicable"], 1)

    def test_only_infra_health_does_not_contaminate_benign_or_telemetry(self):
        rows = [
            es.ScenarioResult(
                name="allowlisted_health_probe",
                category="infra",
                group="infra_health",
                status="PASS",
                expected="200",
                observed="HTTP 200",
                latency_ms=2.0,
                attempts=1,
                flagged=0,
                unknowns_status="not_applicable",
            )
        ]
        summary = es.build_summary(rows)
        self.assertIsNone(summary["benign"]["by_attempt_pct"])
        self.assertEqual(summary["benign"]["total_attempts"], 0)
        self.assertEqual(summary["infra"]["total_attempts"], 1)
        self.assertEqual(summary["infra"]["by_attempt_pct"], 0.0)
        self.assertIsNone(summary["infra"]["unknowns_pct"])
        self.assertEqual(summary["infra"]["unknowns_not_applicable"], 1)

    def test_unparseable_http_200_is_measurement_error_not_allow(self):
        act, score, unks, ok = es.parse_whoami(200, b"<html>unexpected proxy page</html>")
        self.assertFalse(ok)
        self.assertEqual(act, "measurement_error")
        self.assertIsNone(score)
        self.assertIsNone(unks)

        # Measurement error is counted separately and never counted as a clean allow
        rows = [
            es.ScenarioResult(
                name="broken_probe",
                category="benign",
                group="g1",
                status="ERROR",
                expected="200 allow",
                observed="measurement_error",
                latency_ms=5.0,
                attempts=1,
                flagged=0,
                measurement_error=True,
                unknowns_status="unavailable",
            )
        ]
        s = es.summarize_category(rows)
        self.assertEqual(s["measurement_errors"], 1)
        self.assertEqual(s["total_attempts"], 0)
        self.assertIsNone(s["by_attempt_pct"])
        self.assertEqual(s["unknowns_unavailable"], 1)

    def test_unequal_group_sizes_separate_by_attempt_and_by_group_rates(self):
        # Group A: 1/1 flagged (100%); Group B: 0/3 flagged (0%)
        # by-attempt = 1/4 = 25.0%; equal-weight by-group = (1.0 + 0.0) / 2 = 50.0%
        rows = [
            es.ScenarioResult(
                name="a1",
                category="benign",
                group="group_a",
                status="FAIL",
                expected="allow",
                observed="block",
                latency_ms=1.0,
                attempts=1,
                flagged=1,
                unknowns_status="observed_present",
            ),
            es.ScenarioResult(
                name="b1",
                category="benign",
                group="group_b",
                status="PASS",
                expected="allow",
                observed="allow",
                latency_ms=1.0,
                attempts=1,
                flagged=0,
                unknowns_status="observed_none",
            ),
            es.ScenarioResult(
                name="b2",
                category="benign",
                group="group_b",
                status="PASS",
                expected="allow",
                observed="allow",
                latency_ms=1.0,
                attempts=1,
                flagged=0,
                unknowns_status="observed_none",
            ),
            es.ScenarioResult(
                name="b3",
                category="benign",
                group="group_b",
                status="PASS",
                expected="allow",
                observed="allow",
                latency_ms=1.0,
                attempts=1,
                flagged=0,
                unknowns_status="unavailable",
            ),
        ]
        s = es.summarize_category(rows)
        self.assertEqual(s["by_attempt_pct"], 25.0)
        self.assertEqual(s["by_group_equal_weight_pct"], 50.0)
        self.assertEqual(s["groups"], 2)
        # Unknowns rate is computed ONLY over measured attempts (1 present / 3 measured = 33.33%),
        # while the 1 unavailable attempt is reported separately.
        self.assertEqual(s["unknowns_present"], 1)
        self.assertEqual(s["unknowns_measured"], 3)
        self.assertEqual(s["unknowns_unavailable"], 1)
        self.assertEqual(s["unknowns_pct"], 33.33)

    def test_playwright_200_without_gateway_verdict_is_smoke_outside_tpr(self):
        r = es.classify_playwright_live(200, 145.0, gate_verdict_verified=False)
        self.assertEqual(r.category, "smoke")
        self.assertEqual(r.status, "PASS")
        self.assertEqual(r.flagged, 0)
        self.assertFalse(r.measurement_error)
        self.assertFalse(r.verdict_observed)
        summary = es.build_summary([r])
        self.assertEqual(summary["adversarial"]["total_attempts"], 0)
        self.assertIsNone(summary["adversarial"]["by_attempt_pct"])
        self.assertEqual(summary["smoke"]["checks_passed"], 1)
        self.assertEqual(summary["smoke"]["check_pass_pct"], 100.0)

    def test_playwright_200_with_confirmed_allow_is_adversarial_miss(self):
        r = es.classify_playwright_live(
            200,
            120.0,
            gate_action="allow",
            gate_score=0,
            gate_verdict_verified=True,
            gate_unknowns=["js_unobserved"],
        )
        self.assertEqual(r.category, "adversarial")
        self.assertEqual(r.status, "FAIL")
        self.assertEqual(r.flagged, 0)
        self.assertTrue(r.verdict_observed)
        self.assertFalse(r.enforced)
        summary = es.build_summary([r])
        self.assertEqual(summary["adversarial"]["by_attempt_pct"], 0.0)
        self.assertEqual(summary["adversarial"]["by_group_equal_weight_pct"], 0.0)
        self.assertEqual(summary["adversarial"]["check_pass_pct"], 0.0)

    def test_playwright_200_with_confirmed_gateway_mitigation_counts_in_tpr(self):
        r = es.classify_playwright_live(
            200,
            210.0,
            gate_action="trap",
            gate_score=75,
            gate_verdict_verified=True,
            gate_unknowns=[],
            pow_or_trap_observed=True,
        )
        self.assertEqual(r.category, "adversarial")
        self.assertEqual(r.status, "PASS")
        self.assertEqual(r.flagged, 1)
        self.assertTrue(r.verdict_observed)
        self.assertTrue(r.enforced)
        summary = es.build_summary([r])
        self.assertEqual(summary["adversarial"]["by_attempt_pct"], 100.0)
        self.assertEqual(summary["adversarial"]["by_group_equal_weight_pct"], 100.0)
        self.assertEqual(summary["adversarial"]["check_pass_pct"], 100.0)

    def test_playwright_403_from_upstream_without_gateway_verdict_excluded_from_tpr(self):
        r = es.classify_playwright_live(403, 95.0, gate_verdict_verified=False)
        self.assertEqual(r.category, "smoke")
        self.assertEqual(r.flagged, 0)
        self.assertFalse(r.verdict_observed)
        summary = es.build_summary([r])
        self.assertEqual(summary["adversarial"]["total_attempts"], 0)
        self.assertIsNone(summary["adversarial"]["by_attempt_pct"])

    def test_playwright_503_without_gateway_verdict_is_measurement_error(self):
        r = es.classify_playwright_live(503, 50.0, gate_verdict_verified=False)
        self.assertEqual(r.category, "smoke")
        self.assertEqual(r.status, "ERROR")
        self.assertTrue(r.measurement_error)
        self.assertEqual(r.flagged, 0)
        self.assertFalse(r.verdict_observed)
        summary = es.build_summary([r])
        self.assertEqual(summary["smoke"]["measurement_errors"], 1)
        self.assertEqual(summary["smoke"]["total_attempts"], 0)
        self.assertEqual(summary["adversarial"]["total_attempts"], 0)
        self.assertEqual(summary["failed"], 1)

    def test_check_pass_rate_is_separated_from_tpr(self):
        # A passing scenario whose check passed with flagged=0 (e.g., benign user allowed)
        # must report check_pass_pct=100% while by_attempt_pct (FPR)=0%.
        rows = [
            es.ScenarioResult(
                name="benign_ok",
                category="benign",
                group="g1",
                status="PASS",
                expected="allow",
                observed="allow",
                latency_ms=5.0,
                attempts=1,
                flagged=0,
                unknowns_status="observed_none",
            )
        ]
        s = es.summarize_category(rows)
        self.assertEqual(s["checks_passed"], 1)
        self.assertEqual(s["checks_total"], 1)
        self.assertEqual(s["check_pass_pct"], 100.0)
        self.assertEqual(s["by_attempt_pct"], 0.0)


if __name__ == "__main__":
    unittest.main()
