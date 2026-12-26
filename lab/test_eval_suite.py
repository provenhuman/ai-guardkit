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


if __name__ == "__main__":
    unittest.main()
