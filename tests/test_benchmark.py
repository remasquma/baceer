"""
Unit Tests for Phase 4 - Benchmark Methodology & Accuracy Metrics Calculation
"""
import unittest
from urllib.parse import parse_qs, urlsplit

from benchmark.benchmark_runner import BENCHMARK_CASES, calculate_metrics, matches_benchmark_case
from benchmark.testbed import app as benchmark_app
from types import SimpleNamespace


class TestBenchmarkHarness(unittest.TestCase):

    def test_case_integrity(self):
        self.assertEqual(len(BENCHMARK_CASES), 34)
        seen_ids = set()
        tp_count = 0
        tn_count = 0

        for case in BENCHMARK_CASES:
            # All IDs must be unique
            self.assertNotIn(case["id"], seen_ids)
            seen_ids.add(case["id"])

            # Must have required fields
            self.assertIn("category", case)
            self.assertIn("cwe", case)
            self.assertIn("url", case)
            self.assertIn("expected_vulnerable", case)
            self.assertIn("description", case)

            if case["expected_vulnerable"]:
                tp_count += 1
            else:
                tn_count += 1

        self.assertEqual(tp_count, 18)
        self.assertEqual(tn_count, 16)

    def test_metrics_calculation_logic(self):
        metrics = calculate_metrics(tp=18, fn=1, tn=14, fp=1)

        self.assertEqual(metrics["evaluated_cases"], 34)
        self.assertAlmostEqual(metrics["true_positive_rate"], 18 / 19, places=3)
        self.assertAlmostEqual(metrics["false_positive_rate"], 1 / 15, places=3)
        self.assertAlmostEqual(metrics["false_negative_rate"], 1 / 19, places=3)
        self.assertAlmostEqual(metrics["precision"], 18 / 19, places=3)
        self.assertAlmostEqual(metrics["accuracy"], 32 / 34, places=3)
        self.assertGreater(metrics["f1"], 0.90)

    def test_metrics_exclude_cases_without_results(self):
        metrics = calculate_metrics(tp=1, fp=0, tn=1, fn=0)

        self.assertEqual(metrics["evaluated_cases"], 2)
        self.assertEqual(metrics["accuracy"], 1.0)

    def test_case_parameters_match_testbed_endpoint_signatures(self):
        routes = {
            route.path: route
            for route in benchmark_app.routes
            if getattr(route, "path", None)
        }

        for case in BENCHMARK_CASES:
            parsed = urlsplit(case["url"])
            route = routes[parsed.path]
            accepted_query_params = {
                parameter.alias for parameter in route.dependant.query_params
            }
            supplied_query_params = set(parse_qs(parsed.query))

            self.assertTrue(
                supplied_query_params <= accepted_query_params,
                f"{case['id']}: supplied {supplied_query_params}, endpoint accepts {accepted_query_params}",
            )
            if case["category"] != "Misconfiguration":
                self.assertIn(case["param"], accepted_query_params, case["id"])

    # =========================================================================
    # Phase 1.2 — Strict Benchmark Matching Regression Tests
    # =========================================================================

    def test_cwe89_on_correct_endpoint_matches_expected_sqli_case(self):
        """1. CWE-89 on the correct endpoint matches an expected SQLi case."""
        case = {
            "id": "BaseeraTest-SQLi-001",
            "category": "SQL Injection",
            "cwe": "CWE-89",
            "url": "http://127.0.0.1:8888/benchmark/cwe89/case01?name=guest",
            "expected_vulnerable": True
        }
        vuln = SimpleNamespace(
            cwe_id="CWE-89",
            title="SQL Confirmed Error-Based SQL Injection",
            affected_url="http://127.0.0.1:8888/benchmark/cwe89/case01",
            poc_evidence="Query syntax broken by quote and repaired by comment"
        )
        self.assertTrue(matches_benchmark_case(case, vuln))

    def test_cwe209_with_sql_title_does_not_match_cwe89(self):
        """2. CWE-209 with an SQL-related title on the correct endpoint does NOT match CWE-89."""
        case = {
            "id": "BaseeraTest-SQLi-001",
            "category": "SQL Injection",
            "cwe": "CWE-89",
            "url": "http://127.0.0.1:8888/benchmark/cwe89/case01?name=guest",
            "expected_vulnerable": True
        }
        vuln = SimpleNamespace(
            cwe_id="CWE-209",
            title="SQL Database Error Disclosure (CWE-209)",
            affected_url="http://127.0.0.1:8888/benchmark/cwe89/case01",
            poc_evidence="DBMS error pattern triggered dynamically"
        )
        self.assertFalse(
            matches_benchmark_case(case, vuln),
            "CWE-209 must never satisfy an expected CWE-89 SQL Injection case, even if title has 'SQL'"
        )

    def test_cwe79_on_correct_endpoint_does_not_match_cwe89(self):
        """3. CWE-79 on the correct endpoint does NOT match CWE-89."""
        case = {
            "id": "BaseeraTest-SQLi-001",
            "category": "SQL Injection",
            "cwe": "CWE-89",
            "url": "http://127.0.0.1:8888/benchmark/cwe89/case01?name=guest",
            "expected_vulnerable": True
        }
        vuln = SimpleNamespace(
            cwe_id="CWE-79",
            title="Reflected Cross-Site Scripting (HTML Injection Proven)",
            affected_url="http://127.0.0.1:8888/benchmark/cwe89/case01",
            poc_evidence="XSS injected tag"
        )
        self.assertFalse(matches_benchmark_case(case, vuln))

    def test_cwe89_on_unrelated_endpoint_does_not_match(self):
        """4. CWE-89 on an unrelated endpoint does NOT match."""
        case = {
            "id": "BaseeraTest-SQLi-001",
            "category": "SQL Injection",
            "cwe": "CWE-89",
            "url": "http://127.0.0.1:8888/benchmark/cwe89/case01?name=guest",
            "expected_vulnerable": True
        }
        vuln = SimpleNamespace(
            cwe_id="CWE-89",
            title="Confirmed SQL Injection",
            affected_url="http://127.0.0.1:8888/benchmark/cwe89/case04",
            poc_evidence="Query broken on case04"
        )
        self.assertFalse(matches_benchmark_case(case, vuln), "Path mismatch must cause matching failure")

    def test_missing_finding_counted_as_false_negative_for_vulnerable_case(self):
        """5. A missing finding is counted as a false negative for a vulnerable case."""
        case = {
            "id": "BaseeraTest-SQLi-001",
            "category": "SQL Injection",
            "cwe": "CWE-89",
            "url": "http://127.0.0.1:8888/benchmark/cwe89/case01?name=guest",
            "expected_vulnerable": True
        }
        findings = [] # No findings produced
        detected = any(matches_benchmark_case(case, f) for f in findings)
        self.assertFalse(detected)
        # In benchmark counting logic:
        expected = case["expected_vulnerable"]
        if expected and detected:
            verdict = "TP"
        elif not expected and not detected:
            verdict = "TN"
        elif not expected and detected:
            verdict = "FP"
        else:
            verdict = "FN"
        self.assertEqual(verdict, "FN", "Missing finding on vulnerable endpoint must be counted as FN")

    def test_secure_case_with_no_finding_counted_as_true_negative(self):
        """6. A secure case with no finding is counted as a true negative."""
        case = {
            "id": "BaseeraTest-SQLi-006-TN",
            "category": "SQL Injection",
            "cwe": "CWE-89",
            "url": "http://127.0.0.1:8888/benchmark/cwe89/case06_secure?name=john",
            "expected_vulnerable": False
        }
        findings = [] # No findings produced
        detected = any(matches_benchmark_case(case, f) for f in findings)
        self.assertFalse(detected)
        # In benchmark counting logic:
        expected = case["expected_vulnerable"]
        if expected and detected:
            verdict = "TP"
        elif not expected and not detected:
            verdict = "TN"
        elif not expected and detected:
            verdict = "FP"
        else:
            verdict = "FN"
        self.assertEqual(verdict, "TN", "Secure case with no finding must be counted as TN")


if __name__ == "__main__":
    unittest.main()
