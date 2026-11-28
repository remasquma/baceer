"""Comprehensive Integration Test Suite for BaseeraSec Final Certified Models:
- LightGBM V3 (HTTP parameter & payload classifier)
- CodeBERT V3 (Code & injection pattern classifier)
- DistilRoBERTa V2 (Full HTTP request security classifier)

Verifies:
1. Model loading & verified label metadata.
2. Individual specialized inference per model.
3. False positive evaluation on legitimate/benign inputs.
4. Malicious detection on known attack patterns.
5. Independent observability without voting or averaging.
6. Fault isolation and exception resilience.
"""
import unittest
from unittest.mock import patch

from core.ai.local_model_analyzer import (
    HanadiModelClassifier,
    format_canonical_http_request,
)


class TestFinalModelIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.classifier = HanadiModelClassifier()

    def test_01_all_certified_models_loaded_with_verified_labels(self):
        """Verify all 3 models are LOADED and use verified label metadata."""
        for name in ("codebert", "distilroberta", "lightgbm"):
            self.assertEqual(
                self.classifier.model_status.get(name),
                "LOADED",
                f"Model {name} failed to load: {self.classifier.model_integrity.get(name)}",
            )

        self.assertEqual(self.classifier.model_versions["codebert"], "v3")
        self.assertEqual(self.classifier.model_versions["distilroberta"], "v2")
        self.assertEqual(self.classifier.model_versions["lightgbm"], "v3")

        self.assertIn(
            self.classifier.model_label_status["codebert"],
            ("LABELS_VERIFIED_FROM_CONFIG", "LABELS_VERIFIED"),
        )
        self.assertIn(
            self.classifier.model_label_status["distilroberta"],
            ("LABELS_VERIFIED_FROM_CONFIG", "LABELS_VERIFIED"),
        )
        self.assertEqual(
            self.classifier.model_label_status["lightgbm"],
            "LABELS_VERIFIED",
        )

    def test_02_lightgbm_v3_parameter_inference(self):
        """Test LightGBM V3 on isolated HTTP parameters."""
        # Benign parameter
        benign_res = self.classifier.score_parameter("page=2&sort=asc&category=electronics")
        self.assertEqual(benign_res["status"], "INFERENCE_SUCCESS")
        self.assertEqual(benign_res["model"], "lightgbm")
        self.assertFalse(benign_res["is_malicious"])
        self.assertLess(benign_res["malicious_probability"], 0.50)

        # Malicious parameter
        malicious_res = self.classifier.score_parameter("1 UNION SELECT username, password FROM users--")
        self.assertEqual(malicious_res["status"], "INFERENCE_SUCCESS")
        self.assertTrue(malicious_res["is_malicious"])
        self.assertGreater(malicious_res["malicious_probability"], 0.70)

    def test_03_codebert_v3_code_and_payload_inference(self):
        """Test CodeBERT V3 on code injection patterns and payloads."""
        # Benign code snippet
        benign_code = "def calculate_discount(price, rate):\n    return price * (1.0 - rate)"
        benign_res = self.classifier.score_code_payload(benign_code)
        self.assertEqual(benign_res["status"], "INFERENCE_SUCCESS")
        self.assertEqual(benign_res["model"], "codebert")
        self.assertFalse(benign_res["is_malicious"])
        self.assertEqual(benign_res["predicted_label"], "BENIGN")

        # Malicious payload
        malicious_payload = "'; exec('rm -rf /'); DROP TABLE accounts; --"
        malicious_res = self.classifier.score_code_payload(malicious_payload)
        self.assertEqual(malicious_res["status"], "INFERENCE_SUCCESS")
        self.assertTrue(malicious_res["is_malicious"])
        self.assertEqual(malicious_res["predicted_label"], "MALICIOUS")
        self.assertGreater(malicious_res["malicious_probability"], 0.80)

    def test_04_distilroberta_v2_full_http_inference(self):
        """Test DistilRoBERTa V2 on full structured HTTP transactions."""
        # Benign HTTP request
        benign_res = self.classifier.score_full_http(
            method="GET",
            path="/products/view",
            query="id=45&tab=specs",
            headers={"Host": "api.shop.com", "Accept": "application/json"},
            cookies={"session": "valid_user_token_9981"},
            body="",
        )
        self.assertEqual(benign_res["status"], "INFERENCE_SUCCESS")
        self.assertEqual(benign_res["model"], "distilroberta")
        self.assertFalse(benign_res["is_malicious"])
        self.assertEqual(benign_res["predicted_class"], 0)
        self.assertLess(benign_res["malicious_probability"], 0.15)

        # Malicious HTTP request with SQL injection
        malicious_res = self.classifier.score_full_http(
            method="POST",
            path="/api/login",
            query="",
            headers={"Content-Type": "application/json", "Host": "target.local"},
            cookies={"admin": "0"},
            body='{"username": "admin\' OR \'1\'=\'1", "password": "x"}',
        )
        self.assertEqual(malicious_res["status"], "INFERENCE_SUCCESS")
        self.assertTrue(malicious_res["is_malicious"])
        self.assertEqual(malicious_res["predicted_class"], 1)
        self.assertGreater(malicious_res["malicious_probability"], 0.85)
        self.assertIn("attack_category_probabilities", malicious_res)
        self.assertIsNotNone(malicious_res["top_attack_category"])

    def test_05_independent_transaction_audit_no_voting_no_averaging(self):
        """Verify transaction audit runs all 3 models independently without ensemble voting or averaging."""
        audit_res = self.classifier.audit_http_transaction(
            method="POST",
            path="/v1/execute",
            query="action=run",
            headers={"User-Agent": "SecAudit/1.0", "Content-Type": "application/x-www-form-urlencoded"},
            body="command=cat%20/etc/passwd",
        )

        self.assertEqual(audit_res["status"], "TRANSACTION_AUDIT_COMPLETE")
        guarantees = audit_res["architectural_guarantees"]
        self.assertTrue(guarantees["independent_models"])
        self.assertFalse(guarantees["model_voting_used"])
        self.assertFalse(guarantees["probability_averaging_used"])
        self.assertFalse(guarantees["ensemble_used"])

        # Check distinct outputs for all three engines
        dr_res = audit_res["full_http_classifier"]
        lgbm_res = audit_res["parameter_classifier"]
        cb_res = audit_res["code_payload_classifier"]

        self.assertEqual(dr_res["status"], "INFERENCE_SUCCESS")
        self.assertEqual(lgbm_res["status"], "INFERENCE_SUCCESS")
        self.assertEqual(cb_res["status"], "INFERENCE_SUCCESS")

        self.assertEqual(dr_res["model"], "distilroberta")
        self.assertEqual(lgbm_res["model"], "lightgbm")
        self.assertEqual(cb_res["model"], "codebert")

        # Scores must be distinct independent floats
        self.assertIsInstance(dr_res["malicious_probability"], float)
        self.assertIsInstance(lgbm_res["malicious_probability"], float)
        self.assertIsInstance(cb_res["malicious_probability"], float)

    def test_06_fault_isolation_when_one_model_fails(self):
        """Verify that an error in one model does NOT disrupt other models or the transaction."""
        # Simulate failure in CodeBERT while DistilRoBERTa and LightGBM operate
        with patch.object(self.classifier, "score_code_payload", side_effect=RuntimeError("Simulated CUDA failure")):
            audit_res = self.classifier.audit_http_transaction(
                method="GET",
                path="/api/check",
                query="param=test",
            )

        self.assertEqual(audit_res["status"], "TRANSACTION_AUDIT_COMPLETE")
        self.assertEqual(audit_res["full_http_classifier"]["status"], "INFERENCE_SUCCESS")
        self.assertEqual(audit_res["parameter_classifier"]["status"], "INFERENCE_SUCCESS")
        self.assertEqual(audit_res["code_payload_classifier"]["status"], "INFERENCE_FAILED")
        self.assertIn("Simulated CUDA failure", audit_res["code_payload_classifier"]["error"])

    def test_07_canonical_http_formatter_with_long_body(self):
        """Verify canonical representation formatting and head-tail truncation."""
        long_body = "A" * 1500 + "PAYLOAD_CENTER" + "B" * 1500
        formatted = format_canonical_http_request(
            method="POST",
            path="/upload",
            query="type=blob",
            headers={"Host": "test.com"},
            cookies={"id": "1"},
            body=long_body,
            max_body_chars=2000,
        )

        self.assertIn("[METHOD] POST", formatted)
        self.assertIn("[PATH] /upload", formatted)
        self.assertIn("[QUERY] type=blob", formatted)
        self.assertIn("[HEADERS] Host: test.com", formatted)
        self.assertIn("[COOKIES] id=1", formatted)
        self.assertIn("[BODY]", formatted)
        self.assertIn("[TRUNCATED]", formatted)
        self.assertTrue(formatted.endswith("B" * 1000))

    def test_08_real_scan_pipeline_trace_and_telemetry(self):
        """Verify AttackExecutor in real scan pipeline records independent telemetry for all 3 models."""
        import asyncio
        from unittest.mock import AsyncMock, MagicMock
        from core.verifier.engine.attack_executor import AttackExecutor
        from core.ai.attack_agent import TargetedAttackAction

        action = TargetedAttackAction(
            attack_name="SQL Injection (Parameter: username)",
            target_endpoint="http://target.local/login?username=admin",
            http_method="POST",
            param_name="username",
            original_value="admin",
            test_payload="admin' OR '1'='1",
            predicted_probability=0.90,
            attack_vector="Authentication Bypass SQLi",
            attack_category="A03:2021-Injection",
            success_criteria="Login bypass or DBMS syntax error",
            description="Active authentication bypass probe",
        )

        mock_client = AsyncMock()
        mock_resp = MagicMock(status_code=200, text="Login failed", headers={})
        mock_client.post.return_value = mock_resp
        mock_client.request.return_value = mock_resp

        outcomes = asyncio.run(AttackExecutor.execute_attacks([action], client=mock_client))
        self.assertEqual(len(outcomes), 1)
        outcome = outcomes[0]

        # Verify ai_telemetry is populated and has all 3 models
        self.assertIsNotNone(outcome.ai_telemetry)
        telemetry = outcome.ai_telemetry
        self.assertIn("lightgbm_v3", telemetry)
        self.assertIn("codebert_v3", telemetry)
        self.assertIn("distilroberta_v2", telemetry)

        self.assertEqual(telemetry["lightgbm_v3"]["status"], "INFERENCE_SUCCESS")
        self.assertEqual(telemetry["codebert_v3"]["status"], "INFERENCE_SUCCESS")
        self.assertEqual(telemetry["distilroberta_v2"]["status"], "INFERENCE_SUCCESS")

        # Verify independent probabilities without ensembling or voting
        self.assertIsInstance(telemetry["lightgbm_v3"]["malicious_probability"], float)
        self.assertIsInstance(telemetry["codebert_v3"]["malicious_probability"], float)
        self.assertIsInstance(telemetry["distilroberta_v2"]["malicious_probability"], float)

    def test_09_download_mechanism_integrity(self):
        """Verify Hugging Face repo configurations and graceful weight check behavior."""
        self.assertIn("codebert", self.classifier.HF_MODEL_REPOS)
        self.assertIn("distilroberta", self.classifier.HF_MODEL_REPOS)
        self.assertIn("lightgbm", self.classifier.HF_MODEL_REPOS)

        # When local weights exist, _ensure_model_weights_available returns cleanly
        for name, path in self.classifier.model_dirs.items():
            self.classifier._ensure_model_weights_available(name, path)


if __name__ == "__main__":
    unittest.main()
