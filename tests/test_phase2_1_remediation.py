"""
Regression test suite for Phase 2.1: Controlled Model Integrity Remediation (unittest).
"""
import os
import unittest
import tempfile
import asyncio
from unittest.mock import patch

from core.ai.local_model_analyzer import HanadiModelClassifier
from core.ai.local_models.onnx_engine import LocalOnnxEngine
from api.main import local_model_status


class TestModelLoadingIntegrity(unittest.TestCase):
    """Test model loading truthfulness and status reporting."""

    def test_default_models_load_independently(self):
        classifier = HanadiModelClassifier()
        self.assertIn("codebert", classifier.model_status)
        self.assertIn("distilroberta", classifier.model_status)
        self.assertIn("lightgbm", classifier.model_status)
        
        valid_statuses = {"LOADED", "NOT_LOADED", "LOAD_FAILED"}
        for name, status in classifier.model_status.items():
            self.assertIn(status, valid_statuses, f"Model {name} had unexpected status {status}")

    def test_missing_model_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_dir = os.path.join(tmpdir, "nonexistent_codebert")
            classifier = HanadiModelClassifier(model_dir=missing_dir)
            self.assertEqual(classifier.model_status["codebert"], "NOT_LOADED")
            self.assertEqual(classifier.model_label_status["codebert"], "NOT_VERIFIED")
            self.assertFalse(classifier.is_loaded)

    def test_missing_model_weights(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "config.json"), "w") as f:
                f.write('{"model_type": "roberta"}')
            with open(os.path.join(tmpdir, "tokenizer.json"), "w") as f:
                f.write('{}')
            
            classifier = HanadiModelClassifier(model_dir=tmpdir)
            self.assertEqual(classifier.model_status["codebert"], "LOAD_FAILED")
            self.assertEqual(classifier.model_label_status["codebert"], "NOT_VERIFIED")
            self.assertIn("missing in", classifier.model_integrity["codebert"]["error"])

    def test_invalid_model_config_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "config.json"), "w") as f:
                f.write('INVALID JSON NOT A DICT')
            with open(os.path.join(tmpdir, "tokenizer.json"), "w") as f:
                f.write('{}')
            with open(os.path.join(tmpdir, "model.safetensors"), "w") as f:
                f.write('dummy')
            
            classifier = HanadiModelClassifier(model_dir=tmpdir)
            self.assertEqual(classifier.model_status["codebert"], "LOAD_FAILED")

    def test_label_semantics_unverified_without_id2label(self):
        ai_dir = os.path.dirname(os.path.abspath(__file__))
        v1_dir = os.path.join(os.path.dirname(ai_dir), "core", "ai", "models", "Nazzoor_Models", "codebert_nazzoor")
        classifier = HanadiModelClassifier(model_dir=v1_dir)
        if classifier.model_status.get("codebert") == "LOADED":
            self.assertEqual(classifier.model_label_status["codebert"], "LABEL_SEMANTICS_UNVERIFIED")
            self.assertEqual(classifier.id2label, {})

    def test_onnx_engine_status_truthfulness(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = LocalOnnxEngine(models_dir=tmpdir)
            self.assertEqual(engine.loading_status, "NOT_LOADED")
            self.assertFalse(engine.is_onnx_loaded)
            
            res = engine.predict_anomaly(200, 100, 0.05)
            self.assertEqual(res["loading_status"], "NOT_LOADED")
            self.assertEqual(res["inference_engine"], "Heuristic Edge Core")


class TestModelOutputObservability(unittest.TestCase):
    """Test model output observability across inference pipeline."""

    def test_score_text_observability_fields(self):
        classifier = HanadiModelClassifier()
        result = classifier.score_text("' OR '1'='1")

        self.assertIn("model_observability", result)
        self.assertIn("model_statuses", result)
        
        obs = result["model_observability"]
        if "lightgbm" in obs:
            lgbm_obs = obs["lightgbm"]
            self.assertEqual(lgbm_obs["model_identifier"], "lightgbm")
            self.assertIn(lgbm_obs["loading_status"], {"LOADED", "NOT_LOADED", "LOAD_FAILED"})
            self.assertTrue(lgbm_obs["consumed_by_decision_logic"])
            self.assertIsInstance(lgbm_obs["inference_duration_ms"], (int, float))
            self.assertEqual(lgbm_obs["status"], "INFERENCE_SUCCESS")

        if "codebert" in obs:
            cb_obs = obs["codebert"]
            self.assertEqual(cb_obs["model_identifier"], "codebert")
            self.assertIn(cb_obs["loading_status"], {"LOADED", "NOT_LOADED", "LOAD_FAILED"})
            self.assertFalse(cb_obs["consumed_by_decision_logic"])
            self.assertIn("raw_logits", cb_obs)
            self.assertIn("class_probabilities", cb_obs)

    def test_inference_failure_handling(self):
        classifier = HanadiModelClassifier()
        if "codebert" in classifier._transformer_models:
            with patch.object(classifier, "_score_transformer", side_effect=RuntimeError("CUDA out of memory simulation")):
                result = classifier.score_text("test input")
                self.assertEqual(result["model_inferences"]["codebert"]["status"], "INFERENCE_FAILED")
                self.assertIn("CUDA out of memory", result["model_inferences"]["codebert"]["error"])
                self.assertEqual(result["model_observability"]["codebert"]["status"], "INFERENCE_FAILED")


class TestApiStatusTruthfulness(unittest.TestCase):
    """Test API endpoint truthfulness."""

    def test_api_status_reports_actual_counts(self):
        loop = asyncio.new_event_loop()
        try:
            res = loop.run_until_complete(local_model_status())
        finally:
            loop.close()
        
        from core.ai.local_model_analyzer import local_ai_classifier
        actual_loaded = sum(s == "LOADED" for s in local_ai_classifier.model_status.values())
        
        self.assertEqual(res["loaded_count"], actual_loaded)
        self.assertEqual(res["total_models"], len(local_ai_classifier.MODEL_NAMES))
        self.assertEqual(res["is_loaded"], (actual_loaded == len(local_ai_classifier.MODEL_NAMES)))
        self.assertIn("model_statuses", res)


if __name__ == "__main__":
    unittest.main()
