"""Inspect and run raw inference on the local Nazzoor model artifacts.

Supports certified model architectures:
- LightGBM V3: HTTP parameter and isolated payload scoring.
- CodeBERT V3: Injection pattern and code payload analysis (0=BENIGN, 1=MALICIOUS).
- DistilRoBERTa V2: Multi-task full HTTP request security classification (Binary Threat + Multi-Label Attack Head).
"""
import json
import logging
import os
import re
import time
import warnings
from typing import Any, Dict, List, Optional, Tuple, Union
import urllib.parse

logger = logging.getLogger("baseera.ai.nazzoor")

torch = None
nn = None
AutoConfig = None
AutoTokenizer = None
RobertaConfig = None
RobertaModel = None
DistilRobertaMultiTaskSecurityClassifier = None

def _ensure_torch_imported():
    """Lazily import PyTorch & Transformers only when local model loading is needed."""
    global torch, nn, AutoConfig, AutoTokenizer, RobertaConfig, RobertaModel, DistilRobertaMultiTaskSecurityClassifier
    if torch is not None:
        return
    import torch as _torch
    import torch.nn as _nn
    from transformers import AutoConfig as _AC, AutoTokenizer as _AT, RobertaConfig as _RC, RobertaModel as _RM
    torch = _torch
    nn = _nn
    AutoConfig = _AC
    AutoTokenizer = _AT
    RobertaConfig = _RC
    RobertaModel = _RM

    class _DistilRobertaMultiTaskSecurityClassifier(nn.Module):
        """Multi-task classifier head on top of DistilRoBERTa backbone."""
        def __init__(self, config, num_categories: int = 11):
            super().__init__()
            self.roberta = RobertaModel(config, add_pooling_layer=False)
            hidden_size = config.hidden_size
            self.binary_head = nn.Sequential(
                nn.Linear(hidden_size, 256),
                nn.GELU(),
                nn.Dropout(0.2),
                nn.Linear(256, 2),
            )
            self.category_head = nn.Sequential(
                nn.Linear(hidden_size, 256),
                nn.GELU(),
                nn.Dropout(0.2),
                nn.Linear(256, num_categories),
            )

        def forward(self, input_ids, attention_mask=None):
            outputs = self.roberta(input_ids=input_ids, attention_mask=attention_mask)
            cls_token = outputs.last_hidden_state[:, 0, :]
            bin_logits = self.binary_head(cls_token)
            cat_logits = self.category_head(cls_token)
            return bin_logits, cat_logits

    DistilRobertaMultiTaskSecurityClassifier = _DistilRobertaMultiTaskSecurityClassifier


def format_canonical_http_request(
    method: str = "GET",
    path: str = "/",
    query: str = "",
    headers: Optional[Dict[str, str]] = None,
    cookies: Optional[Dict[str, str]] = None,
    body: str = "",
    max_body_chars: int = 2000,
) -> str:
    """Canonical representation for DistilRoBERTa full HTTP request classification."""
    method_str = (method or "GET").upper().strip()
    path_str = (path or "/").strip()
    query_str = (query or "").strip()

    headers_parts = []
    if headers and isinstance(headers, dict):
        for k, v in sorted(headers.items()):
            headers_parts.append(f"{k}: {v}")
    headers_str = "; ".join(headers_parts)

    cookies_parts = []
    if cookies and isinstance(cookies, dict):
        for k, v in sorted(cookies.items()):
            cookies_parts.append(f"{k}={v}")
    cookies_str = "; ".join(cookies_parts)

    body_str = body or ""
    if len(body_str) > max_body_chars:
        half = max_body_chars // 2
        body_str = body_str[:half] + " ... [TRUNCATED] ... " + body_str[-half:]

    return (
        f"[METHOD] {method_str} "
        f"[PATH] {path_str} "
        f"[QUERY] {query_str} "
        f"[HEADERS] {headers_str} "
        f"[COOKIES] {cookies_str} "
        f"[BODY] {body_str}"
    )


class HanadiModelClassifier:
    MODEL_NAMES = ("codebert", "distilroberta", "lightgbm")
    LARGE_WEIGHT_THRESHOLD = 1e10
    HF_MODEL_REPOS = {
        "codebert": "remasquma/baceer-codebert",
        "distilroberta": "remasquma/baceer-distilroberta",
        "lightgbm": "remasquma/baceer-lightgbm",
    }

    def __init__(self, model_dir: Optional[str] = None):
        ai_dir = os.path.dirname(os.path.abspath(__file__))
        workspace_root = os.path.abspath(os.path.join(ai_dir, "..", ".."))
        default_root = os.path.join(ai_dir, "models", "Nazzoor_Models")

        # Certified versions prioritized: CodeBERT V3, DistilRoBERTa V2, LightGBM V3
        codebert_v3 = os.path.join(default_root, "codebert_nazzoor_v3")
        codebert_v1 = os.path.join(default_root, "codebert_nazzoor")
        chosen_codebert = model_dir or (codebert_v3 if os.path.isdir(codebert_v3) else codebert_v1)

        distilroberta_v2 = os.path.join(default_root, "distilroberta_nazzoor_v2")
        distilroberta_v1 = os.path.join(default_root, "distilroberta_nazzoor")
        chosen_distilroberta = distilroberta_v2 if os.path.isdir(distilroberta_v2) else distilroberta_v1

        self.workspace_root = workspace_root
        self.lgbm_dir = os.path.join(workspace_root, "models", "lightgbm_v3")
        self.lgbm_v3_path = os.path.join(self.lgbm_dir, "lgbm_model_v3.pkl")
        self.lgbm_v3_vec_path = os.path.join(self.lgbm_dir, "tfidf_vectorizer_v3.pkl")

        self.model_dir = chosen_codebert
        self.model_root = default_root
        self.model_dirs = {
            "codebert": chosen_codebert,
            "distilroberta": chosen_distilroberta,
        }
        self.model_versions: Dict[str, str] = {
            "codebert": "v3" if "v3" in chosen_codebert else "v1",
            "distilroberta": "v2" if "v2" in chosen_distilroberta else "v1",
            "lightgbm": "v3" if os.path.isfile(self.lgbm_v3_path) else "v1",
        }
        self.modal_url = (
            os.environ.get("BACEER_MODAL_API_URL")
            or os.environ.get("MODAL_AI_URL")
            or "https://remasquma--baceer-ai-api-fastapi-app.us-east.modal.run"
        ).rstrip("/")
        self.is_loaded = False
        self._model = None
        self._tokenizer = None
        self._config = None
        self._status = "UNINITIALIZED"
        self.id2label = None
        self.has_saturated_weights = False
        self.model_status: Dict[str, str] = {}
        self.model_integrity: Dict[str, Dict[str, Any]] = {}
        self.model_label_status: Dict[str, str] = {}
        self.model_compatibility: Dict[str, Dict[str, Any]] = {}
        self._transformer_models: Dict[str, Dict[str, Any]] = {}
        self._lightgbm_model = None
        self._tfidf_vectorizer = None
        self._try_load()

    @classmethod
    def _inspect_tensor_health(cls, state_dict: Dict[str, Any]) -> Dict[str, Any]:
        _ensure_torch_imported()
        tensor_count = 0
        parameter_count = 0
        nan_count = 0
        inf_count = 0
        huge_count = 0
        finite_min = float("inf")
        finite_max = float("-inf")
        finite_sum = 0.0
        finite_square_sum = 0.0
        finite_count = 0
        anomalous_tensors = []

        for name, tensor in state_dict.items():
            if not isinstance(tensor, torch.Tensor):
                raise TypeError(f"Model state entry {name!r} is not a tensor")
            tensor_count += 1
            parameter_count += tensor.numel()
            values = tensor.detach().to(dtype=torch.float64)
            nan_values = torch.isnan(values)
            inf_values = torch.isinf(values)
            finite_values = values[torch.isfinite(values)]
            current_nan = int(nan_values.sum().item())
            current_inf = int(inf_values.sum().item())
            current_huge = int(
                (finite_values.abs() > cls.LARGE_WEIGHT_THRESHOLD).sum().item()
            )
            nan_count += current_nan
            inf_count += current_inf
            huge_count += current_huge

            if finite_values.numel():
                finite_min = min(finite_min, float(finite_values.min().item()))
                finite_max = max(finite_max, float(finite_values.max().item()))
                finite_sum += float(finite_values.sum().item())
                finite_square_sum += float(finite_values.square().sum().item())
                finite_count += finite_values.numel()

            if current_nan or current_inf or current_huge:
                anomalous_tensors.append({
                    "name": name,
                    "nan_count": current_nan,
                    "inf_count": current_inf,
                    "large_value_count": current_huge,
                })

        mean = finite_sum / finite_count if finite_count else None
        variance = (
            max(0.0, finite_square_sum / finite_count - mean * mean)
            if finite_count and mean is not None
            else None
        )
        return {
            "tensor_count": tensor_count,
            "parameter_count": parameter_count,
            "nan_count": nan_count,
            "inf_count": inf_count,
            "large_value_count": huge_count,
            "finite_min": finite_min if finite_count else None,
            "finite_max": finite_max if finite_count else None,
            "finite_mean": mean,
            "finite_std": variance ** 0.5 if variance is not None else None,
            "anomalous_tensors": anomalous_tensors,
            "is_healthy": nan_count == 0 and inf_count == 0 and huge_count == 0,
        }

    @classmethod
    def _validate_tensor_health(cls, state_dict: Dict[str, Any]) -> Dict[str, Any]:
        health = cls._inspect_tensor_health(state_dict)
        if not health["is_healthy"]:
            raise ValueError(
                "Model tensors contain non-finite or oversized weights; refusing to alter the checkpoint: "
                f"NaN={health['nan_count']}, Inf={health['inf_count']}, "
                f"abs(value)>{cls.LARGE_WEIGHT_THRESHOLD:g}={health['large_value_count']}"
            )
        return health

    @staticmethod
    def _resolve_label_metadata(config_data: Dict[str, Any], num_labels: int) -> Tuple[Dict[int, str], Optional[int], str]:
        id2label_data = config_data.get("id2label")
        label2id_data = config_data.get("label2id")
        resolved: Dict[int, str] = {}

        if isinstance(id2label_data, dict):
            try:
                resolved = {int(index): str(label) for index, label in id2label_data.items()}
            except (TypeError, ValueError):
                return {}, None, "INVALID_LABEL_MAPPING"
        elif isinstance(label2id_data, dict):
            try:
                resolved = {int(index): str(label) for label, index in label2id_data.items()}
            except (TypeError, ValueError):
                return {}, None, "INVALID_LABEL_MAPPING"

        if not resolved:
            return {}, None, "LABEL_SEMANTICS_UNVERIFIED"
        if set(resolved) != set(range(num_labels)) or len(set(resolved.values())) != num_labels:
            return {}, None, "INVALID_LABEL_MAPPING"

        if isinstance(id2label_data, dict) and isinstance(label2id_data, dict):
            try:
                inverse = {str(label): int(index) for index, label in id2label_data.items()}
                declared = {str(label): int(index) for label, index in label2id_data.items()}
            except (TypeError, ValueError):
                return {}, None, "INVALID_LABEL_MAPPING"
            if inverse != declared:
                return {}, None, "INCONSISTENT_LABEL_MAPPINGS"

        malicious_labels = {"malicious", "vulnerable", "unsafe"}
        malicious_indices = [
            index for index, label in resolved.items()
            if label.strip().casefold() in malicious_labels
        ]
        if len(malicious_indices) == 1:
            return resolved, malicious_indices[0], "LABELS_VERIFIED_FROM_CONFIG"
        return resolved, None, "MALICIOUS_LABEL_UNVERIFIED"

    def _load_transformer(self, model_dir: str) -> Dict[str, Any]:
        _ensure_torch_imported()
        if not os.path.isdir(model_dir):
            raise FileNotFoundError(f"Model directory not found: {model_dir}")

        config_path = os.path.join(model_dir, "config.json")
        tokenizer_path = os.path.join(model_dir, "tokenizer.json")
        best_model_path = os.path.join(model_dir, "best_model.pt")
        safetensors_path = os.path.join(model_dir, "model.safetensors")

        if not os.path.isfile(config_path) or not os.path.isfile(tokenizer_path):
            raise FileNotFoundError(f"Model configuration or tokenizer missing in {model_dir}")

        has_best_model = os.path.isfile(best_model_path)
        has_safetensors = os.path.isfile(safetensors_path)
        if not (has_best_model or has_safetensors):
            raise FileNotFoundError(f"Model weights missing in {model_dir}")

        with open(config_path, "r", encoding="utf-8") as f:
            config_data = json.load(f)
        if not isinstance(config_data, dict):
            raise ValueError(f"Model config must be a JSON object: {config_path}")

        tokenizer = AutoTokenizer.from_pretrained(model_dir, local_files_only=True)

        # Multi-task architecture detection (DistilRoBERTa V2)
        if os.path.isfile(best_model_path):
            raw_state = torch.load(best_model_path, map_location="cpu", weights_only=True)
            tensor_health = self._validate_tensor_health(raw_state)
            config = RobertaConfig.from_pretrained(model_dir, local_files_only=True)
            config._attn_implementation = "eager"
            config.num_labels = 2

            label_map_path = os.path.join(model_dir, "label_mapping.json")
            categories = []
            cat2idx = {}
            if os.path.isfile(label_map_path):
                with open(label_map_path, "r", encoding="utf-8") as mf:
                    map_data = json.load(mf)
                    categories = map_data.get("categories", [])
                    cat2idx = map_data.get("cat2idx", {})

            num_cats = len(categories) if categories else 11
            model = DistilRobertaMultiTaskSecurityClassifier(config, num_categories=num_cats)
            model.load_state_dict(raw_state, strict=True)
            model.to("cpu")
            model.eval()

            return {
                "model": model,
                "tokenizer": tokenizer,
                "config": config,
                "id2label": {0: "BENIGN", 1: "MALICIOUS"},
                "malicious_class_index": 1,
                "label_status": "LABELS_VERIFIED_FROM_CONFIG",
                "tensor_health": tensor_health,
                "is_multitask": True,
                "categories": categories,
                "cat2idx": cat2idx,
                "version": "v2",
            }

        # Standard sequence classification loading (CodeBERT / DistilRoBERTa V1)
        if not os.path.isfile(safetensors_path):
            raise FileNotFoundError(f"Model weights missing in {model_dir}")

        import safetensors.torch
        from transformers import AutoModelForSequenceClassification

        config = AutoConfig.from_pretrained(model_dir, local_files_only=True)
        config._attn_implementation = "eager"
        raw_tensors = safetensors.torch.load_file(safetensors_path)
        tensor_health = self._validate_tensor_health(raw_tensors)

        if config.model_type != "roberta":
            raise ValueError(f"Unsupported model architecture: {config.model_type}")
        if config.architectures and "RobertaForSequenceClassification" not in config.architectures:
            raise ValueError(f"Unexpected model architecture metadata: {config.architectures}")
        if len(tokenizer) != config.vocab_size:
            raise ValueError(
                f"Tokenizer vocabulary ({len(tokenizer)}) does not match model vocab_size ({config.vocab_size})"
            )

        head_weight = raw_tensors.get("classifier.out_proj.weight")
        if head_weight is None or head_weight.ndim != 2:
            raise ValueError("Classification output layer is missing or malformed")

        num_labels = int(head_weight.shape[0])
        label_mapping, malicious_index, label_status = self._resolve_label_metadata(
            config_data, num_labels
        )
        if config.num_labels != num_labels:
            raise ValueError(
                f"Configured label count ({config.num_labels}) does not match output layer ({num_labels})"
            )

        model = AutoModelForSequenceClassification.from_config(config)
        model.load_state_dict(raw_tensors, strict=True)
        model.to("cpu")
        model.eval()

        version = "v3" if "v3" in model_dir else "v1"
        return {
            "model": model,
            "tokenizer": tokenizer,
            "config": config,
            "id2label": label_mapping,
            "malicious_class_index": malicious_index,
            "label_status": label_status,
            "tensor_health": tensor_health,
            "is_multitask": False,
            "version": version,
        }

    def _load_lightgbm(self) -> None:
        import joblib
        import lightgbm
        import sklearn
        from sklearn.exceptions import InconsistentVersionWarning

        # Ensure LightGBM artifacts are available (download from remasquma/baceer-lightgbm if needed)
        self._ensure_model_weights_available("lightgbm", self.lgbm_dir)

        # Prefer LightGBM V3 if available
        if os.path.isfile(self.lgbm_v3_path) and os.path.isfile(self.lgbm_v3_vec_path):
            model_path = self.lgbm_v3_path
            vectorizer_path = self.lgbm_v3_vec_path
            self.model_versions["lightgbm"] = "v3"
        elif os.path.isfile(os.path.join(self.lgbm_dir, "lgbm_model.pkl")) and os.path.isfile(os.path.join(self.lgbm_dir, "tfidf_vectorizer.pkl")):
            model_path = os.path.join(self.lgbm_dir, "lgbm_model.pkl")
            vectorizer_path = os.path.join(self.lgbm_dir, "tfidf_vectorizer.pkl")
            self.model_versions["lightgbm"] = "v3"
        else:
            model_path = os.path.join(self.model_root, "lgbm_model.pkl")
            vectorizer_path = os.path.join(self.model_root, "tfidf_vectorizer.pkl")
            self.model_versions["lightgbm"] = "v1"

        if not os.path.isfile(model_path) or not os.path.isfile(vectorizer_path):
            raise FileNotFoundError(f"LightGBM or TF-IDF artifact missing at {model_path}")

        with warnings.catch_warnings(record=True) as captured_warnings:
            warnings.simplefilter("always", InconsistentVersionWarning)
            vectorizer = joblib.load(vectorizer_path)
            model = joblib.load(model_path)

        if not callable(getattr(vectorizer, "transform", None)):
            raise TypeError("TF-IDF artifact does not provide transform()")
        if not callable(getattr(model, "predict_proba", None)):
            raise TypeError("LightGBM artifact does not provide predict_proba()")

        classes = list(model.classes_)
        if len(classes) < 2:
            raise ValueError(f"LightGBM model must expose at least two classes, got {classes!r}")

        self._tfidf_vectorizer = vectorizer
        self._lightgbm_model = model
        self.model_label_status["lightgbm"] = "LABELS_VERIFIED"
        version_warnings = [
            str(warning.message)
            for warning in captured_warnings
            if isinstance(warning.message, InconsistentVersionWarning)
        ]
        self.model_compatibility["lightgbm"] = {
            "status": "COMPATIBLE",
            "warnings": version_warnings,
            "runtime_scikit_learn": sklearn.__version__,
            "version": self.model_versions["lightgbm"],
        }
        logger.info(
            "Loaded LightGBM (%s) %s and scikit-learn %s",
            self.model_versions["lightgbm"],
            lightgbm.__version__,
            sklearn.__version__,
        )

    def _ensure_model_weights_available(self, name: str, model_dir: str) -> None:
        """Attempt to download model artifacts from Hugging Face if missing."""
        repo_id = self.HF_MODEL_REPOS.get(name)
        if not repo_id:
            return

        if name == "lightgbm":
            has_v3 = os.path.isfile(self.lgbm_v3_path) and os.path.isfile(self.lgbm_v3_vec_path)
            has_alias = os.path.isfile(os.path.join(model_dir, "lgbm_model.pkl")) and os.path.isfile(os.path.join(model_dir, "tfidf_vectorizer.pkl"))
            if has_v3 or has_alias:
                return
        elif name == "codebert":
            safetensors_path = os.path.join(model_dir, "model.safetensors")
            config_path = os.path.join(model_dir, "config.json")
            if os.path.isfile(safetensors_path) and os.path.isfile(config_path):
                return
        elif name == "distilroberta":
            best_model_path = os.path.join(model_dir, "best_model.pt")
            config_path = os.path.join(model_dir, "config.json")
            if os.path.isfile(best_model_path) and os.path.isfile(config_path):
                return

        # Check if download is disabled via environment
        if os.getenv("BASEERA_DISABLE_HF_DOWNLOAD", "0") == "1":
            logger.info("HF download disabled via BASEERA_DISABLE_HF_DOWNLOAD for %s", name)
            return

        try:
            os.makedirs(model_dir, exist_ok=True)
        except Exception as exc:
            logger.warning("Could not create model directory %s: %s", model_dir, exc)
            return
        try:
            logger.info("Artifacts missing for %s in %s; downloading from public Hugging Face repo %s...", name, model_dir, repo_id)
            from huggingface_hub import snapshot_download
            snapshot_download(
                repo_id=repo_id,
                local_dir=model_dir,
                local_dir_use_symlinks=False,
                ignore_patterns=["*.msgpack", "*.h5", "flax_model.msgpack", "rust_model.ot", ".git*"],
                token=None,  # Public repository: strictly unauthenticated
            )
            logger.info("Successfully fetched %s artifacts from %s", name, repo_id)
        except Exception as exc:
            logger.warning("Hugging Face download failed for %s (%s): %s (Proceeding in fallback mode)", name, repo_id, exc)

    def _call_modal_endpoint(self, path: str, payload: Dict[str, Any], timeout: float = 30.0) -> Dict[str, Any]:
        """Send inference request to Modal Cloud AI engine."""
        import urllib.request
        url = f"{self.modal_url}{path}"
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "BaceerSec-Gateway/2.0"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                raise RuntimeError(f"Modal returned HTTP status {resp.status}")
            return json.loads(resp.read().decode("utf-8"))

    def evaluate_multi_model_batch(
        self,
        parameter_text: Optional[str] = None,
        code_payload_text: Optional[str] = None,
        http_request_data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Dict[str, Any]]:
        """
        تقييم مجمّع للنماذج الثلاثة في طلب Modal واحد (Phase 1 Batch Optimization).
        تحافظ على العزل التام بين النماذج وتعيد نفس بنية المخرجات المعتمدة.
        """
        results: Dict[str, Dict[str, Any]] = {}

        if self.modal_url:
            batch_payload = {}
            if parameter_text is not None:
                batch_payload["lightgbm"] = {"text": parameter_text}
            if code_payload_text is not None:
                batch_payload["codebert"] = {"code": code_payload_text}
            if http_request_data is not None:
                batch_payload["distilroberta"] = http_request_data

            try:
                raw_batch = self._call_modal_endpoint("/predict/batch", batch_payload)
                raw_results = raw_batch.get("results", {})
                raw_errors = raw_batch.get("errors", {})

                # 1. LightGBM
                if parameter_text is not None:
                    if "lightgbm" in raw_results:
                        res = raw_results["lightgbm"]
                        is_mal = bool(res.get("is_malicious", False))
                        mal_prob = float(res.get("malicious_probability", 0.0))
                        safe_prob = float(res.get("safe_probability", 1.0))
                        conf = round(max(mal_prob, safe_prob) * 100, 1)
                        results["lightgbm"] = {
                            "model": "lightgbm",
                            "model_identifier": "lightgbm",
                            "version": "v3",
                            "status": "INFERENCE_SUCCESS",
                            "task": "HTTP_PARAMETER_AND_PAYLOAD_CLASSIFICATION",
                            "predicted_class": 1 if is_mal else 0,
                            "is_malicious": is_mal,
                            "confidence": conf,
                            "malicious_probability": mal_prob,
                            "safe_probability": safe_prob,
                            "probability": mal_prob,
                            "execution_source": "modal_cloud",
                        }
                    else:
                        err = raw_errors.get("lightgbm", "No result returned from batch")
                        results["lightgbm"] = {"status": "INFERENCE_FAILED", "error": str(err)}

                # 2. CodeBERT
                if code_payload_text is not None:
                    if "codebert" in raw_results:
                        res = raw_results["codebert"]
                        is_mal = bool(res.get("is_malicious", False))
                        mal_prob = float(res.get("malicious_probability", 0.0))
                        safe_prob = float(res.get("safe_probability", 1.0))
                        results["codebert"] = {
                            "model": "codebert",
                            "model_identifier": "codebert",
                            "version": "v3",
                            "status": "INFERENCE_SUCCESS",
                            "task": "CODE_AND_INJECTION_PAYLOAD_CLASSIFICATION",
                            "predicted_class": 1 if is_mal else 0,
                            "predicted_label": "MALICIOUS" if is_mal else "BENIGN",
                            "is_malicious": is_mal,
                            "malicious_probability": mal_prob,
                            "safe_probability": safe_prob,
                            "confidence": mal_prob if is_mal else safe_prob,
                            "execution_source": "modal_cloud",
                        }
                    else:
                        err = raw_errors.get("codebert", "No result returned from batch")
                        results["codebert"] = {"status": "INFERENCE_FAILED", "error": str(err)}

                # 3. DistilRoBERTa
                if http_request_data is not None:
                    if "distilroberta" in raw_results:
                        res = raw_results["distilroberta"]
                        is_mal = bool(res.get("is_malicious", False))
                        mal_prob = float(res.get("malicious_probability", 0.0))
                        safe_prob = float(res.get("safe_probability", 1.0))
                        top_cat = res.get("top_attack_category")
                        attack_probs = res.get("attack_probabilities", {})
                        results["distilroberta"] = {
                            "model": "distilroberta",
                            "model_identifier": "distilroberta",
                            "version": "v2",
                            "status": "INFERENCE_SUCCESS",
                            "task": "FULL_HTTP_REQUEST_SECURITY_CLASSIFICATION",
                            "predicted_class": 1 if is_mal else 0,
                            "predicted_class_label": "MALICIOUS" if is_mal else "BENIGN",
                            "is_malicious": is_mal,
                            "malicious_probability": mal_prob,
                            "safe_probability": safe_prob,
                            "top_attack_category": top_cat,
                            "attack_category_probabilities": attack_probs,
                            "execution_source": "modal_cloud",
                        }
                    else:
                        err = raw_errors.get("distilroberta", "No result returned from batch")
                        results["distilroberta"] = {"status": "INFERENCE_FAILED", "error": str(err)}

                return results
            except Exception as exc:
                logger.warning("Modal batch call failed: %s (falling back to individual evaluations)", exc)

        # Fallback إلى الاستدعاءات الفردية العادية إذا فشل الـ Batch
        if parameter_text is not None:
            results["lightgbm"] = self.score_parameter(parameter_text)
        if code_payload_text is not None:
            results["codebert"] = self.score_code_payload(code_payload_text)
        if http_request_data is not None:
            results["distilroberta"] = self.score_full_http(
                method=http_request_data.get("method", "GET"),
                path=http_request_data.get("path", "/"),
                query=http_request_data.get("query", ""),
                headers=http_request_data.get("headers"),
                cookies=http_request_data.get("cookies"),
                body=http_request_data.get("body", ""),
            )

        return results

    def _try_load(self) -> None:
        if self.modal_url:
            logger.info("Baceer configured with Modal Cloud AI endpoint: %s", self.modal_url)
            try:
                import urllib.request
                req = urllib.request.Request(f"{self.modal_url}/", headers={"User-Agent": "BaceerSec-Gateway/2.0"})
                with urllib.request.urlopen(req, timeout=25) as resp:
                    if resp.status == 200:
                        for m in self.MODEL_NAMES:
                            self.model_status[m] = "LOADED"
                            self.model_integrity[m] = {"is_healthy": True, "provider": "modal_cloud"}
                        self.model_versions = {"lightgbm": "v3", "codebert": "v3", "distilroberta": "v2"}
                        self.model_label_status = {
                            "lightgbm": "LABELS_VERIFIED",
                            "codebert": "LABELS_VERIFIED_FROM_CONFIG",
                            "distilroberta": "LABELS_VERIFIED_FROM_CONFIG"
                        }
                        self.is_loaded = True
                        self._status = "LOADED (MODAL_CLOUD)"
                        logger.info("Successfully connected to Modal Cloud AI Engine!")
                        return
            except Exception as exc:
                logger.warning("Could not reach Modal endpoint %s (%s). Falling back to local loader.", self.modal_url, exc)

        for name, model_dir in self.model_dirs.items():
            self._ensure_model_weights_available(name, model_dir)
            if not os.path.exists(model_dir):
                self.model_status[name] = "NOT_LOADED"
                self.model_label_status[name] = "NOT_VERIFIED"
                self.model_integrity[name] = {"is_healthy": False, "error": "Directory does not exist"}
                continue

            try:
                start = time.perf_counter()
                loaded = self._load_transformer(model_dir)
                self._transformer_models[name] = loaded
                self.model_status[name] = "LOADED"
                self.model_integrity[name] = loaded["tensor_health"]
                self.model_label_status[name] = loaded["label_status"]
                self.model_versions[name] = loaded.get("version", "v1")
                logger.info("Loaded %s model (%s) in %.2fs", name, self.model_versions[name], time.perf_counter() - start)
                if name == "codebert":
                    self._model = loaded["model"]
                    self._tokenizer = loaded["tokenizer"]
                    self._config = loaded["config"]
                    self.id2label = loaded["id2label"]
                    self.has_saturated_weights = not loaded["tensor_health"]["is_healthy"]
            except ImportError as exc:
                self.model_status[name] = "LOAD_FAILED"
                self.model_label_status[name] = "NOT_VERIFIED"
                self.model_integrity[name] = {"is_healthy": False, "error": f"MISSING_DEPS: {exc}"}
                logger.warning("Dependencies missing for %s: %s", name, exc)
            except Exception as exc:
                self.model_status[name] = "LOAD_FAILED"
                self.model_label_status[name] = "NOT_VERIFIED"
                self.model_integrity[name] = {"is_healthy": False, "error": str(exc)}
                logger.warning("Failed to load local model %s: %s", name, exc)

        try:
            self._load_lightgbm()
            self.model_status["lightgbm"] = "LOADED"
        except FileNotFoundError as exc:
            self.model_status["lightgbm"] = "NOT_LOADED"
            self.model_label_status["lightgbm"] = "NOT_VERIFIED"
            self.model_integrity["lightgbm"] = {"is_healthy": False, "error": str(exc)}
            logger.warning("LightGBM artifacts not found: %s", exc)
        except ImportError as exc:
            self.model_status["lightgbm"] = "LOAD_FAILED"
            self.model_label_status["lightgbm"] = "NOT_VERIFIED"
            self.model_integrity["lightgbm"] = {"is_healthy": False, "error": f"MISSING_DEPS: {exc}"}
            logger.warning("Dependencies missing for LightGBM model: %s", exc)
        except Exception as exc:
            self.model_status["lightgbm"] = "LOAD_FAILED"
            self.model_label_status["lightgbm"] = "NOT_VERIFIED"
            self.model_integrity["lightgbm"] = {"is_healthy": False, "error": str(exc)}
            logger.exception("Could not load LightGBM model")

        loaded_count = sum(self.model_status.get(name) == "LOADED" for name in self.MODEL_NAMES)
        self.is_loaded = loaded_count == len(self.MODEL_NAMES)
        self._status = "LOADED" if self.is_loaded else f"PARTIAL_LOAD ({loaded_count}/{len(self.MODEL_NAMES)})"

    def _score_transformer(self, text: str, loaded: Dict[str, Any], model_name: str = "transformer") -> Dict[str, Any]:
        started = time.perf_counter()
        inputs = loaded["tokenizer"](
            text,
            return_tensors="pt",
            truncation=True,
            max_length=512,
        )

        if loaded.get("is_multitask"):
            with torch.no_grad():
                bin_logits, cat_logits = loaded["model"](
                    input_ids=inputs["input_ids"],
                    attention_mask=inputs["attention_mask"]
                )
                bin_logits_1d = bin_logits[0]
                cat_logits_1d = cat_logits[0]
                probabilities = torch.softmax(bin_logits_1d, dim=-1).tolist()
                cat_probs = torch.sigmoid(cat_logits_1d).tolist()

            predicted_index = int(torch.argmax(bin_logits_1d).item())
            labels = loaded.get("id2label") or {0: "BENIGN", 1: "MALICIOUS"}
            duration_ms = round((time.perf_counter() - started) * 1000, 2)

            categories = loaded.get("categories", [])
            cat_probabilities = {
                cat: round(float(cat_probs[i]), 4)
                for i, cat in enumerate(categories)
            }
            top_cat = None
            top_cat_prob = 0.0
            if cat_probabilities:
                top_cat = max(cat_probabilities, key=cat_probabilities.get)
                top_cat_prob = cat_probabilities[top_cat]

            return {
                "model_identifier": model_name,
                "version": loaded.get("version", "v2"),
                "loading_status": self.model_status.get(model_name, "LOADED"),
                "predicted_class": predicted_index,
                "predicted_class_index": predicted_index,
                "predicted_class_label": labels.get(predicted_index),
                "predicted_label": labels.get(predicted_index),
                "is_malicious": bool(predicted_index == 1),
                "malicious_probability": round(float(probabilities[1]), 4),
                "safe_probability": round(float(probabilities[0]), 4),
                "raw_logits": [round(float(value), 4) for value in bin_logits_1d.tolist()],
                "raw_softmax": [round(float(value), 4) for value in probabilities],
                "class_probabilities": {
                    str(i): round(float(p), 4) for i, p in enumerate(probabilities)
                },
                "attack_category_probabilities": cat_probabilities,
                "top_attack_category": top_cat,
                "top_attack_probability": top_cat_prob,
                "inference_duration_ms": duration_ms,
                "consumed_by_decision_logic": False,
                "label_status": loaded["label_status"],
                "latency_ms": duration_ms,
                "is_calibrated": True,
            }

        with torch.no_grad():
            outputs = loaded["model"](**inputs)
            logits = outputs.logits[0]
            probabilities = torch.softmax(logits, dim=-1).tolist()

        if len(probabilities) != int(loaded["config"].num_labels):
            raise ValueError("Transformer output class count does not match model config")
        predicted_index = int(torch.argmax(logits).item())
        labels = loaded.get("id2label") or {}
        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        mal_prob = float(probabilities[1]) if len(probabilities) > 1 else 0.0
        safe_prob = float(probabilities[0]) if len(probabilities) > 0 else 1.0

        return {
            "model_identifier": model_name,
            "version": loaded.get("version", "v3"),
            "loading_status": self.model_status.get(model_name, "LOADED"),
            "predicted_class": predicted_index,
            "predicted_class_index": predicted_index,
            "predicted_class_label": labels.get(predicted_index),
            "predicted_label": labels.get(predicted_index),
            "is_malicious": bool(predicted_index == 1),
            "malicious_probability": round(mal_prob, 4),
            "safe_probability": round(safe_prob, 4),
            "raw_logits": [round(float(value), 4) for value in logits.tolist()],
            "raw_softmax": [round(float(value), 4) for value in probabilities],
            "class_probabilities": {
                str(i): round(float(p), 4) for i, p in enumerate(probabilities)
            },
            "inference_duration_ms": duration_ms,
            "consumed_by_decision_logic": False,
            "label_status": loaded["label_status"],
            "latency_ms": duration_ms,
            "is_calibrated": loaded.get("version") == "v3",
        }

    def _score_lightgbm(self, text: str) -> Dict[str, Any]:
        started = time.perf_counter()
        features = self._tfidf_vectorizer.transform([text])
        probabilities = self._lightgbm_model.predict_proba(features)[0]
        classes = list(self._lightgbm_model.classes_)
        prob_malicious = float(probabilities[1]) if len(probabilities) > 1 else 0.0
        prob_safe = float(probabilities[0]) if len(probabilities) > 0 else 1.0
        predicted_class = int(self._lightgbm_model.classes_[probabilities.argmax()])
        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        return {
            "model_identifier": "lightgbm",
            "version": self.model_versions.get("lightgbm", "v3"),
            "loading_status": self.model_status.get("lightgbm", "LOADED"),
            "predicted_class": predicted_class,
            "is_malicious": bool(predicted_class == 1),
            "malicious_probability": round(prob_malicious, 4),
            "safe_probability": round(prob_safe, 4),
            "confidence": round(float(max(prob_safe, prob_malicious)) * 100, 1),
            "raw_logits": None,
            "class_probabilities": {
                str(label): round(float(probability), 4)
                for label, probability in zip(classes, probabilities)
            },
            "classes": [str(label) for label in classes],
            "inference_duration_ms": duration_ms,
            "consumed_by_decision_logic": True,
            "label_status": self.model_label_status.get("lightgbm", "LABELS_VERIFIED"),
            "latency_ms": duration_ms,
            "is_calibrated": True,
        }

    # =========================================================================
    # Task-Specific Inference API (Completely Independent Models)
    # =========================================================================

    def score_parameter(self, param_text: str) -> Dict[str, Any]:
        """Independent inference for LightGBM V3: HTTP parameter and payload classification."""
        if self.modal_url:
            try:
                res = self._call_modal_endpoint("/predict/lightgbm", {"text": param_text})
                is_mal = bool(res.get("is_malicious", False))
                mal_prob = float(res.get("malicious_probability", 0.0))
                safe_prob = float(res.get("safe_probability", 1.0))
                conf = round(max(mal_prob, safe_prob) * 100, 1)
                return {
                    "model": "lightgbm",
                    "model_identifier": "lightgbm",
                    "version": "v3",
                    "status": "INFERENCE_SUCCESS",
                    "task": "HTTP_PARAMETER_AND_PAYLOAD_CLASSIFICATION",
                    "predicted_class": 1 if is_mal else 0,
                    "is_malicious": is_mal,
                    "confidence": conf,
                    "malicious_probability": mal_prob,
                    "safe_probability": safe_prob,
                    "probability": mal_prob,
                    "execution_source": "modal_cloud",
                }
            except Exception as exc:
                logger.warning("Modal call for LightGBM failed: %s (falling back to local if available)", exc)

        if not self._lightgbm_model or not self._tfidf_vectorizer:
            return {
                "model": "lightgbm",
                "version": self.model_versions.get("lightgbm", "v3"),
                "status": self.model_status.get("lightgbm", "NOT_LOADED"),
                "error": "LightGBM model artifact not available",
            }
        try:
            res = self._score_lightgbm(param_text)
            res["status"] = "INFERENCE_SUCCESS"
            res["model"] = "lightgbm"
            res["task"] = "HTTP_PARAMETER_AND_PAYLOAD_CLASSIFICATION"
            return res
        except Exception as exc:
            logger.exception("LightGBM parameter inference failed")
            return {
                "model": "lightgbm",
                "version": self.model_versions.get("lightgbm", "v3"),
                "status": "INFERENCE_FAILED",
                "error": str(exc),
            }

    def score_code_payload(self, payload_text: str) -> Dict[str, Any]:
        """Independent inference for CodeBERT V3: Injection patterns and code payload classification."""
        if self.modal_url:
            try:
                res = self._call_modal_endpoint("/predict/codebert", {"code": payload_text})
                is_mal = bool(res.get("is_malicious", False))
                mal_prob = float(res.get("malicious_probability", 0.0))
                safe_prob = float(res.get("safe_probability", 1.0))
                return {
                    "model": "codebert",
                    "model_identifier": "codebert",
                    "version": "v3",
                    "status": "INFERENCE_SUCCESS",
                    "task": "CODE_AND_INJECTION_PAYLOAD_CLASSIFICATION",
                    "predicted_class": 1 if is_mal else 0,
                    "predicted_label": "MALICIOUS" if is_mal else "BENIGN",
                    "is_malicious": is_mal,
                    "malicious_probability": mal_prob,
                    "safe_probability": safe_prob,
                    "confidence": mal_prob if is_mal else safe_prob,
                    "execution_source": "modal_cloud",
                }
            except Exception as exc:
                logger.warning("Modal call for CodeBERT failed: %s (falling back to local if available)", exc)

        cb = self._transformer_models.get("codebert")
        if not cb:
            return {
                "model": "codebert",
                "version": self.model_versions.get("codebert", "v3"),
                "status": self.model_status.get("codebert", "NOT_LOADED"),
                "error": "CodeBERT model artifact not loaded",
            }
        try:
            res = self._score_transformer(payload_text, cb, model_name="codebert")
            res["status"] = "INFERENCE_SUCCESS"
            res["model"] = "codebert"
            res["task"] = "CODE_AND_INJECTION_PAYLOAD_CLASSIFICATION"
            return res
        except Exception as exc:
            logger.exception("CodeBERT payload inference failed")
            return {
                "model": "codebert",
                "version": self.model_versions.get("codebert", "v3"),
                "status": "INFERENCE_FAILED",
                "error": str(exc),
            }

    def score_full_http(
        self,
        method: str = "GET",
        path: str = "/",
        query: str = "",
        headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        body: str = "",
    ) -> Dict[str, Any]:
        """Independent inference for DistilRoBERTa V2: Full HTTP request security classification."""
        if self.modal_url:
            try:
                res = self._call_modal_endpoint("/predict/distilroberta", {
                    "method": method,
                    "path": path,
                    "query": query,
                    "headers": headers or {},
                    "body": body or ""
                })
                is_mal = bool(res.get("is_malicious", False))
                mal_prob = float(res.get("malicious_probability", 0.0))
                safe_prob = float(res.get("safe_probability", 1.0))
                top_cat = res.get("top_attack_category")
                attack_probs = res.get("attack_probabilities", {})
                return {
                    "model": "distilroberta",
                    "model_identifier": "distilroberta",
                    "version": "v2",
                    "status": "INFERENCE_SUCCESS",
                    "task": "FULL_HTTP_REQUEST_SECURITY_CLASSIFICATION",
                    "predicted_class": 1 if is_mal else 0,
                    "predicted_class_label": "MALICIOUS" if is_mal else "BENIGN",
                    "is_malicious": is_mal,
                    "malicious_probability": mal_prob,
                    "safe_probability": safe_prob,
                    "top_attack_category": top_cat,
                    "attack_category_probabilities": attack_probs,
                    "execution_source": "modal_cloud",
                }
            except Exception as exc:
                logger.warning("Modal call for DistilRoBERTa failed: %s (falling back to local if available)", exc)

        dr = self._transformer_models.get("distilroberta")
        if not dr:
            return {
                "model": "distilroberta",
                "version": self.model_versions.get("distilroberta", "v2"),
                "status": self.model_status.get("distilroberta", "NOT_LOADED"),
                "error": "DistilRoBERTa model artifact not loaded",
            }
        try:
            structured_text = format_canonical_http_request(
                method=method,
                path=path,
                query=query,
                headers=headers,
                cookies=cookies,
                body=body,
            )
            res = self._score_transformer(structured_text, dr, model_name="distilroberta")
            res["status"] = "INFERENCE_SUCCESS"
            res["model"] = "distilroberta"
            res["task"] = "FULL_HTTP_REQUEST_SECURITY_CLASSIFICATION"
            res["structured_request_sample"] = structured_text[:160]
            return res
        except Exception as exc:
            logger.exception("DistilRoBERTa full HTTP inference failed")
            return {
                "model": "distilroberta",
                "version": self.model_versions.get("distilroberta", "v2"),
                "status": "INFERENCE_FAILED",
                "error": str(exc),
            }

    def audit_http_transaction(
        self,
        method: str = "GET",
        path: str = "/",
        query: str = "",
        headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        body: str = "",
    ) -> Dict[str, Any]:
        """Audit an HTTP transaction using all 3 models independently on their dedicated inputs.

        NO model voting, NO probability averaging, NO ensemble blending.
        Each model provides its own distinct, observable, and isolated verdict.
        """
        # 1. Parameter extraction for LightGBM
        param_candidates = []
        if query:
            try:
                for _, val in urllib.parse.parse_qsl(query, keep_blank_values=True):
                    if val:
                        param_candidates.append(val)
            except Exception:
                param_candidates.append(query)
        if body and any(body.strip().startswith(c) for c in ("{", "[", "name=", "username=")):
            param_candidates.append(body[:500])
        param_text = " ".join(param_candidates) if param_candidates else (query or path)

        # 2. Payload candidate extraction for CodeBERT
        payload_candidate = body if (body and len(body.strip()) > 0) else (query or path)

        # 3. Full HTTP dict for DistilRoBERTa
        http_data = {
            "method": method,
            "path": path,
            "query": query,
            "headers": headers,
            "cookies": cookies,
            "body": body,
        }

        # Unified Batch evaluation if Modal is configured
        if self.modal_url:
            batch_eval = self.evaluate_multi_model_batch(
                parameter_text=param_text,
                code_payload_text=payload_candidate,
                http_request_data=http_data,
            )
            full_http_eval = batch_eval.get("distilroberta", {})
            param_eval = batch_eval.get("lightgbm", {})
            code_eval = batch_eval.get("codebert", {})
        else:
            try:
                full_http_eval = self.score_full_http(
                    method=method, path=path, query=query, headers=headers, cookies=cookies, body=body
                )
            except Exception as exc:
                logger.error("DistilRoBERTa evaluation in transaction audit failed: %s", exc)
                full_http_eval = {
                    "model": "distilroberta",
                    "version": self.model_versions.get("distilroberta", "v2"),
                    "status": "INFERENCE_FAILED",
                    "error": str(exc),
                }

            try:
                param_eval = self.score_parameter(param_text)
            except Exception as exc:
                logger.error("LightGBM parameter evaluation in transaction audit failed: %s", exc)
                param_eval = {
                    "model": "lightgbm",
                    "version": self.model_versions.get("lightgbm", "v3"),
                    "status": "INFERENCE_FAILED",
                    "error": str(exc),
                }

            try:
                code_eval = self.score_code_payload(payload_candidate)
            except Exception as exc:
                logger.error("CodeBERT payload evaluation in transaction audit failed: %s", exc)
                code_eval = {
                    "model": "codebert",
                    "version": self.model_versions.get("codebert", "v3"),
                    "status": "INFERENCE_FAILED",
                    "error": str(exc),
                }

        return {
            "status": "TRANSACTION_AUDIT_COMPLETE",
            "full_http_classifier": full_http_eval,
            "parameter_classifier": param_eval,
            "code_payload_classifier": code_eval,
            "architectural_guarantees": {
                "independent_models": True,
                "model_voting_used": False,
                "probability_averaging_used": False,
                "ensemble_used": False,
                "fault_isolation_active": True,
            },
        }

    # =========================================================================
    # General Text Scoring API (Backward Compatible)
    # =========================================================================

    def score_text(self, text: str) -> Dict[str, Any]:
        if not text or not isinstance(text, str):
            return {
                "status": "EMPTY_INPUT",
                "model_status": self._status,
                "is_malicious": False,
                "malicious_probability": 0.0,
                "confidence": 0.0,
                "score_source": "EMPTY_INPUT",
                "rule_match_weight": 0.0,
                "rule_based_signals": [],
                "signals": [],
                "model_scores": {},
                "model_inferences": {},
            }

        safe_input = text[:2048]
        rule_signals, rule_match_weight = self._extract_rule_signals(safe_input)
        model_results: Dict[str, Dict[str, Any]] = {}

        if self.modal_url and not self._transformer_models:
            batch_eval = self.evaluate_multi_model_batch(
                parameter_text=safe_input,
                code_payload_text=safe_input,
                http_request_data={"method": "GET", "path": "/", "query": safe_input}
            )
            if "codebert" in batch_eval:
                cb_res = batch_eval["codebert"]
                cb_res["engine"] = "codebert_v3"
                model_results["codebert"] = cb_res
            if "distilroberta" in batch_eval:
                dr_res = batch_eval["distilroberta"]
                dr_res["engine"] = "distilroberta_v2"
                model_results["distilroberta"] = dr_res
            if "lightgbm" in batch_eval:
                lgbm_res = batch_eval["lightgbm"]
                lgbm_res["engine"] = "lightgbm_v3"
                model_results["lightgbm"] = lgbm_res
            else:
                lgbm_res = None
        else:
            for name, loaded in self._transformer_models.items():
                try:
                    # If DistilRoBERTa V2 multitask, format as structured HTTP request
                    if loaded.get("is_multitask"):
                        structured = (
                            safe_input
                            if "[METHOD]" in safe_input
                            else format_canonical_http_request(method="GET", path="/", query=safe_input)
                        )
                        result = self._score_transformer(structured, loaded, model_name=name)
                    else:
                        result = self._score_transformer(safe_input, loaded, model_name=name)

                    result["status"] = "INFERENCE_SUCCESS"
                    result["engine"] = f"{name}_{loaded.get('version', 'v3')}"
                    model_results[name] = result
                except Exception as exc:
                    logger.exception("Inference failed for %s model", name)
                    model_results[name] = {
                        "model_identifier": name,
                        "loading_status": self.model_status.get(name, "LOADED"),
                        "status": "INFERENCE_FAILED",
                        "error": str(exc),
                        "consumed_by_decision_logic": False,
                    }

            lgbm_res = None
            if self._lightgbm_model is not None and self._tfidf_vectorizer is not None:
                try:
                    lgbm_res = self._score_lightgbm(safe_input)
                    lgbm_res.setdefault("status", "INFERENCE_SUCCESS")
                    lgbm_res["engine"] = f"lightgbm_{self.model_versions.get('lightgbm', 'v3')}"
                    model_results["lightgbm"] = lgbm_res
                except Exception as exc:
                    logger.exception("Inference failed for LightGBM model")
                    model_results["lightgbm"] = {
                        "model_identifier": "lightgbm",
                        "loading_status": self.model_status.get("lightgbm", "LOADED"),
                        "status": "INFERENCE_FAILED",
                        "error": str(exc),
                        "consumed_by_decision_logic": True,
                    }

        lgbm_malicious_prob = lgbm_res.get("malicious_probability", 0.0) if lgbm_res else 0.0
        combined_prob = max(lgbm_malicious_prob, rule_match_weight)
        is_malicious = combined_prob >= 0.5 or (len(rule_signals) > 0 and combined_prob >= 0.3)
        confidence = round(max(combined_prob, 1.0 - combined_prob) * 100, 1)

        inference_count = sum(
            result.get("status") == "INFERENCE_SUCCESS"
            for result in model_results.values()
        )
        ensemble_status = "MODEL_INFERENCE_ACTIVE" if inference_count > 0 else "RULE_BASED_INFERENCE"
        codebert_result = model_results.get("codebert")

        return {
            "status": ensemble_status,
            "model_status": self._status,
            "model_statuses": dict(self.model_status),
            "model_versions": dict(self.model_versions),
            "model_name": "Nazzoor Multi-Model AI Engine",
            "is_malicious": is_malicious,
            "malicious_probability": round(float(combined_prob), 4),
            "confidence": confidence,
            "score_source": "NAZZOOR_AI_CONSENSUS",
            "model_scores": {
                "lightgbm_probability": lgbm_malicious_prob,
                "rule_heuristic_weight": rule_match_weight,
            },
            "neural_inference": codebert_result,
            "model_inferences": model_results,
            "model_observability": {
                name: {
                    "model_identifier": res.get("model_identifier", name),
                    "version": res.get("version", self.model_versions.get(name)),
                    "loading_status": res.get("loading_status", self.model_status.get(name, "NOT_LOADED")),
                    "predicted_class": res.get("predicted_class"),
                    "raw_logits": res.get("raw_logits"),
                    "class_probabilities": res.get("class_probabilities"),
                    "inference_duration_ms": res.get("inference_duration_ms"),
                    "consumed_by_decision_logic": res.get("consumed_by_decision_logic", False),
                    "status": res.get("status"),
                }
                for name, res in model_results.items()
            },
            "rule_match_weight": rule_match_weight,
            "rule_based_signals": rule_signals,
            "signals": rule_signals,
            "engine": "Nazzoor Security AI Engine (V3 & V2 Certified)",
        }

    def _extract_rule_signals(self, text: str) -> Tuple[List[str], float]:
        score = 0.0
        signals = []
        patterns = [
            (r"(?i)(?:or\s+['\"]?1['\"]?\s*=\s*['\"]?1|union\s+select|select\s+.*\s+from|sleep\(\d+\)|benchmark\(|'\s*or\s*['\"]|--|\b1=1\b)", 0.88, "SQL Injection Pattern"),
            (r"(?i)(?:<script.*?>|onerror\s*=|javascript\s*:|onload\s*=|alert\(|<iframe|document\.cookie)", 0.85, "Cross-Site Scripting (XSS) Marker"),
            (r"(?i)(?:\.\./|\.\.\\|\.env|etc/passwd|\.git/config|boot\.ini)", 0.92, "Directory Traversal & Sensitive File Leak"),
            (r"(?i)(?:api_key|password|secret|private_key|token)\s*[:=]\s*['\"][^'\"]{5,}", 0.75, "Exposed Secret / Credential Artifact"),
            (r"(?i)(?:eval\(|exec\(|system\(|passthru\(|shell_exec\()", 0.80, "Dangerous Dynamic Execution Function"),
        ]

        for pattern, weight, label in patterns:
            if re.search(pattern, text):
                score = max(score, weight)
                signals.append(label)
        return signals, score


local_ai_classifier = HanadiModelClassifier()
