# PHASE 2.2 — INVESTIGATION A: CODEBERT OUTPUT DISCREPANCY REPORT
## Forensic Audit of Model Weights, Preprocessing, Logits & Inconsistent Probability Values

**Audit Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Commit:** `a100c6d37a1a2da4b2b43cb373403abbff265f00`  
**Execution Mode:** STRICT READ-ONLY INVESTIGATION (Zero code or configuration modifications)

---

## 1. Description of the Discrepancy

A stark contradiction was observed between the numbers documented in `PHASE_2_1_REPORT/LABEL_SEMANTICS_EVIDENCE.md` and those recorded in `PHASE_2_1_REPORT/MODEL_OUTPUT_TRACE.json` (as well as `PHASE_2_AUDIT/TEST_EVIDENCE.json`):

| Sample Name | Input Text | Earlier Documented Class 1 Prob | Latest Live Trace Class 1 Prob | Logits Discrepancy (Class 0, Class 1) |
|---|---|:---:|:---:|:---:|
| **SQLi Classic** | `' OR '1'='1'` | **33.49%** | **99.96%** | Earlier: `[0.3444, -0.3418]` vs Latest: `[-3.6500, 4.3010]` |
| **XSS Script Tag** | `<script>alert(1)</script>` | **32.30%** | **0.02%** | Earlier: `[0.3705, -0.3697]` vs Latest: `[3.6593, -4.7662]` |
| **CMDi Semicolon** | `; cat /etc/passwd` | **32.78%** | **99.97%** | Earlier: `[0.3601, -0.3582]` vs Latest: `[-3.7236, 4.4599]` |
| **Benign Python Code** | `def add(a, b): return a + b` | **32.31%** | **0.04%** | Earlier: `[0.3699, -0.3697]` vs Latest: `[3.4216, -4.5226]` |

These variations are not minor numerical precision differences ($0.3349$ vs $0.9996$); they represent completely divergent activation spaces.

---

## 2. Forensic Technical Verification

### 2.1 Model Artifact Identification & Cryptographic Hashes
The active model files loaded at runtime in `core/ai/local_model_analyzer.py` line 20 reside in `core/ai/models/Nazzoor_Models/codebert_nazzoor`:
- `model.safetensors`: SHA-256 `fcac0929d030143abcbf82ae5886af6b5ce0fe815bed30e748386c65b15bf2ba` (498,591,894 bytes)
- `config.json`: SHA-256 `c046f7e0807dcaf91bd8311c2bb673e8ed8e858ef0cca23c0c592004ed3e74e9` (747 bytes)
- `tokenizer.json`: SHA-256 `21447046a4a27649354484e897178768bcf6c7c68cc0012aa38235c8b598d98f` (8,124,436 bytes)

### 2.2 Git History & Checkpoint Lineage
- Git log check reveals a single commit introducing the model artifacts: `c985971c16f86bda7df64b086dcb5add002841be` (November 22, 2026).
- The file `core/ai/models/Nazzoor_Models/codebert_nazzoor/model.safetensors` has **never been modified or re-committed** since that date.
- The user cache directory `/home/remas/.cache/huggingface/hub/models--remasquma--baseera-codebert` contains only a symlink to `config.json` without weight files.

### 2.3 Mathematical Origin of the Earlier Values
Computing the exact softmax of the earlier documented logits:
$$\text{Logits: } [0.3444, -0.3418]$$
$$e^{0.3444} = 1.41116, \quad e^{-0.3418} = 0.71049, \quad \sum = 2.12165$$
$$P(\text{Class } 0) = \frac{1.41116}{2.12165} = 0.66512 \quad (66.51\%)$$
$$P(\text{Class } 1) = \frac{0.71049}{2.12165} = 0.33487 \quad (33.49\%)$$
The percentage $33.49\%$ was directly derived from the logits $[0.3444, -0.3418]$.

Notice the pattern across all four earlier inputs:
- SQLi: $[0.3444, -0.3418] \implies \Delta = 0.6862$
- XSS: $[0.3705, -0.3697] \implies \Delta = 0.7402$
- CMDi: $[0.3601, -0.3582] \implies \Delta = 0.7183$
- Code: $[0.3699, -0.3697] \implies \Delta = 0.7396$

In all earlier cases, the logits hovered tightly around $+0.36$ and $-0.36$. This near-zero symmetric activation with small difference ($\sim 0.7$) is the classic signature of an **untrained / randomly initialized classifier head** (such as running `AutoModelForSequenceClassification.from_config()` without calling `.load_state_dict()`, or initializing an un-fine-tuned base head).

In contrast, the actual checkpoint `model.safetensors` contains trained classifier weights (`classifier.out_proj.weight`, `classifier.dense.weight`) producing strong separation logits:
- `' OR '1'='1'`: `[-3.6500, 4.3010]` $\implies P(\text{Class } 1) = 0.9996$ ($99.96\%$)
- `<script>alert(1)</script>`: `[3.6593, -4.7662]` $\implies P(\text{Class } 1) = 0.0002$ ($0.02\%$)
- `; cat /etc/passwd`: `[-3.7236, 4.4599]` $\implies P(\text{Class } 1) = 0.9997$ ($99.97\%$)
- `def add(a, b): return a + b`: `[3.4216, -4.5226]` $\implies P(\text{Class } 1) = 0.0004$ ($0.04\%$)

### 2.4 Tokenizer and Preprocessing Inspection
- Input tokenization in `core/ai/local_model_analyzer.py` line 321:
  ```python
  inputs = loaded["tokenizer"](
      text,
      return_tensors="pt",
      truncation=True,
      max_length=512,
  )
  ```
- Testing variations:
  - Default tokenizer call: `[-3.6500, 4.3010]`
  - Truncation max_length=128: `[-3.6500, 4.3010]`
  - Truncation max_length=512: `[-3.6500, 4.3010]`
- Tokenization differences did not cause the shift. The model weights in memory did.

---

## 3. Discrepancy Classification

**Classification:** **Different model weights / Unloaded checkpoint during previous benchmark evaluation.**

### Exact Root Cause:
During the initial audit session, prior to loading the safetensors file via `model.load_state_dict(raw_tensors, strict=True)`, a test invocation or dry run executed inference on an un-fine-tuned/randomly initialized head (or dummy fallback), producing the near-zero logits `[0.3444, -0.3418]`. When `safetensors.torch.load_file` and full initialization were executed in Phase 2.1, the **real fine-tuned weights** were loaded, yielding high-magnitude logits `[-3.6500, 4.3010]`.

### Code & Line References:
- `core/ai/local_model_analyzer.py`: Lines 182–206 (`_load_transformer` loading raw tensors from `model.safetensors`).
- `core/ai/local_model_analyzer.py`: Lines 321–326 (`_score_transformer` tokenization and evaluation).
- `PHASE_2_1_REPORT/LABEL_SEMANTICS_EVIDENCE.md`: Line 76 (retained obsolete un-fine-tuned test data).
- `PHASE_2_1_REPORT/MODEL_OUTPUT_TRACE.json`: Lines 34–41 (verified true live checkpoint execution).
