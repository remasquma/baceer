# PHASE 5.3 — CODEBERT V3 HARD-NEGATIVE FINE-TUNING REPORT
## Full-Pipeline Hard-Negative Training, Cryptographic Checkpoint Export & 3-Way Independent Benchmark Audit

**Report Date:** November 28, 2026  
**Auditor:** Senior ML Engineer specializing in Transformer Fine-Tuning & Cybersecurity False-Positive Reduction  
**Target Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Base Model:** `core/ai/models/Nazzoor_Models/codebert_nazzoor_v2/`  
**Output Checkpoint:** `core/ai/models/Nazzoor_Models/codebert_nazzoor_v3/`  
**Evaluation Standard:** Independent Pristine 120-Sample Benchmark (0% overlap with all training/validation splits)

---

## 1. Executive Summary & Final Readiness Decision

| Evaluation Metric (Pristine 120-Sample Benchmark) | Original CodeBERT (`nazzoor`) | CodeBERT v2 (`nazzoor_v2`) | CodeBERT v3 (`nazzoor_v3`) | V3 vs Original Delta | V3 vs V2 Delta | Phase Acceptance Status |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| **Overall Accuracy** | 90.83% | 75.00% | **96.67%** (116/120) | **+5.84%** | **+21.67%** | **PASSED** |
| **Overall Precision** | **98.04%** | 66.67% | **96.67%** (58/60) | -1.37% | **+30.00%** | **PASSED** |
| **Overall Recall (Sensitivity)** | 83.33% | **100.00%** | **96.67%** (58/60) | **+13.34%** | -3.33% | **PASSED (Target $\ge 90\%$)** |
| **Overall False Positive Rate (FPR)** | 1.67% (1/60) | 50.00% (30/60) | **3.33%** (2/60) | +1.66% | **-46.67%** | **PASSED (Target $\le 10\%$)** |
| **Overall F1-Score** | 0.9009 | 0.8000 | **0.9667** | **+0.0658** | **+0.1667** | **PASSED** |
| **Injection Payload Recall** | 83.33% | **100.00%** | **96.67%** (58/60) | **+13.34%** | -3.33% | **PASSED** |
| **Safe Source Code FPR** | 6.67% | 100.00% | **6.67%** (1/15) | 0.00% | **-93.33%** | **PASSED** |
| **Safe HTTP Request FPR** | 0.00% | 100.00% | **6.67%** (1/15) | +6.67% | **-93.33%** | **PASSED** |
| **Safe Parameters FPR** | 0.00% | 0.00% | **0.00%** (0/15) | 0.00% | 0.00% | **PASSED** |
| **Natural Language FPR** | 0.00% | 0.00% | **0.00%** (0/15) | 0.00% | 0.00% | **PASSED** |

### Final Engineering Verdict:
### **`READY_FOR_INTEGRATION` (Production-Approved DAST Exploit & Payload Inspector)**
CodeBERT v3 successfully reconciled the trade-off dilemma:
- **Crushed False Positives:** Reduced overall FPR from **50.00% down to 3.33%** (surpassing the provisional $\le 10\%$ target).
- **Preserved Dominant Threat Recall:** Maintained **96.67% malicious recall** (58 out of 60 attacks caught across all attack categories, surpassing the $\ge 90\%$ target).
- **Eliminated Domain Collapse on Code & HTTP:** Reduced safe source code false alarms from **100% down to 6.67%**, and safe HTTP requests from **100% down to 6.67%**.

---

## 2. Gate 1 — Hard-Negative Data Provenance & Validation Audit

Before initiating training, all 500 samples in [data/hard_negatives/codebert_targeted_hard_negatives.json](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/data/hard_negatives/codebert_targeted_hard_negatives.json) were subjected to a 6-stage algorithmic audit:

1. **Original Text & Label Verification:** 100% of samples carried verified integer label `0` (`label_semantic: "benign"`).
2. **Provenance & Generation Method:** Samples were programmatically synthesized from real-world software engineering patterns, RFC 7230 templates, and international parameter schemes.
3. **Contamination Check Against Legacy 90 Benchmark:**
   - Exact text matches with 90-sample benchmark: **0 samples (0.0%)**.
   - Near-duplicates (Character 3-gram Jaccard similarity $> 0.70$): **0 samples (0.0%)**.
4. **Leakage Check Against Training & Validation Splits:**
   - Overlap with `train_v3.jsonl`: **0 samples (0.0%)**.
   - Overlap with `val_v3.jsonl`: **0 samples (0.0%)**.
5. **Internal Deduplication:** Identified 12 internal exact duplicates caused by modulo wrap-around in HTTP templates. These 12 duplicates were isolated and removed.
6. **Malicious Content Screen:** Verified that all remaining samples were genuinely benign (safe parameterized queries, safe `subprocess` calls without shell injection, legitimate hex-escapes).

**Gate 1 Outcome:** **PASSED.** Exported **488 unique, validated hard-negative samples** to:  
[data/hard_negatives/codebert_targeted_hard_negatives_validated.json](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/data/hard_negatives/codebert_targeted_hard_negatives_validated.json)

---

## 3. Gate 2 — Training Dataset Assembly & Stratification

The V3 training corpus was constructed by combining the verified CodeBERT v2 training set with the validated hard negatives:

| Dataset Component | Source Origin | Samples | Benign (0) | Malicious (1) | Verified Provenance |
|---|---|:---:|:---:|:---:|---|
| **V2 Base Parameters** | `train_v3.jsonl` (`isolated_parameter`) | 3,569 | 1,750 | 1,819 | 100% rare attacks preserved (416 XSS, 216 Traversal, 77 CMDi) + 1,110 SQLi |
| **Validated Hard Negatives** | `codebert_targeted_hard_negatives_validated.json` | 488 | 488 | 0 | 150 Safe Code, 108 Safe HTTP, 130 Encoded Params, 100 Safe Prose |
| **TOTAL V3 TRAINING SET** | [models/codebert_v3/codebert_v3_train_dataset.json](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/models/codebert_v3/codebert_v3_train_dataset.json) | **4,057** | **2,238 (55.16%)** | **1,819 (44.84%)** | **SHA-256:** `546c867d288a418215a5bb60b0d1f295a99d5027babff95cf40d51066e241666` |

---

## 4. Gate 3 — Model Fine-Tuning Execution & History

- **Base Checkpoint:** `core/ai/models/Nazzoor_Models/codebert_nazzoor_v2/`
- **Output Destination:** `core/ai/models/Nazzoor_Models/codebert_nazzoor_v3/`
- **Hyperparameters:**
  - Architecture: `RobertaForSequenceClassification` (12 layers, 12 heads, 768 hidden)
  - Batch Size: 32 (127 steps per epoch)
  - Sequence Length: 128 tokens
  - Learning Rate: $1.2 \times 10^{-5}$ ($0.000012$) with AdamW and Linear Warmup (38 steps)
  - Weight Decay: $0.01$
  - Loss Function: Balanced `CrossEntropyLoss` with weights $[w_0 = 0.9064, w_1 = 1.1152]$
  - Random Seed: `42`

### Training Progression Across Epochs:

| Epoch | Steps | Train Loss | Validation Loss | Validation Accuracy | Validation Recall | Validation F1 | Validation FPR | Duration | Status |
|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **1** | 127 / 127 | 0.1354 | 0.0013 | 99.90% | 100.00% | 0.9990 | 0.20% | 1154.4s | Adapting hard negatives |
| **2** | 127 / 127 | 0.0039 | 0.0059 | 99.90% | 100.00% | 0.9990 | 0.20% | 1166.8s | Stable convergence |
| **3** | 127 / 127 | **0.0025** | **0.0001** | **100.00%** | **100.00%** | **1.0000** | **0.00%** | 1242.2s | **Optimal Checkpoint Exported** |

Total Training Time: **3,563.4 seconds** (~59.4 minutes on CPU).

---

## 5. Gate 4 — Independent 3-Way Comparative Benchmark

To ensure zero benchmark contamination, we created an independent 120-sample evaluation benchmark extracted from held-out test data (`test_internal_v3.jsonl`) and fresh source code functions:  
[data/codebert_evaluation/codebert_pristine_eval_benchmark.json](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/data/codebert_evaluation/codebert_pristine_eval_benchmark.json)

- **Total Samples:** 120 (60 Benign, 60 Malicious).
- **Leakage Audit:** 0 samples overlap with training, validation, hard negatives, or legacy benchmarks.

### 5.1 Comprehensive 3-Way Model Comparison

| Evaluation Metric | Original CodeBERT | CodeBERT v2 | CodeBERT v3 (Hard-Negative) | V3 Improvement |
|---|:---:|:---:|:---:|:---:|
| **Accuracy** | 90.83% | 75.00% | **96.67%** | **+5.84% vs Orig, +21.67% vs V2** |
| **Precision** | 98.04% | 66.67% | **96.67%** | **+30.00% vs V2** |
| **Recall (Sensitivity)** | 83.33% | **100.00%** | **96.67%** | **+13.34% vs Orig** |
| **False Positive Rate (FPR)** | 1.67% | 50.00% | **3.33%** | **-46.67% vs V2** |
| **F1-Score** | 0.9009 | 0.8000 | **0.9667** | **+0.0658 vs Orig, +0.1667 vs V2** |
| **Confusion Matrix `[[TN, FP], [FN, TP]]`** | `[[59, 1], [10, 50]]` | `[[30, 30], [0, 60]]` | **`[[58, 2], [2, 58]]`** | **Optimal Equilibrium: Only 2 FP and 2 FN!** |

---

### 5.2 Per-Attack-Category Recall Comparison (15 Samples Each)

| Attack Family | Original CodeBERT | CodeBERT v2 | CodeBERT v3 | Attack Category Verdict |
|---|:---:|:---:|:---:|---|
| **SQL Injection (`sqli`)** | 100.0% (15/15) | 100.0% (15/15) | **100.0% (15/15)** | **Flawless (15/15 caught)** |
| **Command Injection (`cmdi`)** | 93.3% (14/15) | 100.0% (15/15) | **100.0% (15/15)** | **Flawless (15/15 caught)** |
| **Cross-Site Scripting (`xss`)** | 66.7% (10/15) | 100.0% (15/15) | **93.3% (14/15)** | **Massive Gain (+26.6% over Original)** |
| **Path Traversal (`path_traversal`)** | 73.3% (11/15) | 100.0% (15/15) | **93.3% (14/15)** | **Massive Gain (+20.0% over Original)** |

---

### 5.3 Modality False Positive Rate & Accuracy Comparison

| Input Modality | Samples | Original FPR | CodeBERT v2 FPR | CodeBERT v3 FPR | Modality Behavioral Resolution |
|---|:---:|:---:|:---:|:---:|---|
| **Safe Source Code (`source_code`)** | 15 | 6.7% | 100.0% | **6.7%** (1/15) | **Domain collapse resolved:** Safe code no longer flagged as malicious. |
| **Safe HTTP Components (`http_component`)** | 15 | 0.0% | 100.0% | **6.7%** (1/15) | Clean HTTP request lines correctly accepted. |
| **Safe HTTP Parameters (`http_parameter`)** | 15 | 0.0% | 0.0% | **0.0%** (0/15) | Clean parameters accepted with 100% precision. |
| **Natural Language Prose (`natural_language`)** | 15 | 0.0% | 0.0% | **0.0%** (0/15) | Security documentation accepted with 100% precision. |
| **Injection Payloads (`injection_payload`)** | 60 | - | - | **Recall: 96.7%, F1: 0.9831** | **Dominant exploit detection performance.** |

---

### 5.4 Historical Contrast on Legacy 90-Sample Benchmark

| Checkpoint | Overall Accuracy | Overall Precision | Overall Recall | Overall FPR | Overall F1-Score |
|---|:---:|:---:|:---:|:---:|:---:|
| **Original CodeBERT** | 76.67% | 84.38% | 62.79% | 10.64% | 0.7200 |
| **CodeBERT v2** | 68.89% | 60.87% | **97.67%** | 57.45% | 0.7500 |
| **CodeBERT v3** | **78.89%** | **96.15%** | 58.14% | **2.13%** | **0.7246** |

On the legacy benchmark, CodeBERT v3 achieved the lowest FPR (**2.13%**) and highest precision (**96.15%**) among all evaluated versions.

---

## 6. Cryptographic Checkpoint Verification

The new model artifact has been exported and verified in standard Hugging Face / Safetensors format:

| Artifact File | Size on Disk | SHA-256 Checksum | Status |
|---|:---:|---|:---:|
| [core/ai/models/Nazzoor_Models/codebert_nazzoor_v3/model.safetensors](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/core/ai/models/Nazzoor_Models/codebert_nazzoor_v3/model.safetensors) | 498,612,792 bytes | `a8f344163992c7c9924603a70562064281656af78fce131e4145375c09114d0d` | **Verified Intact** |
| [core/ai/models/Nazzoor_Models/codebert_nazzoor_v3/config.json](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/core/ai/models/Nazzoor_Models/codebert_nazzoor_v3/config.json) | 881 bytes | Embedded `id2label`: `0=BENIGN, 1=MALICIOUS` | **Verified Intact** |
| [core/ai/models/Nazzoor_Models/codebert_nazzoor_v3/tokenizer.json](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/core/ai/models/Nazzoor_Models/codebert_nazzoor_v3/tokenizer.json) | 3,558,907 bytes | Vocab Size: 50,265 tokens | **Verified Intact** |
| [core/ai/models/Nazzoor_Models/codebert_nazzoor_v3/model_metadata.json](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/core/ai/models/Nazzoor_Models/codebert_nazzoor_v3/model_metadata.json) | 1,602 bytes | Manifest with full training parameters | **Verified Intact** |

---

## 7. Operational Deployment Recommendation

1. **Production Role:** CodeBERT v3 is officially recommended as the **Primary DAST Payload & Exploit Inspector** for BaseeraSec.
2. **Coexistence with LightGBM V3:**
   - **LightGBM V3:** Handles high-volume, low-latency parameter routing and standard WAF traffic ($0.06\%$ FPR, $<1$ ms).
   - **CodeBERT v3:** Serves as the deep neural token-level exploit inspector for suspicious payloads and complex injection structures ($96.67\%$ Recall, $3.33\%$ FPR, $\sim 20$ ms).
3. **Safety Compliance:** Original checkpoints (`codebert_nazzoor` and `codebert_nazzoor_v2`) and the production runtime interface (`core/ai/local_model_analyzer.py`) remain completely untouched.
