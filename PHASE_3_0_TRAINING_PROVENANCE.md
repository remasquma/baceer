# PHASE 3.0 — INVESTIGATION D & E: TRAINING PROVENANCE & DATASET RECOVERY
## Exhaustive Audit of Training Artifacts, Preprocessing Pipelines & Provenance Gaps

**Audit Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Commit:** `a100c6d37a1a2da4b2b43cb373403abbff265f00`  
**Execution Mode:** STRICT READ-ONLY FORENSIC AUDIT (Zero code or configuration modifications)

---

## 1. Exhaustive Repository & File Search Results

A rigorous scan was conducted across the root repository and adjacent directories:
- **Search Query 1 (Training Scripts):** `*train*.py`, `*finetune*.py`, `*fit*.py` $\implies$ **ZERO RESULTS**.
- **Search Query 2 (Datasets):** `*.csv`, `*.tsv`, `*.jsonl`, `*.parquet`, `*dataset*` $\implies$ **ZERO TRAINING DATASETS**.
- **Search Query 3 (Experiment Logs):** `wandb`, `tensorboard`, `*loss*.log`, `*eval*.json` $\implies$ **ZERO RESULTS**.
- **Search Query 4 (Model Cards / Documentation):** `MODEL_CARD.md`, `README.md` in model subdirectories $\implies$ **ZERO MODEL CARDS**.
- **Search Query 5 (Git Log Archaeology):** Inspection of all commits since `c985971c16f86bda7df64b086dcb5add002841be` $\implies$ All models were committed as **opaque pre-compiled binaries** (`model.safetensors`, `lgbm_model.pkl`).

---

## 2. Reverse-Engineering Training Lineage from Artifacts

Despite the absence of source training code, forensic analysis of the compiled binary artifacts provides clear signatures of their origin:

### 2.1 LightGBM Training Dataset Fingerprint: CSIC 2010 HTTP Dataset
- **The Evidence:**  
  Top feature #1 by gain is `word__8080 tienda1` (Gain: 267,069.87).  
  Feature #4 is `word__b1`.  
  Feature #9 is `char__oa=`.  
- **Forensic Deductions:**  
  These tokens belong uniquely to the **ISCX CSIC 2010 HTTP Dataset** developed by the Information Security Institute of CSIC (Spain). The dataset contains thousands of HTTP requests sent to an e-commerce web application named `tienda1` on port 8080, labeled as normal vs. anomalous/attack (SQLi, buffer overflow, CRLF, XSS).
- **Classification:** **`PROVEN TRAINING LINEAGE: CSIC 2010 HTTP Dataset (or derivative)`**.

### 2.2 CodeBERT Training Fingerprint: Source Code Vulnerability Corpus
- **The Evidence:**  
  CodeBERT exhibits consistent behavior on programming language structures (e.g., Python `def`, Java `public`, C syntax). When probed on vulnerable vs safe functions, it scores clean functions as Class 0 and function-level command injection as Class 1.
- **Forensic Deductions:**  
  The weights originate from fine-tuning `microsoft/codebert-base` on a function-level source code security dataset (such as **Devign**, **DiverseVul**, or **Big-Vul**).
- **Classification:** **`PARTIALLY_SUPPORTED: Function-Level Code Vulnerability Dataset`**.

### 2.3 DistilRoBERTa Training Fingerprint: Overfitted Token Classifier
- **The Evidence:**  
  Extreme logit polarization ($>99.9\%$ or $<0.01\%$) triggered solely by punctuation and syntax boundaries.
- **Forensic Deductions:**  
  Trained on an unbalanced or noisy dataset where code snippets were conflated with security labels.
- **Classification:** **`INTENDED_TASK_UNVERIFIED`**.

---

## 3. Preprocessing & Input Compatibility Audit

| Model | Expected Input Domain | Current BaseeraSec Input | Preprocessing Match Status |
|---|---|---|:---:|
| **CodeBERT** | Full source code functions / method declarations (multiline code blocks) | Raw HTTP attack payloads / query parameters truncated to 2048 chars | **SEVERE DOMAIN MISMATCH** (Payloads lack function context) |
| **DistilRoBERTa** | Natural language / code tokens | Raw HTTP attack payloads / query parameters truncated to 2048 chars | **SEVERE DOMAIN MISMATCH** (Bifurcates on punctuation) |
| **LightGBM** | Full HTTP request strings (Method, URI, Headers, Parameters) | Raw parameter strings / payloads | **PARTIAL MISMATCH** (Trained on full HTTP requests like `GET /tienda1/publico/carro.jsp... HTTP/1.1`) |

---

## 4. Evaluation Evidence Gap Analysis

- **Synthetic DAST Benchmark:** BaseeraSec evaluates 34 synthetic DAST benchmark cases (18 vulnerable, 16 secure).
  - *Fact:* The benchmark evaluates active HTTP fuzzing and network verification engines in `core/verifier/engine/`. It does **not** evaluate the AI models.
- **Zero Labeled AI Model Evaluation:** There is **no test set, validation split, or recorded confusion matrix** for any of the three models in the codebase.
- Claiming accuracy for any of the three models without a held-out labeled dataset is scientifically invalid.
