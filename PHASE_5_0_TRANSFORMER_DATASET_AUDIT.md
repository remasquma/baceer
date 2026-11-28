# PHASE 5.0 — TRANSFORMER DATASET COMPATIBILITY AUDIT
## Independent Fine-Tuning Feasibility Study for CodeBERT & DistilRoBERTa

**Audit Date:** November 28, 2026  
**Auditor:** Senior ML Engineer specializing in Transformer Fine-Tuning & Cybersecurity Datasets  
**Target Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Audit Scope:** STRICT READ-ONLY FORENSIC DATASET AUDIT (Zero modifications to code, checkpoints, or datasets)  
**Evaluated Models:**
1. **CodeBERT** (`core/ai/models/Nazzoor_Models/codebert_nazzoor`)
2. **DistilRoBERTa** (`core/ai/models/Nazzoor_Models/distilroberta_nazzoor`)

---

## 1. Executive Summary & Final Readiness Verdicts

| Model | Evaluated Task | Usable Existing Dataset | Read-Ready Status | Core Justification & Limitations |
|---|---|---|:---:|---|
| **CodeBERT** | Web Injection Payload & DAST Inspector | `data/lightgbm_v3/splits/` (`isolated_parameter` track only) | **`READY_WITH_LIMITATIONS`** | 100% tokenizable (0% truncation >512). 22,212 training samples with binary labels. **Limitations:** Extreme attack imbalance (91.9% SQLi, under-represented XSS/CMDi/Traversal). Full HTTP request track (CSIC) must be excluded. Completely unsuitable for SAST (0 source code files). |
| **DistilRoBERTa** | Web / NLP Security Threat Classifier | None in existing hybrid datasets | **`NOT_READY`** | Suffers from severe syntactic collapse (classifies code/symbols/hex as malicious, prose as benign). Existing `lightgbm_v3` data consists solely of web parameters and synthetic CSIC requests, which lacks the multi-domain prose/technical text contrast required to resolve its syntactic bias. Training on `lightgbm_v3` would produce a redundant, high-latency clone of LightGBM without an architectural purpose. |

---

## 2. Comprehensive Dataset Inventory

Forensic discovery across the repository identified five primary dataset tiers:

### 2.1 The V3 Cleaned Hybrid Dataset (`data/lightgbm_v3/`)
Created specifically to resolve duplicate leakage and route leakage for tree models. Contains explicit text samples under `"content"`, integer binary labels (`0=benign`, `1=malicious`), and group identifiers.

| Split / File Path | File Size | Total Records | Benign (0) | Malicious (1) | Track Breakdown |
|---|:---:|:---:|:---:|:---:|---|
| [train_v3.jsonl](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/data/lightgbm_v3/splits/train_v3.jsonl) | 12.3 MB | 36,190 | 20,333 (56.2%) | 15,857 (43.8%) | `isolated_parameter`: 22,212<br>`normalized_request`: 13,902<br>`hard_negative_prose`: 76 |
| [val_v3.jsonl](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/data/lightgbm_v3/splits/val_v3.jsonl) | 2.96 MB | 7,892 | 4,393 (55.7%) | 3,499 (44.3%) | `isolated_parameter`: 4,809<br>`normalized_request`: 3,076<br>`hard_negative_prose`: 7 |
| [test_internal_v3.jsonl](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/data/lightgbm_v3/splits/test_internal_v3.jsonl) | 2.45 MB | 7,348 | 4,726 (64.3%) | 2,622 (35.7%) | `isolated_parameter`: 4,046<br>`normalized_request`: 3,297<br>`hard_negative_prose`: 5 |
| [test_external_modsec_v3.jsonl](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/data/lightgbm_v3/splits/test_external_modsec_v3.jsonl) | 1.77 MB | 5,000 | 0 (0.0%) | 5,000 (100.0%) | `normalized_request`: 5,000 (ModSecurity WAF blocks) |
| [all_clean_corpus.jsonl](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/data/lightgbm_v3/processed/all_clean_corpus.jsonl) | 17.7 MB | 51,447 | 29,452 (57.2%) | 21,995 (42.8%) | Unsplit deduplicated corpus |
| [dataset_manifest_v3.json](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/data/lightgbm_v3/manifests/dataset_manifest_v3.json) | 1.16 KB | - | - | - | Manifest documenting 0% leakage |

### 2.2 Raw Underlying Datasets (`datasets/phase_4_1_lightgbm/`)
- **HttpParamsDataset:** [payload_full.csv](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/datasets/phase_4_1_lightgbm/httpparams/payload_full.csv) (31,067 records, 2.0 MB). Raw web parameters labeled `"norm"` (0) or `"anom"` (1) with subcategories (`sqli`, `xss`, `cmdi`, `path-traversal`).
- **CSIC 2010:** [extracted/](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/datasets/phase_4_1_lightgbm/csic_2010/extracted/) (60.9 MB total). Academic HTTP requests generated against an e-commerce web application.
- **ModSecurity Zenodo CRS:** [extracted/](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/datasets/phase_4_1_lightgbm/modsecurity_zenodo/extracted/) (29.5 MB zip). Production ModSecurity audit logs across 32 days.

### 2.3 Legacy Processed Dataset (`datasets/phase_4_2_lightgbm_processed/`)
- `train.jsonl` (35,768 records), `val.jsonl` (7,664), `internal_test.jsonl` (7,666).
- **Audit Note:** Deprecated due to verified CSIC route leakage between splits. Should not be used for any model training.

### 2.4 Existing Small Evaluation Benchmarks
- [data/codebert_evaluation/codebert_benchmark_dataset.json](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/data/codebert_evaluation/codebert_benchmark_dataset.json): 90 curated samples (60 injection payloads, 30 source code snippets).
- [data/distilroberta_evaluation/distilroberta_benchmark_dataset.json](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/data/distilroberta_evaluation/distilroberta_benchmark_dataset.json): 155 curated multi-modal samples (payloads, parameters, HTTP components, source code, natural language prose).
- [phase_3_1_datasets/codebert/raw/owasp_benchmark_manifest.csv](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/phase_3_1_datasets/codebert/raw/owasp_benchmark_manifest.csv): 2,741 entries in metadata CSV only. **No Java source files exist locally.**

---

## 3. Dataset Compatibility & Tokenization Audit

Both models utilize tokenizers derived from RoBERTa BPE (`RobertaTokenizer`), with an identical vocabulary of **50,265 tokens** and a maximum sequence context window of **512 tokens**.

### 3.1 Tokenization & Truncation Metrics

We evaluated 100% of the samples in `data/lightgbm_v3/splits/` against both tokenizers:

| Dataset Split | Total Samples | CodeBERT Max Tokens | DistilRoBERTa Max Tokens | Mean Sequence Length | Samples Exceeding 512 Tokens | Truncation Impact |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| `train_v3.jsonl` | 36,190 | 446 | 446 | 42.4 tokens | **0 (0.00%)** | None |
| `val_v3.jsonl` | 7,892 | 445 | 445 | 58.6 tokens | **0 (0.00%)** | None |
| `test_internal_v3.jsonl` | 7,348 | 335 | 335 | 37.0 tokens | **0 (0.00%)** | None |
| `test_external_modsec_v3.jsonl` | 5,000 | 1,315 | 1,315 | 27.6 tokens | **18 (0.36%)** | Negligible (18 samples cut query string tail) |

### 3.2 Modality & Representation Analysis

1. **Original Text Availability:** Text is stored in the `"content"` key as clean strings without TF-IDF vectorization or tabular feature extraction.
2. **Sample Content Structure:**
   - **Track A (`isolated_parameter`):** Parameter values, query string fragments, injection payloads (e.g., `location=?javascript:alert(1)>click`, `admin' OR 1=1--`, `5955499779082476`).
   - **Track B (`normalized_request`):** Synthetic multi-part HTTP requests concatenated as:  
     `METHOD /path | query: key=val | header: val | BODY: data`
   - **Track C (`hard_negative_prose`):** English sentences incorporating SQL/Script substrings (e.g., *"Subscription renewal confirmation sent to your email"*).
3. **Absence of Source Code:**
   - **Zero** source code functions, modules, classes, or AST structures (C, Java, Python, JavaScript) exist in `data/lightgbm_v3/`.
4. **Binary Label Integrity:**
   - Labels are cleanly formatted as integers `0` and `1`.
   - `0` rigorously corresponds to `benign`.
   - `1` rigorously corresponds to `malicious`.
   - No label inversion or ambiguous multi-class mapping exists in V3.

---

## 4. Model-Specific Suitability Evaluation

### 4.1 CodeBERT (`codebert_nazzoor`)

- **Model Nature & Pre-Training:** 12-layer Transformer pre-trained on bimodal programming language tokens (Python, Java, JS, PHP, C) and natural language descriptions.
- **Empirical Baseline from Phase 3.2:**
  - Injection Payload Detection: **90.0% Accuracy, 95.5% Precision, F1 = 0.8936**.
  - SAST Source Code Vulnerability Detection: **53.3% Accuracy, 33.3% Recall, F1 = 0.4286**.
- **Compatibility with `data/lightgbm_v3/`:**
  - **Suitable Component:** The `isolated_parameter` track (22,212 training samples) directly matches CodeBERT's strength in analyzing code-like injection payloads (SQL keywords, XSS tags, shell operators).
  - **Unsuitable Component:** The `normalized_request` track (13,902 CSIC requests) contains synthetic HTTP routing boilerplate (`POST /tienda1/... | cookie: ...`) which adds irrelevant positional noise to CodeBERT's attention heads.
  - **SAST Suitability:** **Zero compatibility.** CodeBERT cannot be fine-tuned as a SAST scanner on this data because zero source code is present.

### 4.2 DistilRoBERTa (`distilroberta_nazzoor`)

- **Model Nature & Pre-Training:** 6-layer distilled RoBERTa pre-trained on OpenWebText (general English prose).
- **Empirical Baseline from Phase 3.2.4 & Phase 4:**
  - Severe Syntactic Collapse: Classifies 100% of code snippets (both safe and vulnerable) and URL-encoded strings as **Class 1 (99.9%)**. Classifies 100% of natural language prose and space-delimited SQL as **Class 0 (99.9%)**.
  - On HTTP Requests: 73.3% False Positive Rate on clean requests.
- **Compatibility with `data/lightgbm_v3/`:**
  - **Severe Domain Mismatch:** `data/lightgbm_v3/` contains web parameters and synthetic CSIC web requests. It contains only 76 hard-negative prose samples in training.
  - If DistilRoBERTa is fine-tuned on `data/lightgbm_v3/`, it will simply memorize parameter tokens without curing its core failure mode (inability to distinguish malicious code/injections from legitimate programming code or technical text).
  - **Architectural Redundancy:** LightGBM V3 already achieves **99.83% accuracy and 0.06% FPR** on this exact parameter dataset at sub-millisecond speeds. Fine-tuning DistilRoBERTa on the exact same dataset would yield a slower, redundant model with no distinct operational role.

---

## 5. Data-Quality & Leakage Findings

### 5.1 Verification of Zero Leakage in V3 Splits
- **Exact Duplicate Overlap:** 0 samples between `train_v3`, `val_v3`, and `test_internal_v3`.
- **Group Overlap:** 0 groups shared across splits.
- **CSIC Route Isolation:** 0 URL paths leaked between train and test.

### 5.2 Extreme Attack Category Imbalance in `isolated_parameter`
Inside the 22,212 training samples of `isolated_parameter`:
- `benign`: 13,490 (60.7%)
- `sqli`: 8,013 (36.1% of total, **91.9% of all attacks**)
- `xss`: 416 (1.9% of total, 4.8% of attacks)
- `path-traversal`: 216 (1.0% of total, 2.5% of attacks)
- `cmdi`: 77 (0.3% of total, 0.9% of attacks)

> [!WARNING]
> **Data Imbalance Alert for CodeBERT:** 91.9% of all malicious parameter samples are SQL injection. Fine-tuning CodeBERT without stratified sampling or weighted loss will cause extreme bias toward SQLi and severe false negatives on XSS and Command Injection.

---

## 6. Recommended Training Dataset & Configuration

### 6.1 For CodeBERT (Web Injection Payload Inspector)
- **Target Task:** Token-Level Web Injection Payload & Parameter Exploit Classification (DAST).
- **Usable Dataset Source:** Filter `data/lightgbm_v3/splits/` where `input_track == 'isolated_parameter'`.
- **Sample Distribution:**
  - **Train:** 22,212 samples (13,490 Benign, 8,722 Malicious).
  - **Validation:** 4,809 samples (2,730 Benign, 2,079 Malicious).
  - **Internal Test:** 4,046 samples (3,084 Benign, 962 Malicious).
- **Required Re-Balancing:** Malicious sampling must up-sample XSS (416), Path Traversal (216), and CMDi (77) or apply class-weighted cross-entropy loss to prevent SQLi over-fitting.
- **Tokenizer & Head:** Reuse existing `RobertaTokenizer` (vocab 50,265) and 2-class `classifier.out_proj` (768 $\to$ 2).

### 6.2 For DistilRoBERTa (Future Security Role)
- **Target Task:** Free-Text Security Inspector / Threat Intelligence Text Classifier.
- **Required Dataset (Not yet available in repo):**
  - Legitimate developer technical prose (RFCs, API documentation, CVE descriptions).
  - Complex JSON request bodies with legitimate alphanumeric values.
  - Paired code injections and exploits inside natural language contexts.
- **Verdict on `data/lightgbm_v3/`:** **Do NOT fine-tune DistilRoBERTa on `lightgbm_v3`.** It will not resolve its syntactic collapse.

---

## 7. Exact Blockers Summary

1. **Absence of Source Code:** No source code repository datasets exist in the project, blocking any SAST fine-tuning for either model.
2. **Modality Mismatch for DistilRoBERTa:** Lack of balanced multi-domain natural language text prevents training DistilRoBERTa on a task that solves its syntactic domain bias.
3. **Severe Attack Family Imbalance in HttpParams:** 91.9% SQLi dominance requires algorithmic weighting or augmentation before Transformer fine-tuning.

---

## 8. Final Recommendation & Next Steps

1. **CodeBERT:** Proceed with Phase 6 fine-tuning **exclusively for Injection Payload Detection**, using the filtered `isolated_parameter` track from `data/lightgbm_v3/` with attack-category balancing.
2. **DistilRoBERTa:** Maintain DistilRoBERTa in **passive observation mode** (`consumed_by_decision_logic: False`) or defer fine-tuning until a dedicated multi-domain NLP security dataset is curated. Do not force-fit it to `lightgbm_v3`.
3. **LightGBM V3:** Remains the primary, fully verified production engine for general HTTP traffic and WAF logs.
