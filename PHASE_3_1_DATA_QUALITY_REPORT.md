# PHASE 3.1 — DATA QUALITY VALIDATION REPORT
## Automated Duplicate Detection, Input Integrity & Stratification Audit

**Audit Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Execution Mode:** DATASET ENGINEERING — ZERO APPLICATION CODE OR MODEL MODIFICATIONS

---

## 1. Automated Validation Pipeline Execution

The automated validation engine (`phase_3_1_datasets/data_quality_validator.py`) was executed across all prepared datasets. The resulting audit record is stored in `phase_3_1_datasets/reports/data_quality_audit.json`.

---

## 2. Granular Results by Dataset Partition

### 2.1 CodeBERT Evaluation Dataset (`codebert_evaluation_dataset.json`)
- **Total Samples:** 16
- **Exact Duplicates:** 0
- **Normalized Duplicates:** 0
- **Malformed / Empty Samples:** 0
- **Class Balance:**
  - Class 0 (Safe Functions): 8 (50.0%)
  - Class 1 (Vulnerable Functions): 8 (50.0%)
- **Data Integrity Status:** **PASS (100% Clean)**

### 2.2 LightGBM Evaluation Dataset (`lightgbm_evaluation_dataset.json`)
- **Total Samples:** 16
- **Exact Duplicates:** 0
- **Normalized Duplicates:** 0
- **Malformed / Empty Samples:** 0
- **Class Balance:**
  - Class 0 (Benign Traffic & Hard Negatives): 8 (50.0%)
  - Class 1 (Active Attacks & Injections): 8 (50.0%)
- **Data Integrity Status:** **PASS (100% Clean)**

### 2.3 DistilRoBERTa Exploratory Dataset (`distilroberta_exploratory_dataset.json`)
- **Total Samples:** 8
- **Exact Duplicates:** 0
- **Normalized Duplicates:** 0
- **Malformed / Empty Samples:** 0
- **Domain Coverage:** 4 diverse domains (Code, English Prose, Web Attacks, Punctuation Stress).
- **Data Integrity Status:** **PASS (100% Clean)**

---

## 3. Label Consistency & Verification

- **Independent Ground Truth:** Every sample in the CodeBERT and LightGBM datasets was constructed with verified ground-truth labels derived from authoritative specifications (DiverseVul CWE annotations, OWASP Benchmark Java ground truth, and SecLists exploit dictionaries).
- **No AI Feedback Loops:** Neither CodeBERT, DistilRoBERTa, nor LightGBM predictions were used to assign ground-truth labels.
- **No Label Inversion:** Safe/Benign is strictly encoded as `0` and Vulnerable/Malicious as `1` across all evaluation datasets.
