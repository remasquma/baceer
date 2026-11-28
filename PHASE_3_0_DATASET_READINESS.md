# PHASE 3.0 — DATASET READINESS ASSESSMENT
## Evaluation Dataset Requirements, Domain Alignment & Candidate Public Benchmarks

**Audit Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Commit:** `a100c6d37a1a2da4b2b43cb373403abbff265f00`  
**Execution Mode:** STRICT READ-ONLY FORENSIC AUDIT (Zero code, model weight, or threshold modifications)

---

## 1. Readiness Assessment Principles

To establish scientific rigor:
1. **No Shared Dataset:** A single dataset cannot evaluate all three models because their expected input domains are fundamentally distinct.
2. **Task-Specific Ground Truth:** Each model must be evaluated against ground-truth labels that match its intended operational role.
3. **Train/Test Independence:** Evaluation data must be held-out and completely segregated from any suspected training corpus.

---

## 2. Independent Model Readiness Matrices

### 2.1 Model 1: CodeBERT
- **Intended Operational Role:** Static Application Security Testing (SAST) / Function-Level Vulnerability Screening.
- **Readiness Verdict:** **READY FOR INDEPENDENT SAST EVALUATION DATASET**.
- **Supported Task Domain:** Source code vulnerability detection (C, C++, Java, Python, PHP functions).
- **Unsupported Task Domain:** Raw HTTP query strings, WAF payload filtering.
- **Evaluation Requirements:**
  - Sample Type: Standalone source code functions/methods with clear syntax.
  - Class Labels: Binary (`0: Safe/Non-Vulnerable`, `1: Vulnerable`).
  - Balance: Balanced 50/50 safe vs vulnerable functions across multiple CWEs (CWE-89, CWE-78, CWE-79, CWE-119).
- **Recommended Public Evaluation Candidates:**
  - **DiverseVul** (Chen et al.): 330k C/C++ functions extracted from real CVE commits.
  - **Devign Dataset**: C code vulnerability benchmark.
  - **OWASP Benchmark Java (Source Files)**: Evaluates source-code vulnerability detection on Java test cases.

---

### 2.2 Model 2: LightGBM
- **Intended Operational Role:** HTTP Payload & Request Anomaly Screening (Reconnaissance / Edge WAF).
- **Readiness Verdict:** **READY FOR INDEPENDENT HTTP PAYLOAD EVALUATION DATASET**.
- **Supported Task Domain:** HTTP Request parameter anomaly detection, web attack injection patterns (SQLi, XSS, Path Traversal).
- **Unsupported Task Domain:** Source code files, binary analysis, logic flaws.
- **Evaluation Requirements:**
  - Sample Type: Full HTTP requests or raw parameter strings containing benign user inputs vs active attack injections.
  - Class Labels: Binary (`0: Benign HTTP Traffic`, `1: Malicious / Attack Payload`).
  - Edge Cases Required: Normal English queries containing SQL words (e.g. `"search electronics and laptops"`, `"books or magazines"`) to test and calibrate the decision boundary.
- **Recommended Public Evaluation Candidates:**
  - **HTTP Params Dataset (CIC / ISCX)**.
  - **OWASP ModSecurity Core Rule Set (CRS) Test Suite**: Provides thousands of labeled benign and malicious HTTP requests.
  - **PayloadsAllTheThings Evaluation Corpus**: Curated repository of web attack vectors paired with legitimate web traffic logs.

---

### 2.3 Model 3: DistilRoBERTa
- **Intended Operational Role:** Unverified / High Syntactic Distortion.
- **Readiness Verdict:** **NOT READY FOR PRODUCTION EVALUATION WITHOUT RE-CALIBRATION**.
- **Identified Failure Mode:** Severe syntactic collapse causing false positives on clean code and false negatives on space-separated web attacks.
- **Recommended Strategy:**
  - Keep in **read-only observational status** (`consumed_by_decision_logic: false`).
  - Do NOT deploy into production decision loops until a clean fine-tuning run is executed with verified label provenance.

---

## 3. Preparation for Next Phase (Phase 3.1)

In the subsequent validation phase:
1. Construct two dedicated, clean evaluation datasets:
   - **Dataset A (Source Code Security):** 200–500 labeled safe/vulnerable functions for CodeBERT.
   - **Dataset B (HTTP Web Traffic & Injections):** 500–1000 labeled benign/malicious HTTP strings for LightGBM.
2. Measure true Confusion Matrices, Precision, Recall, F1, and ROC-AUC curves independently for each model.
3. Determine optimal calibration thresholds (e.g., raising LightGBM threshold to $0.70$ or $0.75$ to eliminate false positives on borderline English sentences like TR-07).
