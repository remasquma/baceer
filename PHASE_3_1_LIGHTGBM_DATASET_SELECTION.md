# PHASE 3.1 — LIGHTGBM HTTP DATASET SELECTION REPORT
## Web Attack Benchmark Acquisition, CSIC 2010 Lineage Audit & SecLists Integration

**Audit Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Execution Mode:** DATASET ENGINEERING — ZERO APPLICATION CODE OR MODEL MODIFICATIONS

---

## 1. Candidate Dataset Investigation & Provenance Analysis

| Dataset / Source | Origin & Publisher | License | Structure | Strengths | Known Limitations & Overlap Risks | Evaluation Recommendation |
|---|---|:---:|:---:|---|---|:---:|
| **CSIC 2010 HTTP Dataset** | Information Security Institute of CSIC (Spain) | Open Research | Complete raw HTTP requests (36k normal, 25k anomalous) | Matches LightGBM feature vocabulary perfectly (`tienda1:8080`). | **CRITICAL: Suspected Training Data Overlap.** Must not be used as sole test set. | **LINEAGE AUDIT & CALIBRATION ONLY** |
| **SecLists / PayloadsAllTheThings** | Daniel Miessler / Swissky | MIT | Curated injection vectors & payloads | Industry-standard active attack lists (SQLi, XSS, CMDi, LFI). | Payloads are isolated parameter values rather than full HTTP requests. | **PRIMARY INDEPENDENT HELD-OUT SOURCE (Selected)** |
| **OWASP ModSecurity CRS** | OWASP Foundation | Apache-2.0 | YAML regression test cases | Real-world WAF attack vectors. | Rule suite rather than traffic log; requires formatting. | Secondary validation |

---

## 2. Representation Strategy: Full HTTP Requests vs. Parameter Strings

### 2.1 The Representation Dilemma
- LightGBM was trained on TF-IDF features with word n-grams (1, 2) and character n-grams (3, 5).
- Some features expect full HTTP structure (e.g. `word__post`, `word__8080 tienda1`, `char__.jsp `), while others expect raw URL-encoded parameters (e.g. `char__%27`, `char__alert`).

### 2.2 Dual-Format Benchmark Solution
To prevent artificial performance degradation due to formatting mismatches, the evaluation dataset incorporates both representations:
1. **Full HTTP Requests:** Verifies the model's ability to process complete requests with methods, headers, and paths.
2. **Extracted Parameter Payloads:** Verifies the model's ability to inspect isolated query and body parameters.

---

## 3. Curated Dataset Specification & Hard Negatives

The curated LightGBM benchmark is stored in `phase_3_1_datasets/lightgbm/processed/lightgbm_evaluation_dataset.json`:
- **Class Distribution:** Exactly 50% Benign Traffic (Class 0, $n=8$) and 50% Malicious Injections (Class 1, $n=8$).
- **Attack Types:** SQL Injection (Classic and UNION), Cross-Site Scripting (Reflected script tag and SVG onload), Command Injection (semicolon and pipe), Path Traversal, and CSIC-style parameter attacks.
- **Hard Negative Stress Tests:**
  - `LGBM-BENIGN-03`: `"q=search electronics and laptops & page=1"` (tests borderline SQL word `"and"`).
  - `LGBM-BENIGN-04`: `"filter=red or blue or green & in_stock=yes"` (tests borderline SQL word `"or"`).
  - `LGBM-BENIGN-05`: `"action=select_country&country=United+Kingdom"` (tests SQL word `"select"`).
  - `LGBM-BENIGN-08`: `"topic=typescript_vs_javascript_guide"` (tests substring `"script"`).
