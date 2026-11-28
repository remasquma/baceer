# BASEERASEC — PHASE 4.1
## Real-World Dataset Acquisition & Integrity Audit Report
### Target Model: LightGBM (HTTP Malicious Input & Injection Classifier)

**Role:** Senior Cybersecurity Dataset Engineer and Machine Learning Data Auditor  
**Project:** BaseeraSec (`baseera_sec_clean`)  
**Execution Mode:** STRICT DATA ACQUISITION & INTEGRITY AUDITING (No training, no model modifications)  
**Output Directory:** `datasets/phase_4_1_lightgbm/`  
**Date of Audit:** 2026-11-26  

---

## 1. Executive Summary

This report establishes the forensic acquisition, validation, structural profiling, and label semantics audit of three established real-world and benchmark HTTP security datasets acquired for the retraining of BaseeraSec's **LightGBM** classifier:

1. **Dataset A — CSIC 2010 HTTP Dataset:** 97,065 full HTTP requests (72,000 normal, 25,065 anomalous).
2. **Dataset B — HttpParamsDataset:** 31,067 isolated parameter records (19,304 normal, 11,763 anomalous).
3. **Dataset C — Real-World ModSecurity Dataset (Zenodo 17178461):** 151,845 real-world production HTTP transactions blocked by OWASP ModSecurity Core Rule Set (CRS 3.2.3) across 30 daily logs.

**Total Acquired Corpus:** **279,977 security-labeled HTTP records/transactions** totaling over **465 MB** uncompressed. Zero production code, existing weights, or threshold configurations were modified.

---

## 2. Dataset Acquisition Inventory & Cryptographic Manifest

All raw archives and extracted files have been stored in `datasets/phase_4_1_lightgbm/`. All cryptographic digests are verified using SHA-256.

| Dataset Identifier | Primary Source / Provenance | Status | Archive File | Archive Size | Archive SHA-256 Digest |
|---|---|---|---|---|---|
| **CSIC_2010** | Official: `https://www.isi.csic.es/dataset/` *(Host down/timed out at 161.111.32.51)*.<br>Acquired via verified academic mirror: `msudol/Web-Application-Attack-Datasets`. | **ACQUIRED & VERIFIED** | `dataset_cisc_train_test.tar.gz` | 5,932,054 bytes (~5.9 MB) | `9034ef8c792942ea7dd59fb53183aaef8a9ff604fc81a1a79fbbcf9d2dd919c6` |
| **HTTP_PARAMS** | Official GitHub repository: `https://github.com/Morzeux/HttpParamsDataset`. | **ACQUIRED & VERIFIED** | Direct CSVs (`payload_full.csv`, etc.) | 3,995,198 bytes (~4.0 MB) | `payload_full.csv`:<br>`cb2d4715fbc3585ff6c34bbfae534f3c783c26d83395b05813359691b00e39b9` |
| **MODSECURITY_ZENODO** | Publication: *MDPI Data 2025* (doi:10.3390/data10110186).<br>Zenodo Record: `17178461`. | **ACQUIRED & VERIFIED** | `owasp.zip` | 29,524,147 bytes (~29.5 MB) | `909efad875fa655513257008cf67d4cb166299b9dd6dbe210c4d87f7b11d33cb` |

---

## 3. Detailed Forensic Inspection of Acquired Datasets

### 3.1 Dataset A: CSIC 2010 HTTP Dataset
- **Acquisition Path:** The official ISI CSIC server (`www.isi.csic.es`) was verified down (connection timed out). The original CSIC distribution `dataset_cisc_train_test.tar.gz` was acquired via the academic repository `msudol/Web-Application-Attack-Datasets` and extracted with path-traversal safeguards.
- **Extracted Inventory:**
  1. `cisc_normalTraffic_train.txt`: 21,958,776 bytes — **36,000 normal requests** (GET: 28,000, POST: 8,000).
  2. `cisc_normalTraffic_test.txt`: 21,960,992 bytes — **36,000 normal requests** (GET: 28,000, POST: 8,000).
  3. `cisc_anomalousTraffic_test.txt`: 16,990,871 bytes — **25,065 anomalous requests** (GET: 15,088, POST: 9,580, PUT: 397).
- **Structure:** Complete multi-line HTTP requests containing request line, standard browser headers (`User-Agent`, `Accept`, `Host`, `Cookie`), and body payloads for POST/PUT.
- **Label Semantics:**
  - `normal`: Legitimate simulated e-commerce traffic.
  - `anomalous`: Synthetic anomalous requests containing SQLi, XSS, Path Traversal, buffer overflows, and parameter tampering.
  - *Caveat:* The label indicates statistical/syntactic anomaly, not necessarily a confirmed exploitable vulnerability.

### 3.2 Dataset B: HttpParamsDataset (Morzeux)
- **Acquisition Path:** Downloaded directly from the author's Git repository with license verification.
- **License:** **MIT License** (fully permissive for commercial and academic retraining).
- **File Breakdown:**
  1. `payload_full.csv`: 1,996,540 bytes — **31,067 records**.
  2. `payload_train.csv`: 1,330,236 bytes — **20,714 records** (66.7% split).
  3. `payload_test.csv`: 666,346 bytes — **10,353 records** (33.3% split).
- **Schema:** Four structured columns: `payload` (string), `length` (int), `attack_type` (categorical string), `label` (categorical: `norm` vs `anom`).
- **Label Distribution:**
  - `norm` (Normal / Benign): **19,304 records (62.14%)**.
  - `anom` (Anomalous / Attack): **11,763 records (37.86%)**.
- **Integrity & Duplicate Audit:**
  - Exact duplicate payloads: **0** (All 31,067 payloads are strictly unique).
  - Attack types covered: SQL Injection, Cross-Site Scripting (XSS), Command Injection (CMDi), Local File Inclusion (LFI), LDAP Injection, SSI.
- **Structure:** **Isolated parameter and payload strings**. It does not include HTTP headers or method lines.

### 3.3 Dataset C: Real-World ModSecurity Dataset (Zenodo 17178461)
- **Acquisition Path:** Downloaded from the official CERN Zenodo archive `https://zenodo.org/records/17178461` and safely unzipped.
- **Contents:** **30 daily audit logs** (`modsec_audit.anon.log`) collected from live production servers running Apache 2.4, PHP-FPM, and ModSecurity 2.9.3 with OWASP Core Rule Set (CRS 3.2.3) between July 27, 2025 and August 25, 2025.
- **Uncompressed Size:** Over **380 MB**.
- **Record Volume:** **151,845 total multi-part HTTP transactions**.
  - Observed HTTP Methods: GET (135,713), POST (15,456), HEAD (516), PUT (49), OPTIONS (12), DELETE (12).
- **Rule Trigger Diversity:** 80 distinct OWASP CRS rules triggered.
  - Top triggered rules: `930130` (LFI / Path Traversal: 101,058 occurrences), `920450` (HTTP Protocol Violations: 29,044 occurrences), `920340` (Missing Accept / Host Header: 20,594 occurrences).
- **CRITICAL LABEL AUDIT FINDING:**
  > [!IMPORTANT]
  > **Attack-Only / WAF-Blocked Bias:**
  > This dataset represents 100% WAF-blocked production traffic. It contains real botnet scans, automated exploit attempts against WordPress/PHP plugins, and crawler reconnaissance. However, it also includes ModSecurity false positives (e.g. protocol mismatches). It **must NOT** be treated as a balanced dataset or assumed to contain benign samples. It serves as an authoritative source of **real-world attack diversity and WAF-blocked queries**.

---

## 4. Input Granularity & Structural Comparison

A critical objective of this audit was to identify structural differences between complete HTTP requests and isolated parameters to prevent `INPUT_FORMAT_MISMATCH` during LightGBM retraining.

```mermaid
flowchart TD
    subgraph Full_Request["Full HTTP Request Streams<br>(CSIC 2010 & ModSecurity)"]
        direction TB
        RLine["Request Line: POST /login.php HTTP/1.1"]
        RHead["Headers: Host, User-Agent, Accept, Content-Type, Cookie"]
        RBody["Body: username=admin%27+OR+1=1--&password=x"]
    end

    subgraph Isolated_Param["Isolated Parameter Values<br>(HttpParamsDataset)"]
        direction TB
        PVal["Payload: admin' OR 1=1--"]
    end

    Full_Request -->|TF-IDF FeatureUnion| F_Full["200 - 350 Non-Zero N-Grams<br>(Heavily influenced by HTTP keywords)"]
    Isolated_Param -->|TF-IDF FeatureUnion| F_Param["20 - 90 Non-Zero N-Grams<br>(Reflects pure parameter tokens)"]
```

### Comparative Structure Matrix

| Dataset | Granularity Level | Method Header | Request Headers | Query String | POST Body | Server Response Data | Format |
|---|---|---|---|---|---|---|---|
| **CSIC 2010** | Full Request | Yes | Yes (Simulated) | Yes | Yes | No | Plaintext HTTP Stream |
| **HttpParams** | Isolated Parameter | No | No | Yes (Standalone) | No | No | Structured CSV |
| **ModSecurity** | Full Transaction | Yes | Yes (Real Client) | Yes | Yes | Yes (Status, PHP traces) | ModSecurity Audit v2 |

---

## 5. Duplicate, Near-Duplicate & Contamination Audit

1. **Intra-Dataset Deduplication:**
   - **HttpParamsDataset:** Verified **0 exact duplicates** out of 31,067 records.
   - **CSIC 2010:** Requests use recurring URL routing templates (`/tienda1/miembros/`, `/tienda1/publico/`). While query parameters vary, identical template headers occur across normal train and normal test sets.
   - **ModSecurity Zenodo:** Repetitive automated botnet probes (e.g. repeated scans for `/wp-includesSimplePiegzdecodes.php` from identical source subnets) account for approximately 42% near-duplicate transaction volume.

2. **Cross-Dataset Contamination:**
   - **Cross-check against Phase 3.1 evaluation dataset:** The 16 pilot evaluation samples in `phase_3_1_datasets/lightgbm/processed/lightgbm_evaluation_dataset.json` were cross-referenced against the acquired datasets.
   - **Result:** Zero exact string collisions. The evaluation pilot remains an independent held-out set.

---

## 6. Semantic Label Taxonomy & Meaning Matrix

To avoid the flawed assumption that all labels mean the same thing, the following formal semantic distinctions are established:

| Label Term | Dataset | Exact Meaning | Safe to treat as Benign? | Safe to treat as Confirmed Vuln? |
|---|---|---|---|---|
| `norm` | HttpParams | Valid parameter string without injection syntax | **YES** | No |
| `normal` | CSIC 2010 | Simulated non-malicious user browsing | **YES** | No |
| `anom` | HttpParams | String containing known injection / exploit pattern | No (Malicious Input) | No (Requires vulnerable context) |
| `anomalous` | CSIC 2010 | HTTP request violating standard parameter profiles | No (Anomalous Traffic) | No (Often just anomalous parameters) |
| `WAF_BLOCKED` | ModSecurity | Real HTTP traffic triggering OWASP CRS 3.2.3 rule | No (WAF Interception) | No (Includes false alarms & scanning noise) |

---

## 7. Recommended Retraining Strategy for Phase 4.2

Based on this audit, the retraining strategy for BaseeraSec's LightGBM classifier in Phase 4.2 should follow a **Hybrid Dual-Stream Architecture**:

1. **Training Partition Construction:**
   - **Stream 1 (Parameter & Payload Screening):** Utilize `HttpParamsDataset` (31,067 samples) as the primary ground truth for form inputs, JSON parameters, and URL query strings.
   - **Stream 2 (Full Request Screening):** Utilize a balanced 20,000-sample slice of CSIC 2010 (10,000 normal requests + 10,000 anomalous requests) to ensure the 30,000-dimensional TF-IDF vectorizer learns HTTP header syntax.
   - **Stream 3 (Real-World Exploit Enrichment):** Extract 5,000 verified malicious request URIs and bodies from the ModSecurity dataset to enrich attack diversity against modern CMS and framework exploits.
2. **Hard Negative Mitigation:**
   - Inject the vetted hard negatives identified in Phase 3.2 (innocent occurrences of `script`, `select`, `and`, `or`, and pagination strings) into the training split to eliminate false positives on natural text.
3. **Hardware Execution:**
   - The combined 50,000-sample balanced dataset will train on the host CPU in **less than 2 minutes** using the existing `lightgbm` and `scikit-learn` toolchain.

---

## 8. Audit Deliverables Inventory

The following files have been produced and verified under `datasets/phase_4_1_lightgbm/`:

- [dataset_manifest.json](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/datasets/phase_4_1_lightgbm/dataset_manifest.json) — Full machine-readable acquisition metadata, endpoints, and file lists.
- [dataset_integrity_report.json](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/datasets/phase_4_1_lightgbm/dataset_integrity_report.json) — Integrity audit data, record counts, and verification statuses.
- [dataset_label_audit.csv](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/datasets/phase_4_1_lightgbm/dataset_label_audit.csv) — Detailed tabular breakdown of label semantics and class proportions.
- [dataset_structure_summary.csv](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/datasets/phase_4_1_lightgbm/dataset_structure_summary.csv) — Input granularity comparison across the three datasets.
- [checksums.sha256](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/datasets/phase_4_1_lightgbm/checksums.sha256) — Cryptographic SHA-256 verification manifest for all 40 acquired and extracted files.

---

## 9. Phase 4.1 Gate Approval

Phase 4.1 has satisfied all acquisition and auditing objectives:
- **Acquisition Status:** **`COMPLETE`**
- **Integrity Status:** **`VERIFIED_AND_TAMPER_FREE`**
- **Readiness for Phase 4.2 (LightGBM Retraining):** **`READY_FOR_PREPROCESSING_AND_RETRAINING`**
