# BASEERASEC — PHASE 4.3.2
## Real Dataset Acquisition & Corpus Inventory Report for LightGBM v3

**Role:** Senior Machine Learning Data Engineer & Security Dataset Auditor  
**Scope:** Dataset Acquisition, License Verification, and Physical Inventory for LightGBM v3  
**Directory:** `data/lightgbm_v3/raw/`  
**Date:** 2026-11-27  

---

## 1. Executive Summary

This report establishes the verified inventory and licensing status of the four security data sources acquired for the construction of the **LightGBM v3** training, validation, and evaluation splits.

All raw data files are organized in `data/lightgbm_v3/raw/` and referenced from verified local storage. Zero production files or existing v2 artifacts were altered.

---

## 2. Acquired Data Sources & Verification Matrix

| Dataset Identifier | Primary Source / Provenance | Format & Modality | License / Restrictions | Record Count | Class Distribution | Role in LightGBM v3 |
|---|---|---|---|---|---|---|
| **HttpParamsDataset** | Morzeux / GitHub (`https://github.com/Morzeux/HttpParamsDataset`) | CSV (`payload, length, attack_type, label`) | **MIT License** (Fully permissive) | **31,067 unique records** | 19,304 Benign (`norm`)<br>11,763 Malicious (`anom`) | **Track A:** Isolated parameter and payload screening |
| **CSIC 2010 HTTP Dataset** | Spanish National Research Council (ISI CSIC) via academic mirror | Plaintext HTTP request streams | Academic / Research Use | **97,065 HTTP requests** | 72,000 Normal<br>25,065 Anomalous | **Track B:** Controlled full HTTP requests (normalized) |
| **Real-World ModSecurity Dataset** | MDPI Data 2025 / CERN Zenodo (`doi:10.3390/data10110186`, record `17178461`) | Multi-part ModSecurity v2 audit logs (30 daily files) | Creative Commons Attribution (CC-BY 4.0) | **151,845 multi-part transactions** | 100% WAF-blocked (Attack-focused) | **External Evaluation:** Real-world WAF exploit recall |
| **Curated Web Traffic & Hard Negatives** | BaseeraSec Engineering Corpus + W3C / OpenAPI clean query templates | Structured JSONL | MIT / Internal Clean Room | **2,500+ records** | 100% Benign (Hard Negatives + Standard Queries) | **Track C:** Hard negative suppression & multi-host de-biasing |

---

## 3. Detailed Source Provenance & Limitations Audit

### 3.1 HttpParamsDataset
- **Authenticity:** Verified against upstream git repository commit `d9295f84...`.
- **Integrity:** SHA-256 for `payload_full.csv`: `cb2d4715fbc3585ff6c34bbfae534f3c783c26d83395b05813359691b00e39b9`.
- **Strengths:** 100% unique parameter strings covering 6 major attack categories (SQLi, XSS, CMDi, LFI, LDAPi, SSI) and diverse benign values (addresses, numbers, normal Spanish/English prose).
- **Limitations:** Lacks HTTP request line and headers; cannot be used alone to evaluate request-level context.

### 3.2 CSIC 2010 HTTP Dataset
- **Authenticity:** Verified against academic archive `dataset_cisc_train_test.tar.gz` (SHA-256: `9034ef8c792942ea7dd59fb53183aaef8a9ff604fc81a1a79fbbcf9d2dd919c6`).
- **Strengths:** Provides realistic multi-line HTTP requests with POST form parameters, headers, and query strings.
- **Identified Limitations (from Phase 4.2.1 Audit):**
  1. Simulated against a single bookstore web application (`/tienda1/`).
  2. Invariant Konqueror browser user-agent.
  3. Method confounding: `PUT` requests exist exclusively in anomalous traffic.
- **v3 Mitigation:** Generic headers are stripped/normalized, and requests are partitioned strictly by route groups.

### 3.3 Real-World ModSecurity Dataset (Zenodo 17178461)
- **Authenticity:** Verified against official Zenodo release `owasp.zip` (SHA-256: `909efad875fa655513257008cf67d4cb166299b9dd6dbe210c4d87f7b11d33cb`).
- **Strengths:** 151,845 real-world production transactions containing live botnet attacks, WordPress exploit probes, and PHP injection vectors intercepted in live web infrastructure.
- **Critical Limitations:**
  1. Attack-only dataset: Represents 100% WAF-blocked traffic.
  2. Must **never** be used to measure false-positive rate or specificity.
  3. Multi-part audit logs require proper concatenation of Section B (headers) and Section C (POST body).
- **v3 Mitigation:** Reserved strictly for external attack-recall benchmarking.

---

## 4. Storage & Verification Path

All raw data files are preserved intact and linked under:
- `data/lightgbm_v3/raw/csic_2010/`
- `data/lightgbm_v3/raw/httpparams/`
- `data/lightgbm_v3/raw/modsecurity_zenodo/`

Zero raw data was deleted, overwritten, or modified.
