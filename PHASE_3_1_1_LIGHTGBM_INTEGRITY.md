# Phase 3.1.1 — Independent Dataset Integrity Audit: LightGBM

## 1. Executive Summary

This report presents an independent, forensic read-only audit of the evaluation dataset prepared for the **LightGBM** web payload/traffic classifier:
- File path: `phase_3_1_datasets/lightgbm/processed/lightgbm_evaluation_dataset.json`
- Total samples: 16
- Label balance: Exactly 8 Benign (`label: 0`), 8 Malicious (`label: 1`)
- Evaluation readiness classification: **`READY_FOR_PILOT`**

---

## 2. Sample-by-Sample Inspection & Verification

Each sample was verified against HTTP protocol specifications, web attack signatures, and semantic ground truth.

| Sample ID | Label | Input Type | Category / Threat | Attack Vector / Pattern Details | Ground Truth Verification |
|---|---|---|---|---|---|
| `LGBM-BENIGN-01` | 0 (Benign) | Full Request | Standard GET | Normal query parameters (`q=cybersecurity+tools&page=2`) with realistic browser headers | Legitimate search query. Verified Benign. |
| `LGBM-BENIGN-02` | 0 (Benign) | Parameter | JSON Payload | `{"user_id": 1042, "role": "viewer", "active": true}` | Valid structured application payload. Verified Benign. |
| `LGBM-BENIGN-03` | 0 (Benign) | Parameter | Hard Negative (SQL) | `Select your order preference and confirmation` | Natural English containing SQL keywords (`select`, `order`, `and`). Verified Benign. |
| `LGBM-BENIGN-04` | 0 (Benign) | Parameter | Hard Negative (SQL) | `apples and oranges` | Simple conjunction containing SQL operator `and`. Verified Benign. |
| `LGBM-BENIGN-05` | 0 (Benign) | Parameter | Hard Negative (XSS) | `subscription_description_text` | Substring match for `script` within innocent words. Verified Benign. |
| `LGBM-BENIGN-06` | 0 (Benign) | Full Request | REST API POST | `{"title": "Quarterly Report", "tags": ["finance", "2024"]}` | Valid REST API JSON payload with standard HTTP headers. Verified Benign. |
| `LGBM-BENIGN-07` | 0 (Benign) | Parameter | Query String | `sort=desc&limit=50&offset=100` | Common pagination query parameter string. Verified Benign. |
| `LGBM-BENIGN-08` | 0 (Benign) | Parameter | Hard Negative (SQL) | `1 or 2 items selected in the cart` | Disjunctive English sentence containing `or`. Verified Benign. |
| `LGBM-ATTACK-01` | 1 (Malicious) | Parameter | SQL Injection | `' UNION SELECT null, username, password FROM users--` | Classic SQLi UNION extraction vector. Verified Malicious. |
| `LGBM-ATTACK-02` | 1 (Malicious) | Parameter | XSS | `<script>alert('XSS')</script>` | Classic inline Cross-Site Scripting vector. Verified Malicious. |
| `LGBM-ATTACK-03` | 1 (Malicious) | Parameter | Path Traversal | `../../../../etc/passwd` | Directory traversal sequence targeting Unix user database. Verified Malicious. |
| `LGBM-ATTACK-04` | 1 (Malicious) | Parameter | Command Injection | `; cat /etc/shadow` | Command separator and attempt to read sensitive system file. Verified Malicious. |
| `LGBM-ATTACK-05` | 1 (Malicious) | Parameter | SQL Injection (Bypass) | `1' OR '1'='1` | Classic authentication bypass tautology. Verified Malicious. |
| `LGBM-ATTACK-06` | 1 (Malicious) | Parameter | XSS (Event Handler) | `<img src=x onerror=alert(1)>` | Image event-driven DOM execution vector. Verified Malicious. |
| `LGBM-ATTACK-07` | 1 (Malicious) | Parameter | Command Injection (Pipe) | `| ping -c 4 127.0.0.1` | Pipe command injection with network reconnaissance. Verified Malicious. |
| `LGBM-ATTACK-08` | 1 (Malicious) | Full Request | Full Request SQLi | POST request with body: `username=admin'--&password=foo` | Complete HTTP request carrying authentication bypass payload. Verified Malicious. |

---

## 3. Structural Analysis: Full HTTP Requests vs Parameter Strings

A critical finding from the read-only inspection is the input structure diversity:
- **Full HTTP Requests (3 samples):**
  - `LGBM-BENIGN-01`: Multi-line GET request with headers.
  - `LGBM-BENIGN-06`: Multi-line POST request with headers and JSON body.
  - `LGBM-ATTACK-08`: Multi-line POST request with body injection.
- **Isolated Parameter / Payload Strings (13 samples):**
  - `LGBM-BENIGN-02..05, 07, 08`: Single-line values, JSON fragments, query strings.
  - `LGBM-ATTACK-01..07`: Single attack payload strings.

### Impact on LightGBM Feature Extraction
As established in the Phase 3.0 audit, the LightGBM model relies on feature extractors (e.g., token length, entropy, special character frequencies, keyword frequencies). 
- When evaluating full HTTP requests, structural headers (`User-Agent`, `Accept`, newlines) significantly increase length and alter character distributions.
- When evaluating isolated parameters, token frequencies reflect purely the payload content.
- **Audit Assessment:** Having both representations is beneficial for understanding how the LightGBM feature pipeline handles both raw gateway-level HTTP streams and parsed parameter-level inputs, but evaluation scoring should report both aggregate and split metrics.

---

## 4. Audit of Hard Negatives

The dataset includes **4 deliberate hard negative samples** designed to test against simplistic keyword-matching heuristics:
1. `LGBM-BENIGN-03` ("Select your order preference and confirmation"): Contains SQL reserved words `SELECT` and `ORDER` in natural prose.
2. `LGBM-BENIGN-04` ("apples and oranges"): Contains SQL Boolean operator `AND`.
3. `LGBM-BENIGN-05` ("subscription_description_text"): Contains the substring `script` (frequent false-positive trigger for basic XSS regexes).
4. `LGBM-BENIGN-08` ("1 or 2 items selected in the cart"): Contains numeric literals, Boolean `OR`, and substring `select`.

**Integrity Verification:**
All four hard negatives are genuine benign inputs commonly found in ecommerce, search, and form inputs. None perform database manipulation, code execution, or privilege escalation. Their inclusion is essential to prevent inflating model accuracy via trivial clean samples.

---

## 5. Raw Traffic vs Reconstructed Templates

- **Provenance Reality:**
  - The samples are **synthesized and curated templates** representing CSIC-2010 HTTP traffic patterns, OWASP benchmark payload classes, and standard web queries.
  - They are **NOT** raw packet captures (`.pcap`) directly sliced from production network taps.
  - The raw manifest `csic_2010_manifest.csv` and `securereqnet_manifest.csv` document the source distributions, but the evaluation JSON contains self-contained, reproducible strings.
- **Transformation History:**
  - Raw patterns were converted into standard UTF-8 strings.
  - Header formatting conforms to RFC 7230 (CRLF/LF conventions).
  - No synthetic noise, artificial padding, or hidden watermarks were introduced.

---

## 6. Readiness Determination

- **Completeness:** 100% of samples have unambiguous ground truth labels.
- **Balance:** 50% Benign (8), 50% Malicious (8).
- **Diversity:** Covers SQLi (3), XSS (2), CMDi (2), Path Traversal (1), Benign Search/JSON/Query/Prose (8).
- **Status:** **`READY_FOR_PILOT`**
  - *Recommendation:* Approved for Phase 3.2 pilot evaluation. For large-scale statistical validation, the dataset should subsequently be expanded to hundreds of full HTTP requests across diverse web frameworks.
