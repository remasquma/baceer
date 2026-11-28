# BASEERASEC — PHASE 4.2.1
## Corrective Dataset Integrity, Leakage & Evaluation Audit
### Target Model: LightGBM v2 (`models/lightgbm_v2/`)

**Role:** Senior Machine Learning Forensic Auditor  
**Project:** BaseeraSec (`baseera_sec_clean`)  
**Audit Scope:** Independent forensic review of Phase 4.2 LightGBM v2 dataset preparation, feature extraction, threshold selection, and reported evaluation metrics  
**Execution Mode:** STRICT READ-ONLY AUDIT (Zero model retraining, zero file modifications)  
**Date:** 2026-11-27  

---

## 1. Executive Summary & Audit Verdict

This forensic audit was conducted to independently evaluate the validity of the reported **99.90% accuracy** and **100% ModSecurity recall** of LightGBM v2 from Phase 4.2.

While Phase 4.2 successfully eliminated exact duplicate strings across splits and improved parameter-level classification, forensic investigation revealed **six critical methodological flaws** that artificially inflated reported performance and created severe domain shortcut learning:

1. **Benchmark Contamination:** Curated hard-negative samples used to claim benchmark improvements (e.g. `subscription_description_text`) were directly injected into `train.jsonl` and `val.jsonl`.
2. **Structural & Endpoint Leakage:** Despite 0% exact string duplication, **67.62% of CSIC HTTP endpoints in the test set were already present in the training set**, masking generalization failure.
3. **CSIC Source-Label Confounding:** The model learned protocol artifacts (e.g. `PUT` methods existing exclusively in anomalous traffic, and the synthetic Konqueror `/tienda1/` URL prefix) rather than genuine exploit logic.
4. **ModSecurity Parser Flaw:** The parser collected only Section B (request line/headers) and **completely discarded Section C (POST bodies)**, while a variable scope error caused **4,954 out of 5,000 transactions to be misattributed to `path_traversal`**.
5. **Hard Negative Sparsity & Generalization Failure:** 23 of 31 hard negatives entered training, leaving only 3 in the internal test set. When tested on an unseen sentence containing `select` (`HARD_NEG_0018`), the model failed with a **False Positive ($P = 0.78$)**.
6. **Severe Domain Shift on Clean HTTP Traffic:** When evaluated against ordinary, non-CSIC clean HTTP requests (such as `GET /robots.txt` or `GET /index.html`), the model classifies them as **Malicious with $P > 0.94 - 0.99$**.

### Formal Audit Verdict:
$$\mathbf{REQUIRES\_DATASET\_REBUILD\_AND\_RETRAINING}$$

*Justification:* LightGBM v2 functions effectively as an isolated parameter classifier, but is completely unusable as a full HTTP request classifier due to severe false-positive collapse on standard web traffic. It **cannot be deployed to production** in its current form.

---

## 2. Forensic Audit Findings & Detailed Evidence

### Finding 1: Pilot Benchmark Contamination

- **Verified Fact:** In `datasets/phase_4_2_lightgbm_processed/prepare_datasets.py` (lines 80–125), the helper function `generate_hard_negatives()` created 31 specific samples. These were added directly into the candidate pool `internal_pool` and subsequently partitioned into `train.jsonl` (23 samples), `val.jsonl` (5 samples), and `internal_test.jsonl` (3 samples).
- **Exact Matches Found:**
  - `HARD_NEG_0000` (`'subscription_description_text'`) was assigned to **`train.jsonl`**.
  - `HARD_NEG_0008` (`'Select your order preference and confirmation'`) was assigned to **`train.jsonl`**.
  - `HARD_NEG_0010` (`'apples and oranges comparison report'`) was assigned to **`train.jsonl`**.
  - `HARD_NEG_0009` (`'1 or 2 items selected in the shopping cart'`) was assigned to **`train.jsonl`**.
  - `HARD_NEG_0020` (`'sort=desc&limit=50&offset=100'`) was assigned to **`val.jsonl`**.
- **Impact on Reported Metrics:**
  In Phase 4.2 Report Section 7, the report claimed a "breakthrough" because the retrained model correctly classified `LGBM-BENIGN-08` (`subscription_description_text`) with $P = 0.0114$. Forensic analysis proves this was **memorization of training data**, not generalized learning. The benchmark was contaminated.
- **Corrective Action:**
  All evaluation benchmarks (including Phase 3.1 pilot samples and test hard negatives) must be strictly isolated from the training corpus. No sample or syntactic variant thereof may appear in both partitions.

---

### Finding 2: Cross-Split Analysis & Structural Leakage

- **Verified Fact:** Cross-split exact and normalized duplication was audited across `train.jsonl`, `val.jsonl`, and `internal_test.jsonl`:
  - Exact string overlap: **0 samples (0.0%)**.
  - URL-decoded / lowercase normalized overlap: **0 samples (0.0%)**.
- **Structural Endpoint Leakage:**
  - Auditing CSIC 2010 request line endpoints (`(GET|POST|PUT) /path`) revealed:
    - Unique CSIC endpoints in `train.jsonl`: **884**.
    - Unique CSIC endpoints in `internal_test.jsonl`: **315**.
    - Shared CSIC endpoints between Train and Test: **213**.
    - **Endpoint Leakage Rate:** $\mathbf{67.62\%}$ of CSIC test endpoints were already seen in training.
- **Impact on Reported Metrics:**
  Because the CSIC bookstore application contains a limited number of URL routes, random stratified splitting placed requests to the same endpoints in both train and test. The model learned path-specific associations rather than general attack detection, inflating test accuracy to 99.90%.
- **Corrective Action:**
  Implement **Group-Aware Splitting** (e.g. `GroupKFold` or route-based partitioning) ensuring that all requests targeting a specific URL path or application module reside exclusively in either the training or the test split.

---

### Finding 3: CSIC Source and Label Confounding

- **Verified Fact:** Analysis of the raw CSIC files (`cisc_normalTraffic_train.txt` vs `cisc_anomalousTraffic_test.txt`) revealed structural confounding:
  1. **HTTP Method Confounding:** In anomalous traffic, `PUT` requests occur frequently (69 per 5,000 requests), whereas normal traffic contains **exactly 0 PUT requests**. Any request containing `PUT` is automatically classified as malicious based purely on the method token.
  2. **POST Method Disproportion:** Anomalous traffic contains ~40% POST requests (`Content-Type` present in 39.8%), compared to only ~21% in normal traffic (`Content-Type` present in 21.6%).
  3. **Synthetic Path Signature:** Both normal and anomalous CSIC requests share the artificial prefix `http://localhost:8080/tienda1/` and the hardcoded user-agent `Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)`.
- **Observed Generalization Failure:**
  When standard, benign real-world requests were evaluated by LightGBM v2:
  - `GET / HTTP/1.1\r\nHost: google.com`: $\mathbf{P(\text{malicious}) = 0.9919}$ (False Positive)
  - `GET /index.html HTTP/1.1\r\nHost: example.com`: $\mathbf{P(\text{malicious}) = 0.9995}$ (False Positive)
  - `GET /robots.txt HTTP/1.1\r\nHost: wikipedia.org`: $\mathbf{P(\text{malicious}) = 0.9790}$ (False Positive)
- **Interpretation & Impact:**
  The model suffered severe **shortcut learning**. Because all normal training requests had the CSIC Konqueror bookstore format and normal parameter strings had no HTTP headers, the model learned that **any HTTP request not matching the CSIC bookstore is an attack**.
- **Corrective Action:**
  De-couple HTTP request headers from attack classification. Strip out invariant routing prefixes and train on a diverse corpus of real-world benign HTTP requests (e.g. from Common Crawl or standard web crawler traffic) rather than a single synthetic application.

---

### Finding 4: ModSecurity Parser Audit & Payload Omission

- **Verified Fact:** In `datasets/phase_4_2_lightgbm_processed/prepare_datasets.py` (lines 170–198), the parser for `modsec_audit.anon.log`:
  ```python
  if sec_tag == "B":
      current_section = "B"
      req_lines = []
  elif sec_tag == "Z":
      full_req = "".join(req_lines).strip()
      # Only Section B lines were ever added to req_lines!
  ```
  1. **Omission of Section C (POST Bodies):** The parser collected lines only when `current_section == "B"`. Section C (containing POST bodies) was **completely omitted**. Consequently, for all POST attack transactions, the actual payload was discarded, and only the request line and headers reached the model.
  2. **Variable Carry-Over Flaw:** `rule_info = "modsecurity_blocked"` was initialized outside the log-reading loop and was never reset between transactions. The first transaction that triggered an LFI rule set `rule_info = "path_traversal"`, causing **4,954 out of 5,000 transactions to be erroneously labeled `path_traversal`**.
- **Impact on Reported Metrics:**
  The reported "100.00% ModSecurity recall" in Phase 4.2 was an artifact of Finding 3: the model predicted $P > 0.90$ for *all* external HTTP requests regardless of content, including requests that had their payloads stripped!
- **Corrective Action:**
  Rewrite the ModSecurity parser to properly assemble Section B (headers) and Section C (body), and reset all transaction metadata at boundary `--<txid>-A--`.

---

### Finding 5: Hard Negative Evaluation & Generalization Failure

- **Verified Fact:**
  - Total curated hard negatives: 31.
  - Assigned to `train.jsonl`: **23 (74.2%)**.
  - Assigned to `val.jsonl`: **5 (16.1%)**.
  - Assigned to `internal_test.jsonl`: **3 (9.7%)**.
- **Test Set Hard Negative Breakdown:**
  1. `HARD_NEG_0025` (`search_term=data+structures+and+algorithms&lang=cpp`): Correct ($P = 0.0002$).
  2. `HARD_NEG_0002` (`description of the manuscript submitted for publication`): Correct ($P = 0.0002$).
  3. `HARD_NEG_0018` (`select a country from the dropdown list`): **FAILED — False Positive ($\mathbf{P = 0.779989}$, Predicted Class 1)**.
- **Interpretation & Impact:**
  On the internal test set, the false positive rate on hard negatives was **33.33% (1 out of 3)**. The model correctly classified `"Select your order preference and confirmation"` in Phase 4.2 only because it was memorized from training (`HARD_NEG_0008`). When faced with an unseen sentence beginning with `select`, the model flagged it as malicious with 78% confidence.
- **Corrective Action:**
  Expand hard negative coverage from 31 samples to at least 2,000+ natural language sentences containing SQL/XSS keywords (`select`, `table`, `from`, `script`, `alert`, `union`), and evaluate them on an independent test split.

---

### Finding 6: Threshold Selection Audit

- **Verified Fact:** In `models/lightgbm_v2/train_and_evaluate.py` (lines 148–162):
  ```python
  thresholds = np.linspace(0.20, 0.80, 31)
  for th in thresholds:
      m = compute_detailed_metrics(y_val, val_probs, threshold=th)
      if m["f1_score"] > best_f1 and m["false_positive_rate"] <= 0.03:
          best_f1 = m["f1_score"]
          best_thresh = th
  ```
- **Audit Findings:**
  1. The threshold $\tau^* = 0.60$ was indeed selected using **validation data only**, satisfying the non-contamination requirement.
  2. The selection objective was specifically to **maximize F1-score subject to $\mathbf{\text{FPR} \le 0.03}$**.
  3. However, because the validation set suffered from the same CSIC shortcut learning and lacked diverse external clean traffic, the calculated validation FPR (0.02%) was unrepresentative of real-world traffic.
- **Impact:**
  While the threshold selection methodology was formally correct, the unrepresentative validation distribution led to an overly permissive threshold for real HTTP requests.

---

## 3. Comparative Finding Matrix

| Finding | Nature | Source File | Impact on Phase 4.2 Claims | Corrective Action Required |
|---|---|---|---|---|
| **Pilot Contamination** | Verified Fact | `prepare_datasets.py:97` | Invalidated benchmark independence claims | Quarantine evaluation samples; enforce strict hash-based exclusion |
| **CSIC Endpoint Leakage** | Verified Fact | `prepare_datasets.py:195` | Test accuracy (99.9%) inflated by path memorization | Implement group-aware endpoint splitting |
| **CSIC Confounding** | Observed Behavior | `cisc_normalTraffic_train.txt` | Normal web traffic flagged as attack ($P > 0.94$) | Decouple header syntax; train on multi-host benign requests |
| **ModSecurity Parser Flaw** | Verified Fact | `prepare_datasets.py:175` | POST bodies omitted; rule categories misattributed | Rewrite parser to concatenate Sections B + C; reset per transaction |
| **Hard Negative Failure** | Observed Behavior | `models/lightgbm_v2/` | Unseen `select` sentence failed ($P = 0.78$) | Expand hard negative dataset to 2,000+ natural language samples |
| **Threshold Calibration** | Verified Fact | `train_and_evaluate.py:155` | Method was valid, but applied to confounded val set | Retain threshold tuning logic on reconstructed balanced val set |

---

## 4. Corrected Evaluation Design for Phase 4.3 Retraining

To rebuild a scientifically defensible LightGBM classifier, the following architecture must be implemented:

```mermaid
flowchart TD
    subgraph DataPrep["Corrected Data Engineering Pipeline"]
        direction TB
        P_Param["HttpParams Corpus<br>(31,067 params)"]
        P_CSIC["CSIC Cleaned Corpus<br>(Normalized paths, stripped headers)"]
        P_RealBenign["Real-World Benign Web Requests<br>(Common Crawl / Top Sites / Custom 2k)"]
        P_ModSec["ModSecurity Parsed Corpus<br>(Sections B + C concatenated)"]
        P_HardNeg["Expanded Hard Negatives<br>(2,000+ curated SQL/XSS prose)"]
    end

    subgraph Splitting["Group-Aware Partitioning"]
        direction TB
        Group["Group by URL Route & Attack Family<br>(Zero near-duplicate leakage)"]
        Train["Train Set (70%)"]
        Val["Validation Set (15%)"]
        Test["Locked Internal Test (15%)"]
    end

    DataPrep --> Group
    Group --> Train
    Group --> Val
    Group --> Test
```

### Key Engineering Requirements for Rebuild:
1. **Decoupled Input Modes:**
   - Either train a **Parameter-Level Classifier** (specialized strictly on query parameters, JSON fields, and form inputs), OR
   - Normalize full HTTP requests by separating routing lines from generic browser headers.
2. **Fixed ModSecurity Log Ingestion:**
   - Concatenate Section B (request line/headers) and Section C (body).
   - Properly parse Section H to extract the exact OWASP CRS rule ID per transaction.
3. **External Real-World Benign Traffic:**
   - Incorporate at least 5,000 real-world benign HTTP requests from open crawler logs to eliminate the false-positive collapse on non-CSIC websites.
4. **Group-Aware Splitting:**
   - Partition CSIC requests strictly by application route (`/publico/`, `/miembros/`, `/imagenes/`).

---

## 5. Final Status Determination

Based on the forensic evidence collected in this audit:

$$\mathbf{Status: \quad REQUIRES\_DATASET\_REBUILD\_AND\_RETRAINING}$$

- **Baseline Status:** LightGBM v2 (`models/lightgbm_v2/`) is preserved as an **experimental baseline only**. It demonstrates that n-gram FeatureUnion with boundary awareness (`char_wb`) successfully captures command injection syntax, but the dataset flaws prevent its production deployment.
- **Production Status:** The existing production scanner (`core/ai/local_model_analyzer.py`) remains locked to the legacy Nazzoor checkpoints. **No production code or model files were modified during this phase.**
