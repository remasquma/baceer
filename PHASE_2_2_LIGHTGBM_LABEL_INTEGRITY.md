# PHASE 2.2 — INVESTIGATION C: LIGHTGBM LABEL INTEGRITY REPORT
## Comprehensive Audit of Serialized Artifacts, Classes, Encoders & Semantic Provenance

**Audit Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Commit:** `a100c6d37a1a2da4b2b43cb373403abbff265f00`  
**Execution Mode:** STRICT READ-ONLY INVESTIGATION (Zero code or configuration modifications)

---

## 1. Scope & Investigation Objectives

Previous reports claimed:
- Class 0 = Benign
- Class 1 = Malicious

This investigation audits the serialized model directly to determine what can be proven scientifically versus what remains an empirical inference.

---

## 2. In-Depth Inspection of Serialized Artifacts

### 2.1 File Paths and Cryptographic Hashes
- Model: `core/ai/models/Nazzoor_Models/lgbm_model.pkl`  
  SHA-256: `0eee51c485e6f6e70892dd5259e238b3e480ff8e5b70740c4c2221668d44ab40` (2,950,036 bytes)
- Vectorizer: `core/ai/models/Nazzoor_Models/tfidf_vectorizer.pkl`  
  SHA-256: `00b870541ca4831919e7ff6ae18d781b05d81522c6dacdb247af554c8cd0d133` (1,060,136 bytes)

### 2.2 Serialized Object Architecture
Inspection via `joblib.load()`:
```python
Type: lightgbm.sklearn.LGBMClassifier
Objective: binary
Classes: np.array([0, 1])
n_classes_: 2
n_features_in_: 30,000
Booster Params: {
    'boosting_type': 'gbdt',
    'learning_rate': 0.05,
    'num_leaves': 31,
    'objective': 'binary',
    'metric': ['binary'],
    'num_iterations': 500,
    'random_state': 42
}
```

### 2.3 Label Encoder Audit
The `LGBMClassifier` object contains an internal `_le` attribute:
```python
model._le: sklearn.preprocessing.LabelEncoder
model._le.classes_: np.array([0, 1])
```
- **Finding:** The training script fitted `LabelEncoder` directly on integer labels `0` and `1`.
- **Finding:** The training script did **not** fit `LabelEncoder` on string labels (e.g., `["benign", "malicious"]`).
- Consequently, the serialized object does not preserve string class names in its metadata.

### 2.4 Training Scripts & Dataset Provenance
- Repository-wide search and commit history review (`commit c985971c16f86bda7df64b086dcb5add002841be`) confirm:
  - Zero training scripts exist in the repository.
  - Zero training datasets exist in the repository.
  - Zero model cards or documentation detailing the original dataset schema exist.
- Therefore, the original ground-truth labels from the training dataset cannot be audited directly from source code or documentation.

---

## 3. Proven vs. Empirically Observed Semantics

To uphold strict scientific integrity, we must separate facts from inferences:

1. **PROVEN FACT (Class Ordering):**
   - The model has two output classes ordered as `[0, 1]`.
   - `model.predict_proba()` returns `[P(Class 0), P(Class 1)]`.

2. **EMPIRICALLY OBSERVED BEHAVIOR (Behavioral Alignment):**
   - The top TF-IDF features that correlate most heavily with Class 1 are attack signatures:
     - `char__%27` (URL-encoded single quote)
     - `char__%2f` (URL-encoded forward slash)
     - `char__<sc` (`<script` tag prefix)
     - `char__scri` (`script` token)
     - `word__union`, `word__select`
   - Common attack vectors receive Class 1 probabilities of $>89\%$ to $>99\%$:
     - `' OR '1'='1'`: Class 1 = 89.47%
     - `1 UNION SELECT ...`: Class 1 = 99.98%
     - `<script>alert(1)</script>`: Class 1 = 99.84%
     - `; cat /etc/passwd`: Class 1 = 99.99%
   - Benign text receives lower Class 1 probabilities:
     - `def add(a, b): return a + b`: Class 1 = 0.02%
     - `page=2&limit=50&sort=desc`: Class 1 = 0.00%
     - `alice.bob@university.edu`: Class 1 = 0.03%

3. **SCIENTIFIC DISTINCTION:**
   - While the empirical evidence strongly indicates that Class 1 was intended to denote malicious/anomalous input and Class 0 benign input, **the original training-label mapping cannot be formally verified without the training data or training script**.

---

## 4. Formal Conclusion & Label Status Designation

In accordance with Phase 2.2 audit rules:
> *If original training evidence is unavailable, explicitly retain: LABEL_SEMANTICS_UNVERIFIED. Do not infer semantic meaning from a few manually selected payloads.*

**Formal Verdict:**
- The status of LightGBM label semantics must be formally designated as:  
  **`LABEL_SEMANTICS_UNVERIFIED (PROVEN BY EMPIRICAL CORRELATION ONLY)`**.
- BaseeraSec should not advertise "verified labels" when training provenance is absent from the repository.
