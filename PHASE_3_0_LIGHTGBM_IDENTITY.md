# PHASE 3.0 — INVESTIGATION C: LIGHTGBM IDENTITY REPORT
## Forensic Architecture, TF-IDF Pipeline, Feature Space & HTTP Attack Specialization

**Audit Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Commit:** `a100c6d37a1a2da4b2b43cb373403abbff265f00`  
**Execution Mode:** STRICT READ-ONLY FORENSIC AUDIT (Zero code, model weight, or threshold modifications)

---

## 1. Executive Identification & Cryptographic Provenance

| Parameter | Observed Forensic Value | Verification Method |
|---|---|:---:|
| **Model Weights File** | `core/ai/models/Nazzoor_Models/lgbm_model.pkl` (2,950,036 bytes) | Filesystem |
| **Model Weights SHA-256** | `0eee51c485e6f6e70892dd5259e238b3e480ff8e5b70740c4c2221668d44ab40` | `hashlib.sha256` |
| **TF-IDF Vectorizer File** | `core/ai/models/Nazzoor_Models/tfidf_vectorizer.pkl` (1,060,136 bytes) | Filesystem |
| **TF-IDF SHA-256** | `00b870541ca4831919e7ff6ae18d781b05d81522c6dacdb247af554c8cd0d133` | `hashlib.sha256` |
| **Framework & Class** | `lightgbm.sklearn.LGBMClassifier` (LightGBM 4.7.0, scikit-learn 1.6.1 serialization) | `joblib.load` |
| **Number of Trees** | 500 gradient boosted decision trees (`num_trees: 500`) | `booster_.num_trees()` |
| **Number of Features** | Exactly 30,000 features (`n_features_in_: 30000`) | `model.n_features_in_` |
| **Objective Function** | `binary` (binary cross-entropy / logloss) | `model.objective_` |
| **Output Classes** | `[0, 1]` (`model.classes_`) | Serialized numpy array |

---

## 2. Feature Extraction Pipeline & Vocabulary Space

The TF-IDF vectorizer artifact (`tfidf_vectorizer.pkl`) is an `sklearn.pipeline.FeatureUnion` combining two feature extraction pipelines:

1. **Word N-Grams (`word`):**
   - Class: `sklearn.feature_extraction.text.TfidfVectorizer`
   - N-gram Range: `(1, 2)` (Unigrams and Bigrams)
   - Max Features: 10,000 features
2. **Character N-Grams (`char`):**
   - Class: `sklearn.feature_extraction.text.TfidfVectorizer`
   - N-gram Range: `(3, 5)` (Character n-grams from 3 to 5 characters)
   - Max Features: 20,000 features
- **Total Combined Features:** $10,000 + 20,000 = 30,000$ features.

### 2.1 Top Discriminative Features (By Split Gain):
The top 10 features by decision tree gain demonstrate that LightGBM was fine-tuned on **HTTP Web Request Corpora (specifically matching the CSIC 2010 HTTP Dataset)**:
1. `word__8080 tienda1` (Gain: 267,069.87) $\implies$ Exact URI host/path signature of CSIC 2010 web application testbed (`tienda1`)!
2. `char__ ) ` (Gain: 100,357.30) $\implies$ SQLi parenthesis balancing.
3. `char__lert` (Gain: 79,993.34) $\implies$ XSS `alert` substring.
4. `word__b1` (Gain: 76,108.83) $\implies$ CSIC 2010 parameter name (`B1=Entrar`).
5. `char__%2f` (Gain: 64,313.15) $\implies$ URL-encoded forward slash (Path traversal / XSS).
6. `char__%25` (Gain: 52,785.30) $\implies$ Double encoding token `%`.
7. `char__%3d` (Gain: 47,062.99) $\implies$ URL-encoded equals sign `=`.
8. `word__post` (Gain: 45,269.77) $\implies$ HTTP POST method token.
9. `char__oa=` (Gain: 42,479.12) $\implies$ CSIC parameter substring (`id_persona=`).
10. `char__alert` (Gain: 40,424.97) $\implies$ JavaScript XSS marker.

---

## 3. Expected Task & Domain Identification

### 3.1 Task Classification:
- **HTTP Payload & Web Attack Screening (DAST / WAF Reconnaissance):** **`PROVEN`**  
  The feature space is unambiguously constructed from HTTP requests, URI parameters, URL-encoded exploit tokens, SQL injection strings, and XSS script tags.
- **Source Code Vulnerability Detection (SAST):** **`UNSUPPORTED`**  
  Does not understand programming language ASTs, function calls, or dataflow.
- **General English NLP:** **`UNSUPPORTED`**  
  Highly biased toward URL/HTTP syntax; normal words colliding with attack tokens (e.g., `"and"`) risk false positives.

---

## 4. Label Semantics Status

- `model.classes_` contains `[0, 1]`.
- Feature importance and test evaluations establish that Class 1 correlates with malicious web patterns, and Class 0 with benign web traffic.
- However, because the original training script and dataset are absent from the repository, training provenance cannot be authoritatively audited.

**Formal Status:** **`LABEL_SEMANTICS_UNVERIFIED (PROVEN BY EMPIRICAL CORRELATION ONLY)`**
