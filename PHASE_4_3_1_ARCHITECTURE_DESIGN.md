# BASEERASEC — PHASE 4.3.1
## Dataset Architecture Design for LightGBM v3

**Role:** Senior Machine Learning Data Engineer & Cybersecurity ML Architect  
**Target Model:** LightGBM v3 (`models/lightgbm_v3/`)  
**Status:** Approved Design Specification  
**Date:** 2026-11-27  

---

## 1. Architectural Philosophy & Lessons Learned from v2

The Phase 4.2.1 forensic audit revealed that the legacy approach of **blindly flattening heterogeneous HTTP traffic and isolated parameters into raw text strings** caused severe domain confounding:
1. **Shortcut Learning:** Standard HTTP request headers (`User-Agent`, `Accept`, `Host`) were present only in synthetic CSIC requests, leading the classifier to flag any clean, real-world HTTP request (`GET /robots.txt`) as malicious ($P > 0.94$).
2. **Context Collapse:** An attack payload inside a query parameter was treated identically to an entire HTTP stream, conflating protocol syntax with malicious semantics.
3. **Evaluation Incoherence:** Full HTTP requests and single parameter strings were mixed in evaluation metrics without separating their structural tracks.

### The v3 Core Principle:
> *LightGBM v3 must evaluate the **security-relevant attack surfaces** of an HTTP transaction (Path, Query String, Form/JSON Body, and Specific Header Payloads) without allowing generic transport headers (`Accept`, `Connection`, browser `User-Agent`) to act as classification shortcuts.*

---

## 2. Multi-Track Input Architecture

LightGBM v3 establishes three distinct, well-defined input tracks:

```mermaid
flowchart TD
    Input["Input Data Stream"] --> Dispatcher{"Input Track Dispatcher"}
    
    Dispatcher -->|"Track A: Isolated Parameters"| TrackA["Track A: Parameter / Payload Level<br>(Query values, form inputs, JSON fields)"]
    Dispatcher -->|"Track B: Normalized Requests"| TrackB["Track B: HTTP Request Level<br>(Method + Path + Query + Decoded Body)"]
    Dispatcher -->|"Track C: Hard Negatives"| TrackC["Track C: Benign Prose & Complex Queries<br>(SQL/XSS keywords in natural language)"]
    
    TrackA --> NormA["Parameter Canonicalization<br>(URL decode, unicode normalize)"]
    TrackB --> NormB["Protocol Header De-Biasing<br>(Strip client UA & host; preserve Content-Type & Cookie payloads)"]
    TrackC --> NormC["Contextual Formatting<br>(Form fields, pagination, search text)"]
    
    NormA --> Representation["Unified Structured Record Schema (JSONL)"]
    NormB --> Representation
    NormC --> Representation
```

### Track A: Isolated Parameters & Exploit Strings
- **Nature:** Standalone parameter values, injection vectors, and payload strings extracted by web scanners, WAF decoders, and crawler forms.
- **Example:** `' UNION SELECT null, username, password FROM users--` or `sort=price_asc`.
- **Target Consumer in BaseeraSec:** `RequestGateway`, `local_scanner.py`, and detector engines evaluating individual parameters.

### Track B: Normalized Full HTTP Requests
- **Nature:** Complete HTTP request streams where transport headers are normalized to eliminate source confounding.
- **Components Preserved:** HTTP Method (`GET`, `POST`, `PUT`, `DELETE`), Request Path, Query Parameters, `Content-Type`, `Cookie` payloads, and Body Content (JSON, URL-encoded, or raw).
- **Components Stripped / Canonicalized:** Invariant browser user-agents, connection headers, caching directives, and local IP host headers that otherwise cause shortcut memorization.
- **Target Consumer in BaseeraSec:** Gateway proxy inspection and full HTTP transaction auditing.

### Track C: Natural-Language Hard Negatives
- **Nature:** High-risk benign inputs containing vocabulary overlapping with attack signatures (e.g. `subscription`, `select a country`, `drop us a line`, `table reservations`).
- **Target Purpose:** Direct calibration of false-positive rate on natural language and structured configurations.

---

## 3. Unified Structured JSONL Record Schema

Every record across all datasets in v3 is converted into a structured JSONL schema:

```json
{
  "sample_id": "LGBM3_PARAM_001042",
  "input_track": "isolated_parameter",
  "source_dataset": "HttpParamsDataset",
  "license": "MIT",
  "method": null,
  "path": null,
  "query_string": null,
  "headers": {},
  "body": null,
  "raw_text": "subscription_description_text",
  "canonical_text": "subscription_description_text",
  "normalized_tokens": "subscription description text",
  "label": 0,
  "label_semantic": "benign",
  "attack_family": "benign_hard_negative",
  "cwe": null,
  "group_id": "grp_hard_neg_subscription",
  "is_external_evaluation_only": false
}
```

---

## 4. Feature Extraction Strategy for LightGBM

To ensure 100% production compatibility with `core/ai/local_model_analyzer.py` while preventing feature explosion:

1. **Dual Sub-Vectorizers (FeatureUnion):**
   - **Word Vectorizer:** `TfidfVectorizer(token_pattern=r'(?u)\S+', max_features=10000, ngram_range=(1, 2), sublinear_tf=True)`
     - Captures exact command separators (`;`, `|`, `&&`), SQL operators (`UNION`, `SELECT`), and path traversal tokens (`../`).
   - **Character Vectorizer with Word Boundaries:** `TfidfVectorizer(analyzer='char_wb', max_features=20000, ngram_range=(2, 5), sublinear_tf=True)`
     - Word-boundary awareness (`char_wb`) ensures character n-grams like `script` do not match inside larger words like `subscription` (` sub`, `subs`).
2. **Total Feature Dimensionality:** Exactly **30,000 sparse dimensions**, guaranteeing zero runtime overhead and drop-in compatibility.

---

## 5. Group-Aware Partitioning Strategy

To permanently eliminate the 67.62% endpoint leakage discovered in Phase 4.2.1:
- Every sample is assigned a **`group_id`** based on:
  - Application Route / Endpoint (for HTTP requests),
  - Attack Template Family (for exploit payloads),
  - Domain Lexical Cluster (for hard negatives).
- Partitioning uses **Group-Aware Splitting** (`GroupShuffleSplit`):
  - **70% Training Set:** All samples belonging to Group X stay exclusively in Train.
  - **15% Validation Set:** Hyperparameter and threshold selection ($\tau^*$) only.
  - **15% Internal Test Set:** Final frozen benchmark.
  - **External Evaluation Set:** ModSecurity Zenodo dataset held out completely as an external evaluation corpus.
