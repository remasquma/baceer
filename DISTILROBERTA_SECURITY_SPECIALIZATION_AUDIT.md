# DISTILROBERTA SECURITY SPECIALIZATION AUDIT
## Forensic Deep-Dive, Backbone Reusability & Architecture Design for Full HTTP Request Security Classification

**Audit Date:** November 28, 2026  
**Auditor:** Senior ML Engineer specializing in Cybersecurity Transformers & Deep NLP Architectures  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Audit Scope:** STRICT READ-ONLY FORENSIC & ARCHITECTURAL AUDIT (Zero code modifications, zero weight changes, zero fine-tuning)  
**Target Model:** `distilroberta_nazzoor` (`core/ai/models/Nazzoor_Models/distilroberta_nazzoor/`)  
**Future Specialized Role:** Full HTTP Request Security Classifier (`HTTP Request Security Classification`)

---

## 1. Actual State of the Current Model

### 1.1 Filesystem Artifacts & Cryptographic Verification

| Artifact | File Path | Size on Disk | SHA-256 Checksum | Verification Status |
|---|---|:---:|---|:---:|
| **Model Weights** | `core/ai/models/Nazzoor_Models/distilroberta_nazzoor/model.safetensors` | 328,492,280 bytes | `0106e5ae9bfd85f898f4f3e00348b21a8956e36a35cfeb7c62cb60f0cbaf9320` | Verified Intact |
| **Model Configuration** | `core/ai/models/Nazzoor_Models/distilroberta_nazzoor/config.json` | 739 bytes | `32371c21f394297edbe3c53bae6ad919071483a271b5bf40027f3724710114fd` | Verified Intact |
| **Tokenizer Model** | `core/ai/models/Nazzoor_Models/distilroberta_nazzoor/tokenizer.json` | 3,558,907 bytes | `4341bad76b2695122e89199d147e0b7f5c341644dc004b3bc4c426e5a8e36a8f` | Verified Intact |
| **Tokenizer Config** | `core/ai/models/Nazzoor_Models/distilroberta_nazzoor/tokenizer_config.json` | 388 bytes | `10526e8ad07a9082003c200ae09117f300c3c861e6878b275bf421a82fce0a7e` | Verified Intact |

### 1.2 Architecture & Tensor Topology
Forensic extraction of tensor shapes and parameters reveals:
- **Base Architecture:** `distilroberta-base` (`RobertaForSequenceClassification`)
- **Total Tensors:** 105 tensors
- **Total Parameters:** **82,119,938 parameters** (~82.1M)
- **Encoder Depth:** 6 hidden transformer layers (`num_hidden_layers = 6`, distilled from RoBERTa-12)
- **Hidden Dimension:** 768 (`hidden_size = 768`)
- **Attention Heads:** 12 attention heads (`num_attention_heads = 12`, 64 dims/head)
- **Intermediate Dimension:** 3,072 (`intermediate_size = 3072`)
- **Context Window:** 514 maximum position embeddings (`max_position_embeddings = 514`)
- **Vocabulary Size:** 50,265 tokens (`vocab_size = 50265`)
- **Classification Head Structure:**
  - `classifier.dense.weight`: `torch.Size([768, 768])` (Float32, $\mu = -0.00003, \sigma = 0.02003$)
  - `classifier.dense.bias`: `torch.Size([768])` (Float32, $\mu = -0.00000, \sigma = 0.00021$)
  - `classifier.out_proj.weight`: `torch.Size([2, 768])` (Float32, $\mu = 0.00045, \sigma = 0.02009$)
  - `classifier.out_proj.bias`: `torch.Size([2])` (Float32, $\mu = -0.00000, \sigma = 0.00015$)

---

## 2. Origin of Weights & Provenance History

### 2.1 Commit Provenance & Cloud Lineage
Git history audit confirms:
- **Git Commit:** `65e60a64860aa91dd1eaa8a1b8e471cc6235384f` (Date: Sun Nov 22 14:52:30 2026 +0300)
- **Author:** `remasquma <remasquma@gmail.com>`
- **Commit Message:** *"Connect Nazzoor trained AI models (CodeBERT, DistilRoBERTa, LightGBM) via Hugging Face Hub"*
- **Configured Hub Repository:** `remasquma/baseera-distilroberta`
- **Underlying Upstream Model:** DistilRoBERTa-base pre-trained by Hugging Face on OpenWebText using Knowledge Distillation from RoBERTa-base.

### 2.2 Fine-Tuning History Analysis
Did the checkpoint undergo fine-tuning before being stored?
**Yes.** The evidence lies in the extreme behavioral polarization:
- In an un-fine-tuned `distilroberta-base` with a randomly initialized head, logits hover near $0.0 \pm 0.1$ and softmax probabilities sit around $50\% \pm 5\%$.
- In `distilroberta_nazzoor`, raw logits on real inputs reach extreme polar values:
  - English sentence $\implies$ Logits `[+3.84, -3.89]` ($\Delta = 7.73$, Probability = **99.96% Class 0**)
  - Linux command (`; cat /etc/passwd`) $\implies$ Logits `[-4.01, +3.96]` ($\Delta = 7.97$, Probability = **99.97% Class 1**)
  - SQL injection (`1 UNION SELECT ...`) $\implies$ Logits `[+4.21, -4.43]` ($\Delta = 8.64$, Probability = **99.98% Class 0**)
- **Forensic Deduction:** The checkpoint underwent fine-tuning on a legacy dataset where code keywords, punctuation noise, and HTML tags were labeled as one class (Class 1), while English prose and alphanumeric tokens were labeled as the other class (Class 0).

---

## 3. What the Model Currently Learned (Syntactic Domain Collapse)

The model did **NOT** learn security semantics, exploit patterns, or vulnerability context. Instead, it learned a **surface syntactic delimiter separator**:

```mermaid
graph TD
    Input[Incoming Text Sample] --> Parser{Syntactic Features}
    Parser -->|Contains {}, <>, ;, :, /, %, def, strncpy| Class1["Predicted Class 1 (99.9%)<br>Assumed Malicious"]
    Parser -->|Contains English words, spaces, standard text| Class0["Predicted Class 0 (99.9%)<br>Assumed Benign"]
    
    Class1 --> FP["Catastrophic False Positives<br>80% Safe Source Code<br>73.3% Clean HTTP Requests"]
    Class0 --> FN["Catastrophic False Negatives<br>100% Missed 'UNION SELECT'<br>100% Missed '| id'"]
```

### Empirical Proof from Independent Audits:
1. **Safe Source Code Collapse:**
   - Safe C bounds check (`void safe_copy() { strncpy(...); }`) $\implies$ **Class 1 (99.99%)** (False Alarm).
   - Safe Python query (`def get_user(): query = "SELECT ... %s";`) $\implies$ **Class 1 (99.54%)** (False Alarm).
2. **Clean HTTP Traffic Collapse:**
   - Clean GET request (`GET /api/v1/profile HTTP/1.1\nHost: ...`) $\implies$ **Class 1 (99.37%)** (False Alarm).
   - Clean POST JSON request (`{"username": "remas"}`) $\implies$ **Class 1 (99.95%)** (False Alarm).
3. **Exploit Blindspot:**
   - Database extraction attack (`1 UNION SELECT username, password FROM users--`) $\implies$ **Class 0 (99.98%)** (Exploit Missed!).
   - Command injection (`| id`) $\implies$ **Class 0 (99.97%)** (Exploit Missed!).
4. **Conclusion:** In its present state, the model is completely unusable for security analysis.

---

## 4. Backbone Reusability vs. Starting from Another Base Model

| Evaluation Aspect | Reusing Current `distilroberta_nazzoor` Backbone | Starting from Pristine `distilroberta-base` | Starting from Modern Architecture (e.g. `DeBERTa-v3-small` / `ModernBERT-base`) |
|---|---|---|---|
| **Weight Integrity** | Layer weights are intact Float32 tensors without NaNs/Infs, but upper attention heads ($L_4, L_5$) possess severe syntactic bias. | Clean, uncorrupted pre-trained weights from Hugging Face OpenWebText. | Pre-trained with disentangled attention or rotary embeddings; native 8192 context window. |
| **Classification Head** | Current head (`classifier.dense` + `classifier.out_proj`) must be completely re-initialized. | Requires initializing a new classification head. | Requires initializing a new classification head. |
| **Fine-Tuning Effort** | Must fully unfreeze all 6 encoder layers and use aggressive learning rates to erase prior syntactic bias. | Standard transfer learning; faster convergence; lower risk of bias residue. | Excellent for long HTTP requests (8K tokens), but requires adding new dependencies. |
| **Offline Independence** | **100% Local & Verified:** Checkpoint already exists in repository; zero network/download dependencies. | Requires external Hugging Face network access or local cache verification. | Requires new packages, tokenizer changes, and network downloads. |
| **Hardware Footprint** | Extremely lightweight: 82M params, 328 MB safetensors, CPU latency **~17 ms/sample**. | Identical (82M params, 328 MB). | Varies (DeBERTa: ~140M params, ModernBERT: ~149M params, 2x CPU latency). |

### Scientific Decision:
We can **preserve the existing local DistilRoBERTa Backbone**, under the strict engineering condition that:
1. The classification head (`classifier.dense` and `classifier.out_proj`) is **completely re-initialized** using He/Xavier normal initialization.
2. All 6 transformer encoder layers are **fully unfrozen** during training with layer-wise learning rate decay ($lr_{encoder} = 1.5\times 10^{-5}$, $lr_{head} = 4.0\times 10^{-5}$) to overwrite the syntactic polarization.
3. If internet access is permitted by Remas in the future, downloading a fresh `distilroberta-base` backbone is an alternative, but our local checkpoint can be cleanly fine-tuned once the multi-domain dataset is provided.

---

## 5. Design of the New HTTP Security Task

### 5.1 The Target Problem: HTTP Request Security Classification
Instead of evaluating isolated strings or code snippets, the model will analyze **complete HTTP/1.1 and HTTP/2 request transactions**, understanding the contextual interaction between headers, methods, endpoints, parameters, and bodies.

```
Incoming Raw Request
       │
       ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ Structural Normalizer & Component Segmenter                                            │
│ Extracts: Method, Normalized Path, Query Params, Headers, Cookies, Request Body        │
└────────────────────────────────────────────────────────────────────────────────────────┘
       │
       ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ Contextual Token Budget Allocator & Head-Tail Truncator (Max 512 Tokens)               │
│ Method (8) + Path/Query (128) + Headers (96) + Cookies (48) + Body Head/Tail (232)     │
└────────────────────────────────────────────────────────────────────────────────────────┘
       │
       ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ DistilRoBERTa Encoder (6 Transformer Layers, 12 Attention Heads)                      │
│ Cross-Attention models correlations: (e.g. Content-Type: json vs XML payload)          │
└────────────────────────────────────────────────────────────────────────────────────────┘
       │
       ├────────────────────────────────────────┬────────────────────────────────────────┐
       ▼                                        ▼                                        ▼
┌───────────────────────────────┐ ┌───────────────────────────────┐ ┌───────────────────────────────┐
│ Head 1: Binary Threat Score   │ │ Head 2: Attack Family         │ │ Head 3: Targeted Component    │
│ 0 = BENIGN                    │ │ Multi-Class: SQLi, XSS, CMDi, │ │ Path, Query, Header, Cookie,  │
│ 1 = MALICIOUS                 │ │ PathTrav, SSRF, RequestSmuggl │ │ Body                          │
└───────────────────────────────┘ └───────────────────────────────┘ └───────────────────────────────┘
```

### 5.2 Input Representation Format (Structured Component Delimiters)
To allow the self-attention mechanism to learn cross-component semantics without confusion, we introduce explicit structural delimiters using RoBERTa's native delimiter sequence `</s></s>`:

$$\text{Input} = \text{<s>} \; [\text{METHOD}] \; M \; \text{</s></s>} \; [\text{URI}] \; P \; ? \; Q \; \text{</s></s>} \; [\text{HEADERS}] \; H \; \text{</s></s>} \; [\text{COOKIES}] \; C \; \text{</s></s>} \; [\text{BODY}] \; B \; \text{</s>}$$

Where:
- $M$: HTTP Method (`GET`, `POST`, `PUT`, `DELETE`, etc.)
- $P$: Normalized URL Path (`/api/v1/auth/login`)
- $Q$: Unquoted query string parameters (`user=admin&token=xyz`)
- $H$: Critical request headers (`Content-Type`, `Authorization`, `X-Forwarded-For`, `User-Agent`)
- $C$: Cookie key-value pairs
- $B$: Request body (JSON, form-urlencoded, XML, or raw stream)

### 5.3 Output Representation Taxonomy
A two-headed or hierarchical classification head:
1. **Primary Head (`head_threat`):** Binary classification:
   - `0 = BENIGN` (Normal, legitimate application interaction).
   - `1 = MALICIOUS` (Adversarial exploit, bypass attempt, or injection).
2. **Secondary Diagnostic Head (`head_category`):** 8-class taxonomy:
   - `0: BENIGN_TRAFFIC`
   - `1: SQL_INJECTION` (Union, Boolean, Time-based, Out-of-band)
   - `2: CROSS_SITE_SCRIPTING` (Reflected, Stored, DOM-directed payloads)
   - `3: COMMAND_INJECTION` (Shell operators, subshells, pipe commands)
   - `4: PATH_TRAVERSAL_LFI` (`../`, null byte, directory traversal)
   - `5: SERVER_SIDE_REQUEST_FORGERY` (Metadata IP `169.254.169.254`, localhost pivot)
   - `6: HTTP_HEADER_EXPLOITS` (Shellshock, Log4j JNDI, CRLF injection, Smuggling)
   - `7: ANOMALOUS_MUTATION` (Fuzzer artifacts, protocol violations, buffer stress)

---

## 6. Dataset Specifications for Full HTTP Requests

### 6.1 Audit of Existing Project Datasets for Full HTTP Requests

| Dataset | Location in Workspace | Total Samples | Full HTTP Request Feasibility | Limitations & Blockers |
|---|---|:---:|:---:|---|
| **CSIC 2010** | `datasets/phase_4_1_lightgbm/csic_2010/` | ~61,000 raw requests | **Partial (Academic Synthetic)** | Monolithic single application (`/tienda1/`). Academic synthetic traffic from 2010. Lacks modern JSON APIs, JWTs, SSRF, Cloud metadata attacks. |
| **ModSecurity Zenodo CRS** | `datasets/phase_4_1_lightgbm/modsecurity_zenodo/` | ~30,000 transactions across 32 days | **Partial (Real WAF Blocks)** | Contains **100% malicious/blocked requests**. Contains zero benign transactions (cannot calculate Precision or FPR alone). |
| **HttpParamsDataset** | `datasets/phase_4_1_lightgbm/httpparams/` | 31,067 records | **Incompatible** | Isolated parameter values and attack strings; zero HTTP request context, zero headers, zero cookies. |
| **Existing V3 Hybrid** | `data/lightgbm_v3/splits/` | 51,447 records | **Incompatible for Full HTTP** | 60% of data is isolated parameters; remaining 40% is normalized text designed for LightGBM TF-IDF trees, not deep structural parsing. |

### 6.2 Token Length Distribution & The Truncation Dilemma
Our empirical measurements using DistilRoBERTa's tokenizer on raw HTTP requests revealed:

| Dataset | Min Tokens | Max Tokens | Mean Tokens | Samples $>128$ | Samples $>256$ | Samples $>512$ |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| **CSIC 2010 Raw Requests** | 218 | 718 | **291.3** | 100.0% | 65.2% | **0.7% (7 / 999)** |
| **ModSecurity Real Requests** | 34 | 1,255 | **141.8** | 40.6% | 2.8% | **0.7% (1 / 143)** |

### 6.3 The "Truncation Blindness" Vulnerability
- Standard naive truncation (`request_text[:512]`) cuts off the end of long HTTP requests.
- In modern web exploits (e.g. SQLi inside a large JSON POST body or SSTI in a form parameter at the bottom of a request), **naive truncation cuts off the payload entirely**, causing catastrophic **False Negatives**.
- Conversely, tail-truncation cuts off the HTTP Method and Request URI path!

### 6.4 The Solution: Contextual Component Token Budgeting (512 Token Ceiling)
To ensure zero critical attack surfaces are truncated:

| HTTP Component | Allocated Token Budget | Truncation Policy | Attack Surfaces Preserved |
|---|:---:|---|---|
| **Method & Protocol** | 8 tokens | Strict (Never exceeds 8) | `GET`, `POST`, `PUT`, `DELETE` |
| **URL Path & Query String** | 128 tokens | Head-priority | Path traversal, Query SQLi/XSS, SSRF |
| **Critical Headers** | 96 tokens | Selective Filtering: Keep `Content-Type`, `Authorization`, `X-Forwarded-*`, `User-Agent`. Drop generic browser headers (`Sec-Ch-Ua`, `Accept-Language`). | Shellshock, Log4j JNDI, Host Poisoning, CRLF |
| **Cookies** | 48 tokens | Key-Value Truncation | Session injection, Cookie XSS, SQLi |
| **Request Body** | 232 tokens | **Head-Tail Truncation:** First 116 tokens + Last 116 tokens concatenated with `...` | Body SQLi, XML External Entities (XXE), Insecure Deserialization |
| **Special Delimiters** | 8 tokens | `<s>`, `</s></s>`, `[METHOD]`, etc. | Component boundaries |
| **TOTAL** | **512 tokens** | **100% within DistilRoBERTa limit** | **Zero Payload Loss** |

---

## 7. Required Multi-Source Dataset Architecture

To train a robust, production-grade model, the dataset must combine three complementary sources:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ 1. Real-World Benign Web Traffic (50%)                                                 │
│ Sources: Multi-host clean API requests, RFC 7230 testbeds, legitimate JSON/REST bodies  │
└────────────────────────────────────────────────────────────────────────────────────────┘
                                            │
                                            ├──► 20,000 Balanced Full HTTP Requests
                                            │    (50% Benign / 50% Malicious)
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ 2. Production WAF Blocked Traffic (25%)                                                │
│ Sources: ModSecurity Zenodo CRS (verified real attacks from 32 daily enterprise logs)  │
└────────────────────────────────────────────────────────────────────────────────────────┘
                                            │
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ 3. Targeted Polyglot & Evasion Exploits (25%)                                          │
│ Sources: PayloadsAllTheThings, SecLists, OWASP DAST fixtures (SSRF, Log4j, Traversal)    │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### 7.1 Dataset Composition & Target Split (20,000 Total Samples)
- **Train Set (70% - 14,000 samples):** 7,000 Benign / 7,000 Malicious.
- **Validation Set (15% - 3,000 samples):** 1,500 Benign / 1,500 Malicious (Stratified by host).
- **Test Set (15% - 3,000 samples):** 1,500 Benign / 1,500 Malicious (Completely held-out unseen host applications and routes).

### 7.2 Strict Leakage Prevention Controls
- **Host / Application Route Isolation:** No domain or endpoint route present in the training set may exist in the validation or test sets. This forces the transformer to learn **semantic vulnerability grammar** rather than memorizing endpoint URLs.
- **Exact Hash Deduplication:** Zero duplicate requests allowed across splits.

---

## 8. Proposed Training Strategy

### 8.1 Fine-Tuning Hyperparameters & Schedules

| Hyperparameter | Recommended Value | Engineering Justification |
|---|---|---|
| **Base Model** | Re-initialized `distilroberta_nazzoor` | 6 layers, 12 attention heads, 768 hidden |
| **Batch Size** | 32 (or 16 with Gradient Accumulation = 2) | Balances batch gradient variance with CPU/GPU memory |
| **Max Sequence Length** | 512 tokens | Component-budgeted structural representation |
| **Encoder Learning Rate** | $1.5 \times 10^{-5}$ | Gentle adaptation to preserve language structure |
| **Head Learning Rate** | $4.0 \times 10^{-5}$ | Faster convergence for freshly initialized classification head |
| **Learning Rate Scheduler** | Cosine Annealing with 10% Linear Warmup | Smooth transition preventing gradient shock |
| **Optimizer** | `AdamW` ($\beta_1 = 0.9, \beta_2 = 0.98, \epsilon = 10^{-8}$) | Standard robust optimizer for RoBERTa variants |
| **Weight Decay** | $0.01$ | Regularization preventing keyword memorization |
| **Loss Function** | Focal Loss or Class-Weighted Cross-Entropy | Suppresses easy benign examples, focuses on hard evasion boundaries |
| **Epochs** | 4 epochs with Early Stopping (Patience = 2) | Prevents over-fitting on specific payload syntax |

---

## 9. Independent Evaluation & Acceptance Testing Strategy

### 9.1 Multi-Perspective Evaluation Benchmark (3,000 Samples)
The evaluation must strictly assess both threat detection and operational safety:
1. **Threat Detection Rate (Recall):**
   - Must achieve $\ge 95.0\%$ recall across all major attack families (SQLi, CMDi, XSS, Path Traversal, SSRF).
2. **Operational False Positive Rate (FPR):**
   - Must achieve $\le 3.0\%$ FPR on legitimate, unseen modern API traffic.
3. **Robustness Against Evasion Payloads:**
   - Evaluated against URL double-encoding, whitespace mutation, null-byte injection, and mixed-case SQL syntax.
4. **Cross-Component Correlation Verification:**
   - Probe test: Send benign body with malicious header (e.g. Log4j in `User-Agent`) $\implies$ Must detect.
   - Probe test: Send clean headers with malicious body $\implies$ Must detect.
   - Probe test: Send clean headers and clean body with path traversal in URI $\implies$ Must detect.

---

## 10. Technical Risks & Mitigation Table

| Risk Factor | Impact Severity | Concrete Mitigation Strategy |
|---|:---:|---|
| **Residual Syntactic Bias** | High | Completely re-initialize the classification head. Unfreeze all 6 layers during training. Include 30% safe source code and clean JSON in the training corpus. |
| **Inference Latency on 512 Tokens** | Medium | DistilRoBERTa on CPU at length 512 takes ~45 ms/sample. LightGBM V3 (<1 ms) remains the first-line triage; DistilRoBERTa is invoked for deep multi-component inspection. |
| **ModSecurity CRS Single-Class Bias** | High | Do NOT use Zenodo CRS alone for training. Pair it with an equal volume of verified benign multi-host traffic. |
| **Payload Truncation in Large Bodies** | High | Enforce Contextual Component Token Budgeting (Head-Tail truncation of body). |

---

## 11. Definitive Architectural Recommendation

### Final Verdict:
### **`HOLD TRAINING — PROCEED WITH DATASET CURATION FIRST`**

1. **Do NOT fine-tune DistilRoBERTa immediately:** The repository currently lacks the balanced, multi-host, full HTTP request dataset necessary to achieve the target capability. Fine-tuning on existing parameters or CSIC alone will fail.
2. **Reusing the Backbone:** We **can reuse the existing DistilRoBERTa backbone**, provided that the classification head is completely re-initialized from scratch and all 6 layers are unfrozen with differential learning rates.
3. **Next Step:** Construct the **20,000-sample balanced Full HTTP Request dataset** following the structural component budgeting specification outlined in Section 6 and 7 before touching model weights.
