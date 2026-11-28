# BASEERASEC — PHASE 4.0
## Training Readiness, Model Specialization & Retraining Architecture Audit

**Role:** Senior Machine Learning Engineer, Cybersecurity ML Researcher, and Independent Model Auditor  
**Project:** BaseeraSec (`baseera_sec_clean`)  
**Execution Mode:** STRICT READ-ONLY AUDIT (Inspection & Architecture Planning Only)  
**Previous Phase:** Phase 3.2 — Independent Model Evaluation & Capability Profiling  

---

## 1. Executive Summary & Model Inventory

This audit establishes the empirical and technical foundation for retraining and specializing the three existing AI models in BaseeraSec: **CodeBERT**, **LightGBM**, and **DistilRoBERTa**. 

In strict adherence to the project's architectural principles, **all three models must remain completely independent**:
- Zero model fusion, zero ensemble averaging, zero weighted voting.
- Zero overriding of one model's output by another.
- Strict independence of dynamic DAST verification engines from machine learning predictions.
- No AI prediction may be automatically elevated to a verified vulnerability without deterministic proof.

### Model Inventory & Current Readiness Status

| Model Name | Physical Checkpoint / Artifact | Parameter Count / Dims | Current Observed Behavior (Phase 3.2) | Assigned Readiness Status | Recommended Retraining Path |
|---|---|---|---|---|---|
| **CodeBERT** | `models/Nazzoor_Models/codebert_nazzoor/` (`model.safetensors`) | 124,647,170 parameters (~125M) | Severe collapse to Class 0 (outputs 0 on 14/16 samples; 50% balanced acc). | **`REQUIRES_DATASET_PREPARATION`** | Retain architecture; prepare clean multi-language SAST dataset (DiverseVul/Juliet); fine-tune classification head on GPU/Colab or frozen backbone. |
| **LightGBM** | `models/Nazzoor_Models/lgbm_model.pkl` + `tfidf_vectorizer.pkl` | 500 trees / 30,000 feature dims | Operational utility demonstrated (87.5% attack recall, 75% accuracy; FP on `script` substring & complex queries). | **`READY_FOR_RETRAINING`** | Fast CPU retraining immediately feasible; upgrade dataset with normalized HTTP streams & hard negatives. |
| **DistilRoBERTa** | `models/Nazzoor_Models/distilroberta_nazzoor/` (`model.safetensors`) | 82,119,938 parameters (~82M) | Syntactic discriminator (separates English text from code/punctuation, NOT a vulnerability detector). | **`REQUIRES_MODEL_REPLACEMENT`** | Replace current uncalibrated checkpoint with clean `distilroberta-base`; specialize on natural language cybersecurity task (CWE-209 Server Error & Stack Trace Interpreter). |

---

## 2. Checkpoint Provenance & Current Limitations

### 2.1 Epistemic Status Matrix
To ensure scientific integrity, every finding is categorized by its epistemic basis:

| Category | Definition |
|---|---|
| **[VERIFIED FACT]** | Directly verified via source code, model weights, or system inspection. |
| **[OBSERVED BEHAVIOR]** | Empirically measured in Phase 3.2 offline inference runs. |
| **[ENGINEERING ASSUMPTION]** | Practical inference based on standard ML and compiler practices. |
| **[UNKNOWN INFORMATION]** | Unrecorded upstream history that cannot be reconstructed from artifacts. |
| **[RECOMMENDATION]** | Actionable engineering guidance for Phase 4 execution. |

### 2.2 Model Provenance & Limitations Audit

#### 1. CodeBERT
- **[VERIFIED FACT]** The model is a 12-layer RoBERTa architecture with `hidden_size=768` and 124.6M parameters. Weights are stored in standard safetensors format (`fcac0929...`).
- **[VERIFIED FACT]** Classification head is a 2-class projection (`[2, 768]`).
- **[UNKNOWN INFORMATION]** Training scripts, commit history, hyperparameter choices, and exact training dataset splits used by the upstream authors (Nazzoor) were not preserved in the repository.
- **[OBSERVED BEHAVIOR]** In Phase 3.2, the checkpoint predicted Class 0 for 14 out of 16 evaluation samples across C, Python, and Java. It failed to detect 7 out of 8 verified vulnerabilities (SQLi, CMDi, Path Traversal, Format String, Use-After-Free, Weak Crypto, Insecure Deserialization).
- **[ENGINEERING ASSUMPTION]** The checkpoint either suffered catastrophic forgetting during fine-tuning, was trained on severely imbalanced data without negative sampling, or experienced extreme distribution shift.
- **[VERIFIED FACT]** In the current production pipeline (`core/engine/orchestrator.py`), CodeBERT predictions are marked `consumed_by_decision_logic = False` and do not alter scan verdicts.

#### 2. LightGBM
- **[VERIFIED FACT]** The model is a 500-estimator gradient boosted tree classifier paired with a 30,000-dimensional TF-IDF FeatureUnion (10,000 word n-grams [1,2] + 20,000 character n-grams [3,5]).
- **[VERIFIED FACT]** Artifacts are stored as pickle files (`0eee51c4...` and `00b87054...`) generated with scikit-learn 1.6.1.
- **[OBSERVED BEHAVIOR]** Successfully detected 7 out of 8 attack vectors in Phase 3.2, achieving 87.5% recall and 77.8% F1-score.
- **[OBSERVED BEHAVIOR]** Produced false positives on natural text containing the substring `script` (`subscription`), complex query parameter strings, and full HTTP POST request headers.
- **[VERIFIED FACT]** LightGBM is currently the only model whose output is consumed in `local_model_analyzer.py` (`combined_prob = max(lgbm_malicious_prob, rule_match_weight)`).

#### 3. DistilRoBERTa
- **[VERIFIED FACT]** The model is a 6-layer compressed RoBERTa architecture with 82.1M parameters in safetensors format (`0106e5ae...`).
- **[UNKNOWN INFORMATION]** No training metadata, task specification, or `id2label` mapping was provided in `config.json`.
- **[OBSERVED BEHAVIOR]** Behavioral probing in Phase 3.2 demonstrated that the model separates natural English text ($P(\text{Class 0}) > 99\%$) from code, HTML tags, and punctuation ($P(\text{Class 1}) > 99\%$). Both safe and vulnerable C code yielded identical $99.99\%$ Class 1 outputs.
- **[VERIFIED FACT]** The model does not classify cybersecurity vulnerabilities. Treating it as a vulnerability classifier would flag all benign code as malicious.

---

## 3. Training Environment & Hardware Constraints Audit

A rigorous hardware and software audit was conducted on the host system:

### 3.1 Host Compute & Environment Specifications
- **Operating System:** Linux (Ubuntu 24.04 LTS / x86_64)
- **CPU:** 10 physical cores / 12 logical execution threads
- **Host RAM:** 14.75 GB total (~7.50 GB currently available)
- **Disk Storage:** 146.59 GB total (~67.46 GB free)
- **Accelerators / GPU:**
  - `torch.cuda.is_available() = False`
  - `nvidia-smi` command not found (No discrete NVIDIA GPU available in current execution environment).
- **Installed ML Toolchain:**
  - `python`: 3.14.3
  - `torch`: 2.15.0+cu132 (CPU execution mode)
  - `transformers`: 5.24.0
  - `tokenizers`: 0.23.3
  - `safetensors`: 0.8.0
  - `lightgbm`: 4.7.0
  - `scikit-learn`: 1.9.1
  - `joblib`: 1.6.0

### 3.2 Hardware Feasibility Assessment by Model Architecture

```mermaid
flowchart TD
    Env["Host Environment<br>10-core CPU / 14.7 GB RAM / No GPU"] --> LightGBM["LightGBM & TF-IDF<br>(30k features, 500 trees)"]
    Env --> Transformers["Transformers (CodeBERT & DistilRoBERTa)<br>(82M - 125M params)"]
    
    LightGBM --> LGBM_Feasible["FEASIBLE ON HOST CPU<br>Training Time: 1 to 5 minutes<br>RAM Required: < 2 GB"]
    
    Transformers --> CPU_Full["Full Fine-Tuning on CPU<br>UNFEASIBLE<br>(Est. 20 - 50 hours/epoch)"]
    Transformers --> Head_Tuning["Classification Head Only<br>(Backbone Frozen)<br>FEASIBLE ON CPU<br>(Est. 1 - 2 hours)"]
    Transformers --> Cloud_Export["Cloud / GPU Fine-Tuning<br>(Colab / Kaggle T4)<br>HIGHLY RECOMMENDED<br>(Est. 15 - 30 minutes)"]
```

1. **LightGBM Training Feasibility:**
   - **Status:** **`IMMEDIATELY FEASIBLE ON LOCAL HOST`**.
   - Training 500 gradient-boosted trees on 20,000–50,000 TF-IDF samples consumes less than 2 GB of RAM and completes in approximately **60 to 180 seconds** on the 10-core CPU.

2. **CodeBERT & DistilRoBERTa Training Feasibility:**
   - **Status:** **`CONSTRAINED ON LOCAL HOST`**.
   - Full backpropagation through 12 transformer layers (124M parameters) on CPU is computationally prohibitive ($>30$ hours per epoch for datasets $>10,000$ functions).
   - **Viable Local Option:** Parameter-Efficient Head Tuning (freeze RoBERTa backbone, train only the 2-layer classification projection `classifier.dense` + `classifier.out_proj` on 2,000–5,000 samples $\to \approx 45-90$ minutes on CPU).
   - **Recommended Industry Option:** Train the full model on an external GPU (Google Colab free T4 GPU / Kaggle), export the resulting `model.safetensors` and `config.json`, and place them directly into `models/Nazzoor_Models/` without changing any inference code.

---

## 4. Model Specialization & Task Blueprints

To satisfy the non-negotiable architectural constraint of three independent models, each model must be assigned a distinct, non-overlapping operational role that reflects its mathematical architecture:

```mermaid
flowchart LR
    Target["Target Web Application / Source Code"] --> Split{"Input Type"}
    
    Split -->|"Source Code Functions<br>(C, Python, Java, JS)"| CB["Model 1: CodeBERT<br>(Static SAST Function Classifier)"]
    Split -->|"HTTP Requests & Input Payloads<br>(GET/POST, parameters, headers)"| LGBM["Model 2: LightGBM<br>(WAF & Input Threat Classifier)"]
    Split -->|"Server Responses & Disclosures<br>(Stack traces, DB errors, verbose text)"| DR["Model 3: DistilRoBERTa<br>(Response Semantic Interpreter)"]
    
    CB --> Out1["SAST Anomaly Log<br>(Independent Finding)"]
    LGBM --> Out2["WAF Threat Alert<br>(Feeds Dynamic Verification)"]
    DR --> Out3["Info Disclosure Audit<br>(CWE-209 Severity Classifier)"]
```

### 4.1 Model 1: CodeBERT
- **Architecture:** Pretrained bimodal CodeBERT (`microsoft/codebert-base`) fine-tuned for sequence classification.
- **Specialized Task:** **Static Source Code Vulnerability Detection (SAST Function Classifier)**.
- **Input Domain:** Raw source code functions extracted from local repository files, web scrapers, or uploaded files.
- **Expected Output:**
  - Class 0: `SECURE_FUNCTION` (Syntactically complete, robust bounds/sanitization).
  - Class 1: `VULNERABLE_FUNCTION` (Contains exploitable CWE pattern).
  - Continuous probability: Confidence score $[0.0, 1.0]$.
- **Target CWE Categories:** CWE-89 (SQLi), CWE-79 (XSS), CWE-78 (OS Command Injection), CWE-22 (Path Traversal), CWE-120 (Buffer Overflow), CWE-502 (Insecure Deserialization).
- **Production Integration:** Called exclusively by `core/engine/local_scanner.py` when scanning backend repository code or decompiled source files.

### 4.2 Model 2: LightGBM
- **Architecture:** 500-tree gradient boosted classifier with 30,000-dimensional TF-IDF FeatureUnion (word 1-2 grams + char 3-5 grams).
- **Specialized Task:** **HTTP Malicious Input & Injection Vector Classification (WAF-Style Screening)**.
- **Input Domain:** Inbound network parameters, query strings, URL paths, JSON bodies, and raw HTTP request headers.
- **Expected Output:**
  - Class 0: `BENIGN_TRAFFIC` (Normal query parameters, JSON APIs, harmless natural language).
  - Class 1: `MALICIOUS_INPUT` (Exploit strings, injection vectors, directory traversals).
  - Anomaly probability: $[0.0, 1.0]$.
- **Production Integration:** Called by `RequestGateway` and crawler components to screen dynamic parameter inputs before dispatching active DAST verification attacks.

### 4.3 Model 3: DistilRoBERTa
- **Architecture:** DistilRoBERTa (`distilroberta-base`) sequence classification model.
- **Specialized Task:** **HTTP Server Response & Error Disclosure Semantic Interpreter (CWE-209 Classifier)**.
- **Input Domain:** Server HTTP response bodies, verbose error disclosures, internal stack traces, database syntax errors, and debug messages leaked during probing.
- **Expected Output:**
  - Class 0: `NORMAL_OR_GENERIC_RESPONSE` (Standard 404, clean HTML, generic "An error occurred" without leaks).
  - Class 1: `SENSITIVE_INFO_DISCLOSURE` (Raw database error strings, unhandled runtime stack traces, environment/path leaks).
- **Why DistilRoBERTa is Ideal for this Task:**
  1. DistilRoBERTa is an NLP transformer trained on large English language corpora.
  2. Server stack traces, runtime exceptions, and debug logs are linguistic error descriptions mixed with file paths and error codes, which NLP transformers excel at parsing.
  3. It solves the critical benchmark contradiction identified in Phase 1 and Phase 2 (distinguishing genuine CWE-209 Information Disclosure from ordinary web pages).
  4. It does **not** compete with or duplicate CodeBERT (which handles code) or LightGBM (which handles inbound attack inputs).
- **Production Integration:** Called in `core/verifier/engine/proof_validator.py` and `sql_detector.py` to evaluate server response bodies and determine whether an error leaks internal application state.

---

## 5. Dataset Strategy & Data Preparation Architecture

### 5.1 Dataset Specifications by Model

| Requirement | Model 1: CodeBERT | Model 2: LightGBM | Model 3: DistilRoBERTa |
|---|---|---|---|
| **Specialized Domain** | Source Code Functions | Inbound HTTP & Payloads | Outbound Server Responses / Errors |
| **Primary Data Source** | DiverseVul & Big-Vul (Curated subset) + NIST SAMATE | CSIC 2010 HTTP Dataset + PayloadsAllTheThings / SecLists | DAST Error Log Corpus + OWASP Benchmark Responses |
| **License** | Open Source (Apache 2.0 / MIT) | Open Academic Research | Open Source / Permissive |
| **Input Structure** | UTF-8 Complete Function Text | Normalized HTTP Request / Parameter String | HTTP Response Body / Error Snippet Text |
| **Label Semantics** | `0: Safe`, `1: Vulnerable` | `0: Benign`, `1: Malicious` | `0: Normal_Response`, `1: Info_Disclosure` |
| **Recommended Size** | Initial: 5,000 pairs<br>Target: 20,000 functions | Initial: 20,000 samples<br>Target: 50,000 samples | Initial: 3,000 samples<br>Target: 10,000 samples |
| **Class Balance** | Exactly 50% Safe / 50% Vuln | Exactly 50% Benign / 50% Malicious | Exactly 50% Normal / 50% Disclosure |
| **Required Hard Negatives** | Sanitized code with identical API calls; parameterized SQL; safe memory buffers | Natural text containing `select`, `and`, `or`, `script`; pagination URLs; JSON configs | Generic 500 error pages; custom 404s; clean documentation containing the word "error" |
| **Deduplication Strategy** | Exact SHA-256 hash + AST token sequence hashing | Normalized whitespace/lowercase string hashing | Exact hash + fuzzy MinHash string similarity |
| **Partition Splits** | 70% Train / 15% Validation / 15% Held-out Test | 70% Train / 15% Validation / 15% Held-out Test | 70% Train / 15% Validation / 15% Held-out Test |

### 5.2 Prevention of Data Leakage & Cross-Split Contamination
1. **Repository-Level / Author-Level Splitting (CodeBERT):**
   - Splitting purely at the function level causes severe data leakage when functions from the same repository or author appear in both train and test splits.
   - All splits must be partitioned strictly by **repository or project boundary**.
2. **Temporal / Session Splitting (LightGBM):**
   - HTTP requests from the same user session or IP must not be scattered across train and test sets.
3. **Strict Separation of Test Split:**
   - The 15% test split must be locked immediately upon creation and never accessed during hyperparameter tuning, feature selection, or threshold calibration.

---

## 6. Retraining Pipeline Architectures

### 6.1 LightGBM Pipeline (Local Execution Blueprint)

```mermaid
sequenceDiagram
    participant D as Raw HTTP & Payload Corpus
    participant P as Normalization & Tokenizer
    participant V as TF-IDF FeatureUnion (30k dims)
    participant M as LightGBM (500 trees)
    participant E as Validation Evaluator
    participant A as Serialized Artifacts (.pkl)

    D->>P: Stream strings & parameter values
    P->>V: Fit FeatureUnion on Train Split (10k word + 20k char)
    V->>M: Transform Train Split into Sparse CSR Matrix
    M->>M: Train 500 trees (early stopping on Val Split)
    M->>E: Evaluate Precision-Recall & AUC on Val Split
    E->>A: Save lgbm_model.pkl & tfidf_vectorizer.pkl
```

- **Objective:** Replace legacy pickle artifacts with updated, clean scikit-learn 1.9.1 / LightGBM 4.7.0 serialized models.
- **Pipeline Implementation:** A single Python script `train_lightgbm.py` executing locally in `.venv`.
- **Hyperparameters:**
  - `n_estimators`: 500
  - `learning_rate`: 0.05
  - `num_leaves`: 63
  - `class_weight`: "balanced"
  - `objective`: "binary"
  - `metric`: "binary_logloss"

### 6.2 CodeBERT Pipeline (Head-Tuning & Fine-Tuning Blueprint)
- **Objective:** Train a reliable binary classification head on top of `microsoft/codebert-base`.
- **Implementation:** HuggingFace `Trainer` script with PyTorch.
- **Two Execution Options:**
  - **Option A (Local CPU Head-Tuning):** Freeze RoBERTa layers 0–11; train only `classifier.dense` + `classifier.out_proj` with AdamW ($\text{lr}=10^{-3}$, batch size 16, 5 epochs $\to \approx 1 \text{ hour}$).
  - **Option B (Recommended — External GPU Fine-Tuning):** Full fine-tuning of all layers on Google Colab / Kaggle with T4 GPU ($\text{lr}=2 \times 10^{-5}$, batch size 8 with gradient accumulation 4, 3 epochs $\to \approx 25 \text{ minutes}$). Exported `model.safetensors` drops directly into `core/ai/models/Nazzoor_Models/codebert_nazzoor/`.

### 6.3 DistilRoBERTa Pipeline (Model Replacement & Retraining Blueprint)
- **Objective:** Replace the uncalibrated checkpoint with clean `distilroberta-base` fine-tuned for Error/Response Classification.
- **Implementation:** HuggingFace `AutoModelForSequenceClassification.from_pretrained("distilroberta-base", num_labels=2)`.
- **Label Mapping Embedded in `config.json`:**
  ```json
  "id2label": {
    "0": "NORMAL_RESPONSE",
    "1": "SENSITIVE_INFO_DISCLOSURE"
  },
  "label2id": {
    "NORMAL_RESPONSE": 0,
    "SENSITIVE_INFO_DISCLOSURE": 1
  }
  ```

---

## 7. Production Integration & Compatibility Architecture

```mermaid
flowchart TD
    subgraph Storage["Model Artifacts Storage: core/ai/models/Nazzoor_Models/"]
        CB_Files["codebert_nazzoor/<br>model.safetensors<br>config.json (id2label defined)<br>tokenizer.json"]
        LGBM_Files["lgbm_model.pkl<br>tfidf_vectorizer.pkl"]
        DR_Files["distilroberta_nazzoor/<br>model.safetensors<br>config.json (id2label defined)<br>tokenizer.json"]
    end

    subgraph Runtime["Local Model Analyzer: HanadiModelClassifier"]
        Loader["_try_load()<br>Strict Health Check & Hash Verification"]
        Inference["Independent Inference Functions"]
    end

    subgraph Consumption["BaseeraSec Production Consumer Modules"]
        SAST["core/engine/local_scanner.py<br>(Static Source File Review)"]
        WAF["core/network/request_gateway.py<br>(Dynamic Input Anomaly Filter)"]
        DISC["core/verifier/engine/proof_validator.py<br>(CWE-209 Error Leak Verification)"]
    end

    CB_Files --> Loader
    LGBM_Files --> Loader
    DR_Files --> Loader
    
    Loader --> Inference
    
    Inference -->|"CodeBERT Probabilities"| SAST
    Inference -->|"LightGBM Malicious Prob"| WAF
    Inference -->|"DistilRoBERTa Disclosure Prob"| DISC
```

### Zero-Breakage Compatibility Guarantee
The production runtime `core/ai/local_model_analyzer.py` already implements:
- `_load_transformer(model_dir)`: Loads any valid HuggingFace sequence classification model in safetensors format.
- `_load_lightgbm()`: Loads scikit-learn / LightGBM pickle objects.
- `_score_transformer()`: Computes forward pass and softmax probabilities.
- `_score_lightgbm()`: Computes TF-IDF feature projection and `predict_proba`.

**Crucial Finding:**
Retraining the models **does not require rewriting the inference engine**. As long as the newly trained artifacts are saved under `core/ai/models/Nazzoor_Models/` matching the required formats, the runtime will load and execute them transparently with full backward compatibility.

---

## 8. Evaluation Methodology & Metric Gates

Before any retrained model can be deployed into active production, it must pass strict empirical evaluation gates on the locked 15% held-out test split:

| Evaluation Gate | Metric Threshold Required | Rationale |
|---|---|---|
| **Balanced Accuracy** | $\ge \mathbf{80.00\%}$ | Prevents single-class collapse (the flaw observed in the current CodeBERT checkpoint). |
| **Precision on Malicious Class** | $\ge \mathbf{75.00\%}$ | Restricts false alarms on innocent inputs and safe idioms. |
| **Recall on Malicious Class** | $\ge \mathbf{80.00\%}$ | Ensures actionable coverage across target attack categories. |
| **False Positive Rate on Hard Negatives** | $\le \mathbf{15.00\%}$ | Specifically tested against strings containing `select`, `and`, `script`, and safe memory APIs. |
| **Determinism Check** | $\mathbf{100.00\%}$ | 3 repeated runs must produce identical bitwise logits / probabilities. |
| **Inference Latency Gate** | LightGBM: $< 15 \text{ ms}$<br>Transformers: $< 350 \text{ ms}$ | Prevents scanning pipeline timeouts. |

---

## 9. Risk Analysis & Open Technical Questions

1. **Local Host CPU Constraints:**
   - *Risk:* Training CodeBERT on CPU is too slow for large datasets.
   - *Mitigation:* Retrain LightGBM locally on CPU first. For CodeBERT and DistilRoBERTa, provide standalone Google Colab / Kaggle Jupyter notebooks that train on free GPUs and output the exact files needed by BaseeraSec.
2. **Input Format Divergence in LightGBM:**
   - *Risk:* Full HTTP requests contain protocol headers that inflate character n-grams.
   - *Mitigation:* Preprocess training and inference inputs into a normalized format: separate the raw path/query from HTTP headers or extract query/body parameters into structured key-value tokens.
3. **CWE-209 Semantic Boundary:**
   - *Risk:* Ambiguity between generic application error messages (CWE-200 / informative) and fatal database leakage (CWE-209).
   - *Mitigation:* Ground-truth labeling for DistilRoBERTa must strictly require technical database signatures (e.g. `ORA-`, `SQL syntax near`, `PostgreSQL query error`) or unhandled runtime traces (`Traceback (most recent call last)`).

---

## 10. Recommended Execution Order (Roadmap for Phase 4.1+)

To minimize dependencies and achieve rapid, verified results, the following phased execution order is recommended:

```mermaid
flowchart TD
    Step1["Step 1: LightGBM Retraining & Dataset Curation<br>(100% Local CPU, Immediate, High Impact)"] --> Step2["Step 2: DistilRoBERTa Model Replacement & Retraining<br>(Replace corrupted checkpoint with clean base for CWE-209)"]
    Step2 --> Step3["Step 3: CodeBERT SAST Dataset Preparation & Fine-Tuning<br>(Curate DiverseVul subset; fine-tune head on GPU / local frozen backbone)"]
    Step3 --> Step4["Step 4: Independent 3-Model Validation & Performance Gating<br>(Run Phase 3.2 evaluation suite on retrained models)"]
    Step4 --> Step5["Step 5: Orchestrator Clean Handover<br>(Connect specialized models to SAST, WAF, and CWE-209 verifiers)"]
```

1. **Step 1 (Immediate / Local): Retrain LightGBM:**
   - Collect and clean 25,000 HTTP payload and traffic samples.
   - Retrain `lgbm_model.pkl` and `tfidf_vectorizer.pkl` on local CPU.
   - Verify that false positives on `script` and `select` are eliminated.
2. **Step 2: Replace & Train DistilRoBERTa:**
   - Initialize clean `distilroberta-base`.
   - Train on 5,000 server error disclosures vs clean responses.
   - Establish verified label semantics in `config.json`.
3. **Step 3: Curate DiverseVul & Retrain CodeBERT:**
   - Build a clean, balanced 10,000-sample multi-language function dataset.
   - Fine-tune CodeBERT to resolve the 50% single-class collapse.
4. **Step 4: Independent Retrained Benchmark:**
   - Re-run the comprehensive Phase 3.2 evaluation suite against the new models to certify they exceed the 80% balanced accuracy gate.
5. **Step 5: Production Handover:**
   - Route each specialized model to its designated BaseeraSec consumer module.
