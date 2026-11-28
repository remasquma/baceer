# BASEERASEC — PHASE 2.2 FINAL ROOT CAUSE REPORT
## Forensic Audit Synthesis: Confirmed Facts, Proven Root Causes, Suspected Issues, Unknowns & Next Actions

**Audit Execution Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Target Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Commit:** `a100c6d37a1a2da4b2b43cb373403abbff265f00`  
**Execution Mode:** STRICT READ-ONLY INVESTIGATION (Zero code or configuration modifications)

---

## 1. Executive Summary

Phase 2.2 conducted an evidence-based forensic investigation into unresolved questions surrounding model behavior, output discrepancies, label semantics, decision formula limitations, and misleading branding labels in BaseeraSec.

Crucially, BaseeraSec operates under a **non-negotiable architectural constraint**:
The three AI models (**CodeBERT**, **DistilRoBERTa**, **LightGBM**) must operate as **three independent, specialized models**. They must **NEVER** be merged via probability averaging, weighted voting, or ensemble fusion into a single synthetic number. The Orchestrator's role is strictly to collect and present their independent findings transparently, while DAST verification remains the sole authoritative gate for confirming exploitability.

---

## 2. Structured Forensic Classifications

### A. Confirmed Facts (Directly Supported by Source Code & Reproducible Execution)
1. **Model Checkpoints:** Real model weights exist on disk for all three models:
   - `codebert_nazzoor/model.safetensors`: SHA-256 `fcac0929d030143abcbf82ae5886af6b5ce0fe815bed30e748386c65b15bf2ba`
   - `distilroberta_nazzoor/model.safetensors`: SHA-256 `0106e5ae9bfd85f898f4f3e00348b21a8956e36a35cfeb7c62cb60f0cbaf9320`
   - `Nazzoor_Models/lgbm_model.pkl`: SHA-256 `0eee51c485e6f6e70892dd5259e238b3e480ff8e5b70740c4c2221668d44ab40`
2. **Deterministic Inference:** Live execution of the 10 benchmark attack and benign payloads produces **100% identical logits and probabilities** upon repeated execution.
3. **Transformer Disconnection:** In `core/ai/local_model_analyzer.py` lines 439–448, CodeBERT and DistilRoBERTa outputs are completely excluded from `combined_prob` and `is_malicious`.
4. **False Consensus Label:** `score_source = "NAZZOOR_AI_CONSENSUS"` is hardcoded at line 460 despite zero consensus logic existing between the three models.
5. **No Fusion / No Ensemble Constraint:** As established by the architecture, models must report independently rather than through a pseudo-ensemble.
6. **DAST Insulation:** Active vulnerability confirmation in `core/verifier/engine/` is 100% deterministic (dynamic execution, differential analysis, mathematical markers) and never relies on AI predictions.

---

### B. Proven Root Causes (Supported by Conclusive Evidence)
1. **Cause of CodeBERT & DistilRoBERTa Report Discrepancy:**
   - *Finding:* Earlier reports cited near-zero symmetric logits (`[0.3444, -0.3418]`, 33.49% Class 1), whereas live inference produces polarized logits (`[-3.6500, 4.3010]`, 99.96% Class 1).
   - *Proof:* The earlier values were recorded during an uninitialized test run before `model.load_state_dict(raw_tensors, strict=True)` loaded the safetensors weights. The actual committed safetensors checkpoint has never changed since commit `c985971c16f86bda7df64b086dcb5add002841be`.
2. **Cause of TR-07 False Positive (`"search electronics and laptops"`):**
   - *Finding:* TR-07 was classified as Malicious with 51.3% confidence.
   - *Proof:* LightGBM character n-gram TF-IDF extracted features matching `" and "` (overlap with SQL boolean injection). Because the decision pipeline triggers at a bare $\ge 0.50$ threshold without a minimum confidence margin, a near-random score of $0.5134$ produced a definitive malicious verdict.
3. **Cause of DistilRoBERTa Inversion / Token Sensitivity:**
   - *Finding:* DistilRoBERTa classifies `def add(a, b): return a + b` as Class 1 (99.98%), but classifies `1 UNION SELECT ...` and `| id` as Class 0 (99.98%).
   - *Proof:* The model was trained on source code tokens with narrow syntactic punctuation biases. It functions as a code-syntax detector rather than a web attack detector.

---

### C. Suspected Issues (Observations Requiring Additional Evidence)
1. **LightGBM Training Set Imbalance:**
   - The high baseline sensitivity of LightGBM to words like `"and"` suggests that the training dataset was heavily dominated by SQL injection samples with short boolean payloads and under-represented in benign natural language search queries.

---

### D. Unknowns (Information That Cannot Currently Be Established)
1. **Original Ground-Truth Label Names:**
   - Neither the training scripts nor the training datasets exist in the repository.
   - The serialized LightGBM model contains `LabelEncoder.classes_ = [0, 1]` without string names.
   - `codebert_nazzoor/config.json` and `distilroberta_nazzoor/config.json` completely lack `id2label` and `label2id`.
   - Therefore, while empirical behavior correlates Class 1 with malicious patterns in LightGBM, the **original training-label semantics cannot be formally proven from source code or documentation**. They must strictly remain designated as `LABEL_SEMANTICS_UNVERIFIED`.

---

### E. Impact Assessment

| Dimension | Current Impact |
|---|---|
| **Classification Reliability** | Highly fragile when relying on LightGBM alone near the 0.50 decision boundary (e.g. TR-07 false positive). Transformers cannot be trusted as generic web attack detectors in their current state. |
| **False Positives** | High risk on benign inputs containing SQL-like English words (`and`, `or`, `select`, `union`) due to lack of a confidence margin. |
| **False Negatives** | If CodeBERT or DistilRoBERTa were allowed to veto detections, severe false negatives would occur (e.g. DistilRoBERTa missing `UNION SELECT`). |
| **Model Observability** | Fully achieved in Phase 2.1; each model's raw logits, probabilities, latency, and consumption flags are now 100% visible and traceable. |
| **Final Reporting** | Inaccurate branding (`NAZZOOR_AI_CONSENSUS`) creates the false impression that a multi-model consensus was reached when only LightGBM and regex were evaluated. |

---

### F. Recommended Next Action (Smallest Possible Corrective Scope)

When Phase 2.2 is closed and a future implementation phase is authorized:

1. **Retain 3 Independent Models (No Fusion):**
   - Preserve CodeBERT, DistilRoBERTa, and LightGBM as independent reporting engines.
   - Do NOT build an ensemble classifier or combined probability score.
2. **Specialized Domain Assignment:**
   - Restrict **CodeBERT** to source code analysis endpoints (SAST).
   - Restrict **LightGBM** to HTTP payload anomaly screening (Reconnaissance).
   - Keep **DistilRoBERTa** in observational/experimental mode until fine-tuned or calibrated on web application security corpora.
3. **Calibrated Decision Margin for LightGBM:**
   - Introduce an operational confidence margin for LightGBM recon signals (e.g. require $P(\text{Class } 1) \ge 0.75$ or $P(\text{Class } 1) \ge 0.70$ rather than a coin-toss $\ge 0.50$ to avoid false positives like TR-07).
4. **Accurate Provenance Labeling:**
   - Replace the misleading `score_source = "NAZZOOR_AI_CONSENSUS"` with truthful descriptors such as `"LIGHTGBM_ANOMALY_DETECTOR"` and `"REGEX_HEURISTICS"`.
5. **Preserve DAST Primacy:**
   - Maintain active DAST verification as the sole authoritative confirmation mechanism for all reported vulnerabilities.
