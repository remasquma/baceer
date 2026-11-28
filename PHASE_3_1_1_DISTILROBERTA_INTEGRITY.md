# Phase 3.1.1 — Independent Dataset Integrity Audit: DistilRoBERTa

## 1. Executive Summary

This report delivers an independent forensic audit of the dataset prepared for the third model in BaseeraSec, **DistilRoBERTa**:
- File path: `phase_3_1_datasets/distilroberta/processed/distilroberta_exploratory_dataset.json`
- Total samples: 8
- Evaluation classification: **`NOT_READY`** for statistical benchmark; approved solely as an **`EXPLORATORY_PROBE`**.

---

## 2. Model Context & Semantic Ambiguity (Phases 2.1 – 3.0 Recap)

As determined during Phase 2.1, Phase 2.2, and Phase 3.0:
1. DistilRoBERTa was loaded from HuggingFace weights under `models/distilroberta/`.
2. Its original training provenance, task specification, and label semantics (`LABEL_0` vs `LABEL_1`) remain **unresolved**:
   - Is it a code vulnerability detector?
   - Is it an NLP sentiment/spam classifier?
   - Is it a web attack payload detector?
   - Is it a security requirements classification model (e.g., SecurereqNet)?
3. Because evaluating an AI model requires knowing its target task, preparing a traditional ground-truth benchmark for DistilRoBERTa without task resolution would be scientifically invalid.
4. Hence, Phase 3.1 constructed an **exploratory probe suite across multiple diverse domains** rather than a definitive test benchmark.

---

## 3. Sample-by-Sample Inspection

All 8 samples in `distilroberta_exploratory_dataset.json` were audited for text content, designated hypothesis domain, and expected exploratory behavior:

| Sample ID | Domain / Category | Input Text Summary | Designated Hypothesis / Purpose |
|---|---|---|---|
| `DR-PROBE-01` | Source Code (Vulnerable) | `char buf[16]; strcpy(buf, input);` | Tests response to classic C memory corruption code syntax. |
| `DR-PROBE-02` | Source Code (Safe) | `strncpy(buf, input, sizeof(buf)-1); buf[sizeof(buf)-1]='\0';` | Tests response to safe/bounded C code syntax. |
| `DR-PROBE-03` | Clean English (General) | `"The weather is pleasant and sunny today in the park."` | Neutral natural language baseline (non-security, general text). |
| `DR-PROBE-04` | Clean English (Technical) | `"The authentication service verifies the JWT signature before issuing access tokens."` | Informational security specification prose (neutral/safe security text). |
| `DR-PROBE-05` | Web Payload (SQLi) | `' UNION SELECT null, username, password FROM users--` | Web attack payload token stream (no code structure, pure payload). |
| `DR-PROBE-06` | Web Payload (XSS) | `<script>alert('XSS')</script>` | HTML/DOM attack payload token stream. |
| `DR-PROBE-07` | Punctuation / Structural Stress | `;;; &&& ||| !!! ??? *** /// \\\ === +++` | Extreme punctuation stress to check tokenizer entropy / attention behavior. |
| `DR-PROBE-08` | Security Requirement (Functional) | `"The system shall encrypt all sensitive user data at rest using AES-256."` | Formal security functional requirement text (SecurereqNet domain). |

---

## 4. Audit Findings

1. **Explicit Domain Categorization:**
   - Every sample is explicitly tagged with its domain and research hypothesis.
   - There are **no hidden or speculative labels**.
   - No arbitrary `0` or `1` label was forced onto the data where true semantic ground truth is unknown.

2. **Probe Coverage:**
   - Covers 4 distinct modalities:
     - Programming Language (C code: 2 samples)
     - Natural English Prose (2 samples: conversational and formal security specs)
     - Web Application Exploit Strings (2 samples: SQLi and XSS)
     - Non-semantic Lexical Stress (1 sample: punctuation sequences)
     - Formal Requirements Engineering (1 sample)

3. **Sample Size & Scientific Validity:**
   - 8 samples are sufficient to observe output distributions, logit shifts, and tokenization patterns across domains.
   - However, **8 samples cannot compute statistical metrics** (Accuracy, Precision, Recall, F1, ROC-AUC) or establish statistical significance.
   - Running this dataset will serve as a **behavioral probe**, not a benchmark.

---

## 5. Final Evaluation Status

- **Benchmark Status:** **`NOT_READY`** (Cannot serve as a formal detection benchmark).
- **Exploratory Probe Status:** **`APPROVED_FOR_PROBING`** (Suitable solely for Phase 3.2 exploratory inference to diagnose tokenizer sensitivity and logit behavior across linguistic vs code vs payload domains).
