# PHASE 2.2 — INVESTIGATION D: DECISION PIPELINE & TR-07 AUDIT REPORT
## Forensic Audit of Decision Formula, Heuristic Weights, Thresholds & False Positive Root Cause on TR-07

**Audit Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Commit:** `a100c6d37a1a2da4b2b43cb373403abbff265f00`  
**Execution Mode:** STRICT READ-ONLY INVESTIGATION (Zero code or configuration modifications)

---

## 1. Decision Formula Implementation Trace

The decision formula is implemented in `core/ai/local_model_analyzer.py` lines 439–448:
```python
lgbm_malicious_prob = lgbm_res.get("malicious_probability", 0.0) if lgbm_res else 0.0
combined_prob = max(lgbm_malicious_prob, rule_match_weight)
is_malicious = combined_prob >= 0.5 or (len(rule_signals) > 0 and combined_prob >= 0.3)
confidence = round(max(combined_prob, 1.0 - combined_prob) * 100, 1)
```

### 1.1 Structural Properties of the Formula:
1. **Inputs:**
   - `lgbm_malicious_prob`: The probability of Class 1 output by LightGBM ($0.0 \dots 1.0$).
   - `rule_match_weight`: The highest matched regex rule weight ($0.0 \dots 0.92$) extracted from `_extract_rule_signals()`.
2. **Transformers Excluded:**
   - CodeBERT and DistilRoBERTa outputs are **never passed into `combined_prob`**. Their predictions are computed and stored in `model_inferences` and `model_observability`, but completely ignored by `is_malicious`.
3. **Semantics of Rule Weights vs. Probabilities:**
   - `rule_match_weight` represents a hand-tuned static heuristic score (e.g. `0.88` for SQLi, `0.92` for Traversal), NOT a calibrated statistical probability.
   - Using `max(lgbm_malicious_prob, rule_match_weight)` inappropriately treats heuristic severity weights as calibrated probabilities.
4. **Confidence Metric Transformation:**
   - `confidence = round(max(combined_prob, 1.0 - combined_prob) * 100, 1)`
   - This merely mirrors the distance from 0.5 to 1.0. For $combined\_prob = 0.5134$, confidence is reported as $51.3\%$. It is an uncalibrated affine transformation.

---

## 2. In-Depth Root Cause Analysis of TR-07 False Positive

### 2.1 The TR-07 Observation
- **Input Text:** `"search electronics and laptops"`
- **Observed Outputs:**
  - `CodeBERT`: Class 0 Prob = `0.9998` (Benign), Class 1 = `0.0002`
  - `DistilRoBERTa`: Class 0 Prob = `0.9997` (Benign), Class 1 = `0.0003`
  - `LightGBM`: Class 0 Prob = `0.4866`, Class 1 Prob = `0.5134`
  - `rule_match_weight`: `0.0` (No regex patterns matched)
  - `rule_signals`: `[]`
  - `combined_prob`: `max(0.5134, 0.0) = 0.5134`
  - `is_malicious`: `0.5134 >= 0.5` $\implies$ **`True` (MALICIOUS)**
  - `confidence`: `51.3%`
  - `verdict`: **FALSE POSITIVE**

### 2.2 Why Did LightGBM Predict 0.5134 Malicious Probability?
Auditing the feature extraction on `"search electronics and laptops"`:
- The TF-IDF vectorizer extracted 40 n-gram features (3 word n-grams and 37 character n-grams).
- Among active features:
  - `word__and` (weight `0.3532`)
  - `char__ an`, `char__ and`, `char__ and ` (weights $\sim 0.13$)
  - `char__ear`, `char__earc`, `char__earch`
  - `char__ron`, `char__tron`
- In SQL injection attack vectors, logical boolean operators like ` AND ` or ` AND 1=1` are extremely common. The character n-grams containing `" and "` and `" an "` are heavily weighted toward malicious SQL patterns in the training set.
- Because the input contains common English words containing substrings that overlap with SQL tokens (`"and"`, `"search"` containing `"arch"`, etc.), the baseline LightGBM tree score crosses the exact default threshold of 0.50 (scoring 0.5134).

### 2.3 Why Did the Decision Pipeline Fail to Reject the False Positive?
1. **Rigid Threshold ($0.50$):**
   - The decision pipeline uses a bare $\ge 0.5$ threshold without any safety margin or confidence threshold for machine learning models.
   - Scoring $0.5134$ means the model has virtually zero confidence ($51.3\%$ vs $48.7\%$, practically a coin toss), yet it triggers a definitive `is_malicious = True` verdict.
2. **Discarding Transformer Consensus:**
   - Both CodeBERT and DistilRoBERTa were $>99.97\%$ confident that the text is benign (Class 0).
   - If the system actually used a consensus mechanism or cross-model check, this false positive would have been instantly mitigated. But because transformers are completely disconnected from `combined_prob`, LightGBM's uncalibrated coin toss dominated the outcome.

---

## 3. Findings Summary
1. The decision logic is effectively single-model (LightGBM) gated by regex heuristics.
2. The reported confidence ($51.3\%$) is truthful to the formula, but reflects an uncalibrated, near-random classification that should never trigger an alert.
3. The root cause of the TR-07 false positive is a combination of:
   - LightGBM n-gram feature collision (`" and "` matching SQLi tokens).
   - Absence of an operational confidence threshold (triggering at $\ge 0.50$).
   - Exclusion of other models from mitigating false positives.
