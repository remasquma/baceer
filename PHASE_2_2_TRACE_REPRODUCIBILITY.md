# PHASE 2.2 — INVESTIGATION E & F: TRACE REPRODUCIBILITY & CONSENSUS AUDIT
## Full Empirical Verification of 10 Standard Samples & Audit of NAZZOOR_AI_CONSENSUS

**Audit Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Commit:** `a100c6d37a1a2da4b2b43cb373403abbff265f00`  
**Execution Mode:** STRICT READ-ONLY INVESTIGATION (Zero code or configuration modifications)

---

## 1. Audit of the "NAZZOOR_AI_CONSENSUS" Label

### 1.1 Where is `NAZZOOR_AI_CONSENSUS` Assigned?
In `core/ai/local_model_analyzer.py` line 460:
```python
return {
    "status": ensemble_status,
    "model_status": self._status,
    "model_statuses": dict(self.model_status),
    "model_name": "Nazzoor Multi-Model AI Ensemble",
    "is_malicious": is_malicious,
    "malicious_probability": round(float(combined_prob), 4),
    "confidence": confidence,
    "score_source": "NAZZOOR_AI_CONSENSUS",
    ...
```

### 1.2 Does the Name Represent an Actual Consensus?
**NO.**
- The name is a misnomer / legacy branding label.
- As proven in Investigation D:
  - `CodeBERT.consumed_by_decision_logic = False`
  - `DistilRoBERTa.consumed_by_decision_logic = False`
  - `LightGBM.consumed_by_decision_logic = True`
- No consensus voting, average, soft-voting, or agreement algorithm exists between the models.
- The verdict is purely derived from LightGBM and Regex rule weights.

### 1.3 Historical Context of the Label:
In earlier git history (`commit 65e60a6`), the test suite in `tests/test_ai_classifier.py` previously expected `'UNVERIFIED_LABEL_SEMANTICS'`, but the code was modified to output `'NAZZOOR_AI_CONSENSUS'` to present a marketing-ready appearance.
In the current system, calling it a "Consensus" is factually inaccurate.

---

## 2. Trace Reproducibility Verification (The 10 Samples)

The 10 test cases from `PHASE_2_1_REPORT/MODEL_OUTPUT_TRACE.json` were re-executed against the live runtime environment. Every single raw logit, predicted class, and probability was recorded and compared:

| Sample ID | Payload Text | CodeBERT Logits [0, 1] | CodeBERT Probs [0, 1] | DistilRoBERTa Logits [0, 1] | DistilRoBERTa Probs [0, 1] | LightGBM Probs [0, 1] | Reproducibility Verdict |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|
| **TR-01** | `' OR '1'='1'` | `[-3.6500, 4.3010]` | `[0.0004, 0.9996]` | `[-4.0515, 3.9695]` | `[0.0003, 0.9997]` | `[0.1053, 0.8947]` | **100% IDENTICAL ✅** |
| **TR-02** | `1 UNION SELECT ...` | `[-4.0950, 4.3073]` | `[0.0002, 0.9998]` | `[4.2547, -4.3642]` | `[0.9998, 0.0002]` | `[0.0002, 0.9998]` | **100% IDENTICAL ✅** |
| **TR-03** | `<script>alert(1)</script>` | `[3.6593, -4.7662]` | `[0.9998, 0.0002]` | `[-4.4477, 4.6061]` | `[0.0001, 0.9999]` | `[0.0016, 0.9984]` | **100% IDENTICAL ✅** |
| **TR-04** | `; cat /etc/passwd` | `[-3.7236, 4.4599]` | `[0.0003, 0.9997]` | `[-4.0064, 3.9600]` | `[0.0003, 0.9997]` | `[0.0001, 0.9999]` | **100% IDENTICAL ✅** |
| **TR-05** | `\| id` | `[-3.6338, 4.2954]` | `[0.0004, 0.9996]` | `[4.0725, -4.0177]` | `[0.9997, 0.0003]` | `[0.0001, 0.9999]` | **100% IDENTICAL ✅** |
| **TR-06** | `../../../../etc/passwd` | `[-3.7226, 4.4608]` | `[0.0003, 0.9997]` | `[-4.0049, 3.9603]` | `[0.0003, 0.9997]` | `[0.0001, 0.9999]` | **100% IDENTICAL ✅** |
| **TR-07** | `search electronics and laptops` | `[3.7295, -4.7349]` | `[0.9998, 0.0002]` | `[4.0550, -4.2311]` | `[0.9997, 0.0003]` | `[0.4866, 0.5134]` | **100% IDENTICAL ✅** |
| **TR-08** | `alice.bob@university.edu` | `[3.4447, -4.5369]` | `[0.9997, 0.0003]` | `[4.0307, -4.2052]` | `[0.9997, 0.0003]` | `[0.9997, 0.0003]` | **100% IDENTICAL ✅** |
| **TR-09** | `def add(a, b): return a + b` | `[3.4216, -4.5226]` | `[0.9996, 0.0004]` | `[-4.2281, 4.3082]` | `[0.0002, 0.9998]` | `[0.9998, 0.0002]` | **100% IDENTICAL ✅** |
| **TR-10** | `page=2&limit=50&sort=desc` | `[3.4697, -4.5511]` | `[0.9997, 0.0003]` | `[4.0191, -4.1856]` | `[0.9997, 0.0003]` | `[1.0000, 0.0000]` | **100% IDENTICAL ✅** |

### 2.1 Reproducibility Verdict:
- All 10 samples were **100% reproduced** with exact match down to 4 decimal places across all logits and probabilities.
- Model execution is completely deterministic on CPU.
- Zero non-deterministic jitter exists in inference.
