# PHASE 2.2 — INVESTIGATION B: DISTILROBERTA DISCREPANCY & BEHAVIOR REPORT
## Forensic Audit of DistilRoBERTa Model Weights, Inversion Risk & Operational Usability

**Audit Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Commit:** `a100c6d37a1a2da4b2b43cb373403abbff265f00`  
**Execution Mode:** STRICT READ-ONLY INVESTIGATION (Zero code or configuration modifications)

---

## 1. Description of the Discrepancy & Observations

In `PHASE_2_1_REPORT/LABEL_SEMANTICS_EVIDENCE.md` line 76, DistilRoBERTa was recorded as producing:
- `' OR '1'='1'`: Logits `[0.8173, -0.8143]` $\implies$ Class 0: `83.64%`, Class 1: `16.36%`

In `MODEL_OUTPUT_TRACE.json` (and live reproducible execution), DistilRoBERTa produces:
- `' OR '1'='1'`: Logits `[-4.0515, 3.9695]` $\implies$ Class 0: `0.03%`, Class 1: `99.97%`
- `1 UNION SELECT username, password FROM users--`: Logits `[4.2547, -4.3642]` $\implies$ Class 0: **99.98%**, Class 1: **0.02%**
- `<script>alert(1)</script>`: Logits `[-4.4477, 4.6061]` $\implies$ Class 0: **0.01%**, Class 1: **99.99%**
- `; cat /etc/passwd`: Logits `[-4.0064, 3.9600]` $\implies$ Class 0: **0.03%**, Class 1: **99.97%**
- `| id`: Logits `[4.0725, -4.0177]` $\implies$ Class 0: **99.97%**, Class 1: **0.03%**
- `def add(a, b): return a + b`: Logits `[-4.2281, 4.3082]` $\implies$ Class 0: **0.02%**, Class 1: **99.98%**

---

## 2. Forensic Technical Verification

### 2.1 Model Artifact Identification & Cryptographic Hashes
Artifact path: `core/ai/models/Nazzoor_Models/distilroberta_nazzoor`
- `model.safetensors`: SHA-256 `0106e5ae9bfd85f898f4f3e00348b21a8956e36a35cfeb7c62cb60f0cbaf9320` (328,482,826 bytes)
- `config.json`: SHA-256 `32371c21f394297edbe3c53bae6ad919071483a271b5bf40027f3724710114fd` (742 bytes)
- `tokenizer.json`: SHA-256 `4341bad76b2695122e89199d147e0b7f5c341644dc004b3bc4c426e5a8e36a8f` (8,124,436 bytes)

### 2.2 Cause of the Discrepancy
Similar to CodeBERT:
- The earlier documented values (`[0.8173, -0.8143]`) were recorded during an uninitialized/un-fine-tuned dry run before strict safetensors loading was enforced.
- The latest trace reflects the actual fine-tuned weights from `model.safetensors`.

### 2.3 Systematic Analysis of Output Behavior
Examine the pattern of predictions:
1. **CMDi Semicolon (`; cat /etc/passwd`):** Class 1 = **99.97%**
2. **CMDi Pipe (`| id`):** Class 0 = **99.97%**
3. **SQLi Classic (`' OR '1'='1'`):** Class 1 = **99.97%**
4. **SQLi Union (`1 UNION SELECT ...`):** Class 0 = **99.98%**
5. **Benign Python Code (`def add(a, b): return a + b`):** Class 1 = **99.98%**
6. **Benign Search Query (`search electronics and laptops`):** Class 0 = **99.97%**

Notice the stark polarization:
Every single input receives an extreme probability of either $>99.95\%$ or $<0.05\%$. There are no intermediate probabilities.

Why does DistilRoBERTa classify:
- `'; cat /etc/passwd'` as Class 1, but `'| id'` as Class 0?
- `' OR '1'='1'` as Class 1, but `'1 UNION SELECT ...'` as Class 0?
- `'def add(a, b): return a + b'` as Class 1?

#### Domain Mismatch & Training Objective Hypothesis:
- The classifier was fine-tuned on a very narrow or imbalanced dataset where certain punctuation characters (quotes `'`, semicolons `;`, script tags `<script>`) or code syntax keywords (`def`, `return`) were correlated with one class, while spaces and plain tokens without specific delimiters were correlated with the other class.
- When an attack payload contains standard alphanumeric words (like `UNION SELECT` or `id`), it lacks the specific punctuation pattern and gets assigned to Class 0 with 99.98% confidence.
- Conversely, when benign text looks like programming code (`def add(a, b): return a + b`), it contains punctuation and programming keywords, immediately triggering Class 1 with 99.98% confidence.

---

## 3. Operational Usability Assessment

1. **Meaningful Distinction:** Does DistilRoBERTa reliably distinguish malicious from benign samples?  
   **NO.** It classifies benign python code as Class 1 (same as SQLi), and classifies valid SQL injection attacks as Class 0 (same as benign search queries).
2. **Systematic Bias:** The model exhibits severe, extreme bifurcation based on surface token heuristics rather than semantic understanding of web application vulnerabilities.
3. **Conclusion:**  
   In its current state, **DistilRoBERTa is NOT operationally useful as a standalone security classifier for web attack detection.**
   Allowing its output to influence vulnerability detection decisions would cause catastrophic false positives on code snippets and false negatives on evasion payloads.

Retaining its output as purely observable without consuming it in the decision logic (`consumed_by_decision_logic: false`) was the only safe engineering posture.
