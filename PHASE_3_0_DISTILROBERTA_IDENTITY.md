# PHASE 3.0 — INVESTIGATION B: DISTILROBERTA IDENTITY REPORT
## Forensic Architecture, Checkpoint Weights, Tokenizer & Severe Domain Collapse Audit

**Audit Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Commit:** `a100c6d37a1a2da4b2b43cb373403abbff265f00`  
**Execution Mode:** STRICT READ-ONLY FORENSIC AUDIT (Zero code, model weight, or threshold modifications)

---

## 1. Executive Identification & Cryptographic Provenance

| Parameter | Observed Forensic Value | Verification Method |
|---|---|:---:|
| **Model Directory** | `core/ai/models/Nazzoor_Models/distilroberta_nazzoor` | Local Path |
| **Model Weights File** | `model.safetensors` (328,492,280 bytes) | Filesystem |
| **Model Weights SHA-256** | `0106e5ae9bfd85f898f4f3e00348b21a8956e36a35cfeb7c62cb60f0cbaf9320` | `hashlib.sha256` |
| **Config File SHA-256** | `32371c21f394297edbe3c53bae6ad919071483a271b5bf40027f3724710114fd` | `hashlib.sha256` |
| **Tokenizer File SHA-256** | `4341bad76b2695122e89199d147e0b7f5c341644dc004b3bc4c426e5a8e36a8f` | `hashlib.sha256` |
| **Base Architecture** | `distilroberta-base` (`RobertaForSequenceClassification`) | `safetensors` inspection |
| **Hugging Face Hub ID** | `remasquma/baseera-distilroberta` (configured in git history commit `65e60a6`) | Git log & cache |
| **Base Model Lineage** | DistilRoBERTa (6-layer distilled version of RoBERTa-base from Hugging Face) | Model type & layers |
| **Total Tensors** | 105 tensors | `safetensors.torch.load_file` |
| **Total Parameter Count** | 82,119,938 parameters | Explicit tensor sum |
| **Precision / Dtype** | `torch.float32` | Tensor metadata |

---

## 2. Model Architecture & Classification Head Structure

Inspection of `core/ai/models/Nazzoor_Models/distilroberta_nazzoor/config.json`:
- **Model Type:** `roberta`
- **Hidden Layers (`num_hidden_layers`):** 6 (distilled)
- **Hidden Dimension (`hidden_size`):** 768
- **Attention Heads (`num_attention_heads`):** 12
- **Intermediate Dimension (`intermediate_size`):** 3072
- **Max Position Embeddings:** 514
- **Vocabulary Size:** 50,265
- **Problem Type:** `single_label_classification`
- **Number of Output Classes:** 2

### Classification Head Tensor Inspection:
The classification head consists of:
1. `classifier.dense.weight`: `torch.Size([768, 768])` (Float32)
2. `classifier.dense.bias`: `torch.Size([768])` (Float32)
3. `classifier.out_proj.weight`: `torch.Size([2, 768])` (Float32)
4. `classifier.out_proj.bias`: `torch.Size([2])` (Float32)

---

## 3. Tokenizer Configuration & Vocabulary Compatibility

Inspection of `tokenizer.json`:
- **Class:** `transformers.models.roberta.tokenization_roberta.RobertaTokenizer`
- **Vocabulary Size:** 50,265 tokens (matches `config.vocab_size` exactly).
- **Special Tokens:** `<s>` (0), `<pad>` (1), `</s>` (2), `<unk>` (3), `<mask>` (50264).
- **Truncation Strategy:** LongestFirst, max length 512.

---

## 4. Expected Input Domain vs. Actual Behavior (Domain Collapse)

### 4.1 Intended Task Analysis
- DistilRoBERTa-base was originally trained on OpenWebText for general English natural language modeling.
- The Nazzoor checkpoint was fine-tuned for sequence classification, but **the fine-tuning dataset caused severe syntactic collapse**:
  - Whenever text contains standard programming keywords (`def`, `return`, `public`, `int`, `import`, `void`), the model predicts **Class 1 with $>99.5\%$ probability**, regardless of whether the code is safe or vulnerable:
    - Clean Python function `def calculate_total(price, tax): return price * (1 + tax)` $\implies$ **Class 1 (99.99%)**
    - Clean Java method `public int add(int a, int b) { return a + b; }` $\implies$ **Class 1 (99.61%)**
  - Whenever text consists of space-separated SQL keywords (`1 UNION SELECT ...`), the model predicts **Class 0 with $>99.6\%$ probability**:
    - `1 UNION SELECT null, null, username, password FROM users--` $\implies$ **Class 0 (99.67%)**
    - `| id` $\implies$ **Class 0 (99.97%)**

### 4.2 Task Classification:
- **Web Attack Detection (DAST):** `UNSUPPORTED` (Catastrophic false negatives on SQLi/CMDi payloads).
- **Source Code Vulnerability Detection (SAST):** `UNSUPPORTED` (Severe false positive collapse on all clean code).
- **General English Classification:** `UNVERIFIED` (Overfitted on code punctuation artifacts).

---

## 5. Label Semantics Status

In `config.json`:
- `"id2label"` is `None`.
- `"label2id"` is `None`.
- The extreme syntactic sensitivity makes it impossible to define either Class 0 or Class 1 as "Benign" or "Malicious" without inducing massive classification inversion.

**Formal Status:** **`LABEL_SEMANTICS_UNVERIFIED`**
