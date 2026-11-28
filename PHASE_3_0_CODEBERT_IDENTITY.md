# PHASE 3.0 — INVESTIGATION A: CODEBERT IDENTITY REPORT
## Forensic Architecture, Checkpoint Weights, Tokenizer & Expected Domain Audit

**Audit Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Commit:** `a100c6d37a1a2da4b2b43cb373403abbff265f00`  
**Execution Mode:** STRICT READ-ONLY FORENSIC AUDIT (Zero code, model weight, or threshold modifications)

---

## 1. Executive Identification & Cryptographic Provenance

| Parameter | Observed Forensic Value | Verification Method |
|---|---|:---:|
| **Model Directory** | `core/ai/models/Nazzoor_Models/codebert_nazzoor` | Local Path |
| **Model Weights File** | `model.safetensors` (498,612,824 bytes) | Filesystem |
| **Model Weights SHA-256** | `fcac0929d030143abcbf82ae5886af6b5ce0fe815bed30e748386c65b15bf2ba` | `hashlib.sha256` |
| **Config File SHA-256** | `c046f7e0807dcaf91bd8311c2bb673e8ed8e858ef0cca23c0c592004ed3e74e9` | `hashlib.sha256` |
| **Tokenizer File SHA-256** | `21447046a4a27649354484e897178768bcf6c7c68cc0012aa38235c8b598d98f` | `hashlib.sha256` |
| **Base Architecture** | `microsoft/codebert-base` (`RobertaForSequenceClassification`) | `safetensors` inspection |
| **Hugging Face Hub ID** | `remasquma/baseera-codebert` (configured in git history commit `65e60a6`) | Git log & cache |
| **Base Model Lineage** | Microsoft CodeBERT (Bimodal NL-PL pretrained on 6 programming languages) | Model type & vocab |
| **Total Tensors** | 201 tensors | `safetensors.torch.load_file` |
| **Total Parameter Count** | 124,647,170 parameters | Explicit tensor sum |
| **Precision / Dtype** | `torch.float32` | Tensor metadata |

---

## 2. Model Architecture & Classification Head Structure

Inspection of `core/ai/models/Nazzoor_Models/codebert_nazzoor/config.json`:
- **Model Type:** `roberta`
- **Hidden Layers (`num_hidden_layers`):** 12
- **Hidden Dimension (`hidden_size`):** 768
- **Attention Heads (`num_attention_heads`):** 12
- **Intermediate Dimension (`intermediate_size`):** 3072
- **Max Position Embeddings:** 514
- **Vocabulary Size:** 50,265
- **Problem Type:** `single_label_classification`
- **Number of Output Classes:** 2

### Classification Head Tensor Inspection:
The model contains a custom sequence classification head attached to RoBERTa's pooled output:
1. `classifier.dense.weight`: `torch.Size([768, 768])` (Float32)
2. `classifier.dense.bias`: `torch.Size([768])` (Float32)
3. `classifier.out_proj.weight`: `torch.Size([2, 768])` (Float32)
4. `classifier.out_proj.bias`: `torch.Size([2])` (Float32)

---

## 3. Tokenizer Configuration & Vocabulary Compatibility

Inspection of `tokenizer.json`:
- **Class:** `transformers.models.roberta.tokenization_roberta.RobertaTokenizer`
- **Vocabulary Size:** 50,265 tokens (matches `config.vocab_size` exactly).
- **Special Tokens:**
  - `<s>` (BOS token, ID: 0)
  - `<pad>` (Padding token, ID: 1)
  - `</s>` (EOS / Separator token, ID: 2)
  - `<unk>` (Unknown token, ID: 3)
  - `<mask>` (Mask token, ID: 50264)
- **Truncation Strategy:** LongestFirst, max length 512.
- **Pre-tokenizer:** ByteLevel BPE with `add_prefix_space: false`.

---

## 4. Expected Input Domain vs. Actual BaseeraSec Usage

### 4.1 Expected Input Domain
- CodeBERT was originally designed and pretrained by Microsoft on **bimodal programming languages** (Python, Java, JavaScript, PHP, Ruby, Go) and natural language function documentation.
- Its token vocabulary is tailored for programming constructs (e.g., `def`, `class`, `import`, variable identifiers, code structure).

### 4.2 Actual Usage in BaseeraSec Pipeline
- In `core/ai/local_model_analyzer.py` line 381, `score_text()` passes raw HTTP attack payloads, URL query strings, and form parameters into CodeBERT:
  ```python
  safe_input = text[:2048]
  for name, loaded in self._transformer_models.items():
      result = self._score_transformer(safe_input, loaded, model_name=name)
  ```
- **Severe Domain Mismatch:** When given HTTP attack strings such as `' OR '1'='1'` or `1 UNION SELECT ...`, CodeBERT tokenizes them as arbitrary text sequences. On SQLi and XSS payloads, its prediction class flips inconsistently (e.g. `' OR '1'='1'` $\rightarrow$ Class 1, but `1 UNION SELECT ...` $\rightarrow$ Class 0).
- When probed on actual source code functions:
  - Clean Python function `def calculate_total(price, tax): ...` $\rightarrow$ Class 0 (99.58%)
  - Clean Java method `public int add(int a, int b) ...` $\rightarrow$ Class 0 (99.87%)
  - Vulnerable command injection code `os.system("ping -c 1 " + host)` $\rightarrow$ Class 1 (99.45%)

### 4.3 Task Classification:
- **Source Code Vulnerability Screening (SAST):** `PARTIALLY_SUPPORTED` (Requires evaluation dataset of source code functions).
- **HTTP Payload Attack Detection (DAST/WAF):** `UNSUPPORTED` (Severe out-of-domain distortion).

---

## 5. Label Semantics Status

In `config.json`:
- `"id2label"` is `None`.
- `"label2id"` is `None`.
- Output tensor `classifier.out_proj` has shape `[2, 768]`, representing class index `0` and class index `1`.
- Without original training datasets or training scripts, assigning "Benign" or "Malicious" to index 0 or 1 remains **unproven**.

**Formal Status:** **`LABEL_SEMANTICS_UNVERIFIED`**
