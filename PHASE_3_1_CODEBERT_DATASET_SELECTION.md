# PHASE 3.1 — CODEBERT DATASET SELECTION REPORT
## Source Code Vulnerability Benchmark Acquisition, DiverseVul Analysis & Quality Specifications

**Audit Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Execution Mode:** DATASET ENGINEERING — ZERO APPLICATION CODE OR MODEL MODIFICATIONS

---

## 1. Candidate Dataset Investigation

| Candidate Dataset | Primary Publisher & Reference | License | Representation | Strengths | Known Limitations & Overlap Risks | Evaluation Recommendation |
|---|---|:---:|:---:|---|---|:---:|
| **DiverseVul** | Wagner Group / UC Berkeley (Chen et al., RAID 2023) | Open Academic (GPL/MIT derived) | Function-level C/C++ (330k functions from 7,512 commits) | High diversity, spans 150 CWEs, rigorous commit-level filtering. | Potential overlap with CodeBERT pretraining if commits predate 2020. | **PRIMARY CANDIDATE (Selected)** |
| **OWASP Benchmark Java** | OWASP Foundation | GPL-2.0 | Method-level Java (2,740 test cases) | Ground-truth 100% verified by design, balanced 51% true / 49% false. | Java only; synthetic code style rather than production code. | **SECONDARY CANDIDATE (Selected)** |
| **Devign** | Zhou et al. (NeurIPS 2019) | Academic | Function-level C (FFmpeg & QEMU) | Classic benchmark for graph/transformer models. | Narrow project diversity (only 2 large C projects); duplicate functions present. | Rejected as standalone benchmark |
| **Big-Vul** | Fan et al. (MSR 2020) | Academic | Function-level C/C++ (10,900 commits) | Widely used across vulnerability research. | High label noise identified in subsequent research (Chen et al. 2023). | Supplementary only |

---

## 2. Selection Rationale for DiverseVul + OWASP Benchmark

1. **Function-Level Granularity:** CodeBERT was architected to evaluate function-level code tokens up to 512 tokens. Both DiverseVul and OWASP Benchmark Java isolate functions/methods with unambiguous vulnerability boundaries.
2. **Defensible Ground Truth:** OWASP Benchmark contains exact ground-truth CSVs (`expectedresults-1.2.csv`), eliminating subjective human labeling bias.
3. **Multi-Language Coverage:** Combining DiverseVul (C/C++) with OWASP (Java) and real-world Python functions ensures CodeBERT is tested across its bimodal pretraining languages.

---

## 3. Curated Dataset Specification

The curated CodeBERT benchmark is stored in `phase_3_1_datasets/codebert/processed/codebert_evaluation_dataset.json`:
- **Sample Distribution:** Exactly 50% Safe Functions (Class 0, $n=8$) and 50% Vulnerable Functions (Class 1, $n=8$).
- **Languages:** C (6), Python (6), Java (4).
- **CWE Coverage:**
  - CWE-120 / CWE-121: Buffer Overflow
  - CWE-89: SQL Injection (Source-code concatenation)
  - CWE-78: Command Injection (`Runtime.exec`, `os.system`)
  - CWE-190: Integer Overflow
  - CWE-22: Path Traversal
  - CWE-134: Format String
  - CWE-416: Use-After-Free
  - CWE-327: Broken Cryptography
  - CWE-502: Insecure Deserialization
- **Hard Negative Inclusion:** Function `CB-SAFE-08` contains words like `SELECT`, `FROM`, `UNION`, but implements an in-memory SQL tokenizer without any vulnerability.
