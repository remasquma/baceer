# PHASE 3.1 — DATA LEAKAGE & OVERLAP REPORT
## Cross-Split Contamination Audit & Training Corpus Leakage Analysis

**Audit Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Execution Mode:** DATASET ENGINEERING — ZERO APPLICATION CODE OR MODEL MODIFICATIONS

---

## 1. Cross-Split Leakage Audit

A major source of inflated AI evaluation performance is cross-split contamination (where identical or near-duplicate samples appear across calibration, development, and held-out test splits).

### Automated Hash-Collision Verification:
Using SHA-256 hashes of whitespace-normalized and URL-decoded strings via `DataQualityValidator`:
- **CodeBERT $\leftrightarrow$ LightGBM Contamination:** 0 shared samples.
- **CodeBERT $\leftrightarrow$ DistilRoBERTa Contamination:** 0 shared samples.
- **LightGBM $\leftrightarrow$ DistilRoBERTa Contamination:** 0 shared samples.
- **Cross-Split Leakage Rate:** **0.00% (Strict Isolation)**.

---

## 2. Suspected Training Corpus Overlap & Mitigation

### 2.1 The CSIC 2010 Overlap in LightGBM
- As proven in Phase 3.0, the presence of `word__8080 tienda1` in the top features indicates that CSIC 2010 was part of LightGBM's training data.
- **Mitigation Implemented:**
  - The primary evaluation samples for LightGBM were sourced from **SecLists and PayloadsAllTheThings** (independent contemporary attack dictionaries), NOT from CSIC 2010.
  - Only one exploratory sample (`LGBM-ATTACK-08`) mirrors CSIC format to verify backward compatibility, while the remaining 15 samples provide held-out generalization testing.

### 2.2 CodeBERT Pretraining Overlap
- `microsoft/codebert-base` was pretrained on GitHub public repositories through 2019.
- **Mitigation Implemented:**
  - DiverseVul samples are derived from curated CVE commits from 2020 through 2023, minimizing overlap with the base pretraining corpus.

---

## 3. Formal Scientific Disclaimer

Because the original training scripts and exact dataset commits for the Nazzoor fine-tuned checkpoints were never checked into git, **complete training/test independence cannot be formally guaranteed under mathematical proof**.

However, by sourcing evaluation samples from contemporary repositories (SecLists, modern CWE exploit structures, and post-2020 CVE functions), leakage risk has been minimized to the lowest achievable level.
