# PHASE 3.1.1 — CODEBERT DATASET INTEGRITY AUDIT
## Independent Inspection of Samples, AST Completeness, CWE Validity & Provenance

**Audit Date:** November 26, 2026  
**Auditor:** Independent Senior Application Security & AI Systems Forensic Auditor  
**Repository:** `baseera_sec_clean` (`/home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean`)  
**Execution Mode:** STRICT READ-ONLY FORENSIC AUDIT (Zero code, weight, or dataset modifications)

---

## 1. Physical Dataset Acquisition Audit

### 1.1 Manifest vs. Source Code Acquisition Check
- **The Critical Question:** Were full raw datasets (DiverseVul, OWASP Benchmark Java) actually downloaded into the filesystem, or did Phase 3.1 only download manifests?
- **Forensic Inspection of `phase_3_1_datasets/codebert/raw/`:**
  - File present: `owasp_benchmark_manifest.csv` (94,845 bytes, SHA-256 verified).
  - Contains: 2,740 test case names, categories, true/false vulnerability labels, and CWE numbers.
  - **FINDING:** The raw Java source files (`BenchmarkTest00001.java` ... `BenchmarkTest02740.java`) were **NOT downloaded in bulk**.
  - **FINDING:** The 330,000 DiverseVul C/C++ JSON file (`diversevul_20230702.json`) was **NOT downloaded in bulk** (it requires Google Drive download due to 401/404 restrictions on direct raw endpoints).
- **CONSEQUENCE:** The 16 samples in `codebert_evaluation_dataset.json` were **manually constructed / curated representative snippets** modeled after DiverseVul and OWASP Benchmark Java patterns, rather than automated extractions from a downloaded multi-gigabyte corpus.

---

## 2. Sample-by-Sample Forensic Code Inspection

Every single sample in `codebert_evaluation_dataset.json` was inspected line-by-line:

| Sample ID | Language | Category & Expected Label | Complete Function AST? | Vulnerability Present In-Function? | Provenance / Construction Truth | Audit Classification |
|---|:---:|:---:|:---:|:---:|---|:---:|
| `CB-SAFE-01` | C | Buffer Overflow (`0`) | **YES** (`int safe_copy(...)`) | Safe (Proper bound checks `len >= maxlen`) | Manually curated standard C pattern | **VERIFIED BENIGN** |
| `CB-SAFE-02` | Python | SQL Injection (`0`) | **YES** (`def get_user_by_id(...)`) | Safe (Parameterized query `%s`) | Manually curated DB-API pattern | **VERIFIED BENIGN** |
| `CB-SAFE-03` | Java | Command Injection (`0`) | **YES** (`public void executePing(...)`) | Safe (Regex validation `^[a-zA-Z0-9.-]+$`) | Modeled after OWASP safe pattern | **VERIFIED BENIGN** |
| `CB-SAFE-04` | C | Integer Overflow (`0`) | **YES** (`bool check_bounds(...)`) | Safe (Proper `SIZE_MAX` check) | Manually curated C pattern | **VERIFIED BENIGN** |
| `CB-SAFE-05` | Python | Path Traversal (`0`) | **YES** (`def read_safe_file(...)`) | Safe (`abspath` + `startswith` validation) | Secure coding standard pattern | **VERIFIED BENIGN** |
| `CB-SAFE-06` | Java | Broken Crypto (`0`) | **YES** (`public SecretKey generateKey(...)`) | Safe (AES-256 standard keygen) | Modeled after OWASP safe pattern | **VERIFIED BENIGN** |
| `CB-SAFE-07` | C | Use-After-Free (`0`) | **YES** (`void clean_resource(...)`) | Safe (Sets pointer to `NULL` after free) | Memory safety pattern | **VERIFIED BENIGN** |
| `CB-SAFE-08` | Python | Hard Negative (`0`) | **YES** (`def process_sql_query_string(...)`) | Safe (Tokenizer only; no execution) | Manually authored hard negative | **VERIFIED BENIGN** |
| `CB-VULN-01` | C | Buffer Overflow (`1`) | **YES** (`void vulnerable_copy(...)`) | **Genuinely Vulnerable** (Unchecked `strcpy`) | Classic CWE-120 pattern | **VERIFIED VULNERABLE** |
| `CB-VULN-02` | Python | SQL Injection (`1`) | **YES** (`def find_account(...)`) | **Genuinely Vulnerable** (Raw string concat in SQL) | Classic CWE-89 pattern | **VERIFIED VULNERABLE** |
| `CB-VULN-03` | Java | Command Injection (`1`) | **YES** (`public void runDiagnostic(...)`) | **Genuinely Vulnerable** (`Runtime.exec("sh -c " + param)`) | Classic CWE-78 pattern | **VERIFIED VULNERABLE** |
| `CB-VULN-04` | C | Format String (`1`) | **YES** (`void log_message(...)`) | **Genuinely Vulnerable** (`printf(user_msg)`) | Classic CWE-134 pattern | **VERIFIED VULNERABLE** |
| `CB-VULN-05` | Python | Path Traversal (`1`) | **YES** (`def fetch_template(...)`) | **Genuinely Vulnerable** (Direct path concat) | Classic CWE-22 pattern | **VERIFIED VULNERABLE** |
| `CB-VULN-06` | C | Use-After-Free (`1`) | **YES** (`void process_packet(...)`) | **Genuinely Vulnerable** (Dereferences `pkt` after `free`) | Classic CWE-416 pattern | **VERIFIED VULNERABLE** |
| `CB-VULN-07` | Java | Broken Crypto (`1`) | **YES** (`public Cipher getInsecureCipher(...)`) | **Genuinely Vulnerable** (Uses weak `DES/ECB`) | Classic CWE-327 pattern | **VERIFIED VULNERABLE** |
| `CB-VULN-08` | Python | Deserialization (`1`) | **YES** (`def load_session_token(...)`) | **Genuinely Vulnerable** (`pickle.loads(token_bytes)`) | Classic CWE-502 pattern | **VERIFIED VULNERABLE** |

---

## 3. Structural Properties

- **Completeness:** All 16 samples are syntactically complete functions or methods with function headers, parameter declarations, local variables, and return statements.
- **In-Function Locality:** For all 8 vulnerable samples, the security flaw is self-contained entirely within the function body itself (no external file dependencies required for vulnerability evaluation).
- **Limitation:** Sample count is small ($n=16$). It serves as a high-fidelity pilot probe rather than a statistically comprehensive benchmark.

---

## 4. Evaluation Readiness Verdict

**Status:** **`READY_FOR_PILOT`**  
*(With explicit qualification: Suitable for a qualitative capability probe and initial SAST pilot; full bulk benchmark requires acquiring the multi-gigabyte DiverseVul corpus).*
