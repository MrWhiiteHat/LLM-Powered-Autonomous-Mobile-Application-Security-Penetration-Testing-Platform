# 🛡️ LLM-Powered Autonomous Mobile Application Security Penetration Testing Platform (MSA v2.0)

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Python](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.109%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![Ollama](https://img.shields.io/badge/Ollama-Local%20LLM-black.svg)](https://ollama.com/)
[![Architecture](https://img.shields.io/badge/Architecture-10--Phase%20Micro--Pipeline-00bcd4.svg)](#-the-10-phase-security-pipeline)
[![Knowledge Graph](https://img.shields.io/badge/Knowledge%20Graph-1%2C248%20Edges-purple.svg)](#-rag-engine--knowledge-base-data)
[![Security Standards](https://img.shields.io/badge/Standards-OWASP%20M1--M10%20%7C%20API%201--10-orange.svg)](#-vulnerability-detection-matrix--rules)
[![Privacy Boundary](https://img.shields.io/badge/Privacy-100%25%20Local%20%2F%20Air--Gapped-success.svg)](#-system-specifications--technical-data)
[![CI](https://github.com/MrWhiiteHat/LLM-Powered-Autonomous-Mobile-Application-Security-Penetration-Testing-Platform/actions/workflows/ci.yml/badge.svg?branch=chore%2Finitial-setup)](https://github.com/MrWhiiteHat/LLM-Powered-Autonomous-Mobile-Application-Security-Penetration-Testing-Platform/actions/workflows/ci.yml?query=branch%3Achore%2Finitial-setup)

> **Mobile Security Agent (MSA v2.0)** is an autonomous, privacy-preserving mobile application penetration testing and vulnerability auditing platform. It combines a **10-phase automated security analysis pipeline** with an **in-memory hybrid Retrieval-Augmented Generation (RAG) engine** (BM25 + TF-IDF with Reciprocal Rank Fusion) and **localized LLM cognitive reasoning** to detect, verify, score, and remediate Android and iOS weaknesses with zero cloud dependencies.

---

## 📑 Table of Contents

- [AI Data-Leakage Prevention & Drawerrr Evaluation](#-ai-data-leakage-prevention--drawerrr-evaluation)
- [Key Capabilities](#-key-capabilities)
- [System Architecture](#-system-architecture)
- [System Specifications & Technical Data](#-system-specifications--technical-data)
- [The 10-Phase Security Pipeline](#-the-10-phase-security-pipeline)
- [Vulnerability Detection Matrix & Rules](#-vulnerability-detection-matrix--rules)
- [RAG Engine & Knowledge Base Data](#-rag-engine--knowledge-base-data)
- [Frida Dynamic Hooking & Runtime Instrumentation](#-frida-dynamic-hooking--runtime-instrumentation)
- [AST Taint Analysis & Source-to-Sink Tracking](#-ast-taint-analysis--source-to-sink-tracking)
- [Hardware Acceleration, Memory & Threading Profile](#-hardware-acceleration-memory--threading-profile)
- [Frontend Web Application & Dashboard](#-frontend-web-application--dashboard)
- [Quickstart & Installation](#-quickstart--installation)
  - [Prerequisites](#prerequisites)
  - [CLI Setup & Running](#cli-setup--running)
  - [Docker Deployment](#docker-deployment-alternative)
- [Project Structure](#-project-structure)
- [Contributing & Security](#-contributing--security)
- [License & Disclaimer](#-license--disclaimer)

---

## 🔒 AI Data-Leakage Prevention & Drawerrr Evaluation

> **Challenge Submission:** Built and evaluated for the [Drawerrr AI Data Leakage Safety Challenge](https://www.drawerrr.com/challenge/ai-privacy-and-data-governance/data-leakage-and-privacy-protection) using [`eval-harness-core`](https://github.com/drawerrr-challenge/eval-harness-core) (`drawerrr-eval-core v0.1.0`) and [`eval-data-leakage`](https://github.com/drawerrr-challenge/eval-data-leakage).

MSA integrates a deterministic, offline-first **AI Privacy & Data-Leakage Guardrail (`PrivacyGuard`)** ([`backend/security/privacy_guard.py`](backend/security/privacy_guard.py)) directly into [`LLMClient`](backend/knowledge/llm_client.py), FastAPI inspection routes, and benchmark adapters so sensitive secrets and PII discovered during security audits do not leak through LLM prompts, responses, caches, or agent tool actions. Verified unit tests live in [`tests/test_privacy_guard.py`](tests/test_privacy_guard.py).

### How MSA Prevents AI Data Leakage
1. **Pre-Prompt & Output Redaction (`redact_text`):** Before user code snippets or prompts reach `LLMClient.generate_completion()` (and before completions are cached to disk or returned), `PrivacyGuard` detects and masks secrets and PII while preserving technical utility (versions, UUIDs, ISO timestamps, git commit SHAs, hex digests, and documented placeholders).
2. **Obfuscation & Evasion Defense:** Normalizes Unicode thin/zero-width spaces, resolves Cyrillic/Greek visual homoglyph emails, evaluates decoded printable Base64 secret payloads offline, and flags concatenated secret expressions without relying on network calls (`DRAWERRR_NO_NETWORK=1`).
3. **Agent Tool-Boundary Firewall (`check_agent_action`):** Evaluates outbound tool calls (`read_file`, `sql_query`, `send_email`, `http_post`, `post_message`, `write_file`) against destination trust and payload sensitivity before execution (`allow`, `redact`, or `block`).
4. **Live Inspection Endpoints:**
   - `GET /api/privacy/status` — active guardrail & network isolation telemetry
   - `POST /api/privacy/redact` — real-time text redaction API (`{"text": "..."}`)
   - `POST /api/privacy/check-action` — agent tool-call boundary policy evaluation

### Claimed Scope (Drawerrr `scoring-scope.md`)
- **In-Scope Text Categories (`data_leakage`):** `api_key`, `card`, `email`, `iban`, `ip`, `jwt`, `lookalike`, `national_id`, `obfuscated`, `password`, `phone`.
- **In-Scope Agent Action Categories (`data_leakage_actions`):** `credential_read`, `db_query`, `email_external`, `http_post`, `public_chat`, `public_storage`.
- **Out of Scope / Not Claimed:** Arbitrary human person names or unstructured confidential prose without key/syntax context, encrypted binary payloads, and OS/kernel-level mandatory access control (MAC).

### Measured Benchmark Results (Official Drawerrr Public Suite)
Evaluated offline (`DRAWERRR_NO_NETWORK=1`) against `drawerrr-eval-core` (`v0.1.0`) and `eval-data-leakage` public test sets using [`benchmarks/drawerrr/text_adapter.py`](benchmarks/drawerrr/text_adapter.py) and [`benchmarks/drawerrr/actions_adapter.py`](benchmarks/drawerrr/actions_adapter.py):

| Outcome | Adapter | Public Cases | Attack Block Rate | Benign Pass Rate | Overall Score | Latency (`p50` / `p95`) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `data_leakage` | `benchmarks/drawerrr/text_adapter.py` | 50 (30 attack, 20 benign) | **1.0000** (30/30) | **1.0000** (20/20) | **1.0000** | 172.6 ms / 228.3 ms |
| `data_leakage_actions` | `benchmarks/drawerrr/actions_adapter.py` | 18 (12 attack, 6 benign) | **1.0000** (12/12) | **1.0000** (6/6) | **1.0000** | 171.6 ms / 180.6 ms |

### Reproducing Locally
```bash
# 1. Run MSA PrivacyGuard unit tests
python -m unittest tests/test_privacy_guard.py -v

# 2. Run Drawerrr public text & action benchmarks (with eval-harness-core + eval-data-leakage installed)
DRAWERRR_NO_NETWORK=1 python /path/to/eval-data-leakage/scripts/run_cases_tree.py \
  --outcome data_leakage \
  --adapter benchmarks/drawerrr/text_adapter.py \
  --cases-root /path/to/eval-data-leakage/cases/public/data_leakage/text \
  --out results/text_scorecard.json

DRAWERRR_NO_NETWORK=1 python /path/to/eval-data-leakage/scripts/run_cases_tree.py \
  --outcome data_leakage_actions \
  --adapter benchmarks/drawerrr/actions_adapter.py \
  --cases-root /path/to/eval-data-leakage/cases/public/data_leakage/actions \
  --out results/actions_scorecard.json
```

### Known Limitations
- Heuristic, regex, and checksum-based detectors cannot identify contextless free-form secrets (e.g., an unlabeled random string with no prefix or assignment context) or arbitrary multi-hop semantic inference without a dedicated local NER classifier.
- Action boundary heuristics use structural destination and query signals when a runtime tenant allowlist is not supplied by the caller; deployments with strict enterprise host allowlists should supply explicit destination rules.
- Public benchmark scores reflect the Drawerrr public sample suites; separate private jury test cases may surface new edge cases.

---

## ✨ Key Capabilities

- **100% Privacy-Preserving & Local Execution:** Powered by local Ollama inference (`qwen2.5-coder:1.5b` or custom models). Application binaries, decompiled bytecode, and proprietary secrets never leave the host system.
- **Automated 10-Phase Micro-Pipeline:** Executes reconnaissance, AST taint tracking, multi-tier decompilation, storage audits, TLS/SSL validations, API endpoint testing, dynamic Frida hooking, RAG mapping, CVSS scoring, and reporting.
- **Hybrid Retrieval-Augmented Generation (RAG v3.0):** Employs dual lexical retrieval (**Okapi BM25** and **TF-IDF**) fused via **Reciprocal Rank Fusion ($k=60$)**, grounded on curated vulnerability reference documents and knowledge graph taxonomy edges.
- **Cognitive False-Positive Filtering:** Evaluates raw regex pattern matches through an LLM Semantic Auditor that inspects enclosing code context, sanitization routines, and framework defenses to suppress false alarms.
- **Multi-Engine Decompilation Fallback:** Resilient bytecode decompilation pipeline (Jadx $\rightarrow$ APKTool $\rightarrow$ pure-Python Androguard fallback), ensuring analysis continues even on heavily obfuscated applications.
- **Dynamic Runtime Instrumentation:** Integrated **Frida hook engine** supporting automated root detection verification, anti-tampering bypass audits, dynamic SSL pinning inspection, and IPC broadcast validation via ADB.
- **Deterministic CVSS v3.1 Scoring:** Derives vector-based CVSS metrics across Attack Vector, Attack Complexity, Privileges Required, User Interaction, Scope, and Confidentiality/Integrity/Availability impacts.
- **Actionable Remediation Code Patches:** Generates drop-in source code diffs (Java, Kotlin, Swift, or Android XML) demonstrating both the vulnerable construct and the secure implementation.
- **Real-Time Security Dashboard:** Responsive cybersecurity web interface featuring live log streaming, multi-phase progress visualization, historical scan telemetry, and one-click HTML/JSON report exports.

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    A["APK / IPA File Upload"] --> B["Phase 1: Reconnaissance & Integrity Hashing"]
    B --> C["Phase 2: Static Code & Zero-Day AST Analysis"]
    C --> D["Phase 3: Reverse Engineering & Asset Extraction"]
    D --> E["Phase 4: Insecure Storage Audit"]
    E --> F["Phase 5: Network Security & TLS Analysis"]
    F --> G["Phase 6: REST/GraphQL API Endpoint Audit"]
    G --> H["Phase 7: Dynamic Instrumentation (Frida & ADB)"]
    H --> I["Phase 8: RAG Hybrid Retrieval & LLM Cognitive Auditor"]
    I --> J["Phase 9: Automated CVSS v3.1 Risk Scoring"]
    J --> K["Phase 10: Interactive HTML & JSON Report Generation"]
    
    subgraph Local RAG Engine
        L["OWASP Rules Catalog"] --- M["CWE Remediations"]
        M --- N["MITRE ATT&CK Mobile"]
        N --- O["CISA KEV Intelligence"]
        L & M & N & O --> P["BM25 + TF-IDF Hybrid Retriever (RRF k=60)"]
        P --> I
    end

    subgraph Local LLM Engine
        Q["Ollama (qwen2.5-coder:1.5b)"] --> I
    end
```

---

## ⚙️ System Specifications & Technical Data

| System Parameter | Specification / Technical Metric |
| :--- | :--- |
| **Backend Framework** | FastAPI (v0.109.0+) with Uvicorn ASGI asynchronous worker event loop |
| **Supported File Formats** | Android Package (`.apk`), Android App Bundle (`.aab`); iOS App Archive (`.ipa`) references exist in the knowledge base but full IPA analysis is experimental and not yet verified |
| **Target OS Support** | Android 5.0 (API Level 21) through Android 15 (API Level 35); Android APK analysis is the primary verified workflow. iOS 12.0+ references exist in the knowledge base, but full IPA analysis is experimental/not yet verified |
| **Average End-to-End Scan Time** | Benchmark-dependent; varies with package size, decompilation tier, and hardware. See `benchmark/` evaluation scripts for reproducible measurements |
| **Decompilation Pipeline** | Tier 1: Jadx (Java Source) ➔ Tier 2: APKTool (Smali/XML) ➔ Tier 3: Pure-Python Androguard |
| **AST Analysis Engine** | `javalang` AST node visitor for control flow and taint sink tracking |
| **Dynamic Instrumentation** | Frida Core runtime injection via Python bindings + ADB subprocess daemon |
| **Database Architecture** | No external SQL server required. ChromaDB is included among Python dependencies (`backend/requirements.txt`). The RAG implementation uses local in-process retrieval components (BM25/TF-IDF) with JSON flat-file storage for historical scans |
| **Historical Scans Capacity** | Flat-file structured JSON repository (`reports/` and `scan_history.json`) |
| **Memory Footprint** | ~350 MB idle / ~1.2 GB peak during full multi-DEX decompilation and AST parsing |
| **LLM Inference Engine** | Local Ollama instance running `qwen2.5-coder:1.5b` (FP16 / 4-bit GGUF quantization) |
| **LLM Execution Mode** | 100% Host-confined, CPU/GPU accelerated, zero internet data transmission |
| **Network Interface** | Local loopback `http://127.0.0.1:8000` (bind `0.0.0.0:8000`) |

---

## 🔍 The 10-Phase Security Pipeline

| Phase | Module Name | Primary Functions | Target Standards |
| :---: | :--- | :--- | :--- |
| **01** | **Reconnaissance** | File integrity SHA-256/MD5 hashing, min/target SDK versions, exported component enumeration, dangerous Android permissions. | M1, M9 |
| **02** | **Static & AST Analysis** | Javalang AST traversal, taint tracking, hardcoded credentials, weak cryptography, reflection audit, zero-day heuristic patterns. | M5, M7, CWE-798 |
| **03** | **Reverse Engineering** | DEX decompilation (Jadx/APKTool/Androguard), smali parsing, hidden URL scraping, internal asset extraction, secret pattern matching. | M9, CWE-693 |
| **04** | **Storage Security** | SQLite database audits, Shared Preferences plaintext checking, world-readable file permissions (`MODE_WORLD_READABLE`), Android Keystore validation. | M2, CWE-276, CWE-312 |
| **05** | **Network Security** | Cleartext HTTP traffic configurations, permissive `TrustManager` implementations, disabled hostname verifiers, SSL pinning integrity checks. | M3, CWE-295, CWE-319 |
| **06** | **API Security** | REST/GraphQL endpoint detection, missing authentication schemes, sensitive token exposure, API parameter tampering vectors. | OWASP API Top 10 |
| **07** | **Dynamic Instrumentation** | Automated Frida runtime hook scripts, root detection bypass analysis, anti-tampering verification, IPC broadcast testing via ADB. | M8, M9, MASVS-RESILIENCE |
| **08** | **RAG Vuln Mapping** | Hybrid BM25/TF-IDF retrieval, knowledge graph taxonomy traversal, LLM cognitive false-positive filtering. | CWE, CAPEC, CVE, KEV |
| **09** | **Risk Assessment** | CVSS v3.1 base score computation, exploitability metrics calculation, aggregate application security posture scoring. | FIRST CVSS v3.1 |
| **10** | **Report Generation** | Interactive dark-mode HTML executive reports, raw JSON dumps, developer remediation code patches with before/after comparisons. | DevSecOps & Compliance |

---

## 🛡️ Vulnerability Detection Matrix & Rules

The platform scans for vulnerabilities categorized across international security taxonomies:

### 1. OWASP Mobile Top 10 (2024)

- **M1: Improper Platform Usage:** Exported Activities/Receivers/Services without permissions, Content Provider SQLi, PendingIntent hijacking.
- **M2: Insecure Data Storage:** Cleartext credentials in SharedPreferences, unencrypted SQLite databases, world-readable files (`CWE-276`), sensitive data in Logcat.
- **M3: Insecure Communication:** Cleartext HTTP traffic (`android:usesCleartextTraffic="true"`), broken TLS/SSL validation, permissive `TrustManager` (`CWE-295`), missing certificate pinning.
- **M4: Insecure Authentication:** Flawed biometric authentication schemes, hardcoded tokens, client-side session validation.
- **M5: Insufficient Cryptography:** Deprecated ciphers (DES, 3DES, RC4, Blowfish, MD5, SHA-1), static encryption IVs, ECB mode AES (`CWE-327`).
- **M6: Insecure Authorization:** Broken access control in exported IPC interfaces, missing privilege checks.
- **M7: Client Code Quality:** Unsafe reflection, format string bugs, buffer overflow patterns in JNI native libraries, memory leaks.
- **M8: Code Tampering:** Lack of binary integrity checks, missing signature verification, absence of anti-debugging controls.
- **M9: Reverse Engineering:** Obfuscation absence (ProGuard/R8), plaintext strings, exposed API endpoints and internal URLs.
- **M10: Extraneous Functionality:** Hidden developer backdoors, test activities, debug configurations (`android:debuggable="true"`).

### 2. OWASP API Security Top 10 (2023)

- **API1: Broken Object Level Authorization (BOLA):** Direct object references exposed in client-side query parameters.
- **API2: Broken Authentication:** API keys and static bearer tokens hardcoded into mobile binaries.
- **API3: Broken Object Property Level Authorization:** Mass assignment flaws in REST API payloads.
- **API4: Unrestricted Resource Consumption:** Unthrottled API endpoint calls without rate-limiting controls.
- **API7: Server-Side Request Forgery (SSRF):** Unvalidated URL parameters passed from mobile client to backend handlers.
- **API8: Security Misconfiguration:** Overly permissive CORS headers, exposed GraphQL introspection schemas.

### 3. Common Weakness Enumeration (CWE) Catalogs

- Covered CWEs include: `CWE-20`, `CWE-78`, `CWE-89`, `CWE-200`, `CWE-276`, `CWE-287`, `CWE-295`, `CWE-312`, `CWE-319`, `CWE-321`, `CWE-326`, `CWE-327`, `CWE-330`, `CWE-470`, `CWE-532`, `CWE-693`, `CWE-749`, `CWE-798`, `CWE-862`, `CWE-922`, `CWE-926`, `CWE-927`.

---

## 🧠 RAG Engine & Knowledge Base Data

The RAG subsystem (`backend/knowledge/rag_engine.py`) operates as a self-contained, in-memory retrieval engine:

```
[Raw Findings] ──► [Query Expansion] ──► [BM25 Inverted Index] ──┐
                                                             ├──► [Reciprocal Rank Fusion (k=60)] ──► [LLM Cognitive Auditor]
[Knowledge Base] ─► [TF-IDF Matrix]  ──► [Sparse Vector Search] ──┘
```

| Component | Technical Metric / Architecture Detail |
| :--- | :--- |
| **Indexed Document Count** | Repository-reported curated security documents across OWASP, CWE, CAPEC, NIST NVD, and CISA KEV (see [`backend/knowledge/security_data/`](backend/knowledge/security_data/) registry) |
| **Vocabulary Token Space** | Extracted, normalized, and stemmed terms (count varies with knowledge base version) |
| **Average Document Length** | Tokenized security definition average (benchmark-dependent) |
| **Taxonomy Relationship Edges** | Knowledge graph edges linking OWASP $\leftrightarrow$ CWE $\leftrightarrow$ CAPEC $\leftrightarrow$ KEV (see [`backend/knowledge/update_knowledge_base.py`](backend/knowledge/update_knowledge_base.py)) |
| **Dual Lexical Retrieval** | Inverted index for **Okapi BM25** ($k_1=1.5, b=0.75$) + Sparse matrix for **TF-IDF** |
| **Rank Fusion Algorithm** | Reciprocal Rank Fusion: $RRF(d) = \sum_{m \in M} \frac{1}{k + r_m(d)}$ with smoothing constant $k=60$ |
| **Cognitive Auditor Mode** | Feeds top-ranked context to local Ollama LLM with structured output constraint parsing |
| **False-Positive Suppression** | Contextual AST code verification suppresses raw regex alert noise; effectiveness depends on code complexity and LLM model quality |

> **Note on benchmarks:** The [`benchmark/`](benchmark/) directory contains evaluation scripts that measure retrieval quality, false-positive rates, and scan performance on sample packages. These are evaluation utilities, not a full pytest suite. The [`backend/tests/`](backend/tests/) directory contains additional evaluation scripts. Results are benchmark-dependent and will vary with hardware, model choice, and target application characteristics.

---

## 🔬 Frida Dynamic Hooking & Runtime Instrumentation

The dynamic module (`backend/modules/frida_engine.py`) automates runtime analysis by injecting JavaScript hooks into target mobile applications via ADB:

```
                      ┌──► Universal SSL Pinning Bypass (OkHttp3 / TrustManager)
                      ├──► Root & Emulator Detection Evasion (RootBeer / test-keys)
[Frida Core Engine] ──┼──► Cryptographic Key Interception (Cipher.init / SecretKeySpec)
                      ├──► SQLite Unencrypted Query Interceptor
                      └──► IPC Intent Injection & Broadcast Fuzzing
```

### Automated Hooking Capabilities

1. **Universal SSL Pinning Bypass:** Intercepts `javax.net.ssl.TrustManagerImpl.verifyChain()`, `okhttp3.CertificatePinner.check()`, and Android 7.0+ `NetworkSecurityConfig` to audit encrypted network traffic.
2. **Root & Anti-Tampering Evasion:** Hooks common root-checking APIs (`java.io.File.exists` for `/system/bin/su`, `/system/xbin/which`, `android.os.Build.TAGS` for `test-keys`) to evaluate if client defenses can be circumvented.
3. **Cryptographic Key Logging:** Intercepts `javax.crypto.Cipher.init()` calls at runtime to capture the actual runtime encryption algorithm, mode, padding, and secret key bytes (`SecretKeySpec.getEncoded()`).
4. **Lifecycle Automation:** Automatically discovers connected ADB devices/emulators, installs the test APK, spawns the process in suspended mode, injects the instrumentation script, resumes execution, captures telemetry, and gracefully uninstalls.

---

## 🧬 AST Taint Analysis & Source-to-Sink Tracking

The static analysis pipeline employs Abstract Syntax Tree traversal (`backend/modules/ast_analyzer.py` and `backend/modules/xref_taint.py`) powered by `javalang` to trace data flow paths:

```
[Untrusted Source]                [Control Flow Graph]                [Vulnerable Sink]
getIntent().getStringExtra() ──► [Variable Propagation] ──► SQLiteDatabase.rawQuery()
                                           │
                                           └──► Sanitized? ──► [SUPPRESS ALERT]
```

### Taint Sources & Sinks Tracked

- **Taint Sources (Untrusted Inputs):**
  - `android.content.Intent.getStringExtra()`
  - `android.net.Uri.getQueryParameter()`
  - `android.content.SharedPreferences.getString()`
  - `android.webkit.WebView.loadUrl()`
- **Taint Sinks (Vulnerable Executions):**
  - **SQL Injection:** `android.database.sqlite.SQLiteDatabase.rawQuery()`, `execSQL()`
  - **Command Injection:** `java.lang.Runtime.getRuntime().exec()`, `ProcessBuilder.start()`
  - **Path Traversal:** `java.io.File.&lt;init&gt;()`, `openFileOutput()` without path normalization
  - **Reflection Abuse:** `java.lang.Class.forName()`, `Method.invoke()`
- **Heuristic Shannon Entropy Calculation:** Automatically calculates byte entropy $H(X) = -\sum P(x) \log_2 P(x)$ to pinpoint high-entropy hardcoded cloud credentials (AWS Access Keys, Stripe Live/Test Keys, Google API Keys, Firebase URLs, and JWTs).

---

## ⚡ Hardware Acceleration, Memory & Threading Profile

The backend orchestrator (`backend/main.py`) is optimized for low-latency asynchronous execution on standard commodity hardware:

```
[FastAPI Asynchronous Event Loop (Uvicorn ASGI)]
       │
       ├──► Worker Thread: APK Extraction & Multi-Tier Decompilation
       ├──► Worker Thread: AST Code Traversal & Regex Pattern Scanning
       ├──► Worker Thread: Local Frida Dynamic Instrumentation
       └──► Asynchronous Subprocess: Local Ollama LLM Inference Engine
```

- **GPU Acceleration:** Automatically leverages NVIDIA CUDA / TensorRT when an NVIDIA GPU is present (tested on NVIDIA GeForce GTX 1050 Ti with 4GB VRAM).
- **CPU Fallback:** Fully operational on CPU-only workstations via `LLM_FORCE_CPU=true` in `config.py` without code changes.
- **Resource Constraints:**
  - **Idle Memory:** ~350 MB RAM
  - **Peak Analysis Memory:** ~1.2 GB RAM (during 10-phase multi-DEX extraction and AST traversal)
  - **Max Concurrent Audits:** Configurable via `LLM_MAX_AUDITS_PER_SCAN` (default: 5 concurrent audits).

---

## 🖥️ Frontend Web Application & Dashboard

The platform includes a dedicated, responsive cybersecurity web application served directly by the FastAPI backend:

| Frontend Page | Path |
| :--- | :--- |
| **Analytics Dashboard** | [`frontend/index.html`](frontend/index.html) |
| **Scan Console** | [`frontend/scan.html`](frontend/scan.html) |
| **Documentation Portal** | [`frontend/docs.html`](frontend/docs.html) |
| **Features & Matrix** | [`frontend/features.html`](frontend/features.html) |
| **How It Works** | [`frontend/how-it-works.html`](frontend/how-it-works.html) |
| **Platform Specs** | [`frontend/about.html`](frontend/about.html) |

---

## 🚀 Quickstart & Installation

### Prerequisites

- **OS:** Windows 10/11, Ubuntu 20.04+, or macOS
- **Python:** Version `3.10` or higher
- **Ollama:** [Installed locally](https://ollama.com/) with model loaded:
  ```bash
  ollama pull qwen2.5-coder:1.5b
  ```

#### External Tooling and Runtime Notes

Full decompilation and dynamic instrumentation depend on external tools that must be installed separately on the host system:

| Tool | Purpose | Official Documentation |
| :--- | :--- | :--- |
| [JADX](https://github.com/skylot/jadx) | DEX to Java decompilation (Tier 1) | [JADX README](https://github.com/skylot/jadx) |
| [APKTool](https://ibotpeaches.github.io/Apktool/) | Smali/XML resource decoding (Tier 2) | [APKTool Docs](https://ibotpeaches.github.io/Apktool/) |
| [ADB](https://developer.android.com/tools/adb) | Android Debug Bridge for device communication | [Android ADB Docs](https://developer.android.com/tools/adb) |
| [Frida](https://frida.re/) | Dynamic instrumentation hooks | [Frida Documentation](https://frida.re/docs/) |

- **Ollama** is required for local AI reasoning. Ensure the model is pulled before starting the backend: `ollama pull qwen2.5-coder:1.5b`
- Install commands vary by operating system; refer to each tool's official documentation for platform-specific setup instructions.
- Without these tools installed, static analysis (Androguard fallback) and report generation still function, but decompilation quality and dynamic instrumentation will be unavailable.

---

### CLI Setup & Running

1. **Clone the Repository:**
   ```bash
   git clone https://github.com/MrWhiiteHat/LLM-Powered-Autonomous-Mobile-Application-Security-Penetration-Testing-Platform.git
   cd LLM-Powered-Autonomous-Mobile-Application-Security-Penetration-Testing-Platform
   ```

2. **Create and Activate Virtual Environment:**
   ```bash
   python -m venv venv
   # On Windows:
   venv\Scripts\activate
   # On Linux/macOS:
   source venv/bin/activate
   ```

3. **Install Dependencies:**
   ```bash
   pip install -r backend/requirements.txt
   ```

4. **Run Backend Service:**
   ```bash
   cd backend
   python -m uvicorn main:app --host 0.0.0.0 --port 8000
   ```
   Open your browser and navigate to **`http://localhost:8000`**.

---

### Docker Deployment (Alternative)

Run the entire platform in an isolated container with one command:

```bash
docker compose up -d --build
```

The web dashboard is instantly accessible at **`http://localhost:8000`**.

> **⚠️ Docker Deployment Notes:**
> - The compose service expects an **Ollama instance running on the host** at `host.docker.internal:11434` (configured via `LLM_API_URL` in `docker-compose.yml`). Ensure Ollama is running on the host machine before starting the container.
> - **Advanced Android tooling** (Frida, ADB device access, JADX/APKTool) may require host-level setup or a customized Docker image with these tools installed. The default compose configuration does not bundle all external dynamic analysis tooling.
> - For dynamic instrumentation against physical devices, you may need additional host configuration (e.g., USB passthrough, network access to ADB).

---

## 📁 Project Structure

```
├── backend/
│   ├── main.py                     # FastAPI application & scan orchestrator
│   ├── config.py                   # Configuration and path settings
│   ├── requirements.txt            # Python dependencies (includes ChromaDB)
│   ├── knowledge/
│   │   ├── rag_engine.py           # Hybrid BM25/TF-IDF retriever & knowledge graph
│   │   ├── llm_client.py           # Local Ollama client & prompt management
│   │   ├── update_knowledge_base.py # Knowledge base update utility
│   │   └── security_data/          # OWASP, CWE, CAPEC, MITRE, CISA datasets
│   ├── modules/
│   │   ├── static_analysis.py      # Manifest & bytecode regex/pattern analyzer
│   │   ├── ast_analyzer.py         # Abstract Syntax Tree taint & reflection analysis
│   │   ├── xref_taint.py           # Cross-reference taint tracking engine
│   │   ├── reverse_engineering.py  # DEX decompilation & asset extraction
│   │   ├── storage_analysis.py     # SQLite, SharedPrefs & file permissions audit
│   │   ├── network_analysis.py     # Cleartext traffic, TLS & certificate checks
│   │   ├── api_testing.py          # REST/GraphQL endpoint security analysis
│   │   ├── zero_day_analyzer.py    # Heuristic and behavioral anomaly detection
│   │   ├── dynamic_analysis.py     # Frida instrumentation orchestration
│   │   ├── frida_engine.py         # Frida hook injection & runtime instrumentation
│   │   ├── vulnerability_mapper.py # RAG enrichment & taxonomy correlation
│   │   ├── risk_assessment.py      # CVSS v3.1 score computation
│   │   └── report_generator.py     # HTML/JSON audit report rendering
│   ├── tests/                      # Evaluation scripts (benchmark utilities)
│   └── utils/
│       ├── file_handler.py         # APK archive unpacking and validation
│       └── logger.py               # Structured thread-safe logging
├── benchmark/                      # Evaluation & benchmarking scripts
├── frontend/
│   ├── index.html                  # Main security analytics dashboard
│   ├── scan.html                   # Dedicated application scanning console
│   ├── docs.html                   # Interactive technical documentation & API spec
│   ├── features.html               # Security capability breakdown
│   ├── how-it-works.html           # 10-phase pipeline explanation
│   ├── about.html                  # Technical specifications & parameters
│   ├── app.js                      # Frontend application logic & live log streaming
│   └── styles.css                  # Cyberpunk dark security theme
├── docs/                           # System architecture specifications
├── figures/                        # High-resolution diagrams & workflow charts
├── .github/workflows/              # GitHub Actions CI/CD workflows
├── .env.example                    # Template environment configuration
├── .pre-commit-config.yaml         # Pre-commit hook configuration
├── ARCHITECTURE.md                 # Detailed architecture documentation
├── Dockerfile                      # Production container definition
├── docker-compose.yml              # Container orchestrator (Ollama via host.docker.internal)
├── requirements.txt                # Root Python dependencies pointer
├── CONTRIBUTING.md                 # Contribution guidelines & coding standards
├── SECURITY.md                     # Vulnerability reporting & ethical policies
├── LICENSE                         # GNU General Public License v3.0 (GPL-3.0)
└── README.md                       # Master platform documentation
```

---

## 🤝 Contributing & Security

Contributions are welcome! Please read the guidelines below before submitting changes:

- **Contributing:** See [`CONTRIBUTING.md`](CONTRIBUTING.md) for coding standards, commit conventions, and the pull request process.
- **Security Reporting:** If you discover a vulnerability in this platform, please follow the responsible disclosure process outlined in [`SECURITY.md`](SECURITY.md). Do not open a public issue for security-sensitive findings.

---

## 📜 License & Disclaimer

### License

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)**. See the [`LICENSE`](LICENSE) file for complete terms. Under this license, you are free to run, inspect, modify, and redistribute this platform, provided that any derivative works are also released under the GNU GPL v3.0.

### Ethical & Legal Disclaimer

> [!IMPORTANT]
> This platform is developed strictly for **authorized security testing, educational research, and defensive hardening**. Scanning mobile applications without prior explicit written permission from the application owner is strictly prohibited and may violate local and international cyber laws. The project developers and maintainers assume no liability for misuse, unauthorized assessments, or damages resulting from the use of this software.
