# PhishGuard — Complete Project Documentation
**Offline AI-Powered Cybersecurity Platform (Phishing URL Detector & Windows PE Malware Analyzer)**

---

## 1. Executive Summary

**PhishGuard** is a local, offline-capable cybersecurity web application built with **Python 3.11**, **TensorFlow / Keras**, **LIEF**, **FastAPI**, **SQLite**, and a responsive **HTML5 / CSS3 / JavaScript** dashboard. It provides two independent **1D Convolutional Neural Network (1D CNN)** detection engines under one unified interface:

1. **Phishing URL Analyzer:** Classifies website URLs as `Legitimate` or `Phishing` from their raw character sequence without ever opening, fetching, or sending URLs to external servers.
2. **Malware File Analyzer:** Statically analyzes Windows Portable Executable (`.exe` and `.dll`) files using the official **EMBER 2018 v2** `2,381`-dimensional feature representation without ever executing uploaded binaries.

---

## 2. Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Deep Learning / ML** | Python `3.11.18`, TensorFlow `2.22.0`, Keras `3.16.0`, Scikit-learn `1.9.1`, NumPy `2.4.6`, Pandas `3.1.2`, Joblib `1.6.0` |
| **Static Binary Parsing** | LIEF `1.0.0` (Windows PE32 / PE32+ static extraction; EMBER v2 reference used LIEF `0.9.0` — see Limitations) |
| **Backend API** | FastAPI `0.165.2`, Uvicorn `0.56.0`, `python-multipart` `0.0.34`, Pydantic |
| **Testing & Eval (dev)** | `pytest` `9.2.0`, `httpx`, `matplotlib` `3.11.2` (`requirements-dev.txt`) |
| **Database** | SQLite (`database/phishguard.db` by default; overridable via `PHISHGUARD_DB_PATH`) |
| **Frontend & Visualization** | HTML5, CSS3, Vanilla JavaScript, local `Chart.js` (`4.4.7`), local `Three.js` (`r128`) |

---

## 3. Project Directory Structure

```text
PhishGuard/
├── start_phishguard.sh                  # One-command unified server launcher (uses root .venv)
├── requirements.txt                     # Pinned unified runtime dependencies
├── requirements-dev.txt                 # Dev/eval/test dependencies (pytest, httpx, matplotlib)
├── pytest.ini                           # Pytest configuration (testpaths = tests)
├── README.md                            # Quickstart & usage guide
├── PROJECT_DOCUMENTATION.md             # Full technical documentation
├── .gitignore
├── .venv/                               # Unified Python 3.11 virtual environment
├── tests/
│   ├── conftest.py                      # Enforces isolated tmp_path SQLite DB before imports
│   └── test_phishguard.py               # 42 automated pytest tests (DB-isolated, static fixtures)
│
├── backend/
│   ├── main.py                          # FastAPI app (phishing + malware router + static UI)
│   ├── data/
│   │   ├── phiusiil_raw.csv             # UCI PhiUSIIL Phishing URL dataset
│   │   ├── webfraud_raw.csv             # DatasetWebFraudDetection dataset
│   │   ├── train.csv                    # 20,328 training URLs
│   │   ├── val.csv                      # 4,356 validation URLs
│   │   └── test.csv                     # 4,356 test URLs
│   ├── ml/
│   │   ├── preprocess.py                # URL dataset cleaning, splitting & char TextVectorization
│   │   ├── train.py                     # URL 1D CNN training & evaluation
│   │   ├── evaluate_domain_grouped.py   # Hostname-disjoint holdout evaluation (exact hostname)
│   │   └── predict.py                   # Offline URL inference & lexical feature extraction
│   └── models/
│       ├── phishguard_cnn.keras         # Saved URL 1D CNN model
│       ├── vectorizer_config.json       # Saved 86-token char vocabulary (max_len=200)
│       ├── metrics.json                 # Full unseen URL test evaluation metrics
│       └── domain_grouped_metrics.json  # Hostname-disjoint URL test evaluation metrics
│
├── malware_detection/
│   ├── requirements.txt                 # Aligned with root requirements.txt
│   ├── README.md
│   ├── predictor.py                     # Offline PE inference wrapper + dimension validation
│   ├── router.py                        # /api/malware/* router + ClamAV + PE CNN + SQLite history
│   ├── scanners/
│   │   └── clamav_scanner.py            # Local offline ClamAV subprocess wrapper (no network)
│   ├── dataset/
│   │   ├── ember2018/                   # Official EMBER 2018 v2 JSONL shards
│   │   └── processed/                   # X/y/sha256 .npy splits (70k / 15k / 15k)
│   ├── feature_extraction/
│   │   ├── ember_features.py            # Official EMBER v2 2,381-dim PEFeatureExtractor (LIEF 1.0)
│   │   └── pe_analyzer.py               # Static PE validation & feature extraction
│   ├── preprocessing/
│   │   └── data_preprocessing.py        # Multi-shard reservoir sampling & training-only scaler
│   ├── training/
│   │   └── train_cnn.py                 # Malware 1D CNN training & validation plots
│   ├── evaluation/
│   │   ├── evaluate_model.py            # Independent EMBER test evaluation
│   │   ├── test_metrics.json            # Independent test metrics
│   │   ├── test_predictions.npy         # Raw sigmoid probabilities on 15k test samples
│   │   ├── test_confusion_matrix.png
│   │   ├── test_roc_curve.png
│   │   ├── test_precision_recall_curve.png
│   │   └── plots/                       # Training/validation SVG curves
│   ├── models/
│   │   ├── malware_cnn.keras            # Saved PE malware 1D CNN model
│   │   ├── ember_scaler.joblib          # StandardScaler fit on X_train only
│   │   ├── preprocessing_config.json    # EMBER schema, shard counts & SHA-256 checks
│   │   ├── model_config.json
│   │   ├── training_history.json
│   │   └── val_metrics.json
│   ├── utils/
│   │   ├── file_type.py                 # Magic-byte content file type & mismatch detection
│   │   ├── file_validator.py            # Extension, size (50 MB), MZ header & truncation checks
│   │   └── hash_generator.py            # MD5 / SHA-1 / SHA-256 static hashing
│   └── tests/
│       └── test_malware_api.py          # Legacy standalone test script
│
├── frontend/
│   ├── index.html                       # Unified dashboard (Hero + URL + Malware UI)
│   ├── css/style.css                    # Black/obsidian theme, glowing scanner, PeakChart cards
│   ├── js/app.js                        # Tab routing, XHR upload progress, Chart.js, Three.js
│   └── assets/
│       ├── chart.umd.min.js             # Local Chart.js 4.4.7 (offline)
│       └── three.min.js                 # Local Three.js r128 (offline)
│
└── database/
    └── phishguard.db                    # Local SQLite database (URL + Malware scan metadata)
```

---

## 4. Module 1: Phishing URL Analyzer

### 4.1 Dataset & Preprocessing (`backend/ml/preprocess.py`)
- **Combined Sources:**
  - **UCI PhiUSIIL Phishing URL Dataset (ID 967):** Balanced sample of `10,000` legitimate + `10,000` phishing URLs (normalized from PhiUSIIL's `1=Legitimate, 0=Phishing` to `0=Legitimate, 1=Phishing`).
  - **DatasetWebFraudDetection:** `9,048` URLs (`4,120` legitimate including sub-paths and non-`www.` domains, `4,928` phishing) added to prevent root-only URL bias.
- **Deduplication & Splitting:** `29,048` rows → `8` duplicates removed → **`29,040` unique URLs** (`14,120` Legitimate / `14,920` Phishing).
  - **Train:** `20,328` (`70%`)
  - **Validation:** `4,356` (`15%`)
  - **Test:** `4,356` (`15%`)
- **Character Tokenization:** `TextVectorization(standardize=None, split="character", output_mode="int", output_sequence_length=200)` adapted **only on `train.csv`** (`86` character tokens), preserving case and URL symbols (`.`, `-`, `/`, `?`, `=`, `@`).

### 4.2 1D CNN Architecture (`backend/ml/train.py`)
`Input(200)` → `Embedding(86, 32)` → `Conv1D(64, k=3, ReLU)` → `MaxPooling1D(2)` → `Conv1D(64, k=3, ReLU)` → `GlobalMaxPooling1D()` → `Dense(64, ReLU)` → `Dropout(0.3)` → `Dense(1, Sigmoid)`

### 4.3 Unseen Test Evaluation (`4,356` URLs — Full & Hostname-Disjoint)

All probabilities reported by the model are **uncalibrated advisory scores** (`probability_calibrated: false`). The independent test split is never used for model selection or threshold tuning.

| Metric | Full Test (`4,356`) | Hostname-Disjoint Test (`3,897`) |
| :--- | :---: | :---: |
| **Accuracy** | `0.9649` (`96.49%`) | `0.9646` (`96.46%`) |
| **Precision** | `0.9702` (`97.02%`) | `0.9699` (`96.99%`) |
| **Recall** | `0.9611` (`96.11%`) | `0.9602` (`96.02%`) |
| **F1-Score** | `0.9657` (`96.57%`) | `0.9650` (`96.50%`) |
| **ROC-AUC** | `0.9926` | `0.9923` |
| **FPR** | `0.0312` | `0.0308` |
| **FNR** | `0.0389` | `0.0398` |
| **Confusion Matrix** | `[[2052, 66], [87, 2151]]` | `[[1855, 59], [79, 1904]]` |

**Grouping definition (`backend/ml/evaluate_domain_grouped.py`):**
- `grouping_method`: `"exact_hostname"` (`etld_plus_one_implemented: false`).
- `train_unique_hostnames`: `18,779`.
- `test_shared_hostname_samples`: `459` (exact hostname appears in `train.csv`).
- `test_hostname_disjoint_samples`: `3,897` (exact hostname absent from `train.csv`).
- **Limitation:** Because no offline public-suffix dataset is bundled in the environment, registrable-domain (`eTLD+1`) grouping is **not** implemented. Related hostnames such as `example.com` and `www.example.com` are treated as separate groups.

---

## 5. Module 2: Malware PE File Analyzer

### 5.1 Dataset & Preprocessing (`malware_detection/preprocessing/data_preprocessing.py`)
- **Source:** Official **EMBER 2018 v2** extracted-feature JSONL dataset (`1,000,000` total records across `train_features_0..5.jsonl` and `test_features.jsonl`; unlabeled `-1` records excluded).
- **Multi-Shard Sampling (Deterministic Seed `42`):**
  - **Train (`70,000`):** `35,000` Benign (across shards `0..5`) + `35,000` Malicious (across shards `1..5`, since shard `0` has `0` malicious).
  - **Validation (`15,000`):** `7,500` Benign + `7,500` Malicious from shards `0..5`.
  - **Independent Test (`15,000`):** `7,500` Benign + `7,500` Malicious drawn **exclusively** from `test_features.jsonl`.
- **Leakage Prevention:** Verified `0` SHA-256 overlap between `sha256_train.npy`, `sha256_val.npy`, and `sha256_test.npy`. `StandardScaler` was fitted **only on `X_train`** (`70,000` rows) and saved to `ember_scaler.joblib`.
- **Feature Schema (`2,381` float32 features):** `histogram` (`256`), `byteentropy` (`256`), `strings` (`104`), `general` (`10`), `header` (`62`), `section` (`255`), `imports` (`1280`), `exports` (`128`), `datadirectories` (`30`).

### 5.2 1D CNN Architecture (`malware_detection/training/train_cnn.py`)
`Input(2381, 1)` → `Conv1D(64, k=3, strides=2, ReLU)` → `BatchNormalization` → `MaxPooling1D(4)` → `Conv1D(128, k=3, ReLU)` → `BatchNormalization` → `GlobalAveragePooling1D` → `Dense(128, ReLU)` → `Dropout(0.4)` → `Dense(1, Sigmoid)` (`42,369` total parameters).

### 5.3 Validation vs. Independent EMBER Test Evaluation

Threshold selection was performed on the validation split only (`0.50`, validation F1 `0.9130`). All returned probabilities are **uncalibrated advisory scores** (`probability_calibrated: false`).

| Metric | Validation (`15,000`) | Independent Test (`15,000`) |
| :--- | :---: | :---: |
| **Accuracy** | `0.9119` (`91.19%`) | `0.8885` (`88.85%`) |
| **Precision** | `0.9024` (`90.24%`) | `0.8680` (`86.80%`) |
| **Recall** | `0.9237` (`92.37%`) | `0.9163` (`91.63%`) |
| **F1-Score** | `0.9130` (`91.30%`) | `0.8915` (`89.15%`) |
| **ROC-AUC** | `0.9728` | `0.9583` |
| **PR-AUC** | — | `0.9615` |
| **Specificity** | — | `0.8607` (`86.07%`) |
| **False Positive Rate** | — | `0.1393` (`1,045 / 7,500`) |
| **False Negative Rate** | — | `0.0837` (`628 / 7,500`) |

**Test Confusion Matrix:** `[[6455, 1045], [628, 6872]]`

**Baseline comparison note (`malware_detection/evaluation/quality_audit.py`):** An SGD linear baseline evaluated on the same independent test split achieved `Accuracy = 0.8520`, `F1 = 0.8560`, `ROC-AUC = 0.9133`, though it triggered a `ConvergenceWarning` at `max_iter=25` and is not a fully tuned tree/GBDT baseline.

---

## 6. Backend API Endpoints (`127.0.0.1:8000`)

### Phishing URL Endpoints (`backend/main.py`)
- `GET /` — Root application health check
- `GET /health` — Reports independent readiness of URL model, URL vectorizer, malware model, EMBER scaler, config, and SQLite (`status`: `"healthy"` or `"degraded"`), plus `probability_calibrated: false`
- `POST /predict` — Validates URL (`http://` / `https://`, `<= 2048` chars, valid domain/IPv4/IPv6 host and port, no spaces or control characters), runs offline 1D CNN, saves to `scan_history`, returns uncalibrated advisory prediction + lexical characteristics
- `GET /history` & `DELETE /history` — Retrieve or clear URL scan history
- `GET /dashboard` — Serves the unified web dashboard

### File Malware Endpoints (`malware_detection/router.py`)
- `GET /api/malware/health` — Reports ClamAV availability (`clamav`, `clamav_available`, `clamav_status`), malware 1D CNN model, EMBER scaler, config, SQLite readiness, `max_concurrent_analyses` (`2`), and `active_analyses` count. Returns `"degraded"` if ClamAV or its signature DB is missing.
- `GET /api/malware/model-info` — Architecture, EMBER schema, and independent test metrics.
- `POST /api/malware/analyze` — Accepts **any** uploaded file regardless of extension (`<= 50 MB` file cap; `51 MB` request-body cap enforced before multipart spooling). Identifies file type from magic bytes (`detected_file_type`, including `extension_mismatch`), runs local offline **ClamAV** (`clamscan --alert-exceeds-max=yes`), and—when content indicates a valid Windows PE—also runs the **EMBER v2 + 1D CNN** model as an additional advisory signal. A ClamAV detection is **never** overridden by a benign PE model result. Returns structured verdict labels: `"Threat detected"`, `"No known threat found"`, `"Inconclusive"`, or `"Scanner unavailable"`.
- `GET /api/malware/history` & `DELETE /api/malware/history` — Retrieve or clear scan metadata (never stores uploaded file contents). Additive SQLite columns (`detected_file_type`, `overall_verdict`, `clamav_status`, `clamav_detection`, `scan_completed`, `pe_prediction`, `pe_probability`) are migrated safely without deleting existing rows.

### ClamAV Configuration & Setup (`setup_clamav.sh`)

ClamAV is invoked strictly locally with no network calls during file scanning. Supported default probe paths:
- **macOS Apple Silicon (Homebrew):** `/opt/homebrew/bin/clamscan`, `/opt/homebrew/var/lib/clamav`
- **macOS Intel (Homebrew):** `/usr/local/bin/clamscan`, `/usr/local/var/lib/clamav`
- **Standard Unix:** `/usr/bin/clamscan`, `/var/lib/clamav`

Readiness (`clamav_available: true`, `clamav_db_ready: true`, `clamav_self_check_ok: true`) is only reported when `clamscan` exists and is executable, at least one non-empty `.cvd` or `.cld` signature file exists, **and** a harmless temporary text file self-check exits with return code `0`.

Dashboard readiness states:
- `ClamAV Ready` (`status: "ready"`)
- `ClamAV Binary Missing` (`status: "binary_missing"`)
- `ClamAV Database Missing` (`status: "database_missing"`)
- `ClamAV Self-Check Failed` (`status: "self_check_failed"`)
- `ClamAV Scanner Error` (`status: "scanner_error"`)
- `ClamAV Timeout` (`status: "timeout"`)

Configure via environment variables if non-default (paths are never exposed in API responses):
- `PHISHGUARD_CLAMSCAN_PATH` — Path to `clamscan` executable
- `PHISHGUARD_CLAMAV_DB_DIR` — Directory containing `.cvd`/`.cld` signature files
- `PHISHGUARD_CLAMAV_TIMEOUT_SECONDS` (`60`)
- `PHISHGUARD_CLAMAV_MAX_FILESIZE_MB` (`50`), `PHISHGUARD_CLAMAV_MAX_SCANSIZE_MB` (`100`), `PHISHGUARD_CLAMAV_MAX_RECURSION` (`16`), `PHISHGUARD_CLAMAV_MAX_FILES` (`1000`)

Run the safe setup helper on macOS (prompts before installing or downloading signatures):
```bash
./setup_clamav.sh
```
Verify readiness afterwards:
```bash
curl -s http://127.0.0.1:8000/api/malware/health
```
*(ClamAV is not currently installed on this machine; until installed with downloaded signatures and a passing self-check, PhishGuard reports `degraded` / `ClamAV Binary Missing` and returns `Scanner unavailable` rather than marking unscanned files as clean. The PE 1D CNN remains available independently for valid Windows PE files.)*

Official ClamAV `clamscan` exit codes: `0` = no virus found (`"No known threat found"` — does not guarantee safety), `1` = signature match (`"Threat detected"`) or `Heuristics.Limits.Exceeded*` limit alert (`"Inconclusive"`, incomplete scan), `2` = error (`"Inconclusive"`).

---

## 7. Security, Concurrency & Automated Testing

- **Zero Execution / Zero Fetching:** Submitted URLs are never visited; uploaded `.exe`/`.dll` binaries are never executed and never stored in SQLite.
- **Request-Size & Upload Hardening:**
  - `MaxRequestSizeMiddleware` in `backend/main.py` enforces a `51 MB` request-body limit (`MAX_REQUEST_BODY_BYTES`) via both `Content-Length` pre-check and streaming byte count *before/during* multipart parsing, returning `HTTP 413`.
  - `file_validator.py` enforces the `50 MB` file limit (`HTTP 413`), strips Unix and Windows path separators and control characters (`sanitize_filename`), rejects empty/unsupported-extension uploads (`HTTP 400`), and rejects missing-`MZ` / truncated / malformed PE binaries (`HTTP 422`).
  - Temporary files are used strictly for upload cleanup—they are **not** OS-level sandboxing or process isolation.
  - Unexpected `500` responses return generic messages without exposing internal filesystem paths or raw tracebacks; server logs use hashed filename tags rather than raw filenames or file bytes.
- **Bounded Concurrency & Timeout Semantics (`malware_detection/router.py`):**
  - At most `MAX_CONCURRENT_ANALYSES = 2` PE analyses run simultaneously; callers wait up to `2.0s` for a slot before receiving `HTTP 503`.
  - Ownership of both the concurrency slot and the temporary file is transferred to the worker thread. On timeout (`ANALYSIS_TIMEOUT_SECONDS = 30.0`), the HTTP handler returns `HTTP 504`, but **Python worker threads cannot be forcibly cancelled**. The concurrency slot and temporary file therefore remain held until the worker thread actually exits, preventing unbounded thread accumulation and premature file deletion.
- **Local Access Controls (Loopback-Only by Default):**
  - No wildcard CORS (`allow_origins=["*"]` removed). Default allowed origins are `http://127.0.0.1:8000` and `http://localhost:8000` (configurable via `PHISHGUARD_ALLOWED_ORIGINS`).
  - `TrustedHostMiddleware` defaults to `127.0.0.1`, `localhost`, `::1`, and `testserver` (configurable via `PHISHGUARD_ALLOWED_HOSTS`).
  - `start_phishguard.sh` refuses non-loopback `PHISHGUARD_HOST` values unless both `PHISHGUARD_ALLOWED_HOSTS` and `PHISHGUARD_ALLOWED_ORIGINS` are explicitly set.
  - `verify_local_origin` middleware returns `HTTP 403` for cross-origin browser requests (`Origin` header present and not in `ALLOWED_ORIGIN_SET`) targeting `/predict`, `/history`, `/api/malware/analyze`, and `/api/malware/history`.
- **Database Safety & Test Isolation:**
  - All SQLite queries use parameterized `?` placeholders.
  - `malware_detection/router.py` no longer initializes the database at module import time.
  - `tests/conftest.py` sets `PHISHGUARD_DB_PATH` to a session temp file before importing app modules and injects a per-module `tmp_path_factory` SQLite database into `backend.main` and `router`, asserting it is strictly outside `database/phishguard.db`.
- **Automated Test Suite (`tests/test_phishguard.py`):**
  - **`42 passed, 1 warning in 4.08s`** (command: `.venv/bin/pytest -v`).
  - Covers DB isolation guard, health/readiness & missing-artifact degradation, artifact dimension mismatch, URL validation (valid/invalid/IPv4/IPv6/ports/control chars/length), filename sanitization, synthetic PE32/PE32+ `.exe`/`.dll` uploads & cleanup, arbitrary/unknown extensions, mismatched extension vs magic-byte detection, malformed PE handling alongside ClamAV, `Content-Length` pre-reject (`413`), CORS/Origin/TrustedHost checks, loopback-only host defaults, timeout slot & temp-file retention, concurrency limit (`503`), concurrent health responsiveness, EMBER v2 schema ordering / single-parse / LIEF version check, reservoir sampler deduplication/quota checks, ClamAV unavailable/clean/threat/limit-exceeded/error/timeout behaviors, and ClamAV-never-overridden-by-benign-PE verdict rules.
  - Only harmless synthetic PE fixtures are used; no uploaded file is ever executed.

---

## 8. Running the Application & Tests

```bash
cd "/Users/vinod/Documents/Minna/Phishing /PhishGuard"

# Start unified server (uses root .venv; bound to 127.0.0.1:8000 by default)
./start_phishguard.sh

# Run isolated automated test suite (never touches database/phishguard.db)
.venv/bin/pytest -v
```

- **Dashboard:** `http://127.0.0.1:8000/dashboard`
- **Malware Analyzer Tab:** `http://127.0.0.1:8000/dashboard#malware`
- **Swagger API Docs:** `http://127.0.0.1:8000/docs`

---

## 9. Limitations & Remaining Risks

1. **Advisory, Uncalibrated Scores Only:** Both models output uncalibrated sigmoid scores (`probability_calibrated: false`) and cannot inspect live webpage HTML, SSL/TLS certificates, WHOIS age, or dynamic runtime behavior.
2. **URL Holdout Grouping (`exact_hostname`):** No offline public-suffix dataset is bundled, so `eTLD+1` grouping is not implemented; `example.com` and `www.example.com` are treated as separate groups in `domain_grouped_metrics.json`.
3. **LIEF Version Mismatch & Unverified Reference Parity:** EMBER v2 reference features were built with LIEF `0.9.0`, whereas the installed runtime uses LIEF `1.0.0`. The mismatch is logged explicitly at startup. Because no external golden PE/EMBER v2 reference feature pair is bundled in this repository, **true reference feature parity remains unverified** (tests verify schema, ordering, single-parse behavior, shape, dtype, and finiteness only).
4. **Non-Cancelling Worker Thread Timeouts:** A timed-out malware analysis returns `HTTP 504`, but the underlying Python thread is not forcibly terminated; heavy/pathological parsing holds one of the two slots and its temp file until it exits. True hard-kill isolation would require a separate OS subprocess worker.
5. **No OS Sandboxing for PE Parsing:** Static LIEF parsing runs inside the API process using temporary files for upload handling—not inside a container, seccomp filter, or separate unprivileged process.
6. **URL Path & Length Limits:** Only the first `200` characters of a URL are tokenized, and long sub-paths can still trigger false positives.
7. **PE Coverage & Threshold:** Trained on a `100k`-sample subset of EMBER 2018 v2 (`FPR = 13.93%`, `FNR = 8.37%` at `0.50`); packed or novel malware families may evade static-only inspection. The linear SGD baseline in `quality_audit.py` did not fully converge at `max_iter=25`, so comparison against a converged tree/GBDT baseline remains future work.
8. **Local Single-User Scope:** Bound to `127.0.0.1` by default with no authentication, no per-IP rate limiting, and no automated SQLite backups.
