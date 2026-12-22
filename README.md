# PhishGuard — Offline URL Phishing & PE Malware Detection (1D CNN)

**PhishGuard** is a local, offline-capable cybersecurity application combining two independent **1D Convolutional Neural Network (1D CNN)** analyzers under a single FastAPI backend and dashboard:

1. **Phishing URL Analyzer** — Classifies URLs (`Legitimate` / `Phishing`) from raw character sequences without visiting or fetching submitted URLs.
2. **Malware File Analyzer** — Statically analyzes Windows PE executables (`.exe` / `.dll`) using the **EMBER 2018 v2** `2,381`-feature representation without executing uploaded files.

> **Advisory Notice:** All model scores are **uncalibrated raw sigmoid probabilities** (`probability_calibrated: false`). Predictions are advisory signals only and never guarantee that a URL or file is safe.

---

## 1. Environment & Installation (Unified Root `.venv`)

- **Supported / Tested Python:** `Python 3.11` (macOS Apple Silicon `arm64`)
- **Single Unified Environment:** Both the URL analyzer and PE malware analyzer run from the root `.venv` directory.

```bash
cd "/Users/vinod/Documents/Minna/Phishing /PhishGuard"
/opt/homebrew/bin/python3.11 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt
# Optional: evaluation, plotting, and automated tests
.venv/bin/pip install -r requirements-dev.txt
```

Pinned runtime dependencies live in [requirements.txt](requirements.txt) (including `tensorflow==2.22.0`, `keras==3.16.0`, `lief==1.0.0`, `fastapi==0.165.2`, `uvicorn[standard]==0.56.0`, `python-multipart==0.0.34`, `scikit-learn==1.9.1`, `joblib==1.6.0`). Evaluation and test tools (`matplotlib==3.11.2`, `httpx==0.29.0`, `pytest==9.2.0`) live in [requirements-dev.txt](requirements-dev.txt).

---

## 2. Running the Unified Server

```bash
./start_phishguard.sh
```

The launcher verifies Python `3.11`, required runtime imports, and model artifacts (warning clearly if any artifact is missing), then binds Uvicorn to loopback (`127.0.0.1:8000`) by default.

- **Dashboard:** `http://127.0.0.1:8000/dashboard`
- **Malware Analyzer Tab:** `http://127.0.0.1:8000/dashboard#malware`
- **API Docs:** `http://127.0.0.1:8000/docs`
- **Environment Overrides:** `PHISHGUARD_HOST` (default `127.0.0.1`), `PHISHGUARD_PORT` (default `8000`), `PHISHGUARD_ALLOWED_ORIGINS` (default `http://127.0.0.1:8000,http://localhost:8000`). Binding to a non-loopback host exposes the local API beyond this machine.

---

## 3. API Endpoints

### Phishing URL Analyzer
- `GET /` — Basic application status.
- `GET /health` — Independent readiness for URL model, URL vectorizer, malware model, malware scaler, malware config, and SQLite.
- `POST /predict` — Validates URL (`http`/`https`, valid host/IPv4/IPv6/port, `<= 2048` chars, no control chars or whitespace), runs offline 1D CNN inference, and saves metadata to SQLite.
- `GET /history` / `DELETE /history` — Retrieve or clear URL scan history.

### Malware & Broad File Analyzer
- `GET /api/malware/health` — ClamAV readiness (`clamav_available`, `clamav_status`, `clamav_db_ready`, `clamav_self_check`), malware model, scaler, config, and SQLite readiness. Supports `?refresh=true` to re-run the harmless ClamAV self-check.
- `GET /api/malware/model-info` — Architecture, EMBER schema, and independent test metrics.
- `POST /api/malware/analyze` — Accepts **any file extension** (`<= 50 MB` file, `51 MB` request cap enforced **before** multipart spooling via pure-ASGI `MaxRequestSizeMiddleware`), identifies file type from content, runs local offline ClamAV when available, and runs EMBER v2 PE 1D CNN as an additional advisory signal for valid Windows PE binaries. Never overrides a ClamAV detection with a benign PE result and never marks unavailable/incomplete scans as clean.
- `GET /api/malware/history` / `DELETE /api/malware/history` — Retrieve or clear scan metadata (file contents are never stored).

### ClamAV Broad Scanning Setup (macOS Homebrew)

```bash
./setup_clamav.sh         # Interactive (prompts before installing or downloading signatures)
./setup_clamav.sh --yes   # Non-interactive confirmation
```

Supported probe paths: `/opt/homebrew/bin/clamscan`, `/usr/local/bin/clamscan`, `/usr/bin/clamscan` and DB dirs `/opt/homebrew/var/lib/clamav`, `/usr/local/var/lib/clamav`, `/var/lib/clamav` (override via `PHISHGUARD_CLAMSCAN_PATH` and `PHISHGUARD_CLAMAV_DB_DIR`).

Scanner states: `ready`, `binary_missing`, `database_missing`, `self_check_failed`, `scanner_error`, `timeout`. Verdicts: `Threat detected`, `No known threat found`, `Inconclusive`, `Scanner unavailable`. No scanner detects every threat; "No known threat found" does not guarantee safety.

---

## 4. Automated Testing

```bash
.venv/bin/pytest -v
```

`tests/test_phishguard.py` (`44` DB-isolated pytest tests via `tests/conftest.py` using `PHISHGUARD_DB_PATH` under `tmp_path`; never touches `database/phishguard.db`).

---

## 5. Model Evaluation Summary

### Phishing URL 1D CNN (`backend/models/domain_grouped_metrics.json`)
- **Full unseen test (`4,356` URLs):** Accuracy `96.49%`, Precision `97.02%`, Recall `96.11%`, F1 `96.57%`, ROC-AUC `0.9926`.
- **Hostname-disjoint test (`3,897` URLs, `exact_hostname` matching; `eTLD+1` not implemented):** Accuracy `96.46%`, Precision `96.99%`, Recall `96.02%`, F1 `96.50%`, ROC-AUC `0.9923` (`FPR = 3.08%`, `FNR = 3.98%`).

### Malware PE 1D CNN (`malware_detection/evaluation/model_comparison.json`)
- **Validation-only threshold review (`15,000` samples):** Best validation F1 threshold is `0.50` (`val_f1 = 0.9130`, `val_fpr = 9.99%`, `val_fnr = 7.63%`).
- **Independent EMBER `test_features.jsonl` (`15,000` samples, threshold `0.50`):**
  - **1D CNN:** Accuracy `88.85%`, Precision `86.80%`, Recall `91.63%`, F1 `89.15%`, ROC-AUC `0.9583`, FPR `13.93%`, FNR `8.37%`.
  - **Tabular Linear Baseline (`SGDClassifier` log-loss):** Accuracy `85.20%`, Precision `83.35%`, Recall `87.97%`, F1 `85.60%`, ROC-AUC `0.9133`, FPR `17.57%`, FNR `12.03%` *(logged a `ConvergenceWarning` at `max_iter=25`)*.

---

## 6. Security Notes & Remaining Limitations

- **Not OS-Level Sandboxing:** Temporary-file handling is strictly cleanup; LIEF parsing runs in-process inside a bounded thread pool (`asyncio.to_thread`), not in a separate sandboxed OS process or container.
- **LIEF Version Parity:** EMBER v2 reference features were originally extracted with LIEF `0.9.0`; this project uses LIEF `1.0.0` (compatibility patches applied and version mismatch explicitly logged at startup). Minor edge-case PE parsing differences vs. LIEF `0.9.0` are possible.
- **Local Access Controls:** Wildcard CORS is removed; `TrustedHostMiddleware` restricts `Host` headers to loopback, and `Origin` checks block cross-origin browser requests to protected endpoints. No per-IP rate limiting or user authentication is configured because the app targets local single-user use.
- **No Probability Calibration:** Outputs are uncalibrated raw sigmoid scores.
- **Static-Only Scope:** Cannot detect live webpage content, SSL/TLS issues, or packed/obfuscated malware behavior at runtime.
