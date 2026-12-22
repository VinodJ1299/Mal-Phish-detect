#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

HOST="${PHISHGUARD_HOST:-127.0.0.1}"
PORT="${PHISHGUARD_PORT:-8000}"

VENV_PY="$SCRIPT_DIR/.venv/bin/python"
UVICORN_BIN="$SCRIPT_DIR/.venv/bin/uvicorn"

if [ ! -x "$VENV_PY" ] || [ ! -x "$UVICORN_BIN" ]; then
  echo "Error: Unified virtual environment not found at $SCRIPT_DIR/.venv" >&2
  echo "Create it with:" >&2
  echo "  /opt/homebrew/bin/python3.11 -m venv .venv" >&2
  echo "  .venv/bin/pip install -r requirements.txt" >&2
  exit 1
fi

# Verify Python 3.11 compatibility and required runtime imports
"$VENV_PY" -c "
import sys
if sys.version_info[:2] != (3, 11):
    print(f'Warning: Python {sys.version.split()[0]} detected; tested version is Python 3.11.', file=sys.stderr)
for mod in ('tensorflow', 'keras', 'numpy', 'pandas', 'sklearn', 'joblib', 'lief', 'fastapi', 'uvicorn', 'multipart'):
    try:
        __import__(mod)
    except ImportError as exc:
        print(f'Error: Missing required runtime package \"{mod}\": {exc}', file=sys.stderr)
        print('Install with: .venv/bin/pip install -r requirements.txt', file=sys.stderr)
        sys.exit(1)
"

# Verify required model artifacts exist and warn clearly if missing
MISSING=0
for artifact in \
  "backend/models/phishguard_cnn.keras" \
  "backend/models/vectorizer_config.json" \
  "malware_detection/models/malware_cnn.keras" \
  "malware_detection/models/ember_scaler.joblib" \
  "malware_detection/models/preprocessing_config.json"; do
  if [ ! -f "$artifact" ]; then
    echo "Warning: Missing model artifact: $artifact (affected endpoints will report degraded/503)" >&2
    MISSING=1
  fi
done

# Report ClamAV readiness honestly without blocking startup
"$VENV_PY" -c "
import sys
sys.path.insert(0, 'malware_detection')
from scanners.clamav_scanner import get_clamav_status
st = get_clamav_status()
if st['available']:
    print(f\"ClamAV: Ready ({st['signature_file_count']} signature file(s) verified)\")
else:
    print(f\"Warning: ClamAV not ready ({st['status']}): {st['message']}\", file=sys.stderr)
    print('  Broad file scanning will return Scanner unavailable / Inconclusive until setup is complete.', file=sys.stderr)
    print('  Run: ./setup_clamav.sh', file=sys.stderr)
"

if [ "$HOST" != "127.0.0.1" ] && [ "$HOST" != "localhost" ] && [ "$HOST" != "::1" ]; then
  if [ -z "${PHISHGUARD_ALLOWED_HOSTS:-}" ] || [ -z "${PHISHGUARD_ALLOWED_ORIGINS:-}" ]; then
    echo "Error: Non-loopback PHISHGUARD_HOST='$HOST' requires explicit PHISHGUARD_ALLOWED_HOSTS and PHISHGUARD_ALLOWED_ORIGINS." >&2
    echo "By default, PhishGuard only trusts loopback hosts (127.0.0.1, localhost, ::1)." >&2
    exit 1
  fi
  echo "Warning: Binding to non-loopback host '$HOST' with explicitly configured allowed hosts/origins." >&2
fi

echo "Starting PhishGuard (Unified URL Phishing + PE Malware 1D CNN Analyzer)..."
echo "Dashboard: http://${HOST}:${PORT}/dashboard"
echo "API Docs:  http://${HOST}:${PORT}/docs"
if [ "$MISSING" -eq 1 ]; then
  echo "Notice: Some model artifacts are missing; check /health and /api/malware/health." >&2
fi
echo "Press CTRL+C to stop."

exec "$UVICORN_BIN" backend.main:app --host "$HOST" --port "$PORT"
