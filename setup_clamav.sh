#!/usr/bin/env bash
set -euo pipefail

# PhishGuard safe ClamAV setup helper (macOS Homebrew)
# Never downloads malware or executes uploaded files.

AUTO_YES=0
if [ "${1:-}" = "--yes" ] || [ "${1:-}" = "-y" ]; then
  AUTO_YES=1
fi

OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"

echo "PhishGuard ClamAV Setup Helper"
echo "Platform: ${OS_NAME} (${ARCH_NAME})"
echo ""

if [ "$OS_NAME" != "Darwin" ]; then
  echo "This helper currently automates Homebrew installation on macOS." >&2
  echo "On Linux (Debian/Ubuntu), run manually:" >&2
  echo "  sudo apt-get update && sudo apt-get install -y clamav clamav-freshclam" >&2
  echo "  sudo freshclam" >&2
  exit 1
fi

if ! command -v brew >/dev/null 2>&1; then
  echo "Error: Homebrew (brew) was not found." >&2
  echo "Install Homebrew from https://brew.sh first, then re-run ./setup_clamav.sh" >&2
  exit 1
fi

BREW_PREFIX="$(brew --prefix)"
CLAMSCAN_BIN="${PHISHGUARD_CLAMSCAN_PATH:-${BREW_PREFIX}/bin/clamscan}"
FRESHCLAM_BIN="${BREW_PREFIX}/bin/freshclam"
CONF_DIR="${BREW_PREFIX}/etc/clamav"
CONF_FILE="${CONF_DIR}/freshclam.conf"
CONF_SAMPLE="${CONF_DIR}/freshclam.conf.sample"
DB_DIR="${PHISHGUARD_CLAMAV_DB_DIR:-${BREW_PREFIX}/var/lib/clamav}"

echo "Detected Homebrew prefix: ${BREW_PREFIX}"
echo "Planned steps:"
echo "  1. Install ClamAV via Homebrew (if not already installed): brew install clamav"
echo "  2. Configure freshclam.conf (comment out the 'Example' line)"
echo "  3. Ensure signature database directory exists: ${DB_DIR}"
echo "  4. Download official ClamAV signatures via: freshclam"
echo "  5. Verify signature files (.cvd / .cld) and run a harmless clamscan self-check"
echo ""

if [ "$AUTO_YES" -ne 1 ]; then
  if [ ! -t 0 ]; then
    echo "Non-interactive shell detected. Re-run with explicit confirmation:" >&2
    echo "  ./setup_clamav.sh --yes" >&2
    exit 1
  fi
  read -r -p "Proceed with installing/configuring ClamAV and downloading signatures? [y/N] " REPLY
  case "$REPLY" in
    [yY][eE][sS]|[yY]) ;;
    *)
      echo "Aborted by user. No changes made."
      exit 0
      ;;
  esac
fi

# 1. Install ClamAV if missing
if [ ! -x "$CLAMSCAN_BIN" ]; then
  echo "Installing ClamAV via Homebrew..."
  brew install clamav
else
  echo "ClamAV binary already present at: ${CLAMSCAN_BIN}"
fi

# 2. Configure freshclam.conf
if [ ! -f "$CONF_FILE" ]; then
  if [ -f "$CONF_SAMPLE" ]; then
    cp "$CONF_SAMPLE" "$CONF_FILE"
    echo "Created ${CONF_FILE} from sample."
  else
    echo "Error: Neither ${CONF_FILE} nor ${CONF_SAMPLE} was found." >&2
    exit 1
  fi
fi

# Disable Example line (macOS/BSD sed compatible)
if grep -Eq '^[[:space:]]*Example[[:space:]]*$' "$CONF_FILE"; then
  sed -i.bak -E 's/^[[:space:]]*Example[[:space:]]*$/# Example/' "$CONF_FILE"
  echo "Disabled 'Example' line in ${CONF_FILE}."
fi

# Ensure DatabaseDirectory matches DB_DIR
if grep -Eq '^[[:space:]]*DatabaseDirectory[[:space:]]+' "$CONF_FILE"; then
  sed -i.bak -E "s|^[[:space:]]*DatabaseDirectory[[:space:]]+.*|DatabaseDirectory ${DB_DIR}|" "$CONF_FILE"
else
  printf '\nDatabaseDirectory %s\n' "$DB_DIR" >> "$CONF_FILE"
fi
rm -f "${CONF_FILE}.bak"

# 3. Create signature directory
if ! mkdir -p "$DB_DIR" 2>/dev/null; then
  echo "Elevated privileges are required to create ${DB_DIR}." >&2
  echo "Run these commands manually, then re-run ./setup_clamav.sh:" >&2
  echo "  sudo mkdir -p \"${DB_DIR}\"" >&2
  echo "  sudo chown -R \"\$(whoami)\" \"${DB_DIR}\"" >&2
  exit 1
fi

if [ ! -w "$DB_DIR" ]; then
  echo "Current user does not have write permission to ${DB_DIR}." >&2
  echo "Run this command manually, then re-run ./setup_clamav.sh:" >&2
  echo "  sudo chown -R \"\$(whoami)\" \"${DB_DIR}\"" >&2
  exit 1
fi

# 4. Download/update signatures
echo "Downloading ClamAV signature databases via freshclam..."
"$FRESHCLAM_BIN" --config-file="$CONF_FILE" --datadir="$DB_DIR"

# 5. Verify signature files exist
SIG_COUNT="$(find "$DB_DIR" -maxdepth 1 -type f \( -name '*.cvd' -o -name '*.cld' \) -size +0c | wc -l | tr -d ' ')"
if [ "$SIG_COUNT" -eq 0 ]; then
  echo "Error: No valid non-empty .cvd/.cld signature files found in ${DB_DIR}." >&2
  exit 1
fi
echo "Verified ${SIG_COUNT} signature database file(s) in ${DB_DIR}."

# 6. Harmless self-check
TMP_CHECK="$(mktemp -t phishguard_clamav_check.XXXXXX.txt)"
trap 'rm -f "$TMP_CHECK"' EXIT
printf 'PhishGuard harmless ClamAV self-check.\n' > "$TMP_CHECK"

echo "Running harmless clamscan self-check..."
set +e
"$CLAMSCAN_BIN" --no-summary --infected --database "$DB_DIR" -- "$TMP_CHECK"
CHECK_RC=$?
set -e

if [ "$CHECK_RC" -ne 0 ]; then
  echo "Error: clamscan self-check failed with exit code ${CHECK_RC}." >&2
  exit 1
fi

echo ""
echo "ClamAV setup and self-check PASSED!"
echo "Next steps:"
echo "  1. Start (or restart) PhishGuard: ./start_phishguard.sh"
echo "  2. Verify scanner readiness: curl -s http://127.0.0.1:8000/api/malware/health"
echo "  3. Open dashboard: http://127.0.0.1:8000/dashboard#malware"
echo "  Note: If you use custom paths, export PHISHGUARD_CLAMSCAN_PATH and PHISHGUARD_CLAMAV_DB_DIR."
