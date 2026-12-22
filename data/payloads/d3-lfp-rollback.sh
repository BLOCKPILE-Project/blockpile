#!/usr/bin/env bash
set -uo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "ERROR: Must be root to execute rollback."
  exit 1
fi

if [[ -z "${TARGET_PATH:-}" ]]; then
  echo "ERROR: TARGET_PATH parameter is missing."
  exit 1
fi

CANON_PATH=$(readlink -f "$TARGET_PATH" 2>/dev/null || true)
if [[ -z "$CANON_PATH" ]]; then
  echo "ERROR: Could not resolve canonical path for $TARGET_PATH."
  exit 1
fi

HASH=$(echo -n "$CANON_PATH" | sha256sum | awk '{print $1}')
STATE_FILE="/var/run/d3fend_lfp_${HASH}.state"

if [[ ! -f "$STATE_FILE" ]]; then
  echo "ERROR: Backup state file $STATE_FILE not found."
  exit 1
fi

st_owner=$(stat -c '%u' "$STATE_FILE" 2>/dev/null || echo "9999")
st_perms=$(stat -c '%a' "$STATE_FILE" 2>/dev/null || echo "777")
if [[ "$st_owner" -ne 0 || "$st_perms" -gt 600 ]]; then
  echo "ERROR: State file security check failed."
  exit 1
fi

MODE=$(grep '^MODE=' "$STATE_FILE" | cut -d'=' -f2-)
OWNER=$(grep '^OWNER=' "$STATE_FILE" | cut -d'=' -f2-)
TARGET=$(grep '^TARGET=' "$STATE_FILE" | cut -d'=' -f2-)
CHECKSUM=$(grep '^CHECKSUM=' "$STATE_FILE" | cut -d'=' -f2-)

if [[ -z "$MODE" || -z "$OWNER" || -z "$TARGET" || -z "$CHECKSUM" ]]; then
  echo "ERROR: Backup state file is corrupted."
  exit 1
fi

CALC_CSUM=$(echo -n "${MODE}:${OWNER}:${TARGET}" | sha256sum | awk '{print $1}')
if [[ "$CALC_CSUM" != "$CHECKSUM" ]]; then
  echo "ERROR: Backup state checksum mismatch."
  exit 1
fi

if [[ ! -e "$TARGET" && ! -L "$TARGET" ]]; then
  echo "ERROR: Target $TARGET no longer exists."
  exit 1
fi

chmod "$MODE" "$TARGET"
chown "$OWNER" "$TARGET"
rm -f "$STATE_FILE"

echo "SUCCESS: Restored original mode $MODE and ownership $OWNER on $TARGET."
exit 0
