#!/usr/bin/env bash
set -uo pipefail

if [[ -z "${TARGET_PATH:-}" || -z "${DESIRED_MODE:-}" ]]; then
  echo "ERROR: TARGET_PATH or DESIRED_MODE parameter is missing."
  exit 2
fi

if [[ ! -e "$TARGET_PATH" && ! -L "$TARGET_PATH" ]]; then
  echo "ERROR: Target path $TARGET_PATH does not exist."
  exit 2
fi

CANON_PATH=$(readlink -f "$TARGET_PATH" 2>/dev/null || true)
if [[ -z "$CANON_PATH" || ! -e "$CANON_PATH" ]]; then
  echo "ERROR: Cannot resolve canonical path for $TARGET_PATH."
  exit 2
fi

HASH=$(echo -n "$CANON_PATH" | sha256sum | awk '{print $1}')
STATE_FILE="/var/run/d3fend_lfp_${HASH}.state"

if [[ -f "$STATE_FILE" ]]; then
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
  CALC_CSUM=$(echo -n "${MODE}:${OWNER}:${TARGET}" | sha256sum | awk '{print $1}')
  if [[ "$CALC_CSUM" != "$CHECKSUM" ]]; then
    echo "ERROR: State file checksum verification failed."
    exit 1
  fi
fi

CURR_MODE_OCT=$(stat -c '%a' "$CANON_PATH" 2>/dev/null || true)
CURR_OWNER=$(stat -c '%U:%G' "$CANON_PATH" 2>/dev/null || true)
if [[ -z "$CURR_MODE_OCT" || -z "$CURR_OWNER" ]]; then
  echo "ERROR: Unable to stat target path permissions or ownership."
  exit 2
fi

curr_dec=$(( 8#$CURR_MODE_OCT ))
des_dec=$(( 8#$DESIRED_MODE ))

if (( (curr_dec & 0777) != (des_dec & 0777) )); then
  echo "FAILURE: Target mode $CURR_MODE_OCT does not match desired mode $DESIRED_MODE."
  exit 1
fi

if [[ "$CURR_OWNER" != "root:root" ]]; then
  echo "FAILURE: Target ownership $CURR_OWNER is not root:root."
  exit 1
fi

if [[ -f "$CANON_PATH" ]]; then
  if ! head -c 1 "$CANON_PATH" >/dev/null 2>&1; then
    echo "FAILURE: Root access check failed on file."
    exit 1
  fi
  if (( (des_dec & 007) == 0 )); then
    if su -s /bin/bash nobody -c "head -c 1 '$CANON_PATH'" >/dev/null 2>&1; then
      echo "FAILURE: Unprivileged access was allowed despite restrictive mode."
      exit 1
    fi
  fi
elif [[ -d "$CANON_PATH" ]]; then
  if ! ls "$CANON_PATH" >/dev/null 2>&1; then
    echo "FAILURE: Root access check failed on directory."
    exit 1
  fi
  if (( (des_dec & 007) == 0 )); then
    if su -s /bin/bash nobody -c "ls '$CANON_PATH'" >/dev/null 2>&1; then
      echo "FAILURE: Unprivileged access was allowed despite restrictive mode."
      exit 1
    fi
  fi
fi

echo "SUCCESS: Permissions restricted to $DESIRED_MODE, owner set to root:root, and access isolation verified."
exit 0
