#!/usr/bin/env bash
set -uo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "ERROR: Must be root to execute defense."
  exit 1
fi

if [[ -z "${TARGET_PATH:-}" || -z "${DESIRED_MODE:-}" ]]; then
  echo "ERROR: TARGET_PATH or DESIRED_MODE parameter is missing."
  exit 2
fi

if [[ ! "$DESIRED_MODE" =~ ^[0-7]{3,4}$ ]]; then
  echo "ERROR: DESIRED_MODE $DESIRED_MODE is not a valid 3 or 4-digit octal permission."
  exit 2
fi

if [[ ! -e "$TARGET_PATH" && ! -L "$TARGET_PATH" ]]; then
  echo "ERROR: Target path $TARGET_PATH does not exist."
  exit 2
fi

CANON_PATH=$(readlink -f "$TARGET_PATH" 2>/dev/null || true)
if [[ -z "$CANON_PATH" || ! -e "$CANON_PATH" ]]; then
  echo "ERROR: Could not resolve canonical path for $TARGET_PATH."
  exit 2
fi

case "$CANON_PATH" in
  /|/bin|/sbin|/lib|/lib64|/usr|/usr/bin|/usr/sbin|/usr/lib|/usr/lib64|/etc|/etc/passwd|/etc/shadow|/etc/sudoers|/boot|/dev|/proc|/sys|/var|/var/run|/run)
    echo "ERROR: Target path $CANON_PATH is a critical system directory or file."
    exit 2
    ;;
esac

curr_pid=$$
while [[ "$curr_pid" -gt 0 ]]; do
  exe_path=$(readlink -f "/proc/$curr_pid/exe" 2>/dev/null || true)
  if [[ -n "$exe_path" && "$exe_path" == "$CANON_PATH" ]]; then
    echo "ERROR: Target path is an active ancestor process executable."
    exit 2
  fi
  if [[ "/proc/$curr_pid" == "$CANON_PATH" ]]; then
    echo "ERROR: Target path is an active process directory in hierarchy."
    exit 2
  fi
  if [[ "$curr_pid" -eq 1 ]]; then
    break
  fi
  ppid_val=$(awk '/PPid:/ {print $2}' "/proc/$curr_pid/status" 2>/dev/null || true)
  if [[ -z "$ppid_val" || "$ppid_val" -eq "$curr_pid" ]]; then
    break
  fi
  curr_pid="$ppid_val"
done

if [[ "$CANON_PATH" == "/usr/sbin/sshd" || "$CANON_PATH" == "/usr/bin/dbus-daemon" || "$CANON_PATH" == /usr/lib/systemd/* ]]; then
  echo "ERROR: Target path is a protected service binary."
  exit 2
fi

CURR_MODE_OCT=$(stat -c '%a' "$CANON_PATH" 2>/dev/null || true)
if [[ -z "$CURR_MODE_OCT" ]]; then
  echo "ERROR: Failed to read permissions for $CANON_PATH. Missing permissions."
  exit 1
fi

curr_dec=$(( 8#$CURR_MODE_OCT ))
des_dec=$(( 8#$DESIRED_MODE ))

if (( (des_dec & ~curr_dec & 0777) != 0 )); then
  echo "ERROR: Desired mode $DESIRED_MODE grants permissions not in current mode $CURR_MODE_OCT (less protected)."
  exit 2
fi

HASH=$(echo -n "$CANON_PATH" | sha256sum | awk '{print $1}')
STATE_FILE="/var/run/d3fend_lfp_${HASH}.state"

if [[ -f "$STATE_FILE" ]]; then
  if (( (curr_dec & 0777) == (des_dec & 0777) )); then
    echo "SUCCESS: Target already has desired permissions and state file exists."
    exit 0
  fi
else
  CURR_OWNER=$(stat -c '%u:%g' "$CANON_PATH" 2>/dev/null || true)
  CSUM=$(echo -n "${CURR_MODE_OCT}:${CURR_OWNER}:${CANON_PATH}" | sha256sum | awk '{print $1}')
  
  umask 077
  cat <<EOF > "$STATE_FILE"
MODE=$CURR_MODE_OCT
OWNER=$CURR_OWNER
TARGET=$CANON_PATH
CHECKSUM=$CSUM
EOF
  if [[ $? -ne 0 || ! -f "$STATE_FILE" ]]; then
    echo "ERROR: Failed to save backup state file $STATE_FILE."
    exit 1
  fi
  chmod 600 "$STATE_FILE" 2>/dev/null || true
  chown root:root "$STATE_FILE" 2>/dev/null || true
fi

chown root:root "$CANON_PATH"
if [[ $? -ne 0 ]]; then
  echo "ERROR: Failed to update owner of $CANON_PATH to root:root."
  exit 1
fi

chmod "$DESIRED_MODE" "$CANON_PATH"
if [[ $? -ne 0 ]]; then
  echo "ERROR: Failed to execute chmod $DESIRED_MODE on $CANON_PATH."
  exit 1
fi

echo "SUCCESS: Permissions for $CANON_PATH updated to $DESIRED_MODE and owner restricted to root:root."
exit 0
