#!/bin/bash
# Hotbox Remote: apply hotbox hardening across multiple hosts via SSH
# Author: Martian1337
# License: MIT
#
# Usage: sudo ./hotbox-remote.sh [hotbox-flags] -- host1 [host2 ...]
#
# Requirements:
#   - SSH public-key authentication to all target hosts (no password prompts)
#   - The invoking user must have sudo rights on each remote host
#   - hotbox.sh and (optionally) a config file are copied to the remote host,
#     executed, and then removed
#
# Examples:
#   ./hotbox-remote.sh --harden=ssh --dry-run -- 10.0.0.1 10.0.0.2
#   ./hotbox-remote.sh --profile=aws-baseline -- web1.example.com db1.example.com
#   HOTBOX_SSH_USER=ubuntu ./hotbox-remote.sh --auto -- 192.168.1.10
#   HOTBOX_CONFIG=/etc/hotbox/prod.conf ./hotbox-remote.sh --profile=gcp-baseline -- 10.1.2.3
#
# Environment variables:
#   HOTBOX_SSH_USER    Remote username (default: current user)
#   HOTBOX_SSH_KEY     Path to SSH private key (default: ssh-agent / ~/.ssh/id_*)
#   HOTBOX_SSH_PORT    SSH port (default: 22)
#   HOTBOX_CONFIG      Local config file to upload and source on the remote host
#   HOTBOX_PARALLEL    Run hosts in parallel (yes/no, default: no)
#   HOTBOX_TIMEOUT     SSH connection timeout in seconds (default: 30)

set -euo pipefail

HOTBOX_SSH_USER="${HOTBOX_SSH_USER:-$(id -un)}"
HOTBOX_SSH_PORT="${HOTBOX_SSH_PORT:-22}"
HOTBOX_CONFIG="${HOTBOX_CONFIG:-}"
HOTBOX_PARALLEL="${HOTBOX_PARALLEL:-no}"
HOTBOX_TIMEOUT="${HOTBOX_TIMEOUT:-30}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOTBOX_SH="${SCRIPT_DIR}/hotbox.sh"

_usage() {
  cat <<EOF
Usage: $0 [hotbox-flags] -- host1 [host2 ...]

Flags before '--' are passed verbatim to hotbox.sh on each remote host.
Hosts follow '--'.

Environment:
  HOTBOX_SSH_USER    Remote user  (default: current user)
  HOTBOX_SSH_KEY     SSH key path (default: ssh-agent)
  HOTBOX_SSH_PORT    SSH port     (default: 22)
  HOTBOX_CONFIG      Local config file to upload
  HOTBOX_PARALLEL    Run in parallel (yes/no, default: no)
  HOTBOX_TIMEOUT     Connect timeout seconds (default: 30)

Examples:
  $0 --harden=ssh --dry-run -- 10.0.0.1 10.0.0.2
  $0 --profile=aws-baseline -- web1 db1
  HOTBOX_SSH_USER=ubuntu $0 --auto -- 192.168.1.10
EOF
  exit 0
}

if [ $# -eq 0 ] || [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
  _usage
fi

# Split args at '--' into hotbox flags and host list
HOTBOX_FLAGS=()
HOSTS=()
found_sep=0
for arg in "$@"; do
  if [ "$arg" = "--" ]; then
    found_sep=1
    continue
  fi
  if [ "$found_sep" -eq 0 ]; then
    HOTBOX_FLAGS+=("$arg")
  else
    HOSTS+=("$arg")
  fi
done

if [ "${#HOSTS[@]}" -eq 0 ]; then
  echo "[ERROR] No hosts specified. Use: $0 [flags] -- host1 [host2 ...]" >&2
  exit 1
fi

if [ ! -f "$HOTBOX_SH" ]; then
  echo "[ERROR] hotbox.sh not found at $HOTBOX_SH" >&2
  exit 1
fi

# Build SSH options
# StrictHostKeyChecking=yes requires hosts to be in known_hosts before use.
# To add a host: ssh-keyscan -H <host> >> ~/.ssh/known_hosts
# To trust first-time connections explicitly, set HOTBOX_TRUST_NEW_HOSTS=yes.
_strict="${HOTBOX_TRUST_NEW_HOSTS:-no}"
if [ "$_strict" = "yes" ]; then
  echo "[WARN] HOTBOX_TRUST_NEW_HOSTS=yes; host keys will be accepted on first connection (MITM risk)" >&2
  _strict_opt="accept-new"
else
  _strict_opt="yes"
fi

SSH_OPTS=(
  -o "StrictHostKeyChecking=${_strict_opt}"
  -o "BatchMode=yes"
  -o "ConnectTimeout=${HOTBOX_TIMEOUT}"
  -o "PasswordAuthentication=no"
  -p "$HOTBOX_SSH_PORT"
)
if [ -n "${HOTBOX_SSH_KEY:-}" ]; then
  SSH_OPTS+=(-i "$HOTBOX_SSH_KEY")
fi

_run_host() {
  local host="$1"
  local log_prefix="[${host}]"

  echo "${log_prefix} Connecting..."

  # SECURITY: land uploaded files in a ROOT-owned temp directory instead of
  # /tmp. Between scp completion and `sudo bash`, any process running as the
  # unprivileged SSH user could race to swap hotbox.sh with a payload —
  # sudo would then execute the attacker's script as root. Prepare a fresh
  # root-only dir via sudo mktemp before uploading, then chown after upload.
  local remote_dir
  remote_dir=$(ssh "${SSH_OPTS[@]}" "${HOTBOX_SSH_USER}@${host}" \
    'sudo -n mktemp -d /var/tmp/hotbox-XXXXXX 2>/dev/null || mktemp -d /tmp/hotbox-XXXXXX')
  if [ -z "$remote_dir" ]; then
    echo "${log_prefix} FAILED: could not create remote temp dir" >&2
    return 1
  fi
  # Ensure the target directory is not writable by anyone but root (or the
  # SSH user, if sudo mktemp fell back).
  ssh "${SSH_OPTS[@]}" "${HOTBOX_SSH_USER}@${host}" \
    "sudo -n chmod 0700 '${remote_dir}' 2>/dev/null || chmod 0700 '${remote_dir}'" || true

  # Upload hotbox.sh
  scp -q -P "$HOTBOX_SSH_PORT" \
    ${HOTBOX_SSH_KEY:+-i "$HOTBOX_SSH_KEY"} \
    "$HOTBOX_SH" "${HOTBOX_SSH_USER}@${host}:${remote_dir}/hotbox.sh"

  # Immediately reclaim ownership so the SSH user can no longer replace it.
  ssh "${SSH_OPTS[@]}" "${HOTBOX_SSH_USER}@${host}" \
    "sudo -n chown root:root '${remote_dir}/hotbox.sh' 2>/dev/null && sudo -n chmod 0700 '${remote_dir}/hotbox.sh' 2>/dev/null" || true

  # Upload config if provided
  local config_flag=""
  if [ -n "$HOTBOX_CONFIG" ] && [ -f "$HOTBOX_CONFIG" ]; then
    scp -q -P "$HOTBOX_SSH_PORT" \
      ${HOTBOX_SSH_KEY:+-i "$HOTBOX_SSH_KEY"} \
      "$HOTBOX_CONFIG" "${HOTBOX_SSH_USER}@${host}:${remote_dir}/hotbox.conf"
    ssh "${SSH_OPTS[@]}" "${HOTBOX_SSH_USER}@${host}" \
      "sudo -n chown root:root '${remote_dir}/hotbox.conf' 2>/dev/null && sudo -n chmod 0600 '${remote_dir}/hotbox.conf' 2>/dev/null" || true
    config_flag="--config=${remote_dir}/hotbox.conf"
  fi

  echo "${log_prefix} Running hotbox ${HOTBOX_FLAGS[*]:-} ${config_flag:-}..."

  # Serialize flags safely using printf %q so shell metacharacters in flag
  # values are quoted before being interpreted by the remote bash shell.
  local serialized_flags=""
  if [ "${#HOTBOX_FLAGS[@]}" -gt 0 ]; then
    serialized_flags=$(printf '%q ' "${HOTBOX_FLAGS[@]}")
  fi

  # Execute hotbox.sh remotely as root
  # shellcheck disable=SC2029
  ssh "${SSH_OPTS[@]}" "${HOTBOX_SSH_USER}@${host}" \
    "sudo bash '${remote_dir}/hotbox.sh' ${config_flag} ${serialized_flags} 2>&1" | \
    sed "s/^/${log_prefix} /"

  local exit_code="${PIPESTATUS[0]}"

  # Clean up remote working directory
  ssh "${SSH_OPTS[@]}" "${HOTBOX_SSH_USER}@${host}" \
    "sudo -n rm -rf '${remote_dir}' 2>/dev/null || rm -rf '${remote_dir}'" 2>/dev/null || true

  if [ "$exit_code" -eq 0 ]; then
    echo "${log_prefix} Done."
  else
    echo "${log_prefix} FAILED (exit code $exit_code)" >&2
    return "$exit_code"
  fi
}

FAILED_HOSTS=()

if [ "$HOTBOX_PARALLEL" = "yes" ]; then
  PIDS=()
  for host in "${HOSTS[@]}"; do
    _run_host "$host" &
    PIDS+=($!)
  done
  for i in "${!PIDS[@]}"; do
    if ! wait "${PIDS[$i]}"; then
      FAILED_HOSTS+=("${HOSTS[$i]}")
    fi
  done
else
  for host in "${HOSTS[@]}"; do
    if ! _run_host "$host"; then
      FAILED_HOSTS+=("$host")
    fi
  done
fi

echo ""
echo "=== hotbox-remote summary ==="
echo "  Hosts attempted : ${#HOSTS[@]}"
echo "  Failed          : ${#FAILED_HOSTS[@]}"
if [ "${#FAILED_HOSTS[@]}" -gt 0 ]; then
  echo "  Failed hosts    : ${FAILED_HOSTS[*]}"
  exit 1
fi
echo "All hosts hardened successfully."
