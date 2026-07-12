#!/bin/bash
# Hotbox Fleet: aggregate audit reports from many hosts into one HTML dashboard.
# Author: Martian1337
# License: MIT
#
# Two workflows:
#
#   1. Local aggregation. Collect JSON audit reports elsewhere (e.g. via
#      hotbox-remote.sh or a scheduled cron push to a shared NFS/S3 mount)
#      into one directory, then render:
#
#        hotbox-fleet.sh --input=/var/lib/hotbox/fleet-reports \
#                       --output=/var/www/html/hotbox-dashboard.html
#
#   2. Live fetch. SSH to each host, run `hotbox --audit`, pull the JSON
#      back to a local temp dir, then render:
#
#        hotbox-fleet.sh --fetch \
#                       --hosts=web1,web2,db1 \
#                       --user=ops \
#                       --output=fleet.html
#
# Inputs are JSON audit reports produced by `hotbox --audit --report=FILE.json`.
# One file per host; filename should encode the hostname (recommended:
# hotbox-<hostname>-<timestamp>.json, which is what the scheduled-audit cron
# already writes under /var/log/hotbox-audits/).

set -euo pipefail

INPUT_DIR=""
OUTPUT_FILE="fleet-dashboard.html"
DO_FETCH=0
HOSTS=""
SSH_USER="${USER:-root}"
SSH_PORT=22
SSH_KEY=""

_usage() {
  cat <<'USAGE'
Usage: hotbox-fleet.sh [options]

Local mode:
  --input=DIR         Directory of JSON audit reports (recursively globbed)
  --output=FILE       Output HTML dashboard (default: fleet-dashboard.html)

Fetch mode:
  --fetch             SSH to each host, run `hotbox --audit`, pull the JSON
  --hosts=LIST        Comma-separated list of hosts (required with --fetch)
  --user=NAME         SSH username (default: $USER)
  --port=N            SSH port (default: 22)
  --key=PATH          SSH private key (default: ssh-agent / ~/.ssh/id_*)

Examples:
  hotbox-fleet.sh --input=/var/log/hotbox-audits --output=/srv/www/hotbox.html
  hotbox-fleet.sh --fetch --hosts=web1,web2,db1 --user=ops --output=fleet.html
USAGE
  exit 0
}

for arg in "$@"; do
  case "$arg" in
    -h|--help) _usage ;;
    --input=*)  INPUT_DIR="${arg#*=}" ;;
    --output=*) OUTPUT_FILE="${arg#*=}" ;;
    --fetch)    DO_FETCH=1 ;;
    --hosts=*)  HOSTS="${arg#*=}" ;;
    --user=*)   SSH_USER="${arg#*=}" ;;
    --port=*)   SSH_PORT="${arg#*=}" ;;
    --key=*)    SSH_KEY="${arg#*=}" ;;
    *) echo "[ERROR] unknown argument: $arg" >&2; exit 1 ;;
  esac
done

if [ "$DO_FETCH" -eq 1 ]; then
  [ -z "$HOSTS" ] && { echo "[ERROR] --fetch requires --hosts=host1,host2,..." >&2; exit 1; }
  INPUT_DIR=$(mktemp -d /tmp/hotbox-fleet-XXXXXX)
  trap 'rm -rf "$INPUT_DIR"' EXIT
  SSH_OPTS=(
    -o "StrictHostKeyChecking=yes"
    -o "BatchMode=yes"
    -o "ConnectTimeout=30"
    -o "PasswordAuthentication=no"
    -p "$SSH_PORT"
  )
  [ -n "$SSH_KEY" ] && SSH_OPTS+=(-i "$SSH_KEY")
  IFS=',' read -ra HOSTLIST <<< "$HOSTS"
  for host in "${HOSTLIST[@]}"; do
    [ -z "$host" ] && continue
    echo "[INFO] $host: running audit..."
    remote_tmp="/tmp/hotbox-audit-$$.json"
    if ! ssh "${SSH_OPTS[@]}" "${SSH_USER}@${host}" \
         "sudo hotbox --audit --report=$remote_tmp" >/dev/null 2>&1; then
      echo "[WARN] $host: audit failed; skipping" >&2
      continue
    fi
    if ! scp -q -P "$SSH_PORT" ${SSH_KEY:+-i "$SSH_KEY"} \
         "${SSH_USER}@${host}:${remote_tmp}" "$INPUT_DIR/${host}.json" 2>/dev/null; then
      echo "[WARN] $host: could not fetch report" >&2
    fi
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${host}" "sudo rm -f $remote_tmp" 2>/dev/null || true
  done
fi

[ -z "$INPUT_DIR" ] && { echo "[ERROR] --input=DIR is required (or use --fetch)" >&2; exit 1; }
[ ! -d "$INPUT_DIR" ] && { echo "[ERROR] input dir not found: $INPUT_DIR" >&2; exit 1; }

# ---- aggregate ----
# For each JSON report: extract host + pass/warn/fail counts + findings.
_extract_host() {
  local f="$1" hostname_hint
  hostname_hint=$(basename "$f" .json)
  # Strip hotbox-audit- prefix + timestamp suffix if present
  hostname_hint=${hostname_hint#hotbox-audit-}
  hostname_hint=${hostname_hint#hotbox-}
  hostname_hint=${hostname_hint%_[0-9]*}
  hostname_hint=${hostname_hint%-[0-9]*}
  # Fall back to hostname field inside the JSON if jq is available
  if command -v jq >/dev/null 2>&1; then
    local h
    h=$(jq -r '.host // empty' "$f" 2>/dev/null)
    [ -n "$h" ] && hostname_hint="$h"
  fi
  printf '%s' "$hostname_hint"
}

_extract_counts() {
  local f="$1"
  if command -v jq >/dev/null 2>&1; then
    jq -r '"\(.summary.pass // 0) \(.summary.warn // 0) \(.summary.fail // 0)"' "$f" 2>/dev/null || echo "0 0 0"
  else
    # Fallback: naive grep
    local p w fa
    p=$(grep -oE '"pass"[[:space:]]*:[[:space:]]*[0-9]+' "$f" | head -1 | grep -oE '[0-9]+' | tail -1 || echo 0)
    w=$(grep -oE '"warn"[[:space:]]*:[[:space:]]*[0-9]+' "$f" | head -1 | grep -oE '[0-9]+' | tail -1 || echo 0)
    fa=$(grep -oE '"fail"[[:space:]]*:[[:space:]]*[0-9]+' "$f" | head -1 | grep -oE '[0-9]+' | tail -1 || echo 0)
    echo "$p $w $fa"
  fi
}

_extract_findings() {
  local f="$1"
  command -v jq >/dev/null 2>&1 || return 0
  jq -c '.findings[]? | select(.result != "PASS")' "$f" 2>/dev/null || true
}

# Guard the output path
if [ -L "$OUTPUT_FILE" ]; then
  rm -f "$OUTPUT_FILE"
fi
( umask 0022; : > "$OUTPUT_FILE" ) || { echo "[ERROR] cannot create $OUTPUT_FILE" >&2; exit 1; }

TOTAL_HOSTS=0
TOTAL_PASS=0
TOTAL_WARN=0
TOTAL_FAIL=0
TS=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# Write HTML
{
  cat <<HTML_HEADER
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Hotbox Fleet Dashboard</title>
<style>
:root { color-scheme: light dark; }
body { font-family: -apple-system, Segoe UI, sans-serif; margin: 2em; background: #f8f9fa; color: #212529; }
@media (prefers-color-scheme: dark) { body { background: #1a1a1a; color: #e0e0e0; } }
h1 { margin: 0 0 0.2em 0; }
.meta { color: #888; margin-bottom: 1.5em; font-size: 0.9em; }
table { border-collapse: collapse; width: 100%; background: white; }
@media (prefers-color-scheme: dark) { table { background: #2a2a2a; } }
th, td { padding: 0.5em 0.75em; text-align: left; border-bottom: 1px solid #ddd; }
@media (prefers-color-scheme: dark) { th, td { border-bottom: 1px solid #444; } }
th { background: #eef; }
@media (prefers-color-scheme: dark) { th { background: #333; } }
.host { font-weight: 600; }
.pass { color: #2a7f2a; }
.warn { color: #b08000; }
.fail { color: #b02020; font-weight: 700; }
.tile { display: inline-block; padding: 0.6em 1em; margin: 0 0.5em 1em 0; background: white; border-radius: 6px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
@media (prefers-color-scheme: dark) { .tile { background: #2a2a2a; } }
.tile b { font-size: 1.3em; }
.finding-row { background: #fff8f0; }
@media (prefers-color-scheme: dark) { .finding-row { background: #3a2a1a; } }
details summary { cursor: pointer; padding: 0.3em 0; }
</style>
</head>
<body>
<h1>Hotbox Fleet Dashboard</h1>
<div class="meta">Generated $TS &middot; source: $(echo "$INPUT_DIR" | sed 's/</\&lt;/g;s/>/\&gt;/g')</div>
HTML_HEADER

  # Body: iterate reports, keep row buffer, emit tiles later
  ROWS=""
  DETAILS=""
  while IFS= read -r -d '' report; do
    TOTAL_HOSTS=$((TOTAL_HOSTS+1))
    host=$(_extract_host "$report")
    read -r p w fa <<< "$(_extract_counts "$report")"
    TOTAL_PASS=$((TOTAL_PASS + p))
    TOTAL_WARN=$((TOTAL_WARN + w))
    TOTAL_FAIL=$((TOTAL_FAIL + fa))
    row_class="pass"
    [ "$fa" -gt 0 ] && row_class="fail"
    [ "$fa" -eq 0 ] && [ "$w" -gt 0 ] && row_class="warn"
    ROWS+="<tr><td class=\"host\">${host}</td><td class=\"pass\">${p}</td><td class=\"warn\">${w}</td><td class=\"fail\">${fa}</td><td>"
    if [ "$fa" -gt 0 ] || [ "$w" -gt 0 ]; then
      ROWS+="<details><summary>view</summary><ul>"
      while IFS= read -r finding; do
        [ -z "$finding" ] && continue
        cat_msg=$(printf '%s' "$finding" | sed 's/[<>&]//g')
        ROWS+="<li>${cat_msg}</li>"
      done < <(_extract_findings "$report")
      ROWS+="</ul></details>"
    fi
    ROWS+="</td></tr>"
  done < <(find "$INPUT_DIR" -type f -name '*.json' -print0 2>/dev/null)

  cat <<HTML_TILES
<div class="tile"><b>${TOTAL_HOSTS}</b><br>hosts</div>
<div class="tile pass"><b>${TOTAL_PASS}</b><br>PASS</div>
<div class="tile warn"><b>${TOTAL_WARN}</b><br>WARN</div>
<div class="tile fail"><b>${TOTAL_FAIL}</b><br>FAIL</div>

<table>
<thead>
<tr><th>Host</th><th>Pass</th><th>Warn</th><th>Fail</th><th>Findings</th></tr>
</thead>
<tbody>
${ROWS}
</tbody>
</table>
</body>
</html>
HTML_TILES
} > "$OUTPUT_FILE"

echo "[INFO] $TOTAL_HOSTS host(s) aggregated -> $OUTPUT_FILE"
echo "[INFO] Fleet totals: PASS=$TOTAL_PASS WARN=$TOTAL_WARN FAIL=$TOTAL_FAIL"
