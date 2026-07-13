#!/bin/bash
# Hotbox
# Author: Martian1337
# License: MIT
# Usage: sudo ./hotbox.sh [flags]


SSH_ALLOWED_IP="127.0.0.1"
SSH_ALLOWED_IP6=""
IPV6_ENABLED="yes"
FIREWALL_BACKEND="iptables"
INSTALL_NGINX="no"
INSTALL_APACHE="no"
ENABLE_AUDITD="no"
ENABLE_TMP_HARDEN="no"
ENABLE_BLOCKLISTS="no"
ENABLE_SPAMHAUS="no"
ENABLE_ETBLOCKS="no"
FAIL2BAN_BANTIME=3600
FAIL2BAN_MAXRETRY=4
ENABLE_PATCHME="no"
PATCHME_SCHEDULE="0 3 * * 0"   # Sundays 3AM
ENABLE_PURGEME="no"
PURGEME_SCHEDULE="0 4 * * 0"   # Sundays 4AM
SUMMARY_USE_FQDN="no"
APACHE_MOVED_TO_8080="no"

# Defaults for runtime files and flags.
# LOGFILE is fixed to /var/log by default so log lines cannot follow an
# attacker-planted symlink in the CWD. If the caller overrides LOGFILE they
# accept responsibility for its path.
LOGFILE="${LOGFILE:-/var/log/hotbox.log}"
BACKUP_DIR="${BACKUP_DIR:-/root/hotbox_backup_$(date +%Y%m%d_%H%M%S)}"
ROLLBACK_SCRIPT="${ROLLBACK_SCRIPT:-/root/hotbox_rollback.sh}"

# Refuse operator-supplied paths that look like injection or point at a
# symlink. Called before the first log write.
_validate_runtime_paths() {
  local p
  for p in "$LOGFILE" "$ROLLBACK_SCRIPT" "$BACKUP_DIR"; do
    case "$p" in
      *$'\n'*|*$'\r'*|*\;*|*\&*|*\|*|*\`*|*\$*)
        echo "[ERROR] runtime path contains shell metacharacter: $p" >&2
        exit 1 ;;
    esac
  done
  # LOGFILE parent + non-symlink target
  local logdir; logdir=$(dirname -- "$LOGFILE")
  if [ ! -d "$logdir" ]; then
    mkdir -p "$logdir" 2>/dev/null || { echo "[ERROR] cannot create $logdir" >&2; exit 1; }
  fi
  if [ -L "$LOGFILE" ]; then
    echo "[ERROR] LOGFILE=$LOGFILE is a symlink; refusing to follow" >&2
    exit 1
  fi
  # Create/pre-touch under a tight umask so the initial file is 0600
  if [ ! -e "$LOGFILE" ]; then
    ( umask 0077; : > "$LOGFILE" ) 2>/dev/null || true
  fi
}

# Default control flags
DRY_RUN=${DRY_RUN:-0}
PREFLIGHT_ONLY=${PREFLIGHT_ONLY:-0}
SKIP_GLOBALS=${SKIP_GLOBALS:-0}
SKIP_WEB_PROMPTS=${SKIP_WEB_PROMPTS:-0}
SKIP_C2_PROMPTS=${SKIP_C2_PROMPTS:-0}
SKIP_OPSEC_PROMPTS=${SKIP_OPSEC_PROMPTS:-0}
SKIP_PROMPTS=${SKIP_PROMPTS:-0}
SERVER_MODE=${SERVER_MODE:-}

# New hardening module toggles (set via config file, prompts, or profile)
ENABLE_KERNEL_HARDENING=${ENABLE_KERNEL_HARDENING:-"no"}
ENABLE_MAC=${ENABLE_MAC:-"no"}             # AppArmor / SELinux enforcing
ENABLE_ACCOUNT_HARDENING=${ENABLE_ACCOUNT_HARDENING:-"no"}
ENABLE_AIDE=${ENABLE_AIDE:-"no"}           # file integrity monitoring
ENABLE_ROOTKIT_SCANNER=${ENABLE_ROOTKIT_SCANNER:-"no"}
ENABLE_AUTO_UPDATES=${ENABLE_AUTO_UPDATES:-"no"}  # native unattended-upgrades / dnf-automatic
ENABLE_LYNIS=${ENABLE_LYNIS:-"no"}

# Extended hardening modules
ENABLE_SUDO_HARDENING=${ENABLE_SUDO_HARDENING:-"no"}
ENABLE_WIREGUARD=${ENABLE_WIREGUARD:-"no"}
WG_PORT=${WG_PORT:-51820}
WG_INTERFACE=${WG_INTERFACE:-"wg0"}
WG_NETWORK=${WG_NETWORK:-"10.0.0.1/24"}
WG_DNS=${WG_DNS:-"1.1.1.1"}
ENABLE_SSH_2FA=${ENABLE_SSH_2FA:-"no"}
ENABLE_SURICATA=${ENABLE_SURICATA:-"no"}
ENABLE_MODSECURITY=${ENABLE_MODSECURITY:-"no"}
MODSEC_ENFORCEMENT_MODE=${MODSEC_ENFORCEMENT_MODE:-"DetectionOnly"}
ENABLE_SCHEDULED_AUDIT=${ENABLE_SCHEDULED_AUDIT:-"no"}
AUDIT_SCHEDULE=${AUDIT_SCHEDULE:-"0 6 * * 1"}
AUDIT_WEBHOOK_URL=${AUDIT_WEBHOOK_URL:-""}
AUDIT_EMAIL=${AUDIT_EMAIL:-"root"}

# New hardening modules (added features)
ENABLE_CONTAINER_HARDENING=${ENABLE_CONTAINER_HARDENING:-"no"}  # Docker daemon hardening
ENABLE_CLOUD_HARDENING=${ENABLE_CLOUD_HARDENING:-"no"}          # IMDS block + IMDSv2 enforcement
CLOUD_PROVIDER=${CLOUD_PROVIDER:-"auto"}                        # auto | aws | gcp | azure | generic
ENABLE_NTP_HARDENING=${ENABLE_NTP_HARDENING:-"no"}              # Chrony with minsources, restricted cmdallow
ENABLE_DNS_SECURITY=${ENABLE_DNS_SECURITY:-"no"}                # DoT + DNSSEC via stub or unbound
DNS_MODE=${DNS_MODE:-"stub"}                                    # stub (systemd-resolved) | unbound
ENABLE_SSH_CA=${ENABLE_SSH_CA:-"no"}                            # SSH certificate authority (ssh-keygen CA)
SSH_CA_DIR=${SSH_CA_DIR:-"/etc/ssh/ca"}                         # Path to SSH CA key pair
ENABLE_PACKAGE_INTEGRITY=${ENABLE_PACKAGE_INTEGRITY:-"no"}      # Enforce package signing (apt/dnf/pacman)
ENABLE_USB_CONTROL=${ENABLE_USB_CONTROL:-"no"}                  # USBGuard peripheral control
USB_POLICY=${USB_POLICY:-"allow-hid-block-storage"}             # allow-hid-block-storage | allow-all | block-all
ENABLE_SBOM=${ENABLE_SBOM:-"no"}                                # Generate SBOM + baseline drift detection
SBOM_DIR=${SBOM_DIR:-"/var/lib/hotbox/sbom"}                    # Where SBOM snapshots + baseline live

# Custom profile plugin dir. --profile=NAME looks here after built-ins.
HOTBOX_PROFILE_DIR=${HOTBOX_PROFILE_DIR:-"/etc/hotbox/profiles.d"}

# Audit mode: check current hardening state, no changes
AUDIT_MODE=${AUDIT_MODE:-0}

# Report file path for --report=FILE
REPORT_FILE=${REPORT_FILE:-""}

# Gate for the "red team" / offensive-tradecraft features (LD_PRELOAD process
# hiding, domain fronting, stager hosting, log suppression, process name
# obfuscation, traffic shaping). Off by default; these features have no
# place on a normal hardened server and reading "Hotbox" as a benign tool
# requires them to be opt-in. Enable with --enable-redteam or set
# HOTBOX_ENABLE_REDTEAM=1.
ENABLE_REDTEAM=${HOTBOX_ENABLE_REDTEAM:-0}

# Structured logging mode. Set with --log-format=json.
LOG_FORMAT=${LOG_FORMAT:-text}

# Config file path (settable via --config FILE). When set, the file is
# sourced before arg parsing so its values become the defaults that
# command-line flags can still override.
CONFIG_FILE=${CONFIG_FILE:-}

### Helper Functions ###

# Emit a single character escaped for inclusion in a JSON string.
_json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

_emit_log() {
  # Args: level, message
  local level="$1" msg="$2"
  if [ "$LOG_FORMAT" = "json" ]; then
    local ts
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    local line
    line=$(printf '{"ts":"%s","level":"%s","msg":"%s"}' \
      "$ts" "$level" "$(_json_escape "$msg")")
    echo "$line"
    echo "$line" >> "$LOGFILE"
  else
    echo -e "[$level] $msg"
    echo -e "[$level] $msg" >> "$LOGFILE"
  fi
}

log() {
  _emit_log "INFO" "$1"
}

error() {
  local msg="$1"
  if [ "$LOG_FORMAT" = "json" ]; then
    local ts
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    local line
    line=$(printf '{"ts":"%s","level":"ERROR","msg":"%s"}' \
      "$ts" "$(_json_escape "$msg")")
    echo "$line" >&2
    echo "$line" >> "$LOGFILE"
  else
    echo -e "[ERROR] $msg" >&2
    echo -e "[ERROR] $msg" >> "$LOGFILE"
  fi
  exit 1
}

run_cmd() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] $*"
  else
    "$@"
  fi
}

backup_file() {
  # Copies file to backup dir if it exists
  local file="$1"
  if [ -f "$file" ]; then
    mkdir -p "$BACKUP_DIR"
    cp -a "$file" "$BACKUP_DIR/"
    log "Backed up $file to $BACKUP_DIR"
  fi
}

detect_distro() {
  if [ -f /etc/os-release ]; then
    . /etc/os-release
    DISTRO_ID=${ID,,}
    # Provide fallback empty string if ID_LIKE is not set
    DISTRO_ID_LIKE=${ID_LIKE:-""}
    DISTRO_ID_LIKE=${DISTRO_ID_LIKE,,}
  else
    error "Unable to detect Linux distribution"
  fi
}


check_root() {
  if [ "$(id -u)" -ne 0 ]; then
    error "This script must be run as root"
  fi
}

check_network() {
  if ! { curl -fsS --max-time 3 -o /dev/null https://dns.quad9.net/dns-query?name=. || ping -c1 -W2 9.9.9.9; } &>/dev/null 2>&1; then
    error "No network connectivity detected. Please check your connection."
  fi
}

wait_for_pkg_mgr() {
  # Waits for package manager locks to be released (max ~5 minutes)
  local mgr="$1"
  local _i=0 _max=100
  case "$mgr" in
    apt)
      while fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 || fuser /var/lib/apt/lists/lock >/dev/null 2>&1; do
        _i=$((_i+1)); [ "$_i" -ge "$_max" ] && { log "[WARN] Timed out waiting for apt locks; proceeding anyway."; break; }
        log "Waiting for apt locks to be released..."
        sleep 3
      done
      ;;
    dnf|yum)
      while pgrep -x yum >/dev/null || pgrep -x dnf >/dev/null; do
        _i=$((_i+1)); [ "$_i" -ge "$_max" ] && { log "[WARN] Timed out waiting for yum/dnf; proceeding anyway."; break; }
        log "Waiting for yum/dnf to finish..."
        sleep 3
      done
      ;;
    pacman)
      while fuser /var/lib/pacman/db.lck >/dev/null 2>&1; do
        _i=$((_i+1)); [ "$_i" -ge "$_max" ] && { log "[WARN] Timed out waiting for pacman lock; proceeding anyway."; break; }
        log "Waiting for pacman lock to be released..."
        sleep 3
      done
      ;;
    *)
      ;;
  esac
}

detect_pkg_manager() {
  if command -v apt-get &>/dev/null; then
    PKG_MGR="apt"
  elif command -v dnf &>/dev/null; then
    PKG_MGR="dnf"
  elif command -v yum &>/dev/null; then
    PKG_MGR="yum"
  elif command -v pacman &>/dev/null; then
    PKG_MGR="pacman"
  elif command -v zypper &>/dev/null; then
    PKG_MGR="zypper"
  else
    error "Unsupported package manager. Exiting."
  fi
}

# Detect immutable-OS platforms (Fedora Silverblue/Kinoite/CoreOS via
# rpm-ostree; bootc-managed hosts). On these, /usr is read-only and
# package installs must be *layered* (rpm-ostree) or baked into the
# base image (bootc). IMMUTABLE_OS is used by install_packages and
# by the summary to warn the operator that a reboot is required.
IMMUTABLE_OS=""
detect_immutable_os() {
  IMMUTABLE_OS=""
  if [ -e /run/ostree-booted ] && command -v rpm-ostree >/dev/null 2>&1; then
    if rpm-ostree status >/dev/null 2>&1; then
      IMMUTABLE_OS="ostree"
      return 0
    fi
  fi
  if command -v bootc >/dev/null 2>&1 && bootc status >/dev/null 2>&1; then
    IMMUTABLE_OS="bootc"
    return 0
  fi
  return 1
}

# --- Help menu ---
print_help() {
  cat <<EOF
Hotbox - Linux Server Hardening Script

Usage:
  sudo ./hotbox.sh [flags]
  sudo ./hotbox.sh <subcommand> [args]

Subcommands:
  remote [flags] -- host1 [host2 ...]  Apply hardening to many hosts over SSH
                                       (see 'hotbox remote --help')
  fleet  [options]                     Aggregate --audit reports into an HTML
                                       dashboard (see 'hotbox fleet --help')

Modes:
  --auto, -a                Non-interactive: mode=both, install nginx+apache, defaults
  -aw                       Web module only; combine with -nginx | -apache | -both
  -nginx | -apache | -both  Web server choice (with -aw)
  -ac                       C2 mode only (port 4444 default)
  -opsec                    Enable PatchMe & PurgeMe (standalone: opsec-only)
  --harden[=val], -harden   Harden SSH and/or Web. val: ssh|web|both (default: both)

Presets:
  --profile=NAME            Apply a named preset before parsing other flags.
                            Available: secure-baseline, web-baseline, c2-baseline,
                            aws-baseline, gcp-baseline, docker-host.
                            Combine with --enable-redteam to opt into advanced
                            C2 tradecraft features.

Config:
  --config=FILE             Source a shell config file before parsing flags;
                            values become defaults that flags can still
                            override. See hotbox.conf.example for the schema.

Safety:
  --dry-run                 Preview actions without applying changes
  --preflight-only          Run preflight checks and exit (no changes)
  -sg                       Apply only module-specific configs from flags;
                            skip global prompts/steps; still prints summary.
  --enable-redteam          Opt-in flag to enable advanced offensive-tradecraft
                            C2 features (LD_PRELOAD process hiding, domain
                            fronting, stager hosting, log suppression, process
                            name obfuscation, traffic shaping). Without this
                            flag these features are skipped with a warning,
                            even if asked for via prompts or config.

Audit:
  --audit                   Inspect current hardening state; report PASS/WARN/FAIL
                            per control without making changes.
  --report=FILE             Write a report to FILE after a run or --audit pass.
                            Format is auto-detected from extension (.json or .html).
  --generate-completion     Print a bash/zsh completion script to stdout.

Output:
  --log-format=FORMAT       text (default) or json. JSON emits one object
                            per line: {"ts","level","msg"}.

Misc:
  -h, --help, ?, -?         Show this help and exit

Examples:
  sudo ./hotbox.sh --auto
  sudo ./hotbox.sh -aw -nginx
  sudo ./hotbox.sh -ac
  sudo ./hotbox.sh --profile=secure-baseline --dry-run
  sudo ./hotbox.sh --config=/etc/hotbox/hotbox.conf
  sudo ./hotbox.sh -ac --enable-redteam
  sudo ./hotbox.sh --auto --log-format=json
  sudo ./hotbox.sh --audit
  sudo ./hotbox.sh --audit --report=/tmp/hotbox-report.json
  sudo ./hotbox.sh remote --harden=ssh --dry-run -- 10.0.0.1 10.0.0.2
  hotbox fleet --input=/var/log/hotbox-audits --output=/srv/www/hotbox.html
  SUMMARY_HOST_OVERRIDE=203.0.113.10 sudo ./hotbox.sh --auto

When running with --dry-run or --preflight-only, log messages are tagged
[DRY-RUN] and/or [PREFLIGHT] for context.
EOF
}


install_packages() {
  local packages=("$@")
  # Immutable-OS path: layer via rpm-ostree, or skip on bootc.
  case "${IMMUTABLE_OS:-}" in
    ostree)
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] Would rpm-ostree install --idempotent ${packages[*]}"
        return 0
      fi
      log "Immutable OS (rpm-ostree): layering ${packages[*]}"
      if rpm-ostree install --idempotent --allow-inactive "${packages[@]}" >/dev/null 2>&1; then
        HOTBOX_OSTREE_REBOOT_PENDING=1
        log "[INFO] Layered packages will be active after next reboot."
        return 0
      else
        log "[WARN] rpm-ostree install failed for: ${packages[*]}"
        return 1
      fi
      ;;
    bootc)
      log "[WARN] bootc-managed OS: cannot install ${packages[*]} at runtime; bake them into the base image."
      return 0
      ;;
  esac
  case "$PKG_MGR" in
    apt)
      # Temporarily block service auto-start during apt installs to avoid noisy systemctl errors under sudo/minimal envs
      local POLICY_RC_CREATED=0
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] Would create /usr/sbin/policy-rc.d (exit 101) to block service autostart during apt install"
      else
        if [ ! -f /usr/sbin/policy-rc.d ]; then
          cat > /usr/sbin/policy-rc.d <<'EOF'
#!/bin/sh
exit 101
EOF
          chmod +x /usr/sbin/policy-rc.d
          POLICY_RC_CREATED=1
        fi
      fi
      wait_for_pkg_mgr apt
      run_cmd apt-get update -y
      run_cmd apt-get install -y "${packages[@]}"
      # Remove the temporary policy-rc.d if we created it
      if [ "$POLICY_RC_CREATED" -eq 1 ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
          echo "[DRY-RUN] Would remove /usr/sbin/policy-rc.d"
        else
          rm -f /usr/sbin/policy-rc.d || true
        fi
      fi
      ;;
    yum)
      wait_for_pkg_mgr yum
      run_cmd yum install -y "${packages[@]}"
      ;;
    dnf)
      wait_for_pkg_mgr dnf
      run_cmd dnf install -y "${packages[@]}"
      ;;
    pacman)
      wait_for_pkg_mgr pacman
      run_cmd pacman -Sy --noconfirm "${packages[@]}"
      ;;
    zypper)
      run_cmd zypper --non-interactive install "${packages[@]}"
      ;;
    *)
      error "Unsupported package manager: $PKG_MGR"
      ;;
  esac
}

# --- Preflight helpers ---
preflight_add_warn() { PREFLIGHT_WARN_COUNT=$((PREFLIGHT_WARN_COUNT+1)); log "[WARN] $1"; }
preflight_add_fail() { PREFLIGHT_FAIL_COUNT=$((PREFLIGHT_FAIL_COUNT+1)); error "$1"; }

is_port_in_use() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -lnt '( sport = :'"$port"' )' | awk 'NR>1{exit 0} END{exit (NR>1)?0:1}'
  elif command -v netstat >/dev/null 2>&1; then
    netstat -lnt | awk '{print $4}' | grep -q ":$port$"
  elif command -v lsof >/dev/null 2>&1; then
    lsof -iTCP:"$port" -sTCP:LISTEN -nP >/dev/null 2>&1
  else
    return 1
  fi
}

check_pkgmgr_locks() {
  case "$PKG_MGR" in
    apt)
      if fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 || fuser /var/lib/apt/lists/lock >/dev/null 2>&1; then
        preflight_add_fail "Apt locks present. Wait for other package operations to finish."
      fi
      ;;
    dnf|yum)
      if pgrep -x yum >/dev/null || pgrep -x dnf >/dev/null; then
        preflight_add_fail "Yum/DNF is running. Try again later."
      fi
      ;;
    pacman)
      if fuser /var/lib/pacman/db.lck >/dev/null 2>&1; then
        preflight_add_fail "Pacman lock present. Try again later."
      fi
      ;;
  esac
}

# --- systemd helpers (handle non-systemd environments gracefully) ---
has_systemd() {
  command -v systemctl >/dev/null 2>&1
}

safe_systemctl() {
  # Usage: safe_systemctl <subcommand> [args...]
  local subcmd="$1"; shift || true
  if has_systemd; then
    local svc_hint="${1:-}"
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] systemctl $subcmd $*"
      return 0
    fi
    # Run systemctl directly to avoid set -e aborts; capture and log on failure
    if ! systemctl "$subcmd" "$@"; then
      if [ -n "$svc_hint" ]; then
        log "[ERROR] systemctl $subcmd $svc_hint failed. See: systemctl status $svc_hint && journalctl -xeu $svc_hint"
      else
        log "[ERROR] systemctl $subcmd failed. Use journalctl/systemctl for details."
      fi
      return 1
    fi
    return 0
  fi

  # Fallbacks for non-systemd environments
  local svc="${1:-}"
  case "$subcmd" in
    start|stop|restart|reload)
      if command -v service >/dev/null 2>&1 && [ -n "$svc" ]; then
        run_cmd service "$svc" "$subcmd" || true
        return 0
      fi
      # App-specific fallbacks
      case "$svc" in
        nginx)
          if command -v nginx >/dev/null 2>&1; then
            case "$subcmd" in
              restart)
                nginx -t >/dev/null 2>&1 && (nginx -s reload || nginx) || true ;;
              reload)
                nginx -t >/dev/null 2>&1 && nginx -s reload || true ;;
              start)
                nginx || true ;;
              stop)
                nginx -s quit 2>/dev/null || pkill nginx 2>/dev/null || true ;;
            esac
            return 0
          fi
          ;;
        apache2|httpd)
          if command -v apachectl >/dev/null 2>&1; then
            case "$subcmd" in
              restart) apachectl -k restart 2>/dev/null || apachectl restart 2>/dev/null || true ;;
              reload)  apachectl -k graceful 2>/dev/null || apachectl graceful 2>/dev/null || true ;;
              start)   apachectl -k start 2>/dev/null || apachectl start 2>/dev/null || true ;;
              stop)    apachectl -k stop 2>/dev/null || apachectl stop 2>/dev/null || true ;;
            esac
            return 0
          fi
          ;;
        rsyslog)
          # HUP rsyslogd to reload; best-effort
          pkill -HUP rsyslogd 2>/dev/null || true
          return 0
          ;;
        sshd|ssh)
          # Reload SSH daemon best-effort
          pkill -HUP sshd 2>/dev/null || true
          return 0
          ;;
      esac
      log "[WARN] No fallback available for $svc $subcmd in non-systemd environment."
      ;;
    enable)
      # Attempt to enable at boot with sysv tools, if available
      if command -v update-rc.d >/dev/null 2>&1 && [ -n "$svc" ]; then
        run_cmd update-rc.d "$svc" enable || true
        return 0
      elif command -v chkconfig >/dev/null 2>&1 && [ -n "$svc" ]; then
        run_cmd chkconfig "$svc" on || true
        return 0
      else
        log "[WARN] Cannot enable $svc at boot without systemd; skipping."
      fi
      ;;
    *)
      log "[WARN] systemd not available; skipping: systemctl $subcmd $*"
      ;;
  esac
}

safe_enable_and_start() {
  local svc="$1"
  local _err=0
  safe_systemctl enable "$svc" || _err=1
  safe_systemctl start "$svc" || _err=1
  if [ "$_err" -ne 0 ]; then
    log "[WARN] Service '$svc' reported errors during enable/start. Proceeding."
  fi
  return 0
}

# Ensure Apache listens on 8080 idempotently (avoid duplicate lines)
ensure_apache_listen_8080() {
  local conf
  if [[ "$PKG_MGR" == "apt" ]]; then
    conf="/etc/apache2/ports.conf"
  else
    conf="/etc/httpd/conf/httpd.conf"
  fi
  if [ ! -f "$conf" ]; then
    log "[WARN] Expected Apache config $conf not found; cannot change listen port automatically."
    return 1
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would ensure Apache listens on 8080 in $conf (idempotent)"
    return 0
  fi
  local changed=0
  if grep -qE '^Listen[[:space:]]+8080(\b|$)' "$conf"; then
    if grep -qE '^Listen[[:space:]]+80(\b|$)' "$conf"; then
      sed -i -E '/^Listen[[:space:]]+80(\b|$)/d' "$conf"
      changed=1
    fi
  else
    if grep -qE '^Listen[[:space:]]+80(\b|$)' "$conf"; then
      sed -i -E '/^Listen[[:space:]]+80(\b|$)/d' "$conf"
    fi
    printf '\nListen 8080\n' >> "$conf"
    changed=1
  fi
  if [ "$changed" -eq 1 ]; then
    log "Adjusted Apache to listen on 8080 (updated $conf)."
  fi
  return 0
}

check_disk_space() {
  local need_kb=102400 # ~100MB
  for mp in / /etc /var; do
    local free
    free=$(df -Pk "$mp" | awk 'NR==2{print $4}')
    if [ -n "$free" ] && [ "$free" -lt "$need_kb" ]; then
      preflight_add_fail "Low disk space on $mp (<100MB). Free space before proceeding."
    fi
  done
}

check_dns_resolve() {
  local host="$1"
  [ -z "$host" ] && return 0
  getent ahosts "$host" >/dev/null 2>&1 || preflight_add_warn "DNS failed to resolve $host"
}

check_firewall_backend_available() {
  case "$FIREWALL_BACKEND" in
    iptables)
      command -v iptables >/dev/null 2>&1 || preflight_add_fail "iptables not available."
      ;;
    ufw)
      command -v ufw >/dev/null 2>&1 || preflight_add_fail "UFW not available."
      ;;
    *)
      preflight_add_fail "Unknown firewall backend: $FIREWALL_BACKEND"
      ;;
  esac
}

preflight_check() {
  PREFLIGHT_WARN_COUNT=0
  PREFLIGHT_FAIL_COUNT=0
  echo "Running preflight checks..."

  # Privileges and platform
  if [ "$(id -u)" -ne 0 ]; then
    preflight_add_fail "Must run as root."
  fi
  [ -z "${DISTRO_ID:-}" ] && detect_distro
  [ -z "${PKG_MGR:-}" ] && detect_pkg_manager
  command -v systemctl >/dev/null 2>&1 || preflight_add_warn "systemd not detected; some features may be unavailable."
  command -v rsyslogd >/dev/null 2>&1 || preflight_add_warn "rsyslog not detected; log suppression will be skipped."

  # Network and DNS
  if ! { curl -fsS --max-time 3 -o /dev/null https://dns.quad9.net/dns-query?name=. || ping -c1 -W2 9.9.9.9; } &>/dev/null 2>&1; then
    preflight_add_fail "No network connectivity (curl+ping both failed)."
  fi
  # DNS for feature domains
  [ "${C2_ACME_CERT:-no}" = "yes" ] && check_dns_resolve "$C2_ACME_DOMAIN"
  [ "${C2_DOMAIN_FRONTING:-no}" = "yes" ] && check_dns_resolve "$C2_FRONT_DOMAIN"

  # Package manager locks
  check_pkgmgr_locks

  # Disk space
  check_disk_space

  # Ports and service conflicts (based on selected features)
  # C2 port
  if [[ "${SERVER_MODE:-}" == "c2" || "${SERVER_MODE:-}" == "both" ]]; then
    if is_port_in_use "$C2_PORT"; then
      preflight_add_fail "C2 port $C2_PORT is already in use."
    fi
    if [ "${C2_REVERSE_PROXY:-no}" = "yes" ] && [ -n "${C2_PROXY_PORT:-}" ]; then
      if is_port_in_use "$C2_PROXY_PORT"; then
        preflight_add_fail "Reverse proxy port $C2_PROXY_PORT is already in use."
      fi
    fi
    if [ "${C2_DOMAIN_FRONTING:-no}" = "yes" ]; then
      is_port_in_use 443 && preflight_add_warn "Port 443 already in use; ensure it's the nginx managed by Hotbox."
    fi
  fi
  # Web servers (if requested)
  if [[ "${SERVER_MODE:-}" == "web" || "${SERVER_MODE:-}" == "both" ]]; then
    if [ "${INSTALL_NGINX:-no}" = "yes" ] || [ "${INSTALL_APACHE:-no}" = "yes" ]; then
      is_port_in_use 80 && preflight_add_warn "Port 80 in use; will re-use if nginx/apache already installed."
      is_port_in_use 443 && preflight_add_warn "Port 443 in use; will re-use if nginx/apache already installed."
    fi
  fi

  # Firewall backend availability
  check_firewall_backend_available

  # Feature-specific prerequisites
  if [ "${C2_LD_PRELOAD_HIDE:-no}" = "yes" ]; then
    command -v gcc >/dev/null 2>&1 || preflight_add_warn "gcc missing; will attempt to install before LD_PRELOAD build."
  fi
  if [ "${C2_TRAFFIC_SHAPING:-no}" = "yes" ]; then
    command -v tc >/dev/null 2>&1 || preflight_add_warn "tc missing; will attempt to install iproute2."
  fi
  if [ "${ENABLE_BLOCKLISTS:-no}" = "yes" ]; then
    command -v ipset >/dev/null 2>&1 || preflight_add_warn "ipset missing; will attempt to install."
  fi
  if [ "${C2_PROXY_RELAY:-no}" = "yes" ] || [ "${C2_MULTI_LISTENER:-no}" = "yes" ]; then
    command -v socat >/dev/null 2>&1 || preflight_add_warn "socat missing; will attempt to install."
  fi

  # Config sanity checks
  if command -v nginx >/dev/null 2>&1; then
    nginx -t >/dev/null 2>&1 || preflight_add_warn "Existing nginx config test failed; Hotbox will attempt safe changes."
  fi
  if command -v apachectl >/dev/null 2>&1; then
    apachectl configtest >/dev/null 2>&1 || preflight_add_warn "Existing Apache config test failed; changes may be risky."
  fi

  echo "Preflight: $PREFLIGHT_WARN_COUNT warnings, $PREFLIGHT_FAIL_COUNT errors."
  [ "$PREFLIGHT_FAIL_COUNT" -eq 0 ]
}

prompt_webserver_choice() {
  local prompt="$1"
  local default="$2"
  local ans
  while true; do
    read -rp "$prompt [$default]: " ans
    ans=${ans:-$default}
    case "${ans,,}" in
      none|nginx|apache|both)
        echo "${ans,,}"
        return
        ;;
      *)
        echo "Please enter one of: none, nginx, apache, both"
        ;;
    esac
  done
}


enable_and_start_service() {
  local svc="$1"
  safe_enable_and_start "$svc"
}

validate_ip() {
  local ip="$1"
  # Strip optional CIDR suffix for per-octet validation
  local bare_ip="${ip%%/*}"
  local cidr_suffix="${ip#*/}"
  # IPv4 (bare or with /prefix)
  if [[ "$bare_ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    for octet in $(echo "$bare_ip" | tr '.' ' '); do
      if (( octet < 0 || octet > 255 )); then
        return 1
      fi
    done
    # Validate CIDR prefix length if present
    if [ "$bare_ip" != "$ip" ]; then
      [[ "$cidr_suffix" =~ ^[0-9]+$ ]] && (( cidr_suffix >= 0 && cidr_suffix <= 32 )) || return 1
    fi
    return 0
  fi
  # IPv6 (robust regex)
  if [[ "$ip" =~ ^(([0-9A-Fa-f]{1,4}:){7}([0-9A-Fa-f]{1,4}|:)|([0-9A-Fa-f]{1,4}:){1,7}:|([0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|([0-9A-Fa-f]{1,4}:){1,5}(:[0-9A-Fa-f]{1,4}){1,2}|([0-9A-Fa-f]{1,4}:){1,4}(:[0-9A-Fa-f]{1,4}){1,3}|([0-9A-Fa-f]{1,4}:){1,3}(:[0-9A-Fa-f]{1,4}){1,4}|([0-9A-Fa-f]{1,4}:){1,2}(:[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:((:[0-9A-Fa-f]{1,4}){1,6})|:((:[0-9A-Fa-f]{1,4}){1,7}|:)|fe80:(:[0-9A-Fa-f]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9])?[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9])?[0-9])|([0-9A-Fa-f]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9])?[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9])?[0-9]))$ ]]; then
    return 0
  fi
  return 1
}

validate_cron_schedule() {
  # Basic validation: 5 space-separated fields
  local schedule="$1"
  if [[ "$schedule" =~ ^([^[:space:]]+[[:space:]]+){4}[^[:space:]]+$ ]]; then
    return 0
  else
    return 1
  fi
}


prompt_hour() {
  local label="$1"; local def="${2:-3}"; local v
  while true; do
    read -rp "Enter hour (0-23) for $label [$def]: " v
    v=${v:-$def}
    if [[ "$v" =~ ^[0-9]+$ ]] && (( v >= 0 && v <= 23 )); then
      echo "$v"; return 0
    else
      echo "Invalid hour. Enter 0-23."
    fi
  done
}

prompt_minute() {
  local label="$1"; local def="${2:-0}"; local v
  while true; do
    read -rp "Enter minute (0-59) for $label [$def]: " v
    v=${v:-$def}
    if [[ "$v" =~ ^[0-9]+$ ]] && (( v >= 0 && v <= 59 )); then
      echo "$v"; return 0
    else
      echo "Invalid minute. Enter 0-59."
    fi
  done
}

prompt_day_of_week() {
  local label="$1"; local def_raw="${2:-0}"; local ans norm
  while true; do
    read -rp "Enter day of week for $label (0-6 or Sun..Sat) [$def_raw]: " ans
    ans=${ans:-$def_raw}
    norm=$(normalize_dow "$ans") || true
    if [ -n "${norm:-}" ]; then
      echo "$norm"; return 0
    else
      echo "Invalid day. Use 0-6 (0=Sun) or names like Mon, Tue, ..."
    fi
  done
}

prompt_day_of_month() {
  local label="$1"; local def="${2:-1}"; local v
  while true; do
    read -rp "Enter day of month for $label (1-31) [$def]: " v
    v=${v:-$def}
    if [[ "$v" =~ ^[1-9]$|^[12][0-9]$|^3[01]$ ]]; then
      echo "$v"; return 0
    else
      echo "Invalid day of month. Enter 1-31."
    fi
  done
}

normalize_dow() {
  local input="$1"
  case "${input,,}" in
    0|sun|sunday)    echo "0" ;;
    1|mon|monday)    echo "1" ;;
    2|tue|tuesday)   echo "2" ;;
    3|wed|wednesday) echo "3" ;;
    4|thu|thursday)  echo "4" ;;
    5|fri|friday)    echo "5" ;;
    6|sat|saturday)  echo "6" ;;
    7)               echo "0" ;;  # cron treats 7 as Sunday too
    *) return 1 ;;
  esac
}

prompt_frequency_choice() {
  local label="$1"; local default="${2:-weekly}"; local ans
  while true; do
    read -rp "Frequency for $label (daily/weekly/monthly) [$default]: " ans
    ans=${ans:-$default}
    case "${ans,,}" in
      daily|weekly|monthly) echo "${ans,,}"; return 0 ;;
      *) echo "Choose daily, weekly, or monthly." ;;
    esac
  done
}

prompt_schedule() {
  # Args: label, default_freq, default_minute, default_dow, default_hour, default_dom
  local label="$1"; local dfreq="${2:-weekly}"; local dmin="${3:-0}"; local ddow="${4:-0}"; local dhour="${5:-3}"; local ddom="${6:-1}"
  local freq min hour dow dom
  freq=$(prompt_frequency_choice "$label" "$dfreq")
  case "$freq" in
    daily)
      hour=$(prompt_hour "$label" "$dhour")
      min=$(prompt_minute "$label" "$dmin")
      echo "$min $hour * * *"
      ;;
    weekly)
      hour=$(prompt_hour "$label" "$dhour")
      min=$(prompt_minute "$label" "$dmin")
      dow=$(prompt_day_of_week "$label" "$ddow")
      echo "$min $hour * * $dow"
      ;;
    monthly)
      hour=$(prompt_hour "$label" "$dhour")
      min=$(prompt_minute "$label" "$dmin")
      dom=$(prompt_day_of_month "$label" "$ddom")
      echo "$min $hour $dom * *"
      ;;
  esac
}

prompt_yesno() {
  local prompt="$1"
  local default="$2" # yes/no
  local ans
  while true; do
    read -rp "$prompt [$default]: " ans
    ans=${ans,,}
    if [[ -z "$ans" ]]; then
      ans=$default
    fi
    case "$ans" in
      y|yes) echo "yes"; return 0 ;;
      n|no) echo "no"; return 0 ;;
      *) echo "Please answer yes or no." ;;
    esac
  done
}

prompt_port() {
  local prompt="$1"
  local default="$2"
  local port
  while true; do
    read -rp "$prompt [$default]: " port
    port=${port:-$default}
    if [[ "$port" =~ ^[0-9]+$ ]] && ((port > 0 && port < 65536)); then
      echo "$port"
      return 0
    else
      echo "Invalid port number. Enter a number between 1 and 65535."
    fi
  done
}

prompt_ip() {
  local prompt="$1"
  local default="$2"
  local ip
  while true; do
    read -rp "$prompt [$default]: " ip
    ip=${ip:-$default}
    if validate_ip "$ip"; then
      echo "$ip"
      return 0
    else
      echo "Invalid IP address (IPv4 or IPv6 expected)."
    fi
  done
}

prompt_firewall_backend() {
  local prompt="$1"
  local default="$2"
  local ans
  while true; do
    read -rp "$prompt [iptables/ufw] [$default]: " ans
    ans=${ans,,}
    if [[ -z "$ans" ]]; then ans=$default; fi
    case "$ans" in
      iptables|ufw) echo "$ans"; return 0 ;;
      *) echo "Choose either 'iptables' or 'ufw'." ;;
    esac
  done
}

prompt_choice() {
  # Usage: prompt_choice <prompt> <default> <opt1> [opt2 ...]
  local prompt="$1" default="$2"
  shift 2
  local opts=("$@")
  local choices
  choices=$(IFS="/"; echo "${opts[*]}")
  local ans
  while true; do
    read -rp "$prompt [$choices] [$default]: " ans
    ans=${ans:-$default}
    local opt
    for opt in "${opts[@]}"; do
      if [ "$ans" = "$opt" ]; then
        echo "$ans"
        return 0
      fi
    done
    echo "Choose one of: $choices" >&2
  done
}

prompt_webserver() {
  # Prompt user to select none/nginx/apache/both
  local prompt="$1"
  local default="$2"
  local ans
  while true; do
    read -rp "$prompt [none/nginx/apache/both] [$default]: " ans
    ans=${ans,,}
    if [[ -z "$ans" ]]; then ans=$default; fi
    case "$ans" in
      none|nginx|apache|both) echo "$ans"; return 0 ;;
      *) echo "Choose one of: none, nginx, apache, both." ;;
    esac
  done
}

prompt_cron_schedule() {
  local prompt="$1"
  local default="$2"
  local schedule
  while true; do
    read -rp "$prompt [$default]: " schedule
    schedule=${schedule:-$default}
    if validate_cron_schedule "$schedule"; then
      echo "$schedule"
      return 0
    else
      echo "Invalid cron schedule format. Example: 0 3 * * 0"
    fi
  done
}

create_self_signed_cert() {
  local cert_dir="$1"
  local cert_key="$cert_dir/server.key"
  local cert_crt="$cert_dir/server.crt"

  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would create self-signed cert in $cert_dir"
    return
  fi

  mkdir -p "$cert_dir"
  chmod 0755 "$cert_dir" 2>/dev/null || true
  local hn
  hn=$(hostname 2>/dev/null || echo "localhost")
  (
    umask 0077
    openssl req -newkey rsa:4096 -nodes \
      -keyout "$cert_key" -x509 -days 365 -out "$cert_crt" \
      -subj "/CN=${hn}" \
      -addext "subjectAltName=DNS:${hn},DNS:localhost,IP:127.0.0.1"
  )
  chmod 0600 "$cert_key" 2>/dev/null || true
  chmod 0644 "$cert_crt" 2>/dev/null || true
  log "Created self-signed certificate at $cert_crt (key mode 0600)"
}

backup_configs() {
  log "Backing up critical config files..."
  mkdir -p "$BACKUP_DIR"

  backup_file /etc/fstab
  backup_file /etc/crontab
  backup_file /etc/cron.d/root
  if [ -d /etc/cron.d ]; then
    mkdir -p "$BACKUP_DIR"
    cp -a /etc/cron.d "$BACKUP_DIR/" 2>/dev/null || true
    log "Backed up /etc/cron.d to $BACKUP_DIR"
  fi
  backup_file /etc/iptables/rules.v4  # Debian-based iptables
  backup_file /etc/iptables/rules.v6
  backup_file /etc/sysconfig/iptables # RedHat iptables config
  backup_file /etc/fail2ban/jail.local
  backup_file /etc/ssh/sshd_config
  backup_file /etc/knockd.conf
  if [ -d /etc/nginx ]; then
    backup_file /etc/nginx/nginx.conf
    backup_file /etc/nginx/conf.d/default.conf
  fi
  if [ -d /etc/httpd ]; then
    backup_file /etc/httpd/conf/httpd.conf
    backup_file /etc/httpd/conf.d/ssl.conf
  fi
}

create_rollback_script() {
  # Write header and embed the actual BACKUP_DIR value.
  # BACKUP_DIR is passed through printf %q so shell metacharacters cannot
  # escape the double quotes when the rollback script is sourced later.
  local _bdir_q
  _bdir_q=$(printf '%q' "$BACKUP_DIR")
  # Refuse to follow a symlink; a pre-planted symlink at $ROLLBACK_SCRIPT
  # would let an attacker overwrite the target as root.
  if [ -L "$ROLLBACK_SCRIPT" ]; then
    rm -f "$ROLLBACK_SCRIPT"
  fi
  ( umask 0077; : > "$ROLLBACK_SCRIPT" ) || { log "[ERROR] cannot create $ROLLBACK_SCRIPT"; return 1; }
  cat > "$ROLLBACK_SCRIPT" <<EOF
#!/bin/bash
# Rollback script generated by Hotbox to undo changes
set -euo pipefail

echo "Rolling back Hotbox changes..."

BACKUP_DIR=${_bdir_q}
EOF

  # Append the rest without expanding variables now
  cat >> "$ROLLBACK_SCRIPT" <<'EOF'

# Restore all backed up files
if [ -d "$BACKUP_DIR" ]; then
  for f in "$BACKUP_DIR"/*; do
    base=
    base=$(basename "$f")
    case "$base" in
      fstab*) cp -a "$f" /etc/fstab || true ;;
      crontab*) cp -a "$f" /etc/crontab || true ;;
      jail.local*) cp -a "$f" /etc/fail2ban/jail.local || true ;;
      nginx.conf*) cp -a "$f" /etc/nginx/nginx.conf || true ;;
      default.conf*) cp -a "$f" /etc/nginx/conf.d/default.conf || true ;;
      self-signed.conf*) cp -a "$f" /etc/nginx/snippets/self-signed.conf || true ;;
      ssl.conf*) cp -a "$f" /etc/httpd/conf.d/ssl.conf || true ;;
      httpd.conf*) cp -a "$f" /etc/httpd/conf/httpd.conf || true ;;
      rules.v4*) cp -a "$f" /etc/iptables/rules.v4 || true ;;
      rules.v6*) cp -a "$f" /etc/iptables/rules.v6 || true ;;
      ufw.conf*) cp -a "$f" /etc/ufw/ufw.conf || true ;;
      user.rules*) cp -a "$f" /etc/ufw/user.rules || true ;;
      server.crt*) cp -a "$f" /etc/ssl/apache/server.crt || cp -a "$f" /etc/ssl/nginx/server.crt || true ;;
      server.key*) cp -a "$f" /etc/ssl/apache/server.key || cp -a "$f" /etc/ssl/nginx/server.key || true ;;
      sshd_config*) cp -a "$f" /etc/ssh/sshd_config || true ;;
      knockd.conf*) cp -a "$f" /etc/knockd.conf || true ;;
      cron.d)
        # The whole /etc/cron.d directory was backed up; restore its contents.
        if [ -d "$f" ]; then
          mkdir -p /etc/cron.d
          cp -a "$f"/. /etc/cron.d/ || true
        fi
        ;;
      *) ;;
    esac
  done
  echo "Restored backups from $BACKUP_DIR"
fi

# Remove hotbox-authored SSH drop-in and reload sshd if valid
if [ -f /etc/ssh/sshd_config.d/00-hotbox-hardening.conf ]; then
  rm -f /etc/ssh/sshd_config.d/00-hotbox-hardening.conf
fi
if command -v sshd &>/dev/null && sshd -t 2>/dev/null; then
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
fi

# Remove hotbox-authored sudo drop-in
rm -f /etc/sudoers.d/99-hotbox-hardened 2>/dev/null || true

# Remove hotbox audit env file
rm -f /etc/hotbox/audit.env /etc/cron.d/hotbox-scheduled-audit 2>/dev/null || true

# Remove hotbox systemd docker drop-in
rm -f /etc/systemd/system/docker.service.d/hotbox-hardened.conf 2>/dev/null || true
systemctl daemon-reload 2>/dev/null || true

# Remount /tmp if fstab was restored
mount -a || true

# Remove PatchMe and PurgeMe from all crontabs
crontab -l | grep -v 'PatchMe' | grep -v 'PurgeMe' | crontab - || true
sed -i '/PatchMe/d;/PurgeMe/d' /etc/crontab || true
for f in /etc/cron.d/*; do
  [ -f "$f" ] && sed -i '/PatchMe/d;/PurgeMe/d' "$f" || true
done

# Remove c2-persist @reboot cron entry if present
if crontab -l 2>/dev/null | grep -q -- "--c2-persist"; then
  crontab -l 2>/dev/null | grep -v -- "--c2-persist" | crontab - || true
fi

# Restore firewall (iptables or ufw).
# First, defensively reset OUTPUT policy and chain. If Hotbox enabled egress
# filtering (OUTPUT=DROP) and there's no rules.v4 backup to restore (e.g. a
# fresh box where iptables was never persisted), leaving OUTPUT=DROP would
# render the system unusable.
if command -v iptables &>/dev/null; then
  iptables -P OUTPUT ACCEPT 2>/dev/null || true
  iptables -F OUTPUT 2>/dev/null || true
  # If we restored a rules.v4 backup, load it into the live kernel so the
  # pre-hotbox INPUT/FORWARD/OUTPUT rules are actually in effect instead of
  # ACCEPT-until-reboot.
  if [ -f /etc/iptables/rules.v4 ] && command -v iptables-restore &>/dev/null; then
    iptables-restore < /etc/iptables/rules.v4 2>/dev/null || true
  elif [ -f /etc/sysconfig/iptables ] && command -v iptables-restore &>/dev/null; then
    iptables-restore < /etc/sysconfig/iptables 2>/dev/null || true
  fi
fi
if command -v ip6tables &>/dev/null; then
  ip6tables -P OUTPUT ACCEPT 2>/dev/null || true
  ip6tables -F OUTPUT 2>/dev/null || true
  if [ -f /etc/iptables/rules.v6 ] && command -v ip6tables-restore &>/dev/null; then
    ip6tables-restore < /etc/iptables/rules.v6 2>/dev/null || true
  fi
fi
if command -v ufw &>/dev/null; then
  ufw disable || true
  # Iterate the glob so multiple/zero matches don't break the test
  for _f in "$BACKUP_DIR"/ufw.conf*;   do [ -e "$_f" ] && cp -a "$_f" /etc/ufw/ufw.conf   || true; done
  for _f in "$BACKUP_DIR"/user.rules*; do [ -e "$_f" ] && cp -a "$_f" /etc/ufw/user.rules || true; done
  ufw enable || true
fi

# Stop and disable web servers installed by Hotbox
if command -v systemctl &>/dev/null; then
  systemctl stop nginx || true
  systemctl disable nginx || true
  systemctl stop apache2 || true
  systemctl disable apache2 || true
  systemctl stop httpd || true
  systemctl disable httpd || true
fi

# Only stop fail2ban/auditd if we backed up their configs (meaning hotbox
# modified them). If jail.local/audit.rules backups don't exist, the operator
# either had pre-existing installations we shouldn't touch, or fail2ban/auditd
# were never configured in the first place. Restore the config first, then
# restart the service instead of disabling it.
if [ -f "$BACKUP_DIR/jail.local" ] || [ -f "$BACKUP_DIR/jail.local.bak" ]; then
  cp -a "$BACKUP_DIR"/jail.local* /etc/fail2ban/jail.local 2>/dev/null || true
  systemctl restart fail2ban 2>/dev/null || true
fi

# Only touch knockd if it was configured by hotbox (backup present).
if [ -f "$BACKUP_DIR/knockd.conf" ]; then
  cp -a "$BACKUP_DIR/knockd.conf" /etc/knockd.conf 2>/dev/null || true
  systemctl restart knockd 2>/dev/null || true
elif [ -f /etc/knockd.conf ]; then
  # No backup: only remove hotbox-added lines, don't delete the whole config
  sed -i '/# HOTBOX-KNOCK-/,/^$/d' /etc/knockd.conf 2>/dev/null || true
fi

# Kill detached socat listeners that setup_multi_listener / setup_proxy_relay
# started via nohup (they have no systemd unit, so nothing above kills them).
if [ -d /var/run/hotbox ]; then
  for pidfile in /var/run/hotbox/c2-*.pid; do
    [ -e "$pidfile" ] || continue
    _pid=$(cat "$pidfile" 2>/dev/null || echo "")
    if [ -n "$_pid" ] && kill -0 "$_pid" 2>/dev/null; then
      kill "$_pid" 2>/dev/null || true
    fi
    rm -f "$pidfile" 2>/dev/null || true
  done
  rmdir /var/run/hotbox 2>/dev/null || true
fi

# Remove rsyslog drop-in rules for C2 suppression and restart
if [ -d /etc/rsyslog.d ]; then
  rm -f /etc/rsyslog.d/99-hotbox-c2-*.conf || true
  if command -v systemctl &>/dev/null; then systemctl restart rsyslog 2>/dev/null || true; fi
fi

# Remove nginx C2 configs and reload
if [ -d /etc/nginx/conf.d ]; then
  rm -f /etc/nginx/conf.d/c2_proxy.conf /etc/nginx/conf.d/fronting.conf || true
  if command -v systemctl &>/dev/null; then systemctl reload nginx || true; fi
fi

# Remove LD_PRELOAD hiding
if [ -f /etc/ld.so.preload ]; then
  sed -i '\|/usr/local/lib/libhideproc.so|d' /etc/ld.so.preload || true
fi
rm -f /usr/local/lib/libhideproc.so /usr/local/lib/libhideproc.so.c || true

# Remove traffic shaping (tc)
if command -v tc &>/dev/null; then
  IFACE=$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')
  IFACE=${IFACE:-eth0}
  tc qdisc del dev "$IFACE" root 2>/dev/null || true
fi

# Remove iptables DNAT rules added by Hotbox (with comment HOTBOX-C2-DNAT-*).
# Wrap the pipeline: grep exits 1 when nothing matches, which under
# `set -euo pipefail` would abort the rest of rollback silently.
if command -v iptables &>/dev/null; then
  { iptables -t nat -S PREROUTING 2>/dev/null || true; } \
    | { grep 'HOTBOX-C2-DNAT-' || true; } \
    | sed 's/^-A /-D /' \
    | while read -r RULE; do
        [ -n "$RULE" ] && iptables -t nat $RULE 2>/dev/null || true
      done
fi

# Remove C2 persistence unit
if command -v systemctl &>/dev/null; then
  systemctl disable --now c2-persist.service 2>/dev/null || true
  rm -f /etc/systemd/system/c2-persist.service || true
  systemctl daemon-reload || true
fi

# Remove stager hosting directory if created
rm -rf /var/www/html/stagers 2>/dev/null || true

# Destroy ipset sets created by Hotbox blocklists
if command -v ipset &>/dev/null; then
  iptables -D INPUT -m set --match-set spamhaus-drop src -j DROP 2>/dev/null || true
  iptables -D INPUT -m set --match-set et-blocks src -j DROP 2>/dev/null || true
  ipset destroy spamhaus-drop 2>/dev/null || true
  ipset destroy et-blocks 2>/dev/null || true
fi

# Restore Docker daemon config if backed up
for _f in "$BACKUP_DIR"/daemon.json*; do
  [ -e "$_f" ] && cp -a "$_f" /etc/docker/daemon.json && systemctl restart docker 2>/dev/null || true
done

# Restore chrony config if backed up; unlock resolv.conf first
chattr -i /etc/resolv.conf 2>/dev/null || true
for _f in "$BACKUP_DIR"/chrony.conf*; do
  [ -e "$_f" ] && \
    { cp -a "$_f" /etc/chrony/chrony.conf 2>/dev/null || cp -a "$_f" /etc/chrony.conf 2>/dev/null || true; } && \
    { systemctl restart chrony 2>/dev/null || systemctl restart chronyd 2>/dev/null || true; }
done

echo "Rollback complete."
EOF

  chmod 700 "$ROLLBACK_SCRIPT"
  log "Created rollback script at $ROLLBACK_SCRIPT"
}



detect_service_name() {
  # Map service names per distro
  # For apache: apache2 (Debian), httpd (RHEL)
  if [[ "$DISTRO_ID" =~ (ubuntu|debian|kali|parrot) ]]; then
    APACHE_SERVICE="apache2"
    IPTABLES_SERVICE="iptables"
  elif [[ "$DISTRO_ID" =~ (centos|rhel|fedora|amazon) ]]; then
    APACHE_SERVICE="httpd"
    IPTABLES_SERVICE="iptables"
  elif [[ "$DISTRO_ID" =~ (arch|manjaro) ]]; then
    APACHE_SERVICE="httpd"
    IPTABLES_SERVICE="iptables"
  else
    APACHE_SERVICE="apache2"
    IPTABLES_SERVICE="iptables"
  fi
}

setup_firewall_iptables() {
  log "Configuring iptables firewall..."

  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would flush and configure iptables rules."
    return
  fi

  # Set DROP policy BEFORE flushing to avoid the brief open-firewall window
  # that would exist if flush ran first while the old policy was ACCEPT.
  run_cmd iptables -P INPUT DROP
  run_cmd iptables -P FORWARD DROP
  run_cmd iptables -P OUTPUT ACCEPT

  # Flush existing rules (policy is already DROP, so no open window)
  run_cmd iptables -F
  run_cmd iptables -X
  run_cmd iptables -Z

  # Accept localhost traffic
  run_cmd iptables -A INPUT -i lo -j ACCEPT

  # Allow established connections
  run_cmd iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

  # Allow SSH from allowed IP only
  if [ -n "$SSH_ALLOWED_IP" ]; then
  run_cmd iptables -A INPUT -p tcp -s "$SSH_ALLOWED_IP" --dport 22 -j ACCEPT
  else
    # If no IP provided, allow SSH from anywhere (not recommended)
  run_cmd iptables -A INPUT -p tcp --dport 22 -j ACCEPT
  fi

  # Allow C2 port only when in C2 or Both mode, optionally localhost only
  if [[ "${SERVER_MODE:-}" == "c2" || "${SERVER_MODE:-}" == "both" ]]; then
    if [ "$C2_LOCALONLY" = "yes" ]; then
  run_cmd iptables -A INPUT -p tcp -s 127.0.0.1 --dport "$C2_PORT" -j ACCEPT
    else
  run_cmd iptables -A INPUT -p tcp --dport "$C2_PORT" -j ACCEPT
    fi
  fi

  # Allow HTTP/HTTPS if web servers installed
  if [[ "$INSTALL_NGINX" == "yes" || "$INSTALL_APACHE" == "yes" ]]; then
  run_cmd iptables -A INPUT -p tcp --dport 80 -j ACCEPT
  run_cmd iptables -A INPUT -p tcp --dport 443 -j ACCEPT
  fi

  # IPv6 rules if enabled and ip6tables present
  if [ "$IPV6_ENABLED" = "yes" ] && command -v ip6tables &>/dev/null; then
  run_cmd ip6tables -P INPUT DROP
  run_cmd ip6tables -P FORWARD DROP
  run_cmd ip6tables -P OUTPUT ACCEPT
  run_cmd ip6tables -F
  run_cmd ip6tables -X
  run_cmd ip6tables -Z
  run_cmd ip6tables -A INPUT -i lo -j ACCEPT
  run_cmd ip6tables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    # IPv6 SSH rule: only source-match if SSH_ALLOWED_IP is IPv6. Otherwise DROP IPv6 SSH
    # (fail-closed). Opening v6 broadly when the v4 policy is source-restricted would
    # bypass the operator's stated ACL.
    if [ -n "$SSH_ALLOWED_IP" ] && [[ "$SSH_ALLOWED_IP" == *:* ]]; then
      run_cmd ip6tables -A INPUT -p tcp -s "$SSH_ALLOWED_IP" --dport 22 -j ACCEPT
    elif [ -n "${SSH_ALLOWED_IP6:-}" ]; then
      run_cmd ip6tables -A INPUT -p tcp -s "$SSH_ALLOWED_IP6" --dport 22 -j ACCEPT
    else
      log "[WARN] SSH_ALLOWED_IP is IPv4; IPv6 SSH will be DROPPED. Set SSH_ALLOWED_IP6 to open v6."
      run_cmd ip6tables -A INPUT -p tcp --dport 22 -j DROP
    fi
    # Allow C2 port only in c2/both modes
    if [[ "${SERVER_MODE:-}" == "c2" || "${SERVER_MODE:-}" == "both" ]]; then
      if [ "$C2_LOCALONLY" = "yes" ]; then
  run_cmd ip6tables -A INPUT -p tcp -s ::1 --dport "$C2_PORT" -j ACCEPT
      else
  run_cmd ip6tables -A INPUT -p tcp --dport "$C2_PORT" -j ACCEPT
      fi
    fi
    if [[ "$INSTALL_NGINX" == "yes" || "$INSTALL_APACHE" == "yes" ]]; then
      run_cmd ip6tables -A INPUT -p tcp --dport 80 -j ACCEPT
      run_cmd ip6tables -A INPUT -p tcp --dport 443 -j ACCEPT
    fi
    mkdir -p /etc/iptables || true
    ip6tables-save > /etc/iptables/rules.v6
    log "ip6tables configured and saved."
  else
    if [ "$IPV6_ENABLED" = "yes" ]; then
      log "[WARN] ip6tables not found; skipping IPv6 firewall configuration."
    fi
  fi

  # Save iptables rules persistently
  case "$PKG_MGR" in
    apt)
      mkdir -p /etc/iptables || true
      iptables-save > /etc/iptables/rules.v4
      ;;
    yum|dnf)
      mkdir -p /etc/sysconfig || true
      service iptables save || iptables-save > /etc/sysconfig/iptables
      ;;
    pacman)
      mkdir -p /etc/iptables || true
      iptables-save > /etc/iptables/iptables.rules
      ;;
    zypper)
      mkdir -p /etc/sysconfig || true
      iptables-save > /etc/sysconfig/iptables
      ;;
    *)
      ;;
  esac

  # Ensure persistence across reboots by installing/enabling services per distro
  ensure_iptables_persistence

  log "iptables configured and saved."
}

# Cross-distro iptables persistence installer/enabler
ensure_iptables_persistence() {
  # Only applicable to iptables backend
  if [ "$FIREWALL_BACKEND" != "iptables" ]; then
    return
  fi

  case "$PKG_MGR" in
    apt)
      # iptables-persistent loads /etc/iptables/rules.v4 and rules.v6 on boot
      if dpkg -s iptables-persistent >/dev/null 2>&1; then
        log "iptables-persistent already installed."
      else
        if [ "$DRY_RUN" -eq 1 ]; then
          echo "[DRY-RUN] Would install iptables-persistent and enable netfilter-persistent"
        else
          run_cmd env DEBIAN_FRONTEND=noninteractive apt-get install -y iptables-persistent
        fi
      fi
      ;;
    dnf|yum)
      # iptables-services provides iptables service and /etc/sysconfig/iptables
      if rpm -q iptables-services >/dev/null 2>&1; then
        log "iptables-services already installed."
      else
        install_packages iptables-services || true
      fi
      # enable and start service if present
      if systemctl list-unit-files | grep -q '^iptables\.service'; then
  safe_systemctl enable iptables
  safe_systemctl start iptables
      fi
      ;;
    pacman)
      # Arch uses iptables package with systemd units iptables/ip6tables
      if ! pacman -Q iptables >/dev/null 2>&1; then
        install_packages iptables || true
      fi
      if systemctl list-unit-files | grep -q '^iptables\.service'; then
  safe_systemctl enable iptables
  safe_systemctl start iptables
      fi
      if [ -f /etc/iptables/ip6tables.rules ] && systemctl list-unit-files | grep -q '^ip6tables\.service'; then
  safe_systemctl enable ip6tables
  safe_systemctl start ip6tables
      fi
      ;;
    zypper)
      # On SUSE, iptables package provides service on some versions; prefer enabling if available
      if ! rpm -q iptables >/dev/null 2>&1; then
        install_packages iptables || true
      fi
      if systemctl list-unit-files | grep -q '^iptables\.service'; then
  safe_systemctl enable iptables
  safe_systemctl start iptables
      else
        log "[INFO] iptables.service not found. Rules saved; ensure your distro loads /etc/sysconfig/iptables at boot."
      fi
      ;;
    *)
      log "[INFO] Skipping iptables persistence setup for unsupported package manager: $PKG_MGR"
      ;;
  esac
}

setup_firewall_ufw() {
  log "Configuring UFW firewall..."

  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would configure UFW rules."
    return
  fi

  run_cmd ufw default deny incoming
  run_cmd ufw default allow outgoing

  # Allow SSH from allowed IP only
  if [ -n "$SSH_ALLOWED_IP" ]; then
    run_cmd ufw allow from "$SSH_ALLOWED_IP" to any port 22 proto tcp
  else
    run_cmd ufw allow 22/tcp
  fi

  # Allow C2 port only when in C2 or Both mode, optionally localhost only
  if [[ "${SERVER_MODE:-}" == "c2" || "${SERVER_MODE:-}" == "both" ]]; then
    if [ "$C2_LOCALONLY" = "yes" ]; then
      run_cmd ufw allow from 127.0.0.1 to any port "$C2_PORT" proto tcp
    else
      run_cmd ufw allow "$C2_PORT"/tcp
    fi
  fi

  # Allow HTTP/HTTPS if web servers installed
  if [[ "$INSTALL_NGINX" == "yes" || "$INSTALL_APACHE" == "yes" ]]; then
  run_cmd ufw allow 80/tcp
  run_cmd ufw allow 443/tcp
  fi

  # Enable/disable IPv6 in UFW config when file exists
  if [ -f /etc/ufw/ufw.conf ]; then
    if [ "$IPV6_ENABLED" = "yes" ]; then
  if [ "$DRY_RUN" -eq 1 ]; then echo "[DRY-RUN] Would enable IPv6 in /etc/ufw/ufw.conf"; else sed -i 's/^IPV6=.*/IPV6=yes/' /etc/ufw/ufw.conf; fi
    else
  if [ "$DRY_RUN" -eq 1 ]; then echo "[DRY-RUN] Would disable IPv6 in /etc/ufw/ufw.conf"; else sed -i 's/^IPV6=.*/IPV6=no/' /etc/ufw/ufw.conf; fi
    fi
  else
    log "[WARN] /etc/ufw/ufw.conf not found; skipping UFW IPv6 toggle."
  fi

  run_cmd ufw --force enable

  log "UFW configured and enabled."
}

setup_firewall() {
  if [ "$FIREWALL_BACKEND" = "iptables" ]; then
    setup_firewall_iptables
  else
    setup_firewall_ufw
  fi
}


install_webservers() {
  log "Installing selected web servers..."

  local pkgs=()

  # Track service names for later use outside function
  NGINX_SERVICE=""
  APACHE_SERVICE=""

  # Select nginx package and service name per distro
  if [ "$INSTALL_NGINX" = "yes" ]; then
    if [[ "$PKG_MGR" == "apt" ]]; then
      pkgs+=("nginx")
      NGINX_SERVICE="nginx"
    elif [[ "$PKG_MGR" == "dnf" || "$PKG_MGR" == "yum" ]]; then
      if grep -qi fedora /etc/os-release; then
        pkgs+=("nginx-core")
      else
        pkgs+=("nginx")
      fi
      NGINX_SERVICE="nginx"
    elif [[ "$PKG_MGR" == "pacman" ]]; then
      pkgs+=("nginx")
      NGINX_SERVICE="nginx"
    else
      pkgs+=("nginx")  # fallback default
      NGINX_SERVICE="nginx"
    fi
  fi

  # Select apache package and service name per distro
  if [ "$INSTALL_APACHE" = "yes" ]; then
    if [[ "$PKG_MGR" == "apt" ]]; then
      pkgs+=("apache2")
      APACHE_SERVICE="apache2"
    else
      pkgs+=("httpd")
      APACHE_SERVICE="httpd"
    fi
  fi

  if [ "${#pkgs[@]}" -eq 0 ]; then
    log "No web servers selected for installation."
    return
  fi
  # Install packages
  install_packages "${pkgs[@]}"

  # Start/enable services and handle port conflicts
  if [ "$INSTALL_NGINX" = "yes" ]; then
    enable_and_start_service "$NGINX_SERVICE"
  fi
  if [ "$INSTALL_APACHE" = "yes" ]; then
    local port80_busy="no"
    if is_port_in_use 80 || [ "$INSTALL_NGINX" = "yes" ]; then port80_busy="yes"; fi
    if [ "$port80_busy" = "yes" ]; then
      ensure_apache_listen_8080 && APACHE_MOVED_TO_8080="yes"
    fi
    enable_and_start_service "$APACHE_SERVICE" || true
  fi
}

detect_tls_certs() {
  # Detect existing TLS certificates for Apache and Nginx, return "yes" or "no"
  local certs_found="no"
  APACHE_SSL_CONF=""
  NGINX_SSL_CONF=""
  APACHE_CERT=""
  APACHE_KEY=""
  NGINX_CERT=""
  NGINX_KEY=""

  if [ "$INSTALL_APACHE" = "yes" ]; then
    local apache_ssl_files=(
      "/etc/apache2/sites-enabled/default-ssl.conf"
      "/etc/apache2/sites-available/default-ssl.conf"
      "/etc/httpd/conf.d/ssl.conf"
    )
    for f in "${apache_ssl_files[@]}"; do
      if [ -f "$f" ]; then
        APACHE_SSL_CONF="$f"
        break
      fi
    done
    if [ -n "$APACHE_SSL_CONF" ]; then
      APACHE_CERT=$(grep -i "SSLCertificateFile" "$APACHE_SSL_CONF" | awk '{print $2}' | head -n1 || true)
      APACHE_KEY=$(grep -i "SSLCertificateKeyFile" "$APACHE_SSL_CONF" | awk '{print $2}' | head -n1 || true)
      if [[ -f "$APACHE_CERT" && -f "$APACHE_KEY" ]]; then
        certs_found="yes"
      fi
    fi
  fi

  if [ "$INSTALL_NGINX" = "yes" ]; then
    local nginx_ssl_conf="/etc/nginx/snippets/self-signed.conf"
    if [ -f "$nginx_ssl_conf" ]; then
      NGINX_SSL_CONF="$nginx_ssl_conf"
      NGINX_CERT=$(grep -i "ssl_certificate " "$NGINX_SSL_CONF" | awk '{print $2}' | tr -d ';' || true)
      NGINX_KEY=$(grep -i "ssl_certificate_key " "$NGINX_SSL_CONF" | awk '{print $2}' | tr -d ';' || true)
      if [[ -f "$NGINX_CERT" && -f "$NGINX_KEY" ]]; then
        certs_found="yes"
      fi
    else
      for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*; do
        if [ -f "$f" ]; then
          NGINX_CERT=$(grep -i "ssl_certificate " "$f" | awk '{print $2}' | tr -d ';' || true)
          NGINX_KEY=$(grep -i "ssl_certificate_key " "$f" | awk '{print $2}' | tr -d ';' || true)
          if [[ -f "$NGINX_CERT" && -f "$NGINX_KEY" ]]; then
            NGINX_SSL_CONF="$f"
            certs_found="yes"
            break
          fi
        fi
      done
    fi
  fi

  echo "$certs_found"
}

ensure_apache_servername() {
  # Suppress AH00558 by setting a global ServerName
  local srvname=""
  if hostname -f >/dev/null 2>&1; then
    srvname=$(hostname -f)
  fi
  # If hostname -f is localhost-like, prefer 127.0.1.1 on Debian or localhost
  if [[ -z "$srvname" || "$srvname" =~ ^(localhost|localhost\..*|ip6-.*|ip6-localhost)$ ]]; then
    if [[ "$PKG_MGR" == "apt" ]]; then
      srvname="127.0.1.1"
    else
      srvname="localhost"
    fi
  fi

  if [[ "$PKG_MGR" == "apt" ]]; then
    local sn_conf="/etc/apache2/conf-available/hotbox-servername.conf"
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would write ServerName $srvname to $sn_conf and enable it"
    else
      echo "ServerName $srvname" > "$sn_conf"
      run_cmd a2enconf hotbox-servername || true
    fi
  else
    local httpd_conf="/etc/httpd/conf/httpd.conf"
    if [ -f "$httpd_conf" ]; then
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] Would ensure 'ServerName $srvname' exists in $httpd_conf"
      else
        grep -q '^ServerName ' "$httpd_conf" 2>/dev/null || echo "ServerName $srvname" >> "$httpd_conf"
      fi
    fi
  fi
}

configure_tls_strong() {
  log "Applying strong TLS/SSL configuration..."

  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would configure strong TLS for selected web servers."
    return
  fi

  # PFS-only cipher list: ECDHE only, no static RSA key exchange. Excludes
  # CBC modes, SHA1, MD5, 3DES, NULL, DSS, and export. Mozilla "intermediate"
  # roughly, with HSTS. This is a stronger floor than 'HIGH:!aNULL:!MD5:!3DES'
  # which still permits non-PFS RSA-kex suites.
  local _CIPHERS='ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256'

  local TLS_CONF_SNIPPET_APACHE="
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCipherSuite ${_CIPHERS}
SSLHonorCipherOrder on
SSLSessionTickets off
Header always set Strict-Transport-Security \"max-age=63072000; includeSubDomains\"
"

  local TLS_CONF_SNIPPET_NGINX="
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers '${_CIPHERS}';
ssl_prefer_server_ciphers on;
ssl_session_tickets off;
ssl_session_cache shared:SSL:10m;
add_header Strict-Transport-Security \"max-age=63072000; includeSubDomains\" always;
"

  if [ "$INSTALL_APACHE" = "yes" ]; then
    local apache_ssl_conf=""

    if [[ "$PKG_MGR" == "apt" ]]; then
      apache_ssl_conf="/etc/apache2/sites-available/default-ssl.conf"
      run_cmd a2enmod ssl
    else
      if [ -f /etc/httpd/conf.d/ssl.conf ]; then
        apache_ssl_conf="/etc/httpd/conf.d/ssl.conf"
      else
        apache_ssl_conf="/etc/httpd/conf.d/ssl.conf"  # fallback
      fi
    fi

    if [ ! -f "$apache_ssl_conf" ]; then
      echo "[WARNING] Apache SSL config file not found, skipping Apache TLS configuration." >&2
    else
      backup_file "$apache_ssl_conf"

      if [ "$DRY_RUN" -eq 1 ]; then
        if ! grep -q "SSLProtocol" "$apache_ssl_conf" 2>/dev/null; then
          echo "[DRY-RUN] Would append TLS config to $apache_ssl_conf: $TLS_CONF_SNIPPET_APACHE"
        else
          echo "[DRY-RUN] Would run: sed -i '/SSLProtocol/c\\$TLS_CONF_SNIPPET_APACHE' $apache_ssl_conf"
        fi
        if [[ "$PKG_MGR" == "apt" ]]; then
          echo "[DRY-RUN] Would run: a2ensite default-ssl"
        fi
        echo "[DRY-RUN] Would run: systemctl restart $APACHE_SERVICE"
      else
        # Ensure ServerName to avoid noisy AH00558
        ensure_apache_servername
        # Remove old TLS config lines to avoid duplicates
        sed -i '/SSLProtocol/d;/SSLCipherSuite/d;/SSLHonorCipherOrder/d' "$apache_ssl_conf" || log "[ERROR] Failed to clean old TLS config in $apache_ssl_conf"
        echo "$TLS_CONF_SNIPPET_APACHE" >> "$apache_ssl_conf" || log "[ERROR] Failed to append TLS config to $apache_ssl_conf"
        # Test config before reload
        if ! apachectl configtest; then
          log "[ERROR] Apache config test failed after TLS config change. Aborting reload."
        else
          if [[ "$PKG_MGR" == "apt" ]]; then
            run_cmd a2ensite default-ssl
          fi
          safe_systemctl restart "$APACHE_SERVICE"
          log "Strong TLS configured for Apache."
        fi
      fi
    fi
  fi

  if [ "$INSTALL_NGINX" = "yes" ]; then
    local default_site_conf="/etc/nginx/sites-available/default"
    if [ ! -f "$default_site_conf" ]; then
      default_site_conf="/etc/nginx/nginx.conf"
    fi
    backup_file "$default_site_conf"

    # Write TLS parameters to conf.d to avoid duplicate includes per server
    local ssl_params_file="/etc/nginx/conf.d/hotbox-ssl-params.conf"
    backup_file "$ssl_params_file"
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would write TLS params to $ssl_params_file"
    else
      mkdir -p /etc/nginx/conf.d
      echo "$TLS_CONF_SNIPPET_NGINX" > "$ssl_params_file" || log "[ERROR] Failed to write TLS params to $ssl_params_file"
    fi

    # Clean any old snippet includes that may duplicate TLS directives
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would remove any 'include snippets/self-signed.conf;' lines from $default_site_conf"
    else
      sed -i '/include snippets\/self-signed.conf;/d' "$default_site_conf" || true
    fi

    # Ensure listen 443 ssl and certificate paths exist once in the first server block
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would ensure 'listen 443 ssl;' exists in $default_site_conf"
      echo "[DRY-RUN] Would ensure ssl_certificate and ssl_certificate_key are set to /etc/ssl/nginx/server.crt/key"
    else
      if ! grep -q 'listen 443 ssl' "$default_site_conf"; then
        sed -i "/server {/a \\  listen 443 ssl;" "$default_site_conf" || log "[ERROR] Failed to add listen 443 ssl to $default_site_conf"
      fi
      if ! grep -q '^\s*ssl_certificate\s' "$default_site_conf"; then
        sed -i "/server {/a \\  ssl_certificate /etc/ssl/nginx/server.crt;\\n\\  ssl_certificate_key /etc/ssl/nginx/server.key;" "$default_site_conf" || log "[ERROR] Failed to add ssl certificate paths to $default_site_conf"
      fi
    fi

    # Test config before reload
    if ! nginx -t; then
      log "[ERROR] Nginx config test failed after TLS config change. Aborting reload."
    else
      safe_systemctl restart "$NGINX_SERVICE"
      log "Strong TLS configured for Nginx."
    fi
  fi

}


harden_ssh() {
  log "Applying SSH hardening..."
  local sshd_main="/etc/ssh/sshd_config"
  local dropdir="/etc/ssh/sshd_config.d"
  local dropfile="$dropdir/00-hotbox-hardening.conf"
  # Pre-checks to avoid noisy errors on minimal systems
  if ! command -v sshd >/dev/null 2>&1 && [ ! -f "$sshd_main" ]; then
    log "[WARN] OpenSSH server not detected (sshd not found) and $sshd_main missing; skipping SSH hardening."
    return 0
  fi
  if [ ! -f "$sshd_main" ] && [ ! -d "$dropdir" ]; then
    log "[WARN] Neither $sshd_main nor $dropdir exists; skipping SSH hardening."
    return 0
  fi
  backup_file "$sshd_main"
  [ -d "$dropdir" ] && backup_file "$dropdir"

  local harden_conf=""
  harden_conf+="# Hotbox SSH hardening\n"
  harden_conf+="PasswordAuthentication no\n"
  harden_conf+="PermitRootLogin prohibit-password\n"
  harden_conf+="KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org\n"
  harden_conf+="MACs hmac-sha2-512,hmac-sha2-256\n"
  harden_conf+="Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\n"
  if [ -n "${SSH_ALLOWED_USERS:-}" ]; then
    # Validate: only alphanumeric, underscore, hyphen, dot, @, and spaces
    if [[ "$SSH_ALLOWED_USERS" =~ [^a-zA-Z0-9_@.\ -] ]]; then
      error "SSH_ALLOWED_USERS contains invalid characters (no newlines or shell metacharacters allowed)"
    fi
    harden_conf+="AllowUsers ${SSH_ALLOWED_USERS}\n"
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would write SSH hardening to $dropfile or patch $sshd_main"
    printf "%b" "$harden_conf"
  else
    if [ -d "$dropdir" ]; then
      printf "%b" "$harden_conf" > "$dropfile"
    else
      for kv in "PasswordAuthentication no" "PermitRootLogin prohibit-password"; do
        key="${kv%% *}"; val="${kv#* }"
        if grep -qi "^\s*${key}\b" "$sshd_main"; then
          sed -i "s/^\s*${key}.*/${key} ${val}/I" "$sshd_main"
        else
          echo "${key} ${val}" >> "$sshd_main"
        fi
      done
      grep -qi '^\s*KexAlgorithms\b' "$sshd_main" || echo "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org" >> "$sshd_main"
      grep -qi '^\s*MACs\b' "$sshd_main" || echo "MACs hmac-sha2-512,hmac-sha2-256" >> "$sshd_main"
      grep -qi '^\s*Ciphers\b' "$sshd_main" || echo "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com" >> "$sshd_main"
      if [ -n "${SSH_ALLOWED_USERS:-}" ] && ! grep -qi '^\s*AllowUsers\b' "$sshd_main"; then
        echo "AllowUsers ${SSH_ALLOWED_USERS}" >> "$sshd_main"
      fi
    fi
    if command -v sshd >/dev/null 2>&1; then
      if sshd -t >/dev/null 2>&1; then
        safe_systemctl reload ssh || safe_systemctl reload sshd || true
        log "SSHD config validated and reloaded."
      else
        log "[ERROR] sshd -t failed; reverting SSH config changes only."
        if [ -d "$dropdir" ] && [ -f "${dropfile}.bak" ]; then
          mv "${dropfile}.bak" "$dropfile"
        elif [ -f "${sshd_main}.bak" ]; then
          mv "${sshd_main}.bak" "$sshd_main"
        fi
        sshd -t >/dev/null 2>&1 && { safe_systemctl reload ssh || safe_systemctl reload sshd || true; } || \
          log "[ERROR] SSH config still invalid after revert; manual intervention required."
      fi
    else
      log "[WARN] sshd not installed; wrote configs but cannot validate/reload."
    fi
  fi
}

harden_web() {
  log "Applying Web hardening..."
  local did_any=0
  if command -v nginx >/dev/null 2>&1 && [ -d /etc/nginx ]; then
    local nconf="/etc/nginx/conf.d/99-hotbox-security.conf"
    local ndata="add_header X-Frame-Options \"SAMEORIGIN\" always;\nadd_header X-Content-Type-Options \"nosniff\" always;\nadd_header Referrer-Policy \"no-referrer-when-downgrade\" always;\nserver_tokens off;\n"
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would write $nconf:"; printf "%b" "$ndata"
    else
      printf "%b" "$ndata" > "$nconf"
      if nginx -t >/dev/null 2>&1; then
        safe_systemctl reload nginx || true
        log "Nginx security headers applied."
        did_any=1
      else
        log "[ERROR] nginx config test failed; not reloading."
      fi
    fi
  fi
  if command -v apachectl >/dev/null 2>&1 && { [ -d /etc/httpd ] || [ -d /etc/apache2 ]; }; then
    local aconf
    if [ -d /etc/apache2 ]; then
      aconf="/etc/apache2/conf-available/hotbox-security.conf"
    else
      aconf="/etc/httpd/conf.d/hotbox-security.conf"
    fi
    local adata="# Hotbox Web security\nServerTokens Prod\nServerSignature Off\n<IfModule mod_headers.c>\n  Header always set X-Frame-Options \"SAMEORIGIN\"\n  Header always set X-Content-Type-Options \"nosniff\"\n  Header always set Referrer-Policy \"no-referrer-when-downgrade\"\n</IfModule>\n"
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would write $aconf:"; printf "%b" "$adata"
    else
      printf "%b" "$adata" > "$aconf"
      if [ -d /etc/apache2 ]; then
        run_cmd a2enmod headers || true
        run_cmd a2enconf hotbox-security || true
        apachectl configtest >/dev/null 2>&1 && safe_systemctl reload apache2 || true
      else
        apachectl configtest >/dev/null 2>&1 && safe_systemctl reload httpd || true
      fi
      log "Apache security headers applied."
      did_any=1
    fi
  fi
  if [ "$did_any" -eq 0 ]; then
    log "No supported web servers detected; web hardening skipped."
  fi
}



create_self_signed_if_missing() {
  log "Checking for existing TLS certificates..."

  local certs_exist
  certs_exist=$(detect_tls_certs)

  if [ "$certs_exist" == "yes" ]; then
    echo "Existing TLS/SSL certificates detected."
    local ans="no"
    if [ "${SKIP_PROMPTS:-0}" -ne 1 ]; then
      read -rp "Do you want to overwrite existing certificates with a new self-signed certificate? [no]: " ans
      ans=${ans,,}
    fi
    if [[ "$ans" =~ ^(yes|y)$ ]]; then
      # Backup existing certs handled earlier
      if [ "$INSTALL_APACHE" = "yes" ]; then
        create_self_signed_cert "/etc/ssl/apache"
        APACHE_CERT_PATH="/etc/ssl/apache/server.crt"
        APACHE_KEY_PATH="/etc/ssl/apache/server.key"
        if [[ "$PKG_MGR" == "apt" ]]; then
          APACHE_SSL_CONF="/etc/apache2/sites-available/default-ssl.conf"
        else
          APACHE_SSL_CONF="/etc/httpd/conf.d/ssl.conf"
        fi
        if [ -f "$APACHE_SSL_CONF" ]; then
          sed -i '/SSLCertificateFile/d;/SSLCertificateKeyFile/d' "$APACHE_SSL_CONF" || log "[ERROR] Failed to clean old cert lines in $APACHE_SSL_CONF"
          echo "SSLCertificateFile $APACHE_CERT_PATH" >> "$APACHE_SSL_CONF"
          echo "SSLCertificateKeyFile $APACHE_KEY_PATH" >> "$APACHE_SSL_CONF"
          apachectl configtest || { log "[ERROR] Apache config test failed after cert update. Aborting reload."; return 1; }
          safe_systemctl reload "$APACHE_SERVICE" || log "[ERROR] Failed to reload $APACHE_SERVICE after cert update."
        else
          log "[ERROR] Apache SSL config not found for cert integration."
        fi
      fi
      if [ "$INSTALL_NGINX" = "yes" ]; then
        create_self_signed_cert "/etc/ssl/nginx"
        NGINX_CERT_PATH="/etc/ssl/nginx/server.crt"
        NGINX_KEY_PATH="/etc/ssl/nginx/server.key"
        NGINX_CONF="/etc/nginx/sites-available/default"
        if [ ! -f "$NGINX_CONF" ]; then
          NGINX_CONF="/etc/nginx/nginx.conf"
        fi
        if [ -f "$NGINX_CONF" ]; then
          sed -i '/ssl_certificate /d;/ssl_certificate_key /d' "$NGINX_CONF" || log "[ERROR] Failed to clean old cert lines in $NGINX_CONF"
          echo "    ssl_certificate $NGINX_CERT_PATH;" >> "$NGINX_CONF"
          echo "    ssl_certificate_key $NGINX_KEY_PATH;" >> "$NGINX_CONF"
          nginx -t || { log "[ERROR] Nginx config test failed after cert update. Aborting reload."; return 1; }
          safe_systemctl reload "$NGINX_SERVICE" || log "[ERROR] Failed to reload $NGINX_SERVICE after cert update."
        else
          log "[ERROR] Nginx config not found for cert integration."
        fi
      fi
    else
      log "Skipping certificate overwrite."
    fi
  else
    log "No TLS certificates found, creating self-signed certificates."
    if [ "$INSTALL_APACHE" = "yes" ]; then
      # Ensure Apache has a ServerName to avoid AH00558 during config test
      ensure_apache_servername || true
      create_self_signed_cert "/etc/ssl/apache"
      APACHE_CERT_PATH="/etc/ssl/apache/server.crt"
      APACHE_KEY_PATH="/etc/ssl/apache/server.key"
      if [[ "$PKG_MGR" == "apt" ]]; then
        APACHE_SSL_CONF="/etc/apache2/sites-available/default-ssl.conf"
      else
        APACHE_SSL_CONF="/etc/httpd/conf.d/ssl.conf"
      fi
      if [ -f "$APACHE_SSL_CONF" ]; then
        sed -i '/SSLCertificateFile/d;/SSLCertificateKeyFile/d' "$APACHE_SSL_CONF" || log "[ERROR] Failed to clean old cert lines in $APACHE_SSL_CONF"
        echo "SSLCertificateFile $APACHE_CERT_PATH" >> "$APACHE_SSL_CONF"
        echo "SSLCertificateKeyFile $APACHE_KEY_PATH" >> "$APACHE_SSL_CONF"
        apachectl configtest || { log "[ERROR] Apache config test failed after cert update. Aborting reload."; return 1; }
  safe_systemctl reload "$APACHE_SERVICE" || log "[ERROR] Failed to reload $APACHE_SERVICE after cert update."
      else
        log "[ERROR] Apache SSL config not found for cert integration."
      fi
    fi
    if [ "$INSTALL_NGINX" = "yes" ]; then
      create_self_signed_cert "/etc/ssl/nginx"
      NGINX_CERT_PATH="/etc/ssl/nginx/server.crt"
      NGINX_KEY_PATH="/etc/ssl/nginx/server.key"
      NGINX_CONF="/etc/nginx/sites-available/default"
      if [ ! -f "$NGINX_CONF" ]; then
        NGINX_CONF="/etc/nginx/nginx.conf"
      fi
      if [ -f "$NGINX_CONF" ]; then
        # Remove any existing certificate lines to avoid duplicates
        sed -i '/ssl_certificate_key /d' "$NGINX_CONF" || true
        sed -i '/ssl_certificate /d' "$NGINX_CONF" || true
        # Insert cert paths inside the first server block
        if grep -q 'server {' "$NGINX_CONF"; then
          sed -i "/server {/a \\  ssl_certificate $NGINX_CERT_PATH;\\n\\  ssl_certificate_key $NGINX_KEY_PATH;" "$NGINX_CONF" || log "[ERROR] Failed to insert certificate lines into $NGINX_CONF"
        else
          log "[WARN] No server block found in $NGINX_CONF; skipping inline cert insertion. Ensure your site config sets ssl_certificate and key."
        fi
        if ! nginx -t; then
          log "[ERROR] Nginx config test failed after cert update. Aborting reload."; return 1;
        fi
        safe_systemctl reload "$NGINX_SERVICE" || log "[ERROR] Failed to reload $NGINX_SERVICE after cert update."
      else
        log "[ERROR] Nginx config not found for cert integration."
      fi
    fi
  fi
}

setup_fail2ban() {
  log "Installing and configuring Fail2ban..."

  install_packages fail2ban

  # Basic jail.local for SSH
  local jail_local="/etc/fail2ban/jail.local"

  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would create Fail2ban jail.local with ban time=$FAIL2BAN_BANTIME, max retry=$FAIL2BAN_MAXRETRY"
    return
  fi

  local _ssh_port="${SSH_PORT:-22}"
  cat > "$jail_local" <<EOF
[DEFAULT]
bantime = $FAIL2BAN_BANTIME
maxretry = $FAIL2BAN_MAXRETRY

[sshd]
enabled = true
port    = ${_ssh_port}
logpath = %(sshd_log)s
backend = %(sshd_backend)s
EOF

  enable_and_start_service fail2ban

  log "Fail2ban configured."
}

setup_auditd() {
  if [ "$ENABLE_AUDITD" = "yes" ]; then
    log "Installing and enabling auditd..."
    install_packages auditd
    enable_and_start_service auditd
    if [ "$DRY_RUN" -eq 0 ]; then
      local rules_dir="/etc/audit/rules.d"
      mkdir -p "$rules_dir"
      cat > "${rules_dir}/99-hotbox.rules" <<'AUDIT_EOF'
# Hotbox baseline audit rules
-D
-b 8192
-f 1

# Privilege escalation
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=4294967295 -k priv_escalation
-a always,exit -F arch=b32 -S execve -F euid=0 -F auid>=1000 -F auid!=4294967295 -k priv_escalation

# Authentication and account changes
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers

# Kernel module loading/unloading
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k kernel_modules
-a always,exit -F arch=b32 -S init_module,finit_module,delete_module -k kernel_modules

# Network configuration changes
-a always,exit -F arch=b64 -S sethostname,setdomainname -k network_config
-w /etc/hosts -p wa -k network_config
-w /etc/network/ -p wa -k network_config
-w /etc/sysconfig/network -p wa -k network_config

# System time changes
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time_change

# File deletion by users
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=4294967295 -k delete

# Unauthorized file access
-a always,exit -F arch=b64 -S open,openat,creat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=4294967295 -k access
-a always,exit -F arch=b64 -S open,openat,creat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=4294967295 -k access
AUDIT_EOF
      if command -v augenrules >/dev/null 2>&1; then
        augenrules --load 2>/dev/null || true
      elif command -v auditctl >/dev/null 2>&1; then
        auditctl -R "${rules_dir}/99-hotbox.rules" 2>/dev/null || true
      fi
      log "auditd installed with baseline ruleset (${rules_dir}/99-hotbox.rules)."
    fi
  else
    log "auditd not enabled."
  fi
}

harden_tmp() {
  if [ "$ENABLE_TMP_HARDEN" = "yes" ]; then
    # Check for running processes using /tmp before remount
    if lsof +D /tmp 2>/dev/null | grep -q .; then
      log "[WARNING] There are running processes using /tmp. Remounting may disrupt them."
    fi
    log "Hardening /tmp mount options..."
    backup_file /etc/fstab

    if [ "$DRY_RUN" -eq 1 ]; then
      if mountpoint -q /tmp; then
        echo "[DRY-RUN] Would run: mount -o remount,noexec,nosuid,nodev /tmp"
        if grep -q " /tmp " /etc/fstab; then
          echo "[DRY-RUN] Would run: sed -i 's|\\( /tmp .*defaults.*\\)|\\1,noexec,nosuid,nodev|' /etc/fstab"
        else
          echo "[DRY-RUN] Would append to /etc/fstab: tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev 0 0"
        fi
      else
        echo "[DRY-RUN] Would run: echo 'tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev 0 0' >> /etc/fstab"
        echo "[DRY-RUN] Would run: mount -t tmpfs -o defaults,noexec,nosuid,nodev tmpfs /tmp"
      fi
      return
    fi

    if mountpoint -q /tmp; then
      # /tmp is a separate mount point, remount with options
      if ! mount -o remount,noexec,nosuid,nodev /tmp; then
        log "[ERROR] Failed to remount /tmp with secure options."; return 1; fi
      # Update /etc/fstab for persistent mount options
      if grep -q " /tmp " /etc/fstab; then
        if ! grep " /tmp " /etc/fstab | grep -q "noexec"; then
          if ! sed -i 's|\( /tmp .*defaults.*\)|\1,noexec,nosuid,nodev|' /etc/fstab; then
            log "[ERROR] Failed to update /etc/fstab for /tmp options."; return 1; fi
        fi
      else
        echo "tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev 0 0" >> /etc/fstab
      fi
    else
      # /tmp is not a separate mount, create tmpfs mount
      if [ "$(ls -A /tmp)" ]; then
        log "[WARNING] /tmp is not empty. Mounting tmpfs will hide existing files until next reboot."
      fi
      echo "tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev 0 0" >> /etc/fstab
      if ! mount -t tmpfs -o defaults,noexec,nosuid,nodev tmpfs /tmp; then
        log "[ERROR] Failed to mount tmpfs on /tmp."; return 1; fi
      log "/tmp mounted as tmpfs with secure options."
    fi
  else
    log "/tmp hardening not enabled."
  fi
}

# Reject blocklist entries that would black-hole the host itself: any
# RFC1918 range, loopback, link-local, or a CIDR that overlaps one of the
# host's own routes / SSH_ALLOWED_IP. Compromised feeds have historically
# shipped such entries and would sever remote admin access.
_blocklist_ip_is_safe() {
  local ip="$1"
  case "$ip" in
    10.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*|192.168.*|127.*|169.254.*|0.0.0.0/*)
      return 1 ;;
  esac
  # Refuse anything overlapping the operator's own SSH source
  if [ -n "${SSH_ALLOWED_IP:-}" ] && [ "$ip" = "${SSH_ALLOWED_IP%/*}" ]; then
    return 1
  fi
  # Refuse if the entry contains the host's own public IP (best-effort)
  if command -v ip >/dev/null 2>&1; then
    local host_ip
    host_ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '/src/{for(i=1;i<=NF;i++)if($i=="src"){print $(i+1); exit}}')
    if [ -n "$host_ip" ] && [ "$ip" = "$host_ip" ]; then
      return 1
    fi
  fi
  return 0
}

apply_ip_blocklists() {
  if [ "$ENABLE_BLOCKLISTS" = "yes" ]; then
    log "Setting up IP blocklists..."

    install_packages ipset curl

    # Create ipset sets and wire them into iptables INPUT.
    # Insert at position 3 so `-i lo -j ACCEPT` (pos 1) and
    # `ESTABLISHED,RELATED -j ACCEPT` (pos 2) still match first; a false-positive
    # in a downloaded blocklist that happened to contain the admin's egress IP
    # would otherwise sever the live SSH session before conntrack could match.
    run_cmd ipset create spamhaus-drop hash:net -exist
    run_cmd ipset create et-blocks hash:net -exist
    if [ "$DRY_RUN" -eq 0 ]; then
      iptables -C INPUT -m set --match-set spamhaus-drop src -j DROP 2>/dev/null || \
        iptables -I INPUT 3 -m set --match-set spamhaus-drop src -j DROP 2>/dev/null || \
        log "[WARN] Could not add spamhaus-drop iptables rule (xt_set module missing?)"
      iptables -C INPUT -m set --match-set et-blocks src -j DROP 2>/dev/null || \
        iptables -I INPUT 3 -m set --match-set et-blocks src -j DROP 2>/dev/null || \
        log "[WARN] Could not add et-blocks iptables rule"
    fi

    if [ "$ENABLE_SPAMHAUS" = "yes" ]; then
      log "Downloading Spamhaus DROP list..."

      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] Would download and add Spamhaus DROP list IPs."
      else
        local spamhaus_tmp
        spamhaus_tmp=$(mktemp /tmp/spamhaus_XXXXXX.txt)
        trap 'rm -f "$spamhaus_tmp"' RETURN
        curl -fsSL --max-time 30 https://www.spamhaus.org/drop/drop.txt -o "$spamhaus_tmp"

        # Validate file has IP addresses
        if ! grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' "$spamhaus_tmp"; then
          log "[ERROR] Spamhaus DROP list download failed or invalid content."
        else
          # Flush and add IPs
          run_cmd ipset flush spamhaus-drop

          count=0; skipped=0
          while read -r ip; do
            ip=${ip%% *}
            if [[ -n "$ip" && "$ip" != \;* ]]; then
              # Enforce CIDR shape before adding
              if ! [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$ ]]; then
                skipped=$((skipped+1)); continue
              fi
              if ! _blocklist_ip_is_safe "$ip"; then
                skipped=$((skipped+1)); continue
              fi
              ipset add spamhaus-drop "$ip" || log "[WARN] Failed to add $ip to spamhaus-drop ipset"
              count=$((count+1))
            fi
          done < "$spamhaus_tmp"
          log "Spamhaus DROP list applied. Total IPs added: $count (skipped $skipped for self-safety)"
        fi

        rm -f "$spamhaus_tmp"
      fi
    fi

    if [ "$ENABLE_ETBLOCKS" = "yes" ]; then
      log "Downloading Emerging Threats IP blocklist..."

      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] Would download and add Emerging Threats IP blocklist IPs."
      else
        local et_tmp
        et_tmp=$(mktemp /tmp/etblocks_XXXXXX.txt)
        trap 'rm -f "$et_tmp"' RETURN
        curl -fsSL --max-time 30 https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt -o "$et_tmp"

        if ! grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' "$et_tmp"; then
          log "[ERROR] Emerging Threats blocklist download failed or invalid content."
        else
          run_cmd ipset flush et-blocks

          count=0; skipped=0
          while read -r ip; do
            # skip comments
            [[ "$ip" == \#* || -z "$ip" ]] && continue
            if ! [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$ ]]; then
              skipped=$((skipped+1)); continue
            fi
            if ! _blocklist_ip_is_safe "$ip"; then
              skipped=$((skipped+1)); continue
            fi
            ipset add et-blocks "$ip" || log "[WARN] Failed to add $ip to et-blocks ipset"
            count=$((count+1))
          done < "$et_tmp"
          log "Emerging Threats blocklist applied. Total IPs added: $count (skipped $skipped for self-safety)"
        fi

        rm -f "$et_tmp"
      fi
    fi

  else
    log "IP blocklists not enabled."
  fi
}


setup_patchme_purgeme() {
  log "Configuring PatchMe and PurgeMe cron jobs..."

  # Ensure crontab is available; install cron/cronie if missing
  if ! command -v crontab >/dev/null 2>&1; then
    case "$PKG_MGR" in
      apt)
        install_packages cron || true ;;
      dnf|yum|pacman|zypper)
        install_packages cronie || install_packages cron || true ;;
      *)
        log "[WARN] 'crontab' not found and package manager unknown; skipping PatchMe/PurgeMe setup." 
        return
        ;;
    esac
  fi

  # Remove existing PatchMe and PurgeMe jobs to prevent duplicates and build combined crontab
  local current_cron new_cron
  current_cron=$(crontab -l 2>/dev/null | grep -v 'PatchMe' | grep -v 'PurgeMe' || true)
  new_cron="$current_cron"

  # Validate schedules before embedding in crontab (guards config-file injection path)
  if [ "$ENABLE_PATCHME" = "yes" ]; then
    validate_cron_schedule "$PATCHME_SCHEDULE" || error "Invalid PATCHME_SCHEDULE: $PATCHME_SCHEDULE"
  fi
  if [ "$ENABLE_PURGEME" = "yes" ]; then
    validate_cron_schedule "$PURGEME_SCHEDULE" || error "Invalid PURGEME_SCHEDULE: $PURGEME_SCHEDULE"
  fi

  # PatchMe cron job (universal, from One-Liners repo)
  if [ "$ENABLE_PATCHME" = "yes" ]; then
    local patchme_cron="# PatchMe: System package updates and reboot (universal)"
    patchme_cron+=$'\n'"$PATCHME_SCHEDULE bash -c '\''[ -f /etc/os-release ] && . /etc/os-release && case \"\${ID,,}\" in ubuntu|debian|kali|parrot) apt-get update && apt-get upgrade -y ;; arch|blackarch) pacman -Syu --noconfirm ;; amzn) (command -v dnf && dnf -y upgrade || yum -y update) ;; fedora) dnf -y upgrade ;; centos|rhel) yum -y update ;; *) exit 1 ;; esac && reboot'\'''"
    new_cron=$(printf "%s\n%s\n" "$new_cron" "$patchme_cron")
  else
    log "PatchMe cron job not enabled."
  fi

  # PurgeMe cron job. Log truncation on a hardened server is anti-forensics,
  # so this is gated by --enable-redteam. Even then, we only rotate hotbox's
  # OWN log and known ephemeral debug logs (not auth.log/syslog/audit.log).
  if [ "$ENABLE_PURGEME" = "yes" ]; then
    if ! redteam_allowed "PurgeMe /var/log cleanup"; then
      log "PurgeMe requested but --enable-redteam not set; skipping (log truncation is anti-forensics)."
    else
      local purgeme_cron="# PurgeMe: rotate hotbox log + debug logs older than 7 days"
      purgeme_cron+=$'\n'"$PURGEME_SCHEDULE find /var/log/hotbox.log /var/log/hotbox-*.log -type f -mtime +7 -exec truncate -s 0 {} + > /var/log/log-cleanup.log 2>&1"
      new_cron=$(printf "%s\n%s\n" "$new_cron" "$purgeme_cron")
    fi
  else
    log "PurgeMe cron job not enabled."
  fi

  # NOTE: do NOT strip --c2-persist lines here. setup_patchme_purgeme owns
  # only its own PatchMe/PurgeMe entries; touching the c2-persist @reboot
  # entry written by setup_c2_persistence would silently destroy persistence
  # in a combined run (e.g. -ac -opsec with cron persistence selected).

  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would remove any existing PatchMe/PurgeMe cron jobs."
    echo "[DRY-RUN] New crontab would be:"
    printf "%s\n" "$new_cron"
  else
    printf "%s\n" "$new_cron" | crontab -
    if [ "$ENABLE_PATCHME" = "yes" ]; then log "PatchMe cron job added."; fi
    if [ "$ENABLE_PURGEME" = "yes" ]; then log "PurgeMe cron job added."; fi
  fi
}
 
# --- Advanced C2 Red Team Features ---

# 1. Domain Fronting (Nginx)
setup_domain_fronting() {
  if [ "$C2_DOMAIN_FRONTING" = "yes" ]; then
    redteam_allowed "domain fronting" || return 0
    install_packages nginx
    local conf="/etc/nginx/conf.d/fronting.conf"
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would write domain fronting nginx config to $conf"
    else
      cat > "$conf" <<EOF
server {
    listen 443 ssl;
    server_name $C2_FRONT_DOMAIN;
    ssl_certificate     $C2_TLS_CERT;
    ssl_certificate_key $C2_TLS_KEY;
    location / {
        proxy_pass http://127.0.0.1:$C2_PORT;
        proxy_set_header Host $C2_FRONT_DOMAIN;
        proxy_set_header X-Real-IP \$remote_addr;
    }
}
EOF
  safe_systemctl restart nginx
    fi
    log "Domain fronting enabled for $C2_FRONT_DOMAIN -> 127.0.0.1:$C2_PORT"
  fi
}

# 2. Proxy Relay (SOCKS/HTTP via socat)
setup_proxy_relay() {
  if [ "$C2_PROXY_RELAY" = "yes" ]; then
    if [ -z "${C2_PROXY_PORT:-}" ] || [ -z "${C2_PORT:-}" ]; then
      log "[WARN] C2_PROXY_PORT or C2_PORT is empty; skipping proxy relay."
      return
    fi
    install_packages socat
    # Respect C2_LOCALONLY: socat TCP-LISTEN without bind= listens on 0.0.0.0
    # which would defeat operator's loopback-only intent.
    local bind_addr="0.0.0.0"
    [ "${C2_LOCALONLY:-no}" = "yes" ] && bind_addr="127.0.0.1"
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would start socat relay TCP-LISTEN:$C2_PROXY_PORT (bind $bind_addr) -> 127.0.0.1:$C2_PORT"
    else
      nohup socat "TCP-LISTEN:${C2_PROXY_PORT},bind=${bind_addr},reuseaddr,fork" "TCP:127.0.0.1:${C2_PORT}" >/dev/null 2>&1 &
      local _pid=$!
      mkdir -p /var/run/hotbox 2>/dev/null || true
      echo "$_pid" > "/var/run/hotbox/c2-relay-${C2_PROXY_PORT}.pid" 2>/dev/null || true
    fi
    log "SOCKS/HTTP proxy relay enabled on ${bind_addr}:$C2_PROXY_PORT -> 127.0.0.1:$C2_PORT"
  fi
}

# 3. Advanced Process Hiding (LD_PRELOAD)
setup_ld_preload_hiding() {
  if [ "$C2_LD_PRELOAD_HIDE" = "yes" ]; then
    redteam_allowed "LD_PRELOAD process hiding" || return 0
    local sofile="/usr/local/lib/libhideproc.so"
    local src="${sofile}.c"
    local _hide_name="${C2_FAKE_PROCNAME:-c2}"
    # Restrict to safe characters before embedding in C string literal
    if [[ ! "$_hide_name" =~ ^[a-zA-Z0-9_-]+$ ]]; then
      error "C2_FAKE_PROCNAME must contain only alphanumeric characters, underscores, or hyphens"
    fi
    cat > "$src" <<EOF
#include <dirent.h>
#include <string.h>
#include <dlfcn.h>
typedef struct dirent *(*readdir_t)(DIR *);
readdir_t orig_readdir;
struct dirent *readdir(DIR *dirp) {
  if (!orig_readdir) orig_readdir = (readdir_t)dlsym(RTLD_NEXT, "readdir");
  struct dirent *d;
  while ((d = orig_readdir(dirp))) {
    if (strstr(d->d_name, "$_hide_name") == NULL) return d;
  }
  return NULL;
}
EOF
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would build $sofile and add to /etc/ld.so.preload"
    else
      gcc -shared -fPIC -o "$sofile" "$src" -ldl || true
      if [ -f "$sofile" ]; then
        if [ -f /etc/ld.so.preload ]; then
          if ! grep -qx "$sofile" /etc/ld.so.preload; then
            echo "$sofile" >> /etc/ld.so.preload
          fi
        else
          echo "$sofile" > /etc/ld.so.preload
        fi
      else
        log "[WARN] LD_PRELOAD shared library compilation failed; process hiding not enabled."
      fi
    fi
    log "LD_PRELOAD process hiding enabled for $C2_FAKE_PROCNAME."
  fi
}

# 4. Traffic Shaping/Throttling
setup_traffic_shaping() {
  if [ "$C2_TRAFFIC_SHAPING" = "yes" ]; then
    redteam_allowed "traffic shaping" || return 0
    # Ensure tc is available; install appropriate iproute package per distro
    if ! command -v tc >/dev/null 2>&1; then
      case "$PKG_MGR" in
        apt) install_packages iproute2 || true ;;
        dnf|yum) install_packages iproute || true ;;
        pacman) install_packages iproute2 || true ;;
        zypper) install_packages iproute2 || true ;;
        *) install_packages iproute2 || true ;;
      esac
    fi
    local iface
    iface=$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')
    iface=${iface:-eth0}
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would configure tc tbf on $iface at $C2_SHAPE_RATE"
    else
      if tc qdisc show dev "$iface" | grep -q 'tbf'; then
        tc qdisc replace dev "$iface" root tbf rate "$C2_SHAPE_RATE" burst 32kbit latency 400ms || true
      else
        tc qdisc add dev "$iface" root tbf rate "$C2_SHAPE_RATE" burst 32kbit latency 400ms || true
      fi
    fi
    log "Traffic shaping enabled: $C2_SHAPE_RATE on $iface."
  fi
}

# 5. Multi-Listener Support
setup_multi_listener() {
  if [ "$C2_MULTI_LISTENER" = "yes" ]; then
    if [ -z "${C2_PORT:-}" ] || [ -z "${C2_LISTENER_PORTS:-}" ]; then
      log "[WARN] C2_PORT or C2_LISTENER_PORTS empty; skipping multi-listener."
      return
    fi
    install_packages socat
    local bind_addr="0.0.0.0"
    [ "${C2_LOCALONLY:-no}" = "yes" ] && bind_addr="127.0.0.1"
    for port in $C2_LISTENER_PORTS; do
      if ! [[ "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
        log "[WARN] Skipping invalid listener port: $port"
        continue
      fi
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] Would start socat listener on ${bind_addr}:$port forwarding to $C2_PORT"
      else
        nohup socat "TCP-LISTEN:${port},bind=${bind_addr},reuseaddr,fork" "TCP:127.0.0.1:${C2_PORT}" >/dev/null 2>&1 &
        local _pid=$!
        mkdir -p /var/run/hotbox 2>/dev/null || true
        echo "$_pid" > "/var/run/hotbox/c2-listener-${port}.pid" 2>/dev/null || true
      fi
      log "Additional C2 listener started on ${bind_addr}:$port -> $C2_PORT"
    done
  fi
}

# 6. Real SSL Certs (ACME)
setup_acme_cert() {
  if [ "$C2_ACME_CERT" = "yes" ]; then
    install_packages certbot
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would obtain ACME cert for $C2_ACME_DOMAIN and set C2_TLS_CERT/KEY"
    else
      certbot certonly --standalone -d "$C2_ACME_DOMAIN" --register-unsafely-without-email --agree-tos --non-interactive
      C2_TLS_CERT="/etc/letsencrypt/live/$C2_ACME_DOMAIN/fullchain.pem"
      C2_TLS_KEY="/etc/letsencrypt/live/$C2_ACME_DOMAIN/privkey.pem"
    fi
    log "ACME/Let's Encrypt cert obtained for $C2_ACME_DOMAIN."
  fi
}

# 7. Remote Logging/Alerting.
# Defaults to TCP forwarding (@@) for reliability + integrity; set
# C2_LOG_REMOTE_PROTO=udp to fall back to legacy UDP syslog (unauth,
# unencrypted, spoofable; not recommended).
setup_remote_logging() {
  if [ "$C2_REMOTE_LOGGING" = "yes" ]; then
    local rhost="$C2_LOG_REMOTE_HOST"
    local rport="$C2_LOG_REMOTE_PORT"
    local rproto="${C2_LOG_REMOTE_PROTO:-tcp}"
    # Validate to prevent newline injection into rsyslog.conf
    if [[ ! "$rhost" =~ ^[a-zA-Z0-9._-]+$ ]]; then
      error "C2_LOG_REMOTE_HOST contains invalid characters: $rhost"
    fi
    if [[ ! "$rport" =~ ^[0-9]+$ ]] || (( rport < 1 || rport > 65535 )); then
      error "C2_LOG_REMOTE_PORT must be a number 1-65535: $rport"
    fi
    local _sigil
    case "$rproto" in
      tcp) _sigil="@@" ;;
      udp) _sigil="@";  log "[WARN] Using UDP syslog forwarding: cleartext, unauth, spoofable." ;;
      *)   error "C2_LOG_REMOTE_PROTO must be 'tcp' or 'udp'; got: $rproto" ;;
    esac
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would append '*.* ${_sigil}${rhost}:$rport' to /etc/rsyslog.conf and restart rsyslog"
    else
      local _fwd_rule="*.* ${_sigil}${rhost}:${rport}"
      if ! grep -qF "$_fwd_rule" /etc/rsyslog.conf 2>/dev/null; then
        echo "$_fwd_rule" >> /etc/rsyslog.conf
      fi
      safe_systemctl restart rsyslog || true
    fi
    log "Remote syslog forwarding enabled to $rhost:$rport ($rproto)."
  fi
}

# 8. Stager/Dropper Hosting
setup_stager_hosting() {
  if [ "$C2_STAGER_HOSTING" = "yes" ]; then
    redteam_allowed "stager hosting" || return 0
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would create /var/www/html/stagers and copy $(basename "$C2_STAGER_FILE")"
    else
      mkdir -p /var/www/html/stagers
      cp "$C2_STAGER_FILE" /var/www/html/stagers/
    fi
    log "Stager hosted at /stagers/$(basename "$C2_STAGER_FILE")"
  fi
}

# --- C2 Feature Implementations ---

# 1. Port randomization
# Uses shuf (unbiased, supports ranges > 32767) and retries on in-use ports
# so randomization doesn't pick a port already bound by another service.
randomize_c2_port() {
  if [ "$C2_RANDOMIZE_PORT" != "yes" ]; then
    return
  fi
  local min=${C2_PORT_MIN:-1024}
  local max=${C2_PORT_MAX:-65535}
  if [ "$min" -gt "$max" ]; then
    error "C2 port randomization range invalid: min ($min) > max ($max)."
  fi
  if ! command -v shuf >/dev/null 2>&1; then
    # Fallback: \$RANDOM is biased and capped at 32767, but better than failing.
    log "[WARN] shuf not found; falling back to \$RANDOM (biased) for port randomization."
    C2_PORT=$((RANDOM % (max - min + 1) + min))
    log "C2 port randomized to $C2_PORT"
    return
  fi
  local attempt=0
  local original_port="$C2_PORT"
  while [ "$attempt" -lt 50 ]; do
    C2_PORT=$(shuf -i "${min}-${max}" -n 1)
    if ! is_port_in_use "$C2_PORT"; then
      log "C2 port randomized to $C2_PORT"
      return
    fi
    attempt=$((attempt+1))
  done
  C2_PORT="$original_port"
  log "[WARN] Could not find a free random C2 port in $min-$max after 50 attempts; keeping configured port $C2_PORT."
}

# 2. Port knocking (simple knockd integration)
setup_port_knocking() {
  if [ "$C2_PORTKNOCKING" != "yes" ]; then
    return
  fi
  # Strip whitespace and validate: must be N>=2 comma-separated ports 1-65535.
  local knock_seq="${C2_KNOCK_SEQUENCE// /}"
  if ! [[ "$knock_seq" =~ ^[0-9]+(,[0-9]+)+$ ]]; then
    log "[WARN] C2_KNOCK_SEQUENCE invalid (need comma-separated ports, e.g. 1234,2345,3456); skipping port knocking."
    return
  fi
  case "$PKG_MGR" in
    apt)     install_packages knockd ;;
    dnf|yum) install_packages epel-release 2>/dev/null || true; install_packages knock-server 2>/dev/null || install_packages knockd 2>/dev/null || true ;;
    *)       install_packages knockd 2>/dev/null || true ;;
  esac
  local knockd_conf="/etc/knockd.conf"
  local close_seq
  close_seq=$(awk -F, 'BEGIN{}{for(i=NF;i>=1;i--) printf "%s%s", $i, (i>1?",":"\n")}' <<<"$knock_seq")
  backup_file "$knockd_conf"
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would write knockd config to $knockd_conf with sequence $knock_seq (close: $close_seq)"
  else
    cat > "$knockd_conf" <<EOF
[openC2]
    sequence    = $knock_seq
    seq_timeout = 5
    command     = iptables -I INPUT -p tcp --dport $C2_PORT -j ACCEPT
    tcpflags    = syn
[closeC2]
    sequence    = $close_seq
    seq_timeout = 5
    command     = iptables -D INPUT -p tcp --dport $C2_PORT -j ACCEPT
    tcpflags    = syn
EOF
    enable_and_start_service knockd
  fi
  log "Port knocking enabled for C2 port $C2_PORT (sequence: $knock_seq)"
}

# 3. Process obfuscation (rename process in /proc/self/comm)
obfuscate_c2_process() {
  if [ "$C2_OBFUSCATE_PROCESS" = "yes" ] && [ -n "${C2_FAKE_PROCNAME:-}" ]; then
    redteam_allowed "process name obfuscation" || return 0
    echo "$C2_FAKE_PROCNAME" > /proc/self/comm 2>/dev/null || true
    log "Process name obfuscated to $C2_FAKE_PROCNAME (note: only works for some binaries)"
  fi
}

# 4. Egress filtering (block all outbound except established + DNS + loopback).
# DNS is restricted to configured resolvers (EGRESS_DNS_RESOLVERS, space-separated
# IPs). Default: Cloudflare 1.1.1.1 + Quad9 9.9.9.9; same as the DNS-security
# module defaults. Allowing DNS to arbitrary destinations enables trivial
# DNS-tunnel exfiltration for any implant that lands on the host.
setup_egress_filtering() {
  if [ "$C2_EGRESS_FILTER" = "yes" ]; then
    local resolvers="${EGRESS_DNS_RESOLVERS:-1.1.1.1 1.0.0.1 9.9.9.9 149.112.112.112}"
    if [ "$FIREWALL_BACKEND" = "iptables" ]; then
      run_cmd iptables -P OUTPUT DROP
      run_cmd iptables -A OUTPUT -o lo -j ACCEPT
      run_cmd iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
      local r
      for r in $resolvers; do
        if [[ "$r" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
          run_cmd iptables -A OUTPUT -p udp -d "$r" --dport 53 -j ACCEPT
          run_cmd iptables -A OUTPUT -p tcp -d "$r" --dport 53 -j ACCEPT
        fi
      done
      log "Egress filtering enabled (outbound: established + loopback + DNS to allowlist [$resolvers])."
    elif [ "$FIREWALL_BACKEND" = "ufw" ]; then
      run_cmd ufw default deny outgoing
      local r
      for r in $resolvers; do
        if [[ "$r" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
          run_cmd ufw allow out to "$r" port 53 proto udp
          run_cmd ufw allow out to "$r" port 53 proto tcp
        fi
      done
      log "Egress filtering enabled (outbound: DNS to allowlist [$resolvers])."
    fi
  fi
}

# 5. Log suppression (disable syslog for C2 port/process)
setup_log_suppression() {
  if [ "$C2_SUPPRESS_LOGS" = "yes" ]; then
    redteam_allowed "log suppression" || return 0
    local dropfile="/etc/rsyslog.d/99-hotbox-c2-$C2_PORT.conf"
    local line=':msg, contains, "/'$C2_PORT'" ~'
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would write $dropfile with: $line"
    else
      mkdir -p /etc/rsyslog.d
      echo "$line" > "$dropfile"
  safe_systemctl restart rsyslog || true
    fi
    log "Log suppression for C2 port $C2_PORT enabled via $dropfile."
  fi
}

# 6. Persistence (systemd or cron)
# The persistence unit re-invokes this script with --c2-persist; that flag is
# handled at the very top of main() and runs /etc/hotbox/c2-persist.sh if present.
setup_c2_persistence() {
  if [ "$C2_PERSISTENCE" != "yes" ]; then
    return
  fi
  # Resolve script path and copy it to a root-only location so boot-time
  # re-execution does not run whatever bytes happen to sit at $0 (which may
  # be a non-root-owned path like /tmp/hotbox.sh or /home/user/hotbox.sh).
  local src self
  src=$(readlink -f "$0" 2>/dev/null || echo "$0")
  self="/usr/local/sbin/hotbox"
  if [ "$DRY_RUN" -eq 0 ]; then
    if [ ! -f "$self" ] || ! cmp -s "$src" "$self" 2>/dev/null; then
      install -m 0755 -o root -g root "$src" "$self" 2>/dev/null || cp -a "$src" "$self"
      chown root:root "$self" 2>/dev/null || true
      chmod 0755 "$self" 2>/dev/null || true
    fi
  fi
  # Refuse to enable persistence off a non-root-owned executable.
  if [ "$DRY_RUN" -eq 0 ]; then
    local self_owner self_mode
    self_owner=$(stat -c '%u' "$self" 2>/dev/null || echo -1)
    self_mode=$(stat -c '%a' "$self" 2>/dev/null || echo 777)
    if [ "$self_owner" != "0" ]; then
      log "[ERROR] refuse to enable C2 persistence: $self is not root-owned (owner=$self_owner)"
      return 1
    fi
    case "$self_mode" in
      *[2367])
        log "[ERROR] refuse to enable C2 persistence: $self is writable by group/other (mode=$self_mode)"
        return 1 ;;
    esac
  fi
  # Validate C2_USER to prevent unit-file injection
  local c2u="${C2_USER:-root}"
  if [[ ! "$c2u" =~ ^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$ ]]; then
    log "[ERROR] C2_USER contains invalid characters; refusing to write systemd unit"
    return 1
  fi

  if [ "$C2_PERSIST_METHOD" = "systemd" ]; then
    local svc="c2-persist.service"
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would write /etc/systemd/system/$svc invoking $self --c2-persist"
    else
      cat > "/etc/systemd/system/$svc" <<EOF
[Unit]
Description=Hotbox C2 Persistence Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/bin/bash $self --c2-persist
Restart=on-failure
RestartSec=5
User=${c2u}
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
EOF
      chmod 0644 "/etc/systemd/system/$svc"
      safe_systemctl daemon-reload
      safe_systemctl enable "$svc"
    fi
    log "C2 persistence enabled via systemd (unit: $svc, ExecStart=$self)."
  else
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would remove any existing --c2-persist @reboot line and add: @reboot /bin/bash $self --c2-persist"
    else
      # Ensure idempotency: remove any existing --c2-persist @reboot line before adding
      if crontab -l 2>/dev/null | grep -q -- "--c2-persist"; then
        crontab -l 2>/dev/null | grep -v -- "--c2-persist" | crontab - || true
      fi
      (crontab -l 2>/dev/null; echo "@reboot /bin/bash $self --c2-persist") | crontab -
    fi
    log "C2 persistence enabled via cron @reboot (path: $self)."
  fi
  # The persistence unit re-invokes hotbox.sh with --c2-persist, which execs
  # /etc/hotbox/c2-persist.sh. Warn loudly if the hook is missing so the
  # operator knows persistence is wired up but won't actually do anything
  # until they author the hook (e.g. a script that starts their C2 listener).
  if [ ! -x /etc/hotbox/c2-persist.sh ]; then
    log "[WARN] C2 persistence wired up, but /etc/hotbox/c2-persist.sh does not exist or is not executable."
    log "[WARN] Create it with the command(s) to start your C2 listener, then 'chmod +x /etc/hotbox/c2-persist.sh'."
  fi
}

# 7. Dedicated user
setup_c2_user() {
  if [ "$C2_DEDICATED_USER" = "yes" ] && [ -n "${C2_USER:-}" ]; then
    if ! id "$C2_USER" &>/dev/null; then
      useradd -m -s /bin/bash "$C2_USER"
      log "Created dedicated user $C2_USER for C2."
    fi
  fi
}

# 8. TLS for C2 (generate self-signed if needed)
setup_c2_tls() {
  if [ "$C2_TLS" = "yes" ]; then
    local cert_path="$C2_TLS_CERT"
    local key_path="$C2_TLS_KEY"
    if [ -z "$cert_path" ] || [ -z "$key_path" ]; then
      cert_path="/etc/ssl/c2/server.crt"
      key_path="/etc/ssl/c2/server.key"
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] Would create self-signed C2 cert/key at /etc/ssl/c2"
      else
        mkdir -p /etc/ssl/c2
        chmod 0755 /etc/ssl/c2
        local _c2_hn
        _c2_hn=$(hostname 2>/dev/null || echo "localhost")
        (
          umask 0077
          openssl req -newkey rsa:4096 -nodes \
            -keyout "$key_path" -x509 -days 365 -out "$cert_path" \
            -subj "/CN=${_c2_hn}" \
            -addext "subjectAltName=DNS:${_c2_hn},DNS:localhost,IP:127.0.0.1"
        )
        chmod 0600 "$key_path" 2>/dev/null || true
        chmod 0644 "$cert_path" 2>/dev/null || true
      fi
      log "Generated self-signed TLS cert for C2 at $cert_path (key mode 0600)"
    fi
    # Integration with C2 service would use $cert_path and $key_path
  fi
}

# 9. Reverse proxy (nginx as reverse proxy for C2)
setup_c2_reverse_proxy() {
  if [ "$C2_REVERSE_PROXY" = "yes" ]; then
    install_packages nginx
    local conf="/etc/nginx/conf.d/c2_proxy.conf"
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would write nginx reverse proxy config to $conf"
    else
      cat > "$conf" <<EOF
server {
    listen $C2_PROXY_PORT;
    location / {
        proxy_pass http://127.0.0.1:$C2_PROXY_BACKEND_PORT;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
    }
}
EOF
  safe_systemctl restart nginx
    fi
    log "Reverse proxy for C2 enabled on port $C2_PROXY_PORT -> $C2_PROXY_BACKEND_PORT"
  fi
}

# 10. Health check endpoint (simple file or HTTP response)
setup_c2_healthcheck() {
  if [ "$C2_HEALTHCHECK" = "yes" ]; then
    local path="${C2_HEALTHCHECK_PATH:-/healthz}"
    if [ "$C2_REVERSE_PROXY" = "yes" ]; then
      # Add to nginx reverse proxy
      local conf="/etc/nginx/conf.d/c2_proxy.conf"
      if [ -f "$conf" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
          echo "[DRY-RUN] Would add location $path to $conf and restart nginx"
        else
          if ! grep -q "location $path" "$conf"; then
            sed -i "/server {/a \\    location $path { return 200 'OK'; add_header Content-Type text/plain; }" "$conf"
          fi
          safe_systemctl restart nginx
        fi
        log "Health check endpoint $path added to C2 reverse proxy."
      fi
    else
      # Standalone: create a simple HTTP server (Python)
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] Would start a temporary python3 http.server on 127.0.0.1:8888"
      else
        nohup python3 -m http.server --bind 127.0.0.1 --directory /tmp 8888 &>/dev/null &
      fi
      log "Standalone health check HTTP server started on 127.0.0.1:8888 (dummy for $path)"
    fi
  fi
}

# 11. Dynamic port forwarding (iptables based)
setup_c2_dynamic_portfwd() {
  if [ "$C2_DYNAMIC_PORTFWD" = "yes" ]; then
    # Add a comment to allow idempotent removal and prevent duplicates
    local comment="HOTBOX-C2-DNAT-$C2_PORT"
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] Would ensure DNAT PREROUTING rule from $C2_PORTFWD_SRC to $C2_PORTFWD_DEST for dport $C2_PORT with comment $comment"
    else
      if ! iptables -t nat -C PREROUTING -s "$C2_PORTFWD_SRC" -p tcp --dport "$C2_PORT" -m comment --comment "$comment" -j DNAT --to-destination "$C2_PORTFWD_DEST" 2>/dev/null; then
        run_cmd iptables -t nat -A PREROUTING -s "$C2_PORTFWD_SRC" -p tcp --dport "$C2_PORT" -m comment --comment "$comment" -j DNAT --to-destination "$C2_PORTFWD_DEST"
      else
        log "DNAT rule already present for $C2_PORTFWD_SRC -> $C2_PORTFWD_DEST via $C2_PORT"
      fi
    fi
    log "Dynamic port forwarding enabled: $C2_PORTFWD_SRC -> $C2_PORTFWD_DEST via $C2_PORT"
  fi
}

#############################################
# Post-run summary of services and ports
#############################################
print_hardening_summary() {
  # Uses only flag variables; does not probe the live system (that's run_audit).
  local _on="[+]" _off="[-]"
  local _w=22  # label column width

  _hrow() {
    # _hrow <status> <label> [detail]
    local icon="$1" label="$2" detail="${3:-}"
    if [ -n "$detail" ]; then
      printf "  %s  %-${_w}s  %s\n" "$icon" "$label" "$detail"
    else
      printf "  %s  %s\n" "$icon" "$label"
    fi
  }

  echo ""
  echo "╔══════════════════════════════════════════════════════════════╗"
  printf  "║  %-60s  ║\n" "Hotbox Build Complete | Hardening Status"
  echo "╚══════════════════════════════════════════════════════════════╝"
  echo ""

  # ── Core protection ───────────────────────────────────────────────
  echo "  ── Core Protection ──────────────────────────────────────────"
  _hrow "$_on"  "Firewall"            "${FIREWALL_BACKEND:-iptables} | IPv6: ${IPV6_ENABLED:-yes}"
  _hrow "$_on"  "SSH restriction"     "from ${SSH_ALLOWED_IP:-0.0.0.0/0} | port ${SSH_PORT:-22}"
  if [ "${SKIP_GLOBALS:-0}" = "0" ]; then
    _hrow "$_on"  "fail2ban"          "ban ${FAIL2BAN_BANTIME}s | max ${FAIL2BAN_MAXRETRY} retries"
  else
    _hrow "$_off" "fail2ban"          "skipped (--harden-only)"
  fi
  if [ "${ENABLE_AUDITD:-no}" = "yes" ]; then
    _hrow "$_on"  "auditd"            "rules in /etc/audit/rules.d/99-hotbox.rules"
  else
    _hrow "$_off" "auditd"            "disabled"
  fi
  if [ "${ENABLE_TMP_HARDEN:-no}" = "yes" ]; then
    _hrow "$_on"  "/tmp hardening"    "noexec,nosuid,nodev"
  else
    _hrow "$_off" "/tmp hardening"    "disabled"
  fi
  if [ "${ENABLE_BLOCKLISTS:-no}" = "yes" ]; then
    local _bl_detail=""
    [ "${ENABLE_SPAMHAUS:-no}" = "yes" ] && _bl_detail+="Spamhaus "
    [ "${ENABLE_ETBLOCKS:-no}" = "yes" ] && _bl_detail+="EmergingThreats"
    _hrow "$_on"  "IP blocklists"     "${_bl_detail:-custom}"
  else
    _hrow "$_off" "IP blocklists"     "disabled"
  fi
  echo ""

  # ── System hardening ──────────────────────────────────────────────
  echo "  ── System Hardening ─────────────────────────────────────────"
  if [ "${ENABLE_KERNEL_HARDENING:-no}" = "yes" ]; then
    _hrow "$_on"  "Kernel sysctl"     "ASLR, syncookies, rp_filter, dmesg_restrict, protected links"
  else
    _hrow "$_off" "Kernel sysctl"     "disabled"
  fi
  if [ "${ENABLE_MAC:-no}" = "yes" ]; then
    _hrow "$_on"  "MAC enforcement"   "AppArmor / SELinux (enforcing)"
  else
    _hrow "$_off" "MAC enforcement"   "disabled"
  fi
  if [ "${ENABLE_ACCOUNT_HARDENING:-no}" = "yes" ]; then
    _hrow "$_on"  "Account hardening" "pwquality, PASS_MAX_DAYS=90, pam_faillock deny=5"
  else
    _hrow "$_off" "Account hardening" "disabled"
  fi
  if [ "${ENABLE_AIDE:-no}" = "yes" ]; then
    _hrow "$_on"  "AIDE (FIM)"        "baseline initialized | weekly integrity check cron"
  else
    _hrow "$_off" "AIDE (FIM)"        "disabled"
  fi
  if [ "${ENABLE_ROOTKIT_SCANNER:-no}" = "yes" ]; then
    _hrow "$_on"  "rkhunter"          "installed | weekly scan cron"
  else
    _hrow "$_off" "rkhunter"          "disabled"
  fi
  if [ "${ENABLE_AUTO_UPDATES:-no}" = "yes" ]; then
    _hrow "$_on"  "Auto updates"      "unattended-upgrades / dnf-automatic"
  else
    _hrow "$_off" "Auto updates"      "disabled"
  fi
  if [ "${ENABLE_SUDO_HARDENING:-no}" = "yes" ]; then
    _hrow "$_on"  "sudo hardening"    "env_reset, I/O logging, timestamp=5m (/etc/sudoers.d/99-hotbox-hardened)"
  else
    _hrow "$_off" "sudo hardening"    "disabled"
  fi
  if [ "${ENABLE_PACKAGE_INTEGRITY:-no}" = "yes" ]; then
    case "$PKG_MGR" in
      apt)     _hrow "$_on" "Package integrity" "AllowUnauthenticated=false, InsecureRepositories=false" ;;
      dnf|yum) _hrow "$_on" "Package integrity" "gpgcheck=1, localpkg_gpgcheck=1" ;;
      pacman)  _hrow "$_on" "Package integrity" "SigLevel=Required DatabaseOptional" ;;
      *)       _hrow "$_on" "Package integrity" "applied" ;;
    esac
  else
    _hrow "$_off" "Package integrity" "disabled"
  fi
  echo ""

  # ── Time & Name services ──────────────────────────────────────────
  echo "  ── Time & Name Services ─────────────────────────────────────"
  if [ "${ENABLE_NTP_HARDENING:-no}" = "yes" ]; then
    _hrow "$_on"  "NTP (chrony)"      "minsources=2, makestep, cmdallow=localhost-only"
  else
    _hrow "$_off" "NTP (chrony)"      "disabled (system default NTP in use)"
  fi
  if [ "${ENABLE_DNS_SECURITY:-no}" = "yes" ]; then
    case "${DNS_MODE:-stub}" in
      stub)    _hrow "$_on" "DNS security"  "systemd-resolved: DoT + DNSSEC (Cloudflare/Quad9)" ;;
      unbound) _hrow "$_on" "DNS security"  "unbound: DNSSEC-validating resolver, DoT upstream, resolv.conf locked" ;;
      *)       _hrow "$_on" "DNS security"  "mode: ${DNS_MODE:-unknown}" ;;
    esac
  else
    _hrow "$_off" "DNS security"      "disabled (plaintext DNS in use)"
  fi
  echo ""

  # ── Network & Auth ────────────────────────────────────────────────
  echo "  ── Network & Authentication ─────────────────────────────────"
  if [ "${ENABLE_WIREGUARD:-no}" = "yes" ]; then
    _hrow "$_on"  "WireGuard VPN"     "interface ${WG_INTERFACE:-wg0} | ${WG_NETWORK:-10.0.0.1/24} | port ${WG_PORT:-51820}"
  else
    _hrow "$_off" "WireGuard VPN"     "disabled"
  fi
  if [ "${ENABLE_SSH_2FA:-no}" = "yes" ]; then
    _hrow "$_on"  "SSH 2FA (TOTP)"    "pam_google_authenticator (users must run google-authenticator)"
  else
    _hrow "$_off" "SSH 2FA (TOTP)"    "disabled"
  fi
  if [ "${ENABLE_SSH_CA:-no}" = "yes" ]; then
    _hrow "$_on"  "SSH CA"            "CA key: ${SSH_CA_DIR:-/etc/ssh/ca}/ca_key | sign: hotbox-ssh-sign <user> <pubkey>"
  else
    _hrow "$_off" "SSH CA"            "disabled (authorized_keys auth only)"
  fi
  echo ""

  # ── Cloud & Containers ────────────────────────────────────────────
  echo "  ── Cloud & Containers ───────────────────────────────────────"
  if [ "${ENABLE_CLOUD_HARDENING:-no}" = "yes" ]; then
    _hrow "$_on"  "Cloud metadata"    "IMDS blocked for non-root | provider: ${CLOUD_PROVIDER:-auto}"
  else
    _hrow "$_off" "Cloud metadata"    "disabled"
  fi
  if [ "${ENABLE_CONTAINER_HARDENING:-no}" = "yes" ]; then
    _hrow "$_on"  "Docker hardening"  "icc=false, userns-remap=default, no-new-privileges, log-driver=journald"
  else
    _hrow "$_off" "Docker hardening"  "disabled"
  fi
  echo ""

  # ── Intrusion detection & WAF ─────────────────────────────────────
  echo "  ── Detection & Response ─────────────────────────────────────"
  if [ "${ENABLE_SURICATA:-no}" = "yes" ]; then
    _hrow "$_on"  "Suricata IDS"      "community ruleset | weekly suricata-update cron"
  else
    _hrow "$_off" "Suricata IDS"      "disabled"
  fi
  if [ "${ENABLE_MODSECURITY:-no}" = "yes" ]; then
    _hrow "$_on"  "ModSecurity WAF"   "OWASP CRS | mode: ${MODSEC_ENFORCEMENT_MODE:-DetectionOnly}"
  else
    _hrow "$_off" "ModSecurity WAF"   "disabled"
  fi
  if [ "${ENABLE_USB_CONTROL:-no}" = "yes" ]; then
    _hrow "$_on"  "USB control"       "usbguard | policy: ${USB_POLICY:-allow-hid-block-storage}"
  else
    _hrow "$_off" "USB control"       "disabled"
  fi
  if [ "${ENABLE_LYNIS:-no}" = "yes" ]; then
    _hrow "$_on"  "Lynis audit"       "report: /var/log/hotbox-lynis.log"
  else
    _hrow "$_off" "Lynis audit"       "disabled"
  fi
  if [ "${ENABLE_SCHEDULED_AUDIT:-no}" = "yes" ]; then
    _hrow "$_on"  "Scheduled audit"   "${AUDIT_SCHEDULE:-0 6 * * 1} | report -> ${AUDIT_EMAIL:-root}"
  else
    _hrow "$_off" "Scheduled audit"   "disabled"
  fi
  echo ""

  # ── OpSec ─────────────────────────────────────────────────────────
  if [ "${ENABLE_PATCHME:-no}" = "yes" ] || [ "${ENABLE_PURGEME:-no}" = "yes" ]; then
    echo "  ── OpSec ────────────────────────────────────────────────────"
    if [ "${ENABLE_PATCHME:-no}" = "yes" ]; then
      _hrow "$_on"  "PatchMe"         "cron: ${PATCHME_SCHEDULE}"
    fi
    if [ "${ENABLE_PURGEME:-no}" = "yes" ]; then
      _hrow "$_on"  "PurgeMe"         "cron: ${PURGEME_SCHEDULE}"
    fi
    echo ""
  fi

  # ── Web stack (conditionally printed) ────────────────────────────
  if [[ "${SERVER_MODE:-}" == "web" || "${SERVER_MODE:-}" == "both" ]]; then
    echo "  ── Web Stack ────────────────────────────────────────────────"
    [ "${INSTALL_NGINX:-no}"  = "yes" ] && _hrow "$_on" "nginx"  "HTTP + HTTPS"
    [ "${INSTALL_APACHE:-no}" = "yes" ] && _hrow "$_on" "Apache" "HTTP + HTTPS"
    echo ""
  fi

  # ── Legend ────────────────────────────────────────────────────────
  echo "  [+] applied / enabled    [-] skipped / disabled"
  echo "  Run 'hotbox --audit' at any time to verify live state."
  echo "────────────────────────────────────────────────────────────────"
  echo ""
}

summarize_services_ports() {
  echo
  echo "================ Hotbox Summary ================"
  echo "Mode: ${SERVER_MODE:-unknown} | Firewall: ${FIREWALL_BACKEND:-iptables} | IPv6: ${IPV6_ENABLED:-yes}"
  echo "SSH access allowed from: ${SSH_ALLOWED_IP:-0.0.0.0/0}"

  # Best-effort server IP/FQDN for URLs; allow override and prefer public IPv4
  local SERVER_IP SERVER_HOST SERVER_HOST_OVERRIDE
  SERVER_HOST_OVERRIDE="${SUMMARY_HOST_OVERRIDE:-${SUMMARY_HOST:-}}"

  # Collect candidate IPs from hostname -I
  local ips best_ip
  ips=$(hostname -I 2>/dev/null | tr ' ' '\n' | sed '/^$/d') || true

  # Choose first non-RFC1918/non-link-local IPv4 if available
  best_ip=""
  while read -r ip; do
    if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
      case "$ip" in
        10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*|127.*|169.254.*) : ;;
        *) best_ip="$ip"; break ;;
      esac
    fi
  done <<< "$ips"

  # Fallback to first IP if no public IPv4 found
  if [ -z "$best_ip" ]; then
    best_ip=$(echo "$ips" | head -n1)
  fi
  SERVER_IP=${best_ip:-127.0.0.1}

  if [ -n "$SERVER_HOST_OVERRIDE" ]; then
    SERVER_HOST="$SERVER_HOST_OVERRIDE"
  elif [ "${SUMMARY_USE_FQDN:-no}" = "yes" ]; then
    SERVER_HOST=$(hostname -f 2>/dev/null || true)
    if [ -z "$SERVER_HOST" ] || [[ "$SERVER_HOST" != *.* ]]; then
      SERVER_HOST="$SERVER_IP"
    fi
  else
    SERVER_HOST="$SERVER_IP"
  fi

  echo "-- Web endpoints (selected) --"
  if [[ "${SERVER_MODE:-}" == "web" || "${SERVER_MODE:-}" == "both" ]]; then
    if [ "${INSTALL_NGINX:-no}" = "yes" ]; then
      echo "Nginx: http://$SERVER_HOST/"
      echo "Nginx: https://$SERVER_HOST/"
    fi
    if [ "${INSTALL_APACHE:-no}" = "yes" ]; then
      # If both nginx and apache were selected, Apache was moved to 8080
      if [ "${INSTALL_NGINX:-no}" = "yes" ]; then
        echo "Apache: http://$SERVER_HOST:8080/"
      else
        if [ "${APACHE_MOVED_TO_8080:-no}" = "yes" ]; then
          echo "Apache: http://$SERVER_HOST:8080/"
        else
          echo "Apache: http://$SERVER_HOST/"
          echo "Apache: https://$SERVER_HOST/"
        fi
      fi
    fi
  fi

  echo "-- C2 endpoints (selected) --"
  if [[ "${SERVER_MODE:-}" == "c2" || "${SERVER_MODE:-}" == "both" ]]; then
  local c2_host
  if [ "${C2_LOCALONLY:-no}" = "yes" ]; then c2_host="127.0.0.1"; else c2_host="$SERVER_HOST"; fi
    echo "C2 TCP: tcp://$c2_host:${C2_PORT:-unset}"

    if [ "${C2_REVERSE_PROXY:-no}" = "yes" ]; then
      echo "C2 reverse proxy: http://$SERVER_HOST:${C2_PROXY_PORT:-unset}/ -> 127.0.0.1:${C2_PROXY_BACKEND_PORT:-unset}"
    fi
    if [ "${C2_DOMAIN_FRONTING:-no}" = "yes" ]; then
      echo "C2 domain fronting: https://${C2_FRONT_DOMAIN:-unset}/ (443 -> 127.0.0.1:${C2_PORT:-unset})"
    fi
    if [ "${C2_PROXY_RELAY:-no}" = "yes" ]; then
      echo "C2 proxy relay: tcp://$SERVER_HOST:${C2_PROXY_PORT:-unset} -> 127.0.0.1:${C2_PORT:-unset}"
    fi
    if [ "${C2_MULTI_LISTENER:-no}" = "yes" ] && [ -n "${C2_LISTENER_PORTS:-}" ]; then
      echo "C2 extra listeners: ${C2_LISTENER_PORTS}"
    fi
    if [ "${C2_HEALTHCHECK:-no}" = "yes" ]; then
      if [ "${C2_REVERSE_PROXY:-no}" = "yes" ]; then
        echo "C2 healthcheck: http://$SERVER_HOST:${C2_PROXY_PORT:-unset}${C2_HEALTHCHECK_PATH:-/healthz}"
      else
        echo "C2 healthcheck: http://127.0.0.1:8888${C2_HEALTHCHECK_PATH:-/healthz} (standalone)"
      fi
    fi
  fi

  echo "================================================"

  # Compact ASCII table view for quick scanning
  echo
  printf "%-18s | %-40s\n" "Service" "Endpoint(s)"
  printf "%-18s-+-%-40s\n" "------------------" "----------------------------------------"
  if [[ "${SERVER_MODE:-}" == "web" || "${SERVER_MODE:-}" == "both" ]]; then
    if [ "${INSTALL_NGINX:-no}" = "yes" ]; then
      printf "%-18s | %s\n" "Nginx" "http://$SERVER_HOST/  https://$SERVER_HOST/"
    fi
    if [ "${INSTALL_APACHE:-no}" = "yes" ]; then
      if [ "${INSTALL_NGINX:-no}" = "yes" ]; then
        printf "%-18s | %s\n" "Apache" "http://$SERVER_HOST:8080/"
      else
        printf "%-18s | %s\n" "Apache" "http://$SERVER_HOST/  https://$SERVER_HOST/"
      fi
    fi
  fi
  if [[ "${SERVER_MODE:-}" == "c2" || "${SERVER_MODE:-}" == "both" ]]; then
    local _c2_host
    if [ "${C2_LOCALONLY:-no}" = "yes" ]; then _c2_host="127.0.0.1"; else _c2_host="$SERVER_HOST"; fi
    printf "%-18s | %s\n" "C2 TCP" "tcp://$_c2_host:${C2_PORT:-unset}"
    if [ "${C2_REVERSE_PROXY:-no}" = "yes" ]; then
      printf "%-18s | %s\n" "C2 reverse proxy" "http://$SERVER_HOST:${C2_PROXY_PORT:-unset}/ -> 127.0.0.1:${C2_PROXY_BACKEND_PORT:-unset}"
    fi
    if [ "${C2_DOMAIN_FRONTING:-no}" = "yes" ]; then
      printf "%-18s | %s\n" "C2 fronting" "https://${C2_FRONT_DOMAIN:-unset}/ (443 -> 127.0.0.1:${C2_PORT:-unset})"
    fi
    if [ "${C2_PROXY_RELAY:-no}" = "yes" ]; then
      printf "%-18s | %s\n" "C2 proxy relay" "tcp://$SERVER_HOST:${C2_PROXY_PORT:-unset} -> 127.0.0.1:${C2_PORT:-unset}"
    fi
    if [ "${C2_MULTI_LISTENER:-no}" = "yes" ] && [ -n "${C2_LISTENER_PORTS:-}" ]; then
      printf "%-18s | %s\n" "C2 extra listeners" "${C2_LISTENER_PORTS}"
    fi
    if [ "${C2_HEALTHCHECK:-no}" = "yes" ]; then
      if [ "${C2_REVERSE_PROXY:-no}" = "yes" ]; then
        printf "%-18s | %s\n" "C2 healthcheck" "http://$SERVER_HOST:${C2_PROXY_PORT:-unset}${C2_HEALTHCHECK_PATH:-/healthz}"
      else
        printf "%-18s | %s\n" "C2 healthcheck" "http://127.0.0.1:8888${C2_HEALTHCHECK_PATH:-/healthz}"
      fi
    fi
  fi
}

# Interactive prompts for all C2 settings. Called for both "c2" and "both" modes
# so the two paths can't drift out of sync.
prompt_c2_settings() {
  C2_PORT=$(prompt_port "Enter the port number for your C2 server or service" "$C2_PORT")
  C2_LOCALONLY=$(prompt_yesno "Restrict C2 port $C2_PORT to localhost only? (yes/no)" "$C2_LOCALONLY")
  C2_RANDOMIZE_PORT=$(prompt_yesno "Enable port randomization for C2? (yes/no)" "no")
  if [ "$C2_RANDOMIZE_PORT" = "yes" ]; then
    C2_PORT_MIN=$(prompt_port "Enter minimum port for randomization" "1024")
    C2_PORT_MAX=$(prompt_port "Enter maximum port for randomization" "65535")
  fi
  C2_PORTKNOCKING=$(prompt_yesno "Enable port knocking for C2 access? (yes/no)" "no")
  if [ "$C2_PORTKNOCKING" = "yes" ]; then
    C2_KNOCK_SEQUENCE=""
    read -rp "Enter port knocking sequence (comma-separated, e.g. 1234,2345,3456): " C2_KNOCK_SEQUENCE
  fi
  C2_OBFUSCATE_PROCESS=$(prompt_yesno "Enable process name obfuscation for C2? (yes/no)" "no")
  if [ "$C2_OBFUSCATE_PROCESS" = "yes" ]; then
    read -rp "Enter fake process name to use: " C2_FAKE_PROCNAME
  fi
  C2_EGRESS_FILTER=$(prompt_yesno "Enable egress (outbound) firewall filtering? (yes/no)" "no")
  C2_SUPPRESS_LOGS=$(prompt_yesno "Suppress logs for C2 port/process? (yes/no)" "no")
  C2_PERSISTENCE=$(prompt_yesno "Enable persistence for C2 (systemd/cron)? (yes/no)" "no")
  if [ "$C2_PERSISTENCE" = "yes" ]; then
    C2_PERSIST_METHOD=""
    while true; do
      read -rp "Persistence method (systemd/cron) [systemd]: " C2_PERSIST_METHOD
      C2_PERSIST_METHOD=${C2_PERSIST_METHOD:-systemd}
      case "$C2_PERSIST_METHOD" in
        systemd|cron) break ;;
        *) echo "Choose 'systemd' or 'cron'." ;;
      esac
    done
  fi
  C2_DEDICATED_USER=$(prompt_yesno "Run C2 service as a dedicated user? (yes/no)" "no")
  if [ "$C2_DEDICATED_USER" = "yes" ]; then
    read -rp "Enter username for C2 service: " C2_USER
  fi
  C2_TLS=$(prompt_yesno "Enable TLS/SSL for C2 communications? (yes/no)" "no")
  if [ "$C2_TLS" = "yes" ]; then
    read -rp "Enter path to C2 TLS certificate (or leave blank to auto-generate): " C2_TLS_CERT
    read -rp "Enter path to C2 TLS key (or leave blank to auto-generate): " C2_TLS_KEY
  fi
  C2_REVERSE_PROXY=$(prompt_yesno "Enable reverse proxy for C2? (yes/no)" "no")
  if [ "$C2_REVERSE_PROXY" = "yes" ]; then
    C2_PROXY_PORT=$(prompt_port "Enter reverse proxy listen port" "8080")
    C2_PROXY_BACKEND_PORT=$(prompt_port "Enter backend (C2) port to proxy to" "$C2_PORT")
  fi
  C2_HEALTHCHECK=$(prompt_yesno "Expose health check endpoint for C2? (yes/no)" "no")
  if [ "$C2_HEALTHCHECK" = "yes" ]; then
    read -rp "Enter health check endpoint path (e.g. /healthz): " C2_HEALTHCHECK_PATH
  fi
  C2_DYNAMIC_PORTFWD=$(prompt_yesno "Enable dynamic port forwarding for C2? (yes/no)" "no")
  if [ "$C2_DYNAMIC_PORTFWD" = "yes" ]; then
    read -rp "Enter allowed source IP for port forwarding: " C2_PORTFWD_SRC
    read -rp "Enter destination [IP:port] for forwarding (e.g., 10.0.0.5:8080): " C2_PORTFWD_DEST
  fi
  C2_ACME_CERT=$(prompt_yesno "Obtain a real TLS cert via ACME (Let's Encrypt)? (yes/no)" "no")
  if [ "$C2_ACME_CERT" = "yes" ]; then
    read -rp "Enter ACME domain (FQDN) for cert issuance: " C2_ACME_DOMAIN
  fi
  C2_DOMAIN_FRONTING=$(prompt_yesno "Enable domain fronting on 443 via Nginx? (yes/no)" "no")
  if [ "$C2_DOMAIN_FRONTING" = "yes" ]; then
    read -rp "Enter fronting domain (SNI/Host): " C2_FRONT_DOMAIN
    read -rp "Enter path to TLS certificate (fullchain): " C2_TLS_CERT
    read -rp "Enter path to TLS private key: " C2_TLS_KEY
  fi
  C2_PROXY_RELAY=$(prompt_yesno "Enable simple proxy relay (socat TCP relay)? (yes/no)" "no")
  if [ "$C2_PROXY_RELAY" = "yes" ]; then
    C2_PROXY_PORT=$(prompt_port "Enter proxy relay listen port" "8081")
  fi
  C2_REMOTE_LOGGING=$(prompt_yesno "Forward syslog to remote host? (yes/no)" "no")
  if [ "$C2_REMOTE_LOGGING" = "yes" ]; then
    read -rp "Enter remote syslog host: " C2_LOG_REMOTE_HOST
    C2_LOG_REMOTE_PORT=$(prompt_port "Enter remote syslog port" "514")
  fi
  C2_STAGER_HOSTING=$(prompt_yesno "Host a stager file under /var/www/html/stagers? (yes/no)" "no")
  if [ "$C2_STAGER_HOSTING" = "yes" ]; then
    read -rp "Enter local path to stager file to host: " C2_STAGER_FILE
  fi
  C2_LD_PRELOAD_HIDE=$(prompt_yesno "Enable LD_PRELOAD-based process hiding (risky)? (yes/no)" "no")
  if [ "$C2_LD_PRELOAD_HIDE" = "yes" ]; then
    read -rp "Enter process substring to hide (default: c2): " C2_FAKE_PROCNAME
    C2_FAKE_PROCNAME=${C2_FAKE_PROCNAME:-c2}
  fi
  C2_TRAFFIC_SHAPING=$(prompt_yesno "Apply network traffic shaping to throttle egress? (yes/no)" "no")
  if [ "$C2_TRAFFIC_SHAPING" = "yes" ]; then
    read -rp "Enter shaping rate (e.g., 100kbit, 1mbit): " C2_SHAPE_RATE
  fi
  C2_MULTI_LISTENER=$(prompt_yesno "Start additional TCP listeners relaying to C2? (yes/no)" "no")
  if [ "$C2_MULTI_LISTENER" = "yes" ]; then
    read -rp "Enter space-separated list of listener ports: " C2_LISTENER_PORTS
  fi
}

# Source a user-supplied config file. Bash syntax: KEY=value lines that set
# any of the variables declared at the top of this script (SSH_ALLOWED_IP,
# IPV6_ENABLED, C2_PORT, ENABLE_PATCHME, etc.). See hotbox.conf.example.
load_config_file() {
  local f="$1"
  [ -z "$f" ] && return 0
  [ ! -f "$f" ] && error "--config: file not found: $f"
  [ ! -r "$f" ] && error "--config: file not readable: $f"
  # Enforce root ownership and no group/world write; the file is sourced as
  # shell code with root privileges, so a writable config is a root backdoor.
  local _owner _perms
  _owner=$(stat -c '%u' "$f" 2>/dev/null || stat -f '%u' "$f" 2>/dev/null || echo "unknown")
  _perms=$(stat -c '%a' "$f" 2>/dev/null || stat -f '%OLp' "$f" 2>/dev/null || echo "000")
  [ "$_owner" != "0" ] && error "--config: $f must be owned by root (uid 0), found uid=$_owner"
  case "$_perms" in
    [46][04][04]|[46][04]0|[46]00) : ;;
    *) error "--config: $f must not be group/world writable (found permissions $_perms)" ;;
  esac
  # shellcheck disable=SC1090
  . "$f"
  log "Loaded config file: $f"
}

# Apply a named preset. Sets the same variables a user would have set
# interactively or via flags. Called BEFORE arg parsing finalizes, so
# command-line flags override the preset.
apply_profile() {
  local name="$1"
  case "$name" in
    secure-baseline)
      # Safe, broadly-applicable hardening baseline. No C2, no web.
      SERVER_MODE="${SERVER_MODE:-}"   # leave unset -> prompts for mode if interactive
      [ -z "$SERVER_MODE" ] && SERVER_MODE="web"  # baseline doesn't need C2
      INSTALL_NGINX="no"; INSTALL_APACHE="no"
      ENABLE_AUDITD="yes"
      ENABLE_TMP_HARDEN="yes"
      ENABLE_BLOCKLISTS="no"
      ENABLE_PATCHME="yes"
      ENABLE_PURGEME="no"
      HOTBOX_PROFILE_REQUESTS_HARDEN="ssh"
      SKIP_PROMPTS=1; SKIP_WEB_PROMPTS=1; SKIP_C2_PROMPTS=1; SKIP_OPSEC_PROMPTS=1
      log "Applied profile: secure-baseline (firewall, SSH hardening, fail2ban, auditd, /tmp hardening, PatchMe)"
      ;;
    web-baseline)
      SERVER_MODE="web"
      INSTALL_NGINX="yes"; INSTALL_APACHE="no"
      ENABLE_AUDITD="no"
      ENABLE_TMP_HARDEN="yes"
      ENABLE_PATCHME="yes"
      HOTBOX_PROFILE_REQUESTS_HARDEN="both"
      SKIP_PROMPTS=1; SKIP_WEB_PROMPTS=1; SKIP_C2_PROMPTS=1; SKIP_OPSEC_PROMPTS=1
      log "Applied profile: web-baseline (firewall, nginx, TLS, fail2ban, /tmp hardening, PatchMe, SSH+web hardening)"
      ;;
    c2-baseline)
      SERVER_MODE="c2"
      C2_PORT=${C2_PORT:-4444}
      C2_LOCALONLY="yes"
      INSTALL_NGINX="no"; INSTALL_APACHE="no"
      ENABLE_PATCHME="no"; ENABLE_PURGEME="no"
      SKIP_PROMPTS=1; SKIP_C2_PROMPTS=1; SKIP_OPSEC_PROMPTS=1
      log "Applied profile: c2-baseline (C2 mode, port $C2_PORT, localhost-only)"
      ;;
    aws-baseline)
      SERVER_MODE="${SERVER_MODE:-web}"
      INSTALL_NGINX="no"; INSTALL_APACHE="no"
      ENABLE_AUDITD="yes"
      ENABLE_TMP_HARDEN="yes"
      ENABLE_KERNEL_HARDENING="yes"
      ENABLE_ACCOUNT_HARDENING="yes"
      ENABLE_SUDO_HARDENING="yes"
      ENABLE_AUTO_UPDATES="yes"
      ENABLE_LYNIS="yes"
      ENABLE_SCHEDULED_AUDIT="yes"
      HOTBOX_PROFILE_REQUESTS_HARDEN="ssh"
      SKIP_PROMPTS=1; SKIP_WEB_PROMPTS=1; SKIP_C2_PROMPTS=1; SKIP_OPSEC_PROMPTS=1
      log "Applied profile: aws-baseline (kernel, SSH, fail2ban, auditd, /tmp, accounts, sudo, auto-updates, scheduled audit, lynis)"
      ;;
    gcp-baseline)
      SERVER_MODE="${SERVER_MODE:-web}"
      INSTALL_NGINX="no"; INSTALL_APACHE="no"
      ENABLE_AUDITD="yes"
      ENABLE_TMP_HARDEN="yes"
      ENABLE_KERNEL_HARDENING="yes"
      ENABLE_ACCOUNT_HARDENING="yes"
      ENABLE_SUDO_HARDENING="yes"
      ENABLE_AUTO_UPDATES="yes"
      ENABLE_LYNIS="yes"
      ENABLE_SCHEDULED_AUDIT="yes"
      HOTBOX_PROFILE_REQUESTS_HARDEN="ssh"
      SKIP_PROMPTS=1; SKIP_WEB_PROMPTS=1; SKIP_C2_PROMPTS=1; SKIP_OPSEC_PROMPTS=1
      log "Applied profile: gcp-baseline (kernel, SSH, fail2ban, auditd, /tmp, accounts, sudo, auto-updates, scheduled audit, lynis)"
      ;;
    docker-host)
      # Hardening that doesn't break Docker networking.
      # Deliberately omits ip_forward sysctl and MAC (AppArmor may interfere with container profiles).
      SERVER_MODE="${SERVER_MODE:-web}"
      INSTALL_NGINX="no"; INSTALL_APACHE="no"
      ENABLE_AUDITD="yes"
      ENABLE_TMP_HARDEN="yes"
      ENABLE_KERNEL_HARDENING="yes"
      ENABLE_ACCOUNT_HARDENING="yes"
      ENABLE_SUDO_HARDENING="yes"
      ENABLE_AUTO_UPDATES="yes"
      HOTBOX_DOCKER_HOST="yes"   # tells kernel hardening to skip ip_forward restriction
      HOTBOX_PROFILE_REQUESTS_HARDEN="ssh"
      SKIP_PROMPTS=1; SKIP_WEB_PROMPTS=1; SKIP_C2_PROMPTS=1; SKIP_OPSEC_PROMPTS=1
      log "Applied profile: docker-host (kernel, SSH, fail2ban, auditd, /tmp, accounts, sudo, auto-updates; Docker-safe)"
      ;;
    *)
      # Not a built-in; try a user-supplied plugin.
      # Plugins live at $HOTBOX_PROFILE_DIR/<name>.conf (default /etc/hotbox/profiles.d)
      # and are shell fragments that set the same variables a built-in profile
      # would. They are sourced with the same root-owned + non-world-writable
      # guard as --config, so a writable plugin is a root backdoor and is
      # refused.
      if _load_profile_plugin "$name"; then
        return 0
      fi
      error "Unknown profile: $name (built-ins: secure-baseline, web-baseline, c2-baseline, aws-baseline, gcp-baseline, docker-host; user plugins: ${HOTBOX_PROFILE_DIR}/*.conf)"
      ;;
  esac
}

_load_profile_plugin() {
  local name="$1"
  # Refuse path traversal / newline in name.
  if [[ ! "$name" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    return 1
  fi
  local candidates=(
    "${HOTBOX_PROFILE_DIR}/${name}.conf"
    "${HOTBOX_PROFILE_DIR}/${name}.sh"
  )
  local path=""
  for c in "${candidates[@]}"; do
    [ -f "$c" ] && { path="$c"; break; }
  done
  [ -z "$path" ] && return 1
  # Same guard as load_config_file
  local _owner _perms
  _owner=$(stat -c '%u' "$path" 2>/dev/null || echo "unknown")
  _perms=$(stat -c '%a' "$path" 2>/dev/null || echo "000")
  if [ "$_owner" != "0" ]; then
    error "Profile plugin $path must be owned by root (uid 0), found uid=$_owner"
  fi
  case "$_perms" in
    [46][04][04]|[46][04]0|[46]00|700|750) : ;;
    *) error "Profile plugin $path must not be group/world writable (found $_perms)" ;;
  esac
  # shellcheck disable=SC1090
  . "$path"
  # Plugin should set SKIP_PROMPTS + friends itself, but we default them to 1
  # so a plugin that forgets doesn't stall an automated run.
  SKIP_PROMPTS=${SKIP_PROMPTS:-1}
  SKIP_WEB_PROMPTS=${SKIP_WEB_PROMPTS:-1}
  SKIP_C2_PROMPTS=${SKIP_C2_PROMPTS:-1}
  SKIP_OPSEC_PROMPTS=${SKIP_OPSEC_PROMPTS:-1}
  log "Applied profile plugin: $name (from $path)"
  return 0
}

# Returns 0 if the named C2 feature is permitted to run. "Advanced" features
# (process hiding, log suppression, domain fronting, stager hosting, etc.)
# require --enable-redteam. Use in feature setup functions.
redteam_allowed() {
  local feature="$1"
  if [ "${ENABLE_REDTEAM:-0}" -eq 1 ]; then
    return 0
  fi
  log "[WARN] Feature '$feature' requires --enable-redteam (or HOTBOX_ENABLE_REDTEAM=1); skipping."
  return 1
}

### New hardening modules ###

setup_kernel_hardening() {
  [ "${ENABLE_KERNEL_HARDENING:-no}" = "no" ] && return 0
  log "Applying kernel hardening via sysctl..."
  local conf="/etc/sysctl.d/99-hotbox.conf"
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would write $conf with kernel hardening parameters"
    return 0
  fi
  backup_file "$conf"
  cat > "$conf" <<'SYSCTL_EOF'
# Hotbox kernel hardening
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.sysrq = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
SYSCTL_EOF
  if [ "${IPV6_ENABLED:-yes}" = "yes" ]; then
    cat >> "$conf" <<'SYSCTL_EOF'
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
SYSCTL_EOF
  fi
  # docker-host profile or WireGuard: do not disable ip_forward (breaks routing)
  if [ "${HOTBOX_DOCKER_HOST:-no}" != "yes" ] && [ "${ENABLE_WIREGUARD:-no}" != "yes" ]; then
    echo "net.ipv4.ip_forward = 0" >> "$conf"
  fi
  sysctl -p "$conf" >/dev/null 2>&1 || log "[WARN] sysctl -p reported errors; some params may not apply on this kernel."
  log "Kernel hardening applied ($conf)."
}

setup_mac() {
  [ "${ENABLE_MAC:-no}" = "no" ] && return 0
  log "Configuring Mandatory Access Control (AppArmor/SELinux)..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would configure AppArmor (Debian/Arch) or SELinux enforcing (RHEL)"
    return 0
  fi
  case "$PKG_MGR" in
    apt)
      install_packages apparmor apparmor-utils
      if command -v aa-enforce >/dev/null 2>&1; then
        aa-enforce /etc/apparmor.d/* 2>/dev/null || true
      fi
      safe_enable_and_start apparmor
      log "AppArmor enabled and set to enforce mode."
      ;;
    dnf|yum)
      if [ -f /etc/selinux/config ]; then
        backup_file /etc/selinux/config
        sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
        local _cur
        _cur=$(getenforce 2>/dev/null || echo "unknown")
        if [ "$_cur" = "Permissive" ]; then
          setenforce 1 2>/dev/null || log "[WARN] setenforce 1 failed; enforcing will take effect after reboot."
        fi
        log "SELinux set to enforcing (full effect after reboot if was Disabled)."
      else
        log "[WARN] /etc/selinux/config not found; skipping SELinux config."
      fi
      ;;
    pacman)
      install_packages apparmor
      safe_enable_and_start apparmor
      log "AppArmor installed. Add 'apparmor=1 security=apparmor' to kernel params in GRUB to fully activate."
      ;;
    *)
      log "[WARN] MAC (AppArmor/SELinux) setup not supported on this package manager."
      ;;
  esac
}

setup_account_hardening() {
  [ "${ENABLE_ACCOUNT_HARDENING:-no}" = "no" ] && return 0
  log "Applying user account hardening..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would configure PAM password quality, login.defs aging, and account lockout"
    return 0
  fi
  case "$PKG_MGR" in
    apt)   install_packages libpam-pwquality ;;
    dnf|yum) install_packages libpwquality pam ;;
    pacman)  install_packages libpwquality pam ;;
  esac
  local pwq_conf="/etc/security/pwquality.conf"
  if [ -f "$pwq_conf" ]; then
    backup_file "$pwq_conf"
    local _pwq_param
    _pwq_param() {
      local key="$1" val="$2"
      if grep -qE "^[# ]*${key}" "$pwq_conf"; then
        sed -i -E "s|^[# ]*${key}.*|${key} = ${val}|" "$pwq_conf"
      else
        echo "${key} = ${val}" >> "$pwq_conf"
      fi
    }
    _pwq_param minlen 12
    _pwq_param dcredit -1
    _pwq_param ucredit -1
    _pwq_param ocredit -1
    _pwq_param lcredit -1
    _pwq_param maxrepeat 3
    log "Password quality configured ($pwq_conf)."
  fi
  local login_defs="/etc/login.defs"
  if [ -f "$login_defs" ]; then
    backup_file "$login_defs"
    local _ld_param
    _ld_param() {
      local key="$1" val="$2"
      if grep -qE "^${key}[[:space:]]" "$login_defs"; then
        sed -i -E "s|^${key}[[:space:]].*|${key}\t${val}|" "$login_defs"
      else
        printf '%s\t%s\n' "$key" "$val" >> "$login_defs"
      fi
    }
    _ld_param PASS_MAX_DAYS 90
    _ld_param PASS_MIN_DAYS 1
    _ld_param PASS_WARN_AGE 7
    log "Password aging configured ($login_defs)."
  fi
  # Account lockout: modern pam_faillock (RHEL8+/Ubuntu 22+) or fallback authconfig
  if command -v authselect >/dev/null 2>&1; then
    authselect enable-feature with-faillock 2>/dev/null || true
    local faillock_conf="/etc/security/faillock.conf"
    [ -f "$faillock_conf" ] && backup_file "$faillock_conf"
    grep -qE "^deny" "$faillock_conf" 2>/dev/null || echo "deny = 5" >> "$faillock_conf"
    grep -qE "^unlock_time" "$faillock_conf" 2>/dev/null || echo "unlock_time = 900" >> "$faillock_conf"
    log "Account lockout configured via pam_faillock (deny=5, unlock_time=900s)."
  elif command -v authconfig >/dev/null 2>&1; then
    authconfig --enablefaillock --faillockargs="deny=5 unlock_time=900" --update 2>/dev/null || \
      log "[WARN] authconfig failed; configure pam_faillock manually if needed."
  fi
  log "Account hardening complete."
}

setup_aide() {
  [ "${ENABLE_AIDE:-no}" = "no" ] && return 0
  log "Setting up AIDE file integrity monitoring..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would install AIDE, initialize baseline database, schedule weekly check"
    return 0
  fi
  case "$PKG_MGR" in
    apt)     install_packages aide aide-common ;;
    dnf|yum) install_packages aide ;;
    pacman)  install_packages aide ;;
    *)       log "[WARN] AIDE install not supported on this package manager."; return 0 ;;
  esac
  if ! command -v aide >/dev/null 2>&1; then
    log "[WARN] AIDE not found after install attempt; skipping."
    return 0
  fi
  log "Initializing AIDE database (this may take a few minutes on first run)..."
  if command -v aideinit >/dev/null 2>&1; then
    aideinit --yes 2>/dev/null || aide --init 2>/dev/null || log "[WARN] AIDE init failed."
    [ -f /var/lib/aide/aide.db.new ] && mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db || true
    [ -f /var/lib/aide/aide.db.new.gz ] && mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz || true
  else
    aide --init 2>/dev/null || log "[WARN] AIDE init failed."
    [ -f /var/lib/aide/aide.db.new ] && mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db || true
  fi
  local aide_cron="/etc/cron.weekly/hotbox-aide"
  cat > "$aide_cron" <<'AIDE_EOF'
#!/bin/bash
# AIDE weekly integrity check (added by Hotbox)
AIDE_BIN=$(command -v aide 2>/dev/null || echo /usr/bin/aide)
LOG=/var/log/aide-check.log
"$AIDE_BIN" --check > "$LOG" 2>&1 || true
command -v mail >/dev/null 2>&1 && \
  mail -s "AIDE integrity report $(hostname)" root < "$LOG" 2>/dev/null || true
AIDE_EOF
  chmod 0750 "$aide_cron"
  log "AIDE initialized and weekly check scheduled ($aide_cron)."
}

setup_rootkit_scanner() {
  [ "${ENABLE_ROOTKIT_SCANNER:-no}" = "no" ] && return 0
  log "Setting up rootkit scanner (rkhunter)..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would install rkhunter, update signatures, and schedule weekly scan"
    return 0
  fi
  case "$PKG_MGR" in
    apt)     install_packages rkhunter ;;
    dnf|yum) install_packages rkhunter ;;
    pacman)  install_packages rkhunter ;;
    *)       log "[WARN] rkhunter install not supported on this package manager."; return 0 ;;
  esac
  if ! command -v rkhunter >/dev/null 2>&1; then
    log "[WARN] rkhunter not found after install attempt; skipping."
    return 0
  fi
  rkhunter --update 2>/dev/null || log "[WARN] rkhunter --update failed (check network)."
  rkhunter --propupd 2>/dev/null || log "[WARN] rkhunter --propupd failed."
  local rk_cron="/etc/cron.weekly/hotbox-rkhunter"
  cat > "$rk_cron" <<'RK_EOF'
#!/bin/bash
# rkhunter weekly scan (added by Hotbox)
RK_BIN=$(command -v rkhunter 2>/dev/null || echo /usr/bin/rkhunter)
LOG=/var/log/rkhunter-weekly.log
"$RK_BIN" --cronjob --report-warnings-only > "$LOG" 2>&1 || true
command -v mail >/dev/null 2>&1 && \
  mail -s "rkhunter report $(hostname)" root < "$LOG" 2>/dev/null || true
RK_EOF
  chmod 0750 "$rk_cron"
  log "rkhunter installed and weekly scan scheduled ($rk_cron)."
}

setup_auto_updates() {
  [ "${ENABLE_AUTO_UPDATES:-no}" = "no" ] && return 0
  log "Configuring native automatic security updates..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would configure unattended-upgrades (Debian/Ubuntu) or dnf-automatic (RHEL/Fedora)"
    return 0
  fi
  case "$PKG_MGR" in
    apt)
      install_packages unattended-upgrades apt-listchanges
      local uu_conf="/etc/apt/apt.conf.d/20auto-upgrades"
      backup_file "$uu_conf"
      cat > "$uu_conf" <<'APT_EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
APT_EOF
      local uu_main="/etc/apt/apt.conf.d/50unattended-upgrades"
      if [ -f "$uu_main" ]; then
        backup_file "$uu_main"
        # Ensure security origin is uncommented
        sed -i 's|^//[[:space:]]*"\${distro_id}:\${distro_codename}-security"|\t"\${distro_id}:\${distro_codename}-security"|' "$uu_main" || true
      fi
      safe_enable_and_start unattended-upgrades
      log "unattended-upgrades enabled for security updates."
      ;;
    dnf|yum)
      install_packages dnf-automatic 2>/dev/null || install_packages yum-cron 2>/dev/null || true
      local dnf_auto="/etc/dnf/automatic.conf"
      if [ -f "$dnf_auto" ]; then
        backup_file "$dnf_auto"
        sed -i 's/^apply_updates = .*/apply_updates = yes/' "$dnf_auto" || true
        sed -i 's/^upgrade_type = .*/upgrade_type = security/' "$dnf_auto" || true
        safe_enable_and_start dnf-automatic.timer 2>/dev/null || safe_enable_and_start dnf-automatic || true
        log "dnf-automatic enabled for security updates."
      else
        log "[WARN] /etc/dnf/automatic.conf not found; auto-updates may need manual config."
      fi
      ;;
    pacman)
      log "[INFO] Native auto-updates not well-supported on Arch; install a helper like systemd timers with pacman -Syu."
      ;;
    *)
      log "[WARN] Auto-updates setup not supported on this package manager."
      ;;
  esac
}

setup_lynis() {
  [ "${ENABLE_LYNIS:-no}" = "no" ] && return 0
  log "Running Lynis security audit..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would install lynis and run 'lynis audit system --quiet'"
    return 0
  fi
  case "$PKG_MGR" in
    apt)     install_packages lynis ;;
    dnf|yum) install_packages lynis 2>/dev/null || log "[WARN] lynis not in default repos; install manually from https://cisofy.com/lynis/." ;;
    pacman)  install_packages lynis ;;
    *)       log "[WARN] Lynis not installed automatically on this package manager." ;;
  esac
  if ! command -v lynis >/dev/null 2>&1; then
    log "[WARN] lynis not found after install attempt; skipping."
    return 0
  fi
  log "Running Lynis audit (this may take 1-2 minutes)..."
  local lynis_log="/var/log/hotbox-lynis.log"
  lynis audit system --quiet --log-file "$lynis_log" 2>/dev/null || true
  local score
  score=$(grep "Hardening index" "$lynis_log" 2>/dev/null | awk '{print $NF}' || echo "n/a")
  log "Lynis hardening index: ${score}. Full report at $lynis_log"
}

setup_sudo_hardening() {
  [ "${ENABLE_SUDO_HARDENING:-no}" = "no" ] && return 0
  log "Applying sudo hardening..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would write /etc/sudoers.d/99-hotbox-hardened with requiretty, logging, env_reset"
    return 0
  fi
  case "$PKG_MGR" in
    apt)     install_packages sudo ;;
    dnf|yum) install_packages sudo ;;
    pacman)  install_packages sudo ;;
  esac
  if ! command -v sudo >/dev/null 2>&1; then
    log "[WARN] sudo not found; skipping sudo hardening."
    return 0
  fi
  local drop="/etc/sudoers.d/99-hotbox-hardened"
  mkdir -p /var/log/sudo-io
  chmod 0700 /var/log/sudo-io
  cat > "$drop" <<'SUDO_EOF'
# Hotbox sudo hardening drop-in
Defaults    env_reset
Defaults    secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
Defaults    logfile="/var/log/sudo.log"
Defaults    iolog_dir="/var/log/sudo-io"
Defaults    log_input
Defaults    log_output
Defaults    passwd_tries=3
Defaults    timestamp_timeout=5
SUDO_EOF
  chmod 0440 "$drop"
  if ! visudo -c -f "$drop" >/dev/null 2>&1; then
    log "[WARN] sudo drop-in failed visudo check; removing to avoid lockout."
    rm -f "$drop"
    return 0
  fi
  # Warn about NOPASSWD rules but do not remove them automatically
  local nopasswd_count
  nopasswd_count=$(grep -r 'NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -v "^#" | grep -v "$drop" | wc -l)
  if [ "$nopasswd_count" -gt 0 ]; then
    log "[WARN] $nopasswd_count NOPASSWD sudo rule(s) found. Review these entries manually."
  fi
  log "sudo hardening applied ($drop)."
}

setup_container_hardening() {
  [ "${ENABLE_CONTAINER_HARDENING:-no}" = "no" ] && return 0
  log "Applying container hardening..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would harden Docker daemon: icc=false, no-new-privileges, userns-remap=default, log-driver=journald"
    return 0
  fi
  if ! command -v docker >/dev/null 2>&1; then
    log "[WARN] Docker not installed; skipping container hardening."
    return 0
  fi
  local daemon_json="/etc/docker/daemon.json"
  mkdir -p /etc/docker
  [ -f "$daemon_json" ] && backup_file "$daemon_json"
  # live-restore + userns-remap are mutually exclusive in Docker; no-new-privileges is a container flag, not a daemon key.
  if [ -f "$daemon_json" ] && command -v python3 >/dev/null 2>&1; then
    python3 - "$daemon_json" <<'PY_EOF' > "${daemon_json}.hotbox_tmp" && mv "${daemon_json}.hotbox_tmp" "$daemon_json" || true
import json, sys
path = sys.argv[1]
try:
    with open(path) as f:
        cfg = json.load(f)
except Exception:
    cfg = {}
cfg.update({
    "icc": False,
    "userns-remap": "default",
    "log-driver": "journald",
})
# Remove keys that conflict with userns-remap
cfg.pop("live-restore", None)
cfg.pop("no-new-privileges", None)
print(json.dumps(cfg, indent=2))
PY_EOF
  else
    cat > "$daemon_json" <<'DAEMON_EOF'
{
  "icc": false,
  "userns-remap": "default",
  "log-driver": "journald"
}
DAEMON_EOF
  fi
  local dropin_dir="/etc/systemd/system/docker.service.d"
  mkdir -p "$dropin_dir"
  cat > "$dropin_dir/hotbox-hardened.conf" <<'DROPIN_EOF'
[Service]
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
ReadWritePaths=/var/lib/docker /etc/docker /run
DROPIN_EOF
  systemctl daemon-reload 2>/dev/null || true
  if systemctl is-active docker >/dev/null 2>&1; then
    systemctl restart docker 2>/dev/null || log "[WARN] Docker restart failed; review /etc/docker/daemon.json manually."
  fi
  log "Container hardening applied (daemon.json + systemd drop-in)."
}

setup_cloud_hardening() {
  [ "${ENABLE_CLOUD_HARDENING:-no}" = "no" ] && return 0
  log "Applying cloud metadata hardening..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would block 169.254.169.254 for non-root, enforce IMDSv2 on AWS"
    return 0
  fi
  local provider="${CLOUD_PROVIDER:-auto}"
  if [ "$provider" = "auto" ]; then
    if curl -fs --max-time 2 -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: 21600" \
        http://169.254.169.254/latest/api/token >/dev/null 2>&1; then
      provider="aws"
    elif curl -fs --max-time 2 -H "Metadata-Flavor: Google" \
        http://169.254.169.254/computeMetadata/v1/ >/dev/null 2>&1; then
      provider="gcp"
    elif curl -fs --max-time 2 -H "Metadata: true" \
        "http://169.254.169.254/metadata/instance?api-version=2021-02-01" >/dev/null 2>&1; then
      provider="azure"
    else
      provider="generic"
    fi
    log "Detected cloud provider: $provider"
  fi
  if command -v iptables >/dev/null 2>&1; then
    # Block IMDS for ALL users including root (the realistic threat model is
    # post-exploit lateral movement, which typically already holds root).
    # An allowlist for legitimate cloud-init/EC2 tools can be added by
    # setting CLOUD_IMDS_ALLOW_UIDS="0 998" in the config, but we default
    # to a hard block since IMDS credentials are a top-3 cloud exfil path.
    local _allow_expr=""
    if [ -n "${CLOUD_IMDS_ALLOW_UIDS:-}" ]; then
      for uid in $CLOUD_IMDS_ALLOW_UIDS; do
        if [[ "$uid" =~ ^[0-9]+$ ]]; then
          iptables -D OUTPUT -d 169.254.169.254 -m owner --uid-owner "$uid" -j ACCEPT 2>/dev/null || true
          iptables -I OUTPUT 1 -d 169.254.169.254 -m owner --uid-owner "$uid" -j ACCEPT 2>/dev/null || true
        fi
      done
    fi
    iptables -D OUTPUT -d 169.254.169.254 -j DROP 2>/dev/null || true
    iptables -A OUTPUT -d 169.254.169.254 -j DROP 2>/dev/null || \
      log "[WARN] Could not add IMDS iptables DROP rule."
    if command -v ip6tables >/dev/null 2>&1; then
      ip6tables -D OUTPUT -d fe80::/10 -j DROP 2>/dev/null || true
      ip6tables -A OUTPUT -d fe80::/10 -j DROP 2>/dev/null || true
    fi
    if command -v iptables-save >/dev/null 2>&1 && [ -d /etc/iptables ]; then
      iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
      ip6tables-save > /etc/iptables/rules.v6 2>/dev/null || true
    fi
  else
    log "[WARN] iptables not available; cannot apply IMDS block rules."
  fi
  if [ "$provider" = "aws" ] && command -v aws >/dev/null 2>&1; then
    local _token _instance_id _az _region
    _token=$(curl -fs --max-time 3 -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: 21600" \
      http://169.254.169.254/latest/api/token 2>/dev/null || true)
    if [ -n "$_token" ]; then
      _instance_id=$(curl -fs --max-time 3 -H "X-aws-ec2-metadata-token: $_token" \
        http://169.254.169.254/latest/meta-data/instance-id 2>/dev/null || true)
      _az=$(curl -fs --max-time 3 -H "X-aws-ec2-metadata-token: $_token" \
        http://169.254.169.254/latest/meta-data/placement/availability-zone 2>/dev/null || true)
      _region=$(echo "$_az" | sed 's/[a-z]$//' 2>/dev/null || echo "us-east-1")
      if [ -n "$_instance_id" ]; then
        aws ec2 modify-instance-metadata-options \
          --instance-id "$_instance_id" \
          --http-tokens required \
          --http-put-response-hop-limit 1 \
          --region "$_region" \
          >/dev/null 2>&1 || log "[WARN] Could not enforce IMDSv2 via AWS CLI; set http-tokens=required manually."
      fi
    fi
  fi
  log "Cloud metadata hardening applied (provider: ${provider})."
}

setup_ntp_hardening() {
  [ "${ENABLE_NTP_HARDENING:-no}" = "no" ] && return 0
  log "Applying NTP/time-sync hardening..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would install chrony, write hardened chrony.conf, disable systemd-timesyncd"
    return 0
  fi
  case "$PKG_MGR" in
    apt)     install_packages chrony ;;
    dnf|yum) install_packages chrony ;;
    pacman)  install_packages chrony ;;
    *)       log "[WARN] Unknown package manager; install chrony manually."; return 0 ;;
  esac
  if ! command -v chronyd >/dev/null 2>&1; then
    log "[WARN] chrony not found after install; skipping NTP hardening."
    return 0
  fi
  systemctl disable --now systemd-timesyncd 2>/dev/null || true
  local chrony_conf_path
  if [ -f /etc/chrony/chrony.conf ]; then
    chrony_conf_path="/etc/chrony/chrony.conf"
  else
    chrony_conf_path="/etc/chrony.conf"
  fi
  backup_file "$chrony_conf_path"
  cat > "$chrony_conf_path" <<'CHRONY_EOF'
# Hotbox hardened chrony configuration
minsources 2

pool 2.pool.ntp.org iburst maxsources 4
pool time.cloudflare.com iburst maxsources 2

makestep 1.0 3
driftfile /var/lib/chrony/drift
rtcsync

logdir /var/log/chrony
log measurements statistics tracking

cmdallow 127.0.0.1
cmdallow ::1
cmddeny all
CHRONY_EOF
  systemctl enable chrony 2>/dev/null || systemctl enable chronyd 2>/dev/null || true
  systemctl restart chrony 2>/dev/null || systemctl restart chronyd 2>/dev/null || true
  chronyc makestep 2>/dev/null || true
  log "NTP hardening applied (chrony, minsources=2, restricted cmdallow)."
}

setup_dns_security() {
  [ "${ENABLE_DNS_SECURITY:-no}" = "no" ] && return 0
  local mode="${DNS_MODE:-stub}"
  log "Applying DNS security (mode: $mode)..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would configure DNS security: DNS_MODE=$mode"
    return 0
  fi
  case "$mode" in
    stub)
      if ! systemctl cat systemd-resolved.service >/dev/null 2>&1; then
        log "[WARN] systemd-resolved not available; consider DNS_MODE=unbound."
        return 0
      fi
      mkdir -p /etc/systemd/resolved.conf.d
      cat > /etc/systemd/resolved.conf.d/hotbox-dns.conf <<'RESOLVED_EOF'
[Resolve]
DNS=1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com 2606:4700:4700::1111#cloudflare-dns.com
FallbackDNS=9.9.9.9#dns.quad9.net 149.112.112.112#dns.quad9.net
DNSSEC=yes
DNSOverTLS=yes
Domains=~.
RESOLVED_EOF
      systemctl enable systemd-resolved 2>/dev/null || true
      systemctl restart systemd-resolved 2>/dev/null || true
      ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf 2>/dev/null || true
      log "DNS security applied (systemd-resolved DoT + DNSSEC stub resolver)."
      ;;
    unbound)
      case "$PKG_MGR" in
        apt)     install_packages unbound ;;
        dnf|yum) install_packages unbound ;;
        pacman)  install_packages unbound ;;
        *)       log "[WARN] Cannot install unbound on PKG_MGR=$PKG_MGR."; return 0 ;;
      esac
      if ! command -v unbound >/dev/null 2>&1; then
        log "[WARN] unbound not found after install; skipping."
        return 0
      fi
      mkdir -p /etc/unbound/unbound.conf.d /var/log/unbound
      chown unbound:unbound /var/log/unbound 2>/dev/null || true
      cat > /etc/unbound/unbound.conf.d/hotbox-dns.conf <<'UNBOUND_EOF'
server:
    interface: 127.0.0.1
    interface: ::1
    port: 53
    access-control: 127.0.0.0/8 allow
    access-control: ::1 allow
    access-control: 0.0.0.0/0 refuse
    access-control: ::/0 refuse

    auto-trust-anchor-file: "/var/lib/unbound/root.key"

    hide-identity: yes
    hide-version: yes

    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-below-nxdomain: yes
    harden-referral-path: yes
    use-caps-for-id: yes
    qname-minimisation: yes

    cache-min-ttl: 3600
    cache-max-ttl: 86400

    logfile: "/var/log/unbound/unbound.log"
    log-queries: no

forward-zone:
    name: "."
    forward-ssl-upstream: yes
    forward-addr: 1.1.1.1@853#cloudflare-dns.com
    forward-addr: 1.0.0.1@853#cloudflare-dns.com
    forward-addr: 9.9.9.9@853#dns.quad9.net
    forward-addr: 149.112.112.112@853#dns.quad9.net
UNBOUND_EOF
      unbound-anchor 2>/dev/null || true
      systemctl disable --now systemd-resolved 2>/dev/null || true
      systemctl enable unbound 2>/dev/null || true
      if systemctl restart unbound 2>/dev/null; then
        printf 'nameserver 127.0.0.1\nnameserver ::1\noptions edns0\n' > /etc/resolv.conf
        chattr +i /etc/resolv.conf 2>/dev/null || true
        log "DNS security applied (unbound DNSSEC-validating resolver with DoT upstream)."
      else
        log "[WARN] unbound failed to start; /etc/resolv.conf not modified. Run: unbound-checkconf"
      fi
      ;;
    *)
      log "[WARN] Unknown DNS_MODE='$mode'; valid options: stub, unbound. Skipping."
      ;;
  esac
}

setup_ssh_ca() {
  [ "${ENABLE_SSH_CA:-no}" = "no" ] && return 0
  log "Setting up SSH Certificate Authority..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would create SSH CA at ${SSH_CA_DIR:-/etc/ssh/ca}, configure TrustedUserCAKeys"
    return 0
  fi
  local ca_dir="${SSH_CA_DIR:-/etc/ssh/ca}"
  local ca_key="$ca_dir/ca_key"
  local principals_dir="/etc/ssh/auth_principals"
  local sshd_conf="/etc/ssh/sshd_config"
  mkdir -p "$ca_dir" "$principals_dir"
  chmod 0700 "$ca_dir"
  chmod 0755 "$principals_dir"
  if [ ! -f "$ca_key" ]; then
    ssh-keygen -q -t ed25519 -N "" -f "$ca_key" -C "hotbox-ssh-ca-$(hostname -s 2>/dev/null || echo host)" 2>/dev/null || {
      log "[WARN] SSH CA key generation failed; skipping."
      return 0
    }
    log "SSH CA key generated at $ca_key"
  else
    log "SSH CA key already exists at $ca_key; reusing."
  fi
  chmod 0600 "$ca_key"
  chmod 0644 "${ca_key}.pub"
  # Initialize an empty KRL (Key Revocation List). Operators revoke a
  # compromised cert with `ssh-keygen -k -u -f $ca_dir/revoked_keys <cert.pub>`
  # then restart sshd.
  local krl="$ca_dir/revoked_keys"
  if [ ! -f "$krl" ]; then
    ssh-keygen -k -f "$krl" 2>/dev/null || : > "$krl"
    chmod 0600 "$krl" 2>/dev/null || true
  fi
  local drop_dir="/etc/ssh/sshd_config.d"
  if [ -d "$drop_dir" ]; then
    cat > "$drop_dir/00-hotbox-ca.conf" <<SSHCA_EOF
TrustedUserCAKeys ${ca_key}.pub
AuthorizedPrincipalsFile ${principals_dir}/%u
RevokedKeys ${krl}
SSHCA_EOF
    chmod 0644 "$drop_dir/00-hotbox-ca.conf"
  else
    for _kv in "TrustedUserCAKeys ${ca_key}.pub" \
               "AuthorizedPrincipalsFile ${principals_dir}/%u" \
               "RevokedKeys ${krl}"; do
      _key="${_kv%% *}"
      if grep -q "^${_key}" "$sshd_conf" 2>/dev/null; then
        sed -i "s|^${_key}.*|${_kv}|" "$sshd_conf"
      else
        echo "$_kv" >> "$sshd_conf"
      fi
    done
  fi
  local sign_helper="/usr/local/sbin/hotbox-ssh-sign"
  cat > "$sign_helper" <<SIGN_EOF
#!/bin/bash
# Usage: hotbox-ssh-sign <username> <pubkey_path> [validity]
# Default validity is 8 hours (shift-length credential; ephemeral by design).
# Restrictive certificate options: no agent/port/x11 forwarding, no PTY
# by default. Override any of these by editing this script or setting
# HOTBOX_SSH_CERT_OPTS to pass additional -O flags.
set -euo pipefail
USER_NAME="\${1:?Usage: hotbox-ssh-sign <user> <pubkey> [validity]}"
PUBKEY="\${2:?Usage: hotbox-ssh-sign <user> <pubkey> [validity]}"
VALIDITY="\${3:-+8h}"
CA_KEY="${ca_key}"
PRINCIPALS_FILE="${principals_dir}/\${USER_NAME}"
if [ ! -f "\$PRINCIPALS_FILE" ]; then
  printf '%s\n' "\$USER_NAME" > "\$PRINCIPALS_FILE"
  echo "Created principals file for \$USER_NAME"
fi
# Restrict what the issued cert can do. Operator can loosen per-cert
# by removing individual -O clear entries.
ssh-keygen -s "\$CA_KEY" -I "hotbox-\${USER_NAME}-\$(date +%Y%m%d-%H%M%S)" \\
  -n "\$USER_NAME" -V "\$VALIDITY" \\
  -O clear \\
  -O permit-pty \\
  \${HOTBOX_SSH_CERT_OPTS:-} \\
  "\$PUBKEY"
echo "Certificate issued: \${PUBKEY%.pub}-cert.pub (validity \$VALIDITY)"
SIGN_EOF
  chmod 0700 "$sign_helper"
  if sshd -t >/dev/null 2>&1; then
    systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true
  else
    log "[WARN] sshd -t failed after SSH CA config; reverting."
    rm -f "$drop_dir/00-hotbox-ca.conf" "$drop_dir/99-hotbox-ca.conf" 2>/dev/null || true
    sed -i '/TrustedUserCAKeys/d;/AuthorizedPrincipalsFile/d' "$sshd_conf" 2>/dev/null || true
    return 0
  fi
  log "SSH CA configured. Sign user keys: hotbox-ssh-sign <user> <pubkey>"
}

setup_package_integrity() {
  [ "${ENABLE_PACKAGE_INTEGRITY:-no}" = "no" ] && return 0
  log "Enforcing package integrity (GPG signature verification)..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would enforce package signing: AllowUnauthenticated=false (apt) / gpgcheck=1 (dnf) / SigLevel=Required (pacman)"
    return 0
  fi
  case "$PKG_MGR" in
    apt)
      cat > /etc/apt/apt.conf.d/99-hotbox-integrity <<'APT_EOF'
APT::Get::AllowUnauthenticated "false";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
APT_EOF
      log "apt: AllowUnauthenticated disabled, InsecureRepositories blocked."
      ;;
    dnf|yum)
      local dnf_conf="/etc/dnf/dnf.conf"
      [ ! -f "$dnf_conf" ] && [ -f /etc/yum.conf ] && dnf_conf="/etc/yum.conf"
      if [ -f "$dnf_conf" ]; then
        if grep -q "^gpgcheck" "$dnf_conf" 2>/dev/null; then
          sed -i 's/^gpgcheck.*/gpgcheck=1/' "$dnf_conf"
        else
          echo "gpgcheck=1" >> "$dnf_conf"
        fi
        if grep -q "^localpkg_gpgcheck" "$dnf_conf" 2>/dev/null; then
          sed -i 's/^localpkg_gpgcheck.*/localpkg_gpgcheck=1/' "$dnf_conf"
        else
          echo "localpkg_gpgcheck=1" >> "$dnf_conf"
        fi
      fi
      log "dnf/yum: gpgcheck=1 and localpkg_gpgcheck=1 enforced."
      ;;
    pacman)
      local pac_conf="/etc/pacman.conf"
      if [ -f "$pac_conf" ]; then
        if grep -q "^SigLevel" "$pac_conf" 2>/dev/null; then
          sed -i 's/^SigLevel.*/SigLevel = Required DatabaseOptional/' "$pac_conf"
        else
          echo "SigLevel = Required DatabaseOptional" >> "$pac_conf"
        fi
      fi
      log "pacman: SigLevel = Required DatabaseOptional enforced."
      ;;
    *)
      log "[WARN] Package integrity hardening not supported for PKG_MGR=$PKG_MGR."
      ;;
  esac
}

# SBOM: JSON snapshot of installed packages, kernel, host id. First run
# writes baseline.json; later runs diff against it via run_audit. Uses syft
# if present, else native dpkg/rpm/pacman listing.
_sbom_native_snapshot() {
  local out="$1"
  local ts host kernel pkg_list_tmp
  ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
  host=$(hostname 2>/dev/null || echo unknown)
  kernel=$(uname -r 2>/dev/null || echo unknown)
  pkg_list_tmp=$(mktemp) || return 1
  case "$PKG_MGR" in
    apt)
      dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\n' 2>/dev/null > "$pkg_list_tmp" ;;
    dnf|yum)
      rpm -qa --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n' 2>/dev/null > "$pkg_list_tmp" ;;
    pacman)
      pacman -Q 2>/dev/null | awk '{print $1"\t"$2"\tany"}' > "$pkg_list_tmp" ;;
    zypper)
      rpm -qa --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n' 2>/dev/null > "$pkg_list_tmp" ;;
    *)
      : > "$pkg_list_tmp" ;;
  esac
  ( umask 0022
    {
      printf '{\n'
      printf '  "bomFormat": "hotbox-native",\n'
      printf '  "specVersion": "1",\n'
      printf '  "generated": "%s",\n' "$ts"
      printf '  "host": "%s",\n' "$(_json_escape "$host")"
      printf '  "kernel": "%s",\n' "$(_json_escape "$kernel")"
      printf '  "packageManager": "%s",\n' "$(_json_escape "$PKG_MGR")"
      printf '  "immutableOs": "%s",\n' "${IMMUTABLE_OS:-}"
      printf '  "packages": [\n'
      local first=1 name ver arch
      while IFS=$'\t' read -r name ver arch; do
        [ -z "$name" ] && continue
        [ "$first" -eq 0 ] && printf ',\n'
        printf '    {"name":"%s","version":"%s","arch":"%s"}' \
          "$(_json_escape "$name")" "$(_json_escape "$ver")" "$(_json_escape "$arch")"
        first=0
      done < "$pkg_list_tmp"
      printf '\n  ]\n}\n'
    } > "$out"
  )
  rm -f "$pkg_list_tmp"
}

setup_sbom() {
  [ "${ENABLE_SBOM:-no}" = "no" ] && return 0
  log "Generating SBOM snapshot..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would generate SBOM at ${SBOM_DIR}"
    return 0
  fi
  mkdir -p "$SBOM_DIR"
  chmod 0755 "$SBOM_DIR"
  local ts host sbom_file
  ts=$(date -u +"%Y%m%dT%H%M%SZ")
  host=$(hostname -s 2>/dev/null || echo unknown)
  sbom_file="${SBOM_DIR}/sbom-${host}-${ts}.json"
  # Prefer syft (CycloneDX). Falls back to native if syft returns non-zero.
  if command -v syft >/dev/null 2>&1; then
    if ( umask 0022; syft dir:/ -o cyclonedx-json > "$sbom_file" 2>/dev/null ); then
      log "SBOM generated via syft: $sbom_file"
    else
      log "[WARN] syft failed; using native package listing."
      _sbom_native_snapshot "$sbom_file"
    fi
  else
    _sbom_native_snapshot "$sbom_file"
  fi
  chmod 0644 "$sbom_file" 2>/dev/null || true
  # Establish baseline on first run.
  local baseline="${SBOM_DIR}/baseline.json"
  if [ ! -f "$baseline" ]; then
    cp -a "$sbom_file" "$baseline"
    log "Established SBOM baseline at $baseline"
  fi
  ln -sfn "$(basename "$sbom_file")" "${SBOM_DIR}/latest.json"
  log "SBOM snapshot stored at $sbom_file"
}

setup_usb_control() {
  [ "${ENABLE_USB_CONTROL:-no}" = "no" ] && return 0
  log "Setting up USB/peripheral control (usbguard)..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would install usbguard, generate policy (USB_POLICY=${USB_POLICY:-allow-hid-block-storage})"
    return 0
  fi
  case "$PKG_MGR" in
    apt)     install_packages usbguard ;;
    dnf|yum) install_packages usbguard ;;
    pacman)  install_packages usbguard ;;
    *)       log "[WARN] usbguard not available for PKG_MGR=$PKG_MGR."; return 0 ;;
  esac
  if ! command -v usbguard >/dev/null 2>&1; then
    log "[WARN] usbguard not found after install; skipping USB control."
    return 0
  fi
  mkdir -p /etc/usbguard
  local policy="${USB_POLICY:-allow-hid-block-storage}"
  case "$policy" in
    allow-hid-block-storage)
      # Start from currently connected devices; then block mass-storage class (0x08)
      usbguard generate-policy 2>/dev/null > /etc/usbguard/rules.conf || true
      if ! grep -qE 'block with-interface match \{ 08:\*:\* \}' /etc/usbguard/rules.conf 2>/dev/null; then
        printf 'block with-interface match { 08:*:* }\n' >> /etc/usbguard/rules.conf
      fi
      log "USB policy: HID/input devices allowed, mass storage blocked."
      ;;
    allow-all)
      usbguard generate-policy 2>/dev/null > /etc/usbguard/rules.conf || true
      log "USB policy: all currently-connected devices allowed."
      ;;
    block-all)
      printf 'block\n' > /etc/usbguard/rules.conf
      log "USB policy: block-all (add explicit allow rules via usbguard)."
      ;;
    *)
      log "[WARN] Unknown USB_POLICY='$policy'; valid: allow-hid-block-storage, allow-all, block-all."
      return 0
      ;;
  esac
  chmod 0600 /etc/usbguard/rules.conf 2>/dev/null || true
  systemctl enable usbguard 2>/dev/null || true
  systemctl restart usbguard 2>/dev/null || log "[WARN] usbguard restart failed; check /etc/usbguard/rules.conf."
  log "USB control active (usbguard, policy: $policy)."
}

setup_wireguard() {
  [ "${ENABLE_WIREGUARD:-no}" = "no" ] && return 0
  log "Setting up WireGuard VPN..."
  # Validate all inputs before any filesystem or network operations
  [[ "$WG_INTERFACE" =~ ^[a-zA-Z0-9_-]{1,15}$ ]] || \
    error "Invalid WG_INTERFACE '$WG_INTERFACE' (alphanumeric/underscore/hyphen, max 15 chars)"
  [[ "$WG_PORT" =~ ^[0-9]+$ ]] && (( WG_PORT > 0 && WG_PORT < 65536 )) || \
    error "Invalid WG_PORT '$WG_PORT' (must be 1-65535)"
  [[ "$WG_NETWORK" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]] || \
    error "Invalid WG_NETWORK '$WG_NETWORK' (expected CIDR, e.g. 10.0.0.1/24)"
  [[ "$WG_DNS" =~ ^[0-9a-fA-F.:]+$ ]] || \
    error "Invalid WG_DNS '$WG_DNS' (expected IP address)"
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would install wireguard-tools, generate keypair, write /etc/wireguard/${WG_INTERFACE}.conf"
    return 0
  fi
  case "$PKG_MGR" in
    apt)     install_packages wireguard wireguard-tools ;;
    dnf|yum) install_packages epel-release 2>/dev/null || true; install_packages wireguard-tools ;;
    pacman)  install_packages wireguard-tools ;;
    *)       log "[WARN] WireGuard install not supported on this package manager."; return 0 ;;
  esac
  if ! command -v wg >/dev/null 2>&1; then
    log "[WARN] wg not found after install attempt; skipping WireGuard setup."
    return 0
  fi
  local wg_dir="/etc/wireguard"
  mkdir -p "$wg_dir"
  chmod 0700 "$wg_dir"
  local conf="${wg_dir}/${WG_INTERFACE}.conf"
  local priv_file="${wg_dir}/server_private.key"
  # Idempotency guard: skip key regeneration if conf already exists
  if [ -f "$conf" ] && [ -f "$priv_file" ]; then
    log "WireGuard config already exists at $conf; skipping key generation. Remove $conf to force regeneration."
    return 0
  fi
  local priv_key pub_key
  priv_key=$(wg genkey) || error "wg genkey failed"
  [ -z "$priv_key" ] && error "wg genkey returned empty key"
  pub_key=$(printf '%s' "$priv_key" | wg pubkey) || error "wg pubkey derivation failed"
  # Write key with restrictive umask before any chmod race
  (umask 077; printf '%s\n' "$priv_key" > "$priv_file")
  backup_file "$conf"
  # Write conf with restrictive umask (contains PrivateKey); chmod is a no-op since
  # /etc/wireguard is 0700, but belt-and-suspenders avoids any race window.
  (umask 077; cat > "$conf" <<WG_EOF
[Interface]
Address = ${WG_NETWORK}
ListenPort = ${WG_PORT}
PrivateKey = ${priv_key}
DNS = ${WG_DNS}
PostUp   = iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o \$(ip route show default | awk '/default/{print \$5; exit}') -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o \$(ip route show default | awk '/default/{print \$5; exit}') -j MASQUERADE

# Add peer blocks below:
# [Peer]
# PublicKey = <client-public-key>
# AllowedIPs = 10.0.0.2/32
WG_EOF
)
  chmod 0600 "$conf"
  # Enable ip_forward for VPN routing; update any existing line (kernel hardening may have set it to 0)
  if grep -q "net.ipv4.ip_forward" /etc/sysctl.d/99-hotbox.conf 2>/dev/null; then
    sed -i 's|net.ipv4.ip_forward.*|net.ipv4.ip_forward = 1|' /etc/sysctl.d/99-hotbox.conf
  else
    echo "net.ipv4.ip_forward = 1" >> /etc/sysctl.d/99-hotbox.conf
  fi
  sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
  # Open WireGuard UDP port in firewall
  if command -v iptables >/dev/null 2>&1; then
    iptables -I INPUT -p udp --dport "$WG_PORT" -j ACCEPT 2>/dev/null || true
  fi
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "active"; then
    ufw allow "${WG_PORT}/udp" >/dev/null 2>&1 || true
  fi
  safe_enable_and_start "wg-quick@${WG_INTERFACE}" 2>/dev/null || \
    log "[WARN] Could not start wg-quick@${WG_INTERFACE}; start manually after rebooting."
  log "WireGuard configured: interface=${WG_INTERFACE}, port=${WG_PORT}, network=${WG_NETWORK}"
  log "Server public key: $pub_key"
  log "Add peers to ${conf} and restart with: systemctl restart wg-quick@${WG_INTERFACE}"
}

setup_ssh_2fa() {
  [ "${ENABLE_SSH_2FA:-no}" = "no" ] && return 0
  log "Configuring SSH two-factor authentication (TOTP)..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would install libpam-google-authenticator and configure /etc/pam.d/sshd + sshd_config for 2FA"
    return 0
  fi
  case "$PKG_MGR" in
    apt)
      install_packages libpam-google-authenticator
      ;;
    dnf|yum)
      install_packages epel-release 2>/dev/null || true
      install_packages google-authenticator 2>/dev/null || \
        log "[WARN] google-authenticator not found; ensure EPEL is enabled: dnf install epel-release && dnf install google-authenticator"
      ;;
    pacman)
      log "[WARN] google-authenticator is not in official Arch repos; install from AUR: yay -S google-authenticator-libpam-git"
      ;;
    *)
      log "[WARN] SSH 2FA setup not supported on this package manager."
      return 0
      ;;
  esac
  if ! find /lib /usr/lib /lib64 -name "pam_google_authenticator.so" 2>/dev/null | grep -q .; then
    log "[WARN] pam_google_authenticator.so not found; skipping 2FA PAM config."
    return 0
  fi
  local pam_sshd="/etc/pam.d/sshd"
  if [ -f "$pam_sshd" ]; then
    backup_file "$pam_sshd"
    # No 'nullok'; an unenrolled user must NOT bypass 2FA. This forces
    # enrollment before first login. Set HOTBOX_2FA_NULLOK=1 to override
    # (staged rollout only, and REMOVE once all users enrolled).
    local pam_line="auth required pam_google_authenticator.so"
    [ "${HOTBOX_2FA_NULLOK:-0}" = "1" ] && pam_line="$pam_line nullok"
    if ! grep -q "pam_google_authenticator" "$pam_sshd"; then
      echo "$pam_line" >> "$pam_sshd"
    fi
  fi
  local sshd_conf="/etc/ssh/sshd_config"
  local sshd_dropdir="/etc/ssh/sshd_config.d"
  # Detect PasswordAuthentication=no in BOTH the main sshd_config and any
  # drop-ins (hotbox itself writes 00-hotbox-hardening.conf into the drop-in
  # dir). Grepping only sshd_config misses hotbox's own hardening drop-in
  # and produces the "keyboard-interactive" alone downgrade.
  _pw_auth_disabled() {
    grep -qiE "^PasswordAuthentication[[:space:]]+no" "$sshd_conf" 2>/dev/null && return 0
    if [ -d "$sshd_dropdir" ]; then
      grep -rqiE "^PasswordAuthentication[[:space:]]+no" "$sshd_dropdir" 2>/dev/null && return 0
    fi
    return 1
  }
  if [ -f "$sshd_conf" ]; then
    backup_file "$sshd_conf"
    local _set_param
    _set_param() {
      local key="$1" val="$2"
      if grep -qiE "^${key}[[:space:]]" "$sshd_conf"; then
        sed -i -E "s|^${key}[[:space:]].*|${key} ${val}|I" "$sshd_conf"
      else
        echo "${key} ${val}" >> "$sshd_conf"
      fi
    }
    # KbdInteractiveAuthentication is the modern name (OpenSSH 8.7+);
    # ChallengeResponseAuthentication is its deprecated alias (kept for older versions)
    _set_param KbdInteractiveAuthentication yes
    _set_param ChallengeResponseAuthentication yes
    # ALWAYS require publickey + TOTP. Falling back to 'keyboard-interactive'
    # alone (as the old code did when PasswordAuthentication=no was not
    # detected) allows pam_unix to accept the Unix password via the KI
    # channel, silently bypassing the operator's PasswordAuthentication=no.
    _set_param AuthenticationMethods "publickey,keyboard-interactive"
    if ! _pw_auth_disabled; then
      log "[WARN] PasswordAuthentication=no not detected; forcing it to prevent KI password fallback."
      _set_param PasswordAuthentication no
    fi
  fi
  # detect_service_name sets globals, not stdout; look up sshd service name directly
  local _ssh_svc
  _ssh_svc=$(systemctl list-unit-files 2>/dev/null | awk '/^(ssh|sshd)\.service/{print $1; exit}')
  _ssh_svc="${_ssh_svc:-sshd}"
  if ! run_cmd systemctl reload-or-restart "$_ssh_svc" 2>/dev/null; then
    log "[WARN] Could not reload sshd after 2FA config; restart manually: systemctl restart $_ssh_svc"
  fi
  log "[IMPORTANT] SSH 2FA configured. Each user must run 'google-authenticator' once to enroll their TOTP key."
  log "[IMPORTANT] Users without an enrolled TOTP key will be locked out. Enroll ALL users before disconnecting."
}

setup_suricata() {
  [ "${ENABLE_SURICATA:-no}" = "no" ] && return 0
  log "Setting up Suricata IDS..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would install suricata, detect interface, configure HOME_NET, run suricata-update, enable service"
    return 0
  fi
  case "$PKG_MGR" in
    apt)     install_packages suricata ;;
    dnf|yum) install_packages suricata 2>/dev/null || \
               log "[WARN] suricata not in default repos; try: dnf install epel-release && dnf install suricata" ;;
    pacman)  install_packages suricata ;;
    *)       log "[WARN] Suricata install not supported on this package manager."; return 0 ;;
  esac
  if ! command -v suricata >/dev/null 2>&1; then
    log "[WARN] suricata not found after install attempt; skipping."
    return 0
  fi
  # Detect default network interface
  local iface
  iface=$(ip route show default 2>/dev/null | awk '/default/{print $5; exit}')
  [ -z "$iface" ] && iface="eth0"
  # Detect host network for HOME_NET
  local home_net
  home_net=$(ip -o -f inet addr show "$iface" 2>/dev/null | awk '{print $4}' | head -n1)
  [ -z "$home_net" ] && home_net="192.168.0.0/16,10.0.0.0/8,172.16.0.0/12"
  local suricata_conf="/etc/suricata/suricata.yaml"
  if [ -f "$suricata_conf" ]; then
    backup_file "$suricata_conf"
    sed -i "s|HOME_NET:.*|HOME_NET: \"[${home_net}]\"|" "$suricata_conf" 2>/dev/null || true
    # Set the af-packet interface (the '- interface:' list entry under af-packet section only)
    if grep -q "\- interface:" "$suricata_conf" 2>/dev/null; then
      sed -i "s/- interface: .*/- interface: ${iface}/" "$suricata_conf" 2>/dev/null || true
    fi
  fi
  # Update rules
  if command -v suricata-update >/dev/null 2>&1; then
    suricata-update 2>/dev/null || log "[WARN] suricata-update failed; check network connectivity."
  fi
  safe_enable_and_start suricata
  # Weekly rule update cron
  local sur_cron="/etc/cron.weekly/hotbox-suricata-update"
  cat > "$sur_cron" <<'SUR_EOF'
#!/bin/bash
# Suricata weekly rule update (added by Hotbox)
/usr/bin/suricata-update 2>&1 | logger -t hotbox-suricata
systemctl reload suricata 2>/dev/null || true
SUR_EOF
  chmod 0750 "$sur_cron"
  log "Suricata IDS configured: interface=${iface}, HOME_NET=${home_net}"
  log "Weekly rule updates scheduled at $sur_cron"
}

setup_modsecurity() {
  [ "${ENABLE_MODSECURITY:-no}" = "no" ] && return 0
  log "Setting up ModSecurity WAF with OWASP Core Rule Set..."
  case "$MODSEC_ENFORCEMENT_MODE" in
    On|Off|DetectionOnly) : ;;
    *) error "Invalid MODSEC_ENFORCEMENT_MODE '${MODSEC_ENFORCEMENT_MODE}' (use On|Off|DetectionOnly)" ;;
  esac
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would install ModSecurity + OWASP CRS (enforcement mode: ${MODSEC_ENFORCEMENT_MODE})"
    return 0
  fi
  if [ "$INSTALL_NGINX" = "yes" ]; then
    case "$PKG_MGR" in
      apt)
        install_packages libnginx-mod-http-modsecurity 2>/dev/null || \
          install_packages nginx-extras 2>/dev/null || true
        ;;
      dnf|yum)
        install_packages mod_security 2>/dev/null || true
        log "[WARN] Nginx ModSecurity module may need manual build; consider using Apache for ModSecurity on RHEL."
        ;;
      *)
        log "[WARN] ModSecurity for nginx not automatically installed on this distro."
        ;;
    esac
  fi
  if [ "$INSTALL_APACHE" = "yes" ]; then
    case "$PKG_MGR" in
      apt)     install_packages libapache2-mod-security2 ;;
      dnf|yum) install_packages mod_security mod_security_crs ;;
      pacman)  install_packages mod_security ;;
      *)       log "[WARN] ModSecurity for Apache not automatically installed on this distro." ;;
    esac
  fi
  if [ "$INSTALL_NGINX" = "no" ] && [ "$INSTALL_APACHE" = "no" ]; then
    log "[WARN] Neither nginx nor apache is installed; skipping ModSecurity setup."
    return 0
  fi
  # Install OWASP CRS. Pinned to a known-good tag by default so a
  # coreruleset repo compromise doesn't ship arbitrary WAF rules to every
  # hotbox-hardened server. Operators track their own upgrade cadence via
  # OWASP_CRS_TAG (git tag) in a config file.
  local crs_dir="/etc/modsecurity/crs"
  local crs_tag="${OWASP_CRS_TAG:-v4.7.0}"
  mkdir -p "$crs_dir"
  if command -v git >/dev/null 2>&1; then
    if [ ! -d "${crs_dir}/coreruleset" ]; then
      if ! git clone --depth=1 --branch "$crs_tag" \
           https://github.com/coreruleset/coreruleset.git \
           "${crs_dir}/coreruleset" 2>/dev/null; then
        log "[WARN] OWASP CRS git clone (tag $crs_tag) failed; download manually from https://coreruleset.org"
      fi
    fi
    if [ -f "${crs_dir}/coreruleset/crs-setup.conf.example" ] && \
       [ ! -f "${crs_dir}/coreruleset/crs-setup.conf" ]; then
      cp "${crs_dir}/coreruleset/crs-setup.conf.example" "${crs_dir}/coreruleset/crs-setup.conf"
    fi
  fi
  # Write ModSecurity main config
  local modsec_conf="/etc/modsecurity/modsecurity.conf"
  if [ ! -f "$modsec_conf" ] && [ -f /etc/modsecurity/modsecurity.conf-recommended ]; then
    cp /etc/modsecurity/modsecurity.conf-recommended "$modsec_conf"
  fi
  if [ -f "$modsec_conf" ]; then
    backup_file "$modsec_conf"
    sed -i "s/^SecRuleEngine .*/SecRuleEngine ${MODSEC_ENFORCEMENT_MODE}/" "$modsec_conf" 2>/dev/null || \
      echo "SecRuleEngine ${MODSEC_ENFORCEMENT_MODE}" >> "$modsec_conf"
  fi
  # Write CRS include config for Apache so the rules actually load
  if [ "$INSTALL_APACHE" = "yes" ]; then
    if command -v a2enmod >/dev/null 2>&1; then
      a2enmod security2 2>/dev/null || true
    fi
    local crs_include
    if [[ "$PKG_MGR" == "apt" ]]; then
      crs_include="/etc/apache2/conf-available/hotbox-modsec-crs.conf"
    else
      crs_include="/etc/httpd/conf.d/hotbox-modsec-crs.conf"
    fi
    if [ -d "${crs_dir}/coreruleset/rules" ]; then
      cat > "$crs_include" <<EOF
# Hotbox ModSecurity CRS include
<IfModule security2_module>
    SecRuleEngine ${MODSEC_ENFORCEMENT_MODE}
    Include ${modsec_conf}
    Include ${crs_dir}/coreruleset/crs-setup.conf
    Include ${crs_dir}/coreruleset/rules/*.conf
</IfModule>
EOF
      if command -v a2enconf >/dev/null 2>&1; then
        a2enconf hotbox-modsec-crs 2>/dev/null || true
      fi
      log "ModSecurity CRS rules included in Apache config ($crs_include)."
    fi
    run_cmd systemctl reload apache2 2>/dev/null || run_cmd systemctl reload httpd 2>/dev/null || true
  fi
  if [ "$INSTALL_NGINX" = "yes" ]; then
    log "[NOTE] Nginx ModSecurity: add 'modsecurity on; modsecurity_rules_file ${modsec_conf};' to your nginx server block and reload nginx."
  fi
  log "ModSecurity WAF installed (mode: ${MODSEC_ENFORCEMENT_MODE}). OWASP CRS at ${crs_dir}/coreruleset"
  log "Switch to enforcement: set MODSEC_ENFORCEMENT_MODE=On after testing in DetectionOnly mode."
}

setup_scheduled_audit() {
  [ "${ENABLE_SCHEDULED_AUDIT:-no}" = "no" ] && return 0
  log "Configuring scheduled security audits..."
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] Would write /usr/local/sbin/hotbox-audit-cron and /etc/cron.d/hotbox-scheduled-audit"
    return 0
  fi
  # Validate schedule before embedding in cron file (guards newline injection)
  validate_cron_schedule "$AUDIT_SCHEDULE" || error "Invalid AUDIT_SCHEDULE: $AUDIT_SCHEDULE"
  # Strip embedded newlines from values that go into the cron file environment block
  local _audit_email _audit_webhook
  _audit_email="${AUDIT_EMAIL//$'\n'/}"
  _audit_email="${_audit_email//$'\r'/}"
  _audit_webhook="${AUDIT_WEBHOOK_URL//$'\n'/}"
  _audit_webhook="${_audit_webhook//$'\r'/}"
  local audit_script="/usr/local/sbin/hotbox-audit-cron"
  cat > "$audit_script" <<AUDITCRON_EOF
#!/bin/bash
# Hotbox scheduled audit cron wrapper
set -euo pipefail
REPORT_DIR="\${HOTBOX_AUDIT_REPORT_DIR:-/var/log/hotbox-audits}"
EMAIL="\${HOTBOX_AUDIT_EMAIL:-}"
WEBHOOK="\${HOTBOX_AUDIT_WEBHOOK:-}"
mkdir -p "\$REPORT_DIR"
REPORT_FILE="\${REPORT_DIR}/hotbox-audit-\$(date +%Y%m%d_%H%M%S).json"
# Run hotbox in audit mode and write JSON report
_HOTBOX_BIN=\$(command -v hotbox 2>/dev/null || echo /usr/local/sbin/hotbox)
"\$_HOTBOX_BIN" --audit --report="\$REPORT_FILE" 2>&1 || true
# Email report summary
if [ -n "\$EMAIL" ] && command -v mail >/dev/null 2>&1 && [ -f "\$REPORT_FILE" ]; then
  SUMMARY=\$(python3 -c "import json,sys; d=json.load(open('\$REPORT_FILE')); s=d.get('summary',{}); print('PASS=%d WARN=%d FAIL=%d' % (s.get('pass',0),s.get('warn',0),s.get('fail',0)))" 2>/dev/null || echo "see \$REPORT_FILE")
  echo "\$SUMMARY" | mail -s "Hotbox audit \$(hostname) \$(date +%Y-%m-%d)" "\$EMAIL" 2>/dev/null || true
fi
# POST report to webhook
if [ -n "\$WEBHOOK" ] && command -v curl >/dev/null 2>&1 && [ -f "\$REPORT_FILE" ]; then
  curl -fsSL -X POST "\$WEBHOOK" \
    -H "Content-Type: application/json" \
    --data-binary "@\$REPORT_FILE" 2>/dev/null || true
fi
# Purge reports older than 30 days
find "\$REPORT_DIR" -name "hotbox-audit-*.json" -mtime +30 -delete 2>/dev/null || true
AUDITCRON_EOF
  chmod 0750 "$audit_script"
  chown root:root "$audit_script" 2>/dev/null || true
  # Write the webhook URL + email to a root-only env file (not cron.d), so
  # non-root users can't grep them from /etc/cron.d.
  local cron_env="/etc/hotbox/audit.env"
  mkdir -p /etc/hotbox
  chmod 0700 /etc/hotbox
  chown root:root /etc/hotbox 2>/dev/null || true
  ( umask 0077
    cat > "$cron_env" <<ENVFILE
HOTBOX_AUDIT_EMAIL="${_audit_email}"
HOTBOX_AUDIT_WEBHOOK="${_audit_webhook}"
ENVFILE
  )
  chmod 0600 "$cron_env"
  chown root:root "$cron_env" 2>/dev/null || true
  local cron_file="/etc/cron.d/hotbox-scheduled-audit"
  cat > "$cron_file" <<CRON_EOF
# Hotbox scheduled security audit (added by Hotbox)
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
${AUDIT_SCHEDULE} root . /etc/hotbox/audit.env && ${audit_script}
CRON_EOF
  chmod 0644 "$cron_file"
  chown root:root "$cron_file" 2>/dev/null || true
  log "Scheduled audit configured: cron='${AUDIT_SCHEDULE}' email='${_audit_email}'"
  # Mask token portion of webhook URL in logs (webhooks often embed auth tokens)
  local _webhook_log
  _webhook_log=$(printf '%s' "$_audit_webhook" | sed 's|\(https\?://[^/?]*\).*|\1/...|')
  [ -n "$_audit_webhook" ] && log "Audit webhook endpoint: ${_webhook_log}"
  log "Reports will be written to /var/log/hotbox-audits/ (purged after 30 days)."
}

run_audit() {
  echo ""
  echo "=== Hotbox Security Audit ==="
  echo ""

  # Accumulate results for JSON report
  local _results=()
  local pass=0 warn=0 fail=0

  _apass() {
    local cat="$1" msg="$2"
    echo "  [PASS] $msg"
    _results+=("$(printf '{"category":"%s","result":"PASS","msg":"%s"}' "$cat" "$(_json_escape "$msg")")")
    pass=$((pass+1))
  }
  _awarn() {
    local cat="$1" msg="$2"
    echo "  [WARN] $msg"
    _results+=("$(printf '{"category":"%s","result":"WARN","msg":"%s"}' "$cat" "$(_json_escape "$msg")")")
    warn=$((warn+1))
  }
  _afail() {
    local cat="$1" msg="$2"
    echo "  [FAIL] $msg"
    _results+=("$(printf '{"category":"%s","result":"FAIL","msg":"%s"}' "$cat" "$(_json_escape "$msg")")")
    fail=$((fail+1))
  }

  echo "[ Firewall ]"
  if command -v firewall-cmd >/dev/null 2>&1; then
    if firewall-cmd --state 2>/dev/null | grep -q "running"; then
      _apass firewall "firewalld is active"
    else
      _awarn firewall "firewalld is installed but not running"
    fi
  elif command -v nft >/dev/null 2>&1 && nft list tables 2>/dev/null | grep -q .; then
    _apass firewall "nftables has active tables"
  elif command -v ufw >/dev/null 2>&1; then
    if ufw status 2>/dev/null | grep -q "active"; then
      _apass firewall "UFW is active"
    else
      _afail firewall "UFW is installed but not active"
    fi
  elif command -v iptables >/dev/null 2>&1; then
    local _rules
    _rules=$(iptables -L INPUT 2>/dev/null | wc -l)
    if [ "$_rules" -gt 3 ]; then
      _apass firewall "iptables has active INPUT rules"
    else
      _awarn firewall "iptables INPUT chain appears empty or default-only"
    fi
  else
    _afail firewall "No firewall (firewalld/nftables/iptables/ufw) detected"
  fi

  echo ""
  echo "[ fail2ban ]"
  if command -v fail2ban-client >/dev/null 2>&1; then
    if fail2ban-client status >/dev/null 2>&1; then
      _apass fail2ban "fail2ban is running"
    else
      _awarn fail2ban "fail2ban is installed but not running"
    fi
  else
    _afail fail2ban "fail2ban is not installed"
  fi

  echo ""
  echo "[ SSH ]"
  local sshd_conf="/etc/ssh/sshd_config"
  local sshd_dropdir="/etc/ssh/sshd_config.d"
  if [ -f "$sshd_conf" ]; then
    if grep -qiE "^PasswordAuthentication[[:space:]]+no" "$sshd_conf" 2>/dev/null || \
       grep -rqiE "^PasswordAuthentication[[:space:]]+no" "$sshd_dropdir" 2>/dev/null; then
      _apass ssh "PasswordAuthentication disabled"
    else
      _afail ssh "PasswordAuthentication is not explicitly disabled"
    fi
    if grep -qiE "^PermitRootLogin[[:space:]]+(no|prohibit-password|without-password)" "$sshd_conf" 2>/dev/null || \
       grep -rqiE "^PermitRootLogin[[:space:]]+(no|prohibit-password|without-password)" "$sshd_dropdir" 2>/dev/null; then
      _apass ssh "PermitRootLogin restricted"
    else
      _awarn ssh "PermitRootLogin is not restricted"
    fi
  else
    _awarn ssh "sshd_config not found at $sshd_conf"
  fi

  echo ""
  echo "[ Kernel hardening ]"
  local _sc
  _sc() {
    local key="$1" expected="$2"
    local val
    val=$(sysctl -n "$key" 2>/dev/null || echo "")
    if [ "$val" = "$expected" ]; then
      _apass kernel "$key = $expected"
    else
      _afail kernel "$key = ${val:-not set} (expected $expected)"
    fi
  }
  _sc kernel.randomize_va_space 2
  _sc net.ipv4.tcp_syncookies 1
  _sc net.ipv4.conf.all.rp_filter 1
  _sc net.ipv4.conf.all.accept_redirects 0
  _sc kernel.dmesg_restrict 1
  _sc fs.protected_hardlinks 1
  _sc fs.protected_symlinks 1

  echo ""
  echo "[ Mandatory Access Control ]"
  if command -v getenforce >/dev/null 2>&1; then
    local _sel
    _sel=$(getenforce 2>/dev/null || echo "unknown")
    case "$_sel" in
      Enforcing) _apass mac "SELinux: Enforcing" ;;
      Permissive) _awarn mac "SELinux: Permissive (not enforcing)" ;;
      *) _afail mac "SELinux: Disabled or unavailable" ;;
    esac
  elif command -v aa-status >/dev/null 2>&1; then
    # Parse the actual enforce-count from the aa-status header line:
    #   "N profiles are in enforce mode."; extract N, not the line count.
    local _aa_enforce
    _aa_enforce=$(aa-status 2>/dev/null | awk '/profiles are in enforce mode/{print $1; exit}')
    _aa_enforce="${_aa_enforce:-0}"
    if [[ "$_aa_enforce" =~ ^[0-9]+$ ]] && [ "$_aa_enforce" -gt 0 ]; then
      _apass mac "AppArmor: ${_aa_enforce} profile(s) in enforce mode"
    elif aa-status --enabled 2>/dev/null; then
      _awarn mac "AppArmor: loaded but no profiles in enforce mode (complain/disabled only)"
    else
      _awarn mac "AppArmor installed but not enabled"
    fi
  else
    _awarn mac "Neither SELinux nor AppArmor detected"
  fi

  echo ""
  echo "[ auditd ]"
  if command -v auditctl >/dev/null 2>&1; then
    if systemctl is-active auditd >/dev/null 2>&1 || \
       { command -v service >/dev/null 2>&1 && service auditd status >/dev/null 2>&1; }; then
      _apass auditd "auditd is running"
    else
      _awarn auditd "auditd is installed but not running"
    fi
  else
    _awarn auditd "auditd is not installed"
  fi

  echo ""
  echo "[ /tmp hardening ]"
  if mount | grep -E " on /tmp " | grep -q "noexec"; then
    _apass tmp "/tmp mounted with noexec"
  else
    _awarn tmp "/tmp is not mounted with noexec"
  fi

  echo ""
  echo "[ Account hardening ]"
  if [ -f /etc/security/pwquality.conf ] && grep -qE "^minlen" /etc/security/pwquality.conf 2>/dev/null; then
    _apass accounts "PAM password quality (pwquality) configured"
  else
    _awarn accounts "PAM password quality not configured (/etc/security/pwquality.conf)"
  fi
  if [ -f /etc/login.defs ] && grep -qE "^PASS_MAX_DAYS[[:space:]]+[0-9]" /etc/login.defs 2>/dev/null; then
    local _maxdays
    _maxdays=$(awk '/^PASS_MAX_DAYS/{print $2}' /etc/login.defs)
    if [ "${_maxdays:-9999}" -le 90 ]; then
      _apass accounts "PASS_MAX_DAYS = $_maxdays"
    else
      _awarn accounts "PASS_MAX_DAYS = $_maxdays (recommend <= 90)"
    fi
    # Also check whether existing user accounts violate the policy; login.defs
    # only affects newly-set passwords, so a PASS_MAX_DAYS=90 setting on a box
    # with a two-year-old root password is meaningless.
    if [ -r /etc/shadow ] && command -v awk >/dev/null 2>&1; then
      local _today _stale
      _today=$(( $(date +%s) / 86400 ))
      _stale=$(awk -F: -v today="$_today" -v max="${_maxdays:-90}" \
        '$3 ~ /^[0-9]+$/ && $3 > 0 && (today - $3) > max { c++ } END { print c+0 }' \
        /etc/shadow 2>/dev/null)
      if [ "${_stale:-0}" -gt 0 ]; then
        _awarn accounts "${_stale} account(s) have passwords older than ${_maxdays:-90} days"
      fi
    fi
  else
    _awarn accounts "PASS_MAX_DAYS not configured in /etc/login.defs"
  fi

  echo ""
  echo "[ File integrity (AIDE) ]"
  if command -v aide >/dev/null 2>&1; then
    if [ -f /var/lib/aide/aide.db ] || [ -f /var/lib/aide/aide.db.gz ]; then
      _apass aide "AIDE installed and database exists"
    else
      _awarn aide "AIDE installed but database not initialized (run: aide --init)"
    fi
  else
    _awarn aide "AIDE is not installed"
  fi

  echo ""
  echo "[ Rootkit scanner ]"
  if command -v rkhunter >/dev/null 2>&1; then
    _apass rootkit "rkhunter is installed"
  else
    _awarn rootkit "rkhunter is not installed"
  fi

  echo ""
  echo "[ Automatic updates ]"
  if [ -f /etc/apt/apt.conf.d/20auto-upgrades ] && \
     grep -q 'Unattended-Upgrade.*1' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null; then
    _apass updates "unattended-upgrades configured"
  elif systemctl is-enabled dnf-automatic.timer >/dev/null 2>&1; then
    _apass updates "dnf-automatic timer is enabled"
  else
    _awarn updates "No native auto-update mechanism detected"
  fi

  echo ""
  echo "[ Lynis ]"
  if command -v lynis >/dev/null 2>&1; then
    local _lynis_log="/var/log/hotbox-lynis.log"
    if [ -f "$_lynis_log" ]; then
      local _score
      _score=$(grep "Hardening index" "$_lynis_log" 2>/dev/null | awk '{print $NF}' || echo "n/a")
      _apass lynis "Lynis hardening index: $_score"
    else
      _awarn lynis "lynis installed but no Hotbox scan found (run with ENABLE_LYNIS=yes or --audit after a run)"
    fi
  else
    _awarn lynis "lynis not installed"
  fi

  echo ""
  echo "[ sudo hardening ]"
  local sudo_drop="/etc/sudoers.d/99-hotbox-hardened"
  if [ -f "$sudo_drop" ] && visudo -c -f "$sudo_drop" >/dev/null 2>&1; then
    _apass sudo "Hotbox sudo hardening drop-in in place"
  else
    _awarn sudo "Hotbox sudo hardening not applied (/etc/sudoers.d/99-hotbox-hardened missing)"
  fi
  local nopasswd_count
  nopasswd_count=$(grep -r 'NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -v "^#" | wc -l)
  if [ "$nopasswd_count" -gt 0 ]; then
    _awarn sudo "$nopasswd_count NOPASSWD sudo rule(s) found; review manually"
  else
    _apass sudo "No NOPASSWD rules in sudoers"
  fi

  echo ""
  echo "[ WireGuard ]"
  if command -v wg >/dev/null 2>&1; then
    if wg show 2>/dev/null | grep -q interface; then
      _apass wireguard "WireGuard is installed and has an active interface"
    else
      _awarn wireguard "WireGuard tools installed but no active interface (no peers configured?)"
    fi
  else
    _awarn wireguard "WireGuard (wg) not installed"
  fi

  echo ""
  echo "[ SSH 2FA ]"
  if grep -q "pam_google_authenticator" /etc/pam.d/sshd 2>/dev/null; then
    _apass ssh2fa "pam_google_authenticator configured in /etc/pam.d/sshd"
  else
    _awarn ssh2fa "SSH TOTP 2FA not configured (pam_google_authenticator not in /etc/pam.d/sshd)"
  fi

  echo ""
  echo "[ Suricata IDS ]"
  if command -v suricata >/dev/null 2>&1; then
    if systemctl is-active suricata >/dev/null 2>&1; then
      _apass suricata "Suricata IDS is installed and running"
    else
      _awarn suricata "Suricata installed but not running"
    fi
  else
    _awarn suricata "Suricata IDS not installed"
  fi

  echo ""
  echo "[ ModSecurity WAF ]"
  if [ -f /etc/modsecurity/modsecurity.conf ]; then
    local _modsec_mode
    _modsec_mode=$(grep "^SecRuleEngine" /etc/modsecurity/modsecurity.conf 2>/dev/null | awk '{print $2}')
    case "${_modsec_mode:-}" in
      On)             _apass modsec "ModSecurity WAF: enforcement On" ;;
      DetectionOnly)  _awarn modsec "ModSecurity WAF: DetectionOnly (not blocking)" ;;
      Off)            _afail modsec "ModSecurity WAF: disabled (SecRuleEngine Off)" ;;
      *)              _awarn modsec "ModSecurity config found but SecRuleEngine not set" ;;
    esac
  else
    _awarn modsec "ModSecurity not configured (/etc/modsecurity/modsecurity.conf missing)"
  fi

  echo ""
  echo "[ Container hardening ]"
  if command -v docker >/dev/null 2>&1; then
    local _daemon_json="/etc/docker/daemon.json"
    if [ -f "$_daemon_json" ]; then
      # Structural checks. Prefer jq when available (a comment/string containing
      # the literal 'userns-remap' would defeat a plain grep).
      local _icc _userns
      if command -v jq >/dev/null 2>&1; then
        _icc=$(jq -r '.icc // "unset"' "$_daemon_json" 2>/dev/null || echo unset)
        _userns=$(jq -r '."userns-remap" // ""' "$_daemon_json" 2>/dev/null || echo "")
      elif command -v python3 >/dev/null 2>&1; then
        _icc=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("icc","unset"))' "$_daemon_json" 2>/dev/null || echo unset)
        _userns=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("userns-remap",""))' "$_daemon_json" 2>/dev/null || echo "")
      else
        _icc="unset"; _userns=""
      fi
      if [ "$_icc" = "False" ] || [ "$_icc" = "false" ]; then
        _apass container "Docker daemon: icc=false configured"
      else
        _awarn container "Docker installed but icc=false not set in /etc/docker/daemon.json"
      fi
      if [ -n "$_userns" ] && [ "$_userns" != "null" ]; then
        _apass container "Docker daemon: userns-remap=$_userns configured"
      else
        _awarn container "Docker userns-remap not configured (privilege escalation risk)"
      fi
    else
      _awarn container "Docker installed but /etc/docker/daemon.json missing"
    fi
  else
    _apass container "Docker not installed (no container hardening needed)"
  fi

  echo ""
  echo "[ Cloud metadata hardening ]"
  if iptables -n -L OUTPUT 2>/dev/null | grep -q "169.254.169.254"; then
    _apass cloud "IMDS (169.254.169.254) blocked in iptables OUTPUT"
  else
    _awarn cloud "No iptables rule blocking 169.254.169.254 (cloud IMDS accessible to all users)"
  fi

  echo ""
  echo "[ NTP hardening ]"
  if command -v chronyd >/dev/null 2>&1; then
    if systemctl is-active chrony >/dev/null 2>&1 || systemctl is-active chronyd >/dev/null 2>&1; then
      _apass ntp "chrony is installed and running"
    else
      _awarn ntp "chrony installed but not running"
    fi
    local _chrony_conf
    for _chrony_conf in /etc/chrony/chrony.conf /etc/chrony.conf; do
      if [ -f "$_chrony_conf" ]; then
        if grep -q "^minsources" "$_chrony_conf" 2>/dev/null; then
          _apass ntp "chrony: minsources configured (time source quorum enforced)"
        else
          _awarn ntp "chrony: minsources not set (single time source accepted)"
        fi
        break
      fi
    done
  else
    _awarn ntp "chrony not installed (using system default NTP or no NTP)"
  fi

  echo ""
  echo "[ DNS security ]"
  if systemctl is-active systemd-resolved >/dev/null 2>&1; then
    if [ -f /etc/systemd/resolved.conf.d/hotbox-dns.conf ] && \
       grep -q "DNSOverTLS=yes" /etc/systemd/resolved.conf.d/hotbox-dns.conf 2>/dev/null; then
      _apass dns "systemd-resolved: DNS-over-TLS enabled"
    else
      _awarn dns "systemd-resolved active but DNS-over-TLS not configured"
    fi
    if [ -f /etc/systemd/resolved.conf.d/hotbox-dns.conf ] && \
       grep -q "DNSSEC=yes" /etc/systemd/resolved.conf.d/hotbox-dns.conf 2>/dev/null; then
      _apass dns "systemd-resolved: DNSSEC validation enabled"
    else
      _awarn dns "systemd-resolved: DNSSEC not enabled"
    fi
  elif command -v unbound >/dev/null 2>&1; then
    if systemctl is-active unbound >/dev/null 2>&1; then
      _apass dns "unbound DNSSEC-validating resolver is running"
    else
      _awarn dns "unbound installed but not running"
    fi
  else
    _awarn dns "No DNS security configured (no DoT/DNSSEC resolver detected)"
  fi

  echo ""
  echo "[ SSH Certificate Authority ]"
  local _sshca_key="${SSH_CA_DIR:-/etc/ssh/ca}/ca_key"
  if [ -f "${_sshca_key}.pub" ]; then
    _apass sshca "SSH CA public key present at ${_sshca_key}.pub"
    if grep -rq "TrustedUserCAKeys" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null; then
      _apass sshca "TrustedUserCAKeys configured in sshd"
    else
      _awarn sshca "SSH CA key exists but TrustedUserCAKeys not set in sshd_config"
    fi
  else
    _awarn sshca "SSH CA not configured (certificate-based auth not available)"
  fi

  echo ""
  echo "[ Package integrity ]"
  case "$PKG_MGR" in
    apt)
      if [ -f /etc/apt/apt.conf.d/99-hotbox-integrity ] && \
         grep -q 'AllowUnauthenticated.*false' /etc/apt/apt.conf.d/99-hotbox-integrity 2>/dev/null; then
        _apass pkgintegrity "apt: AllowUnauthenticated=false enforced"
      else
        _awarn pkgintegrity "apt: AllowUnauthenticated not explicitly disabled"
      fi
      ;;
    dnf|yum)
      local _dnf_conf="/etc/dnf/dnf.conf"; [ -f /etc/yum.conf ] && ! [ -f "$_dnf_conf" ] && _dnf_conf="/etc/yum.conf"
      if [ -f "$_dnf_conf" ] && grep -q "^gpgcheck=1" "$_dnf_conf" 2>/dev/null; then
        _apass pkgintegrity "dnf: gpgcheck=1 enforced in $_dnf_conf"
      else
        _awarn pkgintegrity "dnf: gpgcheck=1 not set in $_dnf_conf"
      fi
      ;;
    pacman)
      if [ -f /etc/pacman.conf ] && grep -qE "^SigLevel\s*=\s*Required" /etc/pacman.conf 2>/dev/null; then
        _apass pkgintegrity "pacman: SigLevel=Required enforced"
      else
        _awarn pkgintegrity "pacman: SigLevel not set to Required"
      fi
      ;;
    *)
      _awarn pkgintegrity "Package integrity audit not supported for PKG_MGR=$PKG_MGR"
      ;;
  esac

  echo ""
  echo "[ USB/peripheral control ]"
  if command -v usbguard >/dev/null 2>&1; then
    if systemctl is-active usbguard >/dev/null 2>&1; then
      _apass usb "usbguard is installed and running"
      if [ -f /etc/usbguard/rules.conf ]; then
        _apass usb "usbguard rules configured at /etc/usbguard/rules.conf"
      else
        _awarn usb "usbguard running but no rules.conf found"
      fi
    else
      _awarn usb "usbguard installed but not running"
    fi
  else
    _awarn usb "usbguard not installed (USB devices uncontrolled)"
  fi

  echo ""
  echo "[ SBOM integrity ]"
  if [ -f "${SBOM_DIR}/baseline.json" ] && [ -f "${SBOM_DIR}/latest.json" ]; then
    if command -v jq >/dev/null 2>&1; then
      local _base_pkgs _cur_pkgs _added _removed
      _base_pkgs=$(jq -r '.packages[]?.name // .components[]?.name' "${SBOM_DIR}/baseline.json" 2>/dev/null | sort -u)
      _cur_pkgs=$(jq -r '.packages[]?.name // .components[]?.name' "${SBOM_DIR}/latest.json" 2>/dev/null | sort -u)
      _added=$(comm -13 <(echo "$_base_pkgs") <(echo "$_cur_pkgs") | grep -c . || true)
      _removed=$(comm -23 <(echo "$_base_pkgs") <(echo "$_cur_pkgs") | grep -c . || true)
      if [ "${_added:-0}" -eq 0 ] && [ "${_removed:-0}" -eq 0 ]; then
        _apass sbom "SBOM matches baseline (no package drift)"
      else
        _awarn sbom "SBOM drift: ${_added} added, ${_removed} removed since baseline"
      fi
    else
      _awarn sbom "jq not installed; cannot diff SBOM against baseline"
    fi
  elif [ "${ENABLE_SBOM:-no}" = "yes" ]; then
    _awarn sbom "SBOM enabled but no baseline at ${SBOM_DIR}/baseline.json (run once to establish)"
  else
    _awarn sbom "SBOM tracking disabled (set ENABLE_SBOM=yes to record package baseline)"
  fi

  echo ""
  echo "[ Immutable OS ]"
  detect_immutable_os
  if [ -n "$IMMUTABLE_OS" ]; then
    _apass immutable "Immutable OS detected: $IMMUTABLE_OS (package installs are layered / image-baked)"
  else
    _apass immutable "Mutable OS (standard package management)"
  fi

  echo ""
  echo "=== Summary: PASS=$pass  WARN=$warn  FAIL=$fail ==="
  echo ""

  if [ -n "${REPORT_FILE:-}" ]; then
    _dispatch_report "$pass" "$warn" "$fail" "${_results[@]}"
  fi
}

_write_json_report() {
  local pass="$1" warn="$2" fail="$3"
  shift 3
  local ts
  ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
  local out="$REPORT_FILE"
  # Delete any pre-existing symlink then create with restrictive mode before writing.
  [ -L "$out" ] && rm -f "$out"
  ( umask 0077; : > "$out" ) || { log "[ERROR] cannot create $out"; return 1; }
  {
    printf '{\n'
    printf '  "generated": "%s",\n' "$ts"
    printf '  "summary": {"pass": %d, "warn": %d, "fail": %d},\n' "$pass" "$warn" "$fail"
    printf '  "findings": [\n'
    local first=1
    for item in "$@"; do
      [ "$first" -eq 0 ] && printf ',\n'
      printf '    %s' "$item"
      first=0
    done
    printf '\n  ]\n}\n'
  } > "$out"
  log "JSON report written to $out"
}

_write_html_report() {
  local pass="$1" warn="$2" fail="$3"
  shift 3
  local total=$((pass + warn + fail))
  local score=0
  [ "$total" -gt 0 ] && score=$(( (pass * 100) / total ))
  local ts
  ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
  local out="$REPORT_FILE"
  [ -L "$out" ] && rm -f "$out"
  ( umask 0077; : > "$out" ) || { log "[ERROR] cannot create $out"; return 1; }
  {
    cat <<HTML_HEADER
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Hotbox Security Audit Report</title>
<style>
body{font-family:sans-serif;margin:2em;background:#f8f9fa;color:#212529}
h1{color:#343a40}
.summary{display:flex;gap:1.5em;margin-bottom:1.5em}
.badge{padding:.6em 1.2em;border-radius:.4em;font-weight:bold;font-size:1.1em;color:#fff}
.pass{background:#28a745}.warn{background:#ffc107;color:#212529}.fail{background:#dc3545}
.score{font-size:2em;font-weight:bold;margin-bottom:.5em}
table{border-collapse:collapse;width:100%;background:#fff;border-radius:.4em;overflow:hidden;box-shadow:0 1px 4px rgba(0,0,0,.1)}
th{background:#343a40;color:#fff;padding:.7em 1em;text-align:left}
td{padding:.6em 1em;border-bottom:1px solid #dee2e6}
tr:last-child td{border-bottom:none}
.r-PASS{color:#28a745;font-weight:bold}
.r-WARN{color:#856404;font-weight:bold}
.r-FAIL{color:#dc3545;font-weight:bold}
footer{margin-top:2em;font-size:.85em;color:#6c757d}
</style>
</head>
<body>
<h1>Hotbox Security Audit Report</h1>
<p>Generated: ${ts}</p>
<div class="score">Score: ${score}%</div>
<div class="summary">
  <span class="badge pass">PASS: ${pass}</span>
  <span class="badge warn">WARN: ${warn}</span>
  <span class="badge fail">FAIL: ${fail}</span>
</div>
<table>
<tr><th>Category</th><th>Result</th><th>Finding</th></tr>
HTML_HEADER
    local _he
    _he() {
      local s="$1"
      s="${s//&/&amp;}"
      s="${s//</&lt;}"
      s="${s//>/&gt;}"
      s="${s//\"/&quot;}"
      printf '%s' "$s"
    }
    for item in "$@"; do
      local cat result msg
      cat=$(echo "$item" | sed 's/.*"category":"\([^"]*\)".*/\1/')
      result=$(echo "$item" | sed 's/.*"result":"\([^"]*\)".*/\1/')
      msg=$(echo "$item" | sed 's/.*"msg":"\([^"]*\)".*/\1/')
      printf '<tr><td>%s</td><td class="r-%s">%s</td><td>%s</td></tr>\n' \
        "$(_he "$cat")" "$(_he "$result")" "$(_he "$result")" "$(_he "$msg")"
    done
    cat <<HTML_FOOTER
</table>
<footer>Generated by Hotbox &mdash; <a href="https://github.com/Martian1337/hotbox">github.com/Martian1337/hotbox</a></footer>
</body>
</html>
HTML_FOOTER
  } > "$out"
  log "HTML report written to $out"
}

_validate_report_path() {
  # Refuse to write reports over system files or through symlinks.
  # Called from _dispatch_report before any redirect.
  local path="$1"
  # Reject empty
  [ -z "$path" ] && { log "[ERROR] --report path is empty"; return 1; }
  # Reject known dangerous system files by exact match
  case "$path" in
    /etc/*|/boot/*|/dev/*|/proc/*|/sys/*|/var/log/wtmp|/var/log/btmp|/var/log/lastlog)
      log "[ERROR] --report=$path refuses to write into system-critical path"
      return 1 ;;
  esac
  # If the target exists and is a symlink, refuse (symlink-follow attack)
  if [ -L "$path" ]; then
    log "[ERROR] --report=$path is a symlink; refusing to follow"
    return 1
  fi
  # Parent directory must exist and not be a symlink
  local parent
  parent=$(dirname -- "$path")
  if [ -L "$parent" ]; then
    log "[ERROR] --report parent directory $parent is a symlink; refusing"
    return 1
  fi
  if [ ! -d "$parent" ]; then
    log "[ERROR] --report parent directory $parent does not exist"
    return 1
  fi
  return 0
}

_dispatch_report() {
  local pass="$1" warn="$2" fail="$3"
  shift 3
  _validate_report_path "$REPORT_FILE" || return 0
  case "${REPORT_FILE##*.}" in
    html|htm) _write_html_report "$pass" "$warn" "$fail" "$@" ;;
    *)        _write_json_report "$pass" "$warn" "$fail" "$@" ;;
  esac
}

# --- Subcommand: remote ---
# Apply hardening to many hosts over SSH. Requires public-key auth and sudo
# on each target. Usage: hotbox remote [hotbox-flags] -- host1 [host2 ...]
_remote_usage() {
  cat <<EOF
Usage: hotbox remote [hotbox-flags] -- host1 [host2 ...]

Flags before '--' are passed verbatim to hotbox on each remote host.
Hosts follow '--'.

Environment:
  HOTBOX_SSH_USER         Remote user  (default: current user)
  HOTBOX_SSH_KEY          SSH key path (default: ssh-agent)
  HOTBOX_SSH_PORT         SSH port     (default: 22)
  HOTBOX_CONFIG           Local config file to upload
  HOTBOX_PARALLEL         Run in parallel (yes/no, default: no)
  HOTBOX_TIMEOUT          Connect timeout seconds (default: 30)
  HOTBOX_TRUST_NEW_HOSTS  Accept first-connection host keys (default: no)

Examples:
  hotbox remote --harden=ssh --dry-run -- 10.0.0.1 10.0.0.2
  hotbox remote --profile=aws-baseline -- web1 db1
  HOTBOX_SSH_USER=ubuntu hotbox remote --auto -- 192.168.1.10
EOF
}

_remote_run_host() {
  local host="$1"
  local log_prefix="[${host}]"
  echo "${log_prefix} Connecting..."
  local remote_dir
  remote_dir=$(ssh "${_REMOTE_SSH_OPTS[@]}" "${_REMOTE_SSH_USER}@${host}" \
    'sudo -n mktemp -d /var/tmp/hotbox-XXXXXX 2>/dev/null || mktemp -d /tmp/hotbox-XXXXXX')
  if [ -z "$remote_dir" ]; then
    echo "${log_prefix} FAILED: could not create remote temp dir" >&2
    return 1
  fi
  ssh "${_REMOTE_SSH_OPTS[@]}" "${_REMOTE_SSH_USER}@${host}" \
    "sudo -n chmod 0700 '${remote_dir}' 2>/dev/null || chmod 0700 '${remote_dir}'" || true
  scp -q -P "$_REMOTE_SSH_PORT" \
    ${_REMOTE_SSH_KEY:+-i "$_REMOTE_SSH_KEY"} \
    "$_REMOTE_SCRIPT_PATH" "${_REMOTE_SSH_USER}@${host}:${remote_dir}/hotbox.sh"
  ssh "${_REMOTE_SSH_OPTS[@]}" "${_REMOTE_SSH_USER}@${host}" \
    "sudo -n chown root:root '${remote_dir}/hotbox.sh' 2>/dev/null && sudo -n chmod 0700 '${remote_dir}/hotbox.sh' 2>/dev/null" || true
  local config_flag=""
  if [ -n "${_REMOTE_CONFIG:-}" ] && [ -f "$_REMOTE_CONFIG" ]; then
    scp -q -P "$_REMOTE_SSH_PORT" \
      ${_REMOTE_SSH_KEY:+-i "$_REMOTE_SSH_KEY"} \
      "$_REMOTE_CONFIG" "${_REMOTE_SSH_USER}@${host}:${remote_dir}/hotbox.conf"
    ssh "${_REMOTE_SSH_OPTS[@]}" "${_REMOTE_SSH_USER}@${host}" \
      "sudo -n chown root:root '${remote_dir}/hotbox.conf' 2>/dev/null && sudo -n chmod 0600 '${remote_dir}/hotbox.conf' 2>/dev/null" || true
    config_flag="--config=${remote_dir}/hotbox.conf"
  fi
  echo "${log_prefix} Running hotbox ${_REMOTE_FLAGS[*]:-} ${config_flag:-}..."
  local serialized_flags=""
  if [ "${#_REMOTE_FLAGS[@]}" -gt 0 ]; then
    serialized_flags=$(printf '%q ' "${_REMOTE_FLAGS[@]}")
  fi
  ssh "${_REMOTE_SSH_OPTS[@]}" "${_REMOTE_SSH_USER}@${host}" \
    "sudo bash '${remote_dir}/hotbox.sh' ${config_flag} ${serialized_flags} 2>&1" | \
    sed "s/^/${log_prefix} /"
  local exit_code="${PIPESTATUS[0]}"
  ssh "${_REMOTE_SSH_OPTS[@]}" "${_REMOTE_SSH_USER}@${host}" \
    "sudo -n rm -rf '${remote_dir}' 2>/dev/null || rm -rf '${remote_dir}'" 2>/dev/null || true
  if [ "$exit_code" -eq 0 ]; then
    echo "${log_prefix} Done."
  else
    echo "${log_prefix} FAILED (exit code $exit_code)" >&2
    return "$exit_code"
  fi
}

run_remote_subcommand() {
  if [ "$#" -eq 0 ] || [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
    _remote_usage; return 0
  fi
  _REMOTE_SSH_USER="${HOTBOX_SSH_USER:-$(id -un)}"
  _REMOTE_SSH_PORT="${HOTBOX_SSH_PORT:-22}"
  _REMOTE_SSH_KEY="${HOTBOX_SSH_KEY:-}"
  _REMOTE_CONFIG="${HOTBOX_CONFIG:-}"
  local timeout="${HOTBOX_TIMEOUT:-30}"
  local parallel="${HOTBOX_PARALLEL:-no}"
  # Locate the script we should ship. Use $0 resolved (may be /usr/local/sbin/hotbox).
  _REMOTE_SCRIPT_PATH=$(readlink -f "$0" 2>/dev/null || echo "$0")
  if [ ! -f "$_REMOTE_SCRIPT_PATH" ]; then
    echo "[ERROR] cannot locate this hotbox script for upload" >&2; return 1
  fi
  # Split at '--' into flags and hosts
  _REMOTE_FLAGS=()
  local hosts=() sep=0 a
  for a in "$@"; do
    if [ "$a" = "--" ]; then sep=1; continue; fi
    if [ "$sep" -eq 0 ]; then _REMOTE_FLAGS+=("$a")
    else hosts+=("$a"); fi
  done
  if [ "${#hosts[@]}" -eq 0 ]; then
    echo "[ERROR] no hosts specified. Use: hotbox remote [flags] -- host1 [host2 ...]" >&2
    return 1
  fi
  # SSH options
  local strict="${HOTBOX_TRUST_NEW_HOSTS:-no}" strict_opt="yes"
  if [ "$strict" = "yes" ]; then
    echo "[WARN] HOTBOX_TRUST_NEW_HOSTS=yes; host keys accepted on first connection (MITM risk)" >&2
    strict_opt="accept-new"
  fi
  _REMOTE_SSH_OPTS=(
    -o "StrictHostKeyChecking=${strict_opt}"
    -o "BatchMode=yes"
    -o "ConnectTimeout=${timeout}"
    -o "PasswordAuthentication=no"
    -p "$_REMOTE_SSH_PORT"
  )
  [ -n "$_REMOTE_SSH_KEY" ] && _REMOTE_SSH_OPTS+=(-i "$_REMOTE_SSH_KEY")

  local failed=()
  if [ "$parallel" = "yes" ]; then
    local pids=() h
    for h in "${hosts[@]}"; do _remote_run_host "$h" & pids+=($!); done
    local i
    for i in "${!pids[@]}"; do
      wait "${pids[$i]}" || failed+=("${hosts[$i]}")
    done
  else
    local h
    for h in "${hosts[@]}"; do
      _remote_run_host "$h" || failed+=("$h")
    done
  fi
  echo ""
  echo "=== hotbox remote summary ==="
  echo "  Hosts attempted : ${#hosts[@]}"
  echo "  Failed          : ${#failed[@]}"
  if [ "${#failed[@]}" -gt 0 ]; then
    echo "  Failed hosts    : ${failed[*]}"
    return 1
  fi
  echo "All hosts hardened successfully."
}

# --- Subcommand: fleet ---
# Aggregate --audit JSON reports from many hosts into an HTML dashboard.
# Usage: hotbox fleet --input=DIR [--output=FILE]
#        hotbox fleet --fetch --hosts=h1,h2,h3 [--output=FILE]
_fleet_usage() {
  cat <<'EOF'
Usage: hotbox fleet [options]

Local mode:
  --input=DIR         Directory of JSON audit reports (recursively globbed)
  --output=FILE       Output HTML dashboard (default: fleet-dashboard.html)

Fetch mode:
  --fetch             SSH to each host, run `hotbox --audit`, pull the JSON
  --hosts=LIST        Comma-separated list of hosts (required with --fetch)
  --user=NAME         SSH username (default: current user)
  --port=N            SSH port (default: 22)
  --key=PATH          SSH private key (default: ssh-agent / ~/.ssh/id_*)

Examples:
  hotbox fleet --input=/var/log/hotbox-audits --output=/srv/www/hotbox.html
  hotbox fleet --fetch --hosts=web1,web2,db1 --user=ops --output=fleet.html
EOF
}

_fleet_extract_host() {
  local f="$1" hint
  hint=$(basename "$f" .json)
  hint=${hint#hotbox-audit-}
  hint=${hint#hotbox-}
  hint=${hint%_[0-9]*}
  hint=${hint%-[0-9]*}
  if command -v jq >/dev/null 2>&1; then
    local h
    h=$(jq -r '.host // empty' "$f" 2>/dev/null)
    [ -n "$h" ] && hint="$h"
  fi
  printf '%s' "$hint"
}

_fleet_extract_counts() {
  local f="$1"
  if command -v jq >/dev/null 2>&1; then
    jq -r '"\(.summary.pass // 0) \(.summary.warn // 0) \(.summary.fail // 0)"' "$f" 2>/dev/null || echo "0 0 0"
  else
    local p w fa
    p=$(grep -oE '"pass"[[:space:]]*:[[:space:]]*[0-9]+' "$f" | head -1 | grep -oE '[0-9]+' | tail -1 || echo 0)
    w=$(grep -oE '"warn"[[:space:]]*:[[:space:]]*[0-9]+' "$f" | head -1 | grep -oE '[0-9]+' | tail -1 || echo 0)
    fa=$(grep -oE '"fail"[[:space:]]*:[[:space:]]*[0-9]+' "$f" | head -1 | grep -oE '[0-9]+' | tail -1 || echo 0)
    echo "$p $w $fa"
  fi
}

_fleet_extract_findings() {
  local f="$1"
  command -v jq >/dev/null 2>&1 || return 0
  jq -c '.findings[]? | select(.result != "PASS")' "$f" 2>/dev/null || true
}

run_fleet_subcommand() {
  if [ "$#" -eq 0 ] || [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
    _fleet_usage; return 0
  fi
  local input_dir="" output_file="fleet-dashboard.html"
  local do_fetch=0 hosts="" ssh_user="${USER:-root}" ssh_port=22 ssh_key=""
  local arg
  for arg in "$@"; do
    case "$arg" in
      --input=*)  input_dir="${arg#*=}" ;;
      --output=*) output_file="${arg#*=}" ;;
      --fetch)    do_fetch=1 ;;
      --hosts=*)  hosts="${arg#*=}" ;;
      --user=*)   ssh_user="${arg#*=}" ;;
      --port=*)   ssh_port="${arg#*=}" ;;
      --key=*)    ssh_key="${arg#*=}" ;;
      *) echo "[ERROR] unknown argument: $arg" >&2; return 1 ;;
    esac
  done
  # Fetch mode
  if [ "$do_fetch" -eq 1 ]; then
    [ -z "$hosts" ] && { echo "[ERROR] --fetch requires --hosts=host1,host2,..." >&2; return 1; }
    input_dir=$(mktemp -d /tmp/hotbox-fleet-XXXXXX)
    # shellcheck disable=SC2064
    trap "rm -rf '$input_dir'" RETURN
    local ssh_opts=(
      -o "StrictHostKeyChecking=yes" -o "BatchMode=yes"
      -o "ConnectTimeout=30" -o "PasswordAuthentication=no" -p "$ssh_port"
    )
    [ -n "$ssh_key" ] && ssh_opts+=(-i "$ssh_key")
    local host_list=() host
    IFS=',' read -ra host_list <<< "$hosts"
    for host in "${host_list[@]}"; do
      [ -z "$host" ] && continue
      echo "[INFO] $host: running audit..."
      local remote_tmp="/tmp/hotbox-audit-$$.json"
      if ! ssh "${ssh_opts[@]}" "${ssh_user}@${host}" \
           "sudo hotbox --audit --report=$remote_tmp" >/dev/null 2>&1; then
        echo "[WARN] $host: audit failed; skipping" >&2; continue
      fi
      if ! scp -q -P "$ssh_port" ${ssh_key:+-i "$ssh_key"} \
           "${ssh_user}@${host}:${remote_tmp}" "$input_dir/${host}.json" 2>/dev/null; then
        echo "[WARN] $host: could not fetch report" >&2
      fi
      ssh "${ssh_opts[@]}" "${ssh_user}@${host}" "sudo rm -f $remote_tmp" 2>/dev/null || true
    done
  fi
  [ -z "$input_dir" ] && { echo "[ERROR] --input=DIR is required (or use --fetch)" >&2; return 1; }
  [ ! -d "$input_dir" ] && { echo "[ERROR] input dir not found: $input_dir" >&2; return 1; }
  # Guard output path
  if [ -L "$output_file" ]; then rm -f "$output_file"; fi
  ( umask 0022; : > "$output_file" ) || { echo "[ERROR] cannot create $output_file" >&2; return 1; }

  local total_hosts=0 total_pass=0 total_warn=0 total_fail=0
  local ts
  ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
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
details summary { cursor: pointer; padding: 0.3em 0; }
</style>
</head>
<body>
<h1>Hotbox Fleet Dashboard</h1>
<div class="meta">Generated $ts, source: $(echo "$input_dir" | sed 's/</\&lt;/g;s/>/\&gt;/g')</div>
HTML_HEADER
    local rows="" report host p w fa row_class finding cat_msg
    while IFS= read -r -d '' report; do
      total_hosts=$((total_hosts+1))
      host=$(_fleet_extract_host "$report")
      read -r p w fa <<< "$(_fleet_extract_counts "$report")"
      total_pass=$((total_pass + p))
      total_warn=$((total_warn + w))
      total_fail=$((total_fail + fa))
      row_class="pass"
      [ "$fa" -gt 0 ] && row_class="fail"
      [ "$fa" -eq 0 ] && [ "$w" -gt 0 ] && row_class="warn"
      rows+="<tr><td class=\"host\">${host}</td><td class=\"pass\">${p}</td><td class=\"warn\">${w}</td><td class=\"fail\">${fa}</td><td>"
      if [ "$fa" -gt 0 ] || [ "$w" -gt 0 ]; then
        rows+="<details><summary>view</summary><ul>"
        while IFS= read -r finding; do
          [ -z "$finding" ] && continue
          cat_msg=$(printf '%s' "$finding" | sed 's/[<>&]//g')
          rows+="<li>${cat_msg}</li>"
        done < <(_fleet_extract_findings "$report")
        rows+="</ul></details>"
      fi
      rows+="</td></tr>"
    done < <(find "$input_dir" -type f -name '*.json' -print0 2>/dev/null)
    cat <<HTML_TILES
<div class="tile"><b>${total_hosts}</b><br>hosts</div>
<div class="tile pass"><b>${total_pass}</b><br>PASS</div>
<div class="tile warn"><b>${total_warn}</b><br>WARN</div>
<div class="tile fail"><b>${total_fail}</b><br>FAIL</div>

<table>
<thead>
<tr><th>Host</th><th>Pass</th><th>Warn</th><th>Fail</th><th>Findings</th></tr>
</thead>
<tbody>
${rows}
</tbody>
</table>
</body>
</html>
HTML_TILES
  } > "$output_file"
  echo "[INFO] $total_hosts host(s) aggregated -> $output_file"
  echo "[INFO] Fleet totals: PASS=$total_pass WARN=$total_warn FAIL=$total_fail"
}

generate_completion() {
  cat <<'COMPLETION_EOF'
# Hotbox bash/zsh completion
# Source this file or install to /etc/bash_completion.d/hotbox
_hotbox_complete() {
  local cur prev
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  local subs="fleet remote audit"
  local flags="--auto --dry-run --preflight-only --audit --harden --harden=ssh --harden=web --harden=both --profile= --config= --log-format= --report= --enable-redteam --generate-completion --help -a -ac -aw -nginx -apache -both -opsec -sg -h"
  local profiles="secure-baseline web-baseline c2-baseline aws-baseline gcp-baseline docker-host"
  local log_formats="text json"
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=($(compgen -W "$subs $flags" -- "$cur")); return 0
  fi
  case "$prev" in
    --profile=*|--profile)
      COMPREPLY=($(compgen -W "$profiles" -- "$cur")); return 0 ;;
    --log-format=*|--log-format)
      COMPREPLY=($(compgen -W "$log_formats" -- "$cur")); return 0 ;;
    --config=*|--report=*)
      COMPREPLY=($(compgen -f -- "$cur")); return 0 ;;
  esac
  case "$cur" in
    --profile=*)
      COMPREPLY=($(compgen -W "$(echo "$profiles" | tr ' ' '\n' | sed 's/^/--profile=/')" -- "$cur")); return 0 ;;
    --log-format=*)
      COMPREPLY=($(compgen -W "$(echo "$log_formats" | tr ' ' '\n' | sed 's/^/--log-format=/')" -- "$cur")); return 0 ;;
  esac
  COMPREPLY=($(compgen -W "$flags" -- "$cur"))
}
if [[ -n "${ZSH_VERSION:-}" ]]; then
  autoload -U +X bashcompinit && bashcompinit
fi
complete -F _hotbox_complete hotbox
complete -F _hotbox_complete hotbox.sh
COMPLETION_EOF
}

main() {
  # Subcommand dispatch. When the first positional arg is one of the known
  # subcommand names, shift it off and dispatch. Everything else falls through
  # to the standard hardening flow. Kept above _validate_runtime_paths so
  # subcommands can define their own LOGFILE policy if needed.
  case "${1:-}" in
    fleet)  shift; run_fleet_subcommand "$@"; exit $? ;;
    remote) shift; run_remote_subcommand "$@"; exit $? ;;
  esac

  # Reject shell-metacharacter injection in LOGFILE/BACKUP_DIR/ROLLBACK_SCRIPT
  # BEFORE the first log write and before those values are interpolated into
  # generated scripts.
  _validate_runtime_paths

  # --c2-persist is the entry point for the systemd/cron persistence units.
  # It runs the user-provided hook at /etc/hotbox/c2-persist.sh (if any) and exits,
  # so the unit doesn't crash with "Unknown argument" on every boot.
  # Scan all positional args (not just $1) so flag order doesn't matter.
  local _is_persist=0
  for _arg in "$@"; do
    if [ "$_arg" = "--c2-persist" ]; then _is_persist=1; break; fi
  done
  if [ "$_is_persist" -eq 1 ]; then
    local hook="/etc/hotbox/c2-persist.sh"
    local hook_dir="/etc/hotbox"
    # Refuse to exec anything not owned by root and non-writable by others.
    # This mirrors load_config_file's guard so an attacker who wrote to the
    # hook cannot get root code exec at boot.
    if [ -x "$hook" ]; then
      local owner mode dir_owner dir_mode
      owner=$(stat -c '%u' "$hook" 2>/dev/null || echo -1)
      mode=$(stat -c '%a' "$hook" 2>/dev/null || echo 777)
      dir_owner=$(stat -c '%u' "$hook_dir" 2>/dev/null || echo -1)
      dir_mode=$(stat -c '%a' "$hook_dir" 2>/dev/null || echo 777)
      if [ "$owner" != "0" ] || [ "$dir_owner" != "0" ]; then
        echo "[c2-persist] refusing $hook: not root-owned (file=$owner dir=$dir_owner)" >&2
        exit 1
      fi
      case "$mode" in
        700|500|750|550|755|755) : ;;
        *)
          # Anything writable by group or other is unsafe
          if [ "${mode: -1}" -ge 2 ] 2>/dev/null || [ "${mode:1:1}" -ge 2 ] 2>/dev/null; then
            echo "[c2-persist] refusing $hook: writable by group/other (mode=$mode)" >&2
            exit 1
          fi ;;
      esac
      case "$dir_mode" in
        700|750|755) : ;;
        *)
          if [ "${dir_mode: -1}" -ge 2 ] 2>/dev/null || [ "${dir_mode:1:1}" -ge 2 ] 2>/dev/null; then
            echo "[c2-persist] refusing $hook: dir $hook_dir writable by group/other (mode=$dir_mode)" >&2
            exit 1
          fi ;;
      esac
      exec "$hook"
    fi
    echo "[c2-persist] No executable hook at $hook; nothing to do." >&2
    exit 0
  fi

  # Parse args (support multiple flags) BEFORE heavy checks so help works without root
  local AUTO_ALL=0 AUTO_WEBSERVER="" AUTO_C2=0 AUTO_OPSEC=0 OPSEC_ONLY=0
  local HARDEN_REQUESTED=0 HARDEN_TARGET="both" HARDEN_ONLY=0
  local PROFILE_NAME=""

  # First pass: pull out --config / --log-format / --profile so they take
  # effect before any subsequent flag overrides their defaults. Also
  # handles --help so it doesn't require root.
  local _i _filtered=()
  for _i in "$@"; do
    case "$_i" in
      --config=*)     CONFIG_FILE="${_i#*=}" ;;
      --log-format=*) LOG_FORMAT="${_i#*=}"
                      case "$LOG_FORMAT" in text|json) : ;;
                        *) echo "[ERROR] --log-format: $LOG_FORMAT (use text|json)" >&2; exit 1 ;;
                      esac ;;
      --profile=*)    PROFILE_NAME="${_i#*=}" ;;
      --enable-redteam) ENABLE_REDTEAM=1 ;;
      --audit) AUDIT_MODE=1 ;;
      --report=*) REPORT_FILE="${_i#*=}" ;;
      --generate-completion) generate_completion; exit 0 ;;
      -h|--help|\?|\-\?) print_help; exit 0 ;;
      *) _filtered+=("$_i") ;;
    esac
  done
  set -- "${_filtered[@]}"

  load_config_file "$CONFIG_FILE"
  if [ -n "$PROFILE_NAME" ]; then
    apply_profile "$PROFILE_NAME"
    if [ -n "${HOTBOX_PROFILE_REQUESTS_HARDEN:-}" ]; then
      HARDEN_REQUESTED=1
      HARDEN_TARGET="$HOTBOX_PROFILE_REQUESTS_HARDEN"
    fi
  fi

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --dry-run)
        DRY_RUN=1; log "Running in dry-run mode. No changes will be applied." ;;
      --preflight-only)
        PREFLIGHT_ONLY=1; log "Running in preflight-only mode. No changes will be applied." ;;
      -sg)
        SKIP_GLOBALS=1 ;;
      --auto|-a)
        AUTO_ALL=1; SKIP_PROMPTS=1; SERVER_MODE="both"; INSTALL_NGINX="yes"; INSTALL_APACHE="yes" ;;
      -aw)
        SKIP_WEB_PROMPTS=1; AUTO_WEBSERVER="both" ;;
      -nginx)
        AUTO_WEBSERVER="nginx"; SKIP_WEB_PROMPTS=1 ;;
      -apache)
        AUTO_WEBSERVER="apache"; SKIP_WEB_PROMPTS=1 ;;
      -both)
        AUTO_WEBSERVER="both"; SKIP_WEB_PROMPTS=1 ;;
      -ac)
        AUTO_C2=1; SKIP_C2_PROMPTS=1 ;;
      -opsec)
        AUTO_OPSEC=1; SKIP_OPSEC_PROMPTS=1 ;;
      --harden|-harden)
        HARDEN_REQUESTED=1; HARDEN_TARGET="both" ;;
      --harden=*|-harden=*)
        HARDEN_REQUESTED=1; HARDEN_TARGET="${1#*=}"; HARDEN_TARGET=$(echo "$HARDEN_TARGET" | tr 'A-Z' 'a-z');
        case "$HARDEN_TARGET" in ssh|web|both) : ;; *) echo "[ERROR] Invalid value for --harden: $HARDEN_TARGET (use ssh|web|both)" >&2; print_help; exit 1 ;; esac ;;
      *)
        echo "[ERROR] Unknown or unsupported argument: $1" >&2; echo; print_help; exit 1 ;;
    esac
    shift
  done

  # Determine if running in harden-only mode (no auto ops, but harden requested)
  if [ "$HARDEN_REQUESTED" -eq 1 ] && [ "$AUTO_ALL" -eq 0 ] && [ -z "$AUTO_WEBSERVER" ] && [ "$AUTO_C2" -eq 0 ] && [ "$AUTO_OPSEC" -eq 0 ] && [ -z "${SERVER_MODE:-}" ]; then
    HARDEN_ONLY=1
  fi

  # Determine if running in opsec-only mode (no auto web/c2/both requested)
  if [ "$AUTO_OPSEC" -eq 1 ] && [ "$AUTO_ALL" -eq 0 ] && [ -z "$AUTO_WEBSERVER" ] && [ "$AUTO_C2" -eq 0 ] && [ -z "${SERVER_MODE:-}" ]; then
    OPSEC_ONLY=1
  fi

  # Now perform environment checks
  # Allow help to run as non-root; otherwise require root for actual operations
  check_root
  detect_distro
  detect_pkg_manager
  detect_service_name
  detect_immutable_os
  if [ -n "$IMMUTABLE_OS" ]; then
    log "[INFO] Immutable OS detected: $IMMUTABLE_OS. Packages will be layered/skipped, not installed directly."
  fi
  # Skip network check for opsec-only and harden-only runs to avoid unnecessary requirement
  if [ "$OPSEC_ONLY" -eq 0 ] && [ "$HARDEN_ONLY" -eq 0 ]; then
    check_network
  fi

  # Audit mode: inspect current state, no changes
  if [ "$AUDIT_MODE" -eq 1 ]; then
    run_audit
    exit 0
  fi

  # Reconcile auto flags into mode and defaults
  if [ "$AUTO_OPSEC" -eq 1 ]; then
    ENABLE_PATCHME="yes"
    ENABLE_PURGEME="yes"
  fi
  if [ -n "$AUTO_WEBSERVER" ]; then
    # Normalize to lowercase for safety
    AUTO_WEBSERVER=$(echo "$AUTO_WEBSERVER" | tr 'A-Z' 'a-z')
    case "$AUTO_WEBSERVER" in
      both)
        INSTALL_NGINX="yes"; INSTALL_APACHE="yes" ;;
      nginx)
        INSTALL_NGINX="yes"; INSTALL_APACHE="no" ;;
      apache)
        INSTALL_NGINX="no"; INSTALL_APACHE="yes" ;;
  *) error "Invalid value for -aw selection: $AUTO_WEBSERVER (use nginx|apache|both)" ;;
    esac
    if [[ "${SERVER_MODE:-}" != "both" ]]; then
      SERVER_MODE="web"
    fi
  fi
  if [ "$AUTO_C2" -eq 1 ]; then
    if [[ "${SERVER_MODE:-}" == "web" ]]; then
      SERVER_MODE="both"
    else
      SERVER_MODE="c2"
    fi
    # Initialize C2 defaults for non-interactive runs
    C2_PORT=${C2_PORT:-4444}
    C2_LOCALONLY=${C2_LOCALONLY:-"no"}
    C2_RANDOMIZE_PORT="no"
    C2_PORT_MIN=""
    C2_PORT_MAX=""
    C2_PORTKNOCKING="no"; C2_KNOCK_SEQUENCE=""
    C2_OBFUSCATE_PROCESS="no"; C2_FAKE_PROCNAME=""
    C2_EGRESS_FILTER="no"
    C2_SUPPRESS_LOGS="no"
    C2_PERSISTENCE="no"; C2_PERSIST_METHOD=""
    C2_DEDICATED_USER="no"; C2_USER=""
    C2_TLS="no"; C2_TLS_CERT=""; C2_TLS_KEY=""
    C2_REVERSE_PROXY="no"; C2_PROXY_PORT=""; C2_PROXY_BACKEND_PORT=""
    C2_HEALTHCHECK="no"; C2_HEALTHCHECK_PATH=""
    C2_DYNAMIC_PORTFWD="no"; C2_PORTFWD_SRC=""; C2_PORTFWD_DEST=""
    C2_ACME_CERT="no"; C2_ACME_DOMAIN=""
    C2_DOMAIN_FRONTING="no"; C2_FRONT_DOMAIN=""
    C2_PROXY_RELAY="no"; C2_PROXY_PORT=${C2_PROXY_PORT:-""}
    C2_REMOTE_LOGGING="no"; C2_LOG_REMOTE_HOST=""; C2_LOG_REMOTE_PORT=""
    C2_STAGER_HOSTING="no"; C2_STAGER_FILE=""
    C2_LD_PRELOAD_HIDE="no"
    C2_TRAFFIC_SHAPING="no"; C2_SHAPE_RATE=""
    C2_MULTI_LISTENER="no"; C2_LISTENER_PORTS=""
  fi
  if [ "$AUTO_ALL" -eq 1 ]; then
    # Also ensure C2 defaults initialized
    if [ -z "${C2_RANDOMIZE_PORT:-}" ]; then
      C2_RANDOMIZE_PORT="no"; C2_PORT_MIN=""; C2_PORT_MAX=""
      C2_PORTKNOCKING="no"; C2_KNOCK_SEQUENCE=""
      C2_OBFUSCATE_PROCESS="no"; C2_FAKE_PROCNAME=""
      C2_EGRESS_FILTER="no"; C2_SUPPRESS_LOGS="no"
      C2_PERSISTENCE="no"; C2_PERSIST_METHOD=""; C2_DEDICATED_USER="no"; C2_USER=""
      C2_TLS="no"; C2_TLS_CERT=""; C2_TLS_KEY=""
      C2_REVERSE_PROXY="no"; C2_PROXY_PORT=""; C2_PROXY_BACKEND_PORT=""
      C2_HEALTHCHECK="no"; C2_HEALTHCHECK_PATH=""
      C2_DYNAMIC_PORTFWD="no"; C2_PORTFWD_SRC=""; C2_PORTFWD_DEST=""
      C2_ACME_CERT="no"; C2_ACME_DOMAIN=""
      C2_DOMAIN_FRONTING="no"; C2_FRONT_DOMAIN=""
      C2_PROXY_RELAY="no"; C2_REMOTE_LOGGING="no"; C2_LOG_REMOTE_HOST=""; C2_LOG_REMOTE_PORT=""
      C2_STAGER_HOSTING="no"; C2_STAGER_FILE=""
      C2_LD_PRELOAD_HIDE="no"; C2_TRAFFIC_SHAPING="no"; C2_SHAPE_RATE=""; C2_MULTI_LISTENER="no"; C2_LISTENER_PORTS=""
    fi
    # Ensure base C2 values exist in --auto (-a) mode for preflight checks.
    # Default to localhost-only binding: --auto should not open C2 to the world
    # without an explicit operator decision. Set C2_LOCALONLY=no in a config
    # file or via env to override.
    C2_PORT=${C2_PORT:-4444}
    C2_LOCALONLY=${C2_LOCALONLY:-"yes"}
  fi

  echo "Welcome to Hotbox - Linux Server Hardening Script"
  echo "----------------------------------------------------------------"

  # Informative messages about prompt skipping behavior based on flags
  local _tags=""
  if [ "$DRY_RUN" -eq 1 ]; then _tags="${_tags}[DRY-RUN] "; fi
  if [ "$PREFLIGHT_ONLY" -eq 1 ]; then _tags="${_tags}[PREFLIGHT] "; fi
  if [ "$SKIP_PROMPTS" -eq 1 ]; then
    log "${_tags}All interactive prompts are disabled (--auto). Using defaults for all modules."
  else
    if [ "$SKIP_GLOBALS" -eq 1 ]; then
  log "${_tags}Skipping global prompts and steps (-sg). Will apply only module-specific configs implied by flags and then summarize."
    fi
    if [ "$SKIP_WEB_PROMPTS" -eq 1 ]; then
      log "${_tags}Skipping Web module prompts (selected: ${AUTO_WEBSERVER:-both}). Using defaults for web setup."
    fi
    if [ "$SKIP_C2_PROMPTS" -eq 1 ]; then
      log "${_tags}Skipping C2 module prompts (-ac). Using defaults for C2 setup."
    fi
    if [ "$SKIP_OPSEC_PROMPTS" -eq 1 ]; then
      log "${_tags}Skipping OpSec prompts (-opsec). Using default PatchMe/PurgeMe schedules."
    fi
  fi

  # Harden-only early path
  if [ "$HARDEN_ONLY" -eq 1 ]; then
    if [ "$DRY_RUN" -eq 0 ]; then
      backup_configs
      create_rollback_script
    else
      log "Dry-run: skipping backups and rollback script generation."
    fi
    if [ "$HARDEN_TARGET" = "ssh" ] || [ "$HARDEN_TARGET" = "both" ]; then
      harden_ssh
    fi
    if [ "$HARDEN_TARGET" = "web" ] || [ "$HARDEN_TARGET" = "both" ]; then
      harden_web
    fi
    log "Harden-only mode complete. Exiting."
    print_hardening_summary
    exit 0
  fi

  # If opsec-only requested, configure PatchMe/PurgeMe and exit
  if [ "$OPSEC_ONLY" -eq 1 ]; then
    ENABLE_PATCHME="yes"
    ENABLE_PURGEME="yes"
    if [ "$SKIP_OPSEC_PROMPTS" -eq 0 ] && [ "${SKIP_PROMPTS}" -eq 0 ]; then
      echo "Configure PatchMe schedule"
      PATCHME_SCHEDULE=$(prompt_schedule "PatchMe" "weekly" "0" "1" "3" "1")
      echo "PatchMe will run at: $PATCHME_SCHEDULE"
      echo "Configure PurgeMe schedule"
      PURGEME_SCHEDULE=$(prompt_schedule "PurgeMe" "weekly" "0" "1" "4" "1")
      echo "PurgeMe will run at: $PURGEME_SCHEDULE"
    fi
    setup_patchme_purgeme
    echo "OpSec-only mode complete: PatchMe and PurgeMe configured. Exiting."
    exit 0
  fi

  # Mode selection prompt
  if [[ -z "${SERVER_MODE:-}" ]]; then
    while true; do
      echo "Select server mode:"
      echo "  1) C2 server"
      echo "  2) Web server"
      echo "  3) Both"
      read -rp "Enter choice [1-3]: " MODE_CHOICE
      case "$MODE_CHOICE" in
        1) SERVER_MODE="c2"; break ;;
        2) SERVER_MODE="web"; break ;;
        3) SERVER_MODE="both"; break ;;
        *) echo "Invalid choice. Enter 1, 2, or 3." ;;
      esac
    done
  else
    echo "Mode selected via flags: $SERVER_MODE"
  fi

  # --- Mode-based prompts ---
  if [[ "$SERVER_MODE" == "c2" && "$SKIP_PROMPTS" -eq 0 && "$SKIP_C2_PROMPTS" -eq 0 ]]; then
    prompt_c2_settings
  elif [[ "$SERVER_MODE" == "web" && "$SKIP_PROMPTS" -eq 0 && "$SKIP_WEB_PROMPTS" -eq 0 ]]; then
    # Web-only prompts
    WEB_SERVER_CHOICE=$(prompt_webserver_choice "Would you like to install a web server? (none/nginx/apache/both)" "none")
    INSTALL_NGINX="no"
    INSTALL_APACHE="no"
    case "$WEB_SERVER_CHOICE" in
      nginx) INSTALL_NGINX="yes" ;;
      apache) INSTALL_APACHE="yes" ;;
      both) INSTALL_NGINX="yes"; INSTALL_APACHE="yes" ;;
      *) INSTALL_NGINX="no"; INSTALL_APACHE="no" ;;
    esac
  elif [[ "$SERVER_MODE" == "both" && "$SKIP_PROMPTS" -eq 0 ]]; then
    # Both: ask both sets, but only once for shared prompts
    if [ "$SKIP_C2_PROMPTS" -eq 0 ]; then
      prompt_c2_settings
    fi
    # Web prompts (conditionally skipped by SKIP_WEB_PROMPTS)
    if [ "$SKIP_WEB_PROMPTS" -eq 0 ]; then
      WEB_SERVER_CHOICE=$(prompt_webserver_choice "Would you like to install a web server? (none/nginx/apache/both)" "none")
      INSTALL_NGINX="no"
      INSTALL_APACHE="no"
      case "$WEB_SERVER_CHOICE" in
        nginx) INSTALL_NGINX="yes" ;;
        apache) INSTALL_APACHE="yes" ;;
        both) INSTALL_NGINX="yes"; INSTALL_APACHE="yes" ;;
        *) INSTALL_NGINX="no"; INSTALL_APACHE="no" ;;
      esac
    fi
  fi

  # Prompts for all modes (skip when --auto or -sg)
  if [ "$SKIP_PROMPTS" -eq 0 ] && [ "$SKIP_GLOBALS" -eq 0 ]; then
    SSH_ALLOWED_IP=$(prompt_ip "Enter the IP address allowed to SSH into the server" "$SSH_ALLOWED_IP")
    IPV6_ENABLED=$(prompt_yesno "Enable IPv6 firewall support? (yes/no)" "$IPV6_ENABLED")
    FIREWALL_BACKEND=$(prompt_firewall_backend "Choose firewall backend" "$FIREWALL_BACKEND")
    # Auto-default FQDN to yes when a resolvable domain is present
    local _fqdn_guess="no" _fqdn_candidate
    _fqdn_candidate=$(hostname -f 2>/dev/null || true)
    if [ -n "$_fqdn_candidate" ] && [[ "$_fqdn_candidate" == *.* ]] && [[ "$_fqdn_candidate" != localhost* ]]; then
      _fqdn_guess="yes"
    fi
    SUMMARY_USE_FQDN=$(prompt_yesno "Use FQDN in summary URLs if available? (yes/no)" "${_fqdn_guess}")

    # Offer a one-time override prompt if only private IPs are detected and FQDN is not chosen or invalid
    if [ "${SUMMARY_USE_FQDN}" != "yes" ]; then
      # Collect candidate IPs and inspect for public IPv4
      local _ips _has_public="no" _first_ip
      _ips=$(hostname -I 2>/dev/null | tr ' ' '\n' | sed '/^$/d') || true
      _first_ip=$(echo "$_ips" | head -n1)
      while read -r _ip; do
        if [[ "$_ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
          case "$_ip" in
            10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*|127.*|169.254.*) : ;;
            *) _has_public="yes"; break ;;
          esac
        fi
      done <<< "$_ips"
      if [ "$_has_public" = "no" ] && [ -n "$_first_ip" ]; then
        read -rp "Detected only private addresses (e.g., $_first_ip). Enter a public IP or FQDN to display in the summary (or press Enter to skip): " _summary_override
        if [ -n "$_summary_override" ]; then
          export SUMMARY_HOST_OVERRIDE="$_summary_override"
        fi
      fi
    fi
    ENABLE_AUDITD=$(prompt_yesno "Enable auditd system auditing? (yes/no)" "$ENABLE_AUDITD")
    ENABLE_TMP_HARDEN=$(prompt_yesno "Enable /tmp hardening (noexec,nosuid,nodev)? (yes/no)" "$ENABLE_TMP_HARDEN")
    ENABLE_BLOCKLISTS=$(prompt_yesno "Enable IP blocklists? (yes/no)" "$ENABLE_BLOCKLISTS")
    if [ "$ENABLE_BLOCKLISTS" = "yes" ]; then
      ENABLE_SPAMHAUS=$(prompt_yesno "Include Spamhaus DROP list? (yes/no)" "yes")
      ENABLE_ETBLOCKS=$(prompt_yesno "Include Emerging Threats blocklist? (yes/no)" "yes")
    fi
    while true; do
      read -rp "Enter Fail2ban ban time in seconds [$FAIL2BAN_BANTIME]: " input
      input=${input:-$FAIL2BAN_BANTIME}
      if [[ "$input" =~ ^[0-9]+$ ]]; then
        FAIL2BAN_BANTIME="$input"
        break
      else
        echo "Invalid input, enter an integer."
      fi
    done
    while true; do
      read -rp "Enter Fail2ban max retry attempts [$FAIL2BAN_MAXRETRY]: " input
      input=${input:-$FAIL2BAN_MAXRETRY}
      if [[ "$input" =~ ^[0-9]+$ ]]; then
        FAIL2BAN_MAXRETRY="$input"
        break
      else
        echo "Invalid input, enter an integer."
      fi
    done
    if [ "$SKIP_OPSEC_PROMPTS" -eq 0 ]; then
      ENABLE_PATCHME=$(prompt_yesno "Enable PatchMe (automated updates and reboot)? (yes/no)" "$ENABLE_PATCHME")
      if [ "$ENABLE_PATCHME" = "yes" ]; then
        echo "Configure PatchMe schedule"
        PATCHME_SCHEDULE=$(prompt_schedule "PatchMe" "weekly" "0" "1" "3" "1")
        echo "PatchMe will run at: $PATCHME_SCHEDULE"
      fi
      ENABLE_PURGEME=$(prompt_yesno "Enable PurgeMe (automated log cleanup)? (yes/no)" "$ENABLE_PURGEME")
      if [ "$ENABLE_PURGEME" = "yes" ]; then
        echo "Configure PurgeMe schedule"
        PURGEME_SCHEDULE=$(prompt_schedule "PurgeMe" "weekly" "0" "1" "4" "1")
        echo "PurgeMe will run at: $PURGEME_SCHEDULE"
      fi
    fi
    # New hardening module prompts
    ENABLE_KERNEL_HARDENING=$(prompt_yesno "Apply kernel hardening (sysctl hardening)? (yes/no)" "$ENABLE_KERNEL_HARDENING")
    ENABLE_MAC=$(prompt_yesno "Enable Mandatory Access Control (AppArmor/SELinux enforcing)? (yes/no)" "$ENABLE_MAC")
    ENABLE_ACCOUNT_HARDENING=$(prompt_yesno "Apply account hardening (password policy, aging, lockout)? (yes/no)" "$ENABLE_ACCOUNT_HARDENING")
    ENABLE_AIDE=$(prompt_yesno "Install AIDE file integrity monitoring? (yes/no)" "$ENABLE_AIDE")
    ENABLE_ROOTKIT_SCANNER=$(prompt_yesno "Install rkhunter rootkit scanner? (yes/no)" "$ENABLE_ROOTKIT_SCANNER")
    ENABLE_AUTO_UPDATES=$(prompt_yesno "Configure native automatic security updates? (yes/no)" "$ENABLE_AUTO_UPDATES")
    ENABLE_LYNIS=$(prompt_yesno "Run Lynis security audit after setup? (yes/no)" "$ENABLE_LYNIS")
    ENABLE_SUDO_HARDENING=$(prompt_yesno "Apply sudo hardening (requiretty, logging, env_reset)? (yes/no)" "$ENABLE_SUDO_HARDENING")
    ENABLE_WIREGUARD=$(prompt_yesno "Set up WireGuard VPN? (yes/no)" "$ENABLE_WIREGUARD")
    ENABLE_SSH_2FA=$(prompt_yesno "Configure SSH two-factor auth (TOTP/google-authenticator)? (yes/no)" "$ENABLE_SSH_2FA")
    ENABLE_SURICATA=$(prompt_yesno "Install Suricata IDS? (yes/no)" "$ENABLE_SURICATA")
    ENABLE_MODSECURITY=$(prompt_yesno "Install ModSecurity WAF with OWASP CRS? (yes/no)" "$ENABLE_MODSECURITY")
    ENABLE_SCHEDULED_AUDIT=$(prompt_yesno "Schedule periodic hotbox security audits? (yes/no)" "$ENABLE_SCHEDULED_AUDIT")
    ENABLE_CONTAINER_HARDENING=$(prompt_yesno "Harden Docker daemon (icc=false, userns-remap, no-new-privileges)? (yes/no)" "$ENABLE_CONTAINER_HARDENING")
    ENABLE_CLOUD_HARDENING=$(prompt_yesno "Apply cloud metadata hardening (block IMDS for non-root, IMDSv2)? (yes/no)" "$ENABLE_CLOUD_HARDENING")
    ENABLE_NTP_HARDENING=$(prompt_yesno "Apply NTP/time-sync hardening (chrony, minsources=2)? (yes/no)" "$ENABLE_NTP_HARDENING")
    ENABLE_DNS_SECURITY=$(prompt_yesno "Enable DNS security (DoT + DNSSEC via systemd-resolved or unbound)? (yes/no)" "$ENABLE_DNS_SECURITY")
    if [ "$ENABLE_DNS_SECURITY" = "yes" ]; then
      DNS_MODE=$(prompt_choice "DNS security mode: stub (systemd-resolved DoT) or unbound (local DNSSEC resolver)?" "stub" "stub" "unbound")
    fi
    ENABLE_SSH_CA=$(prompt_yesno "Set up SSH Certificate Authority (ssh-keygen CA + TrustedUserCAKeys)? (yes/no)" "$ENABLE_SSH_CA")
    ENABLE_PACKAGE_INTEGRITY=$(prompt_yesno "Enforce package signing integrity (apt/dnf/pacman)? (yes/no)" "$ENABLE_PACKAGE_INTEGRITY")
    ENABLE_USB_CONTROL=$(prompt_yesno "Enable USB/peripheral control (usbguard)? (yes/no)" "$ENABLE_USB_CONTROL")
    if [ "$ENABLE_USB_CONTROL" = "yes" ]; then
      USB_POLICY=$(prompt_choice "USB control policy?" "allow-hid-block-storage" "allow-hid-block-storage" "allow-all" "block-all")
    fi
  else
    # Non-interactive: ensure sane defaults already set, nothing to prompt
    :
  fi

  # If opsec flags were provided in a combined run and prompts were skipped, ensure schedules exist
  if [ "$AUTO_OPSEC" -eq 1 ] && [ "$OPSEC_ONLY" -eq 0 ] && [ "$SKIP_OPSEC_PROMPTS" -eq 1 ]; then
    # Keep existing defaults unless overridden earlier
    :
  fi

  # Run preflight checks now that inputs are known
  if ! preflight_check; then
    log "Preflight failed. Aborting."
    exit 1
  fi
  if [ "$PREFLIGHT_ONLY" -eq 1 ]; then
    log "Preflight passed. Exiting as requested."
    exit 0
  fi

  # Prepare backup and rollback scaffolding after successful preflight (skip in dry-run)
  if [ "$DRY_RUN" -eq 0 ]; then
    backup_configs
    create_rollback_script
  else
    log "Dry-run: skipping backups and rollback script generation."
  fi


  # --- C2 Feature Execution ---
  # Note: setup_egress_filtering is deferred until the very end of main()
  # (after firewall, fail2ban, auditd, blocklists, patchme/purgeme). It
  # locks OUTPUT to DNS-only, which would otherwise kill every subsequent
  # install_packages / curl the script does.
  if [[ "$SERVER_MODE" == "c2" || "$SERVER_MODE" == "both" ]]; then
    randomize_c2_port
    setup_port_knocking
    obfuscate_c2_process
    setup_log_suppression
    # Create the dedicated user BEFORE wiring persistence; the systemd unit
    # written by setup_c2_persistence references User=${C2_USER:-root}.
    setup_c2_user
    setup_c2_persistence
    # Obtain ACME cert first to populate C2_TLS_CERT/KEY if desired
    setup_acme_cert
    setup_c2_tls
    # Advanced C2 features
    setup_proxy_relay
    setup_multi_listener
    setup_remote_logging
    setup_stager_hosting
    setup_traffic_shaping
    setup_ld_preload_hiding
    setup_c2_reverse_proxy
    setup_c2_healthcheck
    setup_c2_dynamic_portfwd
    setup_domain_fronting
  fi

  # Install web servers if selected
  if [[ "$SERVER_MODE" == "web" || "$SERVER_MODE" == "both" ]]; then
    install_webservers
    if [ "$INSTALL_NGINX" == "yes" ] || [ "$INSTALL_APACHE" == "yes" ]; then
      create_self_signed_if_missing
      configure_tls_strong
    fi
    # If hardening requested in a combined run, apply web hardening after web setup
    if [ "$HARDEN_REQUESTED" -eq 1 ] && { [ "$HARDEN_TARGET" = "web" ] || [ "$HARDEN_TARGET" = "both" ]; }; then
      harden_web
    fi
  fi

  # Main global steps (skip when -sg)
  if [ "$SKIP_GLOBALS" -eq 0 ]; then
    # Package integrity FIRST so all subsequent install_packages calls run
    # under the hardened apt/dnf/pacman config. Enforcing it at the end
    # (previous behavior) meant hotbox's own installs of auditd/fail2ban/
    # nginx/wireguard/suricata all proceeded under whatever lax pre-existing
    # policy the box had.
    setup_package_integrity
    setup_firewall
    setup_fail2ban
    # Apply SSH hardening in common phase if requested and not in harden-only path
    if [ "$HARDEN_REQUESTED" -eq 1 ] && { [ "$HARDEN_TARGET" = "ssh" ] || [ "$HARDEN_TARGET" = "both" ]; }; then
      harden_ssh
    fi
    setup_auditd
    harden_tmp
    apply_ip_blocklists
    setup_kernel_hardening
    setup_mac
    setup_account_hardening
    setup_aide
    setup_rootkit_scanner
    setup_auto_updates
    setup_sudo_hardening
    setup_container_hardening
    setup_cloud_hardening
    setup_ntp_hardening
    setup_dns_security
    setup_ssh_ca
    setup_usb_control
    setup_suricata
    setup_modsecurity
    # SBOM must run LAST so the snapshot reflects every package hotbox layered.
    setup_sbom
  else
    log "Skipping global configuration steps (-sg)."
  fi

  # Warn about immutable-OS reboot requirement before the summary
  if [ -n "$IMMUTABLE_OS" ] && [ "${HOTBOX_OSTREE_REBOOT_PENDING:-0}" -eq 1 ]; then
    log "[IMPORTANT] Immutable OS layered new packages via rpm-ostree; reboot to activate."
  fi

  # WireGuard and SSH 2FA run regardless of -sg (they're self-contained network/auth changes)
  setup_wireguard
  setup_ssh_2fa

  # Apply PatchMe/PurgeMe once if either is enabled (covers both -opsec combined runs and interactive prompts)
  if [ "$ENABLE_PATCHME" = "yes" ] || [ "$ENABLE_PURGEME" = "yes" ]; then
    setup_patchme_purgeme
  fi

  # Scheduled audit and Lynis run last; they inspect the final state
  setup_scheduled_audit

  # Lynis runs last; it audits the final state after all hardening
  setup_lynis

  # Egress filtering MUST be the last firewall change. It locks OUTPUT to
  # DROP with only DNS/loopback/established allowed, which kills package
  # installs and blocklist downloads. Run it after setup_fail2ban,
  # setup_auditd, apply_ip_blocklists, and setup_patchme_purgeme; all
  # of which may call install_packages or curl the internet.
  if [ "$SKIP_GLOBALS" -eq 0 ] && [[ "$SERVER_MODE" == "c2" || "$SERVER_MODE" == "both" ]]; then
    setup_egress_filtering
  fi

  log "Hotbox hardening complete."
  print_hardening_summary
  summarize_services_ports
  echo "If you need to rollback changes, run: sudo bash ${ROLLBACK_SCRIPT}"

  if [ -n "${REPORT_FILE:-}" ]; then
    AUDIT_MODE=1 run_audit
  fi
}

# Call main with args
main "$@"
