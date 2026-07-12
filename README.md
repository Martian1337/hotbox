# Hotbox — Linux Server Hardening Script

[![CI](https://github.com/Martian1337/hotbox/actions/workflows/ci.yml/badge.svg)](https://github.com/Martian1337/hotbox/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-MIT-green)

**Hotbox** is a single-file Bash hardening script for Linux servers. It configures firewalls, SSH hardening, fail2ban, auditd, kernel sysctl hardening, AppArmor/SELinux, account policies, sudo hardening, WireGuard VPN, SSH two-factor auth, Suricata IDS, ModSecurity WAF, file integrity monitoring, rootkit scanning, automatic security updates, and — optionally — a C2 infrastructure layer for authorized red-team engagements. Everything is controlled through flags, environment variables, or a config file; no build step required.

Tested on: Ubuntu 22.04/24.04 · Debian 12 · Fedora 40 · Rocky Linux 9 · Arch Linux

## Quickstart

```bash
# Install to /usr/local/sbin/hotbox (no changes to the system yet)
curl -fsSL https://raw.githubusercontent.com/Martian1337/hotbox/main/install.sh | sudo bash

# Validate environment without making any changes
sudo hotbox --preflight-only

# Preview what a baseline hardening run would do
sudo hotbox --profile=secure-baseline --dry-run

# Apply it for real
sudo hotbox --profile=secure-baseline
```

For automated / non-interactive runs (CI, Ansible, cloud-init), use a config file:

```bash
cp hotbox.conf.example /etc/hotbox/hotbox.conf
# edit to taste
sudo hotbox --config=/etc/hotbox/hotbox.conf --profile=secure-baseline
```

See [`hotbox.conf.example`](hotbox.conf.example) for every available variable.

## Flag Reference

| Flag | Short | Description |
|---|---|---|
| `--help` | `-h`, `?`, `-?` | Show help text and exit |
| `--preflight-only` | | Run readiness checks (root, distro, network, disk, port conflicts) and exit; no changes |
| `--dry-run` | | Print every action that would run, without executing it |
| `--profile=NAME` | | Load a named preset before parsing other flags |
| `--config=FILE` | | Source a shell config file before parsing flags; sets variable defaults that flags still override |
| `--log-format=FORMAT` | | `text` (default) or `json` — JSON emits one `{"ts","level","msg"}` object per line |
| `--enable-redteam` | | Opt-in to advanced offensive-tradecraft features (see [Red-team features](#red-team-features)) |
| `--audit` | | Inspect current hardening state; print PASS/WARN/FAIL per control without making changes |
| `--report=FILE` | | Write an audit report to FILE after `--audit` or any run; `.json` or `.html` extension auto-selects format |
| `--generate-completion` | | Print a bash/zsh tab-completion script to stdout |
| `--auto` | `-a` | Non-interactive: mode=both, install nginx+apache, use all defaults |
| `-aw` | | Skip web prompts (combine with `-nginx`, `-apache`, or `-both`) |
| `-ac` | | Skip C2 prompts; use all C2 defaults |
| `-opsec` | | Enable PatchMe+PurgeMe with default schedules, no prompts |
| `-sg` | | Skip global prompts; apply only the modules implied by other flags |
| `--harden[=ssh\|web\|both]` | `-harden` | Apply SSH and/or web hardening without a full setup run |
| `--c2-persist` | | Entry point used by the persistence unit/cron; not for direct use |

Environment overrides (all are also accepted in a `--config` file):

| Variable | Default | Description |
|---|---|---|
| `SSH_ALLOWED_IP` | `127.0.0.1` | CIDR or IP that may reach SSH |
| `FIREWALL_BACKEND` | `iptables` | `iptables` or `ufw` |
| `IPV6_ENABLED` | `yes` | Apply IPv6 firewall rules |
| `ENABLE_KERNEL_HARDENING` | `no` | sysctl hardening (ASLR, syncookies, rp_filter, dmesg_restrict, …) |
| `ENABLE_MAC` | `no` | AppArmor enforcing (Debian/Arch) or SELinux enforcing (RHEL) |
| `ENABLE_ACCOUNT_HARDENING` | `no` | PAM password quality, aging (90-day max), lockout (deny=5) |
| `ENABLE_AIDE` | `no` | AIDE file integrity baseline + weekly cron check |
| `ENABLE_ROOTKIT_SCANNER` | `no` | rkhunter install, signature update, weekly cron scan |
| `ENABLE_AUTO_UPDATES` | `no` | unattended-upgrades (Debian) or dnf-automatic (RHEL) |
| `ENABLE_LYNIS` | `no` | Run Lynis audit post-setup; hardening index at `/var/log/hotbox-lynis.log` |
| `ENABLE_SUDO_HARDENING` | `no` | Drop-in sudoers with requiretty, logging, env_reset, 5-min timestamp |
| `ENABLE_WIREGUARD` | `no` | Install WireGuard, generate server keypair, write `/etc/wireguard/wg0.conf` |
| `WG_PORT` | `51820` | WireGuard listen port |
| `WG_INTERFACE` | `wg0` | WireGuard interface name |
| `WG_NETWORK` | `10.0.0.1/24` | VPN network address |
| `WG_DNS` | `1.1.1.1` | DNS pushed to VPN clients |
| `ENABLE_SSH_2FA` | `no` | libpam-google-authenticator TOTP; users must run `google-authenticator` once |
| `ENABLE_SURICATA` | `no` | Suricata IDS with auto-detected interface + weekly rule-update cron |
| `ENABLE_MODSECURITY` | `no` | ModSecurity WAF + OWASP CRS clone (requires nginx or apache) |
| `MODSEC_ENFORCEMENT_MODE` | `DetectionOnly` | `DetectionOnly` or `On` |
| `ENABLE_SCHEDULED_AUDIT` | `no` | Cron job that runs `--audit`, emails summary, POSTs JSON to webhook, purges old reports |
| `AUDIT_SCHEDULE` | `0 6 * * 1` | Cron expression for the scheduled audit |
| `AUDIT_EMAIL` | `root` | Email recipient for audit summaries |
| `AUDIT_WEBHOOK_URL` | _(empty)_ | HTTP endpoint to POST the JSON report to |
| `C2_PORT` | `4444` | C2 listener port |
| `C2_LOCALONLY` | `no` | Bind C2 to localhost only |
| `FAIL2BAN_BANTIME` | `3600` | Seconds to ban an offending IP |
| `FAIL2BAN_MAXRETRY` | `4` | Failed attempts before ban |
| `SUMMARY_HOST_OVERRIDE` | _(auto)_ | Force a specific IP/FQDN in the post-run summary |
| `HOTBOX_ENABLE_REDTEAM` | `0` | Set to `1` to enable red-team features without the flag |

## Profiles

`--profile=NAME` loads a named bundle of defaults. Combine with `--dry-run` to preview.

| Profile | Mode | What it enables |
|---|---|---|
| `secure-baseline` | web/none | iptables, fail2ban, SSH hardening, auditd, `/tmp` hardening, PatchMe |
| `web-baseline` | web | iptables, Nginx, strong TLS, fail2ban, `/tmp` hardening, PatchMe, SSH + web hardening |
| `c2-baseline` | c2 | C2 mode on port 4444, localhost-only binding |
| `aws-baseline` | web/none | Kernel hardening, SSH, fail2ban, auditd, `/tmp`, accounts, sudo, auto-updates, scheduled audit, Lynis |
| `gcp-baseline` | web/none | Kernel hardening, SSH, fail2ban, auditd, `/tmp`, accounts, sudo, auto-updates, scheduled audit, Lynis |
| `docker-host` | web/none | Kernel hardening (Docker-safe, no `ip_forward=0`), SSH, fail2ban, auditd, `/tmp`, accounts, sudo, auto-updates |

Profiles set defaults; subsequent flags and `--config` values still override.

### Custom profile plugins

Drop shell fragments in `/etc/hotbox/profiles.d/<name>.conf` (root-owned, non-world-writable) to define your own reusable profile bundles. `--profile=<name>` looks there after the built-ins.

```bash
sudo install -m 0644 -o root -g root examples/profiles.d/pci-webhost.conf \
    /etc/hotbox/profiles.d/pci-webhost.conf
sudo hotbox --profile=pci-webhost --dry-run
```

Plugins are shell files that set the same variables a built-in profile would. Override the search path with `HOTBOX_PROFILE_DIR=/path/to/dir`. Hotbox refuses to source plugins that are not root-owned or that are group/world writable.

## Red-team features

The following features require `--enable-redteam` (or `HOTBOX_ENABLE_REDTEAM=1`). Without that flag they are silently skipped with a warning, even if requested via prompt or config file.

| Feature flag | What it does |
|---|---|
| `C2_LD_PRELOAD_HIDE=yes` | Compile and install an LD_PRELOAD library that hides the C2 process/port from userland tools |
| `C2_DOMAIN_FRONTING=yes` | Configure Nginx to route by SNI/Host, proxying to the C2 backend |
| `C2_STAGER_HOSTING=yes` | Serve a payload file over a local HTTP endpoint |
| `C2_OBFUSCATE_PROCESS=yes` | Best-effort process name rewrite via `/proc/self/comm` |
| `C2_TRAFFIC_SHAPING=yes` | `tc`-based bandwidth shaping on the C2 port |
| `C2_SUPPRESS_LOGS=yes` | rsyslog drop-in that silences messages referencing the C2 port |

These exist for authorized red-team engagements and lab testing only.

## Multi-host hardening

`hotbox-remote.sh` copies `hotbox.sh` to multiple hosts over SSH and runs it remotely. It requires public-key authentication (no password prompts).

```bash
# Harden two servers with SSH hardening (dry-run preview)
./hotbox-remote.sh --harden=ssh --dry-run -- web1.example.com db1.example.com

# Apply aws-baseline to a fleet (parallel)
HOTBOX_PARALLEL=yes HOTBOX_SSH_USER=ubuntu \
  ./hotbox-remote.sh --profile=aws-baseline -- 10.0.0.1 10.0.0.2 10.0.0.3

# Use a shared config file
HOTBOX_CONFIG=/etc/hotbox/prod.conf \
  ./hotbox-remote.sh --profile=gcp-baseline -- app1 app2
```

Environment variables for `hotbox-remote.sh`:

| Variable | Default | Description |
|---|---|---|
| `HOTBOX_SSH_USER` | current user | Remote username |
| `HOTBOX_SSH_KEY` | ssh-agent / `~/.ssh/id_*` | Path to SSH private key |
| `HOTBOX_SSH_PORT` | `22` | SSH port |
| `HOTBOX_CONFIG` | _(empty)_ | Local config file to upload and source on the remote |
| `HOTBOX_PARALLEL` | `no` | Run all hosts in parallel |
| `HOTBOX_TIMEOUT` | `30` | SSH connection timeout (seconds) |

## Fleet dashboard

`hotbox-fleet.sh` aggregates `--audit --report=file.json` outputs from many hosts into a single HTML dashboard: totals across the fleet, per-host pass/warn/fail counts, and per-host findings.

```bash
# Aggregate reports already collected under a shared path
hotbox-fleet.sh --input=/var/log/hotbox-audits --output=/srv/www/hotbox.html

# Or fetch fresh audits over SSH first
hotbox-fleet.sh --fetch --hosts=web1,web2,db1 --user=ops --output=fleet.html
```

The dashboard is a single static HTML file — publish it via nginx, GitHub Pages, an internal wiki, or just email it. Runs cleanly with only `jq` as a dependency (falls back to naive JSON parsing without it, at reduced detail).

## Immutable OS support

Hotbox auto-detects rpm-ostree systems (Fedora Silverblue/Kinoite/CoreOS) and bootc-managed hosts. On rpm-ostree, packages are layered via `rpm-ostree install --idempotent` and a reboot is required to activate them (hotbox tells you). On bootc systems, package installs are refused because they belong in the base image, but every non-package hardening step (sysctl, sshd config drop-ins, firewall rules, etc.) still runs normally.

## SBOM & drift detection

Set `ENABLE_SBOM=yes` (or use `--profile=pci-webhost` / any profile that opts in) to snapshot the installed package set to `/var/lib/hotbox/sbom/` on every run. The first snapshot becomes the baseline; `--audit` on later runs reports how many packages have been added or removed since the baseline. Uses [syft](https://github.com/anchore/syft) when installed (produces CycloneDX JSON), or falls back to a native package-manager listing wrapped in a small JSON envelope.

## GitHub Action

Use hotbox directly in a CI/CD pipeline to harden self-hosted runners before sensitive steps:

```yaml
# .github/workflows/harden.yml
jobs:
  harden-and-scan:
    runs-on: [self-hosted, linux]
    steps:
      - uses: actions/checkout@v4

      - name: Harden runner
        uses: ./.github/actions/harden
        with:
          profile: aws-baseline
          flags: '--dry-run'            # remove --dry-run to apply for real
          audit-report: hotbox-report.html

      - name: Upload report
        uses: actions/upload-artifact@v4
        with:
          name: security-report
          path: hotbox-report.html
```

The action accepts:

| Input | Default | Description |
|---|---|---|
| `profile` | _(empty)_ | Named profile (e.g. `aws-baseline`) |
| `flags` | `--harden=ssh --dry-run` | Additional hotbox flags passed verbatim |
| `config-file` | _(empty)_ | Workspace-relative path to a `hotbox.conf` |
| `enable-redteam` | `false` | Pass `--enable-redteam` |
| `audit-report` | _(empty)_ | Write report to this path (`.json` or `.html`) |

## Cloud-init / user_data

Bootstrap a new cloud instance with a hardened baseline at first boot:

```yaml
#cloud-config
write_files:
  - path: /etc/hotbox/hotbox.conf
    permissions: '0600'
    content: |
      SSH_ALLOWED_IP="10.0.0.0/8"    # your jumpbox / management CIDR; NEVER 0.0.0.0/0
      ENABLE_KERNEL_HARDENING="yes"
      ENABLE_ACCOUNT_HARDENING="yes"
      ENABLE_SUDO_HARDENING="yes"
      ENABLE_AUTO_UPDATES="yes"
      ENABLE_SCHEDULED_AUDIT="yes"
      AUDIT_EMAIL="ops@example.com"

runcmd:
  - curl -fsSL https://raw.githubusercontent.com/Martian1337/hotbox/main/install.sh | bash
  - hotbox --config=/etc/hotbox/hotbox.conf --profile=aws-baseline
```

AWS EC2 `UserData` example (shell):

```bash
#!/bin/bash
curl -fsSL https://raw.githubusercontent.com/Martian1337/hotbox/main/install.sh | bash
ENABLE_KERNEL_HARDENING=yes ENABLE_ACCOUNT_HARDENING=yes ENABLE_SUDO_HARDENING=yes \
  ENABLE_AUTO_UPDATES=yes hotbox --profile=aws-baseline
```

## Packaging

Build a distributable `.deb` or `.rpm` from the working tree (no source archive needed):

```bash
# Debian/Ubuntu .deb  (requires dpkg-deb)
make deb
# → dist/hotbox_20260101.120000_all.deb

# RPM  (requires rpm-build)
make rpm
# → dist/hotbox-20260101.120000-1.noarch.rpm

# Remove build artifacts
make clean
```

The package version is derived from the HEAD commit timestamp (UTC) so it sorts correctly without manual tagging.

Install the .deb:
```bash
sudo dpkg -i dist/hotbox_*.deb
sudo hotbox --preflight-only
```

Install the .rpm:
```bash
sudo rpm -ivh dist/hotbox-*.noarch.rpm
sudo hotbox --preflight-only
```

---

<details>
<summary><strong>Features</strong> — click to expand</summary>

## Features

### Cross-Platform Compatibility
- Detects distro automatically; uses the correct package manager and service names.
- Supports Debian/Ubuntu, RHEL/Fedora/Rocky, Arch, and Amazon Linux.
- Temporarily prevents post-install service auto-start in minimal/non-systemd containers.

### Firewall Configuration
- `iptables` or `ufw` backend (set via `FIREWALL_BACKEND` or flag).
- Default-deny INPUT with exceptions for SSH and any ports opened by the current run.
- IPv6 rules mirror IPv4 rules when `IPV6_ENABLED=yes`.
- All rules are idempotent: re-running the same profile does not stack duplicate rules.

### Package Installation
- Installs: `curl`, `ipset`, `iptables`, `fail2ban`, `auditd`, `cron`, `openssl`.
- Optional web servers: Nginx, Apache, or both.
- Handles package manager locks and validates network connectivity before attempting installs.

### Web Server Hardening
- Strong TLS: TLS 1.2/1.3 only, hardened cipher suites, self-signed cert generated if none exists.
- Detects existing certificates and prompts before overwriting; backs up before any change.
- Apache automatically moves to port 8080 when both Nginx and Apache are installed.

### Fail2ban
- Protects SSH from brute-force. Ban time and max retries configurable via variables or prompts.

### auditd
- Optional; enables and starts the audit daemon.

### `/tmp` Hardening
- Remounts `/tmp` with `noexec`, `nosuid`, `nodev`; updates `/etc/fstab`.

### IP Blocklists
- Optional Spamhaus DROP and Emerging Threats IP blocklist download via `ipset`.

### PatchMe / PurgeMe Scheduling
- **PatchMe:** unattended system upgrades + reboot on a cron schedule.
- **PurgeMe:** log rotation / cleanup on a cron schedule.
- Guided prompts walk through frequency; no cron syntax required.

### Kernel Hardening
- `/etc/sysctl.d/99-hotbox.conf` drop-in with ASLR (`randomize_va_space=2`), `tcp_syncookies`, `rp_filter`, `dmesg_restrict`, `kptr_restrict`, protected hardlinks/symlinks, no ICMP redirects, martian packet logging.
- IPv6 redirect restrictions applied when IPv6 is enabled.
- `docker-host` profile skips `ip_forward=0` to preserve container networking.

### Mandatory Access Control
- **Debian/Ubuntu/Arch**: installs AppArmor, runs `aa-enforce` on all loaded profiles.
- **RHEL/Fedora/Rocky**: sets `SELINUX=enforcing` in `/etc/selinux/config`; calls `setenforce 1` for immediate effect without a reboot.

### Account Hardening
- PAM `pwquality`: minlen=12, requires digits/uppercase/lowercase/special, maxrepeat=3.
- `/etc/login.defs`: `PASS_MAX_DAYS=90`, `PASS_MIN_DAYS=1`, `PASS_WARN_AGE=7`.
- Account lockout via `pam_faillock` (deny=5, unlock_time=900s) using `authselect` on RHEL or `authconfig` on older systems.

### sudo Hardening
- Drops `/etc/sudoers.d/99-hotbox-hardened` with `requiretty`, `env_reset`, full session logging (`log_input`/`log_output` to `/var/log/sudo.log`), 3 password attempts, and a 5-minute timestamp timeout.
- Validated with `visudo -c` before being activated; silently removed if invalid.
- Warns about existing NOPASSWD rules without auto-removing them.

### WireGuard VPN
- Installs `wireguard-tools`, generates a server keypair with `600` permissions.
- Writes `/etc/wireguard/<interface>.conf` with NAT `PostUp`/`PostDown` rules that auto-detect the default egress interface.
- Enables `ip_forward`, opens the UDP port in the firewall, and enables `wg-quick@<interface>`.
- Prints the server public key so you can immediately provision peer configs.

### SSH Two-Factor Authentication (TOTP)
- Installs `libpam-google-authenticator` (or distro equivalent) and wires it into `/etc/pam.d/sshd`.
- Sets `ChallengeResponseAuthentication yes` and `AuthenticationMethods publickey,keyboard-interactive` in `sshd_config`.
- Uses `nullok` so pubkey-only login still works until each user runs `google-authenticator` to enroll.
- Hotbox logs a clear reminder to remove `nullok` after all users are enrolled.

### Suricata IDS
- Installs Suricata, auto-detects the default network interface, and configures `HOME_NET` from the interface's actual IP range.
- Runs `suricata-update` to pull the latest threat signatures.
- Enables the Suricata service and schedules a weekly rule update + reload via `/etc/cron.weekly/hotbox-suricata-update`.

### ModSecurity WAF + OWASP CRS
- Installs ModSecurity for nginx (`libnginx-mod-http-modsecurity`) or Apache (`libapache2-mod-security2`) depending on which web server is configured.
- Clones the [OWASP Core Rule Set](https://coreruleset.org) to `/etc/modsecurity/crs/coreruleset`.
- Sets `SecRuleEngine DetectionOnly` by default (set `MODSEC_ENFORCEMENT_MODE=On` to block once tested).
- Enables `mod_security2` in Apache automatically; Nginx requires including the module in your server block.

### File Integrity Monitoring (AIDE)
- Installs AIDE, initializes a baseline database (a full filesystem scan).
- Schedules a weekly integrity check in `/etc/cron.weekly/hotbox-aide` that mails the diff to root.

### Rootkit Scanner (rkhunter)
- Installs rkhunter, updates signatures and file property database.
- Weekly scan scheduled in `/etc/cron.weekly/hotbox-rkhunter`; findings mailed to root.

### Automatic Security Updates
- **Debian/Ubuntu**: installs `unattended-upgrades`, writes `/etc/apt/apt.conf.d/20auto-upgrades` to enable daily security patches and 7-day autocleaning.
- **RHEL/Fedora**: installs `dnf-automatic`, sets `upgrade_type=security` and `apply_updates=yes`, enables `dnf-automatic.timer`.

### Scheduled Security Audits
- Writes `/usr/local/sbin/hotbox-audit-cron` and `/etc/cron.d/hotbox-scheduled-audit`.
- On each run: generates a timestamped JSON report under `/var/log/hotbox-audits/`, emails a PASS/WARN/FAIL summary to `AUDIT_EMAIL`, optionally POSTs the full JSON to `AUDIT_WEBHOOK_URL`, and purges reports older than 30 days.

### Lynis Audit
- Installs Lynis, runs `lynis audit system --quiet` after all hardening steps.
- Hardening index logged to `/var/log/hotbox-lynis.log` and printed in the run summary.

### Audit Mode (`--audit`)
- Read-only inspection of current system hardening state.
- Reports PASS/WARN/FAIL for: firewall, fail2ban, SSH config, kernel sysctl values, AppArmor/SELinux state, auditd, `/tmp` noexec, PAM password quality, PASS_MAX_DAYS, AIDE database, rkhunter, auto-updates, Lynis index, sudo hardening, WireGuard, SSH 2FA, Suricata, and ModSecurity.
- Combine with `--report=FILE` to write a structured JSON or color-coded HTML report.

```bash
# JSON report
sudo hotbox --audit --report=/var/log/hotbox-audit.json

# Color-coded HTML report
sudo hotbox --audit --report=/var/log/hotbox-audit.html
```

### Shell Completion
```bash
sudo hotbox --generate-completion > /etc/bash_completion.d/hotbox
# or for zsh
sudo hotbox --generate-completion > /usr/share/zsh/site-functions/_hotbox
```

### Backup and Rollback
- Backs up `/etc/fstab`, crontab, iptables rules, and web server TLS configs before changes.
- Generates `hotbox_rollback.sh` to undo all changes.

### Structured Logging
- `--log-format=json` emits every log line as a JSON object: `{"ts":"...","level":"INFO","msg":"..."}`.
- Suitable for ingestion by log aggregators (Loki, Splunk, etc.).

```bash
sudo hotbox --profile=secure-baseline --log-format=json 2>&1 | tee /var/log/hotbox-run.json
```

</details>

<details>
<summary><strong>C2 Mode</strong> — click to expand</summary>

## C2 Mode

Select C2 mode interactively or via `-ac` / `--profile=c2-baseline`. The following options are available:

- **Port selection** and optional randomization (`C2_RANDOMIZE_PORT=yes`)
- **Localhost-only binding** (`C2_LOCALONLY=yes`)
- **Port knocking** via knockd — configure a door-knock sequence to open the C2 port on demand
- **Persistence** — systemd unit or `@reboot` cron that re-invokes `hotbox.sh --c2-persist`, which execs `/etc/hotbox/c2-persist.sh`
  - You must create that hook yourself with the commands to start your listener; `chmod +x` it
  - Hotbox does not ship a listener
- **Dedicated service user** for the C2 process
- **Self-signed TLS** generated when cert paths are not provided
- **Reverse proxy** — Nginx frontend with optional healthcheck endpoint
- **Dynamic port forwarding** — iptables DNAT with idempotent comment tags
- **Egress filtering** — block outbound except explicitly allowed destinations
- **Remote logging** — forward syslog to a remote host

Red-team additions (require `--enable-redteam`):
- LD_PRELOAD process hiding, domain fronting, stager hosting, process name obfuscation, traffic shaping, log suppression

### Changing the C2 port

```bash
# Interactive
sudo hotbox            # choose C2 or Both → enter port at prompt

# Non-interactive
sudo C2_PORT=5555 hotbox -ac

# Localhost-only
sudo C2_PORT=5555 C2_LOCALONLY=yes hotbox -ac

# Via config file
echo 'C2_PORT=5555' >> /etc/hotbox/hotbox.conf
sudo hotbox --config=/etc/hotbox/hotbox.conf -ac
```

</details>

<details>
<summary><strong>Automation flags (CI-friendly)</strong> — click to expand</summary>

## Automation flags

Module-specific flags skip prompts only for that module. Combine with `--auto` for a fully non-interactive run.

| Flag | What it skips |
|---|---|
| `--auto` / `-a` | Everything — mode=both, nginx+apache, all defaults |
| `-aw [-nginx\|-apache\|-both]` | Web prompts only |
| `-ac` | C2 prompts only (defaults: port 4444, not localhost-only) |
| `-opsec` | PatchMe/PurgeMe prompts (default weekly schedules) |
| `-sg` | All remaining global prompts after module flags are applied |

Examples:

```bash
# Fully automated run (web + C2, all defaults)
sudo hotbox --auto

# Nginx only, skip web prompts, keep global prompts interactive
sudo hotbox -aw -nginx

# C2 only with a custom port, skip C2 prompts
sudo C2_PORT=5555 hotbox -ac

# Opsec-only: schedule PatchMe+PurgeMe and exit
sudo hotbox -opsec

# Hardening pass only (no full setup)
sudo hotbox --harden=ssh
sudo hotbox --harden=web
sudo hotbox --harden

# CI-safe dry run with JSON output
sudo hotbox --profile=secure-baseline --dry-run --log-format=json

# Cloud / container profiles
sudo hotbox --profile=aws-baseline
sudo hotbox --profile=docker-host

# Audit current state without making changes
sudo hotbox --audit
sudo hotbox --audit --report=/tmp/hotbox-report.json
sudo hotbox --audit --report=/tmp/hotbox-report.html

# Install shell completion
sudo hotbox --generate-completion > /etc/bash_completion.d/hotbox

# Override summary host (NAT/VPS)
sudo SUMMARY_HOST_OVERRIDE=203.0.113.10 hotbox --auto
```

</details>

<details>
<summary><strong>Services and ports</strong> — click to expand</summary>

## Services and ports (after a successful run)

| Mode | Service | Port |
|---|---|---|
| Nginx only | HTTP | 80 |
| | HTTPS | 443 |
| Apache only | HTTP | 80 |
| | HTTPS | 443 (if TLS enabled) |
| Nginx + Apache | Nginx HTTP/HTTPS | 80, 443 |
| | Apache | 8080 (moved from 80) |
| C2 (any mode) | C2 TCP | your chosen port (default 4444) |
| | Reverse proxy (optional) | proxy port → C2 backend |
| | Domain fronting (optional) | 443 (SNI-based) |
| | Dynamic forward (optional) | DNAT rule → C2 backend |
| WireGuard | VPN UDP | 51820 (configurable via `WG_PORT`) |

</details>

<details>
<summary><strong>Concepts</strong> — domain fronting, port knocking, DNAT, LD_PRELOAD hiding (click to expand)</summary>

## Concepts

### Domain Fronting
Routes traffic through a CDN front domain while the inner request targets a different backend via HTTP Host header. Most major CDNs have disabled this; treat it as experimental. Requires `--enable-redteam`.

### Port Knocking
A client sends a secret sequence of connection attempts to closed ports; knockd opens the protected port temporarily. Hides services from casual scanners but is not a substitute for strong authentication. For stronger designs, prefer Single Packet Authorization (SPA).

### DNAT (Destination NAT / port forward)
Rewrites packet destinations at the firewall (PREROUTING) before local delivery. Simpler than a reverse proxy — no TLS termination or L7 awareness. Hotbox tags rules with comments for idempotency and rollback.

### Port Randomization
Choosing a non-standard port reduces noise from opportunistic scanners but provides no real security. Always pair with firewalling and strong authentication.

### LD_PRELOAD-based Hiding
Injects a shared library via LD_PRELOAD that intercepts libc calls to hide processes, ports, or files from userland tools. Fragile, detectable by modern EDR, and can destabilize the system. Requires `--enable-redteam`. Always have out-of-band recovery before enabling.

### Process Name Obfuscation
Runs a process under a benign-looking name by spoofing `argv[0]`. Cosmetic only — `/proc`, logs, and monitoring can reveal the real binary. Requires `--enable-redteam`.

### Decision matrix

| Technique | TLS | L7 | Reliability | Complexity |
|---|---|---|---|---|
| DNAT | No | None (L3/L4) | High | Low |
| Reverse proxy (Nginx) | Yes | Yes | High | Medium |
| Port knocking | — | — | Medium | Low–Medium |
| Port randomization | — | — | High | Low |
| LD_PRELOAD hiding | — | — | Low–Medium | Medium–High |
| Process name obfuscation | — | — | High (cosmetic) | Low |

</details>

<details>
<summary><strong>Security Notes</strong> — click to expand</summary>

## Security Notes

- Review the script before running on production systems; dry-run first.
- Back up critical data before applying major changes.
- Red-team features (`--enable-redteam`) are provided for authorized engagements and lab use only.
- LD_PRELOAD tricks can destabilize systems and are detectable by EDR; ensure out-of-band recovery before enabling.
- Domain fronting and ACME can reveal infrastructure if misconfigured; validate in a lab first.
- `--preflight-only` validates the environment before any changes; use it as a first step on unfamiliar hosts.
- SSH 2FA uses `nullok` by default so login still works while users enroll. Remove `nullok` from `/etc/pam.d/sshd` after all accounts have a TOTP key.
- ModSecurity starts in `DetectionOnly` mode. Review logs before switching to `On` to avoid blocking legitimate traffic.
- WireGuard ip_forward is explicitly enabled when `ENABLE_WIREGUARD=yes`; this overrides the kernel hardening module's `ip_forward=0` setting.
- sudo hardening is validated with `visudo -c` before activation to prevent lockout.

</details>

<details>
<summary><strong>Rollback</strong> — click to expand</summary>

## Rollback

Every successful run generates `hotbox_rollback.sh` in the working directory. Run it as root to undo:

```bash
sudo ./hotbox_rollback.sh
```

The rollback script:
- Restores backed-up config files (`/etc/fstab`, iptables rules, TLS configs)
- Removes cron jobs added by Hotbox
- Disables and removes the C2 persistence systemd unit
- Cleans up knockd config, rsyslog drop-ins, Nginx proxy files
- Removes the LD_PRELOAD library and `/etc/ld.so.preload` entry
- Removes tc traffic shaping rules and iptables DNAT rules (identified by Hotbox comments)
- Resets OUTPUT firewall policy

Rollback does not uninstall packages; manage those separately if needed.

</details>

<details>
<summary><strong>CI and compatibility</strong> — click to expand</summary>

## CI and compatibility

The CI pipeline runs on every push and pull request:

1. **Lint** — `bash -n` syntax check + ShellCheck (severity=error, SC2086/SC1091/SC2155 excluded)
2. **Smoke tests** — run on six containers in parallel:
   - Ubuntu 22.04, Ubuntu 24.04
   - Debian 12
   - Fedora 40
   - Rocky Linux 9
   - Arch Linux

Each smoke test exercises: `--help`, `--c2-persist`, `--dry-run --c2-persist`, `--harden=ssh --dry-run`, `--profile=secure-baseline --preflight-only`, config file sourcing, and `--log-format=json`.

</details>
