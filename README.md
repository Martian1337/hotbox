# Hotbox - Linux Server Hardening Script

## Overview

**Hotbox** is a comprehensive Linux server hardening script designed to improve the security posture of any Linux system. Originally tailored for Command and Control (C2) servers, Hotbox offers modular, cross-platform hardening features that benefit all Linux servers from web servers to VPN gateways.

## Quickstart

```bash
# Install hotbox into /usr/local/sbin/hotbox
curl -fsSL https://raw.githubusercontent.com/Martian1337/hotbox-test/main/install.sh | sudo bash

# Validate environment without making any changes
sudo hotbox --preflight-only

# Dry-run a known-safe baseline so you can see exactly what would change
sudo hotbox --profile=cis-baseline --dry-run

# Apply the baseline for real
sudo hotbox --profile=cis-baseline
```

For reproducible / non-interactive runs (CI, Ansible, Terraform), point Hotbox
at a config file:

```bash
sudo hotbox --config=/etc/hotbox/hotbox.conf
```

See [`hotbox.conf.example`](hotbox.conf.example) for the complete schema.

## Profiles

`--profile=NAME` applies a named bundle of settings, replacing the need to
walk through prompts. Combine with `--dry-run` to preview.

| Profile | Mode | What it enables |
|---|---|---|
| `cis-baseline` | web/none | iptables firewall, fail2ban, SSH hardening, auditd, `/tmp` hardening, PatchMe |
| `web-baseline` | web | iptables firewall, nginx, strong TLS, fail2ban, `/tmp` hardening, PatchMe, SSH + web hardening |
| `c2-baseline`  | c2  | C2 mode on port 4444, localhost-only |

Profiles set defaults; subsequent flags on the same command line still
override.

## Red-team features

The following features are **opt-in via `--enable-redteam`** (or
`HOTBOX_ENABLE_REDTEAM=1`). Without that flag they are skipped with a
warning even if requested via prompt or config file.

- `C2_LD_PRELOAD_HIDE` — LD_PRELOAD-based process hiding
- `C2_DOMAIN_FRONTING` — Nginx SNI-based domain fronting on 443
- `C2_STAGER_HOSTING` — HTTP endpoint serving a payload file
- `C2_OBFUSCATE_PROCESS` — best-effort process name rewrite via `/proc/self/comm`
- `C2_TRAFFIC_SHAPING` — tc-based bandwidth throttling
- `C2_SUPPRESS_LOGS` — rsyslog drop-in that silences messages mentioning the C2 port

These exist for authorized red-team engagements and lab testing. The gate
flag exists so a sysadmin using Hotbox to harden a production server can't
accidentally invoke them.

<details>
<summary><strong>Features</strong> - click to expand</summary>

## Features

### 1. **Cross-Platform Compatibility**
- Supports major Linux distributions with automatic detection.
- Uses appropriate package managers and service names per distro.
- Works on Debian-based, RedHat-based, Arch-based, and Amazon Linux systems.
 - Sudo-compatible across supported distros: temporarily prevents package post-install service auto-start to avoid noisy systemctl errors in minimal or non-systemd environments.

### 2. **Firewall Configuration**
- Supports both `iptables` and `ufw` firewall management.
- Configures default deny policies with exceptions for SSH and user-defined ports.
- IPv6 firewall rules support.
- Automatically opens ports needed for C2 or user-selected web servers.

### 3. **Package Installation**
- Installs essential security packages: `curl`, `ipset`, `iptables`, `fail2ban`, `auditd`, `cron`, `openssl`.
- Optional installation of web servers: Nginx, Apache, or both.
- Handles package manager locks and network checks before installing.

### 4. **Web Server Installation (Optional)**
- User can choose to install Nginx, Apache, both, or none.
- Automatically adjusts Apache to listen on port 8080 if both servers are installed.
- Enables and starts selected services.
- Configures firewall accordingly.

### 5. **Automatic Strong TLS/SSL Hardening**
- **If Apache or Nginx is selected**, Hotbox enforces strong TLS configuration:
  - Only allows TLS 1.2 and 1.3 with strong cipher suites.
  - Installs a self-signed certificate if none exists.
  - **Detects existing TLS/SSL configuration or certificates** for Apache or Nginx and prompts the user to skip or overwrite.
  - Backs up existing TLS/SSL configuration before making changes.
  - Applies changes to the correct config files per distro.
- Ensures HTTPS is available on port 443 for both web servers.

### 6. **PatchMe and PurgeMe Scheduling (Optional)**
- **PatchMe:** Automated system package updates and reboot on a customizable schedule.
- **PurgeMe:** Automated log cleanup to truncate old logs on a customizable schedule.
- Guided scheduling prompts: choose daily/weekly/monthly, day-of-week or day-of-month, hour and minute-no need to know cron syntax.
- Jobs are added directly to root's crontab; you can still edit the crontab later if desired.

### 7. **Fail2ban Setup**
- Configures Fail2ban with customizable ban time and max retry settings.
- Protects SSH from brute-force attacks.

### 8. **auditd Setup**
- Optionally enables and starts auditd for system auditing.

### 9. **/tmp Hardening**
- Optionally remounts `/tmp` with `noexec`, `nosuid`, and `nodev` options.
- Updates `/etc/fstab` accordingly.

### 10. **IP Blocklists**
- Optionally downloads and applies Spamhaus DROP and Emerging Threats IP blocklists.
- Uses `ipset` and firewall rules to block malicious IPs.

### 11. **C2 Mode (Optional)**
When you select "C2" or "Both" at startup, Hotbox offers extra options tailored for operating a covert service:

- Port selection and optional randomization
- Localhost-only binding toggle
- Port knocking (via knockd)
- Process name obfuscation (best-effort)
- Egress filtering (block outbound except allowed)
- Log suppression for the chosen C2 port (rsyslog drop-in)
- Persistence (systemd unit or @reboot cron). The unit/cron entry re-invokes `hotbox.sh --c2-persist`, which execs `/etc/hotbox/c2-persist.sh`. You must create that hook yourself with the command(s) needed to start your C2 listener (Hotbox does not ship a listener); `chmod +x` it.
- Dedicated service user
- Self-signed TLS generation for C2 if paths not provided
- Reverse proxy via Nginx with optional healthcheck endpoint
- Dynamic port forwarding (iptables DNAT with idempotent rule comments)

Notes and caveats:
- LD_PRELOAD-based process hiding is intentionally not auto-enabled due to stability risks; prefer running your service with a benign name.
- Domain fronting and ACME are advanced topics and not enabled by default here; integrate carefully if you need them.
- Healthcheck adds a simple 200 OK endpoint to the reverse proxy if enabled.

All C2 features are implemented to be idempotent where practical (drop-in configs, comment-tagged firewall rules, etc.).

### 11.5. **Pretty Summary URLs**
- Post-run summary can display either server IPs or FQDNs.
- Opt-in during prompts: choose to use FQDN if available (falls back to IP if hostname -f isn't a fully-qualified domain).
 - Default is automatically set to “yes” when a resolvable FQDN is detected on the host.
 - Host selection logic:
    - Prefers a public (non-RFC1918, non-link-local) IPv4 from `hostname -I`.
    - Falls back to the first address if no public IPv4 is found.
    - If you enable FQDN, `hostname -f` is used when it looks valid; otherwise falls back to the chosen IP.
    - You can override the host shown in summary with `SUMMARY_HOST_OVERRIDE` (or `SUMMARY_HOST`). Example:
       - `sudo SUMMARY_HOST_OVERRIDE=203.0.113.10 ./hotbox.sh`
 - Helpful prompt when only private IPs are detected:
    - If you do not choose FQDN and Hotbox detects only private/local addresses, it will offer a one-time prompt to enter a public IP or FQDN to show in the summary.
    - Press Enter to skip. This behaves the same as setting `SUMMARY_HOST_OVERRIDE` for that run.

### 12. **Backup & Rollback**
- Backs up critical files (`/etc/fstab`, crontab, iptables rules, web server TLS configs) before changes.
- Generates a rollback script to undo changes if needed.
- Rollback includes removing cron jobs, uninstalling web servers, and restoring previous TLS/SSL configs.

### 13. **Interactive Prompts**
- Interactive prompts with defaults for all configurable options.
- Input validation for IP addresses, ports, and cron schedules.
- Dry-run mode to preview changes without applying them.

</details>

<details>
<summary><strong>Automation flags (CI-friendly)</strong> - click to expand</summary>

## Automation flags

Important behavior:
- Module-specific automation flags skip prompts only for that module. Other prompts still appear unless you use `--auto` (full non-interactive).
- Examples:
   - `-aw` skips web prompts (combine with `-nginx`, `-apache`, or `-both`), but you'll still be asked global questions (SSH_ALLOWED_IP, IPv6, firewall backend, Fail2ban, etc.).
   - `-ac` skips C2 prompts only; global prompts still appear.
   - `-opsec` enables PatchMe/PurgeMe without prompting for their schedules when combined with other flags; defaults are applied.

- -sg (skip-globals)
   - Apply only the module-specific configs implied by your flags (Web via `-aw` with selection flags, C2 via `-ac`, OpSec via `-opsec`).
   - Skips all remaining global prompts and global configuration steps (firewall setup, Fail2ban, auditd, /tmp hardening, IP blocklists, and optional SSH hardening).
   - Still prints the post-run summary if anything was applied so you can see what’s active.
   - Combine with `--dry-run` or `--preflight-only` as needed.
   - Examples:
   - `user@hotbox$ sudo ./hotbox.sh -aw -nginx -sg`
   - `user@hotbox$ sudo ./hotbox.sh -ac -sg`
   - `user@hotbox$ sudo ./hotbox.sh -opsec -aw -nginx -sg`

Example startup notices (with tags):
- `[DRY-RUN] [PREFLIGHT] Skipping Web module prompts (selected: nginx). Using defaults for web setup.`
- `[DRY-RUN] Skipping OpSec prompts (-opsec). Using default PatchMe/PurgeMe schedules.`
- `All interactive prompts are disabled (--auto). Using defaults for all modules.`

- --auto (short: -a)
   - Installs both webservers (nginx + apache) and configures C2 defaults; sets mode to "both" and skips interactive prompts.
   - Combine with `--dry-run` or `--preflight-only` for safe CI flows.
   - Example:
   - `user@hotbox$ sudo ./hotbox.sh --auto`
   - `user@hotbox$ sudo ./hotbox.sh --auto --dry-run`
   - `user@hotbox$ sudo ./hotbox.sh -a`

- -aw (with -nginx | -apache | -both)
   - Web-only automation. If only `-aw` is provided, defaults to `-both`.
   - Select a specific server via `-nginx`, `-apache`, or `-both`.
   - Skips only web prompts; other global prompts still appear unless combined with `--auto`.
   - Examples:
   - `user@hotbox$ sudo ./hotbox.sh -aw` (installs both)
   - `user@hotbox$ sudo ./hotbox.sh -aw -nginx`
   - `user@hotbox$ sudo ./hotbox.sh -aw -apache`
   - `user@hotbox$ sudo ./hotbox.sh -aw -both`
   - Combined example (skip web + opsec prompts, keep others interactive):
   - `user@hotbox$ sudo ./hotbox.sh -opsec -aw -nginx`

- -ac
   - C2-only automation with defaults (port 4444, not localhost-only, no extras).
   - Skips only C2 prompts; other global prompts still appear unless combined with `--auto`.
   - Examples:
   - `user@hotbox$ sudo ./hotbox.sh -ac`
   - `user@hotbox$ sudo ./hotbox.sh -ac`

- -opsec
   - Enables PatchMe and PurgeMe with default weekly schedules.
   - Standalone opsec-only mode: when used by itself (without other automation flags), Hotbox will only configure PatchMe/PurgeMe and exit. It skips C2/Web setup and network checks.
   - Can also be combined with other automation flags to add PatchMe/PurgeMe alongside those operations. In combined runs, Hotbox applies default PatchMe/PurgeMe schedules without prompting.
   - Examples:
   - `user@hotbox$ sudo ./hotbox.sh -opsec`
   - `user@hotbox$ sudo ./hotbox.sh -opsec -aw -nginx`
   - `user@hotbox$ sudo ./hotbox.sh --auto -opsec`
   - `user@hotbox$ sudo ./hotbox.sh -opsec -aw -nginx -sg`

- --harden[=ssh|web|both] (short: -harden[=val])
   - Apply hardening modules without running full setup. Default is `both`.
   - ssh: disables password auth, limits root login, sets modern Kex/MAC/Ciphers, optional AllowUsers via `SSH_ALLOWED_USERS`.
   - web: adds security headers and disables server tokens for detected web servers (nginx/apache). Requires nginx or apache to already be installed/configured on the system or by Hotbox in the same run.
   - Standalone harden-only mode: when used by itself (no other automation flags), Hotbox backs up configs, applies requested hardening, and exits. Network checks are skipped.
   - Examples:
   - `user@hotbox$ sudo ./hotbox.sh --harden=ssh`
   - `user@hotbox$ sudo ./hotbox.sh -harden=web`
   - `user@hotbox$ sudo ./hotbox.sh --harden`

- Useful environment overrides
   - `SUMMARY_HOST_OVERRIDE` to force summary host (e.g., on VPS/NAT):
      - `user@hotbox$ SUMMARY_HOST_OVERRIDE=203.0.113.10 sudo ./hotbox.sh --auto`
   - `SSH_ALLOWED_IP`, `FIREWALL_BACKEND`, `IPV6_ENABLED` to predefine common choices:
   - `user@hotbox$ sudo SSH_ALLOWED_IP=203.0.113.20 FIREWALL_BACKEND=iptables IPV6_ENABLED=yes ./hotbox.sh -ac`
   - `FAIL2BAN_BANTIME`, `FAIL2BAN_MAXRETRY` to tweak Fail2ban without prompts.

</details>

<details>
<summary><strong>Help and shortcuts</strong> - click to expand</summary>

## Getting help

- Show help:
   - `user@hotbox$ sudo ./hotbox.sh --help`
   - `user@hotbox$ sudo ./hotbox.sh -h`
   - `user@hotbox$ sudo ./hotbox.sh ?`
   - `user@hotbox$ sudo ./hotbox.sh -?`

Notes:
- Help output can be shown without elevated privileges; other operations require root/sudo.
- For safe checks in CI or first runs, prefer `--preflight-only` or `--dry-run`.

</details>

<details>
<summary><strong>Changing the C2 port</strong> - click to expand</summary>

## Change the C2 port

You can set the C2 listener port either interactively or non-interactively.

- Interactive
   - Run the script and choose C2 or Both when prompted; enter your desired port at the C2 port prompt.
   - Example:
      - `sudo ./hotbox.sh` → choose C2 or Both → enter the port

- Non-interactive (env override)
   - C2-only automation:
      - `sudo C2_PORT=5555 ./hotbox.sh -ac`
   - Full auto (web + C2):
      - `sudo C2_PORT=5555 ./hotbox.sh -a`
   - Note: In auto mode the default port is 4444; setting `C2_PORT` overrides it.

- Optional: restrict to localhost only
   - Add `C2_LOCALONLY=yes` to keep the C2 listener accessible only from the host:
      - `sudo C2_PORT=5555 C2_LOCALONLY=yes ./hotbox.sh -ac`

- Preflight-only validation
   - Check readiness without applying changes:
      - `sudo C2_PORT=5555 ./hotbox.sh --preflight-only -ac`

Tips:
- Don’t pass `-sg` if you want firewall rules updated; the firewall is applied in the global steps.
- If using reverse proxy or extra listeners, also set `C2_PROXY_PORT` or `C2_LISTENER_PORTS` as needed.

</details>

<details>
<summary><strong>Quick reference: services & ports</strong> - click to expand</summary>

## Services and ports (after a successful run)

- When Nginx only:
   - HTTP: 80
   - HTTPS: 443
- When Apache only:
   - HTTP: 80 (HTTPS 443 if SSL is enabled/configured)
- When Nginx + Apache (both):
   - Nginx: 80 and 443
   - Apache: 8080 (moved from 80 to avoid conflict), 443 if enabled and not fronted by Nginx
- C2 mode (when selected):
   - C2 TCP: your chosen port (default 4444). Optional: localhost-only
   - Reverse proxy (optional): chosen proxy port -> backend C2 port
   - Domain fronting (optional): 443 with SNI mapped to your C2 backend
   - Proxy relay (optional): chosen relay port -> C2 port
   - Extra listeners (optional): space-separated additional ports

The script prints a post-run summary of detected listeners and configuration so you can confirm what’s active.

</details>

<details>
<summary><strong>Usage</strong> - click to expand</summary>

## Usage

### Prerequisites

- **Run as root or with sudo.**
- **Ensure no other package managers are running.**
- **Internet connectivity is required** (for package installation and blocklist downloads).

### Running Hotbox

#### Local Execution

Clone the repo or run via a one-liner. Execute the script as root. You'll be guided through mode selection (C2, Web, or Both) and feature toggles.

### Dry-Run Mode

See what changes would be made without applying them:

Use `--dry-run` to preview actions without applying changes. Backups and rollback generation are skipped in dry-run.

### Preflight Mode

Run preflight checks without making any changes:

- `--preflight-only` runs a full readiness assessment (root, distro/pmgr detection, network/DNS, disk space, port conflicts, firewall backend availability, and feature-specific prerequisites) and prints a PASS/WARN/FAIL summary.
- Use this when you want to validate a target host before allowing Hotbox to make changes.
- Preflight differs from dry-run: dry-run simulates actions and prints the exact commands, while preflight validates the environment and inputs before any action.

### Rollback

If something goes wrong, run the rollback script generated in the working directory to undo changes:

Run `./hotbox_rollback.sh` as root to undo Hotbox changes. The rollback restores backups, removes cron jobs added by Hotbox, cleans up C2-related artifacts (knockd config, rsyslog drop-ins, nginx reverse-proxy files, LD_PRELOAD library and preload entry, tc traffic shaping, iptables DNAT rules with Hotbox comments, systemd persistence unit), and attempts to restore firewall and webserver configs.

### Local VM vs public server

- Local VM/testing:
  - Prefer leaving ACME and domain fronting disabled.
  - Set `SSH_ALLOWED_IP` to your workstation IP or private subnet if needed; for a single host test, `127.0.0.1` is fine.
  - If you choose C2 localhost-only, the firewall will only admit connections from the host itself.
- Public-facing server:
  - Use a static public IP or DNS that resolves correctly before enabling ACME.
  - Set `SSH_ALLOWED_IP` to your office/VPN egress IP (avoid 0.0.0.0/0). If you don’t know it, leave default and update later.
  - Consider enabling Fail2ban, auditd, PatchMe, and blocklists.

### Step-by-Step User Interaction

This section shows both flows so you can skim only what you need.

#### If you choose C2 mode

1. C2 port (default 4444)
2. Restrict to localhost only (yes/no)
3. Optional features: randomize port, port knocking (sequence), process name obfuscation, egress filter, log suppression, persistence (systemd/cron and user), TLS for C2 (self-signed or provided), reverse proxy + healthcheck, dynamic port forwarding, ACME/domain fronting, proxy relay, remote logging, stager hosting, LD_PRELOAD hiding, traffic shaping, multi-listener
4. Global prompts: SSH_ALLOWED_IP, IPv6, firewall backend, FQDN in summary (yes/no), auditd, /tmp harden, blocklists (Spamhaus/ET), Fail2ban settings, PatchMe/PurgeMe schedules
5. The script will configure firewall rules specific to C2 choices and print a ports summary at the end

#### If you choose Web mode

1. Web server choice (none/nginx/apache/both)
2. If nginx or apache is chosen and no valid certs are detected, a self-signed cert will be created
3. Strong TLS is applied (TLS 1.2/1.3, hardened ciphers)
4. Apache is moved to 8080 if both nginx and apache are installed
5. Global prompts: SSH_ALLOWED_IP, IPv6, firewall backend, FQDN in summary (yes/no), auditd, /tmp harden, blocklists, Fail2ban, PatchMe/PurgeMe
6. The script will configure firewall rules accordingly and print a ports summary at the end

#### SSH_ALLOWED_IP guidance

- Use your own public egress IP (or VPN egress IP) for production.
- For local-only testing, `127.0.0.1` permits SSH only from the machine itself.
- If you don’t know the exact IP now, you can accept the default and update iptables/UFW later.

**Tip:**  
For production use, always review the script and run in dry-run mode first to preview changes.

</details>

<details>
<summary><strong>Concepts</strong> - Domain fronting, port knocking, DNAT, port randomization, LD_PRELOAD hiding, process obfuscation (click to expand)</summary>

## Concepts

### Domain Fronting (high-level)
- What it is: A technique where the TLS SNI/outer hostname points to a widely allowed front domain (often a CDN), while the HTTP Host header or request path targets a different backend. The front network routes the request internally based on the inner metadata.
- Reality check: Most major CDNs have disabled classic domain fronting; success is situational and fragile. Treat it as experimental and verify in a lab.
- In Hotbox: If you enable domain fronting, Nginx can be configured so specific SNI/Host values proxy to your backend service. You must provide valid DNS/TLS for the front domain, and test carefully.
- Learn more: https://en.wikipedia.org/wiki/Domain_fronting
 - When to use:
    - You control the front domain and backend and your provider explicitly allows the behavior.
    - You need HTTP(S)-aware routing (per-hostname/SNI) and blending with permitted egress.
    - You’ve validated legal/ToS implications and have monitoring to detect breakage.
 - When not to use:
    - Your CDN/host forbids it or frequently breaks it; you need reliability.
    - You can’t provision matching DNS/TLS or prove ownership of the front.
    - You expect it to bypass modern censors/filters-assume it won’t.

### Port Knocking (open a port on demand)
- What it is: A client sends a short, secret sequence of connection attempts to closed ports (e.g., 7000→8000→9000). A daemon watches for the sequence and temporarily opens a protected port (e.g., SSH or C2) via firewall rules.
- Security note: This obscures services from casual scans but is not a silver bullet. Use strong auth on the opened service. Consider Single Packet Authorization (SPA) for stronger designs.
- In Hotbox: When enabled, knockd is configured with your sequence and a short timeout to add/remove iptables rules.
- Learn more: https://www.digitalocean.com/community/tutorials/how-to-use-port-knocking-to-hide-ssh-on-ubuntu-servers
 - When to use:
    - Reduce scan noise on low-traffic admin/C2 ports for small, static client sets.
    - Environments where adding a light obscurity layer is acceptable and documented.
 - When not to use:
    - High-availability scenarios where packet loss or NAT behavior may break the sequence.
    - When you need cryptographic guarantees-prefer SPA or VPN with strong auth.

### DNAT (Destination NAT / port forward)
- What it is: A firewall/NAT rule that forwards traffic from one destination IP:port to another IP:port before local delivery (often in PREROUTING). Example: Forward public 443 to 127.0.0.1:8443 or to an internal host 10.0.0.5:8080.
- Reverse proxy vs DNAT: A reverse proxy (like Nginx) terminates TCP/HTTP and can apply TLS/HTTP logic. DNAT just rewrites packet destinations; the original service still handles TLS/HTTP.
- In Hotbox: DNAT rules are tagged with comments for idempotency and rollback. You’ll be prompted for the destination in [IP:port] form (e.g., 10.0.0.5:8080).
- Learn more: https://wiki.nftables.org/wiki-nftables/index.php/Network_address_translation
 - When to use:
    - Simple L3/L4 forwarding to expose an internal or containerized service with minimal overhead.
    - You don’t need TLS termination, header manipulation, or per-hostname routing.
 - When not to use:
    - You need HTTPS termination, WAF, caching, or per-SNI routing-use a reverse proxy instead.
    - Complex multi-tenant routing or zero-trust controls are required.

### Port Randomization (reduce noisy scans)
- What it is: Choosing a non-standard port (e.g., 44321 instead of 443) for a service to reduce attention from opportunistic scanners. This is security-by-obscurity, not a substitute for real controls.
- Benefits/limits: Can cut down noise and brute-force attempts, but targeted actors will still find services. Always pair with firewalling and strong authentication.
- In Hotbox: You can opt to randomize certain listener ports. The script ensures the firewall allows the chosen port and shows it in the post-run summary.
- Learn more: https://en.wikipedia.org/wiki/Security_through_obscurity
 - When to use:
    - Reduce background scanner noise or separate admin/C2 listeners from common ports.
    - Lab/testing or ephemeral services where compatibility isn’t critical.
 - When not to use:
    - You rely on default client expectations (e.g., browsers on 443/80) or compliance mandates standard ports.
    - Expecting secrecy to provide real security-pair with auth, TLS, and firewalling.

### LD_PRELOAD-based Hiding (advanced/risky)
- What it is: Uses the dynamic loader’s LD_PRELOAD to inject a shared library that intercepts libc calls (e.g., readdir, fopen, getproc) to hide files, processes, ports, or network connections from userland tools.
- Security note: Fragile and detectable; can destabilize the system or brick boot if /etc/ld.so.preload is mis-edited. Modern EDR/defenders look for these tricks. Always have out-of-band recovery.
- In Hotbox: Provided as an optional, off-by-default feature. If enabled, it compiles a small .so and can add it to /etc/ld.so.preload for selective hiding; rollback removes it and restores configs.
- Learn more: https://man7.org/linux/man-pages/man8/ld.so.8.html
 - When to use:
    - Lab/testing or short-lived operations where risk is acceptable and you have console/ILO access.
    - You’ve taken full backups and can immediately roll back.
 - When not to use:
    - Production or critical systems; environments with kernel integrity/EDR; where compliance forbids tampering with loaders.
    - Any scenario without guaranteed out-of-band recovery.

### Process Name Obfuscation (best-effort only)
- What it is: Runs a process under a benign-looking name (symlink/wrapper) and may spoof argv[0] to appear as a harmless system daemon. It doesn’t alter network behavior or true capabilities.
- Security note: Cosmetic; /proc, logs, or monitoring can reveal the real binary or behavior. Avoid colliding with real system services. Prefer legitimate service names and paths.
- In Hotbox: A safer alternative to LD_PRELOAD; helps you run your service under a harmless name and optionally set up a matching service unit.
- Learn more: https://man7.org/linux/man-pages/man5/proc.5.html (see /proc/<pid>/cmdline, comm)
 - When to use:
    - Reduce casual attention in basic process listings; ephemeral operations where simplicity matters.
    - Environments without strict EDR or binary integrity controls.
 - When not to use:
    - Against serious defenders, audited fleets, or when binary signing/attestation is enforced.
    - If the fake name collides with a real service and could cause confusion or alerts.

#### Decision matrix (quick compare)

| Technique | TLS termination | L7 awareness | Reliability | Complexity | OPSEC notes |
|---|---|---|---|---|---|
| DNAT (port forward) | No | None (L3/L4 only) | High (simple, minimal deps) | Low | Does not hide service fingerprints; upstream banners/handshakes exposed. Pair with firewall/Fail2ban. |
| Reverse Proxy (Nginx) | Yes | Yes (SNI/Host, headers) | High if configured/tested | Medium | Can blend traffic on 443; logs/headers may leak metadata if not tuned; ensure strict TLS and minimal error pages. |
| Port Knocking | N/A | N/A | Medium (sequence/NAT/packet loss can flake) | Low-Medium | Hides open port from casual scans; sequences can be observed; prefer SPA for stronger stealth. Document for responders. |
| Port Randomization | N/A | N/A | High (nothing special to break) | Low | Only obscures; scanners/brute-forcers can still find it. Don’t rely on obscurity-use auth, TLS, firewall rules. |
| LD_PRELOAD Hiding | N/A | N/A | Low-Medium (fragile, can brick if misused) | Medium-High | High OPSEC risk if detected; loader tampering is noisy to defenders; ensure robust rollback/OOB access. |
| Process Name Obfuscation | N/A | N/A | High (cosmetic only) | Low | Minimal OPSEC value against real monitoring; avoid name collisions; still use proper auth/TLS/firewalls. |

</details>
</details>

<details>
<summary><strong>Security Notes</strong> - click to expand</summary>

## Security Notes

- Always review the script before running it on production systems.
- Backup critical data before applying major changes.
- The script is designed to be modular; you can customize or disable features as needed.

Additional cautions for C2 mode:
- LD_PRELOAD tricks can destabilize systems; use only if you understand the implications and have out-of-band recovery.
- Domain fronting and certificate automation (ACME) can reveal infrastructure if misconfigured; test in a lab first.
 
</details>
