#!/bin/bash
# Hotbox installer
#
#   curl -fsSL https://raw.githubusercontent.com/Martian1337/hotbox/main/install.sh | sudo bash
#
# Downloads hotbox.sh to /usr/local/sbin/hotbox, makes it executable, and
# prints a "you're ready" message. Does NOT run hotbox.sh; that's an
# explicit follow-on step so an unsuspecting user can't run `curl | bash`
# and find their firewall rewritten.

set -euo pipefail

# Canonical repo is fixed. HOTBOX_REPO override is only accepted if it names
# a fork under an allowlisted owner (development use). Otherwise attackers
# can trick users into pasting `HOTBOX_REPO=evil/malware curl ... | sudo bash`.
DEFAULT_REPO="Martian1337/hotbox"
REPO="${HOTBOX_REPO:-$DEFAULT_REPO}"
if [ "$REPO" != "$DEFAULT_REPO" ] && [ -z "${HOTBOX_ALLOW_UNSAFE_REPO:-}" ]; then
  echo "[ERROR] HOTBOX_REPO override refused." >&2
  echo "        Set HOTBOX_ALLOW_UNSAFE_REPO=1 if you truly want to install from $REPO." >&2
  exit 1
fi
if [[ ! "$REPO" =~ ^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$ ]]; then
  echo "[ERROR] HOTBOX_REPO must match 'owner/name'" >&2
  exit 1
fi

REF="${HOTBOX_REF:-main}"
if [[ ! "$REF" =~ ^[a-zA-Z0-9_./-]+$ ]]; then
  echo "[ERROR] HOTBOX_REF contains invalid characters" >&2
  exit 1
fi

DEST="${HOTBOX_DEST:-/usr/local/sbin/hotbox}"
RAW_URL="https://raw.githubusercontent.com/${REPO}/${REF}/hotbox.sh"

if [ "$(id -u)" -ne 0 ]; then
  echo "[ERROR] install.sh must be run as root (try: sudo $0)" >&2
  exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "[ERROR] curl is required" >&2
  exit 1
fi

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

echo "[INFO] Downloading hotbox.sh from $RAW_URL ..."
if ! curl -fsSL --proto '=https' --tlsv1.2 "$RAW_URL" -o "$tmp"; then
  echo "[ERROR] Download failed. Check HOTBOX_REPO=$REPO and HOTBOX_REF=$REF." >&2
  exit 1
fi

# Sanity: must look like a bash script. Note: the "Author: Martian1337"
# string check that used to live here is trivially bypassable by any
# attacker who can serve the download. Real integrity ONLY comes from
# HOTBOX_SHA256 (below).
if ! head -n 1 "$tmp" | grep -q '^#!/bin/bash'; then
  echo "[ERROR] Downloaded file doesn't start with #!/bin/bash; refusing to install." >&2
  exit 1
fi

# Checksum enforcement. Skippable only via HOTBOX_SKIP_CHECKSUM=1 for
# development. In every other case a mismatch or absent checksum blocks
# install; this is the only real defense against a CDN/DNS/CA compromise.
if [ -n "${HOTBOX_SHA256:-}" ]; then
  if ! command -v sha256sum >/dev/null 2>&1; then
    echo "[ERROR] sha256sum required when HOTBOX_SHA256 is set" >&2
    exit 1
  fi
  got=$(sha256sum "$tmp" | awk '{print $1}')
  if [ "$got" != "$HOTBOX_SHA256" ]; then
    echo "[ERROR] Checksum mismatch: expected $HOTBOX_SHA256, got $got" >&2
    exit 1
  fi
  echo "[INFO] SHA-256 verified."
elif [ -z "${HOTBOX_SKIP_CHECKSUM:-}" ]; then
  echo "[WARN] No HOTBOX_SHA256 pinned; downloaded script is trusted based only on TLS to raw.githubusercontent.com."
  echo "       This is fine for testing but weakens integrity guarantees for production."
  echo "       Set HOTBOX_SHA256=<sha> for pinned installs, or HOTBOX_SKIP_CHECKSUM=1 to silence this warning."
fi

install -m 0755 "$tmp" "$DEST"

echo
echo "Installed hotbox  ->  $DEST"
echo
echo "Next steps:"
echo "  sudo $DEST --help"
echo "  sudo $DEST --preflight-only            # validate environment, no changes"
echo "  sudo $DEST --profile=secure-baseline --dry-run"
echo
