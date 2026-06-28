#!/bin/bash
# Hotbox installer
#
#   curl -fsSL https://raw.githubusercontent.com/Martian1337/hotbox-test/main/install.sh | sudo bash
#
# Or pin a tagged release:
#
#   curl -fsSL https://raw.githubusercontent.com/Martian1337/hotbox-test/v0.5.0/install.sh | sudo HOTBOX_REF=v0.5.0 bash
#
# Downloads hotbox.sh to /usr/local/sbin/hotbox, makes it executable, and
# prints a "you're ready" message. Does NOT run hotbox.sh — that's an
# explicit follow-on step so an unsuspecting user can't run `curl | bash`
# and find their firewall rewritten.

set -euo pipefail

REPO="${HOTBOX_REPO:-Martian1337/hotbox-test}"
REF="${HOTBOX_REF:-main}"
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
if ! curl -fsSL "$RAW_URL" -o "$tmp"; then
  echo "[ERROR] Download failed. Check HOTBOX_REPO=$REPO and HOTBOX_REF=$REF." >&2
  exit 1
fi

# Sanity: must look like a bash script and contain the Hotbox banner.
if ! head -n 1 "$tmp" | grep -q '^#!/bin/bash'; then
  echo "[ERROR] Downloaded file doesn't start with #!/bin/bash; refusing to install." >&2
  exit 1
fi
if ! grep -q 'HOTBOX_VERSION=' "$tmp"; then
  echo "[ERROR] Downloaded file doesn't contain HOTBOX_VERSION marker; refusing to install." >&2
  exit 1
fi

# Optional checksum verification: if HOTBOX_SHA256 is set, require a match.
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
fi

install -m 0755 "$tmp" "$DEST"

version=$(bash "$DEST" --version 2>/dev/null || echo "unknown")
echo
echo "Installed: $version  ->  $DEST"
echo
echo "Next steps:"
echo "  sudo $DEST --help"
echo "  sudo $DEST --preflight-only            # validate environment, no changes"
echo "  sudo $DEST --profile=cis-baseline --dry-run"
echo
