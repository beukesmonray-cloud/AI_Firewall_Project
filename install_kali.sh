#!/bin/bash
#
# install_kali.sh — install and activate the AI Firewall on Kali Linux.
#
# Copies ai_firewall_kali.sh to a stable location, installs dependencies
# where possible, and runs `apply`. Everything `apply` changes is backed up
# first; remove with ./uninstall_kali.sh. Requires root.
#
set -euo pipefail

INSTALL_PATH="${AI_FW_INSTALL_PATH:-/usr/local/sbin/ai_firewall_kali.sh}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="${SRC_DIR}/ai_firewall_kali.sh"
CONFIG_DIR="${AI_FW_CONFIG_DIR:-/etc/ai-firewall}"
STATE_DIR="${AI_FW_STATE_DIR:-/var/lib/ai-firewall}"
BACKUP_ROOT="${AI_FW_BACKUP_ROOT:-/var/backups/ai-firewall}"

say() { printf '[install] %s\n' "$*"; }
fail() { printf '[install] ERROR: %s\n' "$*" >&2; exit 1; }

# --- root required -------------------------------------------------------
[[ ${EUID:-$(id -u)} -eq 0 ]] || fail "Run as root: sudo ./install_kali.sh"

# --- source script present ----------------------------------------------
[[ -f "$SCRIPT" ]] || fail "Cannot find $SCRIPT next to this installer."

# --- dependencies --------------------------------------------------------
say "Checking dependencies..."
if ! command -v nft >/dev/null 2>&1; then
    say "nftables not found; attempting to install it..."
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq || true
        apt-get install -y nftables || fail "Could not install nftables."
    else
        fail "nftables is required and apt-get is unavailable."
    fi
fi
command -v python3 >/dev/null 2>&1 || fail "python3 is required."
command -v nft >/dev/null 2>&1 || fail "nft is required."

# --- create dirs ---------------------------------------------------------
say "Creating directories..."
mkdir -p "$CONFIG_DIR" "$STATE_DIR" "$BACKUP_ROOT"

# --- install script ------------------------------------------------------
say "Installing $SCRIPT -> $INSTALL_PATH"
install -m 0755 "$SCRIPT" "$INSTALL_PATH"

# --- activate ------------------------------------------------------------
say "Applying AI Firewall..."
if [[ "${AI_FW_SKIP_APPLY:-0}" == "1" ]]; then
    say "AI_FW_SKIP_APPLY=1 set; skipping apply. Run: sudo $INSTALL_PATH apply"
else
    "$INSTALL_PATH" apply
fi

say "Install complete."
say "  Verify:   sudo $INSTALL_PATH status"
say "  Guard:    $INSTALL_PATH guard \"test prompt\""
say "  Rollback: sudo $INSTALL_PATH rollback"
say "  Remove:   sudo ${SRC_DIR}/uninstall_kali.sh"
