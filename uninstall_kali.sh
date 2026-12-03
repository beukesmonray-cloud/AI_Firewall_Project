#!/bin/bash
#
# uninstall_kali.sh — remove the AI Firewall from Kali Linux.
#
# Rolls back any change `apply` made (using the last backup), unloads the
# nftables table, and removes the installed script. Backups are preserved
# (not deleted) so nothing is lost. Requires root.
#
set -euo pipefail

INSTALL_PATH="${AI_FW_INSTALL_PATH:-/usr/local/sbin/ai_firewall_kali.sh}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_DIR="${AI_FW_CONFIG_DIR:-/etc/ai-firewall}"
STATE_DIR="${AI_FW_STATE_DIR:-/var/lib/ai-firewall}"
BACKUP_ROOT="${AI_FW_BACKUP_ROOT:-/var/backups/ai-firewall}"
NFT_TABLE="${AI_FW_NFT_TABLE:-ai_firewall}"

say() { printf '[uninstall] %s\n' "$*"; }
warn() { printf '[uninstall] WARN: %s\n' "$*" >&2; }

# --- root required -------------------------------------------------------
if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    printf '[uninstall] ERROR: Run as root: sudo ./uninstall_kali.sh\n' >&2
    exit 1
fi

# --- 1. rollback last backup via the firewall script, if present ---------
if [[ -x "$INSTALL_PATH" ]]; then
    say "Rolling back last backup..."
    "$INSTALL_PATH" rollback || warn "rollback reported a problem; continuing cleanup."
else
    # Best-effort rollback even if installed script is missing.
    if command -v nft >/dev/null 2>&1; then
        nft delete table "inet $NFT_TABLE" 2>/dev/null || true
    fi
    warn "Installed script not found at $INSTALL_PATH; removed table only."
fi

# --- 2. ensure nftables table removed ------------------------------------
if command -v nft >/dev/null 2>&1; then
    nft delete table "inet $NFT_TABLE" 2>/dev/null || true
fi

# --- 3. remove generated crypto/auth drop-ins ----------------------------
say "Removing generated drop-ins..."
rm -f /etc/ssh/sshd_config.d/99-ai-firewall.conf
rm -f /etc/security/pwquality.conf.d/99-ai-firewall.conf

# reload sshd if available (ignore errors)
if command -v systemctl >/dev/null 2>&1; then
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
fi

# --- 4. remove installed script ------------------------------------------
say "Removing installed script $INSTALL_PATH"
rm -f "$INSTALL_PATH"

# --- 5. preserve data, report -------------------------------------------
say "Cleanup complete."
say "  Backups preserved under: $BACKUP_ROOT"
say "  Config preserved under:  $CONFIG_DIR"
say "  State preserved under:   $STATE_DIR"
say "  Remove manually if desired: rm -rf $CONFIG_DIR $STATE_DIR"
warn "Review SSH config before reconnecting. Root login state was not restored automatically."
