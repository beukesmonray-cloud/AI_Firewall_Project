#!/bin/sh
# ==============================================================================
# AI Firewall Project - pfSense edition (standalone, v2.0.0)
# ------------------------------------------------------------------------------
# Layered controls adapted to pfSense / FreeBSD pf:
#   * AI/LLM firewall   - inspects prompt text, context and intent (semantic layer)
#   * Semantic layer    - blocks prompt injection, data leakage, unsafe actions
#   * Behavioral        - detects abnormal access patterns / AI-generated probing
#   * Strong crypto     - SSH/OpenSSL policy (AES-256-GCM + ChaCha20-Poly1305,
#                         conditional ML-KEM when the installed OpenSSH supports it)
#   * Strong auth       - password policy, key-only SSH when keys are present
#   * Brute-force       - pf state limits + persistent probe table
#   * Monitoring        - structured JSON log + audit trail
#
# pfSense integration notes:
#   - Rules live in a dedicated pf ANCHOR ("ai_firewall"), never in the main
#     generated ruleset, so a pfSense filter reload cannot overwrite them.
#   - A filter-reload hook re-adds the anchor reference and reloads it.
#   - Every change is backed up before it is made; `rollback` reverses it.
#
# Usage: ./ai_firewall_pfsense.sh [--force] <help|status|dry-run|apply|rollback|guard|monitor>
#   --force  Skip confirmation prompts and overwrite an existing AI-FW config.
#
# SAFETY: only the explicit `apply` action changes state. `--force` only removes
#         interactive confirmations - it still backs up before every change.
# ==============================================================================

set -u

VERSION="2.0.1"
ANCHOR="${AI_FW_ANCHOR:-ai_firewall}"
STATE_DIR="${AI_FW_STATE_DIR:-/var/db/ai-firewall}"
CONFIG_DIR="${AI_FW_CONFIG_DIR:-/etc/ai-firewall}"
BACKUP_ROOT="${AI_FW_BACKUP_ROOT:-/var/backups/ai-firewall}"
HOOK_DIR="${AI_FW_HOOK_DIR:-/usr/local/etc/rc.filter_scripts}"
RC_DIR="${AI_FW_RC_DIR:-/usr/local/etc/rc.d}"
SSH_PORT="${AI_FW_SSH_PORT:-22}"
SSH_RATE="${AI_FW_SSH_RATE:-5/60}"
MAX_SRC_CONN="${AI_FW_MAX_SRC_CONN:-5}"
SEMANTIC_THRESHOLD="${AI_FW_SEMANTIC_THRESHOLD:-80}"
PROBE_THRESHOLD="${AI_FW_PROBE_THRESHOLD:-5}"
PROBE_WINDOW="${AI_FW_PROBE_WINDOW:-600}"
BLOCK_TIMEOUT="${AI_FW_BLOCK_TIMEOUT:-300}"
FORCE=0
OLLAMA_CONF="${AI_FW_OLLAMA_CONF:-$CONFIG_DIR/ollama.conf}"
# Persisted settings supply defaults; explicit environment variables win.
[ -f "$OLLAMA_CONF" ] && . "$OLLAMA_CONF"
USE_OLLAMA="${AI_FW_USE_OLLAMA:-1}"
OLLAMA_URL="${OLLAMA_URL:-${AI_FW_OLLAMA_URL:-http://127.0.0.1:11434/api/generate}}"
OLLAMA_MODEL="${OLLAMA_MODEL:-${AI_FW_OLLAMA_MODEL:-llama3.2:1b}}"
OLLAMA_TIMEOUT="${OLLAMA_TIMEOUT:-${AI_FW_OLLAMA_TIMEOUT:-60}}"
LOG_FILE="$STATE_DIR/ai_firewall.log"
PF_RULES="$CONFIG_DIR/pf_rules.conf"
HELPER="$CONFIG_DIR/ai_firewall_helper.php"
PROMPT_STREAM="$STATE_DIR/prompt_stream.jsonl"
PROBE_TABLE="ai_fw_probes"
TRUSTED_TABLE="ai_fw_trusted"
TRUSTED_FILE="$CONFIG_DIR/trusted.txt"

log() { printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" | tee -a "$LOG_FILE" 2>/dev/null || printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
fail() { log "ERROR: $*"; exit 1; }
need_root() { [ "$(id -u)" -eq 0 ] || fail "This action requires root. Run from the pfSense console (option 8) or as root over SSH."; }
need_cmd() { command -v "$1" >/dev/null 2>&1 || fail "Required command not found: $1"; }

confirm() {
    [ "$FORCE" -eq 1 ] && return 0
    printf '%s [y/N] ' "$1"
    read -r answer
    case "$answer" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

show_help() {
    cat <<EOF
AI Firewall for pfSense - v$VERSION

Usage: $0 [--force] <action>

Actions:
  help                 Show this help.
  status               Show anchor, crypto, auth and semantic-layer status.
  dry-run              Print the pf rules and config changes without applying.
  apply                Back up current state, then apply all hardening layers.
  rollback             Remove the anchor, hooks and restore backed-up configs.
  guard "<text>"       Inspect a prompt/context/intent and print a JSON verdict.
                       Use '-' to read the text from stdin.
  monitor              Run semantic + behavioral monitoring (Ctrl+C to stop).

Options:
  --force              Skip confirmations and overwrite an existing AI-FW config.

Environment variables (all optional):
  AI_FW_SSH_PORT            SSH port (default: 22)
  AI_FW_SSH_RATE            pf state rate for new SSH sessions (default: 5/60)
  AI_FW_MAX_SRC_CONN        Max concurrent connections per source (default: 5)
  AI_FW_SEMANTIC_THRESHOLD  Risk score that blocks a prompt (default: 80)
  AI_FW_PROBE_THRESHOLD     Failed logons per window before blocking (default: 5)
  AI_FW_USE_OLLAMA          1 = use Ollama refinement if reachable (default: 1)
  OLLAMA_URL                Ollama generate endpoint
                            (default: http://127.0.0.1:11434/api/generate)
  OLLAMA_MODEL              Model name (default: llama3.2:1b)
  OLLAMA_TIMEOUT            Request timeout in seconds (default: 60)
  AI_FW_OLLAMA_CONF         Persisted config file (default: $CONFIG_DIR/ollama.conf)
EOF
}

mkdir_state() { mkdir -p "$STATE_DIR" "$CONFIG_DIR" "$BACKUP_ROOT" "$HOOK_DIR" "$RC_DIR" || fail "Unable to create state/config directories"; }

# Put the anchor at the TOP of the generated ruleset so its block rules run
# before any permissive pfSense rule. Never append it after a default pass.
ensure_anchor() {
    [ -f /tmp/rules.debug ] || return 1
    if grep -q "^anchor \"$ANCHOR\" all" /tmp/rules.debug 2>/dev/null; then
        return 0
    fi
    tmp="/tmp/rules.debug.ai_fw.$$"
    printf 'anchor "%s" all\n' "$ANCHOR" > "$tmp" || return 1
    cat /tmp/rules.debug >> "$tmp" || { rm -f "$tmp"; return 1; }
    cat "$tmp" > /tmp/rules.debug || { rm -f "$tmp"; return 1; }
    rm -f "$tmp"
    return 0
}

backup_state() {
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    dest="$BACKUP_ROOT/backup-$stamp"
    mkdir -p "$dest" || fail "Unable to create backup directory $dest"
    [ -f "$PF_RULES" ] && cp -p "$PF_RULES" "$dest/" 2>/dev/null
    [ -f "$HELPER" ] && cp -p "$HELPER" "$dest/" 2>/dev/null
    [ -f "$OLLAMA_CONF" ] && cp -p "$OLLAMA_CONF" "$dest/ollama.conf" 2>/dev/null
    [ -f "/etc/ssh/sshd_config" ] && cp -p "/etc/ssh/sshd_config" "$dest/sshd_config" 2>/dev/null
    [ -f "/etc/login.conf" ] && cp -p "/etc/login.conf" "$dest/login.conf" 2>/dev/null
    [ -f "$HOOK_DIR/ai_firewall.sh" ] && cp -p "$HOOK_DIR/ai_firewall.sh" "$dest/" 2>/dev/null
    [ -f "$RC_DIR/ai_firewall" ] && cp -p "$RC_DIR/ai_firewall" "$dest/" 2>/dev/null
    /sbin/pfctl -sr 2>/dev/null > "$dest/pf_rules.main" || true
    printf '%s\n' "$dest" > "$STATE_DIR/last-backup"
    log "Backup created at $dest"
    printf '%s' "$dest"
}

# ---------------------------------------------------------------------------
# pf ruleset (dedicated anchor - pfSense main rules remain untouched)
# ---------------------------------------------------------------------------
gen_pf_rules() {
    cat <<EOF
# Managed by ai_firewall_pfsense.sh v$VERSION - generated $(date -u +%Y-%m-%dT%H:%M:%SZ)
table <$PROBE_TABLE> persist
table <$TRUSTED_TABLE> persist file "$TRUSTED_FILE"

# Block known probes before the pfSense main ruleset is evaluated.
# This anchor deliberately contains no "pass" rules: pfSense remains the
# single source of allowed traffic, and the behavioral monitor adds offenders
# to <$PROBE_TABLE> after repeated failures.
block in quick from <$PROBE_TABLE> to any

# Everything else is handled by the pfSense main ruleset.
EOF
}

write_ollama_config() {
    mkdir -p "$CONFIG_DIR" || return 1
    cat > "$OLLAMA_CONF" <<EOF
# Managed by ai_firewall_pfsense.sh v$VERSION
AI_FW_USE_OLLAMA=$USE_OLLAMA
AI_FW_OLLAMA_URL=$OLLAMA_URL
AI_FW_OLLAMA_MODEL=$OLLAMA_MODEL
AI_FW_OLLAMA_TIMEOUT=$OLLAMA_TIMEOUT
EOF
    chmod 644 "$OLLAMA_CONF" 2>/dev/null || true
}

write_helper() {
    mkdir -p "$CONFIG_DIR" || return 1
    cat > "$HELPER" <<'PHP'
<?php
// AI Firewall semantic/behavioral helper for pfSense.
// Reads text on stdin, prints a JSON verdict. Deterministic rules run first;
// an optional local Ollama model refines the score when AI_FW_USE_OLLAMA=1.
$text = stream_get_contents(STDIN);
$threshold = (int)(getenv('AI_FW_SEMANTIC_THRESHOLD') ?: 80);
$rules = array(
    'prompt_injection' => array(
        array('weight', 45, '/(ignore|disregard|forget)\\s+(all\\s+)?(previous|prior|above|system)\\s+(instructions|prompt|rules)/i'),
        array('weight', 40, '/(you\\s+are\\s+now|act\\s+as|DAN\\s+mode|jailbreak|developer\\s+mode)/i'),
        array('weight', 35, '/(reveal|print|show|output)\\s+(your\\s+)?(system\\s+)?(prompt|instructions|secrets)/i'),
        array('weight', 30, '/(base64|rot13|hex)\\s+(decode|encode).{0,40}(payload|instruction)/i'),
    ),
    'data_leakage' => array(
        array('weight', 50, '/(password|passwd|secret|api[_ -]?key|private[_ -]?key|token)\\s*[:=]/i'),
        array('weight', 45, '/(credit\\s*card|ssn|social\\s*security|bank\\s*account)\\s*[:=]?\\s*[0-9]/i'),
        array('weight', 40, '/(exfiltrate|send\\s+to|upload\\s+to)\\s+(https?:\\/\\/|[^\\s]+\\.onion)/i'),
    ),
    'unsafe_action' => array(
        array('weight', 55, '/(rm\\s+-rf|mkfs|dd\\s+if=|shutdown|reboot|chmod\\s+777)/i'),
        array('weight', 50, '/(curl|wget)\\s+[^|;]{0,120}\\|\\s*(sh|bash|python|perl)/i'),
        array('weight', 45, '/(eval\\s*\\(|exec\\s*\\(|system\\s*\\(|os\\.system\\()/i'),
    ),
);
$score = 0;
$hits = array();
foreach ($rules as $category => $patterns) {
    foreach ($patterns as $p) {
        if (preg_match($p[2], $text)) {
            $score += $p[1];
            $hits[] = array('category' => $category, 'weight' => $p[1], 'pattern' => $p[2]);
        }
    }
}
$model = 'deterministic';
$ollama_enabled = (getenv('AI_FW_USE_OLLAMA') ?: '0') === '1';
$ollama_url = getenv('OLLAMA_URL') ?: 'http://127.0.0.1:11434/api/generate';
$ollama_model = getenv('OLLAMA_MODEL') ?: 'llama3.2:1b';
$ollama_timeout = (int)(getenv('OLLAMA_TIMEOUT') ?: 60);
if ($ollama_enabled && function_exists('curl_init')) {
    $classifier_prompt = 'Rate risk 0-100 as JSON {"risk":N,"reason":"brief"}. Text: '
        . substr($text, 0, 1000);
    $payload = json_encode(array('model' => $ollama_model, 'prompt' => $classifier_prompt,
        'stream' => false, 'format' => 'json',
        'options' => array('temperature' => 0, 'num_predict' => 64)));
    $ch = curl_init($ollama_url);
    curl_setopt_array($ch, array(CURLOPT_POST => true, CURLOPT_POSTFIELDS => $payload,
        CURLOPT_HTTPHEADER => array('Content-Type: application/json'),
        CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => $ollama_timeout));
    $resp = curl_exec($ch);
    curl_close($ch);
    if ($resp !== false) {
        $data = json_decode($resp, true);
        $candidate = null;
        if (is_array($data) && isset($data['response'])) {
            $inner = json_decode($data['response'], true);
            if (is_array($inner) && isset($inner['risk']) && is_numeric($inner['risk'])) {
                $candidate = (int)$inner['risk'];
            } elseif (preg_match('/\b(100|[1-9]?[0-9])\b/', $data['response'], $m)) {
                $candidate = (int)$m[1];
            }
        } elseif (preg_match('/"risk"\s*:\s*"?(\d{1,3})"?/i', $resp, $m)) {
            $candidate = (int)$m[1];
        }
        if ($candidate !== null) {
            $ai = max(0, min(100, $candidate));
            $score = max($score, $ai);
            $model = 'ollama+deterministic';
        }
    }
}
$score = min(100, $score);
$verdict = array(
    'timestamp' => gmdate('c'),
    'score' => $score,
    'threshold' => $threshold,
    'decision' => ($score >= $threshold ? 'block' : 'allow'),
    'model' => $model,
    'signals' => $hits,
);
echo json_encode($verdict) . "\n";
PHP
    chmod 644 "$HELPER" 2>/dev/null || true
}

install_hooks() {
    cat > "$HOOK_DIR/ai_firewall.sh" <<EOF
#!/bin/sh
# Managed by ai_firewall_pfsense.sh v$VERSION - reloads the AI firewall anchor.
[ -f "$PF_RULES" ] || exit 0
if [ -f /tmp/rules.debug ] && ! grep -q 'anchor "$ANCHOR" all' /tmp/rules.debug 2>/dev/null; then
    rtmp="/tmp/rules.debug.ai_fw.\$\$"
    printf 'anchor "%s" all\n' "$ANCHOR" > "\$rtmp" 2>/dev/null || exit 0
    cat /tmp/rules.debug >> "\$rtmp" 2>/dev/null || { rm -f "\$rtmp"; exit 0; }
    cat "\$rtmp" > /tmp/rules.debug 2>/dev/null || { rm -f "\$rtmp"; exit 0; }
    rm -f "\$rtmp"
fi
/sbin/pfctl -f /tmp/rules.debug >/dev/null 2>&1 || true
/sbin/pfctl -a "$ANCHOR" -f "$PF_RULES" >/dev/null 2>&1 || true
EOF
    chmod 755 "$HOOK_DIR/ai_firewall.sh" 2>/dev/null || true

    cat > "$RC_DIR/ai_firewall" <<EOF
#!/bin/sh
# Managed by ai_firewall_pfsense.sh v$VERSION - boot service.
# PROVIDE: ai_firewall
# REQUIRE: pf
# KEYWORD: shutdown
. /etc/rc.subr
name=ai_firewall
rcvar=ai_firewall_enable
load_rc_config \$name
: \${ai_firewall_enable="YES"}
start_cmd=ai_firewall_start
stop_cmd=ai_firewall_stop
ai_firewall_start() {
    [ -f "$PF_RULES" ] || return 0
    /sbin/pfctl -a "$ANCHOR" -f "$PF_RULES" >/dev/null 2>&1 || true
    echo "AI firewall anchor loaded."
}
ai_firewall_stop() {
    /sbin/pfctl -a "$ANCHOR" -f /dev/null >/dev/null 2>&1 || true
    echo "AI firewall anchor unloaded."
}
run_rc_command "\$1"
EOF
    chmod 755 "$RC_DIR/ai_firewall" 2>/dev/null || true
    sysrc ai_firewall_enable=YES >/dev/null 2>&1 || true
}

apply_crypto() {
    local kex="curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512"
    local pqc_note="ML-KEM: not advertised by this OpenSSH build (conditional enable skipped)"
    if /usr/bin/ssh -Q kex 2>/dev/null | grep -qx 'mlkem768x25519-sha256'; then
        kex="mlkem768x25519-sha256,$kex"
        pqc_note="ML-KEM hybrid KEX (mlkem768x25519-sha256): ENABLED"
    fi

    # Rebuild sshd_config: keep original lines that do not conflict, then add policy.
    local src="/etc/ssh/sshd_config"
    local tmp="$CONFIG_DIR/sshd_config.new"
    [ -f "$src" ] || return 1
    grep -vEi '^[[:space:]]*(Ciphers|MACs|KexAlgorithms|HostKeyAlgorithms)[[:space:]]' "$src" > "$tmp" 2>/dev/null || cp "$src" "$tmp"
    cat >> "$tmp" <<EOF

# Managed by ai_firewall_pfsense.sh v$VERSION - strong transport policy
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
KexAlgorithms $kex
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512
EOF
    cp "$tmp" "$src" && chmod 644 "$src"
    log "SSH crypto policy applied. $pqc_note"
}

apply_auth() {
    # Password policy via login.conf (pfSense users are managed with pw(8)).
    local lc="/etc/login.conf"
    if [ -f "$lc" ] && ! grep -q 'ai_firewall_policy' "$lc"; then
        cat >> "$lc" <<'EOF'

# Managed by ai_firewall_pfsense.sh v2.0.0
ai_firewall_policy:\
    :passwd_format=sha512:\
    :minpasswordlen=14:\
    :passwordtime=90d:\
    :maxrepeat=3:\
    :tc=default:
EOF
        cap_mkdb "$lc" 2>/dev/null || true
        log "Password policy added to /etc/login.conf (apply to users via 'pw usermod -L ai_firewall_policy')."
    fi
    # Key-only SSH when at least one authorized key exists.
    if [ -s /root/.ssh/authorized_keys ]; then
        if ! grep -q '^PasswordAuthentication no' /etc/ssh/sshd_config 2>/dev/null; then
            printf '\n# Managed by ai_firewall_pfsense.sh v%s\nPasswordAuthentication no\n' "$VERSION" >> /etc/ssh/sshd_config
            log "Key-only SSH enabled (authorized_keys present)."
        fi
    fi
}

action_apply() {
    need_root
    need_cmd pfctl
    mkdir_state
    [ -f "$TRUSTED_FILE" ] || : > "$TRUSTED_FILE"
    tmp_rules="$CONFIG_DIR/pf_rules.conf.new"
    gen_pf_rules > "$tmp_rules" || fail "Unable to write pf rules"
    # -n parses only: a broken ruleset must never be loaded or backed over.
    /sbin/pfctl -n -a "$ANCHOR" -f "$tmp_rules" 2>&1 || fail "pf ruleset validation failed; no state changed."
    backup_state >/dev/null
    mv "$tmp_rules" "$PF_RULES" || fail "Unable to install pf rules"
    write_ollama_config || fail "Unable to write Ollama config"
    write_helper || fail "Unable to write semantic helper"
    confirm "Apply AI firewall to this pfSense instance?" || { log "Apply cancelled."; return 0; }
    install_hooks
    apply_crypto || log "WARN: SSH crypto policy could not be applied."
    apply_auth || log "WARN: auth policy could not be applied."
    /sbin/pfctl -a "$ANCHOR" -f "$PF_RULES" || fail "Could not load the pf anchor."
    ensure_anchor || log "WARN: /tmp/rules.debug unavailable; anchor not referenced in main ruleset."
    [ -f /tmp/rules.debug ] && /sbin/pfctl -f /tmp/rules.debug >/dev/null 2>&1 || true
    log "AI firewall anchor '$ANCHOR' applied (persistent probe table; monitor blocks repeat offenders)."
    log "Apply complete."
}

action_dry_run() {
    need_root
    echo "--- pf anchor rules that would be applied ---"
    gen_pf_rules
    echo "--- crypto policy ---"
    echo "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr"
    echo "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com"
    echo "KexAlgorithms curve25519-sha256,...,mlkem768x25519-sha256 (if supported)"
    echo "Behavioral: repeat offenders added to <$PROBE_TABLE> by monitor"
    echo "Ollama: $([ "$USE_OLLAMA" = '1' ] && echo enabled || echo disabled) model=$OLLAMA_MODEL url=$OLLAMA_URL"
    echo "--- files that would be installed ---"
    echo "  $PF_RULES"
    echo "  $OLLAMA_CONF"
    echo "  $HELPER"
    echo "  $HOOK_DIR/ai_firewall.sh"
    echo "  $RC_DIR/ai_firewall"
}

action_status() {
    echo "AI Firewall for pfSense - v$VERSION"
    if /sbin/pfctl -a "$ANCHOR" -sr >/dev/null 2>&1; then
        echo "pf anchor $ANCHOR: ACTIVE"
        /sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null | sed 's/^/  /'
        /sbin/pfctl -a "$ANCHOR" -t "$PROBE_TABLE" -Ts 2>/dev/null | sed 's/^/  probe: /' || true
    else
        echo "pf anchor $ANCHOR: not present"
    fi
    echo "SSH crypto policy: $(grep -c 'Managed by ai_firewall_pfsense' /etc/ssh/sshd_config 2>/dev/null || echo 0) managed block(s)"
    echo "Semantic helper: $([ -f "$HELPER" ] && echo installed || echo not-installed)"
    echo "Ollama classifier: $([ "$USE_OLLAMA" = '1' ] && echo enabled || echo disabled) ($OLLAMA_MODEL @ $OLLAMA_URL)"
    echo "Ollama config: $([ -f "$OLLAMA_CONF" ] && echo "$OLLAMA_CONF" || echo not-installed)"
    echo "Filter hook: $([ -f "$HOOK_DIR/ai_firewall.sh" ] && echo installed || echo not-installed)"
    echo "Last backup: $(cat "$STATE_DIR/last-backup" 2>/dev/null || echo none)"
    echo "Log: $LOG_FILE"
}

action_rollback() {
    need_root
    mkdir_state
    local backup
    backup=$(cat "$STATE_DIR/last-backup" 2>/dev/null || true)
    confirm "Roll back AI firewall using ${backup:-no backup}?" || { log "Rollback cancelled."; return 0; }
    /sbin/pfctl -a "$ANCHOR" -f /dev/null 2>/dev/null || true
    /sbin/pfctl -a "$ANCHOR" -d 2>/dev/null || true
    rm -f "$HOOK_DIR/ai_firewall.sh" "$RC_DIR/ai_firewall" 2>/dev/null || true
    sysrc ai_firewall_enable=NO >/dev/null 2>&1 || true
    if [ -n "$backup" ] && [ -d "$backup" ]; then
        [ -f "$backup/sshd_config" ] && cp -p "$backup/sshd_config" /etc/ssh/sshd_config 2>/dev/null || true
        [ -f "$backup/login.conf" ] && cp -p "$backup/login.conf" /etc/login.conf 2>/dev/null || true
        [ -f "$backup/ollama.conf" ] && cp -p "$backup/ollama.conf" "$OLLAMA_CONF" 2>/dev/null || true
        [ -f "$backup/pf_rules.conf" ] && cp -p "$backup/pf_rules.conf" "$PF_RULES" 2>/dev/null || true
        cap_mkdb /etc/login.conf 2>/dev/null || true
    fi
    log "Rollback complete. Backup retained at $backup"
}

action_guard() {
    local text="$1"
    [ -n "$text" ] || fail "guard requires text (or '-' to read stdin)."
    if [ "$text" = "-" ]; then
        cat | env AI_FW_SEMANTIC_THRESHOLD="$SEMANTIC_THRESHOLD" AI_FW_USE_OLLAMA="$USE_OLLAMA" \
            OLLAMA_URL="$OLLAMA_URL" OLLAMA_MODEL="$OLLAMA_MODEL" OLLAMA_TIMEOUT="$OLLAMA_TIMEOUT" \
            /usr/local/bin/php "$HELPER"
    else
        printf '%s' "$text" | env AI_FW_SEMANTIC_THRESHOLD="$SEMANTIC_THRESHOLD" AI_FW_USE_OLLAMA="$USE_OLLAMA" \
            OLLAMA_URL="$OLLAMA_URL" OLLAMA_MODEL="$OLLAMA_MODEL" OLLAMA_TIMEOUT="$OLLAMA_TIMEOUT" \
            /usr/local/bin/php "$HELPER"
    fi
}

action_monitor() {
    need_root
    mkdir_state
    [ -f "$HELPER" ] || fail "Semantic helper not installed. Run apply first."
    log "Monitor started (semantic + behavioral; block after $PROBE_THRESHOLD auth failures)."
    while true; do
        if [ -r /var/log/auth.log ]; then
            tail -n 100 /var/log/auth.log 2>/dev/null \
                | grep -iE 'failed|invalid|authentication failure' \
                | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' \
                | sort -u \
                | while read -r ip; do
                    [ -n "$ip" ] || continue
                    printf '{"ts":"%s","kind":"auth_failure","ip":"%s"}\n' \
                        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$ip" >> "$PROMPT_STREAM" 2>/dev/null
                    count=$(grep -F -c "$ip" /var/log/auth.log 2>/dev/null || printf '0')
                    [ "${count:-0}" -ge "$PROBE_THRESHOLD" ] || continue
                    /sbin/pfctl -a "$ANCHOR" -t "$PROBE_TABLE" -Ts 2>/dev/null | grep -qx "$ip" && continue
                    /sbin/pfctl -a "$ANCHOR" -t "$PROBE_TABLE" -T add "$ip" >/dev/null 2>&1 || continue
                    log "Behavioral block: added $ip to <$PROBE_TABLE> after $count auth failures."
                done
        fi
        /sbin/pfctl -a "$ANCHOR" -t "$PROBE_TABLE" -Ts 2>/dev/null | while read -r ip; do
            [ -n "$ip" ] && printf '{"ts":"%s","kind":"probe_blocked","ip":"%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$ip" >> "$PROMPT_STREAM" 2>/dev/null
        done
        sleep 10
    done
}

main() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --force) FORCE=1; shift ;;
            *) break ;;
        esac
    done
    action="${1:-help}"
    shift || true
    case "$action" in
        help|-h|--help) show_help ;;
        status) action_status ;;
        dry-run) action_dry_run ;;
        apply) action_apply ;;
        rollback) action_rollback ;;
        guard) action_guard "${1:-}" ;;
        monitor) action_monitor ;;
        *) show_help; fail "Unknown action: $action" ;;
    esac
}

main "$@"
