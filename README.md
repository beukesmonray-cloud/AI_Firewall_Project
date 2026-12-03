# AI Firewall Project

A layered, local-first firewall hardening framework that adds **AI-assisted semantic
threat scoring** on top of each platform's native packet filter. It ships three
editions sharing one Python semantic core, and keeps every change reversible.

> **Offline-safe:** the deterministic scorer always runs. An optional local
> [Ollama](https://ollama.com) model (`llama3.2:1b`) refines risk scores. If
> Ollama is unreachable, the firewall silently falls back to deterministic rules
> — no traffic is ever blocked by a missing AI backend.

---

## Platforms

| Edition | Entry point | Packet filter | Docs |
|---|---|---|---|
| **pfSense** | `ai_firewall_pfsense.sh` | `pf` + dedicated `ai_firewall` anchor | [README_PFSENSE.md](README_PFSENSE.md) |
| **Kali Linux** | `ai_firewall_kali.sh` | `nftables` (default-drop) | [README_KALI.md](README_KALI.md) |
| **Windows** | `ai_firewall_windows.ps1` | Windows Firewall + WFP | [README_WINDOWS.md](README_WINDOWS.md) |

One-click setup:
- **Kali:** `sudo ./install_kali.sh` → `sudo ./uninstall_kali.sh` to remove
- **Windows:** `.\install_windows.ps1` → `.\uninstall_windows.ps1`
- **pfSense:** copy `ai_firewall_pfsense.sh`, then `--force apply` / `rollback`

---

## What every edition does

1. **Network layer**
   - Default-drop inbound; only what you explicitly allow returns.
   - pfSense: rules live in a **block-only** `ai_firewall` anchor — **no `pass`
     rules**, pfSense remains the sole source of allowed traffic; a filter-reload
     hook re-adds the anchor and it survives reboot.
   - Kali: `nftables` table `ai_firewall`, rate-limited SSH, repeat-offender probe
     table.
   - Windows: scoped inbound allows; existing rules preserved.
2. **Persistent probe protection** — repeated offenders are temporarily blocked
   (anti-brute-force / anti-scanner); repeated SSH/auth failures feed the block
   table.
3. **Backup & rollback** — **every `apply` backs up first**; `--force` skips
   prompts but still backs up. `rollback` restores prior state; backups are kept.
   - pfSense: `/var/backups/ai-firewall/<ts>`
   - Kali: `/var/backups/ai-firewall/<ts>`
   - Windows: scoped snapshots
4. **Crypto hardening** — modern SSH ciphers/MACs/KEX, ML-KEM hybrid when the
   local OpenSSH advertises it, strong host-key algorithms, key-only root SSH
   where keys exist, OpenSSL security level.
5. **Auth policy** — stronger password policy, login classes/account-lock, SHA-512
   password hashing where supported.
6. **Semantic / behavioral layer**
   - `guard "<text>"` returns a JSON risk verdict
     (`{ "risk": 0-100, "reason": "...", "model": "..." }`), blocks at
     `AI_FW_SEMANTIC_THRESHOLD` (default 80).
   - Detects prompt injection, instruction override, system-prompt disclosure,
     data-leakage requests, unsafe action requests, and encoding smuggling.
   - **Ollama refinement**, enabled by default, with deterministic fallback.
   - JSONL event stream + `monitor` mode.

---

## Shared core

- `firewall_core.py` — deterministic + Ollama-assisted risk scoring (stdlib only)
- `ai_security.py` — supplementary security helpers (stdlib only)
- `firewall_baseline.json` — known-good baseline snapshot
- `requirements.txt` — **no third-party pip packages**; install Ollama separately
- `tests/` — test suite (`python -m pytest` / `uv run pytest`)

### AI / Ollama configuration

| Variable | Default | Purpose |
|---|---|---|
| `AI_FW_USE_OLLAMA` | `1` | `0` disables Ollama scoring (deterministic only) |
| `OLLAMA_URL` | `http://127.0.0.1:11434/api/generate` | generate endpoint |
| `OLLAMA_MODEL` | `llama3.2:1b` | model used for refinement |
| `OLLAMA_TIMEOUT` | `60` | request timeout (seconds; allows cold loads) |
| `AI_FW_SEMANTIC_THRESHOLD` | `80` | block threshold |

On **pfSense**, Ollama is **not** hosted on the box — point `OLLAMA_URL` at a
reachable endpoint. For the lab (VirtualBox NAT host gateway):
`http://10.0.2.2:11434/api/generate`, persisted in `/etc/ai-firewall/ollama.conf`.
See `ollama.conf`.

```sh
ollama pull llama3.2:1b        # one-time, on the Ollama host
# then invoke with, e.g.:
OLLAMA_URL=http://127.0.0.1:11434/api/generate /root/ai_firewall_pfsense.sh guard "test"
```

---

## Common actions

```text
help       show usage / environment variables
status     show active rules, probes, crypto, semantic layer, last backup
dry-run    print what would change, change nothing
apply      back up, then harden   (--force = no prompts, still backs up)
rollback   restore last backup, unload rules
guard "x"  JSON risk verdict for a prompt/context/intent
monitor    continuous semantic + behavioral logging (Ctrl+C to stop)
```

Environment overrides (all optional): `AI_FW_SEMANTIC_THRESHOLD`,
`AI_FW_PROBE_THRESHOLD`, `AI_FW_PROBE_WINDOW`, `AI_FW_BLOCK_TIMEOUT`,
`AI_FW_USE_OLLAMA`, `OLLAMA_*`, plus per-edition config dirs. Run `help` for the
full list.

---

## Lab topology (Kali ↔ WLS/pfSense defense testing)

A verified lab uses **pfSense inline** as the firewall:

- **Windows host** runs **Ollama** (bound `0.0.0.0:11434`, inbound allow rule
  scoped to the lab subnets).
- **pfSense**: em0 = NAT toward host (Ollama at `10.0.2.2`), em1 = lab network;
  all defensive controls active.
- **Kali**: lab attacker; left untouched by the firewall scripts; powered off
  until lab start.
- **WLS/Windows**: target side.

> The pfSense **inline** rewiring (pfSense physically between Kali and WLS/host)
> is a topology step performed in VirtualBox; the firewall hardening itself does
> not require it. Keep `10.0.2.2` reachable from pfSense for Ollama.

---

## Safety notes

- No `pass` rules are added in the pfSense anchor; **pfSense stays the only
  source of allowed traffic.**
- Nothing is committed automatically; changes are reviewable and reversible.
- Secrets are never written into rules; Ollama needs no key.
- This is defensive hardening for your own systems — use only on machines you own.

---

## License

See repository. No warranty; review `dry-run` output before `apply`.
