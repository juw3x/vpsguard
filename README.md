# vpsguard

[![CI & Release](https://github.com/juw3x/vpsguard/actions/workflows/release.yml/badge.svg)](https://github.com/juw3x/vpsguard/actions/workflows/release.yml)
[![Latest Release](https://img.shields.io/github/v/release/juw3x/vpsguard)](https://github.com/juw3x/vpsguard/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Fast, zero-dependency security auditor for Linux VPS, Docker & Web/TLS hosts.**

Single static Go binary. Read-only by design. Scans your server in under 2 seconds, scores it **0–100**, catches high-impact misconfigurations (like Docker silently bypassing UFW or `sshd_config.d/` overrides), and outputs copy-pasteable remediation commands — in your terminal, JSON, dark-mode HTML, or a reviewable bash script.

<p align="center">
  <img src="docs/preview.svg" alt="vpsguard CLI preview" width="840" />
</p>

---

## Checks Included

- **Linux VPS (`linux`)**
  - **SSH**: `PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `MaxAuthTries`, `X11Forwarding` (handles `/etc/ssh/sshd_config.d/*.conf` drop-in precedence).
  - **Firewall**: UFW (including default incoming policy), `firewalld`, `nftables`, `iptables`.
  - **Exposed Ports**: Detects databases/caches (`PostgreSQL`, `MySQL`, `Redis`, `MongoDB`, `Elasticsearch`, `Docker TCP 2375`) bound to `0.0.0.0` / `::`.
  - **Users & Cron**: Non-root `UID 0` accounts, empty passwords in `/etc/shadow`, `/etc/shadow` permissions, `NOPASSWD: ALL` sudoers rules, world-writable system cron files.
  - **Bruteforce & Updates**: Active `fail2ban`/`crowdsec`/`sshguard`, `unattended-upgrades`/`dnf-automatic`.
  - **Kernel Hardening**: `tcp_syncookies`, full ASLR (`randomize_va_space`), ICMP redirects.
- **Docker & Podman (`docker`)**
  - **UFW Bypass Detection**: Flags container ports published on `0.0.0.0` (which bypass UFW via iptables).
  - **Host Escape Vectors**: `--privileged` containers, `/var/run/docker.sock` & `podman.sock` mounts, `host` network/PID/IPC namespaces.
  - **Container Hygiene**: Containers running as `root`, missing memory limits, `daemon.json` log rotation & `no-new-privileges`.
  - **Secret Leakage**: Flags sensitive variable names (`PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`) in container env — **without ever printing values**.
- **Web & TLS (`web`)**
  - **Nginx**: Detects deprecated `SSLv3` / `TLSv1` / `TLSv1.1` protocols and missing `server_tokens off`.
  - **Caddy**: Flags `auto_https off`, public `http://` blocks, and missing `HSTS` / `X-Content-Type-Options` headers.
  - **Let's Encrypt**: Checks `/etc/letsencrypt/live/*/fullchain.pem` for expired or expiring (< 14 days) certificates.

---

## Why `vpsguard` vs Lynis?

| | `vpsguard` | Lynis |
| :--- | :--- | :--- |
| **Runtime** | Single static Go binary (~5 MB, zero deps) | Shell script suite |
| **Scan time** | < 2 seconds | 30–90 seconds |
| **Docker UFW bypass (`0.0.0.0`)** | Built-in | Not checked |
| **Docker env secret keys & `docker.sock`** | Built-in | Partial |
| **Reports** | Terminal, JSON, Dark HTML, Markdown, `--fix-script` | Text log / paid enterprise |
| **Best for** | Fast VPS & Docker triage + CI gates | Deep enterprise compliance |

---

## Quick Start

### Install latest binary (Linux / macOS)
```bash
curl -fsSL https://raw.githubusercontent.com/juw3x/vpsguard/main/install.sh | sudo sh
sudo vpsguard
```

### Build from source
```bash
git clone https://github.com/juw3x/vpsguard.git
cd vpsguard
go build -o vpsguard ./cmd/vpsguard
sudo ./vpsguard
```

### Agentless remote audit over SSH (from Windows / macOS / Linux)
Audit any remote VPS without uploading or installing anything on the server:
```bash
vpsguard --ssh root@your-vps.example.com --html audit-report.html
```

### Generate HTML, JSON, Markdown, SARIF & remediation script
```bash
sudo ./vpsguard --html audit.html --md audit.md --sarif vpsguard.sarif --fix-script fix.sh
```

### Preview on any OS (Demo mode)
```bash
./vpsguard --demo --html demo-report.html
```

### CI/CD gate (exit 1 if score < 80)
```bash
sudo ./vpsguard --fail-under 80 --json -
```

---

## CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--modules` | `linux,docker,web` | Comma-separated modules (`linux`, `docker`, `web`) |
| `--ssh <target>` | — | Agentless remote audit over SSH (e.g. `root@1.2.3.4` or `~/.ssh/config` alias) |
| `--html <file>` | — | Export self-contained dark-mode HTML report |
| `--md <file>` | — | Export GitHub-flavored Markdown report |
| `--json <file>` | — | Export JSON report (use `-` for stdout) |
| `--sarif <file>` | — | Export SARIF 2.1.0 report for GitHub Code Scanning |
| `--fix-script <file>` | — | Generate reviewable bash remediation script |
| `--all` | `false` | Show passed & skipped checks in terminal output |
| `--fail-under <n>` | `0` | Exit with code `1` if score is below `<n>` |
| `--no-color` | `false` | Disable ANSI terminal colors |
| `--demo` | `false` | Generate a realistic demo report on any OS |
| `--version` | — | Print version and exit |

---

## Roadmap

- [x] Linux VPS core checks (SSH, Firewall, Ports, Users, Bruteforce, Updates, Kernel)
- [x] Docker daemon & container checks (UFW bypass, `docker.sock`, privileged, env secrets, limits)
- [x] Web & TLS checks (Nginx, Caddyfile, Let's Encrypt cert expiry)
- [x] Podman container audit support ([#3](https://github.com/juw3x/vpsguard/issues/3))
- [x] Terminal, JSON, HTML, Markdown, SARIF 2.1.0 ([#4](https://github.com/juw3x/vpsguard/issues/4)) & `--fix-script`
- [x] Agentless remote SSH audit (`--ssh user@host`)
- [ ] Multi-server SSH fleet inventory (`--hosts hosts.txt`) + consolidated dashboard

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under MIT — see [LICENSE](LICENSE).
