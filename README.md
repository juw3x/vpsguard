# vpsguard

**Fast, zero-dependency security auditor for Linux VPS & Docker hosts.**

Single static Go binary. Read-only by design. Scans your server in under 2 seconds, scores it **0–100**, highlights real-world misconfigurations (like Docker silently bypassing UFW), and outputs copy-pasteable remediation commands — in your terminal, JSON, or a sleek dark-mode HTML report.

---

## Why `vpsguard`?

Most Linux security scanners are either massive enterprise suites or 15-year-old shell scripts that dump 400 lines of noise. `vpsguard` focuses on the **high-impact misconfigurations that actually get VPS servers compromised**:

- **Linux VPS Hardening**
  - **SSH**: `PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `MaxAuthTries`, `X11Forwarding` (properly parses `/etc/ssh/sshd_config.d/*.conf` drop-in precedence).
  - **Firewall**: UFW, `firewalld`, `nftables`, `iptables` status & default incoming policy.
  - **Exposed Ports**: Detects databases/caches (`PostgreSQL`, `MySQL`, `Redis`, `MongoDB`, `Elasticsearch`, `Docker TCP 2375`) bound to `0.0.0.0` / `::`.
  - **Users & Auth**: Non-root `UID 0` accounts, empty passwords in `/etc/shadow`, `/etc/shadow` permissions, blanket `NOPASSWD: ALL` sudoers rules.
  - **Bruteforce Protection**: Checks for active `fail2ban`, `crowdsec`, or `sshguard`.
  - **System Updates**: Checks `unattended-upgrades` / `dnf-automatic`.
  - **Kernel Hardening**: `tcp_syncookies`, full ASLR (`randomize_va_space`), ICMP redirects.
- **Docker Security**
  - **UFW Bypass Detection**: Flags container ports published on `0.0.0.0` (which silently bypass UFW via iptables!).
  - **Host Escape Vectors**: `--privileged` containers, `/var/run/docker.sock` mounts, `host` network/PID/IPC namespaces.
  - **Container Hygiene**: Containers running as `root`, missing memory limits, `daemon.json` log rotation & `no-new-privileges`.
  - **Secret Leakage**: Flags sensitive variable names (`PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`) in container env — **without ever printing secret values**.

---

## Quick Start

### Build from source
```bash
git clone https://github.com/juw3x/vpsguard.git
cd vpsguard
go build -o vpsguard ./cmd/vpsguard

# Run full audit on a Linux VPS
sudo ./vpsguard
```

### Generate HTML & JSON reports
```bash
sudo ./vpsguard --html audit-report.html --json audit-report.json
```

### Preview without a Linux server (Demo mode)
```bash
./vpsguard --demo --html demo-report.html
```

### Use in CI/CD (fail pipeline if score < 80)
```bash
sudo ./vpsguard --fail-under 80 --json -
```

---

## CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--modules` | `linux,docker` | Comma-separated modules (`linux`, `docker`) |
| `--html <file>` | — | Export self-contained dark-mode HTML report |
| `--json <file>` | — | Export JSON report (use `-` for stdout) |
| `--all` | `false` | Show passed & skipped checks in terminal output |
| `--fail-under <n>` | `0` | Exit with code `1` if score is below `<n>` |
| `--no-color` | `false` | Disable ANSI terminal colors |
| `--demo` | `false` | Generate a realistic demo report on any OS |
| `--version` | — | Print version and exit |

---

## Roadmap

- [x] Linux VPS core checks (SSH, Firewall, Ports, Users, Bruteforce, Updates, Kernel)
- [x] Docker daemon & container checks (UFW bypass, `docker.sock`, privileged, env secrets, limits)
- [x] Terminal, JSON & self-contained HTML reports
- [ ] Web & TLS module (Nginx / Caddy config, TLS versions, certificate expiry, security headers)
- [ ] `--fix` interactive hardening script generator
- [ ] Multi-server fleet mode (SSH inventory scan + consolidated dashboard)

---

## Need Production Hardening or a Full Audit?

If you run production VPS / Docker infrastructure and want hands-on hardening, migration from expensive cloud bills, or automated monitoring setup — open an issue or reach out via GitHub profile.

## License

MIT — see [LICENSE](LICENSE).
