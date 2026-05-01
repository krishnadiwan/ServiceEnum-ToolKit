# ServiceEnum-Toolkit

A modular Bash-based service enumeration toolkit for penetration testers and security researchers. Automates port discovery, service/version detection, and targeted module-based enumeration — producing structured TXT, JSON, and HTML reports.

---

## Features

- **Two-phase scanning** — fast discovery followed by version/NSE detection on confirmed open ports
- **Modular design** — each service (FTP, SSH, HTTP, SMB, RSync, RDP) has its own enumeration module
- **Parallel execution** — configurable thread count for faster multi-service scans
- **Multiple output formats** — TXT, JSON, and HTML reports saved per target/timestamp
- **Non-intrusive** — no exploitation or intrusive payloads; enumeration only
- **Flexible filtering** — scan all services or specify a subset with `--only`

---

## Project Structure

```
ServiceEnum-Toolkit/
├── serviceenum.sh        # Main entry point
├── lib/
│   └── utils.sh          # Shared helper functions
├── modules/
│   ├── ftp.sh            # FTP enumeration
│   ├── ssh.sh            # SSH enumeration
│   ├── http.sh           # HTTP/HTTPS enumeration
│   ├── smb.sh            # SMB enumeration
│   ├── rsync.sh          # RSync enumeration
│   └── rdp.sh            # RDP enumeration
├── wordlists/
│   └── small.txt         # Default wordlist for path/brute checks
└── reports/              # Output directory (auto-created per target/run)
```

---

## Requirements

- **OS:** Kali Linux (or any Debian-based distro with the tools below)
- **Tools:** `nmap`, `smbclient`, `ssh-keyscan`, `curl`, `nc` (netcat)
- **Permissions:** Root or `sudo` recommended (for raw socket scans with `-sS`)

---

## Usage

```bash
./serviceenum.sh <IP> [OPTIONS]
```

### Options

| Flag | Description |
|------|-------------|
| `--fast` | Quick scan — lighter NSE scripts, shorter timeouts |
| `--deep` | Deep scan — full version detection + all NSE scripts |
| `--json` | Save output as JSON in addition to TXT |
| `--html` | Save output as HTML in addition to TXT |
| `--threads N` | Number of parallel module threads (default: 4) |
| `--timeout SEC` | Per-connection timeout in seconds (default: 10) |
| `--wordlist FILE` | Custom wordlist for path/brute enumeration |
| `--no-parallel` | Run modules sequentially instead of in parallel |
| `--only <list>` | Comma-separated list of modules to run (e.g. `ftp,ssh,http`) |
| `--silent` | Suppress all console output except errors |
| `--verbose` | Show extended output including raw tool results |

### Available Modules

`ftp`, `ssh`, `http`, `smb`, `rsync`, `rdp`

---

## Examples

```bash
# Fast scan with JSON output
./serviceenum.sh 192.168.56.101 --fast --json

# Deep scan with all output formats and 6 threads
./serviceenum.sh 192.168.56.101 --deep --json --html --threads 6

# Enumerate only HTTP and SMB, sequentially, with verbose output
./serviceenum.sh 10.10.10.10 --only http,smb --no-parallel --verbose

# Enumerate only SSH silently
./serviceenum.sh 10.10.10.10 --only ssh --silent
```

---

## Output

Reports are saved under:

```
reports/<TARGET_IP>/<TIMESTAMP>/
├── report.txt     # Always generated
├── report.json    # With --json
└── report.html    # With --html
```

Each report contains:

- **Phase 1 — Discovery:** Open ports discovered via initial scan
- **Phase 2 — Service/Version + NSE:** Nmap version detection and safe script results
- **Phase 3 — Module Enumeration:** Per-service findings, severity ratings, and remediation recommendations

### Finding Severity Levels

| Severity | Example |
|----------|---------|
| `HIGH` | Anonymous FTP/SMB login allowed |
| `MEDIUM` | Weak/legacy SSH algorithms in use |
| `LOW` | Missing HTTP security headers |

---

## Modules — What They Check

### FTP (`ftp.sh`)
- Anonymous login detection (Nmap + direct socket verification)
- Banner grabbing (version fingerprinting)
- Reports vsftpd / ProFTPD version exposure

### SSH (`ssh.sh`)
- Legacy KEX, cipher, and MAC algorithm detection
- Host key enumeration via `ssh-keyscan`
- Banner grabbing (version fingerprinting)
- Unauthenticated `none`-auth check

### HTTP (`http.sh`)
- Server header and technology stack disclosure
- Missing security headers (CSP, X-Frame-Options, X-Content-Type-Options, etc.)
- Common path probing (admin panels, phpinfo, backups, config files, `.env`, `.git`)
- HTTP methods enumeration

### SMB (`smb.sh`)
- Anonymous share listing via `smbclient`
- Share permissions (READ/WRITE access for anonymous/guest)
- OS and version discovery via Nmap SMB scripts
- SMB signing status (dangerous if disabled)

### RSync (`rsync.sh`)
- Anonymous module listing
- Accessible paths without authentication

### RDP (`rdp.sh`)
- RDP service detection and version fingerprinting
- NLA (Network Level Authentication) status

---

## Disclaimer

This toolkit is intended for **authorized penetration testing and security research only**. Always obtain explicit written permission before scanning any system you do not own. Unauthorized use against systems without permission is illegal and unethical.

---

## License

MIT — see `LICENSE` for details.
