# osint.sh

![Bash](https://img.shields.io/badge/bash-3.2%2B-blue?logo=gnubash&logoColor=white)
![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)
![APIs](https://img.shields.io/badge/APIs-10%20sources-informational)

A fast, parallel IP and domain OSINT recon tool written in bash. Queries 10 public sources simultaneously, scores reputation with confidence weighting, and produces a structured report — no exotic dependencies, just `curl`, `dig`, and `python3`.

---

## Features

- **Parallel API calls** — all sources queried simultaneously (~12s vs ~90s sequential)
- **Passive by default** — no contact with the target unless `--active-scan` is set
- **Reputation scoring** — AbuseIPDB + VirusTotal with multi-factor confidence weighting
- **Confidence drivers** — transparent scoring breakdown shown with `--verbose`
- **VPN / proxy detection** — cross-referenced across 4 independent sources
- **DNS analysis** — A, AAAA, MX, NS, PTR, SPF, DMARC, CDN and mail provider detection
- **WHOIS / RDAP** — registration date, registrar, expiry across 25+ TLD servers
- **Certificate transparency** — cert count, age, subdomain enumeration via crt.sh
- **Shodan InternetDB** — open ports and CVEs (free, no key needed)
- **Active TCP scan** — nmap or python3 socket fallback
- **Active UDP scan** — high-value ports (DNS, NTP, SNMP, UPnP, Memcached)
- **Result caching** — 1hr TTL to avoid hammering APIs on repeat lookups
- **JSON output** — pipe to `jq` for scripting and automation
- **Demo mode** — see full output without API keys or a real target

---

## Quick Start

```bash
git clone https://github.com/CrashOverrideLabs/osint.sh
cd osint.sh
chmod +x osint.sh

# Set up free API keys (optional but recommended)
./osint.sh --setup

# Run
./osint.sh 8.8.8.8
./osint.sh suspicious-domain.ru
```

---

## API Keys

The script works without any keys but unlocks full reputation data with them. Run the setup wizard:

```bash
./osint.sh --setup
```

Or create `~/.osint_keys` manually:

```bash
ABUSEIPDB_KEY=your_key_here    # https://www.abuseipdb.com/register  (free)
VIRUSTOTAL_KEY=your_key_here   # https://www.virustotal.com/gui/join-us  (free)
PROXYCHECK_KEY=your_key_here   # https://proxycheck.io  (optional)
```

Keys live in `~/.osint_keys` — outside the repo, excluded by `.gitignore`, never committed.

---

## Usage

```
./osint.sh [options] <ip-address|domain>
```

### Options

| Flag | Description |
|---|---|
| `--active-scan` | TCP port scan (prompts for authorization) |
| `--udp-scan` | UDP port scan — requires nmap + sudo |
| `--ports=LIST` | Override TCP port list e.g. `80,443,8080` |
| `--udp-ports=LIST` | Override UDP port list |
| `-y, --yes` | Skip authorization prompt |
| `--output=FILE` | Save plain-text report to file |
| `--json` | Machine-readable JSON output |
| `--no-color` | Strip ANSI color codes |
| `--no-progress` | Hide progress bar |
| `--verbose` | Show confidence drivers + raw log samples |
| `--no-cache` | Bypass cache, re-query all APIs |
| `--setup` | Interactive API key setup wizard |
| `--demo` | Run with sample data (no keys or target needed) |

### Examples

```bash
# Basic passive recon
./osint.sh 8.8.8.8
./osint.sh suspicious-domain.ru

# TCP port scan
./osint.sh --active-scan 192.168.1.1

# TCP + UDP, skip prompt (pre-authorized)
./osint.sh --active-scan --udp-scan -y 10.0.0.1

# Save report to file
./osint.sh --output=report.txt 1.2.3.4

# JSON output — pipe to jq
./osint.sh --json 8.8.8.8 | jq '.verdict'
./osint.sh --json 8.8.8.8 | jq '.reputation.abuseipdb_score'
./osint.sh --json 8.8.8.8 | jq '.shodan_internetdb.cve_count'

# Show confidence drivers and raw log samples
./osint.sh --verbose 8.8.8.8

# Demo mode — no keys or target needed
./osint.sh --demo
```

---

## Report Sections

| # | Section | What it shows |
|---|---|---|
| — | Summary Scorecard | Verdict, confidence, risk count, CVE count at a glance |
| 1 | Target Summary | Type, ASN, country, registration |
| 2 | Reputation Overview | Verdict, confidence, primary findings, trust signals, threat intel |
| 3 | DNS & Infrastructure | A/AAAA/MX/NS/PTR/SPF/DMARC, CDN, mail provider |
| 4 | Hosting / Network | IP, hostname, ASN, CIDR, geo |
| 5 | Shodan InternetDB | Open ports, CVEs, tags |
| 6 | Certificate Transparency | Cert count, age, subdomain list |
| 7 | Open Services | TCP/UDP scan results (active scan only) |
| 8 | Timeline / Age Signals | Registration, expiry, first cert |
| 9 | Risk Indicators | Risk signals, trust signals, positive findings |
| 10 | Verdict Rationale | Plain-English explanation of the verdict |
| 11 | Collection Notes | API warnings, cache status, scan mode |

---

## Confidence Scoring

Confidence reflects how much data was available and how well sources agreed — not just whether APIs responded. Shown as `High (87/100)`.

| Factor | Points |
|---|---|
| AbuseIPDB responded | +10 |
| VirusTotal responded | +10 |
| 2 sources agree | +20 |
| 3+ sources agree | +35 |
| 4+ sources agree | +45 |
| VT + AbuseIPDB both flag | +15 |
| Both sources agree: clean | +10 |
| Report volume 100+ / 1k+ / 10k+ | +10 / +15 / +20 |
| VT engine ratio 20% / 50% / 80% | +10 / +20 / +30 |
| Reported today / this week | +20 / +10 |
| Shodan malware tag | +10 |
| UNKNOWN verdict | score halved |
| No API keys set | capped at 20 |

Use `--verbose` to see which drivers fired for a specific scan:

```
  Confidence             High (score 92/100)
  Confidence drivers:
    + AbuseIPDB responded (+10)
    + VirusTotal responded (+10)
    + Strong source agreement (+35)
    + VT + AbuseIPDB both flag (+15)
    + Reported today (+20)
    + Very high report volume 10k+ (+20)
```

---

## Sample Output

Full scan of a known malicious IP — run with `--active-scan --verbose --no-color --no-progress`:


```text

⚠  Active scan will perform TCP connections to the target.
   Only scan systems you own or have explicit written permission to test.
   Confirm authorization? [y/N] 
╔══════════════════════════════════════════════════════════════╗
║  OSINT REPORT  — 92.118.39.236                               ║
╚══════════════════════════════════════════════════════════════╝

  ────────────────────────────────────────────────────────────
  Verdict                MALICIOUS
  Confidence             High (100/100)
  Risk indicators        3
  Reputation signals     3
  Structural signals     1
  ────────────────────────────────────────────────────────────

▌ Target Summary
  ──────────────────────────────────────────────────────────
  Target                     92.118.39.236
  Type                       IP Address
  Registered                 2021-10-29  (~4y 7m old)
  ASN / Provider             AS47890  AS47890 UNMANAGED LTD
  Country/Region             RO / Timiș County, Timişoara

▌ Reputation Overview
  ──────────────────────────────────────────────────────────

  Verdict                    MALICIOUS
  Confidence                 High (score 100/100)
  Confidence drivers:
    + AbuseIPDB responded (+10)
    + VirusTotal responded (+10)
    + Multi-source agreement (+35)
    + VT + AbuseIPDB both flag (+15)
    + Very high report volume 10k+ (+20)

  Primary Findings
  ⚑  VirusTotal
     Malicious:  15/91
     Suspicious: 3/91
  ⚑  AbuseIPDB: 100% confidence — HIGH RISK
     Report types: Brute-Force, SSH Abuse, Port Scan, Hacking, Web App Attack, DDoS Attack, Ping of Death, Web Spam, Email Spam, Bad Web Bot
  ⚑  Known abuser classification (ipapi.is)

  Supporting Context
  •  IP age: 2021-10-29  (~4y 7m old)
  •  Last reported: 2026-06-06
  •  Usage: Data Center/Web Hosting/Transit
  •  Network: AS47890 — AS47890 UNMANAGED LTD

  Reputation Signals
  ✔  No Tor activity
  ✔  No VPN detected
  ✔  Residential / ISP range

  Threat Intelligence Evidence
  •  119,079 AbuseIPDB reports in last 90 days
  •  SSH brute force activity observed
  •  Port scanning activity reported
  •  Spam activity reported
  •  DDoS attack participation reported
  •  Web application attack activity reported

  Recent log samples:
  »  Jun  6 07:11:28 unifi sshd[161805]: Failed password for root from 92.118.39.236 port 17982 ssh2 Jun  6 07:11:31 unifi ss...
  »  2026-06-06T07:11:01.966482+02:00 v2202509299507380972 sshd[2421844]: Failed password for root from 92.118.39.236 port 28...
  »  2026-06-06T14:10:47.994404+09:00 kabedon sshd[3827944]: Failed password for root from 92.118.39.236 port 41300 ssh2 2026...

▌ DNS & Infrastructure
  ──────────────────────────────────────────────────────────
  Target IP                  92.118.39.236
  PTR (reverse DNS)          No PTR record
  Hostname                   N/A

  ℹ  No forward DNS for a bare IP. Run against the domain for full DNS data.

▌ Hosting / Network Details
  ──────────────────────────────────────────────────────────
  IP                         92.118.39.236
  Hostname                   N/A
  ASN                        AS47890
  Provider                   AS47890 UNMANAGED LTD
  CIDR Block                 92.118.39.0/24
  Net Name                   DMZHOST
  Country                    RO
  Region                     Timiș County / Timişoara
  Timezone                   Europe/Bucharest

▌ Shodan InternetDB
  ──────────────────────────────────────────────────────────
  No InternetDB data for this host (may not be indexed)

▌ Open Services / Exposure
  ──────────────────────────────────────────────────────────
  No ports responded (host may be firewalled)

▌ Timeline / Age Signals
  ──────────────────────────────────────────────────────────
  Domain registered          2021-10-29  (~4y 7m old)

▌ Risk Indicators
  ──────────────────────────────────────────────────────────
  Risk signals:
  ⚑  High AbuseIPDB score: 100% — Brute-Force, SSH Abuse, Port Scan, Hacking, Web App Attack, DDoS Attack, Ping of Death, Web Spam, Email Spam, Bad Web Bot
  ⚑  VirusTotal: 15/91 engines flagged malicious
  ⚑  Flagged as known abuser (ipapi.is)

  Structural signals:  (infrastructure properties — not proof of safety)
  ✦  Long-established registration (~4y old)


▌ Verdict Rationale
  ──────────────────────────────────────────────────────────
  Reputation Verdict         MALICIOUS

  →  Flagged by 15/91 VirusTotal engines and AbuseIPDB score of 100%.
  →  Age is a trust signal, but reputation indicators remain concerning.

▌ Collection Notes
  ──────────────────────────────────────────────────────────
  ✔  All sources responded without errors
  ✔  Results cached in ~/.osint_cache (TTL 3600s)
  ⚠   Active scan performed — TCP ports probed: 21,22,23,25,53,80,110,143,443,445,465,587,993,1433,3306,3389,5432,6379,8080,8443,9200,27017
  ✔  UDP scan not run — use --udp-scan for high-value UDP ports
  ℹ  No Shodan InternetDB data (host may not be indexed)

  ────────────────────────────────────────────────────────────
  External tools: shodan.io · censys.io · urlscan.io · threatfox.abuse.ch


# ./osint.sh --active-scan --no-color --no-progress --verbose 92.118.39.236 2>&1 | tee sample_output.txt
```

---

## Data Sources

| Source | Data | Key Required |
|---|---|---|
| ipinfo.io | Geo, ASN, hostname, VPN/Tor flags | No (50k/mo free) |
| ip-api.com | VPN/proxy/hosting/mobile detection | No |
| ipapi.is | VPN provider name, abuser flag | No |
| proxycheck.io | VPN provider name, residential exit nodes | Optional |
| internetdb.shodan.io | Open ports, CVEs, tags | No |
| AbuseIPDB | Abuse score, report categories, log samples | Yes (free) |
| VirusTotal | Engine detections, categories | Yes (free) |
| RDAP / WHOIS | Registration, registrar, expiry | No |
| crt.sh | Certificate transparency, subdomains | No |
| dig (local) | DNS records | No |

---

## Color Scheme

| Color | Meaning |
|---|---|
| Red | Malicious / Critical |
| Yellow | Suspicious / Medium Risk |
| Green | Positive / Trust signals |
| Cyan | Categories / Labels |
| White | Important values |
| Orange | Warnings / Report types |
| Steel blue | Raw evidence / Log samples |
| Gray | Secondary labels |

---

## Requirements

| Tool | Required | Notes |
|---|---|---|
| `bash` | Yes | 3.2+ (macOS default) |
| `curl` | Yes | Standard on macOS/Linux |
| `dig` | Yes | Part of `bind-utils` / `dnsutils` |
| `python3` | Yes | Standard on macOS/Linux |
| `nmap` | Optional | For `--active-scan` / `--udp-scan` — `brew install nmap` |
| `jq` | Optional | Faster JSON parsing — `brew install jq` |

---

## Legal Notice

This tool is intended for:
- Defensive security research
- Threat investigation and incident response
- Asset inventory and exposure assessment
- Authorized penetration testing

**Active scanning (`--active-scan`, `--udp-scan`) sends packets directly to the target. Only scan systems you own or have explicit written authorization to test. Unauthorized scanning may violate the Computer Fraud and Abuse Act (CFAA), the Computer Misuse Act (CMA), and equivalent laws in other jurisdictions.**

Passive mode (default) queries only public third-party APIs and does not contact the target.

---

## License

MIT — see [LICENSE](LICENSE)
