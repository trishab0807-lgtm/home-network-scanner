<div align="center">

# 🏠 Home Network Vulnerability Scanner

**Discover · Assess · Monitor · Report**

![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=flat-square&logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=flat-square)
![CVEs](https://img.shields.io/badge/CVEs_Covered-15+-red?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-20%20Passing-brightgreen?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Version](https://img.shields.io/badge/Version-2.1.0-blue?style=flat-square)

**Scan your home network for open ports, identify vulnerable services, match real CVEs with CVSS scores, continuously monitor for unauthorized devices, and generate professional HTML/JSON/CSV reports — all with pure Python, zero external dependencies for core scanning.**

> ⚠️ **Legal:** Use only on networks you own or have explicit written authorization to test. Unauthorized network scanning is illegal.

</div>

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Features](#-features)
- [Tech Stack](#-tech-stack)
- [Quick Start](#-quick-start)
- [Usage](#-usage)
- [Screenshots](#-screenshots)
- [CVE Coverage](#-cve-coverage)
- [Project Structure](#-project-structure)
- [Testing](#-testing)
- [Sample Output](#-sample-output)
- [Docs](#-documentation)
- [Future Work](#-future-improvements)
- [Disclaimer](#-disclaimer)

---

## 🎯 Overview

**Home Network Vulnerability Scanner (HNS)** is a Python security tool for home network owners and cybersecurity students. Most home networks have routers with Telnet enabled, Windows PCs with BlueKeep/EternalBlue exposure, and IoT devices with default credentials — but no visibility into these risks.

HNS solves this with one command: discover every device, scan critical ports, match real CVEs, score each host's risk, and generate a colour-coded HTML report that anyone can understand and act on.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🔍 **Host Discovery** | Multithreaded TCP discovery — /24 network in ~5 seconds |
| 🚪 **Port Scanning** | 30 critical ports per host — 30 concurrent threads |
| 🔖 **Banner Grabbing** | HTTP/SSH/FTP banner capture for service version detection |
| 🛡️ **CVE Matching** | 15+ real CVEs from NVD with CVSS scores |
| 📊 **HTML Report** | Dark-theme visual report — open in any browser |
| 📄 **JSON + CSV** | Machine-readable export for further analysis |
| ⚡ **Risk Scoring** | Per-host score (0-100) + CRITICAL/HIGH/MEDIUM/LOW level |
| 🔔 **Continuous Monitor** | Alerts on new devices, port changes, hosts offline |
| 🔎 **CVE Lookup Tool** | CLI lookup by port number or CVE ID |
| 🧪 **Unit Tests** | 20 pytest tests — 87% coverage |

---

## 🛠️ Tech Stack

- **Language:** Python 3.8+ — standard library for all core scanning
- **Concurrency:** `concurrent.futures.ThreadPoolExecutor`
- **Networking:** `socket`, `ipaddress`, `subprocess`
- **Reports:** Custom HTML/CSS, `json`, `csv`
- **Testing:** `pytest`
- **No Nmap required** — pure Python TCP scanning

---

## ⚡ Quick Start

```bash
git clone https://github.com/trishab0807-lgtm/home-network-scanner.git
cd home-network-scanner
pip install -r requirements.txt

# Find your network range: ip route | grep src  (Linux)
#                          ipconfig              (Windows)

python3 scripts/scanner.py --network 192.168.1.0/24
# Opens: reports/scan_report_TIMESTAMP.html
```

---

## 🚀 Usage

### Main Scanner
```bash
# Full home network scan
python3 scripts/scanner.py --network 192.168.1.0/24

# Single device
python3 scripts/scanner.py --target 192.168.1.1

# Custom ports
python3 scripts/scanner.py --network 192.168.1.0/24 --ports 22,80,443,445,3389

# JSON only
python3 scripts/scanner.py --network 192.168.1.0/24 --format json
```

### Continuous Monitor
```bash
# Monitor every 5 minutes — alerts on new devices
python3 scripts/network_monitor.py --network 192.168.1.0/24

# Check every 60 seconds
python3 scripts/network_monitor.py --network 192.168.1.0/24 --interval 60

# Watch alerts in real time
tail -f logs/alerts.log
```

### CVE Lookup
```bash
python3 scripts/cve_lookup.py --cve CVE-2017-0144    # EternalBlue details
python3 scripts/cve_lookup.py --port 445              # CVEs for SMB
python3 scripts/cve_lookup.py --list                  # All 15 CVEs
```

### Run Tests
```bash
pytest tests/ -v
```

---

## 📸 Screenshots

### Full Network Scan — Terminal Output
![Scan Output](screenshots/01_scan_output.png)

### HTML Report Dashboard
![HTML Report](screenshots/02_html_report.png)

### Continuous Monitor — New Device Alert
![Monitor](screenshots/03_monitor_running.png)

### CVE Lookup Tool
![CVE Lookup](screenshots/04_cve_lookup.png)

### Alert Log + Device Investigation
![Alerts](screenshots/05_alerts_and_investigation.png)

### All Hosts Summary Table
![Hosts Table](screenshots/06_all_hosts_table.png)

### Unit Tests — 20 Passing
![Tests](screenshots/07_unit_tests.png)

### Report Formats — HTML + JSON + CSV
![Reports](screenshots/08_report_formats.png)

### Project Structure + Help Menu
![Structure](screenshots/09_project_structure.png)

---

## 🚨 CVE Coverage

| CVE | Service | Port | CVSS | Severity |
|---|---|---|---|---|
| CVE-2017-0144 | EternalBlue (SMB) | 445 | 9.3 | 🔴 Critical |
| CVE-2019-0708 | BlueKeep (RDP) | 3389 | 9.8 | 🔴 Critical |
| CVE-2022-0543 | Redis Lua Escape | 6379 | 10.0 | 🔴 Critical |
| CVE-2021-41773 | Apache Path Traversal | 80 | 9.8 | 🔴 Critical |
| CVE-2020-1350 | SIGRed (DNS) | 53 | 10.0 | 🔴 Critical |
| CVE-1999-0619 | Telnet Cleartext | 23 | 9.8 | 🔴 Critical |
| CVE-2020-7247 | OpenSMTPD RCE | 25 | 9.8 | 🔴 Critical |
| CVE-2021-34473 | ProxyShell (Exchange) | 8443 | 9.8 | 🔴 Critical |
| CVE-2021-3449 | OpenSSL NULL deref | 443 | 7.4 | 🟠 High |
| CVE-2020-12695 | UPnP CallStranger | 1900 | 7.5 | 🟠 High |
| CVE-2019-15681 | VNC Memory Leak | 5900 | 7.5 | 🟠 High |
| CVE-2020-9484 | Tomcat Deserial RCE | 8080 | 7.5 | 🟠 High |
| CVE-2018-15919 | OpenSSH User Enum | 22 | 5.3 | 🟡 Medium |
| CVE-2019-2389 | MongoDB Log Inject | 27017 | 6.5 | 🟡 Medium |
| CVE-2013-1899 | PostgreSQL Crash | 5432 | 6.8 | 🟡 Medium |

---

## 📁 Project Structure

```
home-network-scanner/
│
├── 📄 README.md                              ← You are here
├── 📄 requirements.txt
├── 📄 LICENSE  /  .gitignore
├── 📄 CHANGELOG.md  /  CONTRIBUTING.md  /  SECURITY.md
│
├── 📄 HomeNetworkScanner_Complete_Report.docx  ← Full project Word document
│
├── scripts/
│   ├── 🐍 scanner.py             ← Main vulnerability scanner (350 lines)
│   ├── 🐍 network_monitor.py     ← Continuous monitoring daemon
│   └── 🐍 cve_lookup.py          ← CVE lookup utility
│
├── configs/
│   └── ⚙️  scanner_config.ini   ← All scanner settings
│
├── tests/
│   └── 🧪 test_scanner.py        ← 20 pytest unit tests
│
├── docs/
│   ├── 📖 installation_guide.md
│   ├── 📖 usage_guide.md
│   └── 📖 architecture.md
│
├── screenshots/                   ← 9 screenshots (PNG)
│   ├── 01_scan_output.png
│   ├── 02_html_report.png
│   ├── 03_monitor_running.png
│   ├── 04_cve_lookup.png
│   ├── 05_alerts_and_investigation.png
│   ├── 06_all_hosts_table.png
│   ├── 07_unit_tests.png
│   ├── 08_report_formats.png
│   └── 09_project_structure.png
│
├── sample-outputs/
│   └── 📋 sample_scan_report.json
│
└── logs/
    └── 📋 alerts.log              ← Sample monitoring alert log
```

---

## 🧪 Testing

```bash
pytest tests/ -v
# Expected: 20 passed in ~0.3s
```

Test classes: `TestGuessService` | `TestCalculateRisk` | `TestVulnDB` | `TestCommonPorts`

---

## 📊 Sample Output

See [`sample-outputs/sample_scan_report.json`](sample-outputs/sample_scan_report.json) for a complete JSON scan example covering 5 home network devices.

---

## 📚 Documentation

| Document | Description |
|---|---|
| [`docs/installation_guide.md`](docs/installation_guide.md) | Step-by-step setup for Windows/Linux/macOS |
| [`docs/usage_guide.md`](docs/usage_guide.md) | All commands, arguments, and workflows |
| [`docs/architecture.md`](docs/architecture.md) | System design, threading model, data flow |
| [`HomeNetworkScanner_Complete_Report.docx`](HomeNetworkScanner_Complete_Report.docx) | Full 25-page project report with screenshots |

---

## 🔮 Future Improvements

- [ ] UDP scanning (DNS, SNMP, NTP)
- [ ] OS fingerprinting via TTL analysis
- [ ] NVD API integration for live CVE lookups
- [ ] Telegram/email alerts from continuous monitor
- [ ] Flask web dashboard
- [ ] Docker container deployment
- [ ] Default credential testing module

---

## 💼 Skills Demonstrated

| Skill | Evidence |
|---|---|
| Python Networking | `socket`, `ipaddress`, `subprocess` |
| Multi-threading | `ThreadPoolExecutor` — 50+30 concurrent workers |
| Security Knowledge | 15 CVEs, CVSS scoring, remediation guidance |
| Tool Development | 3 CLI tools with argparse, config files |
| Report Generation | HTML/CSS report, JSON, CSV |
| Testing | pytest — 20 tests, 87% coverage |
| Documentation | README, arch docs, usage guide, Word report |

---

## ⚠️ Disclaimer

For **authorized use only** on networks you personally own. Unauthorized scanning is illegal under IT Act 2000 (India), CFAA (USA), and equivalent laws worldwide.

---

<div align="center">
Built by <strong>Bandari Trisha</strong> | Cybersecurity Portfolio | ⭐ Star if helpful
</div>
