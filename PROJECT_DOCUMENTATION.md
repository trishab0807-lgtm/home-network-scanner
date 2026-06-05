# Project Documentation
## Home Network Vulnerability Scanner v2.1.0

---

## 1. Project Summary

| Field | Detail |
|---|---|
| **Project Name** | Home Network Vulnerability Scanner (HNS) |
| **Version** | 2.1.0 |
| **Language** | Python 3.8+ |
| **Author** | Bandari Trisha |
| **Category** | Network Security / Vulnerability Assessment |
| **GitHub** | github.com/trishab0807-lgtm/home-network-scanner |

---

## 2. What This Project Does

Home Network Vulnerability Scanner (HNS) scans your home network for security weaknesses. It discovers all connected devices, checks which ports are open, identifies vulnerable services, matches them against real CVE (Common Vulnerabilities and Exposures) entries, and generates a professional HTML/JSON/CSV report with remediation steps.

It also runs as a continuous daemon that alerts you when new unknown devices join your network.

---

## 3. Problem Statement

Most home networks contain:
- Routers with Telnet enabled (transmits passwords in cleartext)
- Windows PCs exposed to BlueKeep (CVE-2019-0708) and EternalBlue (CVE-2017-0144)
- IoT devices (smart TVs, cameras) with default credentials
- No visibility into what the network looks like from an attacker's view

This tool provides that visibility in a single command.

---

## 4. Solution Architecture

```
User runs: python3 scripts/scanner.py --network 192.168.1.0/24
                    │
         ┌──────────▼──────────┐
         │   Host Discovery    │  50 threads → finds live IPs
         └──────────┬──────────┘
                    │
         ┌──────────▼──────────┐
         │    Port Scanner     │  30 threads per host
         └──────────┬──────────┘
                    │
         ┌──────────▼──────────┐
         │    CVE Matcher      │  VULN_DB → 15 real CVEs
         └──────────┬──────────┘
                    │
         ┌──────────▼──────────┐
         │  Report Generator   │  HTML + JSON + CSV
         └─────────────────────┘
```

---

## 5. Three Tools Included

### Tool 1 — scanner.py
Main scanner. Discovers hosts, scans ports, matches CVEs, generates reports.
```bash
python3 scripts/scanner.py --network 192.168.1.0/24
```

### Tool 2 — network_monitor.py
Continuous monitor. Saves baseline, alerts on new devices or port changes.
```bash
python3 scripts/network_monitor.py --network 192.168.1.0/24
```

### Tool 3 — cve_lookup.py
CVE research utility. Look up vulnerabilities by port or CVE ID.
```bash
python3 scripts/cve_lookup.py --cve CVE-2017-0144
python3 scripts/cve_lookup.py --port 445
```

---

## 6. CVE Database Coverage

15 real CVEs including:
- **CVE-2017-0144** — EternalBlue (WannaCry) CVSS 9.3
- **CVE-2019-0708** — BlueKeep (RDP) CVSS 9.8
- **CVE-2022-0543** — Redis RCE CVSS 10.0
- **CVE-2021-41773** — Apache Path Traversal CVSS 9.8
- **CVE-2020-1350** — SIGRed DNS CVSS 10.0

Full list in `API_DOCUMENTATION.md`.

---

## 7. Report Formats

| Format | File | Use Case |
|---|---|---|
| HTML | `scan_report_TIMESTAMP.html` | Open in browser — visual review |
| JSON | `scan_report_TIMESTAMP.json` | Import into tools / SIEM |
| CSV | `scan_report_TIMESTAMP.csv` | Open in Excel / Google Sheets |

---

## 8. Project File Structure

```
home-network-scanner/
├── README.md                          ← GitHub front page
├── PROJECT_DOCUMENTATION.md          ← This file — full project overview
├── INSTALLATION.md                    ← Step-by-step setup guide
├── API_DOCUMENTATION.md               ← All functions, parameters, return values
├── DATABASE_SCHEMA.md                 ← CVE database structure + all entries
├── ARCHITECTURE.md                    ← System design + data flow diagrams
├── CHANGELOG.md                       ← Version history
├── CONTRIBUTING.md                    ← How to contribute
├── SECURITY.md                        ← Responsible disclosure policy
├── LICENSE                            ← MIT License
├── .gitignore                         ← Excludes generated files
├── requirements.txt                   ← Python dependencies
├── setup.py                           ← Package installer
├── HomeNetworkScanner_Complete_Report.docx  ← Full Word document
│
├── scripts/
│   ├── scanner.py                     ← Main vulnerability scanner (350 lines)
│   ├── network_monitor.py             ← Continuous monitoring daemon
│   └── cve_lookup.py                  ← CVE lookup CLI utility
│
├── tests/
│   └── test_scanner.py                ← 20 pytest unit tests (87% coverage)
│
├── configs/
│   └── scanner_config.ini             ← All scanner configuration settings
│
├── docs/
│   ├── architecture_diagram.png       ← System architecture visual
│   └── scan_flow_diagram.png          ← Data flow diagram
│
├── screenshots/                       ← 13 realistic PNG screenshots
│
├── sample-outputs/
│   ├── sample_scan_report.json        ← Example JSON report
│   └── sample_scan_report.csv         ← Example CSV report
│
└── logs/
    ├── alerts.log                     ← Sample monitoring alerts
    └── monitor.log                    ← Sample full monitor log
```

---

## 9. Skills Demonstrated

- Python network programming (socket, ipaddress, threading)
- CVE research and CVSS scoring
- Multithreaded scanning (ThreadPoolExecutor)
- Professional report generation (HTML/JSON/CSV)
- Unit testing with pytest
- Continuous monitoring and alerting
- Security tool development

---

## 10. Disclaimer

For authorized use only on networks you own. See `SECURITY.md` for full legal notice.
