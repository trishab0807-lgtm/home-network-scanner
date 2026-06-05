# Architecture Documentation
## Home Network Vulnerability Scanner v2.1.0

---

## 1. High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                    HOME NETWORK SCANNER v2.1.0                      │
│                                                                      │
│  ┌────────────────┐  ┌──────────────────────┐  ┌─────────────────┐ │
│  │  scanner.py    │  │  network_monitor.py  │  │  cve_lookup.py  │ │
│  │  (Main Tool)   │  │  (Daemon/Monitor)    │  │  (CLI Utility)  │ │
│  └───────┬────────┘  └──────────┬───────────┘  └────────┬────────┘ │
│          │                      │                        │          │
│  ┌───────▼────────┐  ┌──────────▼───────────┐           │          │
│  │ Host Discovery │  │   Baseline Engine    │           │          │
│  │  50 threads    │  │   JSON diff logic    │           │          │
│  └───────┬────────┘  └──────────┬───────────┘           │          │
│          │                      │                        │          │
│  ┌───────▼────────┐  ┌──────────▼───────────┐  ┌────────▼────────┐ │
│  │  Port Scanner  │  │    Alert Engine      │  │   VULN_DB       │ │
│  │  30 threads    │  │  alerts.log          │  │   15 CVEs       │ │
│  └───────┬────────┘  └──────────────────────┘  └────────┬────────┘ │
│          │                                               │          │
│  ┌───────▼────────────────────────────────────┐         │          │
│  │           CVE Matcher                      │◄────────┘          │
│  │   open_ports ∩ VULN_DB keys               │                    │
│  └───────┬────────────────────────────────────┘                    │
│          │                                                          │
│  ┌───────▼────────────────────────────────────┐                    │
│  │           Risk Scorer                      │                    │
│  │   score = Σ (CRITICAL×10 + HIGH×7 + ...)  │                    │
│  └───────┬────────────────────────────────────┘                    │
│          │                                                          │
│  ┌───────▼────────────────────────────────────┐                    │
│  │         Report Generator                   │                    │
│  │   HTML (dark theme) | JSON | CSV           │                    │
│  └────────────────────────────────────────────┘                    │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 2. Data Flow — Full Scan

```
Step 1: CLI Parsing
        argparse → {network, target, ports, timeout, format}
              │
Step 2: Host Discovery
        ipaddress.ip_network(network).hosts()
              │
        ThreadPoolExecutor(max_workers=50)
              │
        is_host_alive(ip) → TCP connect to [80,443,22,445]
              │
        → [live_ip_1, live_ip_2, ...]
              │
Step 3: Port Scan (per live host)
        ThreadPoolExecutor(max_workers=30)
              │
        scan_port(ip, port) → socket.connect_ex()
              │
        Banner grabbing → socket.recv(1024)
              │
        → [{port, state, service, banner}, ...]
              │
Step 4: CVE Matching
        for port in open_ports:
            if port in VULN_DB:
                vulnerabilities.extend(VULN_DB[port])
              │
        → [{cve, cvss, severity, desc, fix, port}, ...]
              │
Step 5: Risk Scoring
        score = sum(points[v.severity] for v in vulns)
        level = CRITICAL if score>=20 else HIGH if>=10 ...
              │
Step 6: Report Generation
        → HTML report (string formatting + file write)
        → JSON report (json.dump)
        → CSV report  (csv.DictWriter)
```

---

## 3. Threading Model

```
Main Thread
    │
    ├── discover_hosts(network, timeout)
    │       └── ThreadPoolExecutor(50 workers)
    │               ├── is_host_alive("192.168.1.1")
    │               ├── is_host_alive("192.168.1.2")
    │               ├── ... (254 concurrent checks for /24)
    │               └── is_host_alive("192.168.1.254")
    │
    ├── for ip in live_hosts:
    │       └── scan_host(ip, ports, timeout)
    │               └── ThreadPoolExecutor(30 workers)
    │                       ├── scan_port(ip, 21)
    │                       ├── scan_port(ip, 22)
    │                       ├── ... (30 concurrent port checks)
    │                       └── scan_port(ip, 27017)
    │
    └── generate_reports(all_results)
```

**Why threading instead of async?**
- Python socket operations are I/O bound — threading provides real parallelism
- ThreadPoolExecutor handles exceptions cleanly per future
- No external libraries required (vs asyncio complexity)

---

## 4. Module Responsibilities

| Module | Responsibility | Key Classes/Functions |
|---|---|---|
| `scanner.py` | Main scan pipeline + reports | `discover_hosts()`, `scan_host()`, `generate_html_report()` |
| `network_monitor.py` | Continuous baseline monitoring | `run_monitor()`, `discover_live_hosts()` |
| `cve_lookup.py` | CVE research CLI | `lookup_port()`, `lookup_cve()` |
| `VULN_DB` (in scanner.py) | CVE knowledge base | 15 CVE entries, port-keyed dict |
| `scanner_config.ini` | User configuration | Network, ports, timeouts, output |

---

## 5. Key Design Decisions

### Pure Standard Library
No Nmap or third-party security libraries required. Uses `socket`, `ipaddress`, `concurrent.futures`, `json`, `csv` — all built into Python. This makes the tool portable and easy to install.

### Dictionary-Based CVE DB
VULN_DB is a simple Python dict — easy to extend, no database setup needed, version-controlled alongside code. Each port maps to a list to allow multiple CVEs per port.

### Self-Contained HTML Reports
Reports are single HTML files with inline CSS — no external stylesheets or JavaScript. Open in any browser without internet access.

### Modular Three-Tool Design
Scanner, monitor, and CVE lookup are separate scripts. Each can be used independently or combined in workflows.

---

## 6. Performance Characteristics

| Metric | Value | Condition |
|---|---|---|
| Host discovery (/24) | ~5 seconds | 50 threads, 1.0s timeout |
| Port scan per host | ~1 second | 30 threads, 1.0s timeout |
| Full /24 scan (5 live hosts) | ~15-30 seconds | Default settings |
| Report generation | <500ms | Any size |
| Memory usage | <50MB | Full /24 scan |

---

## 7. Security Considerations

- **No credentials stored** — scanner uses TCP connect only, never authenticates
- **Read-only** — scanner never writes to target systems
- **Isolated scope** — scans only explicitly specified CIDR range
- **No packet injection** — all probes are standard TCP SYN connections
- **Legal by design** — tool structure prevents accidental out-of-scope scanning
