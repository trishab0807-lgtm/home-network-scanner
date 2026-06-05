# API Documentation
## Home Network Vulnerability Scanner v2.1.0

---

## scanner.py — Core Functions

### `discover_hosts(network, timeout=1.0)`

Discovers all live hosts in a network range using multithreaded TCP connect scanning.

**Parameters:**
| Parameter | Type | Default | Description |
|---|---|---|---|
| `network` | `str` | — | CIDR notation e.g. `"192.168.1.0/24"` |
| `timeout` | `float` | `1.0` | TCP socket timeout in seconds |

**Returns:** `list[str]` — sorted list of live IP address strings

**Example:**
```python
from scripts.scanner import discover_hosts
live = discover_hosts("192.168.1.0/24", timeout=0.8)
# Returns: ["192.168.1.1", "192.168.1.5", "192.168.1.14"]
```

---

### `scan_host(ip, ports=None, timeout=1.0)`

Performs a complete port scan and CVE match for a single host.

**Parameters:**
| Parameter | Type | Default | Description |
|---|---|---|---|
| `ip` | `str` | — | Target IP address |
| `ports` | `list[int]` | `COMMON_PORTS` | List of ports to scan |
| `timeout` | `float` | `1.0` | Socket timeout |

**Returns:** `dict` with keys:
```python
{
    "ip":             str,          # IP address
    "hostname":       str,          # Resolved hostname (or IP if unresolved)
    "scan_time":      str,          # ISO format timestamp
    "open_ports":     list[dict],   # [{port, state, service, banner}]
    "vulnerabilities": list[dict],  # [{cve, cvss, severity, desc, fix, port}]
    "risk_score":     dict          # {score, level, CRITICAL, HIGH, MEDIUM, LOW}
}
```

**Example:**
```python
from scripts.scanner import scan_host
result = scan_host("192.168.1.1", ports=[23, 80, 443, 1900])
print(result["risk_score"]["level"])  # "CRITICAL"
```

---

### `scan_port(ip, port, timeout=1.0)`

Scans a single TCP port and attempts banner grabbing.

**Parameters:** `ip: str`, `port: int`, `timeout: float`

**Returns:** `dict | None`
```python
{"port": 80, "state": "open", "service": "http (Apache/2.4.41)", "banner": "Server: Apache/2.4.41"}
# Returns None if port is closed
```

---

### `_calculate_risk(vulnerabilities)`

Calculates per-host risk score from vulnerability list.

**Scoring:** CRITICAL=10, HIGH=7, MEDIUM=4, LOW=1

**Risk Levels:** score≥20=CRITICAL, ≥10=HIGH, ≥4=MEDIUM, >0=LOW, 0=SAFE

**Returns:** `dict`
```python
{"score": 17, "level": "CRITICAL", "CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0}
```

---

### `generate_html_report(scan_results, output_file, network)`

Generates a self-contained dark-theme HTML vulnerability report.

**Parameters:**
| Parameter | Type | Description |
|---|---|---|
| `scan_results` | `list[dict]` | List of host result dicts from `scan_host()` |
| `output_file` | `str` | Output file path e.g. `"reports/scan_report.html"` |
| `network` | `str` | Network range string for report header |

**Returns:** `None` — writes file to disk

---

### `generate_json_report(scan_results, output_file, network)`

Generates machine-readable JSON report.

**Output structure:**
```json
{
  "meta": {
    "tool": "Home Network Scanner v2.1.0",
    "network": "192.168.1.0/24",
    "scan_date": "2024-11-15T14:38:22.413871",
    "total_hosts": 5,
    "total_vulns": 7
  },
  "hosts": [ ... ]
}
```

---

### `generate_csv_report(scan_results, output_file)`

Generates CSV with one row per vulnerability finding.

**Columns:** `IP, Hostname, Port, Service, CVE, CVSS, Severity, Description, Fix, Risk_Score, Risk_Level`

---

## network_monitor.py — Core Functions

### `run_monitor(network)`

Main monitoring loop — runs indefinitely until Ctrl+C.

**Behaviour:**
1. First run: discovers hosts, saves baseline to `configs/network_baseline.json`
2. Subsequent runs: compares current state to baseline
3. Raises ALERT for new devices or new open ports
4. Raises WARN for hosts going offline or ports closing

**Alert log format:**
```
[2024-11-15 14:51:02] [ALERT] NEW DEVICE detected: 192.168.1.87 — ports: [22, 80]
[2024-11-15 14:51:04] [ALERT] NEW PORTS on 192.168.1.14: {6379}
[2024-11-15 14:51:06] [WARN]  Host OFFLINE: 192.168.1.22
```

### `discover_live_hosts(network)` → `set[str]`

Returns set of all live IPs on the network.

### `quick_scan(ip, ports, timeout=0.8)` → `set[int]`

Returns set of open port numbers for one IP.

---

## cve_lookup.py — Functions

### `lookup_port(port: int)`

Prints all CVEs associated with a port number.

### `lookup_cve(cve_id: str)`

Prints full CVE entry: severity, CVSS, description, affected systems, patch, references.

---

## VULN_DB Structure

```python
VULN_DB: dict[int, list[dict]] = {
    PORT_NUMBER: [
        {
            "cve":      str,    # CVE identifier e.g. "CVE-2017-0144"
            "cvss":     float,  # CVSS v3 base score 0.0-10.0
            "severity": str,    # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
            "service":  str,    # Human-readable service name
            "desc":     str,    # Concise vulnerability description
            "fix":      str,    # Specific actionable remediation step
        }
    ]
}
```

---

## Complete CVE Database Reference

| Port | CVE | Service | CVSS | Severity |
|---|---|---|---|---|
| 21 | CVE-2011-2523 | vsftpd 2.3.4 | 10.0 | CRITICAL |
| 22 | CVE-2018-15919 | OpenSSH | 5.3 | MEDIUM |
| 23 | CVE-1999-0619 | Telnet | 9.8 | CRITICAL |
| 25 | CVE-2020-7247 | OpenSMTPD | 9.8 | CRITICAL |
| 53 | CVE-2020-1350 | Windows DNS | 10.0 | CRITICAL |
| 80 | CVE-2021-41773 | Apache 2.4.49 | 9.8 | CRITICAL |
| 443 | CVE-2021-3449 | OpenSSL | 7.4 | HIGH |
| 445 | CVE-2017-0144 | SMBv1 (EternalBlue) | 9.3 | CRITICAL |
| 1900 | CVE-2020-12695 | UPnP | 7.5 | HIGH |
| 3389 | CVE-2019-0708 | RDP (BlueKeep) | 9.8 | CRITICAL |
| 5900 | CVE-2019-15681 | VNC | 7.5 | HIGH |
| 6379 | CVE-2022-0543 | Redis | 10.0 | CRITICAL |
| 8080 | CVE-2020-9484 | Apache Tomcat | 7.5 | HIGH |
| 8443 | CVE-2021-34473 | Exchange ProxyShell | 9.8 | CRITICAL |
| 27017 | CVE-2019-2389 | MongoDB | 6.5 | MEDIUM |

---

## CLI Reference

### scanner.py

```
python3 scripts/scanner.py [-h] [-n NETWORK] [-t TARGET] [-p PORTS]
                            [-o OUTPUT] [--timeout T] [--no-discovery]
                            [--format {html,json,csv,all}]

Arguments:
  -n, --network      CIDR range (default: 192.168.1.0/24)
  -t, --target       Single IP to scan
  -p, --ports        Comma-separated port list
  -o, --output       Output file prefix (default: reports/scan_report)
  --timeout          Socket timeout seconds (default: 1.0)
  --no-discovery     Skip host discovery
  --format           Output format: html|json|csv|all (default: all)
```

### network_monitor.py

```
python3 scripts/network_monitor.py [-h] [-n NETWORK] [--interval SECONDS]

Arguments:
  -n, --network      CIDR range to monitor (default: 192.168.1.0/24)
  --interval         Seconds between scans (default: 300)
```

### cve_lookup.py

```
python3 scripts/cve_lookup.py [-h] [--port PORT] [--cve CVE] [--list]

Arguments:
  --port    Look up CVEs for a port number
  --cve     Look up a specific CVE ID
  --list    List all CVEs in database
```
