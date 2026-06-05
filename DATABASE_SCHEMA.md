# Database Schema
## Home Network Scanner — CVE Vulnerability Database

---

## Overview

The vulnerability database (`VULN_DB`) is a Python dictionary in `scripts/scanner.py` mapping TCP port numbers to lists of known CVE entries. It is the core knowledge base the scanner uses to identify risks on discovered open ports.

---

## Schema Definition

```python
VULN_DB: dict[int, list[VulnEntry]]

VulnEntry = {
    "cve":      str,    # CVE identifier (format: CVE-YYYY-NNNNN)
    "cvss":     float,  # CVSS v3 Base Score (0.0 – 10.0)
    "severity": str,    # Risk level: CRITICAL | HIGH | MEDIUM | LOW
    "service":  str,    # Service name and version
    "desc":     str,    # Plain-English vulnerability description
    "fix":      str,    # Actionable remediation instruction
}
```

---

## Risk Level to CVSS Mapping

| Severity | CVSS Range | Points in Risk Score |
|---|---|---|
| CRITICAL | 9.0 – 10.0 | 10 points |
| HIGH | 7.0 – 8.9 | 7 points |
| MEDIUM | 4.0 – 6.9 | 4 points |
| LOW | 0.1 – 3.9 | 1 point |

---

## Complete CVE Database — All 15 Entries

### Port 21 — FTP

```python
21: [{"cve": "CVE-2011-2523", "cvss": 10.0, "severity": "CRITICAL",
      "service": "vsftpd 2.3.4",
      "desc": "vsftpd 2.3.4 backdoor allows unauthenticated remote root shell",
      "fix": "Upgrade vsftpd to 3.x; replace FTP with SFTP"}]
```

**CVE Detail:** vsftpd 2.3.4 was distributed with a backdoor. Sending username ending in `:)` opens a root shell on port 6200.

---

### Port 22 — SSH

```python
22: [{"cve": "CVE-2018-15919", "cvss": 5.3, "severity": "MEDIUM",
      "service": "OpenSSH",
      "desc": "OpenSSH username enumeration via timing side-channel attack",
      "fix": "Upgrade to OpenSSH 7.9+; disable password auth; use keys only"}]
```

---

### Port 23 — Telnet

```python
23: [{"cve": "CVE-1999-0619", "cvss": 9.8, "severity": "CRITICAL",
      "service": "Telnet",
      "desc": "Telnet transmits all data including credentials in cleartext",
      "fix": "Disable Telnet immediately; use SSH for all remote management"}]
```

---

### Port 25 — SMTP

```python
25: [{"cve": "CVE-2020-7247", "cvss": 9.8, "severity": "CRITICAL",
      "service": "OpenSMTPD",
      "desc": "OpenSMTPD RCE via malicious sender address in MAIL FROM",
      "fix": "Upgrade to OpenSMTPD 6.6.4+; restrict SMTP relay rules"}]
```

---

### Port 53 — DNS

```python
53: [{"cve": "CVE-2020-1350", "cvss": 10.0, "severity": "CRITICAL",
      "service": "Windows DNS Server (SIGRed)",
      "desc": "17-year-old wormable RCE in Windows DNS Server via malformed response",
      "fix": "Apply Microsoft KB4569509 (July 2020 Patch Tuesday); restrict external DNS"}]
```

---

### Port 80 — HTTP

```python
80: [{"cve": "CVE-2021-41773", "cvss": 9.8, "severity": "CRITICAL",
      "service": "Apache HTTP Server 2.4.49",
      "desc": "Path traversal and RCE in Apache 2.4.49 — exploited in the wild within 24 hours",
      "fix": "Upgrade Apache to 2.4.51+; disable mod_cgi if not needed"}]
```

---

### Port 443 — HTTPS

```python
443: [{"cve": "CVE-2021-3449", "cvss": 7.4, "severity": "HIGH",
       "service": "OpenSSL",
       "desc": "OpenSSL NULL pointer dereference via malicious TLS renegotiation",
       "fix": "Upgrade OpenSSL to 1.1.1k+; update via apt/yum/brew"}]
```

---

### Port 445 — SMB

```python
445: [{"cve": "CVE-2017-0144", "cvss": 9.3, "severity": "CRITICAL",
       "service": "SMBv1 (EternalBlue)",
       "desc": "SMBv1 RCE exploited by WannaCry ransomware — 200,000 victims in 150 countries",
       "fix": "Disable SMBv1: Set-SmbServerConfiguration -EnableSMB1Protocol $false; apply MS17-010"}]
```

---

### Port 1900 — UPnP

```python
1900: [{"cve": "CVE-2020-12695", "cvss": 7.5, "severity": "HIGH",
        "service": "UPnP (CallStranger)",
        "desc": "UPnP SUBSCRIBE callback enables SSRF attacks and DDoS amplification",
        "fix": "Disable UPnP on router admin panel; block port 1900 at firewall"}]
```

---

### Port 3389 — RDP

```python
3389: [{"cve": "CVE-2019-0708", "cvss": 9.8, "severity": "CRITICAL",
        "service": "Remote Desktop Protocol (BlueKeep)",
        "desc": "Pre-auth wormable RCE in Windows RDP — no user interaction required",
        "fix": "Apply MS19-0708; disable RDP if unused; enable NLA; use VPN+RDP"}]
```

---

### Port 5900 — VNC

```python
5900: [{"cve": "CVE-2019-15681", "cvss": 7.5, "severity": "HIGH",
        "service": "VNC (LibVNCServer)",
        "desc": "LibVNCServer memory leak — credential and session data exposure",
        "fix": "Upgrade LibVNCServer; use strong VNC password; tunnel VNC over SSH"}]
```

---

### Port 6379 — Redis

```python
6379: [{"cve": "CVE-2022-0543", "cvss": 10.0, "severity": "CRITICAL",
        "service": "Redis (Debian)",
        "desc": "Lua sandbox escape in Debian Redis packaging — unauthenticated RCE",
        "fix": "apt-get upgrade redis; bind to 127.0.0.1; add requirepass in redis.conf"}]
```

---

### Port 8080 — HTTP Alternate

```python
8080: [{"cve": "CVE-2020-9484", "cvss": 7.5, "severity": "HIGH",
        "service": "Apache Tomcat",
        "desc": "Tomcat deserialization RCE via malicious session persistence file",
        "fix": "Upgrade Tomcat to 9.x; disable session persistence; update Java"}]
```

---

### Port 8443 — HTTPS Alternate

```python
8443: [{"cve": "CVE-2021-34473", "cvss": 9.8, "severity": "CRITICAL",
        "service": "Microsoft Exchange (ProxyShell)",
        "desc": "Pre-auth SSRF + RCE chain in Exchange Server",
        "fix": "Apply KB5001779; upgrade Exchange; enable automatic Windows Updates"}]
```

---

### Port 27017 — MongoDB

```python
27017: [{"cve": "CVE-2019-2389", "cvss": 6.5, "severity": "MEDIUM",
         "service": "MongoDB",
         "desc": "Log injection via specially crafted MongoDB usernames",
         "fix": "Upgrade MongoDB; enable authentication; bind to localhost only"}]
```

---

## Network Baseline Schema (network_monitor.py)

The continuous monitor saves a baseline JSON file:

```json
{
  "192.168.1.1": {
    "hostname": "router.home",
    "open_ports": [23, 80, 443, 1900],
    "last_seen": "2024-11-15T14:40:18.234567"
  },
  "192.168.1.14": {
    "hostname": "DESKTOP-TRS21",
    "open_ports": [135, 445, 3389],
    "last_seen": "2024-11-15T14:40:18.891234"
  }
}
```

Saved at: `configs/network_baseline.json` (auto-created on first monitor run)

---

## How to Add a New CVE Entry

Edit `VULN_DB` in `scripts/scanner.py`:

```python
# Example: adding CVE for port 5432 (PostgreSQL)
5432: [{"cve": "CVE-2013-1899",
        "cvss": 6.8,
        "severity": "MEDIUM",
        "service": "PostgreSQL 9.x",
        "desc": "DB crash via crafted connection parameters in PostgreSQL",
        "fix": "Upgrade PostgreSQL; restrict pg_hba.conf; change default credentials"}],
```

Then add a test in `tests/test_scanner.py`:
```python
def test_postgresql_in_db(self):
    assert 5432 in VULN_DB
```
