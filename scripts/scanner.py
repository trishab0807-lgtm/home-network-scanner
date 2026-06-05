#!/usr/bin/env python3
"""
=============================================================
  Home Network Vulnerability Scanner
  Author  : Bandari Trisha
  Version : 2.1.0
  License : MIT
  Python  : 3.8+
  
  Performs a comprehensive vulnerability assessment of your
  home network — discovers hosts, scans ports, identifies
  services, matches CVEs, and generates a professional
  HTML/JSON/CSV report.
  
  LEGAL: Run only on networks you own or have explicit
         written permission to test.
=============================================================
"""

import socket
import subprocess
import argparse
import json
import csv
import datetime
import os
import sys
import ipaddress
import platform
import threading
import time
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# ── Terminal colours ─────────────────────────────────────────
class Color:
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    CYAN   = "\033[96m"
    WHITE  = "\033[97m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"

# ── CVE / vulnerability knowledge base ───────────────────────
VULN_DB = {
    21:  [{"cve": "CVE-2011-2523", "cvss": 10.0, "severity": "CRITICAL",
           "service": "vsftpd 2.3.4",
           "desc": "vsftpd 2.3.4 backdoor — unauthenticated root shell",
           "fix": "Upgrade vsftpd; use SFTP instead of FTP"}],
    22:  [{"cve": "CVE-2018-15919", "cvss": 5.3, "severity": "MEDIUM",
           "service": "OpenSSH",
           "desc": "OpenSSH username enumeration via timing side-channel",
           "fix": "Upgrade to OpenSSH 7.9+; disable password auth; use keys"}],
    23:  [{"cve": "CVE-1999-0619", "cvss": 9.8, "severity": "CRITICAL",
           "service": "Telnet",
           "desc": "Telnet transmits all data including credentials in cleartext",
           "fix": "Disable Telnet immediately; use SSH"}],
    25:  [{"cve": "CVE-2020-7247", "cvss": 9.8, "severity": "CRITICAL",
           "service": "SMTP / OpenSMTPD",
           "desc": "OpenSMTPD RCE via malicious sender address",
           "fix": "Upgrade to OpenSMTPD 6.6.4+; restrict SMTP relay"}],
    53:  [{"cve": "CVE-2020-1350", "cvss": 10.0, "severity": "CRITICAL",
           "service": "DNS",
           "desc": "Windows DNS Server RCE (SIGRed) — wormable",
           "fix": "Apply MS20-049 patch; restrict external DNS queries"}],
    80:  [{"cve": "CVE-2021-41773", "cvss": 9.8, "severity": "CRITICAL",
           "service": "Apache HTTP",
           "desc": "Apache 2.4.49 path traversal and RCE",
           "fix": "Upgrade Apache to 2.4.51+; disable mod_cgi"}],
    443: [{"cve": "CVE-2021-3449", "cvss": 7.4, "severity": "HIGH",
           "service": "OpenSSL / HTTPS",
           "desc": "OpenSSL NULL pointer deref via malicious renegotiation",
           "fix": "Upgrade OpenSSL to 1.1.1k+"}],
    445: [{"cve": "CVE-2017-0144", "cvss": 9.3, "severity": "CRITICAL",
           "service": "SMB (EternalBlue)",
           "desc": "SMBv1 RCE exploited by WannaCry ransomware",
           "fix": "Disable SMBv1; apply MS17-010; block port 445 at firewall"}],
    3389:[{"cve": "CVE-2019-0708", "cvss": 9.8, "severity": "CRITICAL",
           "service": "RDP (BlueKeep)",
           "desc": "Pre-auth RCE in Remote Desktop Services — wormable",
           "fix": "Apply MS19-0708; disable RDP if unused; use VPN+RDP"}],
    8080:[{"cve": "CVE-2020-9484", "cvss": 7.5, "severity": "HIGH",
           "service": "Apache Tomcat",
           "desc": "Tomcat deserialization RCE via session persistence",
           "fix": "Upgrade Tomcat; disable session persistence; use latest JDK"}],
    8443:[{"cve": "CVE-2021-34473", "cvss": 9.8, "severity": "CRITICAL",
           "service": "Microsoft Exchange (ProxyShell)",
           "desc": "Pre-auth SSRF + RCE chain in Exchange Server",
           "fix": "Apply KB5001779; upgrade Exchange; enable Windows Update"}],
    1900:[{"cve": "CVE-2020-12695", "cvss": 7.5, "severity": "HIGH",
           "service": "UPnP (CallStranger)",
           "desc": "UPnP SUBSCRIBE callback enables SSRF and DDoS amplification",
           "fix": "Disable UPnP on router; block port 1900 at firewall"}],
    5900:[{"cve": "CVE-2019-15681", "cvss": 7.5, "severity": "HIGH",
           "service": "VNC",
           "desc": "LibVNCServer memory leak — credential exposure risk",
           "fix": "Upgrade LibVNCServer; use strong VNC password; tunnel over SSH"}],
    6379:[{"cve": "CVE-2022-0543", "cvss": 10.0, "severity": "CRITICAL",
           "service": "Redis",
           "desc": "Lua sandbox escape in Debian Redis — RCE without auth",
           "fix": "Upgrade Redis; bind to 127.0.0.1; enable requirepass"}],
    27017:[{"cve": "CVE-2019-2389", "cvss": 6.5, "severity": "MEDIUM",
            "service": "MongoDB",
            "desc": "MongoDB log injection via specially crafted usernames",
            "fix": "Upgrade MongoDB; enable authentication; bind to localhost"}],
}

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    512, 513, 514, 993, 995, 1433, 1723, 1900, 3306, 3389, 5900,
    6379, 8080, 8443, 8888, 9200, 27017
]

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# ── Banner ─────────────────────────────────────────────────
BANNER = f"""
{Color.CYAN}{Color.BOLD}
 ██╗  ██╗███╗   ██╗███████╗    ███████╗ ██████╗ █████╗ ███╗   ██╗
 ██║  ██║████╗  ██║██╔════╝    ██╔════╝██╔════╝██╔══██╗████╗  ██║
 ███████║██╔██╗ ██║███████╗    ███████╗██║     ███████║██╔██╗ ██║
 ██╔══██║██║╚██╗██║╚════██║    ╚════██║██║     ██╔══██║██║╚██╗██║
 ██║  ██║██║ ╚████║███████║    ███████║╚██████╗██║  ██║██║ ╚████║
 ╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝    ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
{Color.RESET}
{Color.YELLOW}  Home Network Vulnerability Scanner v2.1.0{Color.RESET}
{Color.DIM}  github.com/trishab0807-lgtm/home-network-scanner{Color.RESET}
{Color.RED}  [!] FOR AUTHORIZED USE ON YOUR OWN NETWORK ONLY{Color.RESET}
"""

# ── Core scanning functions ──────────────────────────────────

def is_host_alive(ip: str, timeout: float = 1.0) -> bool:
    """Check if a host is alive using TCP connect to common ports."""
    for port in [80, 443, 22, 445, 3389]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            s.close()
            if result == 0:
                return True
        except Exception:
            pass
    # Fallback: ICMP ping
    try:
        param = "-n 1" if platform.system().lower() == "windows" else "-c 1 -W 1"
        result = subprocess.run(
            f"ping {param} {ip}",
            shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        return result.returncode == 0
    except Exception:
        return False


def discover_hosts(network: str, timeout: float = 1.0) -> list:
    """Discover all live hosts on a network range."""
    live_hosts = []
    try:
        net = ipaddress.ip_network(network, strict=False)
        hosts = list(net.hosts())
    except ValueError as e:
        print(f"{Color.RED}[!] Invalid network: {e}{Color.RESET}")
        return []

    print(f"\n{Color.CYAN}[*] Scanning {len(hosts)} hosts in {network}...{Color.RESET}")

    with ThreadPoolExecutor(max_workers=50) as executor:
        future_to_ip = {executor.submit(is_host_alive, str(h), timeout): str(h) for h in hosts}
        for future in as_completed(future_to_ip):
            ip = future_to_ip[future]
            try:
                if future.result():
                    live_hosts.append(ip)
                    print(f"  {Color.GREEN}[+] ALIVE{Color.RESET}  {ip}")
            except Exception:
                pass

    return sorted(live_hosts, key=lambda x: [int(p) for p in x.split('.')])


def scan_port(ip: str, port: int, timeout: float = 1.0) -> dict | None:
    """Scan a single TCP port and attempt banner grabbing."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((ip, port))
        if result == 0:
            banner = ""
            try:
                s.settimeout(2)
                if port in [80, 8080, 8443]:
                    s.send(b"HEAD / HTTP/1.0\r\n\r\n")
                elif port == 22:
                    pass  # SSH banner comes automatically
                elif port == 21:
                    pass  # FTP banner comes automatically
                data = s.recv(1024)
                banner = data.decode("utf-8", errors="ignore").strip()[:200]
            except Exception:
                pass
            s.close()
            service = _guess_service(port, banner)
            return {"port": port, "state": "open", "service": service, "banner": banner}
        s.close()
    except Exception:
        pass
    return None


def _guess_service(port: int, banner: str = "") -> str:
    """Guess service name from port number and banner."""
    service_map = {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
        80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
        139: "netbios-ssn", 143: "imap", 443: "https", 445: "microsoft-ds",
        512: "exec", 513: "login", 514: "shell", 993: "imaps", 995: "pop3s",
        1433: "mssql", 1723: "pptp", 1900: "upnp", 3306: "mysql",
        3389: "rdp", 5900: "vnc", 6379: "redis", 8080: "http-alt",
        8443: "https-alt", 8888: "http-alt", 9200: "elasticsearch",
        27017: "mongodb",
    }
    if "SSH" in banner:
        return f"ssh ({banner.split(' ')[0]})"
    if "HTTP" in banner or "html" in banner.lower():
        server = re.search(r"Server: ([^\r\n]+)", banner)
        return f"http ({server.group(1).strip()})" if server else "http"
    return service_map.get(port, "unknown")


def scan_host(ip: str, ports: list = None, timeout: float = 1.0) -> dict:
    """Full port scan of a single host."""
    if ports is None:
        ports = COMMON_PORTS

    open_ports = []
    with ThreadPoolExecutor(max_workers=30) as executor:
        futures = {executor.submit(scan_port, ip, p, timeout): p for p in ports}
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    open_ports.sort(key=lambda x: x["port"])

    # Hostname resolution
    hostname = ip
    try:
        hostname = socket.gethostbyaddr(ip)[0]
    except Exception:
        pass

    # Vulnerability matching
    vulnerabilities = []
    for port_info in open_ports:
        port = port_info["port"]
        if port in VULN_DB:
            for vuln in VULN_DB[port]:
                vulnerabilities.append({**vuln, "port": port,
                                         "port_service": port_info["service"]})

    vulnerabilities.sort(key=lambda x: SEVERITY_ORDER.get(x["severity"], 9))

    return {
        "ip": ip,
        "hostname": hostname,
        "scan_time": datetime.datetime.now().isoformat(),
        "open_ports": open_ports,
        "vulnerabilities": vulnerabilities,
        "risk_score": _calculate_risk(vulnerabilities),
    }


def _calculate_risk(vulnerabilities: list) -> dict:
    """Calculate overall risk score for a host."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    score = 0
    for v in vulnerabilities:
        sev = v.get("severity", "LOW")
        counts[sev] = counts.get(sev, 0) + 1
        score += {"CRITICAL": 10, "HIGH": 7, "MEDIUM": 4, "LOW": 1}.get(sev, 0)
    if score >= 20:
        level = "CRITICAL"
    elif score >= 10:
        level = "HIGH"
    elif score >= 4:
        level = "MEDIUM"
    elif score > 0:
        level = "LOW"
    else:
        level = "SAFE"
    return {"score": score, "level": level, **counts}


# ── Report generators ─────────────────────────────────────────

def generate_html_report(scan_results: list, output_file: str, network: str):
    """Generate a professional HTML vulnerability report."""
    ts = datetime.datetime.now()
    total_vulns = sum(len(h["vulnerabilities"]) for h in scan_results)
    total_critical = sum(h["risk_score"]["CRITICAL"] for h in scan_results)
    total_high = sum(h["risk_score"]["HIGH"] for h in scan_results)
    total_medium = sum(h["risk_score"]["MEDIUM"] for h in scan_results)
    total_ports = sum(len(h["open_ports"]) for h in scan_results)

    sev_colors = {"CRITICAL": "#dc2626", "HIGH": "#ea580c",
                  "MEDIUM": "#d97706", "LOW": "#16a34a", "SAFE": "#16a34a"}

    host_cards = ""
    for host in scan_results:
        rs = host["risk_score"]
        risk_color = sev_colors.get(rs["level"], "#6b7280")
        ports_html = "".join(
            f"<tr><td>{p['port']}</td><td>TCP</td><td style='color:#22c55e'>Open</td>"
            f"<td>{p['service']}</td>"
            f"<td style='font-size:11px;color:#94a3b8'>{p['banner'][:60] if p['banner'] else '—'}</td></tr>"
            for p in host["open_ports"]
        )
        vulns_html = ""
        for v in host["vulnerabilities"]:
            vc = sev_colors.get(v["severity"], "#6b7280")
            vulns_html += f"""
            <div style="background:#0f172a;border:1px solid #334155;border-radius:8px;padding:16px;margin-bottom:12px">
              <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
                <div>
                  <span style="font-family:monospace;font-size:13px;color:#94a3b8">{v['cve']}</span>
                  <span style="margin-left:10px;font-size:12px;color:#cbd5e1">Port {v['port']} — {v['port_service']}</span>
                </div>
                <span style="background:{vc};color:#fff;padding:3px 10px;border-radius:99px;font-size:11px;font-weight:600">{v['severity']} CVSS {v['cvss']}</span>
              </div>
              <div style="font-size:13px;color:#94a3b8;margin-bottom:8px">{v['desc']}</div>
              <div style="font-size:12px;color:#6ee7b7"><strong style="color:#059669">Fix:</strong> {v['fix']}</div>
            </div>"""

        if not vulns_html:
            vulns_html = "<div style='color:#22c55e;font-size:13px;padding:12px'>✓ No known vulnerabilities matched on open ports</div>"

        host_cards += f"""
        <div style="background:#1e293b;border:1px solid #334155;border-radius:12px;padding:24px;margin-bottom:24px">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:20px;flex-wrap:wrap;gap:12px">
            <div>
              <h3 style="font-size:18px;font-weight:600;color:#f1f5f9;margin:0">{host['ip']}</h3>
              <span style="font-size:13px;color:#64748b">{host['hostname']}</span>
            </div>
            <span style="background:{risk_color};color:#fff;padding:6px 16px;border-radius:99px;font-size:13px;font-weight:600">
              {rs['level']} RISK — Score {rs['score']}
            </span>
          </div>
          <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:20px">
            <div style="background:#0f172a;border-radius:8px;padding:12px;text-align:center">
              <div style="font-size:22px;font-weight:700;color:#ef4444">{rs['CRITICAL']}</div>
              <div style="font-size:10px;color:#64748b;text-transform:uppercase">Critical</div>
            </div>
            <div style="background:#0f172a;border-radius:8px;padding:12px;text-align:center">
              <div style="font-size:22px;font-weight:700;color:#f97316">{rs['HIGH']}</div>
              <div style="font-size:10px;color:#64748b;text-transform:uppercase">High</div>
            </div>
            <div style="background:#0f172a;border-radius:8px;padding:12px;text-align:center">
              <div style="font-size:22px;font-weight:700;color:#eab308">{rs['MEDIUM']}</div>
              <div style="font-size:10px;color:#64748b;text-transform:uppercase">Medium</div>
            </div>
            <div style="background:#0f172a;border-radius:8px;padding:12px;text-align:center">
              <div style="font-size:22px;font-weight:700;color:#22c55e">{len(host['open_ports'])}</div>
              <div style="font-size:10px;color:#64748b;text-transform:uppercase">Open Ports</div>
            </div>
          </div>
          <div style="margin-bottom:20px">
            <div style="font-size:11px;text-transform:uppercase;color:#64748b;margin-bottom:10px;letter-spacing:.08em">Open Ports</div>
            <table style="width:100%;border-collapse:collapse;background:#0f172a;border-radius:8px;overflow:hidden">
              <tr style="background:#020617"><th style="padding:8px 12px;font-size:11px;color:#475569;text-align:left">Port</th><th style="padding:8px 12px;font-size:11px;color:#475569;text-align:left">Protocol</th><th style="padding:8px 12px;font-size:11px;color:#475569;text-align:left">State</th><th style="padding:8px 12px;font-size:11px;color:#475569;text-align:left">Service</th><th style="padding:8px 12px;font-size:11px;color:#475569;text-align:left">Banner</th></tr>
              {ports_html if ports_html else '<tr><td colspan="5" style="padding:10px 12px;color:#64748b">No open ports found</td></tr>'}
            </table>
          </div>
          <div>
            <div style="font-size:11px;text-transform:uppercase;color:#64748b;margin-bottom:10px;letter-spacing:.08em">Vulnerability Findings</div>
            {vulns_html}
          </div>
        </div>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Home Network Vulnerability Scan Report</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:'Segoe UI',Arial,sans-serif;background:#0f172a;color:#e2e8f0;line-height:1.6}}
  .page{{max-width:1100px;margin:0 auto;padding:40px 24px}}
  .cover{{background:linear-gradient(135deg,#1e293b 0%,#0f172a 50%,#0a1a2e 100%);
          border:1px solid #334155;border-radius:16px;padding:48px;margin-bottom:28px}}
  .cover h1{{font-size:36px;font-weight:700;color:#f8fafc;margin-bottom:8px}}
  .cover-meta{{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-top:28px}}
  .meta-item label{{display:block;font-size:10px;text-transform:uppercase;letter-spacing:.1em;color:#64748b;margin-bottom:3px}}
  .meta-item span{{font-size:13px;color:#cbd5e1;font-family:monospace}}
  .stats{{display:grid;grid-template-columns:repeat(5,1fr);gap:14px;margin-bottom:28px}}
  .stat{{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:18px;text-align:center}}
  .stat-num{{font-size:28px;font-weight:700;margin-bottom:4px}}
  .footer{{text-align:center;padding:20px 0;font-size:12px;color:#475569;border-top:1px solid #1e293b;margin-top:28px}}
  @media(max-width:600px){{.stats{{grid-template-columns:repeat(2,1fr)}}.cover-meta{{grid-template-columns:1fr}}}}
</style>
</head>
<body>
<div class="page">
  <div class="cover">
    <div style="font-size:11px;letter-spacing:.15em;text-transform:uppercase;color:#64748b;margin-bottom:10px">Home Network Security Assessment Report</div>
    <h1>Vulnerability Scan Report</h1>
    <div style="font-size:15px;color:#94a3b8;margin-bottom:8px">Network: {network} | Generated by Home Network Scanner v2.1.0</div>
    <div class="cover-meta">
      <div class="meta-item"><label>Scan Date</label><span>{ts.strftime('%B %d, %Y')}</span></div>
      <div class="meta-item"><label>Scan Time</label><span>{ts.strftime('%H:%M:%S')}</span></div>
      <div class="meta-item"><label>Network</label><span>{network}</span></div>
      <div class="meta-item"><label>Hosts Scanned</label><span>{len(scan_results)}</span></div>
      <div class="meta-item"><label>Total Findings</label><span>{total_vulns}</span></div>
      <div class="meta-item"><label>Scanner</label><span>HNS v2.1.0</span></div>
    </div>
  </div>
  <div class="stats">
    <div class="stat"><div class="stat-num" style="color:#38bdf8">{len(scan_results)}</div><div style="font-size:11px;color:#64748b;text-transform:uppercase">Hosts</div></div>
    <div class="stat"><div class="stat-num" style="color:#ef4444">{total_critical}</div><div style="font-size:11px;color:#64748b;text-transform:uppercase">Critical</div></div>
    <div class="stat"><div class="stat-num" style="color:#f97316">{total_high}</div><div style="font-size:11px;color:#64748b;text-transform:uppercase">High</div></div>
    <div class="stat"><div class="stat-num" style="color:#eab308">{total_medium}</div><div style="font-size:11px;color:#64748b;text-transform:uppercase">Medium</div></div>
    <div class="stat"><div class="stat-num" style="color:#22c55e">{total_ports}</div><div style="font-size:11px;color:#64748b;text-transform:uppercase">Open Ports</div></div>
  </div>
  <div style="margin-bottom:28px">
    <div style="font-size:11px;text-transform:uppercase;letter-spacing:.1em;color:#64748b;margin-bottom:14px;padding-bottom:8px;border-bottom:1px solid #1e293b">
      Host Results ({len(scan_results)} hosts)
    </div>
    {host_cards}
  </div>
  <div style="background:#1e293b;border:1px solid #78350f;border-radius:12px;padding:18px;margin-bottom:28px">
    <div style="font-size:12px;color:#fbbf24;font-weight:600;margin-bottom:5px">⚠ Legal Disclaimer</div>
    <div style="font-size:12px;color:#92400e;line-height:1.7">
      This scan was performed on an authorized network for security awareness purposes. Scanning networks without explicit permission is illegal under the IT Act 2000 (India), CFAA (USA), and equivalent laws. This tool is for home network owners and security professionals only.
    </div>
  </div>
  <div class="footer">Home Network Scanner v2.1.0 | {ts.strftime('%B %d, %Y')} | Authorized Use Only</div>
</div>
</body>
</html>"""

    with open(output_file, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"{Color.GREEN}[+] HTML report → {output_file}{Color.RESET}")


def generate_json_report(scan_results: list, output_file: str, network: str):
    """Generate machine-readable JSON report."""
    report = {
        "meta": {
            "tool": "Home Network Scanner v2.1.0",
            "network": network,
            "scan_date": datetime.datetime.now().isoformat(),
            "total_hosts": len(scan_results),
            "total_vulns": sum(len(h["vulnerabilities"]) for h in scan_results),
        },
        "hosts": scan_results
    }
    with open(output_file, "w") as f:
        json.dump(report, f, indent=2)
    print(f"{Color.GREEN}[+] JSON report → {output_file}{Color.RESET}")


def generate_csv_report(scan_results: list, output_file: str):
    """Generate CSV report for spreadsheet analysis."""
    rows = []
    for host in scan_results:
        for vuln in host["vulnerabilities"]:
            rows.append({
                "IP": host["ip"],
                "Hostname": host["hostname"],
                "Port": vuln["port"],
                "Service": vuln["port_service"],
                "CVE": vuln["cve"],
                "CVSS": vuln["cvss"],
                "Severity": vuln["severity"],
                "Description": vuln["desc"],
                "Fix": vuln["fix"],
                "Risk_Score": host["risk_score"]["score"],
                "Risk_Level": host["risk_score"]["level"],
            })
        if not host["vulnerabilities"]:
            rows.append({
                "IP": host["ip"], "Hostname": host["hostname"],
                "Port": "", "Service": "", "CVE": "NONE",
                "CVSS": 0, "Severity": "SAFE",
                "Description": "No vulnerabilities detected",
                "Fix": "N/A",
                "Risk_Score": 0, "Risk_Level": "SAFE",
            })
    if rows:
        with open(output_file, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=rows[0].keys())
            writer.writeheader()
            writer.writerows(rows)
        print(f"{Color.GREEN}[+] CSV report  → {output_file}{Color.RESET}")


# ── CLI ───────────────────────────────────────────────────────

def print_live_results(host_result: dict):
    """Print formatted results for a single host."""
    rs = host_result["risk_score"]
    risk_colors = {
        "CRITICAL": Color.RED, "HIGH": Color.YELLOW,
        "MEDIUM": Color.YELLOW, "LOW": Color.GREEN, "SAFE": Color.GREEN
    }
    rc = risk_colors.get(rs["level"], Color.WHITE)
    print(f"\n  {Color.BOLD}Host: {host_result['ip']}{Color.RESET}  ({host_result['hostname']})")
    print(f"  Risk: {rc}{rs['level']} (score={rs['score']}){Color.RESET}")
    if host_result["open_ports"]:
        print(f"  {Color.CYAN}Open ports:{Color.RESET}")
        for p in host_result["open_ports"]:
            print(f"    {Color.GREEN}{p['port']:<6}{Color.RESET} {p['service']}")
    if host_result["vulnerabilities"]:
        print(f"  {Color.RED}Vulnerabilities:{Color.RESET}")
        for v in host_result["vulnerabilities"]:
            sc = risk_colors.get(v["severity"], Color.WHITE)
            print(f"    {sc}[{v['severity']}]{Color.RESET} {v['cve']} — {v['desc'][:60]}...")


def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="Home Network Vulnerability Scanner v2.1.0",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("-n", "--network",  default="192.168.1.0/24",
                        help="Target network CIDR (default: 192.168.1.0/24)")
    parser.add_argument("-t", "--target",   default=None,
                        help="Single IP to scan instead of full network")
    parser.add_argument("-p", "--ports",    default=None,
                        help="Custom port list e.g. 22,80,443,8080")
    parser.add_argument("-o", "--output",   default="reports/scan_report",
                        help="Output file prefix (default: reports/scan_report)")
    parser.add_argument("--timeout",        default=1.0, type=float,
                        help="Socket timeout in seconds (default: 1.0)")
    parser.add_argument("--no-discovery",   action="store_true",
                        help="Skip host discovery — scan all IPs in range")
    parser.add_argument("--format",         default="all",
                        choices=["html", "json", "csv", "all"],
                        help="Report format (default: all)")
    args = parser.parse_args()

    # Resolve ports
    if args.ports:
        ports = [int(p.strip()) for p in args.ports.split(",")]
    else:
        ports = COMMON_PORTS

    network = args.network
    start_time = time.time()

    print(f"{Color.BOLD}[*] Network  : {network}{Color.RESET}")
    print(f"{Color.BOLD}[*] Ports    : {len(ports)} ports{Color.RESET}")
    print(f"{Color.BOLD}[*] Output   : {args.output}.*{Color.RESET}")
    print(f"{Color.YELLOW}[!] Only scan networks you own or have permission to test!{Color.RESET}")

    # Discover hosts
    if args.target:
        targets = [args.target]
    elif args.no_discovery:
        targets = [str(h) for h in ipaddress.ip_network(network, strict=False).hosts()]
    else:
        targets = discover_hosts(network, args.timeout)

    if not targets:
        print(f"{Color.RED}[!] No live hosts found. Check network range and connectivity.{Color.RESET}")
        sys.exit(0)

    print(f"\n{Color.CYAN}[*] Scanning {len(targets)} hosts for {len(ports)} ports...{Color.RESET}\n")

    # Scan each host
    all_results = []
    for ip in targets:
        print(f"  {Color.CYAN}[>]{Color.RESET} Scanning {ip}...", end="", flush=True)
        result = scan_host(ip, ports, args.timeout)
        all_results.append(result)
        print(f"\r  {Color.GREEN}[✓]{Color.RESET} Scanned  {ip}  "
              f"({len(result['open_ports'])} ports, {len(result['vulnerabilities'])} vulns)")
        print_live_results(result)

    # Generate reports
    elapsed = time.time() - start_time
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    os.makedirs(os.path.dirname(args.output) if "/" in args.output else "reports", exist_ok=True)

    if args.format in ("html", "all"):
        generate_html_report(all_results, f"{args.output}_{ts}.html", network)
    if args.format in ("json", "all"):
        generate_json_report(all_results, f"{args.output}_{ts}.json", network)
    if args.format in ("csv", "all"):
        generate_csv_report(all_results, f"{args.output}_{ts}.csv")

    # Summary
    total_vulns  = sum(len(h["vulnerabilities"]) for h in all_results)
    total_crit   = sum(h["risk_score"]["CRITICAL"] for h in all_results)

    print(f"\n{Color.CYAN}{'='*55}{Color.RESET}")
    print(f"{Color.BOLD}  SCAN COMPLETE{Color.RESET}")
    print(f"{Color.CYAN}{'='*55}{Color.RESET}")
    print(f"  Hosts scanned    : {len(all_results)}")
    print(f"  Vulnerabilities  : {total_vulns}")
    print(f"  Critical         : {Color.RED}{total_crit}{Color.RESET}")
    print(f"  Duration         : {elapsed:.1f}s")
    print(f"  Report           : {Color.GREEN}{args.output}_{ts}.html{Color.RESET}")
    print(f"{Color.CYAN}{'='*55}{Color.RESET}\n")


if __name__ == "__main__":
    main()
