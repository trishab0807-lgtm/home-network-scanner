#!/usr/bin/env python3
"""
=============================================================
  CVE Lookup Utility
  Look up CVE details for any port or service
  Usage: python3 cve_lookup.py --port 445
         python3 cve_lookup.py --service smb
         python3 cve_lookup.py --cve CVE-2017-0144
=============================================================
"""

import argparse
import json

CVE_DB = {
    "CVE-2017-0144": {
        "name": "EternalBlue",
        "service": "SMB / Windows (Port 445)",
        "cvss": 9.3,
        "severity": "CRITICAL",
        "desc": "Remote code execution in SMBv1 — exploited by WannaCry ransomware globally in May 2017.",
        "affected": "Windows XP, 7, 8, Server 2003/2008/2012 without MS17-010",
        "patch": "Apply MS17-010; disable SMBv1 via PowerShell: Set-SmbServerConfiguration -EnableSMB1Protocol $false",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2017-0144", "https://docs.microsoft.com/en-us/security-updates/SecurityBulletins/2017/ms17-010"]
    },
    "CVE-2019-0708": {
        "name": "BlueKeep",
        "service": "RDP (Port 3389)",
        "cvss": 9.8,
        "severity": "CRITICAL",
        "desc": "Pre-authentication RCE in Remote Desktop Services — wormable, no user interaction required.",
        "affected": "Windows XP, 7, Server 2003/2008 without May 2019 patches",
        "patch": "Apply May 2019 Patch Tuesday; disable RDP if unused; use NLA (Network Level Authentication)",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2019-0708"]
    },
    "CVE-2021-41773": {
        "name": "Apache Path Traversal + RCE",
        "service": "HTTP / Apache (Port 80)",
        "cvss": 9.8,
        "severity": "CRITICAL",
        "desc": "Path traversal and RCE in Apache 2.4.49 — actively exploited in the wild within days of disclosure.",
        "affected": "Apache HTTP Server 2.4.49",
        "patch": "Upgrade to Apache 2.4.51+; disable mod_cgi; update via package manager",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"]
    },
    "CVE-2022-0543": {
        "name": "Redis Lua Sandbox Escape",
        "service": "Redis (Port 6379)",
        "cvss": 10.0,
        "severity": "CRITICAL",
        "desc": "Debian-specific Redis packaging flaw — Lua sandbox escape allows unauthenticated RCE.",
        "affected": "Redis on Debian/Ubuntu systems",
        "patch": "apt-get update && apt-get upgrade redis; bind Redis to 127.0.0.1; set requirepass in redis.conf",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-0543"]
    },
    "CVE-2020-1350": {
        "name": "SIGRed",
        "service": "Windows DNS Server (Port 53)",
        "cvss": 10.0,
        "severity": "CRITICAL",
        "desc": "17-year-old wormable RCE in Windows DNS Server via malformed DNS response.",
        "affected": "Windows Server 2003-2019 running DNS Server role",
        "patch": "Apply KB4569509 (July 2020); restrict external DNS queries",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2020-1350"]
    },
}

PORT_TO_CVES = {
    21:    ["CVE-2011-2523"],
    22:    ["CVE-2018-15919"],
    23:    ["CVE-1999-0619"],
    25:    ["CVE-2020-7247"],
    53:    ["CVE-2020-1350"],
    80:    ["CVE-2021-41773"],
    443:   ["CVE-2021-3449"],
    445:   ["CVE-2017-0144"],
    3389:  ["CVE-2019-0708"],
    6379:  ["CVE-2022-0543"],
    8080:  ["CVE-2020-9484"],
    27017: ["CVE-2019-2389"],
}

def lookup_port(port: int):
    cves = PORT_TO_CVES.get(port, [])
    if not cves:
        print(f"No known CVEs in database for port {port}")
        return
    print(f"\n  CVEs associated with port {port}:")
    for cve_id in cves:
        if cve_id in CVE_DB:
            info = CVE_DB[cve_id]
            print(f"\n  {cve_id} — {info['name']}")
            print(f"    Severity : {info['severity']} (CVSS {info['cvss']})")
            print(f"    Service  : {info['service']}")
            print(f"    Summary  : {info['desc']}")
            print(f"    Fix      : {info['patch']}")
        else:
            print(f"  {cve_id} — (details not in local DB — check nvd.nist.gov)")

def lookup_cve(cve_id: str):
    info = CVE_DB.get(cve_id.upper())
    if not info:
        print(f"\n  {cve_id} not found in local database.")
        print(f"  Check: https://nvd.nist.gov/vuln/detail/{cve_id}")
        return
    print(f"\n  {'─'*50}")
    print(f"  CVE: {cve_id} — {info['name']}")
    print(f"  {'─'*50}")
    print(f"  Severity  : {info['severity']} (CVSS {info['cvss']})")
    print(f"  Service   : {info['service']}")
    print(f"  Summary   : {info['desc']}")
    print(f"  Affected  : {info['affected']}")
    print(f"  Patch     : {info['patch']}")
    print(f"  Reference : {info['references'][0]}")
    print()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CVE Lookup Utility")
    parser.add_argument("--port",    type=int, help="Look up CVEs for a port number")
    parser.add_argument("--cve",     type=str, help="Look up a specific CVE ID")
    parser.add_argument("--list",    action="store_true", help="List all CVEs in database")
    args = parser.parse_args()

    if args.port:
        lookup_port(args.port)
    elif args.cve:
        lookup_cve(args.cve)
    elif args.list:
        print(f"\n  CVEs in local database ({len(CVE_DB)}):\n")
        for cve_id, info in CVE_DB.items():
            print(f"  {cve_id:<20} CVSS {info['cvss']:<5} {info['severity']:<10} {info['name']}")
    else:
        parser.print_help()
