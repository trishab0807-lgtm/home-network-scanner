#!/usr/bin/env python3
"""
=============================================================
  Home Network Monitor — Continuous Monitoring Daemon
  Watches for new devices, open ports, and baseline changes
  Usage: python3 network_monitor.py --network 192.168.1.0/24
=============================================================
"""

import socket
import json
import datetime
import time
import os
import sys
import threading
import ipaddress
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

BASELINE_FILE = "configs/network_baseline.json"
LOG_FILE      = "logs/monitor.log"
ALERT_FILE    = "logs/alerts.log"
CHECK_INTERVAL = 300   # seconds between scans (5 minutes)

MONITOR_PORTS = [22, 23, 80, 443, 445, 3389, 8080, 6379, 27017]

class Color:
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"


def log(message: str, level: str = "INFO", alert: bool = False):
    """Write timestamped log entry."""
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{ts}] [{level}] {message}"
    os.makedirs("logs", exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(entry + "\n")
    if alert:
        with open(ALERT_FILE, "a") as f:
            f.write(entry + "\n")
    color = {"INFO": Color.CYAN, "WARN": Color.YELLOW, "ALERT": Color.RED, "OK": Color.GREEN}.get(level, "")
    print(f"{color}{entry}{Color.RESET}")


def quick_scan(ip: str, ports: list, timeout: float = 0.8) -> set:
    """Return set of open ports for an IP."""
    open_ports = set()
    for port in ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                open_ports.add(port)
            s.close()
        except Exception:
            pass
    return open_ports


def is_alive(ip: str) -> bool:
    """Check if host is alive via TCP connect."""
    for port in [80, 443, 22, 445]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            if s.connect_ex((ip, port)) == 0:
                s.close()
                return True
            s.close()
        except Exception:
            pass
    return False


def discover_live_hosts(network: str) -> set:
    """Discover all live hosts on network."""
    live = set()
    hosts = list(ipaddress.ip_network(network, strict=False).hosts())
    with ThreadPoolExecutor(max_workers=50) as ex:
        futures = {ex.submit(is_alive, str(h)): str(h) for h in hosts}
        for f in as_completed(futures):
            if f.result():
                live.add(futures[f])
    return live


def load_baseline() -> dict:
    """Load saved network baseline."""
    if os.path.exists(BASELINE_FILE):
        with open(BASELINE_FILE) as f:
            return json.load(f)
    return {}


def save_baseline(baseline: dict):
    """Save network baseline to disk."""
    os.makedirs("configs", exist_ok=True)
    with open(BASELINE_FILE, "w") as f:
        json.dump(baseline, f, indent=2)


def run_monitor(network: str):
    """Main monitoring loop."""
    print(f"\n{Color.CYAN}{Color.BOLD}")
    print("  ╔═══════════════════════════════════════╗")
    print("  ║    Home Network Monitor v2.1.0        ║")
    print("  ║    Continuous Security Monitoring      ║")
    print(f"  ╚═══════════════════════════════════════╝{Color.RESET}\n")

    log(f"Monitor started — watching {network} every {CHECK_INTERVAL}s")
    baseline = load_baseline()
    first_run = not bool(baseline)

    if first_run:
        log("No baseline found — performing initial scan to establish baseline", "INFO")

    scan_count = 0

    while True:
        scan_count += 1
        log(f"Starting scan #{scan_count} of {network}", "INFO")

        try:
            live_hosts = discover_live_hosts(network)
            current_state = {}

            for ip in live_hosts:
                open_ports = quick_scan(ip, MONITOR_PORTS)
                try:
                    hostname = socket.gethostbyaddr(ip)[0]
                except Exception:
                    hostname = ip
                current_state[ip] = {
                    "hostname": hostname,
                    "open_ports": sorted(list(open_ports)),
                    "last_seen": datetime.datetime.now().isoformat()
                }

            if first_run:
                save_baseline(current_state)
                baseline = current_state
                log(f"Baseline established — {len(baseline)} hosts, monitoring started", "OK")
                for ip, info in baseline.items():
                    log(f"  Baseline host: {ip} ({info['hostname']}) — ports: {info['open_ports']}", "OK")
                first_run = False
            else:
                # Check for new hosts
                new_hosts = set(current_state.keys()) - set(baseline.keys())
                for ip in new_hosts:
                    info = current_state[ip]
                    msg = f"NEW DEVICE detected: {ip} ({info['hostname']}) — open ports: {info['open_ports']}"
                    log(msg, "ALERT", alert=True)

                # Check for hosts that disappeared
                gone_hosts = set(baseline.keys()) - set(current_state.keys())
                for ip in gone_hosts:
                    log(f"Host OFFLINE: {ip} ({baseline[ip]['hostname']})", "WARN")

                # Check for new open ports on existing hosts
                for ip in set(current_state.keys()) & set(baseline.keys()):
                    curr_ports = set(current_state[ip]["open_ports"])
                    base_ports = set(baseline[ip]["open_ports"])
                    new_ports = curr_ports - base_ports
                    closed_ports = base_ports - curr_ports
                    if new_ports:
                        msg = f"NEW PORTS on {ip}: {sorted(new_ports)} — possible new service or compromise!"
                        log(msg, "ALERT", alert=True)
                    if closed_ports:
                        log(f"Ports CLOSED on {ip}: {sorted(closed_ports)}", "WARN")

                # Update baseline
                save_baseline(current_state)
                baseline = current_state
                log(f"Scan #{scan_count} complete — {len(live_hosts)} hosts active", "OK")

        except KeyboardInterrupt:
            log("Monitor stopped by user", "INFO")
            break
        except Exception as e:
            log(f"Scan error: {e}", "WARN")

        time.sleep(CHECK_INTERVAL)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Home Network Continuous Monitor")
    parser.add_argument("-n", "--network", default="192.168.1.0/24",
                        help="Network to monitor (default: 192.168.1.0/24)")
    parser.add_argument("--interval", default=300, type=int,
                        help="Scan interval in seconds (default: 300)")
    args = parser.parse_args()
    CHECK_INTERVAL = args.interval
    run_monitor(args.network)
