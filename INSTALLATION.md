# Installation Guide
## Home Network Vulnerability Scanner v2.1.0

---

## System Requirements

| Component | Minimum | Recommended |
|---|---|---|
| OS | Windows 10, Ubuntu 20.04, macOS 11 | Kali Linux 2023.x |
| Python | 3.8 | 3.11+ |
| RAM | 256 MB | 512 MB |
| Disk | 50 MB | 200 MB (for reports) |
| Network | Home WiFi/LAN access | Admin access to router |

---

## Step 1 — Install Python

**Linux (Kali / Ubuntu):**
```bash
sudo apt update && sudo apt install python3 python3-pip python3-venv -y
python3 --version   # should show 3.8+
```

**Windows:**
Download from https://python.org/downloads — check "Add to PATH" during install.

**macOS:**
```bash
brew install python3
```

---

## Step 2 — Clone the Repository

```bash
git clone https://github.com/trishab0807-lgtm/home-network-scanner.git
cd home-network-scanner
```

**Or download ZIP** from GitHub → Code → Download ZIP → Extract.

---

## Step 3 — Create Virtual Environment (Recommended)

```bash
# Linux / macOS
python3 -m venv venv
source venv/bin/activate

# Windows
python -m venv venv
venv\Scripts\activate
```

---

## Step 4 — Install Dependencies

```bash
pip install -r requirements.txt
```

**Core scanning uses only Python standard library.** The requirements.txt adds optional enhancements (colorama for Windows colours, requests for future API features).

---

## Step 5 — Find Your Network Range

```bash
# Linux / macOS
ip route | grep src
# Shows something like: 192.168.1.0/24

# macOS alternative
ifconfig | grep "inet " | grep -v 127

# Windows
ipconfig
# Look for: IPv4 Address (e.g. 192.168.1.5)
# And:      Subnet Mask (e.g. 255.255.255.0)
# Your range is: 192.168.1.0/24
```

---

## Step 6 — Verify Installation

```bash
python3 scripts/scanner.py --help
```

Expected output:
```
usage: scanner.py [-h] [-n NETWORK] [-t TARGET] [-p PORTS] ...
  Home Network Vulnerability Scanner v2.1.0
```

---

## Step 7 — Run Your First Scan

```bash
python3 scripts/scanner.py --network 192.168.1.0/24
```

The scan takes 15-30 seconds for a typical home network. When complete, open the generated HTML file in your browser:
```
reports/scan_report_20241115_143822.html
```

---

## Troubleshooting

| Problem | Cause | Fix |
|---|---|---|
| `python3: command not found` | Python not installed | Install Python 3.8+ |
| `ModuleNotFoundError` | Missing dependency | Run `pip install -r requirements.txt` |
| `No live hosts found` | Wrong network range | Check `ip route` output again |
| Scan very slow | High timeout | Add `--timeout 0.5` to command |
| `Permission denied` | Raw socket restriction | On Linux: run with `sudo` |
| Reports folder missing | First run | Created automatically on first scan |

---

## Optional: Install as Package

```bash
pip install -e .
# Then use:
hns-scan --network 192.168.1.0/24
hns-monitor --network 192.168.1.0/24
```

---

## Uninstall

```bash
# Deactivate virtual environment
deactivate

# Delete project folder
rm -rf home-network-scanner/
```
