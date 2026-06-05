# Changelog

All notable changes to this project are documented here.

## [2.1.0] — 2024-11-15

### Added
- Continuous network monitor (`network_monitor.py`) — detects new devices, port changes, hosts going offline
- CVE lookup utility (`cve_lookup.py`) — look up CVE details by port, service, or CVE ID
- CSV report export alongside HTML and JSON
- Banner grabbing for HTTP, SSH, and FTP services
- Risk score calculation per host (0-100 scale)
- 15 CVEs in the vulnerability knowledge base

### Changed
- Improved multi-threading — discovery now runs at 50 threads, port scan at 30
- HTML report redesigned — dark theme, per-host cards, severity badges

### Fixed
- Socket timeout handling on Windows
- Banner decoding with UTF-8 fallback

## [2.0.0] — 2024-10-20

### Added
- JSON report generation
- HTML report with severity colour coding
- Command-line argument parsing (argparse)
- Host discovery before port scan
- VULN_DB with 8 critical CVE entries

### Changed
- Complete rewrite from single script to modular structure
- Replaced sequential scanning with ThreadPoolExecutor

## [1.0.0] — 2024-09-01

### Added
- Initial release
- Basic TCP port scanner (top 20 ports)
- Text output to terminal
- Single host mode only
