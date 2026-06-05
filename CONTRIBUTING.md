# Contributing to Home Network Scanner

Thank you for your interest! Contributions are welcome.

## How to Contribute

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-feature`
3. Make your changes with clear commit messages
4. Add tests in `tests/` for new functionality
5. Run `pytest tests/ -v` — all tests must pass
6. Submit a Pull Request with a description of changes

## What to Contribute

- New CVE entries to `VULN_DB` in `scripts/scanner.py`
- Additional scan modules (UDP scan, service fingerprinting)
- Report template improvements
- Bug fixes and performance improvements
- Documentation improvements

## Code Standards

- Follow PEP 8 style guidelines
- Add docstrings to all functions
- Include type hints where practical
- Keep functions under 50 lines where possible

## Adding a CVE Entry

```python
# In scripts/scanner.py, add to VULN_DB:
PORT_NUMBER: [{"cve": "CVE-YYYY-NNNNN", "cvss": 9.8, "severity": "CRITICAL",
               "service": "Service Name",
               "desc": "Clear, concise description of the vulnerability",
               "fix": "Specific actionable remediation step"}],
```

## Reporting Issues

Open a GitHub Issue with:
- Your OS and Python version
- Exact command you ran
- Expected vs actual behaviour
- Relevant error output

## Legal Reminder

Only contribute features designed for authorized use on networks the user owns. Never contribute features designed to bypass authentication or exploit systems without permission.
