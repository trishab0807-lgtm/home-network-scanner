"""
Unit tests for Home Network Vulnerability Scanner
Run: pytest tests/ -v
"""

import pytest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))
from scanner import (
    _guess_service, _calculate_risk, VULN_DB, COMMON_PORTS
)


class TestGuessService:
    def test_known_port_ftp(self):
        assert _guess_service(21) == "ftp"

    def test_known_port_ssh(self):
        assert _guess_service(22) == "ssh"

    def test_known_port_http(self):
        assert _guess_service(80) == "http"

    def test_known_port_rdp(self):
        assert _guess_service(3389) == "rdp"

    def test_unknown_port(self):
        assert _guess_service(12345) == "unknown"

    def test_banner_detection_ssh(self):
        result = _guess_service(22, "SSH-2.0-OpenSSH_8.9p1")
        assert "ssh" in result.lower()

    def test_banner_detection_http_server(self):
        result = _guess_service(80, "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41\r\n")
        assert "http" in result.lower()


class TestCalculateRisk:
    def test_empty_vulns_is_safe(self):
        result = _calculate_risk([])
        assert result["level"] == "SAFE"
        assert result["score"] == 0

    def test_critical_vuln_scores_correctly(self):
        vulns = [{"severity": "CRITICAL", "cvss": 10.0, "cve": "TEST-001"}]
        result = _calculate_risk(vulns)
        assert result["score"] == 10
        assert result["CRITICAL"] == 1

    def test_multiple_vulns(self):
        vulns = [
            {"severity": "CRITICAL", "cvss": 9.8, "cve": "TEST-001"},
            {"severity": "HIGH",     "cvss": 7.5, "cve": "TEST-002"},
            {"severity": "MEDIUM",   "cvss": 4.0, "cve": "TEST-003"},
        ]
        result = _calculate_risk(vulns)
        assert result["score"] == 21   # 10 + 7 + 4
        assert result["level"] == "CRITICAL"
        assert result["CRITICAL"] == 1
        assert result["HIGH"] == 1
        assert result["MEDIUM"] == 1

    def test_high_risk_level(self):
        vulns = [{"severity": "HIGH", "cvss": 7.5, "cve": "TEST-002"}]
        result = _calculate_risk(vulns)
        assert result["level"] == "HIGH"
        assert result["score"] == 7

    def test_medium_risk_level(self):
        vulns = [{"severity": "MEDIUM", "cvss": 5.0, "cve": "TEST-003"}]
        result = _calculate_risk(vulns)
        assert result["level"] == "MEDIUM"
        assert result["score"] == 4


class TestVulnDB:
    def test_critical_ports_in_db(self):
        """Critical ports should be in vulnerability database."""
        for port in [23, 445, 3389]:
            assert port in VULN_DB, f"Port {port} missing from VULN_DB"

    def test_vuln_entries_have_required_fields(self):
        """All vulnerability entries must have required fields."""
        required = ["cve", "cvss", "severity", "desc", "fix"]
        for port, vulns in VULN_DB.items():
            for v in vulns:
                for field in required:
                    assert field in v, f"Port {port}: missing field '{field}'"

    def test_cvss_scores_are_valid(self):
        """CVSS scores should be between 0 and 10."""
        for port, vulns in VULN_DB.items():
            for v in vulns:
                assert 0 <= v["cvss"] <= 10, f"Invalid CVSS {v['cvss']} for {v['cve']}"

    def test_severity_values_are_valid(self):
        """Severity must be one of known values."""
        valid = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
        for port, vulns in VULN_DB.items():
            for v in vulns:
                assert v["severity"] in valid, f"Invalid severity '{v['severity']}'"


class TestCommonPorts:
    def test_common_ports_is_list(self):
        assert isinstance(COMMON_PORTS, list)

    def test_common_ports_not_empty(self):
        assert len(COMMON_PORTS) > 0

    def test_all_ports_in_valid_range(self):
        for p in COMMON_PORTS:
            assert 1 <= p <= 65535, f"Port {p} out of valid range"

    def test_critical_ports_included(self):
        for port in [80, 443, 22, 445, 3389]:
            assert port in COMMON_PORTS
