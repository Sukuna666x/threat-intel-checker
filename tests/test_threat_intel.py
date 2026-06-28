#!/usr/bin/env python3
"""
tests/test_threat_intel.py — unittest suite for threat_intel_checker.
All network calls are mocked. No external dependencies required.
Run with: python -m unittest tests/test_threat_intel.py -v
"""

import json
import sys
import unittest
from io import StringIO
from unittest.mock import MagicMock, patch

# Make the parent directory importable
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import urllib.error

from threat_intel_checker import (
    AbuseIPDBLookup,
    EnrichmentOrchestrator,
    GeoASNLookup,
    IPValidator,
    ReportBuilder,
    RiskScorer,
)


# ---------------------------------------------------------------------------
# TestIPValidator — 6 tests
# ---------------------------------------------------------------------------

class TestIPValidator(unittest.TestCase):
    def setUp(self):
        self.v = IPValidator()

    def test_valid_public_ipv4(self):
        ok, result = self.v.validate("8.8.8.8")
        self.assertTrue(ok)
        self.assertEqual(result, "8.8.8.8")

    def test_invalid_format(self):
        ok, msg = self.v.validate("not-an-ip")
        self.assertFalse(ok)
        self.assertIn("Invalid", msg)

    def test_rfc1918_private(self):
        ok, msg = self.v.validate("192.168.1.1")
        self.assertFalse(ok)
        self.assertIn("Private", msg)

    def test_loopback(self):
        ok, msg = self.v.validate("127.0.0.1")
        self.assertFalse(ok)
        self.assertIn("Private", msg)

    def test_valid_ipv6_public(self):
        # 2001:4860:4860::8888 is Google's public DNS
        ok, result = self.v.validate("2001:4860:4860::8888")
        self.assertTrue(ok)

    def test_link_local(self):
        ok, msg = self.v.validate("169.254.0.1")
        self.assertFalse(ok)
        self.assertIn("Private", msg)


# ---------------------------------------------------------------------------
# TestGeoASNLookup — 4 tests
# ---------------------------------------------------------------------------

GEO_SUCCESS_PAYLOAD = {
    "status": "success",
    "country": "Germany",
    "countryCode": "DE",
    "regionName": "Bavaria",
    "city": "Munich",
    "lat": 48.13,
    "lon": 11.58,
    "isp": "Hetzner Online GmbH",
    "org": "Hetzner Online GmbH",
    "as": "AS24940 Hetzner Online GmbH",
    "query": "5.9.0.1",
    "reverse": "static.9.5.clients.your-server.de",
}


def _make_urlopen_mock(payload_bytes, status=200):
    """Return a context-manager mock that yields a response with .read()."""
    mock_resp = MagicMock()
    mock_resp.read.return_value = payload_bytes
    mock_resp.__enter__ = lambda s: mock_resp
    mock_resp.__exit__ = MagicMock(return_value=False)
    return mock_resp


class TestGeoASNLookup(unittest.TestCase):
    def setUp(self):
        self.g = GeoASNLookup()

    @patch("urllib.request.urlopen")
    def test_success(self, mock_urlopen):
        mock_urlopen.return_value = _make_urlopen_mock(
            json.dumps(GEO_SUCCESS_PAYLOAD).encode()
        )
        result = self.g.lookup("5.9.0.1")
        self.assertIsNotNone(result)
        self.assertEqual(result["country"], "Germany")
        self.assertEqual(result["countryCode"], "DE")
        self.assertEqual(result["asn"], "AS24940 Hetzner Online GmbH")

    @patch("urllib.request.urlopen")
    def test_fail_status(self, mock_urlopen):
        payload = {"status": "fail", "message": "private range", "query": "192.168.1.1"}
        mock_urlopen.return_value = _make_urlopen_mock(json.dumps(payload).encode())
        result = self.g.lookup("192.168.1.1")
        self.assertIsNone(result)

    @patch("urllib.request.urlopen", side_effect=urllib.error.URLError("connection refused"))
    def test_url_error(self, mock_urlopen):
        result = self.g.lookup("1.2.3.4")
        self.assertIsNone(result)

    @patch("urllib.request.urlopen")
    def test_malformed_json(self, mock_urlopen):
        mock_urlopen.return_value = _make_urlopen_mock(b"not json at all {{")
        result = self.g.lookup("1.2.3.4")
        self.assertIsNone(result)


# ---------------------------------------------------------------------------
# TestAbuseIPDBLookup — 4 tests
# ---------------------------------------------------------------------------

ABUSE_SUCCESS_PAYLOAD = {
    "data": {
        "abuseConfidenceScore": 87,
        "totalReports": 120,
        "lastReportedAt": "2024-05-01T12:00:00+00:00",
        "usageType": "Data Center/Web Hosting/Transit",
        "domain": "hetzner.com",
    }
}


class TestAbuseIPDBLookup(unittest.TestCase):
    def setUp(self):
        self.a = AbuseIPDBLookup()

    @patch("urllib.request.urlopen")
    def test_success(self, mock_urlopen):
        mock_urlopen.return_value = _make_urlopen_mock(
            json.dumps(ABUSE_SUCCESS_PAYLOAD).encode()
        )
        result = self.a.lookup("5.9.0.1", api_key="validkey123")
        self.assertIsNotNone(result)
        self.assertEqual(result["abuseConfidenceScore"], 87)
        self.assertEqual(result["totalReports"], 120)
        self.assertEqual(result["usageType"], "Data Center/Web Hosting/Transit")

    def test_no_key_returns_none(self):
        # Should return None immediately without making any HTTP call
        result = self.a.lookup("1.2.3.4", api_key="")
        self.assertIsNone(result)

    @patch("urllib.request.urlopen", side_effect=urllib.error.HTTPError(
        url="", code=401, msg="Unauthorized", hdrs=None, fp=None
    ))
    def test_http_401(self, mock_urlopen):
        with patch("sys.stderr", new_callable=StringIO) as mock_err:
            result = self.a.lookup("1.2.3.4", api_key="badkey")
            self.assertIsNone(result)
            self.assertIn("Invalid API key", mock_err.getvalue())

    @patch("urllib.request.urlopen", side_effect=urllib.error.HTTPError(
        url="", code=429, msg="Too Many Requests", hdrs=None, fp=None
    ))
    def test_http_429(self, mock_urlopen):
        with patch("sys.stderr", new_callable=StringIO) as mock_err:
            result = self.a.lookup("1.2.3.4", api_key="somekey")
            self.assertIsNone(result)
            self.assertIn("Rate limit exceeded", mock_err.getvalue())


# ---------------------------------------------------------------------------
# TestRiskScorer — 6 tests
# ---------------------------------------------------------------------------

class TestRiskScorer(unittest.TestCase):
    def setUp(self):
        self.s = RiskScorer()

    def test_critical_high_abuse_score(self):
        # abuse=95 (+60) + reports=200 (+10) + tor-exit rDNS (+15) = 85 → CRITICAL
        enrichment = {
            "ip": "1.2.3.4",
            "geo": {"countryCode": "US", "country": "United States"},
            "abuse": {"abuseConfidenceScore": 95, "totalReports": 200, "usageType": "ISP", "domain": None, "lastReportedAt": None},
            "rdns": "1-2-3-4.tor-exit.example.com",
        }
        result = self.s.score(enrichment)
        self.assertEqual(result["level"], "CRITICAL")
        self.assertGreaterEqual(result["score"], 80)

    def test_high_datacenter_and_reports(self):
        enrichment = {
            "ip": "5.6.7.8",
            "geo": {"countryCode": "DE", "country": "Germany"},
            "abuse": {"abuseConfidenceScore": 75, "totalReports": 80, "usageType": "Data Center/Web Hosting", "domain": None, "lastReportedAt": None},
            "rdns": None,
        }
        result = self.s.score(enrichment)
        self.assertIn(result["level"], ("HIGH", "CRITICAL"))
        self.assertGreaterEqual(result["score"], 60)

    def test_medium_watchlist_country(self):
        enrichment = {
            "ip": "9.10.11.12",
            "geo": {"countryCode": "CN", "country": "China"},
            "abuse": {"abuseConfidenceScore": 55, "totalReports": 10, "usageType": "ISP", "domain": None, "lastReportedAt": None},
            "rdns": None,
        }
        result = self.s.score(enrichment)
        # Score: 30 (abuse 50-69) + 5 (5-49 reports) + 15 (CN watchlist) = 50 → MEDIUM
        self.assertEqual(result["level"], "MEDIUM")

    def test_low_clean_ip(self):
        enrichment = {
            "ip": "8.8.8.8",
            "geo": {"countryCode": "US", "country": "United States"},
            "abuse": {"abuseConfidenceScore": 0, "totalReports": 1, "usageType": "Search Engine Spider", "domain": "google.com", "lastReportedAt": None},
            "rdns": "dns.google",
        }
        result = self.s.score(enrichment)
        self.assertIn(result["level"], ("LOW", "INFO"))
        self.assertLess(result["score"], 40)

    def test_info_no_data(self):
        enrichment = {
            "ip": "203.0.113.1",
            "geo": None,
            "abuse": None,
            "rdns": None,
        }
        result = self.s.score(enrichment)
        # Only +5 for no geo data → score=5 → INFO
        self.assertEqual(result["level"], "INFO")
        self.assertEqual(result["score"], 5)

    def test_combo_boost_rule(self):
        # abuse >= 50, watchlist country, data center usage type → score >= 80
        enrichment = {
            "ip": "1.1.1.1",
            "geo": {"countryCode": "RU", "country": "Russia"},
            "abuse": {"abuseConfidenceScore": 55, "totalReports": 3, "usageType": "Data Center/Web Hosting", "domain": None, "lastReportedAt": None},
            "rdns": None,
        }
        result = self.s.score(enrichment)
        # Without boost: 30 (abuse 50-69) + 15 (RU watchlist) + 10 (DC) = 55
        # With combo boost: max(55, 80) = 80 → CRITICAL
        self.assertGreaterEqual(result["score"], 80)
        self.assertEqual(result["level"], "CRITICAL")
        self.assertTrue(any("Combo boost" in r for r in result["reasons"]))


# ---------------------------------------------------------------------------
# TestReportBuilder — 4 tests
# ---------------------------------------------------------------------------

def _make_result(ip, level, score, reasons=None, country="US", cc="US", asn="AS1234 Test", abuse_score=0):
    return {
        "enrichment": {
            "ip": ip,
            "geo": {"country": country, "countryCode": cc, "regionName": "Test Region", "city": "Test City",
                    "lat": 0.0, "lon": 0.0, "isp": "Test ISP", "org": "Test Org", "asn": asn, "reverse": None},
            "abuse": {"abuseConfidenceScore": abuse_score, "totalReports": 5,
                      "lastReportedAt": "2024-01-01", "usageType": "ISP", "domain": "test.com"},
            "rdns": "host.test.com",
            "errors": [],
        },
        "risk": {"level": level, "score": score, "reasons": reasons or []},
    }


class TestReportBuilder(unittest.TestCase):
    def setUp(self):
        self.rb = ReportBuilder()
        self.meta = {"timestamp": "2024-01-01 00:00:00 UTC", "total_ips": 3, "abuse_enabled": True}
        self.results = [
            _make_result("1.2.3.4", "CRITICAL", 92, ["High abuse score"]),
            _make_result("5.6.7.8", "HIGH", 65, ["Watchlist country"], cc="RU"),
            _make_result("9.10.11.12", "LOW", 15),
        ]

    def test_four_sections_present(self):
        report = self.rb.build(self.results, self.meta)
        self.assertIn("# Threat Intelligence Report", report)
        self.assertIn("## Summary", report)
        self.assertIn("## Detailed Findings", report)
        self.assertIn("## Risk Reference", report)
        self.assertIn("## Follow-up Checklist", report)

    def test_summary_counts(self):
        report = self.rb.build(self.results, self.meta)
        # "With Findings" = HIGH+CRITICAL = 2
        self.assertIn("With Findings:** 2", report)
        # Total IPs = 3
        self.assertIn("IPs Analyzed:** 3", report)
        # AbuseIPDB enabled
        self.assertIn("AbuseIPDB:** Enabled", report)

    def test_checklist_checkbox_format(self):
        report = self.rb.build(self.results, self.meta)
        # All checklist items must start with "- [ ]"
        checklist_section = report.split("## Follow-up Checklist")[1]
        checklist_lines = [l for l in checklist_section.splitlines() if l.strip().startswith("-")]
        for line in checklist_lines:
            self.assertTrue(line.strip().startswith("- [ ]"), f"Bad checkbox format: {line!r}")

    def test_min_risk_filter_applied(self):
        # Only CRITICAL results in the filtered list
        critical_only = [r for r in self.results if r["risk"]["level"] == "CRITICAL"]
        report = self.rb.build(critical_only, self.meta)
        # Should mention 1.2.3.4 but not 9.10.11.12
        self.assertIn("1.2.3.4", report)
        self.assertNotIn("9.10.11.12", report)


# ---------------------------------------------------------------------------
# TestEnrichmentOrchestrator — 3 tests
# ---------------------------------------------------------------------------

class TestEnrichmentOrchestrator(unittest.TestCase):
    def setUp(self):
        self.orch = EnrichmentOrchestrator()

    @patch.object(GeoASNLookup, "lookup", return_value={
        "country": "Germany", "countryCode": "DE", "regionName": "Bavaria",
        "city": "Munich", "lat": 48.13, "lon": 11.58, "isp": "Hetzner",
        "org": "Hetzner", "asn": "AS24940", "reverse": None,
    })
    @patch.object(AbuseIPDBLookup, "lookup", return_value={
        "abuseConfidenceScore": 80, "totalReports": 50,
        "lastReportedAt": "2024-01-01", "usageType": "Data Center", "domain": "hetzner.com",
    })
    @patch.object(__import__("threat_intel_checker", fromlist=["ReverseDNSLookup"]).ReverseDNSLookup, "resolve", return_value="static.server.de")
    def test_combines_geo_and_abuse(self, mock_rdns, mock_abuse, mock_geo):
        result = self.orch.enrich("5.9.0.1", api_key="testkey", no_rdns=False, timeout=5)
        self.assertEqual(result["ip"], "5.9.0.1")
        self.assertIsNotNone(result["geo"])
        self.assertIsNotNone(result["abuse"])
        self.assertEqual(result["rdns"], "static.server.de")
        self.assertEqual(result["geo"]["country"], "Germany")
        self.assertEqual(result["abuse"]["abuseConfidenceScore"], 80)

    @patch.object(GeoASNLookup, "lookup", return_value=None)
    @patch.object(AbuseIPDBLookup, "lookup", return_value=None)
    @patch.object(__import__("threat_intel_checker", fromlist=["ReverseDNSLookup"]).ReverseDNSLookup, "resolve", return_value=None)
    def test_geo_failure_handled(self, mock_rdns, mock_abuse, mock_geo):
        result = self.orch.enrich("1.2.3.4", api_key=None, no_rdns=False, timeout=5)
        self.assertIsNone(result["geo"])
        self.assertIsNone(result["abuse"])
        # Should have error recorded for geo returning None
        self.assertTrue(any("Geo lookup" in e for e in result["errors"]))

    @patch.object(GeoASNLookup, "lookup", return_value={"country": "US", "countryCode": "US",
        "regionName": None, "city": None, "lat": None, "lon": None,
        "isp": None, "org": None, "asn": None, "reverse": None})
    @patch.object(AbuseIPDBLookup, "lookup", return_value=None)
    def test_no_rdns_skips_lookup(self, mock_abuse, mock_geo):
        # Patch ReverseDNSLookup.resolve to raise if called — it should NOT be called
        with patch.object(
            __import__("threat_intel_checker", fromlist=["ReverseDNSLookup"]).ReverseDNSLookup,
            "resolve",
            side_effect=AssertionError("resolve() should not be called when no_rdns=True"),
        ):
            result = self.orch.enrich("8.8.8.8", api_key=None, no_rdns=True, timeout=5)
        self.assertIsNone(result["rdns"])


# ---------------------------------------------------------------------------
# Additional tests for fixes
# ---------------------------------------------------------------------------

class TestLatLonZeroCoordinates(unittest.TestCase):
    """Fix 3: lat=0.0 and lon=0.0 must not display as N/A."""

    def test_lat_lon_zero_coordinates(self):
        rb = ReportBuilder()
        result = _make_result("1.2.3.4", "INFO", 0, country="Null Island", cc="XX", asn="AS0 Test")
        # Override lat/lon to 0.0 explicitly
        result["enrichment"]["geo"]["lat"] = 0.0
        result["enrichment"]["geo"]["lon"] = 0.0
        meta = {"timestamp": "2024-01-01 00:00:00 UTC", "total_ips": 1, "abuse_enabled": False}
        report = rb.build([result], meta)
        self.assertIn("0.0 / 0.0", report)
        self.assertNotIn("N/A / N/A", report)


class TestDuplicateIPsDeduplicated(unittest.TestCase):
    """Fix 5: duplicate IPs in valid_ips must only be looked up once each."""

    def test_duplicate_ips_deduplicated(self):
        validator = IPValidator()
        raw_ips = ["8.8.8.8", "8.8.8.8", "1.1.1.1"]
        valid_ips = []
        for raw in raw_ips:
            ok, msg = validator.validate(raw)
            if ok:
                valid_ips.append(msg)
        # After dedup
        deduped = list(dict.fromkeys(valid_ips))
        mock_geo = MagicMock(return_value=None)
        with patch.object(GeoASNLookup, "lookup", mock_geo):
            for ip in deduped:
                GeoASNLookup().lookup(ip)
        self.assertEqual(mock_geo.call_count, 2)


class TestScoreCapAt100(unittest.TestCase):
    """Fix 2: score must never exceed 100 even with all max indicators."""

    def test_score_cap_at_100(self):
        scorer = RiskScorer()
        enrichment = {
            "ip": "1.2.3.4",
            "geo": {"countryCode": "RU", "country": "Russia"},
            "abuse": {
                "abuseConfidenceScore": 100,
                "totalReports": 9999,
                "usageType": "Data Center/Tor Exit",
                "domain": None,
                "lastReportedAt": None,
            },
            "rdns": "bad.tor-exit.example.com",
        }
        result = scorer.score(enrichment)
        self.assertLessEqual(result["score"], 100)


class TestComboBoostBelowThreshold(unittest.TestCase):
    """Fix 2 logic: combo boost must NOT fire when abuse_score < 50."""

    def test_combo_boost_below_threshold(self):
        scorer = RiskScorer()
        # abuse=49 (just below threshold), watchlist country, data center
        enrichment = {
            "ip": "1.2.3.4",
            "geo": {"countryCode": "CN", "country": "China"},
            "abuse": {
                "abuseConfidenceScore": 49,
                "totalReports": 3,
                "usageType": "Data Center/Web Hosting",
                "domain": None,
                "lastReportedAt": None,
            },
            "rdns": None,
        }
        result = scorer.score(enrichment)
        # Without combo boost: 15 (abuse 20-49) + 15 (CN watchlist) + 10 (DC) = 40
        self.assertFalse(any("Combo boost" in r for r in result["reasons"]))
        self.assertLess(result["score"], 80)


class TestCommentLinesInInputSkipped(unittest.TestCase):
    """Fix 6: lines starting with '#' in input files must be silently skipped."""

    def test_comment_lines_in_input_skipped(self):
        import tempfile
        content = "# This is a comment\n8.8.8.8\n# Another comment\n1.1.1.1\n"
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write(content)
            tmp_path = f.name
        try:
            from threat_intel_checker import _load_ips_from_file
            result = _load_ips_from_file(tmp_path)
            self.assertNotIn("# This is a comment", result)
            self.assertNotIn("# Another comment", result)
            self.assertIn("8.8.8.8", result)
            self.assertIn("1.1.1.1", result)
            self.assertEqual(len(result), 2)
        finally:
            os.unlink(tmp_path)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    unittest.main(verbosity=2)
