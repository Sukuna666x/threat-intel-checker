#!/usr/bin/env python3
"""
threat_intel_checker.py — Single-file CLI for IP threat intelligence enrichment.
Stdlib only (Python 3.8+). No external dependencies.
"""

import argparse
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone


# ---------------------------------------------------------------------------
# IPValidator
# ---------------------------------------------------------------------------

class IPValidator:
    """Validates and classifies IP addresses."""

    def validate(self, ip: str):
        """
        Returns (True, normalized_ip) if valid public IP, else (False, error_msg).
        """
        ip = ip.strip()
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False, f"Invalid IP address format: {ip!r}"

        if self.is_private(ip):
            return False, f"Private/reserved address: {ip}"

        return True, str(addr)

    def is_private(self, ip: str) -> bool:
        """Returns True for private, loopback, link-local, or reserved addresses."""
        ip = ip.strip()
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False

        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_reserved
            or addr.is_multicast
            or addr.is_unspecified
        )


# ---------------------------------------------------------------------------
# GeoASNLookup
# ---------------------------------------------------------------------------

class GeoASNLookup:
    """Geo and ASN enrichment via ip-api.com (free tier, no key required)."""

    FIELDS = "status,message,country,countryCode,regionName,city,lat,lon,isp,org,as,query,reverse"
    BASE_URL = "http://ip-api.com/json/{ip}?fields=" + FIELDS  # free tier: HTTP only

    def lookup(self, ip: str, timeout: int = 5):
        """
        Returns a dict with geo/ASN fields, or None on failure.
        Keys: country, countryCode, regionName, city, lat, lon, isp, org, asn, reverse
        """
        url = self.BASE_URL.format(ip=ip)
        try:
            req = urllib.request.Request(url, headers={"Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
        except (urllib.error.URLError, OSError):
            return None

        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return None

        if data.get("status") != "success":
            return None

        return {
            "country": data.get("country"),
            "countryCode": data.get("countryCode"),
            "regionName": data.get("regionName"),
            "city": data.get("city"),
            "lat": data.get("lat"),
            "lon": data.get("lon"),
            "isp": data.get("isp"),
            "org": data.get("org"),
            "asn": data.get("as"),          # "as" field from API → "asn" key
            "reverse": data.get("reverse"),
        }


# ---------------------------------------------------------------------------
# AbuseIPDBLookup
# ---------------------------------------------------------------------------

class AbuseIPDBLookup:
    """Abuse confidence lookup via AbuseIPDB v2 API."""

    BASE_URL = "https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90&verbose"

    def lookup(self, ip: str, api_key: str, timeout: int = 5):
        """
        Returns a dict with abuse fields, or None when key is absent or on error.
        Keys: abuseConfidenceScore, totalReports, lastReportedAt, usageType, domain
        """
        if not api_key:
            return None

        url = self.BASE_URL.format(ip=ip)
        req = urllib.request.Request(
            url,
            headers={
                "Key": api_key,
                "Accept": "application/json",
            },
        )

        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            if e.code == 401:
                print("AbuseIPDB: Invalid API key", file=sys.stderr)
            elif e.code == 429:
                print("AbuseIPDB: Rate limit exceeded", file=sys.stderr)
            return None
        except (urllib.error.URLError, OSError):
            return None

        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return None

        d = data.get("data", {})
        return {
            "abuseConfidenceScore": d.get("abuseConfidenceScore", 0),
            "totalReports": d.get("totalReports", 0),
            "lastReportedAt": d.get("lastReportedAt"),
            "usageType": d.get("usageType"),
            "domain": d.get("domain"),
        }


# ---------------------------------------------------------------------------
# ReverseDNSLookup
# ---------------------------------------------------------------------------

class ReverseDNSLookup:
    """Resolves PTR records via socket.gethostbyaddr."""

    def resolve(self, ip: str, timeout: int = 3):
        """
        Returns hostname string or None if resolution fails.
        """
        old_timeout = socket.getdefaulttimeout()
        try:
            socket.setdefaulttimeout(timeout)
            hostname, _, _ = socket.gethostbyaddr(ip)
            return hostname
        except (socket.herror, socket.gaierror, OSError):
            return None
        finally:
            socket.setdefaulttimeout(old_timeout)


# ---------------------------------------------------------------------------
# RiskScorer
# ---------------------------------------------------------------------------

WATCHLIST_COUNTRIES = {"CN", "RU", "KP", "IR", "SY", "BY", "CU", "VE", "MM"}


class RiskScorer:
    """Computes a numeric risk score and level from enrichment data."""

    WATCHLIST = WATCHLIST_COUNTRIES

    def score(self, enrichment: dict) -> dict:
        """
        Returns {"level": str, "score": int, "reasons": list[str]}.
        """
        geo = enrichment.get("geo") or {}
        abuse = enrichment.get("abuse") or {}
        rdns = enrichment.get("rdns") or ""

        abuse_score = abuse.get("abuseConfidenceScore", 0) or 0
        total_reports = abuse.get("totalReports", 0) or 0
        usage_type = abuse.get("usageType") or ""
        country_code = geo.get("countryCode") or ""

        points = 0
        reasons = []

        # Abuse confidence score tiers
        if abuse_score >= 90:
            points += 60
            reasons.append(f"Abuse confidence score {abuse_score} (≥90)")
        elif abuse_score >= 70:
            points += 45
            reasons.append(f"Abuse confidence score {abuse_score} (70–89)")
        elif abuse_score >= 50:
            points += 30
            reasons.append(f"Abuse confidence score {abuse_score} (50–69)")
        elif abuse_score >= 20:
            points += 15
            reasons.append(f"Abuse confidence score {abuse_score} (20–49)")
        elif abuse_score >= 1:
            points += 5
            reasons.append(f"Abuse confidence score {abuse_score} (1–19)")

        # Report count tiers
        if total_reports >= 50:
            points += 10
            reasons.append(f"High report count: {total_reports} (≥50)")
        elif total_reports >= 5:
            points += 5
            reasons.append(f"Elevated report count: {total_reports} (5–49)")

        # Watchlist country
        if country_code in self.WATCHLIST:
            points += 15
            reasons.append(f"Country {country_code} on watchlist")

        # Usage type signals
        if "Data Center" in usage_type or "Hosting" in usage_type:
            points += 10
            reasons.append(f"Usage type: {usage_type}")
        if "Tor" in usage_type:
            points += 20
            reasons.append(f"Usage type indicates Tor: {usage_type}")

        # rDNS signals
        rdns_lower = rdns.lower()
        if any(kw in rdns_lower for kw in ("scan", "crawler", "bot", "probe")):
            points += 10
            reasons.append(f"Suspicious rDNS hostname: {rdns}")
        if "tor-exit" in rdns_lower or "exit-node" in rdns_lower:
            points += 15
            reasons.append(f"Tor exit node rDNS: {rdns}")
            points = max(points, 60)  # confirmed Tor exit → minimum HIGH

        # No geo data penalty
        if enrichment.get("geo") is None:
            points += 5
            reasons.append("No geo data available")

        # Combo boost rule
        dc_hosting = "Data Center" in usage_type or "Hosting" in usage_type
        if abuse_score >= 50 and country_code in self.WATCHLIST and dc_hosting:
            points = max(points, 80)
            if "Combo boost: high abuse + watchlist country + data center/hosting" not in reasons:
                reasons.append("Combo boost: high abuse + watchlist country + data center/hosting")

        # Cap at 100
        points = min(points, 100)

        level = self._level(points)
        return {"level": level, "score": points, "reasons": reasons}

    @staticmethod
    def _level(score: int) -> str:
        if score >= 80:
            return "CRITICAL"
        elif score >= 60:
            return "HIGH"
        elif score >= 40:
            return "MEDIUM"
        elif score >= 10:
            return "LOW"
        else:
            return "INFO"


# ---------------------------------------------------------------------------
# EnrichmentOrchestrator
# ---------------------------------------------------------------------------

class EnrichmentOrchestrator:
    """Coordinates all lookups for a single IP address."""

    def __init__(self):
        self._geo = GeoASNLookup()
        self._abuse = AbuseIPDBLookup()
        self._rdns = ReverseDNSLookup()

    def enrich(self, ip: str, api_key=None, no_rdns: bool = False, timeout: int = 5) -> dict:
        """
        Returns:
            {
                "ip": str,
                "geo": dict | None,
                "abuse": dict | None,
                "rdns": str | None,
                "errors": list[str]
            }
        """
        result = {"ip": ip, "geo": None, "abuse": None, "rdns": None, "errors": []}

        # Geo/ASN lookup
        try:
            result["geo"] = self._geo.lookup(ip, timeout=timeout)
            if result["geo"] is None:
                result["errors"].append("Geo lookup returned no data")
        except Exception as exc:
            result["errors"].append(f"Geo lookup error: {exc}")

        # AbuseIPDB lookup
        try:
            result["abuse"] = self._abuse.lookup(ip, api_key=api_key or "", timeout=timeout)
        except Exception as exc:
            result["errors"].append(f"AbuseIPDB lookup error: {exc}")

        # Reverse DNS lookup
        if not no_rdns:
            try:
                result["rdns"] = self._rdns.resolve(ip, timeout=min(timeout, 3))
            except Exception as exc:
                result["errors"].append(f"rDNS lookup error: {exc}")

        return result


# ---------------------------------------------------------------------------
# ReportBuilder
# ---------------------------------------------------------------------------

LEVEL_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🟢",
    "INFO": "⚪",
}

LEVEL_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

RISK_REFERENCE = [
    ("CRITICAL", "80–100", "Abuse score ≥90, OR (abuse≥50 + watchlist + DC/Hosting), OR combined high signals"),
    ("HIGH",     "60–79",  "Abuse score 70–89, or multiple moderately-high signals"),
    ("MEDIUM",   "40–59",  "Abuse score 50–69 or watchlist country with other signals"),
    ("LOW",      "10–39",  "Minor abuse history or elevated report count alone"),
    ("INFO",     "0–9",    "No significant indicators found"),
]


class ReportBuilder:
    """Builds the 4-section Markdown (or JSON) report from enriched results."""

    def build(self, results: list, meta: dict) -> str:
        """
        results: [{"enrichment": dict, "risk": dict}, ...]
        meta: {"timestamp": str, "total_ips": int, "abuse_enabled": bool}
        Returns a Markdown string.
        """
        lines = []

        # ------------------------------------------------------------------
        # Section 1 — Summary
        # ------------------------------------------------------------------
        lines.append("# Threat Intelligence Report")
        lines.append(
            f"**Generated:** {meta['timestamp']}  \n"
            f"**IPs Analyzed:** {meta['total_ips']} | "
            f"**With Findings:** {self._count_with_findings(results)} | "
            f"**AbuseIPDB:** {'Enabled' if meta['abuse_enabled'] else 'Disabled'}"
        )
        lines.append("")
        lines.append("## Summary")
        lines.append("")

        # Risk-level count table
        level_counts = {lvl: 0 for lvl in LEVEL_ORDER}
        for r in results:
            lvl = r["risk"]["level"]
            level_counts[lvl] = level_counts.get(lvl, 0) + 1

        lines.append("| Risk Level | Count |")
        lines.append("|---|---|")
        for lvl in LEVEL_ORDER:
            emoji = LEVEL_EMOJI.get(lvl, "")
            lines.append(f"| {emoji} {lvl} | {level_counts[lvl]} |")
        lines.append("")

        # Overview table
        lines.append("| IP | Country | ISP | Risk | Abuse Score |")
        lines.append("|---|---|---|---|---|")
        for r in results:
            e = r["enrichment"]
            risk = r["risk"]
            geo = e.get("geo") or {}
            abuse = e.get("abuse") or {}
            country = geo.get("country") or "N/A"
            cc = geo.get("countryCode") or ""
            country_str = f"{country} ({cc})" if cc else country
            asn = geo.get("asn") or "N/A"
            score_val = abuse.get("abuseConfidenceScore", "N/A")
            lines.append(
                f"| {e['ip']} | {country_str} | {asn} | {risk['level']} | {score_val} |"
            )
        lines.append("")

        # ------------------------------------------------------------------
        # Section 2 — Detailed Findings
        # ------------------------------------------------------------------
        lines.append("## Detailed Findings")
        lines.append("")

        for r in results:
            e = r["enrichment"]
            risk = r["risk"]
            geo = e.get("geo") or {}
            abuse = e.get("abuse") or {}

            lines.append(f"### {e['ip']} — {risk['level']} (Score: {risk['score']})")
            lines.append("")
            lines.append("| Field | Value |")
            lines.append("|---|---|")

            # Geo fields
            lines.append(f"| Country | {geo.get('country') or 'N/A'} ({geo.get('countryCode') or ''}) |")
            lines.append(f"| Region | {geo.get('regionName') or 'N/A'} |")
            lines.append(f"| City | {geo.get('city') or 'N/A'} |")
            lat = geo.get('lat')
            lon = geo.get('lon')
            coord_str = f"{lat} / {lon}" if lat is not None and lon is not None else 'N/A'
            lines.append(f"| Lat/Lon | {coord_str} |")
            lines.append(f"| ISP | {geo.get('isp') or 'N/A'} |")
            lines.append(f"| Org | {geo.get('org') or 'N/A'} |")
            lines.append(f"| ASN | {geo.get('asn') or 'N/A'} |")

            # Abuse fields
            lines.append(f"| Abuse Score | {abuse.get('abuseConfidenceScore', 'N/A')} |")
            lines.append(f"| Total Reports | {abuse.get('totalReports', 'N/A')} |")
            lines.append(f"| Last Reported | {abuse.get('lastReportedAt') or 'N/A'} |")
            lines.append(f"| Usage Type | {abuse.get('usageType') or 'N/A'} |")
            lines.append(f"| Domain | {abuse.get('domain') or 'N/A'} |")

            # rDNS
            lines.append(f"| rDNS | {e.get('rdns') or 'N/A'} |")

            lines.append("")
            lines.append("**Risk Reasons:**")
            for reason in risk.get("reasons", []):
                lines.append(f"- {reason}")
            if not risk.get("reasons"):
                lines.append("- No significant risk indicators found")
            lines.append("")

        # ------------------------------------------------------------------
        # Section 3 — Risk Reference
        # ------------------------------------------------------------------
        lines.append("## Risk Reference")
        lines.append("")
        lines.append("| Level | Score Range | Trigger Conditions |")
        lines.append("|---|---|---|")
        for lvl, score_range, triggers in RISK_REFERENCE:
            lines.append(f"| {lvl} | {score_range} | {triggers} |")
        lines.append("")

        # ------------------------------------------------------------------
        # Section 4 — Follow-up Checklist
        # ------------------------------------------------------------------
        lines.append("## Follow-up Checklist")
        lines.append("")

        for r in results:
            e = r["enrichment"]
            risk = r["risk"]
            ip = e["ip"]
            lvl = risk["level"]

            if lvl == "CRITICAL":
                lines.append(f"- [ ] Block {ip} at perimeter firewall")
                lines.append(f"- [ ] Investigate logs for {ip} in last 30 days")
                lines.append(f"- [ ] Create incident ticket for {ip}")
            elif lvl == "HIGH":
                lines.append(f"- [ ] Block {ip} at perimeter firewall")
                lines.append(f"- [ ] Investigate logs for {ip}")
            elif lvl == "MEDIUM":
                lines.append(f"- [ ] Review {ip} traffic in SIEM")
            elif lvl == "LOW":
                lines.append(f"- [ ] Monitor {ip} for 7 days")
            else:  # INFO
                lines.append(f"- [ ] Verify {ip} is expected traffic")

        lines.append("")
        return "\n".join(lines)

    @staticmethod
    def _count_with_findings(results: list) -> int:
        """Count IPs with risk level HIGH or CRITICAL."""
        return sum(1 for r in results if r["risk"]["level"] in ("HIGH", "CRITICAL"))


# ---------------------------------------------------------------------------
# CLI helpers
# ---------------------------------------------------------------------------

def _level_to_int(level: str) -> int:
    order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    return order.get(level, 0)


def _format_live_line(enrichment: dict, risk: dict) -> str:
    """Single-line terminal output per IP during processing."""
    ip = enrichment["ip"]
    geo = enrichment.get("geo") or {}
    abuse = enrichment.get("abuse") or {}

    level = risk["level"]
    score = risk["score"]

    country = geo.get("country") or "Unknown"
    city = geo.get("city") or ""
    location = f"{country}/{city}" if city else country

    asn = geo.get("asn") or ""
    isp = geo.get("isp") or ""
    org_str = f"{isp} ({asn})" if asn else isp or "Unknown"

    level_padded = f"{level:<8}"
    return f"[{level_padded}] {ip:<18}  {location:<25}  {org_str:<35}  Score: {score}"


def _build_argparser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threat_intel_checker",
        description="IP threat intelligence enrichment CLI",
    )

    ip_group = parser.add_mutually_exclusive_group(required=True)
    ip_group.add_argument("--ips", nargs="+", metavar="IP", help="One or more IP addresses")
    ip_group.add_argument("--input-file", metavar="FILE", help="File with one IP per line")

    parser.add_argument("--api-key", metavar="KEY", help="AbuseIPDB API key")
    parser.add_argument("--output", metavar="FILE", help="Output file (default: stdout)")
    parser.add_argument(
        "--format",
        choices=["markdown", "json"],
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument(
        "--min-risk",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        default="INFO",
        help="Minimum risk level to include in report (default: INFO)",
    )
    parser.add_argument("--no-rdns", action="store_true", help="Skip reverse DNS lookup")
    parser.add_argument(
        "--timeout",
        type=int,
        default=5,
        metavar="SECONDS",
        help="Network timeout in seconds (default: 5)",
    )
    return parser


def _load_ips_from_file(path: str) -> list:
    try:
        with open(path, "r") as fh:
            return [
                line.strip()
                for line in fh
                if line.strip() and not line.strip().startswith("#")
            ]
    except OSError as exc:
        print(f"Error reading input file: {exc}", file=sys.stderr)
        sys.exit(1)


def main():
    parser = _build_argparser()
    args = parser.parse_args()

    # Resolve API key: CLI arg takes precedence, then env var
    if args.api_key is None:
        args.api_key = os.environ.get("ABUSEIPDB_API_KEY")

    # Collect IPs
    if args.ips:
        raw_ips = args.ips
    else:
        raw_ips = _load_ips_from_file(args.input_file)

    if not raw_ips:
        print("No IP addresses provided.", file=sys.stderr)
        sys.exit(1)

    # Validate IPs
    validator = IPValidator()
    valid_ips = []
    for raw in raw_ips:
        ok, msg = validator.validate(raw)
        if ok:
            valid_ips.append(msg)
        else:
            print(f"Skipping {raw!r}: {msg}", file=sys.stderr)

    if not valid_ips:
        print("No valid public IPs to process.", file=sys.stderr)
        sys.exit(1)

    # Deduplicate while preserving order
    valid_ips = list(dict.fromkeys(valid_ips))

    # Enrich each IP
    orchestrator = EnrichmentOrchestrator()
    scorer = RiskScorer()
    min_level_int = _level_to_int(args.min_risk)

    all_results = []
    for ip in valid_ips:
        enrichment = orchestrator.enrich(
            ip,
            api_key=args.api_key,
            no_rdns=args.no_rdns,
            timeout=args.timeout,
        )
        risk = scorer.score(enrichment)

        # Live terminal line
        print(_format_live_line(enrichment, risk), file=sys.stderr)

        all_results.append({"enrichment": enrichment, "risk": risk})

    # Apply min-risk filter
    filtered = [
        r for r in all_results
        if _level_to_int(r["risk"]["level"]) >= min_level_int
    ]

    # Build output
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    meta = {
        "timestamp": timestamp,
        "total_ips": len(valid_ips),
        "abuse_enabled": bool(args.api_key),
    }

    if args.format == "json":
        output_str = json.dumps(
            {"meta": meta, "results": filtered},
            indent=2,
            default=str,
        )
    else:
        builder = ReportBuilder()
        output_str = builder.build(filtered, meta)

    # Write output
    if args.output:
        try:
            with open(args.output, "w") as fh:
                fh.write(output_str)
            print(f"\nReport written to {args.output}", file=sys.stderr)
        except OSError as exc:
            print(f"Error writing output file: {exc}", file=sys.stderr)
            sys.exit(1)
    else:
        print(output_str)


if __name__ == "__main__":
    main()
