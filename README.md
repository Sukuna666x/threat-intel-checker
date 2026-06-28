# threat-intel-checker

SOC-Enrichment-Tool für verdächtige IPs — natürlicher nächster Schritt nach `log-analyzer`.

## Agent-Pipeline

```
[Collector] → [Enricher] → [RiskScorer] → [ReportWriter]
```

| Stage | Aufgabe |
|---|---|
| **Collector** | IPs aus Args / Datei / stdin einlesen, deduplizieren, validieren |
| **Enricher** | Geolocation, ASN, ISP, Reverse-DNS, (optional) AbuseIPDB-Score |
| **RiskScorer** | Severity-Einstufung anhand ISP-Typ, Abuse-Score, Hosting-Range |
| **ReportWriter** | Live-Output + SOC-Markdown-Report |

## Usage

```bash
# Einzelne IPs
python check.py 185.220.101.45 198.51.100.1

# Aus Datei (eine IP pro Zeile)
python check.py --file ips.txt

# Mit AbuseIPDB (optional)
python check.py --file ips.txt --abuseipdb-key YOUR_KEY

# Report in Datei
python check.py --file ips.txt --report report.md
```

## Was wird geprüft

- **Geolocation** — Land, Stadt, Region (ip-api.com, kein Key nötig)
- **ASN / ISP** — Organisation, Autonomous System Number
- **Hosting-Flag** — bekannte Cloud/Hosting-Ranges (oft für Angriffe missbraucht)
- **Reverse DNS** — Hostname zur IP
- **AbuseIPDB** — Confidence Score 0–100 (optional, kostenloser API-Key)

## Risk-Einstufung

| Severity | Kriterium |
|---|---|
| CRITICAL | AbuseIPDB Score ≥ 80 |
| HIGH | Score 50–79 oder Hosting-Range + bekannter Scanner-ISP |
| MEDIUM | Hosting/VPN-Range ohne Abuse-Daten |
| LOW | Residential IP, kein bekannter Missbrauch |
| INFO | Nicht auflösbar / Private IP |

## Workflow-Integration

```bash
# 1. Log-Analyzer findet verdächtige IPs
python ../log-analyzer/analyze.py auth.log --report log-report.md

# 2. IPs extrahieren und enrichen
grep -oP '\d+\.\d+\.\d+\.\d+' log-report.md | sort -u > ips.txt
python check.py --file ips.txt --report enriched-report.md
```

## Tests

```bash
python -m unittest tests/test_check.py -v
```

## Requirements

Python 3.8+ — Standard Library only (urllib, socket, json, argparse, re).  
AbuseIPDB optional: kostenloser Key auf https://www.abuseipdb.com/register
