# Threat Intelligence Aggregator

[![CI](https://github.com/rumaiiis/threat-intel-aggregator/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/threat-intel-aggregator/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square) ![License](https://img.shields.io/badge/license-MIT-green?style=flat-square) [![Docs](https://img.shields.io/badge/docs-mkdocs-blue?style=flat-square)](https://rumaiiis.github.io/threat-intel-aggregator)
[![CodeQL](https://github.com/rumaiiis/threat-intel-aggregator/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/threat-intel-aggregator/actions/workflows/codeql.yml)

Pulls IOCs from 4 free threat feeds, security advisories from 42 RSS sources, and ADGM/UAE regulatory alerts. Deduplicates everything, scores relevance, caches in SQLite, and spits out weekly digests, IOC exports (STIX 2.1, Sentinel TI, CSV), and overlap analysis.

No API keys required for the core feeds. Works fully offline in mock mode.

## Why

I got tired of checking the same feeds manually every week and copy-pasting IOCs into spreadsheets. Half the indicators overlap between feeds, stale data piles up, and there's no easy way to see which sources actually add unique value. So I built this.

## Install

```bash
git clone https://github.com/rumaiiis/threat-intel-aggregator.git
cd threat-intel-aggregator
pip install -e .
```

## Usage

### IOC collection

```bash
# try it out with synthetic data first
ti-aggregator --mock fetch

# pull from live feeds
ti-aggregator fetch
ti-aggregator fetch --feed urlhaus

# see what you've got
ti-aggregator stats
```

### Export

```bash
# STIX 2.1 bundle
ti-aggregator export --format stix -o ./output

# Microsoft Sentinel threat intelligence CSV
ti-aggregator export --format sentinel -o ./output

# plain CSV
ti-aggregator export --format csv -o ./output
```

## Sample output

```text
$ ti-aggregator --mock fetch
[+] Fetching URLhaus...        142 indicators (38 new, 104 deduped)
[+] Fetching ThreatFox...      89 indicators (52 new, 37 deduped)
[+] Fetching Feodo Tracker...  67 indicators (67 new)
[+] Fetching OTX...            203 indicators (91 new, 112 deduped)
[*] Total: 501 indicators fetched, 248 unique after dedup

$ ti-aggregator stats
    IOC Summary (SQLite cache):
    ───────────────────────────
    Total indicators    248
    IPv4 addresses       94
    Domains              61
    URLs                 58
    Hashes (SHA-256)     35

    By feed:
    URLhaus             38   (15.3%)
    ThreatFox           52   (21.0%)
    Feodo Tracker       67   (27.0%)
    AlienVault OTX      91   (36.7%)

    Freshness:
    Last 24h            187  (75.4%)
    Last 7d             248  (100%)
    Stale (30d+)          0  (0%)

$ ti-aggregator hunt --type ipv4 --confidence 80
[+] 12 results (confidence >= 80):
    198.51.100.23   confidence:95  feed:feodo    tags:[c2,emotet]
    203.0.113.44    confidence:88  feed:otx      tags:[scanner]
    198.51.100.112  confidence:85  feed:threatfox tags:[rat,asyncrat]
    ... (9 more)
```

HTML report saved to `output/report.html` with type distribution charts, feed overlap matrix, freshness breakdown, and top malware families.

### Feed overlap analysis

```bash
ti-aggregator overlap
```

Shows shared and unique indicators between each feed pair. Useful for deciding whether a feed is worth keeping.

### RSS advisories + weekly digest

```bash
# fetch from all 42 RSS feeds + ADGM advisories
ti-aggregator rss-fetch

# fetch and generate digest in one step
ti-aggregator digest --fetch -o ./output

# html only, last 14 days, skip ADGM
ti-aggregator digest --fetch --days 14 --format html --no-adgm -o ./output
```

The digest splits articles into three sections:
- **Threat Landscape** -- vendor advisories, CVEs, active exploits, campaigns, ADGM/UAE alerts
- **AI Threat Landscape** -- prompt injection, model poisoning, adversarial ML, AI supply chain
- **AI SOC** -- agentic SOC operations, autonomous triage, AI-driven detection

### HTML IOC report

```bash
ti-aggregator report -o ./output
```

Generates a report with type distribution, feed overlap matrix, freshness breakdown, and top malware families.

## Architecture

```
IOC Feeds (URLhaus, ThreatFox, Feodo, OTX)
    └──> Fetcher ──> Deduplicator ──> SQLite Cache
                                        ├── STIX 2.1 / Sentinel TI / CSV export
                                        ├── Overlap analyzer
                                        ├── Enricher (VT / AbuseIPDB, optional)
                                        └── HTML IOC report

RSS Feeds (42 sources) + ADGM Scraper
    └──> Scorer + Classifier ──> Article Dedup ──> SQLite
                                                     └── Digest Generator ──> HTML / Text
```

## IOC feeds

| Feed | Auth | IOC types |
|------|------|-----------|
| URLhaus | None | URLs |
| ThreatFox | None | Hashes, domains, URLs, IPs |
| Feodo Tracker | None | IPv4 (C2 servers) |
| AlienVault OTX | Free API key | IPs, domains, URLs, hashes |

## RSS sources (42)

**PSIRT/Advisories:** Microsoft MSRC, Cisco PSIRT, Fortinet PSIRT, Palo Alto, VMware, Ubuntu, Red Hat

**Vendor Research:** CrowdStrike, Mandiant, Cisco Talos, Check Point, Trend Micro, ESET, Rapid7, Tenable, Qualys, Huntress, Wiz

**News:** BleepingComputer, The Hacker News, Dark Reading, KrebsOnSecurity, CyberScoop, Help Net Security, Cybersecurity News

**Government:** NCSC UK, NIST Cybersecurity Insights, ADGM/UAE Cyber Security Council

**AI Security:** Intezer, Dropzone AI, Torq, Radiant Security, Hugging Face, Trail of Bits

**Exploit/Vuln:** Exploit-DB, Vulners, FortiGuard Threat Signal, FortiGuard IR

**Platform:** Google Security Blog, Microsoft Security Blog, OWASP

## Enrichment (optional)

```bash
export VT_API_KEY="your-key"
export ABUSEIPDB_API_KEY="your-key"
export OTX_API_KEY="your-key"
```

Everything works without keys. Enrichment adds VT detection counts and AbuseIPDB confidence scores when available.

## Export formats

**STIX 2.1** -- standard indicator patterns (`[ipv4-addr:value = '...']`, `[url:value = '...']`, etc.)

**Sentinel TI CSV** -- ready for Microsoft Sentinel threat intelligence upload (IndicatorType, IndicatorValue, ExpirationDateTime, Severity, Confidence)

**Plain CSV** -- type, value, source, first_seen, last_seen, tags, confidence, threat_type, malware_family

## How dedup works

Indicators are normalised (lowercase, strip trailing slashes, remove leading zeros from IPs) before comparison. On upsert, tags merge, confidence takes the highest value, and first/last seen timestamps are updated. Articles dedup by URL, CVE overlap, and Jaccard title similarity.

## Limitations

- Fetches snapshots, not real-time streams. Run on a cron schedule for continuous collection.
- Free feed APIs can change format or rate limits without notice.
- VT free tier is 4 req/min. The enricher adds delays but doesn't track quota across runs.
- SQLite single-writer. Run one instance at a time.

## Roadmap

- [x] URLhaus, ThreatFox, Feodo Tracker, OTX connectors
- [x] SQLite cache with dedup and freshness tracking
- [x] STIX 2.1, Sentinel TI, CSV export
- [x] 42 RSS feeds with relevance scoring
- [x] ADGM/UAE advisory scraper
- [x] Weekly threat digest (HTML + text)
- [x] Feed overlap analysis
- [ ] PhishTank, OpenPhish, C2IntelFeeds
- [ ] Built-in cron scheduler
- [ ] TAXII 2.1 server mode
- [ ] Indicator aging and auto-expiry
- [ ] MISP bidirectional sync

## See also

- [phish-analyzer](https://github.com/rumaiiis/phish-analyzer) -- phishing email triage and IOC extraction
- [yara-forge](https://github.com/rumaiiis/yara-forge) -- YARA rule development workbench
- [security-toolkit-demo](https://github.com/rumaiiis/security-toolkit-demo) -- integration demos showing these tools working together

## Author

**Rumais PP** -- Detection Engineer & Incident Responder -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
