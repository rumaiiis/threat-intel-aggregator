# Threat Intelligence Aggregator

[![CI](https://github.com/rumaiiis/threat-intel-aggregator/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/threat-intel-aggregator/actions/workflows/ci.yml)

> **Status:** v0.3.0 -- IOC feeds, RSS advisory aggregation, ADGM/UAE advisory scraping, weekly threat digest, 167 tests passing

Aggregate IOCs from free threat intelligence feeds, security advisories from 42 vendor RSS feeds, and ADGM/UAE Cyber Security Council alerts. Deduplicate, score by relevance, classify into threat categories, cache in SQLite, and generate weekly threat landscape digests in HTML and plain text. Export IOC lists as STIX 2.1, Microsoft Sentinel TI format, or plain CSV.

## Overview

Security operations teams subscribe to multiple threat intelligence feeds and vendor advisories, but managing them manually leads to duplicate indicators, stale data, missed advisories, and no visibility into which feeds actually overlap. This tool automates:

1. **IOC collection** from free public feeds with deduplication, freshness tracking, and SIEM-ready export
2. **RSS advisory aggregation** from 42 security vendor blogs and advisory feeds with relevance scoring
3. **ADGM/UAE advisory scraping** with PDF download, text extraction, and CVE correlation
4. **Weekly threat digest generation** with articles classified into Threat Landscape, AI Threats, and AI SOC categories

## Features

### IOC Aggregation
- Pull IOCs from free public feeds (URLhaus, ThreatFox, Feodo Tracker, AlienVault OTX)
- SQLite cache with upsert logic (merge tags, track first/last seen, keep highest confidence)
- Deduplication engine with value normalisation (case, trailing slashes, leading zeros)
- Feed overlap analysis showing shared and unique indicators per feed pair
- Freshness tracking: indicators bucketed by age (24h, 7d, 30d, older)
- Export to STIX 2.1 bundle, Microsoft Sentinel TI CSV, or plain CSV
- Optional enrichment via VirusTotal and AbuseIPDB (API keys as environment variables)
- Dark-themed HTML summary report with type distribution, overlap matrix, and top malware families

### RSS Advisory Aggregation
- 42 preconfigured security vendor RSS feeds (see full list below)
- ADGM/UAE Cyber Security Council advisory scraper (HTML parsing, PDF download, text extraction)
- Automatic relevance scoring: CVEs, advisories, exploits rank high; marketing and noise rank low
- CVE extraction from article titles and bodies
- Deduplication by URL, CVE overlap, and title similarity (Jaccard)
- Article classification: normal security, AI threats, AI SOC
- SQLite-backed article storage with date range and section filters

### Weekly Threat Digest
- Automated digest generation from stored articles
- Three sections: Threat Landscape, AI Threat Landscape, AI SOC
- Output as HTML (dark-themed) and/or plain text
- Numbered entries with source attribution and reference links
- Configurable reporting period and minimum relevance score
- Mock feed mode for testing and demonstration without network access

## Architecture

```mermaid
graph TD
    subgraph "IOC Feeds"
        A1[URLhaus] --> F[Fetcher]
        A2[ThreatFox] --> F
        A3[Feodo Tracker] --> F
        A4[OTX] --> F
        A5[Mock Feed] --> F
    end

    subgraph "RSS Feeds (42)"
        R1[Vendor Advisories] --> RC[RSS Collector]
        R2[Security Blogs] --> RC
        R3[PSIRT Feeds] --> RC
        R4[Research Blogs] --> RC
    end

    subgraph "Regional Advisories"
        G1[ADGM/UAE CSC] --> GC[ADGM Collector]
    end

    F --> D[Deduplicator]
    D --> S[(SQLite Cache)]
    S --> E[Enricher<br/>VT / AbuseIPDB]
    S --> X1[STIX 2.1 Export]
    S --> X2[Sentinel TI CSV]
    S --> X3[Plain CSV]
    S --> OV[Overlap Analyzer]
    S --> RPT[HTML IOC Report]

    RC --> SC[Scorer + Classifier]
    GC --> SC
    SC --> AD[Article Dedup]
    AD --> S
    S --> DG[Digest Generator]
    DG --> DH[HTML Digest]
    DG --> DT[Text Digest]
```

## Supported Feeds

### IOC Feeds

| Feed | URL | API Key | IOC Types | License |
| --- | --- | --- | --- | --- |
| URLhaus | urlhaus.abuse.ch | Not required | URLs | CC0 1.0 |
| ThreatFox | threatfox.abuse.ch | Not required | Hashes, domains, URLs, IPs | CC0 1.0 |
| Feodo Tracker | feodotracker.abuse.ch | Not required | IPv4 (C2) | CC0 1.0 |
| AlienVault OTX | otx.alienvault.com | Required (OTX_API_KEY) | IPs, domains, URLs, hashes | MIT |

### RSS Advisory Feeds (42 sources)

Vendor advisories and security research blogs aggregated for the weekly digest:

| Category | Sources |
| --- | --- |
| **PSIRT / Advisories** | Microsoft MSRC, Cisco PSIRT, Fortinet PSIRT, Palo Alto, VMware, Ubuntu, Red Hat |
| **Vendor Research** | CrowdStrike, Mandiant, Cisco Talos, Check Point, Trend Micro, ESET, Rapid7, Tenable, Qualys, Huntress, Wiz |
| **News / Analysis** | BleepingComputer, The Hacker News, Dark Reading, KrebsOnSecurity, CyberScoop, Help Net Security, Cybersecurity News |
| **Government** | NCSC UK, NIST Cybersecurity Insights, ADGM/UAE Cyber Security Council |
| **AI Security** | Intezer, Dropzone AI, Torq, Radiant Security, Hugging Face, Trail of Bits |
| **Exploit / Vuln** | Exploit-DB, Vulners, FortiGuard Threat Signal, FortiGuard IR |
| **Platform** | Google Security Blog, Microsoft Security Blog, OWASP |

## Installation

```bash
git clone https://github.com/rumaiiis/threat-intel-aggregator.git
cd threat-intel-aggregator
pip install -e .
```

## Usage

### Fetch indicators (mock mode for demo)

```bash
ti-aggregator --mock fetch
```

### Fetch from live feeds

```bash
ti-aggregator fetch
ti-aggregator fetch --feed urlhaus
```

### View statistics

```bash
ti-aggregator stats
```

Sample output:

```
Total indicators: 20
Unique (type+value): 20

Feed                    Count
------------------------------
mock                       20

Feed            Total    24h     7d    30d  Older
--------------------------------------------------
mock               20     20      0      0      0
```

### Export indicators

```bash
ti-aggregator export --format stix -o ./output
ti-aggregator export --format sentinel -o ./output
ti-aggregator export --format csv -o ./output
```

### Feed overlap analysis

```bash
ti-aggregator overlap
```

Sample output:

```
Feed A          Feed B           Shared    Overlap   Unique A   Unique B
----------------------------------------------------------------------
mock            mock-b                3      13.6%         17          2
```

### Generate HTML report

```bash
ti-aggregator report -o ./output
```

### Fetch RSS security advisories and UAE/ADGM alerts

```bash
# Fetch from all 42 RSS feeds + ADGM advisories (last 7 days)
ti-aggregator rss-fetch

# Fetch with custom lookback period and relevance threshold
ti-aggregator rss-fetch --days 14 --min-score 5

# Skip ADGM scraping (RSS only)
ti-aggregator rss-fetch --no-adgm
```

### Generate weekly threat digest

```bash
# Generate from cached articles
ti-aggregator digest -o ./output

# Fetch fresh articles (RSS + ADGM) and generate in one step
ti-aggregator digest --fetch -o ./output

# HTML only, last 14 days, no ADGM
ti-aggregator digest --fetch --days 14 --format html --no-adgm -o ./output
```

Sample digest sections:
- **Threat Landscape** -- vendor advisories, CVEs, active exploits, campaigns, UAE/ADGM alerts
- **AI Threat Landscape** -- prompt injection, model poisoning, adversarial ML, AI supply chain
- **AI SOC** -- agentic SOC operations, autonomous triage, AI-driven detection

### Clear cache

```bash
ti-aggregator clear --feed urlhaus
ti-aggregator clear --articles
ti-aggregator clear --all
```

## Export Formats

### STIX 2.1

Standard STIX 2.1 bundle with proper indicator patterns:

- IPv4: `[ipv4-addr:value = '...']`
- Domain: `[domain-name:value = '...']`
- URL: `[url:value = '...']`
- SHA-256: `[file:hashes.'SHA-256' = '...']`

### Sentinel TI CSV

CSV format compatible with Microsoft Sentinel threat intelligence upload, with columns for IndicatorType, IndicatorValue, ExpirationDateTime, Severity, and Confidence.

### Plain CSV

Simple CSV with columns: type, value, source, first_seen, last_seen, tags, confidence, threat_type, malware_family.

## Enrichment

Optional API-based enrichment. Set environment variables to enable:

```bash
export VT_API_KEY="your-virustotal-api-key"
export ABUSEIPDB_API_KEY="your-abuseipdb-api-key"
export OTX_API_KEY="your-otx-api-key"
```

The tool works fully offline without any API keys. Enrichment adds detection counts and abuse scores when keys are available.

## Limitations

1. **No real-time streaming.** The tool fetches snapshots from feed APIs. For continuous ingestion, run `fetch` on a schedule (cron or similar).

2. **Feed API changes.** Free feeds may change their API format or rate limits without notice. The connectors handle common errors but may need updates if APIs change significantly.

3. **OTX requires signup.** The AlienVault OTX feed needs a free API key from otx.alienvault.com. The other three feeds need no authentication.

4. **Enrichment rate limits.** VirusTotal free tier allows 4 requests per minute. The enricher adds delays between calls but does not track quota across runs.

5. **SQLite single-writer.** The SQLite cache does not support concurrent writes from multiple processes. Run one instance at a time.

## Roadmap

- [x] Feed connectors for URLhaus, ThreatFox, Feodo Tracker, OTX
- [x] SQLite cache with upsert and freshness tracking
- [x] Deduplication with value normalisation
- [x] Feed overlap analysis
- [x] STIX 2.1, Sentinel TI, and CSV export
- [x] HTML summary report
- [x] RSS advisory aggregation (42 security feeds)
- [x] ADGM/UAE Cyber Security Council advisory scraper
- [x] Relevance scoring and article classification
- [x] Weekly threat landscape digest (HTML + text)
- [ ] Additional IOC feeds (PhishTank, OpenPhish, C2IntelFeeds)
- [ ] Scheduled fetch with built-in cron support
- [ ] TAXII 2.1 server mode for downstream consumers
- [ ] Indicator aging and automatic expiry
- [ ] MISP integration for bidirectional sync
- [ ] Email delivery for weekly digests
- [ ] WordPress/CMS push for digest publishing

## Tech Stack

Python, SQLite, requests, Jinja2, STIX 2.1

## Author

**Rumais PP** -- Cyber Threat Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
