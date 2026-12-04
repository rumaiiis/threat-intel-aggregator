# Changelog

## 0.3.0

- ADGM/UAE Cyber Security Council advisory scraper with PDF download
- 42 RSS feed sources with relevance scoring and article classification
- Weekly threat digest generation in HTML and plain text
- Feed overlap analysis showing shared and unique indicators per feed pair
- Demo mode with synthetic data for testing without API keys
- Inline SVG charts in HTML reports (type distribution, freshness, overlap)
- 167 tests passing

## 0.2.0

- RSS advisory aggregation from vendor blogs and security feeds
- Article deduplication by URL, CVE overlap, and title similarity
- Relevance scoring algorithm (keyword matching, CVE presence, recency)
- SQLite caching for articles with section classification
- Three digest sections: Threat Landscape, AI Threats, AI SOC

## 0.1.0

- Initial release
- URLhaus, ThreatFox, Feodo Tracker, AlienVault OTX connectors
- IOC deduplication with value normalization
- Freshness tracking (24h, 7d, 30d buckets)
- STIX 2.1, Microsoft Sentinel TI CSV, and plain CSV export
- Optional VirusTotal and AbuseIPDB enrichment
- HTML summary report with dark theme
