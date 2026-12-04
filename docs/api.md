# API Reference

## Core modules

### `fetcher.py`

Pulls IOCs from configured feeds. Each feed has a parser that normalizes output to `Indicator` objects.

### `dedup.py`

Normalizes and deduplicates indicators. Handles URL normalization, IP zero-stripping, and tag merging on upsert.

### `aging.py`

Exponential confidence decay with configurable half-life.

- `decay_confidence(indicator, half_life_days)` -- compute current confidence
- Default half-lives: IP 30 days, domain 60 days, URL 14 days, hash 90 days

### `hunt.py`

Search cached IOCs by regex pattern, type, date range, and minimum confidence.

### `exporter.py`

Export to STIX 2.1, Microsoft Sentinel TI CSV, and plain CSV formats.

### `rss_fetcher.py`

Fetches and scores articles from 42 RSS sources. Classifies into threat landscape, AI security, and SOC operations categories.

### `digest.py`

Generates weekly HTML/text digests from scored articles.

### `reporter.py`

HTML report with type distribution, feed overlap matrix, freshness breakdown, and top malware families.
