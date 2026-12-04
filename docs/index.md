# Threat Intelligence Aggregator

Pulls IOCs from 4 free threat feeds, security advisories from 42 RSS sources, and ADGM/UAE regulatory alerts. Deduplicates, scores relevance, caches in SQLite, and exports to STIX 2.1, Sentinel TI, and CSV.

## Features

- **IOC collection** -- URLhaus, ThreatFox, Feodo Tracker, AlienVault OTX
- **RSS digest** -- 42 security news/advisory feeds with relevance scoring
- **Deduplication** -- normalized comparison with tag merging
- **IOC aging** -- confidence decay with configurable half-life
- **Hunt mode** -- search cached IOCs by pattern, type, date range
- **Watch mode** -- continuous re-fetch with new IOC alerting
- **Export** -- STIX 2.1 bundles, Sentinel TI CSV, plain CSV
- **Mock mode** -- fully offline with synthetic data

## Quick links

- [Getting Started](getting-started.md) -- install and fetch your first IOCs
- [Usage](usage.md) -- all CLI subcommands
- [Architecture](architecture.md) -- data flow and storage
- [API Reference](api.md) -- key modules
