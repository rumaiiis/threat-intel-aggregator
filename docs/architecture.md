# Architecture

## Data flow

```
IOC Feeds (URLhaus, ThreatFox, Feodo, OTX)
    +---> Fetcher ---> Deduplicator ---> SQLite Cache
                                           |-- STIX 2.1 / Sentinel TI / CSV export
                                           |-- Overlap analyzer
                                           |-- IOC aging (confidence decay)
                                           |-- Hunt (pattern search)
                                           +-- HTML IOC report

RSS Feeds (42 sources) + ADGM Scraper
    +---> Scorer + Classifier ---> Article Dedup ---> SQLite
                                                        +-- Digest Generator ---> HTML / Text
```

## Deduplication

Indicators are normalized (lowercase, strip trailing slashes, remove leading zeros from IPs) before comparison. On upsert, tags merge, confidence takes the highest value, and first/last seen timestamps are updated.

## IOC aging

Confidence decays exponentially over time with configurable half-life per IOC type. Older IOCs score lower in hunt results and exports.

## Storage

SQLite database with two main tables: `indicators` for IOCs and `articles` for RSS items. Dedup keys are normalized indicator values and article URLs.
