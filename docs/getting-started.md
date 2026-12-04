# Getting Started

## Installation

```bash
git clone https://github.com/rumaiiis/threat-intel-aggregator.git
cd threat-intel-aggregator
pip install -e .
```

No API keys required for core feeds. Optional keys for enrichment (VT, AbuseIPDB, OTX).

## First run

```bash
# synthetic data first
ti-aggregator --mock fetch

# check what you got
ti-aggregator stats

# export to STIX
ti-aggregator export --format stix -o ./output
```

## Live feeds

```bash
ti-aggregator fetch                        # all feeds
ti-aggregator fetch --feed urlhaus         # single feed
ti-aggregator rss-fetch                    # RSS advisories
ti-aggregator digest --fetch -o ./output   # weekly digest
```
