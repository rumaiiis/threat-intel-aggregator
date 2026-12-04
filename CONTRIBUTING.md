# Contributing to Threat Intel Aggregator

Contributions welcome. Bug fixes, new feed connectors, RSS sources, export formats, and documentation improvements all appreciated.

## Setup

```bash
git clone https://github.com/rumaiiis/threat-intel-aggregator.git
cd threat-intel-aggregator
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Running Tests

```bash
pytest
pytest --cov=ti_aggregator
```

All tests run offline using mock data. No API keys or network access required.

## Code Style

- Format with **black** (line length 100)
- Lint with **ruff**
- Type hints encouraged but not enforced
- No em dashes in docs or comments

```bash
black --line-length 100 src/ tests/
ruff check src/ tests/
```

## What to Contribute

- **New IOC feed connectors** -- add a new class in `src/ti_aggregator/feeds/` implementing the `Feed` base class
- **New RSS sources** -- add entries to the `RSS_FEEDS` list in `src/ti_aggregator/feeds/rss.py`
- **Export formats** -- new exporters in `src/ti_aggregator/exporters/`
- **Bug fixes** -- especially around feed parsing edge cases
- **Tests** -- more coverage is always welcome

## Adding a New Feed

1. Create a new module in `src/ti_aggregator/feeds/`
2. Implement the `Feed` interface with `fetch()` and `metadata` property
3. Register it in `src/ti_aggregator/feeds/__init__.py`
4. Add tests in `tests/`
5. Update the README supported feeds table

## Submitting a PR

1. Fork the repo and create a feature branch
2. Write tests for new functionality
3. Run `pytest` and confirm all tests pass
4. Keep commits focused -- one logical change per commit
5. Open a PR with a clear description of what changed and why

## Data Rules

- All sample/test data must be synthetic
- Use RFC 5737 IPs (198.51.100.x, 203.0.113.x), .test domains, fictional hostnames
- Never commit real API keys, IPs, or customer data
- Secrets go in environment variables only

## Questions

Open an issue for bugs, feature requests, or questions about the codebase.
