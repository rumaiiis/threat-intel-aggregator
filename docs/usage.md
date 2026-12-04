# Usage

## IOC subcommands

| Command | Description |
|---------|-------------|
| `ti-aggregator fetch` | Pull IOCs from all feeds |
| `ti-aggregator fetch --feed <name>` | Pull from specific feed |
| `ti-aggregator stats` | Show IOC counts by type and source |
| `ti-aggregator export --format <fmt> -o <dir>` | Export (stix, sentinel, csv) |
| `ti-aggregator overlap` | Feed overlap analysis |
| `ti-aggregator report -o <dir>` | HTML IOC report |
| `ti-aggregator hunt <pattern>` | Search cached IOCs |
| `ti-aggregator timeline -o <dir>` | IOC first-seen timeline |
| `ti-aggregator watch --interval 300` | Continuous monitoring |

## RSS subcommands

| Command | Description |
|---------|-------------|
| `ti-aggregator rss-fetch` | Fetch from all 42 RSS feeds |
| `ti-aggregator digest --fetch -o <dir>` | Generate weekly digest |
| `ti-aggregator digest --days 14 --format html` | Custom date range |

## Global flags

| Flag | Description |
|------|-------------|
| `--mock` | Use synthetic data (no network) |
| `--verbose` | Debug logging |
| `-o, --output` | Output directory |
