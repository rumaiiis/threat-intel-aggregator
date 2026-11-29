"""HTML summary report generator for threat intelligence aggregator."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Template

from ti_aggregator.models import (
    AggregatorReport,
    FeedMetadata,
    FreshnessStat,
    Indicator,
    OverlapResult,
)

_HTML_TEMPLATE = Template("""\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TI Aggregator Report</title>
<style>
:root {
    --bg: #0d1117;
    --surface: #161b22;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #58a6ff;
    --green: #3fb950;
    --yellow: #d29922;
    --orange: #db6d28;
    --red: #f85149;
}
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; padding: 24px; max-width: 1200px; margin: 0 auto; }
h1 { font-size: 1.8em; margin-bottom: 8px; }
h2 { font-size: 1.3em; margin: 32px 0 16px; color: var(--accent); border-bottom: 1px solid var(--border); padding-bottom: 8px; }
.meta { color: var(--muted); margin-bottom: 24px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin-bottom: 24px; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 16px; text-align: center; }
.card .number { font-size: 2em; font-weight: bold; color: var(--accent); }
.card .label { color: var(--muted); font-size: 0.85em; }
table { width: 100%; border-collapse: collapse; margin-bottom: 16px; }
th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); }
th { background: var(--surface); color: var(--muted); font-weight: 600; font-size: 0.85em; text-transform: uppercase; }
tr:hover { background: rgba(88, 166, 255, 0.05); }
.bar { display: inline-block; height: 18px; background: var(--accent); border-radius: 3px; min-width: 2px; }
.overlap-cell { text-align: center; padding: 8px; }
.high { color: var(--red); }
.medium { color: var(--orange); }
.low { color: var(--green); }
</style>
</head>
<body>
<h1>Threat Intelligence Aggregator Report</h1>
<p class="meta">Generated: {{ timestamp }}</p>

<div class="cards">
    <div class="card"><div class="number">{{ report.total_indicators }}</div><div class="label">Total Indicators</div></div>
    <div class="card"><div class="number">{{ report.unique_indicators }}</div><div class="label">Unique Indicators</div></div>
    <div class="card"><div class="number">{{ report.feeds | length }}</div><div class="label">Active Feeds</div></div>
    <div class="card"><div class="number">{{ top_family or 'N/A' }}</div><div class="label">Top Malware Family</div></div>
</div>

<h2>Indicators by Type</h2>
<table>
<tr><th>Type</th><th>Count</th><th>Distribution</th></tr>
{% for ioc_type, count in report.by_type.items() %}
<tr>
    <td>{{ ioc_type }}</td>
    <td>{{ count }}</td>
    <td><span class="bar" style="width: {{ (count / max_type_count * 300) | int }}px"></span></td>
</tr>
{% endfor %}
</table>

<h2>Feed Summary</h2>
<table>
<tr><th>Feed</th><th>Indicators</th><th>License</th><th>Description</th></tr>
{% for feed in report.feeds %}
<tr>
    <td>{{ feed.name }}</td>
    <td>{{ feed.indicator_count }}</td>
    <td>{{ feed.license }}</td>
    <td>{{ feed.description }}</td>
</tr>
{% endfor %}
</table>

<h2>Freshness</h2>
<table>
<tr><th>Feed</th><th>Total</th><th>Last 24h</th><th>Last 7d</th><th>Last 30d</th><th>Older</th></tr>
{% for stat in report.freshness %}
<tr>
    <td>{{ stat.feed }}</td>
    <td>{{ stat.total }}</td>
    <td class="low">{{ stat.last_24h }}</td>
    <td>{{ stat.last_7d }}</td>
    <td class="medium">{{ stat.last_30d }}</td>
    <td class="high">{{ stat.older }}</td>
</tr>
{% endfor %}
</table>

{% if report.overlaps %}
<h2>Feed Overlap</h2>
<table>
<tr><th>Feed A</th><th>Feed B</th><th>Shared</th><th>Overlap %</th><th>Unique to A</th><th>Unique to B</th></tr>
{% for ov in report.overlaps %}
<tr>
    <td>{{ ov.feed_a }}</td>
    <td>{{ ov.feed_b }}</td>
    <td>{{ ov.shared_count }}</td>
    <td>{{ ov.shared_percentage }}%</td>
    <td>{{ ov.unique_to_a }}</td>
    <td>{{ ov.unique_to_b }}</td>
</tr>
{% endfor %}
</table>
{% endif %}

{% if top_families %}
<h2>Top Malware Families</h2>
<table>
<tr><th>Family</th><th>Count</th></tr>
{% for family, count in top_families %}
<tr><td>{{ family }}</td><td>{{ count }}</td></tr>
{% endfor %}
</table>
{% endif %}

</body>
</html>
""")


def generate_html_report(
    report: AggregatorReport,
    indicators: list[Indicator],
) -> str:
    """Generate an HTML summary report string."""
    family_counter: Counter[str] = Counter()
    for ind in indicators:
        if ind.malware_family:
            family_counter[ind.malware_family] += 1

    top_families = family_counter.most_common(10)
    top_family = top_families[0][0] if top_families else None

    max_type_count = max(report.by_type.values()) if report.by_type else 1

    return _HTML_TEMPLATE.render(
        report=report,
        timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        top_family=top_family,
        top_families=top_families,
        max_type_count=max_type_count,
    )


def write_html_report(
    report: AggregatorReport,
    indicators: list[Indicator],
    output_path: str,
) -> str:
    """Write HTML report to file. Returns the file path."""
    html = generate_html_report(report, indicators)
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")
    return str(path)
