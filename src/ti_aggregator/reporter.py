"""HTML summary report generator for threat intelligence aggregator."""

from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from jinja2 import Template

from ti_aggregator.models import (
    AggregatorReport,
    FeedMetadata,
    FreshnessStat,
    Indicator,
    OverlapResult,
)

_TYPE_COLORS = {
    "url": "#3b82f6",
    "domain": "#22c55e",
    "ip": "#f59e0b",
    "hash": "#a855f7",
    "ipv4": "#f59e0b",
    "sha256": "#a855f7",
    "md5": "#c084fc",
    "sha1": "#7c3aed",
}


def _build_pie_chart_svg(data: dict[str, int], size: int = 220) -> str:
    """Build an inline SVG donut/pie chart."""
    if not data:
        return ""
    total = sum(data.values())
    if total == 0:
        return ""

    cx, cy, r = size // 2, size // 2, size // 2 - 20
    circumference = 2 * math.pi * r
    offset = 0
    slices = []
    legend = []

    colors = list(_TYPE_COLORS.values()) + ["#06b6d4", "#ec4899", "#84cc16", "#f97316"]

    for i, (label, value) in enumerate(data.items()):
        pct = value / total
        dash = pct * circumference
        color = _TYPE_COLORS.get(label.lower(), colors[i % len(colors)])
        slices.append(
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" '
            f'stroke="{color}" stroke-width="36" '
            f'stroke-dasharray="{dash:.1f} {circumference - dash:.1f}" '
            f'stroke-dashoffset="{-offset:.1f}" '
            f'transform="rotate(-90 {cx} {cy})"/>'
        )
        offset += dash
        legend.append(
            f'<text x="{size + 12}" y="{30 + i * 22}" fill="{color}" '
            f'font-size="13" font-family="monospace">'
            f'● {label} ({value}, {pct*100:.0f}%)</text>'
        )

    return (
        f'<svg width="{size + 180}" height="{max(size, 30 + len(data) * 22)}" '
        f'xmlns="http://www.w3.org/2000/svg">'
        f'<circle cx="{cx}" cy="{cy}" r="{r - 18}" fill="#0d1117"/>'
        + "".join(slices)
        + f'<text x="{cx}" y="{cy + 6}" fill="#e6edf3" font-size="20" '
        f'text-anchor="middle" font-family="monospace" font-weight="bold">{total}</text>'
        + "".join(legend) + "</svg>"
    )


def _build_freshness_stacked_svg(freshness: list[FreshnessStat], width: int = 500) -> str:
    """Build a horizontal stacked bar chart for feed freshness."""
    if not freshness:
        return ""
    bar_h = 28
    gap = 6
    label_w = 120
    chart_w = width - label_w - 10
    total_h = len(freshness) * (bar_h + gap) + gap + 30

    colors = {"24h": "#22c55e", "7d": "#3b82f6", "30d": "#f59e0b", "older": "#6b7280"}
    lines = [
        f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">'
    ]

    # legend
    lx = label_w
    for label, color in colors.items():
        lines.append(
            f'<rect x="{lx}" y="2" width="12" height="12" rx="2" fill="{color}"/>'
            f'<text x="{lx + 16}" y="13" fill="#8b949e" font-size="11" '
            f'font-family="monospace">{label}</text>'
        )
        lx += 70

    y = 28
    for stat in freshness:
        total = stat.total or 1
        lines.append(
            f'<text x="{label_w - 8}" y="{y + bar_h - 10}" fill="#ccc" '
            f'font-size="12" text-anchor="end" font-family="monospace">'
            f'{stat.feed[:14]}</text>'
        )
        x = label_w
        for bucket, color in [
            (stat.last_24h, colors["24h"]),
            (stat.last_7d, colors["7d"]),
            (stat.last_30d, colors["30d"]),
            (stat.older, colors["older"]),
        ]:
            w = int((bucket / total) * chart_w)
            if w > 0:
                lines.append(
                    f'<rect x="{x}" y="{y}" width="{w}" height="{bar_h - 4}" '
                    f'rx="3" fill="{color}" opacity="0.85"/>'
                )
                if w > 20:
                    lines.append(
                        f'<text x="{x + w // 2}" y="{y + bar_h - 11}" fill="#fff" '
                        f'font-size="10" text-anchor="middle" font-family="monospace">'
                        f'{bucket}</text>'
                    )
                x += w
        y += bar_h + gap

    lines.append("</svg>")
    return "\n".join(lines)


def _build_overlap_matrix_svg(overlaps: list[OverlapResult], size: int = 50) -> str:
    """Build a visual overlap matrix as SVG."""
    if not overlaps:
        return ""
    feeds = sorted(set(o.feed_a for o in overlaps) | set(o.feed_b for o in overlaps))
    n = len(feeds)
    if n < 2:
        return ""

    idx = {f: i for i, f in enumerate(feeds)}
    label_w = 110
    total = label_w + n * size + 10
    total_h = label_w + n * size + 10

    lines = [f'<svg width="{total}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">']

    for i, f in enumerate(feeds):
        lines.append(
            f'<text x="{label_w + i * size + size // 2}" y="{label_w - 6}" '
            f'fill="#8b949e" font-size="10" text-anchor="middle" '
            f'font-family="monospace" transform="rotate(-40 {label_w + i * size + size // 2},{label_w - 6})">'
            f'{f[:12]}</text>'
        )
        lines.append(
            f'<text x="{label_w - 6}" y="{label_w + i * size + size // 2 + 4}" '
            f'fill="#8b949e" font-size="10" text-anchor="end" font-family="monospace">'
            f'{f[:12]}</text>'
        )

    for ov in overlaps:
        a, b = idx.get(ov.feed_a), idx.get(ov.feed_b)
        if a is None or b is None:
            continue
        pct = ov.shared_percentage
        intensity = min(255, int(pct * 2.55))
        color = f"rgb({intensity}, {255 - intensity}, 100)"
        for (r, c) in [(a, b), (b, a)]:
            x = label_w + c * size
            y = label_w + r * size
            lines.append(
                f'<rect x="{x}" y="{y}" width="{size - 2}" height="{size - 2}" '
                f'rx="4" fill="{color}" opacity="0.7"/>'
                f'<text x="{x + size // 2 - 1}" y="{y + size // 2 + 4}" '
                f'fill="#fff" font-size="11" text-anchor="middle" font-family="monospace">'
                f'{pct:.0f}%</text>'
            )

    lines.append("</svg>")
    return "\n".join(lines)

def _build_sparkline_svg(values: list[int], width: int = 120, height: int = 30) -> str:
    """Build a tiny inline sparkline SVG from a list of values."""
    if not values or max(values) == 0:
        return ""
    max_v = max(values)
    n = len(values)
    step = width / max(n - 1, 1)

    points = []
    for i, v in enumerate(values):
        x = i * step
        y = height - (v / max(max_v, 1)) * (height - 4) - 2
        points.append(f"{x:.1f},{y:.1f}")

    area_points = points + [f"{width:.1f},{height}", "0,{height}"]
    return (
        f'<svg width="{width}" height="{height}" xmlns="http://www.w3.org/2000/svg">'
        f'<polyline points="{" ".join(area_points)}" fill="#3b82f6" opacity="0.15"/>'
        f'<polyline points="{" ".join(points)}" fill="none" stroke="#3b82f6" stroke-width="1.5"/>'
        f'<circle cx="{points[-1].split(",")[0]}" cy="{points[-1].split(",")[1]}" r="2" fill="#58a6ff"/>'
        f'</svg>'
    )


def _build_feed_health_svg(feeds: list[FeedMetadata]) -> str:
    """Build a feed health dashboard panel as SVG."""
    if not feeds:
        return ""
    row_h = 36
    width = 420
    total_h = len(feeds) * row_h + 24

    lines = [
        f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">',
        f'<rect width="{width}" height="{total_h}" rx="8" fill="#161b22" stroke="#30363d" stroke-width="1"/>',
        f'<text x="16" y="18" fill="#58a6ff" font-size="12" font-family="monospace" font-weight="bold">Feed Health</text>',
    ]

    now = datetime.now(timezone.utc)
    for i, feed in enumerate(feeds):
        y = 28 + i * row_h

        if feed.last_fetch:
            age_hours = (now - feed.last_fetch).total_seconds() / 3600
            if age_hours < 6:
                dot_color, status = "#3fb950", "healthy"
            elif age_hours < 24:
                dot_color, status = "#d29922", "aging"
            else:
                dot_color, status = "#f85149", "stale"
        else:
            dot_color, status = "#6b7280", "unknown"

        lines.append(
            f'<circle cx="20" cy="{y + 10}" r="4" fill="{dot_color}"/>'
            f'<text x="32" y="{y + 14}" fill="#e6edf3" font-size="11" font-family="monospace">'
            f'{feed.name[:18]}</text>'
            f'<text x="200" y="{y + 14}" fill="#8b949e" font-size="10" font-family="monospace">'
            f'{feed.indicator_count} IOCs</text>'
            f'<text x="280" y="{y + 14}" fill="{dot_color}" font-size="10" font-family="monospace">'
            f'{status}</text>'
        )

    lines.append("</svg>")
    return "\n".join(lines)


def _build_confidence_gauge_svg(avg_confidence: float) -> str:
    """Build a confidence gauge as inline SVG."""
    cx, cy, r = 60, 60, 45
    circumference = math.pi * r
    filled = (avg_confidence / 100) * circumference

    if avg_confidence >= 80:
        color = "#3fb950"
    elif avg_confidence >= 60:
        color = "#d29922"
    else:
        color = "#f85149"

    return (
        f'<svg width="120" height="80" xmlns="http://www.w3.org/2000/svg">'
        f'<path d="M 15 60 A 45 45 0 0 1 105 60" fill="none" stroke="#30363d" stroke-width="8"/>'
        f'<path d="M 15 60 A 45 45 0 0 1 105 60" fill="none" stroke="{color}" stroke-width="8" '
        f'stroke-dasharray="{filled:.1f} {circumference:.1f}" stroke-linecap="round"/>'
        f'<text x="60" y="55" fill="#e6edf3" font-size="18" text-anchor="middle" font-family="monospace" font-weight="bold">'
        f'{avg_confidence:.0f}</text>'
        f'<text x="60" y="72" fill="#8b949e" font-size="9" text-anchor="middle" font-family="monospace">avg confidence</text>'
        f'</svg>'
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

<div style="display:flex;gap:24px;align-items:flex-start;flex-wrap:wrap;margin-bottom:24px;">
  {% if feed_health %}
  <div>{{ feed_health }}</div>
  {% endif %}
  {% if confidence_gauge %}
  <div>{{ confidence_gauge }}</div>
  {% endif %}
</div>

<h2>Indicators by Type</h2>
<div style="display:flex;gap:32px;align-items:flex-start;flex-wrap:wrap;">
  <div>{{ type_pie_chart }}</div>
  <div><table>
  <tr><th>Type</th><th>Count</th><th>Distribution</th></tr>
  {% for ioc_type, count in report.by_type.items() %}
  <tr>
      <td>{{ ioc_type }}</td>
      <td>{{ count }}</td>
      <td><span class="bar" style="width: {{ (count / max_type_count * 300) | int }}px"></span></td>
  </tr>
  {% endfor %}
  </table></div>
</div>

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

<h2>Feed Freshness</h2>
<div style="margin-bottom:16px;">{{ freshness_chart }}</div>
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
{% if overlap_matrix %}
<div style="margin-bottom:16px;">{{ overlap_matrix }}</div>
{% endif %}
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
    confidences = []
    for ind in indicators:
        if ind.malware_family:
            family_counter[ind.malware_family] += 1
        confidences.append(ind.confidence)

    top_families = family_counter.most_common(10)
    top_family = top_families[0][0] if top_families else None
    avg_conf = sum(confidences) / len(confidences) if confidences else 0

    max_type_count = max(report.by_type.values()) if report.by_type else 1

    type_pie = _build_pie_chart_svg(report.by_type)
    freshness_chart = _build_freshness_stacked_svg(report.freshness)
    overlap_matrix = _build_overlap_matrix_svg(report.overlaps) if report.overlaps else ""
    feed_health = _build_feed_health_svg(report.feeds)
    confidence_gauge = _build_confidence_gauge_svg(avg_conf)

    return _HTML_TEMPLATE.render(
        report=report,
        timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        top_family=top_family,
        top_families=top_families,
        max_type_count=max_type_count,
        type_pie_chart=type_pie,
        freshness_chart=freshness_chart,
        overlap_matrix=overlap_matrix,
        feed_health=feed_health,
        confidence_gauge=confidence_gauge,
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
