"""Weekly threat landscape digest generator."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Template

from ti_aggregator.models import Article, DigestReport


def _iso_week(dt: datetime) -> int:
    """Return the ISO week number for a datetime."""
    return dt.isocalendar()[1]


def _jaccard(a: set[str], b: set[str]) -> float:
    """Jaccard similarity between two token sets."""
    if not a or not b:
        return 0.0
    inter = len(a & b)
    return inter / (len(a) + len(b) - inter)


_STOP_WORDS = frozenset({
    "the", "and", "of", "in", "a", "an", "for", "to", "with", "via", "on",
    "multiple", "critical", "high", "medium", "low", "severity", "security",
    "vulnerability", "vulnerabilities", "flaw", "flaws", "advisory", "update",
    "updates", "patch", "patches", "software", "including", "cve", "actively",
    "exploited", "cvss", "remote", "code", "execution", "allows", "could",
    "lets", "attackers", "unauthenticated",
})


def _tokenize(text: str) -> set[str]:
    """Tokenize and filter a title for similarity comparison."""
    words = re.sub(r"[^a-z0-9\s]+", " ", text.lower()).split()
    return {w for w in words if len(w) > 2 and w not in _STOP_WORDS}


def deduplicate_articles(articles: list[Article]) -> list[Article]:
    """Remove duplicate articles, keeping the longest entry per collision group."""
    articles_sorted = sorted(articles, key=lambda a: len(a.text), reverse=True)
    kept: list[Article] = []

    for candidate in articles_sorted:
        c_url = candidate.url.rstrip("/").strip() if candidate.url else ""
        c_cves = set(candidate.cves)
        c_tokens = _tokenize(candidate.title)
        is_dup = False

        for existing in kept:
            e_url = existing.url.rstrip("/").strip() if existing.url else ""
            e_cves = set(existing.cves)
            e_tokens = _tokenize(existing.title)

            if c_url and e_url and c_url == e_url:
                is_dup = True
                break
            if c_cves and e_cves and c_cves & e_cves:
                is_dup = True
                break
            if _jaccard(c_tokens, e_tokens) >= 0.6:
                is_dup = True
                break

        if not is_dup:
            kept.append(candidate)

    return kept


def build_digest(
    articles: list[Article],
    period_start: datetime | None = None,
    period_end: datetime | None = None,
) -> DigestReport:
    """Build a weekly threat landscape digest from collected articles."""
    deduped = deduplicate_articles(articles)

    sections: dict[str, list[Article]] = defaultdict(list)
    for article in deduped:
        sections[article.section].append(article)

    for key in sections:
        sections[key].sort(
            key=lambda a: (a.relevance_score, a.published.timestamp() if a.published else 0),
            reverse=True,
        )

    now = datetime.now(timezone.utc)
    week_num = _iso_week(period_end or now)
    title = f"Weekly Threat Landscape Digest - Week {week_num}"

    return DigestReport(
        title=title,
        week_number=week_num,
        period_start=period_start or now,
        period_end=period_end or now,
        normal_articles=sections.get("normal", []),
        ai_articles=sections.get("ai", []),
        ai_soc_articles=sections.get("ai_soc", []),
    )


_TEXT_TEMPLATE = """\
{title}
Reporting Period: {period_start} - {period_end}

Threat Landscape

{normal_section}

{ai_soc_section}\
AI Threat Landscape

{ai_section}
"""


def render_text(report: DigestReport) -> str:
    """Render the digest as plain text."""
    def fmt_date(dt: datetime) -> str:
        return dt.strftime("%B %d, %Y")

    def numbered_entries(articles: list[Article]) -> str:
        if not articles:
            return "No relevant advisories found for this reporting period."
        lines = []
        for i, article in enumerate(articles, 1):
            entry = f"{i}. {article.title}"
            if article.cves:
                entry += f"\n   CVEs: {', '.join(article.cves)}"
            entry += f"\n   Source: {article.source}"
            if article.url:
                entry += f"\n   Reference: {article.url}"
            lines.append(entry)
        return "\n\n".join(lines)

    ai_soc_section = ""
    if report.ai_soc_articles:
        ai_soc_section = "AI SOC\n\n" + numbered_entries(report.ai_soc_articles) + "\n\n"

    return _TEXT_TEMPLATE.format(
        title=report.title,
        period_start=fmt_date(report.period_start),
        period_end=fmt_date(report.period_end),
        normal_section=numbered_entries(report.normal_articles),
        ai_soc_section=ai_soc_section,
        ai_section=numbered_entries(report.ai_articles),
    )


_HTML_TEMPLATE = Template("""\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ report.title }}</title>
<style>
:root {
    --bg: #0d1117;
    --surface: #161b22;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #58a6ff;
    --green: #3fb950;
    --red: #f85149;
    --orange: #d29922;
}
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; padding: 24px; max-width: 960px; margin: 0 auto; }
h1 { font-size: 1.6em; margin-bottom: 4px; }
h2 { font-size: 1.3em; margin: 32px 0 16px; color: var(--accent); border-bottom: 1px solid var(--border); padding-bottom: 8px; }
.meta { color: var(--muted); margin-bottom: 24px; }
.stats { display: flex; gap: 16px; margin-bottom: 24px; flex-wrap: wrap; }
.stat { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 12px 20px; text-align: center; }
.stat .num { font-size: 1.8em; font-weight: bold; color: var(--accent); }
.stat .lbl { color: var(--muted); font-size: 0.85em; }
.entry { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin-bottom: 12px; }
.entry h3 { font-size: 1em; margin-bottom: 8px; }
.entry .source { color: var(--muted); font-size: 0.85em; }
.entry .cves { color: var(--orange); font-size: 0.9em; margin-top: 4px; }
.entry a { color: var(--accent); text-decoration: none; font-size: 0.9em; }
.entry a:hover { text-decoration: underline; }
.section-empty { color: var(--muted); font-style: italic; padding: 16px 0; }
</style>
</head>
<body>
<h1>{{ report.title }}</h1>
<p class="meta">Reporting Period: {{ period_start }} - {{ period_end }}</p>

<div class="stats">
    <div class="stat"><div class="num">{{ total }}</div><div class="lbl">Total Entries</div></div>
    <div class="stat"><div class="num">{{ report.normal_articles | length }}</div><div class="lbl">Threat Landscape</div></div>
    <div class="stat"><div class="num">{{ report.ai_articles | length }}</div><div class="lbl">AI Threats</div></div>
    {% if report.ai_soc_articles %}<div class="stat"><div class="num">{{ report.ai_soc_articles | length }}</div><div class="lbl">AI SOC</div></div>{% endif %}
</div>

<h2>Threat Landscape</h2>
{% if report.normal_articles %}
{% for a in report.normal_articles %}
<div class="entry">
    <h3>{{ loop.index }}. {{ a.title }}</h3>
    <div class="source">{{ a.source }} - {{ a.published.strftime('%Y-%m-%d') if a.published else 'N/A' }}</div>
    {% if a.cves %}<div class="cves">{{ a.cves | join(', ') }}</div>{% endif %}
    {% if a.url %}<a href="{{ a.url }}" target="_blank" rel="noopener">Reference link</a>{% endif %}
</div>
{% endfor %}
{% else %}
<p class="section-empty">No relevant advisories found for this reporting period.</p>
{% endif %}

{% if report.ai_soc_articles %}
<h2>AI SOC</h2>
{% for a in report.ai_soc_articles %}
<div class="entry">
    <h3>{{ loop.index }}. {{ a.title }}</h3>
    <div class="source">{{ a.source }} - {{ a.published.strftime('%Y-%m-%d') if a.published else 'N/A' }}</div>
    {% if a.cves %}<div class="cves">{{ a.cves | join(', ') }}</div>{% endif %}
    {% if a.url %}<a href="{{ a.url }}" target="_blank" rel="noopener">Reference link</a>{% endif %}
</div>
{% endfor %}
{% endif %}

<h2>AI Threat Landscape</h2>
{% if report.ai_articles %}
{% for a in report.ai_articles %}
<div class="entry">
    <h3>{{ loop.index }}. {{ a.title }}</h3>
    <div class="source">{{ a.source }} - {{ a.published.strftime('%Y-%m-%d') if a.published else 'N/A' }}</div>
    {% if a.cves %}<div class="cves">{{ a.cves | join(', ') }}</div>{% endif %}
    {% if a.url %}<a href="{{ a.url }}" target="_blank" rel="noopener">Reference link</a>{% endif %}
</div>
{% endfor %}
{% else %}
<p class="section-empty">No material AI-security threats or advisories were identified during this reporting period.</p>
{% endif %}

</body>
</html>
""")


def render_html(report: DigestReport) -> str:
    """Render the digest as HTML."""
    def fmt_date(dt: datetime) -> str:
        return dt.strftime("%B %d, %Y")

    total = (
        len(report.normal_articles)
        + len(report.ai_articles)
        + len(report.ai_soc_articles)
    )
    return _HTML_TEMPLATE.render(
        report=report,
        period_start=fmt_date(report.period_start),
        period_end=fmt_date(report.period_end),
        total=total,
    )


def write_digest(report: DigestReport, output_dir: str, fmt: str = "all") -> list[str]:
    """Write digest to file(s). Returns list of output paths."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths: list[str] = []

    if fmt in ("text", "all"):
        text_path = out / "weekly-digest.txt"
        text_path.write_text(render_text(report), encoding="utf-8")
        paths.append(str(text_path))

    if fmt in ("html", "all"):
        html_path = out / "weekly-digest.html"
        html_path.write_text(render_html(report), encoding="utf-8")
        paths.append(str(html_path))

    return paths
