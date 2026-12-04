"""Command-line interface for the threat intelligence aggregator."""

from __future__ import annotations

import argparse
import logging
import re
import signal
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ti_aggregator.aging import age_label, classify_staleness, decay_confidence
from ti_aggregator.correlator import correlate_indicators, print_correlation_report
from ti_aggregator.dedup import deduplicate
from ti_aggregator.digest import build_digest, write_digest
from ti_aggregator.threat_profiler import profile_indicators, print_profiles
from ti_aggregator.exporters import export_csv, export_sentinel_csv, export_stix
from ti_aggregator.feeds import ALL_FEEDS
from ti_aggregator.feeds.adgm import ADGMCollector
from ti_aggregator.feeds.mock_feed import MockFeed
from ti_aggregator.feeds.rss import RSSCollector
from ti_aggregator.models import (
    AggregatorReport,
    FeedMetadata,
    FreshnessStat,
    Indicator,
    OverlapResult,
)
from ti_aggregator.overlap import analyze_overlap
from ti_aggregator.reporter import generate_html_report, write_html_report
from ti_aggregator.storage import IndicatorStore


def _get_store(args: argparse.Namespace) -> IndicatorStore:
    """Create an IndicatorStore from CLI args."""
    return IndicatorStore(db_path=args.db)


def cmd_fetch(args: argparse.Namespace) -> None:
    """Fetch indicators from feeds and store them."""
    store = _get_store(args)
    feeds = [MockFeed()] if args.mock else [cls() for cls in ALL_FEEDS]

    if args.feed:
        feeds = [f for f in feeds if f.name == args.feed]
        if not feeds:
            print(f"Unknown feed: {args.feed}")
            sys.exit(1)

    total = 0
    for feed in feeds:
        indicators = feed.safe_fetch()
        for ind in indicators:
            store.upsert_indicator(ind)
        total += len(indicators)
        print(f"  {feed.name}: {len(indicators)} indicators")

    store.close()
    print(f"\nTotal fetched: {total}")


def cmd_export(args: argparse.Namespace) -> None:
    """Export indicators to various formats."""
    store = _get_store(args)
    indicators = store.get_all_unique()
    store.close()

    if not indicators:
        print("No indicators in cache. Run 'fetch' first.")
        return

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    fmt = args.format
    if fmt == "stix":
        path = export_stix(indicators, str(output_dir / "ti-bundle.stix.json"))
        print(f"STIX 2.1 bundle: {path} ({len(indicators)} indicators)")
    elif fmt == "sentinel":
        path = export_sentinel_csv(indicators, str(output_dir / "sentinel-ti.csv"))
        print(f"Sentinel TI CSV: {path} ({len(indicators)} indicators)")
    elif fmt == "csv":
        path = export_csv(indicators, str(output_dir / "indicators.csv"))
        print(f"CSV: {path} ({len(indicators)} indicators)")
    else:
        print(f"Unknown format: {fmt}")
        sys.exit(1)


def cmd_overlap(args: argparse.Namespace) -> None:
    """Show feed overlap analysis."""
    store = _get_store(args)
    indicators = store.get_indicators()
    store.close()

    if not indicators:
        print("No indicators in cache. Run 'fetch' first.")
        return

    results = analyze_overlap(indicators)
    if not results:
        print("Need indicators from at least 2 feeds for overlap analysis.")
        return

    print(f"{'Feed A':<15} {'Feed B':<15} {'Shared':>8} {'Overlap':>10} {'Unique A':>10} {'Unique B':>10}")
    print("-" * 70)
    for ov in results:
        print(
            f"{ov.feed_a:<15} {ov.feed_b:<15} {ov.shared_count:>8} "
            f"{ov.shared_percentage:>9.1f}% {ov.unique_to_a:>10} {ov.unique_to_b:>10}"
        )


def cmd_stats(args: argparse.Namespace) -> None:
    """Show statistics and freshness."""
    store = _get_store(args)
    feed_stats = store.get_feed_stats()
    freshness = store.get_freshness_stats()
    total = store.count()
    unique = store.count_unique()
    store.close()

    print(f"Total indicators: {total}")
    print(f"Unique (type+value): {unique}")
    print()

    if feed_stats:
        print(f"{'Feed':<20} {'Count':>8}")
        print("-" * 30)
        for feed, count in sorted(feed_stats.items()):
            print(f"{feed:<20} {count:>8}")

    if freshness:
        print(f"\n{'Feed':<15} {'Total':>8} {'24h':>6} {'7d':>6} {'30d':>6} {'Older':>6}")
        print("-" * 50)
        for stat in freshness:
            print(
                f"{stat.feed:<15} {stat.total:>8} {stat.last_24h:>6} "
                f"{stat.last_7d:>6} {stat.last_30d:>6} {stat.older:>6}"
            )


def cmd_report(args: argparse.Namespace) -> None:
    """Generate HTML summary report."""
    store = _get_store(args)
    all_indicators = store.get_indicators()
    unique_indicators = store.get_all_unique()
    feed_stats = store.get_feed_stats()
    freshness = store.get_freshness_stats()
    store.close()

    if not all_indicators:
        print("No indicators in cache. Run 'fetch' first.")
        return

    overlaps = analyze_overlap(all_indicators)

    type_counter: Counter[str] = Counter()
    for ind in unique_indicators:
        type_counter[ind.type] += 1

    feeds_meta = []
    for feed_cls in ALL_FEEDS:
        feed = feed_cls()
        meta = feed.metadata
        meta.indicator_count = feed_stats.get(feed.name, 0)
        feeds_meta.append(meta)

    if "mock" in feed_stats:
        feeds_meta.append(FeedMetadata(
            name="mock", url="", description="Synthetic test data",
            license="MIT", indicator_count=feed_stats["mock"],
        ))

    report = AggregatorReport(
        feeds=feeds_meta,
        total_indicators=len(all_indicators),
        unique_indicators=len(unique_indicators),
        by_type=dict(type_counter.most_common()),
        freshness=freshness,
        overlaps=overlaps,
    )

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)
    path = write_html_report(report, unique_indicators, str(output_dir / "ti-report.html"))
    print(f"HTML report: {path}")


def _fetch_all_sources(store, since, now, min_score=7, no_adgm=False):
    """Fetch from RSS feeds and ADGM, store articles, return counts."""
    collector = RSSCollector(min_score=min_score)
    print(f"Fetching from {len(collector.feeds)} RSS feeds...")
    rss_articles = collector.fetch_all(since=since, until=now)
    for article in rss_articles:
        store.upsert_article(article)
    print(f"  RSS: {len(rss_articles)} articles")

    adgm_count = 0
    if not no_adgm:
        print("Fetching ADGM/UAE advisories...")
        adgm = ADGMCollector()
        try:
            adgm_articles = adgm.fetch(since=since, until=now)
            for article in adgm_articles:
                store.upsert_article(article)
            adgm_count = len(adgm_articles)
            print(f"  ADGM: {adgm_count} advisories")
        except Exception as exc:
            print(f"  ADGM: fetch failed ({exc})")

    total = len(rss_articles) + adgm_count
    return rss_articles + (adgm_articles if not no_adgm and adgm_count else []), total


def cmd_rss_fetch(args: argparse.Namespace) -> None:
    """Fetch articles from RSS feeds and ADGM advisories."""
    store = _get_store(args)
    days = args.days or 7
    now = datetime.now(timezone.utc)
    since = now - __import__("datetime").timedelta(days=days)

    articles, total = _fetch_all_sources(
        store, since, now,
        min_score=args.min_score or 7,
        no_adgm=args.no_adgm,
    )

    print(f"\nTotal collected: {total}")
    sections = Counter(a.section for a in articles)
    for section, count in sorted(sections.items()):
        print(f"  {section}: {count}")

    store.close()


def cmd_digest(args: argparse.Namespace) -> None:
    """Generate weekly threat landscape digest."""
    store = _get_store(args)
    days = args.days or 7
    now = datetime.now(timezone.utc)
    since = now - __import__("datetime").timedelta(days=days)

    if args.fetch:
        _fetch_all_sources(
            store, since, now,
            min_score=args.min_score or 7,
            no_adgm=args.no_adgm,
        )
    else:
        articles = store.get_articles(since=since, until=now)
        if not articles:
            print("No articles in cache. Run 'rss-fetch' first or use --fetch.")
            store.close()
            return

    all_articles = store.get_articles(since=since, until=now)
    store.close()

    report = build_digest(all_articles, period_start=since, period_end=now)
    output_dir = Path(args.output)

    fmt = args.format or "all"
    paths = write_digest(report, str(output_dir), fmt=fmt)

    print(f"\n{report.title}")
    print(f"  Threat landscape: {len(report.normal_articles)} entries")
    print(f"  AI threats: {len(report.ai_articles)} entries")
    if report.ai_soc_articles:
        print(f"  AI SOC: {len(report.ai_soc_articles)} entries")
    print(f"  Total: {report.total_entries} entries")
    for p in paths:
        print(f"  Output: {p}")


def cmd_correlate(args: argparse.Namespace) -> None:
    """Correlate IOCs across feeds to find infrastructure clusters."""
    store = _get_store(args)
    indicators = store.get_all_unique()
    store.close()

    if not indicators:
        print("No indicators in cache. Run 'fetch' first.")
        return

    report = correlate_indicators(indicators)
    print_correlation_report(report)


def cmd_profile(args: argparse.Namespace) -> None:
    """Profile threat actors from cached indicators."""
    store = _get_store(args)
    indicators = store.get_all_unique()
    store.close()

    if not indicators:
        print("No indicators in cache. Run 'fetch' first.")
        return

    profiles = profile_indicators(indicators)
    print_profiles(profiles)


def cmd_clear(args: argparse.Namespace) -> None:
    """Clear the indicator cache."""
    store = _get_store(args)
    if args.feed:
        count = store.clear_feed(args.feed)
        print(f"Cleared {count} indicators from feed: {args.feed}")
    elif args.articles:
        count = store.clear_articles()
        print(f"Cleared {count} articles")
    elif args.all:
        count = store.clear_all()
        a_count = store.clear_articles()
        print(f"Cleared {count} indicators and {a_count} articles")
    else:
        print("Specify --feed NAME, --articles, or --all")
    store.close()


def cmd_hunt(args: argparse.Namespace) -> None:
    """Search cached IOCs by pattern, type, date range, and confidence."""
    store = _get_store(args)

    ioc_type = getattr(args, "type", None)
    min_conf = getattr(args, "min_confidence", None)
    since = None
    if args.since:
        since = datetime.fromisoformat(args.since).replace(tzinfo=timezone.utc)

    indicators = store.get_indicators(
        ioc_type=ioc_type,
        source=getattr(args, "feed", None),
        min_confidence=min_conf,
        since=since,
    )
    store.close()

    pattern = args.pattern
    if pattern:
        try:
            regex = re.compile(pattern, re.IGNORECASE)
            indicators = [i for i in indicators if regex.search(i.value)]
        except re.error:
            indicators = [i for i in indicators if pattern.lower() in i.value.lower()]

    half_life = getattr(args, "half_life", 30) or 30
    now = datetime.now(timezone.utc)

    if not indicators:
        print("No matches found.")
        return

    show_decay = getattr(args, "decay", False)

    print(f"{'Type':<8} {'Value':<45} {'Conf':>5} ", end="")
    if show_decay:
        print(f"{'Decay':>6} {'Status':<8} ", end="")
    print(f"{'Age':<10} {'Feed':<18} {'Tags'}")
    print("-" * (120 if show_decay else 105))

    for ind in indicators[:args.limit]:
        decayed = decay_confidence(ind, now=now, half_life_days=half_life)
        staleness = classify_staleness(ind, now=now, half_life_days=half_life)
        age = age_label(ind, now=now)
        tags_str = ", ".join(ind.tags[:3])

        print(f"{ind.type:<8} {ind.value[:44]:<45} {ind.confidence:>5} ", end="")
        if show_decay:
            print(f"{decayed:>5.0f} {staleness:<8} ", end="")
        print(f"{age:<10} {ind.source_feed[:17]:<18} {tags_str}")

    if len(indicators) > args.limit:
        print(f"\n... {len(indicators) - args.limit} more results (use --limit to show more)")
    print(f"\nTotal matches: {len(indicators)}")


def cmd_timeline(args: argparse.Namespace) -> None:
    """Generate a timeline visualization of IOC first-seen dates."""
    store = _get_store(args)
    indicators = store.get_all_unique()
    store.close()

    if not indicators:
        print("No indicators in cache. Run 'fetch' first.")
        return

    days = args.days or 30
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)

    recent = [
        i for i in indicators
        if i.first_seen.replace(tzinfo=timezone.utc) >= cutoff
    ]

    if not recent:
        print(f"No indicators first seen in the last {days} days.")
        return

    by_day: dict[str, list[Indicator]] = {}
    for ind in recent:
        day_key = ind.first_seen.strftime("%Y-%m-%d")
        by_day.setdefault(day_key, []).append(ind)

    max_count = max(len(v) for v in by_day.values())
    bar_width = 50

    print(f"\nIOC first-seen timeline (last {days} days)")
    print(f"{'Date':<12} {'Count':>6}  Distribution")
    print("-" * 75)

    current = cutoff
    while current <= now:
        day_key = current.strftime("%Y-%m-%d")
        day_indicators = by_day.get(day_key, [])
        count = len(day_indicators)
        bar_len = int((count / max(max_count, 1)) * bar_width) if count else 0

        type_counts = Counter(i.type for i in day_indicators)
        type_str = " ".join(f"{t}:{c}" for t, c in type_counts.most_common(3))

        bar = "#" * bar_len
        print(f"{day_key:<12} {count:>6}  {bar}  {type_str}")
        current += timedelta(days=1)

    print(f"\nTotal new IOCs in period: {len(recent)}")

    if args.output:
        output_dir = Path(args.output)
        output_dir.mkdir(parents=True, exist_ok=True)
        _write_timeline_html(recent, by_day, days, str(output_dir / "timeline.html"))
        print(f"HTML timeline: {output_dir / 'timeline.html'}")


def _write_timeline_html(
    indicators: list[Indicator],
    by_day: dict[str, list[Indicator]],
    days: int,
    output_path: str,
) -> None:
    """Write an HTML timeline visualization."""
    now = datetime.now(timezone.utc)
    max_count = max((len(v) for v in by_day.values()), default=1)
    chart_w, chart_h = 800, 300
    bar_w = max(2, (chart_w - 60) // max(len(by_day), 1))
    padding_left = 50

    bars_svg = []
    labels_svg = []
    sorted_days = sorted(by_day.keys())

    for i, day_key in enumerate(sorted_days):
        count = len(by_day[day_key])
        bar_h = int((count / max(max_count, 1)) * (chart_h - 40))
        x = padding_left + i * bar_w
        y = chart_h - 20 - bar_h
        bars_svg.append(
            f'<rect x="{x}" y="{y}" width="{max(bar_w - 2, 1)}" height="{bar_h}" '
            f'rx="2" fill="#3b82f6" opacity="0.8">'
            f'<title>{day_key}: {count} IOCs</title></rect>'
        )
        if i % max(1, len(sorted_days) // 8) == 0:
            labels_svg.append(
                f'<text x="{x}" y="{chart_h - 4}" fill="#8b949e" font-size="9" '
                f'font-family="monospace" transform="rotate(-45 {x},{chart_h - 4})">'
                f'{day_key[5:]}</text>'
            )

    svg = (
        f'<svg width="{chart_w}" height="{chart_h + 20}" xmlns="http://www.w3.org/2000/svg">'
        f'<rect width="{chart_w}" height="{chart_h + 20}" fill="#0d1117" rx="8"/>'
        + "".join(bars_svg) + "".join(labels_svg)
        + f'<text x="{padding_left}" y="16" fill="#e6edf3" font-size="13" '
        f'font-family="monospace">IOC First-Seen Timeline (last {days}d)</text>'
        + "</svg>"
    )

    type_counter: Counter[str] = Counter()
    for ind in indicators:
        type_counter[ind.type] += 1

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><title>IOC Timeline</title>
<style>
body {{ background: #0d1117; color: #e6edf3; font-family: monospace; padding: 24px; max-width: 900px; margin: 0 auto; }}
h1 {{ color: #58a6ff; font-size: 1.4em; }}
.meta {{ color: #8b949e; margin: 8px 0 20px; }}
table {{ border-collapse: collapse; width: 100%; margin: 16px 0; }}
th, td {{ padding: 8px 12px; border-bottom: 1px solid #30363d; text-align: left; }}
th {{ color: #8b949e; font-size: 0.85em; text-transform: uppercase; }}
</style>
</head>
<body>
<h1>IOC First-Seen Timeline</h1>
<p class="meta">Period: last {days} days -- {len(indicators)} new indicators</p>
{svg}
<h2 style="color:#58a6ff;margin-top:24px;">Breakdown by Type</h2>
<table>
<tr><th>Type</th><th>Count</th></tr>
{"".join(f"<tr><td>{t}</td><td>{c}</td></tr>" for t, c in type_counter.most_common())}
</table>
</body></html>"""

    Path(output_path).write_text(html, encoding="utf-8")


def cmd_watch(args: argparse.Namespace) -> None:
    """Watch mode: re-fetch at intervals and alert on new high-confidence IOCs."""
    store = _get_store(args)
    interval = args.interval * 60
    min_conf = args.alert_confidence
    feeds = [MockFeed()] if args.mock else [cls() for cls in ALL_FEEDS]

    if args.feed:
        feeds = [f for f in feeds if f.name == args.feed]
        if not feeds:
            print(f"Unknown feed: {args.feed}")
            sys.exit(1)

    running = True

    def handle_sigint(signum, frame):
        nonlocal running
        running = False
        print("\nStopping watch mode...")

    signal.signal(signal.SIGINT, handle_sigint)

    known_values: set[str] = set()
    existing = store.get_all_unique()
    for ind in existing:
        known_values.add(f"{ind.type}:{ind.value}")

    print(f"Watch mode started (interval: {args.interval}m, alert threshold: {min_conf})")
    print(f"Tracking {len(known_values)} existing IOCs")
    print("Press Ctrl+C to stop\n")

    cycle = 0
    while running:
        cycle += 1
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        print(f"[{ts}] Cycle {cycle}: fetching...")

        new_high = []
        total_new = 0

        for feed in feeds:
            try:
                indicators = feed.safe_fetch()
            except Exception as exc:
                print(f"  {feed.name}: error ({exc})")
                continue

            for ind in indicators:
                store.upsert_indicator(ind)
                key = f"{ind.type}:{ind.value}"
                if key not in known_values:
                    known_values.add(key)
                    total_new += 1
                    if ind.confidence >= min_conf:
                        new_high.append(ind)

        if new_high:
            print(f"  ** {len(new_high)} NEW high-confidence IOCs **")
            for ind in new_high[:10]:
                tags = ", ".join(ind.tags[:3])
                print(f"    [{ind.type}] {ind.value} (conf={ind.confidence}) {tags}")
            if len(new_high) > 10:
                print(f"    ... and {len(new_high) - 10} more")
        else:
            print(f"  {total_new} new IOCs (none above threshold {min_conf})")

        if not running:
            break
        time.sleep(interval)

    store.close()
    print("Watch mode stopped.")


def _build_demo_data() -> tuple[AggregatorReport, list[Indicator]]:
    """Build synthetic demo data for a sample HTML report.

    Uses RFC 5737 IPs (192.0.2.x, 198.51.100.x, 203.0.113.x),
    .test domains, and fictional hashes. All data is completely synthetic.
    """
    from datetime import timedelta

    now = datetime.now(timezone.utc)

    feeds_meta = [
        FeedMetadata(
            name="abuse-ch-urlhaus",
            url="https://urlhaus.abuse.ch",
            description="Malicious URL database from abuse.ch",
            license="CC0",
            last_fetch=now - timedelta(hours=1),
            indicator_count=9,
        ),
        FeedMetadata(
            name="otx-pulse",
            url="https://otx.alienvault.com",
            description="Open Threat Exchange community pulses",
            license="MIT",
            last_fetch=now - timedelta(hours=2),
            indicator_count=8,
        ),
        FeedMetadata(
            name="misp-warzone",
            url="https://misp-project.org",
            description="MISP threat sharing community feed",
            license="CC-BY-SA",
            last_fetch=now - timedelta(hours=3),
            indicator_count=7,
        ),
        FeedMetadata(
            name="blocklist-de",
            url="https://blocklist.de",
            description="Blocklist.de IP reputation feed",
            license="MIT",
            last_fetch=now - timedelta(hours=1),
            indicator_count=6,
        ),
    ]

    # Synthetic indicators with a mix of types and sources
    indicators: list[Indicator] = [
        # URLs from abuse-ch-urlhaus
        Indicator(
            type="url", value="http://evil.test/payload.exe",
            source_feed="abuse-ch-urlhaus",
            first_seen=now - timedelta(hours=3), last_seen=now - timedelta(hours=1),
            tags=["malware", "dropper"], confidence=90,
            threat_type="malware-distribution", malware_family="Emotet",
            reference_url="https://urlhaus.abuse.ch",
        ),
        Indicator(
            type="url", value="http://phish.test/login.html",
            source_feed="abuse-ch-urlhaus",
            first_seen=now - timedelta(hours=6), last_seen=now - timedelta(hours=2),
            tags=["phishing"], confidence=85,
            threat_type="phishing", malware_family=None,
        ),
        Indicator(
            type="url", value="http://malware-cdn.test/stage2.bin",
            source_feed="abuse-ch-urlhaus",
            first_seen=now - timedelta(days=2), last_seen=now - timedelta(hours=4),
            tags=["c2", "stage2"], confidence=92,
            threat_type="malware-distribution", malware_family="QakBot",
        ),
        # Domains from otx-pulse
        Indicator(
            type="domain", value="c2-callback.test",
            source_feed="otx-pulse",
            first_seen=now - timedelta(days=1), last_seen=now - timedelta(hours=5),
            tags=["c2", "apt"], confidence=80,
            threat_type="c2", malware_family="Cobalt Strike",
        ),
        Indicator(
            type="domain", value="data-exfil.test",
            source_feed="otx-pulse",
            first_seen=now - timedelta(days=3), last_seen=now - timedelta(hours=8),
            tags=["exfiltration"], confidence=75,
            threat_type="data-theft", malware_family=None,
        ),
        Indicator(
            type="domain", value="phishing-kit.test",
            source_feed="otx-pulse",
            first_seen=now - timedelta(days=5), last_seen=now - timedelta(days=1),
            tags=["phishing"], confidence=70,
            threat_type="phishing", malware_family=None,
        ),
        Indicator(
            type="domain", value="dga-resolve.test",
            source_feed="otx-pulse",
            first_seen=now - timedelta(days=10), last_seen=now - timedelta(days=3),
            tags=["dga", "botnet"], confidence=65,
            threat_type="c2", malware_family="Emotet",
        ),
        # IPs from blocklist-de (using RFC 5737 ranges)
        Indicator(
            type="ip", value="192.0.2.10",
            source_feed="blocklist-de",
            first_seen=now - timedelta(hours=2), last_seen=now - timedelta(minutes=30),
            tags=["brute-force", "ssh"], confidence=95,
            threat_type="brute-force", malware_family=None,
        ),
        Indicator(
            type="ip", value="198.51.100.42",
            source_feed="blocklist-de",
            first_seen=now - timedelta(days=1), last_seen=now - timedelta(hours=6),
            tags=["scanner"], confidence=88,
            threat_type="scanning", malware_family=None,
        ),
        Indicator(
            type="ip", value="203.0.113.7",
            source_feed="blocklist-de",
            first_seen=now - timedelta(days=4), last_seen=now - timedelta(days=1),
            tags=["spam", "botnet"], confidence=72,
            threat_type="spam", malware_family="Mirai",
        ),
        Indicator(
            type="ip", value="192.0.2.55",
            source_feed="blocklist-de",
            first_seen=now - timedelta(days=8), last_seen=now - timedelta(days=2),
            tags=["c2"], confidence=82,
            threat_type="c2", malware_family="Cobalt Strike",
        ),
        Indicator(
            type="ip", value="198.51.100.99",
            source_feed="blocklist-de",
            first_seen=now - timedelta(days=15), last_seen=now - timedelta(days=5),
            tags=["exploit"], confidence=60,
            threat_type="exploit", malware_family=None,
        ),
        # Hashes from misp-warzone
        Indicator(
            type="hash", value="a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890",
            source_feed="misp-warzone",
            first_seen=now - timedelta(hours=4), last_seen=now - timedelta(hours=1),
            tags=["ransomware"], confidence=95,
            threat_type="ransomware", malware_family="LockBit",
        ),
        Indicator(
            type="hash", value="dead0000beef0000dead0000beef0000dead0000beef0000dead0000beef0000",
            source_feed="misp-warzone",
            first_seen=now - timedelta(days=2), last_seen=now - timedelta(hours=12),
            tags=["trojan"], confidence=88,
            threat_type="trojan", malware_family="Emotet",
        ),
        Indicator(
            type="hash", value="cafe0000babe0000cafe0000babe0000cafe0000babe0000cafe0000babe0000",
            source_feed="misp-warzone",
            first_seen=now - timedelta(days=6), last_seen=now - timedelta(days=2),
            tags=["stealer"], confidence=78,
            threat_type="infostealer", malware_family="RedLine",
        ),
        Indicator(
            type="hash", value="1234abcd5678ef001234abcd5678ef001234abcd5678ef001234abcd5678ef00",
            source_feed="misp-warzone",
            first_seen=now - timedelta(days=12), last_seen=now - timedelta(days=4),
            tags=["backdoor"], confidence=70,
            threat_type="backdoor", malware_family="Cobalt Strike",
        ),
        # Cross-feed indicators (shared between feeds for overlap)
        Indicator(
            type="ip", value="192.0.2.10",
            source_feed="misp-warzone",
            first_seen=now - timedelta(hours=5), last_seen=now - timedelta(hours=2),
            tags=["brute-force"], confidence=90,
            threat_type="brute-force", malware_family=None,
        ),
        Indicator(
            type="domain", value="c2-callback.test",
            source_feed="abuse-ch-urlhaus",
            first_seen=now - timedelta(days=1), last_seen=now - timedelta(hours=3),
            tags=["c2"], confidence=85,
            threat_type="c2", malware_family="Cobalt Strike",
        ),
        Indicator(
            type="ip", value="203.0.113.7",
            source_feed="otx-pulse",
            first_seen=now - timedelta(days=3), last_seen=now - timedelta(days=1),
            tags=["botnet"], confidence=68,
            threat_type="spam", malware_family="Mirai",
        ),
        Indicator(
            type="url", value="http://evil.test/payload.exe",
            source_feed="misp-warzone",
            first_seen=now - timedelta(hours=4), last_seen=now - timedelta(hours=2),
            tags=["malware"], confidence=88,
            threat_type="malware-distribution", malware_family="Emotet",
        ),
        Indicator(
            type="hash", value="a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890",
            source_feed="abuse-ch-urlhaus",
            first_seen=now - timedelta(hours=5), last_seen=now - timedelta(hours=2),
            tags=["ransomware"], confidence=92,
            threat_type="ransomware", malware_family="LockBit",
        ),
        # Additional indicators to reach ~25
        Indicator(
            type="url", value="http://exploit-kit.test/landing",
            source_feed="abuse-ch-urlhaus",
            first_seen=now - timedelta(days=7), last_seen=now - timedelta(days=3),
            tags=["exploit-kit"], confidence=76,
            threat_type="exploit-kit", malware_family=None,
        ),
        Indicator(
            type="domain", value="fast-flux.test",
            source_feed="otx-pulse",
            first_seen=now - timedelta(days=20), last_seen=now - timedelta(days=10),
            tags=["fast-flux", "botnet"], confidence=55,
            threat_type="c2", malware_family="Mirai",
        ),
        Indicator(
            type="ip", value="203.0.113.200",
            source_feed="blocklist-de",
            first_seen=now - timedelta(days=25), last_seen=now - timedelta(days=12),
            tags=["proxy"], confidence=50,
            threat_type="proxy", malware_family=None,
        ),
        Indicator(
            type="hash", value="ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00",
            source_feed="misp-warzone",
            first_seen=now - timedelta(days=18), last_seen=now - timedelta(days=8),
            tags=["wiper"], confidence=85,
            threat_type="wiper", malware_family=None,
        ),
    ]

    # Deduplicated unique indicators (remove cross-feed duplicates by value)
    seen_values: set[str] = set()
    unique_indicators: list[Indicator] = []
    for ind in indicators:
        if ind.value not in seen_values:
            seen_values.add(ind.value)
            unique_indicators.append(ind)

    # Type breakdown from unique indicators
    type_counter: Counter[str] = Counter()
    for ind in unique_indicators:
        type_counter[ind.type] += 1

    # Freshness stats per feed
    freshness = [
        FreshnessStat(feed="abuse-ch-urlhaus", total=9, last_24h=4, last_7d=3, last_30d=2, older=0),
        FreshnessStat(feed="otx-pulse", total=8, last_24h=1, last_7d=3, last_30d=2, older=2),
        FreshnessStat(feed="misp-warzone", total=7, last_24h=2, last_7d=2, last_30d=1, older=2),
        FreshnessStat(feed="blocklist-de", total=6, last_24h=2, last_7d=1, last_30d=2, older=1),
    ]

    # Overlap results between feed pairs
    overlaps = [
        OverlapResult(
            feed_a="abuse-ch-urlhaus", feed_b="misp-warzone",
            shared_count=3, shared_percentage=25.0,
            unique_to_a=6, unique_to_b=4,
        ),
        OverlapResult(
            feed_a="otx-pulse", feed_b="blocklist-de",
            shared_count=1, shared_percentage=8.3,
            unique_to_a=7, unique_to_b=5,
        ),
        OverlapResult(
            feed_a="abuse-ch-urlhaus", feed_b="otx-pulse",
            shared_count=1, shared_percentage=7.1,
            unique_to_a=8, unique_to_b=7,
        ),
    ]

    report = AggregatorReport(
        feeds=feeds_meta,
        total_indicators=len(indicators),
        unique_indicators=len(unique_indicators),
        by_type=dict(type_counter.most_common()),
        freshness=freshness,
        overlaps=overlaps,
    )

    return report, unique_indicators


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        prog="ti-aggregator",
        description="Aggregate IOCs from free threat feeds, score relevance, deduplicate, and export.",
        epilog=(
            "examples:\n"
            "  ti-aggregator --mock fetch              # test with synthetic data\n"
            "  ti-aggregator fetch                      # pull from all live feeds\n"
            "  ti-aggregator fetch --feed urlhaus       # single feed\n"
            "  ti-aggregator hunt '.test'               # search IOCs by pattern\n"
            "  ti-aggregator hunt --type ip --decay     # show decay scores for IPs\n"
            "  ti-aggregator timeline --days 14 -o .    # first-seen timeline\n"
            "  ti-aggregator watch --interval 5         # re-fetch every 5 min\n"
            "  ti-aggregator overlap                    # feed overlap matrix\n"
            "  ti-aggregator export --format stix -o .  # STIX 2.1 bundle\n"
            "  ti-aggregator rss-fetch --days 14        # last 2 weeks of advisories\n"
            "  ti-aggregator digest --fetch -o ./out    # fetch + generate digest\n"
            "  ti-aggregator --demo                     # generate demo HTML report\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--db", default=None, help="Database path (default: ~/.ti-aggregator/cache.db)")
    parser.add_argument("--mock", action="store_true", help="Use mock feed data for testing")
    parser.add_argument("-o", "--output", default="./output", help="Output directory")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    parser.add_argument(
        "--demo", action="store_true",
        help="Generate a demo HTML report with synthetic data and exit",
    )

    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    fetch_parser = subparsers.add_parser("fetch", help="Fetch indicators from feeds")
    fetch_parser.add_argument("--feed", help="Fetch from a specific feed only")

    export_parser = subparsers.add_parser("export", help="Export indicators")
    export_parser.add_argument("--format", choices=["stix", "sentinel", "csv"], default="csv", help="Export format")

    subparsers.add_parser("overlap", help="Show feed overlap analysis")
    subparsers.add_parser("stats", help="Show statistics and freshness")
    subparsers.add_parser("report", help="Generate HTML summary report")

    rss_parser = subparsers.add_parser("rss-fetch", help="Fetch articles from RSS feeds and ADGM advisories")
    rss_parser.add_argument("--days", type=int, default=7, help="Number of days to look back (default: 7)")
    rss_parser.add_argument("--min-score", type=int, default=7, help="Minimum relevance score (default: 7)")
    rss_parser.add_argument("--no-adgm", action="store_true", help="Skip ADGM/UAE advisory scraping")

    digest_parser = subparsers.add_parser("digest", help="Generate weekly threat digest")
    digest_parser.add_argument("--fetch", action="store_true", help="Fetch fresh articles before generating")
    digest_parser.add_argument("--days", type=int, default=7, help="Reporting period in days (default: 7)")
    digest_parser.add_argument("--min-score", type=int, default=7, help="Minimum relevance score (default: 7)")
    digest_parser.add_argument("--format", choices=["text", "html", "all"], default="all", help="Output format")
    digest_parser.add_argument("--no-adgm", action="store_true", help="Skip ADGM/UAE advisory scraping")

    hunt_parser = subparsers.add_parser("hunt", help="Search cached IOCs by pattern")
    hunt_parser.add_argument("pattern", nargs="?", default=None, help="Regex or substring to match against IOC values")
    hunt_parser.add_argument("--type", help="Filter by IOC type (ip, domain, url, hash)")
    hunt_parser.add_argument("--feed", help="Filter by source feed")
    hunt_parser.add_argument("--since", help="Only IOCs last seen after this date (ISO format)")
    hunt_parser.add_argument("--min-confidence", type=int, help="Minimum confidence score")
    hunt_parser.add_argument("--half-life", type=float, default=30, help="Decay half-life in days (default: 30)")
    hunt_parser.add_argument("--decay", action="store_true", help="Show decayed confidence and staleness")
    hunt_parser.add_argument("--limit", type=int, default=50, help="Max results to display (default: 50)")

    timeline_parser = subparsers.add_parser("timeline", help="IOC first-seen timeline visualization")
    timeline_parser.add_argument("--days", type=int, default=30, help="Number of days to cover (default: 30)")

    watch_parser = subparsers.add_parser("watch", help="Watch mode: re-fetch and alert on new IOCs")
    watch_parser.add_argument("--interval", type=int, default=10, help="Fetch interval in minutes (default: 10)")
    watch_parser.add_argument("--alert-confidence", type=int, default=80, help="Alert threshold (default: 80)")
    watch_parser.add_argument("--feed", help="Watch a specific feed only")

    subparsers.add_parser("correlate", help="Correlate IOCs across feeds into infrastructure clusters")
    subparsers.add_parser("profile", help="Profile threat actors from cached indicators")

    clear_parser = subparsers.add_parser("clear", help="Clear indicator cache")
    clear_parser.add_argument("--feed", help="Clear a specific feed")
    clear_parser.add_argument("--articles", action="store_true", help="Clear all articles")
    clear_parser.add_argument("--all", action="store_true", help="Clear all indicators and articles")

    args = parser.parse_args()

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)
    else:
        logging.basicConfig(level=logging.INFO)

    if args.demo:
        report, demo_indicators = _build_demo_data()
        html = generate_html_report(report, demo_indicators)
        output_path = Path("demo-report.html")
        output_path.write_text(html, encoding="utf-8")
        print(f"Demo report written to {output_path}")
        return

    commands = {
        "fetch": cmd_fetch,
        "export": cmd_export,
        "overlap": cmd_overlap,
        "stats": cmd_stats,
        "report": cmd_report,
        "rss-fetch": cmd_rss_fetch,
        "digest": cmd_digest,
        "hunt": cmd_hunt,
        "timeline": cmd_timeline,
        "watch": cmd_watch,
        "correlate": cmd_correlate,
        "profile": cmd_profile,
        "clear": cmd_clear,
    }

    if args.command in commands:
        commands[args.command](args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
