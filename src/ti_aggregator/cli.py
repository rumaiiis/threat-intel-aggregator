"""Command-line interface for the threat intelligence aggregator."""

from __future__ import annotations

import argparse
import logging
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ti_aggregator.dedup import deduplicate
from ti_aggregator.digest import build_digest, write_digest
from ti_aggregator.exporters import export_csv, export_sentinel_csv, export_stix
from ti_aggregator.feeds import ALL_FEEDS
from ti_aggregator.feeds.adgm import ADGMCollector
from ti_aggregator.feeds.mock_feed import MockFeed
from ti_aggregator.feeds.rss import RSSCollector
from ti_aggregator.models import AggregatorReport, FeedMetadata
from ti_aggregator.overlap import analyze_overlap
from ti_aggregator.reporter import write_html_report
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


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        prog="ti-aggregator",
        description="Threat intelligence aggregator for free public IOC feeds",
    )
    parser.add_argument("--db", default=None, help="Database path (default: ~/.ti-aggregator/cache.db)")
    parser.add_argument("--mock", action="store_true", help="Use mock feed data for testing")
    parser.add_argument("-o", "--output", default="./output", help="Output directory")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")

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

    clear_parser = subparsers.add_parser("clear", help="Clear indicator cache")
    clear_parser.add_argument("--feed", help="Clear a specific feed")
    clear_parser.add_argument("--articles", action="store_true", help="Clear all articles")
    clear_parser.add_argument("--all", action="store_true", help="Clear all indicators and articles")

    args = parser.parse_args()

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)
    else:
        logging.basicConfig(level=logging.INFO)

    commands = {
        "fetch": cmd_fetch,
        "export": cmd_export,
        "overlap": cmd_overlap,
        "stats": cmd_stats,
        "report": cmd_report,
        "rss-fetch": cmd_rss_fetch,
        "digest": cmd_digest,
        "clear": cmd_clear,
    }

    if args.command in commands:
        commands[args.command](args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
