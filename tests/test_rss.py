"""Tests for RSS feed collector and article scoring."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from ti_aggregator.feeds.rss import (
    RSSCollector,
    _dedup_key,
    _parse_date,
    _parse_rss_xml,
    classify_article,
    extract_cves,
    relevance_score,
    strip_html,
)
from ti_aggregator.models import Article


class TestStripHtml:
    def test_removes_tags(self):
        assert strip_html("<p>Hello <b>world</b></p>") == "Hello world"

    def test_handles_entities(self):
        assert strip_html("&amp;") == "&"
        assert strip_html("5 &gt; 3") == "5 > 3"

    def test_normalizes_whitespace(self):
        assert strip_html("  hello   world  ") == "hello world"

    def test_empty_string(self):
        assert strip_html("") == ""

    def test_nested_tags(self):
        result = strip_html("<div><span>inner</span> text</div>")
        assert "inner" in result
        assert "text" in result


class TestExtractCves:
    def test_single_cve(self):
        assert extract_cves("Fixed CVE-2026-12345 in patch") == ["CVE-2026-12345"]

    def test_multiple_cves(self):
        text = "CVE-2026-11111 and CVE-2026-22222 are patched"
        result = extract_cves(text)
        assert result == ["CVE-2026-11111", "CVE-2026-22222"]

    def test_no_cves(self):
        assert extract_cves("No vulnerabilities mentioned") == []

    def test_deduplicates(self):
        text = "CVE-2026-99999 is bad. See CVE-2026-99999 again."
        assert extract_cves(text) == ["CVE-2026-99999"]

    def test_case_insensitive(self):
        assert extract_cves("cve-2026-11111") == ["CVE-2026-11111"]


class TestRelevanceScore:
    def test_cve_boosts_score(self):
        score = relevance_score("title", "text", ["CVE-2026-12345"])
        assert score >= 7

    def test_advisory_keywords_boost(self):
        score = relevance_score("Security Advisory for Product X", "vulnerability details", [])
        assert score > 0

    def test_exploit_keywords_boost(self):
        score = relevance_score("Actively exploited zero-day", "critical RCE", ["CVE-2026-11111"])
        assert score >= 10

    def test_noise_lowers_score(self):
        score = relevance_score("Weekly podcast recap", "interview with expert", [])
        assert score < 0

    def test_promo_without_security_lowers(self):
        score = relevance_score("Company announces new product", "funding round complete", [])
        assert score < 0

    def test_promo_with_security_not_lowered(self):
        score = relevance_score("Company announces CVE-2026-99999 patch", "vulnerability fix", ["CVE-2026-99999"])
        assert score >= 7

    def test_ai_signal_boosts(self):
        score = relevance_score("Prompt injection attack on LLM agents", "adversarial ml", [])
        assert score >= 5

    def test_ai_soc_signal_highest(self):
        score = relevance_score("Agentic AI SOC operations", "autonomous soc triage", [])
        assert score >= 8


class TestClassifyArticle:
    def test_normal(self):
        assert classify_article("Apache Patch Released", "fixes buffer overflow") == "normal"

    def test_ai(self):
        assert classify_article("Prompt Injection in RAG Systems", "adversarial ml attack") == "ai"

    def test_ai_soc(self):
        assert classify_article("Agentic AI SOC Analyst", "autonomous soc triage") == "ai_soc"

    def test_ai_soc_takes_precedence(self):
        result = classify_article("AI SOC with prompt injection defense", "agentic soc security")
        assert result == "ai_soc"


class TestDedupKey:
    def test_url_based(self):
        key = _dedup_key("title", "https://example.test/article", [])
        assert key.startswith("url:")

    def test_cve_based(self):
        key = _dedup_key("title", "", ["CVE-2026-12345"])
        assert key.startswith("cve:")

    def test_title_based(self):
        key = _dedup_key("Some Article Title", "", [])
        assert key.startswith("title:")

    def test_strips_utm(self):
        key = _dedup_key("title", "https://example.test/a?utm_source=rss", [])
        assert "utm_source" not in key

    def test_cve_joins_multiple(self):
        key = _dedup_key("title", "", ["CVE-2026-11111", "CVE-2026-22222"])
        assert "CVE-2026-11111|CVE-2026-22222" in key


class TestParseDate:
    def test_rfc822(self):
        dt = _parse_date("Mon, 01 Jan 2026 12:00:00 +0000")
        assert dt is not None
        assert dt.year == 2026

    def test_iso_format(self):
        dt = _parse_date("2026-01-15T10:30:00Z")
        assert dt is not None
        assert dt.month == 1

    def test_iso_with_offset(self):
        dt = _parse_date("2026-01-15T10:30:00+03:00")
        assert dt is not None

    def test_date_only(self):
        dt = _parse_date("2026-06-15")
        assert dt is not None
        assert dt.day == 15

    def test_invalid(self):
        assert _parse_date("not a date") is None

    def test_empty(self):
        assert _parse_date("") is None


class TestParseRssXml:
    def test_rss_items(self):
        xml = """<?xml version="1.0"?>
        <rss version="2.0">
        <channel>
            <title>Test Feed</title>
            <item>
                <title>Article One</title>
                <link>https://example.test/1</link>
                <pubDate>Mon, 01 Jan 2026 12:00:00 +0000</pubDate>
                <description>Some content here</description>
            </item>
            <item>
                <title>Article Two</title>
                <link>https://example.test/2</link>
                <pubDate>Tue, 02 Jan 2026 12:00:00 +0000</pubDate>
            </item>
        </channel>
        </rss>"""
        items = _parse_rss_xml(xml)
        assert len(items) == 2
        assert items[0]["title"] == "Article One"
        assert items[0]["link"] == "https://example.test/1"

    def test_atom_entries(self):
        xml = """<?xml version="1.0"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
            <title>Test Atom</title>
            <entry>
                <title>Atom Entry</title>
                <link href="https://example.test/atom/1" rel="alternate"/>
                <published>2026-01-15T10:00:00Z</published>
                <summary>Atom summary</summary>
            </entry>
        </feed>"""
        items = _parse_rss_xml(xml)
        assert len(items) == 1
        assert items[0]["title"] == "Atom Entry"
        assert items[0]["link"] == "https://example.test/atom/1"

    def test_invalid_xml(self):
        assert _parse_rss_xml("not xml at all") == []

    def test_empty_feed(self):
        xml = """<?xml version="1.0"?>
        <rss version="2.0"><channel><title>Empty</title></channel></rss>"""
        assert _parse_rss_xml(xml) == []


class TestRSSCollector:
    def test_init_defaults(self):
        collector = RSSCollector()
        assert len(collector.feeds) > 30
        assert collector.min_score == 7

    def test_custom_feeds(self):
        feeds = [{"source": "Test", "url": "https://test.example/rss"}]
        collector = RSSCollector(feeds=feeds)
        assert len(collector.feeds) == 1

    def test_custom_min_score(self):
        collector = RSSCollector(min_score=3)
        assert collector.min_score == 3

    def test_dedup_tracking(self):
        collector = RSSCollector()
        collector._seen_keys.add("url:https://example.test/1")
        assert "url:https://example.test/1" in collector._seen_keys


class TestRSSFeedList:
    def test_all_feeds_have_source(self):
        from ti_aggregator.feeds.rss import RSS_FEEDS
        for feed in RSS_FEEDS:
            assert "source" in feed
            assert feed["source"]

    def test_all_feeds_have_url(self):
        from ti_aggregator.feeds.rss import RSS_FEEDS
        for feed in RSS_FEEDS:
            assert "url" in feed
            assert feed["url"].startswith("http")

    def test_no_duplicate_sources(self):
        from ti_aggregator.feeds.rss import RSS_FEEDS
        sources = [f["source"] for f in RSS_FEEDS]
        assert len(sources) == len(set(sources))

    def test_feed_count(self):
        from ti_aggregator.feeds.rss import RSS_FEEDS
        assert len(RSS_FEEDS) >= 40
