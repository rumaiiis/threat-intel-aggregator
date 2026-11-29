"""Tests for indicator deduplication."""

from datetime import datetime, timezone

from ti_aggregator.dedup import deduplicate, normalize_value
from ti_aggregator.models import Indicator


def test_normalize_domain_lowercase():
    assert normalize_value("domain", "Evil-C2.Test") == "evil-c2.test"


def test_normalize_url_strip_slash():
    assert normalize_value("url", "http://example.test/path/") == "http://example.test/path"


def test_normalize_ipv4_leading_zeros():
    assert normalize_value("ipv4", "192.000.002.010") == "192.0.2.10"


def test_normalize_hash_lowercase():
    assert normalize_value("sha256", "AABB" + "0" * 60) == "aabb" + "0" * 60


def test_deduplicate_exact():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    indicators = [
        Indicator(type="ipv4", value="192.0.2.1", source_feed="a",
                  first_seen=now, last_seen=now, confidence=70),
        Indicator(type="ipv4", value="192.0.2.1", source_feed="b",
                  first_seen=now, last_seen=now, confidence=90),
    ]
    result = deduplicate(indicators)
    assert len(result) == 1
    assert result[0].confidence == 90
    assert "a" in result[0].source_feed
    assert "b" in result[0].source_feed


def test_deduplicate_preserves_unique():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    indicators = [
        Indicator(type="ipv4", value="192.0.2.1", source_feed="a",
                  first_seen=now, last_seen=now),
        Indicator(type="ipv4", value="192.0.2.2", source_feed="a",
                  first_seen=now, last_seen=now),
    ]
    result = deduplicate(indicators)
    assert len(result) == 2


def test_deduplicate_merges_tags():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    indicators = [
        Indicator(type="domain", value="evil.test", source_feed="a",
                  first_seen=now, last_seen=now, tags=["c2"]),
        Indicator(type="domain", value="evil.test", source_feed="b",
                  first_seen=now, last_seen=now, tags=["botnet"]),
    ]
    result = deduplicate(indicators)
    assert len(result) == 1
    assert "c2" in result[0].tags
    assert "botnet" in result[0].tags


def test_deduplicate_keeps_earliest_first_seen():
    early = datetime(2025, 1, 1, tzinfo=timezone.utc)
    late = datetime(2026, 1, 1, tzinfo=timezone.utc)
    indicators = [
        Indicator(type="ipv4", value="192.0.2.1", source_feed="a",
                  first_seen=late, last_seen=late),
        Indicator(type="ipv4", value="192.0.2.1", source_feed="b",
                  first_seen=early, last_seen=late),
    ]
    result = deduplicate(indicators)
    assert result[0].first_seen == early


def test_deduplicate_case_insensitive_domain():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    indicators = [
        Indicator(type="domain", value="Evil.Test", source_feed="a",
                  first_seen=now, last_seen=now),
        Indicator(type="domain", value="evil.test", source_feed="b",
                  first_seen=now, last_seen=now),
    ]
    result = deduplicate(indicators)
    assert len(result) == 1
