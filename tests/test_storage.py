"""Tests for SQLite indicator storage."""

from datetime import datetime, timezone

from ti_aggregator.models import Indicator


def test_upsert_and_retrieve(temp_store):
    ind = Indicator(
        type="ipv4", value="192.0.2.1", source_feed="test",
        first_seen=datetime(2026, 1, 1, tzinfo=timezone.utc),
        last_seen=datetime(2026, 1, 1, tzinfo=timezone.utc),
        tags=["c2"], confidence=80,
    )
    temp_store.upsert_indicator(ind)
    results = temp_store.get_indicators()
    assert len(results) == 1
    assert results[0].value == "192.0.2.1"
    assert results[0].confidence == 80


def test_upsert_merges_on_duplicate(temp_store):
    ind1 = Indicator(
        type="ipv4", value="192.0.2.1", source_feed="test",
        first_seen=datetime(2026, 1, 1, tzinfo=timezone.utc),
        last_seen=datetime(2026, 1, 1, tzinfo=timezone.utc),
        tags=["c2"], confidence=70,
    )
    ind2 = Indicator(
        type="ipv4", value="192.0.2.1", source_feed="test",
        first_seen=datetime(2025, 12, 1, tzinfo=timezone.utc),
        last_seen=datetime(2026, 2, 1, tzinfo=timezone.utc),
        tags=["botnet"], confidence=90,
    )
    temp_store.upsert_indicator(ind1)
    temp_store.upsert_indicator(ind2)

    results = temp_store.get_indicators()
    assert len(results) == 1
    assert results[0].confidence == 90
    assert "c2" in results[0].tags
    assert "botnet" in results[0].tags


def test_filter_by_type(populated_store):
    ipv4s = populated_store.get_indicators(ioc_type="ipv4")
    assert all(ind.type == "ipv4" for ind in ipv4s)
    assert len(ipv4s) > 0


def test_filter_by_source(populated_store):
    mock_only = populated_store.get_indicators(source="mock")
    assert all(ind.source_feed == "mock" for ind in mock_only)


def test_filter_by_confidence(populated_store):
    high_conf = populated_store.get_indicators(min_confidence=90)
    assert all(ind.confidence >= 90 for ind in high_conf)


def test_feed_stats(populated_store):
    stats = populated_store.get_feed_stats()
    assert "mock" in stats
    assert "mock-b" in stats
    assert stats["mock"] == 20


def test_freshness_stats(populated_store):
    stats = populated_store.get_freshness_stats()
    assert len(stats) >= 1
    for stat in stats:
        assert stat.total > 0


def test_count(populated_store):
    assert populated_store.count() == 25


def test_count_unique(populated_store):
    unique = populated_store.count_unique()
    assert unique == 22


def test_clear_feed(populated_store):
    deleted = populated_store.clear_feed("mock-b")
    assert deleted == 5
    assert populated_store.count() == 20


def test_clear_all(populated_store):
    deleted = populated_store.clear_all()
    assert deleted == 25
    assert populated_store.count() == 0
