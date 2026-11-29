"""Tests for feed connectors."""

from ti_aggregator.feeds.mock_feed import MockFeed, MockFeedB


def test_mock_feed_returns_20_indicators(mock_feed):
    indicators = mock_feed.fetch()
    assert len(indicators) == 20


def test_mock_feed_has_multiple_types(mock_feed):
    indicators = mock_feed.fetch()
    types = {ind.type for ind in indicators}
    assert "ipv4" in types
    assert "domain" in types
    assert "url" in types
    assert "sha256" in types
    assert "md5" in types
    assert "ipv6" in types


def test_mock_feed_all_have_source(mock_feed):
    indicators = mock_feed.fetch()
    for ind in indicators:
        assert ind.source_feed == "mock"


def test_mock_feed_b_returns_5_indicators(mock_feed_b):
    indicators = mock_feed_b.fetch()
    assert len(indicators) == 5


def test_mock_feed_b_has_overlap_with_a(mock_feed, mock_feed_b):
    a_values = {(ind.type, ind.value) for ind in mock_feed.fetch()}
    b_values = {(ind.type, ind.value) for ind in mock_feed_b.fetch()}
    shared = a_values & b_values
    assert len(shared) == 3


def test_mock_feed_safe_fetch(mock_feed):
    indicators = mock_feed.safe_fetch()
    assert len(indicators) == 20


def test_mock_feed_metadata(mock_feed):
    meta = mock_feed.metadata
    assert meta.name == "mock"
    assert meta.license == "MIT"
