"""Shared test fixtures for threat-intel-aggregator."""

from __future__ import annotations

import tempfile
from datetime import datetime, timezone

import pytest

from ti_aggregator.feeds.mock_feed import MockFeed, MockFeedB
from ti_aggregator.models import Indicator
from ti_aggregator.storage import IndicatorStore


@pytest.fixture
def mock_feed():
    return MockFeed()


@pytest.fixture
def mock_feed_b():
    return MockFeedB()


@pytest.fixture
def mock_indicators(mock_feed):
    return mock_feed.fetch()


@pytest.fixture
def mock_indicators_b(mock_feed_b):
    return mock_feed_b.fetch()


@pytest.fixture
def temp_store(tmp_path):
    db_path = str(tmp_path / "test.db")
    store = IndicatorStore(db_path=db_path)
    yield store
    store.close()


@pytest.fixture
def populated_store(temp_store, mock_indicators, mock_indicators_b):
    for ind in mock_indicators:
        temp_store.upsert_indicator(ind)
    for ind in mock_indicators_b:
        temp_store.upsert_indicator(ind)
    return temp_store
