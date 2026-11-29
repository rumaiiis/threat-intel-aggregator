"""Threat intelligence feed connectors."""

from ti_aggregator.feeds.base import ThreatFeed
from ti_aggregator.feeds.mock_feed import MockFeed
from ti_aggregator.feeds.urlhaus import URLhausFeed
from ti_aggregator.feeds.threatfox import ThreatFoxFeed
from ti_aggregator.feeds.feodo import FeodoFeed
from ti_aggregator.feeds.otx import OTXFeed

ALL_FEEDS: list[type[ThreatFeed]] = [URLhausFeed, ThreatFoxFeed, FeodoFeed, OTXFeed]

__all__ = [
    "ThreatFeed",
    "MockFeed",
    "URLhausFeed",
    "ThreatFoxFeed",
    "FeodoFeed",
    "OTXFeed",
    "ALL_FEEDS",
]
