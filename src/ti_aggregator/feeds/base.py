"""Abstract base class for threat intelligence feeds."""

from __future__ import annotations

import abc
import logging

from ti_aggregator.models import FeedMetadata, Indicator

logger = logging.getLogger(__name__)


class ThreatFeed(abc.ABC):
    """Base class for all threat intelligence feed connectors."""

    @property
    @abc.abstractmethod
    def name(self) -> str:
        """Human-readable feed name."""

    @property
    @abc.abstractmethod
    def metadata(self) -> FeedMetadata:
        """Feed metadata including URL, description, and license."""

    @abc.abstractmethod
    def fetch(self) -> list[Indicator]:
        """Fetch indicators from the feed. Returns empty list on failure."""

    def safe_fetch(self) -> list[Indicator]:
        """Fetch with error handling and logging."""
        try:
            indicators = self.fetch()
            logger.info("%s: fetched %d indicators", self.name, len(indicators))
            return indicators
        except Exception as exc:
            logger.error("%s: fetch failed: %s", self.name, exc)
            return []
