"""Data models for threat intelligence indicators and feed metadata."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class Indicator:
    """A single threat intelligence indicator."""

    type: str
    value: str
    source_feed: str
    first_seen: datetime
    last_seen: datetime
    tags: list[str] = field(default_factory=list)
    confidence: int = 50
    threat_type: Optional[str] = None
    malware_family: Optional[str] = None
    reference_url: Optional[str] = None

    def to_dict(self) -> dict:
        """Serialize to dictionary."""
        return {
            "type": self.type,
            "value": self.value,
            "source_feed": self.source_feed,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "tags": self.tags,
            "confidence": self.confidence,
            "threat_type": self.threat_type,
            "malware_family": self.malware_family,
            "reference_url": self.reference_url,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Indicator:
        """Deserialize from dictionary."""
        return cls(
            type=data["type"],
            value=data["value"],
            source_feed=data["source_feed"],
            first_seen=datetime.fromisoformat(data["first_seen"]),
            last_seen=datetime.fromisoformat(data["last_seen"]),
            tags=data.get("tags", []),
            confidence=data.get("confidence", 50),
            threat_type=data.get("threat_type"),
            malware_family=data.get("malware_family"),
            reference_url=data.get("reference_url"),
        )

    @classmethod
    def from_db_row(cls, row: tuple) -> Indicator:
        """Create from a database row tuple."""
        tags = json.loads(row[6]) if row[6] else []
        return cls(
            type=row[0],
            value=row[1],
            source_feed=row[2],
            first_seen=datetime.fromisoformat(row[3]),
            last_seen=datetime.fromisoformat(row[4]),
            tags=tags,
            confidence=row[5],
            threat_type=row[7],
            malware_family=row[8],
            reference_url=row[9],
        )


@dataclass
class FeedMetadata:
    """Metadata about a threat intelligence feed."""

    name: str
    url: str
    description: str
    license: str
    last_fetch: Optional[datetime] = None
    indicator_count: int = 0


@dataclass
class OverlapResult:
    """Overlap analysis between two feeds."""

    feed_a: str
    feed_b: str
    shared_count: int
    shared_percentage: float
    unique_to_a: int
    unique_to_b: int


@dataclass
class FreshnessStat:
    """Indicator freshness breakdown for a feed."""

    feed: str
    total: int
    last_24h: int = 0
    last_7d: int = 0
    last_30d: int = 0
    older: int = 0


@dataclass
class AggregatorReport:
    """Summary report of the aggregator state."""

    feeds: list[FeedMetadata]
    total_indicators: int
    unique_indicators: int
    by_type: dict[str, int]
    freshness: list[FreshnessStat]
    overlaps: list[OverlapResult]
