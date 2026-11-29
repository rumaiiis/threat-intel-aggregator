"""URLhaus feed connector (abuse.ch). No API key required."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import requests

from ti_aggregator.feeds.base import ThreatFeed
from ti_aggregator.models import FeedMetadata, Indicator

logger = logging.getLogger(__name__)

API_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"


class URLhausFeed(ThreatFeed):
    """Fetch recent malicious URLs from URLhaus."""

    @property
    def name(self) -> str:
        return "urlhaus"

    @property
    def metadata(self) -> FeedMetadata:
        return FeedMetadata(
            name="urlhaus",
            url="https://urlhaus.abuse.ch/",
            description="Recent malicious URLs tracked by abuse.ch URLhaus",
            license="CC0 1.0",
        )

    def fetch(self) -> list[Indicator]:
        """Fetch recent URLs from the URLhaus API."""
        resp = requests.get(API_URL, timeout=30)
        resp.raise_for_status()
        data = resp.json()

        indicators: list[Indicator] = []
        now = datetime.now(timezone.utc)

        for entry in data.get("urls", []):
            url_val = entry.get("url", "").strip()
            if not url_val:
                continue

            date_added = entry.get("dateadded")
            try:
                seen = datetime.strptime(date_added, "%Y-%m-%d %H:%M:%S").replace(
                    tzinfo=timezone.utc
                )
            except (ValueError, TypeError):
                seen = now

            tags_raw = entry.get("tags") or []
            if isinstance(tags_raw, str):
                tags_raw = [t.strip() for t in tags_raw.split(",") if t.strip()]

            indicators.append(Indicator(
                type="url",
                value=url_val,
                source_feed="urlhaus",
                first_seen=seen,
                last_seen=seen,
                tags=tags_raw,
                confidence=70,
                threat_type="malware",
                malware_family=entry.get("threat"),
                reference_url=entry.get("urlhaus_reference"),
            ))

        return indicators
