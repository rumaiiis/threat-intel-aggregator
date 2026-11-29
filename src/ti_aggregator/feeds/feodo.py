"""Feodo Tracker feed connector (abuse.ch). No API key required."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import requests

from ti_aggregator.feeds.base import ThreatFeed
from ti_aggregator.models import FeedMetadata, Indicator

logger = logging.getLogger(__name__)

API_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"


class FeodoFeed(ThreatFeed):
    """Fetch botnet C2 IP addresses from Feodo Tracker."""

    @property
    def name(self) -> str:
        return "feodo"

    @property
    def metadata(self) -> FeedMetadata:
        return FeedMetadata(
            name="feodo",
            url="https://feodotracker.abuse.ch/",
            description="Botnet C2 IP addresses tracked by abuse.ch Feodo Tracker",
            license="CC0 1.0",
        )

    def fetch(self) -> list[Indicator]:
        """Fetch C2 IPs from Feodo Tracker."""
        resp = requests.get(API_URL, timeout=30)
        resp.raise_for_status()
        data = resp.json()

        indicators: list[Indicator] = []
        now = datetime.now(timezone.utc)

        for entry in data:
            ip = entry.get("ip_address", "").strip()
            if not ip:
                continue

            first_seen_str = entry.get("first_seen")
            last_online_str = entry.get("last_online")

            try:
                first_seen = datetime.strptime(first_seen_str, "%Y-%m-%d %H:%M:%S").replace(
                    tzinfo=timezone.utc
                )
            except (ValueError, TypeError):
                first_seen = now

            try:
                last_seen = datetime.strptime(last_online_str, "%Y-%m-%d").replace(
                    tzinfo=timezone.utc
                )
            except (ValueError, TypeError):
                last_seen = first_seen

            port = entry.get("port")
            tags = ["c2", "botnet"]
            if port:
                tags.append(f"port-{port}")

            malware = entry.get("malware")

            indicators.append(Indicator(
                type="ipv4",
                value=ip,
                source_feed="feodo",
                first_seen=first_seen,
                last_seen=last_seen,
                tags=tags,
                confidence=85,
                threat_type="c2",
                malware_family=malware,
                reference_url=f"https://feodotracker.abuse.ch/browse/host/{ip}/",
            ))

        return indicators
