"""ThreatFox feed connector (abuse.ch). No API key required."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import requests

from ti_aggregator.feeds.base import ThreatFeed
from ti_aggregator.models import FeedMetadata, Indicator

logger = logging.getLogger(__name__)

API_URL = "https://threatfox-api.abuse.ch/api/v1/"


class ThreatFoxFeed(ThreatFeed):
    """Fetch recent IOCs from ThreatFox."""

    @property
    def name(self) -> str:
        return "threatfox"

    @property
    def metadata(self) -> FeedMetadata:
        return FeedMetadata(
            name="threatfox",
            url="https://threatfox.abuse.ch/",
            description="IOCs associated with malware from abuse.ch ThreatFox",
            license="CC0 1.0",
        )

    def fetch(self) -> list[Indicator]:
        """Fetch IOCs from ThreatFox for the last 7 days."""
        resp = requests.post(
            API_URL,
            json={"query": "get_iocs", "days": 7},
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()

        if data.get("query_status") != "ok":
            logger.warning("ThreatFox query status: %s", data.get("query_status"))
            return []

        indicators: list[Indicator] = []
        now = datetime.now(timezone.utc)

        for entry in data.get("data", []):
            ioc_value = entry.get("ioc", "").strip()
            ioc_type_raw = entry.get("ioc_type", "")
            if not ioc_value:
                continue

            ioc_type = _map_type(ioc_type_raw, ioc_value)
            if not ioc_type:
                continue

            first_seen_str = entry.get("first_seen_utc")
            try:
                seen = datetime.strptime(first_seen_str, "%Y-%m-%d %H:%M:%S").replace(
                    tzinfo=timezone.utc
                )
            except (ValueError, TypeError):
                seen = now

            tags = entry.get("tags") or []
            if isinstance(tags, str):
                tags = [t.strip() for t in tags.split(",") if t.strip()]
            tags = [t for t in tags if t is not None]

            confidence_raw = entry.get("confidence_level", 50)
            try:
                confidence = int(confidence_raw)
            except (ValueError, TypeError):
                confidence = 50

            indicators.append(Indicator(
                type=ioc_type,
                value=ioc_value,
                source_feed="threatfox",
                first_seen=seen,
                last_seen=seen,
                tags=tags,
                confidence=confidence,
                threat_type=entry.get("threat_type", "malware"),
                malware_family=entry.get("malware_printable"),
                reference_url=entry.get("reference"),
            ))

        return indicators


def _map_type(ioc_type_raw: str, value: str) -> str | None:
    """Map ThreatFox IOC types to our normalized types."""
    ioc_type_raw = ioc_type_raw.lower()
    if "sha256" in ioc_type_raw:
        return "sha256"
    if "md5" in ioc_type_raw:
        return "md5"
    if "url" in ioc_type_raw:
        return "url"
    if "domain" in ioc_type_raw:
        return "domain"
    if "ip" in ioc_type_raw:
        if ":" in value:
            return "ipv6"
        return "ipv4"
    return None
