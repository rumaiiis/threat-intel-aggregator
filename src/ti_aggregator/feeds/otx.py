"""AlienVault OTX feed connector. Requires OTX_API_KEY environment variable."""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone

import requests

from ti_aggregator.feeds.base import ThreatFeed
from ti_aggregator.models import FeedMetadata, Indicator

logger = logging.getLogger(__name__)

API_BASE = "https://otx.alienvault.com/api/v1"


class OTXFeed(ThreatFeed):
    """Fetch indicators from AlienVault OTX subscribed pulses."""

    @property
    def name(self) -> str:
        return "otx"

    @property
    def metadata(self) -> FeedMetadata:
        return FeedMetadata(
            name="otx",
            url="https://otx.alienvault.com/",
            description="Indicators from AlienVault OTX subscribed pulses",
            license="MIT",
        )

    def fetch(self) -> list[Indicator]:
        """Fetch indicators from OTX. Returns empty list if no API key."""
        api_key = os.environ.get("OTX_API_KEY", "").strip()
        if not api_key:
            logger.info("OTX: no OTX_API_KEY set, skipping")
            return []

        headers = {"X-OTX-API-KEY": api_key}
        indicators: list[Indicator] = []
        now = datetime.now(timezone.utc)

        try:
            url = f"{API_BASE}/pulses/subscribed?limit=50&page=1"
            resp = requests.get(url, headers=headers, timeout=30)
            resp.raise_for_status()
            data = resp.json()
        except requests.RequestException as exc:
            logger.error("OTX: API request failed: %s", exc)
            return []

        for pulse in data.get("results", []):
            pulse_name = pulse.get("name", "unknown")
            pulse_tags = pulse.get("tags", [])

            for ioc in pulse.get("indicators", []):
                ioc_type = _map_type(ioc.get("type", ""))
                if not ioc_type:
                    continue

                value = ioc.get("indicator", "").strip()
                if not value:
                    continue

                created = ioc.get("created")
                try:
                    seen = datetime.strptime(
                        created, "%Y-%m-%dT%H:%M:%S"
                    ).replace(tzinfo=timezone.utc)
                except (ValueError, TypeError):
                    seen = now

                indicators.append(Indicator(
                    type=ioc_type,
                    value=value,
                    source_feed="otx",
                    first_seen=seen,
                    last_seen=seen,
                    tags=pulse_tags[:10],
                    confidence=60,
                    threat_type="malware",
                    malware_family=None,
                    reference_url=f"https://otx.alienvault.com/pulse/{pulse.get('id', '')}",
                ))

        return indicators


def _map_type(otx_type: str) -> str | None:
    """Map OTX indicator types to normalized types."""
    mapping = {
        "IPv4": "ipv4",
        "IPv6": "ipv6",
        "domain": "domain",
        "hostname": "domain",
        "URL": "url",
        "FileHash-SHA256": "sha256",
        "FileHash-MD5": "md5",
    }
    return mapping.get(otx_type)
