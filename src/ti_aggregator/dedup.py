"""Indicator deduplication and normalization."""

from __future__ import annotations

import re
from ti_aggregator.models import Indicator


def normalize_value(ioc_type: str, value: str) -> str:
    """Normalize an indicator value for consistent comparison."""
    value = value.strip()

    if ioc_type in ("domain", "url"):
        value = value.lower().rstrip("/")

    if ioc_type in ("ipv4",):
        parts = value.split(".")
        try:
            parts = [str(int(p)) for p in parts]
            value = ".".join(parts)
        except ValueError:
            pass

    if ioc_type in ("ipv6",):
        value = value.lower()

    if ioc_type in ("sha256", "md5"):
        value = value.lower()

    return value


def deduplicate(indicators: list[Indicator]) -> list[Indicator]:
    """Deduplicate indicators by (type, normalized_value), merging metadata."""
    seen: dict[tuple[str, str], Indicator] = {}

    for ind in indicators:
        key = (ind.type, normalize_value(ind.type, ind.value))

        if key in seen:
            existing = seen[key]
            existing.first_seen = min(existing.first_seen, ind.first_seen)
            existing.last_seen = max(existing.last_seen, ind.last_seen)
            existing.confidence = max(existing.confidence, ind.confidence)

            merged_tags = sorted(set(existing.tags + ind.tags))
            existing.tags = merged_tags

            if ind.source_feed not in existing.source_feed:
                existing.source_feed = f"{existing.source_feed},{ind.source_feed}"

            if ind.threat_type and not existing.threat_type:
                existing.threat_type = ind.threat_type
            if ind.malware_family and not existing.malware_family:
                existing.malware_family = ind.malware_family
            if ind.reference_url and not existing.reference_url:
                existing.reference_url = ind.reference_url
        else:
            seen[key] = Indicator(
                type=ind.type,
                value=normalize_value(ind.type, ind.value),
                source_feed=ind.source_feed,
                first_seen=ind.first_seen,
                last_seen=ind.last_seen,
                tags=list(ind.tags),
                confidence=ind.confidence,
                threat_type=ind.threat_type,
                malware_family=ind.malware_family,
                reference_url=ind.reference_url,
            )

    return list(seen.values())
