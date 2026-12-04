"""IOC aging and decay scoring.

Confidence decreases over time based on a configurable half-life.
Older indicators that haven't been re-observed get lower effective
confidence, while recently re-seen indicators maintain their score.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Optional

from ti_aggregator.models import Indicator

DEFAULT_HALF_LIFE_DAYS = 30


def decay_confidence(
    indicator: Indicator,
    now: Optional[datetime] = None,
    half_life_days: float = DEFAULT_HALF_LIFE_DAYS,
) -> float:
    """Calculate decayed confidence based on time since last seen.

    Uses exponential decay: effective = base * (0.5 ^ (age / half_life))
    Floor of 5 so old IOCs never fully vanish from search results.
    """
    if now is None:
        now = datetime.now(timezone.utc)

    last_seen = indicator.last_seen
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    age_days = (now - last_seen).total_seconds() / 86400
    if age_days <= 0:
        return float(indicator.confidence)

    decay_factor = math.pow(0.5, age_days / half_life_days)
    decayed = indicator.confidence * decay_factor
    return max(5.0, round(decayed, 1))


def age_label(indicator: Indicator, now: Optional[datetime] = None) -> str:
    """Human-readable age label for an indicator."""
    if now is None:
        now = datetime.now(timezone.utc)

    last_seen = indicator.last_seen
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    age = now - last_seen
    hours = age.total_seconds() / 3600

    if hours < 1:
        return "just now"
    if hours < 24:
        return f"{int(hours)}h ago"
    days = age.days
    if days < 7:
        return f"{days}d ago"
    if days < 30:
        weeks = days // 7
        return f"{weeks}w ago"
    months = days // 30
    return f"{months}mo ago"


def classify_staleness(
    indicator: Indicator,
    now: Optional[datetime] = None,
    half_life_days: float = DEFAULT_HALF_LIFE_DAYS,
) -> str:
    """Classify indicator staleness: fresh, aging, stale, expired."""
    decayed = decay_confidence(indicator, now=now, half_life_days=half_life_days)
    ratio = decayed / max(indicator.confidence, 1)

    if ratio > 0.75:
        return "fresh"
    if ratio > 0.5:
        return "aging"
    if ratio > 0.25:
        return "stale"
    return "expired"
