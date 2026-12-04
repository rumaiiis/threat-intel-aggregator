"""Tests for IOC aging and decay scoring."""

from datetime import datetime, timedelta, timezone

from ti_aggregator.aging import age_label, classify_staleness, decay_confidence
from ti_aggregator.models import Indicator


def _make_indicator(confidence=80, last_seen_days_ago=0):
    now = datetime.now(timezone.utc)
    return Indicator(
        type="ipv4",
        value="198.51.100.1",
        source_feed="test-feed",
        first_seen=now - timedelta(days=90),
        last_seen=now - timedelta(days=last_seen_days_ago),
        confidence=confidence,
    )


def test_decay_confidence_fresh():
    ind = _make_indicator(confidence=80, last_seen_days_ago=0)
    now = datetime.now(timezone.utc)
    result = decay_confidence(ind, now=now)
    assert result == 80.0


def test_decay_confidence_one_half_life():
    ind = _make_indicator(confidence=100, last_seen_days_ago=30)
    now = datetime.now(timezone.utc)
    result = decay_confidence(ind, now=now, half_life_days=30)
    assert 49.0 <= result <= 51.0


def test_decay_confidence_two_half_lives():
    ind = _make_indicator(confidence=100, last_seen_days_ago=60)
    now = datetime.now(timezone.utc)
    result = decay_confidence(ind, now=now, half_life_days=30)
    assert 24.0 <= result <= 26.0


def test_decay_confidence_floor():
    ind = _make_indicator(confidence=50, last_seen_days_ago=365)
    now = datetime.now(timezone.utc)
    result = decay_confidence(ind, now=now, half_life_days=30)
    assert result == 5.0


def test_decay_confidence_future_last_seen():
    now = datetime.now(timezone.utc)
    ind = Indicator(
        type="ipv4", value="198.51.100.2", source_feed="x",
        first_seen=now, last_seen=now + timedelta(hours=1),
        confidence=80,
    )
    result = decay_confidence(ind, now=now)
    assert result == 80.0


def test_decay_confidence_custom_half_life():
    ind = _make_indicator(confidence=100, last_seen_days_ago=7)
    now = datetime.now(timezone.utc)
    result = decay_confidence(ind, now=now, half_life_days=7)
    assert 49.0 <= result <= 51.0


def test_age_label_just_now():
    ind = _make_indicator(last_seen_days_ago=0)
    now = datetime.now(timezone.utc)
    assert age_label(ind, now=now) == "just now"


def test_age_label_hours():
    now = datetime.now(timezone.utc)
    ind = Indicator(
        type="domain", value="evil.test", source_feed="x",
        first_seen=now, last_seen=now - timedelta(hours=5),
        confidence=50,
    )
    assert age_label(ind, now=now) == "5h ago"


def test_age_label_days():
    now = datetime.now(timezone.utc)
    ind = Indicator(
        type="domain", value="evil.test", source_feed="x",
        first_seen=now, last_seen=now - timedelta(days=3),
        confidence=50,
    )
    assert age_label(ind, now=now) == "3d ago"


def test_age_label_weeks():
    now = datetime.now(timezone.utc)
    ind = Indicator(
        type="domain", value="evil.test", source_feed="x",
        first_seen=now, last_seen=now - timedelta(days=14),
        confidence=50,
    )
    assert age_label(ind, now=now) == "2w ago"


def test_age_label_months():
    now = datetime.now(timezone.utc)
    ind = Indicator(
        type="domain", value="evil.test", source_feed="x",
        first_seen=now, last_seen=now - timedelta(days=90),
        confidence=50,
    )
    assert age_label(ind, now=now) == "3mo ago"


def test_classify_staleness_fresh():
    ind = _make_indicator(confidence=80, last_seen_days_ago=0)
    assert classify_staleness(ind) == "fresh"


def test_classify_staleness_aging():
    ind = _make_indicator(confidence=80, last_seen_days_ago=15)
    assert classify_staleness(ind, half_life_days=30) == "aging"


def test_classify_staleness_stale():
    ind = _make_indicator(confidence=80, last_seen_days_ago=45)
    assert classify_staleness(ind, half_life_days=30) == "stale"


def test_classify_staleness_expired():
    ind = _make_indicator(confidence=80, last_seen_days_ago=120)
    assert classify_staleness(ind, half_life_days=30) == "expired"
