"""Feed overlap analysis for identifying indicator redundancy across feeds."""

from __future__ import annotations

from itertools import combinations

from ti_aggregator.dedup import normalize_value
from ti_aggregator.models import Indicator, OverlapResult


def analyze_overlap(indicators: list[Indicator]) -> list[OverlapResult]:
    """Compute pairwise overlap between all feeds represented in the indicator list."""
    feed_sets: dict[str, set[tuple[str, str]]] = {}

    for ind in indicators:
        feed = ind.source_feed
        key = (ind.type, normalize_value(ind.type, ind.value))
        if feed not in feed_sets:
            feed_sets[feed] = set()
        feed_sets[feed].add(key)

    results: list[OverlapResult] = []
    feed_names = sorted(feed_sets.keys())

    for feed_a, feed_b in combinations(feed_names, 2):
        set_a = feed_sets[feed_a]
        set_b = feed_sets[feed_b]
        shared = set_a & set_b
        shared_count = len(shared)

        total_union = len(set_a | set_b)
        pct = (shared_count / total_union * 100) if total_union > 0 else 0.0

        results.append(OverlapResult(
            feed_a=feed_a,
            feed_b=feed_b,
            shared_count=shared_count,
            shared_percentage=round(pct, 1),
            unique_to_a=len(set_a - set_b),
            unique_to_b=len(set_b - set_a),
        ))

    return results
