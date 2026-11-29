"""Tests for feed overlap analysis."""

from ti_aggregator.overlap import analyze_overlap


def test_overlap_finds_shared_indicators(mock_indicators, mock_indicators_b):
    all_inds = mock_indicators + mock_indicators_b
    results = analyze_overlap(all_inds)
    assert len(results) == 1

    ov = results[0]
    assert ov.shared_count == 3
    assert ov.unique_to_a > 0
    assert ov.unique_to_b > 0


def test_overlap_percentage(mock_indicators, mock_indicators_b):
    all_inds = mock_indicators + mock_indicators_b
    results = analyze_overlap(all_inds)
    ov = results[0]
    assert 0 < ov.shared_percentage < 100


def test_overlap_empty():
    results = analyze_overlap([])
    assert results == []


def test_overlap_single_feed(mock_indicators):
    results = analyze_overlap(mock_indicators)
    assert results == []


def test_overlap_unique_counts(mock_indicators, mock_indicators_b):
    all_inds = mock_indicators + mock_indicators_b
    results = analyze_overlap(all_inds)
    ov = results[0]
    assert ov.unique_to_a == 17
    assert ov.unique_to_b == 2
