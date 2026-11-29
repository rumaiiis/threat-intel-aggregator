"""Tests for HTML report generator."""

from collections import Counter

from ti_aggregator.models import AggregatorReport, FeedMetadata, FreshnessStat
from ti_aggregator.overlap import analyze_overlap
from ti_aggregator.reporter import generate_html_report, write_html_report


def _build_report(mock_indicators, mock_indicators_b):
    all_inds = mock_indicators + mock_indicators_b
    type_counter = Counter(ind.type for ind in mock_indicators)
    overlaps = analyze_overlap(all_inds)

    return AggregatorReport(
        feeds=[
            FeedMetadata(name="mock", url="", description="Test", license="MIT", indicator_count=20),
            FeedMetadata(name="mock-b", url="", description="Test B", license="MIT", indicator_count=5),
        ],
        total_indicators=25,
        unique_indicators=22,
        by_type=dict(type_counter.most_common()),
        freshness=[
            FreshnessStat(feed="mock", total=20, last_24h=20),
            FreshnessStat(feed="mock-b", total=5, last_24h=5),
        ],
        overlaps=overlaps,
    )


def test_html_report_contains_title(mock_indicators, mock_indicators_b):
    report = _build_report(mock_indicators, mock_indicators_b)
    html = generate_html_report(report, mock_indicators)
    assert "TI Aggregator Report" in html


def test_html_report_contains_stats(mock_indicators, mock_indicators_b):
    report = _build_report(mock_indicators, mock_indicators_b)
    html = generate_html_report(report, mock_indicators)
    assert "25" in html
    assert "22" in html


def test_html_report_contains_feed_table(mock_indicators, mock_indicators_b):
    report = _build_report(mock_indicators, mock_indicators_b)
    html = generate_html_report(report, mock_indicators)
    assert "mock" in html
    assert "mock-b" in html


def test_html_report_contains_malware_families(mock_indicators, mock_indicators_b):
    report = _build_report(mock_indicators, mock_indicators_b)
    html = generate_html_report(report, mock_indicators)
    assert "Emotet" in html


def test_write_html_report(mock_indicators, mock_indicators_b, tmp_path):
    report = _build_report(mock_indicators, mock_indicators_b)
    path = write_html_report(report, mock_indicators, str(tmp_path / "report.html"))
    assert (tmp_path / "report.html").exists()
    content = (tmp_path / "report.html").read_text()
    assert "<!DOCTYPE html>" in content
