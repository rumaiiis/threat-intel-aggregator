"""Tests for ADGM/UAE advisory scraper."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from ti_aggregator.feeds.adgm import (
    ADGMCollector,
    _clean_advisory_text,
    _extract_json_arrays,
    _extract_reference_links,
    _parse_effective_date,
    _slice_json_array,
)


class TestParseEffectiveDate:
    def test_iso_format(self):
        assert _parse_effective_date("2026-03-15T00:00:00", "") == "2026-03-15"

    def test_string_format(self):
        assert _parse_effective_date("", "15 Mar 2026") == "2026-03-15"

    def test_string_single_digit_day(self):
        assert _parse_effective_date("", "5 Jan 2026") == "2026-01-05"

    def test_iso_takes_precedence(self):
        result = _parse_effective_date("2026-06-01T00:00:00", "15 Mar 2026")
        assert result == "2026-06-01"

    def test_no_date(self):
        assert _parse_effective_date("", "") is None

    def test_invalid_string(self):
        assert _parse_effective_date("", "not a date") is None

    def test_all_months(self):
        months = [
            ("Jan", "01"), ("Feb", "02"), ("Mar", "03"), ("Apr", "04"),
            ("May", "05"), ("Jun", "06"), ("Jul", "07"), ("Aug", "08"),
            ("Sep", "09"), ("Oct", "10"), ("Nov", "11"), ("Dec", "12"),
        ]
        for abbr, num in months:
            result = _parse_effective_date("", f"10 {abbr} 2026")
            assert result == f"2026-{num}-10", f"Failed for {abbr}"


class TestSliceJsonArray:
    def test_simple_array(self):
        src = '[1, 2, 3] extra'
        assert _slice_json_array(src, 0) == "[1, 2, 3]"

    def test_nested_array(self):
        src = '[[1, 2], [3, 4]] extra'
        assert _slice_json_array(src, 0) == "[[1, 2], [3, 4]]"

    def test_string_with_brackets(self):
        src = '["hello [world]", "test"] rest'
        result = _slice_json_array(src, 0)
        assert result == '["hello [world]", "test"]'

    def test_no_closing(self):
        assert _slice_json_array("[1, 2, 3", 0) is None

    def test_offset(self):
        src = 'prefix [4, 5] suffix'
        assert _slice_json_array(src, 7) == "[4, 5]"

    def test_escaped_quotes(self):
        src = r'["a\"b", "c"] rest'
        result = _slice_json_array(src, 0)
        assert result is not None


class TestExtractJsonArrays:
    def test_embedded_arrays(self):
        html = '''
        <script>
        Adgmdocumentitems["alerts"] = window.alerts || [
            {"Title": "Alert No. 1 of 2026", "ContentReference": "https://example.test/alert1.pdf", "EffectiveDate": "2026-01-15T00:00:00"}
        ];
        </script>
        '''
        items = _extract_json_arrays(html)
        assert len(items) == 1
        assert items[0]["Title"] == "Alert No. 1 of 2026"

    def test_multiple_items(self):
        alerts = [
            {"Title": "Alert No. 1 of 2026", "ContentReference": "https://a.test/1.pdf", "EffectiveDate": "2026-01-15"},
            {"Title": "Alert No. 2 of 2026", "ContentReference": "https://a.test/2.pdf", "EffectiveDate": "2026-02-01"},
        ]
        html = f'Adgmdocumentitems["list"] = window.x || {json.dumps(alerts)};'
        items = _extract_json_arrays(html)
        assert len(items) == 2

    def test_no_items(self):
        assert _extract_json_arrays("<html><body>No alerts here</body></html>") == []

    def test_items_without_title_skipped(self):
        html = 'Adgmdocumentitems["x"] = y || [{"ContentReference": "url", "NoTitle": true}];'
        items = _extract_json_arrays(html)
        assert len(items) == 0


class TestCleanAdvisoryText:
    def test_removes_tlp(self):
        assert "TLP" not in _clean_advisory_text("TLP: WHITE important text")

    def test_removes_csc_references(self):
        text = _clean_advisory_text("UAE Cyber Security Council issued advisory")
        assert "Cyber Security Council" not in text

    def test_removes_section_headers(self):
        text = _clean_advisory_text("EXECUTIVE SUMMARY: This is important")
        assert "EXECUTIVE SUMMARY:" not in text
        assert "important" in text

    def test_normalizes_whitespace(self):
        text = _clean_advisory_text("hello    world     test")
        assert "  " not in text

    def test_removes_csc_url(self):
        text = _clean_advisory_text("Visit https://www.csc.gov.ae/ for more")
        assert "csc.gov.ae" not in text


class TestExtractReferenceLinks:
    def test_extracts_urls(self):
        text = "See https://nvd.nist.test/vuln/CVE-2026-12345 for details"
        links = _extract_reference_links(text)
        assert len(links) == 1
        assert "nvd.nist.test" in links[0]

    def test_filters_adgm_urls(self):
        text = "https://www.adgm.com/page and https://external.test/advisory"
        links = _extract_reference_links(text)
        assert len(links) == 1
        assert "external.test" in links[0]

    def test_filters_csc_urls(self):
        text = "https://www.csc.gov.ae/page and https://vendor.test/patch"
        links = _extract_reference_links(text)
        assert len(links) == 1
        assert "vendor.test" in links[0]

    def test_deduplicates(self):
        text = "https://example.test/a and https://example.test/a again"
        links = _extract_reference_links(text)
        assert len(links) == 1

    def test_max_12(self):
        text = " ".join(f"https://site{i}.test/page" for i in range(20))
        links = _extract_reference_links(text)
        assert len(links) <= 12

    def test_strips_trailing_punctuation(self):
        text = "See https://example.test/advisory."
        links = _extract_reference_links(text)
        assert not links[0].endswith(".")

    def test_joins_broken_urls(self):
        text = "Reference: https://example.test/long-\npath/to/advisory"
        links = _extract_reference_links(text)
        assert len(links) >= 1


class TestADGMCollector:
    def test_init(self):
        collector = ADGMCollector()
        assert collector.download_pdfs is True

    def test_init_no_pdfs(self):
        collector = ADGMCollector(download_pdfs=False)
        assert collector.download_pdfs is False

    def test_session_headers(self):
        collector = ADGMCollector()
        assert "Mozilla" in collector._session.headers["User-Agent"]
