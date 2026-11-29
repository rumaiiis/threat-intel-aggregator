"""Tests for export modules."""

import csv
import json

from ti_aggregator.exporters.stix_exporter import export_stix
from ti_aggregator.exporters.sentinel_exporter import export_sentinel_csv
from ti_aggregator.exporters.csv_exporter import export_csv


def test_stix_bundle_structure(mock_indicators, tmp_path):
    path = export_stix(mock_indicators, str(tmp_path / "test.stix.json"))
    with open(path) as f:
        bundle = json.load(f)
    assert bundle["type"] == "bundle"
    assert len(bundle["objects"]) == 21  # 1 identity + 20 indicators


def test_stix_indicator_has_pattern(mock_indicators, tmp_path):
    path = export_stix(mock_indicators[:1], str(tmp_path / "test.stix.json"))
    with open(path) as f:
        bundle = json.load(f)
    indicator = [o for o in bundle["objects"] if o["type"] == "indicator"][0]
    assert "ipv4-addr:value" in indicator["pattern"]
    assert indicator["spec_version"] == "2.1"


def test_stix_hash_pattern(mock_indicators, tmp_path):
    sha_inds = [i for i in mock_indicators if i.type == "sha256"][:1]
    path = export_stix(sha_inds, str(tmp_path / "test.stix.json"))
    with open(path) as f:
        bundle = json.load(f)
    indicator = [o for o in bundle["objects"] if o["type"] == "indicator"][0]
    assert "file:hashes.'SHA-256'" in indicator["pattern"]


def test_sentinel_csv_format(mock_indicators, tmp_path):
    path = export_sentinel_csv(mock_indicators, str(tmp_path / "sentinel.csv"))
    with open(path) as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    assert len(rows) == 20
    assert "IndicatorType" in rows[0]
    assert "IndicatorValue" in rows[0]
    assert "ExpirationDateTime" in rows[0]
    assert "Confidence" in rows[0]


def test_sentinel_csv_severity_mapping(mock_indicators, tmp_path):
    path = export_sentinel_csv(mock_indicators, str(tmp_path / "sentinel.csv"))
    with open(path) as f:
        reader = csv.DictReader(f)
        severities = {row["Severity"] for row in reader}
    assert len(severities) > 1


def test_plain_csv_format(mock_indicators, tmp_path):
    path = export_csv(mock_indicators, str(tmp_path / "plain.csv"))
    with open(path) as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    assert len(rows) == 20
    assert rows[0]["type"] in ("ipv4", "ipv6", "domain", "url", "sha256", "md5")
    assert rows[0]["source"] == "mock"


def test_plain_csv_has_all_columns(mock_indicators, tmp_path):
    path = export_csv(mock_indicators, str(tmp_path / "plain.csv"))
    with open(path) as f:
        reader = csv.DictReader(f)
        row = next(reader)
    expected = {"type", "value", "source", "first_seen", "last_seen", "tags", "confidence", "threat_type", "malware_family"}
    assert expected == set(row.keys())
