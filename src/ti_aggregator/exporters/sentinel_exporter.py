"""Export indicators in Microsoft Sentinel Threat Intelligence upload CSV format."""

from __future__ import annotations

import csv
from datetime import timedelta
from io import StringIO
from pathlib import Path

from ti_aggregator.models import Indicator

_TYPE_MAP = {
    "ipv4": "network",
    "ipv6": "network",
    "domain": "network",
    "url": "url",
    "sha256": "file",
    "md5": "file",
}

_SEVERITY_MAP = {
    range(0, 30): "Low",
    range(30, 60): "Medium",
    range(60, 85): "High",
    range(85, 101): "Critical",
}

COLUMNS = [
    "IndicatorType",
    "IndicatorValue",
    "ExpirationDateTime",
    "Action",
    "Severity",
    "Description",
    "Tags",
    "ThreatType",
    "Confidence",
    "Source",
]


def _get_severity(confidence: int) -> str:
    """Map confidence score to Sentinel severity."""
    for score_range, severity in _SEVERITY_MAP.items():
        if confidence in score_range:
            return severity
    return "Medium"


def export_sentinel_csv(indicators: list[Indicator], output_path: str) -> str:
    """Export indicators as Sentinel TI upload CSV. Returns the file path."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()

        for ind in indicators:
            expiration = ind.last_seen + timedelta(days=30)
            description_parts = []
            if ind.malware_family:
                description_parts.append(f"Malware: {ind.malware_family}")
            if ind.threat_type:
                description_parts.append(f"Type: {ind.threat_type}")

            writer.writerow({
                "IndicatorType": _TYPE_MAP.get(ind.type, "other"),
                "IndicatorValue": ind.value,
                "ExpirationDateTime": expiration.isoformat(),
                "Action": "Alert",
                "Severity": _get_severity(ind.confidence),
                "Description": ". ".join(description_parts) if description_parts else "Threat indicator",
                "Tags": ";".join(ind.tags),
                "ThreatType": ind.threat_type or "unknown",
                "Confidence": ind.confidence,
                "Source": ind.source_feed,
            })

    return str(path)
