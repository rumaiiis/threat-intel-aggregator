"""Export indicators as a plain CSV file."""

from __future__ import annotations

import csv
from pathlib import Path

from ti_aggregator.models import Indicator

COLUMNS = [
    "type",
    "value",
    "source",
    "first_seen",
    "last_seen",
    "tags",
    "confidence",
    "threat_type",
    "malware_family",
]


def export_csv(indicators: list[Indicator], output_path: str) -> str:
    """Export indicators as plain CSV. Returns the file path."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()

        for ind in indicators:
            writer.writerow({
                "type": ind.type,
                "value": ind.value,
                "source": ind.source_feed,
                "first_seen": ind.first_seen.isoformat(),
                "last_seen": ind.last_seen.isoformat(),
                "tags": ";".join(ind.tags),
                "confidence": ind.confidence,
                "threat_type": ind.threat_type or "",
                "malware_family": ind.malware_family or "",
            })

    return str(path)
