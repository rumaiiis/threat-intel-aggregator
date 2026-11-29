"""Export indicators as a STIX 2.1 bundle."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ti_aggregator.models import Indicator

STIX_SPEC_VERSION = "2.1"


def _deterministic_id(prefix: str, seed: str) -> str:
    """Generate a deterministic STIX ID from a seed string."""
    ns = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
    return f"{prefix}--{uuid.uuid5(ns, seed)}"


def _build_pattern(ioc_type: str, value: str) -> str:
    """Build a STIX pattern string from an indicator type and value."""
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    patterns = {
        "ipv4": f"[ipv4-addr:value = '{escaped}']",
        "ipv6": f"[ipv6-addr:value = '{escaped}']",
        "domain": f"[domain-name:value = '{escaped}']",
        "url": f"[url:value = '{escaped}']",
        "sha256": f"[file:hashes.'SHA-256' = '{escaped}']",
        "md5": f"[file:hashes.MD5 = '{escaped}']",
    }
    return patterns.get(ioc_type, f"[artifact:payload_bin = '{escaped}']")


def _build_indicator(ind: Indicator) -> dict:
    """Build a single STIX indicator object."""
    stix_id = _deterministic_id("indicator", f"{ind.type}:{ind.value}")
    labels = []
    if ind.threat_type:
        labels.append(ind.threat_type)
    labels.extend(ind.tags[:5])

    description_parts = [f"Source: {ind.source_feed}"]
    if ind.malware_family:
        description_parts.append(f"Malware: {ind.malware_family}")
    if ind.threat_type:
        description_parts.append(f"Type: {ind.threat_type}")

    return {
        "type": "indicator",
        "spec_version": STIX_SPEC_VERSION,
        "id": stix_id,
        "created": ind.first_seen.isoformat(),
        "modified": ind.last_seen.isoformat(),
        "name": f"{ind.type}: {ind.value}",
        "description": ". ".join(description_parts),
        "indicator_types": ["malicious-activity"],
        "pattern": _build_pattern(ind.type, ind.value),
        "pattern_type": "stix",
        "valid_from": ind.first_seen.isoformat(),
        "confidence": ind.confidence,
        "labels": labels,
    }


def export_stix(indicators: list[Indicator], output_path: str) -> str:
    """Export indicators as a STIX 2.1 bundle JSON file. Returns the file path."""
    identity = {
        "type": "identity",
        "spec_version": STIX_SPEC_VERSION,
        "id": _deterministic_id("identity", "ti-aggregator"),
        "created": datetime.now(timezone.utc).isoformat(),
        "modified": datetime.now(timezone.utc).isoformat(),
        "name": "TI Aggregator",
        "identity_class": "system",
    }

    objects = [identity]
    for ind in indicators:
        objects.append(_build_indicator(ind))

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(bundle, indent=2, default=str), encoding="utf-8")
    return str(path)
