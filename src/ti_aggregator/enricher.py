"""Optional indicator enrichment via external APIs."""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass
from typing import Optional

import requests

logger = logging.getLogger(__name__)


@dataclass
class EnrichmentResult:
    """Result from an enrichment API lookup."""

    source: str
    indicator: str
    is_malicious: bool
    score: Optional[int] = None
    details: Optional[str] = None


def enrich_virustotal(value: str, ioc_type: str) -> Optional[EnrichmentResult]:
    """Check an indicator against VirusTotal. Requires VT_API_KEY env var."""
    api_key = os.environ.get("VT_API_KEY", "").strip()
    if not api_key:
        return None

    type_map = {
        "sha256": "files",
        "md5": "files",
        "domain": "domains",
        "ipv4": "ip_addresses",
        "url": "urls",
    }
    endpoint = type_map.get(ioc_type)
    if not endpoint:
        return None

    headers = {"x-apikey": api_key}
    try:
        if ioc_type == "url":
            import base64
            url_id = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
            url = f"https://www.virustotal.com/api/v3/{endpoint}/{url_id}"
        else:
            url = f"https://www.virustotal.com/api/v3/{endpoint}/{value}"

        resp = requests.get(url, headers=headers, timeout=15)
        if resp.status_code == 404:
            return EnrichmentResult(source="virustotal", indicator=value, is_malicious=False)
        resp.raise_for_status()
        data = resp.json()

        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total = sum(stats.values()) if stats else 0

        return EnrichmentResult(
            source="virustotal",
            indicator=value,
            is_malicious=malicious > 3,
            score=malicious,
            details=f"{malicious}/{total} detections",
        )
    except requests.RequestException as exc:
        logger.warning("VirusTotal lookup failed for %s: %s", value, exc)
        return None


def enrich_abuseipdb(ip: str) -> Optional[EnrichmentResult]:
    """Check an IP against AbuseIPDB. Requires ABUSEIPDB_API_KEY env var."""
    api_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        return None

    headers = {"Key": api_key, "Accept": "application/json"}
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers=headers,
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {})
        score = data.get("abuseConfidenceScore", 0)

        return EnrichmentResult(
            source="abuseipdb",
            indicator=ip,
            is_malicious=score > 50,
            score=score,
            details=f"Abuse confidence: {score}%, reports: {data.get('totalReports', 0)}",
        )
    except requests.RequestException as exc:
        logger.warning("AbuseIPDB lookup failed for %s: %s", ip, exc)
        return None


def enrich_indicator(value: str, ioc_type: str) -> list[EnrichmentResult]:
    """Run all available enrichments for an indicator."""
    results: list[EnrichmentResult] = []

    vt = enrich_virustotal(value, ioc_type)
    if vt:
        results.append(vt)
        time.sleep(0.3)

    if ioc_type in ("ipv4", "ipv6"):
        abuse = enrich_abuseipdb(value)
        if abuse:
            results.append(abuse)
            time.sleep(0.3)

    return results
