"""Monitor threat intelligence feed health -- freshness, error rates, duplicate IOCs."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any


@dataclass
class FeedStatus:
    feed_name: str = ""
    last_success: datetime | None = None
    last_error: datetime | None = None
    last_error_msg: str = ""
    total_fetches: int = 0
    successful_fetches: int = 0
    failed_fetches: int = 0
    total_iocs_returned: int = 0
    unique_iocs_returned: int = 0
    duplicate_rate: float = 0.0
    avg_response_ms: float = 0.0
    is_healthy: bool = True
    issues: list[str] = field(default_factory=list)


@dataclass
class FeedHealthReport:
    total_feeds: int = 0
    healthy_feeds: int = 0
    degraded_feeds: int = 0
    down_feeds: int = 0
    feed_statuses: list[FeedStatus] = field(default_factory=list)
    overall_health: str = "healthy"


def assess_feed_health(
    feed_name: str,
    fetch_results: list[dict[str, Any]],
    staleness_hours: int = 24,
) -> FeedStatus:
    """Assess health of a single feed from its fetch history."""
    status = FeedStatus(feed_name=feed_name)

    if not fetch_results:
        status.is_healthy = False
        status.issues.append("No fetch history available")
        return status

    status.total_fetches = len(fetch_results)
    total_iocs = 0
    unique_iocs: set[str] = set()
    response_times: list[float] = []

    for result in fetch_results:
        if result.get("success", False):
            status.successful_fetches += 1
            ts = result.get("timestamp")
            if ts:
                parsed = datetime.fromisoformat(ts) if isinstance(ts, str) else ts
                if status.last_success is None or parsed > status.last_success:
                    status.last_success = parsed
        else:
            status.failed_fetches += 1
            ts = result.get("timestamp")
            if ts:
                parsed = datetime.fromisoformat(ts) if isinstance(ts, str) else ts
                if status.last_error is None or parsed > status.last_error:
                    status.last_error = parsed
                    status.last_error_msg = result.get("error", "Unknown error")

        iocs = result.get("iocs", [])
        total_iocs += len(iocs)
        for ioc in iocs:
            val = ioc.get("value", "") if isinstance(ioc, dict) else str(ioc)
            unique_iocs.add(val)

        if "response_ms" in result:
            response_times.append(result["response_ms"])

    status.total_iocs_returned = total_iocs
    status.unique_iocs_returned = len(unique_iocs)
    status.duplicate_rate = round(
        (1 - len(unique_iocs) / total_iocs) * 100 if total_iocs > 0 else 0, 1
    )
    status.avg_response_ms = round(
        sum(response_times) / len(response_times) if response_times else 0, 1
    )

    error_rate = status.failed_fetches / status.total_fetches if status.total_fetches > 0 else 0
    if error_rate > 0.5:
        status.is_healthy = False
        status.issues.append(f"High error rate: {error_rate:.0%}")

    now = datetime.now(timezone.utc)
    if status.last_success:
        hours_since = (now - status.last_success).total_seconds() / 3600
        if hours_since > staleness_hours:
            status.is_healthy = False
            status.issues.append(f"Stale: last success {hours_since:.0f}h ago")
    else:
        status.is_healthy = False
        status.issues.append("No successful fetches recorded")

    if status.duplicate_rate > 50:
        status.issues.append(f"High duplicate rate: {status.duplicate_rate}%")

    if status.avg_response_ms > 10000:
        status.issues.append(f"Slow responses: avg {status.avg_response_ms:.0f}ms")

    return status


def build_health_report(feed_statuses: list[FeedStatus]) -> FeedHealthReport:
    """Build an overall health report from individual feed statuses."""
    healthy = sum(1 for s in feed_statuses if s.is_healthy and not s.issues)
    degraded = sum(1 for s in feed_statuses if s.is_healthy and s.issues)
    down = sum(1 for s in feed_statuses if not s.is_healthy)

    if down > len(feed_statuses) / 2:
        overall = "critical"
    elif down > 0 or degraded > len(feed_statuses) / 3:
        overall = "degraded"
    else:
        overall = "healthy"

    return FeedHealthReport(
        total_feeds=len(feed_statuses),
        healthy_feeds=healthy,
        degraded_feeds=degraded,
        down_feeds=down,
        feed_statuses=sorted(feed_statuses, key=lambda s: (s.is_healthy, -len(s.issues))),
        overall_health=overall,
    )


def format_health_report(report: FeedHealthReport) -> str:
    """Format feed health report as terminal text."""
    lines = [
        "Threat Intelligence Feed Health Report",
        "=" * 60,
        f"Overall: {report.overall_health.upper()}",
        f"Feeds: {report.total_feeds} total, {report.healthy_feeds} healthy, "
        f"{report.degraded_feeds} degraded, {report.down_feeds} down",
        "",
        f"{'Feed':<25s} {'Status':<10s} {'Success':>8s} {'IOCs':>8s} {'Dupes':>7s} {'Latency':>8s}",
        "-" * 70,
    ]

    for s in report.feed_statuses:
        status = "UP" if s.is_healthy else "DOWN"
        success_str = f"{s.successful_fetches}/{s.total_fetches}"
        lines.append(
            f"{s.feed_name:<25s} {status:<10s} {success_str:>8s} "
            f"{s.unique_iocs_returned:>8d} {s.duplicate_rate:>5.1f}% "
            f"{s.avg_response_ms:>6.0f}ms"
        )
        for issue in s.issues:
            lines.append(f"  ! {issue}")

    return "\n".join(lines)
