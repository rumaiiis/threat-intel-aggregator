"""Mock feed with synthetic indicators for testing and demo."""

from __future__ import annotations

from datetime import datetime, timezone

from ti_aggregator.feeds.base import ThreatFeed
from ti_aggregator.models import FeedMetadata, Indicator


class MockFeed(ThreatFeed):
    """Deterministic mock feed returning synthetic IOCs."""

    @property
    def name(self) -> str:
        return "mock"

    @property
    def metadata(self) -> FeedMetadata:
        return FeedMetadata(
            name="mock",
            url="https://example.test/mock-feed",
            description="Synthetic indicators for testing and demonstration",
            license="MIT",
        )

    def fetch(self) -> list[Indicator]:
        """Return 20 deterministic synthetic indicators."""
        now = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
        indicators = [
            Indicator(
                type="ipv4", value="192.0.2.10", source_feed="mock",
                first_seen=now, last_seen=now, tags=["c2", "botnet"],
                confidence=90, threat_type="c2", malware_family="Emotet",
            ),
            Indicator(
                type="ipv4", value="192.0.2.20", source_feed="mock",
                first_seen=now, last_seen=now, tags=["scanner"],
                confidence=60, threat_type="malware",
            ),
            Indicator(
                type="ipv4", value="198.51.100.1", source_feed="mock",
                first_seen=now, last_seen=now, tags=["c2"],
                confidence=85, threat_type="c2", malware_family="QakBot",
            ),
            Indicator(
                type="ipv4", value="198.51.100.2", source_feed="mock",
                first_seen=now, last_seen=now, tags=["phishing"],
                confidence=70, threat_type="phishing",
            ),
            Indicator(
                type="ipv4", value="198.51.100.3", source_feed="mock",
                first_seen=now, last_seen=now, tags=["malware"],
                confidence=75, threat_type="malware", malware_family="IcedID",
            ),
            Indicator(
                type="domain", value="evil-c2.test", source_feed="mock",
                first_seen=now, last_seen=now, tags=["c2", "dga"],
                confidence=95, threat_type="c2", malware_family="Emotet",
            ),
            Indicator(
                type="domain", value="phish-login.test", source_feed="mock",
                first_seen=now, last_seen=now, tags=["phishing", "credential-theft"],
                confidence=80, threat_type="phishing",
            ),
            Indicator(
                type="domain", value="malware-drop.test", source_feed="mock",
                first_seen=now, last_seen=now, tags=["malware-distribution"],
                confidence=85, threat_type="malware",
            ),
            Indicator(
                type="domain", value="ransomware-panel.test", source_feed="mock",
                first_seen=now, last_seen=now, tags=["ransomware", "c2"],
                confidence=95, threat_type="c2", malware_family="LockBit",
            ),
            Indicator(
                type="domain", value="exploit-kit.test", source_feed="mock",
                first_seen=now, last_seen=now, tags=["exploit-kit"],
                confidence=70, threat_type="malware",
            ),
            Indicator(
                type="url", value="http://phish-login.test/wp-login.php", source_feed="mock",
                first_seen=now, last_seen=now, tags=["phishing"],
                confidence=80, threat_type="phishing",
            ),
            Indicator(
                type="url", value="http://malware-drop.test/payload.exe", source_feed="mock",
                first_seen=now, last_seen=now, tags=["malware-distribution"],
                confidence=90, threat_type="malware", malware_family="AgentTesla",
            ),
            Indicator(
                type="url", value="https://evil-c2.test/gate.php", source_feed="mock",
                first_seen=now, last_seen=now, tags=["c2"],
                confidence=95, threat_type="c2", malware_family="Emotet",
            ),
            Indicator(
                type="url", value="http://198.51.100.2/phishing/index.html", source_feed="mock",
                first_seen=now, last_seen=now, tags=["phishing"],
                confidence=75, threat_type="phishing",
            ),
            Indicator(
                type="sha256",
                value="a" * 64,
                source_feed="mock",
                first_seen=now, last_seen=now, tags=["trojan"],
                confidence=90, threat_type="malware", malware_family="Emotet",
            ),
            Indicator(
                type="sha256",
                value="b" * 64,
                source_feed="mock",
                first_seen=now, last_seen=now, tags=["ransomware"],
                confidence=95, threat_type="malware", malware_family="LockBit",
            ),
            Indicator(
                type="sha256",
                value="c" * 64,
                source_feed="mock",
                first_seen=now, last_seen=now, tags=["stealer"],
                confidence=80, threat_type="malware", malware_family="AgentTesla",
            ),
            Indicator(
                type="md5",
                value="d" * 32,
                source_feed="mock",
                first_seen=now, last_seen=now, tags=["trojan"],
                confidence=70, threat_type="malware", malware_family="QakBot",
            ),
            Indicator(
                type="md5",
                value="e" * 32,
                source_feed="mock",
                first_seen=now, last_seen=now, tags=["dropper"],
                confidence=65, threat_type="malware", malware_family="IcedID",
            ),
            Indicator(
                type="ipv6", value="2001:db8::dead:beef", source_feed="mock",
                first_seen=now, last_seen=now, tags=["c2"],
                confidence=60, threat_type="c2",
            ),
        ]
        return indicators


class MockFeedB(ThreatFeed):
    """Second mock feed with partial overlap for testing overlap analysis."""

    @property
    def name(self) -> str:
        return "mock-b"

    @property
    def metadata(self) -> FeedMetadata:
        return FeedMetadata(
            name="mock-b",
            url="https://example.test/mock-feed-b",
            description="Second synthetic feed for overlap testing",
            license="MIT",
        )

    def fetch(self) -> list[Indicator]:
        """Return indicators that partially overlap with MockFeed."""
        now = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
        return [
            Indicator(
                type="ipv4", value="192.0.2.10", source_feed="mock-b",
                first_seen=now, last_seen=now, tags=["botnet"],
                confidence=85, threat_type="c2", malware_family="Emotet",
            ),
            Indicator(
                type="domain", value="evil-c2.test", source_feed="mock-b",
                first_seen=now, last_seen=now, tags=["c2"],
                confidence=90, threat_type="c2",
            ),
            Indicator(
                type="sha256", value="a" * 64, source_feed="mock-b",
                first_seen=now, last_seen=now, tags=["malware"],
                confidence=88, threat_type="malware",
            ),
            Indicator(
                type="ipv4", value="203.0.113.50", source_feed="mock-b",
                first_seen=now, last_seen=now, tags=["scanner"],
                confidence=55, threat_type="malware",
            ),
            Indicator(
                type="domain", value="unique-to-b.test", source_feed="mock-b",
                first_seen=now, last_seen=now, tags=["phishing"],
                confidence=70, threat_type="phishing",
            ),
        ]
