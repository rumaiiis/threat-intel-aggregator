"""IOC correlation engine -- links indicators across feeds and identifies infrastructure clusters."""

from __future__ import annotations

from dataclasses import dataclass, field
from collections import defaultdict
from typing import Optional

from ti_aggregator.models import Indicator


@dataclass
class CorrelationLink:
    indicator_a: str
    indicator_b: str
    link_type: str
    confidence: float
    shared_feeds: list[str] = field(default_factory=list)
    shared_tags: list[str] = field(default_factory=list)


@dataclass
class InfrastructureCluster:
    cluster_id: str
    indicators: list[Indicator] = field(default_factory=list)
    malware_families: list[str] = field(default_factory=list)
    threat_types: list[str] = field(default_factory=list)
    feed_sources: list[str] = field(default_factory=list)
    confidence: float = 0.0

    @property
    def size(self) -> int:
        return len(self.indicators)


@dataclass
class CorrelationReport:
    total_indicators: int
    total_links: int
    total_clusters: int
    links: list[CorrelationLink]
    clusters: list[InfrastructureCluster]


def _extract_domain(value: str) -> str:
    if "/" in value:
        parts = value.split("/")
        for part in parts:
            if "." in part and not part.replace(".", "").isdigit():
                return part.lower()
    return ""


def _ip_subnet(ip: str, mask: int = 24) -> str:
    parts = ip.split(".")
    if len(parts) != 4:
        return ""
    return ".".join(parts[:3]) + ".0"


def correlate_indicators(indicators: list[Indicator]) -> CorrelationReport:
    links: list[CorrelationLink] = []

    by_family: dict[str, list[Indicator]] = defaultdict(list)
    by_threat: dict[str, list[Indicator]] = defaultdict(list)
    by_subnet: dict[str, list[Indicator]] = defaultdict(list)
    by_domain: dict[str, list[Indicator]] = defaultdict(list)
    by_tag: dict[str, list[Indicator]] = defaultdict(list)

    for ind in indicators:
        if ind.malware_family:
            by_family[ind.malware_family.lower()].append(ind)
        if ind.threat_type:
            by_threat[ind.threat_type.lower()].append(ind)
        if ind.type in ("ipv4", "ip"):
            subnet = _ip_subnet(ind.value)
            if subnet:
                by_subnet[subnet].append(ind)
        if ind.type in ("domain", "url"):
            domain = _extract_domain(ind.value) if ind.type == "url" else ind.value.lower()
            if domain:
                by_domain[domain].append(ind)
        for tag in ind.tags:
            by_tag[tag.lower()].append(ind)

    for family, group in by_family.items():
        if len(group) < 2:
            continue
        for i, a in enumerate(group):
            for b in group[i + 1:]:
                if a.value == b.value:
                    continue
                shared_feeds = list(set([a.source_feed]) & set([b.source_feed]))
                shared_tags = list(set(a.tags) & set(b.tags))
                links.append(CorrelationLink(
                    indicator_a=a.value,
                    indicator_b=b.value,
                    link_type=f"malware_family:{family}",
                    confidence=0.8,
                    shared_feeds=shared_feeds,
                    shared_tags=shared_tags,
                ))

    for subnet, group in by_subnet.items():
        if len(group) < 2:
            continue
        feeds = list(set(ind.source_feed for ind in group))
        if len(feeds) > 1:
            for i, a in enumerate(group):
                for b in group[i + 1:]:
                    if a.source_feed != b.source_feed:
                        links.append(CorrelationLink(
                            indicator_a=a.value,
                            indicator_b=b.value,
                            link_type=f"shared_subnet:{subnet}",
                            confidence=0.5,
                            shared_feeds=list(set([a.source_feed, b.source_feed])),
                        ))

    clusters = _build_clusters(indicators, links)

    return CorrelationReport(
        total_indicators=len(indicators),
        total_links=len(links),
        total_clusters=len(clusters),
        links=links,
        clusters=clusters,
    )


def _build_clusters(
    indicators: list[Indicator],
    links: list[CorrelationLink],
) -> list[InfrastructureCluster]:
    value_to_ind: dict[str, Indicator] = {ind.value: ind for ind in indicators}
    adjacency: dict[str, set[str]] = defaultdict(set)
    for link in links:
        adjacency[link.indicator_a].add(link.indicator_b)
        adjacency[link.indicator_b].add(link.indicator_a)

    visited: set[str] = set()
    clusters: list[InfrastructureCluster] = []
    cluster_num = 0

    for start in adjacency:
        if start in visited:
            continue
        cluster_num += 1
        component: set[str] = set()
        stack = [start]
        while stack:
            node = stack.pop()
            if node in component:
                continue
            component.add(node)
            visited.add(node)
            stack.extend(adjacency[node] - component)

        if len(component) < 2:
            continue

        cluster_inds = [value_to_ind[v] for v in component if v in value_to_ind]
        families = list(set(ind.malware_family for ind in cluster_inds if ind.malware_family))
        threats = list(set(ind.threat_type for ind in cluster_inds if ind.threat_type))
        feeds = list(set(ind.source_feed for ind in cluster_inds))
        avg_conf = sum(ind.confidence for ind in cluster_inds) / max(len(cluster_inds), 1)

        clusters.append(InfrastructureCluster(
            cluster_id=f"CLUSTER-{cluster_num:03d}",
            indicators=cluster_inds,
            malware_families=families,
            threat_types=threats,
            feed_sources=feeds,
            confidence=avg_conf / 100.0,
        ))

    clusters.sort(key=lambda c: c.size, reverse=True)
    return clusters


def print_correlation_report(report: CorrelationReport) -> None:
    print("=" * 70)
    print("  IOC CORRELATION REPORT")
    print("=" * 70)
    print(f"  Indicators analyzed: {report.total_indicators}")
    print(f"  Correlation links:   {report.total_links}")
    print(f"  Infrastructure clusters: {report.total_clusters}")

    if report.clusters:
        print(f"\n  {'Cluster':<15} {'Size':>5} {'Families':<25} {'Feeds':>5} {'Conf':>6}")
        print("  " + "-" * 60)
        for c in report.clusters[:15]:
            families = ", ".join(c.malware_families[:3]) or "unknown"
            print(
                f"  {c.cluster_id:<15} {c.size:>5} {families:<25} "
                f"{len(c.feed_sources):>5} {c.confidence:>5.0%}"
            )

    if report.links:
        print(f"\n  Top correlation links:")
        sorted_links = sorted(report.links, key=lambda l: l.confidence, reverse=True)
        for link in sorted_links[:10]:
            print(f"    {link.indicator_a} <-> {link.indicator_b}")
            print(f"      Type: {link.link_type} | Confidence: {link.confidence:.0%}")

    print("=" * 70)
