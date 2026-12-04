"""Threat actor profiling -- maps IOCs to threat actor TTPs and infrastructure patterns."""

from __future__ import annotations

from dataclasses import dataclass, field
from collections import Counter, defaultdict
from typing import Optional

from ti_aggregator.models import Indicator


@dataclass
class ThreatActorProfile:
    name: str
    aliases: list[str] = field(default_factory=list)
    indicator_count: int = 0
    ioc_types: dict[str, int] = field(default_factory=dict)
    malware_families: list[str] = field(default_factory=list)
    ttps: list[TTPMapping] = field(default_factory=list)
    infrastructure: InfrastructureProfile | None = None
    confidence: float = 0.0
    activity_period_days: int = 0


@dataclass
class TTPMapping:
    tactic: str
    technique_id: str
    technique_name: str
    indicator_evidence: list[str] = field(default_factory=list)


@dataclass
class InfrastructureProfile:
    total_ips: int = 0
    total_domains: int = 0
    total_urls: int = 0
    top_tlds: list[str] = field(default_factory=list)
    hosting_providers: list[str] = field(default_factory=list)
    geographic_hints: list[str] = field(default_factory=list)


KNOWN_THREAT_ACTORS: dict[str, dict] = {
    "lazarus": {
        "aliases": ["Hidden Cobra", "ZINC", "Diamond Sleet"],
        "malware": ["bankshot", "fallchill", "hotcroissant", "blindingcan"],
        "ttps": [
            ("Initial Access", "T1566.001", "Spearphishing Attachment"),
            ("Execution", "T1059.001", "PowerShell"),
            ("Persistence", "T1547.001", "Registry Run Keys"),
            ("Defense Evasion", "T1070.004", "File Deletion"),
            ("Collection", "T1560.001", "Archive via Utility"),
            ("Exfiltration", "T1048.003", "Exfil over Unencrypted Protocol"),
        ],
    },
    "apt28": {
        "aliases": ["Fancy Bear", "Sofacy", "Forest Blizzard", "STRONTIUM"],
        "malware": ["xagent", "seduploader", "chopstick", "zebrocy"],
        "ttps": [
            ("Initial Access", "T1566.002", "Spearphishing Link"),
            ("Execution", "T1059.003", "Windows Command Shell"),
            ("Credential Access", "T1110.003", "Password Spraying"),
            ("Lateral Movement", "T1021.001", "RDP"),
            ("Collection", "T1005", "Data from Local System"),
        ],
    },
    "apt29": {
        "aliases": ["Cozy Bear", "Midnight Blizzard", "NOBELIUM"],
        "malware": ["sunburst", "envyscout", "boombox", "wellmail"],
        "ttps": [
            ("Initial Access", "T1195.002", "Supply Chain Compromise"),
            ("Execution", "T1059.001", "PowerShell"),
            ("Persistence", "T1078", "Valid Accounts"),
            ("Defense Evasion", "T1036.005", "Match Legitimate Name"),
            ("Command and Control", "T1071.001", "Web Protocols"),
        ],
    },
    "fin7": {
        "aliases": ["Carbanak", "Carbon Spider"],
        "malware": ["carbanak", "pillowmint", "tirion", "birdwatch"],
        "ttps": [
            ("Initial Access", "T1566.001", "Spearphishing Attachment"),
            ("Execution", "T1059.005", "Visual Basic"),
            ("Persistence", "T1053.005", "Scheduled Task"),
            ("Defense Evasion", "T1218.011", "Rundll32"),
        ],
    },
    "lockbit": {
        "aliases": ["LockBit 3.0", "LockBit Black"],
        "malware": ["lockbit", "stealbit"],
        "ttps": [
            ("Initial Access", "T1078", "Valid Accounts"),
            ("Execution", "T1059.001", "PowerShell"),
            ("Defense Evasion", "T1562.001", "Disable Security Tools"),
            ("Impact", "T1486", "Data Encrypted for Impact"),
            ("Impact", "T1490", "Inhibit System Recovery"),
        ],
    },
}


def _extract_tld(domain: str) -> str:
    parts = domain.rstrip(".").split(".")
    if len(parts) >= 2:
        return parts[-1]
    return ""


def _infer_actor(indicators: list[Indicator]) -> list[tuple[str, float]]:
    families = set()
    tags = set()
    for ind in indicators:
        if ind.malware_family:
            families.add(ind.malware_family.lower())
        for tag in ind.tags:
            tags.add(tag.lower())

    matches: list[tuple[str, float]] = []
    for actor_name, info in KNOWN_THREAT_ACTORS.items():
        score = 0.0
        known_malware = set(info["malware"])
        overlap = families & known_malware
        if overlap:
            score += 0.5 * (len(overlap) / len(known_malware))

        alias_matches = sum(1 for a in info["aliases"] if a.lower() in tags)
        if alias_matches:
            score += 0.3

        if actor_name in tags:
            score += 0.2

        if score > 0.1:
            matches.append((actor_name, min(score, 1.0)))

    matches.sort(key=lambda x: x[1], reverse=True)
    return matches


def profile_indicators(indicators: list[Indicator]) -> list[ThreatActorProfile]:
    actor_matches = _infer_actor(indicators)
    profiles: list[ThreatActorProfile] = []

    for actor_name, confidence in actor_matches:
        actor_info = KNOWN_THREAT_ACTORS.get(actor_name, {})

        type_counts = Counter(ind.type for ind in indicators)
        families = list(set(
            ind.malware_family for ind in indicators
            if ind.malware_family and ind.malware_family.lower() in set(actor_info.get("malware", []))
        ))

        ttps = [
            TTPMapping(
                tactic=t[0],
                technique_id=t[1],
                technique_name=t[2],
            )
            for t in actor_info.get("ttps", [])
        ]

        domains = [ind for ind in indicators if ind.type == "domain"]
        ips = [ind for ind in indicators if ind.type in ("ipv4", "ip")]
        urls = [ind for ind in indicators if ind.type == "url"]

        tlds = Counter(_extract_tld(d.value) for d in domains if _extract_tld(d.value))
        top_tlds = [tld for tld, _ in tlds.most_common(5)]

        timestamps = [ind.first_seen for ind in indicators] + [ind.last_seen for ind in indicators]
        if timestamps:
            activity_days = (max(timestamps) - min(timestamps)).days
        else:
            activity_days = 0

        infra = InfrastructureProfile(
            total_ips=len(ips),
            total_domains=len(domains),
            total_urls=len(urls),
            top_tlds=top_tlds,
        )

        profiles.append(ThreatActorProfile(
            name=actor_name,
            aliases=actor_info.get("aliases", []),
            indicator_count=len(indicators),
            ioc_types=dict(type_counts),
            malware_families=families,
            ttps=ttps,
            infrastructure=infra,
            confidence=confidence,
            activity_period_days=activity_days,
        ))

    return profiles


def print_profiles(profiles: list[ThreatActorProfile]) -> None:
    print("=" * 70)
    print("  THREAT ACTOR PROFILING")
    print("=" * 70)

    if not profiles:
        print("  No threat actor matches found.")
        print("=" * 70)
        return

    for p in profiles:
        print(f"\n  {p.name.upper()} (confidence: {p.confidence:.0%})")
        if p.aliases:
            print(f"  Also known as: {', '.join(p.aliases)}")
        print(f"  IOCs: {p.indicator_count} | Activity span: {p.activity_period_days} days")

        if p.malware_families:
            print(f"  Malware: {', '.join(p.malware_families)}")

        if p.ttps:
            print(f"  TTPs:")
            for ttp in p.ttps:
                print(f"    {ttp.technique_id} ({ttp.technique_name}) -- {ttp.tactic}")

        if p.infrastructure:
            infra = p.infrastructure
            print(f"  Infrastructure: {infra.total_ips} IPs, {infra.total_domains} domains, {infra.total_urls} URLs")
            if infra.top_tlds:
                print(f"  Top TLDs: {', '.join(infra.top_tlds)}")

    print("=" * 70)
