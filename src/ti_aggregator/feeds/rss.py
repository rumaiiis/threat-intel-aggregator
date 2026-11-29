"""RSS feed connector for security advisory and threat landscape articles."""

from __future__ import annotations

import hashlib
import html
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

import requests

from ti_aggregator.models import Article

logger = logging.getLogger(__name__)

RSS_FEEDS: list[dict[str, str]] = [
    {"source": "Intezer", "url": "https://intezer.com/blog/feed/"},
    {"source": "Dropzone AI", "url": "https://www.dropzone.ai/rss.xml"},
    {"source": "Torq", "url": "https://torq.io/blog/feed/"},
    {"source": "Radiant Security", "url": "https://radiantsecurity.ai/feed/"},
    {"source": "Google Security Blog", "url": "https://security.googleblog.com/feeds/posts/default"},
    {"source": "Hugging Face Blog", "url": "https://huggingface.co/blog/feed.xml"},
    {"source": "Trail of Bits", "url": "https://www.trailofbits.com/feed/"},
    {"source": "OWASP Blog", "url": "https://owasp.org/blog/feed.xml"},
    {"source": "NIST Cybersecurity Insights", "url": "https://www.nist.gov/blogs/cybersecurity-insights/rss.xml"},
    {"source": "Wiz Research", "url": "https://www.wiz.io/blog/rss.xml"},
    {"source": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/"},
    {"source": "Cybersecurity News", "url": "https://cybersecuritynews.com/feed/"},
    {"source": "Dark Reading", "url": "https://www.darkreading.com/rss.xml"},
    {"source": "KrebsOnSecurity", "url": "https://krebsonsecurity.com/feed/"},
    {"source": "CyberScoop", "url": "https://cyberscoop.com/feed/"},
    {"source": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews"},
    {"source": "Fortinet Threat Research", "url": "https://feeds.fortinet.com/fortinet/blog/threat-research"},
    {"source": "Fortinet PSIRT", "url": "https://feeds.fortinet.com/fortinet/blog/psirt"},
    {"source": "Microsoft Security Blog", "url": "https://www.microsoft.com/en-us/security/blog/feed/"},
    {"source": "Microsoft MSRC", "url": "https://api.msrc.microsoft.com/update-guide/rss"},
    {"source": "Palo Alto Security Advisories", "url": "https://security.paloaltonetworks.com/rss.xml"},
    {"source": "Check Point Research", "url": "https://research.checkpoint.com/feed/"},
    {"source": "VMware Security Advisories", "url": "https://www.vmware.com/security/advisories.xml"},
    {"source": "Cisco PSIRT", "url": "https://tools.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"},
    {"source": "Trend Micro", "url": "http://feeds.feedburner.com/TrendmicroSecurityNews"},
    {"source": "Ubuntu Security Notices", "url": "https://ubuntu.com/security/notices/rss.xml"},
    {"source": "Red Hat Security", "url": "https://www.redhat.com/en/rss/blog/channel/security"},
    {"source": "Huntress", "url": "https://www.huntress.com/blog/rss.xml"},
    {"source": "Help Net Security", "url": "https://www.helpnetsecurity.com/feed/"},
    {"source": "Tenable", "url": "https://www.tenable.com/blog/feed"},
    {"source": "Mandiant", "url": "https://www.mandiant.com/resources/blog/rss.xml"},
    {"source": "CrowdStrike", "url": "https://www.crowdstrike.com/blog/feed/"},
    {"source": "Cisco Talos", "url": "https://blog.talosintelligence.com/feeds/posts/default?alt=rss"},
    {"source": "Cisco Security Blog", "url": "https://blogs.cisco.com/security/talos/feed"},
    {"source": "ESET WeLiveSecurity", "url": "https://www.welivesecurity.com/feed/"},
    {"source": "Rapid7", "url": "https://blog.rapid7.com/rss/"},
    {"source": "Qualys", "url": "https://blog.qualys.com/feed"},
    {"source": "NCSC UK", "url": "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml"},
    {"source": "Exploit-DB", "url": "https://www.exploit-db.com/rss.xml"},
    {"source": "Vulners", "url": "https://vulners.com/rss.xml"},
    {"source": "FortiGuard Incident Response", "url": "https://fortiguard.com/rss/ir.xml"},
    {"source": "FortiGuard Threat Signal", "url": "https://filestore.fortinet.com/fortiguard/rss/threatsignal.xml"},
]


_CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_TAG_PATTERN = re.compile(r"<[^>]+>")
_SPACE_PATTERN = re.compile(r"\s{2,}")

_HIGH_SIGNAL = re.compile(
    r"security advisory|security update|security bulletin|psirt|msrc|"
    r"vulnerability|vulnerabilities",
    re.IGNORECASE,
)
_EXPLOIT_SIGNAL = re.compile(
    r"actively exploited|zero-day|0-day|exploit|rce|remote code execution|"
    r"critical|cvss|patch|mitigation|authentication bypass|privilege escalation",
    re.IGNORECASE,
)
_THREAT_SIGNAL = re.compile(
    r"breach|ransomware|malware|threat actor|campaign|incident",
    re.IGNORECASE,
)
_AI_SIGNAL = re.compile(
    r"prompt injection|indirect prompt injection|jailbreak|model poisoning|"
    r"model extraction|adversarial ml|adversarial machine learning|"
    r"agent hijack|agentic attack|mcp security|tool.?calling|rag poisoning|"
    r"llm vulnerability|ai vulnerability|ai security|generative ai security|"
    r"ai data leak|model supply chain",
    re.IGNORECASE,
)
_AI_SOC_SIGNAL = re.compile(
    r"\bai[\s-]?soc\b|agentic ai soc|agentic soc|autonomous soc|"
    r"ai[\s-]?driven soc|soc automation|ai security operations|"
    r"ai soc analyst|soc copilot|agentic (?:ai )?(?:security|defen[cs]e)",
    re.IGNORECASE,
)
_NOISE_SIGNAL = re.compile(
    r"podcast|webinar|newsletter|hiring|conference|opinion|interview|weekly recap",
    re.IGNORECASE,
)
_PROMO_SIGNAL = re.compile(
    r"product launch|announces? |introduces? |funding|partnership",
    re.IGNORECASE,
)
_SECURITY_SIGNAL = re.compile(
    r"cve-|vulnerability|exploit|incident|attack|breach",
    re.IGNORECASE,
)


def strip_html(text: str) -> str:
    """Remove HTML tags and normalize whitespace."""
    text = html.unescape(text)
    text = _TAG_PATTERN.sub(" ", text)
    text = _SPACE_PATTERN.sub(" ", text)
    return text.strip()


def extract_cves(text: str) -> list[str]:
    """Extract unique CVE identifiers from text."""
    return sorted(set(m.upper() for m in _CVE_PATTERN.findall(text)))


def relevance_score(title: str, text: str, cves: list[str]) -> int:
    """Score an article's relevance for the threat digest."""
    hay = f"{title} {text}".lower()
    score = 0
    if cves:
        score += 7
    if _HIGH_SIGNAL.search(hay):
        score += 4
    if _EXPLOIT_SIGNAL.search(hay):
        score += 3
    if _THREAT_SIGNAL.search(hay):
        score += 1
    if _AI_SIGNAL.search(hay):
        score += 5
    if _AI_SOC_SIGNAL.search(hay):
        score += 8
    if _NOISE_SIGNAL.search(hay):
        score -= 5
    if _PROMO_SIGNAL.search(hay) and not _SECURITY_SIGNAL.search(hay):
        score -= 4
    return score


def classify_article(title: str, text: str) -> str:
    """Classify an article into a digest section."""
    hay = f"{title} {text}".lower()
    if _AI_SOC_SIGNAL.search(hay):
        return "ai_soc"
    if _AI_SIGNAL.search(hay):
        return "ai"
    return "normal"


def _dedup_key(title: str, url: str, cves: list[str]) -> str:
    """Generate a deduplication key for an article."""
    if url:
        clean = re.sub(r"[?&]utm_[^&]+", "", url).rstrip("/").strip()
        return f"url:{clean}"
    if cves:
        return f"cve:{'|'.join(cves)}"
    norm = re.sub(r"[^a-z0-9\s]+", " ", title.lower()).strip()
    norm = re.sub(r"\s+", " ", norm)
    return f"title:{norm}"


def _parse_rss_xml(xml_text: str) -> list[dict]:
    """Minimal RSS/Atom XML parser using stdlib xml.etree."""
    import xml.etree.ElementTree as ET

    items: list[dict] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return items

    ns_atom = "{http://www.w3.org/2005/Atom}"

    for item in root.iter("item"):
        entry: dict = {}
        for child in item:
            tag = child.tag.split("}")[-1] if "}" in child.tag else child.tag
            if tag in ("title", "link", "pubDate", "description", "guid"):
                entry[tag] = (child.text or "").strip()
            elif tag == "encoded":
                entry["content"] = (child.text or "").strip()
        if entry.get("title"):
            items.append(entry)

    for entry_elem in root.iter(f"{ns_atom}entry"):
        entry = {}
        for child in entry_elem:
            tag = child.tag.replace(ns_atom, "")
            if tag == "title":
                entry["title"] = (child.text or "").strip()
            elif tag == "link":
                href = child.get("href", "")
                if href and "alternate" in child.get("rel", "alternate"):
                    entry["link"] = href
                elif href and "link" not in entry:
                    entry["link"] = href
            elif tag == "published":
                entry["pubDate"] = (child.text or "").strip()
            elif tag == "updated" and "pubDate" not in entry:
                entry["pubDate"] = (child.text or "").strip()
            elif tag == "summary":
                entry["description"] = (child.text or "").strip()
            elif tag == "content":
                entry["content"] = (child.text or "").strip()
        if entry.get("title"):
            items.append(entry)

    return items


def _parse_date(date_str: str) -> Optional[datetime]:
    """Try multiple date formats common in RSS feeds."""
    if not date_str:
        return None
    formats = [
        "%a, %d %b %Y %H:%M:%S %z",
        "%a, %d %b %Y %H:%M:%S %Z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
    ]
    date_str = date_str.strip()
    date_str = re.sub(r"\s*\+0000$", " +0000", date_str)
    for fmt in formats:
        try:
            dt = datetime.strptime(date_str, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    return None


class RSSCollector:
    """Collect articles from configured RSS feeds."""

    def __init__(
        self,
        feeds: Optional[list[dict[str, str]]] = None,
        min_score: int = 7,
        max_per_feed: int = 5,
    ):
        self.feeds = feeds or RSS_FEEDS
        self.min_score = min_score
        self.max_per_feed = max_per_feed
        self._seen_keys: set[str] = set()
        self._seen_cves: set[str] = set()

    def fetch_all(
        self,
        since: Optional[datetime] = None,
        until: Optional[datetime] = None,
    ) -> list[Article]:
        """Fetch and score articles from all configured feeds."""
        articles: list[Article] = []

        for feed_cfg in self.feeds:
            source = feed_cfg["source"]
            url = feed_cfg["url"]
            try:
                feed_articles = self._fetch_feed(source, url, since, until)
                articles.extend(feed_articles)
                logger.info("%s: collected %d articles", source, len(feed_articles))
            except Exception as exc:
                logger.warning("%s: fetch failed: %s", source, exc)

        articles.sort(key=lambda a: a.relevance_score, reverse=True)
        return articles

    def _fetch_feed(
        self,
        source: str,
        url: str,
        since: Optional[datetime],
        until: Optional[datetime],
    ) -> list[Article]:
        """Fetch articles from a single RSS feed."""
        resp = requests.get(url, timeout=20, headers={
            "User-Agent": "ti-aggregator/0.2.0",
            "Accept": "application/rss+xml, application/xml, text/xml",
        })
        resp.raise_for_status()
        entries = _parse_rss_xml(resp.text)

        articles: list[Article] = []
        count = 0

        for entry in entries:
            if count >= self.max_per_feed:
                break

            title = entry.get("title", "").strip()
            link = entry.get("link", "").strip()
            pub_str = entry.get("pubDate", "")
            content = entry.get("content", entry.get("description", ""))
            text = strip_html(content or "")

            published = _parse_date(pub_str)
            if not published:
                continue

            if since and published < since:
                continue
            if until and published > until:
                continue

            cves = extract_cves(f"{title} {text}")

            if any(cve in self._seen_cves for cve in cves) and cves:
                continue

            key = _dedup_key(title, link, cves)
            if key in self._seen_keys:
                continue

            score = relevance_score(title, text, cves)
            if score < self.min_score:
                continue

            section = classify_article(title, text)

            self._seen_keys.add(key)
            self._seen_cves.update(cves)

            articles.append(Article(
                title=title,
                source=source,
                url=link,
                published=published,
                text=text[:10000],
                cves=cves,
                section=section,
                relevance_score=score,
                dedup_key=key,
            ))
            count += 1

        return articles
