"""ADGM/UAE Cyber Security Council advisory scraper.

Scrapes the ADGM cybercrime prevention page for FSRA Cyber Security Council
alerts, downloads advisory PDFs, extracts text, and returns Article objects
for the weekly digest.
"""

from __future__ import annotations

import io
import json
import logging
import re
from datetime import datetime, timezone
from typing import Optional

import requests

from ti_aggregator.feeds.rss import extract_cves, relevance_score, strip_html
from ti_aggregator.models import Article

logger = logging.getLogger(__name__)

ADGM_URL = (
    "https://www.adgm.com/operating-in-adgm/"
    "financial-and-cyber-crime-prevention/cybercrime-prevention"
)

_ALERT_NO_RE = re.compile(r"Alert\s*No\.?\s*(\d+)\s*of\s*(\d{4})", re.IGNORECASE)

_DATE_MONTHS = {
    "jan": "01", "feb": "02", "mar": "03", "apr": "04",
    "may": "05", "jun": "06", "jul": "07", "aug": "08",
    "sep": "09", "oct": "10", "nov": "11", "dec": "12",
}

_DATE_RE = re.compile(
    r"\b(\d{1,2})\s+(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(20\d{2})\b",
    re.IGNORECASE,
)


def _parse_effective_date(effective_date: str, effective_date_string: str) -> Optional[str]:
    """Parse date from ADGM JSON fields into YYYY-MM-DD."""
    m1 = re.match(r"^(\d{4}-\d{2}-\d{2})", effective_date or "")
    if m1:
        return m1.group(1)
    m2 = _DATE_RE.search(effective_date_string or "")
    if m2:
        day = m2.group(1).zfill(2)
        month = _DATE_MONTHS[m2.group(2).lower()]
        year = m2.group(3)
        return f"{year}-{month}-{day}"
    return None


def _extract_json_arrays(html_text: str) -> list[dict]:
    """Extract embedded Adgmdocumentitems JSON arrays from HTML."""
    items: list[dict] = []

    arr_re = re.compile(
        r'Adgmdocumentitems\[\s*["\'][^"\']+["\']\s*\]\s*=[^[]{0,200}?\|\|\s*\[',
        re.DOTALL,
    )

    for match in arr_re.finditer(html_text):
        start = match.end() - 1
        raw = _slice_json_array(html_text, start)
        if not raw:
            continue
        try:
            arr = json.loads(raw)
            if isinstance(arr, list):
                items.extend(o for o in arr if isinstance(o, dict) and o.get("Title"))
        except (json.JSONDecodeError, ValueError):
            continue

    if not items:
        obj_re = re.compile(
            r'\{"Title":"(?:[^"\\]|\\.)*"(?:,"[A-Za-z]+":(?:"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?|true|false|null))*\}'
        )
        for m in obj_re.finditer(html_text):
            try:
                obj = json.loads(m.group())
                if obj.get("ContentReference"):
                    items.append(obj)
            except (json.JSONDecodeError, ValueError):
                continue

    return items


def _slice_json_array(src: str, start: int) -> Optional[str]:
    """Extract a balanced JSON array from src starting at position start."""
    depth = 0
    in_str = False
    esc = False
    for i in range(start, len(src)):
        c = src[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                return src[start : i + 1]
    return None


def _extract_pdf_text(pdf_bytes: bytes) -> str:
    """Extract text from PDF bytes using PyPDF2 or pdfminer if available.

    Falls back to basic binary text extraction if no PDF library is installed.
    """
    try:
        from PyPDF2 import PdfReader

        reader = PdfReader(io.BytesIO(pdf_bytes))
        pages = []
        for page in reader.pages:
            text = page.extract_text()
            if text:
                pages.append(text)
        return "\n".join(pages)
    except ImportError:
        pass

    try:
        from pdfminer.high_level import extract_text as pdfminer_extract

        return pdfminer_extract(io.BytesIO(pdf_bytes))
    except ImportError:
        pass

    text_chunks = []
    for m in re.finditer(rb"[\x20-\x7e]{8,}", pdf_bytes):
        text_chunks.append(m.group().decode("ascii", errors="ignore"))
    return "\n".join(text_chunks)


def _clean_advisory_text(raw: str) -> str:
    """Remove boilerplate from UAE advisory text."""
    text = raw
    text = re.sub(r"TLP:\s*WHITE", " ", text, flags=re.IGNORECASE)
    text = re.sub(r"\bUAE Cyber Security Council\b", " ", text, flags=re.IGNORECASE)
    text = re.sub(r"\bCyber Security Council\b", " ", text, flags=re.IGNORECASE)
    text = re.sub(r"https?://www\.csc\.gov\.ae/?", " ", text, flags=re.IGNORECASE)
    text = re.sub(r"\bEXECUTIVE SUMMARY:\s*", "", text, flags=re.IGNORECASE)
    text = re.sub(r"\bTECHNICAL DETAILS:\s*", "", text, flags=re.IGNORECASE)
    text = re.sub(r"\bRECOMMENDATIONS:\s*", "", text, flags=re.IGNORECASE)
    text = re.sub(r"\bREFERENCES:\s*", "", text, flags=re.IGNORECASE)
    text = re.sub(r"\s{2,}", " ", text)
    return text.strip()


def _extract_reference_links(text: str) -> list[str]:
    """Extract non-ADGM/CSC reference URLs from advisory text."""
    joined = re.sub(
        r"(https?://[^\s<>\"')\]]*[-/?&=])\s+([A-Za-z0-9._~:/?#@!*+,;=%-]+)",
        r"\1\2",
        text,
    )
    urls = re.findall(r"https?://[^\s<>\"')\]]+", joined)
    seen: set[str] = set()
    result: list[str] = []
    for url in urls:
        url = re.sub(r"[.,;)\]]+$", "", url).strip()
        if re.search(r"csc\.gov\.ae|adgm\.com", url, re.IGNORECASE):
            continue
        if url not in seen:
            seen.add(url)
            result.append(url)
    return result[:12]


class ADGMCollector:
    """Collect UAE/ADGM Cyber Security Council advisories."""

    def __init__(self, download_pdfs: bool = True):
        self.download_pdfs = download_pdfs
        self._session = requests.Session()
        self._session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "Accept": "text/html",
        })

    def fetch(
        self,
        since: Optional[datetime] = None,
        until: Optional[datetime] = None,
    ) -> list[Article]:
        """Fetch ADGM advisories within the reporting window."""
        logger.info("Fetching ADGM advisory page...")
        try:
            resp = self._session.get(ADGM_URL, timeout=30)
            resp.raise_for_status()
        except requests.RequestException as exc:
            logger.error("ADGM page fetch failed: %s", exc)
            return []

        html_text = resp.text
        items = _extract_json_arrays(html_text)
        if not items:
            logger.warning("No embedded alert JSON found in ADGM page")
            return []

        logger.info("Found %d ADGM alert entries", len(items))

        alerts: list[dict] = []
        seen_refs: set[str] = set()

        for obj in items:
            alert_match = _ALERT_NO_RE.search(obj.get("Title", ""))
            if not alert_match:
                continue

            pdf_url = obj.get("ContentReference", "")
            if not pdf_url:
                continue

            published_str = _parse_effective_date(
                obj.get("EffectiveDate", ""),
                obj.get("EffectiveDateString", ""),
            )
            if not published_str:
                continue

            try:
                published = datetime.strptime(published_str, "%Y-%m-%d").replace(
                    tzinfo=timezone.utc
                )
            except ValueError:
                continue

            if since and published < since:
                continue
            if until and published > until:
                continue

            if pdf_url in seen_refs:
                continue
            seen_refs.add(pdf_url)

            alerts.append({
                "title": obj["Title"],
                "published": published,
                "published_str": published_str,
                "pdf_url": pdf_url,
                "alert_no": int(alert_match.group(1)),
                "alert_year": int(alert_match.group(2)),
            })

        alerts.sort(key=lambda a: a["published"], reverse=True)
        alerts = alerts[:30]

        articles: list[Article] = []
        for alert in alerts:
            text = ""
            reference_links: list[str] = []

            if self.download_pdfs:
                try:
                    pdf_resp = self._session.get(
                        alert["pdf_url"],
                        timeout=30,
                        headers={"Accept": "application/pdf"},
                    )
                    pdf_resp.raise_for_status()
                    raw_text = _extract_pdf_text(pdf_resp.content)
                    text = _clean_advisory_text(raw_text)
                    reference_links = _extract_reference_links(raw_text)
                except requests.RequestException as exc:
                    logger.warning(
                        "PDF download failed for %s: %s", alert["title"], exc
                    )
                except Exception as exc:
                    logger.warning(
                        "PDF text extraction failed for %s: %s", alert["title"], exc
                    )

            all_text = f"{alert['title']} {text}"
            cves = extract_cves(all_text)
            score = relevance_score(alert["title"], text, cves)
            score = max(score, 8)

            ref_url = reference_links[0] if reference_links else alert["pdf_url"]
            dedup_key = f"adgm:{alert['alert_year']}-{alert['alert_no']}"

            articles.append(Article(
                title=alert["title"],
                source="ADGM",
                url=ref_url,
                published=alert["published"],
                text=text[:10000],
                cves=cves,
                section="normal",
                relevance_score=score,
                dedup_key=dedup_key,
            ))

        logger.info("ADGM: collected %d advisories", len(articles))
        return articles
