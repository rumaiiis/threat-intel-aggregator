"""SQLite cache layer for threat intelligence indicators."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from ti_aggregator.models import Article, FreshnessStat, Indicator


_SCHEMA = """
CREATE TABLE IF NOT EXISTS indicators (
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    source_feed TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    confidence INTEGER DEFAULT 50,
    tags TEXT DEFAULT '[]',
    threat_type TEXT,
    malware_family TEXT,
    reference_url TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (type, value, source_feed)
);

CREATE INDEX IF NOT EXISTS idx_indicators_type ON indicators(type);
CREATE INDEX IF NOT EXISTS idx_indicators_source ON indicators(source_feed);
CREATE INDEX IF NOT EXISTS idx_indicators_last_seen ON indicators(last_seen);

CREATE TABLE IF NOT EXISTS articles (
    dedup_key TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    source TEXT NOT NULL,
    url TEXT,
    published TEXT,
    text TEXT,
    cves TEXT DEFAULT '[]',
    section TEXT DEFAULT 'normal',
    relevance_score INTEGER DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_articles_published ON articles(published);
CREATE INDEX IF NOT EXISTS idx_articles_section ON articles(section);
CREATE INDEX IF NOT EXISTS idx_articles_source ON articles(source);
"""


class IndicatorStore:
    """SQLite-backed indicator storage with upsert and query support."""

    def __init__(self, db_path: Optional[str] = None):
        if db_path is None:
            default_dir = Path.home() / ".ti-aggregator"
            default_dir.mkdir(parents=True, exist_ok=True)
            db_path = str(default_dir / "cache.db")
        self._db_path = db_path
        self._conn = sqlite3.connect(db_path)
        self._conn.executescript(_SCHEMA)

    def upsert_indicator(self, indicator: Indicator) -> None:
        """Insert or update an indicator."""
        now = datetime.now(timezone.utc).isoformat()
        tags_json = json.dumps(indicator.tags)

        existing = self._conn.execute(
            "SELECT tags, confidence, first_seen FROM indicators "
            "WHERE type = ? AND value = ? AND source_feed = ?",
            (indicator.type, indicator.value, indicator.source_feed),
        ).fetchone()

        if existing:
            old_tags = json.loads(existing[0]) if existing[0] else []
            merged_tags = sorted(set(old_tags + indicator.tags))
            best_confidence = max(existing[1], indicator.confidence)
            earliest_first = min(existing[2], indicator.first_seen.isoformat())
            self._conn.execute(
                "UPDATE indicators SET last_seen = ?, tags = ?, confidence = ?, "
                "first_seen = ?, threat_type = COALESCE(?, threat_type), "
                "malware_family = COALESCE(?, malware_family), "
                "reference_url = COALESCE(?, reference_url), updated_at = ? "
                "WHERE type = ? AND value = ? AND source_feed = ?",
                (
                    indicator.last_seen.isoformat(),
                    json.dumps(merged_tags),
                    best_confidence,
                    earliest_first,
                    indicator.threat_type,
                    indicator.malware_family,
                    indicator.reference_url,
                    now,
                    indicator.type,
                    indicator.value,
                    indicator.source_feed,
                ),
            )
        else:
            self._conn.execute(
                "INSERT INTO indicators "
                "(type, value, source_feed, first_seen, last_seen, confidence, "
                "tags, threat_type, malware_family, reference_url, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    indicator.type,
                    indicator.value,
                    indicator.source_feed,
                    indicator.first_seen.isoformat(),
                    indicator.last_seen.isoformat(),
                    indicator.confidence,
                    tags_json,
                    indicator.threat_type,
                    indicator.malware_family,
                    indicator.reference_url,
                    now,
                    now,
                ),
            )
        self._conn.commit()

    def get_indicators(
        self,
        ioc_type: Optional[str] = None,
        source: Optional[str] = None,
        min_confidence: Optional[int] = None,
        since: Optional[datetime] = None,
    ) -> list[Indicator]:
        """Query indicators with optional filters."""
        query = "SELECT type, value, source_feed, first_seen, last_seen, confidence, tags, threat_type, malware_family, reference_url FROM indicators WHERE 1=1"
        params: list = []

        if ioc_type:
            query += " AND type = ?"
            params.append(ioc_type)
        if source:
            query += " AND source_feed = ?"
            params.append(source)
        if min_confidence is not None:
            query += " AND confidence >= ?"
            params.append(min_confidence)
        if since:
            query += " AND last_seen >= ?"
            params.append(since.isoformat())

        query += " ORDER BY last_seen DESC"
        rows = self._conn.execute(query, params).fetchall()
        return [Indicator.from_db_row(row) for row in rows]

    def get_feed_stats(self) -> dict[str, int]:
        """Return indicator count per feed."""
        rows = self._conn.execute(
            "SELECT source_feed, COUNT(*) FROM indicators GROUP BY source_feed"
        ).fetchall()
        return {row[0]: row[1] for row in rows}

    def get_freshness_stats(self) -> list[FreshnessStat]:
        """Return indicator freshness breakdown per feed."""
        now = datetime.now(timezone.utc)
        feeds = self._conn.execute(
            "SELECT DISTINCT source_feed FROM indicators"
        ).fetchall()

        stats = []
        for (feed_name,) in feeds:
            rows = self._conn.execute(
                "SELECT last_seen FROM indicators WHERE source_feed = ?",
                (feed_name,),
            ).fetchall()

            total = len(rows)
            last_24h = last_7d = last_30d = older = 0
            for (last_seen_str,) in rows:
                last_seen = datetime.fromisoformat(last_seen_str)
                if last_seen.tzinfo is None:
                    last_seen = last_seen.replace(tzinfo=timezone.utc)
                age = now - last_seen
                if age <= timedelta(hours=24):
                    last_24h += 1
                elif age <= timedelta(days=7):
                    last_7d += 1
                elif age <= timedelta(days=30):
                    last_30d += 1
                else:
                    older += 1

            stats.append(FreshnessStat(
                feed=feed_name,
                total=total,
                last_24h=last_24h,
                last_7d=last_7d,
                last_30d=last_30d,
                older=older,
            ))

        return stats

    def get_all_unique(self) -> list[Indicator]:
        """Return deduplicated indicators across all feeds (keeps highest confidence)."""
        rows = self._conn.execute(
            "SELECT type, value, GROUP_CONCAT(DISTINCT source_feed) as sources, "
            "MIN(first_seen) as first_seen, MAX(last_seen) as last_seen, "
            "MAX(confidence) as confidence, tags, threat_type, malware_family, reference_url "
            "FROM indicators GROUP BY type, value ORDER BY last_seen DESC"
        ).fetchall()
        return [Indicator.from_db_row(row) for row in rows]

    def clear_feed(self, feed_name: str) -> int:
        """Remove all indicators from a specific feed. Returns count deleted."""
        cursor = self._conn.execute(
            "DELETE FROM indicators WHERE source_feed = ?", (feed_name,)
        )
        self._conn.commit()
        return cursor.rowcount

    def clear_all(self) -> int:
        """Remove all indicators. Returns count deleted."""
        cursor = self._conn.execute("DELETE FROM indicators")
        self._conn.commit()
        return cursor.rowcount

    def count(self) -> int:
        """Return total indicator count."""
        row = self._conn.execute("SELECT COUNT(*) FROM indicators").fetchone()
        return row[0] if row else 0

    def count_unique(self) -> int:
        """Return count of unique (type, value) pairs across feeds."""
        row = self._conn.execute(
            "SELECT COUNT(DISTINCT type || ':' || value) FROM indicators"
        ).fetchone()
        return row[0] if row else 0

    def upsert_article(self, article: Article) -> None:
        """Insert or update an article."""
        now = datetime.now(timezone.utc).isoformat()
        cves_json = json.dumps(article.cves)

        self._conn.execute(
            "INSERT OR REPLACE INTO articles "
            "(dedup_key, title, source, url, published, text, cves, section, "
            "relevance_score, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                article.dedup_key,
                article.title,
                article.source,
                article.url,
                article.published.isoformat() if article.published else None,
                article.text,
                cves_json,
                article.section,
                article.relevance_score,
                now,
            ),
        )
        self._conn.commit()

    def get_articles(
        self,
        section: Optional[str] = None,
        source: Optional[str] = None,
        since: Optional[datetime] = None,
        until: Optional[datetime] = None,
    ) -> list[Article]:
        """Query articles with optional filters."""
        query = (
            "SELECT dedup_key, title, source, url, published, text, cves, "
            "section, relevance_score FROM articles WHERE 1=1"
        )
        params: list = []

        if section:
            query += " AND section = ?"
            params.append(section)
        if source:
            query += " AND source = ?"
            params.append(source)
        if since:
            query += " AND published >= ?"
            params.append(since.isoformat())
        if until:
            query += " AND published <= ?"
            params.append(until.isoformat())

        query += " ORDER BY relevance_score DESC, published DESC"
        rows = self._conn.execute(query, params).fetchall()

        articles = []
        for row in rows:
            cves = json.loads(row[6]) if row[6] else []
            published = datetime.fromisoformat(row[4]) if row[4] else None
            articles.append(Article(
                dedup_key=row[0],
                title=row[1],
                source=row[2],
                url=row[3] or "",
                published=published,
                text=row[5] or "",
                cves=cves,
                section=row[7],
                relevance_score=row[8],
            ))
        return articles

    def count_articles(self) -> int:
        """Return total article count."""
        row = self._conn.execute("SELECT COUNT(*) FROM articles").fetchone()
        return row[0] if row else 0

    def get_article_stats(self) -> dict[str, int]:
        """Return article count per source."""
        rows = self._conn.execute(
            "SELECT source, COUNT(*) FROM articles GROUP BY source"
        ).fetchall()
        return {row[0]: row[1] for row in rows}

    def clear_articles(self) -> int:
        """Remove all articles. Returns count deleted."""
        cursor = self._conn.execute("DELETE FROM articles")
        self._conn.commit()
        return cursor.rowcount

    def close(self) -> None:
        """Close the database connection."""
        self._conn.close()
