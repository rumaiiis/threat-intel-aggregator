"""Tests for article storage in IndicatorStore."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from ti_aggregator.models import Article
from ti_aggregator.storage import IndicatorStore


@pytest.fixture
def store(tmp_path):
    db_path = str(tmp_path / "test.db")
    s = IndicatorStore(db_path=db_path)
    yield s
    s.close()


def _make_article(
    title: str = "Test Article",
    source: str = "TestFeed",
    url: str = "https://example.test/1",
    days_ago: int = 1,
    section: str = "normal",
    score: int = 10,
    cves: list[str] | None = None,
) -> Article:
    published = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return Article(
        title=title,
        source=source,
        url=url,
        published=published,
        text="Article body text",
        cves=cves or [],
        section=section,
        relevance_score=score,
        dedup_key=f"url:{url}",
    )


class TestUpsertArticle:
    def test_insert(self, store):
        article = _make_article()
        store.upsert_article(article)
        assert store.count_articles() == 1

    def test_upsert_replaces(self, store):
        article = _make_article(title="Version 1")
        store.upsert_article(article)
        article.title = "Version 2"
        store.upsert_article(article)
        assert store.count_articles() == 1
        articles = store.get_articles()
        assert articles[0].title == "Version 2"

    def test_multiple_articles(self, store):
        for i in range(5):
            store.upsert_article(_make_article(
                title=f"Article {i}",
                url=f"https://example.test/{i}",
            ))
        assert store.count_articles() == 5


class TestGetArticles:
    def test_get_all(self, store):
        for i in range(3):
            store.upsert_article(_make_article(
                url=f"https://example.test/{i}",
            ))
        articles = store.get_articles()
        assert len(articles) == 3

    def test_filter_by_section(self, store):
        store.upsert_article(_make_article(section="normal", url="https://a.test/1"))
        store.upsert_article(_make_article(section="ai", url="https://b.test/1"))
        store.upsert_article(_make_article(section="ai_soc", url="https://c.test/1"))
        assert len(store.get_articles(section="normal")) == 1
        assert len(store.get_articles(section="ai")) == 1
        assert len(store.get_articles(section="ai_soc")) == 1

    def test_filter_by_source(self, store):
        store.upsert_article(_make_article(source="FeedA", url="https://a.test/1"))
        store.upsert_article(_make_article(source="FeedB", url="https://b.test/1"))
        assert len(store.get_articles(source="FeedA")) == 1

    def test_filter_by_date_range(self, store):
        now = datetime.now(timezone.utc)
        store.upsert_article(_make_article(days_ago=1, url="https://a.test/1"))
        store.upsert_article(_make_article(days_ago=10, url="https://b.test/1"))
        since = now - timedelta(days=5)
        articles = store.get_articles(since=since)
        assert len(articles) == 1

    def test_ordered_by_relevance(self, store):
        store.upsert_article(_make_article(score=5, url="https://low.test/1"))
        store.upsert_article(_make_article(score=15, url="https://high.test/1"))
        articles = store.get_articles()
        assert articles[0].relevance_score >= articles[1].relevance_score

    def test_preserves_cves(self, store):
        store.upsert_article(_make_article(cves=["CVE-2026-11111", "CVE-2026-22222"]))
        articles = store.get_articles()
        assert articles[0].cves == ["CVE-2026-11111", "CVE-2026-22222"]


class TestArticleStats:
    def test_count_articles(self, store):
        assert store.count_articles() == 0
        store.upsert_article(_make_article())
        assert store.count_articles() == 1

    def test_get_article_stats(self, store):
        store.upsert_article(_make_article(source="FeedA", url="https://a.test/1"))
        store.upsert_article(_make_article(source="FeedA", url="https://a.test/2"))
        store.upsert_article(_make_article(source="FeedB", url="https://b.test/1"))
        stats = store.get_article_stats()
        assert stats["FeedA"] == 2
        assert stats["FeedB"] == 1


class TestClearArticles:
    def test_clear_articles(self, store):
        store.upsert_article(_make_article())
        assert store.count_articles() == 1
        count = store.clear_articles()
        assert count == 1
        assert store.count_articles() == 0

    def test_clear_empty(self, store):
        count = store.clear_articles()
        assert count == 0
