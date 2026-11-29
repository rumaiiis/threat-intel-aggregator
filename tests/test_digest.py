"""Tests for the weekly threat digest generator."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from ti_aggregator.digest import (
    build_digest,
    deduplicate_articles,
    render_html,
    render_text,
    write_digest,
)
from ti_aggregator.models import Article, DigestReport


_COUNTER = 0


def _make_article(
    title: str = "Test Advisory",
    source: str = "TestSource",
    url: str = "",
    days_ago: int = 1,
    cves: list[str] | None = None,
    section: str = "normal",
    score: int = 10,
    text: str = "Advisory content",
) -> Article:
    global _COUNTER
    _COUNTER += 1
    if not url:
        url = f"https://example.test/article-{_COUNTER}"
    published = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return Article(
        title=title,
        source=source,
        url=url,
        published=published,
        text=text,
        cves=cves or [],
        section=section,
        relevance_score=score,
        dedup_key=f"url:{url}",
    )


class TestDeduplicateArticles:
    def test_no_duplicates(self):
        articles = [
            _make_article(title="Apache HTTP Server Buffer Overflow", url="https://example.test/a"),
            _make_article(title="Windows Kernel Privilege Escalation", url="https://example.test/b"),
        ]
        result = deduplicate_articles(articles)
        assert len(result) == 2

    def test_removes_url_duplicates(self):
        articles = [
            _make_article(title="A", url="https://example.test/same"),
            _make_article(title="B", url="https://example.test/same"),
        ]
        result = deduplicate_articles(articles)
        assert len(result) == 1

    def test_removes_cve_duplicates(self):
        articles = [
            _make_article(
                title="Longer advisory about CVE",
                url="https://a.test/1",
                cves=["CVE-2026-99999"],
                text="a" * 500,
            ),
            _make_article(
                title="Short note",
                url="https://b.test/2",
                cves=["CVE-2026-99999"],
                text="short",
            ),
        ]
        result = deduplicate_articles(articles)
        assert len(result) == 1
        assert len(result[0].text) > 100

    def test_removes_similar_titles(self):
        articles = [
            _make_article(title="Critical Apache Vulnerability Found", url="https://a.test/1", text="x" * 200),
            _make_article(title="Critical Apache Vulnerability Found", url="https://b.test/2", text="y"),
        ]
        result = deduplicate_articles(articles)
        assert len(result) == 1

    def test_keeps_different_titles(self):
        articles = [
            _make_article(title="Apache Patch Released", url="https://a.test/1"),
            _make_article(title="Windows RCE Exploit Discovered", url="https://b.test/2"),
        ]
        result = deduplicate_articles(articles)
        assert len(result) == 2

    def test_keeps_longest_on_collision(self):
        articles = [
            _make_article(title="Same Topic", url="https://a.test/1", text="short"),
            _make_article(title="Same Topic", url="https://b.test/2", text="much longer detailed content " * 20),
        ]
        result = deduplicate_articles(articles)
        assert len(result) == 1
        assert "much longer" in result[0].text

    def test_empty_list(self):
        assert deduplicate_articles([]) == []


class TestBuildDigest:
    def test_basic_digest(self):
        articles = [
            _make_article(title="Normal Advisory", section="normal"),
            _make_article(title="AI Threat", section="ai", url="https://ai.test/1"),
        ]
        report = build_digest(articles)
        assert len(report.normal_articles) == 1
        assert len(report.ai_articles) == 1
        assert report.total_entries == 2
        assert "Week" in report.title

    def test_with_ai_soc(self):
        articles = [
            _make_article(title="Normal", section="normal"),
            _make_article(title="AI SOC", section="ai_soc", url="https://soc.test/1"),
        ]
        report = build_digest(articles)
        assert len(report.ai_soc_articles) == 1

    def test_deduplicates_during_build(self):
        articles = [
            _make_article(title="Same", url="https://example.test/same", text="a" * 100),
            _make_article(title="Same", url="https://example.test/same", text="b"),
        ]
        report = build_digest(articles)
        assert report.total_entries == 1

    def test_custom_period(self):
        now = datetime.now(timezone.utc)
        start = now - timedelta(days=14)
        articles = [_make_article()]
        report = build_digest(articles, period_start=start, period_end=now)
        assert report.period_start == start

    def test_empty_articles(self):
        report = build_digest([])
        assert report.total_entries == 0

    def test_sorts_by_relevance(self):
        articles = [
            _make_article(title="Low", score=5, url="https://low.test/1"),
            _make_article(title="High", score=15, url="https://high.test/1"),
        ]
        report = build_digest(articles)
        assert report.normal_articles[0].title == "High"


class TestRenderText:
    def test_basic_render(self):
        articles = [_make_article(title="Test Advisory", cves=["CVE-2026-12345"])]
        report = build_digest(articles)
        text = render_text(report)
        assert "Test Advisory" in text
        assert "CVE-2026-12345" in text
        assert "Threat Landscape" in text

    def test_includes_period(self):
        now = datetime.now(timezone.utc)
        start = now - timedelta(days=7)
        report = build_digest([_make_article()], period_start=start, period_end=now)
        text = render_text(report)
        assert "Reporting Period" in text

    def test_empty_sections(self):
        report = build_digest([])
        text = render_text(report)
        assert "No relevant advisories" in text

    def test_numbered_entries(self):
        articles = [
            _make_article(title="First", url="https://1.test/1"),
            _make_article(title="Second", url="https://2.test/1"),
        ]
        report = build_digest(articles)
        text = render_text(report)
        assert "First" in text
        assert "Second" in text
        assert "1." in text
        assert "2." in text

    def test_ai_soc_section_conditional(self):
        articles = [_make_article(section="ai_soc", title="SOC AI")]
        report = build_digest(articles)
        text = render_text(report)
        assert "AI SOC" in text

    def test_no_ai_soc_section_when_empty(self):
        articles = [_make_article(section="normal")]
        report = build_digest(articles)
        text = render_text(report)
        lines = text.split("\n")
        ai_soc_headers = [l for l in lines if l.strip() == "AI SOC"]
        assert len(ai_soc_headers) == 0


class TestRenderHtml:
    def test_basic_html(self):
        articles = [_make_article(title="HTML Test")]
        report = build_digest(articles)
        html = render_html(report)
        assert "<!DOCTYPE html>" in html
        assert "HTML Test" in html

    def test_includes_cves(self):
        articles = [_make_article(cves=["CVE-2026-99999"])]
        report = build_digest(articles)
        html = render_html(report)
        assert "CVE-2026-99999" in html

    def test_includes_reference_links(self):
        articles = [_make_article(url="https://ref.test/advisory")]
        report = build_digest(articles)
        html = render_html(report)
        assert "https://ref.test/advisory" in html

    def test_dark_theme_styles(self):
        report = build_digest([_make_article()])
        html = render_html(report)
        assert "#0d1117" in html

    def test_stat_cards(self):
        articles = [
            _make_article(title="A", section="normal", url="https://a.test/1"),
            _make_article(title="B", section="ai", url="https://b.test/1"),
        ]
        report = build_digest(articles)
        html = render_html(report)
        assert "Total Entries" in html
        assert "Threat Landscape" in html
        assert "AI Threats" in html


class TestWriteDigest:
    def test_writes_all_formats(self, tmp_path):
        articles = [_make_article()]
        report = build_digest(articles)
        paths = write_digest(report, str(tmp_path), fmt="all")
        assert len(paths) == 2
        assert any("txt" in p for p in paths)
        assert any("html" in p for p in paths)

    def test_writes_text_only(self, tmp_path):
        report = build_digest([_make_article()])
        paths = write_digest(report, str(tmp_path), fmt="text")
        assert len(paths) == 1
        assert paths[0].endswith(".txt")

    def test_writes_html_only(self, tmp_path):
        report = build_digest([_make_article()])
        paths = write_digest(report, str(tmp_path), fmt="html")
        assert len(paths) == 1
        assert paths[0].endswith(".html")

    def test_creates_output_dir(self, tmp_path):
        outdir = tmp_path / "nested" / "output"
        report = build_digest([_make_article()])
        paths = write_digest(report, str(outdir))
        assert outdir.exists()

    def test_file_content_valid(self, tmp_path):
        articles = [_make_article(title="Content Check")]
        report = build_digest(articles)
        write_digest(report, str(tmp_path), fmt="text")
        content = (tmp_path / "weekly-digest.txt").read_text()
        assert "Content Check" in content


class TestArticleModel:
    def test_to_dict(self):
        article = _make_article(title="Serialize Test", cves=["CVE-2026-11111"])
        d = article.to_dict()
        assert d["title"] == "Serialize Test"
        assert d["cves"] == ["CVE-2026-11111"]

    def test_from_dict(self):
        d = {
            "title": "Deserialize Test",
            "source": "TestSource",
            "url": "https://example.test/1",
            "published": "2026-01-15T12:00:00+00:00",
            "cves": ["CVE-2026-22222"],
            "section": "ai",
            "relevance_score": 12,
        }
        article = Article.from_dict(d)
        assert article.title == "Deserialize Test"
        assert article.section == "ai"

    def test_roundtrip(self):
        original = _make_article(title="Roundtrip", cves=["CVE-2026-33333"])
        restored = Article.from_dict(original.to_dict())
        assert restored.title == original.title
        assert restored.cves == original.cves
        assert restored.section == original.section


class TestDigestReport:
    def test_total_entries(self):
        report = DigestReport(
            title="Test",
            week_number=1,
            period_start=datetime.now(timezone.utc),
            period_end=datetime.now(timezone.utc),
            normal_articles=[_make_article()] * 3,
            ai_articles=[_make_article(url="https://ai.test/1")] * 2,
            ai_soc_articles=[_make_article(url="https://soc.test/1")],
        )
        assert report.total_entries == 6
