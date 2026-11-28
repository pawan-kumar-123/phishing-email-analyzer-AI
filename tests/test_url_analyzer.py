"""Unit tests for url_analyzer."""

from __future__ import annotations

from analyzer.models import ExtractedLink
from analyzer.url_analyzer import analyze_urls


def test_url_analyzer_empty_links() -> None:
    res = analyze_urls([])
    assert res.score == 0
    assert res.details["link_count"] == 0


def test_url_analyzer_ip_punycode_at_and_port() -> None:
    links = [
        ExtractedLink(url="http://192.0.2.10:8443/login"),
        ExtractedLink(url="https://user@xn--pple-43d.com/auth"),
    ]
    res = analyze_urls(links)
    assert res.score == 35  # capped at 35
    assert res.details["has_ip_url"] is True
    assert res.details["has_punycode_or_homoglyph"] is True
    assert any("userinfo" in r for r in res.reasons)
    assert any("non-standard port" in r for r in res.reasons)


def test_url_analyzer_mixed_script_homoglyph() -> None:
    # Cyrillic small 'а' (\u0430) mixed with Latin characters
    links = [ExtractedLink(url="https://p\u0430ypal-secure.example/login")]
    res = analyze_urls(links)
    assert res.score >= 15
    assert res.details["has_punycode_or_homoglyph"] is True
    assert any("homoglyph" in r.lower() for r in res.reasons)


def test_url_analyzer_shortener_abused_tld_subdomains_and_brand() -> None:
    links = [
        ExtractedLink(url="https://bit.ly/3fake"),
        ExtractedLink(url="https://login.paypal.verify.account.evil.tk/signin"),
    ]
    res = analyze_urls(links)
    assert res.score == 35
    assert res.details["has_shortener"] is True
    assert any(".tk" in r for r in res.reasons)
    assert any("subdomains" in r for r in res.reasons)


def test_url_analyzer_anchor_text_mismatch() -> None:
    links = [
        ExtractedLink(
            url="https://evil.test/collect",
            display_text="https://www.chase.com/verify",
            source="html_href",
        )
    ]
    res = analyze_urls(links)
    assert res.score >= 15
    assert any("does not match destination" in r for r in res.reasons)


def test_url_analyzer_benign_link_scores_zero() -> None:
    links = [
        ExtractedLink(
            url="https://docs.python.org/3/library/email.html",
            display_text="Python email docs",
            source="html_href",
        )
    ]
    res = analyze_urls(links)
    assert res.score == 0
    assert res.reasons == []
