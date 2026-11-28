"""Unit tests for header_analyzer."""

from __future__ import annotations

from analyzer.header_analyzer import analyze_headers
from analyzer.models import ParsedInput


def test_headerless_sms_is_neutral() -> None:
    parsed = ParsedInput(
        input_type="raw_text",
        raw_text="Hey, are we still on for lunch?",
        has_rfc822_headers=False,
    )
    res = analyze_headers(parsed)
    assert res.score == 0
    assert res.reasons == []
    assert res.details["auth_fail"] is False


def test_auth_failures_and_reply_to_mismatch() -> None:
    parsed = ParsedInput(
        input_type="eml",
        raw_text="",
        has_rfc822_headers=True,
        sender="Support <alerts@example.com>",
        reply_to="collector@evil.test",
        return_path="bounce@evil.test",
        headers={
            "authentication-results": [
                "mx.example.org; spf=fail; dkim=fail; dmarc=fail"
            ]
        },
    )
    res = analyze_headers(parsed)
    assert res.score == 30  # capped at 30
    assert res.details["auth_fail"] is True
    assert any("SPF=fail" in r for r in res.reasons)
    assert any("DMARC=fail" in r for r in res.reasons)
    assert any("Reply-To" in r for r in res.reasons)


def test_display_name_brand_spoofing() -> None:
    parsed = ParsedInput(
        input_type="eml",
        raw_text="",
        has_rfc822_headers=True,
        sender="PayPal Security <random123@unrelated.test>",
    )
    res = analyze_headers(parsed)
    assert res.score >= 12
    assert any("paypal" in r.lower() for r in res.reasons)


def test_legitimate_headers_score_zero() -> None:
    parsed = ParsedInput(
        input_type="eml",
        raw_text="",
        has_rfc822_headers=True,
        sender="Billing <billing@example.com>",
        reply_to="support@example.com",
        return_path="bounces@mail.example.com",
        headers={"authentication-results": ["mx.example.com; spf=pass; dkim=pass; dmarc=pass"]},
    )
    res = analyze_headers(parsed)
    assert res.score == 0
    assert res.reasons == []
