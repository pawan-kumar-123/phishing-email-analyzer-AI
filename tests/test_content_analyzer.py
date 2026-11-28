"""Unit tests for content_analyzer."""

from __future__ import annotations

from analyzer.content_analyzer import analyze_content
from analyzer.models import AttachmentInfo, ParsedInput


def test_content_analyzer_urgency_and_credentials() -> None:
    parsed = ParsedInput(
        input_type="raw_text",
        raw_text="",
        subject="URGENT: Account suspended",
        body_text="Verify your password and enter your OTP within 24 hours.",
    )
    res = analyze_content(parsed)
    assert res.score >= 15
    assert res.details["urgency_count"] >= 2
    assert res.details["credential_lure"] is True


def test_content_analyzer_zero_width_and_hidden_html() -> None:
    parsed = ParsedInput(
        input_type="eml",
        raw_text="",
        body_text="Hello\u200bworld",
        body_html='<html><body><span style="display:none">hidden lure</span></body></html>',
    )
    res = analyze_content(parsed)
    assert res.score == 20
    assert any("Zero-width" in r for r in res.reasons)
    assert any("Hidden HTML" in r for r in res.reasons)


def test_content_analyzer_risky_and_double_extension_attachments() -> None:
    parsed = ParsedInput(
        input_type="eml",
        raw_text="",
        body_text="See attached invoice.",
        attachments=[
            AttachmentInfo(
                filename="invoice.pdf.exe", content_type="application/octet-stream", size_bytes=10
            ),
            AttachmentInfo(filename="form.html", content_type="text/html", size_bytes=10),
        ],
    )
    res = analyze_content(parsed)
    assert res.score == 25  # capped at 25
    assert res.details["risky_attachment"] is True
    assert any("Double-extension" in r for r in res.reasons)


def test_content_analyzer_benign_message() -> None:
    parsed = ParsedInput(
        input_type="raw_text",
        raw_text="Hi team, notes from today's meeting are attached.",
        subject="Meeting notes",
        body_text="Hi team, notes from today's meeting are attached.",
        attachments=[
            AttachmentInfo(filename="notes.txt", content_type="text/plain", size_bytes=42)
        ],
    )
    res = analyze_content(parsed)
    assert res.score == 0
    assert res.reasons == []
