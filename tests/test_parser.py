"""Unit tests for .eml and raw email/SMS parsing."""

from __future__ import annotations

from email.message import EmailMessage

import pytest

from analyzer.parser import parse_eml, parse_raw_text


def test_parse_eml_multipart_with_attachment_metadata() -> None:
    msg = EmailMessage()
    msg["From"] = "Security Team <alerts@example.test>"
    msg["To"] = "user@example.test"
    msg["Subject"] = "Account Notice"
    msg["Reply-To"] = "reply@example.test"
    msg.set_content("Plain body with https://example.test/login link.")
    msg.add_alternative(
        '<html><body><p>Click <a href="https://evil.test/steal">here</a></p></body></html>',
        subtype="html",
    )
    msg.add_attachment(
        b"MZ-fake-payload",
        maintype="application",
        subtype="octet-stream",
        filename="invoice.pdf.exe",
    )

    parsed = parse_eml(msg.as_bytes())
    assert parsed.input_type == "eml"
    assert parsed.has_rfc822_headers is True
    assert parsed.subject == "Account Notice"
    assert "alerts@example.test" in parsed.sender
    assert "reply@example.test" in parsed.reply_to
    assert "Plain body" in parsed.body_text
    assert "<html>" in parsed.body_html
    assert len(parsed.attachments) == 1
    assert parsed.attachments[0].filename == "invoice.pdf.exe"
    assert parsed.attachments[0].size_bytes == len(b"MZ-fake-payload")
    urls = {link.url for link in parsed.links}
    assert "https://example.test/login" in urls
    assert "https://evil.test/steal" in urls


def test_parse_eml_html_only_extracts_visible_text_and_anchors() -> None:
    raw = (
        b"From: sender@example.test\r\n"
        b"Subject: HTML Only\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b'<html><body><p>Verify at <a href="https://verify.example.test/auth">Verify Now</a></p>'
        b"<script>alert(1)</script></body></html>"
    )
    parsed = parse_eml(raw)
    assert "Verify at Verify Now" in parsed.body_text
    assert "alert(1)" not in parsed.body_text
    assert len(parsed.links) == 1
    assert parsed.links[0].url == "https://verify.example.test/auth"
    assert parsed.links[0].display_text == "Verify Now"
    assert parsed.links[0].source == "html_href"


def test_parse_eml_encoded_headers() -> None:
    raw = (
        b"From: =?utf-8?B?U2VjdXJpdHkgVGVhbQ==?= <sec@example.test>\r\n"
        b"Subject: =?utf-8?Q?Urgent=20Action=20Required?=\r\n\r\n"
        b"Body text."
    )
    parsed = parse_eml(raw)
    assert "Security Team" in parsed.sender
    assert parsed.subject == "Urgent Action Required"


def test_parse_eml_malformed_bytes_does_not_crash() -> None:
    raw = b"From: broken@example.test\nSubject: Test\n\n\xff\xfe\xfdHello https://example.test"
    parsed = parse_eml(raw)
    assert parsed.subject == "Test"
    assert len(parsed.links) == 1


def test_parse_oversized_and_empty_inputs() -> None:
    with pytest.raises(ValueError, match="empty"):
        parse_eml(b"   ")
    with pytest.raises(ValueError, match="MAX_INPUT_BYTES"):
        parse_eml(b"a" * 200, max_bytes=100)
    with pytest.raises(ValueError, match="empty"):
        parse_raw_text("")
    with pytest.raises(ValueError, match="MAX_INPUT_BYTES"):
        parse_raw_text("x" * 200, max_bytes=100)


def test_parse_raw_text_headerless_sms() -> None:
    sms = "URGENT: Your parcel is held. Pay fee at https://bit.ly/3fake123 immediately!"
    parsed = parse_raw_text(sms)
    assert parsed.input_type == "raw_text"
    assert parsed.has_rfc822_headers is False
    assert parsed.headers == {}
    assert parsed.body_text == sms
    assert [link.url for link in parsed.links] == ["https://bit.ly/3fake123"]


def test_parse_raw_text_with_pasted_rfc822_headers() -> None:
    raw_email = (
        "From: billing@example.test\n"
        "Subject: Invoice\n"
        "Reply-To: attacker@evil.test\n\n"
        "Please review https://evil.test/inv"
    )
    parsed = parse_raw_text(raw_email)
    assert parsed.input_type == "raw_text"
    assert parsed.has_rfc822_headers is True
    assert parsed.subject == "Invoice"
    assert "attacker@evil.test" in parsed.reply_to
    assert [link.url for link in parsed.links] == ["https://evil.test/inv"]
