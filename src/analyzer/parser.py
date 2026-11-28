"""Static parser for .eml files and pasted raw email or SMS text."""

from __future__ import annotations

import re
from email import policy
from email.header import decode_header, make_header
from email.message import EmailMessage
from email.parser import BytesParser
from html.parser import HTMLParser
from typing import Literal

from analyzer.models import AttachmentInfo, ExtractedLink, ParsedInput

_URL_RE = re.compile(r"https?://[^\s<>'\"()\[\]]+", re.IGNORECASE)
_RFC822_HEADER_START_RE = re.compile(
    r"^(?:from|to|subject|date|received|return-path|reply-to|message-id|"
    r"mime-version|content-type|authentication-results|dkim-signature)\s*:",
    re.IGNORECASE,
)


class _AnchorHTMLParser(HTMLParser):
    """Collects anchor hrefs, anchor text, and visible text from HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[ExtractedLink] = []
        self._in_anchor = False
        self._current_href: str | None = None
        self._current_text: list[str] = []
        self._skip_depth = 0
        self.visible_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in ("script", "style"):
            self._skip_depth += 1
            return
        if tag_lower == "a":
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            href = attr_map.get("href", "").strip()
            if href.lower().startswith(("http://", "https://")):
                self._in_anchor = True
                self._current_href = href
                self._current_text = []

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower in ("script", "style") and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if tag_lower == "a" and self._in_anchor and self._current_href:
            display = " ".join("".join(self._current_text).split()) or None
            self.anchors.append(
                ExtractedLink(url=self._current_href, display_text=display, source="html_href")
            )
            self._in_anchor = False
            self._current_href = None
            self._current_text = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_anchor:
            self._current_text.append(data)
        if data.strip():
            self.visible_chunks.append(data)


def _decode_header_value(value: str | None) -> str:
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return str(value)


def _extract_urls_from_text(text: str) -> list[ExtractedLink]:
    seen: set[str] = set()
    links: list[ExtractedLink] = []
    for match in _URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;:!?")
        if url not in seen:
            seen.add(url)
            links.append(ExtractedLink(url=url, display_text=None, source="body_text"))
    return links


def _merge_links(
    html_links: list[ExtractedLink], text_links: list[ExtractedLink]
) -> list[ExtractedLink]:
    seen: set[tuple[str, str | None, str]] = set()
    merged: list[ExtractedLink] = []
    for link in html_links + text_links:
        key = (link.url, link.display_text, link.source)
        if key not in seen:
            seen.add(key)
            merged.append(link)
    return merged


def _safe_part_text(part: EmailMessage) -> str:
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
        if isinstance(content, bytes):
            charset = part.get_content_charset() or "utf-8"
            return content.decode(charset, errors="replace")
    except Exception:
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            charset = part.get_content_charset() or "utf-8"
            return payload.decode(charset, errors="replace")
        if isinstance(payload, str):
            return payload
    return ""


def _part_size_bytes(part: EmailMessage) -> int:
    try:
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            return len(payload)
    except Exception:
        pass
    raw_payload = part.get_payload()
    if isinstance(raw_payload, str):
        return len(raw_payload.encode("utf-8", errors="replace"))
    return 0


def _looks_like_rfc822(text: str) -> bool:
    lines = text.splitlines()
    header_matches = 0
    for line in lines[:25]:
        if not line.strip():
            break
        if _RFC822_HEADER_START_RE.match(line):
            header_matches += 1
    return header_matches >= 2 or (
        len(lines) >= 3 and bool(_RFC822_HEADER_START_RE.match(lines[0])) and "" in lines[:15]
    )


def _parse_email_message(
    raw_bytes: bytes,
    *,
    input_type: Literal["eml", "raw_text"],
    has_rfc822_headers: bool,
) -> ParsedInput:
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    headers: dict[str, list[str]] = {}
    for key, val in msg.raw_items():
        headers.setdefault(key.lower(), []).append(_decode_header_value(val))

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[AttachmentInfo] = []

    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.is_multipart():
            continue
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        content_type = (part.get_content_type() or "application/octet-stream").lower()

        if disposition == "attachment" or filename is not None:
            attachments.append(
                AttachmentInfo(
                    filename=_decode_header_value(filename) or "unnamed",
                    content_type=content_type,
                    size_bytes=_part_size_bytes(part),
                )
            )
            continue

        if content_type == "text/plain":
            text_parts.append(_safe_part_text(part))
        elif content_type == "text/html":
            html_parts.append(_safe_part_text(part))

    body_text = "\n".join(p for p in text_parts if p).strip()
    body_html = "\n".join(p for p in html_parts if p).strip()

    html_parser = _AnchorHTMLParser()
    if body_html:
        try:
            html_parser.feed(body_html)
            html_parser.close()
        except Exception:
            pass
        if not body_text and html_parser.visible_chunks:
            body_text = " ".join(" ".join(html_parser.visible_chunks).split())

    text_links = _extract_urls_from_text(body_text)
    links = _merge_links(html_parser.anchors, text_links)

    recipients: list[str] = []
    for hdr in ("to", "cc"):
        for val in headers.get(hdr, []):
            if val.strip():
                recipients.append(val.strip())

    raw_text = raw_bytes.decode("utf-8", errors="replace")
    return ParsedInput(
        input_type=input_type,
        raw_text=raw_text,
        has_rfc822_headers=has_rfc822_headers,
        headers=headers,
        subject=_decode_header_value(msg.get("Subject")),
        sender=_decode_header_value(msg.get("From")),
        reply_to=_decode_header_value(msg.get("Reply-To")),
        return_path=_decode_header_value(msg.get("Return-Path")),
        recipients=recipients,
        date=_decode_header_value(msg.get("Date")),
        body_text=body_text,
        body_html=body_html,
        links=links,
        attachments=attachments,
    )


def parse_eml(raw_bytes: bytes, max_bytes: int = 2_097_152) -> ParsedInput:
    """Parse raw .eml bytes into a ParsedInput without opening attachments."""
    if not raw_bytes or not raw_bytes.strip():
        raise ValueError("Input .eml payload is empty.")
    if len(raw_bytes) > max_bytes:
        raise ValueError(
            f"Input size ({len(raw_bytes)} bytes) exceeds MAX_INPUT_BYTES ({max_bytes})."
        )
    return _parse_email_message(raw_bytes, input_type="eml", has_rfc822_headers=True)


def parse_raw_text(text: str, max_bytes: int = 2_097_152) -> ParsedInput:
    """Parse pasted raw email source or headerless SMS/plain text into a ParsedInput."""
    if not text or not text.strip():
        raise ValueError("Input text is empty.")
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) > max_bytes:
        raise ValueError(
            f"Input size ({len(encoded)} bytes) exceeds MAX_INPUT_BYTES ({max_bytes})."
        )

    if _looks_like_rfc822(text):
        return _parse_email_message(encoded, input_type="raw_text", has_rfc822_headers=True)

    links = _extract_urls_from_text(text)
    return ParsedInput(
        input_type="raw_text",
        raw_text=text,
        has_rfc822_headers=False,
        body_text=text.strip(),
        links=links,
    )
