"""Static email header analyzer (SPF/DKIM/DMARC, spoofing, Received anomalies)."""

from __future__ import annotations

import re
from email.utils import parseaddr

from analyzer.models import ParsedInput, SignalResult

_BRAND_NAMES = (
    "paypal",
    "microsoft",
    "apple",
    "google",
    "amazon",
    "chase",
    "netflix",
    "dhl",
    "fedex",
    "wellsfargo",
    "citibank",
)

_AUTH_FAIL_RE = re.compile(
    r"\b(spf|dkim|dmarc)=(fail|softfail|temperror|permerror)\b", re.IGNORECASE
)
_PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.0\.0\.1)\b"
)


def _extract_domain(addr_header: str) -> str:
    _, email_addr = parseaddr(addr_header)
    if "@" not in email_addr:
        return ""
    return email_addr.rsplit("@", 1)[1].strip().lower()


def _base_domain(domain: str) -> str:
    parts = [p for p in domain.split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


def analyze_headers(parsed: ParsedInput) -> SignalResult:
    """Analyze RFC-822 headers for authentication failures and spoofing.

    Headerless SMS or plain text inputs return a neutral score of 0.
    Score is capped at 30.
    """
    if not parsed.has_rfc822_headers:
        return SignalResult(
            score=0,
            reasons=[],
            details={"skipped": "no_rfc822_headers", "auth_fail": False},
        )

    score = 0
    reasons: list[str] = []
    auth_fail = False

    auth_headers = parsed.headers.get("authentication-results", []) + parsed.headers.get(
        "received-spf", []
    )
    seen_auth: set[tuple[str, str]] = set()
    for hdr in auth_headers:
        for mech, result in _AUTH_FAIL_RE.findall(hdr):
            key = (mech.upper(), result.lower())
            if key not in seen_auth:
                seen_auth.add(key)
                auth_fail = True
                score += 12 if key[0] == "DMARC" else 10
                reasons.append(f"Header authentication failure: {key[0]}={key[1]}")

    from_display, from_email = parseaddr(parsed.sender)
    from_domain = _extract_domain(parsed.sender)
    reply_domain = _extract_domain(parsed.reply_to)
    return_domain = _extract_domain(parsed.return_path)

    if from_domain and reply_domain and _base_domain(from_domain) != _base_domain(reply_domain):
        score += 10
        reasons.append(f"From domain ({from_domain}) differs from Reply-To ({reply_domain})")

    if from_domain and return_domain and _base_domain(from_domain) != _base_domain(return_domain):
        score += 8
        reasons.append(f"From domain ({from_domain}) differs from Return-Path ({return_domain})")

    if from_display:
        display_lower = from_display.lower()
        if "@" in from_display:
            embedded_domain = _extract_domain(from_display)
            if embedded_domain and from_domain and embedded_domain != from_domain:
                score += 12
                reasons.append("Display name contains a different email domain than sender")
        elif from_domain:
            for brand in _BRAND_NAMES:
                if brand in display_lower and brand not in from_domain:
                    score += 12
                    reasons.append(
                        f"Possible display-name spoofing: mentions '{brand}' from '{from_domain}'"
                    )
                    break

    received_headers = parsed.headers.get("received", [])
    if len(received_headers) > 10:
        score += 6
        reasons.append(f"Unusually long Received chain ({len(received_headers)} hops)")
    elif len(received_headers) >= 2:
        has_private = any(_PRIVATE_IP_RE.search(h) for h in received_headers)
        has_public = any(
            "from " in h.lower() and not _PRIVATE_IP_RE.search(h) for h in received_headers
        )
        if has_private and has_public and "localhost" in " ".join(received_headers).lower():
            score += 6
            reasons.append("Suspicious Received hop chain (localhost mixed with external relays)")

    capped = min(30, score)
    return SignalResult(
        score=capped,
        reasons=reasons,
        details={"auth_fail": auth_fail, "from_domain": from_domain},
    )
