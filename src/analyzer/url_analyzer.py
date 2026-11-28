"""Static URL and HTML anchor analyzer (never performs DNS or HTTP requests)."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit

from analyzer.models import ExtractedLink, SignalResult

_SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rb.gy",
        "cutt.ly",
        "shorturl.at",
        "rebrand.ly",
        "tiny.cc",
    }
)

_ABUSED_TLDS = frozenset(
    {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work", "zip", "mov", "cam", "loan"}
)

_BRAND_TOKENS = (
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
)

_DOMAIN_IN_TEXT_RE = re.compile(r"\b(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b", re.IGNORECASE)


def _is_ip_host(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _has_mixed_script_homoglyph(host: str) -> bool:
    scripts: set[str] = set()
    has_non_ascii = False
    for ch in host:
        if ch in ".-0123456789":
            continue
        if ord(ch) > 127:
            has_non_ascii = True
        name = unicodedata.name(ch, "")
        if name:
            scripts.add(name.split()[0])
    if len(scripts) > 1:
        return True
    # Pure non-ASCII script mixed with ASCII digits or deceptive non-Latin domain
    return has_non_ascii and "LATIN" not in scripts


def _base_domain(host: str) -> str:
    parts = [p for p in host.lower().split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host.lower()


def analyze_urls(links: list[ExtractedLink]) -> SignalResult:
    """Inspect extracted URLs statically for phishing indicators.

    Never performs DNS lookups or HTTP requests. Score is capped at 35.
    """
    if not links:
        return SignalResult(
            score=0,
            reasons=[],
            details={
                "link_count": 0,
                "has_ip_url": False,
                "has_punycode_or_homoglyph": False,
                "has_shortener": False,
            },
        )

    score = 0
    reasons: list[str] = []
    seen_reasons: set[str] = set()
    has_ip_url = False
    has_punycode_or_homoglyph = False
    has_shortener = False

    def _add_reason(pts: int, msg: str) -> None:
        nonlocal score
        if msg not in seen_reasons:
            seen_reasons.add(msg)
            reasons.append(msg)
            score += pts

    for link in links:
        parsed = urlsplit(link.url)
        host = (parsed.hostname or "").lower()
        netloc = parsed.netloc

        if "@" in netloc or parsed.username is not None:
            _add_reason(15, f"URL uses '@' userinfo obfuscation: {link.url}")

        if host and _is_ip_host(host):
            has_ip_url = True
            _add_reason(15, f"URL uses raw IP address host: {host}")

        if "xn--" in host:
            has_punycode_or_homoglyph = True
            _add_reason(15, f"URL uses punycode/IDN domain: {host}")
        elif host and _has_mixed_script_homoglyph(host):
            has_punycode_or_homoglyph = True
            _add_reason(15, f"URL hostname contains mixed-script homoglyph characters: {host}")

        try:
            port = parsed.port
        except ValueError:
            port = None
            _add_reason(10, f"URL contains malformed port: {link.url}")

        if port is not None and port not in (80, 443):
            _add_reason(8, f"URL uses non-standard port ({port}): {host}")

        labels = [lbl for lbl in host.split(".") if lbl]
        non_www_labels = labels[1:] if labels and labels[0] == "www" else labels
        if len(non_www_labels) >= 4:
            _add_reason(8, f"URL has excessive subdomains ({len(non_www_labels)} labels): {host}")

        if host in _SHORTENERS:
            has_shortener = True
            _add_reason(10, f"URL uses link shortener ({host})")

        if labels and labels[-1] in _ABUSED_TLDS:
            _add_reason(10, f"URL uses frequently abused TLD (.{labels[-1]}): {host}")

        base = _base_domain(host)
        for brand in _BRAND_TOKENS:
            if brand in host and not base.startswith(f"{brand}."):
                _add_reason(
                    12,
                    f"URL contains brand token '{brand}' outside its primary domain ({host})",
                )
                break

        if link.source == "html_href" and link.display_text and host:
            m = _DOMAIN_IN_TEXT_RE.search(link.display_text)
            if m:
                shown_host = m.group(1).lower()
                if _base_domain(shown_host) != base:
                    _add_reason(
                        15,
                        f"HTML link text ({shown_host}) does not match destination ({host})",
                    )

    return SignalResult(
        score=min(35, score),
        reasons=reasons,
        details={
            "link_count": len(links),
            "has_ip_url": has_ip_url,
            "has_punycode_or_homoglyph": has_punycode_or_homoglyph,
            "has_shortener": has_shortener,
        },
    )
