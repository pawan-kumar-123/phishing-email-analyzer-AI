"""Static content and attachment-metadata analyzer."""

from __future__ import annotations

import re

from analyzer.models import ParsedInput, SignalResult

_URGENCY_PATTERNS = (
    re.compile(r"\burgent(?:ly)?\b", re.IGNORECASE),
    re.compile(r"\bimmediately\b", re.IGNORECASE),
    re.compile(r"\bwithin\s+\d+\s+hours?\b", re.IGNORECASE),
    re.compile(r"\baccount\s+(?:suspended|locked|disabled|compromised)\b", re.IGNORECASE),
    re.compile(r"\bfinal\s+(?:warning|notice)\b", re.IGNORECASE),
    re.compile(r"\bunauthorized\s+(?:activity|access|login)\b", re.IGNORECASE),
    re.compile(r"\bact\s+now\b", re.IGNORECASE),
)

_CREDENTIAL_PATTERNS = (
    re.compile(
        r"\b(?:verify|confirm|update)\s+your\s+(?:account|password|identity|billing)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:one[- ]time\s+password|otp|2fa\s+code|verification\s+code)\b", re.IGNORECASE),
    re.compile(r"\b(?:wire\s+transfer|gift\s+card|bitcoin|crypto\s+wallet)\b", re.IGNORECASE),
    re.compile(r"\b(?:social\s+security|ssn|credit\s+card|cvv|pin\s+number)\b", re.IGNORECASE),
    re.compile(r"\breset\s+your\s+password\b", re.IGNORECASE),
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_HIDDEN_HTML_RE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em)?\b|"
    r"opacity\s*:\s*0(?:\.0+)?\b",
    re.IGNORECASE,
)

_RISKY_EXTENSIONS = frozenset(
    {
        "exe",
        "scr",
        "bat",
        "cmd",
        "js",
        "jse",
        "vbs",
        "vbe",
        "hta",
        "iso",
        "img",
        "lnk",
        "ps1",
        "msi",
        "html",
        "htm",
        "svg",
        "zip",
        "rar",
        "7z",
    }
)


def analyze_content(parsed: ParsedInput) -> SignalResult:
    """Analyze message text, HTML hiding tricks, and attachment metadata.

    Attachments are never opened or decoded; only filenames are inspected.
    Score is capped at 25.
    """
    combined_text = f"{parsed.subject}\n{parsed.body_text}".strip()
    score = 0
    reasons: list[str] = []

    urgency_hits = sum(1 for pat in _URGENCY_PATTERNS if pat.search(combined_text))
    if urgency_hits > 0:
        pts = min(10, urgency_hits * 5)
        score += pts
        reasons.append(f"Urgency or coercion language detected ({urgency_hits} pattern(s))")

    cred_hits = sum(1 for pat in _CREDENTIAL_PATTERNS if pat.search(combined_text))
    if cred_hits > 0:
        score += 10
        reasons.append("Requests credentials, OTP, or sensitive payment details")

    if _ZERO_WIDTH_RE.search(combined_text):
        score += 10
        reasons.append("Zero-width obfuscation characters detected in message")

    if parsed.body_html and _HIDDEN_HTML_RE.search(parsed.body_html):
        score += 10
        reasons.append("Hidden HTML text styling detected (display:none / zero-size / hidden)")

    risky_attachment = False
    for att in parsed.attachments:
        parts = [p.lower() for p in att.filename.split(".") if p]
        if len(parts) >= 2:
            ext = parts[-1]
            if len(parts) >= 3 and ext in _RISKY_EXTENSIONS:
                risky_attachment = True
                score += 15
                reasons.append(f"Double-extension risky attachment: {att.filename}")
            elif ext in _RISKY_EXTENSIONS:
                risky_attachment = True
                score += 12
                reasons.append(f"Risky attachment extension (.{ext}): {att.filename}")

    return SignalResult(
        score=min(25, score),
        reasons=reasons,
        details={
            "urgency_count": urgency_hits,
            "credential_lure": cred_hits > 0,
            "risky_attachment": risky_attachment,
        },
    )
