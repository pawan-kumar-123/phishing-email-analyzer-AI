"""Typed data models shared across the analysis pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Literal


class Verdict(StrEnum):
    """Final classification outcome for an analyzed message."""

    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    QUARANTINE = "quarantine"


@dataclass(frozen=True, slots=True)
class AttachmentInfo:
    """Metadata for an email attachment; payload bytes are never opened or saved."""

    filename: str
    content_type: str
    size_bytes: int


@dataclass(frozen=True, slots=True)
class ExtractedLink:
    """A URL extracted statically from message text or HTML anchor tags."""

    url: str
    display_text: str | None = None
    source: Literal["body_text", "html_href"] = "body_text"


@dataclass(frozen=True, slots=True)
class ParsedInput:
    """Normalized representation of an uploaded .eml file or pasted email/SMS text."""

    input_type: Literal["eml", "raw_text"]
    raw_text: str
    has_rfc822_headers: bool = False
    headers: dict[str, list[str]] = field(default_factory=dict)
    subject: str = ""
    sender: str = ""
    reply_to: str = ""
    return_path: str = ""
    recipients: list[str] = field(default_factory=list)
    date: str = ""
    body_text: str = ""
    body_html: str = ""
    links: list[ExtractedLink] = field(default_factory=list)
    attachments: list[AttachmentInfo] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class SignalResult:
    """Output of an individual static analyzer (header, URL, or content)."""

    score: int
    reasons: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class MLPrediction:
    """Output of the local scikit-learn classifier."""

    available: bool
    phishing_probability: float | None = None
    label: str | None = None
    reasons: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class LLMAnalysis:
    """Validated output from the local Ollama model (upward-only risk_level)."""

    available: bool
    skipped_reason: str | None = None
    summary: str | None = None
    intent: str | None = None
    risk_level: Literal["low", "medium", "high"] | None = None


@dataclass(frozen=True, slots=True)
class AnalysisReport:
    """Complete result returned by the analysis pipeline."""

    verdict: Verdict
    risk_score: int
    reasons: list[str]
    metadata: dict[str, Any]
    links: list[ExtractedLink]
    ai_summary: str | None
    llm_status: str
    quarantine_id: str | None = None
