"""Risk scoring engine combining static analyzers, ML, and upward-only LLM boost.

Scoring formula:
    base = min(100, header + url + content + ml_points)
      - header capped at 30
      - url capped at 35
      - content capped at 25
      - ml_points = round(phishing_probability * 25), or 0 if model unavailable
    final = min(100, base + llm_boost)
      - LLM returns risk_level in {"low", "medium", "high"} only
      - boost = {"low": 0, "medium": 10, "high": 20}; any other value -> 0
      - LLM boost can never lower the score
    Verdict:
      - final < config.suspicious_threshold (default 35) -> Verdict.SAFE
      - final < config.quarantine_threshold (default 70) -> Verdict.SUSPICIOUS
      - otherwise -> Verdict.QUARANTINE
"""

from __future__ import annotations

from analyzer.config import AppConfig
from analyzer.models import LLMAnalysis, MLPrediction, SignalResult, Verdict

_LLM_BOOST_MAP: dict[str, int] = {
    "low": 0,
    "medium": 10,
    "high": 20,
}


def map_llm_boost(llm: LLMAnalysis) -> int:
    """Map validated LLM risk_level to a non-negative score boost."""
    if not llm.available or llm.risk_level is None:
        return 0
    return _LLM_BOOST_MAP.get(str(llm.risk_level).strip().lower(), 0)


def compute_risk(
    header: SignalResult,
    url: SignalResult,
    content: SignalResult,
    ml: MLPrediction,
    llm: LLMAnalysis,
    config: AppConfig,
) -> tuple[int, Verdict, list[str]]:
    """Compute final 0-100 risk score, verdict, and deduplicated reasons."""
    header_pts = max(0, min(30, header.score))
    url_pts = max(0, min(35, url.score))
    content_pts = max(0, min(25, content.score))

    if ml.available and ml.phishing_probability is not None:
        prob = max(0.0, min(1.0, float(ml.phishing_probability)))
        ml_pts = round(prob * 25)
    else:
        ml_pts = 0

    base = min(100, header_pts + url_pts + content_pts + ml_pts)
    llm_boost = map_llm_boost(llm)
    final_score = min(100, base + llm_boost)

    if final_score < config.suspicious_threshold:
        verdict = Verdict.SAFE
    elif final_score < config.quarantine_threshold:
        verdict = Verdict.SUSPICIOUS
    else:
        verdict = Verdict.QUARANTINE

    reasons: list[str] = []
    seen: set[str] = set()
    for reason in header.reasons + url.reasons + content.reasons + ml.reasons:
        if reason and reason not in seen:
            seen.add(reason)
            reasons.append(reason)

    if llm.available and llm_boost > 0:
        llm_reason = (
            f"AI review flagged {llm.risk_level} risk"
            + (f" ({llm.intent})" if llm.intent else "")
            + f" (+{llm_boost} boost)"
        )
        if llm_reason not in seen:
            reasons.append(llm_reason)

    return final_score, verdict, reasons
