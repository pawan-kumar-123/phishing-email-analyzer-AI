"""End-to-end phishing analysis pipeline orchestrator."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from analyzer.config import AppConfig
from analyzer.content_analyzer import analyze_content
from analyzer.header_analyzer import analyze_headers
from analyzer.llm_analyzer import analyze_with_llm
from analyzer.ml_classifier import load_classifier, predict_phishing
from analyzer.models import AnalysisReport, LLMAnalysis, Verdict
from analyzer.parser import parse_eml, parse_raw_text
from analyzer.quarantine import quarantine_item
from analyzer.risk_scorer import compute_risk
from analyzer.url_analyzer import analyze_urls


def analyze_input(
    raw_bytes: bytes | None,
    raw_text: str | None,
    config: AppConfig,
    *,
    classifier: Any | None = None,
    use_llm: bool = True,
) -> AnalysisReport:
    """Run the full analysis pipeline on an .eml payload or raw email/SMS text."""
    if raw_bytes is not None:
        parsed = parse_eml(raw_bytes, max_bytes=config.max_input_bytes)
        raw_payload: bytes | str = raw_bytes
    elif raw_text is not None:
        parsed = parse_raw_text(raw_text, max_bytes=config.max_input_bytes)
        raw_payload = raw_text
    else:
        raise ValueError("Either raw_bytes or raw_text must be provided.")

    header_res = analyze_headers(parsed)
    url_res = analyze_urls(parsed.links)
    content_res = analyze_content(parsed)

    active_clf = classifier if classifier is not None else load_classifier(config.model_path)
    ml_pred = predict_phishing(
        parsed,
        active_clf,
        header=header_res,
        url=url_res,
        content=content_res,
    )
    llm_res = (
        analyze_with_llm(parsed, config)
        if use_llm
        else LLMAnalysis(available=False, skipped_reason="LLM disabled")
    )

    score, verdict, reasons = compute_risk(
        header=header_res,
        url=url_res,
        content=content_res,
        ml=ml_pred,
        llm=llm_res,
        config=config,
    )

    metadata: dict[str, Any] = {
        "input_type": parsed.input_type,
        "has_rfc822_headers": parsed.has_rfc822_headers,
        "subject": parsed.subject,
        "sender": parsed.sender,
        "reply_to": parsed.reply_to,
        "return_path": parsed.return_path,
        "recipients": parsed.recipients,
        "date": parsed.date,
        "attachments": [
            {
                "filename": att.filename,
                "content_type": att.content_type,
                "size_bytes": att.size_bytes,
            }
            for att in parsed.attachments
        ],
        "subscores": {
            "header": header_res.score,
            "url": url_res.score,
            "content": content_res.score,
            "ml_points": round(ml_pred.phishing_probability * 25)
            if ml_pred.available and ml_pred.phishing_probability is not None
            else 0,
        },
    }

    llm_status = "ok" if llm_res.available else (llm_res.skipped_reason or "unavailable")
    report = AnalysisReport(
        verdict=verdict,
        risk_score=score,
        reasons=reasons,
        metadata=metadata,
        links=parsed.links,
        ai_summary=llm_res.summary,
        llm_status=llm_status,
        quarantine_id=None,
    )

    if verdict is Verdict.QUARANTINE:
        q_id = quarantine_item(raw_payload, report, config.quarantine_dir)
        report = replace(report, quarantine_id=q_id)

    return report
