"""Unit tests for the end-to-end analysis pipeline."""

from __future__ import annotations

from pathlib import Path

from analyzer.config import AppConfig
from analyzer.models import Verdict
from analyzer.pipeline import analyze_input


def test_pipeline_quarantines_high_risk_eml(tmp_path: Path) -> None:
    cfg = AppConfig(quarantine_dir=tmp_path / "quarantine")
    eml = (
        b"From: PayPal Security <alerts@evil.tk>\r\n"
        b"Reply-To: steal@other.tk\r\n"
        b"Authentication-Results: mx.example; spf=fail; dmarc=fail\r\n"
        b"Subject: URGENT: Account suspended\r\n\r\n"
        b"Verify your password immediately at http://192.0.2.5/paypal/login\r\n"
    )
    report = analyze_input(eml, None, cfg, use_llm=False)
    assert report.verdict is Verdict.QUARANTINE
    assert report.risk_score >= 70
    assert report.quarantine_id is not None
    assert (cfg.quarantine_dir / f"{report.quarantine_id}.eml").exists()


def test_pipeline_marks_benign_sms_safe(tmp_path: Path) -> None:
    cfg = AppConfig(quarantine_dir=tmp_path / "quarantine")
    report = analyze_input(None, "Hey, see you at 5pm!", cfg, use_llm=False)
    assert report.verdict is Verdict.SAFE
    assert report.risk_score == 0
    assert report.quarantine_id is None
