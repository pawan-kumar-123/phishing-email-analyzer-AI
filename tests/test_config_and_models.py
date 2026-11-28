"""Unit tests for configuration loading and shared data models."""

from __future__ import annotations

from pathlib import Path

import pytest

from analyzer.config import AppConfig, load_config
from analyzer.models import (
    AnalysisReport,
    AttachmentInfo,
    ExtractedLink,
    LLMAnalysis,
    MLPrediction,
    ParsedInput,
    SignalResult,
    Verdict,
)


def test_load_config_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "OLLAMA_URL",
        "OLLAMA_MODEL",
        "OLLAMA_TIMEOUT_SEC",
        "MAX_INPUT_BYTES",
        "QUARANTINE_DIR",
        "MODEL_PATH",
        "SUSPICIOUS_THRESHOLD",
        "QUARANTINE_THRESHOLD",
        "FLASK_HOST",
        "FLASK_PORT",
    ):
        monkeypatch.delenv(var, raising=False)

    cfg = load_config()
    assert cfg == AppConfig()
    assert cfg.ollama_model == "llama3.2:3b"
    assert cfg.flask_host == "127.0.0.1"
    assert cfg.suspicious_threshold == 35
    assert cfg.quarantine_threshold == 70


def test_load_config_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_URL", "http://127.0.0.1:11434/")
    monkeypatch.setenv("OLLAMA_MODEL", "qwen2.5:3b")
    monkeypatch.setenv("OLLAMA_TIMEOUT_SEC", "20")
    monkeypatch.setenv("MAX_INPUT_BYTES", "1048576")
    monkeypatch.setenv("QUARANTINE_DIR", "custom_q")
    monkeypatch.setenv("MODEL_PATH", "custom_models/clf.joblib")
    monkeypatch.setenv("SUSPICIOUS_THRESHOLD", "40")
    monkeypatch.setenv("QUARANTINE_THRESHOLD", "80")
    monkeypatch.setenv("FLASK_PORT", "8080")

    cfg = load_config()
    assert cfg.ollama_url == "http://127.0.0.1:11434"
    assert cfg.ollama_model == "qwen2.5:3b"
    assert cfg.ollama_timeout_sec == 20
    assert cfg.max_input_bytes == 1048576
    assert cfg.quarantine_dir == Path("custom_q")
    assert cfg.model_path == Path("custom_models/clf.joblib")
    assert cfg.suspicious_threshold == 40
    assert cfg.quarantine_threshold == 80
    assert cfg.flask_port == 8080


def test_load_config_rejects_invalid_thresholds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SUSPICIOUS_THRESHOLD", "70")
    monkeypatch.setenv("QUARANTINE_THRESHOLD", "70")
    with pytest.raises(ValueError, match="SUSPICIOUS_THRESHOLD"):
        load_config()

    monkeypatch.setenv("SUSPICIOUS_THRESHOLD", "30")
    monkeypatch.setenv("QUARANTINE_THRESHOLD", "105")
    with pytest.raises(ValueError, match="QUARANTINE_THRESHOLD"):
        load_config()


def test_models_construct_cleanly() -> None:
    parsed = ParsedInput(
        input_type="raw_text",
        raw_text="Verify your account at https://example.test",
        links=[ExtractedLink(url="https://example.test")],
        attachments=[
            AttachmentInfo(filename="doc.pdf", content_type="application/pdf", size_bytes=12)
        ],
    )
    signal = SignalResult(score=15, reasons=["Suspicious link"], details={"count": 1})
    ml = MLPrediction(available=False)
    llm = LLMAnalysis(available=False, skipped_reason="Ollama not running")
    report = AnalysisReport(
        verdict=Verdict.SAFE,
        risk_score=15,
        reasons=signal.reasons,
        metadata={"subject": parsed.subject},
        links=parsed.links,
        ai_summary=None,
        llm_status="skipped",
    )

    assert report.verdict is Verdict.SAFE
    assert report.risk_score == 15
    assert ml.available is False
    assert llm.risk_level is None
