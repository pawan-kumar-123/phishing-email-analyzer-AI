"""Unit tests for risk_scorer."""

from __future__ import annotations

from analyzer.config import AppConfig
from analyzer.models import LLMAnalysis, MLPrediction, SignalResult, Verdict
from analyzer.risk_scorer import compute_risk, map_llm_boost


def test_scoring_formula_caps_and_thresholds() -> None:
    cfg = AppConfig(suspicious_threshold=35, quarantine_threshold=70)
    # Exceed caps: header=50->30, url=60->35, content=40->25 => base=90
    score, verdict, _ = compute_risk(
        SignalResult(score=50, reasons=["h"]),
        SignalResult(score=60, reasons=["u"]),
        SignalResult(score=40, reasons=["c"]),
        MLPrediction(available=True, phishing_probability=0.8),  # +20 -> 110 capped to 100
        LLMAnalysis(available=False),
        cfg,
    )
    assert score == 100
    assert verdict is Verdict.QUARANTINE


def test_scoring_boundaries() -> None:
    cfg = AppConfig(suspicious_threshold=35, quarantine_threshold=70)
    s_safe, v_safe, _ = compute_risk(
        SignalResult(score=30),
        SignalResult(score=4),
        SignalResult(score=0),
        MLPrediction(available=False),
        LLMAnalysis(available=False),
        cfg,
    )
    assert s_safe == 34
    assert v_safe is Verdict.SAFE

    s_susp, v_susp, _ = compute_risk(
        SignalResult(score=30),
        SignalResult(score=5),
        SignalResult(score=0),
        MLPrediction(available=False),
        LLMAnalysis(available=False),
        cfg,
    )
    assert s_susp == 35
    assert v_susp is Verdict.SUSPICIOUS

    s_quar, v_quar, _ = compute_risk(
        SignalResult(score=30),
        SignalResult(score=35),
        SignalResult(score=5),
        MLPrediction(available=False),
        LLMAnalysis(available=False),
        cfg,
    )
    assert s_quar == 70
    assert v_quar is Verdict.QUARANTINE


def test_llm_boost_only_raises_never_lowers() -> None:
    cfg = AppConfig()
    base_args = (
        SignalResult(score=20),
        SignalResult(score=20),
        SignalResult(score=0),
        MLPrediction(available=False),
    )

    s_low, _, _ = compute_risk(*base_args, LLMAnalysis(available=True, risk_level="low"), cfg)
    s_med, _, _ = compute_risk(*base_args, LLMAnalysis(available=True, risk_level="medium"), cfg)
    s_high, _, _ = compute_risk(*base_args, LLMAnalysis(available=True, risk_level="high"), cfg)
    # Invalid risk_level rejected -> 0 boost
    s_bad, _, _ = compute_risk(
        *base_args,
        LLMAnalysis(available=True, risk_level="negative_100"),  # type: ignore[arg-type]
        cfg,
    )

    assert s_low == 40
    assert s_med == 50
    assert s_high == 60
    assert s_bad == 40
    assert map_llm_boost(LLMAnalysis(available=False, risk_level="high")) == 0
