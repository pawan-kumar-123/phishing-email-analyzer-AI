"""Unit tests for quarantine storage and path-traversal protection."""

from __future__ import annotations

from pathlib import Path

import pytest

from analyzer.models import AnalysisReport, Verdict
from analyzer.quarantine import (
    delete_quarantined_item,
    list_quarantined,
    quarantine_item,
    validate_quarantine_id,
)


def _sample_report() -> AnalysisReport:
    return AnalysisReport(
        verdict=Verdict.QUARANTINE,
        risk_score=85,
        reasons=["SPF fail", "IP URL"],
        metadata={"subject": "Reset now", "sender": "bad@evil.test"},
        links=[],
        ai_summary=None,
        llm_status="skipped",
    )


def test_quarantine_roundtrip_and_uuid_filename(tmp_path: Path) -> None:
    q_dir = tmp_path / "quarantine"
    q_id = quarantine_item(b"From: bad@evil.test\r\n\r\nhi", _sample_report(), q_dir)

    assert len(q_id) == 32
    assert (q_dir / f"{q_id}.eml").exists()
    assert (q_dir / f"{q_id}.json").exists()

    items = list_quarantined(q_dir)
    assert len(items) == 1
    assert items[0]["id"] == q_id
    assert items[0]["risk_score"] == 85
    assert items[0]["reasons"] == ["SPF fail", "IP URL"]

    assert delete_quarantined_item(q_id, q_dir) is True
    assert list_quarantined(q_dir) == []
    assert delete_quarantined_item(q_id, q_dir) is False


@pytest.mark.parametrize(
    "bad_id",
    [
        "../secret",
        "..\\..\\Windows\\System32",
        "not-a-uuid",
        "1234",
        "g" * 32,
        "",
    ],
)
def test_quarantine_rejects_path_traversal_ids(tmp_path: Path, bad_id: str) -> None:
    with pytest.raises(ValueError, match="Invalid quarantine ID"):
        validate_quarantine_id(bad_id)
    with pytest.raises(ValueError, match="Invalid quarantine ID"):
        delete_quarantined_item(bad_id, tmp_path)
