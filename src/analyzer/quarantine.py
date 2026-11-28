"""Safe quarantine storage using validated UUID filenames only."""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from analyzer.models import AnalysisReport

_UUID_HEX_RE = re.compile(r"^[0-9a-f]{32}$")


def validate_quarantine_id(item_id: str) -> str:
    """Validate that a quarantine ID is a strict 32-char lowercase hex UUID."""
    if not isinstance(item_id, str) or not _UUID_HEX_RE.match(item_id):
        raise ValueError("Invalid quarantine ID format.")
    return item_id


def quarantine_item(
    raw_payload: bytes | str,
    report: AnalysisReport,
    quarantine_dir: Path,
) -> str:
    """Store a quarantined message and its metadata/reasons under a UUID filename."""
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    item_id = uuid.uuid4().hex

    is_bytes = isinstance(raw_payload, bytes)
    payload_ext = "eml" if is_bytes else "txt"
    payload_path = quarantine_dir / f"{item_id}.{payload_ext}"
    meta_path = quarantine_dir / f"{item_id}.json"

    if is_bytes:
        payload_path.write_bytes(raw_payload)
    else:
        payload_path.write_text(raw_payload, encoding="utf-8", errors="replace")

    record = {
        "id": item_id,
        "created_at": datetime.now(UTC).isoformat(),
        "verdict": report.verdict.value,
        "risk_score": report.risk_score,
        "reasons": report.reasons,
        "metadata": report.metadata,
        "payload_file": payload_path.name,
    }
    meta_path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return item_id


def list_quarantined(quarantine_dir: Path) -> list[dict[str, Any]]:
    """Return metadata and reasons for all quarantined items, newest first."""
    if not quarantine_dir.exists():
        return []

    items: list[dict[str, Any]] = []
    for meta_path in quarantine_dir.glob("*.json"):
        stem = meta_path.stem
        if not _UUID_HEX_RE.match(stem):
            continue
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        items.append(
            {
                "id": stem,
                "created_at": data.get("created_at", ""),
                "verdict": data.get("verdict", "quarantine"),
                "risk_score": data.get("risk_score", 0),
                "reasons": data.get("reasons", []),
                "metadata": data.get("metadata", {}),
            }
        )

    items.sort(key=lambda item: str(item.get("created_at", "")), reverse=True)
    return items


def delete_quarantined_item(item_id: str, quarantine_dir: Path) -> bool:
    """Delete a quarantined item's metadata and payload by validated UUID."""
    valid_id = validate_quarantine_id(item_id)
    if not quarantine_dir.exists():
        return False

    deleted = False
    for ext in ("json", "eml", "txt"):
        target = (quarantine_dir / f"{valid_id}.{ext}").resolve()
        if target.parent != quarantine_dir.resolve():
            raise ValueError("Path traversal detected.")
        if target.exists() and target.is_file():
            target.unlink()
            deleted = True
    return deleted
