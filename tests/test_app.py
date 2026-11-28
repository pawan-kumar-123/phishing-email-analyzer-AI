"""Flask app tests: routes, XSS payloads, oversized upload, CSP, quarantine CRUD."""

from __future__ import annotations

import io
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import patch

import pytest


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Return a Flask test client with an isolated quarantine directory."""
    import app as app_module
    from analyzer.config import AppConfig

    cfg = AppConfig(quarantine_dir=tmp_path / "quarantine")
    monkeypatch.setattr(app_module, "_cfg", cfg)
    monkeypatch.setattr(app_module, "_clf", None)
    app_module.app.config["TESTING"] = True
    with app_module.app.test_client() as c:
        yield c


def _phishing_eml() -> bytes:
    msg = EmailMessage()
    msg["From"] = "PayPal Security <alerts@evil.tk>"
    msg["Reply-To"] = "steal@other.tk"
    msg["Authentication-Results"] = "mx.local; spf=fail; dmarc=fail"
    msg["Subject"] = "URGENT: Account suspended"
    msg.set_content(
        "Verify your password immediately at http://192.0.2.5/paypal/login"
    )
    return msg.as_bytes()


def _benign_eml() -> bytes:
    msg = EmailMessage()
    msg["From"] = "Team <team@example.org>"
    msg["Authentication-Results"] = "mx.example.org; spf=pass; dkim=pass; dmarc=pass"
    msg["Subject"] = "Sprint notes"
    msg.set_content("Hi team, see the notes at https://docs.example.org/notes")
    return msg.as_bytes()


# ── Basic routes ───────────────────────────────────────────────────────────────

def test_index_loads(client) -> None:
    rv = client.get("/")
    assert rv.status_code == 200
    assert b"Phishing Analyzer" in rv.data


def test_csp_header_present(client) -> None:
    rv = client.get("/")
    csp = rv.headers.get("Content-Security-Policy", "")
    assert "default-src 'none'" in csp
    assert "script-src 'none'" in csp


def test_health_returns_json(client) -> None:
    with patch("app.detect_ollama") as mock_detect:
        from analyzer.llm_analyzer import OllamaStatus
        mock_detect.return_value = OllamaStatus(
            reachable=False, selected_model=None,
            selection_reason="unreachable", installed_models=[]
        )
        rv = client.get("/health")
    assert rv.status_code == 200
    data = rv.get_json()
    assert "ollama" in data
    assert "ml_model" in data


# ── POST /analyze ──────────────────────────────────────────────────────────────

def test_analyze_eml_upload_returns_html(client) -> None:
    rv = client.post(
        "/analyze",
        data={"eml_file": (io.BytesIO(_phishing_eml()), "test.eml")},
        content_type="multipart/form-data",
    )
    assert rv.status_code == 200
    assert b"QUARANTINE" in rv.data or b"SUSPICIOUS" in rv.data


def test_analyze_raw_text_returns_html(client) -> None:
    rv = client.post(
        "/analyze",
        data={"raw_text": "Hey, lunch at noon?"},
        content_type="application/x-www-form-urlencoded",
    )
    assert rv.status_code == 200
    assert b"SAFE" in rv.data


def test_analyze_accepts_json_response(client) -> None:
    rv = client.post(
        "/analyze",
        data={"raw_text": "Verify your account now at http://192.0.2.1/login"},
        content_type="application/x-www-form-urlencoded",
        headers={"Accept": "application/json"},
    )
    assert rv.status_code == 200
    body = rv.get_json()
    assert "verdict" in body
    assert "risk_score" in body
    assert "reasons" in body


def test_analyze_missing_input_returns_400(client) -> None:
    rv = client.post(
        "/analyze",
        data={},
        content_type="application/x-www-form-urlencoded",
        headers={"Accept": "application/json"},
    )
    assert rv.status_code == 400


def test_analyze_oversized_input_returns_413(client, monkeypatch) -> None:
    import app as app_module
    from analyzer.config import AppConfig
    monkeypatch.setattr(
        app_module, "_cfg", AppConfig(max_input_bytes=10, quarantine_dir=Path("quarantine"))
    )

    rv = client.post(
        "/analyze",
        data={"raw_text": "x" * 100},
        content_type="application/x-www-form-urlencoded",
        headers={"Accept": "application/json"},
    )
    assert rv.status_code == 413


# ── XSS in subject / body ──────────────────────────────────────────────────────

@pytest.mark.parametrize("payload", [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "javascript:alert(1)",
])
def test_xss_in_raw_text_is_escaped(client, payload: str) -> None:
    rv = client.post(
        "/analyze",
        data={"raw_text": payload},
        content_type="application/x-www-form-urlencoded",
    )
    assert rv.status_code == 200
    text = rv.data.decode("utf-8", errors="replace")
    assert "<script>" not in text
    assert "onerror=" not in text


def test_xss_in_eml_subject_is_escaped(client) -> None:
    msg = EmailMessage()
    msg["From"] = "x@example.test"
    msg["Subject"] = "<script>alert(1)</script>"
    msg.set_content("body")
    rv = client.post(
        "/analyze",
        data={"eml_file": (io.BytesIO(msg.as_bytes()), "test.eml")},
        content_type="multipart/form-data",
    )
    assert rv.status_code == 200
    assert b"<script>" not in rv.data


# ── Quarantine list / delete ───────────────────────────────────────────────────

def test_quarantine_list_empty(client) -> None:
    rv = client.get("/quarantine")
    assert rv.status_code == 200
    assert b"Quarantined Items (0)" in rv.data


def test_quarantine_delete_bad_id_returns_400(client) -> None:
    rv = client.post("/quarantine/delete/../../etc/passwd")
    assert rv.status_code in (400, 404)


def test_quarantine_delete_nonexistent_valid_uuid(client) -> None:
    fake_id = "a" * 32
    rv = client.post(f"/quarantine/delete/{fake_id}")
    assert rv.status_code in (200, 302)
