"""Flask web application for the local phishing email/SMS analyzer."""

from __future__ import annotations

from typing import Any

from flask import Flask, Response, abort, jsonify, redirect, render_template, request, url_for

from analyzer.config import load_config
from analyzer.llm_analyzer import detect_ollama
from analyzer.ml_classifier import load_classifier
from analyzer.models import AnalysisReport
from analyzer.pipeline import analyze_input
from analyzer.quarantine import delete_quarantined_item, list_quarantined, validate_quarantine_id

app = Flask(__name__)
_cfg = load_config()
_clf = load_classifier(_cfg.model_path)

_CSP = (
    "default-src 'none'; "
    "script-src 'none'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'none'; "
    "connect-src 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'"
)


def _add_security_headers(response: Response) -> Response:
    response.headers["Content-Security-Policy"] = _CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


app.after_request(_add_security_headers)


def _report_to_dict(report: AnalysisReport) -> dict[str, Any]:
    return {
        "verdict": report.verdict.value,
        "risk_score": report.risk_score,
        "reasons": report.reasons,
        "metadata": report.metadata,
        "links": [
            {"url": link.url, "display_text": link.display_text, "source": link.source}
            for link in report.links
        ],
        "ai_summary": report.ai_summary,
        "llm_status": report.llm_status,
        "quarantine_id": report.quarantine_id,
    }


@app.get("/")
def index() -> str:
    return render_template("index.html")


@app.post("/analyze")
def analyze() -> Response | str:
    want_json = (
        request.accept_mimetypes.best_match(["application/json", "text/html"]) == "application/json"
    )

    raw_bytes: bytes | None = None
    raw_text: str | None = None

    if "eml_file" in request.files and request.files["eml_file"].filename:
        file = request.files["eml_file"]
        raw_bytes = file.read(int(_cfg.max_input_bytes) + 1)
        if len(raw_bytes) > _cfg.max_input_bytes:
            msg = f"File exceeds maximum allowed size ({_cfg.max_input_bytes} bytes)."
            if want_json:
                return jsonify({"error": msg}), 413
            return render_template("index.html", error=msg), 413
    elif request.form.get("raw_text"):
        text = request.form["raw_text"]
        encoded = text.encode("utf-8", errors="replace")
        if len(encoded) > _cfg.max_input_bytes:
            msg = f"Input exceeds maximum allowed size ({_cfg.max_input_bytes} bytes)."
            if want_json:
                return jsonify({"error": msg}), 413
            return render_template("index.html", error=msg), 413
        raw_text = text
    else:
        msg = "Please upload an .eml file or paste email/SMS text."
        if want_json:
            return jsonify({"error": msg}), 400
        return render_template("index.html", error=msg), 400

    try:
        report = analyze_input(
            raw_bytes,
            raw_text,
            _cfg,
            classifier=_clf,
            use_llm=True,
        )
    except ValueError as exc:
        msg = str(exc)
        if want_json:
            return jsonify({"error": msg}), 400
        return render_template("index.html", error=msg), 400

    if want_json:
        return jsonify(_report_to_dict(report))
    return render_template("result.html", report=report, cfg=_cfg)


@app.get("/quarantine")
def quarantine_list() -> str:
    items = list_quarantined(_cfg.quarantine_dir)
    return render_template("quarantine.html", items=items)


@app.post("/quarantine/delete/<item_id>")
def quarantine_delete(item_id: str) -> Response:
    try:
        validate_quarantine_id(item_id)
    except ValueError:
        abort(400)
    delete_quarantined_item(item_id, _cfg.quarantine_dir)
    return redirect(url_for("quarantine_list"))


@app.get("/health")
def health() -> Response:
    ollama_status = detect_ollama(_cfg)
    clf_available = _clf is not None

    payload: dict[str, Any] = {
        "status": "ok",
        "ollama": {
            "reachable": ollama_status.reachable,
            "selected_model": ollama_status.selected_model,
            "selection_reason": ollama_status.selection_reason,
            "installed_models": ollama_status.installed_models,
            "pull_hint": ollama_status.pull_hint,
        },
        "ml_model": {
            "available": clf_available,
            "path": str(_cfg.model_path),
        },
        "config": {
            "suspicious_threshold": _cfg.suspicious_threshold,
            "quarantine_threshold": _cfg.quarantine_threshold,
            "max_input_bytes": _cfg.max_input_bytes,
        },
    }
    return jsonify(payload)
