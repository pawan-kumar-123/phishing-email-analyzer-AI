"""Unit tests for llm_analyzer and Ollama model selection (all mocked)."""

from __future__ import annotations

import io
import json
import urllib.error
from typing import Any
from unittest.mock import patch

from analyzer.config import AppConfig
from analyzer.llm_analyzer import PULL_COMMAND, analyze_with_llm, detect_ollama
from analyzer.parser import parse_raw_text


class _FakeResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._buf = io.BytesIO(json.dumps(payload).encode("utf-8"))

    def read(self) -> bytes:
        return self._buf.read()

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def test_detect_ollama_env_var_priority() -> None:
    cfg = AppConfig(ollama_model="qwen3.5:4b", ollama_model_env="qwen3.5:4b")
    tags = {"models": [{"name": "llama3.2:3b"}, {"name": "qwen3.5:4b"}]}
    with patch("urllib.request.urlopen", return_value=_FakeResponse(tags)):
        status = detect_ollama(cfg)
    assert status.reachable is True
    assert status.selected_model == "qwen3.5:4b"
    assert "env var" in status.selection_reason


def test_detect_ollama_default_model_priority() -> None:
    cfg = AppConfig(ollama_model_env=None)
    tags = {"models": [{"name": "qwen3.5:4b"}, {"name": "llama3.2:3b"}]}
    with patch("urllib.request.urlopen", return_value=_FakeResponse(tags)):
        status = detect_ollama(cfg)
    assert status.selected_model == "llama3.2:3b"
    assert "default" in status.selection_reason


def test_detect_ollama_auto_detect_skips_embedding_models() -> None:
    cfg = AppConfig(ollama_model_env=None)
    tags = {
        "models": [
            {"name": "nomic-embed-text:latest", "capabilities": ["embedding"]},
            {"name": "qwen3.5:4b", "capabilities": ["completion", "thinking"]},
        ]
    }
    with patch("urllib.request.urlopen", return_value=_FakeResponse(tags)):
        status = detect_ollama(cfg)
    assert status.selected_model == "qwen3.5:4b"
    assert status.selection_reason == "auto-detected"


def test_detect_ollama_none_installed() -> None:
    cfg = AppConfig()
    with patch("urllib.request.urlopen", return_value=_FakeResponse({"models": []})):
        status = detect_ollama(cfg)
    assert status.reachable is True
    assert status.selected_model is None
    assert status.pull_hint == PULL_COMMAND


def test_detect_ollama_unreachable() -> None:
    cfg = AppConfig()
    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("refused")):
        status = detect_ollama(cfg)
    assert status.reachable is False
    assert status.selected_model is None


def test_analyze_with_llm_valid_and_surplus_text() -> None:
    cfg = AppConfig()
    parsed = parse_raw_text("Reset your password at http://192.0.2.1/login")
    tags = {"models": [{"name": "qwen3.5:4b"}]}
    chat_resp = {
        "message": {
            "content": 'Here is the JSON:\n{"summary": "Requests password reset via raw IP.", '
            '"intent": "credential_harvest", "risk_level": "high"}\nDone.',
            "thinking": "internal thoughts ignored",
        }
    }
    with patch(
        "urllib.request.urlopen",
        side_effect=[_FakeResponse(tags), _FakeResponse(chat_resp)],
    ):
        res = analyze_with_llm(parsed, cfg)
    assert res.available is True
    assert res.risk_level == "high"
    assert res.intent == "credential_harvest"
    assert "Requests password reset" in (res.summary or "")


def test_analyze_with_llm_handles_timeout_and_bad_json() -> None:
    cfg = AppConfig()
    parsed = parse_raw_text("Hello world")
    tags = {"models": [{"name": "llama3.2:3b"}]}

    with patch(
        "urllib.request.urlopen",
        side_effect=[_FakeResponse(tags), TimeoutError("timed out")],
    ):
        res_timeout = analyze_with_llm(parsed, cfg)
    assert res_timeout.available is False

    bad_resp = {"message": {"content": "not json at all"}}
    with patch(
        "urllib.request.urlopen",
        side_effect=[_FakeResponse(tags), _FakeResponse(bad_resp)],
    ):
        res_bad = analyze_with_llm(parsed, cfg)
    assert res_bad.available is False
