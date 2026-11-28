"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Immutable configuration for the phishing analyzer pipeline and web app."""

    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2:3b"
    ollama_model_env: str | None = None
    ollama_timeout_sec: int = 15
    max_input_bytes: int = 2_097_152
    quarantine_dir: Path = Path("quarantine")
    model_path: Path = Path("models/phish_clf.joblib")
    suspicious_threshold: int = 35
    quarantine_threshold: int = 70
    flask_host: str = "127.0.0.1"
    flask_port: int = 5000


def _parse_int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer, got {raw!r}.") from exc
    if value < minimum:
        raise ValueError(f"Environment variable {name} must be >= {minimum}, got {value}.")
    return value


def load_config() -> AppConfig:
    """Load and validate configuration from .env and environment variables."""
    load_dotenv(override=False)
    ollama_url = os.environ.get("OLLAMA_URL", "http://localhost:11434").strip().rstrip("/")
    raw_model_env = os.environ.get("OLLAMA_MODEL", "").strip()
    ollama_model_env = raw_model_env or None
    ollama_model = raw_model_env or "llama3.2:3b"
    ollama_timeout_sec = _parse_int("OLLAMA_TIMEOUT_SEC", 15, minimum=1)
    max_input_bytes = _parse_int("MAX_INPUT_BYTES", 2_097_152, minimum=1024)
    quarantine_dir = Path(os.environ.get("QUARANTINE_DIR", "quarantine").strip() or "quarantine")
    model_path = Path(
        os.environ.get("MODEL_PATH", "models/phish_clf.joblib").strip()
        or "models/phish_clf.joblib"
    )
    suspicious_threshold = _parse_int("SUSPICIOUS_THRESHOLD", 35, minimum=1)
    quarantine_threshold = _parse_int("QUARANTINE_THRESHOLD", 70, minimum=1)
    flask_host = os.environ.get("FLASK_HOST", "127.0.0.1").strip() or "127.0.0.1"
    flask_port = _parse_int("FLASK_PORT", 5000, minimum=1)

    if suspicious_threshold >= quarantine_threshold:
        raise ValueError(
            "SUSPICIOUS_THRESHOLD must be strictly less than QUARANTINE_THRESHOLD "
            f"({suspicious_threshold} >= {quarantine_threshold})."
        )
    if quarantine_threshold > 100:
        raise ValueError(f"QUARANTINE_THRESHOLD must be <= 100, got {quarantine_threshold}.")

    return AppConfig(
        ollama_url=ollama_url,
        ollama_model=ollama_model,
        ollama_model_env=ollama_model_env,
        ollama_timeout_sec=ollama_timeout_sec,
        max_input_bytes=max_input_bytes,
        quarantine_dir=quarantine_dir,
        model_path=model_path,
        suspicious_threshold=suspicious_threshold,
        quarantine_threshold=quarantine_threshold,
        flask_host=flask_host,
        flask_port=flask_port,
    )
