"""Local scikit-learn phishing classifier with TF-IDF + numeric features."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from analyzer.content_analyzer import analyze_content
from analyzer.header_analyzer import analyze_headers
from analyzer.models import MLPrediction, ParsedInput, SignalResult
from analyzer.url_analyzer import analyze_urls

NUMERIC_FEATURE_NAMES = (
    "link_count",
    "has_ip_url",
    "has_punycode_or_homoglyph",
    "has_shortener",
    "auth_fail",
    "risky_attachment",
    "urgency_count",
)


def _to_float_array(values: np.ndarray) -> np.ndarray:
    """Convert object-typed numeric columns into a float64 array."""
    return np.asarray(values, dtype=np.float64)


def build_feature_row(
    parsed: ParsedInput,
    header: SignalResult | None = None,
    url: SignalResult | None = None,
    content: SignalResult | None = None,
) -> dict[str, Any]:
    """Extract combined text and numeric features from a parsed message."""
    hdr = header if header is not None else analyze_headers(parsed)
    url_res = url if url is not None else analyze_urls(parsed.links)
    cnt = content if content is not None else analyze_content(parsed)

    combined_text = f"{parsed.subject}\n{parsed.body_text}".strip()
    return {
        "text": combined_text,
        "link_count": int(url_res.details.get("link_count", len(parsed.links))),
        "has_ip_url": int(bool(url_res.details.get("has_ip_url", False))),
        "has_punycode_or_homoglyph": int(
            bool(url_res.details.get("has_punycode_or_homoglyph", False))
        ),
        "has_shortener": int(bool(url_res.details.get("has_shortener", False))),
        "auth_fail": int(bool(hdr.details.get("auth_fail", False))),
        "risky_attachment": int(bool(cnt.details.get("risky_attachment", False))),
        "urgency_count": int(cnt.details.get("urgency_count", 0)),
    }


def rows_to_matrix(rows: list[dict[str, Any]]) -> np.ndarray:
    """Convert feature dicts to an object matrix [text, numeric_1..numeric_7]."""
    matrix = np.empty((len(rows), 1 + len(NUMERIC_FEATURE_NAMES)), dtype=object)
    for idx, row in enumerate(rows):
        matrix[idx, 0] = str(row.get("text", ""))
        for col_offset, name in enumerate(NUMERIC_FEATURE_NAMES, start=1):
            matrix[idx, col_offset] = float(row.get(name, 0))
    return matrix


def create_classifier_pipeline() -> Pipeline:
    """Create the ColumnTransformer + LogisticRegression scikit-learn pipeline."""
    preprocessor = ColumnTransformer(
        transformers=[
            (
                "tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    max_features=5000,
                    sublinear_tf=True,
                ),
                0,
            ),
            (
                "numeric",
                Pipeline(
                    steps=[
                        ("to_float", FunctionTransformer(_to_float_array, validate=False)),
                        ("scaler", StandardScaler()),
                    ]
                ),
                list(range(1, 1 + len(NUMERIC_FEATURE_NAMES))),
            ),
        ]
    )
    return Pipeline(
        steps=[
            ("features", preprocessor),
            ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)),
        ]
    )


def load_classifier(model_path: Path) -> Any | None:
    """Load a trained joblib classifier, returning None if missing or unreadable."""
    if not model_path.exists() or not model_path.is_file():
        return None
    try:
        return joblib.load(model_path)
    except Exception:
        return None


def predict_phishing(
    parsed: ParsedInput,
    classifier: Any | None,
    *,
    header: SignalResult | None = None,
    url: SignalResult | None = None,
    content: SignalResult | None = None,
) -> MLPrediction:
    """Predict phishing probability; degrades gracefully when classifier is None."""
    if classifier is None:
        return MLPrediction(available=False)

    row = build_feature_row(parsed, header=header, url=url, content=content)
    matrix = rows_to_matrix([row])
    proba = float(classifier.predict_proba(matrix)[0][1])
    proba = max(0.0, min(1.0, proba))
    label = "phishing" if proba >= 0.5 else "benign"
    reasons = (
        [f"ML classifier estimated {round(proba * 100)}% phishing probability"]
        if proba >= 0.5
        else []
    )
    return MLPrediction(
        available=True,
        phishing_probability=proba,
        label=label,
        reasons=reasons,
    )
