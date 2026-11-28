"""Unit tests for ml_classifier using tiny synthetic fixtures (fully offline)."""

from __future__ import annotations

from pathlib import Path

from analyzer.ml_classifier import (
    build_feature_row,
    create_classifier_pipeline,
    load_classifier,
    predict_phishing,
    rows_to_matrix,
)
from analyzer.parser import parse_raw_text


def test_ml_classifier_degrades_gracefully_when_missing(tmp_path: Path) -> None:
    clf = load_classifier(tmp_path / "missing.joblib")
    assert clf is None
    parsed = parse_raw_text("Hello world")
    pred = predict_phishing(parsed, clf)
    assert pred.available is False
    assert pred.phishing_probability is None


def test_ml_classifier_trains_and_predicts_on_tiny_synthetic_fixture() -> None:
    phish_samples = [
        "URGENT: Verify your password at http://192.0.2.1/login immediately!",
        "Account suspended! Enter OTP at https://bit.ly/fake123",
        "Final warning: reset your password at https://evil.tk/auth",
        "Unauthorized activity: confirm your account at http://198.51.100.2/verify",
    ]
    benign_samples = [
        "Hi team, meeting notes are in the shared folder.",
        "Are we still on for lunch at noon today?",
        "Your package was delivered to the front desk.",
        "Reminder: dentist appointment tomorrow at 10am.",
    ]

    rows = [build_feature_row(parse_raw_text(t)) for t in phish_samples + benign_samples]
    labels = [1] * len(phish_samples) + [0] * len(benign_samples)

    clf = create_classifier_pipeline()
    clf.fit(rows_to_matrix(rows), labels)

    phish_pred = predict_phishing(
        parse_raw_text("URGENT: Reset your password at http://192.0.2.9/login"),
        clf,
    )
    benign_pred = predict_phishing(parse_raw_text("See you at lunch today!"), clf)

    assert phish_pred.available is True
    assert phish_pred.phishing_probability is not None
    assert phish_pred.phishing_probability > 0.5
    assert benign_pred.phishing_probability is not None
    assert benign_pred.phishing_probability < 0.5
