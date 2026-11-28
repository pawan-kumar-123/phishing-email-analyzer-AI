"""Generate a small synthetic email/SMS dataset for offline training & testing."""

from __future__ import annotations

import csv
from pathlib import Path

_PHISHING_EMAILS = [
    (
        "From: PayPal Security <alerts@{domain}>\n"
        "Reply-To: support@{evil}\n"
        "Authentication-Results: mx.local; spf=fail; dmarc=fail\n"
        "Subject: URGENT: Account suspended within 24 hours\n\n"
        "Verify your password and OTP immediately at {url}"
    ),
    (
        "From: IT Helpdesk <admin@{domain}>\n"
        "Authentication-Results: mx.local; spf=fail; dkim=fail\n"
        "Subject: Final warning: reset your password\n\n"
        "Unauthorized activity detected. Confirm your account at {url}"
    ),
    (
        "From: Billing Team <invoice@{domain}>\n"
        "Reply-To: wire@{evil}\n"
        "Subject: Overdue wire transfer notice\n\n"
        "Act now to avoid account locked status. Review payment at {url}"
    ),
]

_PHISHING_SMS = [
    "URGENT: Your parcel is held. Verify your identity and pay fee at {url} immediately.",
    "Bank alert: unauthorized login detected. Enter your OTP at {url} within 2 hours.",
    "Final notice: your account is suspended. Reset your password now: {url}",
]

_BENIGN_EMAILS = [
    (
        "From: Team Updates <updates@example.org>\n"
        "Authentication-Results: mx.example.org; spf=pass; dkim=pass; dmarc=pass\n"
        "Subject: Weekly sprint notes ({idx})\n\n"
        "Hi team, the notes for sprint {idx} are posted at https://docs.example.org/notes/{idx}."
    ),
    (
        "From: Events <events@example.org>\n"
        "Authentication-Results: mx.example.org; spf=pass; dmarc=pass\n"
        "Subject: Lunch & learn schedule ({idx})\n\n"
        "Join us Thursday at 12:30 in Room B for the engineering demo."
    ),
]

_BENIGN_SMS = [
    "Hey, are we still meeting for coffee at 3pm? ({idx})",
    "Your package was delivered to the front porch at 2:15 PM. ({idx})",
    "Reminder: dentist appointment tomorrow at 10:00 AM. ({idx})",
]

_EVIL_URLS = (
    "http://192.0.2.10/paypal/login",
    "https://bit.ly/3fake99",
    "https://login.microsoft.verify.evil.tk/auth",
    "https://xn--pple-43d.com/verify",
)


def generate_synthetic_csv(output_path: Path, count_per_class: int = 60) -> Path:
    """Write a balanced synthetic dataset CSV with (dataset, label, raw_text)."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    rows: list[tuple[str, int, str]] = []

    for i in range(count_per_class):
        url = _EVIL_URLS[i % len(_EVIL_URLS)]
        if i % 2 == 0:
            tpl = _PHISHING_EMAILS[i % len(_PHISHING_EMAILS)]
            text = tpl.format(domain="alerts.evil.tk", evil="collect.xyz", url=url)
            rows.append(("synthetic_email", 1, text))
        else:
            tpl = _PHISHING_SMS[i % len(_PHISHING_SMS)]
            rows.append(("synthetic_sms", 1, tpl.format(url=url)))

    for i in range(count_per_class):
        if i % 2 == 0:
            tpl = _BENIGN_EMAILS[i % len(_BENIGN_EMAILS)]
            rows.append(("synthetic_email", 0, tpl.format(idx=i)))
        else:
            tpl = _BENIGN_SMS[i % len(_BENIGN_SMS)]
            rows.append(("synthetic_sms", 0, tpl.format(idx=i)))

    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["dataset", "label", "raw_text"])
        writer.writerows(rows)

    return output_path


if __name__ == "__main__":
    out = generate_synthetic_csv(Path("data/synthetic/synthetic_messages.csv"))
    print(f"Generated synthetic dataset at {out}")
