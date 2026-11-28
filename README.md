# Phishing Analyzer

> **⚠ Learning tool only — not a production spam filter.** Use it to understand how phishing signals work. Do not rely on it for security-critical decisions.

A **free, fully local, open-source** phishing email and SMS analyzer. Upload a `.eml` file or paste raw email/SMS text and get a verdict, risk score, reasons, extracted links, and an optional AI summary — all running 100% offline. No paid APIs, no accounts, no internet required.

---

## Demo

*(Add a screenshot here before publishing to GitHub)*

---

## Architecture

```mermaid
flowchart TD
    A[User: .eml upload or raw text paste] --> B[parser.py]
    B --> C[header_analyzer.py]
    B --> D[url_analyzer.py]
    B --> E[content_analyzer.py]
    C --> F[risk_scorer.py]
    D --> F
    E --> F
    B --> G[ml_classifier.py\nTF-IDF + LogReg]
    G --> F
    F --> H{Ollama running?}
    H -- yes --> I[llm_analyzer.py\nqwen3.5:4b auto-detected]
    H -- no --> J[Skip AI summary]
    I --> K[risk_scorer.py\nupward-only LLM boost]
    J --> K
    K --> L[Verdict + Score + Reasons]
    L --> M{Score ≥ 70?}
    M -- yes --> N[quarantine.py\nUUID-named files]
    M -- no --> O[Display Result]
    N --> O
```

---

## Quick Start

**Windows:**
```bat
git clone https://github.com/YOUR_USERNAME/phishing-analyzer
cd phishing-analyzer
python -m venv .venv && .venv\Scripts\activate
pip install -e ".[dev]"
python scripts\make_synthetic_data.py && python scripts\train_model.py
python -m flask --app app run
```

**Linux / macOS:**
```bash
git clone https://github.com/YOUR_USERNAME/phishing-analyzer
cd phishing-analyzer
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python scripts/make_synthetic_data.py && python scripts/train_model.py
flask --app app run
```

Then open **http://127.0.0.1:5000** in your browser.

---

## Hardware Requirements

| Component | Minimum | Recommended |
| :--- | :--- | :--- |
| RAM | 4 GB | 8 GB |
| CPU | Any modern x86-64 | 4+ cores |
| Disk | 500 MB | 2 GB (Ollama model) |
| GPU | Not required | Optional (speeds up Ollama) |

---

## Ollama AI Summary (Optional)

The AI summary requires [Ollama](https://ollama.com). The app works fully without it.

```bash
# Install Ollama, then pull a model:
ollama pull llama3.2:3b       # lightweight (~2 GB)
ollama pull qwen3.5:4b        # slightly larger, also good
ollama pull qwen2.5:1.5b      # smallest option
```

**Model selection order** (fully automatic):
1. `OLLAMA_MODEL` env var if set and installed
2. `llama3.2:3b` if installed (default)
3. First non-embedding model from `/api/tags` (auto-detected)
4. No AI summary if nothing is installed

Check status at **http://127.0.0.1:5000/health**.

---

## Scoring Formula

```
base  = min(100, header_score + url_score + content_score + ml_points)
         header capped at 30 | url capped at 35 | content capped at 25
         ml_points = round(phishing_probability × 25), or 0 if model missing

final = min(100, base + llm_boost)
         llm_boost: low=0, medium=+10, high=+20 (upward only)

Verdict:  final < 35  → SAFE
          final < 70  → SUSPICIOUS
          final ≥ 70  → QUARANTINE
```

Thresholds are configurable via `SUSPICIOUS_THRESHOLD` and `QUARANTINE_THRESHOLD`.

---

## Training the ML Classifier

The classifier ships untrained. Use synthetic data to get started:

```bash
python scripts/make_synthetic_data.py   # generates data/synthetic/synthetic_messages.csv
python scripts/train_model.py           # trains and saves models/phish_clf.joblib
```

Metrics are written to [docs/metrics.md](docs/metrics.md).

> **Note:** Synthetic-data metrics are illustrative only. For realistic performance, provide real labeled datasets via `data/sources.toml` (see `data/sources.example.toml`).

---

## Running with Docker

```bash
docker compose up --build
# App at http://127.0.0.1:5000  |  Ollama at http://127.0.0.1:11434
```

Pull a model inside the container:
```bash
docker compose exec ollama ollama pull llama3.2:3b
```

---

## Running Tests

```bash
pytest -v          # all 64 tests, fully offline (Ollama mocked)
ruff check .       # linter
```

---

## Configuration (`.env` file or environment variables)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `OLLAMA_URL` | `http://localhost:11434` | Ollama server URL |
| `OLLAMA_MODEL` | *(auto-detect)* | Model name override |
| `OLLAMA_TIMEOUT_SEC` | `15` | LLM request timeout |
| `MAX_INPUT_BYTES` | `2097152` (2 MB) | Maximum upload size |
| `SUSPICIOUS_THRESHOLD` | `35` | Score for SUSPICIOUS verdict |
| `QUARANTINE_THRESHOLD` | `70` | Score for QUARANTINE verdict |
| `FLASK_HOST` | `127.0.0.1` | Bind address (keep loopback for local use) |
| `FLASK_PORT` | `5000` | Web server port |

Copy `.env.example` to `.env` and edit as needed.

---

## Security Notes

- Runs on `127.0.0.1` by default — not exposed to the network.
- Jinja2 auto-escaping is enabled; `|safe` is never used on email data.
- Attachments are never opened, decoded, or written to disk.
- URLs are never fetched or resolved.
- LLM output is validated against a strict JSON schema; it can only raise, never lower, the risk score.
- Quarantined files use UUID-only filenames; path traversal is blocked.
- A restrictive Content-Security-Policy (`script-src 'none'`) is set on every response.

---

## Limitations

- **Learning tool, not a production filter.** Real-world phishing is far more varied than synthetic training data can capture.
- The ML model is trained on synthetic samples by default. Accuracy on real-world email depends entirely on the quality of your training data.
- Ollama inference with thinking models (e.g. Qwen 3.5) may be slow on CPU-only machines.
- SMS analysis has no header signals; scoring is entirely content and URL based.
- The app does not handle `.msg` (Outlook), `.mbox`, or S/MIME signed/encrypted emails.

---

## License

[MIT](LICENSE)
