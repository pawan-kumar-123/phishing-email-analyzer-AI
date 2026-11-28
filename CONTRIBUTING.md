# Contributing

Thank you for your interest! This is a learning-tool project; contributions that improve correctness, test coverage, documentation, or accessibility are very welcome.

## Ground Rules

1. **No real emails, credentials, or phishing infrastructure** — use synthetic samples only.
2. **No paid APIs, no external CDNs, no accounts required** to run the project.
3. Keep modules small and focused (one responsibility per file).
4. Add or update tests for every change. Do not weaken or delete a test to make it pass.
5. Run `ruff check .` and `pytest -v` before opening a pull request — both must pass clean.

## Development Setup

```bash
git clone https://github.com/YOUR_USERNAME/phishing-analyzer
cd phishing-analyzer
python3 -m venv .venv && source .venv/bin/activate   # or .venv\Scripts\activate on Windows
pip install -e ".[dev]"
python scripts/make_synthetic_data.py
python scripts/train_model.py
pytest -v
ruff check .
```

## Pull Request Checklist

- [ ] `ruff check .` passes
- [ ] `pytest -v` passes (64+ tests, all green)
- [ ] New functionality has unit tests
- [ ] No secrets, real emails, or real URLs committed
- [ ] `CONTRIBUTING.md` / `README.md` updated if behaviour changes

## Reporting Issues

Open a GitHub Issue. Include: Python version, OS, steps to reproduce, and the error output. Do **not** attach real phishing emails to issues.
