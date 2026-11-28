# syntax=docker/dockerfile:1
FROM python:3.12-slim

LABEL org.opencontainers.image.title="Phishing Analyzer" \
      org.opencontainers.image.description="Free, local, open-source phishing email/SMS analyzer" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

# Install dependencies first (cached layer)
COPY pyproject.toml ./
RUN pip install --no-cache-dir -e ".[dev]" --extra-index-url "" \
 && pip install --no-cache-dir gunicorn

# Copy application source
COPY src/ ./src/
COPY app.py ./
COPY templates/ ./templates/
COPY static/ ./static/
COPY scripts/ ./scripts/

# Create runtime directories
RUN mkdir -p quarantine models data

# Non-root user for safety
RUN useradd -m -u 1000 analyzer
USER analyzer

EXPOSE 5000
ENV FLASK_HOST=0.0.0.0 \
    FLASK_PORT=5000 \
    PYTHONUNBUFFERED=1

CMD ["python", "-m", "flask", "--app", "app", "run", "--host", "0.0.0.0", "--port", "5000"]
