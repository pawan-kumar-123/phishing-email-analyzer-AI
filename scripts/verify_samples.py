"""Quick CLI to run all sample files through the pipeline and print verdicts."""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))

from analyzer.config import load_config
from analyzer.llm_analyzer import detect_ollama
from analyzer.ml_classifier import load_classifier
from analyzer.pipeline import analyze_input


def analyze_sample(path: Path, cfg, clf) -> dict:
    ext = path.suffix.lower()
    if ext == ".eml":
        raw_bytes = path.read_bytes()
        report = analyze_input(raw_bytes, None, cfg, classifier=clf, use_llm=True)
    else:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        report = analyze_input(None, raw_text, cfg, classifier=clf, use_llm=True)
    return {
        "file": path.name,
        "verdict": report.verdict.value,
        "score": report.risk_score,
        "reasons": report.reasons[:4],
        "ai_summary": report.ai_summary,
        "llm_status": report.llm_status,
        "quarantine_id": report.quarantine_id,
    }


def main() -> None:
    cfg = load_config()
    clf = load_classifier(cfg.model_path)

    print("=== Ollama Status ===")
    t0 = time.time()
    status = detect_ollama(cfg)
    latency_ms = int((time.time() - t0) * 1000)
    print(f"  Reachable:  {status.reachable}")
    print(f"  Model:      {status.selected_model}")
    print(f"  Reason:     {status.selection_reason}")
    print(f"  Installed:  {status.installed_models}")
    print(f"  Latency:    {latency_ms} ms")
    print(f"  ML model:   {'loaded' if clf else 'not loaded'}")
    print()

    samples_dir = Path("samples")
    samples = sorted(samples_dir.glob("*"))
    print(f"=== Analyzing {len(samples)} samples ===\n")
    for sample in samples:
        t1 = time.time()
        result = analyze_sample(sample, cfg, clf)
        elapsed = int((time.time() - t1) * 1000)
        print(f"[{result['verdict'].upper():10s}] score={result['score']:3d}  {result['file']}  ({elapsed} ms)")
        for r in result["reasons"]:
            print(f"             → {r}")
        if result["ai_summary"]:
            print(f"             AI: {result['ai_summary'][:120]}")
        elif result["llm_status"] != "ok":
            print(f"             LLM: {result['llm_status']}")
        print()


if __name__ == "__main__":
    main()
