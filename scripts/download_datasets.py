"""Download user-configured datasets from data/sources.toml and verify SHA-256."""

from __future__ import annotations

import hashlib
import tomllib
import urllib.request
from pathlib import Path


def sha256_file(path: Path) -> str:
    """Compute hex SHA-256 digest for a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_from_manifest(manifest_path: Path, data_dir: Path) -> None:
    """Read data/sources.toml, download listed datasets, and verify SHA-256."""
    if not manifest_path.exists():
        print(
            f"No dataset manifest found at {manifest_path}.\n"
            "Copy data/sources.example.toml to data/sources.toml and add your dataset URLs "
            "and SHA-256 checksums, or run scripts/make_synthetic_data.py for synthetic data."
        )
        return

    config = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    datasets = config.get("datasets", [])
    if not datasets:
        print("No [[datasets]] entries found in data/sources.toml.")
        return

    for entry in datasets:
        name = str(entry["name"]).strip()
        url = str(entry["url"]).strip()
        expected_sha = str(entry["sha256"]).strip().lower()
        target_dir = data_dir / name
        target_dir.mkdir(parents=True, exist_ok=True)
        filename = Path(url.split("?")[0]).name or f"{name}.dat"
        dest = target_dir / filename

        print(f"Downloading {name} from {url} ...")
        urllib.request.urlretrieve(url, dest)
        actual_sha = sha256_file(dest).lower()
        if actual_sha != expected_sha:
            dest.unlink(missing_ok=True)
            raise ValueError(
                f"SHA-256 mismatch for {name}: expected {expected_sha}, got {actual_sha}"
            )
        print(f"Verified {name} ({dest}, sha256={actual_sha[:12]}...)")


if __name__ == "__main__":
    download_from_manifest(Path("data/sources.toml"), Path("data"))
