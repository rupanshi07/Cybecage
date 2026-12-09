"""Shared helpers: download with retries, provenance-preserving writes."""
import json, time, hashlib
from datetime import datetime, timezone
from pathlib import Path
import requests

RAW_DIR = Path(__file__).resolve().parent.parent / "data" / "raw"
HEADERS = {"User-Agent": "CybeCage-student-project/0.1"}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def get(url, *, params=None, headers=None, retries=5, timeout=60, stream=False):
    h = {**HEADERS, **(headers or {})}
    for attempt in range(retries):
        try:
            r = requests.get(url, params=params, headers=h, timeout=timeout, stream=stream)
            if r.status_code in (403, 429, 503):
                time.sleep(10 * (attempt + 1))
                continue
            r.raise_for_status()
            return r
        except requests.RequestException:
            if attempt == retries - 1:
                raise
            time.sleep(5 * (attempt + 1))
    raise RuntimeError(f"Failed to fetch {url}")


def write_manifest(source_dir: Path, info: dict):
    """Record where/when each download came from (provenance)."""
    info = {**info, "collected_at": utcnow()}
    with open(source_dir / "_manifest.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(info) + "\n")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
