#!/usr/bin/env python3
"""Stage stamps: skip a stage whose inputs haven't changed.

Stamps live in <work_dir>/stamps/<stage>.json.
Format:
  {"stage": "extract", "inputs": {"/path": "sha256hex"}, "config_hash": "abc", "finished_at": "ISO"}
"""
import datetime
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path


def _stamp_path(work_dir: str, stage: str) -> Path:
    return Path(work_dir) / "stamps" / f"{stage}.json"


def load(work_dir: str, stage: str) -> dict | None:
    """Return stamp dict or None if no stamp exists."""
    p = _stamp_path(work_dir, stage)
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text())
    except (json.JSONDecodeError, OSError):
        return None


def save(work_dir: str, stage: str, inputs: dict[str, str], config_hash: str) -> None:
    """Write stamps/<stage>.json with input hashes. Atomic write."""
    p = _stamp_path(work_dir, stage)
    p.parent.mkdir(parents=True, exist_ok=True)

    stamp = {
        "stage": stage,
        "inputs": inputs,
        "config_hash": config_hash,
        "finished_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }

    with tempfile.NamedTemporaryFile(
        mode="w", dir=p.parent, delete=False, suffix=".tmp", encoding="utf-8"
    ) as f:
        json.dump(stamp, f, indent=2)
        tmp = f.name
    os.replace(tmp, p)


def is_valid(work_dir: str, stage: str, inputs: dict[str, str], config_hash: str) -> bool:
    """Return True if stamp exists, all input hashes match, and config hash matches."""
    stamp = load(work_dir, stage)
    if stamp is None:
        return False
    if stamp.get("config_hash") != config_hash:
        return False
    recorded = stamp.get("inputs", {})
    if set(recorded.keys()) != set(inputs.keys()):
        return False
    for path, expected_hash in inputs.items():
        if recorded.get(path) != expected_hash:
            return False
    return True


def file_hash(path: str) -> str:
    """SHA-256 of a file. Returns empty string if file not found."""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def config_hash(config: dict) -> str:
    """Stable hash of a config dict (sorted keys)."""
    encoded = json.dumps(config, sort_keys=True).encode()
    return hashlib.sha256(encoded).hexdigest()[:16]


def main():
    if len(sys.argv) < 3:
        print("Usage: python -m revvy.stamp <work_dir> <stage>", file=sys.stderr)
        sys.exit(2)
    stamp = load(sys.argv[1], sys.argv[2])
    print(json.dumps(stamp, indent=2) if stamp else "null")


if __name__ == "__main__":
    main()
