#!/usr/bin/env python3
"""FactStore: interface and file-based backend."""
import json
from pathlib import Path
from typing import Protocol, Any

class FactStore(Protocol):
    """Read-only protocol that tools and agent depend on."""

    def meta(self) -> dict:
        """Return meta.json."""
        ...

    def functions(self) -> list[dict]:
        """Return functions.json (index)."""
        ...

    def function(self, addr: str) -> dict:
        """Return fn/<addr>.json (full per-function facts)."""
        ...

    def callgraph(self) -> list[dict]:
        """Return callgraph.json."""
        ...

    def strings(self) -> list[dict]:
        """Return strings.json."""
        ...

    def imports(self) -> list[dict]:
        """Return imports.json."""
        ...

    def exports(self) -> list[dict]:
        """Return exports.json."""
        ...

    def note(self, addr: str) -> dict | None:
        """Return notes/<addr>.json or None."""
        ...

    def put_note(self, addr: str, note: dict) -> None:
        """Write notes/<addr>.json atomically."""
        ...

class FileStore:
    """Fact store backed by work-dir files."""

    def __init__(self, work_dir: str):
        self.work_dir = Path(work_dir)

    def meta(self) -> dict:
        path = self.work_dir / "meta.json"
        return json.loads(path.read_text()) if path.exists() else {}

    def functions(self) -> list[dict]:
        path = self.work_dir / "functions.json"
        return json.loads(path.read_text()) if path.exists() else []

    def function(self, addr: str) -> dict:
        addr = _canon_addr(addr)
        path = self.work_dir / "fn" / f"{addr}.json"
        return json.loads(path.read_text()) if path.exists() else {}

    def callgraph(self) -> list[dict]:
        path = self.work_dir / "callgraph.json"
        return json.loads(path.read_text()) if path.exists() else []

    def strings(self) -> list[dict]:
        path = self.work_dir / "strings.json"
        return json.loads(path.read_text()) if path.exists() else []

    def imports(self) -> list[dict]:
        path = self.work_dir / "imports.json"
        return json.loads(path.read_text()) if path.exists() else []

    def exports(self) -> list[dict]:
        path = self.work_dir / "exports.json"
        return json.loads(path.read_text()) if path.exists() else []

    def note(self, addr: str) -> dict | None:
        addr = _canon_addr(addr)
        path = self.work_dir / "notes" / f"{addr}.json"
        return json.loads(path.read_text()) if path.exists() else None

    def put_note(self, addr: str, note: dict) -> None:
        addr = _canon_addr(addr)
        path = self.work_dir / "notes" / f"{addr}.json"
        path.parent.mkdir(parents=True, exist_ok=True)

        # Atomic write
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False, suffix='.tmp') as f:
            json.dump(note, f)
            tmp = f.name

        import os
        os.replace(tmp, path)

def _canon_addr(addr: str) -> str:
    """Canonicalize address: 0x + lowercase hex, no padding."""
    if isinstance(addr, str):
        addr = addr.lstrip("0x").lower()
        if not addr.startswith("0x"):
            addr = "0x" + addr
    return addr
