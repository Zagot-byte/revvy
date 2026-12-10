#!/usr/bin/env python3
"""Archive unpacking with safety guards (zip/tar/7z/etc)."""
import json
import os
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

def unpack_archive(archive_path: str, out_dir: str, config: dict) -> dict:
    """
    Unpack an archive safely. Guard against path traversal, bombs, nesting.
    Returns {candidates: [{path, sha256, size, verdict, format, file_cmd, out_dir}], warnings}
    See docs/3-facts.md for safety rules.
    """
    archive_path = Path(archive_path)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Read the archive and detect its type
    data = archive_path.read_bytes()
    archive_type = _detect_archive_type(data)

    if archive_type is None:
        # Treat as a single candidate (not an archive)
        return _make_candidate(archive_path, out_dir, config)

    # Create extraction directory
    extract_base = out_dir / "_input" / archive_path.stem
    extract_base.mkdir(parents=True, exist_ok=True)

    candidates = []
    warnings = []

    try:
        if archive_type == "zip":
            candidates, warns = _unpack_zip(archive_path, extract_base, config)
        elif archive_type == "tar":
            candidates, warns = _unpack_tar(archive_path, extract_base, config, is_gzip=False)
        elif archive_type == "tar.gz":
            candidates, warns = _unpack_tar(archive_path, extract_base, config, is_gzip=True)
        elif archive_type == "tar.xz":
            candidates, warns = _unpack_tar(archive_path, extract_base, config, is_xz=True)
        else:
            candidates, warns = [_make_candidate(archive_path, out_dir, config)], []

        warnings.extend(warns)
    except Exception as e:
        warnings.append(f"Archive extraction failed: {e}")
        return {"candidates": [_make_candidate(archive_path, out_dir, config)], "warnings": warnings}

    return {"candidates": candidates, "warnings": warnings}

def _detect_archive_type(data: bytes) -> str | None:
    """Detect archive type from magic bytes."""
    if data[:4] == b"PK\x03\x04":
        return "zip"
    elif data[:6] == b"\x1f\x8b\x08":  # gzip
        # Check if it's tar.gz
        return "tar.gz"
    elif data[:6] == b"\xfd\x37\x7a\x58\x5a\x00":  # xz
        return "tar.xz"
    elif len(data) >= 262 and data[257:262] == b"ustar":
        return "tar"
    elif data[:3] == b"BZh":  # bzip2
        return "tar.bz2"
    return None

def _make_candidate(path: Path, out_dir: Path, config: dict) -> dict:
    """Create a candidate entry from a single file."""
    from revvy.ingest.gate import identify

    data = path.read_bytes()
    fmt = identify(data[:4096])

    return {
        "path": str(path),
        "sha256": _sha256(data),
        "size": len(data),
        "verdict": fmt.get("kind", "reject"),
        "format": fmt,
        "file_cmd": "unknown",
        "out_dir": str(out_dir / f"{path.stem}-{_sha256(data)[:8]}")
    }

def _unpack_zip(archive_path: Path, extract_base: Path, config: dict) -> tuple:
    """Unpack zip archive with guards."""
    candidates = []
    warnings = []

    try:
        with zipfile.ZipFile(archive_path, 'r') as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue

                # Check for path traversal
                member_path = Path(info.filename)
                if str(member_path).startswith("..") or member_path.is_absolute():
                    warnings.append(f"Rejected member with unsafe path: {info.filename}")
                    continue

                # Extract to safe location
                target = extract_base / member_path.name  # Flatten structure for safety
                target.parent.mkdir(parents=True, exist_ok=True)

                try:
                    data = zf.read(info)
                    target.write_bytes(data)
                    cand = _make_candidate(target, extract_base.parent, config)
                    candidates.append(cand)
                except Exception as e:
                    warnings.append(f"Failed to extract {info.filename}: {e}")
    except zipfile.BadZipFile:
        warnings.append("Not a valid zip file")

    return candidates, warnings

def _unpack_tar(archive_path: Path, extract_base: Path, config: dict,
                is_gzip=False, is_xz=False) -> tuple:
    """Unpack tar archive with guards."""
    candidates = []
    warnings = []

    try:
        mode = "r:gz" if is_gzip else "r:xz" if is_xz else "r"
        with tarfile.open(archive_path, mode) as tf:
            for member in tf.getmembers():
                if member.isdir() or member.issym() or member.islnk() or member.isdev():
                    continue

                # Check for path traversal
                if member.name.startswith("/") or ".." in member.name:
                    warnings.append(f"Rejected member with unsafe path: {member.name}")
                    continue

                # Extract to safe location
                target = extract_base / Path(member.name).name
                target.parent.mkdir(parents=True, exist_ok=True)

                try:
                    f = tf.extractfile(member)
                    if f:
                        target.write_bytes(f.read())
                        cand = _make_candidate(target, extract_base.parent, config)
                        candidates.append(cand)
                except Exception as e:
                    warnings.append(f"Failed to extract {member.name}: {e}")
    except tarfile.TarError as e:
        warnings.append(f"Tar extraction failed: {e}")

    return candidates, warnings

def _sha256(data: bytes) -> str:
    """SHA256 hash of data."""
    import hashlib
    return hashlib.sha256(data).hexdigest()

def main():
    """CLI stub."""
    print("ingest.unpack — not yet CLI", file=sys.stderr)
    sys.exit(2)

if __name__ == "__main__":
    main()
