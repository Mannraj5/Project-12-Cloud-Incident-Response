"""Evidence manifest: SHA-256 of every file collected for an incident, plus a chain of
custody log. The manifest is written before upload to the Object Lock bucket and checked
again after download, so anyone can confirm the files were not changed.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path

MANIFEST = "manifest.json"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build(folder: Path, case: str, collector: str, source: str, now: dt.datetime | None = None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    files = sorted(p for p in folder.rglob("*") if p.is_file() and p.name not in {MANIFEST, "custody.log"})
    return {
        "case": case,
        "collected_at": now.isoformat(timespec="seconds"),
        "collector": collector,
        "source": source,
        "algorithm": "SHA-256",
        "files": [
            {"path": p.relative_to(folder).as_posix(), "bytes": p.stat().st_size, "sha256": sha256(p)}
            for p in files
        ],
    }


def write(folder: Path, manifest: dict) -> Path:
    out = folder / MANIFEST
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return out


def verify(folder: Path) -> list[str]:
    """Return problems; empty list = every file matches its recorded hash and nothing extra."""
    manifest = json.loads((folder / MANIFEST).read_text(encoding="utf-8"))
    problems = []
    listed = set()
    for entry in manifest["files"]:
        listed.add(entry["path"])
        path = folder / entry["path"]
        if not path.is_file():
            problems.append(f"missing: {entry['path']}")
        elif sha256(path) != entry["sha256"]:
            problems.append(f"hash mismatch: {entry['path']}")
    for p in folder.rglob("*"):
        rel = p.relative_to(folder).as_posix()
        if p.is_file() and rel not in listed and p.name not in {MANIFEST, "custody.log"}:
            problems.append(f"not in manifest: {rel}")
    return problems


def custody(folder: Path, action: str, who: str, note: str = "", now: dt.datetime | None = None) -> str:
    """Append one line to custody.log: time, who, action, manifest hash, note."""
    now = now or dt.datetime.now(dt.timezone.utc)
    manifest_hash = sha256(folder / MANIFEST) if (folder / MANIFEST).exists() else "-"
    line = f"{now.isoformat(timespec='seconds')} | {who} | {action} | manifest {manifest_hash} | {note}".rstrip(" |")
    with (folder / "custody.log").open("a", encoding="utf-8") as f:
        f.write(line + "\n")
    return line
