"""What an agent was given from memory (MISSION-DISPATCH-001 Amendment 070): HITL's notes on the tracking issue and
HITL's lessons from the lessons issue, as exact text, with the comments they came from.

The prepare step writes ``memory.json`` to the job's root, out of the agent account's reach, when the run is given
either. Its SHA-256 is in the prepare step's sealed record (``outputs["memory"]``), and the file itself is kept beside
the chain's records: the seal job stores it with the chain before the chain's seal, the store and the evidence pack
carry it, and every verifier refuses a chain whose record names a memory file that is missing or does not match. So
a pack shows exactly what each run was given, without asking GitHub, whose comments can be edited or deleted later.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Iterable, List, Mapping, Optional, Sequence

NAME = "memory.json"  # in the job's root, beside the chain's records, in the store and in the pack
KEY = "memory"  # the key of its digest in the prepare step's outputs
SCHEMA = "mission-memory-v1"
PREPARE_ACTION = "dispatch.prepare"


def document(role: str, notes: str, lessons: str, lesson_issue: Optional[int],
             given: Sequence[Mapping]) -> Optional[dict]:
    """The memory record of one run, or None when it was given neither notes nor lessons. The notes are the text the
    task quarantined, each headed with its author, time and comment id; the lessons likewise, each with its id, class
    and comment id, with ``given`` from the lessons record."""
    if not notes and not lessons:
        return None
    return {"schema": SCHEMA, "role": role, "notes": {"text": notes},
            "lessons": {"text": lessons, "issue": lesson_issue, "given": [dict(g) for g in given]}}


def dump(doc: Mapping) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def named(records: Iterable[Mapping]) -> List[str]:
    """The memory digests the chain's ``dispatch.prepare`` records hold."""
    return [r["outputs"][KEY] for r in records
            if r.get("action") == PREPARE_ACTION and isinstance((r.get("outputs") or {}).get(KEY), str)]


def problems(directory: Path, records: Iterable[Mapping]) -> List[str]:
    """Why the chain in ``directory`` does not hold the memory file its records name, or ``[]``."""
    wanted = named(records)
    if not wanted:
        return []
    path = Path(directory) / NAME
    if path.is_symlink() or not path.is_file():
        return [f"its dispatch.prepare record names what the agent was given from memory, and {NAME} is missing"]
    data = path.read_bytes()
    if any(want != digest(data) for want in wanted):
        return [f"{NAME} is not the memory its dispatch.prepare record names (SHA-256 {digest(data)[:16]}...)"]
    return []


def read(path: Path) -> dict:
    """A kept memory file. Raises ``ValueError`` for one that is not a ``mission-memory-v1`` document."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"{NAME} cannot be read: {exc}") from None
    if not (isinstance(doc, dict) and doc.get("schema") == SCHEMA and isinstance(doc.get("notes"), dict)
            and isinstance(doc.get("lessons"), dict)):
        raise ValueError(f"{NAME} is not a {SCHEMA} document")
    return doc


def keep(source: Path, chain_dir: Path) -> Optional[str]:
    """Copy the memory file at ``source`` into ``chain_dir``; its digest, or None when the run was given none."""
    if source.is_symlink() or not source.is_file():
        return None
    data = source.read_bytes()
    Path(chain_dir).mkdir(parents=True, exist_ok=True)
    (Path(chain_dir) / NAME).write_bytes(data)
    return digest(data)
