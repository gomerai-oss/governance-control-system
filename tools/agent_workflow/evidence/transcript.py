"""Agent transcripts (MISSION-DISPATCH-001 Amendment 066): what an agent did in its run, step by step.

Each runtime streams its run as JSON lines (Claude Code ``--output-format stream-json --verbose``, Cursor CLI
``--output-format stream-json``): every message, every tool call with its input, and every result. The dispatcher
writes that stream, its stdout, to ``transcript.jsonl`` in the job's root, out of the agent account's reach, scrubs it
of every secret it knows as it scrubs the agent log, and never cuts it. The run step's sealed ``dispatch.run`` record
holds its SHA-256 (``outputs["transcript.jsonl"]``), and the transcript itself is kept beside the chain's records as
``transcript.jsonl.gz``: the seal job stores it with the chain, before the chain's seal, the store and the evidence
pack carry it, and every verifier refuses a chain whose record names a transcript that is missing or does not match.

It is the runtime's own account of the run, captured by the dispatcher, not a monitor's: what it proves is that the
transcript is exactly the one the runtime wrote during the run the record names, unchanged since.
"""

from __future__ import annotations

import gzip
import hashlib
import zlib
from pathlib import Path
from typing import Iterable, List, Mapping, Optional

NAME = "transcript.jsonl"  # in the job's root, and the key of its digest in dispatch.run's outputs
STORED = "transcript.jsonl.gz"  # beside records.jsonl: in the chain's folder, the store and the pack
MAX_BYTES = 512 * 1024 * 1024  # a stored transcript that would inflate past this is refused, never read whole


def pack(data: bytes) -> bytes:
    """``data`` gzipped with no name and no time in its header, so the same transcript packs to the same bytes."""
    return gzip.compress(data, compresslevel=9, mtime=0)


def unpack(blob: bytes) -> bytes:
    """The transcript a stored ``blob`` holds. Raises ``ValueError`` for one that is not gzip, is cut short, or would
    inflate past ``MAX_BYTES``."""
    inflate = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        data = inflate.decompress(blob, MAX_BYTES + 1)
    except zlib.error as exc:
        raise ValueError(f"not a gzip stream: {exc}") from None
    if len(data) > MAX_BYTES:
        raise ValueError(f"it inflates past {MAX_BYTES} bytes")
    if not inflate.eof or inflate.unused_data:
        raise ValueError("the gzip stream is cut short or has data after its end")
    return data


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def named(records: Iterable[Mapping]) -> List[str]:
    """The transcript digests the chain's ``dispatch.run`` records hold."""
    return [r["outputs"][NAME] for r in records
            if r.get("action") == "dispatch.run" and isinstance((r.get("outputs") or {}).get(NAME), str)]


def problems(directory: Path, records: Iterable[Mapping]) -> List[str]:
    """Why the chain in ``directory`` does not hold the transcript its records name, or ``[]``."""
    wanted = named(records)
    if not wanted:
        return []
    path = Path(directory) / STORED
    if path.is_symlink() or not path.is_file():
        return [f"its dispatch.run record names a transcript, and {STORED} is missing"]
    try:
        data = unpack(path.read_bytes())
    except (OSError, ValueError) as exc:
        return [f"{STORED} cannot be read: {exc}"]
    if any(want != digest(data) for want in wanted):
        return [f"{STORED} is not the transcript its dispatch.run record names (SHA-256 {digest(data)[:16]}...)"]
    return []


def keep(source: Path, chain_dir: Path) -> Optional[str]:
    """Pack the transcript at ``source`` into ``chain_dir``; its digest, or None when there is none to keep."""
    if source.is_symlink() or not source.is_file():
        return None
    data = source.read_bytes()
    Path(chain_dir).mkdir(parents=True, exist_ok=True)
    (Path(chain_dir) / STORED).write_bytes(pack(data))
    return digest(data)


def events(data: bytes) -> int:
    """How many lines (one event each) the transcript holds."""
    return sum(1 for line in data.splitlines() if line.strip())
