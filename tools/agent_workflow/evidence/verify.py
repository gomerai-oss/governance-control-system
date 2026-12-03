"""The verifier (§3m item 5): replays the chain of every run in a store, or of one run.

A store holds one directory per run, ``runs/<run>/``, with the run's ``records.jsonl`` and, once sealed, its
``seal.json``. For each run the verifier checks every record's schema, every chain link, and the seal against the
pinned evidence keys (its run, record count and head). It then checks every withdrawal names a record that exists,
by its digest. It stops on the first broken link, bad seal or mismatch, naming it.

With ``files``, every input or output whose name is a file under that directory (a run's downloaded artifacts, found
by name) must match its digest; a name found twice is listed, not checked. With ``git``, every record's commit must
be in that repository.

The router's decisions are replayed by their order (``replay_router``): every merge follows, in its chain, the
decision that allowed it. A decision's inputs are recorded by digest only, so the decision itself is not recomputed.
"""

from __future__ import annotations

import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Tuple

from evidence import EvidenceError
from evidence import chain as chain_mod
from evidence import record as rec_mod
from evidence import seal as seal_mod

_SHA_RE = re.compile(r"[0-9a-f]{40}")  # only a full commit id is ever passed to git fetch

RUNS = "runs"


class Refused(Exception):
    """The first broken link, bad seal or mismatch the verifier found."""


@dataclass
class Report:
    runs: int = 0
    records: int = 0
    unsealed: List[str] = field(default_factory=list)
    withdrawn: Dict[str, str] = field(default_factory=dict)  # withdrawn record id -> the withdrawal's id
    files_checked: int = 0
    commits_checked: int = 0
    ambiguous_files: List[str] = field(default_factory=list)
    failure: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.failure is None


MERGE_ACTIONS = ("router.merge", "router.landing")


def replay_router(records) -> None:
    """The router's order (MISSION-ROUTER-001 Amendment 018): every merge it made follows, in its chain, the decision
    that allowed it, for the same PR at the same commit. Raises ``Refused`` naming the first that does not."""
    cleared = set()
    for rec in records:
        subject = rec["subject"]
        key = (subject["pr"], subject["commit"])
        if rec["action"] == "router.decision" and rec["result"] == "done" and rec["reason"].startswith("merge:"):
            cleared.add(key)
        elif rec["action"] in MERGE_ACTIONS and rec["result"] == "done" and key not in cleared:
            raise Refused(f"record {rec['id']}: {rec['action']} of PR #{subject['pr']} at "
                          f"{str(subject['commit'])[:12]} has no recorded decision before it")


def verify_run(directory: Path, run: str, keys: Mapping[str, str]) -> tuple:
    """``(records, sealed)`` for one run; raises ``Refused`` naming the first problem."""
    path = Path(directory) / chain_mod.RECORDS
    if not path.is_file():
        raise Refused(f"run {run}: no {chain_mod.RECORDS}")
    try:
        records = chain_mod.read(path)
    except EvidenceError as exc:
        raise Refused(f"run {run}: {exc}") from None
    # The chain's schema is its first record's; an empty chain is sealed at either schema's genesis (Amendment 073).
    schema = records[0].get("schema") if records else None
    expected = rec_mod.genesis(run, schema) if schema in rec_mod.SCHEMAS else rec_mod.genesis(run)
    for n, rec in enumerate(records):
        where = f"{run}/{n}"
        found = rec_mod.problems(rec)
        if found:
            raise Refused(f"record {where}: {'; '.join(found)}")
        if rec["schema"] != schema:
            raise Refused(f"record {where}: is {rec['schema']} in a chain of {schema}: a chain is one schema")
        if rec["subject"]["run"] != run:
            raise Refused(f"record {where}: belongs to run {rec['subject']['run']}, not {run}")
        if rec["seq"] != n:
            raise Refused(f"run {run}: a gap in the chain: record {where} is missing (found {rec['id']} there)")
        if rec["prev"] != expected:
            before = f"{run}/{n - 1}" if n else "the run's start"
            raise Refused(f"run {run}: the chain is broken at record {where}: {before} was changed or removed")
        expected = rec_mod.digest(rec)
    replay_router(records)
    from evidence import memory, transcript  # the agent's run, step by step (Amendment 066); its memory (070)
    missing = transcript.problems(Path(directory), records) + memory.problems(Path(directory), records)
    if missing:
        raise Refused(f"run {run}: {'; '.join(missing)}")
    seal_path = Path(directory) / seal_mod.SEAL
    if not seal_path.is_file():
        return records, False
    import json
    try:
        seal = json.loads(seal_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise Refused(f"run {run}: {seal_mod.SEAL}: {exc}") from None
    found = seal_mod.problems(seal, keys)
    if found:
        raise Refused(f"run {run}: bad seal: {'; '.join(found)}")
    signed = seal["signed"]
    if signed["run"] != run:
        raise Refused(f"run {run}: the seal is for run {signed['run']}")
    if signed["count"] != len(records):
        raise Refused(f"run {run}: the seal covers {signed['count']} records, the chain has {len(records)}")
    if signed["head"] != expected and not (not records and signed["head"] == rec_mod.genesis(run, rec_mod.SCHEMA_V1)):
        raise Refused(f"run {run}: the seal's head does not match the chain: the last record was changed")
    return records, True


def file_index(files: Path) -> Tuple[Dict[str, Path], List[str]]:
    """The files under ``files`` (a run's downloaded artifacts), by name. A name found more than once is checked
    against none of them, and is listed instead."""
    index: Dict[str, Path] = {}
    twice = set()
    for path in sorted(Path(files).rglob("*")):
        if path.is_file() and not path.is_symlink():
            if path.name in index:
                twice.add(path.name)
            index[path.name] = path
    for name in twice:
        del index[name]
    return index, sorted(twice)


def _has_commit(git: Path, sha: str) -> bool:
    return subprocess.run(["git", "-C", str(git), "cat-file", "-e", f"{sha}^{{commit}}"],
                          capture_output=True).returncode == 0


def _fetch_commit(git: Path, sha: str) -> None:
    """Ask the clone's ``origin`` for one commit by its id (Amendment 045): a PR rebased or force-pushed after the router
    recorded its head leaves that commit on no branch, tag or PR head, but the repository still serves it by id. A
    failed fetch says why on stderr (Amendment 046): the refusal that follows names the commit, not the cause."""
    done = subprocess.run(["git", "-C", str(git), "fetch", "--quiet", "--no-tags", "--depth=1", "origin", sha],
                          capture_output=True, text=True, timeout=120)
    if done.returncode != 0:
        lines = [line for line in done.stderr.splitlines() if line.strip()]
        reason = lines[-1].strip() if lines else f"exit {done.returncode}"
        print(f"fetch of commit {sha[:12]} from origin failed: {reason}", file=sys.stderr)


def _check_content(records, index: Optional[Dict[str, Path]], git: Optional[Path], report: "Report",
                   seen: set, fetch: bool = False, own: str = "",
                   clones: Optional[Mapping[str, Path]] = None) -> None:
    """The recorded digests against what is still held (§3m item 5): files, and commits in git. With ``fetch``, a
    commit the clone lacks is asked of its ``origin`` by id before it is refused (the checker; Amendment 045).

    ``git`` is a clone of ``own``. A record naming another repository the hub serves (Amendment 073) has its commit
    checked in ``clones``; with no clone of that repository, it is refused: a commit is never passed unchecked."""
    from evidence.producer import file_digest  # producer imports this module
    for rec in records:
        for side in ("inputs", "outputs"):
            for name, want in rec[side].items():
                path = (index or {}).get(name)
                if path is None:
                    continue
                if file_digest(path) != want:
                    raise Refused(f"record {rec['id']}: {name} does not match its recorded digest")
                report.files_checked += 1
        sha = rec["subject"]["commit"]
        where = rec["subject"].get("repo")
        clone = git
        if git is not None and sha and own and where and where != own:
            if not clones or where not in clones:
                raise Refused(f"record {rec['id']}: its commit is in {where}, and this check has no clone of it")
            clone = Path(clones[where])
        if clone is not None and sha and (where, sha) not in seen:
            if not _has_commit(clone, sha) and fetch and _SHA_RE.fullmatch(sha):
                try:
                    _fetch_commit(clone, sha)
                except subprocess.TimeoutExpired:
                    pass
            if not _has_commit(clone, sha):
                raise Refused(f"record {rec['id']}: commit {sha[:12]} is not in the repository"
                              + (f" {where}" if clone is not git else ""))
            seen.add((where, sha))
            report.commits_checked += 1


def _withdrawals_elsewhere(base: Path, runs: set, keys: Mapping[str, str]) -> List[dict]:
    """The withdrawals in other runs that name a record of ``runs``; each such run must itself verify."""
    import json
    found: List[dict] = []
    for directory in sorted(p for p in base.iterdir() if p.is_dir() and p.name not in runs):
        path = directory / chain_mod.RECORDS
        if not path.is_file():
            continue
        try:
            lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
        except ValueError:
            continue
        named = [r for r in lines if isinstance(r, dict) and r.get("class") == "withdraw"
                 and str((r.get("withdraws") or {}).get("id", "")).rsplit("/", 1)[0] in runs]
        if named:
            records, _ = verify_run(directory, directory.name, keys)
            found += [r for r in records if r["class"] == "withdraw"
                      and r["withdraws"]["id"].rsplit("/", 1)[0] in runs]
    return found


def verify_store(store: Path, keys: Mapping[str, str], run: Optional[str] = None,
                 require_seal: bool = False, files: Optional[Path] = None, git: Optional[Path] = None,
                 fetch: bool = False, own: str = "", clones: Optional[Mapping[str, Path]] = None) -> Report:
    report = Report()
    seen: set = set()
    index = None
    if files is not None:
        index, report.ambiguous_files = file_index(files)
    base = Path(store) / RUNS
    names = [run] if run else sorted(p.name for p in base.iterdir() if p.is_dir()) if base.is_dir() else []
    known: Dict[str, str] = {}  # record id -> digest, for the runs read
    withdrawals: List[dict] = []
    try:
        for name in names:
            records, sealed = verify_run(base / name, name, keys)
            _check_content(records, index, git, report, seen, fetch, own, clones)
            report.runs += 1
            report.records += len(records)
            if not sealed:
                if require_seal:
                    raise Refused(f"run {name}: not sealed")
                report.unsealed.append(name)
            for rec in records:
                known[rec["id"]] = rec_mod.digest(rec)
                if rec["class"] == "withdraw":
                    withdrawals.append(rec)
        if run:  # a record's withdrawal may sit in another run: find those that name this run's records (AST-6.5)
            withdrawals += _withdrawals_elsewhere(base, set(names), keys)
        for w in withdrawals:
            target = w["withdraws"]
            if target["id"] not in known:
                other = target["id"].rsplit("/", 1)[0]
                if (base / other).is_dir() and other not in names:
                    for rec in verify_run(base / other, other, keys)[0]:
                        known[rec["id"]] = rec_mod.digest(rec)
            if known.get(target["id"]) != target["digest"]:
                raise Refused(f"withdrawal {w['id']}: names {target['id']}, which is not in the store as recorded")
            report.withdrawn[target["id"]] = w["id"]
    except Refused as exc:
        report.failure = str(exc)
    return report
