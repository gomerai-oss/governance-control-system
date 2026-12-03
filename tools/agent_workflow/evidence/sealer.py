"""The seal job (§3m item 2; part 4): seal each job's chain from one workflow run and add it to the store.

It is handed the run's ``evidence-*`` artifacts. For each chain it checks the chain (``verify.verify_run``), signs
its head with the evidence key, and adds the records and the seal to the store. A chain that does not verify is
not sealed or stored, and the run's PRs are not marked. The key must be one of the pinned evidence keys
(``key.json``): a seal no verifier would accept is never made.

``mark`` then sets the ``evidence-sealed`` check on the head of each PR the run published, which the router
requires under ``"evidence": "enforce"`` (item 6).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional

from epap import ed25519
from epap.signing import dump
from evidence import EvidenceError
from evidence import chain as chain_mod
from evidence import pack as pack_mod
from evidence import record as rec_mod
from evidence import seal as seal_mod
from evidence import store as store_mod
from evidence import transcript as transcript_mod
from evidence import memory as memory_mod
from evidence import verify

SEAL_KEY_ENV = "EVIDENCE_SEAL_KEY"
CHECK_NAME = "evidence-sealed"


def find_runs(chains: Path) -> Dict[str, Path]:
    """Each chain under ``chains`` (downloaded artifacts), by run id. A run found twice is refused."""
    found: Dict[str, Path] = {}
    for path in sorted(Path(chains).rglob(chain_mod.RECORDS)):
        if path.is_symlink() or not path.is_file():
            continue
        run = path.parent.name
        if run in found:
            raise EvidenceError(f"chain {run} was handed over twice")
        found[run] = path.parent
    return found


def seed_from(text: str) -> bytes:
    text = (text or "").strip()
    if len(text) != 64 or any(c not in "0123456789abcdef" for c in text):
        raise EvidenceError(f"{SEAL_KEY_ENV} must be the 32-byte seed in lowercase hex")
    return bytes.fromhex(text)


# Runs that never hold a mission's records: the credentials check's and the checker's.
_NO_MISSION = ("-credentials", "-verify")


def _stored_records(store: "store_mod.Store") -> List[dict]:
    """The records of every run that can hold a mission's records, read back from the store (the landing attestation
    cites a mission's records across all its runs). Listed through the git trees API, which says when its listing is
    truncated, never through the contents API, which stops at 1,000 entries without saying so."""
    import base64
    import json
    tree = store.request("GET", f"/git/trees/{store.branch}?recursive=1")
    if tree.get("truncated"):
        raise EvidenceError("the store's tree is too large to list in one call; the landing attestation needs all of it")
    out: List[dict] = []
    for entry in tree.get("tree", []):
        path = entry.get("path", "")
        parts = path.split("/")
        if entry.get("type") != "blob" or len(parts) != 3 or parts[0] != store_mod.RUNS \
                or parts[2] != chain_mod.RECORDS or parts[1].endswith(_NO_MISSION):
            continue
        data = base64.b64decode(store.request("GET", f"/git/blobs/{entry['sha']}").get("content") or "")
        out += [json.loads(line) for line in data.decode("utf-8").splitlines() if line]
    return out


def github_merged(request: Callable) -> Callable[[int, str], bool]:
    """Whether GitHub shows a PR merged at a commit: ``request`` reads this repository (``pull-requests: read``). A
    PR GitHub does not have (404) is not merged. Any other refusal raises ``EvidenceError``: the landing's run is then
    refused and the next sweep asks again (Amendment 055)."""
    from mission_router.github import GitHubError

    def merged(pr: int, commit: str) -> bool:
        try:
            raw = request("GET", f"/pulls/{int(pr)}")
        except GitHubError as exc:
            if exc.status == 404:
                return False
            raise EvidenceError(f"GitHub would not show PR #{pr} to confirm its landing ({exc.status})") from None
        return bool(raw.get("merged")) and (raw.get("head") or {}).get("sha") == commit
    return merged


def seal_runs(chains: Path, seed: bytes, keys: Mapping[str, str], store: "store_mod.Store", time: str,
              worm=None, repository: str = "", resume: bool = False,
              merged: Optional[Callable[[int, str], bool]] = None,
              merged_in: Optional[Callable[[str], Callable[[int, str], bool]]] = None) -> dict:
    """``{"sealed": [run], "refused": [{run, reason}], "prs": [{pr, run}], "packs": [name], "not_landed":
    [{landing, reason}]}``. With ``worm`` (a declared WORM bucket), each run's records and seal are also copied there,
    before the store's seal is written. A chain the store or the bucket refuses is refused like a chain that does not
    verify: it holds back only its own run's PRs, and the other runs are still sealed and marked (Amendment 049;
    before, one refused copy stopped the job with no result, and no PR of the sweep was marked). With ``resume`` (the
    sweep, Amendment 022), a chain the store already holds a seal for is not sealed again: its records must be the
    stored ones, and it counts as sealed for marking, with no second seal and no second landing attestation.

    A landing is attested only when it was one (Amendment 055): a landing attempt GitHub refused (``pack.landings``)
    is not, nor one whose PR GitHub does not show merged at its commit (``merged``, required with ``repository``).
    Each is listed in ``not_landed``. The attestation is written before its run's seal: an attestation the store or
    the bucket refuses, or a PR GitHub would not show, refuses the run, which stays unsealed, so the next sweep
    names it again and attests it then. Before, the run was sealed first, and a refused attestation was never made.

    A landing in a repository the hub serves (its record names it, MISSION-DISPATCH-001 Amendment 073) is confirmed
    there through ``merged_in(repo)`` and attested as that repository's; with no ``merged_in``, its run is refused
    and stays unsealed, so the next sweep tries again."""
    kid = seal_mod.keyid(ed25519.public_key(seed))
    if kid not in keys:
        raise EvidenceError("the seal key is not a pinned evidence key (evidence/key.json); nothing was sealed")
    if repository and merged is None:
        raise EvidenceError("a landing attestation needs GitHub's word that the PR merged; nothing was sealed")
    out: dict = {"sealed": [], "refused": [], "prs": [], "packs": [], "not_landed": []}
    pending = []  # first every chain's records are stored, so an attestation cites all of this sweep's too
    for run, directory in find_runs(chains).items():
        try:
            records, _ = verify.verify_run(directory, run, {})
        except verify.Refused as exc:
            out["refused"].append({"run": run, "reason": str(exc)})
            continue
        head = rec_mod.digest(records[-1]) if records else rec_mod.genesis(run)
        doc = seal_mod.make(run, head, len(records), {}, time, seed)
        message = f"Seal {run}: {len(records)} records"
        records_bytes, seal_bytes = (directory / chain_mod.RECORDS).read_bytes(), dump(doc)
        # The agent's transcript, which verify_run has just matched to its sealed record (Amendment 066): stored
        # with the records and before the seal, so a sealed run always has it.
        kept = directory / transcript_mod.STORED
        transcript_bytes = kept.read_bytes() if transcript_mod.named(records) else None
        # Likewise what the agent was given from memory (Amendment 070).
        memory_bytes = (directory / memory_mod.NAME).read_bytes() if memory_mod.named(records) else None
        try:
            store.add(f"{store_mod.RUNS}/{run}/{chain_mod.RECORDS}", records_bytes, message)
            if transcript_bytes is not None:
                store.add(f"{store_mod.RUNS}/{run}/{transcript_mod.STORED}", transcript_bytes, message)
            if memory_bytes is not None:
                store.add(f"{store_mod.RUNS}/{run}/{memory_mod.NAME}", memory_bytes, message)
            if resume and store.holds(f"{store_mod.RUNS}/{run}/{seal_mod.SEAL}"):
                out["sealed"].append(run)  # sealed by an earlier sweep that stopped part way: its records are stored
                out["prs"] += _published(records, run)
                continue
        except EvidenceError as exc:
            out["refused"].append({"run": run, "reason": str(exc)})
            continue
        pending.append((run, records, records_bytes, transcript_bytes, memory_bytes, seal_bytes, message))
    everything: Optional[List[dict]] = None
    for run, records, records_bytes, transcript_bytes, memory_bytes, seal_bytes, message in pending:
        not_landed: List[dict] = []
        packs: List[str] = []
        try:
            if repository:  # each landing's attestation, before its run's seal (§3m item 2; Amendment 055)
                not_landed = [{"landing": r["id"], "reason": "GitHub refused the merge"}
                              for r in pack_mod.refused_landings(records)]
                landed = []
                for landing in pack_mod.landings(records):
                    where = pack_mod.repository_of(landing, repository)
                    check = merged if where == repository else (merged_in(where) if merged_in else None)
                    if check is None:
                        raise EvidenceError(f"{landing['id']} landed in {where}, and this seal job cannot read it "
                                            "to confirm the landing")
                    if check(landing["subject"]["pr"], landing["subject"]["commit"]):
                        landed.append(landing)
                    else:
                        not_landed.append({"landing": landing["id"], "reason":
                                           f"GitHub does not show PR #{landing['subject']['pr']} merged at "
                                           f"{landing['subject']['commit'][:12]}"})
                if landed and everything is None:
                    everything = _stored_records(store)
                for landing in landed:
                    packs.append(_attest(store, worm, landing, everything, repository, seed))
            if worm is not None:  # before the store's seal: a chain the bucket refused stays unsealed, so the next
                # sweep names its run again and copies it (Amendment 049)
                worm.put(f"{store_mod.RUNS}/{run}/{chain_mod.RECORDS}", records_bytes)
                if transcript_bytes is not None:
                    worm.put(f"{store_mod.RUNS}/{run}/{transcript_mod.STORED}", transcript_bytes)
                if memory_bytes is not None:
                    worm.put(f"{store_mod.RUNS}/{run}/{memory_mod.NAME}", memory_bytes)
                worm.put(f"{store_mod.RUNS}/{run}/{seal_mod.SEAL}", seal_bytes)
            store.add(f"{store_mod.RUNS}/{run}/{seal_mod.SEAL}", seal_bytes, message)
        except EvidenceError as exc:
            out["refused"].append({"run": run, "reason": str(exc)})
            continue
        out["sealed"].append(run)
        out["prs"] += _published(records, run)
        out["packs"] += packs
        out["not_landed"] += not_landed
    return out


def _attest(store: "store_mod.Store", worm, landing: Mapping, everything: List[dict], repository: str,
            seed: bytes) -> str:
    """Add one landing's attestation to the store and the bucket. One an earlier sweep stored, before its run's seal
    was refused, is kept as stored: a new one would cite more of the mission's records, and a stored file is never
    replaced."""
    name = pack_mod.name_for(landing)
    data = store.read(name)
    if data is None:
        data = pack_mod.sign(pack_mod.statement(landing, everything, repository, hub=repository), seed)
        store.add(name, data, f"Landing provenance for {landing['subject']['mission']} ({landing['id']})")
    if worm is not None:
        worm.put(name, data)
    return name


def _published(records: List[dict], run: str) -> List[dict]:
    """The PRs a run published; a PR in a repository the hub serves names it (Amendment 073)."""
    return [{"pr": rec["subject"]["pr"], "run": run, **({"repo": rec["subject"]["repo"]} if rec["subject"].get("repo")
                                                         else {})}
            for rec in records if rec["action"] == "dispatch.publish" and rec["result"] == "done"
            and rec["subject"]["pr"]]


def backfill(request, bucket) -> Dict[str, int]:
    """Copy every file the store already holds under ``runs/`` and ``packs/`` to the WORM bucket (§3m item 3): runs
    sealed before the bucket was declared, and a landing attestation whose copy the bucket refused (Amendment 049). ``request`` is the store's GitHub client (the evidence App's token can read the store). A copy
    already there is left as it is. Returns ``{"added": n, "present": n}``."""
    import base64
    tree = request("GET", f"/git/trees/{store_mod.Store(request).branch}?recursive=1")
    if tree.get("truncated"):
        raise EvidenceError("the store's tree is too large to list in one call; backfill in parts")
    counts = {"added": 0, "present": 0}
    for entry in tree.get("tree", []):
        path = entry.get("path", "")
        if entry.get("type") != "blob" or not path.startswith((f"{store_mod.RUNS}/", f"{pack_mod.PACKS}/")):
            continue
        blob = request("GET", f"/git/blobs/{entry['sha']}")
        data = base64.b64decode(blob.get("content") or "")
        counts[bucket.put(path, data)] += 1
    return counts


def _run_of(chain: str) -> str:
    """``gh-<run id>-<attempt>-``: the run a chain named ``gh-<run id>-<attempt>-<job>...`` belongs to."""
    return "-".join(chain.split("-")[:3]) + "-"


def to_mark(result: Mapping) -> List[dict]:
    """The PRs a seal result lets the mark job mark: ``[{"pr", "run", "chains"}]``, one for each PR a run published
    when every chain of that run was sealed. A sweep seals several runs at once (Amendment 047): a chain refused holds
    back only its own run's PRs."""
    refused = {_run_of(str(r.get("run", ""))) for r in result.get("refused", [])}
    sealed = [str(r) for r in result.get("sealed", [])]
    out = []
    for entry in result.get("prs", []):
        run = _run_of(str(entry.get("run", "")))
        chains = [c for c in sealed if c.startswith(run)]
        if run not in refused and chains:
            out.append({"pr": int(entry["pr"]), "run": entry["run"], "chains": chains,
                        **({"repo": entry["repo"]} if entry.get("repo") else {})})
    return out


def mark(result: Mapping, gh, store_repo: str, gh_for: Optional[Callable[[str], Any]] = None,
         skipped: Optional[List[str]] = None) -> List[int]:
    """Set ``evidence-sealed`` on the head of each PR ``to_mark`` names. Returns the PRs marked. A PR in a repository
    the hub serves is marked there through ``gh_for(repo)``, the router App's client, whose check the router there
    trusts (MISSION-DISPATCH-001 Amendment 073); one it cannot reach is added to ``skipped`` and left held."""
    marked = []
    for entry in to_mark(result):
        where = entry.get("repo")
        client = gh if not where or where == getattr(gh, "repo", None) else (gh_for(where) if gh_for else None)
        if client is None:
            if skipped is not None:
                skipped.append(f"{where}#{entry['pr']}")
            continue
        pr = client.request("GET", f"/pulls/{entry['pr']}")
        sha = (pr.get("head") or {}).get("sha")
        if not sha:
            continue
        runs = "\n".join(f"- `{r}`" for r in entry["chains"])
        client.create_check_run(CHECK_NAME, sha, "completed", "success", "Evidence sealed and stored",
                            f"Every chain of the run that published this PR is sealed and stored in `{store_repo}`:"
                            f"\n\n{runs}")
        marked.append(entry["pr"])
    return marked


def keygen(repo: str, env: str, secret: str = SEAL_KEY_ENV, dry_run: bool = False, run=subprocess.run) -> dict:
    """Make an evidence key. The seed goes straight to the environment secret through ``gh secret set`` on stdin, and
    is never printed or written. Returns the ``key.json`` entry (the public half) to pin."""
    seed = ed25519.generate_seed()
    public = ed25519.public_key(seed)
    entry = {"keyid": seal_mod.keyid(public), "public": public.hex()}
    if not dry_run:
        done = run(["gh", "secret", "set", secret, "--env", env, "-R", repo], input=seed.hex(), text=True,
                   capture_output=True)
        if done.returncode != 0:
            raise EvidenceError(f"gh secret set failed: {(done.stderr or '').strip()[:300]}")
    del seed
    return entry


def write_json(path: str, doc) -> None:
    if path == "-":
        print(json.dumps(doc, indent=2, sort_keys=True))
        return
    Path(path).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def warn(message: str) -> None:
    print(f"::warning::{message}", file=sys.stderr)
