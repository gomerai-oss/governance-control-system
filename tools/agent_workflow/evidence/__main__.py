"""``python3 -m evidence``:

- ``verify --store DIR [--run RUN] [--keys key.json] [--sealed] [--files DIR] [--git DIR] [--store-history]``
  (§3m item 5); without ``--run``, every landing attestation too (Amendment 056);
- ``seal --chains DIR --store-repo OWNER/NAME --out FILE``: the seal job (item 2), with ``EVIDENCE_SEAL_KEY`` and
  ``STORE_TOKEN``;
- ``sweep --repo OWNER/NAME --store-repo OWNER/NAME [--deep [--lost FILE]]``: the ended runs the seal job was never
  started for, one ``<run id> <attempt>`` per line (Amendment 022), with ``GITHUB_TOKEN`` and ``STORE_TOKEN``;
  ``seal --resume`` then seals them without sealing a chain twice. ``--deep`` looks back as far as chains are kept,
  and ``--lost`` names each run whose chain expired unsealed (Amendment 057);
- ``backfill --store-repo OWNER/NAME``: copy the runs already in the store to the declared WORM bucket, with
  ``STORE_TOKEN``;
- ``mark --repo OWNER/NAME --result FILE --store-repo OWNER/NAME``: the ``evidence-sealed`` checks, with
  ``GITHUB_TOKEN``;
- ``count --result FILE``: ``prs=<n>``, the PRs ``mark`` would mark from that seal result, for the seal workflow's
  output (the mark job runs only when it is not 0; Amendment 047);
- ``check --store DIR --git DIR --out FILE`` and ``report --repo OWNER/NAME --result FILE --sha SHA --store-repo
  OWNER/NAME``: the checker (item 7);
- ``withdraw --store DIR --records "ID ..." --reason TEXT [--confirm]``: HITL's withdrawal of stored records (§3m item
  4; Amendment 055), in Evidence Verify's ``withdraw`` job; ``refused-landings`` names every landing whose stored
  attestation is false. Without ``--confirm`` it lists them and writes nothing;
- ``summon --pr N --repo OWNER/NAME --store DIR --git DIR --out DIR``: EPAP, the evidence pack of one PR for an
  outside auditor (Amendment 061), with ``GITHUB_TOKEN`` to read the PRs;
- ``replay --pack DIR --work DIR [--keys key.json] [--checks none|last|all] [--sandbox auto|unshare|offline]
  [--keep-home]``: EPAP, a pack rerun as an outside auditor would, with no network (Amendment 062); exit 0 when every
  step reproduced, 1 at the first divergence;
- ``store-name``: ``config.json``'s ``evidence_store``, for the seal workflow;
- ``keygen --repo OWNER/NAME --env ENV``: a new evidence key, its seed set as the environment secret by ``gh``, its
  public half printed to pin in ``key.json``.

Exit 0: verified. Exit 1: refused, naming the first problem. Exit 2: the key pin cannot be read. ``--sealed`` refuses a
run with no seal; without it, unsealed runs are listed (``"evidence": "observe"``).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from evidence import EvidenceError
from evidence import chain as chain_mod
from evidence import seal as seal_mod
from evidence import verify


def _served_clones(config: dict, pairs) -> dict:
    """``--served-clone owner/name=path`` for the checker: each repository the hub serves or retired, with its clone and
    its landing branches (its default branch and the landing branches it names; Amendments 073 and 077)."""
    from mission_router import served as served_mod
    out = {}
    for pair in pairs or []:
        repo, _, path = str(pair).partition("=")
        if repo not in (*served_mod.repos(config), *served_mod.retired(config)) or not path:
            raise EvidenceError(f"--served-clone {pair}: not a repository this hub serves or retired, as "
                                "owner/name=path")
        if repo in served_mod.repos(config):
            entry = served_mod.effective(config, repo)
            out[repo] = (Path(path), [entry["default_branch"], *(entry.get("landing_branches") or [])])
        else:
            out[repo] = (Path(path), served_mod.retired_branches(config, repo))
    return out


def _served_requests() -> list:
    """For the sweep: each repository the hub serves, read through SERVED_TOKEN (the reader App), with the router App
    as the App whose ``evidence-sealed`` counts there (Amendment 073). None without SERVED_TOKEN."""
    from mission_router import served as served_mod
    from mission_router.github import GitHub
    from mission_router.router import load_config
    token = os.environ.get("SERVED_TOKEN", "")
    config = load_config()
    if not token:
        return []
    return [(GitHub(token, repo).request, served_mod.effective(config, repo)["trusted_check_app"])
            for repo in served_mod.repos(config)]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m evidence")
    sub = parser.add_subparsers(dest="command", required=True)
    v = sub.add_parser("verify", help="replay and check a store's chains and seals")
    v.add_argument("--store", required=True)
    v.add_argument("--run")
    v.add_argument("--keys", default=str(seal_mod.KEYS_FILE))
    v.add_argument("--sealed", action="store_true", help="refuse a run with no seal")
    v.add_argument("--files", help="a run's downloaded artifacts: each recorded file there must match its digest")
    v.add_argument("--git", help="a clone: each record's commit must be in it")
    v.add_argument("--store-history", action="store_true",
                   help="the store is a clone: each stored file was added once and never changed")
    s = sub.add_parser("seal", help="seal and store a workflow run's chains (the seal job)")
    s.add_argument("--chains", required=True)
    s.add_argument("--store-repo", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--resume", action="store_true", help="the sweep: a chain already sealed is not sealed again")
    w = sub.add_parser("sweep", help="name the ended runs the seal job was never started for (Amendment 022)")
    w.add_argument("--repo", required=True)
    w.add_argument("--store-repo", required=True)
    w.add_argument("--deep", action="store_true", help="the daily deep sweep: as far back as chains are kept (057)")
    w.add_argument("--lost", help="with --deep: write each run whose chain expired unsealed to this file")
    b = sub.add_parser("backfill", help="copy the runs already in the store to the declared WORM bucket")
    b.add_argument("--store-repo", required=True)
    m = sub.add_parser("mark", help="set evidence-sealed on the PRs a sealed run published")
    m.add_argument("--repo", required=True)
    m.add_argument("--result", required=True)
    m.add_argument("--store-repo", required=True)
    n = sub.add_parser("count", help="prs=<n>: the PRs mark would mark from a seal result (Amendment 047)")
    n.add_argument("--result", required=True)
    c = sub.add_parser("check", help="the checker: verify the whole store and record the result (item 7)")
    c.add_argument("--store", required=True)
    c.add_argument("--git", help="this repository's clone, with full history")
    c.add_argument("--served-clone", action="append", default=[], metavar="OWNER/NAME=PATH",
                   help="a clone of a repository the hub serves, with full history (Amendment 073)")
    c.add_argument("--out", required=True)
    r = sub.add_parser("report", help="the checker's evidence-verified check and, on a failure, the HITL issue")
    r.add_argument("--repo", required=True)
    r.add_argument("--result", required=True)
    r.add_argument("--sha", required=True)
    r.add_argument("--store-repo", required=True)
    x = sub.add_parser("withdraw", help="HITL's withdrawal of stored records (section 3m item 4; Amendment 055)")
    x.add_argument("--store", required=True, help="a clone of the store")
    x.add_argument("--records", required=True, help="record ids, space separated, or refused-landings")
    x.add_argument("--reason", required=True)
    x.add_argument("--confirm", action="store_true", help="write the withdrawals (without it, list them only)")
    sm = sub.add_parser("summon", help="EPAP: the evidence pack of one PR, for an outside auditor (Amendment 061)")
    sm.add_argument("--pr", type=int, required=True)
    sm.add_argument("--repo", required=True, help="OWNER/NAME of the PR's repository")
    sm.add_argument("--store", required=True, help="a clone of the evidence store")
    sm.add_argument("--git", required=True, help="a clone of the repository, with the PR heads fetched")
    sm.add_argument("--out", required=True, help="a new directory for the pack")
    sm.add_argument("--keys", default=str(seal_mod.KEYS_FILE))
    sm.add_argument("--no-bundle", action="store_true", help="leave out the git bundle")
    rp = sub.add_parser("replay", help="EPAP: rerun an evidence pack in a sandbox, as an outside auditor would (062)")
    rp.add_argument("--pack", required=True, help="the evidence pack (a summoned epap-pack-pr-<N> directory)")
    rp.add_argument("--work", required=True, help="a new directory to replay in; the report is written there")
    rp.add_argument("--keys", help="your own pin of the evidence keys (default: the keys the repository pins)")
    rp.add_argument("--checks", default="last", choices=("none", "last", "all"),
                    help="rerun the checks of the last A3 review (default), of every review, or none")
    rp.add_argument("--sandbox", default="auto", choices=("auto", "unshare", "offline"),
                    help="unshare: a namespace with no network; offline: this machine has none (probed either way)")
    rp.add_argument("--keep-home", action="store_true", help="leave your home visible to the checks")
    rp.add_argument("--check-timeout", type=float, default=1800.0, help="seconds per check")
    sub.add_parser("store-name", help="print full=<owner/name> and name=<name> of config.json's evidence_store")
    k = sub.add_parser("keygen", help="make an evidence key; the seed goes to the environment secret only")
    k.add_argument("--repo", required=True)
    k.add_argument("--env", required=True)
    k.add_argument("--dry-run", action="store_true", help="print a public half, set nothing (the seed is discarded)")
    args = parser.parse_args(argv)
    if args.command != "verify":
        return _other(args)
    try:
        keys = seal_mod.load_keys(Path(args.keys))
    except EvidenceError as exc:
        print(f"evidence: {exc}", file=sys.stderr)
        return 2
    report = verify.verify_store(Path(args.store), keys, args.run, args.sealed,
                                 Path(args.files) if args.files else None, Path(args.git) if args.git else None)
    problems = []
    if not args.run:  # the whole store: every landing attestation too (§3m items 2 and 5; Amendment 056)
        from evidence import pack as pack_mod
        problems += pack_mod.store_problems(Path(args.store), keys, Path(args.git) if args.git else None,
                                            _targets(None))
    if args.store_history:  # checked whether or not the chains verify: only it sees a run deleted whole (AST-6.2)
        from evidence import store as store_mod
        problems += store_mod.history_problems(Path(args.store))
    if not report.ok or problems:
        for line in ([report.failure] if not report.ok else []) + problems:
            print(f"REFUSED: {line}")
        return 1
    print(f"verified: {report.runs} runs, {report.records} records"
          + (f", {report.files_checked} files" if args.files else "")
          + (f", {report.commits_checked} commits" if args.git else ""))
    for name in report.ambiguous_files:
        print(f"not checked (found twice under --files): {name}")
    for name in report.unsealed:
        print(f"unsealed: {name}")
    for target, by in sorted(report.withdrawn.items()):
        print(f"withdrawn: {target} (by {by})")
    return 0


def _targets(config) -> list:
    """The branches a landing merges into: the default branch and ``landing_branches`` (MISSION-ROUTER-001)."""
    if config is None:
        from mission_router.router import load_config
        try:
            config = load_config()
        except (OSError, ValueError, KeyError):
            return ["main"]
    return [config.get("default_branch") or "main", *(config.get("landing_branches") or [])]


def _other(args) -> int:
    import os
    from evidence import sealer
    try:
        if args.command == "keygen":
            entry = sealer.keygen(args.repo, args.env, dry_run=args.dry_run)
            print("Pin this public half in tools/agent_workflow/evidence/key.json (the seed was "
                  + ("discarded" if args.dry_run else f"set as {sealer.SEAL_KEY_ENV} in environment {args.env}") + "):")
            print(json.dumps(entry, indent=2))
            return 0
        if args.command == "check":
            from evidence import checker, producer
            from evidence import worm as worm_mod
            from mission_router.router import load_config
            config = load_config()
            declared = worm_mod.config(config)
            bucket, worm_error = None, ""
            try:
                bucket = worm_mod.from_config(config)
            except EvidenceError as exc:
                worm_error = str(exc)
            result = checker.check(Path(args.store), seal_mod.load_keys(), Path(args.git) if args.git else None,
                                   producer.Recorder.from_env(os.environ), bucket,
                                   declared["retention_years"] if declared else 0, worm_error, _targets(config),
                                   own=os.environ.get("GITHUB_REPOSITORY", ""),
                                   clones=_served_clones(config, args.served_clone))
            sealer.write_json(args.out, result)
            print("verified" if result["ok"] else f"REFUSED: {result['failures'][0]}")
            return 0  # the report job turns a refusal into a failed check and an issue
        if args.command == "report":
            from evidence import checker
            from mission_router.github import GitHub
            result = json.loads(Path(args.result).read_text(encoding="utf-8"))
            done = checker.report(result, GitHub(os.environ["GITHUB_TOKEN"], args.repo), args.sha, args.store_repo,
                                  os.environ.get("RUN_URL", ""))
            print(done)
            return 0 if result["ok"] else 1
        if args.command == "withdraw":
            from evidence import producer, withdraw
            from mission_router.router import load_config
            pending = None
            if os.environ.get("GITHUB_TOKEN") and os.environ.get("GITHUB_REPOSITORY"):
                import datetime
                from mission_router.github import GitHub
                request = GitHub(os.environ["GITHUB_TOKEN"], os.environ["GITHUB_REPOSITORY"]).request
                pending = lambda: withdraw.unstored(request, Path(args.store), os.environ.get("GITHUB_RUN_ID", ""),  # noqa: E731
                                                    datetime.datetime.now(datetime.timezone.utc))
            result = withdraw.run(Path(args.store), args.records.split(), args.reason, os.environ, load_config(),
                                  producer.Recorder.from_env(os.environ), args.confirm, pending)
            for line in withdraw.lines(result, args.confirm):
                print(line)
            return 0
        if args.command == "summon":
            from evidence import producer, summon
            from mission_router.github import GitHub, GitHubError
            # A PR of a repository the hub serves is read through the reader App's token (MISSION-ROUTER-001 Amendment 031)
            served = args.repo != os.environ.get("GITHUB_REPOSITORY", args.repo) and os.environ.get("SERVED_TOKEN")
            gh = GitHub(os.environ["SERVED_TOKEN"] if served else os.environ["GITHUB_TOKEN"], args.repo)

            def pulls(n):
                try:
                    return gh.request("GET", f"/pulls/{int(n)}")
                except GitHubError as exc:
                    if exc.status == 404:
                        return None
                    raise EvidenceError(f"GitHub would not show PR #{n} ({exc.status})") from None
            actor = os.environ.get("GITHUB_ACTOR", "")
            run = os.environ.get("RUN_URL", "")
            keys_doc = json.loads(Path(args.keys).read_text(encoding="utf-8"))
            manifest = summon.summon(Path(args.store), Path(args.git), args.repo, args.pr, pulls, Path(args.out),
                                     seal_mod.load_keys(Path(args.keys)), keys_doc,
                                     f"{actor} ({run})" if actor and run else actor, bundle=not args.no_bundle)
            published = [s for s in manifest["stages"] if s.get("published")]
            proven = [s for s in published if (s.get("change") or {}).get("proven") and s["head_bound"]]
            line = (f"evidence pack of PR #{args.pr}: mission {manifest['mission'] or 'none'}, "
                    f"{len(manifest['chains'])} chains, {len(published)} published stages, {len(proven)} bound and "
                    f"proven")
            recorder = producer.Recorder.from_env(os.environ)
            try:
                account = int(os.environ.get("GITHUB_ACTOR_ID", ""))
            except ValueError:
                account = None
            recorder.record(actor=actor or "evidence-pack", account_id=account, action="evidence.summon",
                            result="done", reason=line, mission=manifest["mission"], pr=args.pr, repo=args.repo,
                            outputs={"manifest": producer.file_digest(Path(args.out) / "manifest.json")},
                            authority_kind="spec_rule", authority_ref="MISSION-DISPATCH-001 Amendment 061")
            print(line)
            for s in manifest["stages"]:
                print(f"- {s['role']} r{s['round']} PR #{s['pr']}: "
                      + ("; ".join(s["problems"]) or "bound and proven" if s.get("published") else s.get("note", "")))
            for limit in manifest["limits"]:
                print(f"limit: {limit}")
            return 0
        if args.command == "replay":
            from evidence import replay
            report = replay.replay(Path(args.pack), Path(args.work), Path(args.keys) if args.keys else None,
                                   args.checks, args.sandbox, args.keep_home, args.check_timeout)
            print(replay.text(report))
            print(f"report: {Path(args.work) / 'replay-report.json'}")
            return 1 if report["result"] == "DIVERGED" else 0
        if args.command == "count":
            result = json.loads(Path(args.result).read_text(encoding="utf-8"))
            print(f"prs={len(sealer.to_mark(result))}")
            return 0
        if args.command == "store-name":
            from mission_router.router import load_config
            full = load_config().get("evidence_store") or ""
            if full:
                print(f"full={full}\nname={full.split('/', 1)[1]}")
            return 0
        from mission_router.github import GitHub
        if args.command == "seal":
            seed = sealer.seed_from(os.environ.get(sealer.SEAL_KEY_ENV, ""))
            from evidence import store as store_mod
            store = store_mod.Store(GitHub(os.environ["STORE_TOKEN"], args.store_repo).request)
            from evidence import worm as worm_mod
            from mission_router.router import load_config
            bucket = worm_mod.from_config(load_config())  # the WORM copy, when declared (item 3)
            repository = os.environ.get("GITHUB_REPOSITORY", "")
            merged = sealer.github_merged(GitHub(os.environ["GITHUB_TOKEN"], repository).request) if repository else None
            served = os.environ.get("SERVED_TOKEN", "")  # the reader App: a served repository's landings (073)
            merged_in = (lambda repo: sealer.github_merged(GitHub(served, repo).request)) if served else None
            result = sealer.seal_runs(Path(args.chains), seed, seal_mod.load_keys(), store, chain_mod.now(), bucket,
                                      repository, resume=args.resume, merged=merged, merged_in=merged_in)
            sealer.write_json(args.out, result)
            for run in result["sealed"]:
                print(f"sealed: {run}")
            for name in result["packs"]:
                print(f"landing provenance: {name}")
            for n in result["not_landed"]:
                print(f"not a landing, not attested: {n['landing']}: {n['reason']}")
            for r in result["refused"]:
                print(f"REFUSED: {r['run']}: {r['reason']}")
            return 1 if result["refused"] else 0
        if args.command == "sweep":
            import datetime
            from evidence import sweep
            lost = []
            found = sweep.unsealed_runs(GitHub(os.environ["GITHUB_TOKEN"], args.repo).request,
                                        GitHub(os.environ["STORE_TOKEN"], args.store_repo).request,
                                        datetime.datetime.now(datetime.timezone.utc), args.deep,
                                        lost if args.deep else None, _served_requests())
            for run in found:
                print(f"{run['id']} {run['attempt']}")  # one ended run per line, for the download step
            if args.lost:
                Path(args.lost).write_text("".join(f"{r['id']} {r['attempt']}\n" for r in lost), encoding="utf-8")
            return 0
        if args.command == "backfill":
            from evidence import worm as worm_mod
            from mission_router.router import load_config
            bucket = worm_mod.from_config(load_config())
            if bucket is None:
                print("evidence backfill: config.json declares no evidence_worm", file=sys.stderr)
                return 1
            counts = sealer.backfill(GitHub(os.environ["STORE_TOKEN"], args.store_repo).request, bucket)
            print(f"backfill: {counts['added']} added, {counts['present']} already present")
            return 0
        if args.command == "mark":
            result = json.loads(Path(args.result).read_text(encoding="utf-8"))
            served = os.environ.get("SERVED_TOKEN", "")
            skipped: list = []
            marked = sealer.mark(result, GitHub(os.environ["GITHUB_TOKEN"], args.repo), args.store_repo,
                                 (lambda repo: GitHub(served, repo)) if served else None, skipped)
            print(f"marked: {', '.join(f'#{n}' for n in marked) or 'none'}")
            for name in skipped:
                print(f"NOT MARKED: {name}: no SERVED_TOKEN to reach its repository; the PR stays held")
            return 1 if skipped else 0
    except (EvidenceError, KeyError, OSError, ValueError) as exc:
        print(f"evidence {args.command}: {str(exc)[:500]}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
