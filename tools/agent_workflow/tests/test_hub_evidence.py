"""One pipeline serving many repositories: the evidence's part (MISSION-DISPATCH-001 Amendment 073, with
MISSION-ROUTER-001 Amendment 030). Vectors 314 to 319. Placeholder repositories and accounts only."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

AW = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(AW))

from epap.signing import canonical_bytes  # noqa: E402
from evidence import EvidenceError, chain, pack, producer, record, sealer, store, sweep, verify  # noqa: E402
from mission_dispatch import secscan  # noqa: E402
from mission_router import served  # noqa: E402

from tests import test_evidence_pack as tep  # noqa: E402

HUB = tep.REPO
SERVED = "acme-org/app"
RUN = "gh-9-1-router"


def git(*args, cwd):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@x",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@x")
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout.strip()


def repo_with_commit(path: Path, content: str = "x\n") -> str:
    path.mkdir(parents=True)
    git("init", "-q", "--initial-branch=main", cwd=path)
    (path / "f").write_text(content)
    git("add", "f", cwd=path)
    git("commit", "-q", "-m", "c", cwd=path)
    return git("rev-parse", "HEAD", cwd=path)


def v1_records(run, n=2):
    """A chain written before Amendment 073: evidence-record-v1, no repository in the subject."""
    prev, out = record.genesis(run, record.SCHEMA_V1), []
    for seq in range(n):
        rec = record.make(run=run, seq=seq, prev=prev, time="2026-11-01T00:00:00Z", actor="mission-dispatch",
                          account_id=None, action="dispatch.prepare", result="done", authority_kind="plan",
                          authority_ref="M-OLD-001 A2 round 1", mission="M-OLD-001")
        rec["schema"] = record.SCHEMA_V1
        del rec["subject"]["repo"]
        out.append(rec)
        prev = record.digest(rec)
    return out


class RecordTests(unittest.TestCase):
    """Vector 314: a record names its repository (evidence-record-v2); a v1 record still reads."""

    def make(self, **kw):
        return record.make(run=RUN, seq=0, prev=record.genesis(RUN), time="2026-11-30T00:00:00Z", actor="x",
                           account_id=None, action="router.decision", result="done", authority_kind="spec_rule",
                           authority_ref="MISSION-ROUTER-001", **kw)

    def test_v314_v2_names_the_repository(self):
        rec = self.make(repo=SERVED)
        self.assertEqual((rec["schema"], rec["subject"]["repo"]), ("evidence-record-v2", SERVED))
        self.assertIsNone(self.make()["subject"]["repo"])

    def test_v314_each_schema_has_its_own_subject_and_genesis(self):
        self.assertEqual(record.problems(v1_records(RUN, 1)[0]), [], "a v1 record still reads")
        v2_without = self.make()
        del v2_without["subject"]["repo"]
        v1_with = dict(v1_records(RUN, 1)[0], subject={**v1_records(RUN, 1)[0]["subject"], "repo": SERVED})
        bad_repo = self.make()
        bad_repo["subject"]["repo"] = "not a repo"
        for name, rec in (("v2 with no repo", v2_without), ("v1 with a repo", v1_with), ("a bad repo", bad_repo),
                          ("an unknown schema", dict(self.make(), schema="evidence-record-v3"))):
            with self.subTest(name):
                self.assertTrue(record.problems(rec))
        self.assertNotEqual(record.genesis(RUN, record.SCHEMA_V1), record.genesis(RUN))


class ChainTests(unittest.TestCase):
    """Vector 315: a v1 chain still verifies; a chain is one schema throughout."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name) / "runs" / RUN
        self.dir.mkdir(parents=True)

    def write(self, records):
        (self.dir / chain.RECORDS).write_bytes(b"".join(canonical_bytes(r) + b"\n" for r in records))

    def test_v315_a_v1_chain_verifies(self):
        self.write(v1_records(RUN))
        records, sealed = verify.verify_run(self.dir, RUN, {})
        self.assertEqual((len(records), sealed), (2, False))

    def test_v315_a_chain_mixing_schemas_is_refused(self):
        old = v1_records(RUN, 1)
        new = record.make(run=RUN, seq=1, prev=record.digest(old[0]), time="2026-11-30T00:00:00Z", actor="x",
                          account_id=None, action="dispatch.run", result="done", authority_kind="plan",
                          authority_ref="M-OLD-001 A2 round 1")
        self.write(old + [new])
        with self.assertRaisesRegex(verify.Refused, "a chain is one schema"):
            verify.verify_run(self.dir, RUN, {})

    def test_v315_a_v1_chain_takes_no_v2_record(self):
        self.write(v1_records(RUN, 1))
        with self.assertRaisesRegex(EvidenceError, "cannot join it"):
            chain.Chain(self.dir, RUN).append(actor="x", account_id=None, action="dispatch.run", result="done",
                                              authority_kind="plan", authority_ref="r")


class ProducerTests(unittest.TestCase):
    """Vector 316: every record names its repository: the workflow's own unless it names a served one."""

    def test_v316_the_recorder_names_the_workflows_repository_unless_told_otherwise(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {producer.DIR_ENV: tmp, producer.RUN_ENV: RUN, "GITHUB_REPOSITORY": HUB}
            rec = producer.Recorder.from_env(env)
            first = rec.record(actor="x", account_id=None, action="router.decision", result="done",
                               authority_kind="spec_rule", authority_ref="r")
            second = rec.record(actor="x", account_id=None, action="router.decision", result="done",
                                authority_kind="spec_rule", authority_ref="r", repo=SERVED)
        self.assertEqual((first["subject"]["repo"], second["subject"]["repo"]), (HUB, SERVED))

    def test_v316_a_served_routers_records_name_the_served_repository(self):
        from tests import test_hub_router as thr
        seen = []
        recorder = SimpleNamespace(enabled=True, record=lambda **kw: seen.append(kw["repo"]))
        router = thr.MissionRouter(thr.served_fake(), served.effective(thr.hub_config(), thr.SERVED), thr.tr.CLASSIFY,
                                   log=lambda m: None, recorder=recorder, hub=thr.tr.FakeGitHub(), hub_branch="main")
        router._record("router.decision", "x")
        self.assertEqual(seen, [thr.SERVED])

    def test_v316_a_served_jobs_steps_name_the_served_repository(self):
        from mission_dispatch import __main__ as cli
        from tests import test_hub_dispatch as thd
        job = thd.tmd.plan(thd.survey("M-APP-001", thd.SERVED))[0][0]
        calls = []
        recorder = SimpleNamespace(enabled=True, chain=None, record=lambda **kw: calls.append(kw))
        with mock.patch.object(cli, "_job", return_value=job):
            cli.record_step(recorder, SimpleNamespace(step="prepare", root=tempfile.gettempdir(), lessons_out=""),
                            "done", "")
        self.assertEqual(calls[0]["repo"], thd.SERVED)


class SealTests(unittest.TestCase):
    """Vector 317: a served repository's landing is confirmed and attested there; its PRs are marked there."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.chains = Path(tmp.name)
        self.seed, self.keys = tep.key()
        self.listing = tep.ListingStore()
        rec = producer.Recorder(self.chains / "gh-1-1-router", "gh-1-1-router", repo=SERVED)
        base = dict(actor=tep.BOT, account_id=None, mission="M-APP-001", pr=7, commit=tep.C1,
                    authority_kind="spec_rule", authority_ref="MISSION-ROUTER-001")
        rec.record(action="router.decision", result="done", reason="merge: ok", **base)
        rec.record(action="router.landing", result="done", reason="merge PR #7", **base)

    def seal(self, merged_in):
        return sealer.seal_runs(self.chains, self.seed, self.keys, store.Store(self.listing.request),
                                "2026-11-30T12:00:00Z", None, HUB, merged=lambda pr, c: self.fail("the hub asked"),
                                merged_in=merged_in)

    def test_v317_the_landing_is_confirmed_and_attested_as_the_served_repositorys(self):
        asked = []
        result = self.seal(lambda repo: (lambda pr, commit: asked.append((repo, pr)) or True))
        self.assertEqual(asked, [(SERVED, 7)])
        (name,) = result["packs"]
        st = json.loads(__import__("base64").b64decode(json.loads(self.listing.files[name])["payload"]))
        self.assertEqual(st["subject"][0]["name"], f"git+https://github.com/{SERVED}")
        self.assertEqual(st["predicate"]["buildDefinition"]["externalParameters"]["repository"], SERVED)
        self.assertEqual(st["predicate"]["runDetails"]["builder"]["id"],
                         f"https://github.com/{HUB}/.github/workflows/evidence-seal.yml", "built by the hub")

    def test_v317_without_a_way_to_read_the_served_repository_the_run_waits(self):
        result = self.seal(None)
        self.assertEqual((result["sealed"], result["packs"]), ([], []))
        self.assertIn(f"landed in {SERVED}", result["refused"][0]["reason"])

    def test_v317_a_run_names_the_served_repository_of_each_pr_it_published(self):
        rec = producer.Recorder(self.chains / "gh-2-1-publish", "gh-2-1-publish-M-APP-001-A2-r1", repo=SERVED)
        rec.record(actor="agent-a2[bot]", account_id=None, action="dispatch.publish", result="done", pr=8,
                   commit=tep.C1, mission="M-APP-001", authority_kind="plan", authority_ref="M-APP-001 A2 round 1")
        result = self.seal(lambda repo: (lambda pr, commit: True))
        self.assertIn({"pr": 8, "run": "gh-2-1-publish-M-APP-001-A2-r1", "repo": SERVED}, result["prs"])
        self.assertEqual([e["repo"] for e in sealer.to_mark(result)], [SERVED], "marked in the served repository")

    def test_v317_a_served_pr_is_marked_through_the_router_app(self):
        made, skipped = [], []

        class Client:
            def __init__(self, repo):
                self.repo = repo

            def request(self, method, path):
                return {"head": {"sha": "f" * 40}}

            def create_check_run(self, *a):
                made.append((self.repo, a[0], a[1]))
        result = {"sealed": ["gh-1-1-publish-x"], "refused": [],
                  "prs": [{"pr": 3, "run": "gh-1-1-publish-x"}, {"pr": 4, "run": "gh-1-1-publish-x", "repo": SERVED}]}
        self.assertEqual(sealer.mark(result, Client(HUB), "o/store", Client, skipped), [3, 4])
        self.assertEqual(made, [(HUB, "evidence-sealed", "f" * 40), (SERVED, "evidence-sealed", "f" * 40)])
        self.assertEqual(sealer.mark(result, Client(HUB), "o/store", None, skipped), [3])
        self.assertEqual(skipped, [f"{SERVED}#4"], "not marked, so the PR stays held")


class CheckerTests(unittest.TestCase):
    """Vector 318: a served repository's records and landings are checked in its own clone, or the check fails."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.hub_clone, self.app_clone = self.root / "hub", self.root / "app"
        repo_with_commit(self.hub_clone)
        self.commit = repo_with_commit(self.app_clone)
        self.seed, self.keys = tep.key()
        listing = tep.ListingStore()
        rec = producer.Recorder(self.root / "chains" / "gh-1-1-router", "gh-1-1-router", repo=SERVED)
        base = dict(actor=tep.BOT, account_id=None, mission="M-APP-001", pr=7, commit=self.commit,
                    authority_kind="spec_rule", authority_ref="MISSION-ROUTER-001")
        rec.record(action="router.decision", result="done", reason="merge: ok", **base)
        rec.record(action="router.landing", result="done", reason="merge PR #7", **base)
        result = sealer.seal_runs(self.root / "chains", self.seed, self.keys, store.Store(listing.request),
                         "2026-11-30T12:00:00Z", None, HUB, merged=lambda pr, c: True,
                         merged_in=lambda repo: (lambda pr, c: True))
        self.assertEqual(len(result["packs"]), 1, result)
        self.store = self.root / "store"
        listing.copy_to(self.store)

    def test_v318_with_the_served_clone_every_check_passes(self):
        clones = {SERVED: self.app_clone}
        report = verify.verify_store(self.store, self.keys, git=self.hub_clone, own=HUB, clones=clones)
        self.assertTrue(report.ok, report.failure)
        self.assertEqual(pack.store_problems(self.store, self.keys, self.hub_clone, ("main",), HUB,
                                             {SERVED: (self.app_clone, ["main"])}), [])

    def test_v318_without_it_the_check_fails_never_passes_unchecked(self):
        report = verify.verify_store(self.store, self.keys, git=self.hub_clone, own=HUB)
        self.assertFalse(report.ok)
        self.assertIn(f"its commit is in {SERVED}, and this check has no clone of it", report.failure)
        found = pack.store_problems(self.store, self.keys, self.hub_clone, ("main",), HUB)
        self.assertTrue(any(f"attests a landing in {SERVED}, and this check has no clone of it" in p for p in found))

    def test_v326_a_retired_repository_is_cloned_and_its_old_record_passes(self):
        """Vector 326 (Amendment 077): the record that failed every Evidence Verify run, a commit in a repository the hub
        no longer serves, passes once the retired repository's clone is given, and still fails without it."""
        cfg = {"retired_served": {SERVED: {"default_branch": "main"}}}  # SERVED is not in served_repos
        from evidence import __main__ as cli
        clones = cli._served_clones(cfg, [f"{SERVED}={self.app_clone}"])
        self.assertEqual(clones, {SERVED: (self.app_clone, ["main"])})
        report = verify.verify_store(self.store, self.keys, git=self.hub_clone, own=HUB,
                                     clones={repo: path for repo, (path, _) in clones.items()})
        self.assertTrue(report.ok, report.failure)
        self.assertFalse(verify.verify_store(self.store, self.keys, git=self.hub_clone, own=HUB).ok)
        with self.assertRaises(EvidenceError):
            cli._served_clones({}, [f"{SERVED}={self.app_clone}"])  # neither served nor retired: refused

    def test_v318_the_served_clone_must_hold_the_landing(self):
        other = self.root / "other"
        repo_with_commit(other, "another repository's code\n")
        found = pack.store_problems(self.store, self.keys, self.hub_clone, ("main",), HUB,
                                    {SERVED: (other, ["main"])})
        self.assertTrue(any("GitHub never merged it" in p for p in found), found)


class TrustTests(unittest.TestCase):
    """Vector 319: in a served repository the router trusts the router App's checks, and summon keeps to the PR's
    repository."""

    def test_v319_the_router_app_is_the_trusted_check_app_there(self):
        from tests import test_hub_router as thr
        cfg = served.effective({**thr.hub_config(), "router_app": {"login": "acme-router[bot]", "account_id": 77}},
                               thr.SERVED)
        self.assertEqual(cfg["trusted_check_app"], "acme-router", "the router App's slug, not GitHub Actions'")
        app = "acme-router"
        router = thr.MissionRouter(thr.served_fake(), dict(cfg, trusted_check_app=app), thr.tr.CLASSIFY,
                                   log=lambda m: None, hub=thr.tr.FakeGitHub(), hub_branch="main")
        runs = {"evidence-sealed": [{"app": {"slug": "github-actions"}, "status": "completed", "conclusion": "success"}]}
        router.gh._gh.check_runs = lambda sha, name: runs.get(name, [])
        self.assertFalse(router._sealed("a" * 40), "GitHub Actions' check is not the router App's there")
        runs["evidence-sealed"] = [{"app": {"slug": app}, "status": "completed", "conclusion": "success"}]
        self.assertTrue(router._sealed("a" * 40))
        with self.assertRaises(served.ServedError):
            served.repos({**thr.hub_config(), "trusted_check_app": "someone"})

    def test_v319_the_sweep_and_the_scan_trust_the_router_app_there(self):
        published = {"mission/M-APP-001/a2-r1": ("2026-11-30T00:00:00Z", 5)}

        def request(slug):
            def r(method, path):
                if path.startswith("/pulls"):
                    return [{"head": {"ref": "mission/M-APP-001/a2-r1", "sha": "f" * 40},
                             "created_at": "2026-11-29T00:00:00Z"}]
                return {"check_runs": [{"app": {"slug": slug}, "conclusion": "success"}]}
            return r
        self.assertEqual(sweep._unmarked(request("acme-router"), published, "acme-router"), [])
        self.assertEqual(sweep._unmarked(request("github-actions"), published, "acme-router"), [5])
        self.assertTrue(secscan.scanned([{"app": {"slug": "acme-router"}}], "acme-router"))
        self.assertFalse(secscan.scanned([{"app": {"slug": "acme-router"}}]))

    def test_v319_summon_keeps_to_the_prs_repository(self):
        from tests import test_evidence_replay as er
        m = er.Mission(self)
        other = producer.Recorder(m.root / "other-chains" / "gh-77-1-router", "gh-77-1-router", repo="acme-org/else")
        other.record(actor=tep.BOT, account_id=None, action="router.decision", result="done", reason="merge: ok",
                     mission=er.MID, pr=99, commit="c" * 40, authority_kind="spec_rule",
                     authority_ref="MISSION-ROUTER-001")
        (m.store / "runs" / "gh-77-1-router").mkdir()
        (m.store / "runs" / "gh-77-1-router" / chain.RECORDS).write_bytes(other.chain.path.read_bytes())
        pack_dir = m.summon()
        self.assertFalse((pack_dir / "evidence" / "runs" / "gh-77-1-router").exists(),
                         "a record of another repository is not this PR's, whatever its mission")


if __name__ == "__main__":
    unittest.main()
