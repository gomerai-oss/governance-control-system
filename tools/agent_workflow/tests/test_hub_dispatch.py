"""One pipeline serving many repositories: the dispatcher's part (MISSION-DISPATCH-001 Amendment 072, with
MISSION-ROUTER-001 Amendment 030). Vectors 310 to 313, and 324 (Amendment 075). Placeholder repositories and
accounts only."""

from __future__ import annotations

import dataclasses
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

AW = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(AW))

from mission_dispatch import __main__ as cli  # noqa: E402
from mission_dispatch import secscan  # noqa: E402
from mission_dispatch.dispatch import DispatchError, Job, LandJob  # noqa: E402
from mission_router.github import GitHubError  # noqa: E402

from tests import test_mission_dispatch as tmd  # noqa: E402

HUB = "acme-org/hub"
SERVED = "acme-org/app"
HEAD = "a" * 40


def hub_config(**entry):
    return {"hitl_logins": ["hitl-user"], "bot_login": tmd.BOT, "default_branch": "main",
            "identity_registry": "docs/IDENTITY-REGISTRY.md", "agents": dict(tmd.IDS),
            "router_app": {"login": "acme-router[bot]", "account_id": 77},
            "served_repos": {SERVED: {"default_branch": "trunk", **entry}}}


def args(**kw):
    return SimpleNamespace(repo=HUB, **kw)


def survey(mid, repo=""):
    """A survey whose one mission waits on A2."""
    return dataclasses.replace(tmd.survey_for(tmd.AWAIT_A2, head=HEAD, contexts={mid: SimpleNamespace(
        state=tmd.MissionState(mid, tmd.AWAIT_A2, 1, HEAD), manifest=tmd.manifest(), integration_actual=HEAD,
        landing="main")}), repo=repo)


class JobTests(unittest.TestCase):
    """Vector 310: every job names the repository its mission lives in, "" for the hub."""

    def test_v310_each_job_kind_carries_its_repository(self):
        job = dataclasses.replace(tmd.plan(survey("M-APP-001", SERVED))[0][0])
        self.assertEqual(job.repo, SERVED)
        self.assertEqual(Job.from_dict(json.loads(json.dumps(job.to_dict()))), job)
        self.assertEqual(tmd.plan(survey("M-HUB-001"))[0][0].repo, "", "the hub's own")
        land = LandJob("S-ONE", "a2", tmd.A2B, HEAD, SERVED)
        self.assertEqual(LandJob.from_dict(land.to_dict()), land)
        scan = secscan.ScanJob("mission", "M-APP-001", 4, HEAD, "trunk", SERVED)
        self.assertEqual(secscan.ScanJob.from_dict(scan.to_dict()), scan)

    def test_v310_a_malformed_repository_is_refused(self):
        job = tmd.plan(survey("M-APP-001", SERVED))[0][0].to_dict()
        for bad in ("acme-org", "../x/y", "acme-org/app/extra", 7, None):
            with self.subTest(bad=bad):
                with self.assertRaises(DispatchError):
                    Job.from_dict({**job, "repo": bad})
                with self.assertRaises(DispatchError):
                    LandJob.from_dict({**LandJob("S-ONE", "a2", tmd.A2B, HEAD).to_dict(), "repo": bad})
                with self.assertRaises(secscan.ScanError):
                    secscan.ScanJob.from_dict({**secscan.ScanJob("mission", "M-A-001", 4, HEAD, "main").to_dict(),
                                               "repo": bad})


class PlanTests(unittest.TestCase):
    """Vector 311: one plan surveys the hub and every repository it serves; a mission id in two starts in neither."""

    def run_plan(self, surveys, env=None, config=None, fail=()):
        made, logs = [], []

        def github(token, repo):
            made.append((repo, token))
            return SimpleNamespace(repo=repo, check_runs=lambda *a: [])

        def live(gh, log, **kw):
            if gh.repo in fail:
                raise GitHubError(502, "Bad Gateway", "/pulls")
            self.assertEqual(kw["repo"], "" if gh.repo == HUB else gh.repo)
            self.assertEqual(kw["hub"] is None, gh.repo == HUB, "a served repository reads the hub's registry")
            self.assertTrue(kw["hold_unreported"])
            return surveys[gh.repo], SimpleNamespace(_open_prs={}, _landing_prs={})

        with mock.patch.object(cli, "load_config", return_value=config or hub_config()), \
                mock.patch.object(cli, "GitHub", side_effect=github), mock.patch.object(cli, "live_survey", live), \
                mock.patch.object(cli, "_log", logs.append), \
                mock.patch.dict(os.environ, env if env is not None else {"SERVED_TOKEN": "app"}, clear=True):
            jobs, landings, scans = cli.plan_everywhere(args(), SimpleNamespace(repo=HUB), set(), [])
        return jobs, made, logs

    def test_v311_the_hub_and_each_served_repository_are_planned(self):
        jobs, made, _ = self.run_plan({HUB: survey("M-HUB-001"), SERVED: survey("M-APP-001", SERVED)})
        self.assertEqual(sorted((j.mission_id, j.repo) for j in jobs), [("M-APP-001", SERVED), ("M-HUB-001", "")])
        self.assertEqual(made, [(SERVED, "app")], "the served repository through the router App's token")

    def test_v311_no_served_token_plans_the_hub_alone(self):
        jobs, made, logs = self.run_plan({HUB: survey("M-HUB-001")}, env={})
        self.assertEqual([j.repo for j in jobs], [""])
        self.assertTrue(any("SERVED_TOKEN is not set" in line for line in logs))

    def test_v311_a_served_repository_that_cannot_be_read_leaves_the_rest(self):
        jobs, _, logs = self.run_plan({HUB: survey("M-HUB-001")}, fail=(SERVED,))
        self.assertEqual([j.mission_id for j in jobs], ["M-HUB-001"])
        self.assertTrue(any(line.startswith(f"{SERVED}: not planned this time") for line in logs))

    def test_v311_a_mission_id_in_two_repositories_starts_in_neither(self):
        surveys = {HUB: survey("M-SAME-001"), SERVED: survey("M-SAME-001", SERVED)}
        jobs, _, logs = self.run_plan(surveys)
        self.assertEqual(jobs, [])
        self.assertTrue(any("M-SAME-001: this mission id is in" in line and HUB in line and SERVED in line
                            for line in logs))


class PlaceTests(unittest.TestCase):
    """Vector 312: each step works in its job's repository, with its effective config and the router App's token."""

    def place(self, repo):
        with mock.patch.object(cli, "load_config", return_value=hub_config()), \
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "hub"}, clear=True):
            return cli._place(args(), repo)

    def test_v312_the_hub_its_served_repositories_and_nothing_else(self):
        name, config, hub = self.place("")
        self.assertEqual((name, config["default_branch"], hub), (HUB, "main", None))
        self.assertEqual(self.place(HUB)[2], None)
        name, config, hub = self.place(SERVED)
        self.assertEqual((name, config["default_branch"], config["bot_login"]), (SERVED, "trunk", "acme-router[bot]"))
        self.assertEqual((hub.repo, hub._token if hasattr(hub, "_token") else "hub"), (HUB, "hub"))
        with self.assertRaisesRegex(DispatchError, "not a repository this hub serves"):
            self.place("acme-org/other")

    def served_job(self):
        return dataclasses.replace(tmd.plan(survey("M-APP-001", SERVED))[0][0])

    def run_step(self, step, job, extra_env=None, **kw):
        calls = {}

        def live(gh, log, **k):
            calls["live"] = (gh.repo, k)
            return tmd.survey_for(tmd.AWAIT_A2, head=HEAD), SimpleNamespace()

        def github(token, repo):
            calls.setdefault("github", []).append((repo, token))
            return SimpleNamespace(repo=repo, pulls_from=lambda b: [], get=lambda p: {}, comment=lambda *a: None,
                                   create_pull=None)
        env = {"GITHUB_TOKEN": "hub", "SERVED_TOKEN": "app", "JOB": json.dumps(job.to_dict()), **(extra_env or {})}
        with mock.patch.object(cli, "load_config", return_value=hub_config()), \
                mock.patch.object(cli, "GitHub", side_effect=github), mock.patch.object(cli, "live_survey", live), \
                mock.patch.object(cli, "_log"), mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.multiple(cli, **kw):
            step(args(not_started="", blocked_by="", after="", refusal=[], lessons="", drafts="", root="r",
                      checks_report="", provenance="", lessons_out="", run_as="", artifact="a", checks=""))
        return calls

    def test_v312_the_due_check_reads_the_served_repository(self):
        calls = self.run_step(cli.cmd_due, self.served_job(), not_due=lambda job, survey: None, _output=lambda *a: None)
        repo, kw = calls["live"]
        self.assertEqual((repo, kw["repo"], kw["config"]["default_branch"]), (SERVED, SERVED, "trunk"))
        self.assertEqual(sorted(calls["github"]), [(SERVED, "app"), (HUB, "hub")], "the served repository and the hub")

    def test_v312_prepare_clones_the_served_repository_with_its_lessons(self):
        seen = {}

        def prepare(job, root, clone_url, token, *rest, **kw):
            seen.update(url=clone_url, token=token, lessons=kw["lessons"], checks=kw["landing_checks"])
        cfg = hub_config(landing_checks=["make test"], lessons={"issue": 3, "baseline": "b.json"})
        with mock.patch.object(cli, "load_config", return_value=cfg), mock.patch.object(cli, "prepare", prepare), \
                mock.patch.object(cli, "_guarded", return_value=SimpleNamespace(paginate=lambda *a, **k: [])), \
                mock.patch.object(cli, "_log"), \
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "hub", "SERVED_TOKEN": "app",
                                             "JOB": json.dumps(self.served_job().to_dict())}, clear=True):
            cli.cmd_prepare(args(root="r", checks_report="", provenance="", lessons_out="", run_as=""))
        self.assertEqual((seen["url"], seen["token"]), (f"https://github.com/{SERVED}.git", "app"))
        self.assertEqual((seen["checks"], seen["lessons"][:2]), (("make test",), (3, "b.json")),
                         "the served repository's own checks and lessons issue")

    def test_v312_the_report_names_refusals_and_failures_in_the_served_repository(self):
        seen = []
        calls = self.run_step(cli.cmd_report, self.served_job(),
                              report_lessons=lambda repo, path, config=None, token_env="": seen.append(
                                  (repo, config and config["served_repo"], token_env)),
                              post_drafts=lambda *a: None, outcome=lambda *a: None)
        self.assertEqual(seen, [(SERVED, SERVED, "SERVED_TOKEN")])
        self.assertEqual(calls["live"][0], SERVED)
        self.assertEqual(sorted(calls["github"]), [(SERVED, "app"), (HUB, "hub")])

    def test_v312_publish_reads_and_pushes_as_the_agent_in_the_served_repository(self):
        seen = {}

        def publish(job, survey, artifact, root, clone_url, read_token, agent_token, *rest, **kw):
            seen.update(url=clone_url, read=read_token, agent=agent_token, checks=kw["landing_checks"])
            return {"status": "skipped", "reason": "test"}
        calls = self.run_step(cli.cmd_publish, self.served_job(),
                              extra_env={"READ_TOKEN": "read", "AGENT_TOKEN": "agent", "AGENT_SLUG": "agent-a2"},
                              publish=publish, check_key=lambda *a: None)
        self.assertEqual(seen["url"], f"https://github.com/{SERVED}.git")
        self.assertEqual(sorted(calls["github"]), [(SERVED, "agent"), (SERVED, "read"), (HUB, "hub")])
        self.assertEqual((calls["live"][0], calls["live"][1]["repo"]), (SERVED, SERVED))

    def test_v312_a_job_naming_a_repository_the_hub_does_not_serve_is_refused(self):
        job = dataclasses.replace(self.served_job(), repo="acme-org/other")
        for step in (cli.cmd_due, cli.cmd_report, cli.cmd_prepare, cli.cmd_publish):
            with self.subTest(step=step.__name__):
                with self.assertRaisesRegex(DispatchError, "not a repository this hub serves"):
                    self.run_step(step, job, not_due=lambda *a: None, _output=lambda *a: None)


class KeyCheckTests(unittest.TestCase):
    """Vector 312: publish and land check the agent's App key against the hub's registry, never the served
    repository's, which has none (found live: M-HUB-PROOF-001's AR round 1, refused "identity registry: missing")."""

    def test_v312_the_key_check_reads_the_hubs_registry(self):
        asked = []

        class GH:
            def __init__(self, repo, registry):
                self.repo, self.registry = repo, registry

            def file_at(self, path, ref):
                asked.append((self.repo, path, ref))
                return self.registry

            def account(self, login):
                return {"id": 5002, "type": "Bot"}

        router = SimpleNamespace(gh=GH(SERVED, None), hub=GH(HUB, tmd.KeyCheckTests.REGISTRY), hub_main="main",
                                 main="trunk", registry_path="docs/IDENTITY-REGISTRY.md", identity_mode="enforce")
        with mock.patch.dict(os.environ, {"APP_ID": "1000002"}):
            cli.check_key(router, "a2", "agent-a2[bot]")
        self.assertEqual(asked, [(HUB, "docs/IDENTITY-REGISTRY.md", "main")])
        with mock.patch.dict(os.environ, {"APP_ID": "1000009"}):
            with self.assertRaisesRegex(DispatchError, "registered App ID"):
                cli.check_key(router, "a2", "agent-a2[bot]")


class SurveyTests(unittest.TestCase):
    """Vector 313: a served repository's survey reads the hub's registry and the hub's own runs."""

    def test_v313_the_hub_client_reads_the_registry_and_the_failed_runs(self):
        made, read = [], []
        with mock.patch.object(cli, "load_config", return_value=hub_config()), \
                mock.patch.object(cli, "MissionRouter", side_effect=lambda gh, cfg, *a, **kw: made.append(
                    (gh, cfg, kw)) or mock.MagicMock()), \
                mock.patch.object(cli, "failed_runs", side_effect=lambda gh: read.append(gh) or (lambda since: [])), \
                mock.patch.object(cli, "Survey", side_effect=lambda *a: a):
            hub, served_gh = SimpleNamespace(repo=HUB), SimpleNamespace(repo=SERVED, branch_head=None)
            out, _ = cli.live_survey(served_gh, print, hold_unreported=True, config={**hub_config(),
                                     "bot_login": "acme-router[bot]"}, hub=hub, repo=SERVED)
        gh, cfg, kw = made[0]
        self.assertIs(gh, served_gh)
        self.assertEqual((kw["hub"], kw["hub_branch"]), (hub, "main"))
        self.assertEqual(read, [hub], "this workflow's own runs are the hub's")
        self.assertEqual(out[-1], SERVED, "every job it plans names the served repository")


class LandingConfigTests(unittest.TestCase):
    """Vector 324 (Amendment 075): a served repository's A3 job runs that repository's own landing checks, never the
    hub's, in every step that names them: the landing tree, the checks, the baseline due check and the baseline."""

    HUB_CHECKS = ["hub-only-check"]

    def config(self, **entry):
        return {**hub_config(**entry), "landing_checks": list(self.HUB_CHECKS)}

    def a3(self, repo):
        return dataclasses.replace(tmd.plan(survey("M-APP-001", repo))[0][0], role="A3", agent="a3", login=tmd.A3B)

    def run_steps(self, job, config):
        """The landing checks each of the four steps hands on, for ``job`` under ``config``."""
        seen = {}
        root = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, root, True)
        info = root / "landing.json"
        info.write_text(json.dumps({"branch": job.landing_branch, "head": HEAD, "merged": True, "error": ""}))
        tree = mock.Mock(return_value={"branch": job.landing_branch, "head": HEAD, "merged": True, "error": ""})

        def checks(*a, landing=None, **kw):
            seen["checks"] = tuple(landing["commands"]) if landing else ()
            return []

        def due(_job, _checks, commands):
            seen["baseline-due"] = tuple(commands)
            return "", []

        def baseline(_job, _root, _checks, _out, _env, commands, run_as=None):
            seen["baseline"] = tuple(commands)
            return {"results": []}

        with mock.patch.dict(os.environ, {"JOB": json.dumps(job.to_dict())}), \
                mock.patch.object(cli, "load_config", return_value=config), \
                mock.patch.object(cli, "landing_tree", tree), mock.patch.object(cli, "run_checks", checks), \
                mock.patch.object(cli, "baseline_due", due), mock.patch.object(cli, "run_baseline", baseline), \
                mock.patch.object(cli, "_output"), mock.patch.object(cli, "_log"):
            cli.cmd_landing_tree(SimpleNamespace(review=str(root), out=str(root / "out"), info=str(root / "t.json")))
            seen["landing-tree"] = tree.called
            cli.cmd_checks(SimpleNamespace(root=str(root), out=str(root / "c"), timeout=30, run_as=None,
                                           landing_info=str(info), landing_root=str(root)))
            cli.cmd_baseline_due(SimpleNamespace(checks=str(root / "c")))
            cli.cmd_baseline(SimpleNamespace(root=str(root), checks=str(root / "c"), out=str(root / "b"), run_as=None))
        return seen

    def test_v324_a_served_repository_runs_its_own_landing_checks(self):
        seen = self.run_steps(self.a3(SERVED), self.config(landing_checks=["app-check"]))
        self.assertEqual(seen, {"landing-tree": True, "checks": ("app-check",), "baseline-due": ("app-check",),
                                "baseline": ("app-check",)})

    def test_v324_a_served_repository_without_landing_checks_runs_none_of_the_hubs(self):
        seen = self.run_steps(self.a3(SERVED), self.config())
        self.assertEqual(seen, {"landing-tree": False, "checks": (), "baseline-due": (), "baseline": ()})

    def test_v324_the_hubs_own_mission_runs_the_hubs_landing_checks(self):
        hub = tuple(self.HUB_CHECKS)
        seen = self.run_steps(self.a3(""), self.config(landing_checks=["app-check"]))
        self.assertEqual(seen, {"landing-tree": True, "checks": hub, "baseline-due": hub, "baseline": hub})

    def test_v324_a_job_naming_a_repository_the_hub_does_not_serve_is_refused(self):
        job = self.a3("acme-org/other")
        for step, call in (("landing-tree", lambda: cli.cmd_landing_tree(SimpleNamespace(review="r", out="o", info="i"))),
                           ("baseline-due", lambda: cli.cmd_baseline_due(SimpleNamespace(checks="c")))):
            with self.subTest(step), mock.patch.dict(os.environ, {"JOB": json.dumps(job.to_dict())}), \
                    mock.patch.object(cli, "load_config", return_value=self.config()), \
                    self.assertRaisesRegex(DispatchError, "not a repository this hub serves"):
                call()


if __name__ == "__main__":
    unittest.main()
