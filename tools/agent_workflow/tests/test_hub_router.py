"""One pipeline serving many repositories: the router's part (MISSION-ROUTER-001 Amendment 030). Vectors 150 to 153, and 158 (Amendment 033).
Placeholder repositories and accounts only."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

AW = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(AW))

from mission_router import __main__ as router_cli  # noqa: E402
from mission_router import clock, served  # noqa: E402
from mission_router.github import GitHubError  # noqa: E402
from mission_router.router import MissionRouter  # noqa: E402

from tests import test_mission_clock as tc  # noqa: E402
from tests import test_mission_router as tr  # noqa: E402

SERVED = "acme-org/app"
APP = {"login": tr.BOT, "account_id": tr.ACCOUNTS[tr.BOT]}  # the router App: the fakes write as this bot


def hub_config(**entry):
    return {**tr.config(), "router_app": dict(APP),
            "served_repos": {SERVED: {"default_branch": "main", **entry}}}


def served_fake():
    """A served repository: its own code and nothing of the pipeline, not even the identity registry."""
    gh = tr.FakeGitHub()
    gh.repo = SERVED
    gh.branches["main"] = gh._commit((), {"README.md": "the app"})
    return gh


class ConfigTests(unittest.TestCase):
    """Vector 150: the served repositories in config.json, and each one's effective config."""

    def test_v150_absent_is_the_hub_alone(self):
        self.assertEqual(served.repos(tr.config()), ())
        self.assertIsNone(served.router_app(tr.config()))

    def test_v150_a_malformed_entry_stops_the_router(self):
        app = {"router_app": dict(APP)}
        for bad in ({"served_repos": {SERVED: {"default_branch": "main"}}},  # no router_app
                    {**app, "served_repos": {"not-a-repo": {"default_branch": "main"}}},
                    {**app, "served_repos": {SERVED: {}}},
                    {**app, "served_repos": {SERVED: {"default_branch": "main", "agents": {}}}},
                    {**app, "served_repos": {SERVED: {"default_branch": "main", "policy_tables": "../x.json"}}},
                    {**app, "served_repos": {SERVED: {"default_branch": "main"}, SERVED.upper(): {"default_branch": "main"}}},
                    {"router_app": {"login": "router", "account_id": 1}, "served_repos": {SERVED: {"default_branch": "main"}}},
                    {"router_app": {"login": tr.A2B, "account_id": 5002}, "served_repos": {SERVED: {"default_branch": "main"}}}):
            with self.subTest(bad=json.dumps(bad)[:90]):
                with self.assertRaises(served.ServedError):
                    served.repos({**tr.config(), **bad})
        with self.assertRaisesRegex(ValueError, "landing_checks"):
            tr.load_config_from(hub_config(landing_checks="python3 -m unittest"))

    def test_v150_the_effective_config_is_the_hubs_with_the_served_repositorys_own(self):
        cfg = {**hub_config(default_branch="trunk", landing_checks=["make test"]), "tracking_issues": {"M-OLD-001": 9},
               "l1_capture": {"path": "change-specs/Q.md", "branch_prefix": "capture/"}, "per_leg_stacks": ["S-1"],
               "landing_checks": ["hub only"], "lessons": {"issue": 1, "baseline": "b.json"}}
        out = served.effective(cfg, SERVED)
        self.assertEqual((out["default_branch"], out["landing_checks"], out["served_repo"]), ("trunk", ["make test"], SERVED))
        self.assertEqual((out["bot_login"], out["bot_account_id"]), (APP["login"], APP["account_id"]))
        for hub_only in ("tracking_issues", "l1_capture", "per_leg_stacks", "lessons", "served_repos", "router_app"):
            self.assertNotIn(hub_only, out)
        self.assertEqual((out["identity_registry"], out["hitl_logins"]), (tr.REGISTRY_PATH, [tr.HITL]),
                         "the hub's registry and HITL serve every repository")
        with self.assertRaises(served.ServedError):
            served.effective(cfg, "acme-org/other")


class RetiredServedTests(unittest.TestCase):
    """Vector 158 (Amendment 033): a repository the hub no longer serves stays in what Evidence Verify clones, and in
    nothing else."""

    RETIRED = "acme-org/old"

    def cfg(self, **retired):
        return {**hub_config(), "retired_served": {self.RETIRED: {"default_branch": "main", **retired}}}

    def test_v158_the_verifier_lists_served_and_retired_but_the_pipeline_lists_only_served(self):
        cfg = self.cfg()
        self.assertEqual(served.repos(cfg), (SERVED,))
        self.assertEqual(served.retired(cfg), (self.RETIRED,))
        self.assertEqual(served.verify_repos(cfg), tuple(sorted((SERVED, self.RETIRED))))
        self.assertEqual(served.retired_branches(self.cfg(landing_branches=["rel"]), self.RETIRED), ["main", "rel"])
        for key in ("retired_served", "served_repos"):
            self.assertNotIn(key, served.effective(cfg, SERVED), "a served repository inherits neither list")
        self.assertEqual(served.retired(hub_config()), ())
        self.assertEqual(served.verify_repos(hub_config()), (SERVED,))

    def test_v158_the_command_prints_the_verifiers_list_and_leaves_list_alone(self):
        for command, names in (("list", "app"), ("verify-list", "app,old")):
            with self.subTest(command), mock.patch("mission_router.router.load_config", return_value=self.cfg()), \
                    mock.patch("builtins.print") as shown, mock.patch.dict("os.environ", {"GITHUB_OUTPUT": ""}):
                self.assertEqual(served.main([command]), 0)
            printed = [c.args[0] for c in shown.call_args_list]
            self.assertIn(f"names={names}", printed)
            self.assertIn(f"count={len(names.split(','))}", printed)

    def test_v158_a_bad_list_is_refused(self):
        base = hub_config()
        for name, bad in {
            "not a map": {"retired_served": [self.RETIRED]},
            "not owner/name": {"retired_served": {"old": {"default_branch": "main"}}},
            "no default branch": {"retired_served": {self.RETIRED: {}}},
            "an unknown setting": {"retired_served": {self.RETIRED: {"default_branch": "main", "lessons": {}}}},
            "still served": {"retired_served": {SERVED: {"default_branch": "main"}}},
            "another owner": {"retired_served": {"other-org/old": {"default_branch": "main"}}},
        }.items():
            with self.subTest(name), self.assertRaises(served.ServedError):
                served.verify_repos({**base, **bad})


class RouterTests(tr.RouterLoopTests):
    """Vector 151: a mission in a served repository, driven by the hub's router."""

    def setUp(self):
        self.hub = tr.FakeGitHub()
        self.hub.branches["hub-main"] = self.hub.branches.pop("main")  # the hub's own default branch, not main
        self.gh = served_fake()
        self.logs = []
        self.router = MissionRouter(self.gh, served.effective(hub_config(), SERVED), tr.CLASSIFY, log=self.logs.append,
                                    hub=self.hub, hub_branch="hub-main")

    def test_v151_the_mission_runs_in_the_served_repository_and_the_hub_starts_its_agents(self):
        doc = json.loads(tr.manifest_doc())
        doc["roles"]["A2"]["runtime"] = "claude-code"
        branch = f"mission/{tr.MID}/a1"
        self.gh.push(branch, {f"missions/{tr.MID}/mission.json": json.dumps(doc)}, base="main")
        n = self.gh.open_pr(branch, "main", tr.A1B)
        self.sweep()
        self.gh.comment_as(n, tr.HITL, f"/mission approve {self.gh.branches[branch]}")
        self.sweep()
        self.assertIn(tr.INT, self.gh.branches, "the integration branch is the served repository's")
        self.assertEqual(len([i for i in self.gh.issues.values() if i["title"] == f"[mission] {tr.MID}"]), 1)
        self.assertEqual(self.hub.issues, {}, "nothing of the mission is written in the hub")
        self.assertEqual(self.hub.dispatches, [("mission-agent.yml", "hub-main")], "started in the hub, on its branch")
        self.assertEqual(self.gh.dispatches, [], "the served repository has no pipeline to start")
        a2 = self.a2_round(1)
        self.assertEqual(self.gh.prs[a2]["merged_by"], tr.BOT, "A2's App is ACTIVE by the hub's identity registry")

    def test_v151_without_the_hub_the_served_repository_has_no_registry_and_no_agent_may_act(self):
        """The control: the same served repository, read as if it were its own hub, finds no registry."""
        self.router = MissionRouter(self.gh, served.effective(hub_config(), SERVED), tr.CLASSIFY, log=self.logs.append)
        self.start_mission()
        a2 = self.a2_round(1)
        self.assertNotEqual(self.gh.prs[a2].get("merged_by"), tr.BOT)
        self.assertTrue(any("identity registry unusable" in line for line in self.logs))


# RouterLoopTests' own tests run in test_mission_router; only this module's run here.
for _name in [n for n in dir(tr.RouterLoopTests) if n.startswith("test")]:
    setattr(RouterTests, _name, None)


class ClockTests(unittest.TestCase):
    """Vector 152: one clock, in the hub, for every repository it serves."""

    def test_v152_a_served_repositorys_open_pr_switches_the_hubs_clock_on(self):
        hub_gh = tc.FakeGH(clock_state="disabled_manually")
        hub = SimpleNamespace(gh=hub_gh, hub=hub_gh, main="main", hub_main="main", _open_prs={}, _landing_prs={},
                              _write=lambda what, fn, action, **s: fn())
        app = SimpleNamespace(gh=tc.FakeGH(), main="trunk", _open_prs={"M-APP-001": [tc.stage_pr("M-APP-001", "a1")]},
                              _landing_prs={})
        lines = clock.tick(hub, {"M-APP-001": tc.state(tc.AWAIT_A1)}, tc.NOW, others=[app])
        self.assertEqual(hub_gh.writes[0], ("enable", clock.CLOCK_WORKFLOW))
        self.assertIn("M-APP-001 has an open PR", lines[0])
        self.assertTrue(all(w[2] == "main" for w in hub_gh.writes if w[0] == "dispatch"), "started on the hub's branch")
        self.assertEqual(app.gh.writes, [], "nothing is switched or started in the served repository")

    def test_v152_a_served_repositorys_recent_closed_pr_keeps_the_clock_cooling(self):
        def tick(others):
            hub_gh = tc.FakeGH(clock_state="active")
            hub = SimpleNamespace(gh=hub_gh, hub=hub_gh, main="main", hub_main="main", _open_prs={}, _landing_prs={},
                                  _write=lambda what, fn, action, **s: fn())
            clock.tick(hub, {}, tc.NOW, others=others)
            return hub_gh.writes
        app = SimpleNamespace(gh=tc.FakeGH(closed=[tc.stage_pr("M-APP-001", "a3-r1", closed_minutes_ago=3)]),
                              _open_prs={}, _landing_prs={})
        self.assertIn(("disable", clock.CLOCK_WORKFLOW), tick([]), "the control: the hub alone is idle")
        self.assertNotIn(("disable", clock.CLOCK_WORKFLOW), tick([app]), "the served repository's PR closed 3 minutes ago")


class CliTests(unittest.TestCase):
    """Vector 153: one run sweeps the hub, then every served repository, then switches the one clock."""

    def run_cli(self, config, env, fakes, sweep_fails=()):
        made, ticks = [], []

        def github(token, repo):
            made.append((repo, token))
            return fakes[repo]

        def sweep(router):
            if router.gh.repo in sweep_fails:
                raise GitHubError(502, "Bad Gateway", "/pulls")
            return {f"M-{router.gh.repo.split('/')[1].upper()}-001": tc.state(tc.AWAIT_A2)}

        with mock.patch.object(router_cli, "load_config", return_value=config), \
                mock.patch.object(router_cli, "GitHub", side_effect=github), \
                mock.patch.object(MissionRouter, "sweep", sweep), \
                mock.patch.object(router_cli.clock, "tick", side_effect=lambda r, s, others=(): ticks.append((r, s, others)) or []), \
                mock.patch.dict("os.environ", env, clear=True), mock.patch("builtins.print"):
            code = router_cli.main(["--repo", tr.REPO])
        return code, made, ticks

    def fakes(self):
        hub = tr.FakeGitHub()
        return {tr.REPO: hub, SERVED: served_fake()}

    def test_v153_the_hub_and_each_served_repository_are_swept_and_the_clock_switched_once(self):
        code, made, ticks = self.run_cli(hub_config(), {"GITHUB_TOKEN": "hub", "SERVED_TOKEN": "app"}, self.fakes())
        self.assertEqual(code, 0)
        self.assertEqual(made, [(tr.REPO, "hub"), (SERVED, "app")], "the served repository through the router App's token")
        (router, states, others), = ticks
        self.assertEqual(router.gh.repo, tr.REPO)
        self.assertEqual([o.gh.repo for o in others], [SERVED])
        self.assertEqual(sorted(states), ["M-APP-001", "M-EXAMPLE-REPO-001"])

    def test_v153_no_served_token_sweeps_the_hub_and_fails_the_run(self):
        code, made, ticks = self.run_cli(hub_config(), {"GITHUB_TOKEN": "hub"}, self.fakes())
        self.assertEqual((code, made), (1, [(tr.REPO, "hub")]))
        self.assertEqual(len(ticks), 1, "the hub's clock still runs")

    def test_v153_one_served_repository_that_cannot_be_listed_leaves_the_rest(self):
        cfg = hub_config()
        cfg["served_repos"]["acme-org/two"] = {"default_branch": "main"}
        fakes = {**self.fakes(), "acme-org/two": served_fake()}
        fakes["acme-org/two"].repo = "acme-org/two"
        code, made, ticks = self.run_cli(cfg, {"GITHUB_TOKEN": "hub", "SERVED_TOKEN": "app"}, fakes, sweep_fails=(SERVED,))
        self.assertEqual(code, 1)
        self.assertEqual([o.gh.repo for o in ticks[0][2]], ["acme-org/two"])

    def test_v153_without_served_repositories_it_is_the_router_of_before(self):
        code, made, ticks = self.run_cli(tr.config(), {"GITHUB_TOKEN": "hub"}, {tr.REPO: tr.FakeGitHub()})
        self.assertEqual((code, made, ticks[0][2]), (0, [(tr.REPO, "hub")], []))

    def test_v153_a_served_repository_can_name_its_own_path_policy(self):
        real = router_cli.load_tables
        loaded = []

        def load(*args):
            loaded.append(args)
            return real()
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(router_cli, "ROOT", Path(tmp)), \
                mock.patch.object(router_cli, "load_tables", side_effect=load):
            router_cli.serve(tr.FakeGitHub(), hub_config(policy_tables="policy/app.json"), SERVED, "t", True, None)
            router_cli.serve(tr.FakeGitHub(), hub_config(), SERVED, "t", True, None)
            self.assertEqual(loaded, [(Path(tmp) / "policy/app.json",), ()], "its own tables, else the hub's")


class StatusTests(unittest.TestCase):
    """Vector 153: the completion check of a mission in a served repository reads the hub's registry."""

    def test_v153_a_served_repository_needs_the_hub(self):
        from mission_router import status
        made = []

        def github(token, repo):
            made.append(repo)
            return tr.FakeGitHub()
        with mock.patch("mission_router.router.load_config", return_value=hub_config()), \
                mock.patch("mission_router.github.GitHub", side_effect=github), mock.patch("builtins.print") as out:
            self.assertEqual(status.main(["--repo", SERVED, "--mission", "M-APP-001"]), status.ERROR_EXIT)
            self.assertIn("name it with --hub", out.call_args[0][0])
            status.main(["--repo", SERVED, "--hub", tr.REPO, "--mission", "M-APP-001"])
        self.assertEqual(made[-2:], [SERVED, tr.REPO], "the served repository's missions, the hub's registry")


if __name__ == "__main__":
    unittest.main()
