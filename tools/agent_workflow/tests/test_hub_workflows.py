"""One pipeline serving many repositories, part 2: the workflows (MISSION-ROUTER-001 Amendment 031). Vectors 154 to
156. Placeholder repositories and accounts only."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import yaml

AW = Path(__file__).resolve().parents[1]
ROOT = AW.parents[1]
sys.path.insert(0, str(AW))

from mission_dispatch import permissions  # noqa: E402
from mission_router import served  # noqa: E402

from tests import test_hub_router as th  # noqa: E402
from tests import test_mission_router as tr  # noqa: E402

WORKFLOWS = ROOT / ".github" / "workflows"
if not (WORKFLOWS / "mission-agent.yml").is_file():  # a built tree ships them under packaging/
    WORKFLOWS = ROOT / "packaging" / "workflows"
TOKEN_ACTION = "actions/create-github-app-token@"


def run_cli(config, *argv, hub="hub-org/hub"):
    """``python3 -m mission_router.served`` against ``config``: its exit code and its GITHUB_OUTPUT lines."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "out"
        out.write_text("")
        env = {"GITHUB_OUTPUT": str(out), "GITHUB_REPOSITORY": hub}
        with mock.patch.dict(os.environ, env), mock.patch("mission_router.router.load_config", return_value=config), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = served.main(list(argv))
        lines = out.read_text().splitlines()
    return code, dict(line.split("=", 1) for line in lines)


class ServedCliTests(unittest.TestCase):
    """Vector 154: the repositories a token is minted for come from the hub's own config.json and nothing else."""

    def test_v154_list_names_the_served_repositories_and_their_owner(self):
        config = {**th.hub_config(), "served_repos": {th.SERVED: {"default_branch": "main"},
                                                       "acme-org/lib": {"default_branch": "trunk"}}}
        self.assertEqual(run_cli(config, "list"), (0, {"count": "2", "owner": "acme-org", "names": "app,lib"}))

    def test_v154_list_without_served_repositories_is_empty(self):
        self.assertEqual(run_cli(tr.config(), "list"), (0, {"count": "0", "owner": "", "names": ""}))

    def test_v154_target_names_the_hub_or_one_served_repository(self):
        config = th.hub_config()
        for repo in ("", "hub-org/hub"):
            with self.subTest(repo=repo):
                self.assertEqual(run_cli(config, "target", "--repo", repo),
                                 (0, {"served": "false", "owner": "hub-org", "name": "hub"}))
        self.assertEqual(run_cli(config, "target", "--repo", th.SERVED),
                         (0, {"served": "true", "owner": "acme-org", "name": "app"}))

    def test_v154_target_refuses_a_repository_the_hub_does_not_serve(self):
        for repo in ("acme-org/other", "evil-org/app", th.SERVED + "x"):
            with self.subTest(repo=repo):
                self.assertEqual(run_cli(th.hub_config(), "target", "--repo", repo), (1, {}))

    def test_v154_served_repositories_must_share_one_owner(self):
        config = {**th.hub_config(), "served_repos": {th.SERVED: {"default_branch": "main"},
                                                       "other-org/lib": {"default_branch": "main"}}}
        with self.assertRaisesRegex(served.ServedError, "one owner"):
            served.repos(config)


class GrantTableTests(unittest.TestCase):
    """Vector 155: an App token may name the job's repository or the served ones, and no other expression."""

    def table(self, named):
        return {"schema": permissions.GRANTS_SCHEMA, "workflows": {"w.yml": {
            "top level": {}, "jobs": {}, "app_tokens": {"j": [{"contents": "read", "(repositories)": named}]}}}}

    def test_v155_the_closed_list_of_repositories(self):
        for named in ("${{ steps.target.outputs.name }}", "${{ steps.served.outputs.names }}",
                      "${{ steps.store.outputs.name }}"):
            with self.subTest(named=named), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "t.json"
                path.write_text(json.dumps(self.table(named)))
                permissions.read_grants_table(path)
        for named in ("${{ matrix.job.repo }}", "${{ inputs.repo }}", "app", "${{ steps.served.outputs.owner }}"):
            with self.subTest(named=named), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "t.json"
                path.write_text(json.dumps(self.table(named)))
                with self.assertRaisesRegex(permissions.PermissionsError, "malformed"):
                    permissions.read_grants_table(path)


def _jobs():
    for path in sorted(WORKFLOWS.glob("*.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        for name, job in (doc.get("jobs") or {}).items():
            yield path.name, name, job


def _token_steps(job, app_var):
    return [s for s in job.get("steps") or [] if str(s.get("uses", "")).startswith(TOKEN_ACTION)
            and (s.get("with") or {}).get("app-id") == "${{ vars.%s }}" % app_var]


class WorkflowTests(unittest.TestCase):
    """Vector 156: where each App's key may go, and what each token may do (Amendment 031)."""

    def test_v156_the_router_apps_key_only_in_the_router_environment(self):
        found = 0
        for wf, name, job in _jobs():
            for step in _token_steps(job, "ROUTER_APP_ID"):
                found += 1
                with self.subTest(job=f"{wf}:{name}"):
                    self.assertEqual(job.get("environment", "").split("#")[0].strip(), "mission-router")
                    self.assertIn(step["with"]["repositories"], ("${{ steps.target.outputs.name }}",
                                                                 "${{ steps.served.outputs.names }}"))
                    # no job holding agent-written content: it checks out only the hub's own tooling, at the hub's
                    # commit or default branch, never another repository or a mission's head
                    for s in job["steps"]:
                        if "actions/checkout@" in str(s.get("uses", "")):
                            given = s.get("with") or {}
                            self.assertNotIn("repository", given)
                            self.assertIn(given.get("ref"), ("${{ github.sha }}",
                                                             "${{ github.event.repository.default_branch || 'main' }}"))
        self.assertEqual(found, 5)

    def test_v156_the_reader_apps_token_is_read_only(self):
        found = 0
        for wf, name, job in _jobs():
            for step in _token_steps(job, "SERVED_READER_APP_ID"):
                found += 1
                with self.subTest(job=f"{wf}:{name}"):
                    perms = {k: v for k, v in step["with"].items() if k.startswith("permission-")}
                    self.assertTrue(perms)
                    self.assertEqual(set(perms.values()), {"read"})
                    self.assertIn(step["with"]["repositories"], ("${{ steps.target.outputs.name }}",
                                                                 "${{ steps.served.outputs.names }}"))
                    self.assertTrue(job.get("environment"), "the reader key is held in an environment")
        self.assertEqual(found, 11)  # dispatch Amendment 074: the generate job

    def test_v156_every_agent_token_names_the_jobs_repository(self):
        for wf, name, job in _jobs():
            for step in _token_steps(job, "APP_ID"):
                with self.subTest(job=f"{wf}:{name}"):
                    self.assertEqual(step["with"]["repositories"], "${{ steps.target.outputs.name }}")
                    self.assertEqual(step["with"]["owner"], "${{ steps.target.outputs.owner }}")

    def test_v156_a_served_step_runs_only_where_its_job_checked_out_the_tooling(self):
        """``python3 -m mission_router.served`` needs the hub's tooling. In a job whose tooling checkout is
        conditional (the baseline job: A3 only), the step carries that condition too (found live: M-HUB-PROOF-001's AR
        round 1, "No module named 'mission_router'")."""
        found = 0
        for wf, name, job in _jobs():
            steps = job.get("steps") or []
            tooling = [s for s in steps if "actions/checkout@" in str(s.get("uses", ""))
                       and (s.get("with") or {}).get("path") == "tooling"]
            condition = str(tooling[0].get("if", "")) if tooling else ""
            for step in steps:
                if "mission_router.served" in str(step.get("run", "")) and condition:
                    found += 1
                    with self.subTest(job=f"{wf}:{name}", step=step.get("name")):
                        self.assertIn(condition, str(step.get("if", "")))
        self.assertGreaterEqual(found, 1)


if __name__ == "__main__":
    unittest.main()
