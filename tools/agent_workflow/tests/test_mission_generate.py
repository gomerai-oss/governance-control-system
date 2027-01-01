"""MISSION-DISPATCH-001 Amendment 074: a plan's generate commands, run by the dispatcher on A2's change.

A2's runtime cannot run commands (Claude Code has no shell; Cursor's is read-only git), so a file a mission must
produce by running code (a generated ledger, a lock file) could never be built. The plan names the commands; a job
with no credential runs them on A2's change and hands what they wrote to publish, which checks the whole change
again and commits it as a second commit, so A3 and the evidence see which part the agent wrote.
"""

from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mission_dispatch import dispatch  # noqa: E402
from mission_dispatch.dispatch import (  # noqa: E402
    GENERATE_JSON,
    GENERATED_FILE,
    DispatchError,
    Job,
    collect,
    generate,
    publish,
)
from mission_router.model import MAX_GENERATE, MissionInputError, parse_manifest  # noqa: E402

from tests import test_mission_dispatch as base  # noqa: E402

MID = base.MID
WRITE_LEDGER = ("python3 -c \"import pathlib; src = pathlib.Path('tools/demo/app.py').read_text(); "
                "pathlib.Path('tools/demo/ledger.txt').write_text('lines=%d\\n' % len(src.splitlines()))\"")


def setUpModule():
    base.setUpModule()


def tearDownModule():
    base.tearDownModule()


class GenerateFlowTests(unittest.TestCase):
    """prepare -> run -> collect -> generate -> publish against a local bare repository (FlowTests' fixtures)."""

    setUp, tearDown, job, survey = base.FlowTests.setUp, base.FlowTests.tearDown, base.FlowTests.job, base.FlowTests.survey
    create_pull, agent, A2_BUILD = base.FlowTests.create_pull, base.FlowTests.agent, base.FlowTests.A2_BUILD

    def gjob(self, *commands):
        return dataclasses.replace(self.job(), generate=tuple(commands or (WRITE_LEDGER,)))

    def source(self):
        """A local checkout holding the base commit, as the workflow's checkout action leaves it."""
        src = self.root / "source"
        if not src.exists():
            base.git("clone", "--quiet", self.remote.url, str(src), cwd=self.root)
        return src

    def collected(self, job, body=None, name="work"):
        work = self.agent(job, body or self.A2_BUILD, name=name)
        out = self.root / f"out-{name}"
        collect(job, work, out, self.env)
        return out

    def generated(self, job, out, name="gen"):
        return generate(job, out, self.source(), self.root / f"{name}-root", self.root / f"{name}-work",
                        self.root / f"{name}-out", self.env, timeout=60)

    def published(self, job, out, gen_out):
        return publish(job, self.survey(job), out, self.root / "pub", self.remote.url, "", "ghs_agent", job.login,
                       self.env, self.create_pull, "https://run", generated_dir=gen_out)

    def test_v320_generated_files_are_published_as_a_second_commit(self):
        job = self.gjob()
        out = self.collected(job)
        record = self.generated(job, out)
        self.assertEqual(record["paths"], ["tools/demo/ledger.txt"])
        result = self.published(job, out, self.root / "gen-out")
        self.assertEqual(result["status"], "published")
        head = result["commit"]
        first = base.git("--git-dir", str(self.remote.bare), "rev-parse", f"{head}^", cwd=self.root)
        self.assertEqual(base.git("--git-dir", str(self.remote.bare), "rev-parse", f"{first}^", cwd=self.root),
                         self.base, "A2's commit sits on the base")
        self.assertEqual(sorted(self.remote.files(first, self.base)), ["tools/demo/app.py", "tools/demo/new.py"],
                         "the first commit is exactly A2's change")
        self.assertEqual(self.remote.files(head, first), ["tools/demo/ledger.txt"], "the second is the generated file")
        self.assertEqual(self.remote.show(head, "tools/demo/ledger.txt"), "lines=1")
        message = base.git("--git-dir", str(self.remote.bare), "log", "-1", "--format=%B", head, cwd=self.root)
        self.assertIn("Not written by the agent", message)
        self.assertIn(WRITE_LEDGER, message)
        self.assertIn("Build demo v2", base.git("--git-dir", str(self.remote.bare), "log", "-1", "--format=%B", first,
                                                cwd=self.root))
        self.assertEqual(self.remote.author(head), job.login)
        body = self.pulls[0][3]
        self.assertIn("### Generated files", body)
        self.assertIn("`tools/demo/ledger.txt`", body)
        self.assertEqual(self.remote.branch(job.branch), head)

    def test_v320_a_command_that_changes_nothing_still_gives_two_commits(self):
        job = self.gjob("true")
        out = self.collected(job)
        self.assertEqual(self.generated(job, out)["paths"], [])
        result = self.published(job, out, self.root / "gen-out")
        self.assertEqual(self.remote.files(result["commit"], f"{result['commit']}^"), [])

    def test_v320_a_command_may_delete_a_file_in_scope(self):
        job = self.gjob("rm tools/demo/new.py")
        out = self.collected(job)
        self.assertEqual(self.generated(job, out)["paths"], ["tools/demo/new.py"])
        result = self.published(job, out, self.root / "gen-out")
        self.assertEqual(self.remote.files(result["commit"], self.base), ["tools/demo/app.py"])

    def test_v322_a_failing_command_refuses_the_run(self):
        job = self.gjob("true", "exit 3")
        out = self.collected(job)
        with self.assertRaisesRegex(DispatchError, r"generate command 2 \(`exit 3`\) exited 3"):
            self.generated(job, out)
        self.assertFalse((self.root / "gen-out" / GENERATED_FILE).exists())
        record = json.loads((self.root / "gen-out" / GENERATE_JSON).read_text())
        self.assertEqual([r["exit_code"] for r in record["results"]], [0, 3])

    def test_v322_generated_files_must_stay_in_scope(self):
        job = self.gjob("echo owned > README.md")
        out = self.collected(job)
        with self.assertRaisesRegex(DispatchError, "outside the approved build_scope"):
            self.generated(job, out)

    def test_v322_a_generated_link_git_dir_or_fifo_is_refused(self):
        cases = {"symlink": ("ln -s /etc/passwd tools/demo/link", "symbolic link|mode"),
                 "git dir": ("mkdir -p tools/demo/sub/.git", r"\.git; refusing"),
                 "fifo": ("mkfifo tools/demo/pipe", "not a regular file")}
        for name, (command, pattern) in cases.items():
            with self.subTest(name):
                job = self.gjob(command)
                out = self.collected(job, name=f"w-{name.replace(' ', '')}")
                with self.assertRaisesRegex(DispatchError, pattern):
                    self.generated(job, out, name=f"g-{name.replace(' ', '')}")

    def test_v322_an_unreadable_folder_is_refused_not_skipped(self):
        job = self.gjob("mkdir -p tools/demo/locked && echo x > tools/demo/locked/f.txt && chmod 000 tools/demo/locked")
        out = self.collected(job)
        try:
            with self.assertRaisesRegex(DispatchError, "cannot be read"):
                self.generated(job, out)
        finally:
            locked = self.root / "gen-work" / "tools" / "demo" / "locked"
            if locked.exists():
                locked.chmod(0o755)

    def test_v322_the_commands_see_no_credential(self):
        job = self.gjob("env > tools/demo/env.txt")
        out = self.collected(job)
        env = {**self.env, "GITHUB_TOKEN": "ghs_secret_value", "ACTIONS_RUNTIME_TOKEN": "rt-secret"}
        generate(job, out, self.source(), self.root / "r", self.root / "w", self.root / "o", env, timeout=60)
        patch = (self.root / "o" / GENERATED_FILE).read_text()
        self.assertNotIn("ghs_secret_value", patch)
        self.assertNotIn("rt-secret", patch)

    def test_v322_the_commands_run_without_git_history(self):
        job = self.gjob("test ! -e .git && echo ok > tools/demo/nogit.txt")
        out = self.collected(job)
        self.assertEqual(self.generated(job, out)["paths"], ["tools/demo/nogit.txt"])

    def test_v323_publish_refuses_without_the_generate_output(self):
        job = self.gjob()
        out = self.collected(job)
        for generated_dir in (None, self.root / "missing"):
            with self.subTest(str(generated_dir)):
                with self.assertRaisesRegex(DispatchError, "generate"):
                    self.published(job, out, generated_dir)
        self.assertIsNone(self.remote.branch(job.branch))
        self.assertEqual(self.pulls, [])

    def test_v323_publish_refuses_output_for_another_change_or_other_commands(self):
        job = self.gjob()
        out = self.collected(job)
        self.generated(job, out)
        gen = self.root / "gen-out"
        record = json.loads((gen / GENERATE_JSON).read_text())
        mutations = {
            "agent patch": lambda r: {**r, "agent_patch": "0" * 64},
            "generated digest": lambda r: {**r, "generated": "0" * 64},
            "commands": lambda r: {**r, "results": [{**r["results"][0], "command": "true"}]},
            "failed command": lambda r: {**r, "results": [{**r["results"][0], "passed": False}]},
            "job": lambda r: {**r, "job": "other"},
            "base": lambda r: {**r, "commit": "0" * 40},
        }
        for name, mutate in mutations.items():
            with self.subTest(name):
                (gen / GENERATE_JSON).write_text(json.dumps(mutate(record)))
                with self.assertRaisesRegex(DispatchError, "not for this change and these commands"):
                    self.published(job, out, gen)
        self.assertEqual(self.pulls, [])

    def test_v323_publish_rechecks_a_tampered_generated_patch(self):
        job = self.gjob()
        out = self.collected(job)
        self.generated(job, out)
        gen = self.root / "gen-out"
        evil = "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-hi\n+owned\n"
        (gen / GENERATED_FILE).write_text(evil)
        record = json.loads((gen / GENERATE_JSON).read_text())
        record["generated"] = dispatch._sha256_text(evil)  # a forged record: the gates still apply
        (gen / GENERATE_JSON).write_text(json.dumps(record))
        with self.assertRaisesRegex(DispatchError, "with the generated files: .*outside the approved build_scope"):
            self.published(job, out, gen)
        self.assertEqual(self.pulls, [])

    def test_v323_a_job_without_generate_publishes_one_commit(self):
        job = self.job()
        out = self.collected(job)
        result = self.published(job, out, self.root / "nothing-here")
        parent = base.git("--git-dir", str(self.remote.bare), "rev-parse", f"{result['commit']}^", cwd=self.root)
        self.assertEqual(parent, self.base)

    def test_v323_generate_refuses_a_job_without_commands(self):
        job = self.job()
        out = self.collected(job)
        with self.assertRaisesRegex(DispatchError, "declares no generate commands"):
            self.generated(job, out)


class GenerateTaskTests(unittest.TestCase):
    def test_v323_a2_is_told_which_commands_run_after_it(self):
        job = base.FlowTests.job.__get__(SimpleNamespace(base="a" * 40))()
        self.assertNotIn("commands the dispatcher runs after you", dispatch.task_text(job, "main"))
        text = dispatch.task_text(dataclasses.replace(job, generate=("make ledger",)), "main")
        self.assertIn("commands the dispatcher runs after you", text)
        self.assertIn("`make ledger`", text)


class GenerateRecordTests(unittest.TestCase):
    """The generate step's sealed record: A2's change in, the generated files and the run's record out."""

    def setUp(self):
        from tests import test_evidence_producers as producers
        self.p = producers
        self.case = producers.Base("setUp")
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        job = dataclasses.replace(producers.JOB, generate=("make ledger",))
        self.case.env = {**self.case.env, "JOB": json.dumps(job.to_dict())}
        self.artifact, self.out = self.case.tmp / "artifact", self.case.tmp / "generated"
        self.artifact.mkdir()
        self.out.mkdir()
        (self.artifact / "change.patch").write_text("A2 change\n")
        (self.out / GENERATED_FILE).write_text("generated\n")
        (self.out / GENERATE_JSON).write_text("{}\n")

    def argv(self):
        return ["generate", "--artifact", str(self.artifact), "--source", "s", "--root", "r", "--work", "w",
                "--out", str(self.out)]

    def test_v323_the_record_binds_the_a2_change_to_the_generated_files(self):
        from evidence.producer import file_digest
        from unittest import mock
        self.case.main(self.argv(), {"cmd_generate": mock.Mock(return_value=0)})
        (rec,) = self.case.records()
        self.assertEqual((rec["action"], rec["result"], rec["class"]), ("dispatch.generate", "done", "write"))
        self.assertEqual(rec["inputs"], {"change.patch": file_digest(self.artifact / "change.patch")})
        self.assertEqual(rec["outputs"], {GENERATED_FILE: file_digest(self.out / GENERATED_FILE),
                                          GENERATE_JSON: file_digest(self.out / GENERATE_JSON)})
        self.case.verified()

    def test_v323_a_refusal_is_recorded(self):
        from unittest import mock
        self.case.main(self.argv(), {"cmd_generate": mock.Mock(side_effect=DispatchError("command 1 exited 2"))})
        (rec,) = self.case.records()
        self.assertEqual((rec["action"], rec["result"]), ("dispatch.generate", "refused"))
        self.assertIn("command 1 exited 2", rec["reason"])


class GenerateManifestTests(unittest.TestCase):
    def manifest(self, generate):
        data = {"schema": "mission-v1", "mission_id": MID, "title": "Demo mission",
                "roles": {"A1": {"agent": "a1"}, "A2": {"agent": "a2", "runtime": "claude-code"},
                          "A3": {"agent": "a3", "runtime": "cursor-cli"}},
                "build_scope": ["tools/demo/**"], "max_rounds": 3}
        if generate is not None:
            data["generate"] = generate
        return json.dumps(data)

    def test_router_v157_generate_is_optional_and_read(self):
        self.assertEqual(parse_manifest(self.manifest(None), MID).generate, ())
        self.assertEqual(parse_manifest(self.manifest(["make ledger"]), MID).generate, ("make ledger",))

    def test_router_v157_bad_generate_lists_are_refused(self):
        cases = {"not a list": "make", "too many": ["c%d" % i for i in range(MAX_GENERATE + 1)],
                 "empty command": [""], "blank": ["  "], "not text": [3], "nul": ["a\0b"], "too long": ["x" * 501],
                 "duplicates": ["a", "a"]}
        for name, value in cases.items():
            with self.subTest(name):
                with self.assertRaises(MissionInputError):
                    parse_manifest(self.manifest(value), MID)

    def test_router_v157_only_a2_jobs_carry_commands(self):
        job = base.plan(base.survey_for(base.AWAIT_A2, head="a" * 40, m=parse_manifest(self.manifest(["make"]), MID)))[0][0]
        self.assertEqual(job.generate, ("make",))
        self.assertEqual(Job.from_dict(job.to_dict()).generate, ("make",))
        a3 = {**job.to_dict(), "role": "A3"}
        with self.assertRaises(DispatchError):
            Job.from_dict(a3)


if __name__ == "__main__":
    unittest.main()
