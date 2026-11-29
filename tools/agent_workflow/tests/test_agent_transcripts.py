"""Agent transcripts (MISSION-DISPATCH-001 Amendment 066): what each agent did in its run, step by step, recorded and
sealed. Vectors 288 to 293. Placeholder repositories and accounts only."""

from __future__ import annotations

import gzip
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

AW = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(AW))

from evidence import EvidenceError, producer, replay, store, transcript, verify  # noqa: E402
from mission_dispatch import blast  # noqa: E402
from mission_dispatch.dispatch import TRANSCRIPT_FILE, DispatchError, prepare, run_agent  # noqa: E402
from mission_dispatch.runtimes import argv_for, CLAUDE_CODE, CURSOR_CLI  # noqa: E402

from tests import test_evidence_producers as tp  # noqa: E402
from tests import test_evidence_replay as er  # noqa: E402
from tests import test_evidence_seal as ts  # noqa: E402
from tests import test_mission_dispatch as tmd  # noqa: E402


class RuntimeTests(unittest.TestCase):  # vector 288
    def test_v288_both_runtimes_stream_every_step(self):
        home = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(home, ignore_errors=True))
        claude = argv_for(CLAUDE_CODE, home / "checkout", "the task", home)
        i = claude.index("--output-format")
        self.assertEqual(claude[i + 1], "stream-json")
        self.assertIn("--verbose", claude, "Claude Code streams JSON in print mode only with --verbose")
        cursor = argv_for(CURSOR_CLI, home / "checkout", "the task", home)
        j = cursor.index("--output-format")
        self.assertEqual(cursor[j + 1], "stream-json")
        for argv in (claude, cursor):
            self.assertNotIn("text", argv, "the plain-text output kept only the final answer")
            self.assertIn("-p", argv)
        self.assertEqual(TRANSCRIPT_FILE, transcript.NAME)


class RunTests(tmd.FlowTests):  # vector 289
    """The runtime's stdout is the transcript: whole, scrubbed; its stderr is the log."""

    STEPS = ('import json\n'
             'for e in ({"type": "system", "subtype": "init"},\n'
             '          {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Edit"}]}},\n'
             '          {"type": "result", "subtype": "error", "is_error": True, "result": "key %s refused"}):\n'
             '    print(json.dumps(e).replace("%s", os.environ.get("ANTHROPIC_API_KEY", "")), flush=True)\n'
             'print("warning on stderr", file=sys.stderr)\n')

    def test_v289_the_transcript_is_the_whole_stream_scrubbed_and_quoted_on_failure(self):
        key = "sk-ant-api03-" + "Q" * 40
        env = {**self.env, "ANTHROPIC_API_KEY": key}
        job = self.job()
        work = self.root / "work"
        prepare(job, work, self.remote.url, "", env, self.root, "main")
        cut = []
        real_keep_tail = blast.keep_tail
        with mock.patch("mission_dispatch.blast.keep_tail", side_effect=lambda p, *a: (cut.append(p),
                                                                                     real_keep_tail(p, *a))):
            with self.assertRaises(DispatchError) as caught:
                run_agent(job, work, env, self.root, timeout=60,
                          binaries=tmd.fake_runtime(self.root, self.STEPS + "sys.exit(1)\n"))
        reason = str(caught.exception)
        self.assertIn("exited 1; its log ends: key *** refused | warning on stderr", reason,
                      "the result event's text, then the log; scrubbed")
        self.assertNotIn(key, reason)
        lines = (work / TRANSCRIPT_FILE).read_text().splitlines()
        self.assertEqual([json.loads(line)["type"] for line in lines], ["system", "assistant", "result"],
                         "stdout only, every line kept")
        self.assertNotIn(key, "\n".join(lines))
        self.assertEqual((work / "agent.log").read_text(), "warning on stderr\n", "stderr only")
        self.assertEqual(cut, [work / "agent.log"], "the log may be cut; the transcript never is")

    def test_v289_a_transcript_larger_than_the_log_limit_is_kept_whole(self):
        job = self.job()
        work = self.root / "work"
        prepare(job, work, self.remote.url, "", self.env, self.root, "main")
        body = ('import json\nfor i in range(3000):\n    print(json.dumps({"type": "assistant", "n": i, "pad": "x" * 100}))\n'
                'pathlib.Path("tools/demo/a.py").write_text("x")\n')
        real_keep_tail = blast.keep_tail
        with mock.patch("mission_dispatch.blast.keep_tail", side_effect=lambda p, *a: real_keep_tail(p, 1000)):
            run_agent(job, work, self.env, self.root, timeout=60, binaries=tmd.fake_runtime(self.root, body))
        self.assertEqual(len((work / TRANSCRIPT_FILE).read_text().splitlines()), 3000)


# FlowTests' own tests belong to test_mission_dispatch; only this module's run here.
for _name in [n for n in dir(tmd.FlowTests) if n.startswith("test")]:
    setattr(RunTests, _name, None)


class RecordTests(tp.Base):  # vector 290
    def run_step(self, root, steps=b'{"type": "result", "result": "done"}\n'):
        root.mkdir(exist_ok=True)

        def cmd_run(args):
            (root / TRANSCRIPT_FILE).write_bytes(steps)
            return 0
        self.main(["run", "--root", str(root)], {"cmd_run": cmd_run})
        return steps

    def test_v290_the_run_record_names_the_transcript_kept_beside_it(self):
        steps = self.run_step(self.tmp / "job")
        (rec,) = self.records()
        self.assertEqual(rec["action"], "dispatch.run")
        self.assertEqual(rec["outputs"][transcript.NAME], transcript.digest(steps))
        kept = self.store / verify.RUNS / tp.RUN / transcript.STORED
        self.assertEqual(gzip.decompress(kept.read_bytes()), steps)
        self.verified()

    def test_v290_a_failed_run_keeps_its_transcript_too(self):
        root = self.tmp / "job"
        root.mkdir()

        def cmd_run(args):
            (root / TRANSCRIPT_FILE).write_bytes(b'{"type": "assistant"}\n')
            raise DispatchError("claude-code exited 1; its log ends: x")
        self.main(["run", "--root", str(root)], {"cmd_run": cmd_run})
        (rec,) = self.records()
        self.assertEqual((rec["action"], rec["result"]), ("dispatch.run", "refused"))
        self.assertIn(transcript.NAME, rec["outputs"])
        self.verified()

    def test_v290_a_missing_changed_or_unreadable_transcript_refuses_the_chain(self):
        self.run_step(self.tmp / "job")
        kept = self.store / verify.RUNS / tp.RUN / transcript.STORED
        for name, damage in (("changed", lambda: kept.write_bytes(transcript.pack(b'{"type": "other"}\n'))),
                             ("unreadable", lambda: kept.write_bytes(b"not gzip")),
                             ("cut short", lambda: kept.write_bytes(transcript.pack(b"x" * 1000)[:-8])),
                             ("missing", kept.unlink)):
            with self.subTest(name):
                damage()
                report = verify.verify_store(self.store, {})
                self.assertFalse(report.ok)
                self.assertIn(transcript.STORED, report.failure)

    def test_v290_no_transcript_no_requirement(self):
        """A run that kept none (one recorded before this amendment) is not refused for it."""
        self.tmp.joinpath("job").mkdir()
        self.main(["run", "--root", str(self.tmp / "job")], {"cmd_run": mock.Mock(return_value=0)})
        (rec,) = self.records()
        self.assertNotIn(transcript.NAME, rec["outputs"])
        self.verified()


class SealTests(ts.Base):  # vector 291
    def agent_with_transcript(self, steps=b'{"type": "result"}\n', recorded=None):
        run = f"gh-1-1-agent-{ts.LANE}"
        rec = producer.Recorder(self.chains / f"evidence-agent-{ts.LANE}", run)
        source = self.tmp / "t.jsonl"
        source.write_bytes(steps)
        transcript.keep(source, rec.chain.path.parent)
        rec.record(actor="mission-dispatch", account_id=None, action="dispatch.run", result="done",
                   commit="a" * 40, authority_kind="plan", authority_ref="M-DEMO-001 A2 round 1",
                   outputs={transcript.NAME: recorded or transcript.digest(steps)})
        return run

    def test_v291_the_transcript_is_stored_with_the_records_before_the_seal(self):
        run = self.agent_with_transcript()
        result = self.seal()
        self.assertEqual(result["sealed"], [run])
        order = list(self.fake.files)
        self.assertEqual(order, [f"runs/{run}/records.jsonl", f"runs/{run}/{transcript.STORED}",
                                 f"runs/{run}/seal.json"], "the seal is written last")
        copy = self.tmp / "store"
        self.fake.copy_to(copy)
        report = verify.verify_store(copy, self.keys, require_seal=True)
        self.assertTrue(report.ok, report.failure)

    def test_v291_a_transcript_that_is_not_the_recorded_one_is_never_sealed(self):
        run = self.agent_with_transcript(recorded="0" * 64)
        result = self.seal()
        self.assertEqual(result["sealed"], [])
        self.assertEqual(result["refused"][0]["run"], run)
        self.assertIn(transcript.STORED, result["refused"][0]["reason"])
        self.assertEqual(self.fake.files, {}, "nothing of it is stored")

    def test_v291_a_resumed_seal_finds_a_large_stored_transcript_the_same(self):
        """The contents API gives no content for a file over 1 MB: the store compares git's blob id instead."""
        data = bytes(range(256)) * 8192  # 2 MiB
        fake = ts.FakeStore()
        fake.files["runs/r/transcript.jsonl.gz"] = data

        def request(method, path, body=None):
            out = fake.request(method, path, body)
            if method == "GET":
                return {"content": "", "encoding": "none", "sha": store.blob_id(fake.files[path.split("?")[0][10:]])}
            return out
        s = store.Store(request)
        self.assertEqual(s.add("runs/r/transcript.jsonl.gz", data, "m"), "same")
        with self.assertRaisesRegex(EvidenceError, "never replaced"):
            s.add("runs/r/transcript.jsonl.gz", data + b"!", "m")


class PackTests(unittest.TestCase):  # vectors 292, 293
    def test_v292_the_pack_carries_each_transcript_and_the_replay_hands_it_to_the_auditor(self):
        m = er.Mission(self, transcripts=True)
        pack = m.summon()
        held = sorted(p.relative_to(pack).as_posix() for p in pack.rglob(transcript.STORED))
        self.assertEqual(len(held), 2, "A2's and A3's")
        self.assertIn("transcript.jsonl.gz", (pack / "README.md").read_text())
        report = m.replay(pack)
        self.assertEqual(report["result"], "REPRODUCED", report["first_divergence"])
        done = er.steps(report, replay.REPRODUCED)
        for role, run in (("A2", 30), ("A3", 40)):
            with self.subTest(role):
                step = done[f"{role} round 1 (gh-{run}-1): the agent's steps"]
                self.assertIn("5 events", step["detail"])
                out = m.root / "work" / "transcripts" / f"{role}-r1-gh-{run}-1.jsonl"
                self.assertEqual(out.read_text(), er.TRANSCRIPT(role))

    def test_v292_a_pack_without_transcripts_says_they_were_not_kept(self):
        m = er.Mission(self)
        report = m.replay(m.summon())
        self.assertEqual(report["result"], "REPRODUCED", report["first_divergence"])
        skipped = er.steps(report, replay.NOT_REPLAYABLE)
        self.assertIn("A2 round 1 (gh-30-1): the agent's steps", skipped)
        self.assertIn("Amendment 066", skipped["A2 round 1 (gh-30-1): the agent's steps"]["detail"])

    def test_v293_a_changed_transcript_is_the_first_divergence(self):
        m = er.Mission(self, transcripts=True)
        pack = m.summon()
        (path,) = [p for p in pack.rglob(transcript.STORED) if "-A2-" in p.as_posix()]
        path.write_bytes(transcript.pack(er.TRANSCRIPT("A2").replace("Edit", "Bash").encode()))
        er.remanifest(pack, path.relative_to(pack).as_posix())
        report = m.replay(pack, name="work-forged")
        self.assertEqual(report["result"], "DIVERGED")
        self.assertEqual(report["first_divergence"]["step"], "chains")
        self.assertIn(transcript.STORED, report["first_divergence"]["detail"])


if __name__ == "__main__":
    unittest.main()
