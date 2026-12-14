"""Wave 2 tests: agent lifecycle events (checklist section 6).

Run with the runtime venv (httpx/websockets/minipae):
    python -m unittest discover -s tests -v
"""
import json
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

try:
    import minipae
except ImportError:
    minipae = None

lifecycle = None
_import_error = None
if minipae is not None:
    _tmpdir = tempfile.mkdtemp(prefix="helix-lifecycle-test-")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    os.environ.setdefault("HELIX_NSEC_HEX", (1).to_bytes(32, "big").hex())
    os.environ.setdefault("HELIX_PUBKEY_HEX", minipae.pubkey_from_secret(1).hex())
    try:
        import lifecycle as _lifecycle
        lifecycle = _lifecycle
    except Exception as exc:  # pragma: no cover - surfaced as skips
        _import_error = exc

requires_lifecycle = unittest.skipUnless(
    lifecycle is not None, "runtime unavailable: %s" % (_import_error,))


def events(path):
    p = pathlib.Path(path)
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text().splitlines() if line.strip()]


@requires_lifecycle
class TransitionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-life-"))
        self.path = self.tmp / "lifecycle.jsonl"
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LIFECYCLE": "1",
            "HELIX_LIFECYCLE_PATH": str(self.path),
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    def test_first_run_is_created_then_started(self):
        lifecycle.startup("agent-1", reason="test")
        records = events(self.path)
        self.assertEqual([r["event"] for r in records], ["created", "started"])
        self.assertEqual([r["seq"] for r in records], [1, 2])
        self.assertEqual(records[0]["agent"], "agent-1")
        self.assertEqual(records[1]["reason"], "test")
        self.assertEqual(lifecycle.status(path=self.path)["status"], "running")

    def test_restart_does_not_repeat_created(self):
        lifecycle.startup("agent-1")
        lifecycle.shutdown("bye")
        lifecycle.startup("agent-1", reason="restart")
        self.assertEqual([r["event"] for r in events(self.path)],
                         ["created", "started", "stopped", "started"])
        self.assertEqual(lifecycle.status(path=self.path)["status"], "running")

    def test_stopped_is_emitted_once(self):
        lifecycle.startup("agent-1")
        lifecycle.shutdown("first")
        lifecycle.shutdown("again")
        stops = [r for r in events(self.path) if r["event"] == "stopped"]
        self.assertEqual(len(stops), 1)
        self.assertEqual(stops[0]["reason"], "first")
        self.assertEqual(lifecycle.status(path=self.path)["status"], "stopped")

    def test_suspend_and_resume_are_idempotent(self):
        lifecycle.startup("agent-1")
        lifecycle.suspend("relay-session-failed")
        lifecycle.suspend("relay-session-failed")
        self.assertEqual(lifecycle.status(path=self.path)["status"], "suspended")
        lifecycle.resume("relay-subscribed")
        lifecycle.resume("relay-subscribed")
        self.assertEqual(lifecycle.status(path=self.path)["status"], "running")
        self.assertEqual([r["event"] for r in events(self.path)],
                         ["created", "started", "suspended", "resumed"])

    def test_unknown_event_is_refused(self):
        with self.assertRaises(ValueError):
            lifecycle.emit("exploded")

    def test_record_holds_no_message_content(self):
        lifecycle.startup("agent-1")
        lifecycle.emit("suspended", agent="agent-1", reason="cap-hit")
        text = self.path.read_text()
        for forbidden in ("turns", "content", "prompt", "secret"):
            self.assertNotIn(forbidden, text)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_log_is_bounded_and_keeps_newest(self):
        with mock.patch.dict(os.environ, {"HELIX_LIFECYCLE_MAX_EVENTS": "10"}):
            for _ in range(14):
                lifecycle.emit("started", agent="agent-1", reason="tick")
        records = events(self.path)
        self.assertEqual(len(records), 10)
        self.assertEqual([r["seq"] for r in records], list(range(5, 15)))

    def test_disabled_writes_nothing(self):
        with mock.patch.dict(os.environ, {"HELIX_LIFECYCLE": "0"}):
            self.assertIsNone(lifecycle.emit("started", agent="agent-1"))
        self.assertFalse(self.path.exists())


@requires_lifecycle
class SupervisorReadTests(unittest.TestCase):
    """A supervisor reads the log as a file, in another process, no socket."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-life-sup-"))
        self.path = self.tmp / "lifecycle.jsonl"
        self.env = dict(os.environ)
        self.env.update({
            "HELIX_LOG_PATH": str(self.tmp / "helix-agent.log"),
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LIFECYCLE_PATH": str(self.path),
            "PYTHONPATH": str(REPO_ROOT) + os.pathsep + os.environ.get(
                "PYTHONPATH", "/workspace/agent-mesh-suite/minipae"),
        })

    def run_proc(self, code, timeout=120):
        return subprocess.run([sys.executable, "-c", code], cwd=str(REPO_ROOT),
                              env=self.env, capture_output=True, text=True,
                              timeout=timeout)

    def test_events_survive_a_restart_and_are_readable_offline(self):
        first = self.run_proc(
            "import lifecycle\n"
            "lifecycle.startup('agent-9', reason='dm-door')\n"
            "lifecycle.suspend('relay-session-failed')\n"
            "lifecycle.shutdown('clean-exit')\n"
            "print(lifecycle.status()['status'])\n")
        self.assertEqual(first.returncode, 0, first.stderr[-600:])
        self.assertEqual(first.stdout.strip(), "stopped")

        # A separate process (the supervisor) reads the same file: no agent
        # connection, no socket, no in-memory state.
        second = self.run_proc(
            "import json, lifecycle\n"
            "print(json.dumps([r['event'] for r in lifecycle.read_events()]))\n"
            "print(json.dumps(lifecycle.read_events(since_seq=2)))\n"
            "print(json.dumps(lifecycle.status()))\n")
        self.assertEqual(second.returncode, 0, second.stderr[-600:])
        lines = second.stdout.strip().splitlines()
        self.assertEqual(json.loads(lines[0]),
                         ["created", "started", "suspended", "stopped"])
        self.assertEqual([r["event"] for r in json.loads(lines[1])],
                         ["suspended", "stopped"])
        self.assertEqual(json.loads(lines[2])["status"], "stopped")
        self.assertEqual(json.loads(lines[2])["agent"], "agent-9")

    def test_started_and_stopped_written_by_the_acp_door(self):
        # The ACP adapter starts and stops through the same lifecycle API;
        # here the door's own module is exercised in a child process.
        script = (
            "import asyncio, sys, acp_adapter, lifecycle\n"
            "async def run():\n"
            "    return await acp_adapter.amain()\n"
            "sys.exit(asyncio.run(run()))\n")
        proc = self.run_proc(script, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr[-600:])
        names = [r["event"] for r in events(self.path)]
        self.assertEqual(names, ["created", "started", "stopped"])
        self.assertEqual(events(self.path)[1]["reason"], "acp-door")

    def test_sigterm_writes_stopped(self):
        script = (
            "import time, lifecycle\n"
            "lifecycle.install_exit_hooks('agent-sig')\n"
            "lifecycle.startup('agent-sig', reason='dm-door')\n"
            "print('ready', flush=True)\n"
            "time.sleep(60)\n")
        proc = subprocess.Popen([sys.executable, "-c", script], cwd=str(REPO_ROOT),
                                env=self.env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.time() + 20
            while time.time() < deadline:
                if any(r["event"] == "started" for r in events(self.path)):
                    break
                time.sleep(0.1)
            else:
                self.fail("agent never reached started")
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=20)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
            for stream in (proc.stdout, proc.stderr):
                if stream:
                    stream.close()
        last = events(self.path)[-1]
        self.assertEqual(last["event"], "stopped")
        self.assertEqual(last["reason"], "signal:SIGTERM")


@requires_lifecycle
class DoorWiringTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-life-door-"))
        self.path = self.tmp / "lifecycle.jsonl"
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LIFECYCLE": "1",
            "HELIX_LIFECYCLE_PATH": str(self.path),
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    async def test_failed_relay_session_records_suspension(self):
        import agent

        async def failing_session():
            raise ConnectionError("relay unreachable")

        async def no_sleep(_seconds):
            return None

        stopped = await agent.reconnect_loop(
            failing_session, max_attempts=2, sleep=no_sleep,
            monotonic=lambda: 0.0)
        self.assertFalse(stopped)
        # Two failed attempts, one suspension window (idempotent).
        names = [r["event"] for r in events(self.path)]
        self.assertEqual(names, ["suspended"])
        self.assertEqual(lifecycle.status(path=self.path)["status"], "suspended")
        self.assertEqual(events(self.path)[-1]["reason"], "relay-session-failed")
        self.assertEqual(events(self.path)[-1]["agent"], agent.identity_hash()[:16])


if __name__ == "__main__":
    unittest.main()
