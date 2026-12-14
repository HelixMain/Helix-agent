"""Wave 1 runtime-control tests: execution caps and receipts.

Run with the runtime venv (httpx/websockets/minipae):
    python -m unittest discover -s tests -v
"""
import asyncio
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

try:
    import minipae
except ImportError:
    minipae = None

agent = None
runtime = None
_import_error = None
if minipae is not None:
    _sec1 = (1).to_bytes(32, "big")
    os.environ.setdefault("HELIX_NSEC_HEX", _sec1.hex())
    os.environ.setdefault("HELIX_PUBKEY_HEX", minipae.pubkey_from_secret(1).hex())
    _tmpdir = tempfile.mkdtemp(prefix="helix-runtime-test-")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    os.environ.setdefault("HELIX_CARD", "")
    try:
        import helix_runtime as _runtime
        import agent as _agent
        runtime, agent = _runtime, _agent
    except Exception as exc:  # pragma: no cover - surfaced as skips
        _import_error = exc

requires_runtime = unittest.skipUnless(
    runtime is not None and agent is not None,
    "runtime/minipae unavailable: %s" % (_import_error,))


def sec(n):
    return n.to_bytes(32, "big")


def pub(n):
    return minipae.pubkey_from_secret(n).hex()


def make_kind4(text, sender_n=2):
    enc = minipae.nip44_encrypt(text, minipae.conversation_key(sec(sender_n), bytes.fromhex(pub(1))))
    return minipae.sign_event(4, enc, [["p", pub(1)]], sec(sender_n))


class FakeMemoryClient:
    def __init__(self):
        self.store = {}

    def set(self, slug, value):
        self.store[slug] = value
        return True

    def get(self, slug):
        return self.store.get(slug)

    def list(self, prefix=""):
        return [k for k in self.store if k.startswith(prefix)]


class FakeWS:
    def __init__(self):
        self.sent = []

    async def send(self, message):
        self.sent.append(message)


class FakeClock:
    def __init__(self, start=1000.0):
        self.t = start

    def __call__(self):
        return self.t


def read_receipts(path):
    p = pathlib.Path(path)
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text().splitlines() if line.strip()]


@requires_runtime
class TaskBudgetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="helix-receipts-")
        self.receipts = pathlib.Path(self.tmp) / "receipts.jsonl"
        self.clock = FakeClock()
        self.wall = FakeClock(1700000000.0)

    def budget(self, **kw):
        kw.setdefault("transport", "test")
        return runtime.TaskBudget(
            "task-1", clock=self.clock, wall=self.wall,
            receipts=self.receipts, **kw)

    def test_normal_finish_writes_one_receipt(self):
        b = self.budget(conversation="mem/card/x/conversations/y",
                        max_seconds=30, max_steps=5)
        b.step("model")
        b.step("model")
        rec = b.finish("completed", "all steps done")
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["steps_used"], 2)
        self.assertEqual(rec["transport"], "test")
        self.assertEqual(rec["conversation"], "mem/card/x/conversations/y")
        # Idempotent: finishing twice must not duplicate the receipt.
        b.finish("completed")
        lines = read_receipts(self.receipts)
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["receipt"], "task")
        self.assertEqual(lines[0]["v"], 1)
        # Receipt carries counters, never bodies or prompts.
        self.assertNotIn("content", lines[0])
        self.assertNotIn("prompt", lines[0])

    def test_receipt_file_is_owner_only(self):
        self.budget().finish("completed")
        mode = self.receipts.stat().st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_step_cap_hit_stops_and_records(self):
        b = self.budget(max_steps=2)
        b.step("model")
        b.step("model")
        with self.assertRaises(runtime.StepCapExceeded) as ctx:
            b.step("model")
        self.assertEqual(ctx.exception.cap, "steps")
        rec = b.finish_from_error(ctx.exception)
        self.assertEqual(rec["status"], "step_cap")
        self.assertEqual(rec["steps_used"], 2)
        self.assertEqual(rec["max_steps"], 2)

    def test_time_cap_hit_stops_and_records(self):
        b = self.budget(max_seconds=10)
        self.clock.t += 11
        with self.assertRaises(runtime.TimeCapExceeded) as ctx:
            b.step("model")
        self.assertEqual(b.remaining(), 0)
        rec = b.finish_from_error(ctx.exception)
        self.assertEqual(rec["status"], "time_cap")
        self.assertEqual(rec["steps_used"], 0)
        self.assertEqual(len(read_receipts(self.receipts)), 1)

    def test_explicit_finish_statuses(self):
        b = self.budget()
        rec = b.finish("cancelled", "client cancelled")
        self.assertEqual(rec["status"], "cancelled")
        self.assertEqual(rec["detail"], "client cancelled")


@requires_runtime
class DmExecutionLimitTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="helix-dm-limit-")
        self.receipts = str(pathlib.Path(self.tmp) / "receipts.jsonl")
        self._env = mock.patch.dict(os.environ, {
            "HELIX_RECEIPTS_PATH": self.receipts,
            "HELIX_DEDUP_PATH": str(pathlib.Path(self.tmp) / "seen.json"),
            "HELIX_TASK_MAX_SECONDS": "60",
            "HELIX_TASK_MAX_STEPS": "12",
        })
        self._env.start()
        self._orig_llm = agent.call_llm
        self._orig_override = agent._memory_client_override
        self._orig_ns = agent.MEMORY_NAMESPACE
        self._orig_card_id = agent.MEMORY_CARD_ID
        self._orig_namespace_env = agent._MEMORY_NAMESPACE_ENV
        self._orig_enabled = agent.MEMORY_ENABLED
        agent._memory_client_override = FakeMemoryClient()
        agent._MEMORY_NAMESPACE_ENV = ""
        agent.MEMORY_CARD_ID = "test-a"
        agent.MEMORY_NAMESPACE = agent.memory_namespace_for("test-a")
        agent.MEMORY_ENABLED = True
        agent.conversations.clear()

    def tearDown(self):
        self._env.stop()
        agent.call_llm = self._orig_llm
        agent._memory_client_override = self._orig_override
        agent.MEMORY_NAMESPACE = self._orig_ns
        agent.MEMORY_CARD_ID = self._orig_card_id
        agent._MEMORY_NAMESPACE_ENV = self._orig_namespace_env
        agent.MEMORY_ENABLED = self._orig_enabled
        agent.conversations.clear()

    async def test_dm_normal_finish_writes_receipt(self):
        agent.call_llm = mock.AsyncMock(return_value="short reply")
        ws = FakeWS()
        await agent.handle_event(ws, make_kind4("hello there"))
        self.assertEqual(len(ws.sent), 1)
        receipts = read_receipts(self.receipts)
        self.assertEqual(len(receipts), 1)
        rec = receipts[0]
        self.assertEqual(rec["status"], "completed")
        self.assertEqual(rec["transport"], "nostr-dm")
        self.assertEqual(rec["steps_used"], 1)
        self.assertEqual(rec["conversation"], agent.conversation_slug(pub(2)))
        self.assertNotIn("hello there", json.dumps(rec))

    async def test_dm_time_cap_stops_with_receipt_not_silently(self):
        async def slow_llm(messages):
            await asyncio.sleep(2)
            return "late reply"
        agent.call_llm = slow_llm
        os.environ["HELIX_TASK_MAX_SECONDS"] = "1"
        ws = FakeWS()
        with self.assertLogs("helix-agent", level="ERROR") as captured:
            await agent.handle_event(ws, make_kind4("slow question"))
        self.assertTrue(any("time cap" in line for line in captured.output))
        self.assertEqual(len(ws.sent), 1)
        reply = json.loads(ws.sent[0])[1]
        plaintext = minipae.nip44_decrypt(
            reply["content"], minipae.conversation_key(sec(2), bytes.fromhex(pub(1))))
        self.assertIn("time limit", plaintext)
        receipts = read_receipts(self.receipts)
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0]["status"], "time_cap")
        self.assertEqual(receipts[0]["max_seconds"], 1)
        # The task stopped: no assistant turn was invented/stored.
        self.assertNotIn("assistant", [t["role"] for t in agent.get_context(pub(2))])


if __name__ == "__main__":
    unittest.main()
