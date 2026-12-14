"""Wave 1 runtime-control tests: execution caps and receipts.

Run with the runtime venv (httpx/websockets/minipae):
    python -m unittest discover -s tests -v
"""
import asyncio
import json
import os
import pathlib
import subprocess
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
        self._orig_history = agent.HISTORY_PATH
        self._orig_history_enabled = agent.HISTORY_ENABLED
        agent.HISTORY_PATH = str(pathlib.Path(self.tmp) / "history.jsonl")
        agent.HISTORY_ENABLED = False  # cap tests do not exercise the journal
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
        agent.HISTORY_PATH = self._orig_history
        agent.HISTORY_ENABLED = self._orig_history_enabled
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
        self.assertEqual(rec["identity_hash"], agent.identity_hash())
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


@requires_runtime
class ApprovalGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="helix-approval-")
        self.receipts = str(pathlib.Path(self.tmp) / "receipts.jsonl")
        self.store = str(pathlib.Path(self.tmp) / "used-approvals.json")
        self._env = mock.patch.dict(os.environ, {
            "HELIX_RECEIPTS_PATH": self.receipts,
            "HELIX_APPROVAL_STORE": self.store,
        })
        self._env.start()

    def tearDown(self):
        self._env.stop()

    def test_harmless_action_runs_without_token(self):
        result = agent.run_guarded_action("read_status", {}, None, lambda: "ok")
        self.assertEqual(result, "ok")

    def test_unapproved_consequential_action_refused_and_logged(self):
        called = []
        with self.assertLogs("helix-agent", level="ERROR") as captured:
            with self.assertRaises(runtime.ApprovalRequired) as ctx:
                agent.run_guarded_action(
                    "send_message", {"to": "bob", "text": "secret body"}, None,
                    lambda: called.append(1))
        self.assertEqual(called, [])
        self.assertEqual(ctx.exception.reason, "malformed")
        self.assertTrue(any("APPROVAL REFUSED action=send_message" in line
                            for line in captured.output))
        records = read_receipts(self.receipts)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["receipt"], "approval")
        self.assertEqual(records[0]["decision"], "refused")
        self.assertEqual(records[0]["action"], "send_message")
        self.assertNotIn("secret body", json.dumps(records[0]))
        self.assertEqual(len(records[0]["params_digest"]), 64)

    def test_valid_token_allows_exactly_one_execution(self):
        params = {"to": "bob", "text": "hi"}
        token = agent.approve_action("send_message", params)
        called = []
        result = agent.run_guarded_action("send_message", params, token,
                                          lambda: called.append(1) or "sent")
        self.assertEqual(result, "sent")
        self.assertEqual(called, [1])
        with self.assertLogs("helix-agent", level="ERROR"):
            with self.assertRaises(runtime.ApprovalRequired):
                agent.run_guarded_action("send_message", params, token, lambda: called.append(1))
        self.assertEqual(called, [1])  # replay blocked
        decisions = [r["decision"] for r in read_receipts(self.receipts)]
        self.assertEqual(decisions, ["approved", "refused"])

    def test_token_bound_to_action_and_params(self):
        token = agent.approve_action("send_message", {"to": "bob", "text": "hi"})
        with self.assertLogs("helix-agent", level="ERROR"):
            with self.assertRaises(runtime.ApprovalRequired) as ctx:
                agent.run_guarded_action("send_message", {"to": "eve", "text": "hi"},
                                         token, lambda: None)
        self.assertEqual(ctx.exception.reason, "mismatch")
        with self.assertLogs("helix-agent", level="ERROR"):
            with self.assertRaises(runtime.ApprovalRequired):
                agent.run_guarded_action("payment", {"to": "bob", "text": "hi"},
                                         token, lambda: None)

    def test_expired_and_tampered_tokens_refused(self):
        token = runtime.issue_approval("payment", {"amount": 10},
                                       secret=agent.SK_BYTES, ttl=5, now=1000)
        ok, reason = runtime.check_approval("payment", {"amount": 10}, token,
                                            secret=agent.SK_BYTES, now=1000)
        self.assertEqual((ok, reason), (True, "ok"))
        ok, reason = runtime.check_approval("payment", {"amount": 10}, token,
                                            secret=agent.SK_BYTES, now=1006)
        self.assertEqual((ok, reason), (False, "expired"))
        version, expiry, mac = token.split(".")
        tampered = f"{version}.{expiry}.{'0' * len(mac)}"
        ok, reason = runtime.check_approval("payment", {"amount": 10}, tampered,
                                            secret=agent.SK_BYTES, now=1000)
        self.assertEqual((ok, reason), (False, "mismatch"))

    def test_consequential_list_is_declared(self):
        for action in ("send_message", "payment", "purchase", "delete_data", "publish"):
            self.assertIn(action, runtime.CONSEQUENTIAL_ACTIONS)


@requires_runtime
class DurableHistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="helix-history-test-")
        self.history = str(pathlib.Path(self.tmp) / "history.jsonl")
        self._env = mock.patch.dict(os.environ, {
            "HELIX_HISTORY_PATH": self.history,
            "HELIX_MEMORY": "0",
        })
        self._env.start()
        self._orig_history = agent.HISTORY_PATH
        self._orig_history_enabled = agent.HISTORY_ENABLED
        self._orig_memory_enabled = agent.MEMORY_ENABLED
        agent.HISTORY_PATH = self.history
        agent.HISTORY_ENABLED = True
        agent.MEMORY_ENABLED = False  # journal alone must recover history
        agent.conversations.clear()

    def tearDown(self):
        self._env.stop()
        agent.HISTORY_PATH = self._orig_history
        agent.HISTORY_ENABLED = self._orig_history_enabled
        agent.MEMORY_ENABLED = self._orig_memory_enabled
        agent.conversations.clear()

    def test_order_preserved_after_ram_clear(self):
        turns = [("user", "one"), ("assistant", "two"),
                 ("user", "three"), ("assistant", "four")]
        for role, content in turns:
            agent.store_turn(pub(3), role, content)
        agent.conversations.clear()
        self.assertEqual(agent.get_context(pub(3)),
                         [{"role": r, "content": c} for r, c in turns])
        # Per-sender isolation: another sender's journal stays separate.
        agent.store_turn(pub(4), "user", "other sender")
        agent.conversations.clear()
        self.assertEqual([t["content"] for t in agent.get_context(pub(3))],
                         ["one", "two", "three", "four"])

    def test_journal_file_is_owner_only_and_ordered(self):
        agent.store_turn(pub(3), "user", "alpha")
        agent.store_turn(pub(3), "assistant", "beta")
        path = pathlib.Path(self.history)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        records = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        self.assertEqual([r["role"] for r in records], ["user", "assistant"])
        self.assertEqual([r["seq"] for r in records], [1, 2])

    def test_replay_after_real_process_restart(self):
        env = dict(os.environ)
        env.update({
            "HELIX_MEMORY": "0",
            "HELIX_HISTORY": "1",
            "HELIX_HISTORY_PATH": self.history,
            "HELIX_LOG_PATH": str(pathlib.Path(self.tmp) / "agent.log"),
            "HELIX_DEDUP_PATH": str(pathlib.Path(self.tmp) / "seen.json"),
            "HELIX_STATE_DIR": str(pathlib.Path(self.tmp) / "state"),
            "HELIX_CARD": "",
            "PYTHONDONTWRITEBYTECODE": "1",
        })
        write_code = (
            "import json, agent; "
            "agent.store_turn(%r, 'user', 'alpha'); "
            "agent.store_turn(%r, 'assistant', 'beta'); "
            "agent.store_turn(%r, 'user', 'gamma'); "
            "print('written')" % (pub(3), pub(3), pub(3))
        )
        first = subprocess.run(
            [sys.executable, "-c", write_code], cwd=str(REPO_ROOT), env=env,
            capture_output=True, text=True, timeout=60)
        self.assertEqual(first.returncode, 0, first.stderr[-2000:])
        read_code = (
            "import json, agent; "
            "print(json.dumps(agent.get_context(%r)))" % pub(3)
        )
        second = subprocess.run(
            [sys.executable, "-c", read_code], cwd=str(REPO_ROOT), env=env,
            capture_output=True, text=True, timeout=60)
        self.assertEqual(second.returncode, 0, second.stderr[-2000:])
        recovered = json.loads(second.stdout.strip().splitlines()[-1])
        self.assertEqual(recovered, [
            {"role": "user", "content": "alpha"},
            {"role": "assistant", "content": "beta"},
            {"role": "user", "content": "gamma"},
        ])

    def test_journal_stays_bounded(self):
        env = mock.patch.dict(os.environ, {
            "HELIX_HISTORY_MAX_TURNS_PER_CONVERSATION": "2",
            "HELIX_HISTORY_MAX_BYTES": "1024",
        })
        with env:
            for index in range(5):
                agent.store_turn(pub(3), "user" if index % 2 == 0 else "assistant",
                                 "turn-%d" % index)
            turns = runtime.history_turns(agent.conversation_slug(pub(3)),
                                          path=self.history)
        self.assertLessEqual(len(turns), 2)
        self.assertEqual(turns[-1]["content"], "turn-4")
        self.assertLess(pathlib.Path(self.history).stat().st_size, 4096)


@requires_runtime
class IdentityContinuityTests(unittest.TestCase):
    """Same agent config -> same identity hash across runs and transports."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="helix-identity-")
        card_path = pathlib.Path(self.tmp) / "card.json"
        card_path.write_text(json.dumps({
            "format": "business-card/0.2",
            "acting_hash": "act-1234567890",
            "identity": {"name": "Acme", "sid_id": "sid-card-7"},
        }))
        self.env = {
            "HELIX_NSEC_HEX": sec(2).hex(),
            "HELIX_PUBKEY_HEX": pub(2),
            "HELIX_CARD": str(card_path),
            "HELIX_CARD_ID": "card-77",
            "HELIX_SID_ID": "sid-abc",
            "HELIX_LOG_PATH": str(pathlib.Path(self.tmp) / "agent.log"),
            "HELIX_DEDUP_PATH": str(pathlib.Path(self.tmp) / "seen.json"),
            "HELIX_STATE_DIR": str(pathlib.Path(self.tmp) / "state"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    def _run(self, code, env=None):
        merged = dict(os.environ)
        for key in list(merged):
            if key.startswith("HELIX_") or key.startswith("NIPAE_"):
                merged.pop(key)
        merged.update(self.env)
        for key, value in (env or {}).items():
            if value is None:  # None means "variable absent" for this run
                merged.pop(key, None)
            else:
                merged[key] = value
        result = subprocess.run(
            [sys.executable, "-c", code], cwd=str(REPO_ROOT), env=merged,
            capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        return json.loads(result.stdout.strip().splitlines()[-1])

    def _identity(self, env=None):
        return self._run("import json, agent; "
                         "print(json.dumps(agent.identity_fingerprint()))", env)

    def test_same_config_same_hash_in_two_processes(self):
        first = self._identity()
        second = self._identity()
        self.assertEqual(first["identity_hash"], second["identity_hash"])
        self.assertEqual(first["sid_id"], "sid-abc")
        self.assertEqual(first["card_acting_hash"], "act-1234567890")
        self.assertEqual(first["memory_namespace"], "card/card-77")
        self.assertEqual(first["agent_pubkey"], pub(2))

    def test_changed_agent_config_changes_hash(self):
        base = self._identity()["identity_hash"]
        sid = self._identity({"HELIX_SID_ID": "sid-other"})["identity_hash"]
        card = self._identity({"HELIX_CARD_ID": "card-88"})["identity_hash"]
        self.assertNotEqual(base, sid)
        self.assertNotEqual(base, card)

    def test_transport_is_not_part_of_the_hash(self):
        dm = self._run("import json, agent; "
                       "print(json.dumps(agent.identity_fingerprint('nostr-dm')))")
        acp = self._run("import json, agent; "
                        "print(json.dumps(agent.identity_fingerprint('acp')))")
        self.assertEqual(dm["identity_hash"], acp["identity_hash"])
        self.assertEqual(dm["transport"], "nostr-dm")
        self.assertEqual(acp["transport"], "acp")

    def test_omitted_sid_id_is_empty_not_a_placeholder(self):
        # OMO contract (ee3e8ac): HELIX_SID_ID is omitted when the card has
        # no SID certificate, never written empty. An omitted variable must
        # read as "" (no card fallback, no "None"/whitespace), and the hash
        # stays stable and distinct from the SID-bearing config.
        absent = self._identity({"HELIX_SID_ID": None, "HELIX_CARD": "",
                                 "HELIX_CARD_ID": ""})
        self.assertEqual(absent["sid_id"], "")
        explicit_empty = self._identity({"HELIX_CARD": "", "HELIX_CARD_ID": "",
                                         "HELIX_SID_ID": ""})
        self.assertEqual(explicit_empty["sid_id"], "")
        self.assertEqual(absent["identity_hash"], explicit_empty["identity_hash"])
        self.assertNotEqual(absent["identity_hash"], self._identity()["identity_hash"])

    def test_identity_flag_is_the_shared_ops_surface(self):
        merged = dict(os.environ)
        for key in list(merged):
            if key.startswith("HELIX_") or key.startswith("NIPAE_"):
                merged.pop(key)
        merged.update(self.env)
        result = subprocess.run(
            [sys.executable, "agent.py", "--identity"], cwd=str(REPO_ROOT),
            env=merged, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        payload = json.loads(result.stdout)
        self.assertEqual(payload["identity_hash"], self._identity()["identity_hash"])


if __name__ == "__main__":
    unittest.main()
