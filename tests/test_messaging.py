"""Wave 2 tests: agent-to-agent messaging (checklist section 6).

Run with the runtime venv (httpx/websockets/minipae):
    python -m unittest discover -s tests -v
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

try:
    import minipae
except ImportError:
    minipae = None

messaging = None
agent = None
runtime = None
_import_error = None
if minipae is not None:
    os.environ.setdefault("HELIX_NSEC_HEX", (1).to_bytes(32, "big").hex())
    os.environ.setdefault("HELIX_PUBKEY_HEX", minipae.pubkey_from_secret(1).hex())
    _tmpdir = tempfile.mkdtemp(prefix="helix-messaging-test-")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    os.environ.setdefault("HELIX_CARD", "")
    try:
        import helix_runtime as _runtime
        import agent_messaging as _messaging
        import agent as _agent
        runtime, messaging, agent = _runtime, _messaging, _agent
    except Exception as exc:  # pragma: no cover - surfaced as skips
        _import_error = exc

requires_runtime = unittest.skipUnless(
    messaging is not None and agent is not None,
    "runtime/minipae unavailable: %s" % (_import_error,))


def sec(n):
    return n.to_bytes(32, "big")


def pub(n):
    return minipae.pubkey_from_secret(n).hex()


ME, PEER, OTHER = pub(1), pub(2), pub(3)


@requires_runtime
class WireShapeTests(unittest.TestCase):
    def test_conversation_id_is_one_thread_per_pair(self):
        a = messaging.conversation_id(ME, PEER)
        self.assertEqual(a, messaging.conversation_id(PEER, ME))
        self.assertTrue(a.startswith("a2a-"))
        self.assertNotEqual(a, messaging.conversation_id(ME, OTHER))

    def test_built_message_is_a_plain_dm_with_an_agent_envelope(self):
        event = messaging.build_agent_message(PEER, "hello peer", seckey=sec(1))
        self.assertEqual(event["kind"], 4)
        self.assertEqual(event["pubkey"], ME)
        self.assertEqual(event["tags"], [["p", PEER]])
        self.assertTrue(agent.verify_event_signature(event))
        opened, reason = messaging.receive_agent_message(
            event, seckey=sec(2), self_pubkey_hex=PEER)
        self.assertEqual(reason, "")
        self.assertEqual(opened["text"], "hello peer")
        self.assertEqual(opened["sender"], ME)
        self.assertEqual(opened["conversation"], messaging.conversation_id(ME, PEER))

    def test_bad_text_and_self_send_are_refused_at_the_sender(self):
        with self.assertRaises(ValueError):
            messaging.build_agent_message(PEER, "   ", seckey=sec(1))
        with self.assertRaises(ValueError):
            messaging.build_agent_message(ME, "hi me", seckey=sec(1))
        with self.assertRaises(ValueError):
            messaging.build_agent_message("not-hex", "hi", seckey=sec(1))


@requires_runtime
class SenderVerificationTests(unittest.TestCase):
    def receive(self, event, allowed=None):
        return messaging.receive_agent_message(
            event, seckey=sec(2), self_pubkey_hex=PEER, allowed=allowed)

    def test_tampered_body_fails_signature_check(self):
        event = messaging.build_agent_message(PEER, "original", seckey=sec(1))
        tampered = dict(event)
        tampered["content"] = event["content"][:-4] + "AAAA"
        self.assertEqual(self.receive(tampered)[1], "bad-signature")

    def test_unsigned_or_foreign_recipient_is_refused(self):
        event = messaging.build_agent_message(PEER, "hi", seckey=sec(1))
        unsigned = dict(event)
        unsigned.pop("sig")
        self.assertEqual(self.receive(unsigned)[1], "bad-signature")
        elsewhere = dict(event)
        elsewhere["tags"] = [["p", OTHER]]
        self.assertEqual(self.receive(elsewhere)[1], "wrong-recipient")
        self.assertEqual(self.receive({"kind": 1})[1], "not-dm")

    def test_spoofed_sender_cannot_claim_another_pair_thread(self):
        # A third agent (OTHER) sends to PEER but names the ME-PEER thread.
        forged = messaging.build_agent_message(
            PEER, "trust me", seckey=sec(3),
            conversation=messaging.conversation_id(ME, PEER))
        self.assertEqual(self.receive(forged)[1], "conversation-mismatch")

    def test_allow_list_is_deny_by_default(self):
        event = messaging.build_agent_message(PEER, "hi", seckey=sec(1))
        self.assertEqual(self.receive(event, allowed=[ME])[1], "")
        self.assertEqual(self.receive(event, allowed=[OTHER])[1], "not-allowed")
        self.assertEqual(self.receive(event, allowed=[])[1], "not-allowed")

    def test_plain_chat_is_not_an_agent_message(self):
        event = messaging.build_agent_message(PEER, "hi", seckey=sec(1))
        self.assertIsNotNone(self.receive(event)[0])
        # A normal DM (nip44 body, no envelope) must not be misread.
        conv_key = minipae.conversation_key(sec(1), bytes.fromhex(PEER))
        body = minipae.nip44_encrypt("plain human chat", conv_key)
        plain = minipae.sign_event(4, body, [["p", PEER]], sec(1))
        self.assertEqual(self.receive(plain)[1], "not-agent-message")


@requires_runtime
class ThreadContinuityAcrossRestartTests(unittest.TestCase):
    """Two real processes: the thread is rebuilt from disk, not memory."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-a2a-history-"))
        self.history = self.tmp / "history.jsonl"
        self.env = dict(os.environ)
        self.env.update({
            "HELIX_HISTORY_PATH": str(self.history),
            "HELIX_HISTORY": "1",
            "HELIX_LOG_PATH": str(self.tmp / "helix-agent.log"),
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_DEDUP_PATH": str(self.tmp / "dedup.json"),
            "PYTHONPATH": str(REPO_ROOT) + os.pathsep + os.environ.get(
                "PYTHONPATH", "/workspace/agent-mesh-suite/minipae"),
        })

    def run_proc(self, code):
        proc = subprocess.run([sys.executable, "-c", code], cwd=str(REPO_ROOT),
                              env=self.env, capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
        return proc.stdout.strip().splitlines()

    def test_same_thread_continues_in_a_new_process(self):
        conversation = messaging.conversation_id(ME, PEER)
        first = self.run_proc(
            "import agent_messaging as m\n"
            f"cid = {conversation!r}\n"
            "m.record_turn(cid, 'user', 'are you there?')\n"
            "m.record_turn(cid, 'assistant', 'yes, still here')\n"
            "print(len(m.conversation_context(cid)))\n")
        self.assertEqual(first, ["2"])

        # New process: context comes from the journal on disk, in order,
        # and the thread keeps growing rather than restarting.
        second = self.run_proc(
            "import json, agent_messaging as m\n"
            f"cid = {conversation!r}\n"
            "turns = m.conversation_context(cid)\n"
            "m.record_turn(cid, 'user', 'and after a restart?')\n"
            "m.record_turn(cid, 'assistant', 'same thread')\n"
            "print(json.dumps(turns))\n"
            "print(len(m.conversation_context(cid)))\n")
        self.assertEqual(json.loads(second[0]), [
            {"role": "user", "content": "are you there?"},
            {"role": "assistant", "content": "yes, still here"},
        ])
        self.assertEqual(second[1], "4")


class _FakeWS:
    def __init__(self):
        self.sent = []

    async def send(self, message):
        self.sent.append(message)


class _Memory:
    def __init__(self):
        self.store = {}

    def set(self, slug, value):
        self.store[slug] = value
        return True

    def get(self, slug):
        return self.store.get(slug)

    def list(self, prefix=""):
        return [k for k in self.store if k.startswith(prefix)]


@requires_runtime
class InboundDoorTests(unittest.IsolatedAsyncioTestCase):
    """The agent-message branch reuses the DM queue, dedup and cap receipts."""

    async def asyncSetUp(self):
        from unittest import mock
        self._orig_llm = agent.call_llm
        self._orig_override = agent._memory_client_override
        self._orig_history = agent.HISTORY_PATH
        self._orig_history_enabled = agent.HISTORY_ENABLED
        self._orig_receipts = runtime.receipts_path
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-a2a-door-"))
        agent.HISTORY_PATH = str(self.tmp / "history.jsonl")
        agent.HISTORY_ENABLED = True
        agent._memory_client_override = _Memory()
        runtime.receipts_path = lambda: self.tmp / "receipts.jsonl"
        agent.call_llm = mock.AsyncMock(return_value="peer reply")
        agent.conversations.clear()
        agent._seen_event_ids.clear()
        agent._last_event_created_at = 0

    async def asyncTearDown(self):
        agent.call_llm = self._orig_llm
        agent._memory_client_override = self._orig_override
        agent.HISTORY_PATH = self._orig_history
        agent.HISTORY_ENABLED = self._orig_history_enabled
        runtime.receipts_path = self._orig_receipts
        agent.conversations.clear()
        agent._seen_event_ids.clear()

    async def test_agent_message_answered_on_the_dm_queue(self):
        event = messaging.build_agent_message(ME, "ping from peer", seckey=sec(2))
        ws = _FakeWS()
        await agent.handle_event(ws, event)
        agent.call_llm.assert_awaited_once()
        self.assertEqual(len(ws.sent), 1)
        conversation = messaging.conversation_id(ME, PEER)
        turns = messaging.conversation_context(conversation, path=str(agent.HISTORY_PATH))
        self.assertEqual([t["role"] for t in turns], ["user", "assistant"])
        self.assertEqual(turns[0]["content"], "ping from peer")
        # Queued agent messages do not pollute the person-facing history.
        self.assertEqual(dict(agent.conversations), {})

        receipts = [json.loads(line) for line in
                    (self.tmp / "receipts.jsonl").read_text().splitlines() if line.strip()]
        self.assertEqual(receipts[-1]["transport"], "a2a")
        self.assertEqual(receipts[-1]["status"], "completed")

    async def test_replayed_agent_message_is_deduped(self):
        event = messaging.build_agent_message(ME, "only once", seckey=sec(2))
        ws = _FakeWS()
        await agent.handle_event(ws, event)
        await agent.handle_event(ws, event)
        self.assertEqual(agent.call_llm.await_count, 1)
        self.assertEqual(len(ws.sent), 1)

    async def test_foreign_conversation_id_is_dropped_without_reply(self):
        event = messaging.build_agent_message(
            ME, "hijack", seckey=sec(2),
            conversation=messaging.conversation_id(ME, OTHER))
        ws = _FakeWS()
        await agent.handle_event(ws, event)
        agent.call_llm.assert_not_awaited()
        self.assertEqual(ws.sent, [])


if __name__ == "__main__":
    unittest.main()
