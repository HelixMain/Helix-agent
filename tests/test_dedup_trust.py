"""Wave 7 security: unauthenticated input must not steer the dedup store.

The dedup store is a replay guard: once an event id has been processed, a
second delivery of it is dropped. It used to be written *before* any signature
check, so anyone who can publish to the relay (no keys needed) could fill it
with forged ids, evict the genuine ones, and have a replayed authentic event
accepted again inside the TTL.

The rule the fix enforces: only an authenticated event may change the guard
that matters; forged traffic may be remembered in memory for a while, but it
never evicts a verified id and it is never persisted.
"""
import asyncio
import json
import os
import pathlib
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

agent = None
_import_error = None
if minipae is not None:
    _tmpdir = tempfile.mkdtemp(prefix="helix-dedup-test-")
    # The agent needs an identity at import; seed the same one the suite uses.
    os.environ.setdefault("HELIX_NSEC_HEX", (1).to_bytes(32, "big").hex())
    os.environ.setdefault("HELIX_PUBKEY_HEX", minipae.pubkey_from_secret(1).hex())
    os.environ.setdefault("HELIX_CARD", "")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    try:
        import agent as _agent
        agent = _agent
    except Exception as exc:  # pragma: no cover - surfaced as skips
        _import_error = exc

requires_agent = unittest.skipUnless(
    agent is not None, "agent/minipae unavailable: %s" % (_import_error,))


class FakeWS:
    def __init__(self):
        self.sent = []

    async def send(self, message):
        self.sent.append(message)


def _forged(event_id: str, kind: int = 4) -> dict:
    """A syntactically valid event with a signature that cannot verify."""
    return {
        "id": event_id,
        "pubkey": "ab" * 32,
        "created_at": int(time.time()),
        "kind": kind,
        "tags": [["p", agent.PUB_HEX]],
        "content": "not-really-encrypted",
        "sig": "cd" * 64,
    }


def _authentic(text="hello", sender_n=2) -> dict:
    enc = minipae.nip44_encrypt(
        text, minipae.conversation_key(sender_n.to_bytes(32, "big"),
                                       bytes.fromhex(agent.PUB_HEX)))
    return minipae.sign_event(4, enc, [["p", agent.PUB_HEX]],
                              sender_n.to_bytes(32, "big"))


@requires_agent
class DedupTrustTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-dedup-state-"))
        self.dedup_path = self.tmp / "dedup.json"
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_DEDUP_PATH": str(self.dedup_path),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

        self._orig = (agent._seen_event_ids.copy(), dict(agent._unverified_ids))
        agent._seen_event_ids.clear()
        agent._unverified_ids.clear()
        self._orig_path = agent.DEDUP_PATH
        agent.DEDUP_PATH = str(self.dedup_path)
        self._orig_llm = agent.call_llm
        agent.call_llm = mock.AsyncMock(return_value="ok")

    def tearDown(self):
        agent._seen_event_ids.clear()
        agent._seen_event_ids.update(self._orig[0])
        agent._unverified_ids.clear()
        agent._unverified_ids.update(self._orig[1])
        agent.DEDUP_PATH = self._orig_path
        agent.call_llm = self._orig_llm

    def persisted_ids(self) -> dict:
        if not self.dedup_path.exists():
            return {}
        return json.loads(self.dedup_path.read_text())

    async def process(self, event):
        await agent.handle_event(FakeWS(), event)

    async def test_a_forged_event_is_not_persisted(self):
        await self.process(_forged("f" * 64))
        self.assertEqual(self.persisted_ids(), {},
                         "a forged event wrote itself into the replay guard")

    async def test_a_forged_event_cannot_evict_a_verified_id(self):
        authentic = _authentic()
        await self.process(authentic)
        self.assertIn(agent._dedup_digest(authentic["id"]),
                      self.persisted_ids())

        # A stranger fills the store with garbage, one id at a time.
        for index in range(agent.DEDUP_MAX_EVENTS + 50):
            await self.process(_forged("%064x" % index))

        digest = agent._dedup_digest(authentic["id"])
        self.assertIn(digest, self.persisted_ids(),
                      "forged traffic evicted a verified event id")
        # And the replay is still refused.
        ws = FakeWS()
        await agent.handle_event(ws, authentic)
        self.assertEqual(ws.sent, [], "a replayed authentic event was accepted")

    async def test_forged_traffic_is_still_remembered_in_memory(self):
        forged = _forged("e" * 64)
        await self.process(forged)
        # Cheap spam suppression stays, but only in memory.
        self.assertIn(agent._dedup_digest(forged["id"]), agent._unverified_ids)
        self.assertEqual(self.persisted_ids(), {})

    async def test_an_authentic_event_is_recorded_once(self):
        authentic = _authentic("recorded")
        await self.process(authentic)
        digest = agent._dedup_digest(authentic["id"])
        self.assertIn(digest, self.persisted_ids())

    async def test_the_memory_only_store_is_bounded(self):
        for index in range(agent.DEDUP_MAX_EVENTS + 25):
            await self.process(_forged("%064x" % (index + 10_000)))
        self.assertLessEqual(len(agent._unverified_ids), agent.DEDUP_MAX_EVENTS)

    async def test_an_authenticated_event_is_not_treated_as_forged_spam(self):
        # The same event is delivered twice: the second is a duplicate, not a
        # fresh task, and it must not double-reply.
        authentic = _authentic("twice")
        first, second = FakeWS(), FakeWS()
        await agent.handle_event(first, authentic)
        await agent.handle_event(second, authentic)
        self.assertEqual(len(first.sent), 1)
        self.assertEqual(second.sent, [])


if __name__ == "__main__":
    unittest.main()
