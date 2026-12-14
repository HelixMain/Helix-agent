"""Live-socket auth-required relay harness (in-repo test server).

Proves over a real TCP/websocket socket on 127.0.0.1:
- AUTH accept: relay sends NIP-42 challenge, agent answers kind 22242,
  relay OKs it, agent subscribes (REQ) and processes until close.
- AUTH reject-stop: relay rejects AUTH; agent raises AuthRejectedError
  and reconnect_loop stops/alerts after the configured limit.
- Forged/tampered DM rejection: relay delivers a tampered kind-4 event;
  agent sends no reply.

Run: python -m unittest discover -s tests -v   (runtime venv python)
"""
import asyncio
import json
import os
import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

try:
    import minipae
    import websockets
    try:
        from websockets.asyncio.server import serve as _ws_serve
    except ImportError:  # pragma: no cover
        _ws_serve = websockets.serve
    try:
        from websockets.exceptions import ConnectionClosed
    except ImportError:  # pragma: no cover
        ConnectionClosed = Exception
except ImportError:
    minipae = None
    websockets = None
    _ws_serve = None
    ConnectionClosed = Exception

agent = None
_agent_import_error = None
if minipae is not None and websockets is not None:
    _sec1 = (1).to_bytes(32, "big")
    os.environ["HELIX_NSEC_HEX"] = _sec1.hex()
    os.environ["HELIX_PUBKEY_HEX"] = minipae.pubkey_from_secret(1).hex()
    _tmpdir = tempfile.mkdtemp(prefix="helix-relay-harness-")
    os.environ["HELIX_LOG_PATH"] = str(pathlib.Path(_tmpdir) / "helix-agent.log")
    os.environ["HELIX_DEDUP_PATH"] = str(pathlib.Path(_tmpdir) / "seen.json")
    os.environ["HELIX_CARD"] = ""
    try:
        import agent as _agent
        agent = _agent
    except Exception as exc:  # pragma: no cover
        _agent_import_error = exc


def sec(n):
    return n.to_bytes(32, "big")


def pub(n):
    return minipae.pubkey_from_secret(n).hex()


requires_agent = unittest.skipUnless(
    agent is not None, "agent/minipae/websockets unavailable: %s" % (_agent_import_error,))


def make_tampered_dm():
    enc = minipae.nip44_encrypt(
        "secret live tampered body",
        minipae.conversation_key(sec(2), bytes.fromhex(pub(1))),
    )
    ev = minipae.sign_event(4, enc, [["p", pub(1)]], sec(2))
    ev["content"] = "tampered-after-signing"
    return ev

class AuthRelayServer:
    """Minimal NIP-42 auth-required relay on a real local socket."""

    def __init__(self, mode):
        assert mode in {"accept", "reject", "tampered"}
        self.mode = mode
        self.connections = 0
        self.auth_events = []
        self.reqs = []
        self.reply = "not-yet"
        self.tampered_sent = False
        self._server = None
        self.port = None

    async def handler(self, ws):
        self.connections += 1
        await ws.send(json.dumps(["AUTH", "harness-challenge-%d" % self.connections]))
        msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        if isinstance(msg, list) and len(msg) > 1 and msg[0] == "AUTH":
            self.auth_events.append(msg[1])
        if self.mode == "reject":
            await ws.send(json.dumps(["OK", "auth", False]))
            return
        await ws.send(json.dumps(["OK", "auth", True]))
        req = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        self.reqs.append(req)
        if self.mode == "tampered":
            ev = make_tampered_dm()
            await ws.send(json.dumps(["EVENT", "helix-dm-sub", ev]))
            self.tampered_sent = True
            try:
                self.reply = json.loads(await asyncio.wait_for(ws.recv(), timeout=2))
            except asyncio.TimeoutError:
                self.reply = None
            return
        await ws.send(json.dumps(["EOSE"]))
        await ws.close()

    async def start(self):
        self._server = await _ws_serve(self.handler, "127.0.0.1", 0)
        sock = self._server.sockets[0]
        self.port = sock.getsockname()[1]
        return self

    async def stop(self):
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    @property
    def url(self):
        return "ws://127.0.0.1:%d" % self.port


@requires_agent
class RelayHarnessTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._orig_relay = agent.RELAY_WS
        agent._seen_event_ids.clear()
        agent._load_persisted_dedup()

    def tearDown(self):
        agent.RELAY_WS = self._orig_relay
        agent._seen_event_ids.clear()
        agent._load_persisted_dedup()

    async def test_auth_accept_subscribes_over_socket(self):
        server = await AuthRelayServer("accept").start()
        agent.RELAY_WS = server.url
        try:
            with self.assertRaises(ConnectionClosed):
                await agent.run_agent()
        finally:
            await server.stop()
        self.assertEqual(server.connections, 1)
        self.assertEqual(len(server.auth_events), 1)
        self.assertEqual(server.auth_events[0].get("kind"), 22242)
        self.assertEqual(server.auth_events[0].get("pubkey"), pub(1))
        self.assertEqual(len(server.reqs), 1)
        self.assertEqual(server.reqs[0][0], "REQ")
        self.assertIn(4, server.reqs[0][2]["kinds"])
        self.assertIn(1059, server.reqs[0][2]["kinds"])

    async def test_auth_reject_stops_after_limit_over_socket(self):
        server = await AuthRelayServer("reject").start()
        agent.RELAY_WS = server.url
        async def no_sleep(_seconds):
            pass
        try:
            with self.assertRaises(agent.AuthRejectedError):
                await agent.reconnect_loop(
                    agent.run_agent, max_attempts=10, auth_reject_limit=2,
                    initial_backoff=1, max_backoff=1, sleep=no_sleep)
        finally:
            await server.stop()
        self.assertEqual(server.connections, 2)
        self.assertEqual(len(server.auth_events), 2)

    async def test_tampered_dm_gets_no_reply_over_socket(self):
        server = await AuthRelayServer("tampered").start()
        agent.RELAY_WS = server.url
        try:
            with self.assertRaises(ConnectionClosed):
                await agent.run_agent()
        finally:
            await server.stop()
        self.assertTrue(server.tampered_sent)
        self.assertIsNone(server.reply)  # forged/tampered event: no reply sent
        self.assertEqual(len(server.auth_events), 1)


if __name__ == "__main__":
    unittest.main()
