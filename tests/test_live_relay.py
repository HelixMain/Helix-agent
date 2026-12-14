"""Live relay proof for agent-to-agent messaging (opt-in, network required).

The in-repo harness (`test_relay_harness.py`) proves the auth-required relay
path against a local socket. This module proves the *other half*: a real kind-4
agent message built by one identity, published to a PUBLIC relay, delivered
back to another identity over a real websocket, verified, opened and answered —
all through `agent_messaging` exactly as the DM door uses it.

It is skipped unless a relay is named explicitly:

    HELIX_LIVE_RELAY=wss://nos.lol python -m unittest discover -s tests -p "test_live_relay.py" -v

A relay that refuses, drops or never delivers is a failure, not a skip: the
point of opting in is an honest verdict. `HELIX_LIVE_DEBUG=1` prints every
frame, which is what a relay-side refusal usually needs to be understood.
"""
import asyncio
import json
import os
import pathlib
import sys
import time
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

try:
    import minipae
    import websockets
except ImportError:  # pragma: no cover - dependency guard
    minipae = None
    websockets = None

LIVE_RELAY = os.environ.get("HELIX_LIVE_RELAY", "").strip()
DEBUG = bool(os.environ.get("HELIX_LIVE_DEBUG"))

_live = unittest.skipUnless(
    LIVE_RELAY and minipae and websockets,
    "set HELIX_LIVE_RELAY=wss://relay to run the public-relay proof")

CONNECT_TIMEOUT = 20
DELIVERY_TIMEOUT = 45


def _keys(seed: int) -> tuple[bytes, str]:
    return seed.to_bytes(32, "big"), minipae.pubkey_from_secret(seed).hex()


class _Peer:
    """One websocket with a continuous reader, like the agent's own door.

    A relay drops a socket that is not being read, so reading happens in a
    background task from the moment the connection opens; the tests only wait
    on what the reader collected.
    """

    def __init__(self, ws, seckey: bytes, name: str):
        self.ws = ws
        self.seckey = seckey
        self.name = name
        self.events = []
        self.notices = []
        self.oks = {}          # event id -> (accepted, message)
        self.auth_seen = 0
        self.closed = None
        self._task = asyncio.ensure_future(self._read())

    async def _read(self):
        try:
            async for raw in self.ws:
                try:
                    msg = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(msg, list) or not msg:
                    continue
                if DEBUG:
                    print("  [%s] %s" % (self.name, str(msg)[:120]))
                if msg[0] == "AUTH":
                    self.auth_seen += 1
                    auth = minipae.build_auth_event(msg[1], LIVE_RELAY, self.seckey)
                    await self.ws.send(json.dumps(["AUTH", auth]))
                elif msg[0] == "EVENT" and len(msg) >= 3:
                    self.events.append(msg[2])
                elif msg[0] == "OK" and len(msg) >= 3:
                    self.oks[msg[1]] = (msg[2] is True,
                                        msg[3] if len(msg) > 3 else "")
                elif msg[0] in ("NOTICE", "CLOSED"):
                    self.notices.append(str(msg[1] if len(msg) > 1 else ""))
        except Exception as exc:
            self.closed = type(exc).__name__
            if DEBUG:
                print("  [%s] reader stopped: %s" % (self.name, exc))

    async def wait(self, predicate, timeout: float = DELIVERY_TIMEOUT,
                   what: str = "condition") -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            if self.closed:
                return bool(predicate())
            await asyncio.sleep(0.05)
        return bool(predicate())

    async def wait_ok(self, event_id: str, timeout: float = DELIVERY_TIMEOUT):
        await self.wait(lambda: event_id in self.oks, timeout, "relay OK")
        return self.oks.get(event_id, (False, "no OK from relay"))

    async def stop(self):
        self._task.cancel()
        try:
            await self._task
        except (asyncio.CancelledError, Exception):
            pass


async def _connect(seckey: bytes, name: str) -> _Peer:
    ws = await websockets.connect(LIVE_RELAY, open_timeout=CONNECT_TIMEOUT,
                                 ping_interval=20, max_size=1024 * 1024)
    peer = _Peer(ws, seckey, name)
    return peer


@_live
class LiveRelayAgentMessageTests(unittest.TestCase):
    def test_agent_message_round_trip_over_a_public_relay(self):
        asyncio.run(self._round_trip())

    async def _round_trip(self):
        import agent_messaging as messaging

        a_secret, a_pub = _keys(0xA11CE)
        b_secret, b_pub = _keys(0xB0B)
        since = int(time.time()) - 5
        conversation = messaging.conversation_id(a_pub, b_pub)
        text = "live relay proof %d" % since

        b_peer = await _connect(b_secret, "B")
        a_peer = await _connect(a_secret, "A")
        try:
            await b_peer.ws.send(json.dumps(["REQ", "helix-live-b", {
                "kinds": [4], "#p": [b_pub], "since": since, "limit": 10}]))
            await a_peer.ws.send(json.dumps(["REQ", "helix-live-a", {
                "kinds": [4], "#p": [a_pub], "since": since, "limit": 10}]))

            outbound = messaging.build_agent_message(
                b_pub, text, seckey=a_secret, sender_pubkey_hex=a_pub)
            await a_peer.ws.send(json.dumps(["EVENT", outbound]))

            accepted, note = await a_peer.wait_ok(outbound["id"])
            self.assertTrue(accepted, "relay %s refused the event: %s"
                            % (LIVE_RELAY, note))

            delivered = await b_peer.wait(
                lambda: any(e.get("id") == outbound["id"]
                            for e in b_peer.events), what="delivery to B")
            self.assertTrue(delivered, "relay %s never delivered to B "
                                       "(notices %s, closed %s)"
                            % (LIVE_RELAY, b_peer.notices, b_peer.closed))

            event = [e for e in b_peer.events if e.get("id") == outbound["id"]][0]
            # The exact reader the DM door uses: signature, recipient,
            # decryption, envelope, pair-scoped conversation id.
            envelope, reason = messaging.receive_agent_message(
                event, seckey=b_secret, self_pubkey_hex=b_pub)
            self.assertEqual(reason, "")
            self.assertEqual(envelope["text"], text)
            self.assertEqual(envelope["conversation"], conversation)
            self.assertEqual(envelope["sender"], a_pub)

            # The answer travels back the same way.
            reply = messaging.build_agent_message(
                a_pub, "ack from B", seckey=b_secret, sender_pubkey_hex=b_pub,
                conversation=conversation)
            await b_peer.ws.send(json.dumps(["EVENT", reply]))
            accepted, note = await b_peer.wait_ok(reply["id"])
            self.assertTrue(accepted, "relay %s refused the reply: %s"
                            % (LIVE_RELAY, note))

            back_arrived = await a_peer.wait(
                lambda: any(e.get("id") == reply["id"] for e in a_peer.events),
                what="reply delivery to A")
            self.assertTrue(back_arrived, "relay %s never delivered the reply "
                                          "to A (notices %s, closed %s)"
                            % (LIVE_RELAY, a_peer.notices, a_peer.closed))
            back = [e for e in a_peer.events if e.get("id") == reply["id"]][0]
            opened, reason = messaging.receive_agent_message(
                back, seckey=a_secret, self_pubkey_hex=a_pub)
            self.assertEqual(reason, "")
            self.assertEqual(opened["text"], "ack from B")
            self.assertEqual(opened["conversation"], conversation)
            self.assertEqual(opened["sender"], b_pub)
        finally:
            await a_peer.stop()
            await b_peer.stop()
            await a_peer.ws.close()
            await b_peer.ws.close()


if __name__ == "__main__":
    unittest.main()
