"""Minimal smoke tests for helix-agent.

Run with the runtime venv that provides httpx/websockets/minipae:
    python -m unittest discover -s tests -v
The compile/source checks also pass on a bare python3.
"""
import hashlib, json, os, pathlib, sys, tempfile, unittest
from unittest.mock import AsyncMock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
try:
    import minipae
except ImportError:
    minipae = None

agent = None
_agent_import_error = None
if minipae is not None:
    _sec1 = (1).to_bytes(32, "big")
    os.environ.setdefault("HELIX_NSEC_HEX", _sec1.hex())
    os.environ.setdefault("HELIX_PUBKEY_HEX", minipae.pubkey_from_secret(1).hex())
    _tmpdir = tempfile.mkdtemp(prefix="helix-agent-test-")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    os.environ.setdefault("HELIX_CARD", "")
    try:
        import agent as _agent
        agent = _agent
    except Exception as exc:
        _agent_import_error = exc

def sec(n):
    return n.to_bytes(32, "big")

def pub(n):
    return minipae.pubkey_from_secret(n).hex()

requires_agent = unittest.skipUnless(agent is not None, "agent/minipae unavailable: %s" % (_agent_import_error,))

class CompileSmokeTests(unittest.TestCase):
    def test_agent_compiles_and_has_no_keyword_voice_path(self):
        source = (REPO_ROOT / "agent.py").read_text()
        compile(source, "agent.py", "exec")
        self.assertNotIn("is_voice_offer", source)
        self.assertIn("def verify_event_signature", source)
        self.assertIn("def parse_call_signal", source)
        self.assertIn("def build_dm_filter", source)

@requires_agent
class BusinessCardTests(unittest.TestCase):
    def test_no_card_falls_back_to_base_prompt(self):
        self.assertEqual(agent.compile_system_prompt(None), agent.BASE_SYSTEM_PROMPT)
        self.assertIsNone(agent.load_business_card(""))

    def test_json_card_and_prompt_grounding(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "card.json"
            path.write_text(json.dumps({
                "format": "business-card/0.1",
                "identity": {"name": "JsonCo", "elevator_pitch": "JSON widgets"},
            }))
            card = agent.load_business_card(str(path))
            prompt = agent.compile_system_prompt(card)
            self.assertIn("Business: JsonCo", prompt)
            self.assertIn("About: JSON widgets", prompt)

    def test_markdown_card_anchors_and_voice(self):
        dont = "Don" + "'" + "t"
        lines = [
            "---",
            "format: business-card/0.2",
            "name: Acme",
            "---",
            "# Acme",
            '<!-- machine:identity_value@0.2 {"key": "name", "text": "Acme"} -->',
            '<!-- machine:identity_value@0.2 {"key": "elevator_pitch", "text": "Widgets"} -->',
            '<!-- machine:offering@0.2 {"name": "Widget"} -->',
            "## Voice",
            "- **Tone**: Warm, Short",
            "- **%s**: hype" % dont,
            "",
        ]
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "CARD.md"
            path.write_text("\n".join(lines))
            card = agent.load_business_card(str(path))
            self.assertEqual(card["identity"], {"name": "Acme", "elevator_pitch": "Widgets"})
            self.assertEqual(card["offerings"], [{"name": "Widget"}])
            self.assertEqual(card["voice"]["tone"], ["Warm", "Short"])
            self.assertEqual(card["voice"]["donts"], "hype")
            prompt = agent.compile_system_prompt(card)
            self.assertIn("Business: Acme", prompt)
            self.assertIn("Avoid:", prompt)

def make_kind4(text, sender_n=2):
    enc = minipae.nip44_encrypt(text, minipae.conversation_key(sec(sender_n), bytes.fromhex(pub(1))))
    return minipae.sign_event(4, enc, [["p", pub(1)]], sec(sender_n))

def make_giftwrap(sender_n, rumour_pub_n, text="wrapped hi", eph_n=9):
    rumour = {"kind": 14, "pubkey": pub(rumour_pub_n), "created_at": 1700000000,
              "tags": [["p", pub(1)]], "content": text}
    seal_content = minipae.nip44_encrypt(json.dumps(rumour), minipae.conversation_key(sec(sender_n), bytes.fromhex(pub(1))))
    seal = minipae.sign_event(13, seal_content, [["p", pub(1)]], sec(sender_n))
    wrap_content = minipae.nip44_encrypt(json.dumps(seal), minipae.conversation_key(sec(eph_n), bytes.fromhex(pub(1))))
    return minipae.sign_event(1059, wrap_content, [["p", pub(1)]], sec(eph_n))

@requires_agent
class AuthenticatedDmTests(unittest.TestCase):
    def test_kind4_signature_verifies_and_decrypts(self):
        ev = make_kind4("hello")
        self.assertTrue(agent.verify_event_signature(ev))
        self.assertEqual(agent.decrypt_dm(ev), (pub(2), "hello"))

    def test_tampered_kind4_fails_closed(self):
        ev = make_kind4("hello")
        ev["content"] = "tampered"
        self.assertFalse(agent.verify_event_signature(ev))
        self.assertEqual(agent.decrypt_dm(ev), (pub(2), None))

    def test_missing_signature_fails(self):
        ev = make_kind4("hello")
        del ev["sig"]
        self.assertFalse(agent.verify_event_signature(ev))

    def test_giftwrap_matching_seal_and_rumour_sender(self):
        ev = make_giftwrap(3, 3)
        self.assertEqual(agent.decrypt_dm(ev), (pub(3), "wrapped hi"))

    def test_giftwrap_rumour_sender_mismatch_rejected(self):
        ev = make_giftwrap(3, 4)
        sender, plaintext = agent.decrypt_dm(ev)
        self.assertIsNone(plaintext)

@requires_agent
class CallSignallingTests(unittest.TestCase):
    def test_plain_chat_mentioning_voice_is_not_signalling(self):
        self.assertIsNone(agent.parse_call_signal("please call me for a voice call"))
        self.assertIsNone(agent.parse_call_signal("webrtc voip offer sdp"))

    def test_structured_json_signalling_contract_offer(self):
        signal = agent.parse_call_signal(json.dumps({"type": "offer", "call_id": "0123456789abcdef", "sdp": "v=0"}))
        self.assertEqual(signal, {"type": "offer", "call_id": "0123456789abcdef", "sdp": "v=0"})

    def test_contract_ice_and_hangup_shapes(self):
        ice = agent.parse_call_signal(json.dumps({"type": "ice", "call_id": "0123456789abcdef", "candidate": {"candidate": "c", "sdpMid": "0", "sdpMLineIndex": 0}}))
        self.assertEqual(ice["candidate"]["sdpMid"], "0")
        hangup = agent.parse_call_signal(json.dumps({"type": "hangup", "call_id": "0123456789abcdef", "reason": "busy"}))
        self.assertEqual(hangup, {"type": "hangup", "call_id": "0123456789abcdef", "reason": "busy"})

    def test_bad_call_id_and_nested_sdp_rejected(self):
        self.assertIsNone(agent.parse_call_signal(json.dumps({"type": "offer", "call_id": "short", "sdp": "v=0"})))
        self.assertIsNone(agent.parse_call_signal(json.dumps({"type": "offer", "call_id": "0123456789abcdef", "sdp": {"nested": 1}})))

    def test_tags_alone_are_not_signalling(self):
        # Contract: sole p tag, no d-tag; tags carry no signalling meaning.
        self.assertIsNone(agent.parse_call_signal("", [["t", "call"], ["call_id", "0123456789abcdef"]]))

    def test_handle_call_signal_reports_voice_inactive(self):
        orig = agent.is_agent_voice_active
        agent.is_agent_voice_active = lambda: False
        try:
            reply = agent.handle_call_signal(pub(2), {"type": "offer", "call_id": "0123456789abcdef", "sdp": ""})
        finally:
            agent.is_agent_voice_active = orig
        self.assertIn("Call signalling received", reply)
        self.assertIn("type=offer", reply)
        self.assertIn("call_id=0123456789abcdef", reply)
        self.assertIn("not active", reply)

    def test_dm_filter_includes_configured_call_kinds(self):
        # Deployment value: 1059 (gift-wrap call signalling) is always set.
        self.assertIn(1059, agent.CALL_SIGNAL_KINDS)
        orig = agent.CALL_SIGNAL_KINDS
        agent.CALL_SIGNAL_KINDS = frozenset({1059, 24133})
        try:
            kinds = agent.build_dm_filter(123)["kinds"]
        finally:
            agent.CALL_SIGNAL_KINDS = orig
        self.assertEqual(kinds[:2], [4, 1059])
        self.assertEqual(len(kinds), len(set(kinds)))  # 1059 appears once
        self.assertIn(24133, kinds)

class FakeMemoryClient:
    """Offline stand-in for minipae.NipaeClient set/get/list by slug."""
    def __init__(self, fail=False):
        self.store = {}
        self.fail = fail
    def set(self, slug, value):
        if self.fail:
            raise RuntimeError("fake memory backend down")
        self.store[slug] = value
        return True
    def get(self, slug):
        return self.store.get(slug)
    def list(self, prefix=None):
        return {k: v for k, v in self.store.items() if prefix is None or k.startswith(prefix)}

@requires_agent
class ConversationMemoryTests(unittest.TestCase):
    def setUp(self):
        self._orig_override = agent._memory_client_override
        self._orig_ns = agent.MEMORY_NAMESPACE
        self._orig_card_id = agent.MEMORY_CARD_ID
        self._orig_ns_env = agent._MEMORY_NAMESPACE_ENV
        self._orig_enabled = agent.MEMORY_ENABLED
        self._orig_history = agent.HISTORY_PATH
        self._orig_history_enabled = agent.HISTORY_ENABLED
        agent.HISTORY_PATH = str(pathlib.Path(tempfile.mkdtemp(prefix="helix-history-")) / "history.jsonl")
        agent.HISTORY_ENABLED = False  # keep the shared suite free of journal cross-talk
        self.fake = FakeMemoryClient()
        agent._memory_client_override = self.fake
        agent._MEMORY_NAMESPACE_ENV = ""
        agent.MEMORY_CARD_ID = "test-a"
        agent.MEMORY_NAMESPACE = agent.memory_namespace_for("test-a")
        agent.MEMORY_ENABLED = True
        agent.conversations.clear()

    def tearDown(self):
        agent._memory_client_override = self._orig_override
        agent.MEMORY_NAMESPACE = self._orig_ns
        agent.MEMORY_CARD_ID = self._orig_card_id
        agent._MEMORY_NAMESPACE_ENV = self._orig_ns_env
        agent.MEMORY_ENABLED = self._orig_enabled
        agent.HISTORY_PATH = self._orig_history
        agent.HISTORY_ENABLED = self._orig_history_enabled
        agent.conversations.clear()

    def test_slug_uses_contract_card_namespace(self):
        # OMO d04ecb3 contract: mem/card/<card_id>/conversations/<sender>
        self.assertEqual(agent.memory_namespace_for("test-a"), "card/test-a")
        self.assertEqual(agent.conversation_slug(pub(2)), "mem/card/test-a/conversations/" + pub(2))
        self.assertEqual(agent.MEMORY_NAMESPACE, "card/test-a")

    def test_derive_card_id_precedence(self):
        import unittest.mock as mock
        with mock.patch.dict(os.environ, {"HELIX_CARD_ID": "envcard"}):
            self.assertEqual(agent._derive_card_id({"card_id": "fromcard"}), "envcard")
        with mock.patch.dict(os.environ, {"HELIX_CARD_ID": ""}):
            self.assertEqual(agent._derive_card_id({"card_id": "fromcard"}), "fromcard")
            self.assertEqual(agent._derive_card_id({"identity": {"id": "id9"}}), "id9")
            self.assertEqual(agent._derive_card_id({}), "helix-agent")

    def test_read_back_after_ram_clear_same_history(self):
        # Text surface stores; a later recall (e.g. voice surface, or
        # after restart) reads the same persisted history with RAM empty.
        agent.store_turn(pub(2), "user", "hello from text")
        agent.store_turn(pub(2), "assistant", "hi")
        self.assertIn(agent.conversation_slug(pub(2)), self.fake.store)
        agent.conversations.clear()
        ctx = agent.get_context(pub(2))
        self.assertEqual(ctx, [{"role": "user", "content": "hello from text"}, {"role": "assistant", "content": "hi"}])

    def test_cross_namespace_isolation(self):
        agent.store_turn(pub(2), "user", "only-in-namespace-a")
        agent.conversations.clear()
        agent.MEMORY_CARD_ID = "test-b"
        agent.MEMORY_NAMESPACE = agent.memory_namespace_for("test-b")
        self.assertEqual(agent.get_context(pub(2)), [])
        agent.store_turn(pub(2), "user", "only-in-namespace-b")
        agent.conversations.clear()
        self.assertEqual([t["content"] for t in agent.get_context(pub(2))], ["only-in-namespace-b"])
        agent.MEMORY_CARD_ID = "test-a"
        agent.MEMORY_NAMESPACE = agent.memory_namespace_for("test-a")
        agent.conversations.clear()
        self.assertEqual([t["content"] for t in agent.get_context(pub(2))], ["only-in-namespace-a"])
        # Slugs really are namespaced apart in the shared store.
        self.assertEqual(len(self.fake.store), 2)

    def test_memory_disabled_uses_ram_only(self):
        agent.MEMORY_ENABLED = False
        agent.store_turn(pub(2), "user", "ram only")
        self.assertEqual(self.fake.store, {})
        self.assertEqual(agent.get_context(pub(2)), [{"role": "user", "content": "ram only"}])

    def test_backend_failure_falls_back_to_ram(self):
        agent._memory_client_override = FakeMemoryClient(fail=True)
        agent.store_turn(pub(2), "user", "still kept in ram")  # must not raise
        self.assertEqual(agent.get_context(pub(2)), [{"role": "user", "content": "still kept in ram"}])

class FakeWS:
    def __init__(self):
        self.sent = []
    async def send(self, message):
        self.sent.append(message)

@requires_agent
class HandleEventTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._orig_llm = agent.call_llm
        self._orig_voice = agent.is_agent_voice_active
        self._orig_kinds = agent.CALL_SIGNAL_KINDS
        self._orig_override = agent._memory_client_override
        self._orig_ns = agent.MEMORY_NAMESPACE
        self._orig_card_id = agent.MEMORY_CARD_ID
        self._orig_ns_env = agent._MEMORY_NAMESPACE_ENV
        self._orig_enabled = agent.MEMORY_ENABLED
        self._orig_history = agent.HISTORY_PATH
        self._orig_history_enabled = agent.HISTORY_ENABLED
        agent.HISTORY_PATH = str(pathlib.Path(tempfile.mkdtemp(prefix="helix-history-")) / "history.jsonl")
        agent.HISTORY_ENABLED = False  # offline, no journal cross-talk
        agent._memory_client_override = FakeMemoryClient()  # offline, no relay/network
        agent._MEMORY_NAMESPACE_ENV = ""
        agent.MEMORY_CARD_ID = "test-a"
        agent.MEMORY_NAMESPACE = agent.memory_namespace_for("test-a")
        agent.MEMORY_ENABLED = True
        agent.call_llm = AsyncMock(return_value="llm reply")
        agent.is_agent_voice_active = lambda: False
        agent.conversations.clear()
        agent._seen_event_ids.clear()
        agent._load_persisted_dedup()
        agent._last_event_created_at = 0

    def tearDown(self):
        agent.call_llm = self._orig_llm
        agent.is_agent_voice_active = self._orig_voice
        agent.CALL_SIGNAL_KINDS = self._orig_kinds
        agent._memory_client_override = self._orig_override
        agent.MEMORY_NAMESPACE = self._orig_ns
        agent.MEMORY_CARD_ID = self._orig_card_id
        agent._MEMORY_NAMESPACE_ENV = self._orig_ns_env
        agent.MEMORY_ENABLED = self._orig_enabled
        agent.HISTORY_PATH = self._orig_history
        agent.HISTORY_ENABLED = self._orig_history_enabled
        agent.conversations.clear()
        agent._seen_event_ids.clear()
        agent._last_event_created_at = 0

    async def test_voice_mention_in_chat_goes_to_llm(self):
        ws = FakeWS()
        await agent.handle_event(ws, make_kind4("please call me for a voice call"))
        agent.call_llm.assert_awaited_once()
        self.assertEqual(len(ws.sent), 1)
        self.assertIn(pub(2), agent.conversations)

    async def test_structured_signal_in_dm_skips_llm_and_chat_store(self):
        ws = FakeWS()
        text = json.dumps({"type": "offer", "call_id": "0123456789abcdef", "sdp": "v=0"})
        await agent.handle_event(ws, make_kind4(text))
        agent.call_llm.assert_not_awaited()
        self.assertEqual(len(ws.sent), 1)
        self.assertEqual(dict(agent.conversations), {})

    async def test_separate_call_kind_routed_and_authenticated(self):
        agent.CALL_SIGNAL_KINDS = frozenset({24133})
        ws = FakeWS()
        ev = minipae.sign_event(24133, json.dumps({"type": "offer", "call_id": "0123456789abcdef", "sdp": "v=0"}), [["p", pub(1)]], sec(5))
        await agent.handle_event(ws, ev)
        self.assertEqual(len(ws.sent), 1)
        agent.call_llm.assert_not_awaited()

        tampered = dict(ev)
        tampered["content"] = json.dumps({"type": "offer", "call_id": "0123456789abcdef", "sdp": "evil"})
        ws2 = FakeWS()
        await agent.handle_event(ws2, tampered)
        self.assertEqual(len(ws2.sent), 0)

    async def test_giftwrap_offer_is_signalling_but_giftwrap_chat_is_chat(self):
        # Contract path: outer 1059 -> authenticated decrypt -> inner JSON offer.
        offer = json.dumps({"type": "offer", "call_id": "fedcba9876543210", "sdp": "v=0"})
        ws = FakeWS()
        await agent.handle_event(ws, make_giftwrap(3, 3, text=offer))
        agent.call_llm.assert_not_awaited()
        self.assertEqual(len(ws.sent), 1)
        self.assertEqual(dict(agent.conversations), {})
        # Same outer kind with plain inner text stays ordinary DM chat.
        ws2 = FakeWS()
        await agent.handle_event(ws2, make_giftwrap(3, 3, text="hello there"))
        agent.call_llm.assert_awaited_once()
        self.assertEqual(len(ws2.sent), 1)

    async def test_duplicate_delivery_suppressed(self):
        ws = FakeWS()
        ev = make_kind4("hello once")
        await agent.handle_event(ws, ev)
        await agent.handle_event(ws, ev)
        agent.call_llm.assert_awaited_once()
        self.assertEqual(len(ws.sent), 1)

    async def test_stale_event_gets_no_reply(self):
        ws = FakeWS()
        ev = make_kind4("hello")
        ev["created_at"] -= 7200
        await agent.handle_event(ws, ev)
        self.assertEqual(len(ws.sent), 0)
        agent.call_llm.assert_not_awaited()

    async def test_no_dm_bodies_in_logs(self):
        ws = FakeWS()
        user_secret = "USERSECRET-do-not-log-123"
        reply_secret = "REPLYSECRET-do-not-log-456"
        agent.call_llm = AsyncMock(return_value=reply_secret)
        with self.assertLogs("helix-agent", level="INFO") as captured:
            await agent.handle_event(ws, make_kind4(user_secret))
        output = "\n".join(captured.output)
        self.assertNotIn(user_secret, output)
        self.assertNotIn(reply_secret, output)
        self.assertEqual(len(ws.sent), 1)

    async def test_tampered_dm_gets_no_reply(self):
        ws = FakeWS()
        ev = make_kind4("hello")
        ev["content"] = "tampered"
        await agent.handle_event(ws, ev)
        self.assertEqual(len(ws.sent), 0)
        agent.call_llm.assert_not_awaited()

class _FakeClock:
    def __init__(self):
        self.t = 1000.0
    def __call__(self):
        return self.t

class _AsyncCM:
    def __init__(self, value):
        self.value = value
    async def __aenter__(self):
        return self.value
    async def __aexit__(self, *exc):
        return False

class _FakeRelayWS:
    def __init__(self, messages):
        self.messages = list(messages)
        self.sent = []
    async def recv(self):
        return self.messages.pop(0)
    async def send(self, message):
        self.sent.append(message)
    async def ping(self):
        return None

@requires_agent
class HardeningTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._orig_seen_max = agent.DEDUP_MAX_EVENTS
        self._orig_dedup_path = agent.DEDUP_PATH
        agent.DEDUP_PATH = str(pathlib.Path(tempfile.mkdtemp(prefix="helix-dedup-test-")) / "seen.json")
        agent._seen_event_ids.clear()
        agent._load_persisted_dedup()
        agent._last_event_created_at = 0

    def tearDown(self):
        agent.DEDUP_MAX_EVENTS = self._orig_seen_max
        agent.DEDUP_PATH = self._orig_dedup_path
        agent._seen_event_ids.clear()
        agent._load_persisted_dedup()
        agent._last_event_created_at = 0

    def test_persisted_dedup_survives_simulated_restart(self):
        raw_id = "restart-replay-event-42"
        self.assertFalse(agent._is_duplicate_event(raw_id))
        # Unauthenticated ids stay in memory only (Wave 7): forged traffic
        # must not be able to evict a verified id, so nothing is persisted
        # until the event has actually been authenticated.
        self.assertFalse(pathlib.Path(agent.DEDUP_PATH).exists())
        agent._mark_event_authenticated(raw_id)
        file_text = pathlib.Path(agent.DEDUP_PATH).read_text()
        self.assertNotIn(raw_id, file_text)  # hashed IDs only, never raw IDs/bodies
        self.assertIn(hashlib.sha256(raw_id.encode()).hexdigest(), file_text)
        # Simulated restart: RAM dedup state lost, reload from disk only.
        agent._seen_event_ids.clear()
        self.assertEqual(agent._load_persisted_dedup(), 1)
        self.assertTrue(agent._is_duplicate_event(raw_id))

    async def test_auth_rejection_stops_after_limit(self):
        calls = []
        delays = []
        async def runner():
            calls.append(1)
            raise agent.AuthRejectedError("bad keys")
        async def fake_sleep(s):
            delays.append(s)
        with self.assertRaises(agent.AuthRejectedError):
            await agent.reconnect_loop(runner, max_attempts=10, auth_reject_limit=3,
                                       initial_backoff=5, max_backoff=120,
                                       sleep=fake_sleep, monotonic=_FakeClock())
        self.assertEqual(len(calls), 3)
        self.assertEqual(delays, [5, 10])

    async def test_bounded_retry_gives_up_with_bounded_backoff(self):
        calls = []
        delays = []
        async def runner():
            calls.append(1)
            raise RuntimeError("relay down")
        async def fake_sleep(s):
            delays.append(s)
        result = await agent.reconnect_loop(runner, max_attempts=4, auth_reject_limit=99,
                                            initial_backoff=5, max_backoff=6,
                                            sleep=fake_sleep, monotonic=_FakeClock())
        self.assertFalse(result)
        self.assertEqual(len(calls), 4)
        self.assertEqual(delays, [5, 6, 6])  # grows, then capped

    async def test_healthy_session_resets_failure_count(self):
        clock = _FakeClock()
        calls = []
        async def runner():
            calls.append(1)
            if len(calls) == 3:
                clock.t += 120  # healthy-length session, returns cleanly
                return
            raise RuntimeError("boom")
        async def fake_sleep(s):
            pass
        result = await agent.reconnect_loop(runner, max_attempts=3, auth_reject_limit=99,
                                            initial_backoff=1, max_backoff=2,
                                            sleep=fake_sleep, monotonic=clock)
        self.assertFalse(result)
        self.assertEqual(len(calls), 6)  # 2 fails + healthy(reset) + 3 fails

    def test_dedup_and_bound(self):
        self.assertFalse(agent._is_duplicate_event("evt-a"))
        self.assertTrue(agent._is_duplicate_event("evt-a"))
        agent._seen_event_ids.clear()
        agent.DEDUP_MAX_EVENTS = 3
        for eid in ["e1", "e2", "e3", "e4"]:
            self.assertFalse(agent._is_duplicate_event(eid))
        self.assertLessEqual(len(agent._seen_event_ids), 3)
        self.assertFalse(agent._is_duplicate_event("e1"))  # evicted oldest

    def test_time_window(self):
        now = 1700000000.0
        self.assertFalse(agent._is_stale_event({"created_at": now - 3600}, now=now))
        self.assertTrue(agent._is_stale_event({"created_at": now - 3601}, now=now))
        self.assertFalse(agent._is_stale_event({"created_at": now + 300}, now=now))
        self.assertTrue(agent._is_stale_event({"created_at": now + 301}, now=now))
        self.assertTrue(agent._is_stale_event({}, now=now))
        self.assertTrue(agent._is_stale_event({"created_at": "x"}, now=now))

    def test_subscription_since_advances_with_last_seen(self):
        now = 1700000000
        self.assertEqual(agent._subscription_since(now), now - agent.EVENT_MAX_AGE_SEC)
        agent._last_event_created_at = now - 100
        self.assertEqual(agent._subscription_since(now), now - 100 - 300)

    async def test_spawn_bounded_backpressure(self):
        import asyncio as _asyncio
        release = _asyncio.Event()
        state = {"active": 0, "peak": 0}
        orig = agent.handle_event
        async def blocking_handle(ws, event):
            state["active"] += 1
            state["peak"] = max(state["peak"], state["active"])
            await release.wait()
            state["active"] -= 1
        agent.handle_event = blocking_handle
        try:
            sem = _asyncio.Semaphore(1)
            t1 = await agent.spawn_bounded_event(sem, FakeWS(), {"id": "x1"})
            with self.assertRaises(_asyncio.TimeoutError):
                await _asyncio.wait_for(agent.spawn_bounded_event(sem, FakeWS(), {"id": "x2"}), timeout=0.3)
            release.set()
            await t1
        finally:
            agent.handle_event = orig
        self.assertEqual(state["peak"], 1)

    async def test_upfront_auth_rejection_raises(self):
        import unittest.mock as mock
        fake = _FakeRelayWS([json.dumps(["AUTH", "challenge-1"]), json.dumps(["OK", "auth", False])])
        with mock.patch.object(agent.websockets, "connect", lambda *a, **k: _AsyncCM(fake)):
            with self.assertRaises(agent.AuthRejectedError):
                await agent.run_agent()

    async def test_midsession_auth_rejection_raises(self):
        import unittest.mock as mock
        fake = _FakeRelayWS([
            json.dumps(["NOTICE", "no upfront auth"]),
            json.dumps(["AUTH", "challenge-2"]),
            json.dumps(["OK", "auth", False]),
        ])
        with mock.patch.object(agent.websockets, "connect", lambda *a, **k: _AsyncCM(fake)):
            with self.assertRaises(agent.AuthRejectedError):
                await agent.run_agent()


@requires_agent
class RuntimeContractTests(unittest.TestCase):
    def test_nipae_alias_decoders(self):
        self.assertEqual(agent._hex_from_secret_env(minipae.nsec_encode(sec(2))), sec(2).hex())
        self.assertEqual(agent._hex_from_secret_env(sec(2).hex()), sec(2).hex())
        self.assertEqual(agent._hex_from_pubkey_env(minipae.npub_encode(minipae.pubkey_from_secret(2))), pub(2))
        self.assertEqual(agent._hex_from_pubkey_env(pub(2)), pub(2))
        with self.assertRaises(ValueError):
            agent._hex_from_secret_env("nsec1invalidinvalid")

    def test_subprocess_import_with_only_nipae_env(self):
        import subprocess
        env = dict(os.environ)
        for name in ("HELIX_NSEC_HEX", "HELIX_PUBKEY_HEX", "HELIX_NPUB", "HELIX_MEMORY_RELAYS"):
            env.pop(name, None)
        tmp = tempfile.mkdtemp(prefix="helix-contract-test-")
        env.update({
            "NIPAE_NSEC": minipae.nsec_encode(sec(2)),
            "NIPAE_OWNER": minipae.npub_encode(minipae.pubkey_from_secret(2)),
            "NIPAE_RELAYS": "wss://example.invalid",
            "HELIX_RELAY_WS": "ws://127.0.0.1:9/relay",
            "HELIX_LOG_PATH": str(pathlib.Path(tmp) / "agent.log"),
            "HELIX_DEDUP_PATH": str(pathlib.Path(tmp) / "seen.json"),
            "HELIX_CARD": "",
            "PYTHONDONTWRITEBYTECODE": "1",
        })
        code = (
            "import json, agent; "
            "print(json.dumps({'pub': agent.PUB_HEX, 'sk_len': len(agent.SK_BYTES), "
            "'relays': agent.MEMORY_RELAYS, 'relay_ws': agent.RELAY_WS, "
            "'npub_derived': agent.NPUB.startswith('npub1')}))"
        )
        result = subprocess.run([sys.executable, "-c", code], cwd=str(REPO_ROOT),
                                env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        payload = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertEqual(payload["pub"], pub(2))
        self.assertEqual(payload["sk_len"], 32)
        self.assertEqual(payload["relays"], ["wss://example.invalid"])
        self.assertEqual(payload["relay_ws"], "ws://127.0.0.1:9/relay")
        self.assertTrue(payload["npub_derived"])


if __name__ == "__main__":
    unittest.main()
