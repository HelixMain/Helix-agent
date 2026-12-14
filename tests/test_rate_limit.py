"""Rate limiting and abuse detection (MASTER section 13).

    PYTHONPATH=/workspace/agent-mesh-suite/minipae python3 -m unittest tests.test_rate_limit -v

A refusal asserts: named code, no handler/model side effect, a receipt.
"""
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

rate_limit = toolbelt = config_registry = None
_import_error = None
if minipae is not None:
    _tmpdir = tempfile.mkdtemp(prefix="helix-ratelimit-")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    os.environ.setdefault("HELIX_NSEC_HEX", (1).to_bytes(32, "big").hex())
    os.environ.setdefault("HELIX_PUBKEY_HEX", minipae.pubkey_from_secret(1).hex())
    try:
        import alerts as _alerts
        import config_registry as _cr
        import rate_limit as _rl
        import toolbelt as _tb
        alerts, config_registry, rate_limit, toolbelt = _alerts, _cr, _rl, _tb
    except Exception as exc:  # pragma: no cover
        _import_error = exc

requires = unittest.skipUnless(rate_limit is not None,
                               "runtime unavailable: %s" % (_import_error,))

SEARCH_SCHEMA = {"type": "object", "properties": {"q": {"type": "string"}},
                 "required": ["q"], "additionalProperties": False}


def registry_doc(rate_limits):
    return {"schema": "helix.provider-registry/1",
            "rate_limits": rate_limits,
            "providers": {"llm": {"adapter": "openai-compatible",
                                  "base_url": "https://api.example/v1",
                                  "model": "m",
                                  "credential_ref": "env:HELIX_TEST_RL_KEY",
                                  "timeout_sec": 2}}}


def tool_doc():
    return {"v": 1, "allow": ["web.search"],
            "mcp_servers": [{"name": "web", "transport": "stdio",
                             "command": ["/bin/true"],
                             "tools": [{"name": "search",
                                        "parameters": SEARCH_SCHEMA}]}]}


@requires
class RateLimitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-rl-"))
        self.receipts = self.tmp / "receipts.jsonl"
        self.config = self.tmp / "registry.json"
        self.write_config({"inbound_per_minute": 2, "tool_per_minute": 2,
                           "window_seconds": 60, "abuse_threshold": 3,
                           "max_identities": 1024})
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            "HELIX_RECEIPTS_PATH": str(self.receipts),
            "HELIX_CONFIG": str(self.config),
            "HELIX_PROVIDER_REGISTRY": "",
            "HELIX_TEST_RL_KEY": "k",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)
        rate_limit.default.reset()
        self.addCleanup(rate_limit.default.reset)
        self.calls = []

    def write_config(self, limits):
        self.config.write_text(json.dumps(registry_doc(limits)))

    def recv(self, name, args, **kw):
        return {"hits": 1}

    def tool_registry(self):
        path = self.tmp / "tools.json"
        path.write_text(json.dumps(tool_doc()))
        return toolbelt.load_registry(path)

    def read_receipts(self):
        if not self.receipts.exists():
            return []
        return [json.loads(x) for x in self.receipts.read_text().splitlines() if x.strip()]

    def test_allowed_control_tool_call_succeeds(self):
        reg = self.tool_registry()
        ok, payload = reg.execute("web.search", {"q": "x"}, sender_id="alice-1",
                                  mcp_call=lambda s, t, a: self.calls.append(a) or {"hits": 1})
        self.assertTrue(ok, payload)
        self.assertEqual(len(self.calls), 1)

    def test_flooding_sender_refused_by_name_no_side_effect(self):
        reg = self.tool_registry()
        stub = lambda s, t, a: self.calls.append(a) or {"hits": 1}
        for _ in range(2):
            ok, _ = reg.execute("web.search", {"q": "x"}, sender_id="flood-1",
                                mcp_call=stub, receipts=self.receipts)
            self.assertTrue(ok)
        ok, payload = reg.execute("web.search", {"q": "x"}, sender_id="flood-1",
                                  mcp_call=stub, receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(payload, "rate-limited-sender")
        self.assertEqual(len(self.calls), 2, "handler ran despite refusal")
        self.assertTrue(any(r.get("reason") == "rate-limited-sender"
                            and r.get("decision") == "refused"
                            and r.get("receipt") in ("rate-limit", "tool_call")
                            for r in self.read_receipts()))
        self.assertGreaterEqual(rate_limit.default.counters["rate-limited-sender"], 1)
        # No body/args text leaked into receipts.
        self.assertNotIn('"q"', self.receipts.read_text())

    def test_second_identity_unaffected_by_firsts_flood(self):
        reg = self.tool_registry()
        stub = lambda s, t, a: self.calls.append(a) or {"hits": 1}
        for _ in range(3):
            reg.execute("web.search", {"q": "x"}, sender_id="flood-2",
                        mcp_call=stub, receipts=self.receipts)
        ok, payload = reg.execute("web.search", {"q": "x"}, sender_id="bob-1",
                                  mcp_call=stub, receipts=self.receipts)
        self.assertTrue(ok, payload)

    def test_repeated_refusals_escalate_to_abuse_detected(self):
        reg = self.tool_registry()
        stub = lambda s, t, a: self.calls.append(a) or {"hits": 1}
        for _ in range(2):
            reg.execute("web.search", {"q": "x"}, sender_id="flood-3",
                        mcp_call=stub, receipts=self.receipts)
        codes = []
        for _ in range(4):
            ok, payload = reg.execute("web.search", {"q": "x"}, sender_id="flood-3",
                                      mcp_call=stub, receipts=self.receipts)
            self.assertFalse(ok)
            codes.append(payload)
        self.assertIn("abuse-detected", codes)
        self.assertEqual(len(self.calls), 2)

    def test_inbound_allowed_then_limited_and_expiry(self):
        lim = rate_limit.Limiter()
        self.assertEqual(lim.check("inbound", "carol"), (True, "ok"))
        self.assertEqual(lim.check("inbound", "carol"), (True, "ok"))
        ok, code = lim.check("inbound", "carol")
        self.assertFalse(ok); self.assertEqual(code, "rate-limited-sender")
        # After the window slides past, the same sender is allowed again.
        ok, code = lim.check("inbound", "carol", now=rate_limit.default.clock() + 61)
        self.assertTrue(ok, code)

    def test_bounded_state_evicts_oldest(self):
        self.write_config({"inbound_per_minute": 100, "tool_per_minute": 100,
                           "window_seconds": 60, "abuse_threshold": 10,
                           "max_identities": 5})
        lim = rate_limit.Limiter()
        for i in range(100):
            lim.check("inbound", "ident-%d" % i)
        self.assertLessEqual(lim.identity_count(), 5)

    def test_config_reload_without_restart(self):
        reg = self.tool_registry()
        stub = lambda s, t, a: self.calls.append(a) or {"hits": 1}
        reg.execute("web.search", {"q": "x"}, sender_id="dave-1", mcp_call=stub)
        ok, _ = reg.execute("web.search", {"q": "x"}, sender_id="dave-1", mcp_call=stub)
        self.assertTrue(ok)
        ok, payload = reg.execute("web.search", {"q": "x"}, sender_id="dave-1", mcp_call=stub)
        self.assertFalse(ok); self.assertEqual(payload, "rate-limited-sender")
        # Widen on disk; the same limiter picks it up (registry stat cache).
        self.write_config({"inbound_per_minute": 50, "tool_per_minute": 50,
                           "window_seconds": 60, "abuse_threshold": 50,
                           "max_identities": 1024})
        ok, payload = reg.execute("web.search", {"q": "x"}, sender_id="dave-1", mcp_call=stub)
        self.assertTrue(ok, payload)

    def test_invalid_rate_limits_fail_closed(self):
        self.write_config({"inbound_per_minute": 0})
        with self.assertRaises(config_registry.RegistryError) as cm:
            config_registry.load(self.config, use_cache=False)
        self.assertEqual(cm.exception.code, "rate-limit-config-invalid")
        ok, code = rate_limit.Limiter().check("inbound", "erin-1")
        self.assertFalse(ok)
        self.assertEqual(code, "rate-limit-config-invalid")

    def test_no_identity_is_not_charged(self):
        # Direct toolbelt calls with no sender keep working (existing doors
        # that have no identity to charge); the limit needs a subject.
        self.assertEqual(rate_limit.Limiter().check("tool", ""), (True, "ok"))

    # -- abuse detection: one named alert per actor per window -------------

    def _capture_alerts(self):
        events = []

        def emit(sink, event):
            events.append(event)
            return True, "log-only"

        patcher = mock.patch.object(alerts.AlertSink, "emit", emit)
        patcher.start()
        self.addCleanup(patcher.stop)
        return events

    def test_three_refusals_trip_one_abuse_alert(self):
        self.write_config({"inbound_per_minute": 1, "tool_per_minute": 1,
                           "window_seconds": 60, "abuse_threshold": 3,
                           "max_identities": 16})
        events = self._capture_alerts()
        lim = rate_limit.Limiter()
        self.assertEqual(lim.check("inbound", "mallory", now=1000.0), (True, "ok"))
        for offset in (1.0, 2.0, 3.0, 4.0):
            ok, code = lim.check("inbound", "mallory", now=1000.0 + offset)
            self.assertFalse(ok)
            if offset >= 3.0:
                self.assertEqual(code, "abuse-detected")
        abuse = [e for e in events if e.get("alert") == "abuse-detected"]
        self.assertEqual(len(abuse), 1, abuse)
        event = abuse[0]
        self.assertEqual(event["kind"], "inbound")
        self.assertEqual(event["count"], 3)
        self.assertEqual(event["hash"],
                         __import__("hashlib").sha256(b"mallory").hexdigest()[:16])
        self.assertIn("rate-limited-sender", event["codes"].split(","))
        self.assertTrue(alerts.check_event(event)[0], alerts.check_event(event))
        self.assertNotIn("body", event)
        self.assertNotIn("q", event)
        # Receipts keep one row per refusal, alert or not.
        self.assertGreaterEqual(
            len([r for r in self.read_receipts()
                 if r.get("reason") in ("rate-limited-sender", "abuse-detected")]), 4)

    def test_second_trip_in_same_window_adds_no_duplicate(self):
        self.write_config({"inbound_per_minute": 1, "tool_per_minute": 1,
                           "window_seconds": 60, "abuse_threshold": 2,
                           "max_identities": 16})
        events = self._capture_alerts()
        lim = rate_limit.Limiter()
        lim.check("inbound", "trent", now=2000.0)
        stamps = [2001.0, 2002.0, 2003.0, 2004.0]
        for stamp in stamps:
            self.assertFalse(lim.check("inbound", "trent", now=stamp)[0])
        abuse = [e for e in events if e.get("alert") == "abuse-detected"]
        self.assertEqual(len(abuse), 1, abuse)

    def test_second_actor_unaffected_by_firsts_abuse(self):
        self.write_config({"inbound_per_minute": 1, "tool_per_minute": 1,
                           "window_seconds": 60, "abuse_threshold": 2,
                           "max_identities": 16})
        events = self._capture_alerts()
        lim = rate_limit.Limiter()
        lim.check("inbound", "attacker", now=3000.0)
        lim.check("inbound", "attacker", now=3001.0)
        lim.check("inbound", "attacker", now=3002.0)
        self.assertTrue(lim.check("inbound", "bystander", now=3003.0)[0])
        hashes = {e["hash"] for e in events if e.get("alert") == "abuse-detected"}
        self.assertEqual(hashes, {
            __import__("hashlib").sha256(b"attacker").hexdigest()[:16]})

    def test_threshold_honoured_after_reload(self):
        self.write_config({"inbound_per_minute": 1, "tool_per_minute": 1,
                           "window_seconds": 60, "abuse_threshold": 5,
                           "max_identities": 16})
        events = self._capture_alerts()
        lim = rate_limit.Limiter()
        lim.check("inbound", "robin", now=4000.0)
        for offset in (1.0, 2.0, 3.0, 4.0):
            lim.check("inbound", "robin", now=4000.0 + offset)
        self.assertEqual([e for e in events if e.get("alert") == "abuse-detected"], [])
        self.write_config({"inbound_per_minute": 1, "tool_per_minute": 1,
                           "window_seconds": 60, "abuse_threshold": 4,
                           "max_identities": 16})
        ok, code = lim.check("inbound", "robin", now=4005.0)
        self.assertFalse(ok)
        self.assertEqual(code, "abuse-detected")
        self.assertEqual(len([e for e in events
                              if e.get("alert") == "abuse-detected"]), 1)

    def test_abuse_state_is_bounded(self):
        self.write_config({"inbound_per_minute": 1, "tool_per_minute": 1,
                           "window_seconds": 3600, "abuse_threshold": 2,
                           "max_identities": 16})
        lim = rate_limit.Limiter()
        for stamp in range(200):
            lim.check("inbound", "flood", now=5000.0 + stamp)
        entry = lim.buckets["inbound"]["flood"]
        self.assertLessEqual(len(entry["refused"]), 32)
        self.assertLessEqual(len(entry["codes"]), 32)

    def test_bad_config_refuses_by_name_and_alerts(self):
        self.write_config({"inbound_per_minute": 0})
        events = self._capture_alerts()
        ok, code = rate_limit.default.check("inbound", "eve", now=6000.0)
        self.assertFalse(ok)
        self.assertEqual(code, "rate-limit-config-invalid")
        self.assertEqual([e for e in events
                          if e.get("code") == "rate-limit-config-invalid"], events)
        self.assertEqual(rate_limit.default.counters["rate-limit-config-invalid"], 1)


ACP_WRAPPER = """
import asyncio, sys
sys.path.insert(0, %r)
import acp_adapter
async def _fake(messages):
    return "hello from acp rate-limit test"
sys.exit(asyncio.run(acp_adapter.amain(llm_caller=_fake)))
""" % str(REPO_ROOT)


@requires
class AcpRateLimitTests(unittest.TestCase):
    """The ACP door: a second prompt in the window is refused by name."""

    def test_second_prompt_in_window_refused_before_model(self):
        import queue, subprocess, threading
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-rl-acp-"))
        config = tmp / "registry.json"
        config.write_text(json.dumps(registry_doc(
            {"inbound_per_minute": 1, "tool_per_minute": 60,
             "window_seconds": 60, "abuse_threshold": 10,
             "max_identities": 1024})))
        wrapper = tmp / "wrapper.py"; wrapper.write_text(ACP_WRAPPER)
        env = {k: v for k, v in os.environ.items()
               if not (k.startswith("HELIX_") or k.startswith("NIPAE_"))}
        env.update({
            "PYTHONDONTWRITEBYTECODE": "1",
            "HELIX_NSEC_HEX": (3).to_bytes(32, "big").hex(),
            "HELIX_PUBKEY_HEX": minipae.pubkey_from_secret(3).hex(),
            "HELIX_LOG_PATH": str(tmp / "agent.log"),
            "HELIX_STATE_DIR": str(tmp / "state"),
            "HELIX_RECEIPTS_PATH": str(tmp / "receipts.jsonl"),
            "HELIX_CONFIG": str(config),
            "HELIX_CARD": "",
            "PYTHONPATH": "/workspace/agent-mesh-suite/minipae",
        })
        proc = subprocess.Popen([sys.executable, str(wrapper)], cwd=str(REPO_ROOT),
                                env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, bufsize=1)
        q = queue.Queue()
        def reader():
            for line in proc.stdout:
                q.put(line)
        threading.Thread(target=reader, daemon=True).start()
        nxt = [1]
        def request(method, params):
            rid = nxt[0]; nxt[0] += 1
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid,
                                         "method": method, "params": params}) + "\n")
            proc.stdin.flush()
            while True:
                line = q.get(timeout=20)
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue  # log noise on stdout in some wrappers
                if msg.get("id") == rid:
                    return msg
        try:
            self.assertIn("result", request("initialize", {
                "protocolVersion": 1, "clientCapabilities": {},
                "clientInfo": {"name": "rl-test", "version": "0"}}))
            sid = request("session/new", {"cwd": str(tmp), "mcpServers": []})["result"]["sessionId"]
            first = request("session/prompt", {"sessionId": sid,
                          "prompt": [{"type": "text", "text": "hi"}]})
            self.assertIn("result", first, first)
            second = request("session/prompt", {"sessionId": sid,
                           "prompt": [{"type": "text", "text": "hi again"}]})
            self.assertEqual(second["error"]["code"], -32029, second)
            self.assertIn("rate-limited-sender", second["error"]["message"])
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass
            proc.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()
