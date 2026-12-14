"""ACP stdio tests: spawn the adapter as a subprocess and speak JSON-RPC.

The LLM is stubbed in a thin wrapper process (real OmniRouter keyfile /
network are never touched); the memory client is likewise faked and
records every minipae set so the card-namespace slug/value can be
asserted. Everything else — handshake, sessions, streaming updates,
errors, cancel, fail-closed identity/card — is the real adapter code.

Spec under test: Agent Client Protocol v1 (protocolVersion 1), official
docs agentclientprotocol/agent-client-protocol docs/protocol/v1.
"""
import json
import os
import pathlib
import queue
import subprocess
import sys
import tempfile
import threading
import time
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
ADAPTER = REPO_ROOT / "acp_adapter.py"

try:
    import minipae
except ImportError:
    minipae = None


def sec(n):
    return n.to_bytes(32, "big")


def pub(n):
    return minipae.pubkey_from_secret(n).hex()


requires_minipae = unittest.skipUnless(minipae is not None, "minipae unavailable")


class AcpClient:
    """Minimal newline-delimited JSON-RPC client for the ACP adapter."""

    def __init__(self, proc):
        self.proc = proc
        self.notifications = []
        self._next_id = 1
        self._queue = queue.Queue()
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self):
        try:
            for line in self.proc.stdout:
                self._queue.put(line)
        except Exception:
            pass
        self._queue.put(None)

    def send(self, obj):
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()

    def send_raw(self, text):
        self.proc.stdin.write(text + "\n")
        self.proc.stdin.flush()

    def request(self, method, params, timeout=20):
        req_id = self._next_id
        self._next_id += 1
        self.send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        return self.wait_response(req_id, timeout=timeout)

    def notify(self, method, params):
        self.send({"jsonrpc": "2.0", "method": method, "params": params})

    def wait_response(self, req_id, timeout=20):
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError("timed out waiting for response id=%r" % (req_id,))
            try:
                line = self._queue.get(timeout=remaining)
            except queue.Empty:
                raise AssertionError("timed out waiting for response id=%r" % (req_id,))
            if line is None:
                raise AssertionError("adapter exited (code=%r) before responding to id=%r"
                                     % (self.proc.poll(), req_id))
            msg = json.loads(line)
            if "method" in msg:
                self.notifications.append(msg)
                continue
            if msg.get("id") == req_id:
                return msg

    def message_chunks(self, session_id=None):
        texts = []
        for note in self.notifications:
            if note.get("method") != "session/update":
                continue
            params = note.get("params") or {}
            if session_id and params.get("sessionId") != session_id:
                continue
            update = params.get("update") or {}
            if update.get("sessionUpdate") == "agent_message_chunk":
                texts.append((update.get("content") or {}).get("text"))
        return texts

    def updates(self, session_id=None):
        """All session/update variants with text, in arrival order."""
        out = []
        for note in self.notifications:
            if note.get("method") != "session/update":
                continue
            params = note.get("params") or {}
            if session_id and params.get("sessionId") != session_id:
                continue
            update = params.get("update") or {}
            kind = update.get("sessionUpdate")
            text = (update.get("content") or {}).get("text")
            if kind and text is not None:
                out.append((kind, text))
        return out

    def wait_exit(self, timeout=15):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                return self.proc.returncode
            time.sleep(0.05)
        raise AssertionError("adapter did not exit within %ss" % timeout)

    def close(self):
        try:
            if self.proc.stdin and not self.proc.stdin.closed:
                self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()
        for stream in (self.proc.stdout, self.proc.stderr):
            try:
                if stream and not stream.closed:
                    stream.close()
            except Exception:
                pass

WRAPPER_CODE = '''
import asyncio, json, os, sys
sys.path.insert(0, %r)
import agent
import acp_adapter

class _RecordingMemoryClient:
    def __init__(self):
        self.store = {}
    def set(self, slug, value):
        self.store[slug] = value
        log_path = os.environ.get("ACP_TEST_MEMORY_LOG")
        if log_path:
            with open(log_path, "a") as fh:
                fh.write(json.dumps({"slug": slug, "value": value}) + "\\n")
        return True
    def get(self, slug):
        return self.store.get(slug)
    def list(self, prefix=""):
        return [k for k in self.store if k.startswith(prefix)]

agent._memory_client_override = _RecordingMemoryClient()

async def _fake_llm(messages):
    log_path = os.environ.get("ACP_TEST_LLM_LOG")
    if log_path:
        with open(log_path, "a") as fh:
            fh.write(json.dumps({"messages": messages}) + "\\n")
    if os.environ.get("ACP_TEST_FAKE_MODE") == "delay":
        await asyncio.sleep(2)
    return "hello from acp test"

sys.exit(asyncio.run(acp_adapter.amain(llm_caller=_fake_llm)))
''' % str(REPO_ROOT)


@requires_minipae
class AcpAdapterTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="helix-acp-test-")
        self._clients = []

    def tearDown(self):
        for client in self._clients:
            client.close()

    def _tmp_path(self, name):
        return str(pathlib.Path(self._tmp) / name)

    def _base_env(self):
        env = dict(os.environ)
        for key in list(env):
            if key.startswith("HELIX_") or key.startswith("NIPAE_") or key == "ACP_TEST_FAKE_MODE":
                env.pop(key)
        env.update({
            "PYTHONDONTWRITEBYTECODE": "1",
            "HELIX_NSEC_HEX": sec(2).hex(),
            "HELIX_PUBKEY_HEX": pub(2),
            "HELIX_LOG_PATH": self._tmp_path("agent.log"),
            "HELIX_DEDUP_PATH": self._tmp_path("seen.json"),
            "HELIX_STATE_DIR": self._tmp_path("state"),
            "HELIX_CARD": "",
        })
        return env

    def _spawn(self, argv, env):
        proc = subprocess.Popen(argv, cwd=str(REPO_ROOT), env=env,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, encoding="utf-8",
                                errors="replace", bufsize=1)
        client = AcpClient(proc)
        self._clients.append(client)
        return client

    def _spawn_wrapped(self, fake_mode=None, updates=None):
        wrapper = self._tmp_path("fake_acp_adapter.py")
        pathlib.Path(wrapper).write_text(WRAPPER_CODE)
        env = self._base_env()
        env["ACP_TEST_MEMORY_LOG"] = self._tmp_path("memory-writes.jsonl")
        env["HELIX_RECEIPTS_PATH"] = self._tmp_path("receipts.jsonl")
        if fake_mode:
            env["ACP_TEST_FAKE_MODE"] = fake_mode
        env.update(updates or {})
        return self._spawn([sys.executable, wrapper], env)

    def _spawn_direct(self, updates=None, remove=()):
        env = self._base_env()
        for key in remove:
            env.pop(key, None)
        env.update(updates or {})
        return self._spawn([sys.executable, str(ADAPTER)], env)

    def _initialize(self, client):
        return client.request("initialize", {
            "protocolVersion": 1,
            "clientCapabilities": {},
            "clientInfo": {"name": "helix-acp-test", "version": "0"},
        })

    def test_initialize_new_session_and_streamed_prompt(self):
        client = self._spawn_wrapped()
        init = self._initialize(client)
        self.assertIn("result", init, init)
        result = init["result"]
        self.assertEqual(result["protocolVersion"], 1)
        self.assertEqual(result["agentInfo"]["name"], "helix-agent")
        self.assertEqual(result["authMethods"], [])
        self.assertTrue(result["agentCapabilities"]["loadSession"])

        new = client.request("session/new", {"cwd": self._tmp, "mcpServers": []})
        self.assertIn("result", new, new)
        session_id = new["result"]["sessionId"]
        self.assertTrue(session_id.startswith("sess_"))

        resp = client.request("session/prompt", {
            "sessionId": session_id,
            "prompt": [{"type": "text", "text": "Say hello"}],
        })
        self.assertIn("result", resp, resp)
        self.assertEqual(resp["result"]["stopReason"], "end_turn")
        # The chunk notification arrived (in stream order) before the
        # prompt response was returned to us above.
        self.assertEqual(client.message_chunks(session_id), ["hello from acp test"])

        # Memory mapping: agent-pubkey conversation under the card namespace.
        writes = [json.loads(line) for line in
                  pathlib.Path(self._tmp_path("memory-writes.jsonl")).read_text().splitlines() if line.strip()]
        self.assertTrue(writes)
        last = writes[-1]
        self.assertEqual(last["slug"], "mem/card/helix-agent/conversations/" + pub(2))
        value = json.loads(last["value"])
        self.assertEqual(value["namespace"], "card/helix-agent")
        self.assertEqual(value["sender"], pub(2))
        self.assertEqual([t["role"] for t in value["turns"]], ["user", "assistant"])

    def test_unknown_method_and_unknown_session_errors(self):
        client = self._spawn_wrapped()
        self.assertIn("result", self._initialize(client))
        unknown = client.request("bogus/method", {})
        self.assertEqual(unknown["error"]["code"], -32601)
        resp = client.request("session/prompt", {
            "sessionId": "sess_does_not_exist",
            "prompt": [{"type": "text", "text": "hi"}],
        })
        self.assertEqual(resp["error"]["code"], -32002)
        self.assertEqual(resp["error"]["data"]["sessionId"], "sess_does_not_exist")

    def test_session_cancel_returns_cancelled_without_chunk(self):
        client = self._spawn_wrapped(fake_mode="delay")
        self.assertIn("result", self._initialize(client))
        new = client.request("session/new", {"cwd": self._tmp, "mcpServers": []})
        session_id = new["result"]["sessionId"]
        req_id = client._next_id
        client._next_id += 1
        client.send({"jsonrpc": "2.0", "id": req_id, "method": "session/prompt",
                     "params": {"sessionId": session_id,
                                "prompt": [{"type": "text", "text": "slow hello"}]}})
        client.notify("session/cancel", {"sessionId": session_id})
        resp = client.wait_response(req_id, timeout=20)
        self.assertIn("result", resp, resp)
        self.assertEqual(resp["result"]["stopReason"], "cancelled")
        self.assertEqual(client.message_chunks(session_id), [])

    def test_step_cap_refuses_with_receipt(self):
        client = self._spawn_wrapped(updates={"HELIX_TASK_MAX_STEPS": "1"})
        self.assertIn("result", self._initialize(client))
        new = client.request("session/new", {"cwd": self._tmp, "mcpServers": []})
        session_id = new["result"]["sessionId"]
        first = client.request("session/prompt", {
            "sessionId": session_id,
            "prompt": [{"type": "text", "text": "first turn"}],
        })
        self.assertEqual(first["result"]["stopReason"], "end_turn")
        second = client.request("session/prompt", {
            "sessionId": session_id,
            "prompt": [{"type": "text", "text": "second turn"}],
        })
        self.assertEqual(second["result"]["stopReason"], "refusal")
        chunks = client.message_chunks(session_id)
        self.assertEqual(len(chunks), 2)
        self.assertIn("step limit", chunks[-1])
        receipts = [json.loads(line) for line in
                    pathlib.Path(self._tmp_path("receipts.jsonl")).read_text().splitlines() if line.strip()]
        self.assertEqual([r["status"] for r in receipts], ["completed", "step_cap"])
        self.assertEqual(receipts[-1]["transport"], "acp")
        self.assertEqual(receipts[-1]["steps_used"], 1)
        self.assertEqual(receipts[-1]["max_steps"], 1)
        # Identity continuity: the ACP door stamps the same config-derived
        # identity hash as the DM door / ops surface (agent.py --identity).
        expected = json.loads(subprocess.run(
            [sys.executable, "agent.py", "--identity"], cwd=str(REPO_ROOT),
            env=self._base_env(), capture_output=True, text=True, timeout=60,
        ).stdout)
        for receipt in receipts:
            self.assertEqual(receipt["identity_hash"], expected["identity_hash"])

    def test_interrupted_task_resumes_after_process_restart(self):
        client_a = self._spawn_wrapped(
            fake_mode="delay",
            updates={"ACP_TEST_LLM_LOG": self._tmp_path("llm-a.jsonl")})
        init = self._initialize(client_a)
        self.assertTrue(init["result"]["agentCapabilities"]["loadSession"])
        session_id = client_a.request(
            "session/new", {"cwd": self._tmp, "mcpServers": []})["result"]["sessionId"]
        req_id = client_a._next_id
        client_a._next_id += 1
        client_a.send({"jsonrpc": "2.0", "id": req_id, "method": "session/prompt",
                       "params": {"sessionId": session_id,
                                  "prompt": [{"type": "text", "text": "remember the codeword blue-fin"}]}})
        # Wait until the user turn is on disk (written before the model call),
        # then kill the process to simulate a crash mid-task.
        deadline = time.monotonic() + 10
        state_path = pathlib.Path(self._tmp_path("state")) / "sessions" / (session_id + ".json")
        while time.monotonic() < deadline:
            if state_path.exists():
                state = json.loads(state_path.read_text())
                if state.get("status") == "running":
                    break
            time.sleep(0.05)
        state = json.loads(state_path.read_text())
        self.assertEqual(state["status"], "running")
        self.assertEqual(state["turns"][-1]["content"], "remember the codeword blue-fin")
        client_a.proc.kill()
        client_a.proc.wait(timeout=10)

        # New process, same state dir: load the session and continue.
        client_b = self._spawn_wrapped(
            updates={"ACP_TEST_LLM_LOG": self._tmp_path("llm-b.jsonl")})
        self.assertIn("result", self._initialize(client_b))
        load = client_b.request("session/load", {
            "sessionId": session_id, "cwd": self._tmp, "mcpServers": []})
        self.assertIn("result", load, load)
        self.assertEqual(load["result"], {})
        self.assertEqual(client_b.updates(session_id),
                         [("user_message_chunk", "remember the codeword blue-fin")])
        resumed_state = json.loads(state_path.read_text())
        self.assertEqual(resumed_state["status"], "interrupted")

        resp = client_b.request("session/prompt", {
            "sessionId": session_id,
            "prompt": [{"type": "text", "text": "what is the codeword?"}]})
        self.assertEqual(resp["result"]["stopReason"], "end_turn")
        calls = [json.loads(line) for line in
                 pathlib.Path(self._tmp_path("llm-b.jsonl")).read_text().splitlines() if line.strip()]
        # Same conversation/context survived the restart: the interrupted
        # user turn is the first message sent to the model in the new process.
        self.assertEqual(calls[-1]["messages"][0],
                         {"role": "user", "content": "remember the codeword blue-fin"})
        self.assertEqual(calls[-1]["messages"][-1],
                         {"role": "user", "content": "what is the codeword?"})
        final_state = json.loads(state_path.read_text())
        self.assertEqual(final_state["status"], "active")
        self.assertEqual([t["role"] for t in final_state["turns"]],
                         ["user", "user", "assistant"])

    def test_bad_identity_fails_closed(self):
        client = self._spawn_direct(remove=("HELIX_NSEC_HEX", "HELIX_PUBKEY_HEX"))
        init = self._initialize(client)
        self.assertIn("error", init, init)
        self.assertEqual(init["error"]["code"], -32000)
        new = client.request("session/new", {"cwd": self._tmp, "mcpServers": []})
        self.assertIn("error", new, new)
        self.assertNotIn("result", new)

    def test_bad_card_fails_startup(self):
        bad_card = self._tmp_path("bad-card.json")
        pathlib.Path(bad_card).write_text("{not valid json")
        client = self._spawn_direct(updates={"HELIX_CARD": bad_card})
        client.send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                     "params": {"protocolVersion": 1, "clientCapabilities": {}}})
        exit_code = client.wait_exit(timeout=15)
        self.assertNotEqual(exit_code, 0)


if __name__ == "__main__":
    unittest.main()
