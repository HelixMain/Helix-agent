"""Wave 4 tests: the model tool-call loop (no external service).

Run with the runtime venv (httpx/websockets/minipae):
    python -m unittest discover -s tests -v
"""
import json
import os
import pathlib
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

try:
    import minipae
except ImportError:
    minipae = None

agent = None
runtime = None
toolbelt = None
_import_error = None
if minipae is not None:
    _tmpdir = tempfile.mkdtemp(prefix="helix-toolcall-test-")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    os.environ.setdefault("HELIX_CARD", "")
    os.environ.setdefault("HELIX_NSEC_HEX", (1).to_bytes(32, "big").hex())
    os.environ.setdefault("HELIX_PUBKEY_HEX", minipae.pubkey_from_secret(1).hex())
    try:
        import helix_runtime as _runtime
        import toolbelt as _toolbelt
        import agent as _agent
        runtime, toolbelt, agent = _runtime, _toolbelt, _agent
    except Exception as exc:  # pragma: no cover - surfaced as skips
        _import_error = exc

requires_loop = unittest.skipUnless(
    agent is not None, "runtime/minipae unavailable: %s" % (_import_error,))

KEY_ENV = "HELIX_TEST_MODEL_KEY"


ECHO_TOOL = {"kind": "builtin", "description": "Echo text",
             "parameters": {"type": "object",
                            "properties": {"text": {"type": "string"}},
                            "required": ["text"],
                            "additionalProperties": False}}


def tool_call(name, arguments, call_id="call_1"):
    return {"id": call_id, "type": "function",
            "function": {"name": name, "arguments": json.dumps(arguments)}}


class _ModelHandler(BaseHTTPRequestHandler):
    script: list = []
    requests: list = []
    protocol_version = "HTTP/1.0"

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        type(self).requests.append(body)
        entry = type(self).script.pop(0) if type(self).script else {"content": "done"}
        message = {"role": "assistant", "content": entry.get("content", "")}
        if entry.get("tool_calls"):
            message["tool_calls"] = entry["tool_calls"]
        reply = {"choices": [{"message": message,
                              "finish_reason": entry.get("finish_reason", "stop")}]}
        raw = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        return


class _Model:
    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _ModelHandler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return "http://127.0.0.1:%d/v1" % self.httpd.server_address[1]

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        try:  # drain handler threads so no test socket is left open
            for worker in list(getattr(self.httpd, "_threads", None) or []):
                worker.join(timeout=2)
        except TypeError:
            pass


@requires_loop
class ToolCallLoopTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        _ModelHandler.script = []
        _ModelHandler.requests = []
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-toolcall-"))
        self.receipts = self.tmp / "receipts.jsonl"
        self.tools_path = self.tmp / "tools.json"
        self.approvals = self.tmp / "approvals.json"
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            "HELIX_TOOLS_CONFIG": str(self.tools_path),
            "HELIX_APPROVALS_FILE": str(self.approvals),
            "HELIX_RECEIPTS_PATH": str(self.receipts),
            "HELIX_TOOL_ALLOWLIST": "",
            KEY_ENV: "stub-key",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    def write_tools(self, tools, allow, mcp=None):
        doc = {"v": 1, "allow": allow, "tools": tools}
        if mcp:
            doc["mcp_servers"] = mcp
        self.tools_path.write_text(json.dumps(doc))

    def write_registry(self, base_url):
        path = self.tmp / "registry.json"
        path.write_text(json.dumps({
            "v": 1,
            "agent": {"role": "helix-agent"},
            "providers": {"stub": {"kind": "openai-compatible", "base_url": base_url}},
            "model": {"provider": "stub", "model": "stub-model",
                      "credential_ref": {"kind": "env", "name": KEY_ENV},
                      "limits": {"max_output_tokens": 64, "timeout_sec": 5}},
        }))
        return path

    def tool_receipts(self):
        if not self.receipts.exists():
            return []
        return [json.loads(line) for line in self.receipts.read_text().splitlines()
                if line.strip() and json.loads(line).get("receipt") == "tool"]

    async def run_turn(self, base_url, budget_steps=6, handlers=None):
        config = self.write_registry(base_url)
        budget = runtime.TaskBudget("task-tools", "test", max_steps=budget_steps,
                                    receipts=self.receipts)
        with mock.patch.dict(os.environ, {"HELIX_CONFIG": str(config)}):
            reply = await agent.run_agent_turn(
                [{"role": "user", "content": "please use a tool"}],
                budget=budget, handlers=handlers, receipts=self.receipts)
        return reply, budget

    async def test_declared_tool_call_is_executed_and_fed_back(self):
        self.write_tools({"echo": ECHO_TOOL}, allow=["echo"])
        _ModelHandler.script = [
            {"tool_calls": [tool_call("echo", {"text": "ping"})],
             "finish_reason": "tool_calls"},
            {"content": "echoed: ping"},
        ]
        with _Model() as base:
            reply, budget = await self.run_turn(base)
        self.assertEqual(reply, "echoed: ping")
        first, second = _ModelHandler.requests
        self.assertEqual(first["tools"][0]["function"]["name"], "echo")
        self.assertEqual(second["messages"][0]["role"], "system")
        tool_messages = [m for m in second["messages"] if m.get("role") == "tool"]
        self.assertEqual(len(tool_messages), 1)
        self.assertEqual(tool_messages[0]["tool_call_id"], "call_1")
        self.assertIn('"ping"', tool_messages[0]["content"])
        receipts = self.tool_receipts()
        self.assertEqual(receipts[-1]["tool"], "echo")
        self.assertEqual(receipts[-1]["decision"], "executed")
        # Steps: model + tool + model, inside the task budget.
        self.assertEqual(budget.steps_used, 3)
        self.assertEqual(budget.finish("completed", "tool loop")["status"], "completed")

    async def test_undeclared_tool_is_refused_with_a_receipt_not_executed(self):
        self.write_tools({"echo": ECHO_TOOL}, allow=["echo"])
        called = []

        def handler(args):
            called.append(args)
            raise AssertionError("an undeclared tool must never run")

        _ModelHandler.script = [
            {"tool_calls": [tool_call("ghost_tool", {"x": 1})],
             "finish_reason": "tool_calls"},
            {"content": "the tool was refused"},
        ]
        with _Model() as base:
            reply, _ = await self.run_turn(base, handlers={"ghost_tool": handler})
        self.assertEqual(reply, "the tool was refused")
        self.assertEqual(called, [])
        receipts = self.tool_receipts()
        self.assertEqual(receipts[-1]["tool"], "ghost_tool")
        self.assertEqual(receipts[-1]["decision"], "refused")
        self.assertEqual(receipts[-1]["reason"], "not-registered")
        second = _ModelHandler.requests[1]
        tool_message = [m for m in second["messages"] if m.get("role") == "tool"][-1]
        self.assertIn("not-registered", tool_message["content"])

    async def test_tool_outside_the_allow_list_is_refused(self):
        self.write_tools({"echo": ECHO_TOOL,
                          "files.read_text": {"kind": "builtin",
                                              "parameters": {"type": "object"}}},
                         allow=["echo"])
        _ModelHandler.script = [
            {"tool_calls": [tool_call("files.read_text", {"text": "x"})],
             "finish_reason": "tool_calls"},
            {"content": "ok"},
        ]
        with _Model() as base:
            reply, _ = await self.run_turn(base)
        self.assertEqual(reply, "ok")
        self.assertEqual(self.tool_receipts()[-1]["reason"], "not-allowed")
        # Only the allow-listed tool is advertised to the model.
        names = [t["function"]["name"] for t in _ModelHandler.requests[0]["tools"]]
        self.assertEqual(names, ["echo"])

    async def test_consequential_tool_needs_the_owner_token(self):
        self.write_tools({"send_message": {
            "kind": "builtin", "consequential": True,
            "parameters": {"type": "object",
                           "properties": {"to": {"type": "string"},
                                          "text": {"type": "string"}},
                           "required": ["to"]}}},
                         allow=["send_message"])
        sent = []
        handlers = {"send_message": lambda args: sent.append(dict(args)) or "sent"}
        _ModelHandler.script = [
            {"tool_calls": [tool_call("send_message", {"to": "ann", "text": "hi"})],
             "finish_reason": "tool_calls"},
            {"content": "not sent without approval"},
        ]
        with _Model() as base:
            reply, _ = await self.run_turn(base, handlers=handlers)
        self.assertEqual(reply, "not sent without approval")
        self.assertEqual(sent, [])
        # No token in the inbox: the gate refuses the malformed (absent) token.
        self.assertEqual(self.tool_receipts()[-1]["reason"], "approval-malformed")

        # Owner mints a token for exactly this action and args, but the inbox
        # is same-uid writable, so it is refused rather than trusted.
        token = agent.approve_action("send_message", {"to": "ann", "text": "hi"})
        self.approvals.write_text(json.dumps({"send_message": token}))
        _ModelHandler.script = [
            {"tool_calls": [tool_call("send_message", {"to": "ann", "text": "hi"},
                                      call_id="call_2")],
             "finish_reason": "tool_calls"},
            {"content": "still not sent"},
        ]
        _ModelHandler.requests = []
        with _Model() as base:
            reply, _ = await self.run_turn(base, handlers=handlers)
        self.assertEqual(reply, "still not sent")
        self.assertEqual(sent, [])
        records = [json.loads(line) for line in self.receipts.read_text().splitlines()]
        inbox = [r for r in records if r.get("receipt") == "approval-inbox"]
        self.assertEqual(inbox[-1]["decision"], "refused")
        self.assertEqual(inbox[-1]["reason"], "writable-by-agent-uid")
        self.assertNotIn(str(self.approvals), json.dumps(inbox[-1]))

        # Documented weaker mode: the operator accepts a same-uid inbox.
        _ModelHandler.script = [
            {"tool_calls": [tool_call("send_message", {"to": "ann", "text": "hi"},
                                      call_id="call_3")],
             "finish_reason": "tool_calls"},
            {"content": "sent"},
        ]
        _ModelHandler.requests = []
        with mock.patch.dict(os.environ, {"HELIX_APPROVALS_ALLOW_SAME_UID": "1"}):
            with _Model() as base:
                reply, _ = await self.run_turn(base, handlers=handlers)
        self.assertEqual(reply, "sent")
        self.assertEqual(sent, [{"to": "ann", "text": "hi"}])
        self.assertEqual(self.tool_receipts()[-1]["decision"], "executed")

    async def test_step_cap_bounds_a_tool_loop(self):
        self.write_tools({"echo": ECHO_TOOL}, allow=["echo"])
        _ModelHandler.script = [
            {"tool_calls": [tool_call("echo", {"text": "again"}, call_id="c%d" % i)],
             "finish_reason": "tool_calls"} for i in range(10)
        ]
        with _Model() as base:
            with self.assertRaises(runtime.StepCapExceeded):
                await self.run_turn(base, budget_steps=3)
        self.assertLessEqual(len(_ModelHandler.requests), 3)
        self.assertLessEqual(len(self.tool_receipts()), 2)

    async def test_tool_specs_are_empty_without_an_allow_list(self):
        self.write_tools({"echo": ECHO_TOOL}, allow=[])
        registry = toolbelt.load_registry(self.tools_path)
        self.assertEqual(registry.tool_specs(), [])
        self.write_tools({"echo": ECHO_TOOL}, allow=["echo"])
        specs = toolbelt.load_registry(self.tools_path).tool_specs()
        self.assertEqual([s["function"]["name"] for s in specs], ["echo"])


@requires_loop
class ApprovalsInboxTests(unittest.TestCase):
    """An approvals inbox the agent can write is not an approval."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-inbox-"))
        self.path = self.tmp / "approvals.json"

    def test_absent_inbox_is_trusted_but_yields_nothing(self):
        self.assertEqual(agent.approvals_inbox_status(self.path), (True, "absent"))
        with mock.patch.dict(os.environ, {"HELIX_APPROVALS_FILE": str(self.path)}):
            self.assertEqual(agent.approval_tokens(), {})

    def test_same_uid_inbox_is_refused(self):
        self.path.write_text("{}")
        os.chmod(self.path, 0o600)
        trusted, reason = agent.approvals_inbox_status(self.path)
        self.assertFalse(trusted)
        self.assertEqual(reason, "writable-by-agent-uid")
        with mock.patch.dict(os.environ, {"HELIX_APPROVALS_FILE": str(self.path)}):
            with self.assertLogs("helix-agent", level="ERROR") as logs:
                self.assertEqual(agent.approval_tokens(), {})
        self.assertTrue(any("approvals inbox refused" in line for line in logs.output))

    def test_group_or_world_writable_is_refused(self):
        self.path.write_text("{}")
        os.chmod(self.path, 0o606)
        self.assertEqual(agent.approvals_inbox_status(self.path),
                         (False, "writable-by-group-or-other"))

    def test_documented_opt_in_accepts_a_same_uid_inbox(self):
        self.path.write_text(json.dumps({"echo": "appr1.1.abc"}))
        os.chmod(self.path, 0o600)
        with mock.patch.dict(os.environ,
                             {"HELIX_APPROVALS_FILE": str(self.path),
                              "HELIX_APPROVALS_ALLOW_SAME_UID": "1"}):
            with self.assertLogs("helix-agent", level="WARNING") as logs:
                tokens = agent.approval_tokens()
        self.assertEqual(tokens, {"echo": "appr1.1.abc"})
        self.assertTrue(any("weaker" in line for line in logs.output))

    def test_refusal_never_leaks_the_path(self):
        self.path.write_text("{}")
        os.chmod(self.path, 0o600)
        receipts = self.tmp / "receipts.jsonl"
        with mock.patch.dict(os.environ, {"HELIX_APPROVALS_FILE": str(self.path),
                                          "HELIX_RECEIPTS_PATH": str(receipts)}):
            agent.approval_tokens()
        self.assertNotIn(str(self.path), receipts.read_text())
        record = json.loads(receipts.read_text().splitlines()[-1])
        self.assertEqual(record["receipt"], "approval-inbox")
        self.assertEqual(len(record["path_hash"]), 16)


if __name__ == "__main__":
    unittest.main()
