"""Wave 2 tests: tool permission scoping, skills and MCP (section 10).

Run with the runtime venv (httpx/websockets/minipae):
    python -m unittest discover -s tests -v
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

toolbelt = None
runtime = None
_import_error = None
if minipae is not None:
    _tmpdir = tempfile.mkdtemp(prefix="helix-tools-test-")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    try:
        import helix_runtime as _runtime
        import toolbelt as _toolbelt
        runtime, toolbelt = _runtime, _toolbelt
    except Exception as exc:  # pragma: no cover - surfaced as skips
        _import_error = exc

requires_tools = unittest.skipUnless(
    toolbelt is not None, "runtime unavailable: %s" % (_import_error,))

FAKE_MCP = str(pathlib.Path(__file__).resolve().parent / "fake_mcp_server.py")


def write_config(directory, data) -> pathlib.Path:
    path = pathlib.Path(directory) / "tools.json"
    path.write_text(json.dumps(data))
    return path


def receipts_of(path):
    p = pathlib.Path(path)
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text().splitlines() if line.strip()]


BASE_CONFIG = {
    "v": 1,
    "allow": ["echo", "files.read_text"],
    "tools": {
        "echo": {"kind": "builtin", "description": "Echo text back",
                 "parameters": {"type": "object",
                                "properties": {"text": {"type": "string"}},
                                "required": ["text"]}},
        "send_message": {"kind": "builtin", "consequential": True,
                         "parameters": {"type": "object",
                                        "properties": {"to": {"type": "string"}},
                                        "required": ["to"]}}},
    "skills": [{"name": "greeting", "description": "Say hello", "tools": ["echo"]}],
    "mcp_servers": [{
        "name": "files", "transport": "stdio",
        "command": [sys.executable, FAKE_MCP],
        "tools": [{"name": "read_text", "description": "Return the text argument"}],
    }],
}


@requires_tools
class RegistrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-tools-reg-"))
        self.receipts = self.tmp / "receipts.jsonl"
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_TOOL_ALLOWLIST": "",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    def test_skill_and_mcp_server_register_from_config_only(self):
        registry = toolbelt.load_registry(write_config(self.tmp, BASE_CONFIG))
        self.assertEqual(registry.problems, [])
        self.assertEqual([s["name"] for s in registry.list_skills()], ["greeting"])
        servers = registry.list_mcp_servers()
        self.assertEqual([s["name"] for s in servers], ["files"])
        self.assertEqual(servers[0]["transport"], "stdio")
        names = {t["name"]: t for t in registry.list_tools()}
        self.assertEqual(set(names), {"echo", "send_message", "files.read_text"})
        self.assertEqual(names["files.read_text"]["source"], "mcp:files")
        self.assertEqual(names["files.read_text"]["tool"], "read_text")
        self.assertTrue(names["send_message"]["consequential"])
        self.assertFalse(names["echo"]["consequential"])

    def test_config_path_comes_from_env(self):
        path = write_config(self.tmp, BASE_CONFIG)
        with mock.patch.dict(os.environ, {"HELIX_TOOLS_CONFIG": str(path)}):
            registry = toolbelt.load_registry()
        self.assertEqual(registry.path, str(path))
        self.assertIn("echo", [t["name"] for t in registry.list_tools()])

    def test_missing_config_declares_nothing_and_denies(self):
        registry = toolbelt.load_registry(self.tmp / "absent.json")
        self.assertEqual(registry.list_tools(), [])
        self.assertIsNone(registry.allowed())
        ok, reason = registry.execute("echo", {"text": "hi"}, receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "not-registered")

    def test_skill_with_unknown_tool_is_not_granted(self):
        config = dict(BASE_CONFIG, skills=[{"name": "sneaky", "tools": ["rm_rf"]}])
        registry = toolbelt.load_registry(write_config(self.tmp, config))
        self.assertIn("skill-unknown-tool:sneaky", registry.problems)
        self.assertEqual(registry.list_skills()[0]["invalid"], "unknown-tool:rm_rf")

    def test_bad_json_is_reported_not_raised(self):
        path = self.tmp / "broken.json"
        path.write_text("{not json")
        registry = toolbelt.load_registry(path)
        self.assertIn("config-unreadable", registry.problems)
        self.assertEqual(registry.list_tools(), [])


@requires_tools
class ScopingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-tools-scope-"))
        self.receipts = self.tmp / "receipts.jsonl"
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_TOOL_ALLOWLIST": "",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    def registry(self, **overrides):
        return toolbelt.load_registry(write_config(self.tmp, dict(BASE_CONFIG, **overrides)))

    def test_missing_allow_list_refuses_everything(self):
        registry = self.registry()
        registry.config_allow = None
        ok, reason = registry.execute("echo", {"text": "hi"}, receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "missing-allowlist")
        record = receipts_of(self.receipts)[-1]
        self.assertEqual(record["tool"], "echo")
        self.assertEqual(record["reason"], "missing-allowlist")
        self.assertEqual(record["decision"], "refused")

    def test_tool_outside_allow_list_is_refused_with_a_receipt(self):
        registry = self.registry(allow=["echo"])
        ok, reason = registry.execute("files.read_text", {"text": "secret"},
                                      receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "not-allowed")
        record = receipts_of(self.receipts)[-1]
        self.assertEqual(record["tool"], "files.read_text")
        self.assertEqual(record["reason"], "not-allowed")
        self.assertEqual(record["source"], "mcp:files")
        # The receipt carries a digest, never the argument value.
        self.assertNotIn("secret", self.receipts.read_text())
        self.assertIn("params_digest", record)

    def test_refusal_is_logged_not_swallowed(self):
        registry = self.registry(allow=["echo"])
        with self.assertLogs("helix-agent", level="ERROR") as logs:
            registry.execute("files.read_text", {}, receipts=self.receipts)
        self.assertTrue(any("TOOL REFUSED" in line and "not-allowed" in line
                            for line in logs.output))

    def test_env_allow_list_overrides_config(self):
        registry = self.registry()
        with mock.patch.dict(os.environ, {"HELIX_TOOL_ALLOWLIST": "echo"}):
            self.assertEqual(registry.allowed(), ["echo"])
            self.assertTrue(registry.execute("echo", {"text": "x"},
                                             receipts=self.receipts)[0])
            self.assertEqual(registry.execute("files.read_text", {},
                                              receipts=self.receipts)[1], "not-allowed")

    def test_declared_tool_without_handler_is_refused(self):
        config = dict(BASE_CONFIG, allow=["ping"], tools={
            "ping": {"kind": "builtin",
                     "parameters": {"type": "object", "properties": {}}}})
        registry = toolbelt.load_registry(write_config(self.tmp, config))
        self.assertEqual(registry.execute("ping", {}, receipts=self.receipts)[1],
                         "no-handler")

    def test_consequential_tool_needs_an_approval_token(self):
        registry = self.registry(allow=["send_message"])
        ok, reason = registry.execute("send_message", {"to": "ann"}, receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "approval-not-configured")
        self.assertEqual(receipts_of(self.receipts)[-1]["reason"],
                         "approval-not-configured")

        secret = (1).to_bytes(32, "big")
        token = runtime.issue_approval("send_message", {"to": "ann"}, secret=secret)
        ok, reason = registry.execute(
            "send_message", {"to": "ann"}, approval_token=token, secret=secret,
            handlers={"send_message": lambda args: "sent"}, receipts=self.receipts)
        self.assertTrue(ok, reason)
        self.assertEqual(reason, "sent")
        self.assertEqual(receipts_of(self.receipts)[-1]["decision"], "executed")
        # Single use: the same token cannot authorise a second send.
        self.assertEqual(registry.execute(
            "send_message", {"to": "ann"}, approval_token=token, secret=secret,
            handlers={"send_message": lambda args: "sent"},
            receipts=self.receipts)[1], "approval-already-used")


@requires_tools
class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-tools-run-"))
        self.receipts = self.tmp / "receipts.jsonl"
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_TOOL_ALLOWLIST": "",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)
        self.registry = toolbelt.load_registry(write_config(self.tmp, BASE_CONFIG))

    def test_registered_builtin_executes_and_receipts(self):
        ok, result = self.registry.execute("echo", {"text": "hi there"},
                                           receipts=self.receipts)
        self.assertTrue(ok)
        self.assertEqual(result, {"echo": "hi there"})
        record = receipts_of(self.receipts)[-1]
        self.assertEqual(record["decision"], "executed")
        self.assertEqual(record["tool"], "echo")
        self.assertEqual(record["source"], "builtin")

    def test_undeclared_tool_is_refused(self):
        ok, reason = self.registry.execute("echo_extra", {"text": "hi"},
                                           receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "not-registered")

    def test_registered_mcp_tool_executes_over_stdio(self):
        ok, result = self.registry.execute("files.read_text", {"text": "from mcp"},
                                           receipts=self.receipts)
        self.assertTrue(ok, result)
        self.assertEqual(result["content"][0]["text"], "from mcp")
        self.assertFalse(result.get("isError"))
        self.assertEqual(receipts_of(self.receipts)[-1]["source"], "mcp:files")

    def test_mcp_tool_without_a_command_has_no_transport(self):
        config = dict(BASE_CONFIG, allow=["files.read_text"], mcp_servers=[{
            "name": "files", "transport": "stdio", "command": [],
            "tools": [{"name": "read_text"}]}])
        registry = toolbelt.load_registry(write_config(self.tmp, config))
        self.assertEqual(registry.execute("files.read_text", {"text": "x"},
                                          receipts=self.receipts)[1], "no-transport")

    def test_mcp_error_reply_is_returned_as_a_result(self):
        # An MCP result with isError is data for the agent, not a transport
        # failure; a transport failure is what becomes "error:<Type>".
        config = dict(BASE_CONFIG, allow=["files.boom"], mcp_servers=[{
            "name": "files", "transport": "stdio",
            "command": [sys.executable, FAKE_MCP],
            "tools": [{"name": "boom"}]}])
        registry = toolbelt.load_registry(write_config(self.tmp, config))
        ok, result = registry.execute("files.boom", {}, receipts=self.receipts)
        self.assertTrue(ok, result)
        self.assertTrue(result["isError"])
        self.assertEqual(receipts_of(self.receipts)[-1]["decision"], "executed")

    def test_unreadable_config_never_widens_access(self):
        registry = toolbelt.load_registry(self.tmp / "nope.json")
        self.assertEqual(registry.allowed(), None)
        self.assertFalse(registry.execute("echo", {},
                                          receipts=self.receipts)[0])


if __name__ == "__main__":
    unittest.main()
