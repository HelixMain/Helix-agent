"""Tool health probes: ok / fail / skip, with skip never a pass.

    python -m unittest discover -s tests -v

The probes use the real stdio and HTTP MCP clients against a real child
process and a local HTTP server; no external service is touched.
"""
import http.server
import json
import os
import pathlib
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

toolbelt = None
tool_health = None
provider_health = None
_import_error = None
try:
    import toolbelt as _toolbelt
    import tool_health as _tool_health
    import provider_health as _provider_health
    toolbelt, tool_health, provider_health = _toolbelt, _tool_health, _provider_health
except Exception as exc:  # pragma: no cover - surfaced as skips
    _import_error = exc

requires_tools = unittest.skipUnless(
    tool_health is not None, "tool runtime unavailable: %s" % (_import_error,))

FAKE_MCP = str(pathlib.Path(__file__).resolve().parent / "fake_mcp_server.py")
KEY_ENV = "HELIX_TEST_TOOL_KEY"
ECHO_SCHEMA = {"type": "object", "properties": {"text": {"type": "string"}},
               "required": ["text"]}


def _closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class _PlainHTTP(http.server.BaseHTTPRequestHandler):
    """Answers every POST with a non-MCP content type."""

    protocol_version = "HTTP/1.0"

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        raw = b"not an mcp reply"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        return


class _PlainServer:
    def __enter__(self):
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _PlainHTTP)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return "http://127.0.0.1:%d/mcp" % self.httpd.server_address[1]

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


@requires_tools
class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-tool-health-"))
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            "HELIX_TOOL_ALLOWLIST": "",
            KEY_ENV: "key-from-env",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    def probe(self, doc):
        path = self.tmp / "tools.json"
        path.write_text(json.dumps(doc))
        return tool_health.probe_registry(toolbelt.load_registry(path))

    def by_tool(self, report):
        return {result["tool"]: result for result in report["results"]}

    # -- builtins --------------------------------------------------------
    def test_ready_builtin_is_ok(self):
        report = self.probe({"v": 1, "allow": ["echo"],
                             "tools": {"echo": {"kind": "builtin",
                                                "parameters": ECHO_SCHEMA}}})
        result = self.by_tool(report)["echo"]
        self.assertEqual(result["status"], "ok")
        self.assertEqual(report["counts"], {"ok": 1, "fail": 0, "skip": 0})
        self.assertTrue(report["ok"])
        self.assertTrue(report["complete"])

    def test_builtin_without_schema_fails_by_name(self):
        report = self.probe({"v": 1, "allow": ["echo"],
                             "tools": {"echo": {"kind": "builtin"}}})
        result = self.by_tool(report)["echo"]
        self.assertEqual((result["status"], result["code"]), ("fail", "no-schema"))
        self.assertFalse(report["ok"])

    def test_unsupported_schema_keyword_fails_not_guesses(self):
        report = self.probe({"v": 1, "allow": ["echo"],
                             "tools": {"echo": {"kind": "builtin",
                                                "parameters": {"$ref": "#/x"}}}})
        result = self.by_tool(report)["echo"]
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["code"], "unsupported-schema")

    def test_declared_builtin_without_a_handler_fails(self):
        report = self.probe({"v": 1, "allow": ["rm_rf"],
                             "tools": {"rm_rf": {"kind": "builtin",
                                                 "parameters": {"type": "object"}}}})
        result = self.by_tool(report)["rm_rf"]
        self.assertEqual((result["status"], result["code"]), ("fail", "no-handler"))

    def test_tool_outside_the_allow_list_is_skipped_with_a_reason(self):
        report = self.probe({"v": 1, "allow": ["echo"], "tools": {
            "echo": {"kind": "builtin", "parameters": ECHO_SCHEMA},
            "send_message": {"kind": "builtin", "consequential": True,
                             "parameters": {"type": "object"}}}})
        result = self.by_tool(report)["send_message"]
        self.assertEqual((result["status"], result["code"]), ("skip", "not-allowed"))
        self.assertTrue(report["ok"])          # nothing failed
        self.assertFalse(report["complete"])   # but not everything was checked

    def test_no_allow_list_skips_every_declared_tool(self):
        report = self.probe({"v": 1, "tools": {
            "echo": {"kind": "builtin", "parameters": ECHO_SCHEMA}}})
        result = self.by_tool(report)["echo"]
        self.assertEqual((result["status"], result["code"]),
                         ("skip", "missing-allowlist"))
        self.assertFalse(report["complete"])

    def test_a_probe_never_executes_a_tool(self):
        receipts = self.tmp / "receipts.jsonl"
        with mock.patch.dict(os.environ, {"HELIX_RECEIPTS_PATH": str(receipts)}):
            report = self.probe({"v": 1, "allow": ["echo"], "tools": {
                "echo": {"kind": "builtin", "parameters": ECHO_SCHEMA}}})
        # Readiness is read from the declaration: no tool call, so no receipt
        # and no approval token was needed for the probe.
        self.assertEqual(self.by_tool(report)["echo"]["status"], "ok")
        self.assertFalse(receipts.exists())

    # -- MCP -------------------------------------------------------------
    def test_reachable_stdio_server_and_its_declared_tool_are_ok(self):
        report = self.probe({"v": 1, "allow": ["files.read_text"], "mcp_servers": [{
            "name": "files", "transport": "stdio",
            "command": [sys.executable, FAKE_MCP],
            "tools": [{"name": "read_text"}]}]})
        result = self.by_tool(report)["files.read_text"]
        self.assertEqual(result["status"], "ok", result)
        self.assertEqual(result["transport"], "stdio")
        self.assertTrue(report["complete"])

    def test_server_tool_that_is_not_advertised_fails(self):
        report = self.probe({"v": 1, "allow": ["files.ghost"], "mcp_servers": [{
            "name": "files", "transport": "stdio",
            "command": [sys.executable, FAKE_MCP],
            "tools": [{"name": "ghost"}]}]})
        result = self.by_tool(report)["files.ghost"]
        self.assertEqual((result["status"], result["code"]), ("fail", "not-advertised"))

    def test_server_tool_without_a_schema_fails(self):
        report = self.probe({"v": 1, "allow": ["files.plain"], "mcp_servers": [{
            "name": "files", "transport": "stdio",
            "command": [sys.executable, FAKE_MCP],
            "tools": [{"name": "plain"}]}]})
        result = self.by_tool(report)["files.plain"]
        self.assertEqual((result["status"], result["code"]), ("fail", "no-schema"))

    def test_an_undeclared_server_tool_is_never_reported_ready(self):
        report = self.probe({"v": 1, "allow": ["files.read_text"], "mcp_servers": [{
            "name": "files", "transport": "stdio",
            "command": [sys.executable, FAKE_MCP],
            "tools": [{"name": "read_text"}]}]})
        # The server also advertises `boom` and `plain`; this runtime cannot
        # call them, so health must not claim them as ready either.
        self.assertNotIn("files.boom", self.by_tool(report))
        self.assertNotIn("files.plain", self.by_tool(report))
        self.assertTrue(report["ok"])
        self.assertTrue(report["complete"])

    def test_a_missing_mcp_command_fails_without_spawning(self):
        report = self.probe({"v": 1, "allow": ["files.read_text"], "mcp_servers": [{
            "name": "files", "transport": "stdio",
            "command": [str(self.tmp / "does-not-exist")],
            "tools": [{"name": "read_text"}]}]})
        result = self.by_tool(report)["files.read_text"]
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["code"], "mcp-unreachable")
        self.assertIn("FileNotFoundError", result["detail"])

    def test_an_unreachable_http_server_fails(self):
        url = "http://127.0.0.1:%d/mcp" % _closed_port()
        report = self.probe({"v": 1, "allow": ["web.search"], "mcp_servers": [{
            "name": "web", "transport": "http", "url": url,
            "tools": [{"name": "search"}]}]})
        result = self.by_tool(report)["web.search"]
        self.assertEqual((result["status"], result["code"]), ("fail", "mcp-unreachable"))

    def test_a_wrong_content_type_fails_by_name(self):
        with _PlainServer() as url:
            report = self.probe({"v": 1, "allow": ["web.search"], "mcp_servers": [{
                "name": "web", "transport": "http", "url": url,
                "tools": [{"name": "search"}]}]})
        result = self.by_tool(report)["web.search"]
        self.assertEqual((result["status"], result["code"]), ("fail", "mcp-content-type"))

    def test_an_unresolved_credential_is_a_skip_not_a_pass(self):
        report = self.probe({"v": 1, "allow": ["web.search"], "mcp_servers": [{
            "name": "web", "transport": "http",
            "url": "http://127.0.0.1:%d/mcp" % _closed_port(),
            "auth_ref": {"kind": "env", "name": "HELIX_TEST_TOOL_HEALTH_ABSENT"},
            "tools": [{"name": "search"}]}]})
        result = self.by_tool(report)["web.search"]
        self.assertEqual((result["status"], result["code"]),
                         ("skip", "mcp-auth-unresolved"))
        self.assertFalse(report["complete"])

    # -- config and summary ---------------------------------------------
    def test_empty_registry_is_complete_because_nothing_exists_to_check(self):
        report = self.probe({})
        self.assertEqual(report["declared"], 0)
        self.assertEqual(report["counts"], {"ok": 0, "fail": 0, "skip": 0})
        self.assertTrue(report["ok"])
        self.assertTrue(report["complete"])

    def test_a_config_problem_is_a_failure_not_a_silent_empty_list(self):
        path = self.tmp / "broken.json"
        path.write_text("{not json")
        report = tool_health.probe_registry(toolbelt.load_registry(path))
        result = self.by_tool(report)["(config)"]
        self.assertEqual(result["status"], "fail")
        self.assertIn("config-unreadable", report["problems"])
        self.assertFalse(report["ok"])


@requires_tools
class CombinedHealthTests(unittest.TestCase):
    """`--health` reports model and tool health in one verdict."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-health-combined-"))
        self.tools_path = self.tmp / "tools.json"
        self.registry_path = self.tmp / "registry.json"
        self.registry_path.write_text(json.dumps({
            "schema": "helix.provider-registry/1",
            "providers": {"llm": {
                "adapter": "openai-compatible",
                "base_url": "https://api.example/v1",
                "model": "primary-model",
                "credential_ref": "env:%s" % KEY_ENV,
                "timeout_sec": 2}},
        }))
        self._env = mock.patch.dict(os.environ, {
            "HELIX_CONFIG": str(self.registry_path),
            "HELIX_PROVIDER_REGISTRY": "",
            "HELIX_TOOLS_CONFIG": str(self.tools_path),
            "HELIX_TOOL_ALLOWLIST": "",
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            KEY_ENV: "",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    def combined(self):
        import asyncio
        models = asyncio.run(provider_health.health_report(
            request=lambda *a: (200, "body"), sleep=lambda _s: None))
        return provider_health.with_tools(models, tool_health.run())

    def test_a_broken_tool_makes_the_whole_report_fail(self):
        self.tools_path.write_text(json.dumps({
            "v": 1, "allow": ["echo"], "tools": {"echo": {"kind": "builtin"}}}))
        report = self.combined()
        # The model side had no credential, so it skipped; the tool failed.
        self.assertFalse(report["ok"])
        self.assertEqual(report["tools"]["counts"]["fail"], 1)
        self.assertEqual(provider_health.exit_code(report), 1)
        text = provider_health.render(report)
        self.assertIn("FAILED", text)
        self.assertIn("tool(s)", text)

    def test_a_skipped_tool_keeps_an_otherwise_healthy_run_unverified(self):
        self.tools_path.write_text(json.dumps({
            "v": 1, "allow": [], "tools": {
                "echo": {"kind": "builtin", "parameters": ECHO_SCHEMA}}}))
        report = self.combined()
        self.assertTrue(report["ok"])
        self.assertFalse(report["complete"])
        self.assertEqual(provider_health.exit_code(report), 3)
        text = provider_health.render(report)
        self.assertIn("NOT verified", text)
        self.assertIn("tool(s)", text)


class HealthCliToolTests(unittest.TestCase):
    """The one command path: subclass-free, real subprocess."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-health-cli-tools-"))

    def run_cli(self, tools_doc, args=("--json",)):
        tools_path = self.tmp / "tools.json"
        tools_path.write_text(json.dumps(tools_doc))
        registry = self.tmp / "registry.json"
        registry.write_text(json.dumps({
            "schema": "helix.provider-registry/1",
            "providers": {"llm": {
                "adapter": "openai-compatible",
                "base_url": "https://api.example/v1",
                "model": "primary-model",
                "credential_ref": "env:%s" % KEY_ENV}}}))
        env = {key: value for key, value in os.environ.items()
               if key not in ("HELIX_NSEC_HEX", "NIPAE_NSEC")}
        env.update({
            "HELIX_CONFIG": str(registry),
            "HELIX_PROVIDER_REGISTRY": "",
            "HELIX_TOOLS_CONFIG": str(tools_path),
            "HELIX_TOOL_ALLOWLIST": "",
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            KEY_ENV: "",
            "PYTHONPATH": str(REPO_ROOT) + os.pathsep + "/workspace/agent-mesh-suite/minipae",
        })
        import subprocess
        return subprocess.run([sys.executable, str(REPO_ROOT / "agent.py"),
                               "--health", *args],
                              capture_output=True, text=True, env=env, timeout=120)

    def test_cli_json_carries_both_sections_and_fails_on_a_bad_tool(self):
        proc = self.run_cli({"v": 1, "allow": ["echo"],
                             "tools": {"echo": {"kind": "builtin"}}})
        self.assertEqual(proc.returncode, 1, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["counts"], {"ok": 0, "fail": 0, "skip": 1})
        self.assertEqual(report["tools"]["counts"]["fail"], 1)
        self.assertFalse(report["ok"])

    def test_cli_says_not_verified_when_a_tool_was_skipped(self):
        proc = self.run_cli({"v": 1, "allow": [], "tools": {
            "echo": {"kind": "builtin", "parameters": ECHO_SCHEMA}}}, args=())
        self.assertEqual(proc.returncode, 3, proc.stderr)
        text = proc.stdout
        self.assertIn("tools:", text)
        self.assertIn("NOT verified", text)
        self.assertIn("tool(s) skipped", text)


if __name__ == "__main__":
    unittest.main()
