"""Wave 4 tests: MCP over HTTP/SSE (local server, no external service).

Run with the runtime venv (httpx/websockets/minipae):
    python -m unittest discover -s tests -v
"""
import json
import os
import pathlib
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

try:
    import minipae
except ImportError:
    minipae = None

toolbelt = None
_import_error = None
if minipae is not None:
    _tmpdir = tempfile.mkdtemp(prefix="helix-mcp-http-test-")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    try:
        import toolbelt as _toolbelt
        toolbelt = _toolbelt
    except Exception as exc:  # pragma: no cover - surfaced as skips
        _import_error = exc

requires_mcp = unittest.skipUnless(
    toolbelt is not None, "runtime unavailable: %s" % (_import_error,))

TOKEN_ENV = "HELIX_TEST_SSE_TOKEN"


class _SseHandler(BaseHTTPRequestHandler):
    mode = "ok"            # ok | wrong_type | malformed | slow | auth | drop_once | always_drop
    seen: list = []
    protocol_version = "HTTP/1.0"   # close per request: no lingering test sockets

    def _sse(self, payload: dict, status: int = 200,
             event_id: str | None = None) -> None:
        prefix = ("id: %s\n" % event_id) if event_id else ""
        body = (prefix + "event: message\ndata: " + json.dumps(payload) + "\n\n").encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:  # the client already gave up (timeout test)
            pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) or b"{}"
        body = json.loads(raw)
        type(self).seen.append({"body": body,
                                "auth": self.headers.get("Authorization", ""),
                                "last_event_id": self.headers.get("Last-Event-ID", "")})
        method = body.get("method")
        if method == "notifications/initialized":
            self.send_response(204)
            self.end_headers()
            return
        if type(self).mode == "auth" and self.headers.get("Authorization") != "Bearer sse-secret":
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if type(self).mode == "slow":
            time.sleep(1.5)
        if type(self).mode == "wrong_type":
            payload = b"not a json-rpc reply"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if type(self).mode == "malformed":
            payload = b"event: message\ndata: {this is not json}\n\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        params = body.get("params") or {}
        if method == "tools/call" and type(self).mode in ("drop_once", "always_drop"):
            resume = self.headers.get("Last-Event-ID", "")
            if type(self).mode == "drop_once" and resume:
                # Replay after the last event the client saw.
                self._sse({"jsonrpc": "2.0", "id": body.get("id"),
                           "result": {"content": [{"type": "text",
                                                   "text": "resumed:%s" % resume}],
                                      "isError": False}},
                          event_id="8")
                return
            # Send one event, then end the stream with no reply.
            payload = (b"id: 7\nevent: message\ndata: "
                       b'{"jsonrpc":"2.0","method":"notifications/progress"}\n\n')
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if method == "initialize":
            result = {"protocolVersion": toolbelt.MCP_PROTOCOL_VERSION,
                      "capabilities": {"tools": {}},
                      "serverInfo": {"name": "fake-sse", "version": "0.0.1"}}
        elif method == "tools/list":
            result = {"tools": [{"name": "read_text",
                                 "description": "Return the text argument",
                                 "inputSchema": {"type": "object",
                                                 "properties": {"text": {"type": "string"}},
                                                 "required": ["text"]}}]}
        elif method == "tools/call":
            arguments = params.get("arguments") or {}
            result = {"content": [{"type": "text",
                                   "text": str(arguments.get("text", ""))}],
                      "isError": False}
            self._sse({"jsonrpc": "2.0", "id": body.get("id"), "result": result},
                      event_id="9")
            return
        else:
            self._sse({"jsonrpc": "2.0", "id": body.get("id"),
                       "error": {"code": -32601, "message": "method not found"}})
            return
        self._sse({"jsonrpc": "2.0", "id": body.get("id"), "result": result})

    def log_message(self, *args):
        return


class _SseServer:
    def __init__(self, mode="ok"):
        _SseHandler.mode = mode
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _SseHandler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self):
        return "http://127.0.0.1:%d/mcp" % self.httpd.server_address[1]

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        try:  # drain handler threads so no test socket is left open
            for worker in list(getattr(self.httpd, "_threads", None) or []):
                worker.join(timeout=2)
        except TypeError:
            pass


SCHEMA = {"type": "object", "properties": {"text": {"type": "string"}},
          "required": ["text"]}


def config(url, *, tools=None, auth_ref=None, timeout_sec=5):
    server = {"name": "remote", "transport": "http", "url": url,
              "timeout_sec": timeout_sec,
              "tools": tools or [{"name": "read_text",
                                  "description": "Return the text argument",
                                  "parameters": SCHEMA}]}
    if auth_ref is not None:
        server["auth_ref"] = auth_ref
    return {"v": 1, "allow": ["remote.read_text"], "mcp_servers": [server]}


@requires_mcp
class McpHttpTests(unittest.TestCase):
    def setUp(self):
        _SseHandler.seen = []
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-mcp-http-"))
        self.receipts = self.tmp / "receipts.jsonl"
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_TOOL_ALLOWLIST": "",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    def registry(self, doc):
        path = self.tmp / "tools.json"
        path.write_text(json.dumps(doc))
        registry = toolbelt.load_registry(path)
        self.assertEqual(registry.problems, [], registry.problems)
        return registry

    def receipts_of(self):
        if not self.receipts.exists():
            return []
        return [json.loads(line) for line in self.receipts.read_text().splitlines()
                if line.strip()]

    def test_http_tool_executes_over_sse(self):
        with _SseServer() as server:
            registry = self.registry(config(server.url))
            ok, result = registry.execute("remote.read_text", {"text": "over sse"},
                                          receipts=self.receipts)
        self.assertTrue(ok, result)
        self.assertEqual(result["content"][0]["text"], "over sse")
        self.assertFalse(result.get("isError"))
        self.assertEqual(self.receipts_of()[-1]["decision"], "executed")
        self.assertEqual(self.receipts_of()[-1]["source"], "mcp:remote")
        # The schema is declared in config, so no tools/list round trip:
        # initialize, the initialized notification, then tools/call.
        methods = [entry["body"].get("method") for entry in _SseHandler.seen]
        self.assertEqual(methods, ["initialize", "notifications/initialized",
                                   "tools/call"])

    def test_wrong_content_type_is_a_named_refusal(self):
        with _SseServer("wrong_type") as server:
            registry = self.registry(config(server.url))
            ok, reason = registry.execute("remote.read_text", {"text": "x"},
                                          receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "mcp-content-type")
        self.assertEqual(self.receipts_of()[-1]["decision"], "refused")
        self.assertEqual(self.receipts_of()[-1]["reason"], "mcp-content-type")

    def test_malformed_event_is_a_named_refusal(self):
        with _SseServer("malformed") as server:
            registry = self.registry(config(server.url))
            ok, reason = registry.execute("remote.read_text", {"text": "x"},
                                          receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "mcp-malformed-event")
        self.assertEqual(self.receipts_of()[-1]["reason"], "mcp-malformed-event")

    def test_unreachable_server_is_a_named_refusal(self):
        # Bind then release a port so nothing is listening on it.
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        registry = self.registry(config("http://127.0.0.1:%d/mcp" % port))
        ok, reason = registry.execute("remote.read_text", {"text": "x"},
                                      receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "mcp-unreachable")
        self.assertEqual(self.receipts_of()[-1]["reason"], "mcp-unreachable")

    def test_timeout_is_a_named_refusal(self):
        with _SseServer("slow") as server:
            registry = self.registry(config(server.url, timeout_sec=0.3))
            ok, reason = registry.execute("remote.read_text", {"text": "x"},
                                          receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "mcp-timeout")
        self.assertEqual(self.receipts_of()[-1]["reason"], "mcp-timeout")

    def test_auth_is_referenced_not_inlined(self):
        doc = config("http://127.0.0.1:9/mcp",
                     auth_ref={"kind": "env", "name": TOKEN_ENV})
        self.assertNotIn("sse-secret", json.dumps(doc))
        with _SseServer("auth") as server:
            doc["mcp_servers"][0]["url"] = server.url
            registry = self.registry(doc)
            with mock.patch.dict(os.environ, {TOKEN_ENV: "sse-secret"}):
                ok, result = registry.execute("remote.read_text", {"text": "authed"},
                                              receipts=self.receipts)
            self.assertTrue(ok, result)
            self.assertEqual(_SseHandler.seen[-1]["auth"], "Bearer sse-secret")

            # A missing referenced credential refuses before the call.
            os.environ.pop(TOKEN_ENV, None)
            ok, reason = registry.execute("remote.read_text", {"text": "x"},
                                          receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "mcp-auth-unresolved")

    def test_dropped_stream_resumes_with_last_event_id(self):
        with _SseServer("drop_once") as server:
            registry = self.registry(config(server.url))
            ok, result = registry.execute("remote.read_text", {"text": "x"},
                                          receipts=self.receipts)
        self.assertTrue(ok, result)
        call_attempts = [entry for entry in _SseHandler.seen
                         if entry["body"].get("method") == "tools/call"]
        self.assertEqual(len(call_attempts), 2)
        self.assertEqual(call_attempts[0]["last_event_id"], "")
        self.assertEqual(call_attempts[1]["last_event_id"], "7")
        self.assertEqual(result["content"][0]["text"], "resumed:7")
        # One executed receipt: a resumed stream is one call, not two.
        decisions = [r["decision"] for r in self.receipts_of()
                     if r.get("tool") == "remote.read_text"]
        self.assertEqual(decisions, ["executed"])

    def test_unresumable_stream_is_a_named_refusal(self):
        with _SseServer("always_drop") as server:
            registry = self.registry(config(server.url))
            ok, reason = registry.execute("remote.read_text", {"text": "x"},
                                          receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "mcp-stream-truncated")
        self.assertEqual(self.receipts_of()[-1]["reason"], "mcp-stream-truncated")
        # Bounded: one request plus MAX_RESUMES (2) resumes, never endless.
        self.assertEqual(len([e for e in _SseHandler.seen
                              if e["body"].get("method") == "tools/call"]),
                         1 + toolbelt.McpHttpClient.MAX_RESUMES)

    def test_stdio_transport_still_works(self):
        fake = str(pathlib.Path(__file__).resolve().parent / "fake_mcp_server.py")
        doc = {"v": 1, "allow": ["local.read_text"], "mcp_servers": [{
            "name": "local", "transport": "stdio", "command": [sys.executable, fake],
            "tools": [{"name": "read_text"}]}]}
        with _SseServer() as server:  # a live http server proves nothing leaks across
            registry = self.registry(doc)
            ok, result = registry.execute("local.read_text", {"text": "stdio ok"},
                                          receipts=self.receipts)
            self.assertTrue(ok, result)
            self.assertEqual(result["content"][0]["text"], "stdio ok")
            self.assertTrue(server.url.startswith("http://"))

    def test_http_without_url_declares_the_problem(self):
        doc = {"v": 1, "allow": ["remote.read_text"], "mcp_servers": [{
            "name": "remote", "transport": "http",
            "tools": [{"name": "read_text"}]}]}
        path = self.tmp / "tools.json"
        path.write_text(json.dumps(doc))
        registry = toolbelt.load_registry(path)
        self.assertIn("mcp-http-without-url:remote", registry.problems)
        self.assertEqual(registry.execute("remote.read_text", {},
                                          receipts=self.receipts)[1], "no-transport")


if __name__ == "__main__":
    unittest.main()
