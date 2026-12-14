"""Per-task tool history and the bounded retry policy (§10).

    python -m unittest discover -s tests -v

Everything here is local: a stub `mcp_call`, a builtin handler, and one
separate Python process to prove the history survives a restart.
"""
import json
import os
import pathlib
import subprocess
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

agent = runtime = toolbelt = tool_history = None
_import_error = None
if minipae is not None:
    _tmpdir = tempfile.mkdtemp(prefix="helix-tool-history-")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    os.environ.setdefault("HELIX_NSEC_HEX", (1).to_bytes(32, "big").hex())
    os.environ.setdefault("HELIX_PUBKEY_HEX", minipae.pubkey_from_secret(1).hex())
    try:
        import helix_runtime as _runtime
        import toolbelt as _toolbelt
        import tool_history as _tool_history
        import agent as _agent
        runtime, toolbelt = _runtime, _toolbelt
        tool_history, agent = _tool_history, _agent
    except Exception as exc:  # pragma: no cover - surfaced as skips
        _import_error = exc

requires_history = unittest.skipUnless(
    tool_history is not None, "runtime unavailable: %s" % (_import_error,))

SECRET = (1).to_bytes(32, "big")
DIGEST_RE = r"^[0-9a-f]{64}$"
SENTINEL = "hunter2-sentinel-value"

SEARCH_SCHEMA = {"type": "object",
                 "properties": {"q": {"type": "string"}},
                 "required": ["q"], "additionalProperties": False}
POST_SCHEMA = {"type": "object",
               "properties": {"text": {"type": "string"}},
               "required": ["text"], "additionalProperties": False}
ECHO_SCHEMA = {"type": "object",
               "properties": {"text": {"type": "string"}},
               "required": ["text"], "additionalProperties": False}


def mcp_doc(*, allow=("web.search", "web.post"), post_consequential=True):
    return {
        "v": 1, "allow": list(allow),
        "mcp_servers": [{
            "name": "web", "transport": "stdio", "command": ["/bin/true"],
            "tools": [
                {"name": "search", "parameters": SEARCH_SCHEMA},
                {"name": "post", "consequential": post_consequential,
                 "parameters": POST_SCHEMA},
            ]}]}


@requires_history
class HistoryRecordTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-history-"))
        self.receipts = self.tmp / "receipts.jsonl"
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            "HELIX_RECEIPTS_PATH": str(self.receipts),
            "HELIX_APPROVALS_FILE": str(self.tmp / "approvals.json"),
            "HELIX_TOOL_ALLOWLIST": "",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    def registry(self, doc):
        path = self.tmp / "tools.json"
        path.write_text(json.dumps(doc))
        return toolbelt.load_registry(path)

    def file_text(self, task_id):
        return tool_history.path_for(task_id).read_text()

    def test_a_granted_call_is_recorded_with_digest_not_values(self):
        registry = self.registry(mcp_doc(allow=["web.search"]))
        result = registry.execute("web.search", {"q": SENTINEL}, task_id="task-a",
                                  call_id="call_1",
                                  mcp_call=lambda server, tool, args: {"hits": 1})
        self.assertTrue(result[0])
        records = tool_history.read("task-a")
        self.assertEqual(len(records), 1)
        entry = records[0]
        self.assertEqual(entry["receipt"], "tool_call")
        self.assertEqual(entry["task_id"], "task-a")
        self.assertEqual(entry["tool"], "web.search")
        self.assertEqual(entry["transport"], "stdio")
        self.assertEqual(entry["decision"], "granted")
        self.assertEqual(entry["reason"], "ok")
        self.assertEqual(entry["attempt"], 1)
        self.assertEqual(entry["call_id"], "call_1")
        self.assertIsInstance(entry["ts"], float)
        self.assertRegex(entry["params_digest"], DIGEST_RE)
        # The value is never written: a report can say which call, not what.
        self.assertNotIn(SENTINEL, self.file_text("task-a"))

    def test_a_refusal_is_recorded_as_refused_with_its_fault_class(self):
        registry = self.registry(mcp_doc(allow=["web.search"]))
        calls = []
        ok, payload = registry.execute(
            "web.search", {"q": "x"}, task_id="task-b", call_id="call_2",
            mcp_call=lambda *a: calls.append(a) or {"hits": 0})
        self.assertTrue(ok)
        ok, payload = registry.execute(
            "web.post", {"text": "x"}, task_id="task-b", call_id="call_3",
            mcp_call=lambda *a: calls.append(a) or {"ok": True})
        self.assertFalse(ok)
        self.assertEqual(payload, "not-allowed")
        self.assertEqual(len(calls), 1)
        last = tool_history.read("task-b")[-1]
        self.assertEqual((last["decision"], last["reason"], last["fault"]),
                         ("refused", "not-allowed", "refused"))

    def test_a_transport_failure_is_failed_not_refused(self):
        registry = self.registry(mcp_doc(allow=["web.search"]))

        def broken(server, tool, args):
            raise toolbelt.McpUnreachable("connection refused")

        ok, payload = registry.execute("web.search", {"q": "x"}, task_id="task-c",
                                       mcp_call=broken)
        self.assertFalse(ok)
        self.assertEqual(payload, "mcp-unreachable")
        entry = tool_history.read("task-c")[-1]
        self.assertEqual((entry["decision"], entry["fault"]),
                         ("failed", "transport"))

    def test_a_command_survives_a_restart_and_is_reachable_without_running(self):
        registry = self.registry(mcp_doc(allow=["web.search"]))
        registry.execute("web.search", {"q": "one"}, task_id="task-restart",
                         call_id="call_r1",
                         mcp_call=lambda *a: {"hits": 1})
        before = tool_history.read("task-restart")
        self.assertEqual(len(before), 1)

        # A separate interpreter: no shared memory, same state directory.
        code = ("import json,sys; import tool_history; "
                "print(json.dumps(tool_history.report(sys.argv[1]), sort_keys=True))")
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        proc = subprocess.run([sys.executable, "-c", code, "task-restart"],
                              capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(len(report["records"]), 1)
        self.assertEqual(report["counts"], {"granted": 1, "refused": 0, "failed": 0})
        self.assertEqual(report["records"][0]["tool"], "web.search")

        # A fresh process did not execute anything: the handler was never
        # consulted, and the on-disk record is unchanged.
        self.assertEqual(tool_history.read("task-restart"), before)

    def test_unknown_task_report_is_empty_and_honest(self):
        report = tool_history.report("no-such-task")
        self.assertFalse(report["exists"])
        self.assertEqual(report["records"], [])
        self.assertIn("no records", tool_history.render(report))


@requires_history
class RetryPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-retry-"))
        self.receipts = self.tmp / "receipts.jsonl"
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            "HELIX_RECEIPTS_PATH": str(self.receipts),
            "HELIX_APPROVALS_FILE": str(self.tmp / "approvals.json"),
            "HELIX_TOOL_ALLOWLIST": "",
            "HELIX_TOOL_RETRIES": "",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    def registry(self, doc):
        path = self.tmp / "tools.json"
        path.write_text(json.dumps(doc))
        return toolbelt.load_registry(path)

    def test_a_transient_timeout_is_retried_once_then_granted(self):
        registry = self.registry(mcp_doc(allow=["web.search"]))
        calls = []

        def flaky(server, tool, args):
            calls.append(tool)
            if len(calls) == 1:
                raise toolbelt.McpTimeout("connect timed out")
            return {"hits": 2}

        ok, payload = toolbelt.execute_with_retry(
            registry, "web.search", {"q": "x"}, task_id="task-retry",
            call_id="call_t1", mcp_call=flaky)
        self.assertTrue(ok)
        self.assertEqual(payload, {"hits": 2})
        self.assertEqual(len(calls), 2)
        records = tool_history.read("task-retry")
        self.assertEqual([r["decision"] for r in records], ["failed", "granted"])
        self.assertEqual([r["attempt"] for r in records], [1, 2])
        self.assertEqual(records[0]["fault"], "timeout")

    def test_retries_are_bounded_by_the_declared_limit(self):
        registry = self.registry(mcp_doc(allow=["web.search"]))
        calls = []

        def always_down(server, tool, args):
            calls.append(1)
            raise toolbelt.McpUnreachable("down")

        ok, payload = toolbelt.execute_with_retry(
            registry, "web.search", {"q": "x"}, retries=2, task_id="task-bound",
            call_id="call_b1", mcp_call=always_down)
        self.assertFalse(ok)
        self.assertEqual(payload, "mcp-unreachable")
        self.assertEqual(len(calls), 3)
        self.assertEqual(len(tool_history.read("task-bound")), 3)

        calls.clear()
        toolbelt.execute_with_retry(
            registry, "web.search", {"q": "x"}, retries=0, task_id="task-zero",
            call_id="call_b2", mcp_call=always_down)
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(tool_history.read("task-zero")), 1)

    def test_a_refusal_is_never_retried(self):
        registry = self.registry(mcp_doc(allow=["web.search"]))
        calls = []
        ok, payload = toolbelt.execute_with_retry(
            registry, "web.post", {"text": "x"}, retries=3, task_id="task-refuse",
            call_id="call_r1", mcp_call=lambda *a: calls.append(a) or {"ok": True})
        self.assertFalse(ok)
        self.assertEqual(payload, "not-allowed")
        self.assertEqual(calls, [])
        records = tool_history.read("task-refuse")
        self.assertEqual(len(records), 1)
        self.assertEqual((records[0]["decision"], records[0]["fault"]),
                         ("refused", "refused"))

    def test_schema_invalid_and_approval_required_are_not_retried(self):
        registry = self.registry(mcp_doc(allow=["web.search", "web.post"]))
        calls = []

        def would_run(server, tool, args):
            calls.append(tool)
            return {"ok": True}

        ok, payload = toolbelt.execute_with_retry(
            registry, "web.search", {"q": 7}, retries=3, task_id="task-schema",
            call_id="call_s1", mcp_call=would_run)
        self.assertFalse(ok)
        self.assertEqual(payload, "invalid-arguments")
        self.assertEqual(tool_history.read("task-schema")[-1]["fault"],
                         "schema-invalid")

        ok, payload = toolbelt.execute_with_retry(
            registry, "web.post", {"text": "x"}, retries=3, task_id="task-approval",
            call_id="call_a1", mcp_call=would_run)
        self.assertFalse(ok)
        self.assertTrue(str(payload).startswith("approval-"), payload)
        self.assertEqual(calls, [])
        self.assertEqual(tool_history.read("task-approval")[-1]["fault"],
                         "approval-required")

    def test_a_consequential_tool_is_never_double_executed(self):
        registry = self.registry(mcp_doc(allow=["web.post"]))
        args = {"text": "send once"}
        token = runtime.issue_approval("web.post", args, secret=SECRET)
        calls = []

        def always_timeout(server, tool, payload):
            calls.append(tool)
            raise toolbelt.McpTimeout("no reply")

        ok, payload = toolbelt.execute_with_retry(
            registry, "web.post", args, retries=3, approval_token=token,
            secret=SECRET, task_id="task-consequential", call_id="call_c1",
            mcp_call=always_timeout)
        self.assertFalse(ok)
        self.assertEqual(payload, "mcp-timeout")
        # One attempt, no silent second send; the policy refusal is recorded.
        self.assertEqual(len(calls), 1)
        records = tool_history.read("task-consequential")
        self.assertEqual([(r["decision"], r["reason"]) for r in records],
                         [("failed", "mcp-timeout"),
                          ("refused", "retry-refused:consequential")])

        # A model-driven retry cannot reuse the spent token either.
        ok, payload = toolbelt.execute_with_retry(
            registry, "web.post", args, retries=3, approval_token=token,
            secret=SECRET, task_id="task-consequential", call_id="call_c2",
            mcp_call=always_timeout)
        self.assertFalse(ok)
        self.assertEqual(payload, "approval-already-used")
        self.assertEqual(len(calls), 1)

    def test_a_replayed_call_id_is_refused_and_never_runs_twice(self):
        registry = self.registry({"v": 1, "allow": ["echo"],
                                  "tools": {"echo": {"kind": "builtin",
                                                     "parameters": ECHO_SCHEMA}}})
        calls = []

        def echo(args):
            calls.append(dict(args))
            return args["text"]

        first = registry.execute("echo", {"text": "once"}, task_id="task-replay",
                                 call_id="call_replay", handlers={"echo": echo})
        self.assertTrue(first[0])
        # A provider (or a buggy transport) repeats the same call id.
        second = registry.execute("echo", {"text": "once"}, task_id="task-replay",
                                  call_id="call_replay", handlers={"echo": echo})
        self.assertFalse(second[0])
        self.assertEqual(second[1], "replay-refused")
        self.assertEqual(len(calls), 1)
        records = tool_history.read("task-replay")
        self.assertEqual([(r["decision"], r["reason"]) for r in records],
                         [("granted", "ok"), ("refused", "replay-refused")])
        receipts = [json.loads(line) for line in self.receipts.read_text().splitlines()
                    if line.strip()]
        self.assertEqual(receipts[-1]["reason"], "replay-refused")

    def test_a_replay_is_still_refused_after_a_restart(self):
        registry = self.registry({"v": 1, "allow": ["echo"],
                                  "tools": {"echo": {"kind": "builtin",
                                                     "parameters": ECHO_SCHEMA}}})
        calls = []

        def echo(args):
            calls.append(dict(args))
            return args["text"]

        registry.execute("echo", {"text": "once"}, task_id="task-replay2",
                         call_id="call_r2", handlers={"echo": echo})
        # No in-process cache is involved: the guard reads the journal.
        self.assertTrue(tool_history.was_granted("task-replay2", "call_r2"))
        ok, payload = registry.execute("echo", {"text": "once"},
                                       task_id="task-replay2", call_id="call_r2",
                                       handlers={"echo": echo})
        self.assertEqual((ok, payload), (False, "replay-refused"))
        self.assertEqual(len(calls), 1)

    def test_replay_guard_reads_the_custom_history_directory(self):
        registry = self.registry({"v": 1, "allow": ["echo"],
                                  "tools": {"echo": {"kind": "builtin",
                                                     "parameters": ECHO_SCHEMA}}})
        custom = self.tmp / "custom-history"
        calls = []

        def echo(args):
            calls.append(dict(args))
            return args["text"]

        registry.execute("echo", {"text": "once"}, task_id="task-custom",
                         call_id="call_custom", handlers={"echo": echo},
                         history_dir=custom)
        ok, payload = registry.execute("echo", {"text": "once"},
                                       task_id="task-custom", call_id="call_custom",
                                       handlers={"echo": echo}, history_dir=custom)
        self.assertEqual((ok, payload), (False, "replay-refused"))
        self.assertEqual(len(calls), 1)
        self.assertTrue((custom / "task-custom.jsonl").exists())

    def test_unresolved_auth_is_refused_and_never_retried(self):
        registry = self.registry(mcp_doc(allow=["web.search"]))
        calls = []

        def no_auth(server, tool, args):
            calls.append(tool)
            raise toolbelt.McpAuthUnresolved("no credential")

        ok, payload = toolbelt.execute_with_retry(
            registry, "web.search", {"q": "x"}, retries=3, task_id="task-auth",
            call_id="call_auth", mcp_call=no_auth)
        self.assertEqual((ok, payload), (False, "mcp-auth-unresolved"))
        self.assertEqual(len(calls), 1)
        entry = tool_history.read("task-auth")[-1]
        self.assertEqual((entry["decision"], entry["fault"]),
                         ("refused", "refused"))


@requires_history
class ToolHistoryCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-history-cli-"))
        self.registry = None
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            "HELIX_RECEIPTS_PATH": str(self.tmp / "receipts.jsonl"),
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    def env(self):
        env = {key: value for key, value in os.environ.items()
               if key not in ("HELIX_NSEC_HEX", "NIPAE_NSEC")}
        env.update({
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            "HELIX_RECEIPTS_PATH": str(self.tmp / "receipts.jsonl"),
            "HELIX_TOOL_ALLOWLIST": "",
            "PYTHONPATH": str(REPO_ROOT) + os.pathsep + "/workspace/agent-mesh-suite/minipae",
        })
        return env

    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(REPO_ROOT / "agent.py"), *args],
                              capture_output=True, text=True, env=self.env(),
                              timeout=120)

    def test_the_cli_reports_a_task_and_refuses_an_unknown_one(self):
        tool_history.record("cli-task", "web.search", tool_history.GRANTED, "ok",
                            source="mcp:web", transport="stdio",
                            args={"q": SENTINEL}, attempt=1, call_id="call_1")
        proc = self.run_cli("--tool-history", "cli-task", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["task_id"], "cli-task")
        self.assertEqual(report["counts"]["granted"], 1)
        self.assertNotIn(SENTINEL, proc.stdout)

        text = self.run_cli("--tool-history", "cli-task")
        self.assertEqual(text.returncode, 0, text.stderr)
        self.assertIn("GRANTED", text.stdout)
        self.assertIn("web.search", text.stdout)

        missing = self.run_cli("--tool-history", "never-ran")
        self.assertEqual(missing.returncode, 2)

    def test_the_cli_needs_a_task_id(self):
        proc = self.run_cli("--tool-history")
        self.assertEqual(proc.returncode, 64)
        self.assertIn("needs a task id", proc.stderr)


@requires_history
class LoopHistoryTests(unittest.IsolatedAsyncioTestCase):
    """The model loop is the production caller; it must record per task."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-history-loop-"))
        self.receipts = self.tmp / "receipts.jsonl"
        self.tools = self.tmp / "tools.json"
        self.tools.write_text(json.dumps({"v": 1, "allow": ["echo"],
                                          "tools": {"echo": {"kind": "builtin",
                                                             "parameters": ECHO_SCHEMA}}}))
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            "HELIX_TOOLS_CONFIG": str(self.tools),
            "HELIX_RECEIPTS_PATH": str(self.receipts),
            "HELIX_APPROVALS_FILE": str(self.tmp / "approvals.json"),
            "HELIX_TOOL_ALLOWLIST": "",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)
        self.calls = []

    async def test_the_loop_records_each_attempt_and_refuses_a_repeated_call_id(self):
        def echo(args):
            self.calls.append(dict(args))
            return args["text"]

        def call(call_id):
            return {"id": call_id, "type": "function",
                    "function": {"name": "echo",
                                 "arguments": json.dumps({"text": "hi"})}}

        replies = [{"content": "", "tool_calls": [call("call_1")]},
                   {"content": "", "tool_calls": [call("call_1")]},
                   {"content": "done", "tool_calls": []}]

        async def fake_chat(messages, *, tools=None, capability="llm.chat"):
            return replies.pop(0)

        budget = runtime.TaskBudget("task-loop", "test", max_steps=6,
                                    receipts=self.receipts)
        with mock.patch.object(agent, "chat_completion", fake_chat):
            reply = await agent.run_agent_turn(
                [{"role": "user", "content": "use echo"}], budget=budget,
                handlers={"echo": echo}, receipts=self.receipts)
        self.assertEqual(reply, "done")
        self.assertEqual(self.calls, [{"text": "hi"}])
        records = tool_history.read("task-loop")
        self.assertEqual([(r["tool"], r["decision"], r["reason"])
                          for r in records],
                         [("echo", "granted", "ok"),
                          ("echo", "refused", "replay-refused")])


if __name__ == "__main__":
    unittest.main()
