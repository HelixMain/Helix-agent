"""Execution sandbox tests: filesystem and network confinement (§13).

    python -m unittest tests.test_sandbox -v

Every refusal asserts three things: the named rule that fired, that the
handler never ran (no side effect), and that a receipt was written.
"""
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

try:
    import minipae
except ImportError:
    minipae = None

toolbelt = None
_import_error = None
if minipae is not None:
    _tmpdir = tempfile.mkdtemp(prefix="helix-sandbox-")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    try:
        import toolbelt as _toolbelt
        toolbelt = _toolbelt
    except Exception as exc:  # pragma: no cover - surfaced as a skip
        _import_error = exc

requires_sandbox = unittest.skipUnless(
    toolbelt is not None, "runtime unavailable: %s" % (_import_error,))

FS_SCHEMA = {"type": "object",
             "properties": {"path": {"type": "string"}},
             "required": ["path"], "additionalProperties": False}
NET_SCHEMA = {"type": "object",
              "properties": {"host": {"type": "string"},
                             "port": {"type": "integer"}},
              "required": ["host", "port"], "additionalProperties": False}


def write_config(directory, data) -> pathlib.Path:
    path = pathlib.Path(directory) / "tools.json"
    path.write_text(json.dumps(data))
    return path


def receipts_of(path):
    p = pathlib.Path(path)
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text().splitlines() if line.strip()]


def tool_config(root, *, fs_roots=None, net_allow=None, network=True,
                tools=None):
    config = {
        "v": 1,
        "allow": ["files.read_text", "net.probe"],
        "tools": {
            "files.read_text": {
                "kind": "builtin",
                "parameters": FS_SCHEMA,
                "filesystem": {"access": "read", "paths": ["path"]},
            },
            "net.probe": {
                "kind": "builtin",
                "parameters": NET_SCHEMA,
                "network": {"host": "host", "port": "port"},
            },
        },
        "sandbox": {
            "fs_roots": [str(root)] if fs_roots is None else fs_roots,
        },
    }
    if network:
        config["sandbox"]["network"] = {"allow": net_allow or []}
    if tools:
        config["tools"].update(tools)
    return config


@requires_sandbox
class FilesystemSandboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-sb-fs-"))
        self.root = self.tmp / "root"
        self.root.mkdir()
        self.receipts = self.tmp / "receipts.jsonl"
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_TOOL_ALLOWLIST": "",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)
        self.seen = []

    def handler(self, args):
        self.seen.append(args)
        return {"path": args.get("path")}

    def _assert_refused(self, path, code):
        config = tool_config(self.root)
        registry = toolbelt.load_registry(write_config(self.tmp, config))
        ok, payload = registry.execute(
            "files.read_text", {"path": str(path)},
            handlers={"files.read_text": self.handler}, receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(payload, code)
        self.assertEqual(self.seen, [], "handler ran despite a refusal")
        records = receipts_of(self.receipts)
        self.assertTrue(any(r.get("reason") == code
                            and r.get("decision") == "refused"
                            for r in records))

    def test_relative_traversal_up_is_refused(self):
        self._assert_refused(self.root / ".." / ".." / "etc" / "passwd",
                             "sandbox-path-traversal")

    def test_nested_traversal_is_refused(self):
        self._assert_refused(self.root / "sub" / ".." / ".." / "etc",
                             "sandbox-path-traversal")

    def test_absolute_path_outside_root_is_refused(self):
        outside = self.tmp / "outside.txt"
        outside.write_text("private")
        self._assert_refused(outside, "sandbox-path-outside-root")

    def test_symlink_escape_is_refused(self):
        outside = self.tmp / "outside.txt"
        outside.write_text("private")
        link = self.root / "link.txt"
        link.symlink_to(outside)
        self._assert_refused(link, "sandbox-path-symlink-escape")

    def test_windows_separators_are_normalized(self):
        payload = str(self.root) + "\\..\\..\\etc\\passwd"
        self._assert_refused(payload, "sandbox-path-traversal")

    def test_allowed_read_inside_root_succeeds(self):
        inside = self.root / "note.txt"
        inside.write_text("hello from inside the root")
        registry = toolbelt.load_registry(write_config(self.tmp, tool_config(self.root)))
        ok, payload = registry.execute(
            "files.read_text", {"path": str(inside)},
            handlers={"files.read_text": self.handler}, receipts=self.receipts)
        self.assertTrue(ok, payload)
        self.assertEqual(payload, {"path": str(inside)})
        self.assertEqual(self.seen[0]["path"], str(inside))
        self.assertTrue(any(r.get("decision") == "executed"
                            for r in receipts_of(self.receipts)))

    def test_missing_policy_fails_closed(self):
        config = tool_config(self.root)
        del config["sandbox"]
        registry = toolbelt.load_registry(write_config(self.tmp, config))
        ok, payload = registry.execute(
            "files.read_text", {"path": str(self.root / "x.txt")},
            handlers={"files.read_text": self.handler}, receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(payload, "sandbox-policy-missing")
        self.assertEqual(self.seen, [])

    def test_unparseable_policy_fails_closed(self):
        config = tool_config(self.root)
        config["sandbox"] = {"fs_roots": "not-a-list"}
        registry = toolbelt.load_registry(write_config(self.tmp, config))
        ok, payload = registry.execute(
            "files.read_text", {"path": str(self.root / "x.txt")},
            handlers={"files.read_text": self.handler}, receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(payload, "sandbox-config-invalid:fs_roots")
        self.assertEqual(self.seen, [])

    def test_policy_reload_takes_effect_without_restart(self):
        other = self.tmp / "other"
        other.mkdir()
        path = write_config(self.tmp, tool_config(self.root))
        registry = toolbelt.load_registry(path)
        target = other / "ok.txt"
        target.write_text("data")
        ok, payload = registry.execute(
            "files.read_text", {"path": str(target)},
            handlers={"files.read_text": self.handler}, receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(payload, "sandbox-path-outside-root")

        # Widen the policy on disk and reload the same registry object.
        path.write_text(json.dumps(tool_config(
            self.root, fs_roots=[str(self.root), str(other)])))
        registry.reload()
        ok, payload = registry.execute(
            "files.read_text", {"path": str(target)},
            handlers={"files.read_text": self.handler}, receipts=self.receipts)
        self.assertTrue(ok, payload)
        self.assertEqual(payload, {"path": str(target)})


@requires_sandbox
class NetworkSandboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-sb-net-"))
        self.receipts = self.tmp / "receipts.jsonl"
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_TOOL_ALLOWLIST": "",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)
        self.seen = []
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.port = self.server.getsockname()[1]

        def serve():
            try:
                conn, _ = self.server.accept()
                conn.sendall(b"pong")
                conn.close()
            except OSError:
                pass

        self.thread = threading.Thread(target=serve, daemon=True)
        self.thread.start()
        self.addCleanup(self._close_server)

    def _close_server(self):
        try:
            self.server.close()
        except OSError:
            pass

    def handler(self, args):
        self.seen.append(args)
        with socket.create_connection((args["host"], int(args["port"])),
                                      timeout=2) as sock:
            return {"reply": sock.recv(16).decode()}

    def _registry(self, allow):
        config = tool_config(self.tmp, net_allow=allow)
        return toolbelt.load_registry(write_config(self.tmp, config))

    def test_egress_to_non_allowed_host_is_refused(self):
        registry = self._registry(["example.com:443"])
        ok, payload = registry.execute(
            "net.probe", {"host": "127.0.0.1", "port": self.port},
            handlers={"net.probe": self.handler}, receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(payload, "sandbox-egress-denied")
        self.assertEqual(self.seen, [], "handler connected despite a refusal")
        self.assertTrue(any(r.get("reason") == "sandbox-egress-denied"
                            for r in receipts_of(self.receipts)))

    def test_empty_allowlist_refuses_all_egress(self):
        registry = self._registry([])
        ok, payload = registry.execute(
            "net.probe", {"host": "127.0.0.1", "port": self.port},
            handlers={"net.probe": self.handler}, receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(payload, "sandbox-egress-no-allowlist")
        self.assertEqual(self.seen, [])

    def test_allowed_connection_really_succeeds(self):
        registry = self._registry(["127.0.0.1:%d" % self.port])
        ok, payload = registry.execute(
            "net.probe", {"host": "127.0.0.1", "port": self.port},
            handlers={"net.probe": self.handler}, receipts=self.receipts)
        self.assertTrue(ok, payload)
        self.assertEqual(payload, {"reply": "pong"})
        self.assertEqual(len(self.seen), 1)

    def test_missing_network_policy_fails_closed(self):
        config = tool_config(self.tmp, network=False)
        registry = toolbelt.load_registry(write_config(self.tmp, config))
        ok, payload = registry.execute(
            "net.probe", {"host": "127.0.0.1", "port": self.port},
            handlers={"net.probe": self.handler}, receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(payload, "sandbox-network-policy-missing")
        self.assertEqual(self.seen, [])


@requires_sandbox
class SandboxPolicyUnitTests(unittest.TestCase):
    def test_refusal_codes_are_never_retried(self):
        self.assertEqual(toolbelt.fault_class("sandbox-path-outside-root"),
                         "refused")
        self.assertEqual(toolbelt.fault_class("sandbox-egress-denied"),
                         "refused")

    def test_policy_validation_names_bad_fields(self):
        policy = toolbelt.sandbox.SandboxPolicy({"network": {"default": "allow"}})
        self.assertIn("sandbox-config-invalid:network-default", policy.problems)

    def test_root_relative_is_refused_by_name(self):
        policy = toolbelt.sandbox.SandboxPolicy({"fs_roots": ["relative/path"]})
        self.assertIn("sandbox-config-invalid:fs_root-not-absolute", policy.problems)


if __name__ == "__main__":
    unittest.main()
