"""Clean-install / upgrade / failure-recovery proof (MASTER §14).

    python -m unittest tests.test_install_recovery -v

Runs in a brand-new venv (``sys.executable`` is the venv python when the
suite is run from one). Each phase is a separate OS process sharing one
state dir, so a pass means state survived a restart, not just a reload
in the same interpreter. Failure cases assert a named refusal + receipt,
never a crash and never a silent default.
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
def _minipae_path():
    for cand in [pathlib.Path("/workspace/agent-mesh-suite/minipae"),
                 REPO_ROOT.parent / "minipae", REPO_ROOT.parent]:
        if (cand / "minipae.py").exists() or (cand / "minipae" / "minipae.py").exists():
            return str(cand)
    return str(REPO_ROOT.parent)


PARENT = _minipae_path()

CHILD = r'''
import json, os, pathlib, sys
sys.path.insert(0, os.environ["HELIX_REPO"])
mode = sys.argv[1]
state = pathlib.Path(os.environ["HELIX_STATE_DIR"])
out = {}
import agent
out["identity_hash"] = agent.identity_hash()
if mode == "write":
    agent._mark_event_authenticated("event-1")
    import toolbelt
    doc = {"v": 1, "allow": ["web.search"],
           "mcp_servers": [{"name": "web", "transport": "stdio",
                            "command": ["/bin/true"],
                            "tools": [{"name": "search", "parameters": {
                                "type": "object",
                                "properties": {"q": {"type": "string"}},
                                "required": ["q"],
                                "additionalProperties": False}}]}]}
    p = state / "tools-write.json"; p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc))
    reg = toolbelt.load_registry(p)
    ok, payload = reg.execute("web.search", {"q": "x"}, task_id="task-14",
                              call_id="call_1",
                              mcp_call=lambda s, t, a: {"hits": 1})
    out["exec_ok"] = bool(ok)
    (state / "approvals.json").write_text(json.dumps({"web.post": "tok-14"}))
    regdoc = {"schema": "helix.provider-registry/1",
              "providers": {"llm": {"adapter": "openai-compatible",
                "base_url": "https://api.example/v1", "model": "m",
                "credential_ref": "env:HELIX_TEST_KEY", "timeout_sec": 2}}}
    (state / "registry.json").write_text(json.dumps(regdoc))
elif mode == "read":
    out["dedup_replay"] = bool(agent._is_duplicate_event("event-1"))
    import tool_history
    recs = tool_history.read("task-14")
    out["history"] = [{"tool": r.get("tool"), "decision": r.get("decision"),
                       "call_id": r.get("call_id")} for r in recs]
    out["approvals"] = agent.approval_tokens()
    import config_registry
    os.environ["HELIX_TEST_KEY"] = "k"
    reg = config_registry.load(state / "registry.json", use_cache=False)
    out["registry_roles"] = "loaded"
    # Sandbox must still refuse after upgrade/restart.
    import toolbelt
    root = state / "root"; root.mkdir(parents=True, exist_ok=True)
    (root / "in.txt").write_text("inside")
    outside = state / "outside.txt"; outside.write_text("secret")
    FS = {"type": "object", "properties": {"path": {"type": "string"}},
          "required": ["path"], "additionalProperties": False}
    NET = {"type": "object",
           "properties": {"host": {"type": "string"}, "port": {"type": "integer"}},
           "required": ["host", "port"], "additionalProperties": False}
    cfg = {"v": 1, "allow": ["files.read_text", "net.probe"],
           "tools": {"files.read_text": {"kind": "builtin", "parameters": FS,
                      "filesystem": {"access": "read", "paths": ["path"]}},
                     "net.probe": {"kind": "builtin", "parameters": NET,
                      "network": {"host": "host", "port": "port"}}},
           "sandbox": {"fs_roots": [str(root)],
                       "network": {"allow": []}}}
    pp = state / "tools-sb.json"; pp.write_text(json.dumps(cfg))
    sb = toolbelt.load_registry(pp)
    seen = []
    ok1, pay1 = sb.execute("files.read_text", {"path": str(outside)},
                           handlers={"files.read_text": lambda a: seen.append(a)},
                           receipts=state / "receipts.jsonl")
    ok2, pay2 = sb.execute("net.probe", {"host": "example.com", "port": 443},
                           handlers={"net.probe": lambda a: seen.append(a)},
                           receipts=state / "receipts.jsonl")
    ok3, pay3 = sb.execute("files.read_text", {"path": str(root / "in.txt")},
                           handlers={"files.read_text": lambda a: {"read": True}},
                           receipts=state / "receipts.jsonl")
    out["sandbox"] = {"outside": [bool(ok1), str(pay1)], "egress": [bool(ok2), str(pay2)],
                      "inside_ok": bool(ok3), "handler_calls": len(seen)}
    receipts = (state / "receipts.jsonl").read_text() if (state / "receipts.jsonl").exists() else ""
    out["receipt_codes"] = [ln for ln in ("sandbox-path-outside-root", "sandbox-egress-no-allowlist") if ln in receipts]
elif mode == "bad-approvals":
    out["approvals_status"] = list(agent.approvals_inbox_status())
    out["approvals"] = agent.approval_tokens()  # must refuse by name, {} not crash
print("RESULT:" + json.dumps(out))
'''


def run_child(mode, env_extra=None):
    env = dict(os.environ)
    env.update(env_extra or {})
    env["PYTHONPATH"] = PARENT + os.pathsep + env.get("PYTHONPATH", "")
    script = pathlib.Path(tempfile.mkdtemp()) / "child.py"
    script.write_text(CHILD)
    r = subprocess.run([sys.executable, str(script), mode],
                       capture_output=True, text=True, env=env, timeout=120)
    line = next((ln for ln in r.stdout.splitlines() if ln.startswith("RESULT:")), "")
    assert line, f"child {mode} crashed rc={r.returncode}\n{r.stdout}\n{r.stderr}"
    return json.loads(line[len("RESULT:"):])


class InstallRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-s14-"))
        self.state = self.tmp / "state"
        self.base = {
            "HELIX_REPO": str(REPO_ROOT),
            "HELIX_STATE_DIR": str(self.state),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            "HELIX_DEDUP_PATH": str(self.state / "helix-dedup.json"),
            "HELIX_RECEIPTS_PATH": str(self.state / "receipts.jsonl"),
            "HELIX_APPROVALS_FILE": str(self.state / "approvals.json"),
            "HELIX_APPROVALS_ALLOW_SAME_UID": "1",
            "HELIX_NSEC_HEX": (1).to_bytes(32, "big").hex(),
        }

    def test_upgrade_state_survives_restart(self):
        w = run_child("write", self.base)
        self.assertTrue(w["exec_ok"], w)
        r = run_child("read", self.base)
        self.assertEqual(r["identity_hash"], w["identity_hash"])
        self.assertTrue(r["dedup_replay"], r)
        self.assertEqual(r["history"], [{"tool": "web.search",
                                         "decision": "granted", "call_id": "call_1"}])
        self.assertEqual(r.get("approvals"), {"web.post": "tok-14"})
        self.assertEqual(r["sandbox"]["outside"], [False, "sandbox-path-outside-root"])
        self.assertEqual(r["sandbox"]["egress"], [False, "sandbox-egress-no-allowlist"])
        self.assertTrue(r["sandbox"]["inside_ok"])
        self.assertEqual(r["sandbox"]["handler_calls"], 0)
        self.assertEqual(sorted(r["receipt_codes"]),
                         ["sandbox-egress-no-allowlist", "sandbox-path-outside-root"])

    def test_missing_registry_health_is_named_refusal_not_crash(self):
        env = dict(self.base, HELIX_PROVIDER_REGISTRY=str(self.tmp / "nope.json"),
                   HELIX_CONFIG=str(self.tmp / "nope.json"))
        r = subprocess.run([sys.executable, str(REPO_ROOT / "agent.py"), "--health"],
                           capture_output=True, text=True, env={**os.environ, **env,
                           "PYTHONPATH": PARENT}, timeout=120, cwd=str(REPO_ROOT))
        blob = r.stdout + r.stderr
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("registry", blob.lower())
        self.assertNotIn("Traceback", blob)

    def test_unreadable_approvals_inbox_refused_by_name(self):
        # Same-uid inbox without the explicit opt-in: refused, {} handed back.
        (self.state).mkdir(parents=True, exist_ok=True)
        (self.state / "approvals.json").write_text('{"web.post": "tok"}')
        env = dict(self.base, HELIX_APPROVALS_ALLOW_SAME_UID="")
        out = run_child("bad-approvals", env)
        self.assertFalse(out["approvals_status"][0])
        self.assertIn("writable-by-agent-uid", out["approvals_status"][1])
        self.assertEqual(out["approvals"], {})

    def test_unreachable_relay_is_not_claimed_as_pass(self):
        # No local listener is bound by helix-agent; an unreachable relay can
        # only be shown via the opt-in live test being skipped, never ok.
        env = {**os.environ, **self.base, "PYTHONPATH": PARENT}
        env.pop("HELIX_LIVE_RELAY", None)
        r = subprocess.run([sys.executable, "-m", "unittest", "tests.test_live_relay"],
                           capture_output=True, text=True, env=env, timeout=120,
                           cwd=str(REPO_ROOT))
        self.assertIn("OK (skipped=1)", r.stderr + r.stdout)


if __name__ == "__main__":
    unittest.main()
