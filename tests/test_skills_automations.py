"""Skills install/manage and scheduled/event automations (MASTER section 10).

    PYTHONPATH=/workspace/agent-mesh-suite/minipae python3 -m unittest \
        tests.test_skills_automations -v

Every refusal asserts its named code and a receipt. Every run asserts one
receipt and no secret material in the receipts log.
"""
import json
import os
import pathlib
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

try:
    import minipae
except ImportError:
    minipae = None

skill_manager = automation = toolbelt = runtime = None
_import_error = None
if minipae is not None:
    _bootstrap = tempfile.mkdtemp(prefix="helix-skill-boot-")
    os.environ.setdefault("HELIX_LOG_PATH",
                          str(pathlib.Path(_bootstrap) / "helix-agent.log"))
    try:
        import automation as _automation
        import helix_runtime as _runtime
        import skill_manager as _skills
        import toolbelt as _toolbelt
        automation, skill_manager, runtime, toolbelt = (
            _automation, _skills, _runtime, _toolbelt)
    except Exception as exc:  # pragma: no cover
        _import_error = exc

requires = unittest.skipUnless(
    skill_manager is not None, "runtime unavailable: %s" % (_import_error,))


def base_config():
    return {
        "v": 1,
        "allow": ["echo", "files.read_text", "danger"],
        "automation_owner": "owner-1",
        "max_automations": 4,
        "tools": {
            "echo": {"kind": "builtin", "description": "Echo text back",
                     "parameters": {"type": "object",
                                    "properties": {"text": {"type": "string"}},
                                    "required": ["text"],
                                    "additionalProperties": False}},
            "danger": {"kind": "builtin", "description": "consequential",
                       "consequential": True,
                       "parameters": {"type": "object",
                                      "properties": {"text": {"type": "string"}}}},
            "hidden": {"kind": "builtin", "description": "declared, not allowed",
                       "parameters": {"type": "object", "properties": {}}},
        },
        "skills": [],
    }


def read_receipts(path):
    p = pathlib.Path(path)
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text().splitlines()
            if line.strip()]


@requires
class SkillManagerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-skills-"))
        self.config = self.tmp / "tools.json"
        self.receipts = self.tmp / "receipts.jsonl"
        self.config.write_text(json.dumps(base_config()))
        self.env = mock.patch.dict(os.environ, {
            "HELIX_TOOLS_CONFIG": str(self.config),
            "HELIX_RECEIPTS_PATH": str(self.receipts),
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "helix-agent.log"),
        }, clear=False)
        self.env.start()

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def manifest(self, name="greeter", tools=None):
        return {"name": name, "description": "Say hello",
                "tools": tools if tools is not None else ["echo"]}

    def test_install_list_and_registry_reload_without_code_change(self):
        installed = skill_manager.install(self.manifest())
        self.assertEqual(installed["name"], "greeter")
        listed = skill_manager.list_skills()
        self.assertEqual([s["name"] for s in listed], ["greeter"])
        # Existing registry sees it after reload, no code edit.
        registry = toolbelt.load_registry(str(self.config))
        self.assertEqual([s["name"] for s in registry.list_skills()],
                         ["greeter"])
        decisions = [r["decision"] for r in read_receipts(self.receipts)
                     if r.get("receipt") == "skill"]
        self.assertEqual(decisions, ["installed"])

    def test_duplicate_is_refused_by_name(self):
        skill_manager.install(self.manifest())
        with self.assertRaises(skill_manager.SkillError) as caught:
            skill_manager.install(self.manifest())
        self.assertEqual(caught.exception.code, "skill-duplicate")
        receipts = read_receipts(self.receipts)
        self.assertEqual(receipts[-1]["reason"], "skill-duplicate")
        self.assertEqual(len(skill_manager.list_skills()), 1)

    def test_malformed_manifest_and_unknown_tool_refused(self):
        for bad in ("not-a-dict", {"name": "Bad Name", "tools": ["echo"]},
                    {"name": "ok", "tools": "echo"},
                    {"name": "ok", "tools": []}):
            with self.assertRaises(skill_manager.SkillError) as caught:
                skill_manager.install(bad)
            self.assertEqual(caught.exception.code, "skill-malformed-manifest")
        with self.assertRaises(skill_manager.SkillError) as caught:
            skill_manager.install(self.manifest(tools=["no.such.tool"]))
        self.assertEqual(caught.exception.code, "skill-unknown-tool")
        self.assertEqual(skill_manager.list_skills(), [])
        reasons = [r.get("reason") for r in read_receipts(self.receipts)]
        self.assertIn("skill-unknown-tool", reasons)

    def test_remove_unknown_and_disable_enable(self):
        skill_manager.install(self.manifest())
        with self.assertRaises(skill_manager.SkillError) as caught:
            skill_manager.remove("ghost")
        self.assertEqual(caught.exception.code, "skill-unknown")
        skill_manager.set_enabled("greeter", False)
        self.assertEqual(skill_manager.list_skills(), [])
        hidden = skill_manager.list_skills(include_disabled=True)
        self.assertTrue(hidden[0]["disabled"])
        registry = toolbelt.load_registry(str(self.config))
        self.assertEqual(registry.list_skills(), [])
        self.assertTrue(registry.list_skills(include_disabled=True)[0]["disabled"])
        skill_manager.set_enabled("greeter", True)
        self.assertEqual([s["name"] for s in skill_manager.list_skills()],
                         ["greeter"])
        skill_manager.remove("greeter")
        self.assertEqual(skill_manager.list_skills(), [])
        with self.assertRaises(skill_manager.SkillError) as caught:
            skill_manager.set_enabled("ghost", False)
        self.assertEqual(caught.exception.code, "skill-unknown")

    def test_bad_or_missing_config_fails_closed(self):
        self.config.write_text("{not json")
        with self.assertRaises(skill_manager.SkillError) as caught:
            skill_manager.install(self.manifest())
        self.assertEqual(caught.exception.code, "skill-config-invalid")
        self.config.unlink()
        with self.assertRaises(skill_manager.SkillError) as caught:
            skill_manager.install(self.manifest())
        self.assertEqual(caught.exception.code, "skill-config-invalid")


@requires
class AutomationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-auto-"))
        self.config = self.tmp / "tools.json"
        self.receipts = self.tmp / "receipts.jsonl"
        self.config.write_text(json.dumps(base_config()))
        self.env = mock.patch.dict(os.environ, {
            "HELIX_TOOLS_CONFIG": str(self.config),
            "HELIX_RECEIPTS_PATH": str(self.receipts),
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "helix-agent.log"),
        }, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def record(self, name="ping", trigger=None, action=None, **extra):
        rec = {"name": name,
               "trigger": trigger or {"kind": "interval", "every_seconds": 30},
               "action": action or {"tool": "echo",
                                    "args": {"text": "pong"}}}
        rec.update(extra)
        return rec

    def test_create_list_delete_with_owner_receipts(self):
        created = automation.create(self.record(), "owner-1")
        self.assertEqual(created["name"], "ping")
        listed = automation.list_automations()
        self.assertEqual([a["name"] for a in listed], ["ping"])
        automation.delete("ping", "owner-1")
        self.assertEqual(automation.list_automations(), [])
        receipts = [r for r in read_receipts(self.receipts)
                    if r.get("receipt") == "automation"]
        self.assertEqual([r["decision"] for r in receipts],
                         ["created", "deleted"])
        # owner-only: hashed, raw owner id never written to the receipt.
        for receipt in receipts:
            self.assertIn("owner_hash", receipt)
            self.assertNotIn("owner-1", json.dumps(receipt))
        with self.assertRaises(automation.AutomationError) as caught:
            automation.delete("ghost", "owner-1")
        self.assertEqual(caught.exception.code, "automation-unknown")

    def test_owner_is_required_and_mismatch_refused(self):
        with self.assertRaises(automation.AutomationError) as caught:
            automation.create(self.record(), "")
        self.assertEqual(caught.exception.code, "automation-owner-mismatch")
        data = json.loads(self.config.read_text())
        data.pop("automation_owner")
        self.config.write_text(json.dumps(data))
        with self.assertRaises(automation.AutomationError) as caught:
            automation.create(self.record(), "owner-1")
        self.assertEqual(caught.exception.code, "automation-owner-required")
        self.assertEqual(automation.list_automations(), [])

    def test_refusals_are_named_and_side_effect_free(self):
        automation.create(self.record(), "owner-1")
        with self.assertRaises(automation.AutomationError) as caught:
            automation.create(self.record(), "owner-1")
        self.assertEqual(caught.exception.code, "automation-duplicate")
        cases = [
            (self.record("bad-trigger",
                         trigger={"kind": "cron", "expr": "* * * * *"}),
             "automation-trigger-unsupported"),
            (self.record("bad-interval",
                         trigger={"kind": "interval", "every_seconds": 0}),
             "automation-malformed"),
            (self.record("bad-event",
                         trigger={"kind": "event", "event": "email"}),
             "automation-trigger-unsupported"),
            (self.record("bad-tool",
                         action={"tool": "no.such.tool", "args": {}}),
             "automation-action-refused"),
            (self.record("not-allowed",
                         action={"tool": "hidden", "args": {}}),
             "automation-action-refused"),
            (self.record("consequential",
                         action={"tool": "danger", "args": {}}),
             "automation-consequential-refused"),
            (self.record("inline-secret",
                         action={"tool": "echo",
                                 "args": {"text": "x", "token": "abc123"}}),
             "automation-secret-inline"),
        ]
        for rec, code in cases:
            with self.assertRaises(automation.AutomationError) as caught:
                automation.create(rec, "owner-1")
            self.assertEqual(caught.exception.code, code)
        self.assertEqual([a["name"] for a in automation.list_automations()],
                         ["ping"])
        reasons = [r.get("reason") for r in read_receipts(self.receipts)]
        for _, code in cases:
            self.assertIn(code, reasons)

    def test_bounded_by_max_automations_and_bad_config(self):
        data = base_config()
        data["max_automations"] = 2
        self.config.write_text(json.dumps(data))
        automation.create(self.record("one"), "owner-1")
        automation.create(self.record("two"), "owner-1")
        with self.assertRaises(automation.AutomationError) as caught:
            automation.create(self.record("three"), "owner-1")
        self.assertEqual(caught.exception.code, "automation-limit")
        self.config.write_text("{broken")
        with self.assertRaises(automation.AutomationError) as caught:
            automation.list_automations()
        self.assertEqual(caught.exception.code, "automation-config-invalid")
        # A broken config makes the scheduler a no-op, never a crash.
        self.assertEqual(automation.Scheduler().tick(1000), [])

    def test_interval_fires_twice_with_two_receipts_no_secret_leak(self):
        secret_text = "s3cr3t-value-42"
        automation.create(self.record(
            "ping", action={"tool": "echo", "args": {"text": secret_text}}),
            "owner-1", clock=lambda: 1000.0)
        scheduler = automation.Scheduler()
        self.assertEqual(scheduler.tick(1029.0), [])
        first = scheduler.tick(1030.0)
        second = scheduler.tick(1060.0)
        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 1)
        self.assertEqual(first[0]["decision"], "executed")
        self.assertEqual(second[0]["action"], "echo")
        runs = [r for r in read_receipts(self.receipts)
                if r.get("receipt") == "automation-run"]
        self.assertEqual(len(runs), 2)
        raw = self.receipts.read_text()
        self.assertNotIn(secret_text, raw)
        self.assertNotIn("args", raw)

    def test_schedule_fires_once_per_day(self):
        base = time.mktime((2026, 12, 14, 7, 0, 0, 0, 0, -1))
        automation.create(
            self.record("daily", trigger={"kind": "schedule", "at": "07:00"}),
            "owner-1", clock=lambda: base - 60)
        scheduler = automation.Scheduler()
        self.assertEqual(scheduler.tick(base - 30), [])
        self.assertEqual(len(scheduler.tick(base + 1)), 1)
        self.assertEqual(scheduler.tick(base + 300), [])
        self.assertEqual(len(scheduler.tick(base + 86400 + 1)), 1)

    def test_event_trigger_fires_on_dm_helper_only_for_match(self):
        automation.create(self.record(
            "on-dm", trigger={"kind": "event", "event": "dm"}), "owner-1")
        runs = automation.fire_event("dm", "peer-1")
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["decision"], "executed")
        self.assertEqual(runs[0]["event"], "dm")
        self.assertEqual(automation.fire_event("acp_prompt", "sess-1"), [])
        receipts = [r for r in read_receipts(self.receipts)
                    if r.get("receipt") == "automation-run"]
        self.assertEqual(len(receipts), 1)

    def test_revoking_allow_list_stops_next_run_with_receipt(self):
        automation.create(self.record("ping"), "owner-1", clock=lambda: 0.0)
        data = json.loads(self.config.read_text())
        data["allow"] = []
        self.config.write_text(json.dumps(data))
        runs = automation.Scheduler().tick(30.0)
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["decision"], "refused")
        self.assertEqual(runs[0]["reason"], "not-allowed")
        saved = [r for r in read_receipts(self.receipts)
                 if r.get("receipt") == "automation-run"]
        self.assertEqual(saved[0]["reason"], "not-allowed")

    def test_restart_catch_up_coalesced_once_no_secret_leak(self):
        secret_text = "s3cr3t-catchup-99"
        automation.create(self.record(
            "ping", trigger={"kind": "interval", "every_seconds": 10},
            action={"tool": "echo", "args": {"text": secret_text}}),
            "owner-1", clock=lambda: 1000.0)
        # Normal run at the first window, then the process stops.
        self.assertEqual(len(automation.Scheduler().tick(1010.0)), 1)
        # Restart 3.5 windows later: exactly one coalesced catch-up run
        # (catch-up-coalesced-v1), recording 3 missed windows.
        restarted = automation.Scheduler()
        runs = restarted.catch_up(1045.0)
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["via"], "catch-up")
        self.assertEqual(runs[0]["decision"], "executed")
        self.assertEqual(runs[0]["coalesced_missed"], 3)
        self.assertEqual(runs[0]["coalescing_rule"], "catch-up-coalesced-v1")
        # No burst and no replay: a second catch-up at the same time is empty.
        self.assertEqual(restarted.catch_up(1045.0), [])
        self.assertEqual(len(restarted.catch_up(1055.0)), 1)
        raw = self.receipts.read_text()
        self.assertNotIn(secret_text, raw)
        self.assertNotIn("args", raw)

    def test_schedule_catch_up_coalesced_once(self):
        base = time.mktime((2026, 12, 14, 7, 0, 0, 0, 0, -1))
        automation.create(
            self.record("daily", trigger={"kind": "schedule", "at": "07:00"}),
            "owner-1", clock=lambda: base - 60)
        self.assertEqual(len(automation.Scheduler().tick(base + 1)), 1)
        runs = automation.Scheduler().catch_up(base + 3 * 86400 + 1)
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["via"], "catch-up")
        self.assertEqual(runs[0]["coalesced_missed"], 3)

    def test_consequential_flip_refused_at_run_time(self):
        automation.create(self.record("ping"), "owner-1", clock=lambda: 0.0)
        data = json.loads(self.config.read_text())
        data["tools"]["echo"]["consequential"] = True
        self.config.write_text(json.dumps(data))
        runs = automation.Scheduler().tick(30.0)
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["decision"], "refused")
        self.assertEqual(runs[0]["reason"], "automation-consequential-refused")
        saved = [r for r in read_receipts(self.receipts)
                 if r.get("receipt") == "automation-run"]
        self.assertEqual([r["decision"] for r in saved], ["refused"])

    def test_doors_wire_event_triggers(self):
        import inspect
        import agent
        import acp_adapter
        self.assertIn('fire_event("dm"', inspect.getsource(agent.handle_event))
        source = inspect.getsource(acp_adapter)
        self.assertIn('fire_event("acp_prompt"', source)
        self.assertIn("scheduler_tick_loop", inspect.getsource(agent.run_agent))


@requires
class RelaySchedulerTests(unittest.IsolatedAsyncioTestCase):
    """(a) A running relay fires a 1s automation without external ticks."""

    def setUp(self):
        import asyncio as _asyncio  # noqa: F401  (keeps linters quiet)
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-relay-sched-"))
        self.config = self.tmp / "tools.json"
        self.receipts = self.tmp / "receipts.jsonl"
        self.config.write_text(json.dumps(base_config()))
        self.env = mock.patch.dict(os.environ, {
            "HELIX_TOOLS_CONFIG": str(self.config),
            "HELIX_RECEIPTS_PATH": str(self.receipts),
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "helix-agent.log"),
        }, clear=False)
        self.env.start()

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    async def test_running_relay_fires_interval_twice_no_external_tick(self):
        import asyncio
        import agent as agent_mod
        try:
            from websockets.asyncio.server import serve as ws_serve
        except ImportError:  # pragma: no cover
            import websockets as _ws
            ws_serve = _ws.serve
        secret_text = "relay-sched-secret-7"
        automation.create(
            {"name": "ping",
             "trigger": {"kind": "interval", "every_seconds": 1},
             "action": {"tool": "echo", "args": {"text": secret_text}}},
            "owner-1")

        async def handler(ws):
            await ws.send(json.dumps(["AUTH", "sched-challenge"]))
            await asyncio.wait_for(ws.recv(), timeout=5)
            await ws.send(json.dumps(["OK", "auth", True]))
            await asyncio.wait_for(ws.recv(), timeout=5)  # REQ
            await ws.send(json.dumps(["EOSE"]))
            while True:  # hold the session open until the agent leaves
                await ws.recv()

        server = await ws_serve(handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        saved = (agent_mod.RELAY_WS, agent_mod.SCHEDULER_TICK_SECONDS,
                 agent_mod.SK_HEX, agent_mod.SK_BYTES,
                 agent_mod.PUB_HEX, agent_mod.PUB_BYTES)
        agent_mod.RELAY_WS = "ws://127.0.0.1:%d" % port
        agent_mod.SCHEDULER_TICK_SECONDS = 0.1
        agent_mod.SK_HEX = (1).to_bytes(32, "big").hex()
        agent_mod.SK_BYTES = (1).to_bytes(32, "big")
        agent_mod.PUB_HEX = minipae.pubkey_from_secret(1).hex()
        agent_mod.PUB_BYTES = bytes.fromhex(agent_mod.PUB_HEX)
        task = asyncio.create_task(agent_mod.run_agent())
        try:
            deadline = time.time() + 8.0
            runs = []
            while time.time() < deadline:
                runs = [r for r in read_receipts(self.receipts)
                        if r.get("receipt") == "automation-run"]
                if len(runs) >= 2:
                    break
                await asyncio.sleep(0.1)
            self.assertGreaterEqual(len(runs), 2)
            self.assertTrue(all(r["decision"] == "executed" for r in runs))
            self.assertTrue(all(r["via"] == "tick" for r in runs))
            raw = self.receipts.read_text()
            self.assertNotIn(secret_text, raw)
            self.assertNotIn("args", raw)
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            server.close()
            await server.wait_closed()
            (agent_mod.RELAY_WS, agent_mod.SCHEDULER_TICK_SECONDS,
             agent_mod.SK_HEX, agent_mod.SK_BYTES,
             agent_mod.PUB_HEX, agent_mod.PUB_BYTES) = saved


if __name__ == "__main__":
    unittest.main()
