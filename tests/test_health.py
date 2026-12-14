"""Wave 6 tests: health probes with an honest summary.

``status`` is ok / fail / skip, skip never counts as a pass, the http_status is
real, and the summary separates "nothing failed" from "everything was
checked".

    python -m unittest discover -s tests -v
"""
import asyncio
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

health = None
registry = None
_import_error = None
if minipae is not None:
    _tmpdir = tempfile.mkdtemp(prefix="helix-health-test-")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    try:
        import config_registry
        import provider_health as _health
        registry, health = config_registry, _health
    except Exception as exc:  # pragma: no cover - surfaced as skips
        _import_error = exc

requires_health = unittest.skipUnless(
    health is not None, "runtime unavailable: %s" % (_import_error,))

KEY_ENV = "HELIX_TEST_HEALTH_KEY"


class _Stub:
    """A request stub: records the call, answers with a scripted status."""

    def __init__(self, status=200, raises=None, sequence=None):
        self.status = status
        self.raises = raises
        self.sequence = list(sequence or [])
        self.calls = []

    async def __call__(self, method, url, headers, timeout):
        self.calls.append({"method": method, "url": url, "headers": dict(headers),
                           "timeout": timeout})
        if self.sequence:
            item = self.sequence.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item, "body"
        if self.raises:
            raise self.raises
        return self.status, "body"


def _registry(tmp, doc):
    path = pathlib.Path(tmp) / "registry.json"
    path.write_text(json.dumps(doc))
    os.environ["HELIX_CONFIG"] = str(path)
    os.environ.setdefault(KEY_ENV, "key-from-env")
    return registry.load(path, use_cache=False)


def _doc(**slot_overrides):
    slot = {
        "adapter": "openai-compatible",
        "base_url": "https://api.example/v1",
        "model": "primary-model",
        "credential_ref": "env:%s" % KEY_ENV,
        "timeout_sec": 2,
    }
    slot.update(slot_overrides)
    return {"schema": "helix.provider-registry/1", "providers": {"llm": slot}}


@requires_health
class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-health-"))
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            "HELIX_PROVIDER_REGISTRY": "",
            KEY_ENV: "key-from-env",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    def report(self, doc, stub, roles=None):
        return asyncio.run(health.health_report(
            registry=_registry(self.tmp, doc), roles=roles, request=stub,
            sleep=lambda _s: asyncio.sleep(0)))

    def test_default_probe_hits_models_with_a_bearer_token(self):
        stub = _Stub(200)
        report = self.report(_doc(), stub)
        self.assertEqual(report["counts"], {"ok": 1, "fail": 0, "skip": 0})
        self.assertTrue(report["ok"])
        self.assertTrue(report["complete"])
        call = stub.calls[0]
        self.assertEqual((call["method"], call["url"]),
                         ("GET", "https://api.example/v1/models"))
        self.assertEqual(call["headers"]["Authorization"], "Bearer key-from-env")
        self.assertEqual(report["results"][0]["http_status"], 200)

    def test_slot_health_block_overrides_the_probe(self):
        stub = _Stub(204)
        doc = _doc(health={"path": "/ping", "method": "HEAD",
                           "expect_status": [200, 204], "auth": "none"})
        report = self.report(doc, stub)
        self.assertTrue(report["ok"])
        call = stub.calls[0]
        self.assertEqual((call["method"], call["url"]), ("HEAD",
                                                         "https://api.example/v1/ping"))
        self.assertNotIn("Authorization", call["headers"])

    def test_unexpected_status_fails_with_a_port_code(self):
        stub = _Stub(401)
        report = self.report(_doc(), stub)
        result = report["results"][0]
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["code"], "PORT_AUTH_FAILED")
        self.assertEqual(result["http_status"], 401)
        self.assertFalse(report["ok"])
        self.assertEqual(health.exit_code(report), 1)

    def test_a_500_is_retried_once_then_fails(self):
        stub = _Stub(500)
        report = self.report(_doc(), stub)
        result = report["results"][0]
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["code"], "PORT_PROVIDER_ERROR")
        self.assertEqual(result["attempts"], health.MAX_ATTEMPTS)
        self.assertEqual(len(stub.calls), health.MAX_ATTEMPTS)

    def test_a_timeout_retries_and_can_recover(self):
        stub = _Stub(sequence=[TimeoutError("slow"), 200])
        report = self.report(_doc(), stub)
        result = report["results"][0]
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["attempts"], 2)

    def test_a_401_is_not_retried(self):
        stub = _Stub(403)
        report = self.report(_doc(), stub)
        self.assertEqual(len(stub.calls), 1)
        self.assertEqual(report["results"][0]["code"], "PORT_AUTH_FAILED")

    def test_missing_credential_is_a_skip_never_a_pass(self):
        doc = _doc(credential_ref="env:HELIX_TEST_HEALTH_ABSENT")
        stub = _Stub(200)
        report = self.report(doc, stub)
        result = report["results"][0]
        self.assertEqual(result["status"], "skip")
        self.assertIn("credential", result["detail"])
        self.assertEqual(stub.calls, [])          # nothing was contacted
        self.assertTrue(report["ok"])             # nothing failed
        self.assertFalse(report["complete"])      # but nothing was verified
        self.assertEqual(health.exit_code(report), 3)

    def test_auth_none_probes_without_any_credential(self):
        doc = _doc(credential_ref=None,
                   health={"path": "/models", "auth": "none"})
        stub = _Stub(200)
        report = self.report(doc, stub)
        self.assertEqual(report["results"][0]["status"], "ok")
        self.assertTrue(report["complete"])

    def test_a_role_this_runtime_does_not_serve_is_skipped(self):
        doc = _doc()
        doc["providers"]["image"] = {"adapter": "openai-compatible",
                                     "base_url": "https://img.example/v1",
                                     "model": "img"}
        stub = _Stub(200)
        report = self.report(doc, stub)
        image = [r for r in report["results"] if r["role"] == "image"][0]
        self.assertEqual(image["status"], "skip")
        self.assertIn("not served", image["detail"])

    def test_an_unsupported_adapter_is_skipped_not_failed(self):
        doc = _doc()
        doc["providers"]["video"] = {"adapter": "some-video-vendor",
                                     "base_url": "https://v.example/v1",
                                     "model": "v1"}
        report = self.report(doc, _Stub(200))
        video = [r for r in report["results"] if r["role"] == "video"][0]
        self.assertEqual(video["status"], "skip")
        self.assertEqual(health.exit_code(report), 3)

    def test_everything_disabled_fails_rather_than_skips(self):
        doc = _doc(enabled=False)
        report = self.report(doc, _Stub(200))
        self.assertEqual(report["results"][0]["status"], "fail")
        self.assertEqual(report["results"][0]["code"], "PORT_PROVIDER_ERROR")
        self.assertEqual(health.exit_code(report), 1)

    def test_the_summary_cannot_hide_a_skip(self):
        doc = _doc()
        doc["providers"]["image"] = {"adapter": "openai-compatible",
                                     "base_url": "https://img.example/v1",
                                     "model": "img"}
        text = health.render(self.report(doc, _Stub(200)))
        self.assertIn("NOT verified", text)
        self.assertIn("skip=1", text)

    def test_render_names_failures(self):
        text = health.render(self.report(_doc(), _Stub(503)))
        self.assertIn("FAILED", text)
        self.assertIn("PORT_PROVIDER_ERROR", text)


@requires_health
class HealthCliTests(unittest.TestCase):
    """`--health` runs without relay keys and reports the same summary."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-health-cli-"))
        self.path = self.tmp / "registry.json"
        self.path.write_text(json.dumps(_doc()))

    def run_cli(self, *args):
        env = {key: value for key, value in os.environ.items()
               if key not in ("HELIX_NSEC_HEX", "NIPAE_NSEC")}
        env.update({"HELIX_CONFIG": str(self.path),
                    "HELIX_STATE_DIR": str(self.tmp / "state"),
                    "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
                    "HELIX_PROVIDER_REGISTRY": "",
                    KEY_ENV: "",
                    "PYTHONPATH": os.pathsep.join(
                        [str(REPO_ROOT), "/workspace/agent-mesh-suite/minipae"])})
        return subprocess.run([sys.executable, str(REPO_ROOT / "agent.py"),
                               "--health", *args],
                              capture_output=True, text=True, env=env, timeout=120)

    def test_health_without_a_credential_exits_not_verified(self):
        result = self.run_cli()
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertIn("skip", result.stdout)
        self.assertIn("NOT verified", result.stdout)

    def test_health_json_is_machine_readable(self):
        result = self.run_cli("--json")
        self.assertEqual(result.returncode, 3, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["counts"]["skip"], 1)
        self.assertFalse(report["complete"])


if __name__ == "__main__":
    unittest.main()
