"""Alert sink guard: log-only default, free text refused (§13 residual)."""
import os
import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

try:
    import minipae
except ImportError:
    minipae = None

alerts = None
_import_error = None
if minipae is not None:
    _tmpdir = tempfile.mkdtemp(prefix="helix-alerts-")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    try:
        import alerts as _alerts
        alerts = _alerts
    except Exception as exc:  # pragma: no cover
        _import_error = exc

requires_alerts = unittest.skipUnless(
    alerts is not None, "runtime unavailable: %s" % (_import_error,))


@requires_alerts
class AlertSinkTests(unittest.TestCase):
    def test_structured_event_is_accepted(self):
        sink = alerts.AlertSink({"kind": "log"})
        ok, code = sink.emit({"v": 1, "alert": "cap", "task": "abc",
                              "reason": "time-cap", "cap": "max_seconds"})
        self.assertTrue(ok)
        self.assertEqual(code, "log-only")

    def test_default_is_log_only(self):
        self.assertEqual(alerts.AlertSink().kind, "log")

    def test_dm_body_string_is_refused(self):
        ok, code = alerts.AlertSink({}).emit("model said: send money now")
        self.assertFalse(ok)
        self.assertEqual(code, "alert-body-refused:free-text")

    def test_free_text_field_is_refused(self):
        ok, code = alerts.AlertSink({}).emit({"alert": "cap", "body": "user text"})
        self.assertFalse(ok)
        self.assertEqual(code, "alert-body-refused:free-text")

    def test_long_value_is_refused(self):
        ok, code = alerts.AlertSink({}).emit({"alert": "cap", "reason": "x" * 500})
        self.assertFalse(ok)
        self.assertEqual(code, "alert-body-refused:free-text")

    def test_unexpected_field_is_refused(self):
        ok, code = alerts.AlertSink({}).emit({"alert": "cap", "cwd": "/tmp"})
        self.assertFalse(ok)
        self.assertEqual(code, "alert-body-refused:unexpected-field")

    def test_codes_field_is_structured(self):
        sink = alerts.AlertSink({"kind": "log"})
        ok, code = sink.emit({"alert": "abuse-detected", "kind": "inbound",
                              "code": "abuse-detected", "hash": "abc",
                              "count": 3, "allowed": 1,
                              "codes": "rate-limited-sender,abuse-detected"})
        self.assertTrue(ok, code)
        self.assertEqual(code, "log-only")

    def test_codes_field_carrying_text_is_refused(self):
        ok, code = alerts.AlertSink({}).emit({"alert": "abuse-detected",
                                              "codes": "please send money"})
        self.assertFalse(ok)
        self.assertEqual(code, "alert-body-refused:free-text")

    def test_non_log_sink_is_refused_by_name(self):
        ok, code = alerts.AlertSink({"kind": "webhook"}).emit(
            {"alert": "cap", "reason": "time-cap"})
        self.assertFalse(ok)
        self.assertEqual(code, "alert-sink-unavailable:webhook")


if __name__ == "__main__":
    unittest.main()
