"""Wave 5 tests: parameter validation for declared tools (section 10).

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
validate = None
runtime = None
_import_error = None
if minipae is not None:
    _tmpdir = tempfile.mkdtemp(prefix="helix-param-test-")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    try:
        import helix_runtime as _runtime
        import param_validate
        import toolbelt as _toolbelt
        runtime, toolbelt, validate = _runtime, _toolbelt, param_validate.validate
    except Exception as exc:  # pragma: no cover - surfaced as skips
        _import_error = exc

requires_validation = unittest.skipUnless(
    validate is not None, "runtime unavailable: %s" % (_import_error,))

SEND_SCHEMA = {
    "type": "object",
    "properties": {
        "to": {"type": "string", "minLength": 3, "pattern": r"^[a-z0-9_.-]+$"},
        "text": {"type": "string", "maxLength": 40},
        "priority": {"type": "integer", "minimum": 1, "maximum": 5},
    },
    "required": ["to", "text"],
    "additionalProperties": False,
}


@requires_validation
class ValidatorUnitTests(unittest.TestCase):
    def test_type_and_required(self):
        self.assertEqual(validate(SEND_SCHEMA, {"to": "ann", "text": "hi"}), [])
        errors = validate(SEND_SCHEMA, {"to": "ann"})
        self.assertTrue(any("args.text: required" in e for e in errors))
        errors = validate(SEND_SCHEMA, {"to": 5, "text": "hi"})
        self.assertTrue(any("args.to: expected string" in e for e in errors))

    def test_additional_properties_closed(self):
        errors = validate(SEND_SCHEMA, {"to": "ann", "text": "hi", "bcc": "x"})
        self.assertTrue(any("args.bcc: not allowed" in e for e in errors))

    def test_string_and_number_constraints(self):
        errors = validate(SEND_SCHEMA, {"to": "A", "text": "hi", "priority": 9})
        joined = " ".join(errors)
        self.assertIn("args.to: shorter than 3", joined)
        self.assertIn("args.to: does not match pattern", joined)
        self.assertIn("args.priority: above maximum", joined)
        too_long = validate(SEND_SCHEMA, {"to": "ann", "text": "x" * 41})
        self.assertTrue(any("longer than 40" in e for e in too_long))

    def test_arrays_enum_and_nesting(self):
        schema = {"type": "object", "properties": {
            "tags": {"type": "array", "items": {"type": "string"},
                     "minItems": 1, "maxItems": 2, "uniqueItems": True},
            "mode": {"enum": ["fast", "safe"]}}}
        self.assertEqual(validate(schema, {"tags": ["a"], "mode": "fast"}), [])
        errors = validate(schema, {"tags": ["a", "a"], "mode": "turbo"})
        joined = " ".join(errors)
        self.assertIn("duplicate item", joined)
        self.assertIn("args.mode: not one of enum", joined)
        self.assertTrue(any("args.tags[0]: expected string" in e
                            for e in validate(schema, {"tags": [1], "mode": "fast"})))

    def test_anyof_oneof(self):
        any_of = {"anyOf": [{"type": "string"}, {"type": "integer"}]}
        self.assertEqual(validate(any_of, 3), [])
        self.assertTrue(validate(any_of, []))
        one_of = {"oneOf": [{"type": "number"}, {"type": "integer"}]}
        self.assertTrue(any("need 1" in e for e in validate(one_of, 3)))

    def test_unsupported_keywords_are_refused_not_guessed(self):
        for schema in ({"$ref": "#/$defs/x"}, {"type": "object",
                                              "patternProperties": {}}):
            with self.assertRaises(toolbelt.param_validate.SchemaUnsupported):
                validate(schema, {})

    def test_errors_never_contain_values(self):
        secret = "AKIA-super-secret-value"
        errors = validate(SEND_SCHEMA, {"to": secret, "text": "hi"})
        self.assertTrue(errors)
        self.assertFalse(any(secret in error for error in errors))


@requires_validation
class ToolGateTests(unittest.TestCase):
    """Validation runs inside the gatekeeper, before approval or execution."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-param-gate-"))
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
        return toolbelt.load_registry(path)

    def receipts_of(self):
        if not self.receipts.exists():
            return []
        return [json.loads(line) for line in self.receipts.read_text().splitlines()
                if line.strip()]

    def doc(self, **tool_overrides):
        tool = dict(SEND_SCHEMA and {"kind": "builtin", "parameters": SEND_SCHEMA},
                    **tool_overrides)
        return {"v": 1, "allow": ["send_message"], "tools": {"send_message": tool}}

    def test_valid_arguments_execute(self):
        seen = []
        registry = self.registry(self.doc())
        secret = (1).to_bytes(32, "big")
        args = {"to": "ann", "text": "hello"}
        ok, result = registry.execute(
            "send_message", args,
            approval_token=runtime.issue_approval("send_message", args, secret=secret),
            secret=secret,
            handlers={"send_message": lambda a: seen.append(dict(a)) or "sent"},
            receipts=self.receipts)
        self.assertTrue(ok, result)
        self.assertEqual(seen, [{"to": "ann", "text": "hello"}])

    def test_hostile_argument_is_refused_with_a_receipt(self):
        called = []
        registry = self.registry(self.doc())
        ok, reason = registry.execute(
            "send_message", {"to": "ann", "text": "hi", "__proto__": {"x": 1}},
            handlers={"send_message": lambda args: called.append(args)},
            receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "invalid-arguments")
        self.assertEqual(called, [])
        record = self.receipts_of()[-1]
        self.assertEqual(record["tool"], "send_message")
        self.assertEqual(record["reason"], "invalid-arguments")
        self.assertIn("args.__proto__", record["detail"])
        self.assertNotIn('"x": 1', self.receipts.read_text())

    def test_validation_happens_before_the_approval_token_is_spent(self):
        # A consequential tool with a valid token but bad arguments must not
        # consume the approval, so a correct retry can still run.
        secret = (1).to_bytes(32, "big")
        registry = self.registry(self.doc(consequential=True))
        token = runtime.issue_approval("send_message", {"to": "ann", "text": "hi"},
                                       secret=secret)
        ok, reason = registry.execute(
            "send_message", {"to": "ann", "text": "hi", "extra": 1},
            approval_token=token, secret=secret, receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "invalid-arguments")

        ok, reason = registry.execute(
            "send_message", {"to": "ann", "text": "hi"}, approval_token=token,
            secret=secret, handlers={"send_message": lambda args: "sent"},
            receipts=self.receipts)
        self.assertTrue(ok, reason)

    def test_tool_without_a_schema_is_refused(self):
        called = []
        doc = {"v": 1, "allow": ["echo"], "tools": {"echo": {"kind": "builtin"}}}
        registry = self.registry(doc)
        ok, reason = registry.execute("echo", {"text": "hi"},
                                      handlers={"echo": lambda a: called.append(a)},
                                      receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "no-schema")
        self.assertEqual(called, [])
        self.assertEqual(self.receipts_of()[-1]["reason"], "no-schema")
        # And it is never advertised to the model.
        self.assertEqual(registry.tool_specs(), [])

    def test_unsupported_schema_is_refused(self):
        doc = {"v": 1, "allow": ["weird"], "tools": {"weird": {
            "kind": "builtin",
            "parameters": {"type": "object", "patternProperties": {}}}}}
        registry = self.registry(doc)
        ok, reason = registry.execute("weird", {}, receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "unsupported-schema")
        self.assertIn("patternProperties", self.receipts_of()[-1]["detail"])

    def test_mcp_schema_is_fetched_and_enforced(self):
        fake = str(pathlib.Path(__file__).resolve().parent / "fake_mcp_server.py")
        doc = {"v": 1, "allow": ["files.read_text"], "mcp_servers": [{
            "name": "files", "transport": "stdio",
            "command": [sys.executable, fake],
            "tools": [{"name": "read_text"}]}]}
        registry = self.registry(doc)
        ok, result = registry.execute("files.read_text", {"text": "ok"},
                                      receipts=self.receipts)
        self.assertTrue(ok, result)
        # The fake server declares {"text": string}; a number is refused.
        ok, reason = registry.execute("files.read_text", {"text": 5},
                                      receipts=self.receipts)
        self.assertFalse(ok)
        self.assertEqual(reason, "invalid-arguments")


if __name__ == "__main__":
    unittest.main()
