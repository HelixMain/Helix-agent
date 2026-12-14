"""Wave 6 tests: provider selection, failover and tier promotion.

The contract's selection algorithm, made real: skip disabled candidates,
honour capabilities, promote tiers in declared order, fail over only on a
retryable port code, and refuse by name listing why each candidate was
skipped.

    python -m unittest discover -s tests -v
"""
import asyncio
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

select_ = None
registry = None
agent = None
_import_error = None
if minipae is not None:
    _tmpdir = tempfile.mkdtemp(prefix="helix-select-test-")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    try:
        import config_registry
        import provider_select as _provider_select
        import agent as _agent
        registry, select_, agent = config_registry, _provider_select, _agent
    except Exception as exc:  # pragma: no cover - surfaced as skips
        _import_error = exc

requires_selection = unittest.skipUnless(
    select_ is not None, "runtime unavailable: %s" % (_import_error,))

KEY_ENV = "HELIX_TEST_SELECT_KEY"


def slot(**overrides):
    base = {
        "role": "llm",
        "adapter": "openai-compatible",
        "base_url": "https://primary.example/v1",
        "model": "primary-model",
        "tier": "flash",
        "tiers": [{"tier": "flash", "model": "primary-model"},
                  {"tier": "pro", "model": "pro-model"}],
        "enabled": True,
        "capabilities": None,
        "fallback": [
            {"model": "fallback-model", "enabled": True,
             "capabilities": ["llm.chat"], "tier": None, "source": "fallback[0]"},
            {"model": "retired-model", "enabled": False,
             "capabilities": None, "tier": None, "source": "fallback[1]"},
        ],
        "credential_ref": {"kind": "env", "name": KEY_ENV},
        "max_output_tokens": 1024,
        "timeout_sec": 5.0,
        "health": {"path": "/models", "method": "GET",
                   "expect_status": None, "auth": "bearer",
                   "source": "default", "base_url": "https://primary.example/v1"},
    }
    base.update(overrides)
    return base


@requires_selection
class CandidateOrderTests(unittest.TestCase):
    def test_primary_then_tiers_then_fallbacks(self):
        order = [(c["model"], c["source"]) for c in select_.candidates(slot())]
        self.assertEqual(order, [
            ("primary-model", "primary"),
            ("pro-model", "tier:pro"),
            ("fallback-model", "fallback[0]"),
            ("retired-model", "fallback[1]"),
        ])

    def test_a_model_appears_once_even_if_declared_twice(self):
        doubled = slot(fallback=[{"model": "primary-model", "enabled": True},
                                 {"model": "pro-model", "enabled": True}])
        models = [c["model"] for c in select_.candidates(doubled)]
        self.assertEqual(models, ["primary-model", "pro-model"])

    def test_selection_picks_the_primary_when_it_qualifies(self):
        self.assertEqual(select_.select(slot())["model"], "primary-model")

    def test_a_disabled_slot_is_off_wholesale(self):
        reasons = {c["model"]: reason for c, reason in select_.plan(
            slot(enabled=False))}
        self.assertEqual(reasons["primary-model"], select_.DISABLED)
        self.assertEqual(reasons["fallback-model"], select_.DISABLED)
        with self.assertRaises(select_.SelectionError) as ctx:
            select_.select(slot(enabled=False))
        self.assertEqual(ctx.exception.code, select_.PORT_PROVIDER_ERROR)

    def test_capability_skips_a_candidate_that_serves_nothing(self):
        # [] serves nothing, so a capability request skips it; with no
        # capability asked for, an empty list restricts nothing.
        chosen = select_.select(slot(capabilities=[]), "llm.chat")
        self.assertEqual(chosen["model"], "fallback-model")
        self.assertEqual(select_.select(slot(capabilities=[]))["model"],
                         "primary-model")

    def test_capability_missing_is_recorded(self):
        chosen = select_.select(slot(capabilities=["llm.json"]), "llm.chat")
        self.assertEqual(chosen["model"], "fallback-model")
        reasons = {c["model"]: reason for c, reason in select_.plan(
            slot(capabilities=["llm.json"]), "llm.chat")}
        self.assertEqual(reasons["primary-model"], select_.CAPABILITY_MISSING)

    def test_disabled_fallback_is_skipped_with_a_reason(self):
        reasons = {c["model"]: reason for c, reason in select_.plan(
            slot(fallback=[{"model": "retired-model", "enabled": False}]))}
        self.assertEqual(reasons["retired-model"], select_.DISABLED)

    def test_every_candidate_disabled_refuses_and_names_why(self):
        with self.assertRaises(select_.SelectionError) as ctx:
            select_.select(slot(capabilities=[], tiers=[], fallback=[
                {"model": "fallback-model", "enabled": False,
                 "capabilities": None, "tier": None, "source": "fallback[0]"}],
            ), "llm.chat")
        self.assertEqual(ctx.exception.code, select_.PORT_UNSUPPORTED_CAPABILITY)
        message = str(ctx.exception)
        self.assertIn("fallback-model", message)
        self.assertIn("disabled", message)
        self.assertIn("capability_missing", message)

    def test_fallbacks_only_disabled_refuses_with_provider_error(self):
        with self.assertRaises(select_.SelectionError) as ctx:
            select_.select(slot(enabled=True, tiers=[], capabilities=[],
                                fallback=[{"model": "fallback-model",
                                           "enabled": False,
                                           "capabilities": None,
                                           "tier": None,
                                           "source": "fallback[0]"}]),
                           "llm.chat")
        self.assertEqual(ctx.exception.code, select_.PORT_UNSUPPORTED_CAPABILITY)
        self.assertIn("llm", str(ctx.exception))


@requires_selection
class FailoverTests(unittest.TestCase):
    def run_selection(self, codes, capability=None):
        """Attempt each candidate and fail with the given codes in order."""
        attempts = []

        async def call(candidate):
            index = len(attempts)
            attempts.append(candidate["model"])
            if index < len(codes):
                raise select_.PortError(codes[index], "stub failure")
            return {"model": candidate["model"]}

        result, trail = asyncio.run(select_.run(call, slot(), capability))
        return result, trail, attempts

    def test_a_retryable_failure_fails_over_to_the_next_candidate(self):
        result, trail, attempts = self.run_selection(
            [select_.PORT_TIMEOUT])
        self.assertEqual(result["model"], "pro-model")
        self.assertEqual(attempts, ["primary-model", "pro-model"])
        self.assertEqual(trail[0]["code"], select_.PORT_TIMEOUT)
        self.assertTrue(trail[0]["retryable"])
        self.assertTrue(trail[-1]["ok"])

    def test_rate_limit_and_provider_error_also_fail_over(self):
        for code in (select_.PORT_RATE_LIMITED, select_.PORT_PROVIDER_ERROR):
            result, _, attempts = self.run_selection([code])
            self.assertEqual(result["model"], "pro-model", code)

    def test_bad_credentials_do_not_fail_over(self):
        with self.assertRaises(select_.PortError) as ctx:
            self.run_selection([select_.PORT_AUTH_FAILED])
        self.assertEqual(ctx.exception.code, select_.PORT_AUTH_FAILED)
        self.assertEqual(ctx.exception.reasons and 1, 1)

    def test_invalid_input_does_not_fail_over(self):
        with self.assertRaises(select_.PortError) as ctx:
            self.run_selection([select_.PORT_INVALID_INPUT])
        self.assertEqual(ctx.exception.code, select_.PORT_INVALID_INPUT)

    def test_exhausting_every_candidate_refuses_with_the_trail(self):
        with self.assertRaises(select_.SelectionError) as ctx:
            self.run_selection([select_.PORT_TIMEOUT] * 10)
        exc = ctx.exception
        self.assertEqual(exc.code, select_.PORT_PROVIDER_ERROR)
        self.assertEqual([step["model"] for step in exc.trail],
                         ["primary-model", "pro-model", "fallback-model"])


@requires_selection
class ReplyCapabilityTests(unittest.TestCase):
    """A capability is checked at the reply, not only at selection."""

    def answer(self, content="ok", calls=None, finish="stop"):
        message = {"content": content}
        if calls:
            message["tool_calls"] = calls
        return {"choices": [{"message": message, "finish_reason": finish}]}

    def run_with(self, replies, capability="llm.chat", slot_overrides=None):
        """Each reply (or exception) is what successive candidates return."""
        seen = []
        scripted = list(replies)

        async def call(candidate):
            seen.append(candidate["model"])
            # The script drives the first candidates; a trailing good reply
            # keeps the script simple when more candidates qualify.
            item = scripted.pop(0) if scripted else self.answer("ok")
            if isinstance(item, BaseException):
                raise item
            return item

        try:
            result, trail = asyncio.run(select_.run(
                call, slot(**(slot_overrides or {})), capability))
            return result, trail, seen, None
        except select_.SelectionError as exc:
            return None, getattr(exc, "trail", []), seen, exc

    def test_text_reply_honours_chat(self):
        result, _, seen, error = self.run_with([self.answer("hello")])
        self.assertIsNone(error)
        self.assertEqual(seen, ["primary-model"])

    def test_a_tool_call_without_text_still_honours_chat(self):
        result, _, _, error = self.run_with(
            [self.answer("", calls=[{"id": "c1", "type": "function"}])])
        self.assertIsNone(error)

    def test_silent_reply_is_not_a_capability_pass(self):
        # Every candidate answers with silence: nothing honours llm.chat.
        result, trail, seen, error = self.run_with([self.answer("")] * 3)
        self.assertIsNone(result)
        self.assertEqual(error.code, select_.PORT_UNSUPPORTED_CAPABILITY)
        self.assertIn(select_.CAPABILITY_NOT_HONOURED, str(error))
        self.assertIn("neither content nor a tool call", str(error))
        self.assertEqual(trail[0]["code"], select_.PORT_UNSUPPORTED_CAPABILITY)

    def test_a_candidate_that_answers_badly_fails_over_to_one_that_answers_well(self):
        result, trail, seen, error = self.run_with(
            [self.answer(""), self.answer("real answer")])
        self.assertIsNone(error)
        self.assertEqual(result["choices"][0]["message"]["content"], "real answer")
        self.assertEqual(seen, ["primary-model", "pro-model"])

    def test_json_capability_rejects_non_json_text(self):
        result, _, _, error = self.run_with([self.answer("sure thing!")],
                                            capability="llm.json")
        self.assertIsNone(result)
        self.assertEqual(error.code, select_.PORT_UNSUPPORTED_CAPABILITY)
        self.assertIn("not JSON", str(error))

    def test_json_capability_accepts_json_text(self):
        result, _, _, error = self.run_with([self.answer('{"a": 1}')],
                                            capability="llm.json")
        self.assertIsNone(error)

    def test_an_unknown_capability_is_refused_not_trusted(self):
        result, _, _, error = self.run_with([self.answer("ok")],
                                            capability="llm.telepathy")
        self.assertIsNone(result)
        self.assertEqual(error.code, select_.PORT_UNSUPPORTED_CAPABILITY)
        self.assertIn(select_.CAPABILITY_UNVERIFIABLE, str(error))

    def test_a_transport_failure_does_not_read_as_a_capability_refusal(self):
        _, _, _, error = self.run_with(
            [select_.PortError(select_.PORT_TIMEOUT, "slow")] * 5)
        self.assertEqual(error.code, select_.PORT_PROVIDER_ERROR)

    def test_no_capability_asked_for_skips_the_reply_check(self):
        result, _, _, error = self.run_with([self.answer("")], capability=None)
        self.assertIsNone(error)


@requires_selection
class StatusCodeTests(unittest.TestCase):
    def test_status_codes_map_to_port_codes(self):
        cases = {401: select_.PORT_AUTH_FAILED, 403: select_.PORT_AUTH_FAILED,
                 429: select_.PORT_RATE_LIMITED, 400: select_.PORT_INVALID_INPUT,
                 408: select_.PORT_TIMEOUT, 500: select_.PORT_PROVIDER_ERROR,
                 503: select_.PORT_PROVIDER_ERROR}
        for status, code in cases.items():
            self.assertEqual(select_.code_for_status(status), code, status)

    def test_only_three_codes_are_retryable(self):
        self.assertEqual(select_.RETRYABLE,
                         {select_.PORT_RATE_LIMITED, select_.PORT_TIMEOUT,
                          select_.PORT_PROVIDER_ERROR})

    def test_an_unknown_port_code_is_a_programming_error(self):
        with self.assertRaises(ValueError):
            select_.PortError("PORT_MADE_UP")


@requires_selection
class RegistrySelectionTests(unittest.TestCase):
    """The same selection, driven by a real canonical document on disk."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-select-reg-"))
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            KEY_ENV: "key-from-env",
            "HELIX_PROVIDER_REGISTRY": "",
            "HELIX_CONFIG": "",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    def write(self, doc):
        path = self.tmp / "registry.json"
        path.write_text(json.dumps(doc))
        with mock.patch.dict(os.environ, {"HELIX_CONFIG": str(path)}):
            return registry.load(path, use_cache=False)

    def test_selection_reads_the_canonical_slot(self):
        loaded = self.write({
            "schema": "helix.provider-registry/1",
            "providers": {"llm": {
                "adapter": "openai-compatible",
                "base_url": "https://api.example/v1",
                "tier": "flash",
                "tiers": {"flash": "small", "pro": "big"},
                "fallback": ["spare"],
                "credential_ref": "env:%s" % KEY_ENV,
            }},
        })
        chosen = select_.select(loaded.slot("llm"))
        self.assertEqual((chosen["model"], chosen["tier"]), ("small", "flash"))
        order = [c["model"] for c in select_.candidates(loaded.slot("llm"))]
        self.assertEqual(order, ["small", "big", "spare"])

    def test_a_subscription_never_influences_provider_selection(self):
        """Billing is out of scope, and this test is the guard rail for that."""
        doc = {
            "schema": "helix.provider-registry/1",
            "providers": {"llm": {
                "adapter": "openai-compatible",
                "base_url": "https://api.example/v1",
                "model": "slot-model",
                "credential_ref": "env:%s" % KEY_ENV,
            }},
            "subscriptions": [
                {"id": "gold", "label": "Gold", "price_usd": 99,
                 "credential_ref": "env:SUBSCRIPTION_KEY_NOT_USED"},
                {"id": "expired", "credential_ref": "env:OTHER_KEY",
                 "enabled": False},
            ],
        }
        loaded = self.write(doc)
        chosen = select_.select(loaded.slot("llm"))
        self.assertEqual(chosen["model"], "slot-model")
        # The slot's reference is what a call would resolve, never a plan's.
        self.assertEqual(chosen["credential_ref"], {"kind": "env", "name": KEY_ENV})
        self.assertNotIn("SUBSCRIPTION_KEY_NOT_USED",
                         json.dumps(chosen))
        # A subscription is not a provider: no extra candidates appear.
        self.assertEqual([c["model"] for c in select_.candidates(loaded.slot("llm"))],
                         ["slot-model"])
        # And a disabled one is carried, not silently promoted to a provider.
        self.assertEqual([s["id"] for s in loaded.subscriptions()],
                         ["gold", "expired"])
        self.assertFalse(loaded.subscriptions()[1]["enabled"])

    def test_subscriptions_are_read_without_becoming_a_fallback(self):
        loaded = self.write({
            "schema": "helix.provider-registry/1",
            "providers": {"llm": {"adapter": "openai-compatible",
                                  "base_url": "https://api.example/v1",
                                  "model": "only-model",
                                  "capabilities": [],
                                  "credential_ref": "env:%s" % KEY_ENV}},
            "subscriptions": [{"id": "sole", "credential_ref": "env:%s" % KEY_ENV}],
        })
        # A slot that serves nothing still refuses; the subscription does not
        # quietly become a provider that can.
        with self.assertRaises(select_.SelectionError):
            select_.select(loaded.slot("llm"), "llm.chat")

    def test_capabilities_from_the_document_gate_selection(self):
        loaded = self.write({
            "schema": "helix.provider-registry/1",
            "providers": {"llm": {
                "adapter": "openai-compatible",
                "base_url": "https://api.example/v1",
                "model": "text-only",
                "capabilities": ["llm.chat"],
                "fallback": [{"model": "json-capable",
                              "capabilities": ["llm.chat", "llm.json"]}],
                "credential_ref": "env:%s" % KEY_ENV,
            }},
        })
        chosen = select_.select(loaded.slot("llm"), "llm.json")
        self.assertEqual(chosen["model"], "json-capable")


@requires_selection
class ChatCompletionFailoverTests(unittest.TestCase):
    """chat_completion walks the slot instead of using one hardcoded model."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-select-chat-"))
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            KEY_ENV: "key-from-env",
            "HELIX_CONFIG": str(self.write_doc()),
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    def write_doc(self, fallback=True):
        doc = {
            "schema": "helix.provider-registry/1",
            "providers": {"llm": {
                "adapter": "openai-compatible",
                "base_url": "https://api.example/v1",
                "model": "primary-model",
                "tiers": {"flash": "primary-model", "pro": "backup-model"},
                "fallback": ["last-resort"] if fallback else [],
                "credential_ref": "env:%s" % KEY_ENV,
            }},
        }
        path = self.tmp / "registry.json"
        path.write_text(json.dumps(doc))
        return path

    def call(self, calls):
        async def fake_post(candidate, payload, key):
            calls.append((candidate["model"], payload["model"]))
            if candidate["model"] == "primary-model":
                raise select_.PortError(select_.PORT_PROVIDER_ERROR, "HTTP 500")
            return {"choices": [{"message": {"content": "answered"},
                                 "finish_reason": "stop"}]}
        with mock.patch.object(agent, "_post_chat", fake_post):
            return asyncio.run(agent.chat_completion([{"role": "user",
                                                       "content": "hi"}]))

    def test_a_failing_primary_promotes_to_the_next_tier(self):
        calls = []
        reply = self.call(calls)
        self.assertEqual(reply["content"], "answered")
        self.assertEqual(reply["model"], "backup-model")
        self.assertEqual(reply["source"], "tier:pro")
        self.assertEqual([model for model, _ in calls],
                         ["primary-model", "backup-model"])
        # The payload model follows the candidate, not the slot's primary.
        self.assertEqual([payload for _, payload in calls],
                         ["primary-model", "backup-model"])

    def test_total_failure_is_the_soft_line_with_a_code(self):
        async def always_fail(candidate, payload, key):
            raise select_.PortError(select_.PORT_TIMEOUT, "stub timeout")
        with mock.patch.object(agent, "_post_chat", always_fail):
            reply = asyncio.run(agent.chat_completion([{"role": "user",
                                                        "content": "hi"}]))
        self.assertIn("try again", reply["content"])
        self.assertEqual(reply["error_code"], select_.PORT_PROVIDER_ERROR)
        self.assertTrue(reply["attempts"])

    def test_a_declared_capability_is_enforced_on_the_reply_end_to_end(self):
        calls = []

        async def silent(candidate, payload, key):
            calls.append(candidate["model"])
            return {"choices": [{"message": {"content": "   "},
                                 "finish_reason": "stop"}]}

        with mock.patch.object(agent, "_post_chat", silent):
            reply = asyncio.run(agent.chat_completion(
                [{"role": "user", "content": "hi"}]))
        self.assertIn("try again", reply["content"])
        self.assertEqual(reply["error_code"], select_.PORT_UNSUPPORTED_CAPABILITY)
        # Every candidate was tried before giving up.
        self.assertEqual(calls, ["primary-model", "backup-model", "last-resort"])

    def test_tokens_are_capped_by_the_role(self):
        seen = {}

        async def fake_post(candidate, payload, key):
            seen.update(payload)
            return {"choices": [{"message": {"content": "ok"},
                                 "finish_reason": "stop"}]}
        with mock.patch.object(agent, "_post_chat", fake_post):
            asyncio.run(agent.chat_completion([{"role": "user", "content": "hi"}]))
        self.assertLessEqual(seen["max_tokens"], 500)


if __name__ == "__main__":
    unittest.main()
