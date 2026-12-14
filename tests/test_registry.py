"""Wave 3 tests: registry configuration, memory scope, identity surfaces.

Run with the runtime venv (httpx/websockets/minipae):
    python -m unittest discover -s tests -v
"""
import asyncio
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

try:
    import minipae
except ImportError:
    minipae = None

agent = None
registry = None
_import_error = None
if minipae is not None:
    _tmpdir = tempfile.mkdtemp(prefix="helix-registry-test-")
    os.environ.setdefault("HELIX_LOG_PATH", str(pathlib.Path(_tmpdir) / "helix-agent.log"))
    os.environ.setdefault("HELIX_CARD", "")
    os.environ.setdefault("HELIX_NSEC_HEX", (1).to_bytes(32, "big").hex())
    os.environ.setdefault("HELIX_PUBKEY_HEX", minipae.pubkey_from_secret(1).hex())
    try:
        import config_registry as _registry
        import agent as _agent
        registry, agent = _registry, _agent
    except Exception as exc:  # pragma: no cover - surfaced as skips
        _import_error = exc

requires_registry = unittest.skipUnless(
    registry is not None and agent is not None,
    "runtime/minipae unavailable: %s" % (_import_error,))

KEY_ENV = "HELIX_TEST_PROVIDER_KEY"


def sec(n):
    return n.to_bytes(32, "big")


def pub(n):
    return minipae.pubkey_from_secret(n).hex()


def registry_doc(*, model="model-a", kind="openai-compatible", base_url="http://127.0.0.1:9/v1",
                 limits=None, credential=None, role="helix-agent", providers=None,
                 memory=None):
    doc = {
        "v": 1,
        "agent": {"role": role},
        "providers": providers if providers is not None else {"local": {"kind": kind, "base_url": base_url}},
        "model": {
            "provider": "local",
            "model": model,
            "credential_ref": credential or {"kind": "env", "name": KEY_ENV},
            "limits": limits or {"max_output_tokens": 64, "timeout_sec": 5},
        },
    }
    if memory is not None:
        doc["memory"] = memory
    if role is None:
        doc.pop("agent")
    return doc


def write_doc(directory, doc, name="registry.json"):
    path = pathlib.Path(directory) / name
    path.write_text(json.dumps(doc))
    return path


class _Handler(BaseHTTPRequestHandler):
    replies: list = []
    answer = "reply"

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length))
        type(self).replies.append({
            "path": self.path,
            "body": body,
            "auth": self.headers.get("Authorization", ""),
        })
        payload = json.dumps({"choices": [{"message": {"content": type(self).answer}}]})
        raw = payload.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        return


class _Server:
    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return "http://127.0.0.1:%d/v1" % self.httpd.server_address[1]

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


@requires_registry
class ProviderSelectionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        _Handler.replies = []
        _Handler.answer = "reply"
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-reg-select-"))
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            KEY_ENV: "key-from-env",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    async def test_swap_of_provider_and_model_changes_behaviour_without_code_edit(self):
        with _Server() as base:
            config = write_doc(self.tmp, registry_doc(model="model-a", base_url=base))
            _Handler.answer = "answer from A"
            with mock.patch.dict(os.environ, {"HELIX_CONFIG": str(config)}):
                identity_before = agent.identity_hash()
                first = await agent.call_llm([{"role": "user", "content": "hi"}])
                first_payload = dict(_Handler.replies[-1]["body"])

            # Same path, edited document: no code edit and no restart.
            _Handler.answer = "answer from B"
            write_doc(self.tmp, registry_doc(model="model-b", base_url=base))
            with mock.patch.dict(os.environ, {"HELIX_CONFIG": str(config)}):
                second = await agent.call_llm([{"role": "user", "content": "hi"}])
                second_payload = dict(_Handler.replies[-1]["body"])
                identity_after = agent.identity_hash()

        self.assertEqual(first, "answer from A")
        self.assertEqual(second, "answer from B")
        self.assertEqual(first_payload["model"], "model-a")
        self.assertEqual(second_payload["model"], "model-b")
        self.assertEqual(_Handler.replies[-1]["auth"], "Bearer key-from-env")
        self.assertEqual(first_payload["messages"][0]["role"], "system")
        # A model swap does not touch the CARD, permissions or identity.
        self.assertEqual(identity_before, identity_after)

    async def test_limits_come_from_config(self):
        with _Server() as base:
            config = write_doc(self.tmp, registry_doc(
                base_url=base, limits={"max_output_tokens": 7, "timeout_sec": 3}))
            with mock.patch.dict(os.environ, {"HELIX_CONFIG": str(config)}):
                await agent.call_llm([{"role": "user", "content": "hi"}])
        body = _Handler.replies[-1]["body"]
        self.assertEqual(body["max_tokens"], 7)

    async def test_credential_reference_can_be_a_file(self):
        key_file = self.tmp / "provider.key"
        key_file.write_text("key-from-file\n")
        with _Server() as base:
            config = write_doc(self.tmp, registry_doc(
                base_url=base, credential={"kind": "file", "path": str(key_file)}))
            with mock.patch.dict(os.environ, {"HELIX_CONFIG": str(config)}):
                await agent.call_llm([{"role": "user", "content": "hi"}])
        self.assertEqual(_Handler.replies[-1]["auth"], "Bearer key-from-file")
        self.assertNotIn("key-from-file", config.read_text())

    async def test_missing_registry_is_a_named_refusal_not_a_fallback(self):
        with mock.patch.dict(os.environ,
                             {"HELIX_CONFIG": str(self.tmp / "absent.json")}):
            with self.assertRaises(registry.RegistryMissing) as ctx:
                await agent.call_llm([{"role": "user", "content": "hi"}])
        self.assertEqual(ctx.exception.code, "registry-missing")
        self.assertIn("registry-missing", str(ctx.exception))
        self.assertEqual(_Handler.replies, [])  # nothing was called

    async def test_unresolved_credential_refuses_before_calling_out(self):
        with _Server() as base:
            config = write_doc(self.tmp, registry_doc(
                base_url=base, credential={"kind": "env", "name": "HELIX_TEST_UNSET_KEY"}))
            os.environ.pop("HELIX_TEST_UNSET_KEY", None)
            with mock.patch.dict(os.environ, {"HELIX_CONFIG": str(config)}):
                with self.assertRaises(registry.CredentialUnresolved) as ctx:
                    await agent.call_llm([{"role": "user", "content": "hi"}])
        self.assertEqual(ctx.exception.code, "credential-unresolved")
        self.assertEqual(_Handler.replies, [])


@requires_registry
class NamedRefusalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-reg-errors-"))

    def code_of(self, doc, path=None, check="model"):
        target = path or write_doc(self.tmp, doc)
        with mock.patch.dict(os.environ, {"HELIX_CONFIG": str(target)}):
            with self.assertRaises(registry.RegistryError) as ctx:
                loaded = registry.load()
                if check == "role":
                    loaded.role()
                else:
                    loaded.model_config()
        return ctx.exception.code

    def test_each_missing_piece_has_its_own_name(self):
        self.assertEqual(self.code_of({"v": 1}, check="role"), "role-missing")
        self.assertEqual(self.code_of(registry_doc(role=None), check="role"),
                         "role-missing")
        self.assertEqual(self.code_of(registry_doc(providers={})), "provider-missing")
        unknown = registry_doc(providers={"local": {"kind": "mystery-mesh",
                                                    "base_url": "http://x/v1"}})
        self.assertEqual(self.code_of(unknown), "provider-unknown-kind")

        no_model = registry_doc()
        no_model["model"]["model"] = ""
        self.assertEqual(self.code_of(no_model), "model-missing")

        no_ref = registry_doc()
        no_ref["model"]["credential_ref"] = {"kind": "vault", "path": "/x"}
        self.assertEqual(self.code_of(no_ref), "credential-unresolved")

        bad_limit = registry_doc(limits={"max_output_tokens": 0})
        self.assertEqual(self.code_of(bad_limit), "registry-invalid")

    def test_broken_json_is_named(self):
        path = self.tmp / "broken.json"
        path.write_text("{oops")
        with mock.patch.dict(os.environ, {"HELIX_CONFIG": str(path)}):
            with self.assertRaises(registry.RegistryInvalid) as ctx:
                registry.load()
        self.assertEqual(ctx.exception.code, "registry-invalid")

    def test_startup_gate_exits_with_a_named_error(self):
        env = dict(os.environ)
        for key in list(env):
            if key.startswith("HELIX_") or key.startswith("NIPAE_"):
                env.pop(key)
        env.update({
            "HELIX_NSEC_HEX": sec(1).hex(),
            "HELIX_PUBKEY_HEX": pub(1),
            "HELIX_CONFIG": str(self.tmp / "absent.json"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "PYTHONPATH": str(REPO_ROOT) + os.pathsep + os.environ.get(
                "PYTHONPATH", "/workspace/agent-mesh-suite/minipae"),
        })
        proc = subprocess.run(
            [sys.executable, "-c", "import asyncio, agent; asyncio.run(agent.main())"],
            cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 2)
        log = pathlib.Path(env["HELIX_LOG_PATH"]).read_text()
        self.assertIn("registry-missing", log)


@requires_registry
class MemoryScopeTests(unittest.TestCase):
    """Memory namespace, retention and private-vs-public scope from config."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-memcfg-"))
        self.peer = pub(2)
        self.env = dict(os.environ)
        for key in list(self.env):
            if key.startswith("HELIX_") or key.startswith("NIPAE_"):
                self.env.pop(key)
        self.env.update({
            "HELIX_NSEC_HEX": sec(1).hex(),
            "HELIX_PUBKEY_HEX": pub(1),
            "HELIX_CARD": "",
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_HISTORY": "0",
            "PYTHONPATH": str(REPO_ROOT) + os.pathsep + os.environ.get(
                "PYTHONPATH", "/workspace/agent-mesh-suite/minipae"),
        })

    def run_proc(self, code, config_path=None):
        env = dict(self.env)
        if config_path:
            env["HELIX_CONFIG"] = str(config_path)
        proc = subprocess.run([sys.executable, "-c", code], cwd=str(REPO_ROOT),
                              env=env, capture_output=True, text=True, timeout=120)
        return proc

    def test_namespace_and_retention_are_read_from_config(self):
        config = write_doc(self.tmp, registry_doc(
            memory={"scope": "private", "retention_turns": 3}))
        proc = self.run_proc(
            "import json, agent\n"
            "print(json.dumps({'namespace': agent.MEMORY_NAMESPACE,\n"
            "                  'retention': agent.MAX_HISTORY,\n"
            "                  'scope': agent.MEMORY_SCOPE}))\n", config)
        self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(payload["scope"], "private")
        self.assertEqual(payload["namespace"], "card/helix-agent")
        self.assertEqual(payload["retention"], 3)

    def test_retention_bounds_the_loaded_context(self):
        config = write_doc(self.tmp, registry_doc(
            memory={"scope": "private", "retention_turns": 2}))
        code = (
            "import json, agent, minipae\n"
            "class C:\n"
            "    def __init__(self):\n"
            "        self.store = {agent.conversation_slug(%r): json.dumps({'turns': [\n"
            "            {'role': 'user', 'content': 'one'},\n"
            "            {'role': 'assistant', 'content': 'two'},\n"
            "            {'role': 'user', 'content': 'three'},\n"
            "            {'role': 'assistant', 'content': 'four'}]})}\n"
            "    def get(self, slug): return self.store.get(slug)\n"
            "    def set(self, slug, value): self.store[slug] = value; return True\n"
            "    def list(self, prefix=''): return list(self.store)\n"
            "agent._memory_client_override = C()\n"
            "print(json.dumps(agent.get_context(%r)))\n"
        ) % (self.peer, self.peer)
        proc = self.run_proc(code, config)
        self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
        turns = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual([t["content"] for t in turns], ["three", "four"])

    def test_public_namespace_config_cannot_read_private_engrams(self):
        # The private engram lives under this agent's own card namespace.
        private_slug = minipae.build_slug("card", "helix-agent", "conversations", self.peer)
        public_slug = minipae.build_slug("public", "conversations", self.peer)
        code = (
            "import json, agent, minipae\n"
            "class C:\n"
            "    def __init__(self):\n"
            "        self.store = {%r: json.dumps({'turns': [\n"
            "            {'role': 'user', 'content': 'private secret turn'}]})}\n"
            "        self.gets = []\n"
            "    def get(self, slug):\n"
            "        self.gets.append(slug)\n"
            "        return self.store.get(slug)\n"
            "    def set(self, slug, value): self.store[slug] = value; return True\n"
            "    def list(self, prefix=''): return list(self.store)\n"
            "C_ = C()\n"
            "agent._memory_client_override = C_\n"
            "turns = agent.get_context(%r)\n"
            "print(json.dumps({'turns': turns, 'gets': C_.gets,\n"
            "                  'namespace': agent.MEMORY_NAMESPACE,\n"
            "                  'scope': agent.MEMORY_SCOPE}))\n"
        ) % (private_slug, self.peer)

        # Public-scope config: only the public slug is ever requested.
        public_config = write_doc(self.tmp, registry_doc(
            memory={"scope": "public"}), name="public.json")
        proc = self.run_proc(code, public_config)
        self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(payload["turns"], [])
        self.assertEqual(payload["scope"], "public")
        self.assertEqual(payload["client"] if "client" in payload else payload["gets"],
                         [public_slug])
        self.assertTrue(all(not s.startswith("mem/card/") for s in payload["gets"]))

        # Control: the same engram is readable under a private-scope config,
        # so the emptiness above is isolation, not a broken fixture.
        private_config = write_doc(self.tmp, registry_doc(
            memory={"scope": "private"}), name="private.json")
        proc = self.run_proc(code, private_config)
        self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(payload["turns"][0]["content"], "private secret turn")

    def test_contradictory_scope_and_namespace_is_refused(self):
        config = write_doc(self.tmp, registry_doc(
            memory={"scope": "public", "namespace": "card/x"}))
        proc = self.run_proc("import agent", config)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("memory-scope-conflict", proc.stderr)


@requires_registry
class DoorRefusalTests(unittest.IsolatedAsyncioTestCase):
    """Both doors refuse by name; neither invents a provider."""

    async def test_acp_prompt_refuses_a_missing_registry(self):
        import acp_adapter

        tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-acp-refusal-"))
        server = acp_adapter.AcpServer()  # real agent.call_llm, no registry
        session = acp_adapter.AcpSession("sess_refusal", str(tmp))
        server.sessions[session.id] = session
        server._notify = mock.AsyncMock()
        server._respond = mock.AsyncMock()
        server._respond_error = mock.AsyncMock()
        with mock.patch.dict(os.environ, {"HELIX_CONFIG": str(tmp / "absent.json")}):
            await server._run_prompt(session, 7, "hello")
        chunk = server._notify.await_args_list[-1].args[1]["update"]["content"]["text"]
        self.assertIn("Configuration error (registry-missing)", chunk)
        self.assertEqual(server._respond.await_args.args[1],
                         {"stopReason": "refusal"})


@requires_registry
class IdentitySurfaceTests(unittest.IsolatedAsyncioTestCase):
    """One fingerprint on messaging, phone/video signalling and ACP."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-identity-surfaces-"))
        self.receipts = self.tmp / "receipts.jsonl"
        self._orig = {
            "llm": agent.call_llm,
            "override": agent._memory_client_override,
            "history": agent.HISTORY_PATH,
            "history_enabled": agent.HISTORY_ENABLED,
            "receipts": agent.runtime.receipts_path,
            "voice": agent.is_agent_voice_active,
        }
        agent._memory_client_override = _Memory()
        agent.HISTORY_ENABLED = False
        agent.call_llm = mock.AsyncMock(return_value="ok")
        agent.is_agent_voice_active = lambda: False
        agent.runtime.receipts_path = lambda: self.receipts
        agent.conversations.clear()
        agent._seen_event_ids.clear()
        agent._last_event_created_at = 0

    async def asyncTearDown(self):
        agent.call_llm = self._orig["llm"]
        agent._memory_client_override = self._orig["override"]
        agent.HISTORY_PATH = self._orig["history"]
        agent.HISTORY_ENABLED = self._orig["history_enabled"]
        agent.runtime.receipts_path = self._orig["receipts"]
        agent.is_agent_voice_active = self._orig["voice"]
        agent.conversations.clear()
        agent._seen_event_ids.clear()

    def receipts_of(self):
        if not self.receipts.exists():
            return []
        return [json.loads(line) for line in self.receipts.read_text().splitlines()
                if line.strip()]

    async def test_messaging_phone_and_acp_emit_the_same_fingerprint(self):
        ws = _FakeWS()
        await agent.handle_event(ws, _kind4("hello there"))
        signal = json.dumps({"type": "offer", "call_id": "0123456789abcdef", "sdp": "v=0"})
        await agent.handle_event(ws, _kind4(signal))

        import acp_adapter
        server = acp_adapter.AcpServer(llm_caller=mock.AsyncMock(return_value="acp ok"))
        session = acp_adapter.AcpSession("sess_fingerprint", str(self.tmp))
        server.sessions[session.id] = session
        server._notify = mock.AsyncMock()
        server._respond = mock.AsyncMock()
        server._respond_error = mock.AsyncMock()
        await server._run_prompt(session, 1, "hello from acp")

        receipts = self.receipts_of()
        transports = {r["transport"]: r for r in receipts if r.get("receipt") == "task"}
        self.assertEqual(set(transports), {"nostr-dm", "call-signal", "acp"})
        hashes = {r["identity_hash"] for r in transports.values()}
        self.assertEqual(hashes, {agent.identity_hash()})

    async def test_transport_difference_does_not_change_the_hash(self):
        dm = agent.identity_fingerprint("nostr-dm")
        phone = agent.identity_fingerprint("call-signal")
        acp = agent.identity_fingerprint("acp")
        self.assertEqual(dm["identity_hash"], phone["identity_hash"])
        self.assertEqual(dm["identity_hash"], acp["identity_hash"])

    def test_acting_hash_changes_identity_but_provenance_does_not(self):
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-identity-card-"))
        env = dict(os.environ)
        for key in list(env):
            if key.startswith("HELIX_") or key.startswith("NIPAE_"):
                env.pop(key)
        env.update({
            "HELIX_NSEC_HEX": sec(1).hex(),
            "HELIX_PUBKEY_HEX": pub(1),
            "HELIX_CARD_ID": "card-7",
            "HELIX_LOG_PATH": str(tmp / "agent.log"),
            "HELIX_STATE_DIR": str(tmp / "state"),
            "PYTHONPATH": str(REPO_ROOT) + os.pathsep + os.environ.get(
                "PYTHONPATH", "/workspace/agent-mesh-suite/minipae"),
        })

        def identity(card):
            path = tmp / "card.json"
            path.write_text(json.dumps(card))
            run_env = dict(env, HELIX_CARD=str(path))
            proc = subprocess.run(
                [sys.executable, "-c",
                 "import json, agent; print(json.dumps(agent.identity_fingerprint()))"],
                cwd=str(REPO_ROOT), env=run_env, capture_output=True, text=True,
                timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
            return json.loads(proc.stdout.strip().splitlines()[-1])

        base = {"format": "business-card/0.2", "acting_hash": "act-aaa",
                "identity": {"name": "Acme", "sid_id": "sid-7"},
                "appendix": {"note": "one"}}
        first = identity(base)
        # Bookkeeping edit (provenance/appendix) keeps the identity.
        same = identity(dict(base, appendix={"note": "two"}))
        self.assertEqual(first["identity_hash"], same["identity_hash"])
        # Acting-layer change mints a new identity.
        acting = identity(dict(base, acting_hash="act-bbb"))
        self.assertNotEqual(first["identity_hash"], acting["identity_hash"])
        # SID change likewise.
        sid = identity(dict(base, identity={"name": "Acme", "sid_id": "sid-8"}))
        self.assertNotEqual(first["identity_hash"], sid["identity_hash"])


def canonical_doc(**overrides):
    """A document shaped exactly like provider-registry.schema.json."""
    doc = {
        "schema": "helix.provider-registry/1",
        "tenant": "acme",
        "providers": {
            "llm": {
                "adapter": "openai-compatible",
                "base_url": "https://api.deepseek.com/v1",
                "model": "deepseek-chat",
                "tiers": {"flash": "deepseek-chat", "pro": "deepseek-reasoner"},
                "fallback": [
                    {"model": "deepseek-reasoner", "tier": "pro",
                     "capabilities": ["llm.chat"]},
                    {"model": "deepseek-chat", "enabled": False},
                ],
                "credential_ref": "env:%s" % KEY_ENV,
                "max_output_tokens": 8192,
                "timeout_sec": 60,
            }
        },
    }
    doc.update(overrides)
    return doc


class _FakeWS:
    def __init__(self):
        self.sent = []

    async def send(self, message):
        self.sent.append(message)


class _Memory:
    def __init__(self):
        self.store = {}

    def set(self, slug, value):
        self.store[slug] = value
        return True

    def get(self, slug):
        return self.store.get(slug)

    def list(self, prefix=""):
        return [k for k in self.store if k.startswith(prefix)]


def _kind4(text, sender_n=2):
    enc = minipae.nip44_encrypt(
        text, minipae.conversation_key(sec(sender_n), bytes.fromhex(pub(1))))
    return minipae.sign_event(4, enc, [["p", pub(1)]], sec(sender_n))


if __name__ == "__main__":
    unittest.main()


@requires_registry
class RegistryContractTests(unittest.TestCase):
    """OMO provider-registry contract: layers, aliases, spellings, refusals."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-reg-contract-"))
        self._env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.tmp / "state"),
            "HELIX_LOG_PATH": str(self.tmp / "agent.log"),
            KEY_ENV: "key-from-env",
            "HELIX_PROVIDER_REGISTRY": "",
            "HELIX_CONFIG": "",
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

    def load(self, doc, name="registry.json"):
        path = write_doc(self.tmp, doc, name=name)
        with mock.patch.dict(os.environ, {"HELIX_CONFIG": str(path)}):
            return registry.load(path, use_cache=False)

    def test_env_precedence_provider_registry_beats_config(self):
        first = write_doc(self.tmp, registry_doc(model="from-config"), name="a.json")
        second = write_doc(self.tmp, registry_doc(model="from-registry"), name="b.json")
        with mock.patch.dict(os.environ, {"HELIX_CONFIG": str(first),
                                          "HELIX_PROVIDER_REGISTRY": str(second)}):
            self.assertEqual(registry.model_config()["model"], "from-registry")
            self.assertEqual(registry.config_path(), second)
        with mock.patch.dict(os.environ, {"HELIX_CONFIG": str(first),
                                          "HELIX_PROVIDER_REGISTRY": ""}):
            self.assertEqual(registry.model_config()["model"], "from-config")

    def test_layers_merge_defaults_account_tenant_role(self):
        doc = {
            "v": 1,
            "shipped_defaults": {
                "providers": {"local": {"kind": "openai-compatible",
                                        "base_url": "http://127.0.0.1:9/v1"}},
                "model": {"provider": "local", "model": "shipped-default",
                          "credential_ref": "env:%s" % KEY_ENV,
                          "limits": {"max_output_tokens": 32, "timeout_sec": 5},
                          "tiers": ["free", "standard"]},
            },
            "account": {"model": {"limits": {"max_output_tokens": 64}}},
            "tenant": {"model": {"base_url": "http://127.0.0.1:9/tenant"}},
            "agent": {"role": "helix-agent"},
            "roles": {"helix-agent": {"model": {"model": "role-model"}}},
        }
        config = self.load(doc).model_config()
        self.assertEqual(config["model"], "role-model")
        self.assertEqual(config["limits"]["max_output_tokens"], 64)
        self.assertTrue(config["url"].startswith("http://127.0.0.1:9/tenant"))
        self.assertEqual(config["tiers"], ["free", "standard"])

    def test_unserved_role_is_refused_at_load(self):
        doc = registry_doc()
        doc["roles"] = {"helix-agent": {}, "hermes-runtime": {}}
        with self.assertRaises(registry.RoleNotServed) as ctx:
            self.load(doc)
        self.assertEqual(ctx.exception.code, "role-not-served")
        self.assertIn("hermes-runtime", str(ctx.exception))

    def test_adapter_alias_and_conflict(self):
        by_kind = registry_doc()          # provider uses "kind"
        self.assertEqual(self.load(by_kind).model_config()["provider_kind"],
                         "openai-compatible")

        by_adapter = registry_doc()
        by_adapter["providers"]["local"] = {"adapter": "openai-compatible",
                                            "base_url": "http://127.0.0.1:9/v1"}
        self.assertEqual(self.load(by_adapter).model_config()["provider_kind"],
                         "openai-compatible")

        conflict = registry_doc()
        conflict["providers"]["local"] = {"adapter": "openai-compatible",
                                          "kind": "another-adapter",
                                          "base_url": "http://127.0.0.1:9/v1"}
        with self.assertRaises(registry.AdapterConflict):
            self.load(conflict).model_config()

        slot_conflict = registry_doc()
        slot_conflict["model"]["adapter"] = "mystery-mesh"
        with self.assertRaises(registry.AdapterConflict):
            self.load(slot_conflict).model_config()

    def test_fallbacks_strings_and_objects_are_normalised(self):
        doc = registry_doc()
        doc["model"]["fallbacks"] = ["backup-model", {"model": "third", "tier": "free"}]
        config = self.load(doc).model_config()
        self.assertEqual([entry["model"] for entry in config["fallbacks"]],
                         ["backup-model", "third"])
        self.assertEqual(config["fallbacks"][1]["tier"], "free")

    def test_tier_singular_is_accepted(self):
        doc = registry_doc()
        doc["model"]["tier"] = "free"
        self.assertEqual(self.load(doc).model_config()["tiers"], ["free"])

    def test_relays_and_bridge_are_opaque(self):
        doc = registry_doc()
        opaque = {"nesting": [1, 2, {"deep": True}]}
        doc["providers"]["local"]["relays"] = opaque
        doc["providers"]["local"]["bridge"] = "bunker://opaque?value"
        config = self.load(doc).model_config()
        self.assertEqual(config["provider_id"], "local")

    def test_credential_reference_spellings(self):
        cases = [
            ("env:%s" % KEY_ENV, {"kind": "env", "name": KEY_ENV}),
            ("secret://%s" % KEY_ENV, {"kind": "secret", "name": KEY_ENV}),
            ("file:/tmp/key", {"kind": "file", "path": "/tmp/key"}),
            ("derived:hub-key", {"kind": "derived", "name": "hub-key"}),
            ({"name": KEY_ENV}, {"kind": "env", "name": KEY_ENV}),
            ({"kind": "file", "path": "/tmp/key"}, {"kind": "file", "path": "/tmp/key"}),
        ]
        for raw, expected in cases:
            doc = registry_doc(credential=raw)
            self.assertEqual(self.load(doc).model_config()["credential_ref"], expected)
        derived = self.load(registry_doc(credential="derived:hub-key")).model_config()
        with self.assertRaises(registry.CredentialUnresolved) as ctx:
            registry.resolve_credential(derived["credential_ref"])
        self.assertEqual(ctx.exception.code, "credential-unresolved")

    def test_inline_secret_value_is_refused(self):
        doc = registry_doc()
        doc["providers"]["local"]["api_key"] = "sk-live-abcdef123456"
        with self.assertRaises(registry.InlineSecretRefused) as ctx:
            self.load(doc)
        self.assertEqual(ctx.exception.code, "inline-secret-refused")
        self.assertNotIn("sk-live", str(ctx.exception))

        ok = registry_doc()
        ok["providers"]["local"]["api_key"] = "env:%s" % KEY_ENV
        self.assertEqual(self.load(ok).model_config()["provider_id"], "local")

    # -- canonical document (helix.provider-registry/1) -------------------
    def test_canonical_document_reads_the_llm_slot(self):
        doc = canonical_doc()
        loaded = self.load(doc)
        self.assertTrue(loaded.canonical)
        config = loaded.model_config()
        self.assertEqual(config["model"], "deepseek-chat")
        self.assertEqual(config["provider_kind"], "openai-compatible")
        self.assertEqual(config["base_url"], "https://api.deepseek.com/v1")
        self.assertEqual(config["tiers"], ["flash", "pro"])

    def test_canonical_slot_probes_default_to_models_endpoint(self):
        health = self.load(canonical_doc()).slot("llm")["health"]
        self.assertEqual((health["path"], health["method"], health["auth"]),
                         ("/models", "GET", "bearer"))
        self.assertEqual(health["source"], "default")

    def test_unknown_field_is_refused_everywhere(self):
        top = canonical_doc()
        top["sixty"] = 1
        with self.assertRaises(registry.UnknownField) as ctx:
            self.load(top)
        self.assertEqual(ctx.exception.code, "unknown-field")

        slot = canonical_doc()
        slot["providers"]["llm"]["max_tokens"] = 10
        with self.assertRaises(registry.UnknownField):
            self.load(slot)

        health = canonical_doc()
        health["providers"]["llm"]["health"] = {"path": "/models", "retries": 2}
        with self.assertRaises(registry.UnknownField):
            self.load(health)

        sub = canonical_doc()
        sub["subscriptions"] = [{"id": "s1", "credential_ref": "env:KEY",
                                 "discount": 2}]
        with self.assertRaises(registry.UnknownField):
            self.load(sub)

    def test_schema_id_is_enforced(self):
        doc = canonical_doc()
        doc["schema"] = "helix.provider-registry/2"
        with self.assertRaises(registry.SchemaMismatch) as ctx:
            self.load(doc)
        self.assertEqual(ctx.exception.code, "schema-mismatch")

    def test_unknown_role_is_refused_but_unserved_known_role_is_carried(self):
        typo = canonical_doc()
        typo["providers"]["speach_tts"] = dict(typo["providers"]["llm"])
        with self.assertRaises(registry.RoleUnknown) as ctx:
            self.load(typo)
        self.assertEqual(ctx.exception.code, "role-unknown")
        self.assertIn("speach_tts", str(ctx.exception))

        shared = canonical_doc()
        shared["providers"]["image"] = dict(shared["providers"]["llm"],
                                            model="an-image-model")
        loaded = self.load(shared)
        self.assertEqual(loaded.slots()["image"]["model"], "an-image-model")
        # Carried, never selectable by this runtime.
        with self.assertRaises(registry.RoleNotServed):
            loaded.slot("image")
        self.assertEqual(loaded.model_config()["role"], "llm")

    def test_aspect_scope_overrides_the_provider_slot(self):
        doc = canonical_doc()
        doc["scopes"] = {"sales": {"llm": {"adapter": "openai-compatible",
                                           "base_url": "https://api.example/v1",
                                           "model": "sales-model",
                                           "credential_ref": "env:%s" % KEY_ENV}}}
        config = self.load(doc).model_config()
        self.assertEqual(config["model"], "sales-model")
        self.assertEqual(config["base_url"], "https://api.example/v1")

    def test_tier_resolution_and_refusals(self):
        doc = canonical_doc()
        doc["providers"]["llm"]["tier"] = "flash"
        self.assertEqual(self.load(doc).model_config()["model"], "deepseek-chat")

        missing = canonical_doc()
        missing["providers"]["llm"]["tier"] = "turbo"
        with self.assertRaises(registry.ModelNotConfigured) as ctx:
            self.load(missing).model_config()
        self.assertIn("turbo", str(ctx.exception))

        clash = canonical_doc()
        clash["providers"]["llm"]["tier"] = "pro"
        with self.assertRaises(registry.ModelNotConfigured):
            self.load(clash).model_config()

    def test_tier_alone_names_the_model(self):
        doc = canonical_doc()
        del doc["providers"]["llm"]["model"]
        doc["providers"]["llm"]["tier"] = "pro"
        self.assertEqual(self.load(doc).model_config()["model"],
                         "deepseek-reasoner")

    def test_fallbacks_carry_enabled_and_capabilities(self):
        slot = self.load(canonical_doc()).slot("llm")
        self.assertEqual([entry["model"] for entry in slot["fallback"]],
                         ["deepseek-reasoner", "deepseek-chat"])
        self.assertFalse(slot["fallback"][1]["enabled"])
        self.assertEqual(slot["fallback"][0]["capabilities"], ["llm.chat"])
        self.assertEqual(slot["fallback"][0]["tier"], "pro")

    def test_capabilities_grammar_and_empty_list(self):
        bad = canonical_doc()
        bad["providers"]["llm"]["capabilities"] = ["LLM Chat"]
        with self.assertRaises(registry.RegistryInvalid):
            self.load(bad)
        empty = canonical_doc()
        empty["providers"]["llm"]["capabilities"] = []
        self.assertEqual(self.load(empty).slot("llm")["capabilities"], [])
        absent = self.load(canonical_doc()).slot("llm")
        self.assertIsNone(absent["capabilities"])

    def test_disabled_slot_is_carried_not_hidden(self):
        doc = canonical_doc()
        doc["providers"]["llm"]["enabled"] = False
        loaded = self.load(doc)
        self.assertFalse(loaded.slot("llm")["enabled"])
        with self.assertRaises(registry.ProviderNotConfigured):
            loaded.model_config()

    def test_health_block_overrides_the_default_probe(self):
        doc = canonical_doc()
        doc["providers"]["llm"]["health"] = {"path": "/v1/ping", "method": "HEAD",
                                             "expect_status": [200, 204],
                                             "auth": "none"}
        health = self.load(doc).slot("llm")["health"]
        self.assertEqual(health["path"], "/v1/ping")
        self.assertEqual(health["method"], "HEAD")
        self.assertEqual(health["expect_status"], (200, 204))
        self.assertEqual(health["auth"], "none")

        relative = canonical_doc()
        relative["providers"]["llm"]["health"] = {"path": "models"}
        with self.assertRaises(registry.RegistryInvalid):
            self.load(relative)

    def test_derived_object_uses_id_and_secret_stays_a_store_ref(self):
        doc = canonical_doc()
        doc["providers"]["llm"]["credential_ref"] = {"kind": "derived",
                                                     "id": "acp-session"}
        ref = self.load(doc).model_config()["credential_ref"]
        self.assertEqual(ref, {"kind": "derived", "name": "acp-session"})

        store = canonical_doc()
        store["providers"]["llm"]["credential_ref"] = "secret://llm/deepseek#api_key"
        ref = self.load(store).model_config()["credential_ref"]
        self.assertEqual(ref["kind"], "secret")
        with self.assertRaises(registry.CredentialUnresolved) as ctx:
            registry.resolve_credential(ref)
        self.assertIn("secret-store", str(ctx.exception))

    def test_subscriptions_are_read_and_validated(self):
        doc = canonical_doc()
        doc["subscriptions"] = [{"id": "sub-1", "label": "Starter",
                                 "price_usd": 29, "credential_ref": "env:%s" % KEY_ENV}]
        subs = self.load(doc).subscriptions()
        self.assertEqual(subs[0]["id"], "sub-1")
        self.assertEqual(subs[0]["credential_ref"], {"kind": "env", "name": KEY_ENV})

        broken = canonical_doc()
        broken["subscriptions"] = [{"id": "sub-1"}]
        with self.assertRaises(registry.RegistryInvalid):
            self.load(broken)

    def test_canonical_memory_block(self):
        doc = canonical_doc()
        doc["memory"] = {"scope": "private", "namespace": "acme-dental",
                         "retention": "ttl:2h", "adapter": "sqlite"}
        settings = self.load(doc).memory_settings("card-1", "card/card-1")
        self.assertEqual(settings["namespace"], "acme-dental")
        self.assertEqual(settings["retention"], "ttl:2h")
        self.assertEqual(settings["retention_turns"], 2)
        self.assertEqual(settings["adapter"], "sqlite")

        for broken in ({"scope": "private"},
                       {"scope": "private", "namespace": "x", "retention": "forever"},
                       {"scope": "private", "namespace": "x", "ttl_hours": 2}):
            doc = canonical_doc()
            doc["memory"] = broken
            with self.assertRaises(registry.RegistryError):
                self.load(doc).memory_settings("card-1", "card/card-1")

    def test_health_and_memory_blocks_are_optional(self):
        base = self.load(registry_doc())
        self.assertEqual(base.model_config()["health"], {})
        self.assertEqual(base.memory_settings("card-1", "card/card-1")["source"],
                         "default")
        doc = registry_doc(memory={"scope": "private", "namespace": "card/card-1",
                                   "retention_turns": 4})
        doc["health"] = {"probe": "interval", "interval_sec": 30}
        loaded = self.load(doc)
        self.assertEqual(loaded.model_config()["health"]["interval_sec"], 30)
        settings = loaded.memory_settings("card-1", "card/card-1")
        self.assertEqual((settings["namespace"], settings["retention_turns"]),
                         ("card/card-1", 4))
