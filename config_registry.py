"""Agent configuration and model selection through the provider registry.

Wave 3 (MASTER-CHECKLIST section 6): role, provider, model, limits and
memory settings come from one config document, never from code constants.
A provider is a registry entry naming a supported *kind*; the model picks
one provider id and adds the model id. Swapping provider or model is then a
config edit, and the CARD, identity fingerprint, memory namespace and
permissions stay exactly as they were.

Example (paths and references only, never secret values):

    {
      "v": 1,
      "agent": {"role": "helix-agent"},
      "providers": {
        "omnirouter": {"kind": "openai-compatible",
                       "base_url": "http://127.0.0.1:8300/v1"}
      },
      "model": {
        "provider": "omnirouter",
        "model": "free-pool",
        "credential_ref": {"kind": "file", "path": "/opt/ares/.omniroute_key"},
        "limits": {"max_output_tokens": 500, "timeout_sec": 30}
      },
      "memory": {"scope": "private", "retention_turns": 20}
    }

Fail-closed rules: no config file, no role, an unknown provider id or kind,
no model id, or a credential reference that cannot be resolved raises a
named RegistryError and no provider call is made. There is deliberately no
hardcoded fallback provider.

The document is re-read when its path/mtime/size changes, so a swap needs
no code edit and no restart. Memory settings are applied at import because
the conversation slug is import-time state; a memory change takes one
restart.
"""

import json
import os
from pathlib import Path

import helix_runtime as runtime

CONFIG_VERSION = 1
PUBLIC_SCOPE_NAMESPACE = "public"
SUPPORTED_PROVIDER_KINDS = frozenset({"openai-compatible"})
DEFAULT_RETENTION_TURNS = 20
DEFAULT_MAX_OUTPUT_TOKENS = 500
DEFAULT_TIMEOUT_SEC = 30


# ── Named errors (fail closed, never a silent fallback) ─────────────────────
class RegistryError(RuntimeError):
    """Base: every failure carries a stable ``code`` for logs and receipts."""

    code = "registry-error"

    def __init__(self, message: str = "", code: str | None = None):
        self.code = code or self.code
        super().__init__("%s: %s" % (self.code, message or self.code))


class RegistryMissing(RegistryError):
    code = "registry-missing"


class RegistryInvalid(RegistryError):
    code = "registry-invalid"


class RoleNotConfigured(RegistryError):
    code = "role-missing"


class ProviderNotConfigured(RegistryError):
    code = "provider-missing"


class ProviderUnknownKind(RegistryError):
    code = "provider-unknown-kind"


class ModelNotConfigured(RegistryError):
    code = "model-missing"


class CredentialUnresolved(RegistryError):
    code = "credential-unresolved"


class MemoryScopeConflict(RegistryError):
    code = "memory-scope-conflict"


# ── Loading ─────────────────────────────────────────────────────────────────
def config_path() -> Path:
    override = os.environ.get("HELIX_CONFIG", "").strip()
    return Path(override) if override else runtime.state_dir() / "registry.json"


_cache: dict = {"key": None, "registry": None}


def _stat_key(path: Path):
    try:
        stat = path.stat()
        return (str(path), stat.st_mtime_ns, stat.st_size)
    except OSError:
        return (str(path), None, None)


def load(path: str | Path | None = None, *, use_cache: bool = True) -> "Registry":
    """Parse the registry document. Raises a named error, never falls back."""
    target = Path(path) if path else config_path()
    key = _stat_key(target)
    if use_cache and _cache["key"] == key and _cache["registry"] is not None:
        return _cache["registry"]
    try:
        raw = target.read_text()
    except FileNotFoundError:
        raise RegistryMissing("no registry config at %s" % target) from None
    except OSError as exc:
        raise RegistryMissing("registry config unreadable at %s (%s)"
                              % (target, type(exc).__name__)) from None
    try:
        data = json.loads(raw)
    except ValueError:
        raise RegistryInvalid("registry config is not valid JSON: %s" % target) from None
    if not isinstance(data, dict):
        raise RegistryInvalid("registry config must be a JSON object: %s" % target)
    registry = Registry(data, path=target)
    if use_cache:
        _cache["key"] = key
        _cache["registry"] = registry
    return registry


class Registry:
    """Validated view over one registry document."""

    def __init__(self, data: dict, *, path: Path | str = ""):
        self.data = data
        self.path = str(path)
        version = data.get("v", CONFIG_VERSION)
        if version != CONFIG_VERSION:
            raise RegistryInvalid("unsupported registry version %r" % (version,))

    # -- role -------------------------------------------------------------
    def role(self) -> str:
        agent = self.data.get("agent")
        role = agent.get("role") if isinstance(agent, dict) else None
        if not isinstance(role, str) or not role.strip():
            raise RoleNotConfigured("agent.role is required in %s" % (self.path or "config"))
        return role.strip()

    # -- providers --------------------------------------------------------
    def providers(self) -> dict:
        providers = self.data.get("providers")
        return providers if isinstance(providers, dict) else {}

    def provider(self, provider_id: str) -> dict:
        entry = self.providers().get(provider_id)
        if not isinstance(entry, dict):
            raise ProviderNotConfigured(
                "model.provider %r is not declared under providers" % provider_id)
        kind = entry.get("kind")
        if kind not in SUPPORTED_PROVIDER_KINDS:
            raise ProviderUnknownKind(
                "provider %r kind %r is not supported (known: %s)"
                % (provider_id, kind, ", ".join(sorted(SUPPORTED_PROVIDER_KINDS))))
        base_url = entry.get("base_url")
        if not isinstance(base_url, str) or not base_url.strip():
            raise RegistryInvalid("provider %r has no base_url" % provider_id)
        return {"id": provider_id, "kind": kind, "base_url": base_url.strip().rstrip("/")}

    def model_config(self) -> dict:
        """Effective model settings: provider, model id, url, limits, credential ref."""
        model = self.data.get("model")
        if not isinstance(model, dict):
            raise ModelNotConfigured("model section is required in %s"
                                     % (self.path or "config"))
        provider_id = model.get("provider")
        if not isinstance(provider_id, str) or not provider_id.strip():
            raise ProviderNotConfigured("model.provider is required")
        provider = self.provider(provider_id.strip())
        model_id = model.get("model")
        if not isinstance(model_id, str) or not model_id.strip():
            raise ModelNotConfigured("model.model (the model id) is required")

        limits = model.get("limits") if isinstance(model.get("limits"), dict) else {}
        max_output = limits.get("max_output_tokens", DEFAULT_MAX_OUTPUT_TOKENS)
        timeout = limits.get("timeout_sec", DEFAULT_TIMEOUT_SEC)
        for name, value in (("max_output_tokens", max_output),
                            ("timeout_sec", timeout)):
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
                raise RegistryInvalid("model.limits.%s must be a positive number" % name)

        ref = model.get("credential_ref")
        if ref is None:
            raise CredentialUnresolved("model.credential_ref is required")
        # Validate the reference without reading the secret.
        _check_ref(ref)

        base_url = model.get("base_url") if isinstance(model.get("base_url"), str) else ""
        return {
            "provider_id": provider["id"],
            "provider_kind": provider["kind"],
            "model": model_id.strip(),
            "base_url": (base_url.strip().rstrip("/") or provider["base_url"]),
            "url": (base_url.strip().rstrip("/") or provider["base_url"]) + "/chat/completions",
            "credential_ref": dict(ref),
            "limits": {"max_output_tokens": int(max_output),
                       "timeout_sec": float(timeout)},
        }

    # -- memory -----------------------------------------------------------
    def memory_settings(self, card_id: str, default_namespace: str) -> dict:
        """Scope, namespace and retention for the conversation store.

        A private scope reads the card namespace; a public scope reads only
        the public namespace, so a public config cannot reach private
        engrams. A scope/namespace contradiction is refused rather than
        guessed at.
        """
        settings = self.data.get("memory")
        if settings is None:
            return {"scope": "private", "namespace": default_namespace,
                    "retention_turns": DEFAULT_RETENTION_TURNS,
                    "source": "default"}
        if not isinstance(settings, dict):
            raise RegistryInvalid("memory must be an object")
        scope = settings.get("scope", "private")
        if scope not in ("private", "public"):
            raise RegistryInvalid("memory.scope must be private or public, got %r" % (scope,))
        declared = settings.get("namespace")
        if declared is not None and (not isinstance(declared, str) or not declared.strip()):
            raise RegistryInvalid("memory.namespace must be a non-empty string")
        namespace = (declared or "").strip()
        if namespace.startswith("mem/"):
            raise RegistryInvalid("memory.namespace must not carry the mem/ prefix")
        if scope == "public":
            namespace = namespace or PUBLIC_SCOPE_NAMESPACE
            if namespace.startswith("card/") or namespace.startswith("card-"):
                raise MemoryScopeConflict(
                    "memory.scope is public but namespace %r names the private card scope"
                    % namespace)
        else:
            namespace = namespace or default_namespace
            if namespace == PUBLIC_SCOPE_NAMESPACE or namespace.startswith("public/"):
                raise MemoryScopeConflict(
                    "memory.scope is private but namespace %r names the public scope"
                    % namespace)
        retention = settings.get("retention_turns", DEFAULT_RETENTION_TURNS)
        if not isinstance(retention, int) or isinstance(retention, bool) or retention < 1:
            raise RegistryInvalid("memory.retention_turns must be a positive integer")
        return {"scope": scope, "namespace": namespace,
                "retention_turns": retention, "source": "registry"}

    def memory_is_configured(self) -> bool:
        return isinstance(self.data.get("memory"), dict)


def _check_ref(ref) -> None:
    if not isinstance(ref, dict):
        raise CredentialUnresolved("model.credential_ref must be an object")
    kind = ref.get("kind")
    if kind == "env":
        if not isinstance(ref.get("name"), str) or not ref["name"].strip():
            raise CredentialUnresolved("credential_ref kind=env needs a name")
    elif kind == "file":
        if not isinstance(ref.get("path"), str) or not ref["path"].strip():
            raise CredentialUnresolved("credential_ref kind=file needs a path")
    else:
        raise CredentialUnresolved(
            "credential_ref kind %r is not supported (env or file)" % (kind,))


# ── Credential resolution (references only, never values in config) ────────
def resolve_credential(ref) -> str:
    """Read a credential from the referenced env var or file."""
    _check_ref(ref)
    if ref["kind"] == "env":
        name = ref["name"].strip()
        value = os.environ.get(name, "").strip()
        if not value:
            raise CredentialUnresolved("credential env %s is empty or unset" % name)
        return value
    path = Path(ref["path"])
    try:
        value = path.read_text().strip()
    except OSError as exc:
        raise CredentialUnresolved("credential file %s unreadable (%s)"
                                   % (path, type(exc).__name__)) from None
    if not value:
        raise CredentialUnresolved("credential file %s is empty" % path)
    return value


# ── Convenience entry points ───────────────────────────────────────────────
def model_config(path: str | Path | None = None) -> dict:
    return load(path).model_config()


def memory_settings(card_id: str, default_namespace: str,
                    path: str | Path | None = None) -> dict:
    return load(path).memory_settings(card_id, default_namespace)


def require_role(path: str | Path | None = None) -> str:
    return load(path).role()


def require_model(path: str | Path | None = None) -> dict:
    """Validate role + model + credential reference for a startup gate.

    The credential itself is not read here: a reference that cannot resolve
    is a per-call CredentialUnresolved, while a missing file/model/role is
    refused at startup.
    """
    config = model_config(path)
    require_role(path)
    return config
