"""Agent configuration and model selection through the provider registry.

Wave 5: aligned to the OMO provider-registry contract (`e01d7a0`,
`agent-os/contracts/provider-registry.md`). That document is one layered
document, never embedded in a runtime:

    shipped defaults  <  account  <  tenant  <  per-aspect-role scope

and this module applies exactly that merge order, then reads the role,
provider slots, model, limits and memory from the merged view.

Path precedence (first set wins):

    HELIX_PROVIDER_REGISTRY  >  HELIX_CONFIG  >  <state dir>/registry.json

Accepted document shapes:

    {"v": 1,
     "shipped_defaults": {...},        // alias: defaults
     "account": {...},
     "tenant": {...},
     "roles": {"helix-agent": {...}},  // alias: scopes
     ...or a flat {"agent": {"role": ...}, "providers": ..., "model": ...}}

Field rules taken from the contract:

* ``adapter`` is canonical, ``kind`` an accepted alias; a slot naming both
  with different values is refused (``adapter-conflict``).
* fallback entries may be strings or objects and are normalised.
* ``tiers``/``tier`` are accepted and normalised; ordering is preserved.
* ``relays``/``bridge`` are opaque values: kept verbatim, never parsed.
* ``health`` and ``memory`` are optional blocks; absent means old behaviour.
* ``credential_ref`` accepts both spellings — ``env:NAME``,
  ``secret://NAME``, ``file:/path``, ``derived:NAME`` strings and the
  ``{kind, name|path}`` object — normalised on read. A plaintext secret
  value anywhere in the document is refused (``inline-secret-refused``).
* the role list is closed. A document naming a role this runtime does not
  serve is refused by name at load (``role-not-served``), never ignored.
  Served roles: ``helix-agent`` (plus HELIX_SERVED_ROLES).

Fail-closed rules: no document, no role, an unknown provider id or adapter,
no model id, or a credential reference that cannot be resolved raises a
named RegistryError and no provider call is made. There is deliberately no
hardcoded fallback provider.
"""

import json
import os
import re
from pathlib import Path

import helix_runtime as runtime

CONFIG_VERSION = 1
PUBLIC_SCOPE_NAMESPACE = "public"
SUPPORTED_ADAPTERS = frozenset({"openai-compatible"})
DEFAULT_RETENTION_TURNS = 20
DEFAULT_MAX_OUTPUT_TOKENS = 500
DEFAULT_TIMEOUT_SEC = 30
# Roles this runtime can actually serve. Kept here and in the repo docs,
# never in the shared schema.
SERVED_ROLES = frozenset({"helix-agent"})

LAYER_KEYS = ("shipped_defaults", "defaults", "account", "tenant",
              "roles", "scopes")
_SECRET_KEY = re.compile(
    r"(api[_-]?key|secret|token|password|passphrase|private[_-]?key)$", re.I)
_REF_SCHEMES = ("env:", "secret://", "file:", "derived:")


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


class RoleNotServed(RegistryError):
    code = "role-not-served"


class ProviderNotConfigured(RegistryError):
    code = "provider-missing"


class ProviderUnknownKind(RegistryError):
    code = "provider-unknown-kind"


class AdapterConflict(RegistryError):
    code = "adapter-conflict"


class ModelNotConfigured(RegistryError):
    code = "model-missing"


class CredentialUnresolved(RegistryError):
    code = "credential-unresolved"


class InlineSecretRefused(RegistryInvalid):
    code = "inline-secret-refused"


class MemoryScopeConflict(RegistryError):
    code = "memory-scope-conflict"


# ── Loading ─────────────────────────────────────────────────────────────────
def config_path() -> Path:
    """HELIX_PROVIDER_REGISTRY > HELIX_CONFIG > <state dir>/registry.json."""
    for name in ("HELIX_PROVIDER_REGISTRY", "HELIX_CONFIG"):
        value = os.environ.get(name, "").strip()
        if value:
            return Path(value)
    return runtime.state_dir() / "registry.json"


def served_roles() -> frozenset:
    extra = {part.strip() for part in
             os.environ.get("HELIX_SERVED_ROLES", "").split(",") if part.strip()}
    return SERVED_ROLES | extra


_cache: dict = {"key": None, "registry": None}


def _stat_key(path: Path):
    try:
        stat = path.stat()
        return (str(path), stat.st_mtime_ns, stat.st_size)
    except OSError:
        return (str(path), None, None)


def load(path: str | Path | None = None, *, use_cache: bool = True) -> "Registry":
    """Parse + layer the registry document. Raises a named error, no fallback."""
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
    _refuse_inline_secrets(data)
    registry = Registry(data, path=target)
    if use_cache:
        _cache["key"] = key
        _cache["registry"] = registry
    return registry


def _refuse_inline_secrets(value, path: str = "") -> None:
    """A credential is a reference, never a value: refuse plaintext secrets."""
    if isinstance(value, dict):
        for key, item in value.items():
            here = "%s.%s" % (path, key) if path else str(key)
            if (isinstance(item, str) and item.strip()
                    and _SECRET_KEY.search(str(key))
                    and not item.startswith(_REF_SCHEMES)):
                # Names and refs are fine; a bare value is not.
                raise InlineSecretRefused(
                    "%s carries a plaintext value; use a reference "
                    "(env:/secret:///file:/derived:)" % here)
            _refuse_inline_secrets(item, here)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _refuse_inline_secrets(item, "%s[%d]" % (path, index))


def _deep_merge(base, overlay):
    if isinstance(base, dict) and isinstance(overlay, dict):
        merged = dict(base)
        for key, value in overlay.items():
            merged[key] = _deep_merge(merged.get(key), value) if key in merged else value
        return merged
    return overlay


class Registry:
    """Validated, layered view over one registry document."""

    def __init__(self, data: dict, *, path: Path | str = ""):
        self.data = data
        self.path = str(path)
        version = data.get("v", CONFIG_VERSION)
        if version != CONFIG_VERSION:
            raise RegistryInvalid("unsupported registry version %r" % (version,))
        self._flat = {key: value for key, value in data.items()
                      if key not in LAYER_KEYS}
        self._roles = data.get("roles", data.get("scopes"))
        if self._roles is not None and not isinstance(self._roles, dict):
            raise RegistryInvalid("roles/scopes must be an object")
        self._check_served_roles()

    # -- layers -----------------------------------------------------------
    def _check_served_roles(self) -> None:
        if not isinstance(self._roles, dict):
            return
        unserved = sorted(str(name) for name in self._roles
                          if str(name) not in served_roles())
        if unserved:
            # Never ignore an unserved role: a silently dropped role is a
            # config that does nothing.
            raise RoleNotServed(
                "document names role(s) this runtime does not serve: %s "
                "(served: %s)" % (", ".join(unserved),
                                  ", ".join(sorted(served_roles()))))

    def _selected_role_name(self) -> str:
        agent = self._flat.get("agent")
        role = agent.get("role") if isinstance(agent, dict) else None
        if isinstance(role, str) and role.strip():
            return role.strip()
        flat_role = self._flat.get("role")
        if isinstance(flat_role, str) and flat_role.strip():
            return flat_role.strip()
        # A layered document that declares exactly one role this runtime
        # serves selects it; anything ambiguous must be stated explicitly.
        if isinstance(self._roles, dict):
            served = [name for name in self._roles if str(name) in served_roles()]
            if len(served) == 1:
                return str(served[0])
        raise RoleNotConfigured("agent.role is required in %s" % (self.path or "config"))

    def merged(self) -> dict:
        """The layered view for the selected role."""
        merged = {}
        for layer_name in ("shipped_defaults", "defaults", "account", "tenant"):
            layer = self.data.get(layer_name)
            if isinstance(layer, dict):
                merged = _deep_merge(merged, layer)
        merged = _deep_merge(merged, self._flat)
        role = self._selected_role_name()
        if role not in served_roles():
            raise RoleNotServed("role %r is not served by this runtime" % role)
        if isinstance(self._roles, dict):
            scope = self._roles.get(role)
            if scope is not None and not isinstance(scope, dict):
                raise RegistryInvalid("role scope %r must be an object" % role)
            merged = _deep_merge(merged, scope or {})
        merged.setdefault("agent", {})["role"] = role
        return merged

    # -- role -------------------------------------------------------------
    def role(self) -> str:
        return self._selected_role_name()

    # -- adapters ---------------------------------------------------------
    @staticmethod
    def _adapter_of(slot: dict, where: str) -> str:
        adapter = slot.get("adapter")
        kind = slot.get("kind")
        if adapter is not None and kind is not None and adapter != kind:
            raise AdapterConflict(
                "%s names adapter %r and kind %r; they must agree"
                % (where, adapter, kind))
        value = adapter if adapter is not None else kind
        if not isinstance(value, str) or not value.strip():
            raise RegistryInvalid("%s has no adapter" % where)
        return value.strip()

    # -- providers --------------------------------------------------------
    def providers(self) -> dict:
        providers = self.merged().get("providers")
        return providers if isinstance(providers, dict) else {}

    def provider(self, provider_id: str) -> dict:
        entry = self.providers().get(provider_id)
        if not isinstance(entry, dict):
            raise ProviderNotConfigured(
                "model.provider %r is not declared under providers" % provider_id)
        adapter = self._adapter_of(entry, "provider %r" % provider_id)
        if adapter not in SUPPORTED_ADAPTERS:
            raise ProviderUnknownKind(
                "provider %r adapter %r is not supported (known: %s)"
                % (provider_id, adapter, ", ".join(sorted(SUPPORTED_ADAPTERS))))
        base_url = entry.get("base_url")
        if not isinstance(base_url, str) or not base_url.strip():
            raise RegistryInvalid("provider %r has no base_url" % provider_id)
        return {"id": provider_id, "adapter": adapter,
                "base_url": base_url.strip().rstrip("/"),
                # Opaque by contract: kept, never interpreted here.
                "relays": entry.get("relays"), "bridge": entry.get("bridge")}

    def model_config(self) -> dict:
        """Effective model settings for the selected role."""
        merged = self.merged()
        model = merged.get("model")
        if not isinstance(model, dict):
            raise ModelNotConfigured("model section is required in %s"
                                     % (self.path or "config"))
        provider_id = model.get("provider")
        if not isinstance(provider_id, str) or not provider_id.strip():
            raise ProviderNotConfigured("model.provider is required")
        provider = self.provider(provider_id.strip())
        # A model slot may repeat the adapter (or use the ``kind`` alias); it
        # must agree with the provider entry that actually carries it.
        if model.get("adapter") is not None or model.get("kind") is not None:
            slot_adapter = self._adapter_of(model, "model slot")
            if slot_adapter != provider["adapter"]:
                raise AdapterConflict(
                    "model slot adapter %r disagrees with provider %r adapter %r"
                    % (slot_adapter, provider["id"], provider["adapter"]))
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

        ref = normalise_ref(model.get("credential_ref"))
        base_url = model.get("base_url") if isinstance(model.get("base_url"), str) else ""
        base_url = base_url.strip().rstrip("/") or provider["base_url"]
        return {
            "role": merged.get("agent", {}).get("role", ""),
            "provider_id": provider["id"],
            "provider_kind": provider["adapter"],
            "model": model_id.strip(),
            "base_url": base_url,
            "url": base_url + "/chat/completions",
            "credential_ref": ref,
            # Accepted, normalised, and carried for a later failover picker.
            "fallbacks": normalise_fallbacks(model.get("fallbacks")),
            "tiers": normalise_tiers(model),
            "limits": {"max_output_tokens": int(max_output),
                       "timeout_sec": float(timeout)},
            "health": merged.get("health") if isinstance(merged.get("health"), dict) else {},
        }

    # -- memory -----------------------------------------------------------
    def memory_settings(self, card_id: str, default_namespace: str) -> dict:
        settings = self.merged().get("memory")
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
        return isinstance(self.merged().get("memory"), dict)


# ── Normalisers (contract field spellings) ─────────────────────────────────
def normalise_ref(ref) -> dict:
    """Credential reference in either spelling -> {kind, name|path}."""
    if isinstance(ref, dict):
        kind = ref.get("kind")
        if kind in ("env", "file", "derived"):
            key = "path" if kind == "file" else "name"
            value = ref.get(key)
            if not isinstance(value, str) or not value.strip():
                raise CredentialUnresolved("credential_ref kind=%s needs a %s" % (kind, key))
            return {"kind": kind, key: value.strip()}
        if kind is not None:
            raise CredentialUnresolved(
                "credential_ref kind %r is not supported (env, file, derived)" % (kind,))
        # Legacy object without kind: env when a name, file when a path.
        name, path = ref.get("name"), ref.get("path")
        if isinstance(name, str) and name.strip():
            return {"kind": "env", "name": name.strip()}
        if isinstance(path, str) and path.strip():
            return {"kind": "file", "path": path.strip()}
        raise CredentialUnresolved("credential_ref is not a recognisable reference")
    if isinstance(ref, str):
        value = ref.strip()
        if value.startswith("env:"):
            return {"kind": "env", "name": value[len("env:"):].strip()}
        if value.startswith("secret://"):
            # The shared secret store resolves refs into the environment
            # before the process starts; the runtime never reads values.
            return {"kind": "env", "name": value[len("secret://"):].strip()}
        if value.startswith("file:"):
            return {"kind": "file", "path": value[len("file:"):].strip()}
        if value.startswith("derived:"):
            return {"kind": "derived", "name": value[len("derived:"):].strip()}
        raise CredentialUnresolved(
            "unrecognised credential reference %r (use env:/secret:///file:/derived:)"
            % value[:24])
    raise CredentialUnresolved("model.credential_ref is required")


def normalise_fallbacks(raw) -> list[dict]:
    """Fallback entries may be strings or objects (contract)."""
    if raw is None:
        return []
    if isinstance(raw, (str, dict)):
        raw = [raw]
    if not isinstance(raw, list):
        raise RegistryInvalid("model.fallbacks must be a list")
    out = []
    for entry in raw:
        if isinstance(entry, str):
            if entry.strip():
                out.append({"model": entry.strip()})
        elif isinstance(entry, dict):
            out.append(dict(entry))
    return out


def normalise_tiers(model: dict) -> list:
    """Accept ``tiers`` (list) or ``tier`` (single) and keep order."""
    tiers = model.get("tiers")
    single = model.get("tier")
    values = []
    if isinstance(tiers, list):
        values.extend(tiers)
    elif isinstance(tiers, (str, int)):
        values.append(tiers)
    if isinstance(single, (str, int)) and single not in values:
        values.append(single)
    elif isinstance(single, list):
        values.extend(v for v in single if v not in values)
    return values


# ── Credential resolution (references only, never values) ──────────────────
def resolve_credential(ref) -> str:
    """Read a credential from the referenced env var or file."""
    ref = normalise_ref(ref)
    if ref["kind"] == "env":
        value = os.environ.get(ref["name"], "").strip()
        if not value:
            raise CredentialUnresolved("credential env %s is empty or unset" % ref["name"])
        return value
    if ref["kind"] == "derived":
        raise CredentialUnresolved(
            "credential derivation %r is not implemented by this runtime" % ref["name"])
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
    """Startup gate: role, adapter, model id and a readable credential ref."""
    config = load(path).model_config()
    require_role(path)
    return config
