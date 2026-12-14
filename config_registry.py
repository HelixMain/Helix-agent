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

SCHEMA_ID = "helix.provider-registry/1"
CONFIG_VERSION = 1
PUBLIC_SCOPE_NAMESPACE = "public"
SUPPORTED_ADAPTERS = frozenset({"openai-compatible"})
# The canonical closed role table (contract "Roles"). Knowing a role is not
# serving it: the account file is shared, so a known role another runtime
# serves is carried here and never selected by this one.
KNOWN_ROLES = ("llm", "image", "video", "jingle", "speech_tts", "speech_stt",
               "embeddings", "memory", "telephony")
# The jobs this runtime can actually run. Local, never in the shared schema.
SERVED_JOB_ROLES = frozenset({"llm"})
CANONICAL_TOP_KEYS = frozenset({"schema", "tenant", "providers", "scopes",
                                "subscriptions", "memory", "rate_limits"})
SLOT_KEYS = frozenset({"adapter", "kind", "base_url", "model", "tier", "tiers",
                       "fallback", "credential_ref", "relays", "bridge",
                       "enabled", "capabilities", "max_output_tokens",
                       "timeout_sec", "health"})
HEALTH_KEYS = frozenset({"path", "method", "expect_status", "auth"})
MEMORY_KEYS = frozenset({"scope", "namespace", "retention", "adapter"})


def _check_namespace_segments(namespace: str) -> None:
    """Refuse a namespace that could address another partition.

    A namespace is a boundary, so `..`, an empty segment (``a//b``), a
    backslash or an absolute path is a configuration error, not something
    to fold into a nearby address. Case is allowed: the engram layer folds
    it, and this check is about shape, not style.

    The 64-byte segment limit matches the one the runtime applies at use, so
    a document that loads is a document that can actually address memory. A
    longer limit here would load a namespace that every call then refuses.
    """
    if namespace.startswith("/"):
        raise RegistryInvalid("memory.namespace must be relative")
    for part in namespace.split("/"):
        if (not part or part in (".", "..") or "\\" in part
                or any(ord(ch) < 32 for ch in part)
                or len(part.encode("utf-8")) > 64):
            raise RegistryInvalid(
                "memory.namespace has an unsafe segment (traversal or separator)")

SUBSCRIPTION_KEYS = frozenset({"id", "label", "price_usd", "credential_ref",
                               "enabled"})
RETENTION_RE = re.compile(r"^(keep|session|ttl:[1-9][0-9]*[smhd])$")
CAPABILITY_RE = re.compile(r"^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)?$")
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


class UnknownField(RegistryInvalid):
    """Fail closed: a field this reader does not know is refused, not ignored."""

    code = "unknown-field"


class SchemaMismatch(RegistryInvalid):
    code = "schema-mismatch"


class RoleUnknown(RegistryError):
    """A role outside the canonical closed table (a typo, in practice)."""

    code = "role-unknown"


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


def _adapter_of(slot: dict, where: str) -> str:
    """``adapter`` canonical, ``kind`` an alias; disagreeing is a refusal."""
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
        self.canonical = "schema" in data or (
            isinstance(data.get("providers"), dict)
            and any(str(name) in KNOWN_ROLES for name in data["providers"]))
        if self.canonical:
            self._validate_canonical()
        version = data.get("v", CONFIG_VERSION)
        if version != CONFIG_VERSION:
            raise RegistryInvalid("unsupported registry version %r" % (version,))
        self._flat = {key: value for key, value in data.items()
                      if key not in LAYER_KEYS}
        self.rate_limits()  # validated on read, refused if malformed
        if self.canonical:
            # Canonical ``scopes`` are per-aspect role overrides, not this
            # runtime's role layer; there is nothing to select here.
            self._roles = None
        else:
            self._roles = data.get("roles", data.get("scopes"))
            if self._roles is not None and not isinstance(self._roles, dict):
                raise RegistryInvalid("roles/scopes must be an object")
            self._check_served_roles()

    # -- canonical document (helix.provider-registry/1) --------------------
    def _validate_canonical(self) -> None:
        """Fail closed on every level the schema closes."""
        schema = self.data.get("schema")
        if schema is not None and schema != SCHEMA_ID:
            raise SchemaMismatch("schema is %r, this reader speaks %r"
                                 % (schema, SCHEMA_ID))
        unknown = sorted(str(key) for key in self.data
                         if key not in CANONICAL_TOP_KEYS and key not in LAYER_KEYS)
        if unknown:
            raise UnknownField("unknown top-level field(s): %s" % ", ".join(unknown))
        tenant = self.data.get("tenant")
        if tenant is not None and not isinstance(tenant, str):
            raise RegistryInvalid("tenant must be a string or null")
        providers = self.data.get("providers")
        if providers is not None and not isinstance(providers, dict):
            raise RegistryInvalid("providers must be an object")
        # A role outside the canonical table is a refusal; a known role this
        # runtime does not serve is carried (the account file is shared).
        for role in providers or {}:
            if str(role) not in KNOWN_ROLES:
                raise RoleUnknown(
                    "providers names unknown role %r (known: %s)"
                    % (role, ", ".join(KNOWN_ROLES)))
        scopes = self.data.get("scopes")
        if scopes is not None:
            if not isinstance(scopes, dict):
                raise RegistryInvalid("scopes must be an object")
            for aspect, roles in scopes.items():
                if not isinstance(roles, dict):
                    raise RegistryInvalid("scopes.%s must be an object" % aspect)
                for role in roles:
                    if str(role) not in KNOWN_ROLES:
                        raise RoleUnknown(
                            "scopes.%s names unknown role %r" % (aspect, role))
        self.subscriptions()  # validated on read, refused if malformed
        # Structure is checked at load for every slot, including roles another
        # runtime serves: only "this runtime cannot serve it" is deferred to
        # selection, never a malformed field.
        for role, raw in (providers or {}).items():
            try:
                normalise_slot(str(role), raw, strict=False)
            except (ProviderUnknownKind, ModelNotConfigured):
                pass
        for aspect, roles in (scopes or {}).items():
            for role, raw in (roles or {}).items():
                try:
                    normalise_slot(str(role), raw, aspect=str(aspect), strict=False)
                except (ProviderUnknownKind, ModelNotConfigured):
                    pass

    def slots(self) -> dict:
        """Every normalised slot by role, including roles this runtime cannot
        serve (the account file is shared; only selection refuses them)."""
        out = {}
        for role, raw in (self.data.get("providers") or {}).items():
            if str(role) in KNOWN_ROLES:
                out[str(role)] = normalise_slot(str(role), raw, strict=False)
        for aspect, roles in (self.data.get("scopes") or {}).items():
            for role, raw in (roles or {}).items():
                if str(role) in KNOWN_ROLES:
                    out[str(role)] = normalise_slot(str(role), raw,
                                                    aspect=str(aspect),
                                                    strict=False)
        return out

    def slot(self, role: str) -> dict:
        """One selectable slot, or a named refusal. Never a default provider."""
        slot = self.slots().get(role)
        if slot is None:
            raise ProviderNotConfigured("role %r has no slot in %s"
                                        % (role, self.path or "registry"))
        if role not in SERVED_JOB_ROLES:
            raise RoleNotServed("role %r is known but not served by this runtime "
                                "(served: %s)"
                                % (role, ", ".join(sorted(SERVED_JOB_ROLES))))
        if not slot["servable"]:
            raise ProviderUnknownKind(
                "%s adapter %r is not supported (known: %s)"
                % (slot["where"], slot["adapter"],
                   ", ".join(sorted(SUPPORTED_ADAPTERS))))
        if not slot["model"]:
            raise ModelNotConfigured("%s needs a model (or a tier that names one)"
                                     % slot["where"])
        return slot

    def rate_limits(self) -> dict:
        """Validated ``rate_limits`` from the layered view (defaults if absent).

        An invalid section is a named refusal (``rate-limit-config-invalid``),
        never a silent fall-back to defaults: the door that reads this is
        the abuse gate itself. See rate_limit.py.
        """
        import rate_limit
        merged = {}
        for layer in LAYER_KEYS:
            value = self.data.get(layer)
            if isinstance(value, dict):
                merged = _deep_merge(merged, value)
        merged = _deep_merge(merged, self._flat)
        try:
            return rate_limit.validate_limits(merged.get("rate_limits"))
        except rate_limit.RateLimitConfigError as exc:
            raise RegistryInvalid(str(exc),
                                  code=rate_limit.CODE_CONFIG) from exc

    def subscriptions(self) -> list:
        """The tenant's subscriptions, validated and carried.

        Scope boundary: this runtime *reads* subscriptions so a dashboard
        payload round-trips and a malformed one is refused, but it does not
        bill, meter, or select a provider by plan. It never sees an invoice
        and cannot check a price, so making billing decisions here would be
        guessing with someone's money. Provider choice comes from the slot
        and nowhere else; see docs/registry-config.md.
        """
        raw = self.data.get("subscriptions")
        if raw is None:
            return []
        if not isinstance(raw, list):
            raise RegistryInvalid("subscriptions must be a list")
        out = []
        for index, entry in enumerate(raw):
            where = "subscriptions[%d]" % index
            if not isinstance(entry, dict):
                raise RegistryInvalid("%s must be an object" % where)
            unknown = sorted(str(key) for key in entry
                             if key not in SUBSCRIPTION_KEYS)
            if unknown:
                raise UnknownField("%s has unknown field(s): %s"
                                   % (where, ", ".join(unknown)))
            for required in ("id", "credential_ref"):
                if not entry.get(required):
                    raise RegistryInvalid("%s needs %s" % (where, required))
            if not isinstance(entry["id"], str):
                raise RegistryInvalid("%s.id must be a string" % where)
            if isinstance(entry.get("price_usd"), bool) or not isinstance(
                    entry.get("price_usd", 0), (int, float)):
                raise RegistryInvalid("%s.price_usd must be a number" % where)
            out.append({"id": entry["id"].strip(),
                        "label": entry.get("label"),
                        "price_usd": entry.get("price_usd"),
                        "enabled": entry.get("enabled", True) is not False,
                        "credential_ref": normalise_ref(entry["credential_ref"])})
        return out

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
        if self.canonical:
            # The job this runtime serves; the canonical document has no
            # runtime identity field and must not need one.
            if "llm" not in SERVED_JOB_ROLES:
                raise RoleNotServed("this runtime does not serve the llm role")
            return "llm"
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
        if self.canonical:
            view = dict(self.data)
            view["agent"] = {"role": self._selected_role_name()}
            return view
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
        return _adapter_of(slot, where)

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
        if self.canonical:
            return self._model_from_slot()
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
            "tiers": [item["tier"] or item["model"]
                      for item in normalise_tiers(model)],
            "limits": {"max_output_tokens": int(max_output),
                       "timeout_sec": float(timeout)},
            "health": merged.get("health") if isinstance(merged.get("health"), dict) else {},
            # The same slot shape the canonical reader produces, so selection
            # and failover behave identically for both document shapes.
            "slot": {
                "role": merged.get("agent", {}).get("role", ""),
                "where": "provider %r" % provider["id"],
                "adapter": provider["adapter"],
                "servable": True,
                "base_url": base_url,
                "model": model_id.strip(),
                "tier": model.get("tier") if isinstance(model.get("tier"), str) else None,
                "tiers": normalise_tiers(model),
                "enabled": True,
                "capabilities": None,
                "max_output_tokens": int(max_output),
                "timeout_sec": float(timeout),
                "fallback": normalise_fallbacks(model.get("fallbacks"), slot=model),
                "credential_ref": ref,
                "relays": provider["relays"],
                "bridge": provider["bridge"],
                "health": normalise_health(merged.get("health") if isinstance(
                    merged.get("health"), dict) and "path" in merged.get("health", {})
                    else None, base_url=base_url),
            },
        }

    def _model_from_slot(self) -> dict:
        """Canonical document: the ``llm`` slot is this runtime's model."""
        if "llm" not in SERVED_JOB_ROLES:
            raise RoleNotServed("this runtime does not serve the llm role")
        slot = self.slot("llm")
        if not slot["enabled"]:
            raise ProviderNotConfigured(
                "llm slot is disabled in this layer; no enabled candidate")
        ref = slot["credential_ref"]
        if ref is None:
            raise CredentialUnresolved("llm slot has no credential_ref")
        limits = {
            "max_output_tokens": (slot["max_output_tokens"]
                                  or DEFAULT_MAX_OUTPUT_TOKENS),
            "timeout_sec": slot["timeout_sec"] or DEFAULT_TIMEOUT_SEC,
        }
        return {
            "role": "llm",
            "provider_id": slot["where"],
            "provider_kind": slot["adapter"],
            "model": slot["model"],
            "base_url": slot["base_url"],
            "url": slot["base_url"] + "/chat/completions",
            "credential_ref": ref,
            "fallbacks": slot["fallback"],
            "tiers": [item["tier"] or item["model"] for item in slot["tiers"]],
            "limits": {"max_output_tokens": int(limits["max_output_tokens"]),
                       "timeout_sec": float(limits["timeout_sec"])},
            # The slot's own probe block, defaulted per the contract.
            "health": slot["health"],
            "slot": slot,
        }

    # -- memory -----------------------------------------------------------
    def memory_settings(self, card_id: str, default_namespace: str) -> dict:
        source = self.data if self.canonical else self.merged()
        settings = source.get("memory")
        if settings is None:
            return {"scope": "private", "namespace": default_namespace,
                    "retention_turns": DEFAULT_RETENTION_TURNS,
                    "source": "default"}
        if not isinstance(settings, dict):
            raise RegistryInvalid("memory must be an object")
        if self.canonical:
            unknown = sorted(str(key) for key in settings if key not in MEMORY_KEYS
                             and key != "retention_turns")
            if unknown:
                raise UnknownField("memory has unknown field(s): %s"
                                   % ", ".join(unknown))
            for required in ("scope", "namespace"):
                if not settings.get(required):
                    raise RegistryInvalid("memory.%s is required" % required)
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
        _check_namespace_segments(namespace)
        retention = settings.get("retention_turns", DEFAULT_RETENTION_TURNS)
        if not isinstance(retention, int) or isinstance(retention, bool) or retention < 1:
            raise RegistryInvalid("memory.retention_turns must be a positive integer")
        retention_policy = settings.get("retention")
        if retention_policy is not None:
            turns = parse_retention(retention_policy)
            if turns is not None:
                retention = turns
        return {"scope": scope, "namespace": namespace,
                "retention_turns": retention,
                "retention": retention_policy,
                "adapter": settings.get("adapter"),
                "source": "registry"}

    def memory_is_configured(self) -> bool:
        return isinstance(self.merged().get("memory"), dict)


# ── Normalisers (contract field spellings) ─────────────────────────────────
def normalise_ref(ref) -> dict:
    """Credential reference in either spelling -> {kind, name|path}."""
    if isinstance(ref, dict):
        kind = ref.get("kind")
        if kind in ("env", "file", "derived", "secret"):
            key = "path" if kind == "file" else "name"
            value = ref.get(key)
            if value is None and kind == "derived":
                value = ref.get("id")
            if not isinstance(value, str) or not value.strip():
                raise CredentialUnresolved("credential_ref kind=%s needs a %s" % (kind, key))
            return {"kind": kind, key: value.strip()}
        if kind is not None:
            raise CredentialUnresolved(
                "credential_ref kind %r is not supported (env, file, derived, "
                "secret)" % (kind,))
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
            # A secret-store reference, e.g. secret://llm/deepseek#api_key.
            # This runtime has no store client, so it is carried and refused
            # at resolution by name rather than guessed into an env var.
            return {"kind": "secret", "name": value[len("secret://"):].strip()}
        if value.startswith("file:"):
            return {"kind": "file", "path": value[len("file:"):].strip()}
        if value.startswith("derived:"):
            return {"kind": "derived", "name": value[len("derived:"):].strip()}
        raise CredentialUnresolved(
            "unrecognised credential reference %r (use env:/secret:///file:/derived:)"
            % value[:24])
    raise CredentialUnresolved("model.credential_ref is required")


def normalise_fallbacks(raw, *, slot: dict | None = None) -> list[dict]:
    """Ordered fallbacks: a string is a model, an object may restrict itself."""
    if raw is None:
        return []
    if isinstance(raw, (str, dict)):
        raw = [raw]
    if not isinstance(raw, list):
        raise RegistryInvalid("fallback must be a list")
    out = []
    for index, entry in enumerate(raw):
        where = "fallback[%d]" % index
        if isinstance(entry, str):
            if entry.strip():
                out.append({"model": entry.strip(), "enabled": True,
                            "capabilities": None, "tier": None,
                            "source": where})
        elif isinstance(entry, dict):
            unknown = sorted(str(key) for key in entry
                             if key not in {"model", "enabled", "capabilities",
                                            "tier", "tiers"})
            if unknown:
                raise UnknownField("%s has unknown field(s): %s"
                                   % (where, ", ".join(unknown)))
            model_id = entry.get("model")
            tier = entry.get("tier")
            if tier is not None:
                merged = dict(slot or {})
                merged.update({"tier": tier,
                               "tiers": entry.get("tiers", merged.get("tiers"))})
                if model_id:
                    # A named model wins; a tier that also resolves must agree.
                    try:
                        from_tier = resolve_tier(merged)
                    except ModelNotConfigured:
                        from_tier = None
                    if from_tier and model_id != from_tier:
                        raise ModelNotConfigured(
                            "%s names model %r but tier %r resolves to %r"
                            % (where, model_id, tier, from_tier))
                else:
                    model_id = resolve_tier(merged)
            if not isinstance(model_id, str) or not model_id.strip():
                raise RegistryInvalid("%s needs a model (or a resolvable tier)" % where)
            capabilities = entry.get("capabilities")
            if capabilities is not None:
                capabilities = _capabilities(capabilities, where)
            enabled = entry.get("enabled", True)
            if not isinstance(enabled, bool):
                raise RegistryInvalid("%s.enabled must be a boolean" % where)
            out.append({"model": model_id.strip(), "enabled": enabled,
                        "capabilities": capabilities,
                        "tier": tier if isinstance(tier, str) else None,
                        "source": where})
        else:
            raise RegistryInvalid("%s must be a string or an object" % where)
    return out


def normalise_tiers(model: dict) -> list:
    """Ordered ``[{tier, model}]`` from ``tiers``/``tier``.

    Both spellings are accepted: the canonical object mapping
    ``{"flash": "deepseek-chat"}`` (declared order is promotion order) and
    the local list of model ids, which carries no tier names.
    """
    tiers = model.get("tiers")
    out: list[dict] = []
    if isinstance(tiers, dict):
        for name, model_id in tiers.items():
            if not isinstance(model_id, str) or not model_id.strip():
                raise RegistryInvalid("tiers.%s must be a model id" % name)
            out.append({"tier": str(name), "model": model_id.strip()})
    elif isinstance(tiers, list):
        for entry in tiers:
            if isinstance(entry, dict):
                name = entry.get("tier", entry.get("name"))
                model_id = entry.get("model")
                if not isinstance(model_id, str) or not model_id.strip():
                    raise RegistryInvalid("a tiers entry needs a model id")
                out.append({"tier": str(name) if name is not None else "",
                            "model": model_id.strip()})
            elif isinstance(entry, str) and entry.strip():
                out.append({"tier": "", "model": entry.strip()})
    elif isinstance(tiers, str) and tiers.strip():
        out.append({"tier": "", "model": tiers.strip()})
    elif tiers is not None:
        raise RegistryInvalid("tiers must be an object or a list")

    single = model.get("tier")
    if isinstance(single, list):
        for name in single:
            if not any(item["tier"] == str(name) for item in out):
                out.append({"tier": str(name), "model": ""})
    elif isinstance(single, str) and single.strip():
        if not any(item["tier"] == single.strip() for item in out):
            out.append({"tier": single.strip(), "model": ""})
    return out


def resolve_tier(model: dict) -> str | None:
    """The model id a slot's ``tier`` selects, or None when it names none."""
    tier = model.get("tier")
    if tier is None or isinstance(tier, list):
        return None
    tiers = normalise_tiers(model)
    for item in tiers:
        if item["tier"] == str(tier):
            return item["model"] or None
    raise ModelNotConfigured(
        "tier %r is not in tiers (%s)" % (tier, ", ".join(
            item["tier"] for item in tiers if item["tier"]) or "none"))


def _capabilities(raw, where: str) -> list[str]:
    if not isinstance(raw, list):
        raise RegistryInvalid("%s.capabilities must be a list" % where)
    out = []
    for item in raw:
        if not isinstance(item, str) or not CAPABILITY_RE.match(item):
            raise RegistryInvalid(
                "%s.capabilities entry %r is not <port>.<verb>[.<noun>]"
                % (where, item if isinstance(item, str) else type(item).__name__))
        out.append(item)
    return out


def normalise_health(raw, *, base_url: str = "") -> dict:
    """The honest-probe block: how to test this slot without guessing."""
    if raw is None:
        return {"path": "/models", "method": "GET", "expect_status": None,
                "auth": "bearer", "source": "default", "base_url": base_url}
    if not isinstance(raw, dict):
        raise RegistryInvalid("health must be an object")
    unknown = sorted(str(key) for key in raw if key not in HEALTH_KEYS)
    if unknown:
        raise UnknownField("health has unknown field(s): %s" % ", ".join(unknown))
    path = raw.get("path")
    if not isinstance(path, str) or not path.startswith("/"):
        raise RegistryInvalid("health.path is required and must start with /")
    method = raw.get("method", "GET")
    if method not in ("GET", "HEAD"):
        raise RegistryInvalid("health.method must be GET or HEAD")
    expect = raw.get("expect_status")
    if expect is not None:
        values = expect if isinstance(expect, list) else [expect]
        if not values or any(isinstance(v, bool) or not isinstance(v, int)
                             or not 100 <= v <= 599 for v in values):
            raise RegistryInvalid("health.expect_status must be a status or a list")
        expect = tuple(values)
    auth = raw.get("auth", "bearer")
    if auth not in ("bearer", "none"):
        raise RegistryInvalid("health.auth must be bearer or none")
    return {"path": path, "method": method, "expect_status": expect,
            "auth": auth, "source": "slot", "base_url": base_url}


def normalise_slot(role: str, raw, *, aspect: str | None = None,
                   strict: bool = True) -> dict:
    """One canonical provider slot, validated and normalised for selection.

    Structure is always validated. ``strict=False`` tolerates the two things
    that mean "this runtime cannot serve this slot" (an adapter family it
    does not implement, and no model id) so that a shared account file naming
    another runtime's role still reads.
    """
    where = "providers.%s" % role if not aspect else "scopes.%s.%s" % (aspect, role)
    if not isinstance(raw, dict):
        raise RegistryInvalid("%s must be an object" % where)
    unknown = sorted(str(key) for key in raw if key not in SLOT_KEYS)
    if unknown:
        raise UnknownField("%s has unknown field(s): %s"
                           % (where, ", ".join(unknown)))
    adapter = _adapter_of(raw, where)
    servable = adapter in SUPPORTED_ADAPTERS
    if strict and not servable:
        raise ProviderUnknownKind(
            "%s adapter %r is not supported (known: %s)"
            % (where, adapter, ", ".join(sorted(SUPPORTED_ADAPTERS))))
    base_url = raw.get("base_url")
    if not isinstance(base_url, str) or not base_url.strip():
        raise RegistryInvalid("%s has no base_url" % where)
    base_url = base_url.strip().rstrip("/")

    declared_tier = raw.get("tier")
    declared_tiers = raw.get("tiers")
    if isinstance(declared_tier, str) and isinstance(declared_tiers, (dict, list)):
        if isinstance(declared_tiers, dict):
            names = {str(name) for name in declared_tiers}
        else:
            names = {str(entry.get("tier", entry.get("name")))
                     for entry in declared_tiers if isinstance(entry, dict)}
            names.discard("None")
        if names and declared_tier not in names:
            # A tier the slot does not declare is a refusal, never a default.
            raise ModelNotConfigured(
                "%s names tier %r but tiers declares %s"
                % (where, declared_tier, ", ".join(sorted(names))))
    tiers = normalise_tiers(raw)
    model_id = raw.get("model")
    from_tier = resolve_tier(raw)
    if model_id is not None and not isinstance(model_id, str):
        raise RegistryInvalid("%s.model must be a string" % where)
    if from_tier and model_id and model_id.strip() != from_tier:
        raise ModelNotConfigured(
            "%s names model %r but tier %r resolves to %r"
            % (where, model_id, raw.get("tier"), from_tier))
    model_id = (model_id or from_tier or "").strip()
    if not model_id and strict:
        raise ModelNotConfigured("%s needs a model (or a tier that names one)" % where)

    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        raise RegistryInvalid("%s.enabled must be a boolean" % where)
    capabilities = raw.get("capabilities")
    capabilities = None if capabilities is None else _capabilities(capabilities, where)

    max_output = raw.get("max_output_tokens")
    if max_output is not None and (isinstance(max_output, bool)
                                   or not isinstance(max_output, int)
                                   or max_output < 1):
        raise RegistryInvalid("%s.max_output_tokens must be a positive integer" % where)
    timeout = raw.get("timeout_sec")
    if timeout is not None and (isinstance(timeout, bool)
                                or not isinstance(timeout, (int, float))
                                or timeout <= 0):
        raise RegistryInvalid("%s.timeout_sec must be a positive number" % where)

    return {
        "role": role,
        "aspect": aspect,
        "where": where,
        "adapter": adapter,
        "servable": servable,
        "base_url": base_url,
        "model": model_id,
        "tier": raw.get("tier") if isinstance(raw.get("tier"), str) else None,
        "tiers": tiers,
        "enabled": enabled,
        "capabilities": capabilities,
        "max_output_tokens": max_output,
        "timeout_sec": float(timeout) if timeout is not None else None,
        "fallback": normalise_fallbacks(raw.get("fallback", raw.get("fallbacks")),
                                       slot=raw),
        "credential_ref": normalise_ref(raw.get("credential_ref"))
        if raw.get("credential_ref") not in (None, "") else None,
        "relays": raw.get("relays"),
        "bridge": raw.get("bridge"),
        "health": normalise_health(raw.get("health"), base_url=base_url),
    }


def parse_retention(raw: str) -> int | None:
    """``keep``/``session``/``ttl:N[smhd]`` -> turns, None when unbounded."""
    if not RETENTION_RE.match(raw):
        raise RegistryInvalid(
            "memory.retention must be keep, session or ttl:N[s|m|h|d], got %r"
            % (raw,))
    if raw == "session":
        return 1
    if raw.startswith("ttl:"):
        return int(raw[4:-1])
    return None


# ── Credential resolution (references only, never values) ──────────────────
def resolve_credential(ref) -> str:
    """Read a credential from the referenced env var or file."""
    ref = normalise_ref(ref)
    if ref["kind"] == "env":
        value = os.environ.get(ref["name"], "").strip()
        if not value:
            raise CredentialUnresolved("credential env %s is empty or unset" % ref["name"])
        return value
    if ref["kind"] == "secret":
        raise CredentialUnresolved(
            "secret://%s needs a secret-store client this runtime does not have"
            % ref["name"])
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
