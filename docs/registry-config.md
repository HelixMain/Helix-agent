# Provider registry config (helix-agent)

Role, provider, model, limits and memory settings for helix-agent come
from one JSON document: `HELIX_CONFIG` (path). Default when unset:
`<state dir>/registry.json`. No secret values live in it — only references.

**Status: assumed v1 shape.** This schema is helix-agent's reading of the
"registry-selected provider" requirement (MASTER-CHECKLIST section 6). The
OMO registry document has not been published to this repo, so field names
below are ours until OMO/Bino confirms or publishes one; see Mismatches.

## Document

```json
{
  "v": 1,
  "agent":  {"role": "helix-agent"},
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
```

Field notes:

- `agent.role` — required; the role this process runs as.
- `providers.<id>` — a registry entry. `kind` must be a supported
  adapter kind (currently `openai-compatible`); `base_url` is required.
  A new provider is a new entry, not a code change, as long as its kind
  is supported.
- `model.provider` — id of an entry in `providers` (unknown id is a
  named refusal, never an implicit default).
- `model.model` — the provider's model id, passed through verbatim.
- `model.credential_ref` — `{"kind": "env", "name": "VAR"}` or
  `{"kind": "file", "path": "/path/to/key"}`. Read at call time; a
  missing/empty value is `credential-unresolved`. No value is ever
  logged, returned or written into a receipt.
- `model.limits.max_output_tokens` / `timeout_sec` — positive numbers,
  applied to the request and the HTTP timeout.
- `model.base_url` — optional per-model override of the provider's URL.
- `memory.scope` — `private` (default) or `public`.
- `memory.namespace` — optional; default private = `card/<card_id>`,
  default public = `public`. Must not carry a `mem/` prefix.
- `memory.retention_turns` — turns kept per conversation (default 20).

Memory is applied at import (the conversation slug is import-time state),
so a memory change needs a restart. Model settings are re-read when the
file's mtime/size changes, so a provider or model swap needs no restart
and no code edit.

## Named refusals

Every configuration failure is a `config_registry.RegistryError` with a
stable `code`, logged as `ALERT` and (for chat) answered with a plain
"Configuration error (<code>)" line. Nothing falls back to a hardcoded
provider.

| code | when |
|---|---|
| `registry-missing` | no config file at `HELIX_CONFIG` / default path |
| `registry-invalid` | unreadable JSON, wrong object shape, bad version or bad limit value |
| `role-missing` | `agent.role` absent |
| `provider-missing` | `model.provider` absent, or names an undeclared provider |
| `provider-unknown-kind` | provider `kind` not in the supported set |
| `model-missing` | `model.model` absent |
| `credential-unresolved` | ref malformed, env var empty/unset, file unreadable/empty |
| `memory-scope-conflict` | scope says public but namespace names the card scope, or vice versa |

Startup behaviour: the DM door validates role + model + credential
reference before connecting to the relay and exits `2` on a named error;
the ACP door can start (so a client sees a real agent) and refuses each
prompt with the same named error instead of calling a provider.

## Swap proof

`tests/test_registry.py::ProviderSelectionTests` runs two model ids
against a local OpenAI-compatible stub: same config path, edited between
calls, different `model` in the request payload and a different reply,
with `identity_hash` unchanged — so CARD, permissions, memory namespace
and identity survive a provider switch. A model swap never changes the
agent's identity; only a SID/acting-layer change does.

## Mismatches for Bino/OMO to route

1. **File location and name.** helix-agent reads `HELIX_CONFIG` (default
   `<state dir>/registry.json`). If OMO generates the document elsewhere
   (or under another env name), provisioning must emit `HELIX_CONFIG`.
2. **Schema ownership.** `agent`/`providers`/`model`/`memory` key names
   and the `credential_ref` shape above are helix-agent's proposal. If
   OMO publishes its own schema, helix-agent needs the mapping (one
   loader change) rather than a second config format.
3. **Provider registry scope.** `providers` currently lives inside the
   same document. If OMO keeps a shared provider registry elsewhere,
   helix-agent needs that path as a second reference (planned support:
   `providers_ref`).
4. **Role names.** `agent.role` is free text here. If OMO has a fixed
   role vocabulary for Helix/Hermes/OmniRouter runtime selection, that
   vocabulary should be named so role checks can be strict.
