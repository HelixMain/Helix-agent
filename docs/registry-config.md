# Provider registry config (helix-agent)

Role, provider, model, limits and memory settings for helix-agent come
from one layered JSON document, found at `HELIX_PROVIDER_REGISTRY` (wins),
else `HELIX_CONFIG`, else `<state dir>/registry.json`. No secret values live
in it — only references.

**Status: aligned to the OMO provider-registry contract (`e01d7a0`,
`agent-os/contracts/provider-registry.md`).** The contract document itself
is not present in this repo or on this machine, so this file records the
field rules as delivered by Bino plus how this runtime reads them. Ask Bino
for the document in `Shared/Transfers` if a field below ever disagrees with
it: alignment is then a loader change, not a second format.

## Document (layered)

One document, never embedded in a runtime, merged in contract order:

```
shipped defaults  <  account  <  tenant  <  per-aspect-role scope
```

```json
{
  "v": 1,
  "shipped_defaults": {                        // alias: "defaults"
    "providers": {"omnirouter": {"adapter": "openai-compatible",
                                 "base_url": "http://127.0.0.1:8300/v1"}},
    "model": {"provider": "omnirouter", "model": "free-pool",
              "credential_ref": "file:/opt/ares/.omniroute_key",
              "tiers": ["free"]}
  },
  "account": {"model": {"limits": {"max_output_tokens": 500}}},
  "tenant":  {"model": {"limits": {"timeout_sec": 30}}},
  "agent":   {"role": "helix-agent"},
  "roles":   {"helix-agent": {"memory": {"scope": "private",
                                         "retention_turns": 20}}},   // alias: "scopes"
  "health":  {"interval_sec": 30}
}
```

Path precedence (first set wins):

1. `HELIX_PROVIDER_REGISTRY`
2. `HELIX_CONFIG`
3. `<state dir>/registry.json`

A flat document (no layer keys) is still valid and is read as the tenant
layer.

## Contract field rules

- **Role.** The role list is closed. This runtime serves `helix-agent`
  (plus `HELIX_SERVED_ROLES`). A document naming any role this runtime does
  not serve is refused at load (`role-not-served`) rather than ignored. If
  no role is stated, a document declaring exactly one served role selects
  it; anything ambiguous is `role-missing`.
- **`adapter` is canonical, `kind` an accepted alias.** A slot naming both
  with different values is refused (`adapter-conflict`), as is a model slot
  whose adapter disagrees with its provider entry.
- **Fallbacks** may be strings or objects and are normalised to objects
  (`{"model": "name"}` for a bare string). Fallback *selection* is not
  implemented yet: the configured model is used, and the list is carried
  for a later failover picker.
- **`tiers` / `tier`** are accepted (list or single) and normalised, with
  order preserved. Tier-based selection is not implemented; presence is
  never a load failure.
- **`relays` / `bridge`** are opaque: kept verbatim, never parsed.
- **`health`** and **`memory`** are optional; absent keeps the previous
  behaviour (contract private namespace, 20 turns, no health block).
- **`credential_ref`** accepts both spellings and normalises on read:
  `env:NAME`, `secret://NAME` (resolved into the environment by the secret
  store before start, so the runtime only reads an env name), `file:/path`,
  `derived:NAME` (named but not implemented: refuses at resolution), and
  the `{kind, name|path}` object (a dict without `kind` is read as env when
  it has a name, file when it has a path). Any plaintext secret value
  anywhere in the document is refused (`inline-secret-refused`) with the
  dotted path, never the value.

Field notes:

- `agent.role` — required; the role this process runs as.
- `providers.<id>` — a registry entry. `adapter` (or `kind`) must be a
  supported adapter (currently `openai-compatible`); `base_url` is
  required. A new provider is a new entry, not a code change, as long as
  its adapter is supported.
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
| `registry-missing` | no config file at `HELIX_PROVIDER_REGISTRY` / `HELIX_CONFIG` / default path |
| `registry-invalid` | unreadable JSON, wrong object shape, bad version or bad limit value |
| `role-missing` | `agent.role` absent and no single served role to select |
| `role-not-served` | the document names a role this runtime does not serve |
| `adapter-conflict` | a slot names `adapter` and `kind` differently |
| `inline-secret-refused` | a plaintext secret value appears in the document |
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

## Open questions for Bino/OMO

1. **The contract document itself.** `agent-os/contracts/provider-registry.md`
   at `e01d7a0` is not in this repo or on this machine. The field rules
   above came from Bino's summary; a copy in `Shared/Transfers` would let
   helix-agent diff field-for-field instead of by description.
2. **Layer key names.** `shipped_defaults`/`defaults`, `account`, `tenant`,
   `roles`/`scopes` are this runtime's reading of the merge order. If the
   published keys differ, that is one rename in `config_registry.py`.
3. **Fallback and tier semantics.** Accepted and normalised, but no
   failover picker or tier promotion is implemented; say the word if the
   contract expects runtime selection rather than pass-through.
4. **`health` consumer.** Accepted and exposed, but nothing in helix-agent
   acts on it yet (no probing loop); if OMO expects the runtime to probe,
   that is a new slice.
