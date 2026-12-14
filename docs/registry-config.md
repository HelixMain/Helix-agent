# Provider registry config (helix-agent)

Role, provider, model, limits and memory settings for helix-agent come
from one layered JSON document, found at `HELIX_PROVIDER_REGISTRY` (wins),
else `HELIX_CONFIG`, else `<state dir>/registry.json`. No secret values live
in it — only references.

**Status: read against the canonical document, not a description of it.**
Both files were read on 2025-12-14 from
`Shared/Transfers/helix-agent-contracts/provider-registry.md` and
`provider-registry.schema.json` (`helix.provider-registry/1`), and the loader
was changed where it diverged (see "Divergences found and fixed" below).
The schema is the authority for key names; the prose is not.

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

### Canonical document (`helix.provider-registry/1`)

A document carrying `"schema": "helix.provider-registry/1"` is read as the
canonical shape and bypasses the local layer keys:

```json
{
  "schema": "helix.provider-registry/1",
  "tenant": "acme",
  "providers": {
    "llm": {
      "adapter": "openai-compatible",
      "base_url": "https://api.deepseek.com/v1",
      "model": "deepseek-chat",
      "tiers": {"flash": "deepseek-chat", "pro": "deepseek-reasoner"},
      "tier": "flash",
      "fallback": ["deepseek-reasoner", {"model": "deepseek-chat", "enabled": false}],
      "credential_ref": "env:LLM_API_KEY",
      "enabled": true,
      "capabilities": ["llm.chat"],
      "max_output_tokens": 8192,
      "timeout_sec": 60,
      "health": {"path": "/models", "expect_status": 200}
    }
  },
  "scopes": {"sales": {"llm": {"adapter": "openai-compatible"}}},
  "subscriptions": [{"id": "sub-1", "credential_ref": "env:SUB_KEY"}],
  "memory": {"scope": "private", "namespace": "acme", "retention": "ttl:2h"}
}
```

In the canonical shape this runtime:

- reads its model from the **`llm` slot** (`providers.llm`, overridden by
  the last aspect scope that names `llm`);
- **fails closed on unknown fields** at every level (`unknown-field`),
  because an ignored `enabled: false` or `memory.scope` is a bill or a leak;
- refuses a `schema` it does not speak (`schema-mismatch`);
- refuses a role outside the canonical closed table (`role-unknown`, a typo
  like `speach_tts`), but **carries** a known role this runtime does not
  serve (`image`, `telephony`, …) because the account file is shared. Only
  selection refuses those (`role-not-served`);
- resolves `tier` through `tiers` (declared order is promotion order); a
  tier the slot does not declare is `model-missing`, never a silent default;
- normalises fallbacks (string or object, with `enabled`, `capabilities`,
  `tier`) and keeps declared order;
- reads the per-slot `health` block, defaulting to `GET {base_url}/models`
  with a bearer token;
- accepts `subscriptions` (validated, carried, never selected here).

### Divergences found and fixed (2025-12-14)

| Canonical | helix-agent before | Now |
| --- | --- | --- |
| `schema` const id, required | not read at all | validated (`schema-mismatch`) |
| unknown fields refused at every level | ignored | `unknown-field` |
| slots at `providers.<role>` | `providers.<id>` + `model.provider` | canonical slot read; local shape still read |
| `tiers` is an object mapping | list/string only | object mapping, order kept, `tier` resolved |
| `fallback` (singular) | `fallbacks` only | both accepted |
| `retention` is `keep|session|ttl:N[smhd]` | `retention_turns` only | both; string parsed |
| `scopes` is `{aspect: {role: slot}}` | `{role: slot}` (local role layer) | canonical shape read as aspects, local shape unchanged |
| `tenant` is a string id | also used as a layer name | string id read as id; a dict is a layer |
| `derived` object uses `id` | `name` only | both |
| `secret://…` is a store lookup | mapped to an env var name | carried as `kind: "secret"`, refused at resolution by name (no store client) |
| `memory.scope` + `namespace` required | optional with defaults | required in a canonical document |
| `subscriptions` | ignored | validated and carried |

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

## Selection and failover (implemented)

`provider_select.py` implements the contract's selection algorithm over one
normalised slot, and `agent.chat_completion` uses it for every model call:

1. The **primary** candidate (the slot's `model`/`tier`).
2. The remaining **tiers in declared order** — `tiers` is a JSON object, so
   declaration order is promotion order.
3. The **fallbacks in declared order** (a string is a model on the same
   adapter; an object may set `enabled`, `capabilities`, `tier`).

A candidate is skipped when it is disabled (`disabled`), or when a capability
was requested and it declares capabilities without it
(`capability_missing`; `[]` serves nothing). A model named twice appears
once. When nothing qualifies the refusal is
`PORT_UNSUPPORTED_CAPABILITY` (a capability was asked for) or
`PORT_PROVIDER_ERROR`, naming the role and listing why each candidate was
skipped.

Failover follows the **code, never the message**. Only
`PORT_RATE_LIMITED`, `PORT_TIMEOUT` and `PORT_PROVIDER_ERROR` move to the
next candidate; `PORT_AUTH_FAILED` and `PORT_INVALID_INPUT` stop at once,
because bad credentials or bad input do not improve on another model. HTTP
status maps as 401/403 → `PORT_AUTH_FAILED`, 429 → `PORT_RATE_LIMITED`,
408 → `PORT_TIMEOUT`, other 4xx → `PORT_INVALID_INPUT`, 5xx → 
`PORT_PROVIDER_ERROR`.

`max_output_tokens` is a cap, not a demand: a caller asking for more gets the
cap (`_cap_tokens`), because a truncated long answer beats a failed short one.

### Capabilities are checked at the reply too

A declaration is a claim, so the reply is checked against it
(`provider_select.verify_reply`). `llm.chat` means a reply must carry text or
a tool call; `llm.json` means the text must parse as JSON. A provider that was
selected and then answers with silence, or with prose where JSON was promised,
is a `capability_not_honoured` skip and the next candidate is tried; if none
honours it the refusal is `PORT_UNSUPPORTED_CAPABILITY` naming the reason. A
capability this runtime cannot check is `capability_unverifiable` and is
refused rather than trusted. `chat_completion` asks for `llm.chat` by default;
a caller wanting structured output asks for `llm.json`.

The refusal code stays truthful: asking for a capability and then failing
every attempt on timeouts reports `PORT_PROVIDER_ERROR`, because a capability
is not what blocked the call.

## Health probes (implemented)

`agent.py --health` probes every slot (or `--role llm`) through the same
selection and retry policy the model call uses, reporting `ok` / `fail` /
`skip` per slot. A skip is never a pass: it means the probe was not
contacted (no credential, a local adapter, a role another runtime serves).
The report separates `ok` ("nothing failed") from `complete` ("everything was
checked"), so a deployment of skips cannot read as verified. Exit `0`
verified, `1` failed, `3` not verified. See `docs/runtime-contract.md`.

## Subscriptions: read, validated, not billed

A canonical document may carry `subscriptions` (`id`, `label`, `price_usd`,
`credential_ref`, `enabled`). This runtime **reads and validates** them, so a
dashboard payload round-trips and a malformed entry is refused
(`registry-invalid`, or `unknown-field` for a field nobody knows), and so an
operator can inspect what a tenant is meant to have.

Billing and selection are **out of scope here, deliberately**:

| In scope | Out of scope |
| --- | --- |
| Parse and validate each subscription | Charging, metering, invoicing |
| Carry `enabled` and normalise `credential_ref` | Deciding a provider by plan or price |
| Refuse a malformed or unknown field | Treating a subscription as a provider or fallback |

The reason is not laziness: this runtime never sees an invoice and cannot
check a price or a quota, so a billing decision here would be a guess with
someone's money. Provider choice comes from the slot and nowhere else. Two
tests hold that line — `test_a_subscription_never_influences_provider_selection`
and `test_subscriptions_are_read_without_becoming_a_fallback` — so a future
change that quietly makes a plan select a provider has to change this table
and the contract with it.

If billing ever belongs here, the missing pieces are a quota source, a price
the runtime can verify, and a contract field saying which subscription a
request is charged to.
