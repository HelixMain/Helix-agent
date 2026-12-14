# helix-agent runtime contract

What OpenBot/OMO provisioning must emit for helix-agent to run.
Names only — never put secret values in docs, logs, or tickets.
Defaults below are the public code defaults in `agent.py`.

## Required identity (one of each pair)

| Name | Format | Notes |
|---|---|---|
| `HELIX_NSEC_HEX` (primary) or `NIPAE_NSEC` (fallback) | hex secret, or bech32 `nsec1…` for the fallback | Agent signing key. Invalid bech32 fails closed at import. |
| `HELIX_PUBKEY_HEX` (primary) or `NIPAE_OWNER` (fallback) | 64-char hex pubkey, or bech32 `npub1…` for the fallback | Agent pubkey. Fallback is used only when the primary is unset, and only if the emitted owner **is** the agent identity (see Mismatches). |

## Card and memory namespace

- `HELIX_CARD` — path to a JSON business card or `CARD.md`
  (frontmatter `format: business-card/0.1|0.2`). Default `""` = no card.
  An invalid card at this path fails startup (fail-closed).
- `HELIX_CARD_ID` — bare card id. Resolution order:
  `HELIX_CARD_ID` env → card `card_id`/`id` → card identity
  `card_id`/`id` → placeholder `helix-agent`.
- Memory namespace (OMO contract d04ecb3): `mem/card/<card_id>` for all channels; conversation slug written by this agent:
`mem/card/<card_id>/conversations/<sender_pubkey>` (built segment-wise
with minipae `build_slug("card", card_id, "conversations", sender)`).
Value JSON: `{v, namespace: "card/<card_id>", sender, turns: [{role, content}]}`.
- `HELIX_MEMORY_NAMESPACE` — escape-hatch override only. Default unset =
  contract value above. If set, it is passed as the `build_slug`
  namespace argument (value without any `mem/` prefix).
- `HELIX_MEMORY` — `1` (default) persisted minipae memory on;
  `0`/`false`/`no` disables it (RAM-only fallback).
- `HELIX_MEMORY_RELAYS` (primary) or `NIPAE_RELAYS` (fallback) —
  comma-separated minipae memory relays. Default unset = minipae
  client defaults. This is **not** the DM relay (see `HELIX_RELAY_WS`).

## Optional runtime env (all read at import; defaults shown)

| Name | Default | Meaning |
|---|---|---|
| `HELIX_LOG_PATH` | `/opt/ares/ares_logs/helix-agent.log` | Log file; falls back to stderr if the directory is unwritable. |
| `HELIX_RELAY_WS` | `wss://omokoda.duckdns.org:3443/relay` | Nostr DM relay websocket. |
| `HELIX_NPUB` | derived from pubkey, else `?` | Display-only, logged at startup. |
| `HELIX_CALL_SIGNAL_KINDS` | `""` (kind 1059 always included) | Extra dedicated call-signalling kinds, comma-separated. Gift-wrap signalling is classified by inner JSON after decrypt. |
| `HELIX_DEDUP_PATH` | `<log directory>/helix-dedup.json` | Persisted seen-ID store (below). |
| `HELIX_DEDUP_TTL_SEC` | `3600` | Dedup entry lifetime, seconds. |
| `HELIX_DEDUP_MAX_EVENTS` | `1000` | Max persisted/in-memory dedup entries (oldest evicted). |
| `HELIX_EVENT_MAX_AGE_SEC` | `3600` | Drop events older than this (also the initial subscription window). |
| `HELIX_EVENT_FUTURE_SKEW_SEC` | `300` | Drop events more than this far in the future. |
| `HELIX_MAX_INFLIGHT_EVENTS` | `8` | Max concurrent event handlers; receive loop backpressures beyond this. |
| `HELIX_MAX_RECONNECTS` | `10` | Consecutive failed/short sessions before giving up with an ALERT log. |
| `HELIX_AUTH_REJECT_LIMIT` | `3` | Relay AUTH rejections before stopping with an ALERT log and exit 1. |
| `HELIX_RECONNECT_BACKOFF_SEC` | `5` | Initial reconnect backoff, seconds. |
| `HELIX_RECONNECT_BACKOFF_MAX_SEC` | `120` | Reconnect backoff cap, seconds. |
| `HELIX_TASK_MAX_SECONDS` | `300` | Per-task wall-clock cap (DM event, ACP prompt). The task stops with a receipt. |
| `HELIX_TASK_MAX_STEPS` | `12` | Per-task agent-action (model/tool step) cap. An ACP session's steps accumulate across its prompts. |
| `HELIX_RECEIPTS_PATH` | `<state dir>/receipts.jsonl` | Append-only task receipt log (owner-only, mode 0600). |
| `HELIX_STATE_DIR` | `<log directory>/helix-state` | Directory for receipts and on-disk task/session state. |
| `HELIX_APPROVAL_TTL_SEC` | `300` | Lifetime of an issued approval token, seconds. |
| `HELIX_APPROVAL_STORE` | `<state dir>/used-approvals.json` | Consumed approval-token digests (single use across restarts). |
| `HELIX_HISTORY` | `1` | Local durable conversation journal on/off (`0`/`false`/`no` disables). |
| `HELIX_HISTORY_PATH` | `<state dir>/history.jsonl` | Append-only local conversation journal (owner-only). |
| `HELIX_HISTORY_MAX_BYTES` | `2000000` | Journal size that triggers compaction. |
| `HELIX_HISTORY_MAX_TURNS_PER_CONVERSATION` | `200` | Turns kept per conversation on compaction. |
| `HELIX_SID_ID` | card identity `sid_id`/`sid`/`id`, else empty | Optional SID certificate id (`sid_…`) mixed into the identity hash. OMO omits it when the card declares none; an omitted or empty value reads as `""`. |
| `HELIX_TOOLS_CONFIG` | `<state dir>/tools.json` | Tool/skill/MCP declarations (see Tool permissions). Missing file = nothing declared = nothing may run. |
| `HELIX_TOOL_ALLOWLIST` | unset | Comma-separated per-agent allow-list; overrides the config `allow` list. Unset with no config list = every tool refused (`missing-allowlist`). |
| `HELIX_LIFECYCLE` | `1` | Lifecycle event log on/off (`0`/`false`/`no` disables). |
| `HELIX_LIFECYCLE_PATH` | `<state dir>/lifecycle.jsonl` | Append-only lifecycle event log (owner-only) a supervisor reads as a file. |
| `HELIX_LIFECYCLE_MAX_EVENTS` | `2000` | Events kept; older ones are dropped on compaction. |
| `HELIX_PROVIDER_REGISTRY` | unset | Provider registry document path; wins over `HELIX_CONFIG` when both are set. |
| `HELIX_CONFIG` | `<state dir>/registry.json` | Provider registry document (alias path): role, providers, model, limits, memory scope/retention. Re-read when the file changes. |
| `HELIX_SERVED_ROLES` | unset | Extra roles this runtime serves (comma separated) on top of `helix-agent`; a document naming any other role is refused at load. |
| `HELIX_APPROVALS_FILE` | `<state dir>/approvals.json` | Owner-issued tool approvals `{tool_name: token}` for the model tool-call loop. Tokens come from `agent.approve_action`; the inbox must not be writable by this process (see below). |
| `HELIX_APPROVALS_ALLOW_SAME_UID` | unset | `1` accepts a same-uid writable approvals inbox. Documented weaker mode: the agent could then mint its own token. |
| `HELIX_TOOL_HISTORY_DIR` | `<state dir>/tool-history` | Per-task tool-call history (`<task id>.jsonl`, owner-only). See Tool execution history below. |
| `HELIX_TOOL_RETRIES` | `1` | Extra attempts for a transient fault on a non-consequential tool, clamped 0..3. Invalid values fall back to 1. |

Model/provider and memory settings are **not** code constants any more:
they come from the provider registry document read via `HELIX_CONFIG`
(see `docs/registry-config.md` and the registry section below). There is
no hardcoded fallback provider — a missing or broken registry is a named
refusal (`registry-missing`, `role-missing`, `model-missing`,
`credential-unresolved`, …).

## Execution limits and receipts

- A *task* is one DM event or one ACP session. ACP steps accumulate across
  the session's prompts, so `HELIX_TASK_MAX_STEPS` bounds the whole
  session, not one message.
- Time is checked before every step and bounds the model await
  (`asyncio.wait_for` with the remaining budget); a task already out of
  time cannot buy another action.
- Every task stop writes exactly one receipt line to `HELIX_RECEIPTS_PATH`,
  including cap stops. Status values: `completed`, `time_cap`,
  `step_cap`, `cancelled`, `error`, `interrupted`.
- A cap stop is user-visible, not silent: the DM gets a plain reply and
  the ACP turn ends with `stopReason: "refusal"` plus an agent text chunk.
  Logs carry an `ALERT` line with the task id (a hash) and the cap.
- Receipt fields: version, receipt type, task id (SHA-256 prefix, never
  the raw event/session id), transport, conversation slug, identity hash,
  status, short detail, steps used/cap, elapsed seconds/cap, start/end
  wall timestamps. Never message bodies, prompts, credentials or model
  output. File is created mode 0600; append failures log and degrade,
  they do not crash the chat path.

## Human approval gates

- Declared consequential actions (code list, `CONSEQUENTIAL_ACTIONS`):
  `send_message`, `payment`, `purchase`, `transfer_funds`, `delete_data`,
  `publish`, `post_public`, `change_permissions`. Harmless actions run
  without a token; env cannot shrink the list.
- `agent.approve_action(action, params, ttl)` mints a token:
  `appr1.<expiry>.<mac>` where `mac` is HMAC-SHA256 over action, a SHA-256
  of the canonical JSON params, and the expiry, keyed by the agent
  identity secret. Tokens are bound to the exact action and params.
- `agent.run_guarded_action(...)` is the enforcement point for tool and
  outbound-action handlers: it refuses a missing, malformed, expired,
  mismatched or already-used token before the handler runs, logs
  `APPROVAL REFUSED action=<name> reason=<code>` at ERROR, and appends an
  `approval` audit record (decision + params digest only, never params or
  bodies) to `HELIX_RECEIPTS_PATH`.
- Tokens are single use; consumed digests persist in `HELIX_APPROVAL_STORE`
  so a restart cannot replay an old approval.
- The approvals inbox (`HELIX_APPROVALS_FILE`) is refused, not read, when
  this process could write it: group/world-writable files and any file
  owned by this uid are untrusted (`agent.approvals_inbox_status` returns
  the reason), because an operator-written file the agent can also write is
  an approval bypass. A refusal logs `ALERT`, writes an `approval-inbox`
  receipt with a path hash (never the path) and yields no tokens, so the
  consequential tool then refuses normally. `HELIX_APPROVALS_ALLOW_SAME_UID=1`
  accepts the exposure explicitly for single-uid deployments and logs a
  warning that the gate is weaker.
- If no identity secret is configured, approvals cannot be issued and every
  consequential action is refused (`not-configured`), fail-closed.

## On-disk state (interruption, resumption)

- `HELIX_STATE_DIR`, default `<log directory>/helix-state`, holds
  `receipts.jsonl`, `used-approvals.json` and `sessions/<id>.json`.
- An ACP session file records: session id, cwd, created timestamp,
  status (`active` / `running` / `interrupted`), steps used so far, and
  the ordered turns. It is written before each model call (status
  `running`, user turn included) and after the reply. A process that
  dies mid-task leaves `running` on disk; `session/load` marks it
  `interrupted`, replays the turns, and continues from the same context.
  Files are mode 0600 and replaced atomically.
- Step counts persist with the session, so a resumed session cannot reset
  its `HELIX_TASK_MAX_STEPS` budget.

## Durable conversation history

- Two layers, both per-sender under the same namespace:
  1. minipae card-namespace store `mem/card/<card_id>/conversations/<sender>`
     — the shared source of truth other doors (voice) read.
  2. local journal `HELIX_HISTORY_PATH` — helix-agent's recovery copy.
- The journal is append-only JSONL with one record per turn:
  `{v, seq, ts, conversation, role, content}`; `seq` gives strict order
  inside a conversation, so a replay after restart is identical to the
  original order. Files are mode 0600, replaced atomically on compaction.
- Recovery order in `get_context`: minipae first when reachable (and the
  journal is seeded from it once, so voice-written turns become durable
  locally too); otherwise journal in `seq` order; RAM deque last. A
  restart with minipae down still recalls the thread instead of starting
  empty.
- Bounded: compaction keeps the newest
  `HELIX_HISTORY_MAX_TURNS_PER_CONVERSATION` turns per conversation and
  trims oldest records until the file fits `HELIX_HISTORY_MAX_BYTES`.
  Triggered on turn count or size, whichever comes first.

## Identity continuity

- One descriptor, one function: `agent.identity_fingerprint()` returns
  `{sid_id, card_acting_hash, memory_namespace, agent_pubkey, identity_hash}`.
  `identity_hash` is SHA-256 over the JSON of the first four fields; the
  transport is reported separately and never hashed.
- Inputs: `HELIX_SID_ID` (or card identity `sid_id`/`sid`/`id`), the card's
  declared `acting_hash` (or a SHA-256 of the loaded acting layer when the
  card carries none), the `mem/card/<card_id>` namespace resolved as
  above, and the agent pubkey. Changing any of them changes the hash;
  changing the door (DM vs ACP) or the process does not.
- Both doors call the same function: DM task receipts, phone/video
  call-signal receipts and ACP task receipts carry the same
  `identity_hash` for the same config; a test compares all three for one
  process, and a transport difference (`nostr-dm`, `call-signal`, `acp`)
  never changes the hash. A change to the SID id or the card's acting
  layer does change it, while a provenance/appendix edit does not
  (`acting_hash` semantics). The
  read-only ops surface is `python agent.py --identity`, which prints the
  descriptor as JSON (no transport, no keys required beyond what is set).
- OMO/SID contract confirmed (Helixmain, OMO `ee3e8ac`,
  `agent-os/contracts/session-context.md`): `HELIX_SID_ID` is the
  canonical and only name, emitted verbatim (`sid_…`) and *omitted*
  rather than written empty when the card declares no SID; `HELIX_CARD_ID`
  is the bare card id; `acting_hash` (not `hash`, which covers
  provenance/changelog/appendix) is the value mixed into the identity
  fingerprint and is read from the verified card, with no env copy.
  helix-agent matches this: an absent `HELIX_SID_ID` reads as `""`
  (test `test_omitted_sid_id_is_empty_not_a_placeholder`), and
  `card_acting_hash()` prefers the card's `acting_hash`.

## Model selection and the provider registry

- One layered document (`HELIX_PROVIDER_REGISTRY`, else `HELIX_CONFIG`,
  else `<state dir>/registry.json`) is merged shipped defaults < account <
  tenant < per-aspect-role scope, then names the role, the provider entry,
  the model id, the request limits and a credential *reference* (env name
  or file path). Field shapes, aliases and the named-refusal table live in
  `docs/registry-config.md`.
- `agent.call_llm` reads it per call: provider id + model id go into the
  request, `limits.max_output_tokens`/`timeout_sec` bound the payload and
  the HTTP timeout, and the credential is resolved from its reference at
  call time. Nothing about the provider is hardcoded.
- Swap without a code edit: editing `model.provider`/`model.model` in the
  document changes the backend and the reply, while CARD, permissions,
  memory namespace and `identity_hash` stay the same.
- Fail-closed: a missing document, missing role, unknown provider id or
  kind, missing model id, or unresolvable credential raises a named
  `RegistryError`; no provider call is made and no fallback provider is
  used. The DM door refuses to start (exit 2), the ACP door refuses the
  prompt, and a chat gets a plain `Configuration error (<code>)` reply
  plus a task receipt with status `config_error`.

## Memory configuration (scope, namespace, retention)

- When the registry document has a `memory` section it drives the
  conversation store: `scope` (`private` default | `public`),
  `namespace` (default private `card/<card_id>`, default public
  `public`), and `retention_turns` (turns kept per conversation, default
  20, bounded like `HELIX_HISTORY_MAX_TURNS_PER_CONVERSATION`).
- The slug is built segment-wise from the resolved namespace:
  `mem/<namespace>/conversations/<sender_pubkey>`.
- A `public`-scope config reads only the public namespace, so private
  card-namespace engrams are unreachable from it (proven by a test that
  seeds a private engram and shows it is never requested). A scope and
  namespace that contradict each other are refused
  (`memory-scope-conflict`) rather than guessed at.
- Absent registry: the contract defaults apply (private card namespace,
  20 turns). Memory settings are read at import, so a memory change is a
  restart; model settings are not.

## Agent-to-agent messaging

- Wire: an ordinary kind-4 DM (NIP-44, sole `p` tag = recipient), so the
  peer needs no extra subscription. The decrypted payload is
  `{v: 1, type: "helix.agent_message", conversation: "a2a-<16 hex>", text}`.
- `conversation` is `agent_messaging.conversation_id(pubkey_a, pubkey_b)`:
  SHA-256 over the two pubkeys sorted, so both ends name the same thread
  without negotiating one.
- Receipt path verifies the sender, not just the payload: event id
  recomputes, the signature verifies against the event's own pubkey, the
  recipient tag must include us, and the envelope's conversation must be
  the pair's own (a third agent cannot name someone else's thread).
  Refusal reasons are fixed words: `not-dm`, `wrong-recipient`,
  `bad-signature`, `not-allowed`, `undecryptable`, `not-agent-message`,
  `conversation-mismatch`.
- Inbound agent messages ride the existing DM handler, so the same dedup
  store, bounded dispatch and task receipts apply; there is no second
  queue. `agent_messaging.receive_agent_message` is the standalone
  verifier for a door that receives raw events.
- The thread lives in the durable journal (`HELIX_HISTORY_PATH`) under the
  `a2a-…` conversation id, so a restarted process replays it in order
  with `agent_messaging.conversation_context`. Agent threads are kept out
  of the person-facing conversation history.

## Tool permissions, skills and MCP

- One registry (`toolbelt.load_registry`) reads
  `HELIX_TOOLS_CONFIG`, so a skill or an MCP server is registered by
  editing JSON, never code:

  ```json
  {"v": 1,
   "allow": ["echo", "files.read_text"],
   "tools": {"echo": {"kind": "builtin", "description": "Echo text back"}},
   "skills": [{"name": "greeting", "tools": ["echo"]}],
   "mcp_servers": [{"name": "files", "transport": "stdio",
                    "command": ["python3", "/path/server.py"],
                    "tools": [{"name": "read_text"}]}]}
  ```

- Every declared tool carries a JSON-Schema-shaped `parameters` object
  (alias `inputSchema`). Arguments are validated in the gatekeeper before
  an approval token is spent and before any handler or MCP call, so a
  valid tool called with a hostile argument is refused. An MCP tool may
  omit `parameters`; its schema is then fetched once from the server's
  `tools/list` (cached). Reasons: `invalid-arguments` (with a path-only
  detail such as `args.text: expected string`), `no-schema` (nothing
  declared and the server offers none), `unsupported-schema` (the schema
  uses a keyword this validator will not guess at, e.g. `$ref` or
  `patternProperties`). Only tools with a schema are advertised to the
  model.
- Deny by default. Refusal reasons: `not-registered` (undeclared),
  `missing-allowlist` (no list configured anywhere), `not-allowed`
  (declared but outside the list), `no-handler` (declared builtin with no
  handler), `no-transport` (MCP server with no command),
  `approval-<reason>` (consequential tool without a valid token),
  `error:<Type>` (the tool raised).
- Every decision writes a `tool` receipt to `HELIX_RECEIPTS_PATH`:
  `{v, receipt: "tool", tool, source, decision: refused|executed|error,
  reason, params_digest}` — tool name and reason, a digest of the
  arguments, never argument values or output. Refusals also log
  `TOOL REFUSED tool=… reason=…` at ERROR.
- A skill whose listed tools are not declared is recorded with
  `invalid: "unknown-tool:<names>"` and grants nothing.
- MCP tools are named `<server>.<tool>` and run over the transport the
  server declares: `"transport": "stdio"` with `command`, or
  `"transport": "http"` with `url`. Both speak JSON-RPC 2.0
  `initialize` / `notifications/initialized` / `tools/list` /
  `tools/call` (MCP revision `2024-11-05`); only those calls are
  implemented (no sampling, resources or prompts).
- The HTTP transport accepts an `application/json` reply or a
  `text/event-stream` whose `data:` frames carry the JSON-RPC message.
  Credentials come from `auth_ref` (`{"kind": "env"|"file", ...}`), never
  inline; a declared `timeout_sec` bounds each request.
- A dropped stream is resumed, not truncated: the client records the last
  SSE `id:` and re-POSTs the same request with `Last-Event-ID`, up to
  `McpHttpClient.MAX_RESUMES` (2) attempts. One resumed call is one
  receipt. If the stream still has not produced the reply, the refusal is
  `mcp-stream-truncated`; a stream that ends before any event with no
  reply is `mcp-unreachable` (or `mcp-timeout` when the cause was a
  timeout).
- Transport failures are named refusals with a receipt, never an empty
  result: `mcp-unreachable`, `mcp-timeout`, `mcp-content-type`,
  `mcp-malformed-event`, `mcp-http-status`, `mcp-unknown-reply`,
  `mcp-auth-unresolved`, plus the declared-config problems
  `mcp-http-without-url:<server>` and `unsupported-mcp-transport:<server>`.
- An HTTP server declared without a `url` is a config problem and calls
  refuse `no-transport`; stdio behaviour is unchanged.
- Consequential tools are those in `CONSEQUENTIAL_ACTIONS` or declared
  `"consequential": true`; they need an approval token from
  `agent.approve_action`, exactly like outbound actions.
- The model path can call tools: one turn loop (`agent.run_agent_turn`)
  posts the allow-listed tools as OpenAI-style function specs, executes
  each returned tool call through this same registry (allow-list,
  approval gate, receipt), appends the result or named refusal as a
  `role: "tool"` message, and asks again. Only allow-listed tools are
  advertised, so the model is never offered a capability the gatekeeper
  would refuse; an undeclared call is refused with a receipt
  (`not-registered`) and the model is told, not silently executed.
- Both the model call and each tool call spend one step from the task
  budget, so `HELIX_TASK_MAX_STEPS` bounds a runaway tool loop; approval
  tokens for the loop come from `HELIX_APPROVALS_FILE` (owner-issued,
  single use), and the task receipt still records how the turn stopped.

## Lifecycle events

- `lifecycle.emit(event, agent=…)` appends
  `{v, seq, ts, event, agent, pid, reason}` to
  `HELIX_LIFECYCLE_PATH`. Events: `created` (first run only),
  `started`, `stopped`, `suspended`, `resumed`; records hold identity,
  counters and a short reason only, never content.
- DM door: `created` then `started` at boot; `suspended` when a relay
  session fails before reaching `HELIX_MAX_RECONNECTS`; `resumed` when a
  session subscribes again; `stopped` on clean exit, `SIGTERM` or
  `SIGINT` (reason `signal:<NAME>`). ACP door: `started`/`stopped` with
  reason `acp-door`/`acp-exit`.
- `suspended`/`resumed`/`stopped` are idempotent: repeating the same
  transition does not duplicate a record, so a retry loop cannot flood
  the log.
- Supervisor side needs no connection to the agent:
  `lifecycle.status()` returns `{status, event, seq, ts, agent}` with
  `status` in `created|running|suspended|stopped|unknown`, and
  `lifecycle.read_events(since_seq=…)` reads it incrementally. The file
  is bounded by `HELIX_LIFECYCLE_MAX_EVENTS` (newest kept), mode 0600.

## Dedup store

Two buckets, because one store was being written by unauthenticated input:

| Bucket | Who writes it | Persisted | Can it evict the other? |
| --- | --- | --- | --- |
| `_seen_event_ids` | a verified event only (`_mark_event_authenticated`) | yes, hashed ids + timestamps | yes, bounded to `DEDUP_MAX_EVENTS` |
| `_unverified_ids` | any event seen, before verification | **never** | no |

`_is_duplicate_event` is the cheap replay check and records only into the
in-memory bucket, so forged traffic cannot evict a verified id or touch the
file. An id is promoted into the persisted guard after the signature check
(kind 4) or seal check (gift-wrap) has passed, and after a call signal has been
verified — never before.

Before Wave 7 the single store was written ahead of verification, which let a
stranger with relay write access fill it with garbage, evict genuine ids and
have a replayed authentic event processed twice. Reproduced, then fixed:
`tests/test_dedup_trust.py`.

### Dedup file format

- File: `HELIX_DEDUP_PATH`, default beside the log file
  (`HELIX_LOG_PATH` directory + `/helix-dedup.json`).
- Format: JSON object `{sha256(event_id): wall_timestamp}` — hashed
  IDs only, never raw event IDs or message bodies. Written atomically
  (tmp file + replace), bounded by `HELIX_DEDUP_TTL_SEC` /
  `HELIX_DEDUP_MAX_EVENTS`, reloaded at import. Save failures log a
  warning and fall back to in-memory dedup.

## Fail-closed behaviour

- Missing identity (both primary and fallback unset): agent refuses to
  run — `main`/`run_agent` raise via `_require_keys`, process exits.
  Malformed hex/bech32 identity fails at import/startup.
- Invalid `HELIX_CARD` content: startup fails (card load raises).
- Event signature/id verification failure (kind-4 DM, gift-wrap outer
  or seal, dedicated call-signalling kinds): event dropped, no reply,
  nothing stored, no DM body logged (sender prefix + lengths only).
- Stale/future/missing-`created_at` events and duplicate event IDs
  (in-process or persisted within TTL): dropped silently except an
  ID-only log line.
- Relay NIP-42 AUTH rejection (upfront or mid-session): session raises
  `AuthRejectedError`; after `HELIX_AUTH_REJECT_LIMIT` rejections the
  agent stops, logs `ALERT`, exits 1 instead of looping forever.
  Bounded generic reconnect failures likewise give up with `ALERT`
  after `HELIX_MAX_RECONNECTS` (a session lasting >= 60s resets the count).
- Memory backend failure (minipae client unavailable or save fails):
  logged, chat continues on the RAM deque — persistence degrades,
  it does not crash the DM path. This is the one deliberate
  fail-open-to-RAM exception; provisioning should treat repeated
  memory warnings as a relay/config fault.

### One reason per report

A code path that can end for two different reasons must say which one it was,
or the log becomes a rumour. Two cases fixed here and worth remembering:

- A model call that asked for `llm.chat` and then failed every attempt on
  timeouts used to report `PORT_UNSUPPORTED_CAPABILITY`. It now reports
  `PORT_PROVIDER_ERROR`, and says "capability" only when a capability is what
  blocked the call.
- Health keeps `ok` ("nothing failed") apart from `complete` ("everything was
  checked"), so a run of skips cannot read as a verified deployment.

The rule when adding a refusal or a summary: name the cause a reader can act on,
and never let a green word cover two different situations.

## Execution sandbox (filesystem and network)

Tools run **in-process**, but a tool that declares runtime access is confined
before its handler runs. The policy lives in the same `tools.json` that
declares tools, so no code edit is needed:

```json
{
  "sandbox": {
    "fs_roots": ["/var/lib/helix-agent/workspace"],
    "network": {"default": "deny", "allow": ["127.0.0.1:8080"]}
  }
}
```

A tool opts into confinement by declaring what it touches:

```json
"files.read_text": {"filesystem": {"access": "read", "paths": ["path"]}}
"net.probe":       {"network": {"host": "host", "port": "port"}}
```

Filesystem rules, checked after argument validation and **before** an approval
token is spent or a handler runs:

| Rule | Refusal code |
|---|---|
| no `sandbox` block for a tool that declares access | `sandbox-policy-missing` |
| policy is not an object, or a field is unusable | `sandbox-config-invalid:<field>` |
| path climbs with `..` (including `..\\` on POSIX) | `sandbox-path-traversal` |
| relative path with no root to anchor to | `sandbox-path-relative` |
| absolute path outside every root | `sandbox-path-outside-root` |
| literal path inside a root, realpath outside it (symlink) | `sandbox-path-symlink-escape` |

Network egress is deny-by-default and admits only an `host:port` on the
allow-list. A refused connection is a named code (`sandbox-egress-denied`,
`sandbox-egress-no-allowlist`, `sandbox-network-policy-missing`,
`sandbox-egress-invalid`), never a generic socket error, and the handler never
opens a socket. A policy change on disk takes effect on `registry.reload()`
without a restart.

Every sandbox refusal writes a receipt (tool, reason, argument digest), is
logged at ERROR, and is classified `refused`, so it is never retried.

**Honest limits.** This is in-process confinement, not an OS jail. It stops
argument-driven escapes through the tool gate. It does **not** stop a handler
that ignores its arguments and opens a hard-coded path, a subprocess started
by a handler (it inherits this process's filesystem and network rights), or a
malicious MCP server on the far side. There is no seccomp, chroot or container
boundary on this host.

## Alerts are log-only

`ALERT` lines are written with `log.error` and nothing else. No external
pager, webhook or chat transport is wired in; until an operator attaches a log
shipper, "we alerted" means the line is in the log. A configured alert sink
(`alerts.AlertSink`) accepts only named structured fields (task hash, reason
code, cap, tool name, count, timestamp). It **refuses** a DM body or any
free-text field (`body`, `text`, `content`, `prompt`, `reply`, a transcript, a
value long enough to carry text) as `alert-body-refused:free-text`, so an
alert can name *what* happened but never echo the model's or a user's words.

## OMO/OpenBot emitted names — mismatch list (for Bino to route)

Wired as fallbacks in helix-agent:

- `NIPAE_NSEC` — wired: bech32 `nsec1…` or hex accepted when
  `HELIX_NSEC_HEX` is unset. Provisioning may emit this instead.
- `NIPAE_OWNER` — wired **only** as pubkey fallback (`npub1…` or hex,
  used only when `HELIX_PUBKEY_HEX` is unset). **Open item:** if OMO's
  owner is a distinct business owner rather than the agent identity,
  this fallback must not be relied on — Bino to confirm semantics; a
  separate owner setting would be a new tranche.
- `NIPAE_RELAYS` — wired: fallback for `HELIX_MEMORY_RELAYS` (minipae
  memory relays only). It does **not** set the DM relay; that is
  `HELIX_RELAY_WS`. Bino to confirm OMO relays are memory relays.

Not read by helix-agent (mismatches to route):

- Namespace env: helix-agent does **not** read any `NIPAE_NAMESPACE`
  (or similar) variable. It resolves the contract namespace from
  `HELIX_CARD_ID` / card fields (bare card id, no `mem/` prefix).
  If OMO emits a full `mem/card/<id>` value under some env name,
  provisioning must translate it to `HELIX_CARD_ID=<bare id>` until
  Bino confirms the exact name/shape for a follow-up wiring.
- Model/provider env: no `HELIX_MODEL_*`/`OMNIROUTER_*` env vars are
  read. Provider, model and credential reference come from the registry
  document at `HELIX_CONFIG`; its assumed shape and the open questions
  (file location, schema ownership, shared provider registry, role
  vocabulary) are listed in `docs/registry-config.md` for Bino/OMO.
- SID/acting-hash questions are closed by OMO `ee3e8ac` (see Identity
  continuity); nothing is outstanding for provisioning there.

## Agent-to-agent messaging: live relay proof

`tests/test_relay_harness.py` covers the auth-required relay path against a
local socket. `tests/test_live_relay.py` covers the other half against a real
public relay: two identities, a signed kind-4 envelope built by
`agent_messaging.build_agent_message`, published, delivered over a websocket,
then verified, decrypted and opened by `receive_agent_message` exactly as the
DM door does it, and answered the same way back. It is skipped unless a relay
is named:

```
HELIX_LIVE_RELAY=wss://nos.lol python -m unittest discover -s tests -p "test_live_relay.py" -v
```

It reads each socket in a background task, because a relay drops a socket that
stops being read (found the hard way: a sequential read-and-ignore client gets
closed with 1000 mid-proof). `HELIX_LIVE_DEBUG=1` prints every frame.

### Relay attempts (2025-12-14)

| Relay | Result |
| --- | --- |
| `wss://nos.lol` | round trip complete (re-run twice, and independently by Bino) |
| `wss://relay.primal.net` | round trip complete |
| `wss://relay.snort.social` | round trip complete |
| `wss://nostr.wine` | refused writes: `restricted: sign up at https://nostr.wine …` |
| `wss://relay.nostr.band` | connection reset (`ConnectionResetError`; HTTPS also times out) |
| `wss://relay.damus.io` | TLS handshake fails from this box (`wrong version number`) |

The last three prove nothing about the message path: two are relay-side or
egress-side, and one wants a paid account.

### The relay list is deployment data

Decided with Bino, recorded here so nobody has to guess a default:

- **Production pair: `wss://nos.lol` primary, `wss://relay.primal.net`
  fallback.** Both completed a round trip, from this box and independently.
- `wss://relay.snort.social` is a documented **third option**, never a default.
- **`wss://nostr.wine` is not a default.** It requires a paid account, which is
  a user decision; a runtime must not inherit that cost silently.

Today the door reads one URL from `HELIX_RELAY_WS`. When a relay list becomes
configurable through the registry, it belongs in the slot's opaque `relays`
field and is **deployment data, not a code default**: no relay name should be
baked into a module, and a registry that names relays should have them used as
written, not merged with a built-in pair.

## Provider selection and health (Wave 6)

`provider_select.py` walks one slot: primary, then the declared tiers in
promotion order, then the fallbacks; disabled candidates are skipped
(`disabled`), as are candidates whose declared `capabilities` exclude the
requested one (`capability_missing`). A non-retryable port code stops at
once. `agent.chat_completion` uses this path, so a failing primary promotes
to the next tier before a fallback is touched.

`provider_health.py` probes through the same policy:

```
agent.py --health [--role ROLE] [--json]
```

Each slot is probed at its own `health` block (`path`, `method`,
`expect_status`, `auth`), defaulting to `GET {base_url}/models` with a bearer
token. `status` is `ok`, `fail` or `skip`; **skip is never a pass** (no
credential, a local adapter, a role this runtime does not serve, or an
adapter family it does not implement). Only a retryable code is retried, once.
The summary carries `ok` (nothing failed) and `complete` (every slot was
actually contacted), and the text form prints `NOT verified` whenever a slot
was skipped. Exit codes: `0` verified, `1` something failed, `3` nothing
failed but not verified.

### Tool health (same command)

`tool_health.py` adds the tool side to the same report, under `tools`:

- every declared tool is probed once (`builtin` from its declaration, `mcp`
  from one `initialize` + `tools/list` per server);
- `status` is `ok`, `fail` or `skip`. A skip is never a pass: a tool outside
  the allow-list, a missing allow-list, or an unresolved credential reference
  is `skip` with the reason named;
- a tool with no usable `inputSchema`, a server that does not advertise a
  declared tool, an unreachable server, a wrong content type, a malformed
  event or a timeout is `fail` with its code (`no-schema`, `not-advertised`,
  `mcp-unreachable`, `mcp-content-type`, `mcp-malformed-event`, `mcp-timeout`);
- a probe never executes a tool, so it needs no approval token and writes no
  tool receipt. Readiness is a claim about the declaration and the
  connection, not about whether a consequential call would be approved;
- a tool a server advertises but this runtime does not declare is not
  reported at all: calling it would be `not-registered`, so listing it as
  ready would overstate the gated surface.

The top-level `ok` and `complete` are the AND of both sides, so a healthy
model cannot hide a broken toolbelt.

### Tool execution history and retries

Every tool attempt made for a task is appended to that task's own history
file, `<state dir>/tool-history/<task id>.jsonl` (0600, one JSON line per
attempt), and can be read later without re-running anything:

```
agent.py --tool-history TASK [--json]
```

Exit 0 when records exist, 2 when the task has none, 64 on a bad invocation.
Each record carries the tool name, source, transport, attempt number, call
id (when the model supplied one), timestamp, decision
(`granted`/`refused`/`failed`), a named reason, a fault class, and a
SHA-256 digest of the arguments. Argument values, tool output and
credentials are never written, so a report says which call happened, not
what it carried. The shared receipt log still records every attempt as
before; this per-task file adds ordering and retry attempts for one task.

Retries are bounded and named. `toolbelt.fault_class` maps each failure
code to `transport`, `timeout`, `refused`, `approval-required`,
`schema-invalid` or `execution`, and `execute_with_retry` (used by the
agent loop for every door) retries at most `HELIX_TOOL_RETRIES` extra times
(default 1, maximum 3), only on a `transport` or `timeout` fault, and only
for a non-consequential tool. A refusal, a schema error and an approval
failure are never retried. A consequential tool is never retried
automatically: the refusal is recorded as `retry-refused:consequential`,
and a model that wants to try again must make a new call, which a spent
approval token cannot authorise.

Replay protection: a non-empty call id that already executed
(`granted`) in the same task is refused as `replay-refused` before anything
runs, including after a restart. A refused attempt does not block its call
id, so a call refused for a missing approval can be retried with the same
id once the owner approves.

Honest limits:

- The history is a local append-only journal and is not fsynced; a hard
  power loss can lose the last line, and a crash between the tool call and
  the append can leave an executed call unrecorded (the receipt log has the
  same exposure). A history write that fails returns no record and does not
  fail the call.
- A record proves what this runtime decided, not what a remote server did
  with a request it may have received before a timeout. That is why a
  timeout on a consequential tool is never auto-retried.
- Replay protection is per task and per non-empty call id. A model that
  omits the id, or a caller that starts a new task, gets a new call.
- History files are never pruned here; growth is one short line per attempt
  in an operator-owned state directory.
- Without a task budget (no task id) the loop records no per-task history;
  the shared receipt is the only record for that call.

### Capability checks (reply side)

Selection skips a candidate whose declared `capabilities` exclude what was
asked. The reply is checked as well, because a declaration is only a claim:

| Capability | The reply must have |
| --- | --- |
| `llm.chat` | non-empty `message.content`, or at least one `tool_calls` entry |
| `llm.json` | `message.content` that parses as JSON |

An answer that fails its check is a `capability_not_honoured` skip and the
next candidate is tried; when none honours it, the refusal is
`PORT_UNSUPPORTED_CAPABILITY` with the reason. A capability with no check here
is `capability_unverifiable` and is refused, never assumed. `chat_completion`
asks for `llm.chat`; `call_llm(capability="llm.json")` asks for JSON.

### Subscriptions

`subscriptions` is read and validated (id, label, price_usd, credential_ref,
enabled) and never used to choose a provider, cap a call, or bill anything.
Billing is out of scope for this runtime: it has no quota source and no way to
verify a price. See `docs/registry-config.md`.

## Clean install, upgrade and failure recovery (§14, proven)

`tests/test_install_recovery.py` is the executable version of this section;
it was run from a brand-new venv on this box, not the shared interpreter.

```bash
python3 -m venv /tmp/helix-venv-check
/tmp/helix-venv-check/bin/python -m pip install -r requirements.txt  # httpx==0.28.1, websockets==17.3
PYTHONPATH=/workspace/agent-mesh-suite/minipae /tmp/helix-venv-check/bin/python -m unittest discover -s tests
```

`minipae` is a sibling checkout, not a PyPI package, so it is deliberately
absent from `requirements.txt`; its checkout directory goes on `PYTHONPATH`
(on this box `/workspace/agent-mesh-suite/minipae`, where `minipae.py` lives;
a sibling `repos/minipae` namespace dir without `pubkey_from_secret` does
not work). Dev deps are none (`requirements-dev.txt`).

**Upgrade:** point `HELIX_STATE_DIR` at the existing state dir (dedup store
at `HELIX_DEDUP_PATH`, `tool-history/`, `approvals.json`, `registry.json`,
`receipts.jsonl`) and start the new head. Proven: identity hash unchanged,
dedup replay refused after restart, tool history and approvals intact, and
sandbox refusals still fire (`sandbox-path-outside-root`,
`sandbox-egress-no-allowlist`) with receipts and no handler call.

**Failure recovery (named, not silent):** missing registry → `--health`
exits non-zero naming `registry` with no traceback; an approvals inbox this
process could write → refused as `writable-by-agent-uid` with an
`approval-inbox` receipt and `{}` handed back; an unreachable relay → the
opt-in live test is *skipped* (`HELIX_LIVE_RELAY` unset), never counted ok.

**Ports/network:** helix-agent binds no local listener. Outbound only:
relays (`wss://nos.lol`, `wss://relay.primal.net`), provider APIs, and
minipae memory relays when configured. The suite itself binds loopback
sockets in MCP/sandbox tests.

## Backup, restore and health (§14)

`state_backup.py` (`python agent.py --backup create|restore|verify|health`)
archives helix-agent's OWN durable state from an allow-list, so secrets
cannot enter by construction. Members: `dedup.json` (hashed ids),
`history.jsonl` (seq journal), `lifecycle.jsonl`, `receipts.jsonl`,
`tools.json` (tool/skill/automation declarations incl. vault references;
an inline secret-like value refuses with `backup-secret-inline`),
`tool-history/*.jsonl` (digests only). Excluded BY NAME, always: private
keys / nsec material (`*.nsec`, `*.key`, `*.pem`), provider keys and the
provider registry (`registry.json`, `*secret*`, `*api-key*`, `*.env`),
approval material (`approvals.json`, `used-approvals.json`) and ACP
session files (`sessions/` — decrypted turns). One `.tar.gz` holds a
`manifest.json` first: schema id/version, created_at, per-member SHA-256
+ size, the excluded-name list and an `archive_digest`.

Restore verifies BEFORE writing: manifest present and well-formed,
schema/version, the allow-list (excluded or unlisted members refused),
every member present with matching hash/size, and the re-derived
`archive_digest`. Named refusals: `backup-corrupt`,
`backup-manifest-missing`, `backup-manifest-invalid`,
`backup-schema-version`, `backup-member-missing`, `backup-hash-mismatch`,
`backup-excluded-member`, `backup-unlisted-member`,
`backup-target-nonempty`. The target must be empty unless `--overwrite`;
with overwrite only member paths are replaced, unrelated files are
untouched, and a failed write rolls back the previous member bytes.
Health is tri-state — ok (exit 0), fail (1), skip (2, nothing configured
to check, never a pass) — and re-derives every hash from the archive
bytes rather than trusting the manifest. Previous-head state (seq
journal, hashed dedup, v1 tool-history) loads at HEAD after restore;
proven in `tests/test_state_backup.py` incl. a fresh-process dedup check.

Honest limits: single host — no off-host storage, rotation or encryption
(keep archives owner-only; integrity-checked, not signed); bounds are
64 MiB per member / 256 MiB total; a restored process starts with an
empty in-memory rate-limit window; `tools.json` is backed up as declared
— keep secrets in it as references (`vault:`/`ref:`/`env:`) only. No DB
migration framework: the on-disk formats are versioned plain JSON/JSONL
read tolerantly by HEAD, and a future format change must bump the
per-file `v` and handle the old shape in its reader.

## Rate limiting and abuse detection (§13)

`rate_limit.py` enforces per-identity quotas before any model call,
approval-token spend, or tool handler runs — on the authenticated Nostr
DM and call-signal doors, on ACP `session/prompt` (identity = session id,
the only identity ACP carries), and on tool calls made from the agent
loop (identity = the budget's conversation label). Direct
`toolbelt.execute()` calls without a `sender_id` have no identity to
charge and are not limited by this gate.

Limits live in the registry `HELIX_CONFIG` under `rate_limits`, are
re-read on every check through the registry cache (reload without
restart), and are validated at load: a malformed section is refused as
`rate-limit-config-invalid`, never silently defaulted. A missing
registry file uses the defaults below — those are this runtime's
documented defaults, not a user policy.

| Key | Default |
| --- | --- |
| `inbound_per_minute` | 60 |
| `tool_per_minute` | 120 |
| `window_seconds` | 60 |
| `abuse_threshold` | 10 refusals in-window → `abuse-detected` |
| `max_identities` | 1024 (least-recently-seen evicted) |

Refusals are named codes — `rate-limited-sender`, `abuse-detected`,
`rate-limit-config-invalid` — that write a receipt (subject hash and
count only; never DM/ACP body text), bump a counter, and emit a
structured alert-sink event. A refused DM gets no reply (no
amplification), a refused ACP prompt gets JSON-RPC error `-32029`, and
a refused tool call never reaches its handler or spends a token.

### Abuse detection

The limiter doubles as the abuse gate. Once an actor's refusals inside
the window reach `abuse_threshold`, the code escalates to
`abuse-detected` and **one** named alert is emitted per actor per
window — a further offence in the same window writes a receipt (and a
counter) but not a duplicate alert or log line. The alert carries the
actor hash, the refusal count in the window, the allowed count, and the
refusal codes seen (`codes`, comma-separated, validated as codes only).
It carries no credential, token, message body or prompt text. A second
actor's refusals never suppress or trigger the first actor's alert.

The alert sink is **log-only** (`alerts.AlertSink`, `kind: log`). A
configured non-log transport (webhook, pager) is refused by name as
`alert-sink-unavailable:<kind>`; wiring a pager is an operator decision
this runtime does not invent.

### Honest limits

- **In-process only.** Counters live in memory; a restart resets them
  and multiple processes each keep their own buckets. This is not a
  distributed or network-level defence.
- **After authentication.** The DM/call-signal doors charge an identity
  only once a signature/seal has verified (an unauthenticated flood is
  bounded by the existing dedup buckets and relay backpressure, not by
  this limiter). ACP charges the session id, so minting fresh sessions
  is a separate, cheaper resource than prompts.
- **No IP/connection limiting.** A sender rotating pubkeys starts fresh
  buckets up to `max_identities`; eviction bounds memory but a
  determined rotator is not stopped at the network edge — that belongs
  to the relay/host, not this runtime.
- **No persistence of strikes.** Abuse escalation decays with the
  window; there is no long-term reputation store, and the "one alert
  per window" state (`alerted_at`, refusal stamps and codes seen) is
  in-process memory that a restart forgets. A restart mid-window can
  therefore re-alert the same actor once.
- **Log-only alerts.** "Alerted" means the line is in the process log
  until an operator attaches a log shipper. No pager, webhook, chat or
  DM transport exists here, and a configured non-log sink is refused
  rather than faked. Text from a DM or ACP body never reaches the sink.

## Skills and automations (§10)

Skills and automation records live in the same `HELIX_TOOLS_CONFIG`
document the gatekeeper reads (`skill_manager.py`, `automation.py`), so
adding either needs no code change. A reload (`ToolRegistry.reload`) sees
the new skill or record without a restart.

### Skill install/manage

- `python agent.py --skills list [--all]`
- `python agent.py --skills install <manifest.json|JSON>`
- `python agent.py --skills remove|disable|enable <name>`

A manifest is `{"name","description","tools"}`. Name must match
`^[a-z0-9][a-z0-9._-]{0,63}$`; every tool must already be declared in the
same config. Deny-by-default: a missing or unparseable config is
`skill-config-invalid`, an unknown tool is `skill-unknown-tool`, a repeat
is `skill-duplicate`, a bad body is `skill-malformed-manifest`, an
unknown name is `skill-unknown`, and the bounded list is `skill-limit`
(64 by default, `max_skills` in config). A skill is a declarative bundle:
it never widens the allow-list, and execution still passes the gatekeeper.
A disabled skill stays in config for audit but is hidden from
`list_skills` unless `include_disabled` is requested.

### Automations

- `python agent.py --automations list`
- `python agent.py --automations create <record.json|JSON> [--owner ID]`
- `python agent.py --automations delete <name> [--owner ID]`
- `python agent.py --automations run <name>` (manual, for a test run)
- `python agent.py --automations tick` (one scheduler pass)

A record is `{"name","trigger","action"}`. Triggers this runtime honours
are `{"kind":"interval","every_seconds":N}`, `{"kind":"schedule",
"at":"HH:MM"}` (local time, once per day) and `{"kind":"event",
"event":"dm"|"acp_prompt"}`. Anything else (for example cron syntax that
has no implementation here) is refused as
`automation-trigger-unsupported`; there is no fake "scheduled" flag.
`action` is `{"tool","args"}` and must name a declared, allow-listed,
**non-consequential** tool, so a consequential call is
`automation-consequential-refused` and a revoked allow-list stops the
next run (`not-allowed` in its receipt). Consequentiality is also
re-checked at run time: a tool that becomes consequential after create
is refused on the automation run, never executed unattended. Secret-like arguments
(`password`, `token`, `secret`, `nsec`, ...) must be references beginning
`vault:`, `ref:` or `env:`, else `automation-secret-inline`.

Create and delete are owner-only: `automation_owner` in config (or
`HELIX_AUTOMATION_OWNER`) must equal the caller's owner id, else
`automation-owner-required` / `automation-owner-mismatch`. Each writes a
receipt with the owner **hash**, trigger kind and tool name. Records are
bounded (`max_automations`, default 32, max 256) and writes are atomic
0600. Every run writes one `automation-run` receipt (name, trigger,
event, via (`tick`/`catch-up`/`event`/`manual`), tool, decision,
reason, fault, timestamp); arguments and tool output never enter a
receipt.

### Honest limits

- **In-process scheduler, wired into the relay.** `run_agent` starts a
  `scheduler_tick_loop` task for the life of each relay session: one
  catch-up on (re)connect, then `Scheduler.tick()` every
  `HELIX_SCHEDULER_TICK_SECONDS` seconds (default 15, bounded
  0.05..300). Tick work runs in a thread so a slow tool cannot stall DM
  handling. There is still no daemon, no distributed scheduler and no
  cross-process coordination; `--automations tick` remains a manual
  one-pass option.
- **Restart catch-up is coalesced (`catch-up-coalesced-v1`).** On start,
  each overdue interval or daily automation runs exactly once, however
  many windows were missed while down; missed windows are never replayed
  individually (no burst, no backfill). The run receipt records
  `via: catch-up` and, when more than one window was missed,
  `coalesced_missed` with the rule name. `last_run` is persisted in the
  config, so a second catch-up at the same moment is a no-op. What a
  catch-up cannot know: whether the missed action would still be wanted
  (the world may have changed), and an automation whose `last_run` was
  never recorded is treated as one missed window.
- **Event triggers only from doors we own.** `dm` fires from the
  authenticated DM path after the rate gate; `acp_prompt` fires from an
  accepted ACP prompt. Kinds this repo does not receive never fire, and a
  malformed automation config makes event firing a no-op, not a crash.
- **One process, one writer.** Atomic writes protect the file, but two
  processes sharing one config are not coordinated; last writer wins.
- **Skills do not gate tools.** They are documented capability bundles;
  the allow-list, schema, sandbox and approval gates remain the authority.
  A disabled skill's tools stay callable if the allow-list still names
  them.
