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
| `HELIX_SID_ID` | card identity `sid_id`/`sid`/`id`, else empty | Optional SID character/config id mixed into the identity hash. |

Non-env constants provisioning cannot change yet (model port is a
later tranche): OmniRouter base URL, key file path, and model id are
code constants in `agent.py` (`OMNIROUTER_BASE`, `OMNIROUTER_KEY_FILE`,
`MODEL`), not env vars.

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
- Both doors call the same function: DM task receipts and ACP task
  receipts carry the same `identity_hash` for the same config. The
  read-only ops surface is `python agent.py --identity`, which prints the
  descriptor as JSON (no transport, no keys required beyond what is set).
- Contract need for OMO/SID (not edited here): confirm the emitted env
  name for the SID id (`HELIX_SID_ID` is what helix-agent reads) and that
  the CARD `acting_hash` the compiler emits is the value to mix in.

## Dedup store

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
  read (OmniRouter base/key/model are code constants) — model port
  is the next tranche, per the tranche-1 audit.
