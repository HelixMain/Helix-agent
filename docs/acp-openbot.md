# helix-agent as an ACP agent (OpenBot wiring)

## Spec implemented

Agent Client Protocol **v1** (`protocolVersion: 1`), JSON-RPC 2.0 over
stdio. Source of truth read for this implementation: the official spec
documentation in `agentclientprotocol/agent-client-protocol`
(`docs/protocol/v1/initialization.mdx`, `session-setup.mdx`,
`prompt-turn.mdx`, `cancellation.mdx`, `error.mdx`, `transports.mdx`).
The Python SDK `agent-client-protocol` 1.1.0 exists on PyPI; it is not
installed in this repo's venv and is not needed — `acp_adapter.py`
implements the wire messages above directly with the standard library
plus this repo's existing `agent.py` prompt/memory path. The v2 draft
in the same repo is **not** implemented.

## Spawn command (what OpenBot or any ACP client runs)

```
<venv-python> /absolute/path/to/helix-agent/acp_adapter.py
```

- Transport: stdio. The client owns the process; messages are
  newline-delimited UTF-8 JSON on stdin/stdout. Stdout carries protocol
  messages only; logs go to the `HELIX_LOG_PATH` file (or stderr).
- Working directory: any directory works (`acp_adapter.py` puts its own
  directory on `sys.path`); running from the repo root is recommended.
  The `cwd` sent in `session/new` is recorded per session but unused —
  this agent advertises no filesystem or terminal tools.
- Identity/card env must be emitted by the spawner **before** launch
  (names only; see `docs/runtime-contract.md` for the full contract):
  `HELIX_NSEC_HEX` or `NIPAE_NSEC`, `HELIX_PUBKEY_HEX` or `NIPAE_OWNER`,
  plus `HELIX_CARD` and/or `HELIX_CARD_ID` for the card, and writable
  `HELIX_LOG_PATH` / `HELIX_DEDUP_PATH` directories. Optional:
  `HELIX_STATE_DIR` (session state + receipts), `HELIX_RECEIPTS_PATH`,
  `HELIX_TASK_MAX_STEPS`, `HELIX_TASK_MAX_SECONDS`. OmniRouter base,
  key file, and model remain code constants in `agent.py` (no env
  override exists yet); ACP uses the same LLM call path as DMs.

## Session mapping onto the existing contract

- `session/new` → unique `sess_…` id. Session state (cwd, ordered turns,
  step count, status) is written to
  `HELIX_STATE_DIR/sessions/<session_id>.json` (default
  `<log directory>/helix-state/sessions/`, mode 0600), so a session
  survives a process restart.
- `loadSession: true` is advertised; `session/load` restores the session
  from disk and replays its turns as `user_message_chunk` /
  `agent_message_chunk` notifications before its `{}` response, per the
  v1 spec. A session whose previous process died mid-prompt is marked
  `interrupted` on load and continues from the persisted context — the
  user turn written before the model call is not lost.
- `session/prompt` turns are also stored via the existing
  `get_context`/`store_turn` path under the agent's own pubkey, i.e.
  slug `mem/card/<card_id>/conversations/<agent_pubkey>` with
  `HELIX_CARD_ID` bare-id resolution — the OMO card namespace, so other
  doors still recall ACP text. Per-session resume uses the on-disk
  session state, not the RAM deque.
- Event dedup does not apply to ACP turns (they are not Nostr events;
  JSON-RPC request ids are per-connection). The persisted dedup store
  is still loaded at import and otherwise unused in ACP mode.
- Execution limits: a session is one task. `HELIX_TASK_MAX_STEPS` counts
  prompts/actions across the session (persisted across restarts, so a
  resumed session cannot reset its budget) and `HELIX_TASK_MAX_SECONDS`
  bounds each model await. Every prompt stop writes a receipt to
  `HELIX_RECEIPTS_PATH` (`completed`, `step_cap`, `time_cap`,
  `cancelled`, `error`). A cap stop sends a plain agent text chunk and
  completes the prompt with `stopReason: "refusal"`.
- Prompts on one session are serialized; a `session/cancel`
  notification (or `$/cancel_request`) marks the turn cancelled: the
  reply is discarded (not stored, no chunk sent) and the prompt request
  completes with `stopReason: "cancelled"`. The underlying model HTTP
  call itself is not aborted — its result is thrown away.
- Streaming honesty: the reply arrives as one `agent_message_chunk`
  `session/update` notification containing the full completed text,
  because the model path is a single non-streaming completion. It is
  sent before the `session/prompt` response, per spec ordering.

## Methods and errors

Implemented: `initialize`, `session/new`, `session/load`,
`session/prompt`, `session/cancel` (notification),
`$/cancel_request` (notification), `session/update` notifications to the
client.

Everything else (`session/resume`, `session/list`, `session/delete`,
`session/set_*`, `authenticate`, `auth/*`, `logout`, `fs/*`,
`terminal/*`, unknown methods) → JSON-RPC error `-32601` Method not
found, matching the capabilities advertised in `initialize`
(`loadSession: true`, no `sessionCapabilities.resume`, no
image/audio/embedded-context prompt content, no MCP transports,
`authMethods: []`).

Error codes used (spec `error.mdx`): `-32700` parse error (id `null`),
`-32600` request before `initialize`, `-32601` method not found,
`-32602` invalid params (missing `cwd`/`sessionId`/prompt text,
unsupported content block, non-empty `mcpServers`), `-32603` internal
error, `-32000` authentication required, `-32002` resource not found
with `data.sessionId` for unknown sessions.

Fail-closed identity: with no/invalid identity env, `initialize` and
`session/new` are refused with `-32000` and no session is created —
the same posture as `docs/runtime-contract.md`. An invalid
`HELIX_CARD` file makes the process exit non-zero at startup, before
any handshake. Prompt text is never logged.

## Tested handshake (tests/test_acp.py, LLM stubbed in-process only)

1. client → `initialize` `{protocolVersion: 1, clientCapabilities: {}, clientInfo: {…}}`
   agent → result `{protocolVersion: 1, agentCapabilities: {loadSession: true, promptCapabilities: {image: false, audio: false, embeddedContext: false}, mcpCapabilities: {http: false, sse: false}}, agentInfo: {name: "helix-agent", …}, authMethods: []}`
2. client → `session/new` `{cwd, mcpServers: []}` → result `{sessionId: "sess_…"}`
3. client → `session/prompt` `{sessionId, prompt: [{type: "text", text: …}]}`
   agent → `session/update` notification `{sessionUpdate: "agent_message_chunk", content: {type: "text", text: <reply>}}`
   agent → result `{stopReason: "end_turn"}`
   and a memory write to `mem/card/helix-agent/conversations/<agent_pubkey>`
   (placeholder card id; with `HELIX_CARD_ID` set it is that bare id).
4. restart case: kill the adapter mid-prompt, spawn a new process with
   the same `HELIX_STATE_DIR`, `session/load {sessionId, cwd, mcpServers: []}`
   → replayed `user_message_chunk`(s), then `{}`; the next
   `session/prompt` sends the pre-crash user turn to the model as the
   first message (same context), and the state file ends `active`.

The suite also proves: unknown method `-32601`, unknown session
`-32002`, cancel → `cancelled` with no chunk, step-cap → `refusal` with
receipts, bad identity `-32000`, bad card → startup exit.

## Honest limits — what the OpenBot side still needs

Bino's settings search found no ACP/external-agent client setting
exposed in OpenBot today. For OpenBot to actually consume this adapter
it still needs, on its side:

1. An ACP client (or external-agent spawn) feature: launch the command
   above, inject the identity/card env names, and pipe stdio JSON-RPC —
   or a bridge that does this. Nothing in this repo can enable that.
2. Emission of the contract env names (identity + `HELIX_CARD_ID` /
   `HELIX_CARD`) so ACP sessions land in the right
   `mem/card/<card_id>` namespace; plus confirmation of the
   `NIPAE_OWNER` / namespace-emission mismatches already listed in
   `docs/runtime-contract.md`.
3. Acceptance of env-provisioned identity as the auth story:
   `authMethods` is empty by design; there is no interactive
   `authenticate` flow for a client to drive.

Not implemented here (would need spec-capability changes + tests):
`session/resume`/list/close, image/audio/embedded prompt content,
client filesystem/terminal requests, MCP server connections from
`session/new`, and token-level streaming. Session state is per host: a
different machine would need its `HELIX_STATE_DIR` carried over.
