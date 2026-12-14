# Authorization map (wave 7, §13)

Every entry point that takes untrusted input, who may reach it, what is
verified before anything happens, and what is refused. Line numbers are for
this commit; re-check them if the file moves.

Deny-by-default is a claim, so each row names the code that enforces it. Where
a row says "verified", the check is in the listed function, not only in a
caller.

## 1. Nostr DM door (kind 4 and gift-wrap 1059)

| Step | Where | Trust boundary |
| --- | --- | --- |
| Socket read, dispatch | `agent.py:1185` `handle_event` | the relay is untrusted; every event is treated as hostile |
| Replay check | `agent.py:1098` `_is_duplicate_event` | records **only** into the in-memory bucket; nothing persisted before authentication |
| Age window | `agent.py:1146` `_is_stale_event` | missing/absurd `created_at` is dropped |
| Recipient check (kind 4) | `agent.py:1231` | event must carry `["p", our pubkey]` |
| Signature (kind 4) | `agent.py:790` `verify_event_signature` via `decrypt_dm` | BIP-340 over the event's own id; invalid hex/sig drops the event |
| Gift-wrap | `agent.py:814` `decrypt_dm` | outer sig, then seal kind 13 + seal sig, seal addressed to us, rumour kind 14 and `rumour.pubkey == seal.pubkey`, rumour addressed to us |
| Decryption | `agent_messaging.py:132` `receive_agent_message` (a2a) and `agent.decrypt_dm` | NIP-44 with the pair key; failure is `(None, None)` |
| Promotion into the persisted replay guard | `agent.py:1124` `_mark_event_authenticated` | only after the checks above pass |
| Task budget | `agent.py:1264` | one DM is one task; time and step caps, receipts |
| Reply | `agent.py:879` `build_reply_event` | sent only to the authenticated sender |

Who can call it: anyone who can publish an event to the relay. Nothing acts
before authentication. What is refused: stale/future, duplicate, wrong
recipient, bad signature, undecryptable, wrong seal/rumour sender, unrecognised
call signal, and (a2a) a foreign conversation id or a message that is not an
agent envelope. There is no peer allow-list in the DM door by design: any
verified peer may start a thread, and `messaging.receive_agent_message(allowed=…)`
exists for a caller that wants deny-by-default peers.

## 2. Call signalling

| Step | Where | Trust boundary |
| --- | --- | --- |
| Standalone signal kinds | `agent.py:1185` → `1205` branch (signature check at `1206`) | `verify_event_signature` first, then a strict parse |
| Signal inside a DM | `agent.py:885` `parse_call_signal` | only after the DM is authenticated (signalling is never inferred from keywords or tags) |
| Reply | `agent.py:917` `handle_call_signal`, `_record_call_signal_task` at `agent.py:979` | fixed text from a table; no model call, no file path from the payload, receipt carries the sender and event id only |

Who can call it: any verified peer. What is refused: unverified signature,
unknown `type`, non-string `sdp`, oversized fields, a `call_id` that is not the
expected shape.

## 3. ACP sessions (stdio JSON-RPC)

| Method | Where | Gate |
| --- | --- | --- |
| anything before `initialize` | `acp_adapter.py:299` `dispatch` | `INVALID_REQUEST: not initialized` |
| `initialize` | `acp_adapter.py:121` | `_identity_ok()` (`acp_adapter.py:45`) requires a usable signing key; otherwise `AUTH_REQUIRED` -32000 |
| `session/new` | `acp_adapter.py:142` | identity gate; `cwd` must be a string; **`mcpServers` must be empty** (the client cannot make the agent attach arbitrary servers) |
| `session/load` | `acp_adapter.py:169` | identity gate; state must exist (`RESOURCE_NOT_FOUND`); **`cwd` must match the stored session** |
| `session/prompt` | `acp_adapter.py:256` | identity gate; session must exist; text extracted from the declared content block only; same `run_agent_turn` budget and tool path as the DM door |
| `session/cancel`, `$/cancel_request` | `acp_adapter.py:283`, `289` | no output, no state change beyond a cancel flag. Handled **before** the initialized gate on purpose (JSON-RPC notification, and stopping work should never need a handshake); the only effect is setting `cancelled` on a session id the caller already named |
| unknown method | `acp_adapter.py:334` | `METHOD_NOT_FOUND` |

Who can call it: the process that spawned this agent and owns stdin/stdout.
That is the trust boundary: a client on the pipe can load any session id it
knows, which is acceptable because the pipe *is* the client's own agent. Session
ids are server-generated (`sess_` + `secrets.token_hex(8)`).

Session state files are written only through
`helix_runtime._state_file` (`helix_runtime.py:366`), which hashes any name
outside `[A-Za-z0-9._-]{1,128}` and appends `.json`, so a client-supplied
`sessionId` cannot escape the state directory (`..` becomes `...json`, a plain
filename; anything with a separator is hashed).

## 4. Tools, skills and MCP

Who can call it: config declares tools and the allow-list; the model may ask
for a declared tool, and only that. A caller cannot widen its own access: an
unlisted tool is refused even when it is declared, and a missing allow-list
refuses everything. What is verified before acting: declaration, allow-list,
transport, argument schema, then an owner approval token for consequential
actions. What is refused: every row below, each with a receipt that names the
tool and the reason.

| Check | Where | Refusal |
| --- | --- | --- |
| tool declared in config | `toolbelt.py:316` `execute` | `not-registered` |
| allow-list present | `toolbelt.py:270` `allowed`, then `execute` | `missing-allowlist` (no list means nothing runs) |
| tool in the allow-list | `execute` | `not-allowed` |
| transport can carry the call | `execute` | `no-transport` |
| argument schema | `execute` + `toolbelt.py:278` `_schema_for` | `no-schema`, `unsupported-schema`, `invalid-arguments` |
| consequential action needs an owner token | `execute` → `runtime.require_approval` | `approval-missing`, `approval-malformed`, `approval-mismatch`, `approval-replayed` |
| approvals inbox is not writable by this process | `agent.py:615` `approvals_inbox_status` | inbox refused, `approval-inbox` receipt, no tokens |
| MCP transport failure | `execute` | named `mcp-*` code with a receipt, never an empty result |

Who can call it: the model, through `run_agent_turn` (`agent.py:690`), which
advertises only allow-listed tools that carry a schema. A model cannot widen
its own list: tool names come from the registry, arguments are validated
against the config's schema, and a consequential action additionally needs a
token minted outside the loop.

`HELIX_TOOL_ALLOWLIST` **replaces** the config allow-list rather than adding to
it, so the environment can narrow or re-point the list but the config remains
the authority when the variable is unset. An MCP stdio `command` is executed as
written: it is config, and config is operator-owned.

The tool readiness probe (`tool_health.py`, reached only through `--health`)
opens one connection per declared MCP server and reads `tools/list`; it never
calls a tool, never spends an approval token, and never prints a credential.
It can therefore tell an operator "this server answered and lists the tool"
and nothing more: a probe result is a readiness claim about the declaration
and the connection, not proof that a consequential action would be allowed.

## 5. CLI

Who can call it: whoever can run the process on this host; the CLI is not a
network surface. What is verified: `_require_keys()` before the relay door, the
registry gate before any model call. What is refused: a missing or unusable
key exits without connecting, a broken registry exits 2, and no flag accepts a
path or a command from an untrusted party.

| Flag | Where | Behaviour |
| --- | --- | --- |
| `--identity` | `agent.py:1503` | prints the identity fingerprint, no network, no file writes |
| `--health` | `agent.py:1548` `run_health_cli` | probes configured providers and declared tools; exit 0 verified, 1 failed, 3 not verified; prints no credential |
| default | `agent.py:1442` `main` | `_require_keys()` then the registry gate; a broken registry exits 2 without touching the relay |

No CLI flag takes a path or a command from an untrusted party. `--role` selects
a role name that must exist in the loaded registry.

## Known trust assumptions (not bugs)

- Config files (`HELIX_CONFIG`, `HELIX_TOOLS_CONFIG`, `HELIX_APPROVALS_FILE`)
  are operator-owned; anything that can write them can already run code.
- The relay is untrusted for availability and for content, not for
  authentication: every action depends on a signature that the relay cannot
  forge.
- ACP's pipe is owned by the spawning client (see §3).
- `minipae` memory is reached over the network; a memory failure degrades to
  RAM (documented fail-open-to-RAM exception).

## Findings that changed code

| Wave | Finding | Fix |
| --- | --- | --- |
| 7 | Unauthenticated events were written into the persisted dedup guard before any signature check, so forged traffic could evict a verified id and get a replay processed twice | two buckets: in-memory for unverified, persisted only after authentication (`tests/test_dedup_trust.py`) |
