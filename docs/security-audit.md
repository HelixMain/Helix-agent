# Security and governance audit (§13, wave 7)

What was checked, with the command that checks it, so the next reader runs the
check instead of trusting this page. Everything here is repeatable offline
except the advisory lookup.

## 1. Secret scan

```bash
python scripts/secret_scan.py
```

- Scope: every file a reader can see — tracked **plus** untracked, ignored
  excluded. `git ls-files` alone would miss a secret sitting in a file that has
  not been added yet, which is still a secret on disk.
- Result: **38 files scanned, 0 unacknowledged secrets** (exit 0).
- One hit, classified **deliberate negative fixture**:
  `tests/test_param_validation.py:101`, an assigned-secret shape used to assert
  that a refusal message never echoes the value. It is acknowledged in
  `ALLOWLIST` with that reason; the value itself is never printed, only a
  redacted shape `se…(34 chars)`.
- No real secret was found, so nothing was rotated or reported out of band.
- Guard: `tests/test_security_scan.py` fails the suite if an unacknowledged hit
  ever appears here, so the allowlist cannot quietly become a hiding place.

## 2. Dependency audit

```bash
python scripts/dependency_audit.py          # drift + OSV
python scripts/dependency_audit.py --drift  # offline: manifest drift only
```

| Question | Answer |
| --- | --- |
| Production deps | `httpx==0.28.1`, `websockets==17.3` (2) |
| Dev deps | none: the suite is stdlib `unittest` (`requirements-dev.txt` says so instead of leaving a blank) |
| Imports with no pin | none |
| Pins with no import | none |
| OSV advisories for the pins | **0** (live query, `api.osv.dev`, 2026-12-14) |

Declared but intentionally not pinned, each with a reason in
`scripts/dependency_audit.py`: `minipae` (sibling checkout, no version to pin),
`pycryptodome` (only the NIP-04 fallback). Nothing needed a version bump, so
nothing was deferred as breaking.

Verdicts are three, not two: `ok` (checked, nothing failed), `FAILED`
(something failed), `NOT VERIFIED` (OSV unreachable, so **nothing was checked**;
exit 3). A skipped check never prints `ok`.

## 3. Authorization map

The per-entry-point map lives in [authz-map.md](authz-map.md): Nostr DM door,
call signalling, ACP sessions, toolbelt/MCP, CLI. Each row names the code that
enforces the check, because "deny by default" is a claim until it points at a
line.

## 4. Findings that changed code

| Wave | Finding | Fix |
| --- | --- | --- |
| 7 | Unauthenticated events were written into the persisted dedup guard **before** any signature check, so forged relay traffic could evict a verified id and get a replayed authentic event processed twice | two buckets: in-memory for unverified, persisted only after authentication (`tests/test_dedup_trust.py`, commit `e9081c2`) |
| 7 | The dependency audit printed `ok` and exited 0 when OSV was unreachable, so "nothing was checked" read as "nothing was found" | `verified` field and a `NOT VERIFIED` verdict with exit 3 (`tests/test_dependencies.py`, commit `c03ea55`) |

## 5. Cross-tenant and privilege escalation

Checked and refused by construction rather than by a fix:

- Memory: a public-scope registry entry never requests a `mem/card/…` slug, so
  private engrams are unreachable from it (`tests/test_registry.py`).
- Tools: no allow-list means no tool runs; a declared-but-unlisted tool is
  refused with a receipt naming the tool and reason.
- Approvals: the inbox is refused when this process could write it, so the
  agent cannot manufacture its own approval.
- Session state: a client-supplied `sessionId` is hashed into the state
  directory, so it cannot escape it (`helix_runtime._state_file`).
- Receipts carry a sender and an event id, never a payload body or path.

## 6. Known trust assumptions (not defects)

- Config files are operator-owned; anything able to write them can already run
  code.
- The relay is untrusted for availability and content, not for authentication:
  every action depends on a signature the relay cannot forge.
- The ACP pipe is owned by the spawning client.
- `minipae` memory is reached over the network; a memory outage degrades to RAM
  rather than stopping the agent (documented fail-open exception).

## 7. Deliberately not done

- Cross-uid approval-inbox testing: this box has one uid. Same-uid protection is
  enforced and the weaker opt-in is documented instead of being silently
  allowed.
- Live LLM-path secret handling against a funded provider: needs a real key,
  which is a user decision, not a default.
