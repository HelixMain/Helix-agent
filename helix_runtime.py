"""Runtime controls for helix-agent: execution caps with receipts.

Wave 1 (MASTER-CHECKLIST section 6/10). This module holds the parts of
the runtime that are independent of Nostr/ACP transports:

* per-task time and step caps, enforced through TaskBudget, with an
  append-only receipt written whenever a task stops (normal finish or
  cap hit);
* (later slices) approval gates for consequential actions, on-disk
  task state for interruption/resumption, and the durable conversation
  journal.

Config is read from the environment on each use so a process can be
reconfigured in tests without re-importing. All paths default beside
the agent log file, matching the dedup store convention.

Receipts contain task identity, transport, status and counters only —
never message bodies, credentials or model prompts.
"""

import hashlib
import hmac
import json
import logging
import os
import time
from pathlib import Path

log = logging.getLogger("helix-agent")

DEFAULT_LOG_PATH = "/opt/ares/ares_logs/helix-agent.log"


# ── Config helpers ────────────────────────────────────────────────────────────
def _env_int(name: str, default: int, minimum: int = 1) -> int:
    try:
        return max(minimum, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


def _log_dir() -> Path:
    return Path(os.environ.get("HELIX_LOG_PATH") or DEFAULT_LOG_PATH).parent


def state_dir() -> Path:
    """Where task/session state lives. Default: <log dir>/helix-state."""
    override = os.environ.get("HELIX_STATE_DIR", "").strip()
    return Path(override) if override else _log_dir() / "helix-state"


def receipts_path() -> Path:
    override = os.environ.get("HELIX_RECEIPTS_PATH", "").strip()
    return Path(override) if override else state_dir() / "receipts.jsonl"


def task_max_seconds() -> int:
    return _env_int("HELIX_TASK_MAX_SECONDS", 300)


def task_max_steps() -> int:
    return _env_int("HELIX_TASK_MAX_STEPS", 12)


def short_id(value: str, length: int = 16) -> str:
    """Stable, non-reversible task id from a raw event/session id."""
    if not value:
        return "task-unknown"
    return hashlib.sha256(str(value).encode()).hexdigest()[:length]


def _append_jsonl(path: Path, record: dict) -> bool:
    """One atomic line append, owner-readable only. Never raises."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        line = (json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n").encode()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
        return True
    except OSError as exc:
        log.warning("runtime: could not append to %s: %s", path, type(exc).__name__)
        return False


def append_receipt(record: dict, *, path: str | Path | None = None) -> bool:
    """Append one receipt to the shared receipts log (never raises)."""
    return _append_jsonl(Path(path) if path else receipts_path(), record)


# ── Execution limits ─────────────────────────────────────────────────────────
class CapExceeded(RuntimeError):
    """A task hit one of its execution caps. ``cap`` is 'time' or 'steps'."""

    def __init__(self, cap: str, message: str):
        super().__init__(message)
        self.cap = cap


class TimeCapExceeded(CapExceeded):
    def __init__(self, message: str = "task time limit reached"):
        super().__init__("time", message)


class StepCapExceeded(CapExceeded):
    def __init__(self, message: str = "task step limit reached"):
        super().__init__("steps", message)


RECEIPT_VERSION = 1


class TaskBudget:
    """Budget for one task: wall-clock time and agent actions (steps).

    A task is a DM event or an ACP session. Enforcement points call
    :meth:`step` before every agent action (model call, tool call) and
    :meth:`remaining` to bound awaits. :meth:`finish` writes exactly one
    receipt line, whatever the stop reason, so a cap stop is recorded,
    not silent.
    """

    def __init__(self, task_id: str, transport: str, *, conversation: str = "",
                 max_seconds: int | None = None, max_steps: int | None = None,
                 steps_used: int = 0, started_at: float | None = None,
                 identity_hash: str = "", clock=time.monotonic, wall=time.time,
                 receipts: str | Path | None = None):
        self.task_id = task_id or "task-unknown"
        self.transport = transport
        self.conversation = conversation
        self.max_seconds = task_max_seconds() if max_seconds is None else max(1, int(max_seconds))
        self.max_steps = task_max_steps() if max_steps is None else max(1, int(max_steps))
        self.steps_used = max(0, int(steps_used))
        self.identity_hash = identity_hash
        self._clock = clock
        self._wall = wall
        self._started_mono = clock()
        self._started_at = float(wall()) if started_at is None else float(started_at)
        self._receipts = Path(receipts) if receipts else receipts_path()
        self._finished = False
        self.receipt_record: dict | None = None

    # -- state -----------------------------------------------------------
    def elapsed(self) -> float:
        return max(0.0, self._clock() - self._started_mono)

    def remaining(self) -> float:
        return max(0.0, self.max_seconds - self.elapsed())

    def steps_remaining(self) -> int:
        return max(0, self.max_steps - self.steps_used)

    # -- enforcement -----------------------------------------------------
    def check_time(self) -> None:
        if self.remaining() <= 0:
            raise TimeCapExceeded(
                "task time limit reached (%ds)" % self.max_seconds)

    def step(self, action: str = "model") -> None:
        """Count one agent action, refusing beyond the step cap.

        Time is checked first: a task that is already out of time must
        not buy another action. The action name is recorded only in the
        receipt's short detail, never arguments or payloads.
        """
        self.check_time()
        if self.steps_used >= self.max_steps:
            raise StepCapExceeded(
                "task step limit reached (%d steps)" % self.max_steps)
        self.steps_used += 1
        self._last_action = action

    # -- receipt ---------------------------------------------------------
    def finish(self, status: str = "completed", detail: str = "") -> dict:
        """Write the task receipt (idempotent) and return the record."""
        if self._finished and self.receipt_record is not None:
            return self.receipt_record
        record = {
            "v": RECEIPT_VERSION,
            "receipt": "task",
            "task_id": self.task_id,
            "transport": self.transport,
            "conversation": self.conversation,
            "identity_hash": self.identity_hash,
            "status": status,
            "detail": (detail or "")[:200],
            "steps_used": self.steps_used,
            "max_steps": self.max_steps,
            "elapsed_sec": round(self.elapsed(), 3),
            "max_seconds": self.max_seconds,
            "started_at": round(self._started_at, 3),
            "ended_at": round(float(self._wall()), 3),
        }
        self._finished = True
        self.receipt_record = record
        _append_jsonl(self._receipts, record)
        return record

    def finish_from_error(self, exc: BaseException, detail: str = "") -> dict:
        if isinstance(exc, CapExceeded):
            status = "time_cap" if exc.cap == "time" else "step_cap"
        elif isinstance(exc, (KeyboardInterrupt, SystemExit)):
            status = "interrupted"
        else:
            status = "error"
        return self.finish(status, detail or type(exc).__name__)


# ── Human approval gates ─────────────────────────────────────────────────────
# Declared consequential actions. Anything on this list needs a valid
# approval token before execution; harmless actions do not. Env cannot
# shrink the list (security); future tool registration can extend it.
CONSEQUENTIAL_ACTIONS = frozenset({
    "send_message",      # outbound message to a person
    "payment",
    "purchase",
    "transfer_funds",
    "delete_data",
    "publish",
    "post_public",
    "change_permissions",
})

APPROVAL_VERSION = "appr1"


class ApprovalRequired(PermissionError):
    """A consequential action was attempted without a valid approval."""

    def __init__(self, action: str, reason: str):
        super().__init__(f"approval required for {action}: {reason}")
        self.action = action
        self.reason = reason


def _approval_ttl() -> int:
    return _env_int("HELIX_APPROVAL_TTL_SEC", 300)


def approval_store_path() -> Path:
    override = os.environ.get("HELIX_APPROVAL_STORE", "").strip()
    return Path(override) if override else state_dir() / "used-approvals.json"


def _canonical_params(params) -> str:
    payload = json.dumps(params, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, default=str)
    return hashlib.sha256(payload.encode()).hexdigest()


def _approval_mac(secret: bytes, action: str, params_digest: str, expiry: int) -> str:
    message = f"{action}\n{params_digest}\n{expiry}".encode()
    return hmac.new(secret, message, hashlib.sha256).hexdigest()[:32]


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _load_used_approvals(now: float | None = None) -> dict:
    now = time.time() if now is None else now
    try:
        data = json.loads(approval_store_path().read_text())
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        digest: float(expiry)
        for digest, expiry in data.items()
        if isinstance(digest, str) and len(digest) == 64
        and isinstance(expiry, (int, float)) and not isinstance(expiry, bool)
        and float(expiry) > now
    }


def _save_used_approvals(used: dict) -> bool:
    path = approval_store_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(used))
        os.chmod(tmp, 0o600)
        tmp.replace(path)
        return True
    except OSError as exc:
        log.warning("runtime: could not persist used approvals: %s", type(exc).__name__)
        return False


def issue_approval(action: str, params, *, secret: bytes, ttl: int | None = None,
                   now: float | None = None) -> str:
    """Mint a single-use approval token bound to action + params + expiry."""
    if not secret:
        raise RuntimeError("identity secret required to issue approval tokens")
    now = time.time() if now is None else now
    expiry = int(now + (_approval_ttl() if ttl is None else ttl))
    mac = _approval_mac(secret, action, _canonical_params(params), expiry)
    return f"{APPROVAL_VERSION}.{expiry}.{mac}"


def check_approval(action: str, params, token: str | None, *, secret: bytes,
                   now: float | None = None) -> tuple[bool, str]:
    """Return (ok, reason). Reasons: malformed, expired, mismatch,
    already-used, not-configured. Never consumes the token."""
    if not secret:
        return False, "not-configured"
    if not isinstance(token, str) or token.count(".") != 2:
        return False, "malformed"
    version, expiry_text, mac = token.split(".")
    if version != APPROVAL_VERSION:
        return False, "malformed"
    try:
        expiry = int(expiry_text)
    except ValueError:
        return False, "malformed"
    now = time.time() if now is None else now
    if expiry <= now:
        return False, "expired"
    expected = _approval_mac(secret, action, _canonical_params(params), expiry)
    if not hmac.compare_digest(expected, mac):
        return False, "mismatch"
    if _token_digest(token) in _load_used_approvals(now):
        return False, "already-used"
    return True, "ok"


def require_approval(action: str, params, token: str | None, *, secret: bytes,
                     now: float | None = None) -> None:
    """Enforce approval for a consequential action; consumes the token."""
    ok, reason = check_approval(action, params, token, secret=secret, now=now)
    if not ok:
        raise ApprovalRequired(action, reason)
    used = _load_used_approvals(now)
    _version, expiry_text, _mac = token.split(".")
    used[_token_digest(token)] = float(int(expiry_text))
    if len(used) > 1000:
        for digest in sorted(used, key=used.get)[: len(used) - 1000]:
            del used[digest]
    _save_used_approvals(used)


def audit_approval(action: str, params, ok: bool, reason: str, *,
                   receipts: str | Path | None = None, extra: dict | None = None) -> dict:
    """Append an approval decision to the audit log (digest, never params)."""
    record = {
        "v": RECEIPT_VERSION,
        "receipt": "approval",
        "action": action,
        "params_digest": _canonical_params(params),
        "decision": "approved" if ok else "refused",
        "reason": reason,
    }
    if extra:
        record.update(extra)
    _append_jsonl(Path(receipts) if receipts else receipts_path(), record)
    return record


# ── On-disk task/session state (interruption + resumption) ──────────────────
_STATE_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


def _state_file(kind: str, name: str) -> Path:
    """Safe per-name state file; odd names are hashed, never path-injected."""
    safe = name if name and set(name) <= _STATE_CHARS and len(name) <= 128 else short_id(name, 32)
    return state_dir() / kind / (safe + ".json")


def save_state(kind: str, name: str, state: dict) -> bool:
    """Atomically persist a JSON state document (owner-only, 0600)."""
    path = _state_file(kind, name)
    payload = dict(state)
    payload.setdefault("v", 1)
    payload["updated_at"] = round(time.time(), 3)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True))
        os.chmod(tmp, 0o600)
        tmp.replace(path)
        return True
    except OSError as exc:
        log.warning("runtime: could not save %s state: %s", kind, type(exc).__name__)
        return False


def load_state(kind: str, name: str) -> dict | None:
    try:
        data = json.loads(_state_file(kind, name).read_text())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def save_session_state(state: dict) -> bool:
    session_id = state.get("session_id") or ""
    return save_state("sessions", session_id, state)


def load_session_state(session_id: str) -> dict | None:
    return load_state("sessions", session_id)


# ── Durable conversation journal (local, ordered) ───────────────────────────
# The card-namespace minipae store stays the shared source of truth for
# all doors. This append-only local journal is helix-agent's own recovery
# copy: if minipae is unreachable after a restart, the conversation can
# still be rebuilt in order. Bounded by size/turns per conversation.
def history_path() -> Path:
    override = os.environ.get("HELIX_HISTORY_PATH", "").strip()
    return Path(override) if override else state_dir() / "history.jsonl"


def history_max_bytes() -> int:
    return _env_int("HELIX_HISTORY_MAX_BYTES", 2_000_000, minimum=1024)


def history_max_turns() -> int:
    return _env_int("HELIX_HISTORY_MAX_TURNS_PER_CONVERSATION", 200)


def _read_history(path: Path) -> list[dict]:
    try:
        raw = path.read_text().splitlines()
    except OSError:
        return []
    records = []
    for line in raw:
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if (isinstance(record, dict) and isinstance(record.get("conversation"), str)
                and isinstance(record.get("content"), str)
                and record.get("role") in ("user", "assistant")):
            records.append(record)
    return records


def _next_seq(records: list[dict], conversation: str) -> int:
    highest = 0
    for record in records:
        if record.get("conversation") == conversation:
            seq = record.get("seq")
            if isinstance(seq, int) and not isinstance(seq, bool):
                highest = max(highest, seq)
    return highest + 1


def _write_history(path: Path, records: list[dict]) -> bool:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        with open(tmp, "w") as fh:
            for record in records:
                fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        os.chmod(tmp, 0o600)
        tmp.replace(path)
        return True
    except OSError as exc:
        log.warning("runtime: could not rewrite history: %s", type(exc).__name__)
        return False


def history_append(conversation: str, role: str, content: str, *,
                   path: str | Path | None = None) -> dict | None:
    """Append one turn; returns the stored record (or None on failure)."""
    target = Path(path) if path else history_path()
    records = _read_history(target)
    record = {
        "v": 1,
        "seq": _next_seq(records, conversation),
        "ts": round(time.time(), 3),
        "conversation": conversation,
        "role": role,
        "content": content,
    }
    if not _append_jsonl(target, record):
        return None
    # Compact when the per-conversation turn cap or the byte cap is hit.
    try:
        conversation_turns = sum(
            1 for r in records if r.get("conversation") == conversation) + 1
        if (conversation_turns > history_max_turns()
                or target.stat().st_size > history_max_bytes()):
            compact_history(path=target)
    except OSError:
        pass
    return record


def history_turns(conversation: str, *, path: str | Path | None = None,
                  limit: int | None = None) -> list[dict]:
    """Ordered turns for one conversation (seq order, duplicate seq once)."""
    target = Path(path) if path else history_path()
    seen = set()
    turns = []
    for record in sorted(_read_history(target), key=lambda r: (
            r.get("seq") if isinstance(r.get("seq"), int) else 0, r.get("ts") or 0)):
        if record.get("conversation") != conversation:
            continue
        seq = record.get("seq")
        key = seq if isinstance(seq, int) and not isinstance(seq, bool) else None
        if key is not None and key in seen:
            continue
        if key is not None:
            seen.add(key)
        turns.append({"role": record["role"], "content": record["content"]})
    if limit is not None:
        turns = turns[-limit:] if limit > 0 else []
    return turns


def compact_history(*, path: str | Path | None = None,
                    max_turns: int | None = None, max_bytes: int | None = None) -> int:
    """Keep the newest turns per conversation; returns records kept."""
    target = Path(path) if path else history_path()
    max_turns = history_max_turns() if max_turns is None else max_turns
    max_bytes = history_max_bytes() if max_bytes is None else max_bytes
    records = _read_history(target)
    kept = []
    by_conversation: dict[str, list[dict]] = {}
    for record in records:
        by_conversation.setdefault(record["conversation"], []).append(record)
    for conversation, items in by_conversation.items():
        items.sort(key=lambda r: (r.get("seq") if isinstance(r.get("seq"), int) else 0,
                                  r.get("ts") or 0))
        kept.extend(items[-max_turns:])
    kept.sort(key=lambda r: (r.get("ts") or 0, r.get("seq") or 0))
    # If still too large, drop oldest whole conversations' oldest turns
    # until the serialised size fits (keeps ordering for what remains).
    while kept and len(json.dumps(kept)) > max_bytes:
        kept.pop(0)
    _write_history(target, kept)
    return len(kept)
