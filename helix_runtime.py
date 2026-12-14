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
