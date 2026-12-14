"""Agent lifecycle events for helix-agent (Wave 2, section 6).

created / started / stopped / suspended / resumed are appended to one
persistent JSONL log beside the other runtime state. A supervisor (or a
person with ``tail``) reads that file without connecting to the agent,
no socket, queue or handshake involved, and the history survives a
restart because nothing is kept in memory:

    {"v":1,"seq":7,"ts":1765...,"event":"started",
     "agent":"a1b2c3d4e5f6a7b8","pid":4242,"reason":"startup"}

Record fields are identity, counters and a short free-text reason only —
never message bodies, prompts, keys or tool arguments.
"""

import json
import logging
import os
import signal
import threading
import time
from pathlib import Path

import helix_runtime as runtime

log = logging.getLogger("helix-agent")

LIFECYCLE_VERSION = 1
EVENTS = ("created", "started", "stopped", "suspended", "resumed")
# Supervisor-facing state derived from the last event.
_STATUS = {
    "created": "created",
    "started": "running",
    "resumed": "running",
    "suspended": "suspended",
    "stopped": "stopped",
}

_exit_hook_installed = False
_hook_lock = threading.Lock()


def enabled() -> bool:
    return os.environ.get("HELIX_LIFECYCLE", "1").lower() not in {"0", "false", "no"}


def lifecycle_path() -> Path:
    override = os.environ.get("HELIX_LIFECYCLE_PATH", "").strip()
    return Path(override) if override else runtime.state_dir() / "lifecycle.jsonl"


def max_events() -> int:
    return runtime._env_int("HELIX_LIFECYCLE_MAX_EVENTS", 2000, minimum=10)


def _read_raw(path: Path) -> list[dict]:
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return []
    records = []
    for line in lines:
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if (isinstance(record, dict) and record.get("event") in EVENTS
                and isinstance(record.get("seq"), int)):
            records.append(record)
    records.sort(key=lambda r: r["seq"])
    return records


def _next_seq(records: list[dict]) -> int:
    return (records[-1]["seq"] if records else 0) + 1


def _compact(path: Path, records: list[dict]) -> None:
    """Keep the newest events so the file stays bounded for a supervisor."""
    kept = records[-max_events():]
    try:
        tmp = path.with_name(path.name + ".tmp")
        with open(tmp, "w") as fh:
            for record in kept:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
        os.chmod(tmp, 0o600)
        tmp.replace(path)
    except OSError as exc:
        log.warning("lifecycle: could not compact log: %s", type(exc).__name__)


def emit(event: str, *, agent: str = "", reason: str = "", path: str | Path | None = None,
         extra: dict | None = None) -> dict | None:
    """Append one lifecycle event. Returns the record, or None on failure.

    Failure to write the log never stops the agent; it is logged at WARNING
    and the caller carries on. An unknown event name is refused.
    """
    if event not in EVENTS:
        raise ValueError("lifecycle: unknown event %r" % (event,))
    if not enabled():
        return None
    target = Path(path) if path else lifecycle_path()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        records = _read_raw(target)
        record = {
            "v": LIFECYCLE_VERSION,
            "seq": _next_seq(records),
            "ts": round(time.time(), 3),
            "event": event,
            "agent": (agent or "")[:32],
            "pid": os.getpid(),
            "reason": (reason or "")[:120],
        }
        if extra:
            record.update({str(k): v for k, v in extra.items()})
        line = (json.dumps(record, sort_keys=True) + "\n").encode()
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
        if len(records) + 1 > max_events():
            _compact(target, records + [record])
        log.info("lifecycle: %s seq=%d%s", event, record["seq"],
                 (" reason=" + record["reason"]) if record["reason"] else "")
        return record
    except OSError as exc:
        log.warning("lifecycle: could not append event %s: %s", event, type(exc).__name__)
        return None


# ── Reading (supervisor side, file only) ────────────────────────────────────
def read_events(*, since_seq: int = 0, limit: int | None = None,
                path: str | Path | None = None) -> list[dict]:
    records = [r for r in _read_raw(Path(path) if path else lifecycle_path())
               if r["seq"] > since_seq]
    if limit is not None:
        records = records[-limit:] if limit > 0 else []
    return records


def last_event(*, path: str | Path | None = None) -> dict | None:
    records = _read_raw(Path(path) if path else lifecycle_path())
    return records[-1] if records else None


def status(*, path: str | Path | None = None) -> dict:
    """Supervisor view of the agent: state plus the event that set it."""
    record = last_event(path=path)
    if record is None:
        return {"status": "unknown", "event": "", "seq": 0, "ts": None, "agent": ""}
    return {"status": _STATUS.get(record["event"], "unknown"),
            "event": record["event"], "seq": record["seq"],
            "ts": record.get("ts"), "agent": record.get("agent", "")}


# ── Agent-side transitions ──────────────────────────────────────────────────
def startup(agent: str = "", *, reason: str = "startup",
            path: str | Path | None = None) -> dict:
    """Emit created on the very first run, then started."""
    target = Path(path) if path else lifecycle_path()
    if not _read_raw(target):
        emit("created", agent=agent, reason="first run", path=target)
    emit("started", agent=agent, reason=reason, path=target)
    return status(path=target)


def suspend(reason: str = "", *, agent: str = "", path: str | Path | None = None) -> dict | None:
    """Agent temporarily not serving (e.g. relay session lost)."""
    current = status(path=path)
    if current["status"] == "suspended":
        return None
    return emit("suspended", agent=agent or current.get("agent", ""),
                reason=reason or "suspended", path=path)


def resume(reason: str = "", *, agent: str = "", path: str | Path | None = None) -> dict | None:
    """Back to serving; only emitted when the last state was suspended."""
    current = status(path=path)
    if current["status"] != "suspended":
        return None
    return emit("resumed", agent=agent or current.get("agent", ""),
                reason=reason or "resumed", path=path)


def shutdown(reason: str = "shutdown", *, agent: str = "",
             path: str | Path | None = None) -> dict | None:
    """Stopped, emitted once even if called twice (exit hook + finally)."""
    current = status(path=path)
    if current["status"] == "stopped":
        return None
    return emit("stopped", agent=agent or current.get("agent", ""),
                reason=reason, path=path)


def install_exit_hooks(agent: str = "", *, path: str | Path | None = None) -> None:
    """Record stopped on normal exit and on SIGTERM/SIGINT.

    Safe to call more than once; the handler is installed at most once per
    process and only from the main thread (signal handlers cannot be set
    elsewhere).
    """
    global _exit_hook_installed
    with _hook_lock:
        if _exit_hook_installed:
            return
        _exit_hook_installed = True

    import atexit

    atexit.register(lambda: shutdown("atexit", agent=agent, path=path))

    if threading.current_thread() is not threading.main_thread():
        return

    def _handler(signum, _frame):
        shutdown("signal:%s" % getattr(signal.Signals(signum), "name", signum),
                 agent=agent, path=path)
        # Restore default handling so the exit status still reflects the signal.
        signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)

    for signum in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(signum, _handler)
        except (ValueError, OSError):  # pragma: no cover - platform dependent
            pass
