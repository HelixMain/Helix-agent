"""Durable per-task tool-call history (MASTER-CHECKLIST section 10).

The shared receipt log answers "what did this agent do" across every task.
This module answers "what happened in *this* task", in order, after a
restart, without replaying anything:

    <state dir>/tool-history/<task id>.jsonl

One line per call attempt:

    {"v": 1, "receipt": "tool_call", "task_id", "ts", "tool", "source",
     "transport", "params_digest", "decision": "granted"|"refused"|"failed",
     "reason", "fault", "attempt", "call_id"}

Rules:

* **digest, never values.** ``params_digest`` is the same SHA-256 digest the
  tool receipt carries; argument values, tool output and credentials are
  never written here. A report can say *which* call failed, not what it
  carried.
* **owner-only, append-only.** 0600, one ``os.write`` per line, parent
  directory created on demand. Never raises: a history write that fails
  returns ``None`` and the call still leaves its receipt in the shared log.
* **reachable without re-running.** :func:`read` and :func:`report` only
  parse the file. ``agent.py --tool-history TASK`` prints either.
* **replay is refused, not replayed.** :func:`was_granted` lets the tool
  registry refuse a call id that already executed in the same task, so a
  provider that repeats an id cannot run the same action twice. Only
  ``granted`` records block: a refusal (for example a missing approval)
  may be retried later with the same id once the owner approves.

Honest limits, repeated in ``docs/runtime-contract.md``:

* the history is a local append-only journal. It is not fsynced, so a hard
  power loss can lose the last line; a crash between the tool call and the
  append can leave an executed call unrecorded. The shared receipt log has
  the same exposure.
* a record proves what this runtime decided, not what a remote server did
  with a request it may have received before the timeout.
* replay protection is per task and per non-empty call id. A model that
  omits the id, or a caller that starts a new task, gets a new call.
* files are never pruned here; growth is one short line per attempt in an
  operator-owned state directory.
"""

import hashlib
import json
import os
import time
from pathlib import Path

import helix_runtime as runtime

HISTORY_VERSION = 1

GRANTED = "granted"
REFUSED = "refused"
FAILED = "failed"

#: Failure classes a caller can branch on; names, not prose.
FAULTS = ("transport", "timeout", "refused", "approval-required",
          "schema-invalid", "execution")

_SAFE_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


def history_dir() -> Path:
    """Where per-task histories live (HELIX_TOOL_HISTORY_DIR, else state)."""
    override = os.environ.get("HELIX_TOOL_HISTORY_DIR", "").strip()
    return Path(override) if override else runtime.state_dir() / "tool-history"


def _task_name(task_id: str) -> str:
    """A file name that cannot escape the history directory or collide oddly."""
    text = str(task_id or "").strip()
    if text and set(text) <= _SAFE_CHARS and len(text) <= 128:
        return text
    return hashlib.sha256(text.encode()).hexdigest()[:32] or "task-unknown"


def path_for(task_id: str, *, directory: str | Path | None = None) -> Path:
    base = Path(directory) if directory else history_dir()
    return base / (_task_name(task_id) + ".jsonl")


def _digest_args(args) -> str:
    if args is None:
        return ""
    payload = json.dumps(args, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, default=str)
    return hashlib.sha256(payload.encode()).hexdigest()


def record(task_id: str, tool: str, decision: str, reason: str, *,
           source: str = "", args=None, params_digest: str | None = None,
           fault: str = "", transport: str = "", attempt: int = 1,
           call_id: str = "", ts: float | None = None,
           path: str | Path | None = None) -> dict | None:
    """Append one attempt to the task's history. Never raises.

    ``decision`` is one of granted/refused/failed; an unknown value is
    recorded as refused rather than trusted, because an audit trail that
    invents a fourth outcome is worse than one that is strict.
    """
    target = Path(path) if path else path_for(task_id)
    entry = {
        "v": HISTORY_VERSION,
        "receipt": "tool_call",
        "task_id": str(task_id or ""),
        "ts": round(float(ts if ts is not None else time.time()), 3),
        "tool": str(tool or ""),
        "source": str(source or ""),
        "transport": str(transport or ""),
        "params_digest": params_digest if params_digest is not None
        else _digest_args(args),
        "decision": decision if decision in (GRANTED, REFUSED, FAILED) else REFUSED,
        "reason": str(reason or "")[:160],
        "fault": fault if fault in FAULTS else "",
        "attempt": max(1, int(attempt)),
    }
    if call_id:
        entry["call_id"] = str(call_id)[:128]
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        line = (json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n").encode()
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
    except OSError:
        return None
    return entry


def read(task_id: str, *, path: str | Path | None = None) -> list[dict]:
    """Every readable attempt for a task, oldest first; torn lines skipped."""
    target = Path(path) if path else path_for(task_id)
    try:
        raw = target.read_text()
    except OSError:
        return []
    records = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and entry.get("receipt") == "tool_call":
            records.append(entry)
    return records


def was_granted(task_id: str, call_id: str, *,
                path: str | Path | None = None) -> bool:
    """True when this call id already executed in this task.

    Only ``granted`` blocks a replay: a refused attempt may be tried again
    once its cause is fixed (for example, after the owner approves it).
    """
    if not call_id:
        return False
    return any(entry.get("decision") == GRANTED
               and entry.get("call_id") == call_id
               for entry in read(task_id, path=path))


def report(task_id: str, *, path: str | Path | None = None) -> dict:
    """A read-only summary for an operator or a test; never executes a tool."""
    target = Path(path) if path else path_for(task_id)
    records = read(task_id, path=target)
    counts = {GRANTED: 0, REFUSED: 0, FAILED: 0}
    tools: dict[str, dict] = {}
    faults: dict[str, int] = {}
    for entry in records:
        counts[entry.get("decision", REFUSED)] = (
            counts.get(entry.get("decision", REFUSED), 0) + 1)
        name = entry.get("tool") or "?"
        slot = tools.setdefault(name, {GRANTED: 0, REFUSED: 0, FAILED: 0,
                                       "attempts": 0})
        slot[entry.get("decision", REFUSED)] = (
            slot.get(entry.get("decision", REFUSED), 0) + 1)
        slot["attempts"] += 1
        if entry.get("fault"):
            faults[entry["fault"]] = faults.get(entry["fault"], 0) + 1
    return {
        "task_id": str(task_id or ""),
        "path": str(target),
        "exists": target.exists(),
        "records": records,
        "counts": counts,
        "tools": tools,
        "faults": faults,
        "first_ts": records[0]["ts"] if records else None,
        "last_ts": records[-1]["ts"] if records else None,
    }


def render(report: dict) -> str:
    """Human lines for one task: attempts in order, then counts."""
    if not report["records"]:
        return "tool history: no records for task %s (looked in %s)" % (
            report["task_id"], report["path"])
    lines = []
    for index, entry in enumerate(report["records"], 1):
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(entry.get("ts", 0)))
        lines.append("%2d. %s %-8s %-24s attempt %d%s%s" % (
            index, stamp, entry.get("decision", "?").upper(), entry.get("tool", "?"),
            entry.get("attempt", 1),
            (" reason=%s" % entry["reason"]) if entry.get("reason") else "",
            (" fault=%s" % entry["fault"]) if entry.get("fault") else ""))
    counts = report["counts"]
    lines.append("granted=%d refused=%d failed=%d (digests only, no argument values)"
                 % (counts[GRANTED], counts[REFUSED], counts[FAILED]))
    return "\n".join(lines)
