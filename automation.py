"""Bounded automations and the local scheduler (MASTER section 10).

Automation records live in the same ``HELIX_TOOLS_CONFIG`` document the
gatekeeper reads, under ``automations``:

    {
      "automation_owner": "owner-id",        # or HELIX_AUTOMATION_OWNER
      "max_automations": 32,
      "automations": [
        {"name": "ping", "trigger": {"kind": "interval", "every_seconds": 60},
         "action": {"tool": "echo", "args": {"text": "pong"}}}
      ]
    }

Trigger kinds this runtime can honestly honour:

* ``interval``   every N seconds, one run per due slot;
* ``schedule``   daily at ``HH:MM`` local time, once per day;
* ``event``      ``dm`` or ``acp_prompt`` from a door this agent owns.

Anything else is refused as ``automation-trigger-unsupported``; there is
no fake "scheduled" flag.

The action is a declared, allow-listed, **non-consequential** tool run
through ``ToolRegistry.execute`` (the same gatekeeper as a model call), so
revoking the allow-list also stops the automation at its next run. A
consequential tool is refused at create time: an automation must not be a
way to spend an approval the owner never saw.

Every create/delete writes an owner-hashed receipt; every run writes one
``automation-run`` receipt with the automation name, trigger kind, tool
and decision only. Arguments and tool output never reach a receipt, and a
secret-like argument must be a reference (``vault:``/``ref:``/``env:``).

Restart catch-up rule (``catch-up-coalesced-v1``): on (re)start the
relay calls :meth:`Scheduler.catch_up` once. Each overdue interval or
daily automation then runs exactly once, however many windows were
missed while down; the receipt records ``via="catch-up"`` and
``coalesced_missed`` (the number of missed windows collapsed into that
single run). Missed windows are never replayed individually.

Honest limits (also in docs/runtime-contract.md): the scheduler is an
in-process loop, not a daemon and not distributed; a process restart loses
the tick it was waiting on (``last_run`` is persisted, so the next tick
does not replay a missed run one by one; instead the coalesced catch-up
above runs once); event triggers only fire for doors wired in this repo.
"""

import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path

import helix_runtime as runtime
import toolbelt

CODE_PREFIX = "automation-"
CODE_MALFORMED = CODE_PREFIX + "malformed"
CODE_DUPLICATE = CODE_PREFIX + "duplicate"
CODE_UNKNOWN = CODE_PREFIX + "unknown"
CODE_LIMIT = CODE_PREFIX + "limit"
CODE_TRIGGER = CODE_PREFIX + "trigger-unsupported"
CODE_ACTION = CODE_PREFIX + "action-refused"
CODE_OWNER = CODE_PREFIX + "owner-required"
CODE_OWNER_MISMATCH = CODE_PREFIX + "owner-mismatch"
CODE_CONFIG = CODE_PREFIX + "config-invalid"
CODE_SECRET_INLINE = CODE_PREFIX + "secret-inline"
CODE_CONSEQUENTIAL = CODE_PREFIX + "consequential-refused"

DEFAULT_MAX_AUTOMATIONS = 32
MAX_ARG_BYTES = 2048
MAX_DESCRIPTION_CHARS = 200
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
TIME_RE = re.compile(r"^([01][0-9]|2[0-3]):([0-5][0-9])$")
EVENT_KINDS = frozenset({"dm", "acp_prompt"})
SECRET_KEYS = frozenset({
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "private_key", "nsec", "credential", "auth",
})
REFERENCE_PREFIXES = ("vault:", "ref:", "env:")
COALESCING_RULE = "catch-up-coalesced-v1"


class AutomationError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__("%s: %s" % (code, detail or code))


def config_path(path=None) -> Path:
    return Path(path) if path else toolbelt.config_path()


def _read(path: Path, *, required: bool) -> dict:
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        if required:
            raise AutomationError(CODE_CONFIG, "config file is missing")
        return {}
    except (OSError, ValueError) as exc:
        raise AutomationError(CODE_CONFIG, "config unreadable or not JSON") from exc
    if not isinstance(data, dict):
        raise AutomationError(CODE_CONFIG, "config is not an object")
    return data


def _write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, tmp = tempfile.mkstemp(prefix=".automations-", dir=str(path.parent))
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2, sort_keys=True)
            stream.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except OSError as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise AutomationError(CODE_CONFIG, "could not write config") from exc


def _hash(value: str) -> str:
    return hashlib.sha256(str(value).encode()).hexdigest()[:16]


def _receipt(decision: str, name: str, *, owner: str = "",
             trigger: str = "", action: str = "", reason: str = "",
             path=None) -> dict:
    record = {"v": 1, "receipt": "automation", "decision": decision,
              "automation": name or "?"}
    if owner:
        record["owner_hash"] = _hash(owner)
    if trigger:
        record["trigger"] = trigger
    if action:
        record["action"] = action
    if reason:
        record["reason"] = reason
    runtime.append_receipt(record, path=Path(path) if path else None)
    return record


def _refuse(code: str, name: str = "", *, owner: str = "",
            detail: str = "", path=None) -> None:
    _receipt("refused", name, owner=owner, reason=code, path=path)
    raise AutomationError(code, detail)


def _records(data: dict) -> list:
    raw = data.get("automations", [])
    if not isinstance(raw, list):
        raise AutomationError(CODE_CONFIG, "automations must be a list")
    return raw


def _max_automations(data: dict) -> int:
    raw = data.get("max_automations", DEFAULT_MAX_AUTOMATIONS)
    if isinstance(raw, bool) or not isinstance(raw, int) or not 1 <= raw <= 256:
        raise AutomationError(CODE_CONFIG, "max_automations must be 1..256")
    return raw


def _owner(data: dict) -> str:
    owner = data.get("automation_owner")
    if not isinstance(owner, str) or not owner.strip():
        owner = os.environ.get("HELIX_AUTOMATION_OWNER", "").strip()
    return owner.strip() if isinstance(owner, str) else ""


def _check_secrets(value, name: str) -> None:
    """Secret-like arguments must be references, never inline values."""
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in SECRET_KEYS:
                if not (isinstance(item, str)
                        and item.startswith(REFERENCE_PREFIXES)):
                    raise AutomationError(
                        CODE_SECRET_INLINE,
                        "use vault:/ref:/env: for %s" % key)
            else:
                _check_secrets(item, name)
    elif isinstance(value, list):
        for item in value:
            _check_secrets(item, name)


def _validate_trigger(trigger) -> dict:
    if not isinstance(trigger, dict):
        raise AutomationError(CODE_MALFORMED, "trigger must be an object")
    kind = trigger.get("kind")
    if kind == "interval":
        every = trigger.get("every_seconds")
        if isinstance(every, bool) or not isinstance(every, int) or not 1 <= every <= 86400:
            raise AutomationError(CODE_MALFORMED,
                                  "every_seconds must be 1..86400")
        return {"kind": "interval", "every_seconds": every}
    if kind == "schedule":
        at = trigger.get("at")
        if not isinstance(at, str) or not TIME_RE.match(at):
            raise AutomationError(CODE_MALFORMED, "at must be HH:MM")
        return {"kind": "schedule", "at": at}
    if kind == "event":
        event = trigger.get("event")
        if event not in EVENT_KINDS:
            raise AutomationError(CODE_TRIGGER,
                                  "event must be one of %s"
                                  % ", ".join(sorted(EVENT_KINDS)))
        return {"kind": "event", "event": event}
    raise AutomationError(CODE_TRIGGER,
                          "kind must be interval, schedule or event")


def _validate_action(action, registry, name: str) -> dict:
    if not isinstance(action, dict):
        raise AutomationError(CODE_MALFORMED, "action must be an object")
    tool_name = action.get("tool")
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise AutomationError(CODE_MALFORMED, "action.tool is required")
    tool_name = tool_name.strip()
    args = action.get("args", {})
    if not isinstance(args, dict):
        raise AutomationError(CODE_MALFORMED, "action.args must be an object")
    if len(json.dumps(args, sort_keys=True, default=str)) > MAX_ARG_BYTES:
        raise AutomationError(CODE_MALFORMED, "action.args too large")
    tool = registry.tools.get(tool_name)
    if tool is None:
        raise AutomationError(CODE_ACTION, "tool is not declared")
    allow = registry.allowed()
    if allow is None or tool_name not in allow:
        raise AutomationError(CODE_ACTION, "tool is not allow-listed")
    if tool.consequential:
        raise AutomationError(CODE_CONSEQUENTIAL,
                              "a consequential tool needs owner approval")
    _check_secrets(args, name)
    return {"tool": tool_name, "args": args}


def validate_record(record, registry) -> dict:
    """Normalised automation record or a named refusal (no write)."""
    if not isinstance(record, dict):
        raise AutomationError(CODE_MALFORMED, "record must be an object")
    name = record.get("name")
    if not isinstance(name, str) or not NAME_RE.match(name.strip()):
        raise AutomationError(CODE_MALFORMED, "name is invalid")
    name = name.strip()
    description = record.get("description", "")
    if not isinstance(description, str) or len(description) > MAX_DESCRIPTION_CHARS:
        raise AutomationError(CODE_MALFORMED, "description is invalid")
    return {"name": name, "description": description,
            "trigger": _validate_trigger(record.get("trigger")),
            "action": _validate_action(record.get("action"), registry, name)}


def create(record, owner: str, *, path=None, receipts=None, clock=time.time) -> dict:
    """Create one automation; create/delete are owner-only."""
    target = config_path(path)
    data = _read(target, required=True)
    configured = _owner(data)
    if not configured:
        _refuse(CODE_OWNER, detail="set automation_owner", path=receipts)
    if str(owner or "") != configured:
        _refuse(CODE_OWNER_MISMATCH, path=receipts)
    registry = toolbelt.load_registry(target)
    try:
        clean = validate_record(record, registry)
    except AutomationError as exc:
        _refuse(exc.code, str((record or {}).get("name", ""))
                if isinstance(record, dict) else "", owner=owner,
                detail=exc.detail, path=receipts)
    records = _records(data)
    if any(isinstance(r, dict) and r.get("name") == clean["name"]
           for r in records):
        _refuse(CODE_DUPLICATE, clean["name"], owner=owner, path=receipts)
    if len(records) >= _max_automations(data):
        _refuse(CODE_LIMIT, clean["name"], owner=owner, path=receipts)
    now = float(clock())
    clean["created_at"] = round(now, 3)
    clean["created_by"] = _hash(owner)
    clean["last_run"] = round(now, 3)
    data["automations"] = records + [clean]
    _write(target, data)
    _receipt("created", clean["name"], owner=owner,
             trigger=clean["trigger"]["kind"],
             action=clean["action"]["tool"], path=receipts)
    return dict(clean)


def delete(name: str, owner: str, *, path=None, receipts=None) -> dict:
    target = config_path(path)
    data = _read(target, required=True)
    configured = _owner(data)
    if not configured:
        _refuse(CODE_OWNER, name, detail="set automation_owner", path=receipts)
    if str(owner or "") != configured:
        _refuse(CODE_OWNER_MISMATCH, name, owner=owner, path=receipts)
    records = _records(data)
    kept = [r for r in records
            if not (isinstance(r, dict) and r.get("name") == name)]
    if len(kept) == len(records):
        _refuse(CODE_UNKNOWN, name, owner=owner, path=receipts)
    victim = next(r for r in records
                  if isinstance(r, dict) and r.get("name") == name)
    data["automations"] = kept
    _write(target, data)
    _receipt("deleted", name, owner=owner,
             trigger=str((victim.get("trigger") or {}).get("kind", "")),
             action=str((victim.get("action") or {}).get("tool", "")),
             path=receipts)
    return {"name": name, "deleted": True}


def list_automations(*, path=None) -> list[dict]:
    data = _read(config_path(path), required=False)
    out = []
    for entry in _records(data):
        if not isinstance(entry, dict) or not entry.get("name"):
            raise AutomationError(CODE_CONFIG, "automations has a bad entry")
        out.append({
            "name": str(entry["name"]),
            "description": str(entry.get("description", "") or ""),
            "trigger": dict(entry.get("trigger") or {}),
            "action": {"tool": str((entry.get("action") or {}).get("tool", "")),
                       "args": dict((entry.get("action") or {}).get("args") or {})},
            "last_run": entry.get("last_run"),
            "created_at": entry.get("created_at"),
        })
    return out


def _due(trigger: dict, now: float, last_run) -> bool:
    if trigger.get("kind") == "interval":
        return last_run is None or now - float(last_run) >= trigger["every_seconds"]
    if trigger.get("kind") == "schedule":
        hour, minute = (int(part) for part in trigger["at"].split(":"))
        local = time.localtime(now)
        target = time.mktime((local.tm_year, local.tm_mon, local.tm_mday,
                              hour, minute, 0, 0, 0, -1))
        if now < target:
            return False
        if last_run is None:
            return True
        previous = time.localtime(float(last_run))
        ran_today = (previous.tm_year == local.tm_year
                     and previous.tm_yday == local.tm_yday
                     and float(last_run) >= target)
        return not ran_today
    return False


def _missed(trigger: dict, now: float, last_run) -> int:
    """Missed windows collapsed into one run (catch-up-coalesced-v1)."""
    if last_run is None:
        return 1
    elapsed = now - float(last_run)
    if trigger.get("kind") == "interval":
        every = int(trigger.get("every_seconds") or 0)
        return max(1, int(elapsed // every)) if every else 1
    if trigger.get("kind") == "schedule":
        then = time.localtime(float(last_run))
        today = time.localtime(now)
        days = (time.mktime((today.tm_year, today.tm_mon, today.tm_mday,
                             0, 0, 0, 0, 0, -1))
                - time.mktime((then.tm_year, then.tm_mon, then.tm_mday,
                               0, 0, 0, 0, 0, -1)))
        return max(1, int(round(days / 86400)))
    return 0


class Scheduler:
    """One in-process scheduler; ``tick`` and ``fire_event`` run actions."""

    def __init__(self, *, path=None, receipts=None, clock=time.time):
        self.path = config_path(path)
        self.receipts = Path(receipts) if receipts else None
        self.clock = clock

    # -- run one action ---------------------------------------------------
    def _run(self, record: dict, now: float, event: str = "",
             via: str = "tick", missed: int = 0) -> dict:
        name = str(record.get("name", "?"))
        trigger = record.get("trigger") or {}
        action = record.get("action") or {}
        tool_name = str(action.get("tool", ""))
        args = action.get("args") if isinstance(action.get("args"), dict) else {}
        decision, reason, fault = "executed", "ok", ""
        try:
            registry = toolbelt.load_registry(self.path)
            tool = registry.tools.get(tool_name)
            if tool is not None and tool.consequential:
                # Re-checked at run time too: a tool that became
                # consequential after create must never run unattended.
                decision, reason, fault = "refused", CODE_CONSEQUENTIAL, "refused"
            else:
                ok, payload = registry.execute(
                    tool_name, args,
                    receipts=str(self.receipts) if self.receipts else None)
                if not ok:
                    decision = "refused"
                    reason = str(payload or "refused")
                    fault = toolbelt.fault_class(reason)
        except Exception as exc:  # never let one job kill the loop
            decision, reason = "failed", "error:" + type(exc).__name__
        receipt = {
            "v": 1, "receipt": "automation-run", "automation": name,
            "trigger": str(trigger.get("kind", "")), "event": event,
            "via": via,
            "action": tool_name, "decision": decision, "reason": reason,
            "fault": fault, "ts": round(now, 3),
        }
        if missed > 1:
            receipt["coalesced_missed"] = int(missed)
            receipt["coalescing_rule"] = COALESCING_RULE
        runtime.append_receipt(receipt, path=self.receipts)
        return receipt

    def _mark(self, data: dict, name: str, now: float) -> None:
        for entry in _records(data):
            if isinstance(entry, dict) and entry.get("name") == name:
                entry["last_run"] = round(now, 3)
                break
        _write(self.path, data)

    # -- due jobs ---------------------------------------------------------
    def _tick_due(self, now: float, via: str) -> list[dict]:
        try:
            data = _read(self.path, required=False)
            records = _records(data)
        except AutomationError:
            return []  # a bad config is reported by create/list, not a crash
        runs = []
        changed = False
        for record in records:
            if not isinstance(record, dict):
                continue
            trigger = record.get("trigger") or {}
            if trigger.get("kind") not in ("interval", "schedule"):
                continue
            if not _due(trigger, now, record.get("last_run")):
                continue
            # catch-up-coalesced-v1: one run for all missed windows.
            missed = _missed(trigger, now, record.get("last_run"))
            runs.append(self._run(record, now, via=via, missed=missed))
            record["last_run"] = round(now, 3)
            changed = True
        if changed:
            try:
                _write(self.path, data)
            except AutomationError:
                pass
        return runs

    def tick(self, now: float | None = None) -> list[dict]:
        return self._tick_due(float(self.clock() if now is None else now),
                              "tick")

    def catch_up(self, now: float | None = None) -> list[dict]:
        """Restart catch-up: each overdue job runs once, coalesced."""
        return self._tick_due(float(self.clock() if now is None else now),
                              "catch-up")

    # -- event jobs -------------------------------------------------------
    def fire_event(self, event: str, identity: str = "", *,
                   now: float | None = None) -> list[dict]:
        now = float(self.clock() if now is None else now)
        try:
            data = _read(self.path, required=False)
            records = _records(data)
        except AutomationError:
            return []
        runs = []
        changed = False
        for record in records:
            if not isinstance(record, dict):
                continue
            trigger = record.get("trigger") or {}
            if trigger.get("kind") != "event":
                continue
            if trigger.get("event") != event:
                continue
            runs.append(self._run(record, now, event=event, via="event"))
            record["last_run"] = round(now, 3)
            changed = True
        if changed:
            try:
                _write(self.path, data)
            except AutomationError:
                pass
        return runs

    def run_now(self, name: str, *, now: float | None = None) -> dict | None:
        now = float(self.clock() if now is None else now)
        try:
            data = _read(self.path, required=False)
        except AutomationError:
            return None
        for record in _records(data):
            if isinstance(record, dict) and record.get("name") == name:
                receipt = self._run(record, now, event="manual", via="manual")
                record["last_run"] = round(now, 3)
                try:
                    _write(self.path, data)
                except AutomationError:
                    pass
                return receipt
        return None


def fire_event(event: str, identity: str = "") -> list[dict]:
    """Door helper: run event automations for an event this agent owns."""
    return Scheduler().fire_event(event, identity)
