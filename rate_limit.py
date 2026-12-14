"""Per-identity rate limiting and abuse detection (MASTER section 13).

Config lives in the provider registry (HELIX_CONFIG) under ``rate_limits``
and is re-read on every check through the registry stat-keyed cache, so a
policy edit takes effect without a restart. Defaults below are this
runtime documented defaults, not a user policy: an operator who writes
``rate_limits`` overrides them.

    inbound_per_minute   60     authenticated DMs / call-signals / ACP prompts
    tool_per_minute      120    tool calls carrying a sender identity
    window_seconds       60
    abuse_threshold      10     refusals inside the window -> abuse-detected
    max_identities       1024   bounded state; least-recently-seen evicted

A missing registry file falls back to these defaults (provider selection
refuses separately). A registry that exists but carries an invalid
``rate_limits`` section fails closed as ``rate-limit-config-invalid``.

State is in-process only and bounded: timestamps older than the window
are pruned, refusal stamps (and the codes seen) are capped, and
identities beyond ``max_identities`` evict the least recently seen.
Refusals write a receipt (subject hash only, never message text) and a
counter, and go to the alert sink as structured fields only. Once the
threshold trips, one ``abuse-detected`` alert is emitted per actor per
window; later refusals inside that window keep the receipt and stay
silent, so an alert is never duplicated.
"""
import hashlib
import logging
import time
from collections import OrderedDict, deque

log = logging.getLogger("helix-agent")

CODE_SENDER = "rate-limited-sender"
CODE_ABUSE = "abuse-detected"
CODE_CONFIG = "rate-limit-config-invalid"
CODES = (CODE_SENDER, CODE_ABUSE, CODE_CONFIG)

DEFAULTS = {
    "inbound_per_minute": 60,
    "tool_per_minute": 120,
    "window_seconds": 60,
    "abuse_threshold": 10,
    "max_identities": 1024,
}
KEYS = frozenset(DEFAULTS)
_CAPS = {"inbound_per_minute": 100000, "tool_per_minute": 100000,
         "window_seconds": 86400, "abuse_threshold": 100000,
         "max_identities": 100000}
_MAX_REFUSAL_STAMPS = 32
_MAX_CODE_STAMPS = 32


class RateLimitConfigError(RuntimeError):
    code = CODE_CONFIG


def validate_limits(section) -> dict:
    """Normalised limits or a named refusal. Shared with config_registry."""
    if section is None:
        return dict(DEFAULTS)
    if not isinstance(section, dict):
        raise RateLimitConfigError("rate_limits must be an object")
    unknown = sorted(str(k) for k in section if k not in KEYS)
    if unknown:
        raise RateLimitConfigError(
            "rate_limits has unknown field(s): %s" % ", ".join(unknown))
    out = dict(DEFAULTS)
    for key, value in section.items():
        if isinstance(value, bool) or not isinstance(value, int):
            raise RateLimitConfigError(
                "rate_limits.%s must be an integer" % key)
        if value < 1 or value > _CAPS[key]:
            raise RateLimitConfigError(
                "rate_limits.%s out of range 1..%d" % (key, _CAPS[key]))
        out[key] = value
    return out


def load_limits() -> dict:
    """Current limits from HELIX_CONFIG; defaults only when it is missing."""
    import config_registry
    try:
        registry = config_registry.load()
    except config_registry.RegistryMissing:
        return dict(DEFAULTS)
    except config_registry.RegistryError as exc:
        raise RateLimitConfigError(str(exc)) from exc
    return registry.rate_limits()


def _hash(identity: str) -> str:
    return hashlib.sha256(str(identity).encode()).hexdigest()[:16]


class Limiter:
    """Bounded sliding-window limiter, one bucket set per kind."""

    def __init__(self, clock=time.time):
        self.clock = clock
        # kind -> OrderedDict[identity, {"ok": deque, "refused": deque}]
        self.buckets = {"inbound": OrderedDict(), "tool": OrderedDict()}
        self.counters = {code: 0 for code in CODES}

    def reset(self):
        for bucket in self.buckets.values():
            bucket.clear()
        for code in self.counters:
            self.counters[code] = 0

    def identity_count(self) -> int:
        return sum(len(b) for b in self.buckets.values())

    def _receipt(self, kind, identity, code):
        subject = _hash(identity)
        try:
            import helix_runtime as runtime
            runtime.append_receipt({
                "v": 1, "receipt": "rate-limit", "decision": "refused",
                "reason": code, "kind": kind, "subject_hash": subject,
                "count": self.counters[code]})
        except Exception:
            pass
        return subject

    def _emit(self, event):
        try:
            import alerts
            alerts.AlertSink().emit(event)
        except Exception:
            pass

    def _refuse(self, kind, identity, code, limits):
        """A refusal with no per-actor state (config invalid)."""
        self.counters[code] = self.counters.get(code, 0) + 1
        subject = self._receipt(kind, identity, code)
        self._emit({"alert": "rate-limit", "kind": kind, "code": code,
                    "count": self.counters[code], "hash": subject})
        log.error("ALERT rate-limit refused kind=%s reason=%s subject=%s",
                  kind, code, subject[:12])
        return False, code

    def _refuse_actor(self, kind, identity, entry, code, now, limits):
        """Record one refusal; escalate to *one* abuse alert per window.

        The refusal stamp, the code seen and the alert time all live in the
        actor's bucket, so the state stays bounded and a second offence in
        the same window only writes a receipt, never a duplicate alert.
        """
        window = limits["window_seconds"]
        entry["refused"].append(now)
        while len(entry["refused"]) > _MAX_REFUSAL_STAMPS:
            entry["refused"].popleft()
        entry["codes"].append((now, code))
        while len(entry["codes"]) > _MAX_CODE_STAMPS:
            entry["codes"].popleft()
        if len(entry["refused"]) >= limits["abuse_threshold"]:
            code = CODE_ABUSE
        self.counters[code] = self.counters.get(code, 0) + 1
        subject = self._receipt(kind, identity, code)
        alert = True
        if code == CODE_ABUSE:
            last = entry.get("alerted_at")
            alert = last is None or now - last > window
            if alert:
                entry["alerted_at"] = now
        if alert:
            event = {"alert": "rate-limit", "kind": kind, "code": code,
                     "count": self.counters[code], "hash": subject}
            if code == CODE_ABUSE:
                seen = sorted({c for stamp, c in entry["codes"]
                               if now - stamp <= window})
                event = {"alert": "abuse-detected", "kind": kind,
                         "code": code, "hash": subject,
                         "count": len(entry["refused"]),
                         "allowed": len(entry["ok"]),
                         "codes": ",".join(seen)}
            self._emit(event)
            log.error("ALERT rate-limit refused kind=%s reason=%s subject=%s",
                      kind, code, subject[:12])
        else:
            # Duplicate suppression: the receipt above is the audit trail,
            # the log does not repeat the same alert inside one window.
            log.info("rate-limit refusal recorded kind=%s reason=%s subject=%s",
                     kind, code, subject[:12])
        return False, code

    def check(self, kind: str, identity: str, *, now=None) -> tuple[bool, str]:
        """(True, 'ok') spends one slot; refusals spend nothing else."""
        if kind not in self.buckets:
            raise ValueError("unknown rate-limit kind %r" % kind)
        identity = str(identity or "")
        if not identity:
            return True, "ok"  # no identity exists to charge (documented)
        try:
            limits = load_limits()
        except RateLimitConfigError:
            return self._refuse(kind, identity, CODE_CONFIG, None)
        now = self.clock() if now is None else now
        limit = (limits["inbound_per_minute"] if kind == "inbound"
                 else limits["tool_per_minute"])
        window = limits["window_seconds"]
        bucket = self.buckets[kind]
        entry = bucket.get(identity)
        if entry is None:
            entry = {"ok": deque(), "refused": deque(), "codes": deque(),
                     "alerted_at": None}
            bucket[identity] = entry
        else:
            bucket.move_to_end(identity)
        for stamps in (entry["ok"], entry["refused"]):
            while stamps and now - stamps[0] > window:
                stamps.popleft()
        while entry["codes"] and now - entry["codes"][0][0] > window:
            entry["codes"].popleft()
        while len(bucket) > limits["max_identities"]:
            bucket.popitem(last=False)
        if len(entry["refused"]) >= limits["abuse_threshold"]:
            return self._refuse_actor(kind, identity, entry, CODE_ABUSE,
                                      now, limits)
        if len(entry["ok"]) >= limit:
            return self._refuse_actor(kind, identity, entry, CODE_SENDER,
                                      now, limits)
        entry["ok"].append(now)
        return True, "ok"


#: Process-wide limiter for the doors.
default = Limiter()


def check(kind: str, identity: str, *, now=None) -> tuple[bool, str]:
    return default.check(kind, identity, now=now)


def reset():
    default.reset()
