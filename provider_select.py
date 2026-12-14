"""Provider selection and failover over a normalised registry slot.

Implements the contract's selection algorithm (provider-registry.md,
"Selection algorithm") with the two local additions helix-agent needs:

* **tier promotion** — the ``tiers`` mapping is in promotion order, so a
  primary that fails a retryable way promotes to the next declared tier
  before any fallback is touched;
* **capability gating** — a caller may ask for ``llm.chat``; a candidate
  that declares capabilities without it is skipped, and ``[]`` serves
  nothing.

Every refusal names the role and says why each candidate was skipped, so a
"provider down" report can be acted on. Codes are the contract's six port
codes; retry follows the code, never the message.
"""

import config_registry

PORT_AUTH_FAILED = "PORT_AUTH_FAILED"
PORT_RATE_LIMITED = "PORT_RATE_LIMITED"
PORT_TIMEOUT = "PORT_TIMEOUT"
PORT_UNSUPPORTED_CAPABILITY = "PORT_UNSUPPORTED_CAPABILITY"
PORT_INVALID_INPUT = "PORT_INVALID_INPUT"
PORT_PROVIDER_ERROR = "PORT_PROVIDER_ERROR"

#: Only these may be retried / failed over, per the contract.
RETRYABLE = frozenset({PORT_RATE_LIMITED, PORT_TIMEOUT, PORT_PROVIDER_ERROR})

#: Skip reasons that mean "this candidate cannot do what was asked".
_CAPABILITY_REASONS = frozenset({"capability_missing", "capability_not_honoured",
                                 "capability_unverifiable"})

#: Skip reasons, stable strings for logs and reports.
DISABLED = "disabled"
CAPABILITY_MISSING = "capability_missing"
CAPABILITY_NOT_HONOURED = "capability_not_honoured"
CAPABILITY_UNVERIFIABLE = "capability_unverifiable"
DUPLICATE = "duplicate_model"
NOT_SERVABLE = "adapter_unsupported"


class PortError(RuntimeError):
    """A provider attempt failed with one of the six port codes."""

    def __init__(self, code: str, message: str = ""):
        if code not in {PORT_AUTH_FAILED, PORT_RATE_LIMITED, PORT_TIMEOUT,
                        PORT_UNSUPPORTED_CAPABILITY, PORT_INVALID_INPUT,
                        PORT_PROVIDER_ERROR}:
            raise ValueError("unknown port code %r" % (code,))
        self.code = code
        super().__init__("%s: %s" % (code, message or code))

    @property
    def retryable(self) -> bool:
        return self.code in RETRYABLE


class SelectionError(PortError):
    """Nothing qualified. ``reasons`` holds one entry per skipped candidate."""

    def __init__(self, code: str, role: str, reasons: list):
        self.role = role
        self.reasons = reasons
        detail = "; ".join(reasons) if reasons else "no candidates declared"
        super().__init__(code, "no usable candidate for role %r (%s)"
                         % (role, detail))


def candidates(slot: dict) -> list[dict]:
    """Primary, then the remaining tiers in declared order, then fallbacks."""
    out = []
    seen = set()

    def add(model, tier, source, *, enabled=True, capabilities=None):
        if not model or model in seen:
            return
        seen.add(model)
        out.append({
            "role": slot.get("role", ""),
            "model": model,
            "tier": tier,
            "source": source,
            "enabled": enabled,
            "capabilities": capabilities,
            "adapter": slot.get("adapter"),
            "base_url": slot.get("base_url"),
            "credential_ref": slot.get("credential_ref"),
            "max_output_tokens": slot.get("max_output_tokens"),
            "timeout_sec": slot.get("timeout_sec"),
            "health": slot.get("health"),
        })

    # A disabled slot is off wholesale, not just its primary model.
    slot_enabled = slot.get("enabled", True) is not False
    slot_capabilities = slot.get("capabilities")
    primary = slot.get("model")
    primary_tier = slot.get("tier")
    add(primary, primary_tier, "primary", enabled=slot_enabled,
        capabilities=slot_capabilities)
    # `tiers` arrives in declared order; that order is promotion order.
    for item in slot.get("tiers") or []:
        if item.get("model"):
            add(item["model"], item.get("tier") or None,
                "tier:%s" % item.get("tier", ""), enabled=slot_enabled,
                capabilities=slot_capabilities)
    for index, entry in enumerate(slot.get("fallback") or []):
        add(entry.get("model"), entry.get("tier"),
            entry.get("source", "fallback[%d]" % index),
            enabled=slot_enabled and entry.get("enabled", True) is not False,
            capabilities=entry.get("capabilities"))
    return out


def _non_empty(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def verify_reply(capability: str, reply) -> str | None:
    """Did the reply actually do what the capability promised?

    Selection can only skip a candidate that *declares* it does not serve a
    capability. A provider that was selected anyway, and then answers with
    something the capability cannot mean (no text, or text that is not JSON
    when JSON was asked for), is caught here instead of being passed to the
    caller as if it were fine.

    Returns ``None`` when the reply honours the capability, else a reason
    string naming what was missing.
    """
    if capability not in CAPABILITY_CHECKS:
        # Never a silent pass: an unknown capability cannot be verified.
        return CAPABILITY_UNVERIFIABLE
    choices = reply.get("choices") if isinstance(reply, dict) else None
    if not isinstance(choices, list) or not choices:
        return "reply has no choices"
    first = choices[0] if isinstance(choices[0], dict) else {}
    message = first.get("message") if isinstance(first.get("message"), dict) else {}
    return CAPABILITY_CHECKS[capability](message, first)


def _check_chat(message: dict, choice: dict) -> str | None:
    """llm.chat: a reply must carry text or a tool call, not silence."""
    if _non_empty(message.get("content")):
        return None
    calls = message.get("tool_calls")
    if isinstance(calls, list) and calls:
        return None
    if str(choice.get("finish_reason") or "") == "error":
        return "reply reports an error"
    return "reply has neither content nor a tool call"


def _check_json(message: dict, choice: dict) -> str | None:
    """llm.json: the text must parse as JSON, since that is what was asked."""
    import json

    content = message.get("content")
    if not _non_empty(content):
        return "reply has no text to parse as JSON"
    try:
        json.loads(content)
    except (TypeError, ValueError):
        return "reply text is not JSON"
    return None


#: capability -> reply check. A capability not listed here cannot be verified.
CAPABILITY_CHECKS = {
    "llm.chat": _check_chat,
    "llm.json": _check_json,
}


def _skip_reason(candidate: dict, capability: str | None) -> str | None:
    if not candidate["enabled"]:
        return DISABLED
    if capability:
        declared = candidate["capabilities"]
        # Absent means unrestricted; [] means "serves nothing".
        if declared is not None and capability not in declared:
            return CAPABILITY_MISSING
    return None


def _refusal_code(capability: str | None, skips: list[str]) -> str:
    """A capability refusal only when a capability is what blocked the call.

    Asking for ``llm.chat`` and then failing every attempt on timeouts is a
    provider failure, not a capability one, and the code has to say so.
    """
    if capability and any(skip in _CAPABILITY_REASONS for skip in skips):
        return PORT_UNSUPPORTED_CAPABILITY
    return PORT_PROVIDER_ERROR


def plan(slot: dict, capability: str | None = None) -> list[tuple[dict, str | None]]:
    """Every candidate with its skip reason (None when it qualifies)."""
    return [(candidate, _skip_reason(candidate, capability))
            for candidate in candidates(slot)]


def select(slot: dict, capability: str | None = None) -> dict:
    """The first candidate that qualifies, or a named refusal listing why not."""
    reasons = []
    skips = []
    for candidate, reason in plan(slot, capability):
        if reason is None:
            return candidate
        skips.append(reason)
        reasons.append("%s (%s): %s" % (candidate["model"],
                                        candidate["source"], reason))
    raise SelectionError(_refusal_code(capability, skips), slot.get("role", ""),
                         reasons)


async def run(call, slot: dict, capability: str | None = None):
    """Call the selected candidate, failing over on a retryable code.

    ``call(candidate)`` is awaited once per attempt and either returns the
    result or raises :class:`PortError`. A non-retryable code stops at once:
    bad credentials or bad input do not get better on another model. Returns
    ``(result, trail)`` where the trail records each attempt and its outcome.
    """
    trail = []
    reasons = []
    skips = []
    for candidate, reason in plan(slot, capability):
        if reason is not None:
            skips.append(reason)
            reasons.append("%s (%s): %s" % (candidate["model"],
                                            candidate["source"], reason))
            continue
        try:
            result = await call(candidate)
        except PortError as exc:
            trail.append({"model": candidate["model"],
                          "source": candidate["source"],
                          "code": exc.code, "retryable": exc.retryable})
            if not exc.retryable:
                exc.reasons = reasons + ["%s (%s): %s" % (candidate["model"],
                                                          candidate["source"],
                                                          exc.code)]
                exc.trail = trail
                raise
            reasons.append("%s (%s): %s" % (candidate["model"],
                                            candidate["source"], exc.code))
            continue
        verdict = verify_reply(capability, result) if capability else None
        if verdict is not None:
            # It answered, but not with what the capability means: another
            # candidate may honour it, so this is a skip and not a pass.
            trail.append({"model": candidate["model"],
                          "source": candidate["source"],
                          "code": PORT_UNSUPPORTED_CAPABILITY,
                          "retryable": True, "detail": verdict})
            skips.append(CAPABILITY_NOT_HONOURED)
            reasons.append("%s (%s): %s (%s)" % (candidate["model"],
                                                candidate["source"],
                                                verdict, CAPABILITY_NOT_HONOURED))
            continue
        trail.append({"model": candidate["model"],
                      "source": candidate["source"], "code": None,
                      "retryable": False, "ok": True})
        return result, trail
    error = SelectionError(_refusal_code(capability, skips),
                           slot.get("role", ""), reasons)
    error.trail = trail
    raise error


def code_for_status(status: int) -> str:
    """HTTP status -> port code, so retry follows the code, not the message."""
    if status in (401, 403):
        return PORT_AUTH_FAILED
    if status == 429:
        return PORT_RATE_LIMITED
    if status == 408:
        return PORT_TIMEOUT
    if 400 <= status < 500:
        return PORT_INVALID_INPUT
    return PORT_PROVIDER_ERROR


def code_for_exception(exc: BaseException) -> str:
    name = type(exc).__name__.lower()
    if "timeout" in name:
        return PORT_TIMEOUT
    if "connect" in name:
        return PORT_PROVIDER_ERROR
    return PORT_PROVIDER_ERROR


def slot_for(config: dict) -> dict:
    """A slot-shaped dict for selection from any registry shape."""
    if isinstance(config.get("slot"), dict):
        return config["slot"]
    return {
        "role": config.get("role", ""),
        "adapter": config.get("provider_kind"),
        "base_url": config.get("base_url"),
        "model": config.get("model"),
        "tier": None,
        "tiers": [],
        "fallback": config.get("fallbacks") or [],
        "credential_ref": config.get("credential_ref"),
        "max_output_tokens": (config.get("limits") or {}).get("max_output_tokens"),
        "timeout_sec": (config.get("limits") or {}).get("timeout_sec"),
        "health": config.get("health") or {},
    }


def resolve(role: str = "llm", capability: str | None = None,
            registry=None) -> dict:
    """Load the registry and return the selected candidate for ``role``."""
    loaded = registry or config_registry.load()
    return select(loaded.slot(role), capability)
