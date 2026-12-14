"""Alert delivery guard (MASTER-CHECKLIST section 13 residual).

Alerts are **log-only by default**: ``log.error("ALERT ...")`` writes to the
process log and nothing else. There is no external pager, webhook or chat
transport wired into this runtime, so "we alerted" means "the line is in the
log" until an operator attaches a log shipper.

A configured sink validates every event before it would leave the process:

* only named structured fields are accepted (task hash, reason code, cap,
  tool name, count, timestamp);
* a free-text field (``body``, ``text``, ``content``, ``message``,
  ``prompt``, ``reply``, a transcript) is refused as
  ``alert-body-refused:free-text``;
* a value long enough to carry model or user text is refused the same way;
* a bare string (a DM body) is refused rather than logged verbatim.

The point is that an alert may name *what* happened, never echo the model's
or a user's words to a channel where they were not expected.
"""

import json
import logging
import re

log = logging.getLogger("helix-agent")

CODE_PREFIX = "alert-body-refused:"
SINK_PREFIX = "alert-sink-unavailable:"

#: Structured fields an alert may carry.
ALLOWED_KEYS = frozenset({
    "v", "alert", "kind", "task", "task_id", "reason", "code", "cap",
    "tool", "source", "count", "allowed", "codes", "ts", "hash",
})

#: ``codes`` is a comma-separated list of refusal codes, never free text.
CODE_VALUE = re.compile(r"^[a-z0-9-]+(,[a-z0-9-]+)*$")

#: Field names that mean "this is model or user text".
FREE_TEXT_KEYS = frozenset({
    "body", "text", "content", "message", "prompt", "reply", "user_text",
    "model_text", "transcript", "args", "arguments", "output",
})

#: A structured value longer than this is treated as free text.
MAX_VALUE_CHARS = 200


def check_event(event) -> tuple[bool, str]:
    """``(ok, code)``; a DM body or any free text is refused by name."""
    if not isinstance(event, dict):
        return False, CODE_PREFIX + "free-text"
    for key, value in event.items():
        lower = str(key).lower()
        if lower in FREE_TEXT_KEYS:
            return False, CODE_PREFIX + "free-text"
        if key not in ALLOWED_KEYS:
            return False, CODE_PREFIX + "unexpected-field"
        if isinstance(value, (dict, list, tuple)):
            return False, CODE_PREFIX + "unexpected-field"
        if lower == "codes" and not (isinstance(value, str)
                                     and CODE_VALUE.match(value)):
            return False, CODE_PREFIX + "free-text"
        if isinstance(value, str) and len(value) > MAX_VALUE_CHARS:
            return False, CODE_PREFIX + "free-text"
    return True, "ok"


class AlertSink:
    """A configured alert sink; log-only until an operator wires a transport."""

    def __init__(self, config=None):
        config = config if isinstance(config, dict) else {}
        self.kind = str(config.get("kind", "log"))
        self.configured = bool(config)

    def emit(self, event) -> tuple[bool, str]:
        if self.kind != "log":
            # A pager/webhook is an operator decision this runtime does not
            # invent; a configured transport is refused by name, not faked.
            log.error("ALERT REFUSED reason=%s%s", SINK_PREFIX, self.kind)
            return False, SINK_PREFIX + self.kind
        ok, code = check_event(event)
        if not ok:
            log.error("ALERT REFUSED reason=%s", code)
            return False, code
        log.error("ALERT %s", json.dumps(event, sort_keys=True, default=str))
        # No external transport is implemented; a real one is a named open.
        return True, "log-only"
