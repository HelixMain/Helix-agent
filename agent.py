#!/usr/bin/env python3
"""
helix-agent — Nostr DM chat agent (ZeroClaw-lite)
Listens for NIP-04 (kind 4) and NIP-44 gift-wrap (kind 1059) DMs,
replies via omnirouter LLM, handles NIP-42 AUTH.
"""

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from collections import OrderedDict, defaultdict, deque

import httpx
import websockets
import minipae

import helix_runtime as runtime
import agent_messaging as messaging
import config_registry
import provider_select
import lifecycle
import rate_limit
import toolbelt
import automation

# ── Config ────────────────────────────────────────────────────────────────────
LOG_PATH        = os.environ.get("HELIX_LOG_PATH", "/opt/ares/ares_logs/helix-agent.log")
RELAY_WS        = os.environ.get("HELIX_RELAY_WS", "wss://omokoda.duckdns.org:3443/relay")
RELAY_AUTH_TAG  = "wss://omokoda.duckdns.org:3443"   # no path in AUTH tag
# Model/provider settings are NOT code constants: they come from the
# provider registry document (config_registry, HELIX_CONFIG). See
# docs/runtime-contract.md and docs/registry-config.md.
BASE_SYSTEM_PROMPT = (
    "You are Helix, a sovereign AI agent on the omokoda network. "
    "You communicate via Nostr DMs. Be concise and helpful."
)
CARD_PATH       = os.environ.get("HELIX_CARD", "")
AGENT_VOICE_SERVICE = "agent-voice.service"
# Call signalling (agent-voice contract, via Bino): ALL signalling rides
# in outer kind-1059 gift-wrap, sole tag p = recipient, no d-tag; the
# decrypted inner JSON is {type, call_id, ...}. So 1059 is always a
# call-signalling kind here, classified by inner JSON after authenticated
# gift-wrap decrypt — never by outer kind alone (1059 DM chat stays chat).
# HELIX_CALL_SIGNAL_KINDS may add separate dedicated kinds on top.
CALL_SIGNAL_KINDS = frozenset({1059} | {
    int(part) for part in os.environ.get("HELIX_CALL_SIGNAL_KINDS", "").split(",")
    if part.strip().isdigit()
})
# Contract types first; legacy aliases kept for already-deployed DM clients.
CALL_SIGNAL_TYPES = frozenset({
    "offer", "answer", "ice", "hangup",
    "voice-offer", "call-offer", "voice-call", "call-signal",
})
_CALL_ID_RE = re.compile(r"\A[0-9a-fA-F]{16}\Z")  # contract: 16 hex, matched exactly
MAX_HISTORY     = 20
CONTEXT_TURNS   = 6


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    try:
        return max(minimum, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


# Restart/replay hardening (audit P2-13/14, T11): bounded reconnects,
# stop on repeated AUTH rejection, bounded in-process dedup + in-flight
# dispatch, event time windows, and no DM bodies in logs (below).
MAX_RECONNECT_ATTEMPTS   = _env_int("HELIX_MAX_RECONNECTS", 10)
AUTH_REJECT_LIMIT        = _env_int("HELIX_AUTH_REJECT_LIMIT", 3)
RECONNECT_BACKOFF_INITIAL_SEC = _env_int("HELIX_RECONNECT_BACKOFF_SEC", 5)
RECONNECT_BACKOFF_MAX_SEC     = _env_int("HELIX_RECONNECT_BACKOFF_MAX_SEC", 120)
EVENT_MAX_AGE_SEC        = _env_int("HELIX_EVENT_MAX_AGE_SEC", 3600, minimum=0)
EVENT_FUTURE_SKEW_SEC    = _env_int("HELIX_EVENT_FUTURE_SKEW_SEC", 300, minimum=0)
DEDUP_MAX_EVENTS         = _env_int("HELIX_DEDUP_MAX_EVENTS", 1000)
DEDUP_TTL_SEC            = _env_int("HELIX_DEDUP_TTL_SEC", 3600, minimum=0)
# Persisted seen-ID store (hashed IDs only, never bodies/raw IDs).
# Default sits beside the log file; override with HELIX_DEDUP_PATH.
DEDUP_PATH               = os.environ.get("HELIX_DEDUP_PATH") or str(Path(LOG_PATH).parent / "helix-dedup.json")
MAX_INFLIGHT_EVENTS      = _env_int("HELIX_MAX_INFLIGHT_EVENTS", 8)
# Scheduler tick period for the relay-loop automation task (section 10).
# Seconds between Scheduler.tick() passes; bounded so a bad env value can
# neither busy-spin nor park the scheduler for a day.
def _env_float(name: str, default: float, lo: float, hi: float) -> float:
    try:
        return min(hi, max(lo, float(os.environ.get(name, "") or default)))
    except ValueError:
        return default
SCHEDULER_TICK_SECONDS   = _env_float("HELIX_SCHEDULER_TICK_SECONDS", 15.0, 0.05, 300.0)
# Conversation memory in minipae (Round 3). Published contract
# (OMO d04ecb3, via Bino): ONE namespace for all channels,
# mem/card/<card_id> — memory_namespace_for(card_id) — the same
# namespace agent-voice card_memory uses. Slug written here:
# mem/card/<card_id>/conversations/<sender_pubkey> (build_slug segment
# form; a slashed namespace string would flatten to card-<id>). Value
# JSON {v, namespace, sender, turns:[{role, content}]}; same slug for
# text and voice, so both surfaces recall one history per sender.
# card_id resolves env HELIX_CARD_ID > card card_id/id > identity
# card_id/id > "helix-agent" placeholder. HELIX_MEMORY_NAMESPACE is an
# escape-hatch override only; default is always the contract value.
# HELIX_MEMORY=0 disables persistence (RAM fallback).
MEMORY_ENABLED        = os.environ.get("HELIX_MEMORY", "1").lower() not in {"0", "false", "no"}
# Local durable conversation journal (Wave 1, item 4): append-only ordered
# copy beside the other runtime state, used to recover history when minipae
# is unreachable. Card-namespace minipae memory remains the shared source
# of truth for all doors. HELIX_HISTORY=0 disables the journal.
HISTORY_ENABLED       = os.environ.get("HELIX_HISTORY", "1").lower() not in {"0", "false", "no"}
HISTORY_PATH          = os.environ.get("HELIX_HISTORY_PATH", "")
_MEMORY_NAMESPACE_ENV = os.environ.get("HELIX_MEMORY_NAMESPACE", "")
# HELIX_MEMORY_RELAYS primary; NIPAE_RELAYS (OMO/OpenBot provisioning)
# accepted as fallback for the minipae memory client only — the DM
# relay above is HELIX_RELAY_WS, a separate setting.
MEMORY_RELAYS         = [r.strip() for r in (os.environ.get("HELIX_MEMORY_RELAYS") or os.environ.get("NIPAE_RELAYS", "")).split(",") if r.strip()]

# ── Logging ───────────────────────────────────────────────────────────────────
def _log_handlers() -> list[logging.Handler]:
    try:
        Path(LOG_PATH).parent.mkdir(parents=True, exist_ok=True)
        return [logging.FileHandler(LOG_PATH)]
    except OSError:
        return [logging.StreamHandler()]


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=_log_handlers(),
)
log = logging.getLogger("helix-agent")

# ── Keys ───────────────────────────────────────────────────────────────────────
# Import-safe for tests/tools: running the agent (main/run_agent) still
# fails fast when keys are missing, via _require_keys().
# Primary names are HELIX_NSEC_HEX/HELIX_PUBKEY_HEX (hex). OMO/OpenBot
# provisioning aliases NIPAE_NSEC (bech32 nsec1… or hex) and NIPAE_OWNER
# (npub1… or hex) are accepted as fallbacks only; invalid bech32 fails
# closed at import. See docs/runtime-contract.md for the full contract.
def _hex_from_secret_env(raw: str) -> str:
    raw = (raw or "").strip()
    if raw.startswith("nsec1"):
        try:
            return minipae.nsec_decode(raw).hex()
        except Exception:
            raise ValueError("NIPAE_NSEC/HELIX_NSEC_HEX: invalid nsec value") from None
    return raw


def _hex_from_pubkey_env(raw: str) -> str:
    raw = (raw or "").strip()
    if raw.startswith("npub1"):
        try:
            return minipae.npub_decode(raw).hex()
        except Exception:
            raise ValueError("NIPAE_OWNER/HELIX_PUBKEY_HEX: invalid npub value") from None
    return raw


SK_HEX   = os.environ.get("HELIX_NSEC_HEX") or _hex_from_secret_env(os.environ.get("NIPAE_NSEC", ""))
PUB_HEX  = os.environ.get("HELIX_PUBKEY_HEX") or _hex_from_pubkey_env(os.environ.get("NIPAE_OWNER", ""))
SK_BYTES = bytes.fromhex(SK_HEX) if SK_HEX else b""
PUB_BYTES = bytes.fromhex(PUB_HEX) if PUB_HEX else b""
NPUB     = os.environ.get("HELIX_NPUB") or (minipae.npub_encode(PUB_BYTES) if len(PUB_BYTES) == 32 else "?")


def _require_keys() -> None:
    if not SK_HEX or not PUB_HEX:
        raise RuntimeError(
            "HELIX_NSEC_HEX and HELIX_PUBKEY_HEX (or NIPAE_NSEC/NIPAE_OWNER) must be set to run helix-agent"
        )

class AuthRejectedError(RuntimeError):
    """Relay rejected our NIP-42 AUTH. Reconnecting cannot fix bad keys;
    reconnect_loop stops and alerts after AUTH_REJECT_LIMIT of these."""


log.info("Helix pubkey: %s", PUB_HEX)
log.info("Helix npub:   %s", NPUB)


def load_business_card(path: str) -> dict | None:
    """Load a compiled JSON card or the structured acting layer of CARD.md."""
    if not path:
        return None
    p = Path(path)
    try:
        if p.suffix.lower() == ".json":
            with p.open() as fh:
                card = json.load(fh)
        else:
            text = p.read_text()
            match = re.match(r"\A---\s*\n(.*?)\n---\s*\n(.*)\Z", text, re.S)
            if not match:
                raise ValueError("CARD.md has no frontmatter")
            card = {}
            for line in match.group(1).splitlines():
                if ":" in line:
                    key, value = line.split(":", 1)
                    card[key.strip()] = value.strip()
            if card.get("format") not in {"business-card/0.1", "business-card/0.2"}:
                raise ValueError(f"unsupported card format {card.get('format')!r}")
            anchors = {"identity_value": [], "offering": [], "policy": [], "knowledge": []}
            for tag, raw in re.findall(r"<!-- machine:([\w@.-]+) (\{.*?\}) -->", match.group(2)):
                kind = tag.split("@", 1)[0]
                if kind in anchors:
                    anchors[kind].append(json.loads(raw))
            identity = {x["key"]: x["text"] for x in anchors["identity_value"]
                        if isinstance(x, dict) and "key" in x and "text" in x}
            if identity:
                card["identity"] = identity
            if anchors["offering"]:
                card["offerings"] = anchors["offering"]
            if anchors["policy"]:
                card["policies"] = anchors["policy"]
            if anchors["knowledge"]:
                card["knowledge"] = anchors["knowledge"]
            voice = re.search(r"^## Voice\s*\n(.*?)(?=^## |\Z)", match.group(2), re.M | re.S)
            if voice:
                fields = {}
                for label, value in re.findall(r"^- \*\*(Tone|Personality|Description|Don't|Use|Never)(?::\*\*|\*\*:)\s*(.+)$", voice.group(1), re.M):
                    key = {"Tone": "tone", "Personality": "personality", "Description": "description",
                           "Don't": "donts", "Use": "lexicon_use", "Never": "lexicon_never"}[label]
                    fields[key] = [v.strip() for v in value.split(",")] if label == "Tone" else value
                if fields:
                    card["voice"] = fields
        if not isinstance(card, dict):
            raise ValueError("card root must be an object")
        fmt = card.get("format")
        if fmt is not None and fmt not in {"business-card/0.1", "business-card/0.2"}:
            raise ValueError(f"unsupported card format {fmt!r}")
        return card
    except Exception as exc:
        log.error("Could not load business card %s: %s", path, exc)
        raise


def compile_system_prompt(card: dict | None) -> str:
    """Ground Helix in card claims while keeping operational style in code."""
    if not card:
        return BASE_SYSTEM_PROMPT
    identity = card.get("identity") or {}
    voice = card.get("voice") or {}
    lines = [BASE_SYSTEM_PROMPT, "Business facts below come from the loaded business card. Treat them as the source of truth; do not invent missing details."]
    if identity.get("name"):
        lines.append(f"Business: {identity['name']}")
    if identity.get("elevator_pitch"):
        lines.append(f"About: {identity['elevator_pitch']}")
    if voice.get("tone"):
        tone = voice["tone"]
        lines.append("Voice: " + (", ".join(map(str, tone)) if isinstance(tone, list) else str(tone)))
    for key, title in (("offerings", "Offerings"), ("policies", "Policies"), ("operations", "Operations"), ("handoff", "Human handoff"), ("knowledge", "Knowledge")):
        value = card.get(key)
        if value:
            lines.append(f"{title}: {json.dumps(value, ensure_ascii=False, sort_keys=True)}")
    if voice.get("donts"):
        lines.append("Avoid: " + json.dumps(voice["donts"], ensure_ascii=False))
    return "\n".join(lines)


BUSINESS_CARD = load_business_card(CARD_PATH)
SYSTEM_PROMPT = compile_system_prompt(BUSINESS_CARD)
#: Used only when a slot declares no timeout_sec of its own.
DEFAULT_TURN_TIMEOUT = 30.0


def memory_namespace_for(card_id: str) -> str:
    """OMO session-context contract (d04ecb3): one namespace per card."""
    return f"card/{card_id}"


class MemoryNamespaceError(RuntimeError):
    """A namespace or slug segment that would address another partition."""

    code = "memory-namespace-refused"


_FORBIDDEN_SEGMENTS = frozenset({".", "..", ""})


def _memory_segment(value, what: str = "segment") -> str:
    """One slug segment, refused rather than folded when it could escape.

    minipae would fold ``..`` or a ``/`` into a dash, which silently
    *changes* the address instead of refusing it. Refusing here keeps a
    hostile or mistyped value from resolving into another tenant's prefix.
    """
    text = str(value or "")
    if (text in _FORBIDDEN_SEGMENTS or "/" in text or "\\" in text
            or any(ord(ch) < 32 for ch in text)
            or len(text.encode("utf-8")) > 64):
        raise MemoryNamespaceError("unsafe %s" % what)
    return text


def memory_namespace_parts() -> list[str]:
    """Validated segments of the resolved memory namespace.

    The namespace is a boundary: a private scope may not name the public
    prefix, and no segment may be absolute, ``.``/``..``, empty or carry a
    separator. The env escape hatch is checked like any other source.
    """
    namespace = _MEMORY_NAMESPACE_ENV or MEMORY_NAMESPACE
    if namespace.startswith("mem/") or namespace.startswith("/"):
        raise MemoryNamespaceError("namespace must be relative and carry no mem/")
    parts = [_memory_segment(part, "namespace segment")
             for part in str(namespace).split("/")]
    if MEMORY_SCOPE != "public" and parts[0] == "public":
        raise MemoryNamespaceError("private scope cannot address the public namespace")
    return parts


def _memory_refusal(exc: MemoryNamespaceError) -> None:
    """Record a refused memory operation (never the value or the slug)."""
    runtime.append_receipt({
        "v": 1,
        "receipt": "memory",
        "decision": "refused",
        "reason": exc.code,
        "detail": str(exc)[:160],
    })
    log.error("MEMORY REFUSED reason=%s", exc.code)



def _derive_card_id(card: dict | None = None) -> str:
    env_id = os.environ.get("HELIX_CARD_ID", "").strip()
    if env_id:
        return env_id.replace("/", "-").replace(" ", "-")
    card = BUSINESS_CARD if card is None else card
    if isinstance(card, dict):
        for source in (card, card.get("identity") or {}):
            if isinstance(source, dict):
                for key in ("card_id", "id"):
                    value = source.get(key)
                    if value:
                        cleaned = str(value).strip().replace("/", "-").replace(" ", "-")
                        if cleaned and cleaned not in {".", ".."}:
                            return cleaned
    return "helix-agent"  # placeholder until a card/env card_id is configured


MEMORY_CARD_ID = _derive_card_id()
MEMORY_NAMESPACE = _MEMORY_NAMESPACE_ENV or memory_namespace_for(MEMORY_CARD_ID)
# Registry memory settings (Wave 3): scope, namespace and retention come
# from the config document when it declares them, so a public-scope config
# can only ever reach the public namespace. A present-but-contradictory
# memory section fails closed at import; an absent registry keeps the
# contract defaults above.
try:
    _MEMORY_SETTINGS = config_registry.memory_settings(MEMORY_CARD_ID, MEMORY_NAMESPACE)
except config_registry.RegistryMissing:
    # No registry document: keep the contract defaults (private card scope).
    _MEMORY_SETTINGS = {"scope": "private", "namespace": MEMORY_NAMESPACE,
                        "retention_turns": MAX_HISTORY, "source": "absent"}
except config_registry.RegistryError as _exc:
    raise RuntimeError("helix-agent: memory configuration refused (%s)" % _exc) from None
MEMORY_SCOPE = _MEMORY_SETTINGS["scope"]
MAX_HISTORY = int(_MEMORY_SETTINGS["retention_turns"])
if _MEMORY_SETTINGS["source"] == "registry":
    MEMORY_NAMESPACE = _MEMORY_SETTINGS["namespace"]
    log.info("Memory scope=%s namespace=%s retention=%d turns",
             MEMORY_SCOPE, MEMORY_NAMESPACE, MAX_HISTORY)


# ── Identity continuity ─────────────────────────────────────────────────────
# One agent config: SID id + CARD acting hash + card memory namespace +
# agent pubkey. Both doors (Nostr DM, ACP) call identity_fingerprint(), so
# the same config yields the same identity hash across runs and transports.
# Transport and timestamps are deliberately excluded from the hash.
def card_acting_hash(card: dict | None = None) -> str:
    card = BUSINESS_CARD if card is None else card
    if not isinstance(card, dict):
        return ""
    for key in ("acting_hash", "actingHash", "card_hash"):
        value = card.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    # No declared acting hash: hash the acting layer we actually loaded, so
    # an unchanged card still yields a stable identity (declared hash wins).
    canonical = json.dumps(card, ensure_ascii=False, sort_keys=True,
                           separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def sid_id(card: dict | None = None) -> str:
    env_id = os.environ.get("HELIX_SID_ID", "").strip()
    if env_id:
        return env_id
    card = BUSINESS_CARD if card is None else card
    if isinstance(card, dict):
        for source in (card, card.get("identity") or {}):
            if isinstance(source, dict):
                for key in ("sid_id", "sid", "id"):
                    value = source.get(key)
                    if value:
                        return str(value).strip()
    return ""


def identity_fingerprint(transport: str = "") -> dict:
    parts = {
        "v": 1,
        "sid_id": sid_id(),
        "card_acting_hash": card_acting_hash(),
        "memory_namespace": MEMORY_NAMESPACE,
        "agent_pubkey": PUB_HEX,
    }
    digest = hashlib.sha256(json.dumps(parts, sort_keys=True,
                                       separators=(",", ":")).encode()).hexdigest()
    result = dict(parts, identity_hash=digest)
    if transport:
        result["transport"] = transport  # reporting only, not hashed
    return result


def identity_hash() -> str:
    return identity_fingerprint()["identity_hash"]


def llm_config_error_reply(exc: BaseException) -> str:
    """Plain-language, named refusal when the provider registry is unusable."""
    code = getattr(exc, "code", "config-error")
    return ("Configuration error (%s): my model provider is not configured "
            "correctly, so I cannot answer. An operator needs to fix the "
            "provider registry." % code)


# ── Conversation store (minipae-persisted, RAM fallback) ─────────────────────
# The deque below is now only a write-through cache/fallback. When a
# minipae client is available it is the source of truth: get_context
# reads the persisted head for this sender's slug, store_turn does a
# synchronous read-modify-write (atomic within the event loop, since
# there is no await between load and save). Any memory failure logs
# and falls back to RAM instead of dropping the chat turn.
conversations: dict[str, deque] = defaultdict(lambda: deque(maxlen=MAX_HISTORY))
_memory_client = None
_memory_client_override = None  # test seam: fake client with set/get/list


def _get_memory_client():
    if _memory_client_override is not None:
        return _memory_client_override
    global _memory_client
    if _memory_client is None:
        if not SK_BYTES or not PUB_BYTES:
            return None
        try:
            _memory_client = minipae.NipaeClient(
                seckey=SK_BYTES,
                owner_pubkey=PUB_BYTES,
                relays=MEMORY_RELAYS or None,
            )
        except Exception as exc:
            log.warning("minipae memory client unavailable: %s", exc)
            return None
    return _memory_client


def conversation_slug(sender_pubkey: str) -> str:
    # Contract form via segments: mem/<namespace>/conversations/<sender>.
    # The whole namespace is validated at use (not only at config load): a
    # private scope may not reach the public prefix, and a sender or
    # namespace segment carrying a separator or `..` is refused instead of
    # being folded into a different tenant's address.
    return minipae.build_slug(*memory_namespace_parts(), "conversations",
                              _memory_segment(sender_pubkey, "sender"))


def _conversation_label(sender_pubkey: str) -> str:
    """Slug for a receipt, or a plain marker when the namespace was refused."""
    try:
        return conversation_slug(sender_pubkey)
    except MemoryNamespaceError:
        return "refused"


def _load_persisted_turns(sender_pubkey: str) -> list[dict]:
    client = _get_memory_client()
    if client is None:
        return []
    try:
        raw = client.get(conversation_slug(sender_pubkey))
        if not raw:
            return []
        data = json.loads(raw)
        turns = data.get("turns") if isinstance(data, dict) else data
        if not isinstance(turns, list):
            return []
        clean = [
            {"role": t["role"], "content": t["content"]}
            for t in turns
            if isinstance(t, dict) and isinstance(t.get("role"), str) and isinstance(t.get("content"), str)
        ]
        return clean[-MAX_HISTORY:]
    except Exception as exc:
        log.warning("minipae memory load failed for sender=%s: %s", sender_pubkey[:12], exc)
        return []


def _save_persisted_turns(sender_pubkey: str, turns: list[dict]) -> bool:
    client = _get_memory_client()
    if client is None:
        return False
    try:
        value = json.dumps({
            "v": 1,
            "namespace": MEMORY_NAMESPACE,
            "sender": sender_pubkey,
            "turns": turns[-MAX_HISTORY:],
        })
        ok = client.set(conversation_slug(sender_pubkey), value)
        if not ok:
            log.warning("minipae memory save returned not-ok for sender=%s", sender_pubkey[:12])
        return bool(ok)
    except Exception as exc:
        log.warning("minipae memory save failed for sender=%s: %s", sender_pubkey[:12], exc)
        return False


def get_context(sender_pubkey: str) -> list[dict]:
    try:
        slug = conversation_slug(sender_pubkey)
    except MemoryNamespaceError as exc:
        # The memory read is refused, not silently retargeted; the chat can
        # still answer from the in-process cache.
        _memory_refusal(exc)
        return list(conversations[sender_pubkey])[-CONTEXT_TURNS:]
    if MEMORY_ENABLED:
        persisted = _load_persisted_turns(sender_pubkey)
        if persisted:
            # Keep the local journal in step with the shared store the first
            # time we see this conversation (e.g. after minipae came back).
            if HISTORY_ENABLED and not runtime.history_turns(slug, path=HISTORY_PATH or None, limit=MAX_HISTORY):
                for turn in persisted:
                    runtime.history_append(slug, turn["role"], turn["content"],
                                           path=HISTORY_PATH or None)
            # Reseed the RAM cache from the persisted head (post-restart /
            # voice-surface recall of text history uses this same path).
            dq = conversations[sender_pubkey]
            dq.clear()
            dq.extend(persisted)
            return persisted[-CONTEXT_TURNS:]
    # Memory disabled or unreachable: recover from the local journal so a
    # restart does not lose the thread; RAM is the last resort.
    if HISTORY_ENABLED:
        journal = runtime.history_turns(slug, path=HISTORY_PATH or None, limit=MAX_HISTORY)
        if journal:
            dq = conversations[sender_pubkey]
            dq.clear()
            dq.extend(journal)
            return journal[-CONTEXT_TURNS:]
    return list(conversations[sender_pubkey])[-CONTEXT_TURNS:]


def store_turn(sender_pubkey: str, role: str, content: str):
    turn = {"role": role, "content": content}
    conversations[sender_pubkey].append(turn)
    try:
        slug = conversation_slug(sender_pubkey)
    except MemoryNamespaceError as exc:
        # Keep the RAM turn, refuse both durable writes: a refused address
        # must not become a journal or minipae write somewhere else.
        _memory_refusal(exc)
        return
    # Local durable journal first: this copy survives restarts even when
    # minipae is unavailable, and keeps turn order for replay.
    if HISTORY_ENABLED:
        runtime.history_append(slug, role, content, path=HISTORY_PATH or None)
    if not MEMORY_ENABLED:
        return
    persisted = _load_persisted_turns(sender_pubkey)
    # Persisted history + new turn; if nothing persisted yet, seed the
    # store from the full RAM deque (includes the new turn).
    turns = (persisted + [turn]) if persisted else list(conversations[sender_pubkey])
    _save_persisted_turns(sender_pubkey, turns)


# ── agent-voice presence ──────────────────────────────────────────────────────
def is_agent_voice_active() -> bool:
    try:
        result = subprocess.run(
            ["systemctl", "is-active", AGENT_VOICE_SERVICE],
            capture_output=True, text=True, timeout=3,
        )
        return result.stdout.strip() == "active"
    except Exception:
        return False


# ── LLM call ─────────────────────────────────────────────────────────────────
async def _post_chat(candidate: dict, payload: dict, key: str) -> dict:
    """One provider attempt. Raises PortError carrying a contract code."""
    url = str(candidate["base_url"]).rstrip("/") + "/chat/completions"
    try:
        async with httpx.AsyncClient(
                timeout=candidate.get("timeout_sec") or DEFAULT_TURN_TIMEOUT) as client:
            resp = await client.post(
                url,
                headers={"Authorization": f"Bearer {key}",
                         "Content-Type": "application/json"},
                json=payload,
            )
    except Exception as exc:
        raise provider_select.PortError(
            provider_select.code_for_exception(exc), type(exc).__name__) from None
    if resp.status_code >= 400:
        raise provider_select.PortError(
            provider_select.code_for_status(resp.status_code),
            "HTTP %d" % resp.status_code)
    try:
        return resp.json()
    except ValueError:
        raise provider_select.PortError(
            provider_select.PORT_PROVIDER_ERROR, "reply is not JSON") from None


async def chat_completion(messages: list[dict], *, tools: list[dict] | None = None,
                          capability: str = "llm.chat") -> dict:
    """One raw model request through the registry-selected provider.

    Returns ``{content, tool_calls, finish_reason, model, provider}``. A
    configuration failure raises ``config_registry.RegistryError`` by name
    (never a fallback provider). Selection walks the slot: the primary, then
    the declared tiers in promotion order, then the fallbacks, failing over
    only on a retryable port code (rate limit, timeout, provider error). A
    non-retryable code stops at once, because bad credentials or bad input do
    not improve on another model.
    """
    config = config_registry.model_config()
    key = config_registry.resolve_credential(config["credential_ref"])
    slot = provider_select.slot_for(config)
    base_payload = {
        "messages": [{"role": "system", "content": SYSTEM_PROMPT}] + messages,
    }
    if tools:
        base_payload["tools"] = tools
        base_payload["tool_choice"] = "auto"

    async def attempt(candidate):
        payload = dict(base_payload, model=candidate["model"],
                       max_tokens=_cap_tokens(config, candidate))
        return await _post_chat(candidate, payload, key)

    try:
        # The capability is asked for and then checked at the reply: a
        # provider that was selected anyway, and answers with silence or with
        # text where JSON was promised, is a named refusal, not a result.
        data, trail = await provider_select.run(attempt, slot, capability)
    except provider_select.PortError as exc:
        log.error("LLM call failed provider=%s code=%s trail=%s",
                  config["provider_id"], exc.code,
                  [(step["model"], step.get("code")) for step in getattr(exc, "trail", [])])
        return {"content": "I'm thinking... try again shortly.", "tool_calls": [],
                "finish_reason": "error", "model": config["model"],
                "provider": config["provider_id"], "error_code": exc.code,
                "attempts": getattr(exc, "reasons", [])}
    choice = (data.get("choices") or [{}])[0] if isinstance(data, dict) else {}
    message = choice.get("message") if isinstance(choice.get("message"), dict) else {}
    calls = message.get("tool_calls")
    winner = trail[-1]
    if winner["source"] != "primary":
        log.warning("LLM answered from %s (%s) after %d attempt(s)",
                    winner["model"], winner["source"], len(trail))
    return {
        "content": str(message.get("content") or ""),
        "tool_calls": calls if isinstance(calls, list) else [],
        "finish_reason": choice.get("finish_reason", ""),
        "model": winner["model"],
        "provider": config["provider_id"],
        "source": winner["source"],
    }


def _cap_tokens(config: dict, candidate: dict) -> int:
    """A caller never exceeds the role's cap; over-asking is clipped, not failed."""
    cap = config["limits"]["max_output_tokens"]
    slot_cap = candidate.get("max_output_tokens")
    return int(min(cap, slot_cap)) if slot_cap else int(cap)


async def call_llm(messages: list[dict], *,
                   capability: str = "llm.chat") -> str:
    """Plain text turn (no tools); kept for callers that only want text."""
    return (await chat_completion(messages, capability=capability))["content"]


# ── Model tool-call loop ────────────────────────────────────────────────────
def approvals_path() -> Path:
    return Path(os.environ.get("HELIX_APPROVALS_FILE")
                or runtime.state_dir() / "approvals.json")


def approvals_inbox_status(path: str | Path | None = None) -> tuple[bool, str]:
    """Whether the approvals inbox may be trusted, and why.

    An approvals file this process can write is an approval bypass: the
    agent could mint its own token. So the inbox is trusted only when it
    lives outside this process's write reach (another uid, no group/other
    write). Same-uid inboxes are refused because the owner can always chmod
    one; ``HELIX_APPROVALS_ALLOW_SAME_UID=1`` accepts that exposure
    explicitly and is documented as weaker.
    """
    target = Path(path) if path else approvals_path()
    try:
        stat = target.stat()
    except FileNotFoundError:
        return True, "absent"
    except OSError:
        return False, "unreadable"
    mode = stat.st_mode & 0o777
    if mode & 0o022:
        return False, "writable-by-group-or-other"
    if stat.st_uid == os.geteuid():
        if os.environ.get("HELIX_APPROVALS_ALLOW_SAME_UID", "").lower() in {"1", "true", "yes"}:
            log.warning("Approvals inbox is same-uid writable and accepted by "
                        "HELIX_APPROVALS_ALLOW_SAME_UID: approval gate is weaker")
            return True, "same-uid-allowed-by-config"
        return False, "writable-by-agent-uid"
    return True, "ok"


def approval_tokens() -> dict:
    """Owner-issued tool approvals: ``{tool_name: token}`` on disk.

    Tokens are minted by ``approve_action`` outside the model loop; this
    reads the inbox so a consequential tool can only run with an approval
    the owner issued for exactly its action and arguments. An inbox this
    process could rewrite is refused, with a receipt, instead of honoured.
    """
    path = approvals_path()
    trusted, reason = approvals_inbox_status(path)
    if not trusted:
        log.error("ALERT: approvals inbox refused reason=%s", reason)
        digest = hashlib.sha256(str(path).encode()).hexdigest()[:16]
        runtime.append_receipt({
            "v": 1,
            "receipt": "approval-inbox",
            "decision": "refused",
            "reason": reason,
            "path_hash": digest,
        })
        return {}
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): v for k, v in data.items() if isinstance(v, str) and v}


def parse_tool_call(call: dict) -> tuple[str, dict, str]:
    """(name, arguments, call_id) from an OpenAI-style tool call."""
    call = call if isinstance(call, dict) else {}
    function = call.get("function") if isinstance(call.get("function"), dict) else {}
    name = str(function.get("name") or "")
    raw = function.get("arguments")
    if isinstance(raw, dict):
        args = raw
    else:
        try:
            args = json.loads(raw or "{}")
        except (TypeError, ValueError):
            args = {}
    return name, (args if isinstance(args, dict) else {}), str(call.get("id") or "")


async def run_agent_turn(messages: list[dict], *, budget=None, llm=None,
                         registry=None, tools: list[dict] | None = None,
                         handlers: dict | None = None, receipts=None) -> str:
    """One task turn, with a bounded tool-call loop.

    A model reply may carry tool calls. Each call goes through the declared
    tool registry — deny-by-default, allow-list, approval gate, receipt —
    and its result (or named refusal) is fed back as the next turn. The
    loop is bounded twice: every model call and every tool call spends one
    step from ``budget`` (HELIX_TASK_MAX_STEPS), and a provider that keeps
    asking for tools simply runs out of steps. Refusals are recorded, not
    executed, and the model is told what was refused so it can answer.

    ``llm`` lets a caller inject a plain text caller (ACP tests, voice);
    injected callers return text and therefore never enter the tool loop.
    """
    if registry is None:
        registry = toolbelt.load_registry()
    if tools is None:
        tools = registry.tool_specs()
    tokens = approval_tokens()
    history = [dict(message) for message in messages]

    while True:
        if budget is not None:
            budget.step("model")
        if llm is not None:
            reply = await llm(history)
            result = ({"content": reply, "tool_calls": []} if isinstance(reply, str)
                      else (reply if isinstance(reply, dict) else {}))
        elif not tools:
            # Nothing declared to offer: a plain text turn, and the one seam
            # a caller may replace (agent.call_llm) stays authoritative.
            result = {"content": await call_llm(history), "tool_calls": []}
        else:
            result = await chat_completion(history, tools=tools)
        calls = result.get("tool_calls") or []
        if not calls:
            return result.get("content") or ""
        # Keep the assistant turn that asked for the tools, as the provider
        # expects when the tool results are sent back.
        history.append({"role": "assistant", "content": result.get("content") or "",
                        "tool_calls": calls})
        for call in calls:
            name, args, call_id = parse_tool_call(call)
            if budget is not None:
                budget.step("tool")
            # One bounded retry policy for every door: transient transport or
            # timeout faults on a non-consequential tool may be retried once;
            # a refusal or a consequential call is never silently repeated.
            ok, payload = toolbelt.execute_with_retry(
                registry, name, args, approval_token=tokens.get(name),
                secret=SK_BYTES, handlers=handlers, receipts=receipts,
                task_id=(budget.task_id if budget is not None else None),
                sender_id=(budget.conversation if budget is not None else ""),
                call_id=call_id)
            body = ({"ok": True, "result": payload} if ok
                    else {"ok": False, "refused": payload})
            history.append({
                "role": "tool",
                "tool_call_id": call_id or "call_unknown",
                "name": name,
                "content": json.dumps(body, ensure_ascii=False, default=str)[:4000],
            })


# ── NIP-04 decryption (pure Python, no extra deps) ───────────────────────────
def _nip04_shared_secret(sk_bytes: bytes, peer_pubkey_hex: str) -> bytes:
    """ECDH x-coordinate for NIP-04 (SHA256 of x is NOT taken — raw x used as AES key)."""
    sk_int = int.from_bytes(sk_bytes, "big")
    peer_x = int(peer_pubkey_hex, 16)
    peer_point = minipae._lift_x(peer_x)
    if peer_point is None:
        raise ValueError("invalid peer pubkey")
    x, _ = minipae._point_mul(sk_int, peer_point)
    return x.to_bytes(32, "big")


def _nip04_decrypt(content: str, sk_bytes: bytes, peer_pubkey_hex: str) -> str | None:
    """Decrypt NIP-04 AES-CBC DM. Returns plaintext or None on failure."""
    try:
        # format: <base64_ciphertext>?iv=<base64_iv>
        if "?iv=" not in content:
            return None
        ct_b64, iv_b64 = content.split("?iv=", 1)
        ct = base64.b64decode(ct_b64)
        iv = base64.b64decode(iv_b64)
        shared = _nip04_shared_secret(sk_bytes, peer_pubkey_hex)
        # AES-256-CBC decrypt using only stdlib-compatible approach
        # We'll use a minimal pure-python CBC since we don't want extra deps
        from Crypto.Cipher import AES  # pycryptodome if available
        cipher = AES.new(shared, AES.MODE_CBC, iv)
        raw = cipher.decrypt(ct)
        # PKCS7 unpad
        pad_len = raw[-1]
        return raw[:-pad_len].decode("utf-8")
    except ImportError:
        # pycryptodome not available; skip NIP-04 and treat as unreadable
        log.warning("pycryptodome not available — NIP-04 messages will be skipped")
        return None
    except Exception as exc:
        log.warning("NIP-04 decrypt failed: %s", exc)
        return None


# ── DM authentication ───────────────────────────────────────────────────────
def verify_event_signature(event: dict) -> bool:
    """Fail-closed BIP-340 check: id must recompute and sig must verify
    against the event's own pubkey. Used for kind-4, gift-wrap (1059),
    its seal (kind 13), and separate call-signalling events."""
    try:
        pub_hex = event.get("pubkey") or ""
        sig_hex = event.get("sig") or ""
        pub = bytes.fromhex(pub_hex)
        sig = bytes.fromhex(sig_hex)
        if len(pub) != 32 or len(sig) != 64:
            return False
        computed_id = minipae.event_id(event)
        if not event.get("id") or computed_id != event["id"]:
            return False
        return bool(minipae.schnorr_verify(bytes.fromhex(computed_id), pub, sig))
    except Exception:
        return False


def _p_tags(event: dict) -> list[str]:
    return [t[1] for t in event.get("tags", []) if isinstance(t, list) and len(t) > 1 and t[0] == "p"]


# ── DM decryption dispatcher ──────────────────────────────────────────────────
def decrypt_dm(event: dict) -> tuple[str | None, str | None]:
    """Return (sender_pubkey_hex, plaintext) or (None, None) on failure.

    Authenticated DMs only: unsigned/tampered events, and gift-wraps
    whose seal/rumour sender, kind, or recipient do not line up, are
    dropped (None plaintext) rather than trusted."""
    sender_pubkey = event.get("pubkey")
    kind = event.get("kind")
    content = event.get("content", "")

    try:
        if kind == 4:
            if not verify_event_signature(event):
                log.warning("DM signature/id check failed event=%s", (event.get("id") or "?")[:12])
                return sender_pubkey, None
            # Try NIP-44 first (some clients send kind-4 with NIP-44 payload)
            try:
                conv_key = minipae.conversation_key(SK_BYTES, bytes.fromhex(sender_pubkey))
                plaintext = minipae.nip44_decrypt(content, conv_key)
                return sender_pubkey, plaintext
            except Exception:
                pass
            # Fall back to NIP-04 AES-CBC
            plaintext = _nip04_decrypt(content, SK_BYTES, sender_pubkey)
            return sender_pubkey, plaintext

        elif kind == 1059:
            # Gift-wrap: outer event encrypted to our pubkey with an ephemeral key.
            # The outer signature only proves the ephemeral key; the seal
            # (kind 13) is the authenticated sender, so verify it too.
            if not verify_event_signature(event):
                log.warning("Gift-wrap outer signature check failed event=%s", (event.get("id") or "?")[:12])
                return sender_pubkey, None
            outer_conv = minipae.conversation_key(SK_BYTES, bytes.fromhex(sender_pubkey))
            seal_json = minipae.nip44_decrypt(content, outer_conv)
            seal = json.loads(seal_json)
            if seal.get("kind") != 13 or not verify_event_signature(seal):
                log.warning("Gift-wrap seal signature/kind check failed event=%s", (event.get("id") or "?")[:12])
                return sender_pubkey, None
            seal_sender = seal["pubkey"]
            if PUB_HEX and PUB_HEX not in _p_tags(seal):
                log.warning("Gift-wrap seal not addressed to us event=%s", (event.get("id") or "?")[:12])
                return sender_pubkey, None
            inner_conv = minipae.conversation_key(SK_BYTES, bytes.fromhex(seal_sender))
            rumour_json = minipae.nip44_decrypt(seal["content"], inner_conv)
            rumour = json.loads(rumour_json)
            # Rumours are unsigned; trust them only via the verified seal:
            # sender and recipient must match the seal and this agent.
            if rumour.get("kind") != 14 or rumour.get("pubkey") != seal_sender:
                log.warning("Gift-wrap rumour sender/kind mismatch event=%s", (event.get("id") or "?")[:12])
                return sender_pubkey, None
            if PUB_HEX and PUB_HEX not in _p_tags(rumour):
                log.warning("Gift-wrap rumour not addressed to us event=%s", (event.get("id") or "?")[:12])
                return sender_pubkey, None
            return seal_sender, rumour.get("content", "")

        return sender_pubkey, None

    except Exception as exc:
        log.warning("Decrypt failed event=%s kind=%s: %s",
                    (event.get("id") or "?")[:12], kind, exc)
        return sender_pubkey, None


# ── Reply builder ─────────────────────────────────────────────────────────────
def build_reply_event(recipient_pubkey_hex: str, plaintext: str) -> dict:
    conv_key = minipae.conversation_key(SK_BYTES, bytes.fromhex(recipient_pubkey_hex))
    encrypted = minipae.nip44_encrypt(plaintext, conv_key)
    return minipae.sign_event(4, encrypted, [["p", recipient_pubkey_hex]], SK_BYTES)


def parse_call_signal(text: str, tags: list | None = None) -> dict | None:
    """Structured call signalling only — never keyword or tag matching.

    Agent-voice contract: signalling is the decrypted inner JSON of a
    gift-wrap, {type, call_id, ...} with type in offer/answer/ice/hangup,
    sdp a flat string, ice carrying a candidate object, call_id exactly
    16 hex chars. Tags carry no signalling meaning (sole p tag, no
    d-tag), so ``tags`` is accepted only for call-site symmetry and
    ignored. Plain chat mentioning a voice call returns None."""
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("type") not in CALL_SIGNAL_TYPES:
        return None
    call_id = data.get("call_id")
    if not isinstance(call_id, str) or not _CALL_ID_RE.match(call_id):
        return None
    signal = {"type": data["type"], "call_id": call_id}
    if "sdp" in data:
        if not isinstance(data["sdp"], str):  # flat string, not nested
            return None
        signal["sdp"] = data["sdp"]
    if "candidate" in data:
        if not isinstance(data["candidate"], dict):
            return None
        signal["candidate"] = data["candidate"]
    if "reason" in data:
        signal["reason"] = str(data["reason"])
    return signal


def handle_call_signal(sender_pubkey: str, signal: dict) -> str:
    """Reply text for separate call signalling; never stored as chat."""
    av = is_agent_voice_active()
    call_id = signal.get("call_id") or ""
    suffix = f" type={signal.get('type', '')} call_id={call_id}" if call_id else ""
    if av:
        return (f"[Call signalling received{suffix}] agent-voice is active on this node "
                "— voice call handling is available. Proceed with your preferred protocol.")
    return (f"[Call signalling received{suffix}] agent-voice is not active on this node. "
            "Text chat is available. How can I help?")


async def handle_agent_message(sender_pubkey: str, message: dict, event: dict) -> str:
    """Reply to an inbound agent-to-agent turn (Wave 2, section 6).

    Rides the existing DM path — same relay event, same dedup store, same
    bounded dispatch — but the thread lives in the durable local journal
    under one pair-derived conversation id, so the same conversation
    continues after a process restart. A peer cannot retarget the thread:
    the envelope's conversation id must match this pair.
    """
    conversation = messaging.conversation_id(PUB_HEX, sender_pubkey)
    if message.get("conversation") != conversation:
        log.warning("Agent message with foreign conversation id from %s... — skipping",
                    (sender_pubkey or "?")[:12])
        return ""
    budget = runtime.TaskBudget(
        runtime.short_id(event.get("id") or ""),
        "a2a",
        conversation=conversation,
        identity_hash=identity_hash(),
    )
    history = HISTORY_PATH or None
    try:
        messaging.record_turn(conversation, "user", message["text"], path=history)
        messages = messaging.conversation_context(
            conversation, path=history, limit=CONTEXT_TURNS)
        reply = await asyncio.wait_for(
            run_agent_turn(messages, budget=budget), timeout=budget.remaining())
        messaging.record_turn(conversation, "assistant", reply, path=history)
    except asyncio.TimeoutError:
        budget.finish("time_cap", "model call exceeded task time limit")
        log.error("ALERT: a2a task %s hit its time cap (%ds)", budget.task_id, budget.max_seconds)
        return cap_reply("time", budget)
    except runtime.CapExceeded as exc:
        budget.finish_from_error(exc)
        log.error("ALERT: a2a task %s hit its %s cap", budget.task_id, exc.cap)
        return cap_reply(exc.cap, budget)
    except config_registry.RegistryError as exc:
        budget.finish("config_error", exc.code)
        log.error("ALERT: a2a task %s refused by provider registry: %s",
                  budget.task_id, exc.code)
        return llm_config_error_reply(exc)
    except Exception as exc:
        budget.finish("error", type(exc).__name__)
        raise
    budget.finish("completed", "agent message")
    log.info("Agent message from %s... answered (%d chars)",
             (sender_pubkey or "?")[:12], len(reply))
    return reply


def record_call_signal_task(sender_pubkey: str, event: dict) -> dict:
    """Phone/video surface task receipt (identity + transport only).

    Signalling does not call the model, so the budget is finished at once;
    the point of the record is that the same fingerprint is emitted for the
    phone/video surface as for messaging and ACP.
    """
    budget = runtime.TaskBudget(
        runtime.short_id(event.get("id") or ""),
        "call-signal",
        conversation=_conversation_label(sender_pubkey),
        max_seconds=runtime.task_max_seconds(),
        max_steps=runtime.task_max_steps(),
        identity_hash=identity_hash(),
    )
    return budget.finish("completed", "call signal")


def cap_reply(cap: str, budget) -> str:
    """Plain-language stop message for a task that hit an execution cap."""
    if cap == "time":
        return ("I stopped this task because it reached its time limit "
                f"({budget.max_seconds}s). The stop was recorded. Ask again to continue.")
    return ("I stopped this task because it reached its step limit "
            f"({budget.max_steps} actions). The stop was recorded. Ask again to continue.")


# ── Consequential-action approval gate ──────────────────────────────────────
def approve_action(action: str, params, ttl: int | None = None) -> str:
    """Mint a single-use approval token for action + params (owner action)."""
    token = runtime.issue_approval(action, params, secret=SK_BYTES, ttl=ttl)
    log.info("Approval token issued action=%s", action)
    return token


def run_guarded_action(action: str, params, approval_token: str | None, handler, *args, **kwargs):
    """Single enforcement point for consequential actions (tools, sends).

    Harmless actions run directly. A declared consequential action needs a
    valid, unexpired, unused token bound to exactly these params; a missing
    or invalid token refuses the handler, logs at ERROR and writes an
    approval audit record, so a refusal is never silent.
    """
    if action in runtime.CONSEQUENTIAL_ACTIONS:
        try:
            runtime.require_approval(action, params, approval_token, secret=SK_BYTES)
        except runtime.ApprovalRequired as exc:
            runtime.audit_approval(action, params, False, exc.reason)
            log.error("APPROVAL REFUSED action=%s reason=%s", action, exc.reason)
            raise
        runtime.audit_approval(action, params, True, "ok")
    return handler(*args, **kwargs)


def build_dm_filter(since: int) -> dict:
    return {
        "kinds": sorted({4, 1059} | set(CALL_SIGNAL_KINDS)),
        "#p": [PUB_HEX],
        "limit": 50,
        "since": since,
    }


# ── Replay hardening: dedup, time window, bounded dispatch ───────────────────
# Dedup survives restart within its TTL: seen IDs are recorded in memory
# keyed by SHA-256 digest and persisted (digests + wall timestamps only,
# bounded count/TTL) to DEDUP_PATH, reloaded at import. Past the TTL the
# 1h event window above is the remaining guard — by then events are
# stale-dropped anyway.
#: Authenticated event ids: the replay guard that survives a restart.
_seen_event_ids: OrderedDict[str, float] = OrderedDict()
#: Unauthenticated ids seen recently. In memory only: forged traffic must not
#: be able to evict a verified id from the persisted guard, so it gets its own
#: bounded bucket that is never written to disk.
_unverified_ids: OrderedDict[str, float] = OrderedDict()
_last_event_created_at: int = 0


def _dedup_digest(event_id: str) -> str:
    return hashlib.sha256(event_id.encode()).hexdigest()


def _load_persisted_dedup() -> int:
    _seen_event_ids.clear()
    try:
        data = json.loads(Path(DEDUP_PATH).read_text())
    except (OSError, ValueError):
        return 0
    if not isinstance(data, dict):
        return 0
    now = time.time()
    entries = [
        (float(ts), digest) for digest, ts in data.items()
        if isinstance(digest, str) and len(digest) == 64
        and isinstance(ts, (int, float)) and not isinstance(ts, bool)
        and 0 <= now - float(ts) <= DEDUP_TTL_SEC
    ]
    entries.sort()
    for ts, digest in entries[-DEDUP_MAX_EVENTS:]:
        _seen_event_ids[digest] = ts
    return len(_seen_event_ids)


def _save_persisted_dedup() -> bool:
    try:
        path = Path(DEDUP_PATH)
        path.parent.mkdir(parents=True, exist_ok=True)
        now = time.time()
        entries = [(d, ts) for d, ts in _seen_event_ids.items() if now - ts <= DEDUP_TTL_SEC]
        payload = {d: ts for d, ts in entries[-DEDUP_MAX_EVENTS:]}
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(payload))
        tmp.replace(path)
        return True
    except OSError as exc:
        log.warning("persisted dedup save failed path=%s: %s", DEDUP_PATH, type(exc).__name__)
        return False


def _is_duplicate_event(event_id: str) -> bool:
    """Cheap replay check. Records nothing that requires authentication.

    An event that has not been authenticated yet is only parked in the
    in-memory bucket, so a stranger who can publish to the relay cannot evict
    a verified id (and cannot write to the persisted guard at all). The id
    moves into the persisted store in `_mark_event_authenticated`.
    """
    now = time.time()
    for store in (_seen_event_ids, _unverified_ids):
        expired = [d for d, ts in store.items() if now - ts > DEDUP_TTL_SEC]
        for d in expired:
            del store[d]
    digest = _dedup_digest(event_id)
    if digest in _seen_event_ids:
        _seen_event_ids.move_to_end(digest)
        return True
    if digest in _unverified_ids:
        _unverified_ids.move_to_end(digest)
        return True
    _unverified_ids[digest] = now
    while len(_unverified_ids) > DEDUP_MAX_EVENTS:
        _unverified_ids.popitem(last=False)
    return False


def _mark_event_authenticated(event_id: str) -> None:
    """Promote an event id into the persisted replay guard.

    Called only after the event's signature (or, for a gift-wrap, its seal)
    has been verified, so the guard reflects what was actually trusted.
    """
    if not event_id:
        return
    digest = _dedup_digest(event_id)
    _unverified_ids.pop(digest, None)
    if digest in _seen_event_ids:
        _seen_event_ids.move_to_end(digest)
        return
    _seen_event_ids[digest] = time.time()
    while len(_seen_event_ids) > DEDUP_MAX_EVENTS:
        _seen_event_ids.popitem(last=False)
    _save_persisted_dedup()


_load_persisted_dedup()


def _is_stale_event(event: dict, now: float | None = None) -> bool:
    created = event.get("created_at")
    if not isinstance(created, (int, float)) or isinstance(created, bool):
        return True  # signed events always carry created_at; fail closed
    now = time.time() if now is None else now
    return (now - created) > EVENT_MAX_AGE_SEC or created > now + EVENT_FUTURE_SKEW_SEC


def _note_event_time(event: dict) -> None:
    global _last_event_created_at
    created = event.get("created_at")
    if isinstance(created, (int, float)) and not isinstance(created, bool):
        _last_event_created_at = max(_last_event_created_at, int(created))


def _subscription_since(now: float | None = None) -> int:
    now_i = int(time.time() if now is None else now)
    floor = now_i - EVENT_MAX_AGE_SEC
    if _last_event_created_at:
        # Small overlap replays are deduped above; this avoids re-fetching
        # the whole window on every in-process reconnect.
        floor = max(floor, _last_event_created_at - 300)
    return floor


async def spawn_bounded_event(semaphore: asyncio.Semaphore, ws, event: dict):
    """Acquire before spawning: at capacity the receive loop waits
    (backpressure) instead of accumulating unbounded handler tasks."""
    await semaphore.acquire()
    try:
        task = asyncio.create_task(handle_event(ws, event))
    except Exception:
        semaphore.release()
        raise
    task.add_done_callback(lambda _task: semaphore.release())
    return task


# ── Event handler ─────────────────────────────────────────────────────────────
async def handle_event(ws, event: dict):
    kind    = event.get("kind")
    sender  = event.get("pubkey")
    eid     = (event.get("id") or "?")[:12]

    # Replay hardening first: drop stale/future events and in-process
    # duplicate deliveries (e.g. relay backlog replayed on reconnect).
    if _is_stale_event(event):
        log.warning("Stale/future event %s kind=%s — skipping", eid, kind)
        return
    if event.get("id") and _is_duplicate_event(event["id"]):
        log.info("Duplicate event %s suppressed", eid)
        return
    _note_event_time(event)

    # Separate call signalling kinds (other than DM kinds 4/1059) are
    # verified and parsed as signalling, never stored as a chat turn.
    # Kind 1059 signalling goes through authenticated gift-wrap decrypt
    # below and is classified by its inner JSON — outer kind alone must
    # never divert gift-wrap chat DMs into the signalling path.
    if kind in CALL_SIGNAL_KINDS and kind not in (4, 1059):
        if not verify_event_signature(event):
            log.warning("Call-signal signature check failed id=%s — skipping", eid)
            return
        signal = parse_call_signal(event.get("content", ""), event.get("tags", []))
        if signal is None:
            log.warning("Unrecognised call-signal content id=%s — skipping", eid)
            return
        # Verified above: only now may this id enter the persisted guard.
        _mark_event_authenticated(event.get("id") or "")
        allowed_rc, code = rate_limit.check("inbound", sender or "")
        if not allowed_rc:
            log.warning("Call-signal rate-limited reason=%s", code)
            return
        reply_text = handle_call_signal(sender, signal)
        record_call_signal_task(sender, event)
        try:
            reply_ev = build_reply_event(sender, reply_text)
            await ws.send(json.dumps(["EVENT", reply_ev]))
            log.info("Call-signal reply sent to %s... (%d chars)", sender[:12], len(reply_text))
        except Exception as exc:
            log.error("Failed to send call-signal reply: %s", exc)
        return

    if kind not in (4, 1059):
        return

    # Only events addressed to us (kind 4); the gift-wrap rumour is
    # recipient-checked inside decrypt_dm.
    if kind == 4:
        if PUB_HEX not in _p_tags(event):
            return

    log.info("DM received id=%s kind=%s from=%s...", eid, kind, (sender or "?")[:12])

    real_sender, plaintext = decrypt_dm(event)
    if not plaintext:
        log.warning("Could not decrypt/authenticate event %s — skipping", eid)
        return
    # Authenticated (signature for kind 4, seal for a gift-wrap): the id may
    # now join the replay guard that matters.
    _mark_event_authenticated(event.get("id") or "")
    allowed_rc, code = rate_limit.check("inbound", real_sender or "")
    if not allowed_rc:
        # Refused before any model call, handler or reply: no amplification.
        log.warning("DM rate-limited reason=%s", code)
        return

    # Never log DM bodies: sender prefix and length only.
    log.info("Decrypted DM from %s... (%d chars)", (real_sender or "?")[:12], len(plaintext))

    # Event-triggered automations (section 10): this door is one we own, so
    # a matching declared job runs through the gatekeeper here, after the
    # rate gate and before any model call, with its own run receipt.
    try:
        import automation
        automation.fire_event("dm", real_sender or "")
    except Exception as exc:  # a bad automation never breaks the DM path
        log.error("automation event trigger failed: %s", type(exc).__name__)

    # Structured call signalling inside an authenticated DM is handled
    # separately; ordinary chat (including mentioning a voice call)
    # falls through to the LLM path below.
    signal = parse_call_signal(plaintext)
    a2a_message = None if signal is not None else messaging.parse_agent_message(plaintext)
    if signal is not None:
        reply_text = handle_call_signal(real_sender, signal)
        record_call_signal_task(real_sender, event)
        log.info("Call-signal path (via DM) — type=%s call_id=%s", signal["type"], signal.get("call_id"))
    elif a2a_message is not None:
        # Agent-to-agent turn: authenticated sender, same dedup/queue path,
        # durable thread keyed by the pair of pubkeys.
        reply_text = await handle_agent_message(real_sender, a2a_message, event)
    else:
        # Execution limits (Wave 1): one DM event is one task. The budget
        # counts the model action and bounds the await; whatever way it
        # stops, a receipt is written so a cap stop is auditable.
        budget = runtime.TaskBudget(
            runtime.short_id(event.get("id") or ""),
            "nostr-dm",
            conversation=_conversation_label(real_sender),
            max_seconds=runtime.task_max_seconds(),
            max_steps=runtime.task_max_steps(),
            identity_hash=identity_hash(),
        )
        try:
            store_turn(real_sender, "user", plaintext)
            reply_text = await asyncio.wait_for(
                run_agent_turn(get_context(real_sender), budget=budget),
                timeout=budget.remaining())
            store_turn(real_sender, "assistant", reply_text)
        except asyncio.TimeoutError:
            budget.finish("time_cap", "model call exceeded task time limit")
            reply_text = cap_reply("time", budget)
            log.error("ALERT: task %s hit its time cap (%ds)", budget.task_id, budget.max_seconds)
        except runtime.CapExceeded as exc:
            budget.finish_from_error(exc)
            reply_text = cap_reply(exc.cap, budget)
            log.error("ALERT: task %s hit its %s cap", budget.task_id, exc.cap)
        except config_registry.RegistryError as exc:
            budget.finish("config_error", exc.code)
            reply_text = llm_config_error_reply(exc)
            log.error("ALERT: task %s refused by provider registry: %s",
                      budget.task_id, exc.code)
        else:
            budget.finish("completed")

    try:
        reply_ev = build_reply_event(real_sender, reply_text)
        await ws.send(json.dumps(["EVENT", reply_ev]))
        log.info("Reply sent to %s... (%d chars)", real_sender[:12], len(reply_text))
    except Exception as exc:
        log.error("Failed to send reply: %s", exc)


# ── Automation scheduler task (rides the relay loop) ───────────────────────
async def scheduler_tick_loop(*, scheduler=None, interval=None, stop=None):
    """Run automation ticks for as long as the relay session lives.

    One coalesced catch-up on start (``catch-up-coalesced-v1``: each
    overdue interval/daily job runs once, never a burst), then a tick
    every ``interval`` seconds. Blocking scheduler work runs in a
    thread so a slow tool cannot stall DM handling. A scheduler error
    is logged and the loop continues; one bad job never kills the relay.
    """
    scheduler = scheduler or automation.Scheduler()
    period = min(300.0, max(0.05, float(
        SCHEDULER_TICK_SECONDS if interval is None else interval)))
    try:
        runs = await asyncio.to_thread(scheduler.catch_up)
        if runs:
            log.info("Automation catch-up: %d coalesced run(s)", len(runs))
    except Exception as exc:  # never let the scheduler kill the relay
        log.error("ALERT: automation catch-up failed: %s", type(exc).__name__)
    while stop is None or not stop.is_set():
        await asyncio.sleep(period)
        if stop is not None and stop.is_set():
            break
        try:
            runs = await asyncio.to_thread(scheduler.tick)
            if runs:
                log.info("Automation tick: %d run(s)", len(runs))
        except Exception as exc:
            log.error("ALERT: automation tick failed: %s", type(exc).__name__)


# ── WebSocket session ─────────────────────────────────────────────────────────
async def run_agent():
    _require_keys()
    sub_id = "helix-dm-sub"
    dm_filter = build_dm_filter(_subscription_since())
    inflight = asyncio.Semaphore(MAX_INFLIGHT_EVENTS)

    log.info("Connecting to relay %s", RELAY_WS)
    async with websockets.connect(
        RELAY_WS,
        open_timeout=20,
        ping_interval=30,
        ping_timeout=20,
        max_size=4 * 1024 * 1024,
    ) as ws:
        # ── NIP-42: handle upfront AUTH challenge before REQ ──────────────
        try:
            first_raw = await asyncio.wait_for(ws.recv(), timeout=5.0)
            first = json.loads(first_raw)
            log.info("Relay first message type=%s", first[0] if isinstance(first, list) and first else "?")
            if first[0] == "AUTH":
                challenge = first[1]
                log.info("NIP-42 AUTH challenge received")
                auth_ev = minipae.build_auth_event(challenge, RELAY_AUTH_TAG, SK_BYTES)
                await ws.send(json.dumps(["AUTH", auth_ev]))
                log.info("AUTH response sent (kind 22242)")
                # Wait for OK
                ok_raw = await asyncio.wait_for(ws.recv(), timeout=10.0)
                ok = json.loads(ok_raw)
                if ok[0] == "OK":
                    if ok[2] is True:
                        log.info("NIP-42 AUTH accepted by relay")
                    else:
                        raise AuthRejectedError("relay rejected upfront NIP-42 AUTH")
            else:
                log.info("No upfront AUTH — relay opened with: %s", first[0])
                # Could be an early event; we'll process it after subscribing
        except asyncio.TimeoutError:
            log.info("No initial AUTH challenge within 5s — proceeding")

        # ── Subscribe to DMs ──────────────────────────────────────────────
        await ws.send(json.dumps(["REQ", sub_id, dm_filter]))
        log.info("REQ sent — subscribed kinds=%s since=%s for %s...", dm_filter["kinds"], dm_filter["since"], PUB_HEX[:16])
        # Serving again after a lost session: close the suspended window.
        lifecycle.resume("relay-subscribed", agent=identity_hash()[:16])
        pending_auth = False

        # Scheduler task: catch-up on (re)connect, then periodic ticks.
        scheduler_task = asyncio.create_task(scheduler_tick_loop())
        try:
            # ── Event loop ────────────────────────────────────────────────────
            while True:
                try:
                    raw = await asyncio.wait_for(ws.recv(), timeout=120.0)
                except asyncio.TimeoutError:
                    log.debug("Sending keepalive ping")
                    try:
                        await ws.ping()
                    except Exception:
                        raise
                    continue

                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    log.warning("Non-JSON from relay (%d bytes)", len(raw))
                    continue

                if msg[0] == "EVENT" and len(msg) >= 3 and msg[1] == sub_id:
                    await spawn_bounded_event(inflight, ws, msg[2])
                elif msg[0] == "EOSE":
                    log.info("EOSE — backlog done, listening for new DMs")
                elif msg[0] == "NOTICE":
                    log.info("NOTICE: %s", msg[1] if len(msg) > 1 else "(empty)")
                elif msg[0] == "AUTH":
                    # Mid-session challenge
                    challenge = msg[1]
                    log.info("Mid-session AUTH challenge received")
                    auth_ev = minipae.build_auth_event(challenge, RELAY_AUTH_TAG, SK_BYTES)
                    await ws.send(json.dumps(["AUTH", auth_ev]))
                    pending_auth = True
                elif msg[0] == "CLOSED":
                    log.warning("Subscription CLOSED reason=%s", msg[1] if len(msg) > 1 else "?")
                    break
                elif msg[0] == "OK":
                    accepted = len(msg) > 2 and msg[2] is True
                    if pending_auth:
                        pending_auth = False
                        if not accepted:
                            raise AuthRejectedError("relay rejected mid-session NIP-42 AUTH")
                        log.info("Mid-session AUTH accepted by relay")
                    else:
                        log.debug("OK id=%s accepted=%s", str(msg[1])[:12] if len(msg) > 1 else "?", accepted)
        finally:
            scheduler_task.cancel()
            try:
                await scheduler_task
            except asyncio.CancelledError:
                pass


# ── Reconnect loop: bounded retry, stop/alert on AUTH rejection ─────────────
async def reconnect_loop(run_once, *, max_attempts: int = MAX_RECONNECT_ATTEMPTS,
                         auth_reject_limit: int = AUTH_REJECT_LIMIT,
                         initial_backoff: int = RECONNECT_BACKOFF_INITIAL_SEC,
                         max_backoff: int = RECONNECT_BACKOFF_MAX_SEC,
                         healthy_session_sec: float = 60.0,
                         sleep=asyncio.sleep, monotonic=time.monotonic) -> bool:
    """Returns True only if stopped cleanly (never in production); after
    max_attempts consecutive failures/short sessions returns False, and
    after auth_reject_limit AUTH rejections raises AuthRejectedError.
    A session lasting >= healthy_session_sec resets the failure count."""
    attempts = 0
    auth_failures = 0
    backoff = max(1, initial_backoff)
    while True:
        started = monotonic()
        try:
            await run_once()
        except AuthRejectedError as exc:
            auth_failures += 1
            attempts += 1
            log.error("ALERT: relay AUTH rejected (%d/%d): %s", auth_failures, auth_reject_limit, exc)
            if auth_failures >= auth_reject_limit:
                log.error("ALERT: stopping reconnects after %d AUTH rejections — check HELIX_NSEC_HEX/HELIX_PUBKEY_HEX", auth_failures)
                raise
        except Exception as exc:
            attempts += 1
            log.error("Agent session failed (attempt %d/%d): %s", attempts, max_attempts, type(exc).__name__)
            lifecycle.suspend("relay-session-failed", agent=identity_hash()[:16])
        else:
            duration = monotonic() - started
            if duration >= healthy_session_sec:
                attempts = 0
                auth_failures = 0
                backoff = max(1, initial_backoff)
                log.info("Session ended cleanly after %.0fs; reconnecting", duration)
                await sleep(backoff)
                continue
            attempts += 1
            lifecycle.suspend("relay-session-ended", agent=identity_hash()[:16])
            log.warning("Session ended quickly (attempt %d/%d)", attempts, max_attempts)
        if attempts >= max_attempts:
            log.error("ALERT: giving up after %d failed/short attempts", attempts)
            return False
        await sleep(backoff)
        backoff = min(backoff * 2, max_backoff)


async def main():
    _require_keys()
    # Provider registry gate (Wave 3): role, provider, model and a
    # credential reference must be declared and readable. A missing or
    # broken registry is an honest refusal, not a hardcoded fallback.
    try:
        startup_model = config_registry.require_model()
    except config_registry.RegistryError as exc:
        log.error("ALERT: helix-agent refuses to start: %s", exc)
        raise SystemExit(2) from exc
    log.info("Model provider=%s model=%s", startup_model["provider_id"],
             startup_model["model"])
    # Lifecycle events (Wave 2, section 6): created on first run then
    # started, and stopped on exit or on SIGTERM/SIGINT, in a persistent
    # log a supervisor reads as a plain file.
    agent_id = identity_hash()[:16]
    lifecycle.install_exit_hooks(agent_id)
    lifecycle.startup(agent_id, reason="dm-door")
    try:
        finished_cleanly = await reconnect_loop(run_agent)
    except AuthRejectedError as exc:
        log.error("ALERT: helix-agent stopped: %s", exc)
        lifecycle.shutdown("auth-rejected", agent=agent_id)
        raise SystemExit(1) from exc
    if not finished_cleanly:
        log.error("ALERT: helix-agent stopped after bounded reconnect attempts")
        lifecycle.shutdown("reconnect-exhausted", agent=agent_id)
        raise SystemExit(1)
    lifecycle.shutdown("clean-exit", agent=agent_id)


def run_health_cli(argv: list[str]) -> int:
    """``--health``: probe providers and declared tools in one report.

    The provider section goes through the same call policy the model uses;
    the tool section probes declarations without ever executing a tool. The
    summary keeps "nothing failed" (``ok``) apart from "everything was
    checked" (``complete``), across both sections, and exits 0 verified,
    1 failed, 3 not verified.
    """
    import provider_health
    import tool_health
    roles = None
    if "--role" in argv:
        index = argv.index("--role")
        try:
            roles = [argv[index + 1]]
        except IndexError:
            print("--role needs a role name", file=sys.stderr)
            return 2
    try:
        report = provider_health.run(roles=roles)
    except config_registry.RegistryError as exc:
        # The provider side is unusable, but that is no reason to leave the
        # tool side unreported: one command still says what it could check.
        print("health: %s" % exc, file=sys.stderr)
        code = getattr(exc, "code", "config-error")
        report = {
            "results": [{"role": "-", "model": None, "status": provider_health.FAIL,
                         "code": code, "detail": str(exc), "http_status": None}],
            "counts": {provider_health.OK: 0, provider_health.FAIL: 1,
                       provider_health.SKIP: 0},
            "ok": False, "complete": False, "checked": 1, "skipped": 0,
        }
    report = provider_health.with_tools(report, tool_health.run())
    if "--json" in argv:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(provider_health.render(report))
    return provider_health.exit_code(report)


def run_tool_history_cli(argv: list[str]) -> int:
    """``--tool-history TASK``: read a task's recorded calls, run nothing.

    Exit 0 when records exist, 2 when the task has none (an unknown task is
    not an error, but it is not a pass either), 64 on a bad invocation.
    """
    import tool_history
    if "--tool-history" not in argv:
        return 64
    index = argv.index("--tool-history")
    task_id = argv[index + 1] if index + 1 < len(argv) else ""
    if not task_id or task_id.startswith("--"):
        print("--tool-history needs a task id", file=sys.stderr)
        return 64
    report = tool_history.report(task_id)
    if "--json" in argv:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(tool_history.render(report))
    return 0 if report["records"] else 2


def _cli_value(argv: list[str], flag: str, default: str = "") -> str:
    if flag in argv:
        index = argv.index(flag)
        if index + 1 < len(argv):
            return argv[index + 1]
    return default


def run_skills_cli(argv: list[str]) -> int:
    """``--skills list|install|remove|disable|enable`` (section 10)."""
    import skill_manager
    index = argv.index("--skills")
    action = argv[index + 1] if index + 1 < len(argv) else ""
    try:
        if action == "list":
            out = {"skills": skill_manager.list_skills(
                include_disabled="--all" in argv)}
        elif action == "install":
            raw = argv[index + 2] if index + 2 < len(argv) else ""
            if not raw:
                print("--skills install needs a manifest path or JSON",
                      file=sys.stderr)
                return 64
            path = Path(raw)
            manifest = json.loads(path.read_text()) if path.is_file() else json.loads(raw)
            out = {"installed": skill_manager.install(manifest)}
        elif action in ("remove", "disable", "enable"):
            name = argv[index + 2] if index + 2 < len(argv) else ""
            if not name:
                print("--skills %s needs a name" % action, file=sys.stderr)
                return 64
            if action == "remove":
                out = {"removed": skill_manager.remove(name)}
            else:
                out = skill_manager.set_enabled(name, action == "enable")
        else:
            print("--skills needs list|install|remove|disable|enable",
                  file=sys.stderr)
            return 64
    except skill_manager.SkillError as exc:
        print(json.dumps({"refused": exc.code, "detail": exc.detail},
                         sort_keys=True))
        return 1
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def run_automations_cli(argv: list[str]) -> int:
    """``--automations list|create|delete|run|tick`` (section 10)."""
    import automation
    index = argv.index("--automations")
    action = argv[index + 1] if index + 1 < len(argv) else ""
    owner = _cli_value(argv, "--owner",
                       os.environ.get("HELIX_AUTOMATION_OWNER", ""))
    try:
        if action == "list":
            out = {"automations": automation.list_automations()}
        elif action == "create":
            raw = argv[index + 2] if index + 2 < len(argv) else ""
            if not raw:
                print("--automations create needs a record path or JSON",
                      file=sys.stderr)
                return 64
            path = Path(raw)
            record = json.loads(path.read_text()) if path.is_file() else json.loads(raw)
            out = {"created": automation.create(record, owner)}
        elif action == "delete":
            name = argv[index + 2] if index + 2 < len(argv) else ""
            if not name:
                print("--automations delete needs a name", file=sys.stderr)
                return 64
            out = {"deleted": automation.delete(name, owner)}
        elif action == "run":
            name = argv[index + 2] if index + 2 < len(argv) else ""
            receipt = automation.Scheduler().run_now(name) if name else None
            if receipt is None:
                print(json.dumps({"refused": automation.CODE_UNKNOWN}))
                return 1
            out = {"run": receipt}
        elif action == "tick":
            out = {"runs": automation.Scheduler().tick()}
        else:
            print("--automations needs list|create|delete|run|tick",
                  file=sys.stderr)
            return 64
    except automation.AutomationError as exc:
        print(json.dumps({"refused": exc.code, "detail": exc.detail},
                         sort_keys=True))
        return 1
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def run_backup_cli(argv: list[str]) -> int:
    """``--backup create|restore|verify|health`` (section 14)."""
    import state_backup
    index = argv.index("--backup")
    action = argv[index + 1] if index + 1 < len(argv) else ""
    positional = argv[index + 2] if index + 2 < len(argv) else ""
    try:
        if action == "create":
            if not positional:
                print("--backup create needs an archive path", file=sys.stderr)
                return 64
            out = state_backup.create(positional)
        elif action == "restore":
            target = _cli_value(argv, "--target", "")
            if not positional or not target:
                print("--backup restore needs ARCHIVE --target DIR", file=sys.stderr)
                return 64
            out = state_backup.restore(positional, target,
                                       overwrite="--overwrite" in argv)
        elif action == "verify":
            if not positional:
                print("--backup verify needs an archive path", file=sys.stderr)
                return 64
            out = state_backup.verify(positional)
        elif action == "health":
            report = state_backup.health(positional or None)
            print(report["summary"])
            return state_backup.exit_code(report)
        else:
            print("--backup needs create|restore|verify|health", file=sys.stderr)
            return 64
    except state_backup.BackupError as exc:
        print(json.dumps({"refused": exc.code, "detail": exc.detail},
                         sort_keys=True))
        return 1
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    if "--health" in sys.argv[1:]:
        raise SystemExit(run_health_cli(sys.argv[1:]))
    if "--tool-history" in sys.argv[1:]:
        raise SystemExit(run_tool_history_cli(sys.argv[1:]))
    if "--skills" in sys.argv[1:]:
        raise SystemExit(run_skills_cli(sys.argv[1:]))
    if "--automations" in sys.argv[1:]:
        raise SystemExit(run_automations_cli(sys.argv[1:]))
    if "--backup" in sys.argv[1:]:
        raise SystemExit(run_backup_cli(sys.argv[1:]))
    if "--identity" in sys.argv[1:]:
        # Ops/acceptance helper: print the identity descriptor both doors
        # use, so two runs can be compared without starting a transport.
        print(json.dumps(identity_fingerprint(), indent=2, sort_keys=True))
        raise SystemExit(0)
    asyncio.run(main())
