"""Agent-to-agent messaging for helix-agent (Wave 2, checklist section 6).

Same wire as a person-to-agent DM — kind 4, NIP-44 payload, ``p`` tag =
recipient — so no new relay subscription, queue or backlog is introduced.
The decrypted payload is a small JSON envelope marking it as an agent
message and naming one deterministic conversation for the pair:

    {"v": 1, "type": "helix.agent_message",
     "conversation": "a2a-<16 hex>", "text": "..."}

``conversation`` is derived from the two pubkeys (sorted), so both ends
address the same thread without negotiating one. Inbound turns ride the
existing DM path (``agent.handle_event`` -> dedup store -> bounded
dispatch); the thread itself lives in the durable local journal
(``helix_runtime.history_*``) so a restarted process resumes it.

This module deliberately imports neither ``agent`` nor ``httpx`` so it
can be used from a tool, a test or the ACP door without side effects.
Values returned here are facts about the wire only; callers decide what
to store and never log message bodies.
"""

import hashlib
import json
import logging

import minipae

import helix_runtime as runtime

log = logging.getLogger("helix-agent")

ENVELOPE_VERSION = 1
ENVELOPE_TYPE = "helix.agent_message"
# Tolerant reader: our own canonical type, plus the short form.
ENVELOPE_TYPES = frozenset({ENVELOPE_TYPE, "agent_message"})
DM_KIND = 4


# ── Conversation identity ────────────────────────────────────────────────────
def conversation_id(self_pubkey_hex: str, peer_pubkey_hex: str) -> str:
    """One stable thread id for a pair of agents (order-independent)."""
    pair = "-".join(sorted({self_pubkey_hex.strip().lower(),
                            peer_pubkey_hex.strip().lower()}))
    return "a2a-" + hashlib.sha256(pair.encode()).hexdigest()[:16]


# ── Sending ──────────────────────────────────────────────────────────────────
def build_agent_message(peer_pubkey_hex: str, text: str, *, seckey: bytes,
                        sender_pubkey_hex: str = "",
                        conversation: str | None = None) -> dict:
    """Signed kind-4 event addressed to ``peer_pubkey_hex``.

    Raises ValueError on a bad key, empty text or a self-addressed send —
    an unusable message must fail loudly at the sender, not silently
    disappear at the peer.
    """
    if not isinstance(seckey, (bytes, bytearray)) or len(seckey) != 32:
        raise ValueError("agent messaging: 32-byte signing key required")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("agent messaging: non-empty text required")
    peer = (peer_pubkey_hex or "").strip().lower()
    try:
        peer_bytes = bytes.fromhex(peer)
    except ValueError:
        raise ValueError("agent messaging: recipient pubkey must be hex") from None
    if len(peer_bytes) != 32:
        raise ValueError("agent messaging: recipient pubkey must be 32 bytes")
    sender = (sender_pubkey_hex or "").strip().lower() or minipae.pubkey_from_secret(
        int.from_bytes(seckey, "big")).hex()
    if sender == peer:
        raise ValueError("agent messaging: refusing to send to own pubkey")

    envelope = {
        "v": ENVELOPE_VERSION,
        "type": ENVELOPE_TYPE,
        "conversation": conversation or conversation_id(sender, peer),
        "text": text,
    }
    conv_key = minipae.conversation_key(bytes(seckey), peer_bytes)
    content = minipae.nip44_encrypt(
        json.dumps(envelope, ensure_ascii=False, separators=(",", ":")), conv_key)
    return minipae.sign_event(DM_KIND, content, [["p", peer]], bytes(seckey))


# ── Reading ──────────────────────────────────────────────────────────────────
def parse_agent_message(plaintext: str) -> dict | None:
    """The envelope from already-authenticated plaintext, else None.

    Used by the inbound DM path, which has already verified the signature
    and authenticated the sender in ``agent.decrypt_dm``.
    """
    try:
        data = json.loads(plaintext)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("type") not in ENVELOPE_TYPES:
        return None
    if data.get("v") != ENVELOPE_VERSION:
        return None
    conversation = data.get("conversation")
    if not isinstance(conversation, str) or not conversation.startswith("a2a-"):
        return None
    text = data.get("text")
    if not isinstance(text, str) or not text.strip():
        return None
    return {"v": ENVELOPE_VERSION, "type": ENVELOPE_TYPE,
            "conversation": conversation, "text": text}


def _event_signature_ok(event: dict) -> bool:
    """Fail-closed BIP-340 check over the event's own id and pubkey."""
    try:
        pub = bytes.fromhex(event.get("pubkey") or "")
        sig = bytes.fromhex(event.get("sig") or "")
        if len(pub) != 32 or len(sig) != 64:
            return False
        computed = minipae.event_id(event)
        if not event.get("id") or computed != event["id"]:
            return False
        return bool(minipae.schnorr_verify(bytes.fromhex(computed), pub, sig))
    except Exception:
        return False


def _recipients(event: dict) -> list[str]:
    return [t[1].lower() for t in event.get("tags", [])
            if isinstance(t, list) and len(t) > 1 and t[0] == "p"
            and isinstance(t[1], str)]


def receive_agent_message(event: dict, *, seckey: bytes, self_pubkey_hex: str,
                          allowed: "list[str] | tuple[str, ...] | set[str] | None" = None
                          ) -> tuple[dict | None, str]:
    """Verify and open an inbound agent message.

    Returns ``(message, reason)``: the envelope with ``"sender"`` added
    (the authenticated pubkey) and ``reason == ""`` on success, else
    ``(None, reason)``. Reasons are fixed words safe to log and receipt:
    not-dm / wrong-recipient / bad-signature / not-allowed /
    undecryptable / not-agent-message / conversation-mismatch.

    ``allowed`` is an optional deny-by-default peer list; ``None`` means
    any cryptographically verified peer, which is what the DM door does
    after its own authentication.
    """
    if not isinstance(event, dict) or event.get("kind") != DM_KIND:
        return None, "not-dm"
    self_pub = (self_pubkey_hex or "").strip().lower()
    if self_pub not in _recipients(event):
        return None, "wrong-recipient"
    if not _event_signature_ok(event):
        return None, "bad-signature"
    sender = (event.get("pubkey") or "").strip().lower()
    if allowed is not None:
        if sender not in {a.strip().lower() for a in allowed}:
            return None, "not-allowed"
    try:
        conv_key = minipae.conversation_key(bytes(seckey), bytes.fromhex(sender))
        plaintext = minipae.nip44_decrypt(event.get("content", ""), conv_key)
    except Exception:
        return None, "undecryptable"
    envelope = parse_agent_message(plaintext)
    if envelope is None:
        return None, "not-agent-message"
    # One thread per pair: a peer cannot inject into another pair's thread.
    if envelope["conversation"] != conversation_id(self_pub, sender):
        return None, "conversation-mismatch"
    envelope["sender"] = sender
    return envelope, ""


# ── Durable thread (restart-safe) ────────────────────────────────────────────
def record_turn(conversation: str, role: str, content: str,
                *, path: str | None = None) -> dict | None:
    """Append one turn to the on-disk journal for this thread."""
    if role not in ("user", "assistant"):
        raise ValueError("agent messaging: role must be user or assistant")
    return runtime.history_append(conversation, role, content, path=path)


def conversation_context(conversation: str, *, path: str | None = None,
                         limit: int | None = 20) -> list[dict]:
    """Ordered turns for one thread, rebuilt from disk after a restart."""
    return runtime.history_turns(conversation, path=path, limit=limit)
