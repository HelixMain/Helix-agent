"""Fail-closed backup / verified restore / health for helix-agent state
(MASTER-CHECKLIST section 14, helix-agent's own durable state only).

The archive is built from an allow-list, so secrets cannot enter by
construction. Only these logical members are ever written:

* ``dedup.json``        HELIX_DEDUP_PATH (hashed event ids only)
* ``history.jsonl``     the durable conversation journal (seq-ordered)
* ``lifecycle.jsonl``   lifecycle events
* ``receipts.jsonl``    task/tool receipts (digests, never bodies)
* ``tools.json``        tool/skill/automation declarations (the config
                        document; inline secret-like values refuse)
* ``tool-history/*.jsonl``  per-task tool-call history (digests only)

Excluded BY NAME, always: private keys and nsec material (``*.nsec``,
``*.key``, ``*.pem``), provider API keys / the provider registry
(``registry.json``, ``*secret*``, ``*api-key*``, ``*.env``), approval
signing material and inbox (``approvals.json``, ``used-approvals.json``)
and ACP session files (``sessions/`` — they hold decrypted turns).

Format: one ``.tar.gz`` archive whose first member is ``manifest.json``
{schema, version, created_at, members[{name, sha256, size}],
excluded_names, archive_digest}. ``archive_digest`` is re-derived from
the member bytes at verify time; the manifest is never trusted on its
own. The manifest's excluded-name list is a record for the reader —
enforcement is the allow-list in this module, checked on every restore
and health run regardless of what a manifest claims.

Restore verifies everything (manifest, schema/version, every hash,
allow-list, no extra/unlisted members, no links or traversal) BEFORE
writing a byte. The target must be empty unless ``overwrite=True``;
unrelated files are never touched. Writes are per-file atomic replaces
with rollback of the previous bytes if a write fails part-way.

Health is tri-state: ok (0) / fail (1) / skip (2). Skip means "nothing
was configured to check" and is never a pass.

Honest limits: single host only — no off-host storage, rotation or
encryption (keep the archive on an owner-only path); a restored process
starts with an empty in-memory rate-limit window and dedup bucket for
unauthenticated ids; the tarball is integrity-checked, not signed.
"""

import fnmatch
import hashlib
import io
import json
import os
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import helix_runtime as runtime

SCHEMA = "helix-agent-state-backup"
VERSION = 1
MANIFEST_NAME = "manifest.json"

CODE_CORRUPT = "backup-corrupt"
CODE_MANIFEST_MISSING = "backup-manifest-missing"
CODE_MANIFEST_INVALID = "backup-manifest-invalid"
CODE_SCHEMA = "backup-schema-version"
CODE_MEMBER_MISSING = "backup-member-missing"
CODE_HASH = "backup-hash-mismatch"
CODE_EXCLUDED = "backup-excluded-member"
CODE_UNLISTED = "backup-unlisted-member"
CODE_TARGET = "backup-target-nonempty"
CODE_EMPTY = "backup-empty"
CODE_SECRET = "backup-secret-inline"
CODE_MISSING = "backup-missing"
CODE_TOO_LARGE = "backup-too-large"
CODE_WRITE = "backup-write-failed"

MAX_MEMBERS = 4096
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024

#: Names that must never appear in an archive, checked on restore/health.
EXCLUDED_NAMES = (
    "*.nsec", "*.key", "*.pem", "*.env",
    "*secret*", "*api-key*", "*apikey*",
    "approvals.json", "used-approvals.json", "registry.json",
    "sessions", "sessions/*",
)
#: Exact top-level members, plus tool-history/*.jsonl files.
TOP_LEVEL_MEMBERS = frozenset({
    "dedup.json", "history.jsonl", "lifecycle.jsonl",
    "receipts.jsonl", "tools.json",
})
TOOL_HISTORY_PREFIX = "tool-history/"
SECRET_KEYS = frozenset({
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "private_key", "nsec", "credential", "auth",
})
REFERENCE_PREFIXES = ("vault:", "ref:", "env:")

OK, FAIL, SKIP = "ok", "fail", "skip"


class BackupError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail or code
        super().__init__("%s: %s" % (code, self.detail))


def _is_excluded(name: str) -> bool:
    base = name.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(base, pat)
               for pat in EXCLUDED_NAMES)


def _allowlisted(name: str) -> bool:
    if name in TOP_LEVEL_MEMBERS:
        return True
    if name.startswith(TOOL_HISTORY_PREFIX):
        rest = name[len(TOOL_HISTORY_PREFIX):]
        return ("/" not in rest and rest.endswith(".jsonl")
                and rest not in ("", ".jsonl"))
    return False


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _archive_digest(entries) -> str:
    """Digest over (name, sha256, size) lines — re-derivable from bytes."""
    digest = hashlib.sha256()
    for entry in sorted(entries, key=lambda e: e["name"]):
        digest.update(("%s\0%s\0%d\n" % (entry["name"], entry["sha256"],
                                         entry["size"])).encode())
    return digest.hexdigest()


# -- source collection (create side) -----------------------------------------

def _sources() -> dict:
    """Logical member name -> source path, resolved from env each call."""
    state = runtime.state_dir()
    dedup_env = os.environ.get("HELIX_DEDUP_PATH", "").strip()
    if dedup_env:
        dedup = Path(dedup_env)
    else:
        log_dir = Path(os.environ.get("HELIX_LOG_PATH")
                       or runtime.DEFAULT_LOG_PATH).parent
        dedup = log_dir / "helix-dedup.json"
    tools_env = os.environ.get("HELIX_TOOLS_CONFIG", "").strip()
    history_dir_env = os.environ.get("HELIX_TOOL_HISTORY_DIR", "").strip()
    out = {
        "dedup.json": dedup,
        "history.jsonl": runtime.history_path(),
        "lifecycle.jsonl": Path(os.environ.get("HELIX_LIFECYCLE_PATH", "").strip() or state / "lifecycle.jsonl"),
        "receipts.jsonl": runtime.receipts_path(),
        "tools.json": Path(tools_env) if tools_env else state / "tools.json",
    }
    tool_dir = Path(history_dir_env) if history_dir_env else state / "tool-history"
    if tool_dir.is_dir():
        for path in sorted(tool_dir.glob("*.jsonl")):
            if path.is_file():
                out[TOOL_HISTORY_PREFIX + path.name] = path
    return out


def _check_tools_secrets(data: bytes) -> None:
    """tools.json is allow-listed, but inline secret values refuse backup."""
    try:
        doc = json.loads(data)
    except ValueError:
        return  # unparseable: backed up as bytes, loader refuses it later
    stack = [doc]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                if str(key).lower() in SECRET_KEYS:
                    if isinstance(value, str) and value and not value.startswith(REFERENCE_PREFIXES):
                        raise BackupError(CODE_SECRET, "inline value for %s" % key)
                else:
                    stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)


def collect(*, sources=None) -> dict:
    """{member name: bytes} for allow-listed state that exists (bounded)."""
    members = {}
    total = 0
    for name, path in (sources if sources is not None else _sources()).items():
        if _is_excluded(name) or not _allowlisted(name):
            continue
        try:
            if not Path(path).is_file():
                continue
            data = Path(path).read_bytes()
        except OSError:
            continue
        if name == "tools.json":
            _check_tools_secrets(data)
        if len(data) > MAX_MEMBER_BYTES:
            raise BackupError(CODE_TOO_LARGE, name)
        total += len(data)
        if total > MAX_TOTAL_BYTES or len(members) >= MAX_MEMBERS:
            raise BackupError(CODE_TOO_LARGE, "archive bound exceeded")
        members[name] = data
    return members


def _manifest(members: dict, now: float) -> dict:
    entries = [{"name": name, "sha256": _sha256(data), "size": len(data)}
               for name, data in sorted(members.items())]
    return {
        "schema": SCHEMA,
        "version": VERSION,
        "created_at": datetime.fromtimestamp(now, timezone.utc).isoformat(),
        "members": entries,
        "excluded_names": list(EXCLUDED_NAMES),
        "archive_digest": _archive_digest(entries),
    }


def create(dest, *, sources=None, clock=time.time) -> dict:
    """Write one .tar.gz archive (manifest first) atomically to ``dest``."""
    dest = Path(dest)
    members = collect(sources=sources)
    if not members:
        raise BackupError(CODE_EMPTY, "no allow-listed state files found")
    now = float(clock())
    manifest = _manifest(members, now)
    payload = {MANIFEST_NAME: json.dumps(manifest, indent=2, sort_keys=True).encode()}
    payload.update(members)
    dest.parent.mkdir(parents=True, exist_ok=True)
    handle, tmp = tempfile.mkstemp(prefix=".backup-", dir=str(dest.parent))
    try:
        with os.fdopen(handle, "wb") as raw:
            with tarfile.open(fileobj=raw, mode="w:gz") as tar:
                for name in [MANIFEST_NAME] + sorted(members):
                    data = payload[name]
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    info.mtime = int(now)
                    info.mode = 0o600
                    tar.addfile(info, io.BytesIO(data))
        os.replace(tmp, dest)
    except OSError as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise BackupError(CODE_WRITE, str(exc)) from exc
    return {"archive": str(dest), "schema": SCHEMA, "version": VERSION,
            "created_at": manifest["created_at"],
            "members": [e["name"] for e in manifest["members"]],
            "archive_digest": manifest["archive_digest"]}


# -- verification (restore + health share this) -------------------------------

def _load_verified(path) -> tuple:
    """(manifest, {name: bytes}) after full verification, or BackupError."""
    path = Path(path)
    if not path.is_file():
        raise BackupError(CODE_MISSING, "archive not found: %s" % path)
    raw_members = {}
    try:
        with tarfile.open(path, "r:gz") as tar:
            for info in tar.getmembers():
                name = info.name
                if name.startswith("./"):
                    name = name[2:]
                if (not info.isfile() or name.startswith("/")
                        or "\\" in name or ".." in name.split("/")):
                    raise BackupError(CODE_CORRUPT, "bad member %r" % info.name)
                if name in raw_members:
                    raise BackupError(CODE_CORRUPT, "duplicate member %s" % name)
                if info.size > MAX_MEMBER_BYTES:
                    raise BackupError(CODE_TOO_LARGE, name)
                extracted = tar.extractfile(info)
                if extracted is None:
                    raise BackupError(CODE_CORRUPT, "unreadable member %s" % name)
                raw_members[name] = extracted.read()
    except BackupError:
        raise
    except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
        raise BackupError(CODE_CORRUPT, "not a readable tar.gz archive") from exc
    if MANIFEST_NAME not in raw_members:
        raise BackupError(CODE_MANIFEST_MISSING, "no manifest.json in archive")
    try:
        manifest = json.loads(raw_members.pop(MANIFEST_NAME))
    except ValueError as exc:
        raise BackupError(CODE_MANIFEST_INVALID, "manifest is not JSON") from exc
    if not isinstance(manifest, dict):
        raise BackupError(CODE_MANIFEST_INVALID, "manifest is not an object")
    if manifest.get("schema") != SCHEMA or manifest.get("version") != VERSION:
        raise BackupError(CODE_SCHEMA, "want %s v%d" % (SCHEMA, VERSION))
    entries = manifest.get("members")
    if not isinstance(entries, list) or not all(
            isinstance(e, dict) and isinstance(e.get("name"), str)
            and isinstance(e.get("sha256"), str) and isinstance(e.get("size"), int)
            for e in entries):
        raise BackupError(CODE_MANIFEST_INVALID, "members list is malformed")
    listed = {}
    for entry in entries:
        name = entry["name"]
        if name in listed:
            raise BackupError(CODE_MANIFEST_INVALID, "duplicate entry %s" % name)
        if _is_excluded(name) or not _allowlisted(name):
            raise BackupError(CODE_EXCLUDED, "member not allow-listed: %s" % name)
        listed[name] = entry
    for name in raw_members:
        if name not in listed:
            raise BackupError(CODE_UNLISTED, "archive member not in manifest: %s" % name)
    for name, entry in listed.items():
        if name not in raw_members:
            raise BackupError(CODE_MEMBER_MISSING, "manifest member absent: %s" % name)
        data = raw_members[name]
        if len(data) != entry["size"] or _sha256(data) != entry["sha256"]:
            raise BackupError(CODE_HASH, "hash/size mismatch: %s" % name)
    rederived = _archive_digest(
        [{"name": n, "sha256": _sha256(d), "size": len(d)}
         for n, d in raw_members.items()])
    if manifest.get("archive_digest") != rederived:
        raise BackupError(CODE_HASH, "archive_digest mismatch")
    if sum(len(d) for d in raw_members.values()) > MAX_TOTAL_BYTES or len(raw_members) > MAX_MEMBERS:
        raise BackupError(CODE_TOO_LARGE, "archive bound exceeded")
    return manifest, raw_members


def verify(path) -> dict:
    """Full verification summary; raises BackupError on any problem."""
    manifest, members = _load_verified(path)
    return {"schema": manifest.get("schema"), "version": manifest.get("version"),
            "created_at": manifest.get("created_at"),
            "members": sorted(members),
            "archive_digest": _archive_digest(
                [{"name": n, "sha256": _sha256(d), "size": len(d)}
                 for n, d in members.items()])}


def health(archive=None) -> dict:
    """Tri-state health: re-derives every hash instead of trusting the file."""
    if not archive:
        return {"status": SKIP, "code": "backup-not-configured",
                "summary": "skip: no backup archive configured to check"}
    try:
        info = verify(archive)
    except BackupError as exc:
        return {"status": FAIL, "code": exc.code,
                "summary": "fail: %s (%s)" % (exc.code, exc.detail)}
    return {"status": OK, "code": "backup-ok",
            "summary": "ok: %d member(s), digest %s" % (len(info["members"]), info["archive_digest"][:16]),
            "archive_digest": info["archive_digest"], "members": info["members"]}


def exit_code(report: dict) -> int:
    return {OK: 0, FAIL: 1, SKIP: 2}.get(report.get("status"), 1)


# -- restore ------------------------------------------------------------------

def restore(archive, target, *, overwrite: bool = False) -> dict:
    """Verify fully, then write allow-listed members into ``target``.

    Refuses a non-empty target unless ``overwrite``; with overwrite only
    the member paths are replaced and unrelated files stay untouched.
    A failed write rolls back the previous member bytes.
    """
    _manifest_dict, members = _load_verified(archive)
    target = Path(target)
    if target.exists() and not target.is_dir():
        raise BackupError(CODE_TARGET, "target is not a directory")
    if target.is_dir() and any(target.iterdir()) and not overwrite:
        raise BackupError(CODE_TARGET, "target non-empty (pass overwrite=True)")
    previous = {}
    for name in members:
        dest = target / name
        previous[name] = dest.read_bytes() if dest.is_file() else None
    written = []
    try:
        for name in sorted(members):
            dest = target / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            handle, tmp = tempfile.mkstemp(prefix=".restore-", dir=str(dest.parent))
            try:
                with os.fdopen(handle, "wb") as stream:
                    stream.write(members[name])
                os.chmod(tmp, 0o600)
                os.replace(tmp, dest)
            except OSError:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
            written.append(name)
    except OSError as exc:
        for name in written:  # rollback: restore previous bytes / remove new
            dest = target / name
            try:
                if previous[name] is None:
                    dest.unlink(missing_ok=True)
                else:
                    dest.write_bytes(previous[name])
                    os.chmod(dest, 0o600)
            except OSError:
                pass
        raise BackupError(CODE_WRITE, str(exc)) from exc
    return {"restored": written,
            "overwritten": sorted(n for n in written if previous[n] is not None),
            "archive_digest": _archive_digest(
                [{"name": n, "sha256": _sha256(d), "size": len(d)}
                 for n, d in members.items()])}
