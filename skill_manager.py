"""Runtime skill install/manage (MASTER section 10).

A skill is a named bundle of *already declared* tools. Installing one
edits the same ``HELIX_TOOLS_CONFIG`` document the gatekeeper reads, so a
new skill needs no code change and no restart (``ToolRegistry.reload``).

Rules:

* deny by default: a manifest is refused unless the config exists, parses,
  and every tool it names is already declared there;
* named refusals (never a silent no-op): ``skill-malformed-manifest``,
  ``skill-duplicate``, ``skill-unknown``, ``skill-unknown-tool``,
  ``skill-limit``, ``skill-config-invalid``;
* a skill never widens the allow-list. Execution still goes through
  ``toolbelt.ToolRegistry.execute`` and its deny-by-default gate;
* every install/remove/enable/disable writes a receipt with the skill name
  and tool count only, never a manifest body or a secret.

A disabled skill stays in the config for audit but is hidden from
``list_skills`` unless ``include_disabled`` is asked for.
"""

import json
import os
import re
import tempfile
from pathlib import Path

import helix_runtime as runtime
import toolbelt

CODE_PREFIX = "skill-"
CODE_MALFORMED = CODE_PREFIX + "malformed-manifest"
CODE_DUPLICATE = CODE_PREFIX + "duplicate"
CODE_UNKNOWN = CODE_PREFIX + "unknown"
CODE_UNKNOWN_TOOL = CODE_PREFIX + "unknown-tool"
CODE_LIMIT = CODE_PREFIX + "limit"
CODE_CONFIG = CODE_PREFIX + "config-invalid"

#: Bounded: a runaway install loop cannot grow the config without limit.
DEFAULT_MAX_SKILLS = 64
MAX_DESCRIPTION_CHARS = 500
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


class SkillError(RuntimeError):
    """A named skill refusal; ``code`` is what the caller branches on."""

    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__("%s: %s" % (code, detail or code))


def config_path(path=None) -> Path:
    return Path(path) if path else toolbelt.config_path()


def _read_config(path: Path) -> dict:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise SkillError(CODE_CONFIG, "%s unreadable or not JSON"
                         % path.name) from exc
    if not isinstance(data, dict):
        raise SkillError(CODE_CONFIG, "config is not an object")
    return data


def _write_config(path: Path, data: dict) -> None:
    """Atomic 0600 rewrite, so a crash cannot leave half a policy."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, tmp = tempfile.mkstemp(prefix=".skills-", dir=str(path.parent))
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
        raise SkillError(CODE_CONFIG, "could not write %s" % path.name) from exc


def _receipt(decision: str, name: str, *, tools=0, reason: str = "",
             path=None) -> None:
    record = {"v": 1, "receipt": "skill", "decision": decision,
              "skill": name or "?", "tools": int(tools)}
    if reason:
        record["reason"] = reason
    runtime.append_receipt(record, path=Path(path) if path else None)


def _refuse(code: str, name: str = "", *, detail: str = "",
            path=None) -> None:
    _receipt("refused", name or "?", reason=code, path=path)
    raise SkillError(code, detail)


def validate_manifest(manifest, declared: set[str]) -> dict:
    """Normalised manifest or a named refusal; no filesystem access."""
    if not isinstance(manifest, dict):
        raise SkillError(CODE_MALFORMED, "manifest must be an object")
    name = manifest.get("name")
    if not isinstance(name, str) or not NAME_RE.match(name.strip()):
        raise SkillError(CODE_MALFORMED,
                         "name must match %s" % NAME_RE.pattern)
    name = name.strip()
    description = manifest.get("description", "")
    if not isinstance(description, str) or len(description) > MAX_DESCRIPTION_CHARS:
        raise SkillError(CODE_MALFORMED, "description must be a short string")
    tools = manifest.get("tools")
    if (not isinstance(tools, list) or not tools
            or any(not isinstance(t, str) or not t.strip() for t in tools)):
        raise SkillError(CODE_MALFORMED, "tools must be a non-empty string list")
    tools = [t.strip() for t in tools]
    if len(set(tools)) != len(tools):
        raise SkillError(CODE_MALFORMED, "tools contains duplicates")
    missing = [t for t in tools if t not in declared]
    if missing:
        raise SkillError(CODE_UNKNOWN_TOOL,
                         "undeclared tool(s): %s" % ", ".join(sorted(missing)))
    return {"name": name, "description": description, "tools": tools}


def _limits(data: dict) -> int:
    raw = data.get("max_skills", DEFAULT_MAX_SKILLS)
    if isinstance(raw, bool) or not isinstance(raw, int) or not 1 <= raw <= 1024:
        raise SkillError(CODE_CONFIG, "max_skills must be 1..1024")
    return raw


def _skills(data: dict) -> list:
    raw = data.get("skills", [])
    if not isinstance(raw, list):
        raise SkillError(CODE_CONFIG, "skills must be a list")
    return raw


def install(manifest, *, path=None, receipts=None) -> dict:
    """Add one skill; duplicate, malformed and unknown-tool are refused."""
    target = config_path(path)
    data = _read_config(target)
    declared = set(toolbelt.ToolRegistry(data).tools)
    try:
        clean = validate_manifest(manifest, declared)
    except SkillError as exc:
        _refuse(exc.code, str((manifest or {}).get("name", ""))
                if isinstance(manifest, dict) else "",
                detail=exc.detail, path=receipts)
    skills = _skills(data)
    if any(isinstance(s, dict) and s.get("name") == clean["name"]
           for s in skills):
        _refuse(CODE_DUPLICATE, clean["name"], path=receipts)
    if len(skills) >= _limits(data):
        _refuse(CODE_LIMIT, clean["name"], path=receipts)
    clean["disabled"] = False
    data["skills"] = skills + [clean]
    _write_config(target, data)
    _receipt("installed", clean["name"], tools=len(clean["tools"]),
             path=receipts)
    return dict(clean)


def remove(name: str, *, path=None, receipts=None) -> dict:
    """Remove one skill by name; an unknown name is refused by name."""
    target = config_path(path)
    data = _read_config(target)
    skills = _skills(data)
    kept = [s for s in skills
            if not (isinstance(s, dict) and s.get("name") == name)]
    if len(kept) == len(skills):
        _refuse(CODE_UNKNOWN, name, path=receipts)
    data["skills"] = kept
    _write_config(target, data)
    _receipt("removed", name, path=receipts)
    return {"name": name, "removed": True}


def set_enabled(name: str, enabled: bool, *, path=None,
                receipts=None) -> dict:
    """Enable/disable without deleting the manifest (audit keeps it)."""
    target = config_path(path)
    data = _read_config(target)
    found = None
    for entry in _skills(data):
        if isinstance(entry, dict) and entry.get("name") == name:
            found = entry
            break
    if found is None:
        _refuse(CODE_UNKNOWN, name, path=receipts)
    found["disabled"] = not enabled
    _write_config(target, data)
    _receipt("enabled" if enabled else "disabled", name,
             tools=len(found.get("tools") or []), path=receipts)
    return {"name": name, "disabled": not enabled}


def list_skills(*, path=None, include_disabled: bool = False) -> list[dict]:
    """Skills from config; disabled ones are hidden unless asked for."""
    data = _read_config(config_path(path))
    out = []
    for entry in _skills(data):
        if not isinstance(entry, dict) or not entry.get("name"):
            raise SkillError(CODE_CONFIG, "skills contains a bad entry")
        disabled = bool(entry.get("disabled", False))
        if disabled and not include_disabled:
            continue
        out.append({"name": str(entry["name"]),
                    "description": str(entry.get("description", "") or ""),
                    "tools": [str(t) for t in entry.get("tools", [])],
                    "disabled": disabled})
    return out
