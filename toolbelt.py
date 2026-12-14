"""Tool permission scoping, skills and MCP servers (Wave 2, section 10).

One place decides whether a tool may run, and every decision leaves a
receipt. Declarations live in a JSON config file — registering a skill or
an MCP server needs no code edit:

    {
      "v": 1,
      "allow": ["echo", "files.read_text"],          # per-agent allow-list
      "tools": {"echo": {"kind": "builtin", "description": "Echo text back"}},
      "skills": [{"name": "greeting", "description": "Say hello",
                  "tools": ["echo"]}],
      "mcp_servers": [{"name": "files", "transport": "stdio",
                       "command": ["python3", "/path/to/server.py"],
                       "tools": [{"name": "read_text", "description": "..."}]}]
    }

Rules:

* deny by default — no ``allow`` list means every tool is refused
  (reason ``missing-allowlist``); a tool outside the list is refused
  (``not-allowed``); an undeclared tool is refused (``not-registered``).
* every refusal writes a receipt carrying the tool name and the reason,
  and is logged at ERROR, so a refusal is visible, never silent.
* an MCP tool runs over a real stdio MCP session (JSON-RPC 2.0,
  initialize/tools/call, revision 2024-11-05) started from its declared
  command; a caller may inject its own transport instead.
* consequential tools (``runtime.CONSEQUENTIAL_ACTIONS`` or
  ``"consequential": true``) additionally need a valid approval token.

Receipts hold the tool name, source, decision, reason and a digest of the
arguments — never argument values, credentials or tool output.
"""

import hashlib
import json
import logging
import os
import socket
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

import config_registry
import helix_runtime as runtime
import param_validate
import sandbox
import tool_history

log = logging.getLogger("helix-agent")

CONFIG_VERSION = 1
MCP_PROTOCOL_VERSION = "2024-11-05"
# Only used for a tool that declares no schema (never for validation itself).
DEFAULT_SCHEMA = {"type": "object", "properties": {},
                  "additionalProperties": True}
TOOL_RECEIPT_VERSION = 1

# -- failure classes and retry policy ----------------------------------------
#: Gate refusals: the call was not attempted, so repeating it unchanged can
#: only produce the same answer. Never retried, never auto-repeated.
REFUSAL_REASONS = frozenset({
    "not-registered", "missing-allowlist", "not-allowed", "no-transport",
    "no-schema", "unsupported-schema", "invalid-arguments", "no-handler",
    "replay-refused", "mcp-auth-unresolved",
    "rate-limited-sender", "abuse-detected", "rate-limit-config-invalid",
})

#: Transport faults may be retried because the request provably did not
#: complete a reply. A timeout may or may not have reached the server, which
#: is why only non-consequential tools are retried automatically.
TRANSIENT_FAULTS = frozenset({"transport", "timeout"})

#: Cap: a bounded retry is one extra attempt by default, at most three.
DEFAULT_TOOL_RETRIES = 1
MAX_TOOL_RETRIES = 3


def fault_class(reason: str) -> str:
    """Named failure class for one refusal/failure code.

    The classes are the contract a caller branches on: ``transport``,
    ``timeout``, ``refused``, ``approval-required``, ``schema-invalid`` or
    ``execution``. An unknown code is ``execution`` so it is never retried
    by accident.
    """
    code = str(reason or "")
    if code.startswith("approval-"):
        return "approval-required"
    if code in ("invalid-arguments", "unsupported-schema", "no-schema"):
        return "schema-invalid"
    if code in REFUSAL_REASONS or code.startswith(sandbox.CODE_PREFIX):
        return "refused"
    if code == "mcp-timeout":
        return "timeout"
    if code.startswith("mcp-"):
        return "transport"
    return "execution"


def retry_limit(value: int | None = None) -> int:
    """Retries allowed for one call (HELIX_TOOL_RETRIES, clamped 0..3)."""
    if value is None:
        raw = os.environ.get("HELIX_TOOL_RETRIES", str(DEFAULT_TOOL_RETRIES)).strip()
        try:
            value = int(raw)
        except ValueError:
            value = DEFAULT_TOOL_RETRIES
    try:
        return max(0, min(int(value), MAX_TOOL_RETRIES))
    except (TypeError, ValueError):
        return DEFAULT_TOOL_RETRIES


# ── Config ───────────────────────────────────────────────────────────────────
def config_path() -> Path:
    override = os.environ.get("HELIX_TOOLS_CONFIG", "").strip()
    return Path(override) if override else runtime.state_dir() / "tools.json"


def allowlist_override() -> list[str] | None:
    """HELIX_TOOL_ALLOWLIST (comma separated) when set, else None."""
    raw = os.environ.get("HELIX_TOOL_ALLOWLIST", "").strip()
    if not raw:
        return None
    return [name.strip() for name in raw.split(",") if name.strip()]


def _digest(value) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, default=str)
    return hashlib.sha256(payload.encode()).hexdigest()


def _tool_receipt(tool: str, decision: str, reason: str, *, source: str = "",
                  args=None, path: str | Path | None = None,
                  detail: str = "") -> dict:
    record = {
        "v": TOOL_RECEIPT_VERSION,
        "receipt": "tool",
        "tool": tool,
        "source": source,
        "decision": decision,
        "reason": reason,
    }
    if args is not None:
        record["params_digest"] = _digest(args)
    if detail:
        record["detail"] = detail[:160]
    runtime.append_receipt(record, path=Path(path) if path else None)
    return record


def _refuse(tool: str, reason: str, *, source: str = "", args=None,
            path: str | Path | None = None, detail: str = "") -> tuple[bool, str]:
    _tool_receipt(tool, "refused", reason, source=source, args=args, path=path,
                  detail=detail)
    log.error("TOOL REFUSED tool=%s reason=%s%s", tool or "?", reason,
              (" detail=" + detail[:80]) if detail else "")
    return False, reason


# ── Registry ─────────────────────────────────────────────────────────────────
class Tool:
    def __init__(self, name: str, source: str, kind: str, description: str = "",
                 server: dict | None = None, consequential: bool = False,
                 parameters: dict | None = None, filesystem: dict | None = None,
                 network: dict | None = None):
        self.name = name
        self.source = source          # "builtin", "skill:<name>", "mcp:<server>"
        self.kind = kind              # "builtin" | "mcp"
        self.description = description
        self.server = server or {}
        self.consequential = consequential or name in runtime.CONSEQUENTIAL_ACTIONS
        # Argument schema: capability gating is not enough on its own.
        self.parameters = parameters if isinstance(parameters, dict) else None
        # Declared runtime access, confined by sandbox.py before the handler.
        self.filesystem = filesystem if isinstance(filesystem, dict) else None
        self.network = network if isinstance(network, dict) else None

    def describe(self) -> dict:
        data = {"name": self.name, "source": self.source, "kind": self.kind,
                "description": self.description,
                "consequential": self.consequential,
                "validates_arguments": self.parameters is not None,
                "confined": (self.filesystem is not None
                             or self.network is not None)}
        if self.kind == "mcp":
            data["mcp_server"] = self.server.get("name", "")
            data["tool"] = self.server.get("_tool", self.name.split(".", 1)[-1])
        return data


class ToolRegistry:
    """Declared tools for one agent, loaded from config (never from code)."""

    def __init__(self, config: dict | None = None, *, source_path: str | Path | None = None):
        config = config if isinstance(config, dict) else {}
        self.path = str(source_path) if source_path else str(config_path())
        self.tools: dict[str, Tool] = {}
        self.skills: list[dict] = []
        self.mcp_servers: list[dict] = []
        self.problems: list[str] = []
        self.sandbox = sandbox.SandboxPolicy(config.get("sandbox"))
        self.problems.extend(self.sandbox.problems)
        self._schema_cache: dict[str, dict | None] = {}
        raw_allow = config.get("allow")
        self.config_allow = ([str(n) for n in raw_allow if str(n).strip()]
                             if isinstance(raw_allow, list) else None)
        self._load(config)

    # -- loading ---------------------------------------------------------
    def _load(self, config: dict) -> None:
        if config and config.get("v") not in (None, CONFIG_VERSION):
            self.problems.append("unsupported-config-version")

        declared = config.get("tools")
        if isinstance(declared, dict):
            for name, spec in declared.items():
                if not isinstance(name, str) or not name.strip():
                    self.problems.append("bad-tool-name")
                    continue
                spec = spec if isinstance(spec, dict) else {}
                kind = spec.get("kind", "builtin")
                if kind != "builtin":
                    self.problems.append(f"unsupported-tool-kind:{name}")
                    continue
                parameters = spec.get("parameters", spec.get("inputSchema"))
                self.tools[name.strip()] = Tool(
                    name.strip(), "builtin", "builtin",
                    str(spec.get("description", "") or ""),
                    consequential=bool(spec.get("consequential", False)),
                    parameters=parameters if isinstance(parameters, dict) else None,
                    filesystem=spec.get("filesystem"),
                    network=spec.get("network"))

        servers = config.get("mcp_servers")
        if isinstance(servers, list):
            for entry in servers:
                if not isinstance(entry, dict) or not entry.get("name"):
                    self.problems.append("bad-mcp-server")
                    continue
                server = {
                    "name": str(entry["name"]),
                    "transport": str(entry.get("transport", "stdio")),
                    "command": [str(part) for part in entry.get("command", [])]
                    if isinstance(entry.get("command"), list) else [],
                    "url": str(entry.get("url", "") or ""),
                    "env": entry.get("env") if isinstance(entry.get("env"), dict) else {},
                    # Credentials are referenced, never inline: {"kind":"env"|"file", ...}.
                    "auth_ref": entry.get("auth_ref") if isinstance(entry.get("auth_ref"), dict) else None,
                    "timeout_sec": entry.get("timeout_sec", 20),
                }
                if server["transport"] not in MCP_TRANSPORTS:
                    self.problems.append(f"unsupported-mcp-transport:{server['name']}")
                elif server["transport"] == "http" and not server["url"]:
                    self.problems.append(f"mcp-http-without-url:{server['name']}")
                self.mcp_servers.append({k: v for k, v in server.items()
                                         if k not in ("env", "auth_ref")})
                tools = entry.get("tools")
                if not isinstance(tools, list):
                    continue
                for tool_spec in tools:
                    if isinstance(tool_spec, str):
                        tool_name, description = tool_spec, ""
                    elif isinstance(tool_spec, dict) and tool_spec.get("name"):
                        tool_name = str(tool_spec["name"])
                        description = str(tool_spec.get("description", "") or "")
                    else:
                        self.problems.append(f"bad-mcp-tool:{server['name']}")
                        continue
                    public = f"{server['name']}.{tool_name}"
                    declared = (tool_spec.get("parameters", tool_spec.get("inputSchema"))
                                if isinstance(tool_spec, dict) else None)
                    # A server tool can be declared consequential, so the
                    # approval gate and the no-auto-retry rule apply to it
                    # even when its name is not on the built-in list.
                    consequential = (bool(tool_spec.get("consequential", False))
                                     if isinstance(tool_spec, dict) else False)
                    server_for_tool = dict(server, _tool=tool_name)
                    self.tools[public] = Tool(public, f"mcp:{server['name']}", "mcp",
                                              description, server=server_for_tool,
                                              consequential=consequential,
                                              parameters=declared
                                              if isinstance(declared, dict) else None,
                                              filesystem=(tool_spec.get("filesystem")
                                                          if isinstance(tool_spec, dict)
                                                          else None),
                                              network=(tool_spec.get("network")
                                                       if isinstance(tool_spec, dict)
                                                       else None))

        skills = config.get("skills")
        if isinstance(skills, list):
            for entry in skills:
                if not isinstance(entry, dict) or not entry.get("name"):
                    self.problems.append("bad-skill")
                    continue
                name = str(entry["name"])
                declared_tools = [str(t) for t in entry.get("tools", [])
                                  if str(t).strip()]
                missing = [t for t in declared_tools if t not in self.tools]
                skill = {"name": name,
                         "description": str(entry.get("description", "") or ""),
                         "tools": declared_tools,
                         "disabled": bool(entry.get("disabled", False))}
                if missing:
                    # Deny by default: an unknown capability is not granted.
                    skill["invalid"] = "unknown-tool:" + ",".join(missing)
                    self.problems.append(f"skill-unknown-tool:{name}")
                self.skills.append(skill)

    def reload(self) -> "ToolRegistry":
        """Re-read the config file in place, so a policy change needs no restart."""
        fresh = load_registry(self.path)
        self.__dict__.update(fresh.__dict__)
        return self

    # -- listing ---------------------------------------------------------
    def list_tools(self) -> list[dict]:
        return [tool.describe() for tool in sorted(self.tools.values(),
                                                   key=lambda t: t.name)]

    def list_skills(self, *, include_disabled: bool = False) -> list[dict]:
        return [dict(skill) for skill in self.skills
                if include_disabled or not skill.get("disabled")]

    def list_mcp_servers(self) -> list[dict]:
        return [dict(server) for server in self.mcp_servers]

    def tool_specs(self) -> list[dict]:
        """OpenAI-style function specs for the tools this agent may run.

        Only allow-listed, declared tools are offered to the model, so the
        prompt cannot advertise a capability the gatekeeper would refuse
        for a missing list. With no allow-list the list is empty.
        """
        allow = self.allowed()
        if allow is None:
            return []
        specs = []
        for name in allow:
            tool = self.tools.get(name)
            if tool is None or tool.parameters is None:
                continue  # an unvalidated tool is never advertised
            specs.append({
                "type": "function",
                "function": {
                    "name": name,
                    "description": tool.description or ("%s tool" % tool.source),
                    "parameters": tool.parameters,
                },
            })
        return specs

    def allowed(self) -> list[str] | None:
        """Effective allow-list: env override, else config, else None."""
        override = allowlist_override()
        if override is not None:
            return override
        return self.config_allow

    # -- argument schemas -------------------------------------------------
    def _schema_for(self, tool: Tool, *, timeout: float = 20.0) -> dict | None:
        """Schema from the MCP server's tools/list, cached per tool.

        Raises the transport's named McpError when the server cannot be
        reached, so the refusal names the real cause instead of "no-schema".
        """
        if tool.name in self._schema_cache:
            return self._schema_cache[tool.name]
        server = tool.server
        transport = server.get("transport", "stdio")
        server_timeout = server.get("timeout_sec") or timeout
        if transport == "http" and server.get("url"):
            client = McpHttpClient(server["url"], auth_ref=server.get("auth_ref"),
                                   timeout=server_timeout)
            client.initialize()
            tools = client.list_tools()
        elif transport == "stdio" and server.get("command"):
            client = McpStdioClient(server["command"], env=server.get("env"),
                                    timeout=server_timeout)
            try:
                client.initialize()
                tools = client.list_tools()
            finally:
                client.close()
        else:
            self._schema_cache[tool.name] = None
            return None
        wanted = server.get("_tool")
        schema = None
        for entry in tools:
            if isinstance(entry, dict) and entry.get("name") == wanted:
                candidate = entry.get("inputSchema")
                schema = candidate if isinstance(candidate, dict) else None
                break
        self._schema_cache[tool.name] = schema
        return schema

    # -- execution -------------------------------------------------------
    def execute(self, tool_name: str, args=None, *, approval_token: str | None = None,
                secret: bytes = b"", handlers: dict | None = None,
                mcp_call=None, receipts: str | Path | None = None,
                timeout: float = 20.0, task_id: str | None = None,
                call_id: str = "", attempt: int = 1,
                history_dir: str | Path | None = None,
                sender_id: str = "") -> tuple[bool, object]:
        """Run one declared, allow-listed tool; record the attempt.

        Returns ``(ok, result|reason)``. With a ``task_id`` the attempt is
        also appended to that task's durable history, and a non-empty
        ``call_id`` that already executed in the same task is refused as
        ``replay-refused`` before anything runs.
        """
        name = (tool_name or "").strip()
        args = args if isinstance(args, dict) else {}
        tool = self.tools.get(name)
        if sender_id:
            # Rate gate first: no approval token spent, no handler run.
            import rate_limit
            allowed_rc, code = rate_limit.check("tool", sender_id)
            if not allowed_rc:
                ok, payload = _refuse(
                    name, code, source=(tool.source if tool else ""),
                    args=args, path=receipts)
                self._record_task(task_id, name, ok, payload, tool, args,
                                  call_id, attempt, history_dir)
                return ok, payload
        if task_id and call_id and tool_history.was_granted(
                task_id, call_id,
                path=(tool_history.path_for(task_id, directory=history_dir)
                      if history_dir else None)):
            ok, payload = _refuse(
                name, "replay-refused",
                source=(tool.source if tool else ""), args=args, path=receipts,
                detail="call id already executed in this task")
            self._record_task(task_id, name, ok, payload, tool, args, call_id,
                              attempt, history_dir)
            return ok, payload

        ok, payload = self._execute(
            name, args, approval_token=approval_token, secret=secret,
            handlers=handlers, mcp_call=mcp_call, receipts=receipts,
            timeout=timeout)
        self._record_task(task_id, name, ok, payload, tool, args, call_id,
                          attempt, history_dir)
        return ok, payload

    def _record_task(self, task_id: str | None, name: str, ok: bool, payload,
                     tool: "Tool | None", args: dict, call_id: str,
                     attempt: int, directory: str | Path | None) -> None:
        """One history line per attempt; a no-op without a task id."""
        if not task_id:
            return
        if ok:
            decision, reason, fault = tool_history.GRANTED, "ok", ""
        else:
            reason = str(payload or "")
            decision = (tool_history.REFUSED
                        if (reason in REFUSAL_REASONS
                            or reason.startswith("approval-")
                            or reason.startswith(sandbox.CODE_PREFIX))
                        else tool_history.FAILED)
            fault = fault_class(reason)
        tool_history.record(
            task_id, name, decision, reason,
            source=(tool.source if tool else ""),
            transport=(tool.server.get("transport", "stdio")
                       if tool is not None and tool.kind == "mcp" else "builtin"),
            args=args, fault=fault, attempt=attempt, call_id=call_id,
            path=(tool_history.path_for(task_id, directory=directory)
                  if directory else None))

    def _execute(self, tool_name: str, args=None, *,
                 approval_token: str | None = None,
                 secret: bytes = b"", handlers: dict | None = None,
                 mcp_call=None, receipts: str | Path | None = None,
                 timeout: float = 20.0) -> tuple[bool, object]:
        """The gates and the call; no history, no replay check."""
        name = (tool_name or "").strip()
        args = args if isinstance(args, dict) else {}
        tool = self.tools.get(name)
        if tool is None:
            return _refuse(name, "not-registered", args=args, path=receipts)
        allow = self.allowed()
        if allow is None:
            return _refuse(name, "missing-allowlist", source=tool.source,
                           args=args, path=receipts)
        if name not in allow:
            return _refuse(name, "not-allowed", source=tool.source,
                           args=args, path=receipts)

        # A declared transport that cannot carry the call is refused first,
        # so the reason names the missing transport, not a missing schema.
        if tool.kind == "mcp":
            transport = tool.server.get("transport", "stdio")
            if transport == "http" and not tool.server.get("url"):
                return _refuse(name, "no-transport", source=tool.source,
                               args=args, path=receipts)
            if transport == "stdio" and not tool.server.get("command"):
                return _refuse(name, "no-transport", source=tool.source,
                               args=args, path=receipts)

        # Arguments are validated before an approval token can be spent or a
        # handler/MCP call can happen: a valid tool called with a hostile
        # argument is still refused, by name, with a receipt.
        try:
            schema = tool.parameters if tool.parameters is not None else (
                self._schema_for(tool, timeout=timeout) if tool.kind == "mcp" else None)
        except McpError as exc:
            _tool_receipt(name, "refused", exc.code, source=tool.source,
                          args=args, path=receipts)
            log.error("TOOL REFUSED tool=%s reason=%s", name, exc.code)
            return False, exc.code
        if schema is None:
            return _refuse(name, "no-schema", source=tool.source,
                           args=args, path=receipts,
                           detail="declare parameters (or tools/list must provide inputSchema)")
        try:
            errors = param_validate.validate(schema, args)
        except param_validate.SchemaUnsupported as exc:
            return _refuse(name, "unsupported-schema", source=tool.source,
                           args=args, path=receipts, detail=str(exc.detail))
        if errors:
            return _refuse(name, "invalid-arguments", source=tool.source,
                           args=args, path=receipts, detail="; ".join(errors[:4]))

        # The sandbox runs before an approval token is checked, so a refused
        # path or connection never spends one and never reaches the handler.
        # A tool that touches nothing declares no access and is unaffected.
        if tool.filesystem is not None or tool.network is not None:
            reason = sandbox.enforce(self.sandbox, filesystem=tool.filesystem,
                                     network=tool.network, args=args)
            if reason:
                return _refuse(name, reason, source=tool.source,
                               args=args, path=receipts,
                               detail="sandbox refused before execution")

        if tool.consequential:
            try:
                runtime.require_approval(name, args, approval_token, secret=secret)
            except runtime.ApprovalRequired as exc:
                # Record the refusal in the approval log too, so "a token was
                # presented and rejected" is visible next to approved calls.
                runtime.audit_approval(name, args, False, exc.reason)
                return _refuse(name, f"approval-{exc.reason}", source=tool.source,
                               args=args, path=receipts)
            runtime.audit_approval(name, args, True, "ok")

        if tool.kind == "mcp":
            transport = tool.server.get("transport", "stdio")
            if mcp_call is None:
                if transport == "http" and tool.server.get("url"):
                    # The declared per-server timeout wins over the default.
                    http_timeout = tool.server.get("timeout_sec") or timeout
                    mcp_call = lambda server, mcp_tool, payload: mcp_http_call(  # noqa: E731
                        server, mcp_tool, payload, timeout=http_timeout)
                elif transport == "stdio" and tool.server.get("command"):
                    mcp_call = lambda server, mcp_tool, payload: mcp_stdio_call(  # noqa: E731
                        server, mcp_tool, payload, timeout=timeout)
                else:
                    return _refuse(name, "no-transport", source=tool.source,
                                   args=args, path=receipts)
            try:
                result = mcp_call(tool.server, tool.server.get("_tool", ""), args)
            except McpError as exc:
                # Transport failures are named refusals with a receipt, never
                # a silent empty result.
                _tool_receipt(name, "refused", exc.code, source=tool.source,
                              args=args, path=receipts)
                log.error("TOOL REFUSED tool=%s reason=%s", name, exc.code)
                return False, exc.code
            except Exception as exc:
                _tool_receipt(name, "error", type(exc).__name__,
                              source=tool.source, args=args, path=receipts)
                log.error("TOOL ERROR tool=%s error=%s", name, type(exc).__name__)
                return False, "error:" + type(exc).__name__
        else:
            handler = (handlers or {}).get(name) or DEFAULT_HANDLERS.get(name)
            if handler is None:
                return _refuse(name, "no-handler", source=tool.source,
                               args=args, path=receipts)
            try:
                result = handler(args)
            except Exception as exc:
                _tool_receipt(name, "error", type(exc).__name__,
                              source=tool.source, args=args, path=receipts)
                log.error("TOOL ERROR tool=%s error=%s", name, type(exc).__name__)
                return False, "error:" + type(exc).__name__

        _tool_receipt(name, "executed", "ok", source=tool.source,
                      args=args, path=receipts)
        log.info("TOOL EXECUTED tool=%s source=%s", name, tool.source)
        return True, result


def execute_with_retry(registry: ToolRegistry, tool_name: str, args=None, *,
                       retries: int | None = None, task_id: str | None = None,
                       call_id: str = "", history_dir: str | Path | None = None,
                       **kwargs) -> tuple[bool, object]:
    """Run a tool with a bounded, named-class retry policy.

    Only ``transport`` and ``timeout`` faults on a **non-consequential**
    tool are retried, and at most ``HELIX_TOOL_RETRIES`` extra attempts
    (0..3, default 1). Gate refusals, schema errors and approval failures
    are never retried: the answer would be identical and the receipt log
    should not fill with noise.

    A consequential tool is **never** retried automatically: the first
    attempt may already have happened on the far side, so a silent second
    send is exactly the failure the approval gate exists to prevent. The
    refusal is recorded in the task history as
    ``retry-refused:consequential``. A model that wants to try again must
    make a new call, and a used approval token cannot authorise it.
    """
    name = (tool_name or "").strip()
    args = args if isinstance(args, dict) else {}
    limit = retry_limit(retries)
    tool = registry.tools.get(name)
    consequential = bool(tool and tool.consequential)
    attempt = 0
    while True:
        attempt += 1
        ok, payload = registry.execute(
            tool_name, args, task_id=task_id, call_id=call_id,
            attempt=attempt, history_dir=history_dir, **kwargs)
        if ok:
            return ok, payload
        fault = fault_class(payload)
        if fault not in TRANSIENT_FAULTS:
            return ok, payload
        if consequential:
            if task_id:
                tool_history.record(
                    task_id, name, tool_history.REFUSED,
                    "retry-refused:consequential",
                    source=(tool.source if tool else ""),
                    transport=(tool.server.get("transport", "stdio")
                               if tool is not None and tool.kind == "mcp" else "builtin"),
                    args=args, fault=fault, attempt=attempt, call_id=call_id,
                    path=(tool_history.path_for(task_id, directory=history_dir)
                          if history_dir else None))
            return ok, payload
        if attempt > limit:
            return ok, payload


def load_registry(path: str | Path | None = None) -> ToolRegistry:
    """Registry from config; a missing or unreadable file declares nothing."""
    target = Path(path) if path else config_path()
    try:
        data = json.loads(target.read_text())
    except FileNotFoundError:
        return ToolRegistry({}, source_path=target)
    except (OSError, ValueError) as exc:
        log.error("Tool config %s unusable: %s", target, type(exc).__name__)
        registry = ToolRegistry({}, source_path=target)
        registry.problems.append("config-unreadable")
        return registry
    if not isinstance(data, dict):
        registry = ToolRegistry({}, source_path=target)
        registry.problems.append("config-not-an-object")
        return registry
    return ToolRegistry(data, source_path=target)


# ── Built-in handlers (harmless only; anything consequential needs approval) ─
def _echo(args: dict):
    return {"echo": str(args.get("text", ""))}


#: Bounded so a tool call cannot read a multi-gigabyte file into memory.
MAX_READ_BYTES = 1024 * 1024


def _read_text(args: dict):
    """Read a text file; the sandbox has already confined its path."""
    path = Path(str(args.get("path", "")))
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        return {"path": str(path), "text": handle.read(MAX_READ_BYTES)}


DEFAULT_HANDLERS = {
    "echo": _echo,
    "files.read_text": _read_text,
}


# ── MCP transports ──────────────────────────────────────────────────────────
MCP_TRANSPORTS = frozenset({"stdio", "http"})


class McpError(RuntimeError):
    """A named MCP transport failure; ``code`` goes into the receipt."""

    code = "mcp-error"

    def __init__(self, message: str = "", code: str | None = None):
        self.code = code or self.code
        super().__init__("%s: %s" % (self.code, message or self.code))


class McpUnreachable(McpError):
    code = "mcp-unreachable"


class McpTimeout(McpError):
    code = "mcp-timeout"


class McpContentType(McpError):
    code = "mcp-content-type"


class McpMalformedEvent(McpError):
    code = "mcp-malformed-event"


class McpHttpStatus(McpError):
    code = "mcp-http-status"


class McpUnknownReply(McpError):
    code = "mcp-unknown-reply"


class McpAuthUnresolved(McpError):
    code = "mcp-auth-unresolved"


class McpStreamTruncated(McpError):
    code = "mcp-stream-truncated"


class _StreamTruncated(Exception):
    """Internal: the SSE stream ended without the reply; resumable."""

    def __init__(self, last_id: str | None, cause: BaseException | None = None):
        self.last_id = last_id
        self.cause = cause


# ── MCP over stdio ───────────────────────────────────────────────────────────
class McpStdioClient:
    """Minimal MCP client: newline-delimited JSON-RPC 2.0 over a child's stdio.

    Implements the MCP stdio transport with revision 2024-11-05 messages:
    ``initialize`` then ``notifications/initialized``, ``tools/list`` and
    ``tools/call``. Only what a tool call needs is implemented; sampling,
    resources and prompts are not.
    """

    def __init__(self, command: list[str], *, env: dict | None = None,
                 cwd: str | None = None, timeout: float = 20.0):
        if not command:
            raise ValueError("mcp: empty command")
        child_env = dict(os.environ)
        for key, value in (env or {}).items():
            child_env[str(key)] = str(value)
        self._timeout = timeout
        self._next_id = 0
        self.proc = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, bufsize=1,
            env=child_env, cwd=cwd)

    def _write(self, payload: dict) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(payload, separators=(",", ":")) + "\n")
        self.proc.stdin.flush()

    def _read_result(self, req_id: int):
        assert self.proc.stdout is not None
        for _ in range(200):
            line = self.proc.stdout.readline()
            if not line:
                raise McpUnreachable("mcp server closed the pipe")
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if message.get("id") != req_id:
                continue  # a server notification or an earlier reply
            if "error" in message:
                raise McpUnknownReply("server error: %s" % (
                    (message.get("error") or {}).get("message", "unknown")))
            return message.get("result")
        raise McpTimeout("no reply for request %d" % req_id)

    def request(self, method: str, params: dict | None = None):
        self._next_id += 1
        req_id = self._next_id
        self._write({"jsonrpc": "2.0", "id": req_id, "method": method,
                     "params": params or {}})
        return self._read_result(req_id)

    def notify(self, method: str, params: dict | None = None) -> None:
        self._write({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def initialize(self) -> dict:
        result = self.request("initialize", {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "helix-agent", "version": "0.1.0"},
        })
        self.notify("notifications/initialized")
        return result if isinstance(result, dict) else {}

    def list_tools(self) -> list[dict]:
        result = self.request("tools/list", {})
        tools = (result or {}).get("tools") if isinstance(result, dict) else None
        return tools if isinstance(tools, list) else []

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        result = self.request("tools/call", {"name": name,
                                             "arguments": arguments or {}})
        return result if isinstance(result, dict) else {}

    def close(self) -> None:
        for stream in (self.proc.stdin, self.proc.stdout):
            try:
                if stream:
                    stream.close()
            except OSError:
                pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def mcp_stdio_call(server: dict, tool: str, args: dict, *,
                   timeout: float = 20.0) -> dict:
    """Start the declared MCP server, call one tool, return its result."""
    client = McpStdioClient(server.get("command") or [], env=server.get("env"),
                            timeout=timeout)
    try:
        client.initialize()
        result = client.call_tool(tool, args)
    finally:
        client.close()
    return result


# ── MCP over HTTP (JSON-RPC replies as JSON or SSE) ─────────────────────────
class McpHttpClient:
    """MCP over HTTP: POST JSON-RPC, read a JSON or Server-Sent-Events reply.

    Same three calls as the stdio client (``initialize``,
    ``notifications/initialized``, ``tools/call``). The reply may be
    ``application/json`` or ``text/event-stream`` whose ``data:`` frames
    carry the JSON-RPC message. Failures are named (unreachable, timeout,
    wrong content type, malformed event, HTTP status), so a caller can
    receipt the cause instead of reporting an empty result.
    """

    MAX_BODY = 8 * 1024 * 1024
    # A dropped stream is resumed this many times before it becomes a
    # named refusal, so a tool result is never silently truncated.
    MAX_RESUMES = 2

    def __init__(self, url: str, *, auth_ref: dict | None = None,
                 timeout: float = 20.0):
        if not url:
            raise McpUnreachable("http transport declared without a url")
        self.url = url
        self.timeout = float(timeout)
        self._next_id = 0
        self.headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if auth_ref:
            try:
                token = config_registry.resolve_credential(auth_ref)
            except config_registry.RegistryError as exc:
                raise McpAuthUnresolved(str(exc)) from None
            self.headers["Authorization"] = "Bearer " + token

    # -- transport -------------------------------------------------------
    def _post(self, payload: dict, *, extra_headers: dict | None = None) -> bytes:
        body = json.dumps(payload, separators=(",", ":")).encode()
        headers = dict(self.headers)
        headers.update(extra_headers or {})
        request = urllib.request.Request(self.url, data=body, headers=headers,
                                         method="POST")
        try:
            resp = urllib.request.urlopen(request, timeout=self.timeout)
        except McpError:
            raise
        except urllib.error.HTTPError as exc:
            raise McpHttpStatus("HTTP %s" % exc.code) from None
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, (socket.timeout, TimeoutError)):
                raise McpTimeout("connect timed out") from None
            raise McpUnreachable(str(type(exc.reason).__name__)) from None
        except (socket.timeout, TimeoutError):
            raise McpTimeout("request timed out") from None
        except OSError as exc:
            raise McpUnreachable(type(exc).__name__) from None
        content_type = (resp.headers.get("Content-Type") or "")
        resp.content_type = content_type.split(";")[0].strip().lower()
        status = getattr(resp, "status", 200)
        if not 200 <= status < 300:
            resp.close()
            raise McpHttpStatus("HTTP %s" % status)
        return resp

    @staticmethod
    def _parse(message_text: str) -> dict:
        try:
            message = json.loads(message_text)
        except ValueError:
            raise McpMalformedEvent("reply is not JSON") from None
        if not isinstance(message, dict):
            raise McpMalformedEvent("reply is not a JSON object")
        return message

    @staticmethod
    def _unwrap(message: dict, req_id: int):
        if message.get("id") != req_id:
            return None
        if "error" in message:
            raise McpUnknownReply("server error: %s" % (
                (message.get("error") or {}).get("message", "unknown")))
        return message.get("result")

    def _read_sse(self, resp, req_id: int):
        """Read frames to the reply; record ``id:`` for Last-Event-ID resume."""
        data_lines: list[str] = []
        last_id: str | None = None

        def flush():
            if not data_lines:
                return None
            payload = "\n".join(data_lines)
            data_lines.clear()
            return self._unwrap(self._parse(payload), req_id)

        try:
            for raw in resp:
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if not line:
                    result = flush()
                    if result is not None:
                        return result
                    continue
                if line.startswith(":"):
                    continue
                field, _, value = line.partition(":")
                if field == "id":
                    last_id = value.strip() or last_id
                elif field == "data":
                    data_lines.append(value[1:] if value.startswith(" ") else value)
        except (socket.timeout, TimeoutError, OSError) as exc:
            raise _StreamTruncated(last_id, exc) from None
        result = flush()
        if result is not None:
            return result
        raise _StreamTruncated(last_id)

    def request(self, method: str, params: dict | None = None):
        self._next_id += 1
        req_id = self._next_id
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method,
                   "params": params or {}}
        last_id: str | None = None
        last_cause: BaseException | None = None
        for attempt in range(self.MAX_RESUMES + 1):
            headers = {"Last-Event-ID": last_id} if last_id else None
            resp = self._post(payload, extra_headers=headers)
            try:
                content_type = getattr(resp, "content_type", "")
                if content_type == "application/json":
                    raw = resp.read(self.MAX_BODY)
                    result = self._unwrap(self._parse(raw.decode("utf-8", "replace")),
                                          req_id)
                    if result is None:
                        raise McpMalformedEvent(
                            "reply id does not match request %d" % req_id)
                    return result
                if content_type == "text/event-stream":
                    try:
                        return self._read_sse(resp, req_id)
                    except _StreamTruncated as exc:
                        last_id = exc.last_id or last_id
                        last_cause = exc.cause
                        if attempt >= self.MAX_RESUMES:
                            break
                        log.warning("mcp: stream ended early (attempt %d/%d, "
                                    "last event %s) — resuming",
                                    attempt + 1, self.MAX_RESUMES + 1,
                                    last_id or "none")
                        continue
                else:
                    raise McpContentType("unexpected content type %r"
                                         % (content_type or ""))
            except McpError:
                raise
            except (socket.timeout, TimeoutError):
                raise McpTimeout("reply timed out") from None
            except OSError as exc:
                raise McpUnreachable(type(exc).__name__) from None
            finally:
                try:
                    resp.close()
                except Exception:
                    pass
        # Resumes exhausted (or no further resume is possible).
        if last_id is None:
            if isinstance(last_cause, (socket.timeout, TimeoutError)):
                raise McpTimeout("reply timed out") from None
            raise McpUnreachable("stream closed before the reply")
        raise McpStreamTruncated(
            "stream ended before the reply after event %s" % last_id)

    def notify(self, method: str, params: dict | None = None) -> None:
        # A notification has no id; servers may answer 202/204 or nothing.
        try:
            resp = self._post({"jsonrpc": "2.0", "method": method,
                               "params": params or {}})
        except McpError:
            return
        try:
            resp.read(4096)
        except OSError:
            pass
        finally:
            try:
                resp.close()
            except Exception:
                pass

    def initialize(self) -> dict:
        result = self.request("initialize", {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "helix-agent", "version": "0.1.0"},
        })
        self.notify("notifications/initialized")
        return result if isinstance(result, dict) else {}

    def list_tools(self) -> list[dict]:
        result = self.request("tools/list", {})
        tools = (result or {}).get("tools") if isinstance(result, dict) else None
        return tools if isinstance(tools, list) else []

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        result = self.request("tools/call", {"name": name,
                                             "arguments": arguments or {}})
        return result if isinstance(result, dict) else {}

    def close(self) -> None:  # parity with the stdio client
        return None


def mcp_http_call(server: dict, tool: str, args: dict, *,
                  timeout: float | None = None) -> dict:
    """Call one MCP tool over the declared HTTP/SSE transport."""
    client = McpHttpClient(server.get("url") or "",
                           auth_ref=server.get("auth_ref"),
                           timeout=timeout or server.get("timeout_sec", 20))
    client.initialize()
    return client.call_tool(tool, args)
