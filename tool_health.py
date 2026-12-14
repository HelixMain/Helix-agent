"""Tool readiness probes (MASTER-CHECKLIST section 10).

`--health` reports the model side and this module reports the tool side in
the same shape, so one command cannot say "verified" while half of the
runtime was never checked.

Rules:

* every declared tool is reported exactly once; a tool a server advertises
  but this runtime does not declare is **not** probed or reported, because a
  call to it would be refused as not-registered and claiming it "ready" would
  overstate the gated surface;
* ``status`` is ``ok``, ``fail`` or ``skip`` and **skip is never a pass**;
* ``ok`` means "nothing failed"; ``complete`` means "everything that exists
  was actually checked". A registry with no tools is complete by definition
  (there was nothing to check); a skipped tool is not;
* a probe never *executes* a tool. A consequential tool is marked ready
  from its declaration only, because running it to find out would be the
  exact action the approval gate exists to stop;
* an unreachable server, a tool with no schema and a transport fault each
  produce a named reason (``mcp-unreachable``, ``no-schema``,
  ``mcp-timeout``, ...), never an empty result that reads as healthy.

Probing an MCP server costs one connection per server, not per tool.
"""

import logging

import param_validate
import toolbelt

log = logging.getLogger("helix-agent")

OK = "ok"
FAIL = "fail"
SKIP = "skip"

#: Default probe timeout; a server's own timeout_sec wins when declared.
DEFAULT_PROBE_TIMEOUT = 5.0

#: Transport failures that mean "nothing was contacted", not "it answered
#: badly": an unresolved credential reference, a missing allow-list entry
#: and a tool this runtime may not call are skips, with the reason.
_SKIP_CODES = frozenset({"mcp-auth-unresolved", "missing-allowlist",
                         "not-allowed"})


def _result(tool: str, *, status: str, source: str = "", code: str | None = None,
            detail: str = "", transport: str | None = None) -> dict:
    return {
        "tool": tool,
        "source": source,
        "transport": transport,
        "status": status,
        "code": code,
        "detail": detail[:160],
    }


def _schema_problem(schema) -> str | None:
    """Reason a schema cannot be used for validation, or None when usable."""
    if not isinstance(schema, dict):
        return "no-schema"
    bad = param_validate.unsupported_keywords(schema)
    if bad:
        return "unsupported-schema:" + ",".join(bad[:4])
    return None


def _server_timeout(server: dict) -> float:
    try:
        declared = float(server.get("timeout_sec") or DEFAULT_PROBE_TIMEOUT)
    except (TypeError, ValueError):
        declared = DEFAULT_PROBE_TIMEOUT
    return max(0.5, min(declared, 30.0))


def _list_server_tools(server: dict) -> list[dict]:
    """initialize + tools/list over the declared transport.

    Raises a named ``toolbelt.McpError`` (or a spawn ``OSError``) on failure;
    the caller turns that into a fail or a skip, never a silent empty list.
    """
    transport = server.get("transport", "stdio")
    timeout = _server_timeout(server)
    if transport == "http":
        if not server.get("url"):
            raise toolbelt.McpUnreachable("http transport declared without a url")
        client = toolbelt.McpHttpClient(server["url"],
                                        auth_ref=server.get("auth_ref"),
                                        timeout=timeout)
        client.initialize()
        return client.list_tools()
    if transport == "stdio":
        if not server.get("command"):
            raise toolbelt.McpUnreachable("stdio transport declared without a command")
        client = toolbelt.McpStdioClient(server["command"],
                                         env=server.get("env"),
                                         timeout=timeout)
        try:
            client.initialize()
            return client.list_tools()
        finally:
            client.close()
    raise toolbelt.McpUnreachable("unsupported transport %r" % transport)


def _fault(tool: str, source: str, transport: str | None, exc: BaseException) -> dict:
    """Map a probe exception to an honest skip or fail."""
    if isinstance(exc, toolbelt.McpError):
        code = exc.code
        detail = str(exc)
    else:
        code = "mcp-unreachable"
        detail = type(exc).__name__
    status = SKIP if code in _SKIP_CODES else FAIL
    return _result(tool, status=status, source=source, code=code,
                   detail=detail, transport=transport)


def _probe_builtin(tool: toolbelt.Tool, allow: list[str] | None) -> dict:
    if allow is None:
        return _result(tool.name, status=SKIP, source=tool.source,
                       code="missing-allowlist",
                       detail="no allow-list: every tool is denied")
    if tool.name not in allow:
        return _result(tool.name, status=SKIP, source=tool.source,
                       code="not-allowed", detail="not on the allow-list")
    problem = _schema_problem(tool.parameters)
    if problem == "no-schema":
        return _result(tool.name, status=FAIL, source=tool.source,
                       code="no-schema",
                       detail="declare parameters so arguments can be validated")
    if problem:
        return _result(tool.name, status=FAIL, source=tool.source,
                       code=problem.split(":", 1)[0],
                       detail=problem.split(":", 1)[-1])
    if tool.name not in toolbelt.DEFAULT_HANDLERS:
        return _result(tool.name, status=FAIL, source=tool.source,
                       code="no-handler",
                       detail="declared builtin with no handler in this runtime")
    detail = ("ready; consequential, needs an owner approval at call time"
              if tool.consequential else "declared, allow-listed, schema usable")
    return _result(tool.name, status=OK, source=tool.source, detail=detail)


def _probe_mcp_server(server: dict, tools: list[toolbelt.Tool],
                      allow: list[str] | None) -> list[dict]:
    """Probe one server once and report each of its declared tools."""
    source = "mcp:%s" % server.get("name", "?")
    transport = server.get("transport", "stdio")
    declared = {tool.server.get("_tool") or tool.name: tool for tool in tools}

    if server.get("transport") not in toolbelt.MCP_TRANSPORTS:
        return [_result(tool.name, status=FAIL, source=source, code="no-transport",
                        detail="unsupported transport %r" % transport)
                for tool in tools]
    if transport == "http" and not server.get("url"):
        return [_result(tool.name, status=FAIL, source=source, code="no-transport",
                        detail="http server declared without a url")
                for tool in tools]
    if transport == "stdio" and not server.get("command"):
        return [_result(tool.name, status=FAIL, source=source, code="no-transport",
                        detail="stdio server declared without a command")
                for tool in tools]

    try:
        advertised = {entry.get("name"): entry for entry in _list_server_tools(server)
                      if isinstance(entry, dict) and entry.get("name")}
    except (toolbelt.McpError, OSError, ValueError) as exc:
        return [_fault(tool.name, source, transport, exc) for tool in tools]

    results = []
    for raw_name, tool in sorted(declared.items()):
        if allow is None:
            results.append(_result(tool.name, status=SKIP, source=source,
                                   code="missing-allowlist", transport=transport,
                                   detail="no allow-list: every tool is denied"))
            continue
        if tool.name not in allow:
            results.append(_result(tool.name, status=SKIP, source=source,
                                   code="not-allowed", transport=transport,
                                   detail="not on the allow-list"))
            continue
        entry = advertised.get(raw_name)
        if entry is None:
            results.append(_result(tool.name, status=FAIL, source=source,
                                   code="not-advertised", transport=transport,
                                   detail="server answered but does not list this tool"))
            continue
        schema = tool.parameters if tool.parameters is not None else entry.get("inputSchema")
        problem = _schema_problem(schema)
        if problem == "no-schema":
            results.append(_result(tool.name, status=FAIL, source=source,
                                   code="no-schema", transport=transport,
                                   detail="server lists no inputSchema and config declares none"))
            continue
        if problem:
            results.append(_result(tool.name, status=FAIL, source=source,
                                   code=problem.split(":", 1)[0], transport=transport,
                                   detail=problem.split(":", 1)[-1]))
            continue
        results.append(_result(
            tool.name, status=OK, source=source, transport=transport,
            detail="server reachable, tool listed, schema usable"))

    # Tools the server advertises but this runtime does not declare are not
    # probed: they are not part of the gated surface and a call to one would
    # be refused as not-registered. Reporting them as ready would overstate
    # what the agent can do; omitting them keeps `complete` about the surface
    # that actually exists.
    return results


def _config_results(registry: toolbelt.ToolRegistry) -> list[dict]:
    return [_result("(config)", status=FAIL, source="config", code=problem,
                    detail="tool config problem: %s" % problem)
            for problem in registry.problems]


def probe_registry(registry: toolbelt.ToolRegistry | None = None) -> dict:
    """Probe every declared tool; returns the same summary shape as providers."""
    registry = registry or toolbelt.load_registry()
    allow = registry.allowed()
    results = _config_results(registry)
    builtins = [tool for tool in registry.tools.values() if tool.kind == "builtin"]
    for tool in sorted(builtins, key=lambda t: t.name):
        results.append(_probe_builtin(tool, allow))

    by_server: dict[str, list[toolbelt.Tool]] = {}
    for tool in registry.tools.values():
        if tool.kind == "mcp":
            by_server.setdefault(tool.server.get("name", ""), []).append(tool)
    known_servers = {server.get("name"): server for server in registry.mcp_servers}
    for name in sorted(by_server):
        server = dict(known_servers.get(name) or {})
        if not server:
            # A tool whose server entry vanished: refuse rather than guess.
            for tool in by_server[name]:
                results.append(_result(tool.name, status=FAIL, source=tool.source,
                                       code="no-transport",
                                       detail="declared tool has no server entry"))
            continue
        server.update({k: v for k, v in by_server[name][0].server.items()})
        results.extend(_probe_mcp_server(server, by_server[name], allow))

    counts = {OK: 0, FAIL: 0, SKIP: 0}
    for result in results:
        counts[result["status"]] = counts.get(result["status"], 0) + 1
    checked = counts[OK] + counts[FAIL]
    declared = len(registry.tools)
    return {
        "results": results,
        "counts": counts,
        "declared": declared,
        "config_path": registry.path,
        "problems": list(registry.problems),
        # Nothing failed. A skip is not a failure, and not a pass either.
        "ok": counts[FAIL] == 0,
        # Everything that exists was checked: no skips, and an empty registry
        # had nothing to leave unchecked.
        "complete": counts[SKIP] == 0,
        "checked": checked,
        "skipped": counts[SKIP],
    }


def run(registry: toolbelt.ToolRegistry | None = None) -> dict:
    return probe_registry(registry)


def render(report: dict) -> str:
    """Human lines for the tools section; a skip is always visible."""
    lines = []
    for result in report["results"]:
        label = result["status"].upper()
        code = result.get("code")
        lines.append("%-4s %-28s %s%s" % (
            label, result["tool"], result.get("detail") or "",
            " (%s)" % code if code else ""))
    counts = report["counts"]
    lines.append("tools: ok=%d fail=%d skip=%d declared=%d" % (
        counts[OK], counts[FAIL], counts[SKIP], report.get("declared", 0)))
    return "\n".join(lines)
