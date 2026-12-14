"""Provider health probes (contract "Health").

A probe is an honest request through the same call policy the model call
uses, so a dashboard and this runtime agree:

* the URL comes from the slot's own ``health`` block (``path``, ``method``,
  ``expect_status``, ``auth``), defaulting to ``GET {base_url}/models`` with
  a bearer token;
* only a retryable port code is retried, and retry follows the code;
* ``status`` is ``ok``, ``fail`` or ``skip``, and **skip is never a pass** —
  a slot with no credential, or a role this runtime does not serve, was not
  contacted;
* the summary separates ``ok`` (nothing failed) from ``complete``
  (everything was actually checked), so a wall of skips cannot read as a
  verified deployment.
"""

import asyncio
import time

import config_registry
import provider_select

OK = "ok"
FAIL = "fail"
SKIP = "skip"

#: One retry for a retryable code, matching the call path's policy.
MAX_ATTEMPTS = 2
RATE_LIMITED_DELAY_SEC = 1.0


class _Request:
    """Default transport: one HTTP request, injected in tests."""

    def __init__(self):
        import httpx
        self._httpx = httpx

    async def __call__(self, method, url, headers, timeout):
        async with self._httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            response = await client.request(method, url, headers=headers)
            return response.status_code, response.text[:200]


def _expected_ok(status: int, expect_status) -> bool:
    if expect_status:
        return status in tuple(expect_status)
    return 200 <= status < 300


async def probe_candidate(candidate: dict, *, credential: str | None,
                          request=None, sleep=asyncio.sleep) -> dict:
    """Probe one candidate; returns a result dict, never raises for a network
    fault (a fault is a ``fail`` with a port code)."""
    request = request or _Request()
    health = candidate.get("health") or {}
    path = health.get("path") or "/models"
    method = health.get("method") or "GET"
    auth = health.get("auth") or "bearer"
    expect = health.get("expect_status")
    base_url = str(candidate.get("base_url") or "").rstrip("/")
    url = base_url + path
    result = {
        "role": candidate.get("role"),
        "model": candidate.get("model"),
        "source": candidate.get("source"),
        "url": url,
        "method": method,
        "status": OK,
        "code": None,
        "detail": "",
        "http_status": None,
        "latency_ms": None,
        "attempts": 0,
    }
    if not base_url:
        result.update(status=SKIP, detail="no base_url (local adapter)")
        return result
    if auth == "bearer" and not credential:
        result.update(status=SKIP, detail="no credential to send")
        return result
    headers = {"Authorization": "Bearer %s" % credential} if auth == "bearer" else {}
    timeout = candidate.get("timeout_sec") or 3.0

    started = time.monotonic()
    for attempt in range(1, MAX_ATTEMPTS + 1):
        result["attempts"] = attempt
        try:
            status, body = await request(method, url, headers, min(float(timeout), 3.0))
        except Exception as exc:  # transport fault, not a crash
            code = provider_select.code_for_exception(exc)
            result.update(status=FAIL, code=code,
                          detail=type(exc).__name__)
            result["latency_ms"] = int((time.monotonic() - started) * 1000)
            if code in provider_select.RETRYABLE and attempt < MAX_ATTEMPTS:
                await sleep(RATE_LIMITED_DELAY_SEC if code ==
                            provider_select.PORT_RATE_LIMITED else 0)
                continue
            return result
        result["http_status"] = status
        result["latency_ms"] = int((time.monotonic() - started) * 1000)
        if _expected_ok(status, expect):
            result.update(status=OK, code=None,
                          detail="%d as expected" % status)
            return result
        code = provider_select.code_for_status(status)
        result.update(status=FAIL, code=code,
                      detail="HTTP %d" % status)
        if code in provider_select.RETRYABLE and attempt < MAX_ATTEMPTS:
            await sleep(RATE_LIMITED_DELAY_SEC if code ==
                        provider_select.PORT_RATE_LIMITED else 0)
            continue
        return result
    return result


async def health_report(*, registry=None, roles=None, request=None,
                        credential_resolver=None, sleep=asyncio.sleep) -> dict:
    """Probe every slot (or the named roles) and summarise honestly."""
    loaded = registry or config_registry.load()
    resolver = credential_resolver or config_registry.resolve_credential
    wanted = list(roles) if roles else list(loaded.slots())
    results = []
    for role in wanted:
        try:
            slot = loaded.slot(role)
        except config_registry.RoleNotServed as exc:
            results.append({"role": role, "status": SKIP, "code": None,
                            "detail": "not served by this runtime", "model": None})
            continue
        except config_registry.ProviderUnknownKind as exc:
            results.append({"role": role, "status": SKIP, "code": None,
                            "detail": "adapter not implemented here (%s)"
                                      % exc, "model": None})
            continue
        except config_registry.RegistryError as exc:
            results.append({"role": role, "status": FAIL,
                            "code": provider_select.PORT_PROVIDER_ERROR,
                            "detail": str(exc), "model": None})
            continue
        credential = None
        if slot["health"].get("auth") != "none":
            try:
                credential = resolver(slot["credential_ref"])
            except config_registry.CredentialUnresolved:
                credential = None
        try:
            candidate = provider_select.select(slot)
        except provider_select.SelectionError as exc:
            results.append({"role": role, "status": FAIL,
                            "code": exc.code, "detail": str(exc),
                            "model": None})
            continue
        results.append(await probe_candidate(candidate, credential=credential,
                                             request=request, sleep=sleep))

    counts = {OK: 0, FAIL: 0, SKIP: 0}
    for result in results:
        counts[result["status"]] = counts.get(result["status"], 0) + 1
    checked = counts[OK] + counts[FAIL]
    return {
        "results": results,
        "counts": counts,
        # Nothing failed, and everything was actually contacted.
        "ok": counts[FAIL] == 0,
        "complete": checked > 0 and counts[SKIP] == 0,
        "checked": checked,
        "skipped": counts[SKIP],
    }


def with_tools(model_report: dict, tool_report: dict) -> dict:
    """One report for one command: model health and tool health together.

    The model section keeps its documented keys (``results``, ``counts``,
    ``checked``, ``skipped``) so existing consumers still read it; the tool
    section rides under ``tools``. The top-level ``ok`` and ``complete`` are
    the AND of both, so a healthy model can never hide a broken toolbelt.
    """
    combined = dict(model_report)
    combined["tools"] = tool_report
    combined["ok"] = bool(model_report["ok"] and tool_report["ok"])
    combined["complete"] = bool(model_report["complete"] and tool_report["complete"])
    return combined


def exit_code(report: dict) -> int:
    """0 verified, 1 something failed, 3 nothing failed but not verified."""
    if not report["ok"]:
        return 1
    return 0 if report["complete"] else 3


def render(report: dict) -> str:
    """A short human summary that cannot hide a skip."""
    lines = []
    for result in report["results"]:
        label = result["status"].upper()
        detail = result.get("detail") or ""
        code = result.get("code")
        lines.append("%-4s %-10s %-24s %s%s" % (
            label, result.get("role") or "-", result.get("model") or "-",
            detail, " (%s)" % code if code else ""))
    counts = report["counts"]
    tools = report.get("tools")
    if tools is not None:
        import tool_health
        lines.append(tool_health.render(tools))
        tool_counts = tools["counts"]
        lines.append("providers: ok=%d fail=%d skip=%d; tools: ok=%d fail=%d skip=%d"
                     % (counts[OK], counts[FAIL], counts[SKIP],
                        tool_counts[OK], tool_counts[FAIL], tool_counts[SKIP]))
    else:
        lines.append("ok=%d fail=%d skip=%d" % (counts[OK], counts[FAIL], counts[SKIP]))
    if report["ok"]:
        skipped = []
        if report["skipped"]:
            skipped.append("%d provider slot(s)" % report["skipped"])
        if tools is not None and tools["skipped"]:
            skipped.append("%d tool(s)" % tools["skipped"])
        lines.append("nothing failed" + ("; every slot and tool was checked"
                                         if report["complete"]
                                         else "; NOT verified (%s skipped)"
                                         % " and ".join(skipped)))
    else:
        failed = ["%d provider slot(s)" % counts[FAIL]]
        if tools is not None and tools["counts"][FAIL]:
            failed.append("%d tool(s)" % tools["counts"][FAIL])
        lines.append("FAILED: %s did not answer" % " and ".join(failed))
    return "\n".join(lines)


def run(*, registry=None, roles=None, request=None) -> dict:
    return asyncio.run(health_report(registry=registry, roles=roles,
                                     request=request))
