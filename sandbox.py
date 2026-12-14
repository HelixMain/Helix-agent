"""In-process execution sandbox for tools (MASTER-CHECKLIST section 13).

Two things are confined before a tool handler may run:

* **filesystem** — a tool that declares ``filesystem`` access gets every
  declared path argument normalized and resolved; a path that climbs out of
  a declared root, sits outside every root, or reaches a root through a
  symlink that leaves it is refused by name and the handler never runs.
* **network** — egress is deny-by-default. A tool that declares ``network``
  access may only reach an ``host:port`` on the allow-list; a refused
  connection is a named code, never a raw socket error.

Policy is read from the same ``tools.json`` registry that declares tools,
under a top-level ``sandbox`` key::

    {
      "sandbox": {
        "fs_roots": ["/var/lib/helix-agent/workspace"],
        "network": {"allow": ["127.0.0.1:8080"]}
      }
    }

Fail-closed rules:

* a tool that declares fs/network access but the config has no ``sandbox``
  block is refused ``sandbox-policy-missing``;
* a policy that is not an object, or has an unusable field, is refused with
  ``sandbox-config-invalid:<field>``;
* an empty or missing network allow-list means no network at all
  (``sandbox-egress-no-allowlist``), not "anything goes".

Honest limit: this is **in-process confinement, not an OS jail**. It stops
argument-driven escapes through the toolbelt gate; it does not stop a
handler that ignores its arguments and opens a hard-coded path, a subprocess
started by a handler (it inherits this process's filesystem and network
rights), or a malicious MCP server. There is no seccomp, chroot or container
boundary on this host.
"""

import os
import urllib.parse
from pathlib import Path

#: Every refusal from this module starts with this prefix, so the tool loop
#: can classify it as a refusal (never retried) without a full list.
CODE_PREFIX = "sandbox-"


class SandboxPolicy:
    """Parsed ``sandbox`` block; never raises, records problems by name."""

    def __init__(self, raw=None):
        self.configured = isinstance(raw, dict)
        self.problems: list[str] = []
        self.fs_roots: list[Path] = []
        self.network_declared = False
        self.network_allow: list[tuple[str, str]] = []
        self._load(raw)

    def _load(self, raw) -> None:
        if raw is None:
            return
        if not isinstance(raw, dict):
            self.problems.append("sandbox-config-invalid:root")
            return

        roots = raw.get("fs_roots")
        if roots is not None:
            if not isinstance(roots, list):
                self.problems.append("sandbox-config-invalid:fs_roots")
            else:
                for entry in roots:
                    if not isinstance(entry, str) or not entry.strip():
                        self.problems.append("sandbox-config-invalid:fs_roots")
                        break
                    candidate = Path(entry).expanduser()
                    if not candidate.is_absolute():
                        self.problems.append("sandbox-config-invalid:fs_root-not-absolute")
                        break
                    # Realpath now, so a root that is itself a symlink is
                    # compared by where it truly points.
                    self.fs_roots.append(Path(os.path.realpath(candidate)))

        network = raw.get("network")
        if network is not None:
            self.network_declared = True
            if not isinstance(network, dict):
                self.problems.append("sandbox-config-invalid:network")
            else:
                default = str(network.get("default", "deny")).strip().lower()
                if default != "deny":
                    # Only deny-by-default is implemented; "allow" would be
                    # an open proxy dressed as a policy.
                    self.problems.append("sandbox-config-invalid:network-default")
                allow = network.get("allow")
                if allow is not None:
                    if not isinstance(allow, list):
                        self.problems.append("sandbox-config-invalid:network-allow")
                    else:
                        for entry in allow:
                            parsed = _parse_endpoint(entry)
                            if parsed is None:
                                self.problems.append("sandbox-config-invalid:network-allow")
                                break
                            self.network_allow.append(parsed)

    # -- filesystem ------------------------------------------------------
    def check_path(self, raw_path) -> tuple[bool, object]:
        """Resolve one path argument; ``(ok, resolved|reason)``."""
        if not self.configured or self.problems:
            code = (self.problems[0] if self.problems
                    else "sandbox-policy-missing")
            return False, code
        if not self.fs_roots:
            return False, "sandbox-config-invalid:fs_roots"
        if not isinstance(raw_path, str) or not raw_path.strip():
            return False, "sandbox-path-invalid"

        # Cheap Windows-separator coverage: treat backslashes as slashes so
        # a ``..\\..\\etc`` payload is not missed on a POSIX host.
        normalized = raw_path.replace("\\", "/") if "\\" in raw_path else raw_path
        candidate = Path(normalized)
        if any(part == ".." for part in candidate.parts):
            return False, "sandbox-path-traversal"
        if not candidate.is_absolute():
            # A relative path has no root to anchor it to, so it is refused
            # rather than guessed against the process working directory.
            return False, "sandbox-path-relative"

        resolved = Path(os.path.realpath(candidate))
        for root in self.fs_roots:
            if resolved == root or root in resolved.parents:
                return True, resolved

        # The literal path looked like it was inside a root but the real
        # location is not: a symlink (or a symlinked directory) escaped.
        literal = Path(os.path.normpath(candidate))
        for root in self.fs_roots:
            if literal == root or root in literal.parents:
                return False, "sandbox-path-symlink-escape"
        return False, "sandbox-path-outside-root"

    # -- network ---------------------------------------------------------
    def check_endpoint(self, host, port) -> tuple[bool, str]:
        """Allow one ``host:port`` only if the policy lists it; ``(ok, code)``."""
        if not self.configured:
            return False, "sandbox-policy-missing"
        if self.problems:
            return False, self.problems[0]
        if not self.network_declared:
            return False, "sandbox-network-policy-missing"
        if not isinstance(host, str) or not host.strip():
            return False, "sandbox-egress-invalid"
        try:
            port_int = int(port)
        except (TypeError, ValueError):
            return False, "sandbox-egress-invalid"
        if not 0 < port_int < 65536:
            return False, "sandbox-egress-invalid"
        if not self.network_allow:
            return False, "sandbox-egress-no-allowlist"
        wanted_host = host.strip().lower().strip("[]")
        for allow_host, allow_port in self.network_allow:
            if allow_host in (wanted_host, "*") and allow_port in (
                    str(port_int), "*"):
                return True, ""
        return False, "sandbox-egress-denied"


def _parse_endpoint(entry) -> tuple[str, str] | None:
    """``host:port`` or ``host`` (any port) to a lowercase pair, else None."""
    if not isinstance(entry, str) or not entry.strip():
        return None
    text = entry.strip()
    if "://" in text:
        parts = urllib.parse.urlsplit(text)
        if not parts.hostname:
            return None
        return parts.hostname.lower(), str(parts.port or 0)
    if text.startswith("["):  # [ipv6]:port
        host, sep, port = text[1:].partition("]")
        if not sep:
            return None
        port = port.lstrip(":")
        return host.lower(), (port or "*")
    host, sep, port = text.rpartition(":")
    if not sep:
        return text.lower(), "*"
    if not host or not port:
        return None
    if port != "*" and not port.isdigit():
        return None
    return host.lower(), port


def _path_args(spec: dict) -> list[str]:
    raw = spec.get("paths", spec.get("path", "path"))
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list):
        return [str(item) for item in raw if str(item).strip()]
    return []


def _net_args(spec: dict, args: dict) -> tuple[object, object]:
    """Pull ``(host, port)`` from declared argument names or a url argument."""
    url_name = spec.get("url")
    if isinstance(url_name, str) and url_name:
        parts = urllib.parse.urlsplit(str(args.get(url_name, "")))
        return parts.hostname, parts.port
    return args.get(spec.get("host", "host")), args.get(spec.get("port", "port"))


def enforce(policy: SandboxPolicy, *, filesystem=None, network=None,
            args=None) -> str | None:
    """Reason the declared access is refused, or ``None`` when it may run.

    Called by the toolbelt before an approval token is spent or a handler
    runs, so a refusal touches no filesystem target and no network socket.
    """
    args = args if isinstance(args, dict) else {}
    if filesystem is not None:
        for arg_name in _path_args(filesystem):
            if arg_name not in args:
                return "sandbox-path-missing"
            ok, verdict = policy.check_path(args.get(arg_name))
            if not ok:
                return str(verdict)
    if network is not None:
        host, port = _net_args(network, args)
        ok, code = policy.check_endpoint(host, port)
        if not ok:
            return code
    return None
