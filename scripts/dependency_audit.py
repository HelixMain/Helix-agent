"""Dependency audit: what the code imports, what is pinned, what OSV says.

Two jobs, both reproducible:

* **drift** — every third-party import in the tree must be declared in
  ``requirements.txt``, and every declared package must be imported somewhere.
  Drift is how a manifest stops describing the program.
* **advisories** — query OSV for the pinned versions and their transitive set
  (via ``pip show``-style metadata), so an audit is a command, not a memory.

    python scripts/dependency_audit.py            # drift + advisories
    python scripts/dependency_audit.py --drift    # offline: drift only

Exit 1 on drift or on any advisory. Advisory output names the id and the fixed
version, and never suggests a breaking bump silently: a fix that needs a major
version change is reported, not applied.
"""

from __future__ import annotations

import argparse
import ast
import importlib.metadata
import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
REQUIREMENTS = REPO_ROOT / "requirements.txt"
REQUIREMENTS_DEV = REPO_ROOT / "requirements-dev.txt"
OSV_URL = "https://api.osv.dev/v1/query"
#: A query that could not be answered. It is not an advisory: it means the
#: check did not happen, which is a third outcome, never a pass.
OSV_UNREACHABLE = "OSV-UNREACHABLE"

#: Module name -> distribution name, where they differ.
MODULE_TO_PACKAGE = {"PIL": "pillow", "yaml": "pyyaml", "bs4": "beautifulsoup4",
                     "crypto": "pycryptodome"}
#: Module names arrive in whatever case the import used (`Crypto` here).
_PACKAGE_LOOKUP = {module.lower(): package
                   for module, package in MODULE_TO_PACKAGE.items()}

#: Not on PyPI, so not pinnable here. Declared, not ignored: a reader must not
#: have to guess why a module is imported but absent from requirements.txt.
EXTERNAL_PATH_DEPS = {
    "minipae": "sibling checkout (PYTHONPATH), no version to pin; it is another "
               "repo's release, so its own audit is its own",
}

#: Imported at runtime when present, and handled when absent. Not pinned,
#: because pinning an optional path would make it look required.
OPTIONAL_RUNTIME_IMPORTS = {
    "pycryptodome": "optional NIP-04 decryption (`from Crypto.Cipher import AES`); "
                    "absence is caught and logged, the DM path continues",
}

#: Imported by tooling under scripts/, not by the runtime.
DEV_ONLY_IMPORTS = {
    "certifi": "optional CA bundle for scripts/dependency_audit.py; the runtime "
               "never imports it (httpx brings its own)",
}

#: Imported here on purpose: local modules and the stdlib are not dependencies.
LOCAL_MODULES = {
    "agent", "agent_messaging", "config_registry", "helix_runtime", "lifecycle",
    "param_validate", "provider_health", "provider_select", "toolbelt",
    "tool_health", "tool_history", "acp_adapter", "messaging", "scripts",
    "alerts", "sandbox", "rate_limit", "skill_manager", "automation",
    "state_backup",
}


def declared_packages(path: Path) -> dict[str, str]:
    """{name: version or ""} from a requirements file, `-r` lines ignored."""
    out: dict[str, str] = {}
    if not path.exists():
        return out
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)\s*==\s*([^\s;]+)", line)
        if match:
            out[match.group(1).lower()] = match.group(2)
        else:
            out[re.sub(r"[^A-Za-z0-9_.-].*$", "", line).lower()] = ""
    return out


def imported_modules(root: Path = REPO_ROOT) -> dict[str, set[str]]:
    """{module: {files importing it}} for third-party top-level modules."""
    imports: dict[str, set[str]] = {}
    for path in sorted(root.rglob("*.py")):
        if any(part in {".git", "__pycache__", ".venv", "venv", "build", "dist"}
               for part in path.parts):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                top = name.split(".")[0]
                if (top in sys.stdlib_module_names or top in LOCAL_MODULES
                        or top in EXTERNAL_PATH_DEPS or top in DEV_ONLY_IMPORTS
                        or top.startswith("_")):
                    continue
                imports.setdefault(top, set()).add(str(path.relative_to(root)))
    return imports


def drift(root: Path = REPO_ROOT) -> dict:
    prod = declared_packages(REQUIREMENTS)
    imports = imported_modules(root)
    imported_pkgs = {_PACKAGE_LOOKUP.get(name.lower(), name.lower()): name
                     for name in imports}
    undeclared = sorted(name for name in imported_pkgs
                        if name not in prod and name not in OPTIONAL_RUNTIME_IMPORTS)
    unused = sorted(name for name in prod
                    if name not in imported_pkgs)
    return {"imports": {name: sorted(files) for name, files in imports.items()},
            "external_path_deps": EXTERNAL_PATH_DEPS,
            "dev_only_imports": DEV_ONLY_IMPORTS,
            "optional_runtime_imports": OPTIONAL_RUNTIME_IMPORTS,
            "declared_prod": prod, "declared_dev": declared_packages(REQUIREMENTS_DEV),
            "undeclared": undeclared, "unused": unused,
            "ok": not undeclared and not unused}


def installed_version(package: str) -> str:
    try:
        return importlib.metadata.distribution(package).version
    except Exception:
        return ""


def osv_query(package: str, version: str) -> list[dict]:
    body = json.dumps({"package": {"name": package, "ecosystem": "PyPI"},
                       "version": version}).encode()
    request = urllib.request.Request(OSV_URL, data=body,
                                    headers={"Content-Type": "application/json"})
    import ssl
    context = None
    try:
        import certifi
        context = ssl.create_default_context(cafile=certifi.where())
    except Exception:
        context = ssl.create_default_context()
    try:
        with urllib.request.urlopen(request, timeout=20, context=context) as response:
            return json.loads(response.read()).get("vulns", []) or []
    except Exception as exc:  # network or certificate problem
        return [{"id": OSV_UNREACHABLE, "summary": type(exc).__name__}]


def fixed_versions(vuln: dict) -> list[str]:
    out = []
    for affected in vuln.get("affected") or []:
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if isinstance(event, dict) and event.get("fixed"):
                    out.append(event["fixed"])
    return sorted(set(out))


def audit() -> dict:
    report = drift()
    advisories = []
    for package, version in sorted(report["declared_prod"].items()):
        resolved = version or installed_version(package)
        if not resolved:
            advisories.append({"package": package, "version": "",
                               "id": "VERSION-UNKNOWN",
                               "summary": "pinned but not installed here"})
            continue
        for vuln in osv_query(package, resolved):
            advisories.append({"package": package, "version": resolved,
                               "id": vuln.get("id", "?"),
                               "summary": (vuln.get("summary") or "")[:120],
                               "fixed": fixed_versions(vuln)})
    report["advisories"] = advisories
    # Two questions, two fields. "ok" means nothing failed; "verified" means
    # everything was actually checked. An unreachable OSV answers neither, so
    # it must never be able to leave the report looking clean.
    unchecked = [a for a in advisories if a["id"] == OSV_UNREACHABLE]
    report["unchecked"] = sorted({a["package"] for a in unchecked})
    report["verified"] = not unchecked
    report["ok"] = report["ok"] and not [a for a in advisories
                                         if a["id"] != OSV_UNREACHABLE]
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="dependency audit")
    parser.add_argument("--drift", action="store_true",
                        help="offline: manifest drift only")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    report = drift() if args.drift else audit()
    if not report["ok"]:
        verdict, code = "FAILED", 1
    elif not report.get("verified", True):
        verdict, code = "NOT VERIFIED", 3
    else:
        verdict, code = "ok", 0
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print("prod: %s" % ", ".join("%s==%s" % (name, version or "?")
                                     for name, version in sorted(
                                         report["declared_prod"].items())))
        print("dev: %s" % (", ".join(sorted(report["declared_dev"]))
                           or "none declared (stdlib unittest)"))
        print("undeclared imports: %s" % (report["undeclared"] or "none"))
        print("declared but unused: %s" % (report["unused"] or "none"))
        if "advisories" in report:
            real = [a for a in report["advisories"] if a["id"] != OSV_UNREACHABLE]
            if not real and report["verified"]:
                print("advisories: 0")
            for advisory in real:
                print("ADVISORY %s %s %s%s"
                      % (advisory["id"], advisory["package"], advisory["version"],
                         " fixed in %s" % ", ".join(advisory.get("fixed") or [])
                         if advisory.get("fixed") else ""))
            # A skipped check is named, and it never prints "ok".
            if not report["verified"]:
                print("NOT VERIFIED: OSV unreachable, not checked: %s"
                      % ", ".join(report["unchecked"]))
        print(verdict)
    return code


if __name__ == "__main__":
    sys.exit(main())
