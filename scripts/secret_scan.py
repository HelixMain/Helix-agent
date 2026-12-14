"""Secret scan over every file a reader can see.

Scope is deliberately wider than `git ls-files`: a secret in an untracked file
that nobody has committed yet is still a secret on disk, and one that is staged
but not committed is the most likely kind. Ignored files are excluded, because
a local `.venv` or `__pycache__` is not what a reader reads.

    python scripts/secret_scan.py            # human summary, exit 1 on a hit
    python scripts/secret_scan.py --json     # machine summary

A hit is a *finding*, not necessarily a leak: a deliberately fake credential in
a test is fine as long as it is acknowledged in ALLOWLIST below with a reason.
The value is never printed, only a redacted shape, so running this in CI or a
log does not leak what it is looking for.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

#: (pattern name, regex). Order matters only for reporting.
PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("nostr-secret-bech32", re.compile(r"nsec1[02-9ac-hj-np-z]{50,}")),
    ("nostr-secret-hex", re.compile(r"\b[0-9a-f]{64}\b")),
    ("private-key-pem", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("openai-key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("openrouter-key", re.compile(r"\bsk-or-v1-[A-Za-z0-9]{16,}")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}")),
    ("huggingface-token", re.compile(r"\bhf_[A-Za-z0-9]{20,}")),
    ("telegram-bot-token", re.compile(r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}")),
    ("database-url-with-password",
     re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^\s:@/]+:[^\s@/]+@")),
    ("assigned-secret",
     re.compile(r"""(?i)\b(?:api[_-]?key|secret|token|password|passwd|passphrase)\b"""
                r"""\s*[:=]\s*["'][^"'\s]{12,}["']""")),
]

#: Acknowledged hits: (path, pattern name, why it is safe).
ALLOWLIST: dict[tuple[str, str], str] = {
    ("tests/test_param_validation.py", "assigned-secret"):
        "negative fixture: asserts a refusal message never contains the value",
}

#: Files that are binary or generated and would only produce noise.
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".zip",
                 ".gz", ".whl", ".so", ".pyc"}


def visible_files(root: Path = REPO_ROOT) -> list[str]:
    """Tracked + untracked, ignored excluded, relative to the repo root."""
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--cached", "--others",
         "--exclude-standard"],
        capture_output=True, text=True, check=True).stdout.splitlines()
    return sorted(name for name in out if name.strip())


def redact(value: str) -> str:
    """A shape, never the value: length plus the first two characters."""
    return "%s…(%d chars)" % (value[:2], len(value)) if len(value) > 2 else "(%d)" % len(value)


def scan_file(path: Path) -> list[dict]:
    try:
        text = path.read_text(encoding="utf-8", errors="strict")
    except (UnicodeDecodeError, OSError):
        return []
    hits = []
    for number, line in enumerate(text.splitlines(), start=1):
        for name, pattern in PATTERNS:
            for match in pattern.finditer(line):
                hits.append({"line": number, "pattern": name,
                             "preview": redact(match.group(0))})
    return hits


def scan(root: Path = REPO_ROOT) -> dict:
    findings = []
    files = visible_files(root)
    for name in files:
        path = root / name
        if path.suffix.lower() in SKIP_SUFFIXES or not path.is_file():
            continue
        for hit in scan_file(path):
            key = (name, hit["pattern"])
            findings.append(dict(hit, path=name,
                                 allowlisted=key in ALLOWLIST,
                                 reason=ALLOWLIST.get(key, "")))
    unacknowledged = [f for f in findings if not f["allowlisted"]]
    return {"files_scanned": len(files), "findings": findings,
            "unacknowledged": unacknowledged,
            "ok": not unacknowledged}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="machine-readable")
    parser.add_argument("--root", default=str(REPO_ROOT))
    args = parser.parse_args(argv)
    report = scan(Path(args.root))
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print("scanned %d file(s)" % report["files_scanned"])
        for finding in report["findings"]:
            state = "acknowledged" if finding["allowlisted"] else "FINDING"
            print("  %-12s %s:%d %s %s%s"
                  % (state, finding["path"], finding["line"],
                     finding["pattern"], finding["preview"],
                     " — " + finding["reason"] if finding["reason"] else ""))
        if report["ok"]:
            print("no unacknowledged secret")
        else:
            print("ALERT: %d unacknowledged hit(s); the value is not printed "
                  "here on purpose" % len(report["unacknowledged"]))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
