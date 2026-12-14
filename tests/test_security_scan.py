"""Wave 7 tests: the secret scan itself must work, and the repo must be clean.

The scan is only worth running if it (a) finds a planted secret, (b) refuses to
print the value, (c) looks at untracked files, and (d) skips ignored ones. The
last test runs it over this repository, which is the standing guard: a real
secret added anywhere visible fails the suite.

Fixture strings are assembled at runtime so this file never contains a
secret-shaped literal that the scanner would (rightly) report.
"""
import importlib.util
import json
import subprocess
import sys
import tempfile
import pathlib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "secret_scan.py"

_spec = importlib.util.spec_from_file_location("helix_secret_scan", SCRIPT)
scanner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scanner)

#: Shapes that must be caught, built so no literal appears in this file.
FAKE_NSEC = "nsec1" + "q" * 58
FAKE_HEX_KEY = "ab" * 32
FAKE_OPENAI = "sk-" + "Z" * 32
FAKE_PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"


def _git_repo(root: pathlib.Path) -> pathlib.Path:
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email",
                    "scan@example.test"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "scan"],
                   check=True)
    return root


class ScannerBehaviourTests(unittest.TestCase):
    def setUp(self):
        self.root = _git_repo(pathlib.Path(tempfile.mkdtemp(prefix="helix-scan-")))

    def write(self, name: str, text: str) -> pathlib.Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def test_a_planted_secret_is_found(self):
        self.write("leak.py", 'KEY = "%s"\n' % FAKE_OPENAI)
        report = scanner.scan(self.root)
        self.assertFalse(report["ok"])
        patterns = {f["pattern"] for f in report["unacknowledged"]}
        self.assertIn("openai-key", patterns)
        self.assertEqual(report["unacknowledged"][0]["path"], "leak.py")

    def test_every_dangerous_shape_is_caught(self):
        self.write("keys.txt", "\n".join([FAKE_NSEC, FAKE_HEX_KEY, FAKE_PEM]) + "\n")
        report = scanner.scan(self.root)
        patterns = {f["pattern"] for f in report["unacknowledged"]}
        self.assertEqual(patterns, {"nostr-secret-bech32", "nostr-secret-hex",
                                    "private-key-pem"})

    def test_the_value_is_never_printed(self):
        self.write("leak.py", 'TOKEN = "%s"\n' % FAKE_OPENAI)
        output = subprocess.run([sys.executable, str(SCRIPT), "--json",
                                 "--root", str(self.root)],
                                capture_output=True, text=True, check=False)
        self.assertEqual(output.returncode, 1)
        self.assertNotIn(FAKE_OPENAI, output.stdout)
        self.assertNotIn(FAKE_OPENAI[3:], output.stdout)
        report = json.loads(output.stdout)
        # One line can match two patterns (a token-shaped key assignment);
        # what matters is that it is reported and the value is not.
        self.assertEqual({f["line"] for f in report["unacknowledged"]}, {1})
        self.assertIn("openai-key",
                      {f["pattern"] for f in report["unacknowledged"]})
        for finding in report["unacknowledged"]:
            self.assertIn("chars)", finding["preview"])

    def test_an_untracked_file_is_scanned(self):
        # Nothing is committed: the file exists only on disk, which is exactly
        # the case `git ls-files` alone would miss.
        self.write("untracked.py", 'secret = "%s"\n' % FAKE_HEX_KEY)
        self.assertIn("untracked.py", scanner.visible_files(self.root))
        self.assertFalse(scanner.scan(self.root)["ok"])

    def test_an_ignored_file_is_skipped(self):
        self.write(".gitignore", "*.log\n")
        self.write("debug.log", 'secret = "%s"\n' % FAKE_HEX_KEY)
        self.write("kept.py", "print('hello')\n")
        report = scanner.scan(self.root)
        files = scanner.visible_files(self.root)
        self.assertNotIn("debug.log", files)
        self.assertTrue(report["ok"])

    def test_an_allowlisted_fixture_does_not_fail_the_scan(self):
        original = dict(scanner.ALLOWLIST)
        self.write("fixture.py", 'secret = "%s"\n' % ("X" * 20))
        try:
            scanner.ALLOWLIST[("fixture.py", "assigned-secret")] = "test fixture"
            report = scanner.scan(self.root)
        finally:
            scanner.ALLOWLIST.clear()
            scanner.ALLOWLIST.update(original)
        self.assertTrue(report["ok"])
        self.assertTrue(report["findings"][0]["allowlisted"])


class RepositoryIsCleanTests(unittest.TestCase):
    def test_this_repository_has_no_unacknowledged_secret(self):
        report = scanner.scan(REPO_ROOT)
        self.assertTrue(report["ok"], report["unacknowledged"])
        # Every acknowledged hit must say why, or the allowlist is a hiding place.
        for finding in report["findings"]:
            self.assertTrue(finding["reason"], finding)
        self.assertGreater(report["files_scanned"], 20)

    def test_ignored_directories_are_not_reported(self):
        files = scanner.visible_files(REPO_ROOT)
        self.assertFalse([f for f in files if "__pycache__" in f or
                          f.startswith(".pytest_cache")])


if __name__ == "__main__":
    unittest.main()
