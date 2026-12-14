"""Wave 7 tests: the dependency audit describes the program.

Drift in either direction is how a manifest stops being a description: an
import with no pin is an unreproducible install, and a pin with no import is a
dependency nobody needs (and nobody audits).

Advisory checks run offline here (the query function is patched) so the suite
never depends on OSV being reachable; `scripts/dependency_audit.py` does the
real lookup when run by hand.
"""
import importlib.util
import io
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "dependency_audit.py"

_spec = importlib.util.spec_from_file_location("helix_dependency_audit", SCRIPT)
audit_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(audit_mod)


class RequirementParsingTests(unittest.TestCase):
    def write(self, text: str, name: str = "requirements.txt") -> pathlib.Path:
        path = pathlib.Path(tempfile.mkdtemp(prefix="helix-req-")) / name
        path.write_text(text)
        return path

    def test_pins_and_comments_are_read(self):
        path = self.write("# a comment\nhttpx==0.28.1\n\nwebsockets == 17.3  # runtime\n")
        self.assertEqual(audit_mod.declared_packages(path),
                         {"httpx": "0.28.1", "websockets": "17.3"})

    def test_include_lines_are_not_packages(self):
        path = self.write("-r requirements.txt\n")
        self.assertEqual(audit_mod.declared_packages(path), {})

    def test_a_missing_file_is_empty_not_an_error(self):
        self.assertEqual(audit_mod.declared_packages(
            pathlib.Path(tempfile.mkdtemp()) / "absent.txt"), {})


class DriftTests(unittest.TestCase):
    def repo(self, requirements: str, files: dict[str, str]):
        root = pathlib.Path(tempfile.mkdtemp(prefix="helix-drift-"))
        (root / "requirements.txt").write_text(requirements)
        for name, text in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        original = audit_mod.REQUIREMENTS
        audit_mod.REQUIREMENTS = root / "requirements.txt"
        self.addCleanup(setattr, audit_mod, "REQUIREMENTS", original)
        return root

    def test_an_import_without_a_pin_is_reported(self):
        root = self.repo("", {"app.py": "import httpx\n"})
        report = audit_mod.drift(root)
        self.assertEqual(report["undeclared"], ["httpx"])
        self.assertFalse(report["ok"])

    def test_a_pin_without_an_import_is_reported(self):
        root = self.repo("httpx==0.28.1\n", {"app.py": "print('no imports')\n"})
        report = audit_mod.drift(root)
        self.assertEqual(report["unused"], ["httpx"])
        self.assertFalse(report["ok"])

    def test_a_matching_pair_is_clean(self):
        root = self.repo("httpx==0.28.1\n", {"app.py": "import httpx\n"})
        report = audit_mod.drift(root)
        self.assertTrue(report["ok"], report)

    def test_module_names_map_to_distribution_names(self):
        root = self.repo("pycryptodome==3.21\n",
                         {"app.py": "from Crypto.Cipher import AES\n"})
        report = audit_mod.drift(root)
        self.assertTrue(report["ok"], report)

    def test_stdlib_and_local_modules_are_not_dependencies(self):
        root = self.repo("", {"app.py": ("import json, asyncio, toolbelt\n"
                                         "from hashlib import sha256\n")})
        self.assertTrue(audit_mod.drift(root)["ok"])

    def test_an_external_path_dependency_is_declared_not_ignored(self):
        root = self.repo("", {"app.py": "import minipae\n"})
        report = audit_mod.drift(root)
        self.assertTrue(report["ok"], report)
        self.assertIn("minipae", audit_mod.EXTERNAL_PATH_DEPS)


class AdvisoryTests(unittest.TestCase):
    def test_an_advisory_names_the_id_and_the_fix(self):
        original = audit_mod.osv_query
        audit_mod.osv_query = lambda package, version: [{
            "id": "GHSA-test-0001", "summary": "stub advisory",
            "affected": [{"ranges": [{"events": [{"introduced": "0"},
                                                 {"fixed": "9.9.9"}]}]}],
        }]
        try:
            report = audit_mod.audit()
        finally:
            audit_mod.osv_query = original
        self.assertFalse(report["ok"])
        advisory = report["advisories"][0]
        self.assertEqual(advisory["id"], "GHSA-test-0001")
        self.assertEqual(advisory["fixed"], ["9.9.9"])

    def test_an_unreachable_osv_does_not_read_as_a_clean_audit(self):
        original = audit_mod.osv_query
        audit_mod.osv_query = lambda package, version: [{
            "id": audit_mod.OSV_UNREACHABLE, "summary": "URLError"}]
        try:
            report = audit_mod.audit()
        finally:
            audit_mod.osv_query = original
        # Not an advisory that fails the build, but not a pass either: the
        # check did not happen, so the report must say so instead of "ok".
        self.assertTrue(report["ok"])
        self.assertFalse(report["verified"])
        self.assertEqual(report["unchecked"], ["httpx", "websockets"])

    def test_a_skipped_check_never_prints_ok_and_exits_three(self):
        stub = {"declared_prod": {}, "declared_dev": {}, "undeclared": [],
                "unused": [], "ok": True, "verified": False, "advisories": [],
                "unchecked": ["httpx"]}
        original = audit_mod.audit
        audit_mod.audit = lambda: dict(stub)
        try:
            with mock.patch("sys.stdout", new=io.StringIO()) as out:
                code = audit_mod.main([])
        finally:
            audit_mod.audit = original
        text = out.getvalue()
        self.assertEqual(code, 3)
        self.assertIn("NOT VERIFIED", text)
        self.assertNotIn("\nok\n", text)


class RepositoryManifestTests(unittest.TestCase):
    def test_the_repo_manifest_matches_its_imports(self):
        report = audit_mod.drift(REPO_ROOT)
        self.assertEqual(report["undeclared"], [])
        self.assertEqual(report["unused"], [])
        self.assertEqual(sorted(report["declared_prod"]), ["httpx", "websockets"])

    def test_there_is_no_dev_dependency_beyond_the_runtime(self):
        report = audit_mod.drift(REPO_ROOT)
        self.assertEqual(report["declared_dev"], {})


if __name__ == "__main__":
    unittest.main()
