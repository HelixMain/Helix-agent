"""Backup / verified-restore / tri-state health (MASTER section 14).

    PYTHONPATH=/workspace/agent-mesh-suite/minipae python3 -m unittest \
        tests.test_state_backup -v

Round trip, member + manifest tamper, excluded-member and non-empty
target refusals, health exit codes, and previous-head state loading at
HEAD in a fresh process.
"""
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

try:
    import minipae
except ImportError:
    minipae = None

state_backup = runtime = tool_history = None
_import_error = None
if minipae is not None:
    _bootstrap = tempfile.mkdtemp(prefix="helix-backup-boot-")
    os.environ.setdefault("HELIX_LOG_PATH",
                          str(pathlib.Path(_bootstrap) / "helix-agent.log"))
    try:
        import helix_runtime as _runtime
        import state_backup as _backup
        import tool_history as _th
        runtime, state_backup, tool_history = _runtime, _backup, _th
    except Exception as exc:  # pragma: no cover
        _import_error = exc

requires = unittest.skipUnless(
    state_backup is not None, "runtime unavailable: %s" % (_import_error,))


def _minipae_path():
    for cand in [pathlib.Path("/workspace/agent-mesh-suite/minipae"),
                 REPO_ROOT.parent / "minipae", REPO_ROOT.parent]:
        if (cand / "minipae.py").exists():
            return str(cand)
    return str(REPO_ROOT.parent)


def write_archive(path, members, manifest_mut=None, drop_members=()):
    entries = [{"name": n, "sha256": hashlib.sha256(d).hexdigest(), "size": len(d)}
               for n, d in sorted(members.items())]
    digest = hashlib.sha256()
    for e in entries:
        digest.update(("%s\0%s\0%d\n" % (e["name"], e["sha256"], e["size"])).encode())
    manifest = {"schema": state_backup.SCHEMA, "version": state_backup.VERSION,
                "created_at": "2026-01-01T00:00:00+00:00", "members": entries,
                "excluded_names": list(state_backup.EXCLUDED_NAMES),
                "archive_digest": digest.hexdigest()}
    if manifest_mut:
        manifest_mut(manifest)
    payload = {state_backup.MANIFEST_NAME:
               json.dumps(manifest, indent=2, sort_keys=True).encode()}
    payload.update(members)
    with tarfile.open(path, "w:gz") as tar:
        for name in sorted(payload):
            if name in drop_members:
                continue
            info = tarfile.TarInfo(name)
            info.size = len(payload[name])
            info.mtime = 0
            info.mode = 0o600
            tar.addfile(info, io.BytesIO(payload[name]))
    return manifest


@requires
class StateBackupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="helix-backup-"))
        self.state = self.tmp / "state"
        self.state.mkdir(parents=True)
        now = time.time()
        self.dedup_digest = hashlib.sha256(b"event-1").hexdigest()
        (self.state / "dedup.json").write_text(
            json.dumps({self.dedup_digest: now}))
        hist = [
            {"conversation": "conv-1", "role": "user", "content": "hello", "seq": 1, "ts": now - 2},
            {"conversation": "conv-1", "role": "assistant", "content": "hi there", "seq": 2, "ts": now - 1},
        ]
        (self.state / "history.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in hist))
        (self.state / "lifecycle.jsonl").write_text(json.dumps(
            {"ts": now, "event": "started", "agent": "abc"}) + "\n")
        (self.state / "receipts.jsonl").write_text(json.dumps(
            {"v": 1, "receipt": "task", "decision": "completed"}) + "\n")
        tools = {"v": 1, "allow": ["echo"],
                 "tools": {"echo": {"kind": "builtin", "description": "echo",
                                    "parameters": {"type": "object", "properties": {}}}},
                 "skills": [{"name": "greeter", "description": "d", "tools": ["echo"]}],
                 "automation_owner": "owner-1",
                 "automations": [{"name": "ping",
                                  "trigger": {"kind": "interval", "every_seconds": 30},
                                  "action": {"tool": "echo",
                                             "args": {"ref": "vault:echo-token"}}}]}
        (self.state / "tools.json").write_text(json.dumps(tools))
        th_dir = self.state / "tool-history"
        th_dir.mkdir()
        (th_dir / "task-1.jsonl").write_text(json.dumps(
            {"v": 1, "receipt": "tool_call", "task_id": "task-1", "tool": "echo",
             "decision": "granted", "reason": "ok"}) + "\n")
        # Excluded-by-name bait sitting in the same directory.
        (self.state / "nsec-backup.txt").write_text("NSECSECRETVALUE")
        (self.state / "registry.json").write_text(
            json.dumps({"credential_ref": "env:HELIX_TEST_KEY", "api_key": "PROVIDERKEYVALUE"}))
        (self.state / "approvals.json").write_text(json.dumps({"tok": "SECRETTOKEN"}))
        sess = self.state / "sessions"
        sess.mkdir()
        (sess / "s1.json").write_text(json.dumps({"turn": "DECRYPTEDBODY"}))
        self.archive = self.tmp / "backup.tar.gz"
        self.env = mock.patch.dict(os.environ, {
            "HELIX_STATE_DIR": str(self.state),
            "HELIX_DEDUP_PATH": str(self.state / "dedup.json"),
            "HELIX_TOOLS_CONFIG": str(self.state / "tools.json"),
            "HELIX_LOG_PATH": str(self.tmp / "helix-agent.log"),
        }, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def members_of(self, archive):
        out = {}
        with tarfile.open(archive, "r:gz") as tar:
            for info in tar.getmembers():
                out[info.name] = tar.extractfile(info).read()
        return out

    def test_round_trip_and_excluded_never_enter(self):
        created = state_backup.create(self.archive, clock=lambda: 1700000000.0)
        self.assertEqual(created["schema"], "helix-agent-state-backup")
        self.assertEqual(created["version"], 1)
        members = self.members_of(self.archive)
        self.assertEqual(set(members) - {"manifest.json"}, {
            "dedup.json", "history.jsonl", "lifecycle.jsonl",
            "receipts.jsonl", "tools.json", "tool-history/task-1.jsonl"})
        blob = b"".join(members.values())
        for bait in (b"NSECSECRETVALUE", b"PROVIDERKEYVALUE",
                     b"SECRETTOKEN", b"DECRYPTEDBODY"):
            self.assertNotIn(bait, blob)
        manifest = json.loads(members["manifest.json"])
        self.assertIn("created_at", manifest)
        self.assertIn("*.nsec", manifest["excluded_names"])
        self.assertIn("approvals.json", manifest["excluded_names"])
        # Restore to an empty target: bytes identical, modes owner-only.
        target = self.tmp / "restored"
        out = state_backup.restore(self.archive, target)
        self.assertEqual(out["archive_digest"], created["archive_digest"])
        for name in members:
            if name == "manifest.json":
                continue
            self.assertEqual((target / name).read_bytes(), members[name], name)
            self.assertEqual((target / name).stat().st_mode & 0o077, 0, name)

    def test_member_tamper_refused_and_nothing_written(self):
        state_backup.create(self.archive)
        members = self.members_of(self.archive)
        members["receipts.jsonl"] += b"tamper"
        bad = self.tmp / "tampered.tar.gz"
        manifest = json.loads(members.pop("manifest.json"))
        # Rebuild with the ORIGINAL manifest: member hash must mismatch.
        payload = {"manifest.json": json.dumps(manifest).encode()}
        payload.update(members)
        with tarfile.open(bad, "w:gz") as tar:
            for name in sorted(payload):
                info = tarfile.TarInfo(name)
                info.size = len(payload[name])
                tar.addfile(info, io.BytesIO(payload[name]))
        target = self.tmp / "out"
        with self.assertRaises(state_backup.BackupError) as caught:
            state_backup.restore(bad, target)
        self.assertEqual(caught.exception.code, "backup-hash-mismatch")
        self.assertFalse(target.exists() and any(target.iterdir()))

    def test_manifest_tamper_and_corrupt_and_wrong_schema(self):
        good = {"dedup.json": b"{}", "receipts.jsonl": b"{}\n"}
        # Tampered archive_digest in the manifest.
        bad_digest = self.tmp / "baddigest.tar.gz"
        write_archive(bad_digest, good,
                      manifest_mut=lambda m: m.update(archive_digest="0" * 64))
        with self.assertRaises(state_backup.BackupError) as caught:
            state_backup.verify(bad_digest)
        self.assertEqual(caught.exception.code, "backup-hash-mismatch")
        # Tampered member hash.
        bad_hash = self.tmp / "badhash.tar.gz"
        def mut(m):
            m["members"][0]["sha256"] = "0" * 64
        write_archive(bad_hash, good, manifest_mut=mut)
        with self.assertRaises(state_backup.BackupError) as caught:
            state_backup.verify(bad_hash)
        self.assertEqual(caught.exception.code, "backup-hash-mismatch")
        # Wrong schema/version.
        bad_schema = self.tmp / "badschema.tar.gz"
        write_archive(bad_schema, good, manifest_mut=lambda m: m.update(version=99))
        with self.assertRaises(state_backup.BackupError) as caught:
            state_backup.verify(bad_schema)
        self.assertEqual(caught.exception.code, "backup-schema-version")
        # Corrupt file + missing manifest.
        corrupt = self.tmp / "corrupt.tar.gz"
        corrupt.write_bytes(b"not a tarball at all")
        with self.assertRaises(state_backup.BackupError) as caught:
            state_backup.verify(corrupt)
        self.assertEqual(caught.exception.code, "backup-corrupt")
        no_manifest = self.tmp / "nomanifest.tar.gz"
        write_archive(no_manifest, good, drop_members=("manifest.json",))
        with self.assertRaises(state_backup.BackupError) as caught:
            state_backup.verify(no_manifest)
        self.assertEqual(caught.exception.code, "backup-manifest-missing")
        # Manifest lists a member the archive does not contain.
        missing_member = self.tmp / "missingmember.tar.gz"
        write_archive(missing_member, good, drop_members=("receipts.jsonl",))
        with self.assertRaises(state_backup.BackupError) as caught:
            state_backup.verify(missing_member)
        self.assertEqual(caught.exception.code, "backup-member-missing")

    def test_excluded_member_refused(self):
        for name in ("sessions/s1.json", "nsec-backup.txt", "registry.json"):
            arch = self.tmp / ("excluded-%s.tar.gz" % name.replace("/", "_"))
            write_archive(arch, {name: b"bait", "dedup.json": b"{}"})
            target = self.tmp / ("out-%s" % name.replace("/", "_"))
            with self.assertRaises(state_backup.BackupError) as caught:
                state_backup.restore(arch, target)
            self.assertEqual(caught.exception.code, "backup-excluded-member", name)
            self.assertFalse(target.exists() and any(target.iterdir()), name)

    def test_nonempty_target_refused_then_overwrite_keeps_unrelated(self):
        state_backup.create(self.archive)
        target = self.tmp / "restored"
        target.mkdir()
        keep = target / "keep.txt"
        keep.write_text("mine")
        with self.assertRaises(state_backup.BackupError) as caught:
            state_backup.restore(self.archive, target)
        self.assertEqual(caught.exception.code, "backup-target-nonempty")
        self.assertEqual(keep.read_text(), "mine")
        self.assertFalse((target / "dedup.json").exists())
        out = state_backup.restore(self.archive, target, overwrite=True)
        self.assertTrue((target / "dedup.json").exists())
        self.assertEqual(keep.read_text(), "mine")
        self.assertEqual(out["overwritten"], [])

    def test_health_tri_state_and_exit_codes(self):
        skip = state_backup.health(None)
        self.assertEqual((skip["status"], state_backup.exit_code(skip)), ("skip", 2))
        state_backup.create(self.archive)
        ok = state_backup.health(self.archive)
        self.assertEqual((ok["status"], state_backup.exit_code(ok)), ("ok", 0))
        self.assertEqual(len(ok["summary"].splitlines()), 1)
        # Corrupt the archive bytes: fail, and the digest is re-derived
        # from content, so a flipped byte cannot pass on manifest trust.
        raw = bytearray(self.archive.read_bytes())
        raw[len(raw) // 2] ^= 0xFF
        bad = self.tmp / "flip.tar.gz"
        bad.write_bytes(bytes(raw))
        fail = state_backup.health(bad)
        self.assertEqual((fail["status"], state_backup.exit_code(fail)), ("fail", 1))
        missing = state_backup.health(self.tmp / "nope.tar.gz")
        self.assertEqual(missing["status"], "fail")
        self.assertEqual(missing["code"], "backup-missing")

    def test_empty_and_inline_secret_refusals(self):
        with self.assertRaises(state_backup.BackupError) as caught:
            state_backup.create(self.tmp / "empty.tar.gz", sources={})
        self.assertEqual(caught.exception.code, "backup-empty")
        tools = self.state / "tools.json"
        tools.write_text(json.dumps({"allow": [], "x": {"token": "inlinetokenvalue"}}))
        with self.assertRaises(state_backup.BackupError) as caught:
            state_backup.create(self.tmp / "bad.tar.gz")
        self.assertEqual(caught.exception.code, "backup-secret-inline")

    def test_previous_head_state_loads_at_head_after_restore(self):
        # Files above are previous-head format (seq journal, hashed dedup,
        # v1 tool-history). Restore, then read them with HEAD readers.
        state_backup.create(self.archive)
        target = self.tmp / "restored"
        state_backup.restore(self.archive, target)
        turns = runtime.history_turns("conv-1", path=target / "history.jsonl")
        self.assertEqual([t["content"] for t in turns], ["hello", "hi there"])
        records = tool_history.read("task-1", path=target / "tool-history" / "task-1.jsonl")
        self.assertEqual([(r["tool"], r["decision"]) for r in records],
                         [("echo", "granted")])
        lifecycle_lines = [json.loads(l) for l in
                           (target / "lifecycle.jsonl").read_text().splitlines() if l.strip()]
        self.assertEqual(lifecycle_lines[0]["event"], "started")
        # Fresh process at HEAD: dedup store reloaded, replay refused.
        if minipae is None:
            self.skipTest("minipae unavailable")
        child_env = dict(os.environ)
        child_env.update({
            "PYTHONPATH": _minipae_path(),
            "HELIX_REPO": str(REPO_ROOT),
            "HELIX_DEDUP_PATH": str(target / "dedup.json"),
            "HELIX_STATE_DIR": str(target),
            "HELIX_LOG_PATH": str(self.tmp / "child.log"),
            "HELIX_NSEC_HEX": (1).to_bytes(32, "big").hex(),
            "HELIX_PUBKEY_HEX": minipae.pubkey_from_secret(1).hex(),
            "HELIX_CARD": "",
        })
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import agent;"
                "print(agent._is_duplicate_event('event-1'))")
        proc = subprocess.run([sys.executable, "-c", code, str(REPO_ROOT)],
                              env=child_env, cwd=str(REPO_ROOT),
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertIn("True", proc.stdout)

    def test_cli_health_exit_codes(self):
        # Importing agent reads the provider registry; keep the bait
        # registry.json (inline key) out of that path for this import.
        with mock.patch.dict(os.environ,
                             {"HELIX_CONFIG": str(self.tmp / "no-registry.json")}):
            import agent
        self.assertEqual(agent.run_backup_cli(["--backup", "health"]), 2)
        state_backup.create(self.archive)
        self.assertEqual(agent.run_backup_cli(
            ["--backup", "health", str(self.archive)]), 0)
        self.assertEqual(agent.run_backup_cli(
            ["--backup", "create"]), 64)


if __name__ == "__main__":
    unittest.main()
