#!/usr/bin/env python3
"""AKWI sanitizer offline integration tests.

Runs the actual Bash wrapper in a disposable repository with synthetic reports.
Never uses the workstation's real reports, Docker, databases or services.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(sys.argv.pop(1) if len(sys.argv) > 1 and not sys.argv[1].startswith("-")
              else "scripts/sanitize.sh").resolve()
COMMON = SCRIPT.parent / "lib" / "common.sh"
MODULES = ("os", "hardware", "storage", "network", "application", "database",
           "package", "service", "user", "development", "registry")
SECRET = "PRIVATE_TEST_SECRET_MUST_NEVER_LEAK"
SENSITIVE = (SECRET, "192.168.77.45", "/home/private-owner/project",
             "private-owner@example.invalid", "-----BEGIN PRIVATE KEY-----",
             "https://private-user:private-password@example.invalid/")
FIELDS = {"os": "uptime_seconds", "hardware": "physical_cpu_count", "storage": "physical_disk_count",
          "network": "interface_count", "application": "compose_projects",
          "database": "running_database_containers", "package": "installed_packages",
          "service": "scheduler_marker_locations", "user": "local_account_records",
          "development": "project_candidates", "registry": "project_records"}

def mode(path):
    return stat.S_IMODE(path.stat().st_mode)

def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.chmod(0o700)

def private_file(path, data):
    path.write_bytes(data)
    path.chmod(0o600)

def run_cmd(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, timeout=20, **kw)

class SanitizerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / ".git").mkdir()
        (self.root / "ansible.cfg").touch()
        (self.root / "scripts/lib").mkdir(parents=True)
        shutil.copyfile(COMMON, self.root / "scripts/lib/common.sh")
        self.script = self.root / "scripts/sanitize.sh"
        shutil.copyfile(SCRIPT, self.script)
        self.report_root = self.root / "reports"
        self.discovery = self.report_root / "discovery"
        private_dir(self.report_root)
        private_dir(self.discovery)
        self.output = self.report_root / "sanitized"
        self.bin = self.root / "trapbin"
        self.bin.mkdir()
        for tool in ("sudo", "docker", "mysql", "psql", "systemctl", "apt", "curl", "ssh", "virsh", "restic"):
            path = self.bin / tool
            path.write_text("#!/bin/sh\nprintf '%s\\n' called >> " +
                            str(self.root / "unexpected-command") + "\nexit 99\n")
            path.chmod(0o755)
        self.env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"])
        for module in MODULES:
            self.fixture(module)

    def directory(self, module):
        return (self.report_root if module == "registry" else self.discovery) / module

    def lock(self, module):
        return self.directory(module).parent / ("." + module + ".lock")

    def fixture(self, module, **updates):
        directory = self.directory(module)
        private_dir(directory)
        if module not in ("os", "hardware", "storage"):
            private_file(self.lock(module), b"")
        meta = {"module": "project-registry" if module == "registry" else module + "-discovery",
                "version": "0.3.0", "generated_at": SECRET, "hostname": SENSITIVE[2]}
        if module not in ("os", "hardware", "storage"):
            meta["schema_version"] = 1
        summary = {FIELDS[module]: 2, "partial_collection": False, SECRET: SENSITIVE[1],
                   "unexpected_count": 31337, "username": SENSITIVE[3]}
        if module == "service":
            summary["system"] = {"running_services": 3, SECRET: SECRET}
            summary["user"] = {"unit_records": 1}
            summary["user_manager_observed"] = True
        if module in ("database", "application"):
            summary["docker_engines" if module == "database" else "database_hints"] = {
                "mysql": 1, "postgresql": 1, SECRET: 99}
        if module == "registry":
            summary["input_review_required"] = True
        data = {"metadata": meta, "summary": summary,
                "collection_status": {"local": "ok", SECRET: "not_requested: " + SECRET},
                "security_findings" if module == "network" else "findings": [
                    {"message": SECRET, "private": SENSITIVE[1]}],
                "raw": list(SENSITIVE), "credentials": {"password": SECRET}}
        data.update(updates)
        self.write(module, json.dumps(data).encode())

    def write(self, module, payload):
        d = self.directory(module)
        private_file(d / (module + ".json"), payload)
        private_file(d / (module + ".txt"), ("\n".join(SENSITIVE) + "\n").encode())
        self.rehash(module)

    def rehash(self, module):
        d = self.directory(module)
        lines = []
        for ext in ("json", "txt"):
            name = module + "." + ext
            lines.append(hashlib.sha256((d / name).read_bytes()).hexdigest() + "  " + name + "\n")
        private_file(d / "SHA256SUMS", "".join(lines).encode())

    def invoke(self, *args, ok=True):
        result = run_cmd(["bash", str(self.script), *args], cwd=self.root, env=self.env)
        self.assertEqual(result.returncode == 0, ok, result.stdout + result.stderr)
        self.assertFalse((self.root / "unexpected-command").exists())
        for secret in SENSITIVE:
            self.assertNotIn(secret, result.stdout + result.stderr)
        return result

    def snapshots(self):
        return sorted(p for p in self.output.glob("*") if p.is_dir() and not p.name.startswith("."))

    def read_snapshot(self, path):
        return json.loads((path / "sanitized.json").read_text())

    def originals(self):
        paths = [p for p in self.report_root.rglob("*")
                 if p.is_file() and self.output not in p.parents]
        return {str(p): (p.read_bytes(), mode(p), p.stat().st_mtime_ns) for p in paths}

    def test_complete_private_export_and_no_source_changes(self):
        before = self.originals()
        self.invoke()
        self.assertEqual(before, self.originals())
        self.assertEqual(len(self.snapshots()), 1)
        p = self.snapshots()[0]
        data = self.read_snapshot(p)
        self.assertEqual(data["summary"]["verified_modules"], 11)
        self.assertEqual(data["summary"]["selected_modules"], 11)
        self.assertFalse(data["metadata"]["publication_approved"])
        self.assertEqual(data["reports"]["storage"]["summary_metrics"]["physical_disk_count"], 2)
        self.assertEqual(data["reports"]["service"]["summary_metrics"]["system"], {"running_services": 3})
        self.assertEqual(data["reports"]["database"]["summary_metrics"]["docker_engines"], {"mysql": 1, "postgresql": 1})
        self.assertEqual(data["reports"]["network"]["finding_records"], 1)
        for m in MODULES:
            self.assertEqual(data["reports"][m]["collection_outcomes"],
                             {"ok": 1, "not_requested": 1, "other_or_unknown": 0})
        self.assertEqual(mode(self.output), 0o700)
        self.assertEqual(mode(p), 0o700)
        self.assertEqual({q.name for q in p.iterdir()}, {"sanitized.json", "sanitized.txt", "SHA256SUMS"})
        for q in p.iterdir():
            self.assertEqual(mode(q), 0o600)
            text = q.read_text()
            for secret in SENSITIVE:
                self.assertNotIn(secret, text)
            self.assertNotIn("unexpected_count", text)
        check = run_cmd(["sha256sum", "--check", "--strict", "SHA256SUMS"], cwd=p)
        self.assertEqual(check.returncode, 0, check.stderr)

    def test_explicit_subset_and_new_snapshots(self):
        shutil.rmtree(self.directory("network"))
        self.invoke("--module", "database", "--module", "database")
        first = self.snapshots()[0]
        original = (first / "sanitized.json").read_bytes()
        self.invoke("--module", "database")
        self.assertEqual(len(self.snapshots()), 2)
        self.assertEqual((first / "sanitized.json").read_bytes(), original)
        self.assertEqual(self.read_snapshot(first)["summary"]["unselected_modules"], 10)
        self.invoke(ok=False)
        self.assertEqual(len(self.snapshots()), 2)

    def test_corrupt_json_or_txt_preserves_previous(self):
        self.invoke("--module", "network")
        previous = self.snapshots()[0]
        original = (previous / "sanitized.json").read_bytes()
        for ext in ("json", "txt"):
            with self.subTest(ext=ext):
                self.fixture("network")
                with (self.directory("network") / ("network." + ext)).open("ab") as f:
                    f.write(b"corruption")
                self.invoke("--module", "network", ok=False)
                self.assertEqual(self.snapshots(), [previous])
                self.assertEqual((previous / "sanitized.json").read_bytes(), original)

    def test_manifest_path_traversal_duplicate_or_missing(self):
        for variant in ("traversal", "duplicate", "missing"):
            with self.subTest(variant=variant):
                self.fixture("database")
                f = self.directory("database") / "SHA256SUMS"
                lines = f.read_text().splitlines(keepends=True)
                if variant == "traversal":
                    lines[0] = "0" * 64 + "  ../../" + SECRET + "\n"
                elif variant == "duplicate":
                    lines.append(lines[0])
                else:
                    lines.pop()
                private_file(f, "".join(lines).encode())
                self.invoke("--module", "database", ok=False)
                self.assertEqual(self.snapshots(), [])

    def test_unknown_schema_invalid_json_duplicate_keys_and_types(self):
        bad = [
            b"{not json",
            b'{"metadata":{},"metadata":{}}',
            b'{"metadata":{},"summary":{"x":NaN}}',
            b'{"metadata":{},"summary":{"x":1e999}}',
            json.dumps({"metadata": {"module": "database-discovery", "version": "0.3.0",
                                     "schema_version": 2}, "summary": {}}).encode(),
            json.dumps({"metadata": {"module": "network-discovery", "version": "0.3.0",
                                     "schema_version": 1}, "summary": {}}).encode(),
        ]
        for payload in bad:
            self.write("database", payload)
            self.invoke("--module", "database", ok=False)
        for value in (SECRET, True, -1, 2**60, {"value": SECRET}):
            self.fixture("database", summary={"running_database_containers": value})
            self.invoke("--module", "database", ok=False)
        self.assertEqual(self.snapshots(), [])

    def test_legacy_missing_summary_and_partial_unknown(self):
        self.fixture("os", summary={}, collection_status=None)
        self.fixture("hardware", summary={"physical_cpu_count": 2},
                     collection_status={"restricted": SECRET})
        self.invoke("--module", "os", "--module", "hardware")
        data = self.read_snapshot(self.snapshots()[0])
        self.assertEqual(data["reports"]["os"]["summary_metrics"], {})
        self.assertIsNone(data["reports"]["os"]["partial_collection"])
        self.assertTrue(data["reports"]["hardware"]["partial_collection"])
        self.assertEqual(data["summary"]["unknown_completeness_modules"], 1)
        self.assertEqual(data["summary"]["partial_modules"], 1)

    def test_lock_conflict_and_missing_lock(self):
        with self.lock("development").open("r+b") as f:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.invoke("--module", "development", ok=False)
        self.lock("development").unlink()
        self.invoke("--module", "development", ok=False)
        self.assertEqual(self.snapshots(), [])

    def test_permissions_symlink_hardlink_and_unsafe_output(self):
        path = self.directory("user") / "user.json"
        path.chmod(0o644)
        self.invoke("--module", "user", ok=False)
        self.assertEqual(mode(path), 0o644)
        path.chmod(0o600)
        original = self.root / "original.json"
        path.rename(original)
        path.symlink_to(original)
        self.invoke("--module", "user", ok=False)
        path.unlink()
        os.link(original, path)
        self.invoke("--module", "user", ok=False)
        path.unlink()
        original.rename(path)
        foreign = self.root / "foreign"
        private_dir(foreign)
        self.output.symlink_to(foreign, target_is_directory=True)
        self.invoke("--module", "user", ok=False)
        self.assertEqual(list(foreign.iterdir()), [])

    def test_help_and_invalid_module(self):
        self.invoke("--help")
        self.invoke("--module", "unknown", ok=False)
        self.invoke("--module", "../../" + SECRET, ok=False)
        self.assertEqual(self.snapshots(), [])

if __name__ == "__main__":
    if not SCRIPT.is_file() or not COMMON.is_file():
        sys.exit("Run with scripts/sanitize.sh beside scripts/lib/common.sh")
    unittest.main(verbosity=2)
