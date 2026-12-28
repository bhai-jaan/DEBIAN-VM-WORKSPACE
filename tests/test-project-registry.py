#!/usr/bin/env python3
"""Isolated integration tests for AKWI registry; no live application interaction."""
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(sys.argv.pop(1) if len(sys.argv) > 1 else
              "scripts/project-registry.sh").resolve()
COMMON = SCRIPT.parent / "lib" / "common.sh"
SECRET = "PRIVATE_FIXTURE_VALUE"

def candidate(path, parent=None, tech="docker-compose"):
    return {"path": path, "name": Path(path).name,
            "parent_candidate": parent, "technologies": [tech],
            "manifest_names": ["compose.yml"] if tech == "docker-compose" else ["package.json"]}

def report(module, **kwargs):
    return {"metadata": {"module": module + "-discovery", "version": "0.3.0",
                         "schema_version": 1, "generated_at": dt.datetime.now(dt.timezone.utc).isoformat()},
            "summary": {"partial_collection": False},
            "collection_status": {"fixture": "ok"}, **kwargs}

class RegistryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.discovery = self.root / "reports" / "discovery"
        (self.root / ".git").mkdir()
        (self.root / "ansible.cfg").touch()
        (self.root / "scripts" / "lib").mkdir(parents=True)
        self.script = self.root / "scripts" / SCRIPT.name
        shutil.copyfile(SCRIPT, self.script)
        shutil.copyfile(COMMON, self.root / "scripts/lib/common.sh")
        self.output = self.root / "reports/registry"
        self.app = report("application", filesystem_candidates=[
            candidate("/projects/alpha"), candidate("/projects/alpha/backend", "/projects/alpha", "nodejs"),
            candidate("/moved/beta"), candidate("/archive/beta"), candidate("/new/gamma"),
        ], compose_projects=[
            {"name": "alpha", "working_directory": "/projects/alpha", "containers": [
                {"name": "alpha-db", "image": "postgres:16", "state": "running",
                 "service": "db", "environment": SECRET}]},
            {"name": "beta", "working_directory": "/old/beta", "containers": [
                {"name": "beta-db", "image": "mysql:8.4", "state": "running", "service": "mysql"}]},
        ], standalone_containers=[{"name": "hello", "state": "exited", "image": "hello-world"}])
        self.db = report("database", docker_databases=[
            {"name": "alpha-db", "image": "postgres:16", "state": "running",
             "service": "db", "project": "alpha", "engine": "postgresql",
             "mounts": [{"Type": "volume", "Name": "alpha_data", "Source": "/data",
                         "Destination": "/var/lib/postgresql/data", "RW": True, "secret": SECRET}],
             "backup_tools": {"pg_dump": {"status": "ok", "version": "16.5", "raw": SECRET}},
             "environment": SECRET},
            {"name": "beta-db", "image": "mysql:8.4", "state": "running",
             "project": "beta", "service": "mysql", "engine": "mysql"},
            {"name": "orphan-db", "engine": "redis", "project": "unknown"},
        ], native_services=[{"engine": "mariadb", "unit": "mariadb.service",
                             "active": "active", "unit_file_state": "enabled"},
                            {"engine": "mysql", "unit": "mysql.service", "unit_file_state": "alias"}],
          sqlite_candidates=[{"path": "/projects/alpha/backend/local.db", "size_bytes": 123},
                             {"path": "/unknown/local.db", "size_bytes": 56}])
        self.write_inputs()
        # External service commands fail visibly if accidentally invoked.
        self.guard = self.root / "bin"
        self.guard.mkdir()
        for cmd in ("docker", "mysql", "psql", "systemctl", "sudo", "restic"):
            guard = self.guard / cmd
            guard.write_text("#!/bin/sh\ntouch " + str(self.root / "unexpected-command") + "\nexit 98\n")
            guard.chmod(0o700)

    def write_inputs(self):
        for module, data in (("application", self.app), ("database", self.db)):
            folder = self.discovery / module
            folder.mkdir(parents=True, exist_ok=True)
            (self.discovery / ("." + module + ".lock")).touch()
            (folder / (module + ".json")).write_text(json.dumps(data), encoding="utf-8")
            (folder / (module + ".txt")).write_text("Fixture report\n", encoding="utf-8")
            lines = []
            for suffix in ("json", "txt"):
                name = module + "." + suffix
                lines.append(hashlib.sha256((folder / name).read_bytes()).hexdigest() + "  " + name)
            (folder / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="ascii")

    def execute(self, success=True):
        original = {p: p.read_bytes() for p in self.discovery.glob("*/*") if p.is_file()}
        env = {**os.environ, "PATH": str(self.guard) + os.pathsep + os.environ["PATH"]}
        proc = subprocess.run(["bash", str(self.script)], cwd=self.root, env=env,
                              capture_output=True, text=True, timeout=20)
        self.assertEqual(proc.returncode == 0, success, proc.stdout + proc.stderr)
        self.assertFalse((self.root / "unexpected-command").exists())
        self.assertTrue(all(p.read_bytes() == raw for p, raw in original.items()))
        if success:
            return json.loads((self.output / "registry.json").read_text(encoding="utf-8"))
        return proc

    def test_associations_and_private_reports(self):
        data = self.execute()
        summary = data["summary"]
        self.assertEqual(summary["associated_docker_databases"], 2)
        self.assertEqual(summary["unassigned_docker_databases"], 1)
        self.assertEqual(summary["filesystem_only_candidates"], 3)
        self.assertEqual(summary["active_native_non_alias_units"], 1)
        alpha = next(p for p in data["projects"] if p["name"] == "alpha")
        beta = next(p for p in data["projects"] if p["kind"] == "compose" and p["name"] == "beta")
        self.assertEqual(alpha["source_status"], "observed_path_match")
        self.assertEqual(len(alpha["components"]), 1)
        self.assertEqual(len(alpha["sqlite_candidates"]), 1)
        self.assertEqual(alpha["databases"][0]["mounts"][0]["Name"], "alpha_data")
        self.assertEqual(beta["source_status"], "ambiguous_relocation")
        self.assertEqual(len(beta["possible_source_paths"]), 2)
        self.assertFalse(any(p["management_enabled"] or p["source_approved"] for p in data["projects"]))
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o700)
        for path in self.output.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(SECRET, path.read_text(encoding="utf-8"))
        subprocess.run(["sha256sum", "--check", "--strict", "SHA256SUMS"],
                       cwd=self.output, check=True, capture_output=True)
        self.assertEqual([p["id"] for p in data["projects"]],
                         [p["id"] for p in self.execute()["projects"]])

    def test_unique_relocation_and_metadata_mismatch(self):
        self.app["filesystem_candidates"].pop(3)
        self.db["docker_databases"][0]["image"] = "postgres:17"
        self.write_inputs()
        data = self.execute()
        beta = next(p for p in data["projects"] if p["kind"] == "compose" and p["name"] == "beta")
        self.assertEqual(beta["source_status"], "possible_relocation")
        self.assertIsNone(beta["source_candidate"])
        self.assertEqual(data["summary"]["unassigned_docker_databases"], 2)

    def test_corruption_preserves_previous_registry(self):
        self.execute()
        previous = (self.output / "registry.json").read_bytes()
        with (self.discovery / "database/database.json").open("a") as handle:
            handle.write(" ")
        self.execute(success=False)
        self.assertEqual((self.output / "registry.json").read_bytes(), previous)

    def test_partial_stale_and_skew(self):
        self.app["summary"]["partial_collection"] = True
        self.app["metadata"]["generated_at"] = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=2)).isoformat()
        self.write_inputs()
        data = self.execute()
        self.assertTrue(data["summary"]["input_review_required"])
        self.assertTrue(data["input_reports"]["application"]["stale"])
        self.assertTrue(data["input_reports"]["application"]["partial"])
        self.assertIn("INPUT_TIME_SKEW", [f["code"] for f in data["findings"]])

    def test_unsupported_schema(self):
        self.db["metadata"]["schema_version"] = 99
        self.write_inputs()
        self.execute(success=False)
        self.assertFalse((self.output / "registry.json").exists())

    def test_lock_contention(self):
        with (self.discovery / ".application.lock").open("r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.execute(success=False)
        self.assertFalse((self.output / "registry.json").exists())

if __name__ == "__main__":
    unittest.main(verbosity=2)
