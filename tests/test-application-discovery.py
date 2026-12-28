#!/usr/bin/env python3
"""AKWI v0.3.0 — offline application discovery regression tests."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(sys.argv.pop(1) if len(sys.argv) > 1
              else "scripts/application-discovery.sh").resolve()
SOURCE = SCRIPT.read_text(encoding="utf-8")
COLLECTOR = SOURCE.split("<<'PYTHON'\n", 1)[1].split("\nPYTHON\n", 1)[0]
CODE = compile(COLLECTOR, str(SCRIPT), "exec")
SECRET = "TEST_SECRET_MUST_NOT_APPEAR"
REAL_EXISTS = Path.exists


class ApplicationDiscoveryTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / "projects"
        self.root.mkdir()
        self.out = self.base / "out"
        self.out.mkdir()
        self.akwi = self.root / "akwi"
        self.akwi.mkdir()

    def manifest(self, relative):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(SECRET, encoding="utf-8")
        return path.parent

    def container(self, name, project, path, image, state="running"):
        return {
            "name": name, "state": state, "image": image,
            "project": project, "service": name,
            "working_dir": str(path) if path else "",
            "config_files": str(path / "compose.yaml") if path else "",
            "environment": SECRET,
        }

    def collect(self, rows=(), mode="ok", depth=4, roots=None):
        stdout = "\n".join(json.dumps(row) for row in rows)
        if mode == "invalid":
            stdout += "\nnot-json"

        def docker_socket_exists(path):
            if str(path) == "/var/run/docker.sock":
                return mode != "missing"
            return REAL_EXISTS(path)

        def fake_run(args, **kwargs):
            self.assertEqual(args[:6], [
                "/mock/docker", "--host", "unix:///var/run/docker.sock",
                "ps", "--all", "--format"
            ])
            self.assertEqual(kwargs["timeout"], 2)
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertNotIn("DOCKER_HOST", kwargs["env"])
            self.assertNotIn("DOCKER_CONTEXT", kwargs["env"])
            if mode == "timeout":
                raise subprocess.TimeoutExpired(args, 2)
            return subprocess.CompletedProcess(
                args, 1 if mode == "failed" else 0, stdout, SECRET
            )

        argv = [
            str(SCRIPT), str(self.out), "0.3.0",
            str(self.akwi), str(depth), "2",
            *map(str, roots if roots is not None else [self.root])
        ]
        with patch.object(sys, "argv", argv), \
             patch.object(shutil, "which", return_value=None if mode == "missing" else "/mock/docker"), \
             patch.object(Path, "exists", docker_socket_exists), \
             patch.object(subprocess, "run", side_effect=fake_run) as mock_run, \
             patch.dict(os.environ, {"DOCKER_HOST": "tcp://example.invalid:2375",
                                     "DOCKER_CONTEXT": "remote"}):
            exec(CODE, {"__name__": "__main__"})
            if mode == "missing":
                mock_run.assert_not_called()

        raw = (self.out / "application.json").read_text(encoding="utf-8")
        txt = (self.out / "application.txt").read_text(encoding="utf-8")
        self.assertNotIn(SECRET, raw + txt)
        self.assertIn("APPLICATION DISCOVERY REPORT", txt)
        return json.loads(raw)

    def test_filesystem_exclusions_and_nested_components(self):
        app = self.manifest("alpha/compose.yaml")
        frontend = self.manifest("alpha/frontend/package.json")
        self.manifest("alpha/node_modules/pkg/package.json")
        self.manifest("alpha/.venv/pyproject.toml")
        self.manifest("akwi/package.json")
        self.manifest("backups/old/compose.yaml")
        self.manifest("beta/pyproject.toml")
        self.manifest("alpha/.env")
        (self.root / "linked-beta").symlink_to(self.root / "beta",
                                              target_is_directory=True)
        data = self.collect()
        candidates = {p["path"]: p for p in data["filesystem_candidates"]}
        self.assertEqual(data["summary"]["filesystem_candidates"], 3)
        self.assertEqual(data["summary"]["top_level_candidates"], 2)
        self.assertEqual(candidates[str(frontend)]["parent_candidate"], str(app))
        self.assertEqual(candidates[str(app)]["technologies"], ["docker-compose"])
        self.assertFalse(data["summary"]["partial_collection"])

    def test_compose_grouping_and_database_hints(self):
        app = self.manifest("alpha/compose.yaml")
        rows = [
            self.container("web", "alpha", app, "nginx:latest"),
            self.container("db", "alpha", app, "postgres:16", "exited"),
            self.container("cache", "", None, "redis:7"),
        ]
        data = self.collect(rows)
        summary = data["summary"]
        self.assertEqual(summary["compose_projects"], 1)
        self.assertEqual(summary["compose_containers"], 2)
        self.assertEqual(summary["standalone_containers"], 1)
        self.assertEqual(summary["running_containers"], 2)
        self.assertEqual(summary["database_hints"], {"postgresql": 1, "redis": 1})
        self.assertEqual(data["compose_projects"][0]["database_hints"], ["postgresql"])
        self.assertEqual(data["filesystem_candidates"][0]["observed_compose_projects"], ["alpha"])

    def test_runtime_source_mismatch_and_backup_copy(self):
        copy = self.manifest("institute_backup/compose.yaml")
        missing = self.root / "institute"
        rows = [self.container("db", "institute", missing, "mysql:8.4")]
        data = self.collect(rows)
        self.assertEqual(data["summary"]["compose_projects"], 1)
        self.assertEqual(data["compose_projects"][0]["working_directory"], str(missing))
        self.assertEqual(data["filesystem_candidates"][0]["path"], str(copy))
        self.assertEqual(data["filesystem_candidates"][0]["observed_compose_projects"], [])
        self.assertFalse(missing.exists())

    def test_depth_and_multiple_roots(self):
        self.manifest("alpha/compose.yaml")
        self.manifest("alpha/frontend/package.json")
        outside = self.base / "extra"
        outside.mkdir()
        (outside / "go.mod").touch()
        data = self.collect(depth=1, roots=[self.root, outside])
        self.assertEqual(data["summary"]["filesystem_candidates"], 2)
        self.assertEqual(len(data["scan_roots"]), 2)

    def test_missing_failed_and_timeout_docker(self):
        self.manifest("alpha/compose.yaml")
        for mode, expected in [
            ("missing", "unavailable:"), ("failed", "failed: exit"),
            ("timeout", "timeout")
        ]:
            with self.subTest(mode=mode):
                data = self.collect(mode=mode)
                self.assertTrue(data["summary"]["partial_collection"])
                self.assertEqual(data["summary"]["filesystem_candidates"], 1)
                self.assertTrue(data["collection_status"]["docker_inventory"].startswith(expected))

    def test_invalid_docker_json_preserves_valid_rows(self):
        app = self.manifest("alpha/compose.yaml")
        data = self.collect([self.container("db", "alpha", app, "mysql:8.4")], mode="invalid")
        self.assertEqual(data["summary"]["compose_projects"], 1)
        self.assertTrue(data["summary"]["partial_collection"])
        self.assertEqual(data["collection_status"]["docker_inventory"],
                         "partial: unexpected JSON row")


if __name__ == "__main__":
    unittest.main(verbosity=2)
