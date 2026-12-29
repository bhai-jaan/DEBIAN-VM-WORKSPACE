#!/usr/bin/env python3
"""Offline AKWI development discovery tests; no actual tool or project execution."""
import fcntl
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(sys.argv.pop(1) if len(sys.argv) > 1 else
              "scripts/development-discovery.sh").resolve()
CODE = compile(SCRIPT.read_text(encoding="utf-8").split("<<'PYTHON'\n", 1)[1]
               .split("\nPYTHON\n", 1)[0], str(SCRIPT), "exec")
MODULE = {"__name__": "akwi_development_test"}
exec(CODE, MODULE)
Collector = MODULE["Collector"]
SECRET = "PRIVATE_TEST_VALUE_MUST_NOT_APPEAR"
DPKG = (
    "python3\tamd64\t3.13.2-1\tinstalled\n"
    "python3.13-venv\tamd64\t3.13.2-1\tinstalled\n"
    "git\tamd64\t1:2.47.1-1\tinstalled\n"
    "nodejs\tamd64\t20.19.0-1\tinstalled\n"
    "docker.io\tamd64\t28.0.0-1\tinstalled\n"
    "openjdk-21-jdk\tamd64\t21.0.6+7-1\tinstalled\n"
    "npm\tall\t10.9.0-1\tconfig-files\n"
)

def fixture(root):
    home = root / "home"
    projects = home / "Downloads"
    projects.mkdir(parents=True)
    system = root / "system"
    (system / "usr/bin").mkdir(parents=True)
    query = system / "usr/bin/dpkg-query"
    query.write_text("#!/bin/sh\nexit 98\n")
    query.chmod(0o700)
    akwi = projects / "akwi"
    akwi.mkdir()
    (akwi / "package.json").write_text(SECRET)
    web = projects / "web"
    web.mkdir()
    for filename in ("package.json", "Dockerfile", "package-lock.json", ".env"):
        (web / filename).write_text(SECRET)
    (web / ".git").mkdir()
    backend = web / "backend"
    backend.mkdir()
    (backend / "pyproject.toml").write_text(SECRET)
    venv = backend / ".venv"
    (venv / "lib/python3.13/site-packages").mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text(SECRET)
    (venv / "lib/python3.13/site-packages/setup.py").write_text(SECRET)
    (web / "node_modules/polluted").mkdir(parents=True)
    (web / "node_modules/polluted/package.json").write_text(SECRET)
    (web / "backups/copied").mkdir(parents=True)
    (web / "backups/copied/package.json").write_text(SECRET)
    (projects / "link").symlink_to(web, target_is_directory=True)
    (home / ".nvm/versions/node/v20.19.0").mkdir(parents=True)
    (home / ".pyenv/versions/3.13.2").mkdir(parents=True)
    (home / ".asdf/installs/nodejs/22.0.0").mkdir(parents=True)
    (home / ".vscode/extensions/ms-python.python-2026.1.0").mkdir(parents=True)
    (home / ".vscode/extensions/ms-python.python-2026.1.0/package.json").write_text(SECRET)
    (home / ".gitconfig").write_text(SECRET)
    fake = root / "bin"
    fake.mkdir()
    for name in ("git", "python3", "node", "docker", "npm", "code", "cargo"):
        path = fake / name
        path.write_text("#!/bin/sh\ntouch " + str(root / "unexpected-command") + "\nexit 98\n")
        path.chmod(0o700)
    return home, projects, system, akwi, fake

class CollectorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home, self.projects, self.system, self.akwi, self.fake = fixture(self.root)
        self.out = self.root / "out"
        self.out.mkdir()

    def collect(self, mode="ok", depth=4, roots=None, path=None):
        env = {"PATH": str(self.fake) if path is None else path, "VIRTUAL_ENV": SECRET,
               "JAVA_HOME": SECRET, "GITHUB_TOKEN": SECRET, "DPKG_ROOT": SECRET}
        collector = Collector("0.3.0", self.akwi,
                              [str(self.projects)] if roots is None else roots,
                              depth, self.home, self.system, env)
        calls = []
        def dpkg(args, **kwargs):
            calls.append(args)
            self.assertEqual(args[0], str(self.system / "usr/bin/dpkg-query"))
            self.assertEqual(args[1], "-W")
            self.assertTrue(args[2].startswith("-f="))
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(kwargs["timeout"], 12)
            self.assertNotIn("DPKG_ROOT", kwargs["env"])
            self.assertNotIn("GITHUB_TOKEN", kwargs["env"])
            if mode == "timeout":
                raise subprocess.TimeoutExpired(args, 12)
            if mode == "failure":
                return subprocess.CompletedProcess(args, 3, "", SECRET)
            return subprocess.CompletedProcess(args, 0, DPKG + ("invalid " + SECRET + "\n" if mode == "malformed" else ""), SECRET)

        with patch.object(subprocess, "run", side_effect=dpkg):
            report = collector.collect()
        self.assertLessEqual(len(calls), 1)
        MODULE["write_reports"](report, self.out)
        for file in self.out.iterdir():
            self.assertNotIn(SECRET, file.read_text(encoding="utf-8"))
        self.assertFalse((self.root / "unexpected-command").exists())
        return report

    def test_tool_paths_and_package_version_candidates(self):
        data = self.collect()
        tools = {t["name"]: t for t in data["tools"]}
        self.assertEqual(tools["git"]["path_candidate"], str(self.fake / "git"))
        self.assertEqual(tools["git"]["dpkg_package_candidates"][0]["version"], "1:2.47.1-1")
        self.assertFalse(tools["git"]["runtime_version_verified"])
        self.assertEqual(len(tools["python3"]["dpkg_package_candidates"]), 2)
        self.assertEqual(tools["javac"]["dpkg_package_candidates"][0]["name"], "openjdk-21-jdk")
        self.assertEqual(tools["npm"]["dpkg_package_candidates"], [])
        self.assertTrue(data["environment_variable_presence"]["VIRTUAL_ENV"])
        self.assertFalse(data["summary"]["partial_collection"])
        data = self.collect(path=".:relative")
        self.assertEqual(data["summary"]["path_tool_candidates"], 0)
        self.assertTrue(data["summary"]["partial_collection"])

    def test_projects_nested_components_and_venvs(self):
        data = self.collect()
        summary = data["summary"]
        self.assertEqual(summary["project_candidates"], 2)
        self.assertEqual(summary["top_level_project_candidates"], 1)
        self.assertEqual(summary["python_venv_candidates"], 1)
        projects = {p["name"]: p for p in data["project_candidates"]}
        self.assertEqual(projects["web"]["technologies"], ["container", "git", "nodejs"])
        self.assertEqual(projects["backend"]["parent_candidate"], projects["web"]["path"])
        venv = data["python_venv_candidates"][0]
        self.assertEqual(venv["python_directory_hints"], ["python3.13"])
        self.assertEqual(venv["parent_project_candidate"], projects["backend"]["path"])
        self.assertFalse(venv["contents_read"])
        self.assertNotIn(".env", [m for p in data["project_candidates"] for m in p["manifest_names"]])

    def test_depth_and_multiple_roots(self):
        data = self.collect(depth=0)
        self.assertEqual(data["summary"]["project_candidates"], 0)
        data = self.collect(depth=1)
        self.assertEqual(data["summary"]["project_candidates"], 1)
        self.assertEqual(data["summary"]["python_venv_candidates"], 0)
        data = self.collect(depth=4, roots=[str(self.projects), str(self.projects / "web")])
        self.assertEqual(data["summary"]["project_candidates"], 2)
        self.assertEqual(data["summary"]["python_venv_candidates"], 1)

    def test_version_managers_extensions_and_git_markers(self):
        data = self.collect()
        managers = {(x["manager"], x["name"]) for x in data["version_manager_candidates"]}
        self.assertIn(("nvm", "v20.19.0"), managers)
        self.assertIn(("pyenv", "3.13.2"), managers)
        self.assertIn(("asdf", "22.0.0"), managers)
        extensions = data["editor_extensions"]
        self.assertEqual(len(extensions), 1)
        self.assertEqual(extensions[0]["extension_id"], "ms-python.python")
        self.assertEqual(extensions[0]["version_hint"], "2026.1.0")
        self.assertEqual(data["git_config_markers"][0]["status"], "regular_file_marker")
        self.assertFalse(data["git_config_markers"][0]["contents_read"])

    def test_symlink_and_unsafe_root_handling(self):
        (self.home / ".vscode/extensions").rename(self.home / "extensions-real")
        (self.home / ".vscode/extensions").symlink_to(self.home / "extensions-real", target_is_directory=True)
        data = self.collect(roots=[str(self.projects / "link"), "/", str(self.akwi)])
        self.assertEqual(data["summary"]["project_candidates"], 0)
        self.assertEqual(data["summary"]["editor_extension_candidates"], 0)
        self.assertTrue(data["summary"]["partial_collection"])
        self.assertIn("skipped:", data["editor_extension_scans"][0]["status"])

    def test_missing_failed_timeout_and_malformed_dpkg(self):
        for mode in ("timeout", "failure", "malformed"):
            with self.subTest(mode=mode):
                data = self.collect(mode)
                self.assertTrue(data["summary"]["partial_collection"])
                self.assertEqual(data["summary"]["project_candidates"], 2)
        (self.system / "usr/bin/dpkg-query").unlink()
        data = self.collect()
        self.assertEqual(data["summary"]["tools_with_dpkg_candidates"], 0)
        self.assertTrue(data["summary"]["partial_collection"])

    def test_scan_budget_and_absent_roots(self):
        with patch.dict(MODULE, {"MAX_DIRS": 1}):
            data = self.collect()
            self.assertTrue(data["summary"]["partial_collection"])
        data = self.collect(roots=[])
        self.assertEqual(data["summary"]["project_candidates"], 0)
        self.assertTrue(data["collection_status"]["project_scan"].startswith("not_requested:"))

class WrapperTests(unittest.TestCase):
    def test_reports_lock_timeout_and_failure_preservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, projects, system, _, fake = fixture(root)
            (root / ".git").mkdir()
            (root / "ansible.cfg").touch()
            (root / "scripts/lib").mkdir(parents=True)
            script = root / "scripts" / SCRIPT.name
            shutil.copyfile(SCRIPT, script)
            shutil.copyfile(SCRIPT.parent / "lib/common.sh", root / "scripts/lib/common.sh")
            query = system / "usr/bin/dpkg-query"
            query.write_text("#!/bin/sh\ncat <<'EOF'\n" + DPKG + "EOF\n")
            shim = fake / "python3"
            shim.write_text("#!" + sys.executable + "\n"
                "import sys\nfrom pathlib import Path\n"
                "ns={'__name__':'fixture'}\nexec(compile(sys.stdin.read(),'<fixture>','exec'),ns)\n"
                "assert sys.argv[1:4] == ['-I','-S','-']\n"
                "del sys.argv[1:4]\nreal=ns['Collector']\n"
                "ns['Collector']=lambda *args: real(*args,home=Path(" + repr(str(home)) +
                "),system_root=Path(" + repr(str(system)) + "))\nns['main']()\n")
            shim.chmod(0o700)
            env = {**os.environ, "PATH": str(fake) + os.pathsep + os.environ["PATH"], "HOME": str(home)}
            def execute(success=True, options=()):
                result = subprocess.run(["bash", str(script), "--root", str(projects), *options],
                                        cwd=root, env=env, capture_output=True, text=True, timeout=20)
                self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
                self.assertFalse((root / "unexpected-command").exists())
            execute()
            out = root / "reports/discovery/development"
            self.assertEqual(out.stat().st_mode & 0o777, 0o700)
            before = {p: p.read_bytes() for p in out.iterdir()}
            self.assertEqual(set(p.name for p in before), {"development.json", "development.txt", "SHA256SUMS"})
            for p in before:
                self.assertEqual(p.stat().st_mode & 0o777, 0o600)
                self.assertNotIn(SECRET, p.read_text(encoding="utf-8"))
            subprocess.run(["sha256sum", "--check", "--strict", "SHA256SUMS"],
                           cwd=out, check=True, capture_output=True)
            with (root / "reports/discovery/.development.lock").open("r+") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                execute(False)
            shim.write_text("#!" + sys.executable + "\nraise SystemExit(99)\n")
            execute(False)
            shim.write_text("#!" + sys.executable + "\nimport time\ntime.sleep(10)\n")
            execute(False, ("--timeout", "1"))
            self.assertEqual(before, {p: p.read_bytes() for p in out.iterdir()})

if __name__ == "__main__":
    unittest.main(verbosity=2)
