#!/usr/bin/env python3
"""Offline AKWI service tests. No actual systemctl or scheduler commands."""
import fcntl
import json
import os
from pathlib import Path
import shutil
import stat
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(sys.argv.pop(1) if len(sys.argv) > 1 else
              "scripts/service-discovery.sh").resolve()
CODE = compile(SCRIPT.read_text(encoding="utf-8").split("<<'PYTHON'\n", 1)[1]
               .split("\nPYTHON\n", 1)[0], str(SCRIPT), "exec")
MODULE = {"__name__": "akwi_service_test"}
exec(CODE, MODULE)
Collector = MODULE["Collector"]
InventoryError = MODULE["InventoryError"]
SECRET = "PRIVATE_TEST_VALUE_MUST_NOT_APPEAR"

SYSTEM_UNITS = "\n".join([
    "docker.service loaded active running " + SECRET,
    "mariadb.service loaded active running Database",
    "● broken.service loaded failed failed Failure",
    "oneshot.service loaded active exited Oneshot",
    "inactive.service loaded inactive dead Inactive",
    "ssh.service loaded inactive dead SSH",
    "backup.timer loaded active waiting Timer",
    "docker.socket loaded active listening Socket",
    "watch.path loaded active waiting Path",
    "ghost.service not-found inactive dead Missing",
]) + "\n"
SYSTEM_FILES = "\n".join([
    "docker.service enabled enabled", "mariadb.service enabled enabled",
    "mysql.service alias -", "mariadb@.service disabled enabled",
    "ssh.service disabled enabled", "hidden.service masked enabled",
    "file-only.service disabled disabled", "backup.timer enabled enabled",
    "docker.socket static -", "watch.path static -",
]) + "\n"
USER_UNITS = "editor.service loaded active running User service\n"
USER_FILES = "editor.service enabled enabled\n"

def detail_text(name, mode="ok"):
    rows = {
        "docker.service": ("active", "running"),
        "mariadb.service": ("active", "running"),
        "broken.service": ("failed", "failed"),
        "oneshot.service": ("active", "exited"),
        "inactive.service": ("inactive", "dead"),
        "ssh.service": ("inactive", "dead"),
        "backup.timer": ("active", "waiting"),
        "docker.socket": ("active", "listening"),
        "watch.path": ("active", "waiting"),
        "editor.service": ("active", "running"),
    }
    active, sub = rows[name]
    if mode == "changed" and name == "docker.service":
        active, sub = "inactive", "dead"
    values = {
        "Id": name, "Names": name + (" mysql.service" if name == "mariadb.service" else ""),
        "LoadState": "loaded", "ActiveState": active, "SubState": sub,
        "UnitFileState": "enabled", "Type": "notify", "Restart": "on-failure",
        "Result": "exit-code" if name == "broken.service" else "success",
        "NRestarts": "2", "Requires": "sysinit.target",
        "Wants": "network-online.target", "After": "network.target",
        "Before": "", "Triggers": "backup.service" if name == "backup.timer" else "",
        "TriggeredBy": "docker.socket" if name == "docker.service" else "",
        "Persistent": "yes", "NextElapseUSecRealtime": "Tue 2026-12-29 04:00:00 UTC",
        "LastTriggerUSec": "Mon 2026-12-28 04:00:00 UTC",
        # Extra fields are ignored even if a misbehaving tool returns them.
        "ExecStart": SECRET, "Environment": SECRET, "Description": SECRET,
    }
    return "\n".join(key + "=" + value for key, value in values.items()) + "\n"

class CollectorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.system = self.root / "system"
        self.system.mkdir()
        self.out = self.root / "out"
        self.out.mkdir()
        self.calls = []

    def collect(self, mode="ok", max_details=500, system_only=False, with_user=False):
        def fixture(args, **kwargs):
            self.assertEqual(Path(args[0]).name, "systemctl")
            self.assertEqual(args[2:4], ["--no-pager", "--no-ask-password"])
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(kwargs["timeout"], 3)
            self.assertNotIn("DBUS_SYSTEM_BUS_ADDRESS", kwargs["env"])
            self.assertNotIn("SYSTEMD_BUS_ADDRESS", kwargs["env"])
            user = args[1] == "--user"
            self.assertIn(args[1], ("--user", "--system"))
            if user:
                self.assertEqual(kwargs["env"]["XDG_RUNTIME_DIR"], "/run/user/1000")
                self.assertEqual(kwargs["env"]["DBUS_SESSION_BUS_ADDRESS"], "unix:path=/run/user/1000/bus")
            else:
                self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", kwargs["env"])
                self.assertNotIn("XDG_RUNTIME_DIR", kwargs["env"])
            op = args[4]
            self.calls.append((user, op, args[5:]))
            self.assertIn(op, ("list-units", "list-unit-files", "show"))
            if mode == "both_fail" or mode == "runtime_fail" and op == "list-units":
                return subprocess.CompletedProcess(args, 1, "", SECRET)
            if op == "list-units":
                reply = USER_UNITS if user else SYSTEM_UNITS
                if mode == "malformed":
                    reply += "not a valid row " + SECRET + "\n"
            elif op == "list-unit-files":
                reply = USER_FILES if user else SYSTEM_FILES
            else:
                self.assertEqual(args[5], "--all")
                props = args[6].split("=", 1)[1].split(",")
                self.assertEqual(set(props), set(MODULE["PROPERTIES"]))
                for forbidden in ("ExecStart", "Environment", "EnvironmentFiles", "Description", "FragmentPath"):
                    self.assertNotIn(forbidden, props)
                self.assertEqual(args[7], "--")
                self.assertNotIn("file-only.service", args[8:])
                self.assertNotIn("ghost.service", args[8:])
                self.assertNotIn("mariadb@.service", args[8:])
                if mode == "detail_timeout":
                    raise subprocess.TimeoutExpired(args, 3)
                reply = "\n".join(detail_text(n, mode) for n in args[8:])
            return subprocess.CompletedProcess(args, 0, reply, SECRET)

        with patch.dict(os.environ, {"DBUS_SYSTEM_BUS_ADDRESS": "tcp:host=example.invalid",
                                     "DBUS_SESSION_BUS_ADDRESS": "tcp:host=example.invalid",
                                     "SYSTEMD_BUS_ADDRESS": "tcp:host=example.invalid",
                                     "XDG_RUNTIME_DIR": "/untrusted"}):
            collector = Collector("0.3.0", 3, max_details, system_only, self.system, uid=1000)
            with patch.object(shutil, "which", return_value="/mock/systemctl"), \
                 patch.object(subprocess, "run", side_effect=fixture), \
                 patch.object(collector, "user_manager_available", return_value=with_user):
                report = collector.collect()
        MODULE["write_reports"](report, self.out)
        for path in self.out.iterdir():
            self.assertNotIn(SECRET, path.read_text(encoding="utf-8"))
        return report

    def test_runtime_files_aliases_and_templates(self):
        data = self.collect()
        summary = data["summary"]["system"]
        self.assertEqual(summary["running_services"], 2)
        self.assertEqual(summary["active_services"], 3)
        self.assertEqual(summary["failed_services"], 1)
        self.assertEqual(summary["alias_records"], 1)
        self.assertEqual(summary["template_records"], 1)
        self.assertEqual(summary["masked_units"], 1)
        self.assertEqual(summary["active_timers"], 1)
        rows = {u["name"]: u for u in data["system_units"]}
        self.assertIsNone(rows["file-only.service"]["active"])
        self.assertEqual(rows["file-only.service"]["runtime_observed"], False)
        self.assertTrue(rows["mysql.service"]["alias"])
        self.assertFalse(data["summary"]["partial_collection"])
        self.assertFalse(data["summary"]["user_manager_observed"])
        self.assertEqual(data["user_units"], [])

    def test_dependency_timer_and_privacy(self):
        data = self.collect()
        rows = {u["name"]: u for u in data["system_units"]}
        self.assertEqual(rows["docker.service"]["details"]["dependencies"]["TriggeredBy"], ["docker.socket"])
        self.assertEqual(rows["docker.service"]["details"]["restart_count"], 2)
        self.assertEqual(rows["docker.service"]["category_hint"], "container_runtime")
        timer = rows["backup.timer"]["details"]
        self.assertTrue(timer["persistent"])
        self.assertEqual(timer["next_realtime"], "Tue 2026-12-29 04:00:00 UTC")
        self.assertEqual(timer["dependencies"]["Triggers"], ["backup.service"])
        self.assertEqual(rows["ghost.service"]["details_status"], "not_checked")
        self.assertIn("FAILED_UNITS_REVIEW", [f["code"] for f in data["findings"]])

    def test_user_scope_and_opt_out(self):
        data = self.collect(with_user=True)
        self.assertEqual(data["summary"]["user"]["running_services"], 1)
        self.assertTrue(data["summary"]["user_manager_observed"])
        self.assertTrue(any(user for user, _, _ in self.calls))
        self.calls.clear()
        data = self.collect(with_user=True, system_only=True)
        self.assertEqual(data["user_units"], [])
        self.assertFalse(any(user for user, _, _ in self.calls))

    def test_missing_manager_socket(self):
        collector = Collector("0.3.0", 3, 10, False, self.system, uid=1000)
        self.assertFalse(collector.user_manager_available())
        path = self.system / "run/user/1000/systemd/private"
        path.parent.mkdir(parents=True)
        path.touch()
        self.assertFalse(collector.user_manager_available())
        path.unlink()
        # Synthetic socket metadata; no socket creation or connection.
        with patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600)):
            self.assertTrue(collector.user_manager_available())

    def test_bounded_failed_and_optional_details(self):
        data = self.collect(max_details=1)
        self.assertEqual(data["summary"]["system"]["details_collected"], 1)
        self.assertTrue(data["summary"]["partial_collection"])
        data = self.collect(mode="detail_timeout")
        self.assertTrue(data["summary"]["partial_collection"])
        self.assertEqual(data["summary"]["system"]["running_services"], 2)
        self.calls.clear()
        data = self.collect(max_details=0)
        self.assertFalse(any(op == "show" for _, op, _ in self.calls))
        self.assertFalse(data["summary"]["partial_collection"])

    def test_malformed_and_state_changes(self):
        data = self.collect(mode="malformed")
        self.assertTrue(data["summary"]["partial_collection"])
        data = self.collect(mode="changed")
        self.assertTrue(data["summary"]["partial_collection"])
        self.assertIn("UNIT_STATE_CHANGED", [f["code"] for f in data["findings"]])

    def test_required_failure_and_partial_runtime(self):
        with self.assertRaises(InventoryError):
            self.collect(mode="both_fail")
        data = self.collect(mode="runtime_fail")
        self.assertTrue(data["summary"]["partial_collection"])
        self.assertEqual(data["summary"]["system"]["running_services"], 0)
        self.assertGreater(data["summary"]["system"]["unknown_service_runtime_state"], 0)

    def test_scheduler_markers_no_contents(self):
        cron = self.system / "etc/cron.d"
        cron.mkdir(parents=True)
        (cron / "job").write_text(SECRET)
        (cron / "link").symlink_to(cron / "job")
        (cron.parent / "crontab").write_text(SECRET)
        data = self.collect()
        rows = {r["path"]: r for r in data["scheduler_markers"]}
        self.assertEqual(rows["/etc/cron.d"]["regular_file_markers"], 1)
        self.assertEqual(rows["/etc/cron.d"]["symlink_markers"], 1)
        self.assertEqual(rows["/etc/crontab"]["status"], "present")
        self.assertEqual(rows["/etc/anacrontab"]["status"], "absent")

class WrapperTests(unittest.TestCase):
    def test_private_reports_lock_and_failure_preservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git").mkdir()
            (root / "ansible.cfg").touch()
            (root / "scripts/lib").mkdir(parents=True)
            script = root / "scripts" / SCRIPT.name
            shutil.copyfile(SCRIPT, script)
            shutil.copyfile(SCRIPT.parent / "lib/common.sh", root / "scripts/lib/common.sh")
            fake = root / "bin"
            fake.mkdir()
            system = root / "system"
            system.mkdir()
            def executable(name, body):
                path = fake / name
                path.write_text("#!/bin/sh\n" + body + "\n")
                path.chmod(0o700)
                return path
            (root / "units.txt").write_text(SYSTEM_UNITS)
            (root / "files.txt").write_text(SYSTEM_FILES)
            manager = executable("systemctl", 'case "$4" in list-units) cat ' + str(root / "units.txt") +
                                 ';; list-unit-files) cat ' + str(root / "files.txt") + ';; *) exit 98;; esac')
            shim = fake / "python3"
            shim.write_text("#!" + sys.executable + "\n"
                "import sys\nfrom pathlib import Path\n"
                "ns={'__name__':'fixture'}\nexec(compile(sys.stdin.read(),'<fixture>','exec'),ns)\n"
                "sys.argv.pop(1)\nreal=ns['Collector']\n"
                "ns['Collector']=lambda *args: real(*args,system_root=Path(" + repr(str(system)) + "))\nns['main']()\n")
            shim.chmod(0o700)
            for cmd in ("sudo", "service", "crontab", "atq", "docker", "journalctl"):
                executable(cmd, "touch " + str(root / "unexpected-command") + "\nexit 98")
            env = {**os.environ, "PATH": str(fake) + os.pathsep + os.environ["PATH"]}
            def execute(success=True):
                result = subprocess.run(["bash", str(script), "--system-only", "--max-details", "0"],
                                        cwd=root, env=env, capture_output=True, text=True, timeout=20)
                self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
                self.assertFalse((root / "unexpected-command").exists())
            execute()
            out = root / "reports/discovery/service"
            self.assertEqual(out.stat().st_mode & 0o777, 0o700)
            before = {p: p.read_bytes() for p in out.iterdir()}
            self.assertEqual(set(p.name for p in before), {"service.json", "service.txt", "SHA256SUMS"})
            for p in before:
                self.assertEqual(p.stat().st_mode & 0o777, 0o600)
                self.assertNotIn(SECRET, p.read_text(encoding="utf-8"))
            data = json.loads((out / "service.json").read_text())
            self.assertEqual(data["summary"]["system"]["running_services"], 2)
            subprocess.run(["sha256sum", "--check", "--strict", "SHA256SUMS"],
                           cwd=out, check=True, capture_output=True)
            with (root / "reports/discovery/.service.lock").open("r+") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                execute(False)
            manager.write_text("#!/bin/sh\nexit 99\n")
            execute(False)
            self.assertEqual(before, {p: p.read_bytes() for p in out.iterdir()})

if __name__ == "__main__":
    unittest.main(verbosity=2)
