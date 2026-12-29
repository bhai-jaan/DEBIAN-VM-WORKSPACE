#!/usr/bin/env python3
"""AKWI user discovery regression tests with isolated local-file fixtures."""
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(sys.argv.pop(1) if len(sys.argv) > 1 else
              "scripts/user-discovery.sh").resolve()
CODE = compile(SCRIPT.read_text(encoding="utf-8").split("<<'PYTHON'\n", 1)[1]
               .split("\nPYTHON\n", 1)[0], str(SCRIPT), "exec")
MODULE = {"__name__": "akwi_user_test"}
exec(CODE, MODULE)
Collector = MODULE["Collector"]
InventoryError = MODULE["InventoryError"]
SECRET = "PRIVATE_TEST_VALUE_MUST_NOT_APPEAR"
IDENTITY = {"real_uid": 1000, "effective_uid": 1000, "real_gid": 1000,
            "effective_gid": 1000, "supplementary_gids": [27, 981, 1000]}
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "alice:" + SECRET + ":1000:1000:" + SECRET + ":/home/alice:/bin/bash\n"
    "bob:x:1001:1001:Bob:/home/bob:/bin/zsh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
)
GROUP = (
    "root:x:0:\n"
    "daemon:x:1:\n"
    "sudo:" + SECRET + ":27:alice\n"
    "docker:x:981:alice,external-user\n"
    "alice:x:1000:\n"
    "bob:x:1001:\n"
    "nogroup:x:65534:\n"
)
LOGIN = "UID_MIN 1000\nUID_MAX 60000\nSYS_UID_MIN 1\nSYS_UID_MAX 999\nGID_MIN 1000\nGID_MAX 60000\n"
SHELLS = "/bin/bash\n/bin/zsh\n"

def prepare_fixture(root):
    etc = root / "etc"
    etc.mkdir(parents=True)
    (etc / "passwd").write_text(PASSWD)
    (etc / "group").write_text(GROUP)
    (etc / "login.defs").write_text(LOGIN)
    (etc / "shells").write_text(SHELLS)
    # These are sentinels, not real credentials; must never be accessed.
    (etc / "shadow").write_text(SECRET)
    (etc / "gshadow").write_text(SECRET)
    (etc / "sudoers").write_text(SECRET)
    (etc / "ssh").mkdir()
    (etc / "ssh/sshd_config").write_text(SECRET)
    home = root / "home/alice/.ssh"
    home.mkdir(parents=True)
    (home / "authorized_keys").write_text(SECRET)
    (home / "id_ed25519").write_text(SECRET)
    (root / "home/bob").mkdir()
    (root / "root").mkdir()
    (root / "run").mkdir()
    (root / "dev").mkdir()

class CollectorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.system = self.root / "system"
        self.system.mkdir()
        prepare_fixture(self.system)
        self.out = self.root / "out"
        self.out.mkdir()

    def collect(self, max_homes=200):
        collector = Collector("0.3.0", max_homes, self.system, dict(IDENTITY))
        reads = []
        original = collector.read_allowed
        def guarded(label):
            self.assertIn(label, ("/etc/passwd", "/etc/group", "/etc/login.defs", "/etc/shells"))
            reads.append(label)
            return original(label)
        with patch.object(collector, "read_allowed", side_effect=guarded):
            report = collector.collect()
        self.assertEqual(set(reads), {"/etc/passwd", "/etc/group", "/etc/login.defs", "/etc/shells"})
        MODULE["write_reports"](report, self.out)
        for file in self.out.iterdir():
            self.assertNotIn(SECRET, file.read_text(encoding="utf-8"))
        return report

    def test_account_group_and_process_identity(self):
        data = self.collect()
        summary = data["summary"]
        self.assertEqual(summary["local_account_records"], 5)
        self.assertEqual(summary["local_group_records"], 7)
        self.assertEqual(summary["uid_zero_accounts"], 1)
        self.assertEqual(summary["regular_uid_range_accounts"], 2)
        self.assertEqual(summary["system_uid_range_accounts"], 1)
        self.assertEqual(summary["other_or_unknown_uid_accounts"], 1)
        rows = {a["name"]: a for a in data["accounts"]}
        self.assertEqual(rows["alice"]["primary_groups"], ["alice"])
        self.assertEqual(rows["alice"]["explicit_group_memberships"], ["docker", "sudo"])
        self.assertIn("container_control_hint", rows["alice"]["privilege_hints"])
        self.assertIn("administrative_group_hint", rows["alice"]["privilege_hints"])
        self.assertEqual(rows["daemon"]["shell_classification"], "non_login_shell_hint")
        self.assertEqual(data["current_process"]["matching_local_accounts"], ["alice"])
        self.assertEqual(data["current_process"]["effective_group_names"], ["alice", "docker", "sudo"])
        docker = next(g for g in data["groups"] if g["name"] == "docker")
        self.assertEqual(docker["members_not_in_local_passwd"], ["external-user"])
        self.assertFalse(summary["partial_collection"])

    def test_ssh_metadata_without_contents(self):
        data = self.collect()
        alice = next(a for a in data["accounts"] if a["name"] == "alice")
        home = alice["home_inspection"]
        self.assertEqual(home["ssh_directory"]["type"], "directory")
        self.assertEqual(home["authorized_keys"][0]["status"], "present")
        self.assertEqual(home["authorized_keys"][1]["status"], "absent")
        self.assertNotIn("id_ed25519", json.dumps(data))
        (self.system / "home/alice/.ssh/authorized_keys").chmod(0o666)
        data = self.collect()
        alice = next(a for a in data["accounts"] if a["name"] == "alice")
        self.assertIn("authorized_keys_group_or_other_writable", alice["home_inspection"]["permission_review"])

    def test_symlink_paths_refused(self):
        ssh = self.system / "home/alice/.ssh"
        shutil.rmtree(ssh)
        ssh.symlink_to(self.system / "etc", target_is_directory=True)
        home = self.system / "home/bob"
        home.rmdir()
        home.symlink_to(self.system / "root", target_is_directory=True)
        data = self.collect()
        rows = {a["name"]: a for a in data["accounts"]}
        self.assertEqual(rows["alice"]["home_inspection"]["ssh_directory"]["status"], "symlink_not_followed")
        self.assertEqual(rows["alice"]["home_inspection"]["authorized_keys"], [])
        self.assertEqual(rows["bob"]["home_inspection"]["status"], "symlink_not_followed")
        self.assertTrue(data["summary"]["partial_collection"])
        collector = Collector("0.3.0", 200, self.system, dict(IDENTITY))
        self.assertTrue(collector.metadata("/home/alice/.ssh/authorized_keys")["status"].startswith("unavailable"))

    def test_uid_and_group_anomalies(self):
        with (self.system / "etc/passwd").open("a") as handle:
            handle.write("anotherroot:x:0:0::/root:/bin/bash\n")
            handle.write("alice:x:1002:7654::/home/alice:/bin/bash\n")
            handle.write("invalid line " + SECRET + "\n")
        with (self.system / "etc/group").open("a") as handle:
            handle.write("also-alice:x:1000:\n")
        data = self.collect(max_homes=0)
        codes = {f["code"] for f in data["findings"]}
        for code in ("DUPLICATE_UID", "DUPLICATE_ACCOUNT_NAME", "DUPLICATE_GID",
                     "ADDITIONAL_UID_ZERO_ACCOUNTS_REVIEW", "PRIMARY_GROUP_NOT_IN_LOCAL_FILES", "PASSWD_ROWS_REVIEW"):
            self.assertIn(code, codes)
        self.assertTrue(data["summary"]["partial_collection"])

    def test_missing_uid_policy_and_home_limit(self):
        (self.system / "etc/login.defs").unlink()
        data = self.collect()
        alice = next(a for a in data["accounts"] if a["name"] == "alice")
        self.assertEqual(alice["account_classification"], "unknown_uid_range")
        self.assertTrue(data["summary"]["partial_collection"])
        (self.system / "etc/login.defs").write_text(LOGIN)
        data = self.collect(max_homes=1)
        self.assertEqual(data["summary"]["home_metadata_attempted"], 1)
        self.assertTrue(data["summary"]["partial_collection"])
        data = self.collect(max_homes=0)
        self.assertEqual(data["summary"]["home_metadata_attempted"], 0)
        self.assertFalse(data["summary"]["partial_collection"])

    def test_resource_mode_hints_not_authorization(self):
        collector = Collector("0.3.0", 0, self.system, dict(IDENTITY))
        original = collector.metadata
        def metadata(label):
            if label == "/run/docker.sock":
                return {"path": label, "status": "present", "type": "socket", "mode": "0660", "uid": 0, "gid": 981}
            if label == "/dev/kvm":
                return {"path": label, "status": "present", "type": "character_device", "mode": "0600", "uid": 0, "gid": 123}
            return original(label)
        with patch.object(collector, "metadata", side_effect=metadata):
            report = collector.collect()
        rows = {r["resource"]: r for r in report["access_resources"]}
        self.assertTrue(rows["docker_socket"]["current_process_rw_mode_hint"])
        self.assertEqual(rows["docker_socket"]["local_group_names"], ["docker"])
        self.assertFalse(rows["kvm_device"]["current_process_rw_mode_hint"])
        self.assertIsNone(rows["sudoers_metadata"]["current_process_rw_mode_hint"])

    def test_required_input_and_secret_read_refusal(self):
        collector = Collector("0.3.0", 0, self.system, dict(IDENTITY))
        for path in ("/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/home/alice/.ssh/id_ed25519"):
            with self.assertRaises(InventoryError):
                collector.read_allowed(path)
        (self.system / "etc/passwd").unlink()
        with self.assertRaises(InventoryError):
            self.collect()
        (self.system / "etc/passwd").symlink_to(self.system / "etc/shadow")
        with self.assertRaises(InventoryError):
            self.collect()
        self.assertFalse((self.out / "user.json").exists())

    def test_nonregular_file_and_invalid_group(self):
        (self.system / "etc/passwd").unlink()
        os.mkfifo(self.system / "etc/passwd")
        with self.assertRaises(InventoryError):
            self.collect()
        (self.system / "etc/passwd").unlink()
        (self.system / "etc/passwd").write_text(PASSWD)
        (self.system / "etc/group").write_text("invalid group " + SECRET)
        with self.assertRaises(InventoryError):
            self.collect()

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
            system = root / "system"
            system.mkdir()
            prepare_fixture(system)
            fake = root / "bin"
            fake.mkdir()
            shim = fake / "python3"
            shim.write_text("#!" + sys.executable + "\n"
                "import sys\nfrom pathlib import Path\n"
                "ns={'__name__':'fixture'}\nexec(compile(sys.stdin.read(),'<fixture>','exec'),ns)\n"
                "sys.argv.pop(1)\nreal=ns['Collector']\n"
                "ns['Collector']=lambda *args: real(*args,system_root=Path(" + repr(str(system)) +
                "),process_identity=" + repr(IDENTITY) + ")\nns['main']()\n")
            shim.chmod(0o700)
            for cmd in ("sudo", "useradd", "usermod", "passwd", "chage", "getent", "ssh", "sshd", "docker", "virsh"):
                path = fake / cmd
                path.write_text("#!/bin/sh\ntouch " + str(root / "unexpected-command") + "\nexit 98\n")
                path.chmod(0o700)
            env = {**os.environ, "PATH": str(fake) + os.pathsep + os.environ["PATH"]}
            def execute(success=True, options=()):
                result = subprocess.run(["bash", str(script), *options], cwd=root, env=env,
                                        capture_output=True, text=True, timeout=20)
                self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
                self.assertFalse((root / "unexpected-command").exists())
            execute()
            out = root / "reports/discovery/user"
            self.assertEqual(out.stat().st_mode & 0o777, 0o700)
            before = {p: p.read_bytes() for p in out.iterdir()}
            self.assertEqual(set(p.name for p in before), {"user.json", "user.txt", "SHA256SUMS"})
            for p in before:
                self.assertEqual(p.stat().st_mode & 0o777, 0o600)
                self.assertNotIn(SECRET, p.read_text(encoding="utf-8"))
            subprocess.run(["sha256sum", "--check", "--strict", "SHA256SUMS"],
                           cwd=out, check=True, capture_output=True)
            with (root / "reports/discovery/.user.lock").open("r+") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                execute(False)
            (system / "etc/passwd").unlink()
            execute(False)
            self.assertEqual(before, {p: p.read_bytes() for p in out.iterdir()})
            # A timed-out collector must also leave the previous reports intact.
            shim.write_text("#!" + sys.executable + "\nimport time\ntime.sleep(10)\n")
            execute(False, ("--timeout", "1"))
            self.assertEqual(before, {p: p.read_bytes() for p in out.iterdir()})

if __name__ == "__main__":
    unittest.main(verbosity=2)
