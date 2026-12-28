#!/usr/bin/env python3
"""AKWI package discovery tests; mock package commands and use temp fixtures."""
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
              "scripts/package-discovery.sh").resolve()
CODE = compile(SCRIPT.read_text(encoding="utf-8").split("<<'PYTHON'\n", 1)[1]
               .split("\nPYTHON\n", 1)[0], str(SCRIPT), "exec")
MODULE = {"__name__": "akwi_package_test"}
exec(CODE, MODULE)
Collector = MODULE["Collector"]
InventoryError = MODULE["InventoryError"]
SECRET = "PRIVATE_TEST_VALUE_MUST_NOT_APPEAR"

def row(name, arch="amd64", ver="1.2-3", state="installed",
        want="install", error="ok", size="10", essential="no"):
    return "\t".join((name, arch, ver, state, want, error, size, essential, "optional", "utils"))

DPKG = "\n".join([
    row("bash", essential="yes"), row("libdemo"), row("libdemo", "i386"),
    row("docs", "all", want="hold"), row("removed", state="config-files"),
    row("broken", state="half-configured"), row("flagged", error="reinstreq"),
]) + "\n"

class CollectorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.system = self.root / "system"
        self.home = self.root / "home"
        self.projects = self.home / "Downloads"
        self.projects.mkdir(parents=True)
        self.out = self.root / "out"
        self.out.mkdir()
        self.akwi = self.root / "akwi"
        self.akwi.mkdir()
        self.sources = self.system / "etc/apt/sources.list.d"
        self.sources.mkdir(parents=True)

    def collect(self, mode="ok", marks=None):
        marks = marks or {"showmanual": "bash\nlibdemo\ndocs\n",
                          "showauto": "libdemo:i386\nflagged\n", "showhold": "docs\n"}
        def fixture(args, **kwargs):
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(kwargs["timeout"], 3)
            self.assertNotIn("APT_CONFIG", kwargs["env"])
            self.assertNotIn("DPKG_ROOT", kwargs["env"])
            command = Path(args[0]).name
            if command == "dpkg-query":
                self.assertEqual(args[1:2], ["-W"])
                self.assertTrue(args[2].startswith("-f="))
                if mode == "dpkg_timeout":
                    raise subprocess.TimeoutExpired(args, 3)
                reply = DPKG + ("broken row with " + SECRET + "\n" if mode == "malformed" else "")
            elif command == "dpkg":
                self.assertIn(args[1:], [["--print-architecture"], ["--print-foreign-architectures"]])
                reply = "amd64\n" if args[1] == "--print-architecture" else "i386\n"
            elif command == "apt-mark":
                self.assertEqual(args[1:5], ["-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache="])
                self.assertIn(args[-1], marks)
                if mode == "apt_timeout":
                    raise subprocess.TimeoutExpired(args, 3)
                if mode == "apt_failure":
                    return subprocess.CompletedProcess(args, 1, "", SECRET)
                reply = marks[args[-1]]
            else:
                self.fail("Unexpected command: " + command)
            return subprocess.CompletedProcess(args, 0, reply, SECRET)

        def which(name):
            return None if name in ("snap", "flatpak") or (mode == "apt_missing" and name == "apt-mark") else "/mock/" + name
        with patch.dict(os.environ, {"APT_CONFIG": "/fake", "DPKG_ROOT": "/fake"}):
            # Construct after the environment is patched to test sanitization.
            collector = Collector("0.3.0", self.akwi, [str(self.projects)], 2, 3,
                                  system_root=self.system, home=self.home)
            with patch.object(shutil, "which", side_effect=which), patch.object(subprocess, "run", side_effect=fixture):
                report = collector.collect()
        MODULE["write_reports"](report, self.out)
        for file in ("package.json", "package.txt"):
            self.assertNotIn(SECRET, (self.out / file).read_text(encoding="utf-8"))
        return report

    def test_package_identity_and_marks(self):
        report = self.collect()
        summary = report["summary"]
        self.assertEqual(summary["installed_packages"], 5)
        self.assertEqual(summary["manual_packages"], 3)
        self.assertEqual(summary["automatic_packages"], 2)
        self.assertEqual(summary["unknown_install_reason"], 0)
        self.assertEqual(summary["held_packages"], 1)
        self.assertEqual(summary["essential_packages"], 1)
        self.assertEqual(summary["incomplete_dpkg_records"], 1)
        self.assertEqual(report["other_dpkg_states"]["config-files"], 1)
        self.assertEqual(report["architectures"], {"native": "amd64", "foreign": ["i386"]})
        self.assertEqual(summary["recorded_installed_size_kib"], 50)
        codes = [f["code"] for f in report["findings"]]
        self.assertIn("DPKG_ERROR_FLAGS", codes)
        self.assertIn("DPKG_INCOMPLETE_STATES", codes)
        self.assertFalse(summary["partial_collection"])

    def test_unavailable_timeout_failed_marks(self):
        for mode in ("apt_missing", "apt_timeout", "apt_failure"):
            with self.subTest(mode=mode):
                report = self.collect(mode)
                self.assertTrue(report["summary"]["partial_collection"])
                self.assertEqual(report["summary"]["unknown_install_reason"], 5)
                self.assertEqual(report["summary"]["held_packages"], 1)
                self.assertEqual(report["summary"]["unknown_hold_status"], 4)

    def test_malformed_conflicting_marks(self):
        report = self.collect("malformed",
                              {"showmanual": "bash\nmissing\n", "showauto": "bash\n", "showhold": ""})
        self.assertTrue(report["summary"]["partial_collection"])
        self.assertEqual(report["unresolved_apt_marks"]["manual"], 1)
        self.assertEqual(report["summary"]["unknown_install_reason"], 5)
        self.assertIn("APT_MARK_CONFLICT", [x["code"] for x in report["findings"]])

    def test_required_dpkg_timeout(self):
        with self.assertRaises(InventoryError):
            self.collect("dpkg_timeout")
        self.assertFalse((self.out / "package.json").exists())

    def test_repository_formats_and_privacy(self):
        (self.sources / "demo.list").write_text(
            "deb [arch=amd64 signed-by=/private/" + SECRET + "] "
            "https://alice:" + SECRET + "@example.org/" + SECRET + "?token=" + SECRET
            + " kali-rolling main contrib non-free-firmware\n"
            "# deb https://disabled.example.org stable main\n", encoding="utf-8")
        (self.sources / "other.sources").write_text(
            "Types: deb deb-src\nURIs: https://mirror.example.org/private/" + SECRET + "\n"
            " https://mirror2.example.org/path\nSuites: stable testing\n"
            "Components: main\nEnabled: no\nTrusted: yes\n"
            "Signed-By:\n -----BEGIN PGP PUBLIC KEY BLOCK-----\n " + SECRET +
            "\n -----END PGP PUBLIC KEY BLOCK-----\nX-Private: " + SECRET + "\n", encoding="utf-8")
        report = self.collect()
        entries = report["apt_sources"]
        self.assertEqual(len(entries), 3)
        self.assertEqual(entries[0]["endpoints"], [{"scheme": "https", "host": "example.org"}])
        self.assertTrue(entries[0]["signed_by_configured"])
        self.assertFalse(entries[1]["enabled"])
        self.assertEqual(entries[2]["suites"], ["stable", "testing"])
        self.assertEqual(len(entries[2]["endpoints"]), 2)
        self.assertFalse(entries[2]["enabled"])
        self.assertTrue(entries[2]["trusted_override"])
        self.assertIn("APT_TRUST_OVERRIDE_REVIEW", [x["code"] for x in report["findings"]])

    def test_optional_markers_and_appimage_exclusions(self):
        snap = self.system / "var/lib/snapd/sequence"
        snap.mkdir(parents=True)
        (snap / "example.json").write_text(SECRET)
        flatpak = self.home / ".local/share/flatpak/app/org.example.App"
        flatpak.mkdir(parents=True)
        candidate = self.projects / "Example.AppImage"
        candidate.write_text(SECRET)
        candidate.chmod(0o700)
        (self.projects / "backups").mkdir()
        (self.projects / "backups/old.appimage").touch()
        (self.projects / "linked.AppImage").symlink_to(candidate)
        deep = self.projects / "a/b/c"
        deep.mkdir(parents=True)
        (deep / "deep.AppImage").touch()
        report = self.collect()
        self.assertEqual(report["summary"]["snap_candidates"], 1)
        self.assertEqual(report["summary"]["flatpak_candidates"], 1)
        self.assertEqual(report["summary"]["appimage_candidates"], 1)
        self.assertTrue(report["appimage_candidates"][0]["executable_bit"])
        self.assertFalse(report["optional_packages"]["snap"]["cli_available"])

class WrapperTests(unittest.TestCase):
    def test_private_reports_and_failure_preservation(self):
        # Full Bash wrapper in temporary AKWI root, mocked package commands.
        # A Python shim redirects optional filesystem metadata to fixture roots.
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
            home = root / "home"
            home.mkdir()
            system = root / "system"
            system.mkdir()
            scan = home / "Downloads"
            scan.mkdir()
            def executable(name, body):
                path = fake / name
                path.write_text("#!/bin/sh\n" + body + "\n")
                path.chmod(0o700)
                return path
            dpkg_query = executable("dpkg-query", "cat " + str(root / "dpkg.txt"))
            (root / "dpkg.txt").write_text(DPKG)
            executable("dpkg", 'case "$1" in --print-architecture) echo amd64;; --print-foreign-architectures) echo i386;; *) exit 98;; esac')
            executable("apt-mark", 'case "$5" in showmanual) printf "bash\\nlibdemo\\ndocs\\n";; showauto) printf "libdemo:i386\\nflagged\\n";; showhold) echo docs;; *) exit 98;; esac')
            # Only this shim uses the embedded collector with isolated filesystem paths.
            shim = fake / "python3"
            shim.write_text("#!" + sys.executable + "\n" +
                "import sys\nfrom pathlib import Path\nsys.argv.pop(1)\n"
                "ns={'__name__':'fixture'}\nexec(compile(sys.stdin.read(),'<fixture>','exec'),ns)\n"
                "real=ns['Collector']\n"
                "ns['Collector']=lambda *args: real(*args,system_root=Path(" + repr(str(system)) +
                "),home=Path(" + repr(str(home)) + "))\nns['main']()\n")
            shim.chmod(0o700)
            for cmd in ("apt", "apt-get", "snap", "flatpak", "sudo", "systemctl", "docker"):
                executable(cmd, "touch " + str(root / "unexpected-command") + "\nexit 98")
            env = {**os.environ, "HOME": str(home), "PATH": str(fake) + os.pathsep + os.environ["PATH"]}
            def execute(success=True):
                result = subprocess.run(["bash", str(script)], cwd=root, env=env,
                                        capture_output=True, text=True, timeout=20)
                self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
                self.assertFalse((root / "unexpected-command").exists())
            execute()
            out = root / "reports/discovery/package"
            self.assertEqual(out.stat().st_mode & 0o777, 0o700)
            before = {p: p.read_bytes() for p in out.iterdir()}
            self.assertEqual(set(p.name for p in before), {"package.json", "package.txt", "SHA256SUMS"})
            for p in before:
                self.assertEqual(p.stat().st_mode & 0o777, 0o600)
            subprocess.run(["sha256sum", "--check", "--strict", "SHA256SUMS"],
                           cwd=out, check=True, capture_output=True)
            with (root / "reports/discovery/.package.lock").open("r+") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                execute(False)
            dpkg_query.write_text("#!/bin/sh\nexit 99\n")
            execute(False)
            self.assertEqual(before, {p: p.read_bytes() for p in out.iterdir()})

if __name__ == "__main__":
    unittest.main(verbosity=2)
