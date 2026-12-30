#!/usr/bin/env python3
"""AKWI offline tests: synthetic host data; no live infrastructure queries."""
import contextlib
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(sys.argv.pop(1) if len(sys.argv) > 1 and not sys.argv[1].startswith("-")
              else "scripts/virtualization-discovery.sh").resolve()
SOURCE = SCRIPT.read_text(encoding="utf-8").split("<<'PYTHON'\n", 1)[1].split("\nPYTHON\n", 1)[0]
NS = {"__name__": "fixture"}
exec(compile(SOURCE, str(SCRIPT), "exec"), NS)
GIB = 1024**3


class FixtureHost:
    def __init__(self):
        self.cpus = "\n\n".join(
            f"processor: {i}\nmodel name: Fixture CPU\nphysical id: 0\n"
            f"core id: {i // 2}\nflags: fpu svm\n" for i in range(4))
        self.mem = ("MemTotal: 16777216 kB\nMemAvailable: 9961472 kB\n"
                    "SwapTotal: 15728640 kB\nSwapFree: 15728640 kB\n")
        self.available_tools = set(NS["TOOLS"]) - {
            "qemu-system-x86_64", "qemu-system-aarch64",
            "qemu-img", "virsh", "virt-install", "virt-manager", "cloud-init"}
        self.device = {"present": True, "character_device": True,
                       "readable": True, "writable": True, "mode": "0660"}
        self.modules = {"kvm": True, "kvm_amd": True, "kvm_intel": False}
        self.answers = {
            "virt": ("ok", "none"),
            "packages": ("ok", "bash\t5.3\tamd64\tinstalled\n"
                         "qemu-utils\t1.0\tamd64\tconfig-files\n"),
            "unit_files": ("ok", "docker.service enabled enabled\n"),
            "units": ("ok", "docker.service loaded active running Docker\n"),
        }
        self.queries = []
        self.free = 409 * GIB

    def architecture(self):
        return "x86_64"

    def read(self, name):
        return {"/proc/cpuinfo": self.cpus, "/proc/meminfo": self.mem}[name]

    def which(self, name):
        return name in self.available_tools

    def run(self, key):
        self.queries.append(key)
        return self.answers[key]

    def module(self, name):
        return self.modules[name]

    def kvm(self):
        return self.device.copy()

    def disk(self, directory):
        return {"total_bytes": 453 * GIB, "available_bytes": self.free}

    def docker_hints(self):
        return {"socket_observed": True, "docker0_observed": True,
                "bridge_name_candidates": 2, "container_count": None,
                "daemon_contacted": False}


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.host = FixtureHost()

    def collect(self):
        return NS["collect"](self.host, self.root)

    def ready(self):
        self.host.available_tools.update(
            ("qemu-system-x86_64", "qemu-img", "virsh", "virt-install"))

    def test_amd_host_missing_userspace(self):
        data = self.collect()
        self.assertEqual(data["cpu"]["amd_v_cpu_count"], 4)
        self.assertEqual(data["cpu"]["physical_core_hint"], 2)
        self.assertEqual(data["summary"]["status"], "blocked")
        self.assertEqual(data["blockers"], ["REQUIRED_VIRTUALIZATION_TOOLS_NOT_OBSERVED"])
        self.assertFalse(data["summary"]["partial_collection"])
        self.assertEqual(data["summary"]["virtualization_unit_files"], 0)
        self.assertEqual(data["packages"], [])
        self.assertEqual(set(self.host.queries), set(NS["COMMANDS"]))
        self.assertIsNone(data["docker_hints"]["container_count"])

    def test_intel_and_mixed_flags(self):
        self.host.cpus = self.host.cpus.replace("svm", "vmx")
        data = self.collect()
        self.assertEqual(data["cpu"]["intel_vt_x_cpu_count"], 4)
        self.host.cpus = self.host.cpus.replace("fpu vmx", "fpu", 1)
        self.assertIn("CPU_VIRTUALIZATION_NOT_CONFIRMED", self.collect()["blockers"])

    def test_missing_flags_unknown(self):
        self.host.cpus = "processor: 0\nmodel name: Fixture\n"
        data = self.collect()
        self.assertIsNone(data["cpu"]["amd_v_cpu_count"])
        self.assertTrue(data["summary"]["partial_collection"])

    def test_missing_module_and_device_permissions(self):
        self.host.modules["kvm"] = False
        self.host.device["writable"] = False
        data = self.collect()
        self.assertIn("KVM_MODULE_NOT_OBSERVED", data["blockers"])
        self.assertIn("KVM_ACCESS_NOT_CONFIRMED", data["blockers"])

    def test_missing_device_is_observation(self):
        self.host.device = {"present": False, "character_device": False,
                            "readable": False, "writable": False}
        data = self.collect()
        self.assertEqual(data["collection_status"]["kvm_device"], "ok")
        self.assertIn("KVM_ACCESS_NOT_CONFIRMED", data["blockers"])

    def test_permission_error_is_partial(self):
        with patch.object(self.host, "kvm", side_effect=PermissionError):
            data = self.collect()
        self.assertIsNone(data["kvm_device"])
        self.assertEqual(data["collection_status"]["kvm_device"], "permission_denied")

    def test_installed_packages_and_units(self):
        self.host.answers["packages"] = ("ok", "qemu-utils\t1.0\tamd64\tinstalled\n"
                                        "libvirt0\t2.0\tamd64\tinstalled\n"
                                        "bash\t5.3\tamd64\tinstalled\n")
        self.host.answers["unit_files"] = ("ok", "virtqemud.socket enabled enabled\n"
                                           "docker.service enabled enabled\n")
        self.host.answers["units"] = ("ok", "virtqemud.socket loaded active listening Fixture\n")
        data = self.collect()
        self.assertEqual(data["summary"]["installed_virtualization_packages"], 2)
        self.assertEqual(data["summary"]["virtualization_unit_files"], 1)
        self.assertEqual(data["service_units"][0]["sub"], "listening")

    def test_timeout_missing_and_malformed(self):
        self.host.answers["virt"] = ("timeout", "")
        self.host.answers["packages"] = ("unavailable", "")
        self.host.answers["units"] = ("ok", "invalid\n")
        data = self.collect()
        self.assertIsNone(data["packages"])
        self.assertEqual(data["collection_status"]["virt"], "timeout")
        self.assertEqual(data["collection_status"]["units"], "malformed")
        self.assertTrue(data["summary"]["partial_collection"])

    def test_resources_and_nested_guest_review(self):
        self.ready()
        self.host.mem = self.host.mem.replace("9961472", "1024")
        self.host.free = 5 * GIB
        self.host.answers["virt"] = ("ok", "kvm")
        data = self.collect()
        self.assertEqual(data["summary"]["status"], "review_required")
        self.assertEqual(set(data["findings"]), {
            "AVAILABLE_MEMORY_REVIEW", "AVAILABLE_STORAGE_REVIEW",
            "GUEST_OR_CONTAINER_NESTED_VIRTUALIZATION_REVIEW"})

    def test_ready_is_not_authorization(self):
        self.ready()
        data = self.collect()
        self.assertEqual(data["summary"]["status"], "metadata_ready_for_review")
        for key in ("provisioning_authorized", "hypervisor_contacted",
                    "kvm_device_opened", "publication_approved"):
            self.assertIs(data["metadata"][key], False)

    def test_command_allowlist_and_no_virtualization(self):
        real = NS["Host"]()
        with patch.object(real, "which", return_value=True), \
             patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(
                 ["systemd-detect-virt"], 1, "none\n", "")) as run:
            self.assertEqual(real.run("virt"), ("ok", "none"))
            self.assertEqual(run.call_args.args[0], ("systemd-detect-virt",))
            self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(run.call_args.kwargs["timeout"], 8)
            with self.assertRaises(KeyError):
                real.run("docker")
        with patch.object(real, "which", return_value=True), \
             patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("x", 8)):
            self.assertEqual(real.run("packages"), ("timeout", ""))

    def publish(self):
        old = os.umask(0o077)
        try:
            return NS["publish"](self.root, self.collect())
        finally:
            os.umask(old)

    def test_private_reports_and_atomic_refresh(self):
        target = self.publish()
        first = (target / "virtualization.json").read_bytes()
        self.ready()
        self.assertEqual(self.publish(), target)
        self.assertNotEqual(first, (target / "virtualization.json").read_bytes())
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        for entry in target.iterdir():
            self.assertEqual(stat.S_IMODE(entry.stat().st_mode), 0o600)
        for line in (target / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((target / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(json.loads((target / "virtualization.json").read_text())["summary"]["status"],
                         "metadata_ready_for_review")
        self.assertEqual(list(self.root.iterdir()), [target])

    def test_failed_refresh_preserves_previous(self):
        target = self.publish()
        before = {entry.name: entry.read_bytes() for entry in target.iterdir()}
        with patch.dict(NS, {"exchange": lambda *args: (_ for _ in ()).throw(OSError("fixture"))}):
            with self.assertRaises(OSError):
                self.publish()
        self.assertEqual(before, {entry.name: entry.read_bytes() for entry in target.iterdir()})

    def test_symlink_and_unexpected_files_refused(self):
        target = self.root / "virtualization"
        unrelated = self.root / "unrelated"
        unrelated.mkdir(mode=0o700)
        target.symlink_to(unrelated, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.publish()
        self.assertEqual(list(unrelated.iterdir()), [])
        target.unlink()
        target = self.publish()
        (target / "keep").write_text("unrelated")
        with self.assertRaises(ValueError):
            self.publish()
        self.assertEqual((target / "keep").read_text(), "unrelated")

    def test_main_lock_and_strict(self):
        (self.root / ".git").mkdir()
        (self.root / "ansible.cfg").touch()
        parent = self.root / "reports" / "discovery"
        parent.mkdir(mode=0o700, parents=True)
        parent.parent.chmod(0o700)
        lock = parent / ".virtualization.lock"
        lock.touch(mode=0o600)
        lock.chmod(0o600)
        old = os.umask(0o077)
        try:
            with patch.dict(NS, {"Host": lambda: self.host}), \
                 patch.object(sys, "argv", ["script", str(self.root), "--strict"]), \
                 contextlib.redirect_stdout(io.StringIO()):
                with lock.open("rb") as stream:
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    with self.assertRaises(BlockingIOError):
                        NS["main"]()
                self.assertEqual(NS["main"](), 2)
                self.ready()
                self.assertEqual(NS["main"](), 0)
        finally:
            os.umask(old)

    def test_wrapper_help_and_mutating_options_rejected(self):
        for args, expected in ((["--help"], 0), (["--install"], 1),
                               (["--create"], 1), (["--execute"], 1)):
            result = subprocess.run(["bash", str(SCRIPT), *args], stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, expected, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
