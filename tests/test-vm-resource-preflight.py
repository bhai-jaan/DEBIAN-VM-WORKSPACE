#!/usr/bin/env python3
"""AKWI offline resource policy and preflight tests; no live host inspection."""
import contextlib
import copy
import datetime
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
from types import SimpleNamespace
from unittest.mock import patch

SCRIPT = Path(sys.argv.pop(1) if len(sys.argv) > 1 and not sys.argv[1].startswith("-")
              else "scripts/vm-resource-preflight.sh").resolve()
POLICY = Path(sys.argv.pop(1) if len(sys.argv) > 1 and not sys.argv[1].startswith("-")
              else "config/vm-resource-policy.yml").resolve()
SOURCE = SCRIPT.read_text(encoding="utf-8").split("<<'PYTHON'\n", 1)[1].split("\nPYTHON\n", 1)[0]
NS = {"__name__": "fixture"}
exec(compile(SOURCE, str(SCRIPT), "exec"), NS)
GIB = 1024**3


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve() / "project"
        self.root.mkdir(mode=0o700)
        (self.root / "ansible.cfg").touch()
        (self.root / ".git").mkdir()
        self.home = self.root.parent / "home"
        self.home.mkdir(mode=0o700)
        self.config = self.root / "config"
        self.config.mkdir(mode=0o775)
        self.config.chmod(0o775)
        self.raw_policy = POLICY.read_bytes()
        self.policy = NS["load_policy"](self.raw_policy)
        self.policy_path = self.config / "vm-resource-policy.yml"
        self.policy_path.write_bytes(self.raw_policy)
        self.policy_path.chmod(0o644)
        self.parent = self.root / "reports"
        self.parent.mkdir(mode=0o700)
        self.discovery = self.parent / "discovery"
        self.discovery.mkdir(mode=0o700)
        self.now = datetime.datetime.now(datetime.timezone.utc)
        self.reports = {}
        self.provenance = {}
        self.timestamps = {}
        for module, flags in NS["INPUTS"].items():
            data = {
                "metadata": {"project": "AKWI", "version": "0.3.0",
                             "module": module + "-discovery", "schema_version": 1,
                             "generated_at": self.now.isoformat(),
                             "classification": "private-host-specific", "mode": "metadata_only",
                             "provisioning_authorized": False, "publication_approved": False,
                             **{flag: False for flag in flags}},
                "summary": {"status": "metadata_ready_for_review", "partial_collection": False,
                            "blocker_count": 0, "review_count": 0},
                "blockers": [], "findings": [],
            }
            if module == "vm-network":
                data["proposal"] = {"network_created": False, "observed_overlap_free": True}
                data["collection_status"] = {"normalized_metadata_stable": True}
            if module == "vm-storage":
                data["storage"] = {"path": str(self.home / "AKWI-VM"), "exists": False,
                                   "filesystem": {"device": "259:2", "mount_identity_observed": True,
                                                  "filesystem": "ext4"}}
            self.reports[module] = data
            self.write_source(module)
            self.refresh_source(module)
        self.live = {
            "cpu": {"online_logical_cpus": 16, "current_affinity_logical_cpus": 16,
                    "load_1": 1.2, "load_5": 1.0, "load_15": 0.8},
            "memory": {"total_bytes": 15 * GIB, "available_bytes": 10 * GIB,
                       "swap_total_bytes": 15 * GIB, "swap_used_bytes": 0},
            "storage": {"device": "259:2", "available_bytes": 409 * GIB, "total_bytes": 453 * GIB,
                        "available_inodes": 100000, "read_only": False,
                        "storage_root_exists": True, "mount_identity_previously_observed": True,
                        "filesystem_previously_observed": "ext4", "same_filesystem_as_root": True},
        }

    def write_source(self, module):
        directory = self.discovery / module
        directory.mkdir(mode=0o700, exist_ok=True)
        files = {module + ".json": json.dumps(self.reports[module]).encode(),
                 module + ".txt": b"PRIVATE FIXTURE REPORT"}
        manifest = "".join(hashlib.sha256(value).hexdigest() + "  " + name + "\n"
                           for name, value in files.items()).encode()
        files["SHA256SUMS"] = manifest
        for name, value in files.items():
            file = directory / name
            file.write_bytes(value)
            file.chmod(0o600)
        lock = self.discovery / ("." + module + ".lock")
        lock.touch()
        lock.chmod(0o600)

    def refresh_source(self, module):
        _, self.provenance[module], self.timestamps[module] = NS["verify_report"](
            self.discovery, module, self.now)

    def assess(self):
        return NS["assess"](self.policy, self.reports, self.provenance,
                            self.timestamps, self.live, self.now)

    def test_default_policy_math_and_no_authorization(self):
        data = self.assess()
        self.assertEqual(data["summary"]["status"], "review_required")
        self.assertTrue(data["summary"]["host_snapshot_capacity_pass"])
        self.assertEqual(data["summary"]["verified_inputs"], 3)
        calc = data["calculation"]
        self.assertEqual(calc["minimum_available_ram_bytes"], 9 * GIB)
        self.assertEqual(calc["minimum_available_storage_bytes"], 85 * GIB)
        self.assertEqual(calc["guest_cpu_limit"], 4)
        self.assertEqual(calc["ram_remaining_after_guest_and_overhead_bytes"], 5 * GIB)
        self.assertEqual(calc["storage_remaining_after_guest_and_overhead_bytes"], 374 * GIB)
        for key in ("provisioning_authorized", "resource_allocation_attempted", "vm_start_attempted",
                    "disk_creation_attempted", "network_changes_attempted", "docker_invoked",
                    "hypervisor_contacted", "publication_approved"):
            self.assertIs(data["metadata"][key], False)
        self.assertFalse(calc["resources_reserved"])
        self.assertFalse(calc["swap_counted_as_available_ram"])

    def test_cpu_affinity_reserve_and_share(self):
        self.live["cpu"]["current_affinity_logical_cpus"] = 4
        data = self.assess()
        self.assertIn("CPU_RESERVE_OR_SHARE_INSUFFICIENT", data["capacity_blockers"])
        self.assertFalse(data["summary"]["host_snapshot_capacity_pass"])

    def test_load_and_memory_pressure_no_swap_credit(self):
        self.live["cpu"]["load_5"] = 14
        self.live["memory"]["available_bytes"] = 8 * GIB
        self.live["memory"]["swap_total_bytes"] = 100 * GIB
        result = self.assess()
        self.assertIn("HOST_LOAD_ABOVE_POLICY", result["blockers"])
        self.assertIn("AVAILABLE_RAM_BELOW_GUEST_OVERHEAD_AND_RESERVE", result["blockers"])
        self.assertEqual(result["summary"]["status"], "blocked")

    def test_exact_threshold_and_insufficient_disk(self):
        self.live["memory"]["available_bytes"] = 9 * GIB
        self.live["storage"]["available_bytes"] = 85 * GIB
        self.assertTrue(self.assess()["summary"]["host_snapshot_capacity_pass"])
        self.live["storage"]["available_bytes"] -= 1
        self.assertIn("AVAILABLE_STORAGE_BELOW_DISK_OVERHEAD_AND_RESERVE", self.assess()["blockers"])

    def test_readonly_and_inode_exhaustion(self):
        for key, value in (("read_only", True), ("available_inodes", 0)):
            with self.subTest(key=key):
                old = self.live["storage"][key]
                self.live["storage"][key] = value
                self.assertIn("STORAGE_READ_ONLY_OR_NO_FREE_INODES", self.assess()["blockers"])
                self.live["storage"][key] = old

    def test_discovery_blockers_propagate(self):
        data = self.reports["virtualization"]
        data["blockers"] = ["REQUIRED_VIRTUALIZATION_TOOLS_NOT_OBSERVED"]
        data["summary"].update(status="blocked", blocker_count=1)
        self.write_source("virtualization")
        self.refresh_source("virtualization")
        self.live["storage"]["storage_root_exists"] = False
        result = self.assess()
        self.assertTrue(result["summary"]["host_snapshot_capacity_pass"])
        self.assertEqual(result["summary"]["status"], "blocked")
        self.assertIn("VIRTUALIZATION_REPORT_BLOCKED", result["blockers"])
        self.assertIn("VM_STORAGE_ROOT_NOT_CREATED", result["blockers"])

    def test_partial_stale_future_and_skew(self):
        self.provenance["virtualization"]["partial_collection"] = True
        self.timestamps["virtualization"] -= datetime.timedelta(days=2)
        self.timestamps["vm-network"] += datetime.timedelta(minutes=6)
        result = self.assess()
        for code in ("VIRTUALIZATION_REPORT_PARTIAL", "VIRTUALIZATION_REPORT_STALE_OR_FUTURE",
                     "VM_NETWORK_REPORT_STALE_OR_FUTURE", "DISCOVERY_REPORT_TIME_SKEW"):
            self.assertIn(code, result["blockers"])

    def test_network_overlap_and_unstable(self):
        for value in (False, None):
            self.reports["vm-network"]["proposal"]["observed_overlap_free"] = value
            self.assertIn("VM_SUBNET_OVERLAP_NOT_CLEARED", self.assess()["blockers"])
        self.reports["vm-network"]["proposal"]["observed_overlap_free"] = True
        self.reports["vm-network"]["collection_status"]["normalized_metadata_stable"] = False
        self.assertIn("VM_SUBNET_OVERLAP_NOT_CLEARED", self.assess()["blockers"])

    def test_mount_identity_and_filesystem_review(self):
        self.live["storage"]["mount_identity_previously_observed"] = False
        self.assertIn("STORAGE_FILESYSTEM_IDENTITY_REVIEW", self.assess()["blockers"])
        self.live["storage"]["mount_identity_previously_observed"] = True
        self.live["storage"]["filesystem_previously_observed"] = "tmpfs"
        self.assertIn("STORAGE_FILESYSTEM_IDENTITY_REVIEW", self.assess()["blockers"])

    def test_policy_duplicate_unsafe_and_unknown_keys(self):
        for raw in (self.raw_policy + b"\nmode: advisory_only\n",
                    self.raw_policy + b"\nunknown: true\n",
                    self.raw_policy.replace(b"false", b"true", 1),
                    self.raw_policy.replace(b"guest:", b"guest: &a", 1),
                    self.raw_policy.replace(b"4096", b"!!int 4096", 1),
                    self.raw_policy.replace(b"count: 1", b"count: 2"),
                    self.raw_policy.replace(b"storage_gib: 50", b"storage_gib: 1"),
                    self.raw_policy.replace(b"runtime_disk_budget_gib: 120", b"runtime_disk_budget_gib: 30")):
            with self.subTest(raw=raw[-50:]), self.assertRaises(ValueError):
                NS["load_policy"](raw)

    def test_policy_boolean_and_numeric_bounds(self):
        for original, replacement in ((b"vcpus: 2", b"vcpus: true"),
                                      (b"ram_mib: 4096", b"ram_mib: 999999999"),
                                      (b"max_report_age_minutes: 1440", b"max_report_age_minutes: 1441")):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                NS["load_policy"](self.raw_policy.replace(original, replacement, 1))

    def test_memory_parser_and_duplicate_values(self):
        raw = "MemTotal: 10000 kB\nMemAvailable: 6000 kB\nSwapTotal: 5000 kB\nSwapFree: 4000 kB\n"
        parsed = NS["memory_metadata"](raw)
        self.assertEqual(parsed["available_bytes"], 6000 * 1024)
        self.assertEqual(parsed["swap_used_bytes"], 1000 * 1024)
        for bad in (raw + "MemTotal: 10000 kB\n", raw.replace("6000", "11000"), raw[:20]):
            with self.assertRaises(ValueError):
                NS["memory_metadata"](bad)

    def test_storage_missing_root_never_created_and_device_mismatch(self):
        report = self.reports["vm-storage"]
        disk = self.live["storage"].copy()
        with patch.dict(NS, {"disk_metadata": lambda directory: disk.copy()}):
            result = NS["storage_metadata"](self.root, self.home, report)
            self.assertFalse(result["storage_root_exists"])
            self.assertFalse((self.home / "AKWI-VM").exists())
            disk["device"] = "9:9"
            with self.assertRaises(ValueError):
                NS["storage_metadata"](self.root, self.home, report)

    def test_storage_new_root_and_symlink_rejected(self):
        candidate = self.home / "AKWI-VM"
        candidate.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            NS["storage_metadata"](self.root, self.home, self.reports["vm-storage"])
        candidate.rmdir()
        candidate.symlink_to(self.root, target_is_directory=True)
        self.reports["vm-storage"]["storage"]["exists"] = True
        with self.assertRaises(ValueError):
            NS["storage_metadata"](self.root, self.home, self.reports["vm-storage"])

    def test_corrupt_json_txt_and_manifest(self):
        directory = self.discovery / "vm-network"
        for name in ("vm-network.json", "vm-network.txt", "SHA256SUMS"):
            self.write_source("vm-network")
            file = directory / name
            with file.open("ab") as stream:
                stream.write(b"bad")
            with self.assertRaises(ValueError):
                self.refresh_source("vm-network")
        self.write_source("vm-network")
        file = directory / "SHA256SUMS"
        file.write_text("0" * 64 + "  ../outside.json\n")
        with self.assertRaises(ValueError):
            self.refresh_source("vm-network")

    def test_unsafe_schema_flags_and_counts(self):
        module = "virtualization"
        original = copy.deepcopy(self.reports[module])
        for section, key, value in (("metadata", "schema_version", True),
                                    ("metadata", "kvm_device_opened", True),
                                    ("metadata", "publication_approved", True),
                                    ("summary", "blocker_count", 4)):
            self.reports[module] = copy.deepcopy(original)
            self.reports[module][section][key] = value
            self.write_source(module)
            with self.assertRaises(ValueError):
                self.refresh_source(module)

    def test_input_permissions_symlink_and_hardlink(self):
        file = self.discovery / "vm-network" / "vm-network.json"
        file.chmod(0o644)
        with self.assertRaises(ValueError):
            self.refresh_source("vm-network")
        file.chmod(0o600)
        alias = self.root / "linked"
        os.link(file, alias)
        with self.assertRaises(ValueError):
            self.refresh_source("vm-network")
        alias.unlink()
        file.rename(alias)
        file.symlink_to(alias)
        with self.assertRaises(OSError):
            self.refresh_source("vm-network")

    def test_output_permissions_checksums_and_preservation(self):
        data = self.assess()
        target = NS["publish"](self.parent, data)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        for name in NS["NAMES"]:
            self.assertEqual(stat.S_IMODE((target / name).stat().st_mode), 0o600)
        for line in (target / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((target / name).read_bytes()).hexdigest(), digest)
        old = (target / "preflight.json").read_bytes()
        with patch.dict(NS, {"exchange": lambda *args: (_ for _ in ()).throw(OSError("fixture"))}):
            with self.assertRaises(OSError):
                NS["publish"](self.parent, data)
        self.assertEqual((target / "preflight.json").read_bytes(), old)
        NS["publish"](self.parent, data)
        (target / "unexpected").touch()
        with self.assertRaises(ValueError):
            NS["publish"](self.parent, data)

    def run_main(self, strict=False):
        argv = [str(SCRIPT), str(self.root)] + (["--strict"] if strict else [])
        with patch.object(sys, "argv", argv), patch.object(NS["pwd"], "getpwuid",
                return_value=SimpleNamespace(pw_dir=str(self.home))), patch.dict(NS, {
                "live_metadata": lambda *args: self.live}), contextlib.redirect_stdout(io.StringIO()):
            return NS["main"]()

    def test_main_strict_locks_and_corruption_preserve_previous(self):
        if os.geteuid() == 0:
            self.skipTest("production main refuses root")
        self.assertEqual(self.run_main(), 0)
        self.assertEqual(self.run_main(True), 2)
        target = self.parent / NS["MODULE"] / "preflight.json"
        old = target.read_bytes()
        lock = self.discovery / ".vm-network.lock"
        with lock.open("r+") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.run_main()
        with (self.discovery / "vm-network" / "vm-network.txt").open("ab") as stream:
            stream.write(b"corruption")
        with self.assertRaises(ValueError):
            self.run_main()
        self.assertEqual(target.read_bytes(), old)

    def test_wrapper_help_invalid_args(self):
        result = subprocess.run(["bash", str(SCRIPT), "--help"], capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"verified", result.stdout)
        for flag in ("--apply", "--create", "--start"):
            result = subprocess.run(["bash", str(SCRIPT), flag], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
