#!/usr/bin/env python3
"""AKWI VM storage offline tests using only temporary synthetic image files."""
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
from types import SimpleNamespace
from unittest.mock import patch

SCRIPT = Path(sys.argv.pop(1) if len(sys.argv) > 1 and not sys.argv[1].startswith("-")
              else "scripts/vm-storage-discovery.sh").resolve()
SOURCE = SCRIPT.read_text(encoding="utf-8").split("<<'PYTHON'\n", 1)[1].split("\nPYTHON\n", 1)[0]
NS = {"__name__": "fixture"}
exec(compile(SOURCE, str(SCRIPT), "exec"), NS)
GIB = 1024**3
SECRET = b"FIXTURE_IMAGE_CONTENT_NOT_TO_BE_READ"


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.home = self.base / "home"
        self.root = self.base / "akwi"
        self.home.mkdir(mode=0o700)
        self.root.mkdir(mode=0o700)
        self.storage = self.home / "AKWI-VM"
        dev = self.home.stat().st_dev
        self.mounts = [{"id": 1, "device": f"{os.major(dev)}:{os.minor(dev)}",
                        "mountpoint": Path("/"), "filesystem": "ext4"}]
        self.space = {"device": self.mounts[0]["device"], "mount_identity_observed": True,
                      "mountpoint": "/", "filesystem": "ext4",
                      "total_bytes": 453 * GIB, "available_bytes": 409 * GIB,
                      "read_only": False, "available_inodes": 100000}

    def make_storage(self):
        self.storage.mkdir(mode=0o700)
        (self.storage / "disks").mkdir(mode=0o700)

    def collect(self, space=None, qemu=False):
        value = self.space if space is None else space
        with patch.dict(NS, {"filesystem": lambda *a: value.copy(),
                             "physical_hint": lambda *a: "nvme0n1",
                             "standard_directory": lambda: False}), \
             patch.object(NS["shutil"], "which", return_value="/mock/qemu-img" if qemu else None):
            return NS["collect"](self.root, self.home, self.mounts)

    def scan(self):
        fd = NS["open_directory"](self.storage)
        try:
            return NS["scan_images"](fd, self.storage, self.mounts)
        finally:
            os.close(fd)

    def test_missing_root_never_created(self):
        data = self.collect()
        self.assertFalse(self.storage.exists())
        self.assertEqual(data["summary"]["status"], "blocked")
        self.assertEqual(data["summary"]["available_storage_bytes"], 409 * GIB)
        self.assertIsNone(data["summary"]["image_candidates"])
        self.assertIn("VM_STORAGE_ROOT_NOT_CREATED", data["blockers"])
        self.assertIn("QEMU_IMG_NOT_OBSERVED", data["findings"])
        self.assertFalse(data["summary"]["partial_collection"])

    def test_empty_root_and_no_authorization(self):
        self.make_storage()
        data = self.collect(qemu=True)
        self.assertEqual(data["summary"]["status"], "metadata_ready_for_review")
        self.assertEqual(data["summary"]["image_candidates"], 0)
        for flag in ("provisioning_authorized", "disk_allocation_attempted",
                     "image_contents_read", "qemu_invoked", "publication_approved"):
            self.assertIs(data["metadata"][flag], False)
        self.assertFalse(data["planning"]["independent_backup_storage_verified"])

    def test_sparse_images_and_format_hints(self):
        self.make_storage()
        image = self.storage / "disks" / "demo.qcow2"
        with image.open("wb") as stream:
            stream.truncate(32 * 1024**2)
        (self.storage / "disks" / "boot.ISO").write_bytes(SECRET)
        (self.storage / "disks" / "unknown.img").write_bytes(b"fixture")
        scan = self.scan()
        entries = {row["format_hint"]: row for row in scan["image_candidates"]}
        self.assertEqual(set(entries), {"qcow2", "iso", "ambiguous_img"})
        self.assertEqual(entries["qcow2"]["apparent_bytes"], 32 * 1024**2)
        self.assertEqual(entries["qcow2"]["allocated_bytes_hint"], image.stat().st_blocks * 512)
        self.assertIsNone(entries["qcow2"]["virtual_capacity_bytes"])
        self.assertFalse(entries["qcow2"]["format_verified"])
        self.assertNotIn(SECRET.decode(), json.dumps(scan))

    def test_no_regular_file_open(self):
        self.make_storage()
        image = self.storage / "disks" / "demo.qcow2"
        image.write_bytes(SECRET)
        before = image.stat()
        real_open = os.open
        def directory_only(name, flags, *args, **kwargs):
            self.assertTrue(flags & os.O_DIRECTORY)
            return real_open(name, flags, *args, **kwargs)
        with patch.object(os, "open", side_effect=directory_only):
            self.assertEqual(len(self.scan()["image_candidates"]), 1)
        self.assertEqual(before.st_atime_ns, image.stat().st_atime_ns)
        self.assertEqual(before.st_mtime_ns, image.stat().st_mtime_ns)

    def test_hardlinks_deduplicated(self):
        self.make_storage()
        image = self.storage / "disks" / "a.raw"
        image.write_bytes(SECRET)
        os.link(image, image.with_name("b.raw"))
        scan = self.scan()
        self.assertEqual(len(scan["image_candidates"]), 2)
        self.assertEqual(scan["counters"]["unique_apparent_bytes"], len(SECRET))
        self.assertIn("HARDLINK_REVIEW", scan["findings"])

    def test_symlink_special_and_unknown_directory(self):
        self.make_storage()
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "secret.raw").write_bytes(SECRET)
        (self.storage / "disks" / "link").symlink_to(outside)
        os.mkfifo(self.storage / "disks" / "fifo.raw")
        unknown = self.storage / "other"
        unknown.mkdir()
        (unknown / "ignored.qcow2").touch()
        scan = self.scan()
        self.assertEqual(scan["image_candidates"], [])
        self.assertEqual(set(scan["findings"]), {"SYMLINK_SKIPPED",
                         "SPECIAL_FILE_SKIPPED", "UNRECOGNIZED_TOP_LEVEL_DIRECTORY_SKIPPED"})

    def test_nested_mount_skipped_even_same_device(self):
        self.make_storage()
        nested = self.storage / "disks" / "nested"
        nested.mkdir()
        (nested / "ignored.raw").touch()
        self.mounts.append(dict(self.mounts[0], id=2, mountpoint=nested))
        scan = self.scan()
        self.assertIn("NESTED_MOUNT_SKIPPED", scan["findings"])
        self.assertEqual(scan["image_candidates"], [])

    def test_entry_and_depth_limits(self):
        self.make_storage()
        for i in range(5):
            (self.storage / "disks" / f"{i}.raw").touch()
        with patch.dict(NS, {"MAX_ENTRIES": 3}):
            self.assertIn("ENTRY_LIMIT_REACHED", self.scan()["findings"])
        (self.storage / "disks" / "deep").mkdir()
        with patch.dict(NS, {"MAX_DEPTH": 1}):
            self.assertIn("DEPTH_LIMIT_REACHED", self.scan()["findings"])

    def test_root_symlink_permissions_and_overlap(self):
        self.storage.symlink_to(self.root, target_is_directory=True)
        self.assertIn("VM_STORAGE_ROOT_UNSAFE", self.collect()["blockers"])
        self.storage.unlink()
        self.make_storage()
        self.storage.chmod(0o755)
        self.assertIn("VM_STORAGE_ROOT_UNSAFE", self.collect()["blockers"])
        self.storage.chmod(0o700)
        result = NS["inspect_storage"](self.storage / "checkout", self.home, self.mounts)
        self.assertIn("STORAGE_OVERLAPS_AKWI_CHECKOUT", result["blockers"])

    def test_capacity_reserve_readonly_and_inodes(self):
        self.make_storage()
        data = self.collect(dict(self.space, available_bytes=79 * GIB,
                                 read_only=True, available_inodes=0), qemu=True)
        self.assertIn("INSUFFICIENT_SPACE_FOR_INITIAL_DISK_AND_RESERVE", data["blockers"])
        self.assertIn("STORAGE_FILESYSTEM_READ_ONLY", data["blockers"])
        self.assertIn("NO_FREE_INODES", data["blockers"])
        self.assertEqual(data["planning"]["free_after_reserve_bytes"], 29 * GIB)

    def test_unknown_filesystem_blocks_scan(self):
        self.make_storage()
        with patch.dict(NS, {"scan_images": lambda *args: self.fail("unexpected scan")}):
            data = self.collect(dict(self.space, filesystem="nfs"), qemu=True)
        self.assertIn("STORAGE_FILESYSTEM_REQUIRES_REVIEW", data["blockers"])
        self.assertIsNone(data["storage"]["scan"])

    def test_mount_parser_and_unknown_identity(self):
        rows = NS["parse_mountinfo"](
            "1 0 259:2 / / rw - ext4 /dev/nvme0n1p2 rw\n"
            "2 1 8:1 / /mnt/my\\040disk rw - ext4 /dev/sda1 rw\n")
        self.assertEqual(rows[1]["mountpoint"], Path("/mnt/my disk"))
        with self.assertRaises(ValueError):
            NS["parse_mountinfo"]("broken")
        result = NS["filesystem"](self.home, [])
        self.assertFalse(result["mount_identity_observed"])

    def test_partial_on_error(self):
        with patch.dict(NS, {"inspect_storage": lambda *a: (_ for _ in ()).throw(PermissionError())}):
            data = self.collect()
        self.assertTrue(data["summary"]["partial_collection"])
        self.assertEqual(data["collection_status"]["storage_inventory"], "permission_denied")
        self.assertIn("STORAGE_ASSESSMENT_UNAVAILABLE", data["blockers"])

    def publish(self):
        old = os.umask(0o077)
        try:
            return NS["publish"](self.root, self.collect())
        finally:
            os.umask(old)

    def test_reports_checksum_permissions_and_refresh(self):
        folder = self.publish()
        before = (folder / "vm-storage.json").read_bytes()
        self.make_storage()
        self.assertEqual(folder, self.publish())
        self.assertNotEqual(before, (folder / "vm-storage.json").read_bytes())
        self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
        for entry in folder.iterdir():
            self.assertEqual(stat.S_IMODE(entry.stat().st_mode), 0o600)
        for line in (folder / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((folder / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(list(self.root.iterdir()), [folder])

    def test_failed_exchange_and_unexpected_file_preservation(self):
        folder = self.publish()
        before = {p.name: p.read_bytes() for p in folder.iterdir()}
        with patch.dict(NS, {"exchange": lambda *a: (_ for _ in ()).throw(OSError())}):
            with self.assertRaises(OSError):
                self.publish()
        self.assertEqual(before, {p.name: p.read_bytes() for p in folder.iterdir()})
        (folder / "keep").write_text("unrelated")
        with self.assertRaises(ValueError):
            self.publish()
        self.assertEqual((folder / "keep").read_text(), "unrelated")

    def test_unsafe_report_symlink(self):
        target = self.root / "vm-storage"
        target.symlink_to(self.home, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.publish()
        self.assertEqual(list(self.home.iterdir()), [])

    def test_main_lock_and_mount_change(self):
        (self.root / ".git").mkdir()
        (self.root / "ansible.cfg").touch()
        parent = self.root / "reports" / "discovery"
        parent.mkdir(mode=0o700, parents=True)
        parent.parent.chmod(0o700)
        lock = parent / ".vm-storage.lock"
        lock.touch(mode=0o600)
        old = os.umask(0o077)
        try:
            with patch.object(NS["pwd"], "getpwuid", return_value=SimpleNamespace(pw_dir=str(self.home))), \
                 patch.object(sys, "argv", ["script", str(self.root), "--strict"]), \
                 patch.dict(NS, {"mountinfo": lambda: self.mounts,
                                 "collect": lambda *a: {"summary": {"status": "blocked"}}}), \
                 contextlib.redirect_stdout(io.StringIO()):
                with lock.open("rb") as stream:
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    with self.assertRaises(BlockingIOError):
                        NS["main"]()
                with patch.dict(NS, {"mountinfo": unittest.mock.Mock(
                        side_effect=[self.mounts, self.mounts + [{"id": 2}]] )}):
                    with self.assertRaises(ValueError):
                        NS["main"]()
                self.assertFalse((parent / "vm-storage").exists())
        finally:
            os.umask(old)

    def test_wrapper_refuses_mutating_options(self):
        for args, expected in ((["--help"], 0), (["--create"], 1),
                               (["--allocate"], 1), (["--mount"], 1)):
            result = subprocess.run(["bash", str(SCRIPT), *args], stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, expected, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
