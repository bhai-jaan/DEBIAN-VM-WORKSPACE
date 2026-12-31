#!/usr/bin/env bash
# AKWI v0.3.0 - VM storage metadata discovery, not disk provisioning.
set -Eeuo pipefail
umask 077

if [[ $# -eq 1 && ( $1 == --help || $1 == -h ) ]]; then
    cat <<'HELP'
Usage: scripts/vm-storage-discovery.sh [--dry-run] [--strict]
  Default and --dry-run: inspect metadata and write private reports.
  --strict: exit 2 when storage planning is blocked or needs review.
  --help: display help.
Scope: ~/AKWI-VM (existing directory only), root/home/project filesystem metadata,
       conventional Libvirt image directory presence only.
No image reads, QEMU commands, disk allocation, mounts or service changes.
Reports: reports/discovery/vm-storage/{vm-storage.json,vm-storage.txt,SHA256SUMS}
Exit 1: operational or report publication failure.
HELP
    exit 0
fi
for arg in "$@"; do
    case "$arg" in
        --dry-run|--strict) ;;
        *) printf '[ERROR] Invalid argument; see --help.\n' >&2; exit 1 ;;
    esac
done
for tool in python3 timeout; do
    command -v "$tool" >/dev/null || {
        printf '[ERROR] Missing required tool: %s\n' "$tool" >&2
        exit 1
    }
done
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
printf '\nAKWI v0.3.0 - VM STORAGE DISCOVERY\n\n'
timeout --kill-after=5s 90s python3 -I - "$ROOT" "$@" <<'PYTHON'
import ctypes
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import sys
import tempfile

MODULE = "vm-storage"
NAMES = {"vm-storage.json", "vm-storage.txt", "SHA256SUMS"}
GIB = 1024**3
RESERVE = 50 * GIB
INITIAL_DISK = 30 * GIB
DISK_BUDGET = 120 * GIB
MAX_ENTRIES = 10000
MAX_DEPTH = 8
IMAGE_TYPES = {
    ".qcow2": "qcow2", ".qcow": "qcow", ".raw": "raw", ".img": "ambiguous_img",
    ".vmdk": "vmdk", ".vdi": "vdi", ".vhd": "vhd", ".vhdx": "vhdx",
    ".iso": "iso",
}
SCAN_ROOTS = {"disks", "images", "snapshots", "instances", "staging", "recovery"}
LOCAL_FILESYSTEMS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs"}
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def unescape_mount(value):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value)


def parse_mountinfo(raw):
    rows = []
    for line in raw.splitlines():
        left, right = line.split(" - ", 1)
        a, b = left.split(), right.split()
        if len(a) < 6 or len(b) < 3 or not re.fullmatch(r"\d+:\d+", a[2]):
            raise ValueError("invalid mountinfo")
        point = Path(unescape_mount(a[4]))
        if not point.is_absolute():
            raise ValueError("invalid mountpoint")
        rows.append({"id": int(a[0]), "device": a[2], "mountpoint": point,
                     "filesystem": b[0]})
    if not any(row["mountpoint"] == Path("/") for row in rows):
        raise ValueError("root mount unavailable")
    return rows


def mountinfo():
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as stream:
        raw = stream.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("mountinfo too large")
    return parse_mountinfo(raw)


def overlap(a, b):
    return a == b or a in b.parents or b in a.parents


def filesystem(directory, mounts, fd=None):
    info = os.stat(directory) if fd is None else os.fstat(fd)
    size = os.statvfs(directory) if fd is None else os.fstatvfs(fd)
    dev = f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}"
    matches = [row for row in mounts
               if row["device"] == dev and
               (row["mountpoint"] == directory or row["mountpoint"] in directory.parents)]
    matches.sort(key=lambda row: len(row["mountpoint"].parts), reverse=True)
    top = [row for row in matches if len(row["mountpoint"].parts) ==
           len(matches[0]["mountpoint"].parts)] if matches else []
    match = top[0] if len(top) == 1 else None
    return {
        "device": dev, "mount_identity_observed": match is not None,
        "mountpoint": str(match["mountpoint"]) if match else None,
        "filesystem": match["filesystem"] if match else None,
        "total_bytes": size.f_blocks * size.f_frsize,
        "available_bytes": size.f_bavail * size.f_frsize,
        "read_only": bool(size.f_flag & getattr(os, "ST_RDONLY", 1)),
        "available_inodes": size.f_favail,
    }


def physical_hint(device):
    # Only simple, directly identifiable disks/partitions; stacked storage is unknown.
    link = Path("/sys/dev/block", device)
    try:
        node = link.resolve(strict=True)
        if (node / "partition").is_file():
            node = node.parent
        if not re.fullmatch(r"(?:nvme\d+n\d+|sd[a-z]+|hd[a-z]+|vd[a-z]+|mmcblk\d+)", node.name):
            return None
        if "/virtual/" in str(node) or node.name.startswith("vd"):
            return None
        if any((node / "slaves").iterdir()):
            return None
        return node.name
    except OSError:
        return None


def open_directory(directory):
    fd = os.open("/", DIR_FLAGS)
    try:
        for part in directory.parts[1:]:
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def scan_images(fd, directory, mounts):
    """Bounded inventory of directory and regular-file metadata only."""
    device = os.fstat(fd).st_dev
    nested = {row["mountpoint"] for row in mounts}
    rows, findings, seen = [], set(), set()
    counters = {"entries_seen": 0, "regular_files": 0,
                "unique_apparent_bytes": 0, "unique_allocated_bytes_hint": 0}
    stopped = False

    def walk(current, relative, depth):
        nonlocal stopped
        before = os.fstat(current)
        with os.scandir(current) as entries:
            for entry in entries:
                if stopped:
                    break
                if counters["entries_seen"] >= MAX_ENTRIES:
                    findings.add("ENTRY_LIMIT_REACHED")
                    stopped = True
                    break
                counters["entries_seen"] += 1
                child = relative / entry.name
                full = directory / child
                if full in nested:
                    findings.add("NESTED_MOUNT_SKIPPED")
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISLNK(info.st_mode):
                        findings.add("SYMLINK_SKIPPED")
                        continue
                    if info.st_dev != device:
                        findings.add("OTHER_FILESYSTEM_SKIPPED")
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        if depth == 0 and entry.name not in SCAN_ROOTS:
                            findings.add("UNRECOGNIZED_TOP_LEVEL_DIRECTORY_SKIPPED")
                            continue
                        if depth >= MAX_DEPTH:
                            findings.add("DEPTH_LIMIT_REACHED")
                            continue
                        child_fd = os.open(entry.name, DIR_FLAGS, dir_fd=current)
                        try:
                            if identity(info) != identity(os.fstat(child_fd)):
                                findings.add("DIRECTORY_CHANGED")
                                continue
                            walk(child_fd, child, depth + 1)
                        finally:
                            os.close(child_fd)
                    elif stat.S_ISREG(info.st_mode):
                        counters["regular_files"] += 1
                        key = (info.st_dev, info.st_ino)
                        allocated = info.st_blocks * 512
                        if key not in seen:
                            seen.add(key)
                            counters["unique_apparent_bytes"] += info.st_size
                            counters["unique_allocated_bytes_hint"] += allocated
                        if info.st_nlink > 1:
                            findings.add("HARDLINK_REVIEW")
                        kind = IMAGE_TYPES.get(child.suffix.lower())
                        if kind:
                            rows.append({
                                "relative_path": str(child), "format_hint": kind,
                                "apparent_bytes": info.st_size,
                                "allocated_bytes_hint": allocated,
                                "hardlink_count": info.st_nlink,
                                "virtual_capacity_bytes": None,
                                "format_verified": False,
                                "backing_chain_verified": False,
                            })
                    else:
                        findings.add("SPECIAL_FILE_SKIPPED")
                except OSError:
                    findings.add("ENTRY_UNAVAILABLE_OR_CHANGED")
        if identity(before) != identity(os.fstat(current)):
            findings.add("DIRECTORY_CHANGED")

    walk(fd, Path("."), 0)
    return {"image_candidates": sorted(rows, key=lambda row: row["relative_path"]),
            "counters": counters, "findings": sorted(findings),
            "scan_complete": not findings}


def inspect_storage(root, home, mounts):
    storage = home / "AKWI-VM"
    result = {"path": str(storage), "exists": False, "private_owner_directory": False,
              "filesystem": None, "scan": None, "blockers": [], "findings": []}
    if overlap(storage, root):
        result["blockers"].append("STORAGE_OVERLAPS_AKWI_CHECKOUT")
        return result
    try:
        info = storage.lstat()
    except FileNotFoundError:
        result["blockers"].append("VM_STORAGE_ROOT_NOT_CREATED")
        result["filesystem"] = filesystem(home, mounts)
        return result
    result["exists"] = True
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        result["blockers"].append("VM_STORAGE_ROOT_UNSAFE")
        return result
    fd = open_directory(storage)
    try:
        if identity(info) != identity(os.fstat(fd)):
            raise ValueError("storage identity changed")
        result["private_owner_directory"] = True
        result["filesystem"] = filesystem(storage, mounts, fd)
        if not os.access(".", os.W_OK | os.X_OK, dir_fd=fd, effective_ids=True):
            result["blockers"].append("STORAGE_ACCESS_NOT_CONFIRMED")
        if result["filesystem"]["filesystem"] not in LOCAL_FILESYSTEMS:
            result["blockers"].append("STORAGE_FILESYSTEM_REQUIRES_REVIEW")
            return result
        result["scan"] = scan_images(fd, storage, mounts)
        result["findings"].extend(result["scan"]["findings"])
        if identity(info) != identity(os.fstat(fd)) or identity(info) != identity(storage.lstat()):
            result["findings"].append("STORAGE_ROOT_CHANGED")
            result["scan"]["scan_complete"] = False
    finally:
        os.close(fd)
    return result


def collect(root, home, mounts):
    status = {}

    def observe(key, function):
        try:
            value = function()
            status[key] = "ok"
            return value
        except PermissionError:
            status[key] = "permission_denied"
        except (OSError, ValueError):
            status[key] = "failed"
        return None

    locations = {key: observe(key, lambda p=p: filesystem(p, mounts))
                 for key, p in (("root", Path("/")), ("home", home), ("project", root))}
    for entry in locations.values():
        if entry:
            entry["physical_parent_hint"] = physical_hint(entry["device"])
    storage = observe("storage_inventory", lambda: inspect_storage(root, home, mounts))
    blockers = list(storage["blockers"]) if storage else ["STORAGE_ASSESSMENT_UNAVAILABLE"]
    findings = list(storage["findings"]) if storage else []
    space = storage["filesystem"] if storage else None
    scan = storage["scan"] if storage else None
    if scan is not None and not scan["scan_complete"]:
        status["storage_inventory"] = "partial"
    if space is not None:
        space["physical_parent_hint"] = physical_hint(space["device"])
    available = space["available_bytes"] if space else None
    if not space or not space["mount_identity_observed"]:
        blockers.append("STORAGE_MOUNT_IDENTITY_NOT_CONFIRMED")
    if space and space["filesystem"] not in LOCAL_FILESYSTEMS:
        if "STORAGE_FILESYSTEM_REQUIRES_REVIEW" not in blockers:
            blockers.append("STORAGE_FILESYSTEM_REQUIRES_REVIEW")
    if space and space["read_only"]:
        blockers.append("STORAGE_FILESYSTEM_READ_ONLY")
    if available is None or available < RESERVE + INITIAL_DISK:
        blockers.append("INSUFFICIENT_SPACE_FOR_INITIAL_DISK_AND_RESERVE")
    if space and space["available_inodes"] == 0:
        blockers.append("NO_FREE_INODES")
    if scan and scan["counters"]["unique_allocated_bytes_hint"] > DISK_BUDGET:
        findings.append("VM_STORAGE_BUDGET_REVIEW")
    standard = observe("libvirt_directory", lambda: standard_directory())
    if standard is True:
        findings.append("LIBVIRT_IMAGE_DIRECTORY_PRESENT_NOT_SCANNED")
    qemu = shutil.which("qemu-img") is not None
    if not qemu:
        findings.append("QEMU_IMG_NOT_OBSERVED")
    partial = any(value != "ok" for value in status.values())
    root_fs = locations["root"]
    return {
        "metadata": {"project": "AKWI", "version": "0.3.0",
                     "module": "vm-storage-discovery", "schema_version": 1,
                     "classification": "private-host-specific",
                     "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                     "mode": "metadata_only", "provisioning_authorized": False,
                     "disk_allocation_attempted": False, "image_contents_read": False,
                     "qemu_invoked": False, "publication_approved": False},
        "summary": {"status": "blocked" if blockers else
                              "review_required" if partial or findings else "metadata_ready_for_review",
                    "partial_collection": partial, "blocker_count": len(blockers),
                    "review_count": len(findings),
                    "storage_root_exists": storage["exists"] if storage else None,
                    "image_candidates": len(scan["image_candidates"]) if scan else None,
                    "available_storage_bytes": available,
                    "same_filesystem_as_root": space["device"] == root_fs["device"]
                                               if space and root_fs else None},
        "collection_status": status, "filesystem_locations": locations,
        "storage": storage, "libvirt_image_directory_present": standard,
        "qemu_img_on_path": qemu, "blockers": blockers, "findings": findings,
        "planning": {"host_reserve_bytes": RESERVE, "initial_virtual_disk_bytes": INITIAL_DISK,
                     "advisory_runtime_budget_bytes": DISK_BUDGET,
                     "free_after_reserve_bytes": max(0, available - RESERVE)
                                                  if available is not None else None,
                     "virtual_capacity_verified": False,
                     "independent_backup_storage_verified": False},
        "limitations": [
            "Only the dedicated home AKWI-VM tree is scanned; no other VM directory is traversed.",
            "Only recognized local Linux filesystem types are scanned; others require review.",
            "File suffixes are hints, not verified formats; QCOW2 virtual capacity and backing chains are unknown.",
            "Allocated blocks are not unique physical usage on compressed or reflink filesystems.",
            "Live files may change; metadata is not a consistent VM snapshot.",
            "Directory reads may update access times; no VM data contents are opened.",
            "Filesystem device and physical parent hints do not establish independent backup storage.",
            "Capacity budgets are advisory; no allocation or reservation is made.",
        ],
    }


def standard_directory():
    try:
        return stat.S_ISDIR(os.lstat("/var/lib/libvirt/images").st_mode)
    except FileNotFoundError:
        return False


def private_dir(directory):
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        pass
    info = directory.lstat()
    if (directory.resolve() != directory or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("unsafe report directory")


def safe_existing(directory):
    private_dir(directory)
    if {entry.name for entry in directory.iterdir()} != NAMES:
        raise ValueError("unexpected existing report entries")
    for name in NAMES:
        info = (directory / name).lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError("unsafe existing report file")


def exchange(left, right):
    # Linux atomic directory exchange: never expose a mixed report generation.
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.renameat2
    call.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    call.restype = ctypes.c_int
    if call(-100, os.fsencode(left), -100, os.fsencode(right), 2) != 0:
        raise OSError(ctypes.get_errno(), "atomic report exchange failed")


def publish(parent, data):
    target = parent / MODULE
    previous = os.path.lexists(target)
    if previous:
        safe_existing(target)
    stage = Path(tempfile.mkdtemp(prefix=".vm-storage-", dir=parent))
    try:
        raw = (json.dumps(data, indent=2, allow_nan=False) + "\n").encode()
        files = {"vm-storage.json": raw,
                 "vm-storage.txt": b"AKWI - VM STORAGE DISCOVERY\n\n" + raw}
        manifest = "".join(hashlib.sha256(value).hexdigest() + "  " + name + "\n"
                           for name, value in files.items()).encode()
        files["SHA256SUMS"] = manifest
        for name, value in files.items():
            with (stage / name).open("xb") as stream:
                stream.write(value)
                stream.flush()
                os.fsync(stream.fileno())
            (stage / name).chmod(0o600)
            if (stage / name).read_bytes() != value:
                raise ValueError("report verification failed")
        if previous:
            exchange(stage, target)
        else:
            stage.rename(target)
    finally:
        if stage.exists():
            for name in NAMES:
                (stage / name).unlink(missing_ok=True)
            stage.rmdir()
    return target


def main():
    root = Path(sys.argv[1])
    if (os.geteuid() == 0 or not (root / "ansible.cfg").is_file()
            or not (root / ".git").exists() or root.resolve() != root):
        raise ValueError("run from an AKWI checkout as its normal owner")
    home = Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve(strict=True)
    reports = root / "reports"
    private_dir(reports)
    parent = reports / "discovery"
    private_dir(parent)
    lock = parent / ".vm-storage.lock"
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or identity(info) != identity(lock.lstat())):
            raise ValueError("unsafe report lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = mountinfo()
        data = collect(root, home, before)
        if before != mountinfo():
            raise ValueError("mount topology changed; retry discovery")
        target = publish(parent, data)
    finally:
        os.close(fd)
    print("Private VM storage report:", target)
    for key in ("summary", "collection_status", "blockers", "findings", "planning"):
        print(json.dumps(data[key], indent=2))
    print("[OK] Metadata reports saved; no VM disks or applications modified.")
    return 2 if "--strict" in sys.argv[2:] and data["summary"]["status"] != "metadata_ready_for_review" else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, AttributeError) as error:
        print("[ERROR] VM storage discovery or publication failed:",
              type(error).__name__, file=sys.stderr)
        sys.exit(1)
PYTHON
