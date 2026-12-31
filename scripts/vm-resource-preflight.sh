#!/usr/bin/env bash
# AKWI v0.3.0 — read-only resource planning, no VM provisioning.
set -Eeuo pipefail
umask 077
if [[ $# -eq 1 && ( $1 == --help || $1 == -h ) ]]; then
    cat <<'HELP'
Usage: scripts/vm-resource-preflight.sh [--dry-run] [--strict]
  Default and --dry-run: check a single VM resource policy using existing
  verified virtualization, VM storage and VM network reports + live metadata.
  --strict: exit 2 when planning is blocked or review remains.
  --help: display help.
Policy: config/vm-resource-policy.yml (requires Python 3 and PyYAML).
Reports: reports/vm-resource-preflight/{preflight.json,preflight.txt,SHA256SUMS}
Exit 1: invalid arguments, missing/unsafe inputs or operational failure.
No VM, disk, network, package, service or application changes.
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
timeout --kill-after=5s 90s python3 -I - "$ROOT" "$@" <<'PYTHON'
import contextlib
import ctypes
import datetime
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import pwd
import re
import stat
import sys
import tempfile

try:
    import yaml
except ImportError:
    yaml = None

MODULE = "vm-resource-preflight"
NAMES = {"preflight.json", "preflight.txt", "SHA256SUMS"}
MIB = 1024**2
GIB = 1024**3
MAX_REPORT = 32 * MIB
INPUTS = {
    "virtualization": ("hypervisor_contacted", "kvm_device_opened"),
    "vm-storage": ("disk_allocation_attempted", "image_contents_read", "qemu_invoked"),
    "vm-network": ("network_changes_attempted", "firewall_changes_attempted", "docker_invoked",
                   "libvirt_invoked", "network_probes_attempted"),
}
POLICY_KEYS = {
    "guest": {"count", "vcpus", "ram_mib", "virtual_disk_gib"},
    "host_reserve": {"logical_cpus", "ram_mib", "storage_gib"},
    "overhead": {"ram_mib", "storage_gib"},
    "limits": {"max_guest_cpu_percent", "max_normalized_load_percent",
               "runtime_disk_budget_gib", "max_report_age_minutes", "max_report_skew_minutes"},
}


def require(condition, message="invalid metadata"):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def integer(value, lower=0, upper=2**63 - 1):
    require(type(value) is int and lower <= value <= upper)
    return value


def identity(info):
    return info.st_dev, info.st_ino


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_mode, info.st_uid, info.st_nlink)


def checked_directory(directory, private=True):
    info = directory.lstat()
    require(stat.S_ISDIR(info.st_mode) and directory.resolve() == directory
            and info.st_uid == os.geteuid(), "unsafe directory")
    mode = stat.S_IMODE(info.st_mode)
    # AKWI checkouts/config may be 775 under the user's primary group.
    # Treat the owner's primary group as trusted for source/config only.
    require(mode == 0o700 if private else
            not (mode & 0o002) and (not (mode & 0o020) or info.st_gid == os.getegid()),
            "unsafe directory mode")


def read_regular(path, limit, private=True):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        mode = stat.S_IMODE(before.st_mode)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                and before.st_nlink == 1 and before.st_size <= limit, "unsafe input file")
        require(mode == 0o600 if private else mode in (0o600, 0o644), "unsafe input mode")
        chunks = bytearray()
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            chunks.extend(block)
            require(len(chunks) <= limit, "input too large")
        require(stamp(before) == stamp(os.fstat(fd)) == stamp(path.lstat())
                and len(chunks) == before.st_size, "input changed during read")
        return bytes(chunks)
    finally:
        os.close(fd)


def unique(pairs):
    data = {}
    for key, value in pairs:
        require(type(key) is str and key not in data, "duplicate or invalid key")
        data[key] = value
    return data


def finite(value):
    number = float(value)
    require(math.isfinite(number))
    return number


def reject_constant(_value):
    raise ValueError("nonfinite JSON")


def document(raw):
    result = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                        parse_float=finite, parse_constant=reject_constant)
    require(type(result) is dict)
    return result


def load_policy(raw):
    require(yaml is not None, "PyYAML unavailable")
    require(len(raw) <= 16384, "policy too large")

    class StrictLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            require(isinstance(node, yaml.MappingNode))
            pairs = [(self.construct_object(k, deep=deep), self.construct_object(v, deep=deep))
                     for k, v in node.value]
            return unique(pairs)

    # No anchors, aliases, explicit tags or multiple YAML documents.
    text = raw.decode("utf-8")
    for event in yaml.parse(text, Loader=StrictLoader):
        require(not isinstance(event, yaml.AliasEvent) and
                getattr(event, "anchor", None) is None and
                getattr(event, "tag", None) is None, "unsupported YAML feature")
    policy = yaml.load(text, Loader=StrictLoader)
    require(type(policy) is dict and set(policy) ==
            {"schema_version", "policy_id", "mode", "provisioning_authorized", *POLICY_KEYS},
            "unknown or missing policy key")
    require(type(policy["schema_version"]) is int and policy["schema_version"] == 1
            and policy["policy_id"] == "akwi-first-vm" and policy["mode"] == "advisory_only"
            and policy["provisioning_authorized"] is False, "unsupported policy")
    for section, keys in POLICY_KEYS.items():
        require(type(policy[section]) is dict and set(policy[section]) == keys)
    guest, reserve, overhead, limits = (policy[k] for k in ("guest", "host_reserve", "overhead", "limits"))
    integer(guest["count"], 1, 1)
    integer(guest["vcpus"], 1, 64)
    integer(guest["ram_mib"], 1024, 262144)
    integer(guest["virtual_disk_gib"], 10, 4096)
    integer(reserve["logical_cpus"], 2, 256)
    integer(reserve["ram_mib"], 4096, 1048576)
    integer(reserve["storage_gib"], 50, 1048576)
    integer(overhead["ram_mib"], 512, 65536)
    integer(overhead["storage_gib"], 1, 1024)
    integer(limits["max_guest_cpu_percent"], 1, 50)
    integer(limits["max_normalized_load_percent"], 1, 90)
    integer(limits["runtime_disk_budget_gib"], 10, 8192)
    integer(limits["max_report_age_minutes"], 1, 1440)
    integer(limits["max_report_skew_minutes"], 1, 1440)
    require(guest["virtual_disk_gib"] + overhead["storage_gib"] <= limits["runtime_disk_budget_gib"],
            "guest disk and overhead exceed runtime budget")
    return policy


@contextlib.contextmanager
def lock_file(path, exclusive=False, create=False):
    flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    flags |= os.O_RDWR | os.O_CREAT if create else os.O_RDONLY
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600
                and identity(info) == identity(path.lstat()), "unsafe lock")
        fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def verify_report(parent, module, now):
    directory = parent / module
    checked_directory(directory)
    expected = {module + ".json", module + ".txt"}
    require({entry.name for entry in directory.iterdir()} == expected | {"SHA256SUMS"},
            "unexpected report entries")
    manifest = read_regular(directory / "SHA256SUMS", 4096)
    entries = {}
    for line in manifest.decode("ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  ([a-z-]+\.(?:json|txt))", line)
        require(match is not None)
        sha, name = match.groups()
        require(name in expected and name not in entries)
        entries[name] = sha
    require(set(entries) == expected)
    contents = {}
    for name, sha in entries.items():
        data = read_regular(directory / name, MAX_REPORT)
        require(digest(data) == sha, "report checksum mismatch")
        contents[name] = data
    require(read_regular(directory / "SHA256SUMS", 4096) == manifest)
    name = module + ".json"
    report = document(contents[name])
    meta, summary = report["metadata"], report["summary"]
    require(meta["project"] == "AKWI" and meta["version"] == "0.3.0"
            and meta["module"] == module + "-discovery"
            and type(meta["schema_version"]) is int and meta["schema_version"] == 1
            and meta["mode"] == "metadata_only" and meta["classification"] == "private-host-specific")
    for key in ("provisioning_authorized", "publication_approved", *INPUTS[module]):
        require(meta[key] is False, "unsafe discovery flags")
    when = datetime.datetime.fromisoformat(meta["generated_at"])
    require(when.tzinfo is not None)
    age = (now - when).total_seconds() / 60
    status = summary["status"]
    require(status in ("blocked", "review_required", "metadata_ready_for_review"))
    require(type(summary["partial_collection"]) is bool)
    for key, count in (("blockers", "blocker_count"), ("findings", "review_count")):
        codes = report[key]
        require(type(codes) is list and len(codes) <= 1000 and
                all(type(c) is str and re.fullmatch(r"[A-Z0-9_]{1,128}", c) for c in codes))
        require(integer(summary[count]) == len(codes))
    require((status == "blocked") == bool(report["blockers"]))
    require(status != "metadata_ready_for_review" or
            (not summary["partial_collection"] and not report["findings"]))
    if module == "vm-network":
        require(report["proposal"]["network_created"] is False)
        require(type(report["proposal"]["observed_overlap_free"]) in (bool, type(None)))
        require(type(report["collection_status"]["normalized_metadata_stable"]) is bool)
    provenance = {"sha256": entries[name], "checksum_verified": True,
                  "generated_at": when.isoformat(), "age_minutes": round(age, 3),
                  "status": status, "partial_collection": summary["partial_collection"],
                  "blockers": report["blockers"], "findings": report["findings"]}
    return report, provenance, when


def read_proc(filename):
    # Fixed callers only; bound reads, no process command line or environment.
    with open(filename, encoding="ascii") as stream:
        raw = stream.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024)
    return raw


def memory_metadata(raw):
    values = {}
    for line in raw.splitlines():
        match = re.fullmatch(r"(MemTotal|MemAvailable|SwapTotal|SwapFree):\s+(\d+)\s+kB", line)
        if match:
            key, value = match.groups()
            require(key not in values)
            values[key] = int(value) * 1024
    require(set(values) == {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"})
    require(0 < values["MemTotal"] and 0 <= values["MemAvailable"] <= values["MemTotal"]
            and 0 <= values["SwapFree"] <= values["SwapTotal"])
    return {"total_bytes": values["MemTotal"], "available_bytes": values["MemAvailable"],
            "swap_total_bytes": values["SwapTotal"],
            "swap_used_bytes": values["SwapTotal"] - values["SwapFree"]}


def cpu_metadata():
    online = os.sysconf("SC_NPROCESSORS_ONLN")
    affinity = len(os.sched_getaffinity(0))
    integer(online, 1)
    integer(affinity, 1, online)
    load = os.getloadavg()
    require(len(load) == 3 and all(math.isfinite(x) and x >= 0 for x in load))
    return {"online_logical_cpus": online, "current_affinity_logical_cpus": affinity,
            "load_1": load[0], "load_5": load[1], "load_15": load[2]}


def disk_metadata(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(identity(info) == identity(directory.lstat()))
        fs = os.fstatvfs(fd)
        return {"device": f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}",
                "available_bytes": fs.f_bavail * fs.f_frsize,
                "total_bytes": fs.f_blocks * fs.f_frsize,
                "available_inodes": fs.f_favail, "read_only": bool(fs.f_flag & os.ST_RDONLY)}
    finally:
        os.close(fd)


def storage_metadata(root, home, report):
    candidate = home / "AKWI-VM"
    require(candidate != root and candidate not in root.parents and root not in candidate.parents)
    old = report["storage"]
    require(type(old) is dict and old["path"] == str(candidate), "storage path mismatch")
    require(type(old["exists"]) is bool)
    try:
        info = candidate.lstat()
    except FileNotFoundError:
        info = None
    exists = info is not None
    require(exists == old["exists"], "storage root changed; refresh discovery")
    if exists:
        checked_directory(candidate)
    directory = candidate if exists else home
    live = disk_metadata(directory)
    oldfs = old["filesystem"]
    require(type(oldfs) is dict and oldfs["device"] == live["device"],
            "storage device changed; refresh discovery")
    require(type(oldfs["mount_identity_observed"]) is bool)
    live["mount_identity_previously_observed"] = oldfs["mount_identity_observed"]
    live["filesystem_previously_observed"] = oldfs["filesystem"]
    live["storage_root_exists"] = exists
    live["same_filesystem_as_root"] = live["device"] == disk_metadata(Path("/"))["device"]
    return live


def live_metadata(root, home, report):
    return {"cpu": cpu_metadata(), "memory": memory_metadata(read_proc("/proc/meminfo")),
            "storage": storage_metadata(root, home, report)}


def assess(policy, reports, provenance, timestamps, live, now):
    guest, reserve, overhead, limits = (policy[k] for k in ("guest", "host_reserve", "overhead", "limits"))
    cpu, mem, disk = (live[k] for k in ("cpu", "memory", "storage"))
    capacity, blockers, reviews = [], [], []
    available_cpu = min(cpu["online_logical_cpus"], cpu["current_affinity_logical_cpus"])
    cpu_limit = available_cpu * limits["max_guest_cpu_percent"] // 100
    normalized_load = max(cpu["load_1"], cpu["load_5"]) * 100 / available_cpu
    ram_required = (guest["ram_mib"] + overhead["ram_mib"] + reserve["ram_mib"]) * MIB
    disk_required = (guest["virtual_disk_gib"] + overhead["storage_gib"] + reserve["storage_gib"]) * GIB
    if guest["vcpus"] > cpu_limit or guest["vcpus"] + reserve["logical_cpus"] > available_cpu:
        capacity.append("CPU_RESERVE_OR_SHARE_INSUFFICIENT")
    if normalized_load > limits["max_normalized_load_percent"]:
        capacity.append("HOST_LOAD_ABOVE_POLICY")
    if mem["available_bytes"] < ram_required:
        capacity.append("AVAILABLE_RAM_BELOW_GUEST_OVERHEAD_AND_RESERVE")
    if disk["available_bytes"] < disk_required:
        capacity.append("AVAILABLE_STORAGE_BELOW_DISK_OVERHEAD_AND_RESERVE")
    if disk["read_only"] or disk["available_inodes"] <= 0:
        capacity.append("STORAGE_READ_ONLY_OR_NO_FREE_INODES")
    blockers.extend(capacity)
    for module, source in provenance.items():
        prefix = module.upper().replace("-", "_")
        age = (now - timestamps[module]).total_seconds() / 60
        if age > limits["max_report_age_minutes"] or age < -5:
            blockers.append(prefix + "_REPORT_STALE_OR_FUTURE")
        if source["partial_collection"]:
            blockers.append(prefix + "_REPORT_PARTIAL")
        if source["status"] == "blocked":
            blockers.append(prefix + "_REPORT_BLOCKED")
        if source["status"] == "review_required":
            reviews.append(prefix + "_REPORT_REVIEW_REQUIRED")
    skew = (max(timestamps.values()) - min(timestamps.values())).total_seconds() / 60
    if skew > limits["max_report_skew_minutes"]:
        blockers.append("DISCOVERY_REPORT_TIME_SKEW")
    if not disk["storage_root_exists"]:
        blockers.append("VM_STORAGE_ROOT_NOT_CREATED")
    if (not disk["mount_identity_previously_observed"] or
            disk["filesystem_previously_observed"] not in {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs"}):
        blockers.append("STORAGE_FILESYSTEM_IDENTITY_REVIEW")
    net = reports["vm-network"]
    if (net["proposal"]["observed_overlap_free"] is not True or
            net["collection_status"]["normalized_metadata_stable"] is not True):
        blockers.append("VM_SUBNET_OVERLAP_NOT_CLEARED")
    if disk["same_filesystem_as_root"]:
        reviews.append("VM_AND_HOST_SHARE_FILESYSTEM")
    # There is intentionally no ready/authorized execution state.
    reviews.extend(["EFFECTIVE_CGROUP_AND_HYPERVISOR_LIMITS_NOT_VERIFIED",
                    "VM_AND_APPLICATION_PEAK_RESOURCE_USE_NOT_VERIFIED",
                    "FILESYSTEM_QUOTAS_AND_RUNTIME_GROWTH_NOT_VERIFIED",
                    "NETWORK_ISOLATION_AND_FIREWALL_NOT_VERIFIED",
                    "INDEPENDENT_BACKUP_AND_RESTORE_NOT_VERIFIED",
                    "KVM_EXECUTION_AND_INSTALLATION_NOT_VERIFIED"])
    return {
        "metadata": {"project": "AKWI", "version": "0.3.0", "module": MODULE,
                     "schema_version": 1, "generated_at": now.isoformat(),
                     "classification": "private-host-specific", "mode": "advisory_only",
                     "provisioning_authorized": False, "resource_allocation_attempted": False,
                     "vm_start_attempted": False, "disk_creation_attempted": False,
                     "network_changes_attempted": False, "docker_invoked": False,
                     "hypervisor_contacted": False, "publication_approved": False},
        "summary": {"status": "blocked" if blockers else "review_required",
                    "host_snapshot_capacity_pass": not capacity,
                    "verified_inputs": len(provenance),
                    "blocker_count": len(blockers), "review_count": len(reviews)},
        "policy": policy, "input_reports": provenance, "input_time_skew_minutes": round(skew, 3),
        "live": live, "calculation": {
            "effective_logical_cpu_hint": available_cpu, "guest_cpu_limit": cpu_limit,
            "normalized_load_percent": round(normalized_load, 2),
            "minimum_available_ram_bytes": ram_required,
            "ram_remaining_after_guest_and_overhead_bytes":
                mem["available_bytes"] - (guest["ram_mib"] + overhead["ram_mib"]) * MIB,
            "minimum_available_storage_bytes": disk_required,
            "storage_remaining_after_guest_and_overhead_bytes":
                disk["available_bytes"] - (guest["virtual_disk_gib"] + overhead["storage_gib"]) * GIB,
            "runtime_disk_budget_bytes": limits["runtime_disk_budget_gib"] * GIB,
            "swap_counted_as_available_ram": False, "resources_reserved": False},
        "capacity_blockers": capacity, "blockers": blockers, "findings": reviews,
        "limitations": [
            "Live measurements are a host snapshot, not reservations or load guarantees.",
            "Linux load average is a pressure hint, not CPU utilization.",
            "CPU affinity applies to this process; future VM cgroup and service limits are unverified.",
            "MemAvailable excludes swap; future application memory pressure can change.",
            "Disk accounting uses full proposed virtual capacity; quotas, existing image capacities and growth are unverified.",
            "Verified checksums detect corruption, not malicious replacement by the same account.",
            "Discovery snapshots are historical; refresh and revalidate before any provisioning.",
        ],
    }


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
    stage = Path(tempfile.mkdtemp(prefix=".vm-resource-preflight-", dir=parent))
    try:
        raw = (json.dumps(data, indent=2, allow_nan=False) + "\n").encode()
        files = {"preflight.json": raw,
                 "preflight.txt": b"AKWI - VM RESOURCE PREFLIGHT\n\n" + raw}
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
    require(yaml is not None, "PyYAML unavailable")
    require(all(arg in ("--dry-run", "--strict") for arg in sys.argv[2:]))
    root = Path(sys.argv[1])
    require(os.geteuid() != 0 and root.resolve() == root and
            (root / "ansible.cfg").is_file() and (root / ".git").exists(),
            "run as normal project owner")
    checked_directory(root, private=False)
    home = Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve(strict=True)
    config = root / "config"
    checked_directory(config, private=False)
    policy_path = config / "vm-resource-policy.yml"
    raw = read_regular(policy_path, 16384, private=False)
    policy = load_policy(raw)
    parent = root / "reports"
    checked_directory(parent)
    discovery = parent / "discovery"
    checked_directory(discovery)
    reports, provenance, timestamps = {}, {}, {}
    with contextlib.ExitStack() as stack:
        stack.enter_context(lock_file(parent / ".vm-resource-preflight.lock", exclusive=True, create=True))
        for module in INPUTS:
            stack.enter_context(lock_file(discovery / ("." + module + ".lock")))
        now = datetime.datetime.now(datetime.timezone.utc)
        for module in INPUTS:
            reports[module], provenance[module], timestamps[module] = verify_report(discovery, module, now)
        live = live_metadata(root, home, reports["vm-storage"])
        data = assess(policy, reports, provenance, timestamps, live, now)
        require(read_regular(policy_path, 16384, private=False) == raw, "policy changed")
        data["policy_sha256"] = digest(raw)
        target = publish(parent, data)
    print("Private VM resource preflight:", target)
    for key in ("summary", "calculation", "blockers", "findings"):
        print(json.dumps(data[key], indent=2))
    print("[OK] Advisory report saved; no resources allocated or applications modified.")
    return 2 if "--strict" in sys.argv[2:] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        print("[ERROR] VM resource preflight failed:", type(error).__name__, file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        # PyYAML parser errors must not print raw private policy text.
        if yaml is not None and isinstance(error, yaml.YAMLError):
            print("[ERROR] Invalid policy YAML", file=sys.stderr)
            sys.exit(1)
        raise
PYTHON
