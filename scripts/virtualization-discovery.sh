#!/usr/bin/env bash
# AKWI v0.3.0 - read-only virtualization discovery.
set -Eeuo pipefail
umask 077

if [[ $# -eq 1 && ( $1 == --help || $1 == -h ) ]]; then
    cat <<'HELP'
Usage: scripts/virtualization-discovery.sh [--dry-run] [--strict]
  Default and --dry-run: collect read-only host metadata and publish reports.
  --strict: exit 2 if prerequisites are blocked or collection needs review.
  --help: show this help.
No package installs, device opens, hypervisor connections or service changes.
Reports: reports/discovery/virtualization/{virtualization.json,virtualization.txt,SHA256SUMS}
Exit 1: operational or report integrity failure.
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
printf '\nAKWI v0.3.0 - VIRTUALIZATION DISCOVERY\n\n'
timeout --kill-after=5s 90s python3 -I - "$ROOT" "$@" <<'PYTHON'
import ctypes
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile

MODULE = "virtualization"
TOOLS = ("qemu-system-x86_64", "qemu-system-aarch64", "qemu-img",
         "virsh", "virt-install", "virt-manager", "cloud-init",
         "systemd-detect-virt", "systemctl", "dpkg-query")
PACKAGES = re.compile(
    r"^(?:qemu(?:-[a-z0-9.+-]+)?|libvirt(?:0|-[a-z0-9.+-]+)?|"
    r"virtinst|virt-manager|virt-viewer|ovmf|qemu-efi-[a-z0-9-]+|"
    r"cloud-init|swtpm(?:-[a-z0-9.+-]+)?)$")
UNIT = re.compile(
    r"^(?:libvirt[a-z0-9@_.-]*|virt(?:qemu|network|storage|log|lock|proxy|"
    r"node|secret|interface|nwfilter)[a-z0-9@_.-]*|docker|containerd)"
    r"\.(?:service|socket)$")
NAMES = {"virtualization.json", "virtualization.txt", "SHA256SUMS"}
COMMANDS = {
    "virt": ("systemd-detect-virt",),
    "packages": ("dpkg-query", "-W",
                 "-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Status}\n"),
    "unit_files": ("systemctl", "list-unit-files", "--type=service,socket",
                   "--no-legend", "--no-pager"),
    "units": ("systemctl", "list-units", "--all", "--type=service,socket",
              "--plain", "--no-legend", "--no-pager"),
}


class Host:
    """Only bounded metadata reads and a fixed query-command allowlist."""
    def read(self, name):
        with open(name, encoding="utf-8", errors="replace") as stream:
            data = stream.read(4 * 1024 * 1024 + 1)
        if len(data) > 4 * 1024 * 1024:
            raise ValueError("metadata exceeds limit")
        return data

    def which(self, name):
        return shutil.which(name) is not None

    def run(self, key):
        argv = COMMANDS[key]
        if not self.which(argv[0]):
            return "unavailable", ""
        try:
            proc = subprocess.run(
                argv, stdin=subprocess.DEVNULL, capture_output=True,
                text=True, encoding="utf-8", errors="replace", timeout=8,
                env=dict(os.environ, LC_ALL="C", SYSTEMD_PAGER="cat"),
            )
        except subprocess.TimeoutExpired:
            return "timeout", ""
        except OSError:
            return "failed", ""
        if len(proc.stdout) > 4 * 1024 * 1024:
            return "malformed", ""
        if key == "virt" and proc.returncode == 1 and proc.stdout.strip() == "none":
            return "ok", "none"
        return ("ok", proc.stdout) if proc.returncode == 0 else ("failed", "")

    def architecture(self):
        return platform.machine()

    def module(self, name):
        try:
            return stat.S_ISDIR(Path("/sys/module", name).stat().st_mode)
        except FileNotFoundError:
            return False

    def kvm(self):
        try:
            info = os.lstat("/dev/kvm")
        except FileNotFoundError:
            return {"present": False, "character_device": False,
                    "readable": False, "writable": False}
        char = stat.S_ISCHR(info.st_mode)
        return {"present": True, "character_device": char,
                "uid": info.st_uid, "gid": info.st_gid,
                "mode": format(stat.S_IMODE(info.st_mode), "04o"),
                "readable": char and os.access("/dev/kvm", os.R_OK, effective_ids=True),
                "writable": char and os.access("/dev/kvm", os.W_OK, effective_ids=True)}

    def disk(self, directory):
        size = os.statvfs(directory)
        return {"total_bytes": size.f_blocks * size.f_frsize,
                "available_bytes": size.f_bavail * size.f_frsize}

    def docker_hints(self):
        try:
            socket = stat.S_ISSOCK(os.lstat("/var/run/docker.sock").st_mode)
        except FileNotFoundError:
            socket = False
        interfaces = os.listdir("/sys/class/net")
        return {"socket_observed": socket, "docker0_observed": "docker0" in interfaces,
                "bridge_name_candidates": sum(x.startswith("br-") for x in interfaces),
                "container_count": None, "daemon_contacted": False}


def cpu_metadata(raw, architecture):
    records = []
    for block in re.split(r"\n\s*\n", raw.strip()):
        fields = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
        fields = {key.strip(): value.strip() for key, value in fields.items()}
        if fields.get("processor", "").isdigit():
            records.append(fields)
    if not records:
        raise ValueError("no processor records")
    flags = [set(row.get("flags", "").split()) for row in records]
    known = architecture in ("x86_64", "amd64", "i386", "i686") and all(flags)
    topology = {(row.get("physical id"), row.get("core id")) for row in records}
    return {
        "architecture": architecture, "logical_cpu_records": len(records),
        "physical_core_hint": len(topology) if all(None not in pair for pair in topology) else None,
        "model": records[0].get("model name"),
        "flag_information_complete": bool(known),
        "amd_v_cpu_count": sum("svm" in f for f in flags) if known else None,
        "intel_vt_x_cpu_count": sum("vmx" in f for f in flags) if known else None,
        "virtualization_all_cpus": all("svm" in f or "vmx" in f for f in flags) if known else None,
    }


def memory_metadata(raw):
    values = {}
    for line in raw.splitlines():
        match = re.fullmatch(r"(MemTotal|MemAvailable|SwapTotal|SwapFree):\s+(\d+)\s+kB", line)
        if match:
            values[match[1]] = int(match[2]) * 1024
    if len(values) != 4 or not (0 <= values["MemAvailable"] <= values["MemTotal"]
                               and 0 <= values["SwapFree"] <= values["SwapTotal"]):
        raise ValueError("incomplete memory metadata")
    return {"total_bytes": values["MemTotal"], "available_bytes": values["MemAvailable"],
            "swap_total_bytes": values["SwapTotal"],
            "swap_used_bytes": values["SwapTotal"] - values["SwapFree"]}


def package_metadata(raw):
    result = []
    for line in raw.splitlines():
        name, version, arch, status = line.split("\t")
        if not name or not status or (status == "installed" and not all((version, arch))):
            raise ValueError("invalid package row")
        if PACKAGES.fullmatch(name) and status == "installed":
            result.append({"name": name, "version": version, "architecture": arch})
    return sorted(result, key=lambda row: (row["name"], row["architecture"]))


def service_metadata(raw, running):
    result = []
    for line in raw.splitlines():
        fields = line.split()
        if not fields:
            continue
        if len(fields) < (4 if running else 2):
            raise ValueError("invalid service row")
        if UNIT.fullmatch(fields[0]):
            row = {"unit": fields[0]}
            if running:
                row.update(load=fields[1], active=fields[2], sub=fields[3])
            else:
                row["unit_file_state"] = fields[1]
            result.append(row)
    return sorted(result, key=lambda row: row["unit"])


def collect(host, root):
    status = {}

    def observe(key, function):
        try:
            result = function()
            status[key] = "ok"
            return result
        except PermissionError:
            status[key] = "permission_denied"
        except (OSError, ValueError):
            status[key] = "failed"
        return None

    def query(key, parser):
        state, raw = host.run(key)
        status[key] = state
        if state != "ok":
            return None
        try:
            return parser(raw)
        except ValueError:
            status[key] = "malformed"
            return None

    def virt(raw):
        value = raw.strip()
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", value):
            raise ValueError("invalid virtualization detection")
        return value

    cpu = observe("cpu", lambda: cpu_metadata(host.read("/proc/cpuinfo"), host.architecture()))
    if cpu and not cpu["flag_information_complete"]:
        status["cpu_flags"] = "unknown"
    modules = observe("kernel_modules", lambda: {
        name: host.module(name) for name in ("kvm", "kvm_amd", "kvm_intel")})
    kvm = observe("kvm_device", host.kvm)
    tools = observe("executables", lambda: {name: host.which(name) for name in TOOLS})
    guest = query("virt", virt)
    packages = query("packages", package_metadata)
    unit_files = query("unit_files", lambda raw: service_metadata(raw, False))
    units = query("units", lambda raw: service_metadata(raw, True))
    mem = observe("memory", lambda: memory_metadata(host.read("/proc/meminfo")))
    root_disk = observe("root_storage", lambda: host.disk("/"))
    project_disk = observe("project_storage", lambda: host.disk(root))
    docker = observe("docker_hints", host.docker_hints)
    blockers = []
    if not cpu or cpu["virtualization_all_cpus"] is not True:
        blockers.append("CPU_VIRTUALIZATION_NOT_CONFIRMED")
    if not modules or not modules["kvm"]:
        blockers.append("KVM_MODULE_NOT_OBSERVED")
    if not kvm or not all(kvm.get(key) for key in ("character_device", "readable", "writable")):
        blockers.append("KVM_ACCESS_NOT_CONFIRMED")
    arch = cpu["architecture"] if cpu else None
    qemu = {"x86_64": "qemu-system-x86_64", "aarch64": "qemu-system-aarch64"}.get(arch)
    if not tools or not qemu or not all(tools.get(x) for x in (qemu, "qemu-img", "virsh", "virt-install")):
        blockers.append("REQUIRED_VIRTUALIZATION_TOOLS_NOT_OBSERVED")
    review = []
    if guest not in (None, "none"):
        review.append("GUEST_OR_CONTAINER_NESTED_VIRTUALIZATION_REVIEW")
    if mem is None or mem["available_bytes"] < 4 * 1024**3:
        review.append("AVAILABLE_MEMORY_REVIEW")
    if project_disk is None or project_disk["available_bytes"] < 50 * 1024**3:
        review.append("AVAILABLE_STORAGE_REVIEW")
    partial = any(value != "ok" for value in status.values())
    summary = {
        "status": "blocked" if blockers else
                  "review_required" if partial or review else "metadata_ready_for_review",
        "partial_collection": partial, "blocker_count": len(blockers),
        "review_count": len(review),
        "installed_virtualization_packages": len(packages) if packages is not None else None,
        "virtualization_unit_files": sum(not x["unit"].startswith(("docker.", "containerd."))
                                         for x in unit_files) if unit_files is not None else None,
        "available_memory_bytes": mem["available_bytes"] if mem else None,
        "available_project_storage_bytes": project_disk["available_bytes"] if project_disk else None,
    }
    return {
        "metadata": {"project": "AKWI", "version": "0.3.0",
                     "module": "virtualization-discovery", "schema_version": 1,
                     "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                     "classification": "private-host-specific", "mode": "metadata_only",
                     "provisioning_authorized": False, "hypervisor_contacted": False,
                     "kvm_device_opened": False, "publication_approved": False},
        "summary": summary, "collection_status": status, "blockers": blockers,
        "findings": review, "cpu": cpu, "kernel_modules": modules, "kvm_device": kvm,
        "executables": tools, "virtualization_environment": guest, "packages": packages,
        "service_unit_files": unit_files, "service_units": units,
        "memory": mem, "root_storage": root_disk, "project_storage": project_disk,
        "docker_hints": docker,
        "limitations": [
            "Permission and PATH hints do not prove KVM or Libvirt usability.",
            "No hypervisor or Docker connection; no VM or container count inferred.",
            "4 GiB RAM and 50 GiB disk review thresholds are planning defaults, not allocations.",
            "Storage free space does not establish independent backup storage.",
            "No CPU, memory, disk or network resources are reserved.",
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
    stage = Path(tempfile.mkdtemp(prefix=".virtualization-", dir=parent))
    try:
        raw = (json.dumps(data, indent=2, allow_nan=False) + "\n").encode()
        files = {"virtualization.json": raw,
                 "virtualization.txt": b"AKWI - VIRTUALIZATION DISCOVERY\n\n" + raw}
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
            shutil.rmtree(stage)
    return target


def main():
    root = Path(sys.argv[1])
    if (os.geteuid() == 0 or not (root / "ansible.cfg").is_file()
            or not (root / ".git").exists() or root.resolve() != root):
        raise ValueError("run from an AKWI checkout as its normal owner")
    reports = root / "reports"
    private_dir(reports)
    parent = reports / "discovery"
    private_dir(parent)
    lock = parent / ".virtualization.lock"
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError("unsafe report lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        data = collect(Host(), root)
        target = publish(parent, data)
    finally:
        os.close(fd)
    print("Private virtualization report:", target)
    for key in ("summary", "collection_status", "blockers", "findings"):
        print(json.dumps(data[key], indent=2))
    print("[OK] Metadata reports saved; no virtualization or application changes requested.")
    return 2 if "--strict" in sys.argv[2:] and data["summary"]["status"] != "metadata_ready_for_review" else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, AttributeError) as error:
        print("[ERROR] Discovery or report publication failed:", type(error).__name__, file=sys.stderr)
        sys.exit(1)
PYTHON
