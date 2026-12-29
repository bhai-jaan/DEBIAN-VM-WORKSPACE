#!/usr/bin/env bash
# AKWI v0.3.0 — SANITIZED INVENTORY EXPORT
# Offline aggregate-only export; no discovery, application or service commands.
set -Eeuo pipefail
umask 077

usage() {
    cat <<'HELP'
Usage: bash scripts/sanitize.sh [--module NAME ...]
  Default: require all ten discovery reports and the project registry.
  --module NAME   Export only explicitly selected modules (repeatable).
                  os hardware storage network application database package
                  service user development registry
  --help          Show this help.
Private output: reports/sanitized/<unique-snapshot>/ (JSON, TXT, SHA256SUMS).
No source reports are modified. Missing, corrupt or unsupported inputs fail closed.
Aggregate output is not anonymous or automatically approved for publication.
HELP
}

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    usage
    exit 0
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
print_header "AKWI v0.3.0 — SANITIZATION"
validate_project
for tool in python3 timeout; do require_command "$tool"; done
# Do not call initialize_directories: source directories must remain unchanged.
print_section "01. VERIFY AND SANITIZE PRIVATE INVENTORIES"
# The timeout covers all report reads, verification, projection and publication.
timeout --kill-after=5s 120s python3 -I -S - "$AKWI_ROOT" "$AKWI_VERSION" "$@" <<'PYTHON'
import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import sys
import tempfile

MODULES = ("os", "hardware", "storage", "network", "application", "database",
           "package", "service", "user", "development", "registry")
LEGACY = {"os", "hardware", "storage"}
LIMIT = 64 * 1024 * 1024
MAX_COUNT = 2**53 - 1
# Exact field names only. No source string, dynamic key, hash, timestamp,
# path, object or free-form finding is carried into the exported summary.
FIELDS = {
    "os": ("uptime_seconds",),  # legacy shape may have no summary
    "hardware": ("physical_cpu_count", "cpu_socket_count", "physical_core_count",
                 "logical_cpu_count", "cpu_count", "gpu_count", "network_adapter_count",
                 "total_memory_bytes", "memory_total_bytes"),
    "storage": ("physical_disk_count", "partition_count", "total_physical_bytes",
                "filesystem_count", "mount_count", "swap_count"),
    "network": ("interface_count", "listener_count", "docker_network_count",
                "docker_container_count", "finding_count", "collection_ok", "collection_not_ok"),
    "application": ("filesystem_candidates", "top_level_candidates", "compose_projects",
                    "compose_containers", "standalone_containers", "running_containers"),
    "database": ("docker_database_candidates", "running_database_containers",
                 "native_service_units", "native_database_packages", "sqlite_candidates"),
    "package": ("installed_packages", "manual_packages", "automatic_packages",
                "unknown_install_reason", "held_packages", "unknown_hold_status",
                "essential_packages", "recorded_installed_size_kib", "incomplete_dpkg_records",
                "apt_source_records", "enabled_source_records", "snap_candidates",
                "flatpak_candidates", "appimage_candidates"),
    "service": ("infrastructure_service_candidates", "scheduler_marker_locations"),
    "user": ("local_account_records", "local_group_records", "uid_zero_accounts",
             "regular_uid_range_accounts", "system_uid_range_accounts",
             "other_or_unknown_uid_accounts", "accounts_with_privilege_hints",
             "privilege_group_records", "listed_shell_accounts", "home_metadata_attempted",
             "ssh_directory_candidates"),
    "development": ("tool_names_checked", "path_tool_candidates", "tools_with_dpkg_candidates",
                    "version_manager_candidates", "editor_extension_candidates",
                    "project_candidates", "top_level_project_candidates", "python_venv_candidates"),
    "registry": ("project_records", "compose_projects", "running_compose_projects",
                 "filesystem_only_candidates", "source_review_required",
                 "associated_docker_databases", "unassigned_docker_databases",
                 "native_service_units", "active_native_non_alias_units",
                 "standalone_containers", "unassigned_sqlite_candidates",
                 "management_approved_projects"),
}
SERVICE_FIELDS = ("unit_records", "service_records", "timer_records", "socket_records",
                  "path_records", "running_services", "active_services", "inactive_services",
                  "failed_services", "unknown_service_runtime_state", "enabled_units",
                  "disabled_units", "masked_units", "alias_records", "template_records",
                  "active_timers", "details_collected")
BOOL_FIELDS = {"registry": ("input_review_required",),
               "service": ("user_manager_observed",)}
# Only these fixed engine labels may appear in an engine count breakdown.
ENGINES = ("mysql", "mariadb", "postgresql", "redis", "mongodb", "sqlite")

class Refusal(Exception):
    pass

def require(condition, message):
    if not condition:
        raise Refusal(message)

def private_stat(st, directory=False):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(st.st_mode) and st.st_uid == os.geteuid()
            and stat.S_IMODE(st.st_mode) == (0o700 if directory else 0o600),
            "unsafe ownership, permission or file type")
    if not directory:
        require(st.st_nlink == 1, "hard-linked file refused")

def directory_at(stack, name, parent=None):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                 dir_fd=parent)
    stack.callback(os.close, fd)
    private_stat(os.fstat(fd), directory=True)
    return fd

def open_file(stack, parent, name):
    # NONBLOCK prevents blocking on a substituted FIFO before fstat rejects it.
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                 dir_fd=parent)
    stack.callback(os.close, fd)
    private_stat(os.fstat(fd))
    return fd

def fingerprint(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
            st.st_mode, st.st_uid, st.st_nlink)

def read_bounded(fd, limit, retain=True):
    start = os.fstat(fd)
    require(start.st_size <= limit, "input exceeds size limit")
    digest = hashlib.sha256()
    chunks = []
    total = 0
    while True:
        block = os.read(fd, 65536)
        if not block:
            break
        total += len(block)
        require(total <= limit, "input exceeds size limit")
        digest.update(block)
        if retain:
            chunks.append(block)
    end = os.fstat(fd)
    require(fingerprint(start) == fingerprint(end) and total == end.st_size,
            "input changed while reading")
    return b"".join(chunks), digest.hexdigest(), fingerprint(end)

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def reject_constant(_value):
    raise Refusal("non-finite JSON value")

def finite_float(value):
    result = float(value)
    require(math.isfinite(result), "non-finite JSON value")
    return result

def verified_report(stack, parent, module):
    # New discovery writers and registry use cooperative exclusive flock.
    lockname = "." + module + ".lock"
    try:
        lock = open_file(stack, parent, lockname)
    except FileNotFoundError:
        require(module in LEGACY, "required discovery lock missing")
    else:
        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refusal("discovery writer is busy") from None
    fd = directory_at(stack, module, parent)
    names = (module + ".json", module + ".txt")
    receipts = {}
    indices = {}
    manifest = open_file(stack, fd, "SHA256SUMS")
    raw, _, indices["SHA256SUMS"] = read_bounded(manifest, 4096)
    # No checksum command is invoked with untrusted manifest paths.
    for line in raw.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *]([a-z]+\.(?:json|txt))", line)
        require(match is not None, "invalid checksum manifest")
        digest, name = match.groups()
        require(name in names and name not in receipts, "unexpected or duplicate checksum entry")
        receipts[name] = digest.lower()
    require(set(receipts) == set(names), "checksum entries incomplete")
    data = None
    for name in names:
        source = open_file(stack, fd, name)
        payload, digest, indices[name] = read_bounded(source, LIMIT, retain=name.endswith(".json"))
        require(digest == receipts[name], "input checksum mismatch")
        if name.endswith(".json"):
            data = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_object,
                              parse_constant=reject_constant, parse_float=finite_float)
    # Detect replacement during verification, including older non-locking writers.
    for name, expected in indices.items():
        require(fingerprint(os.stat(name, dir_fd=fd, follow_symlinks=False)) == expected,
                "input replaced during verification")
    require(fingerprint(os.fstat(fd)) == fingerprint(os.stat(module, dir_fd=parent,
                                                              follow_symlinks=False)),
            "input directory replaced")
    require(type(data) is dict, "JSON root must be an object")
    return data

def counts(source, keys):
    require(type(source) is dict, "invalid summary object")
    result = {}
    for key in keys:
        if key not in source or source[key] is None:
            continue
        value = source[key]
        require(type(value) is int and 0 <= value <= MAX_COUNT, "invalid aggregate count")
        result[key] = value
    return result

def project(module, data, version):
    meta = data.get("metadata")
    require(type(meta) is dict, "missing metadata object")
    expected = "project-registry" if module == "registry" else module + "-discovery"
    require(meta.get("module") == expected, "unexpected report module")
    # Legacy modules predate the common schema_version requirement. Do not
    # treat an explicit unknown schema as legacy. Accept known version only.
    if module in LEGACY:
        require("schema_version" not in meta or
                (type(meta["schema_version"]) is int and meta["schema_version"] == 1),
                "unsupported legacy schema")
        for key in ("version", "akwi_version"):
            if key in meta:
                require(meta[key] == version, "unsupported legacy version")
    else:
        require(type(meta.get("schema_version")) is int and meta["schema_version"] == 1
                and meta.get("version") == version, "unsupported report schema or version")
    summary = data.get("summary", {} if module in LEGACY else None)
    result = counts(summary, FIELDS[module])
    for key in BOOL_FIELDS.get(module, ()):
        if key in summary:
            require(type(summary[key]) is bool, "invalid summary flag")
            result[key] = summary[key]
    if module == "service":
        for scope in ("system", "user"):
            if scope in summary:
                result[scope] = counts(summary[scope], SERVICE_FIELDS)
    if module in ("application", "database"):
        key = "database_hints" if module == "application" else "docker_engines"
        if key in summary:
            result[key] = counts(summary[key], ENGINES)

    # Count outcomes, not dynamic collection task names or diagnostic text.
    status = data.get("collection_status")
    outcomes = None
    if status is not None:
        require(type(status) is dict, "invalid collection status")
        outcomes = {"ok": 0, "not_requested": 0, "other_or_unknown": 0}
        for value in status.values():
            if value == "ok":
                outcomes["ok"] += 1
            elif isinstance(value, str) and value.startswith("not_requested:"):
                outcomes["not_requested"] += 1
            else:
                outcomes["other_or_unknown"] += 1
    partial = summary.get("partial_collection")
    require(partial is None or type(partial) is bool, "invalid partial flag")
    if outcomes and outcomes["other_or_unknown"]:
        partial = True
    elif partial is None and outcomes and sum(outcomes.values()) > 0:
        partial = False if outcomes["ok"] else None
    finding_key = "security_findings" if module == "network" else "findings"
    findings = data.get(finding_key)
    require(findings is None or type(findings) is list, "invalid findings array")
    return {"checksum_verified": True,
            "schema_support": "legacy_metadata" if module in LEGACY else "v1",
            "partial_collection": partial,
            "summary_metrics": result,
            "collection_outcomes": outcomes,
            "finding_records": len(findings) if findings is not None else None}

def formatted(data):
    return json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n"

def write_private(path, payload):
    with path.open("xb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    require(stat.S_IMODE(path.stat().st_mode) == 0o600, "unsafe report permission")

def publish(root, reports, selected, version):
    # Generate a new directory, then publish the complete set at once.
    parent = root / "reports" / "sanitized"
    try:
        parent.mkdir(mode=0o700)
    except FileExistsError:
        pass
    private_stat(parent.lstat(), directory=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    name = now.strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(8)
    target = parent / name
    snapshot = {
        "metadata": {"module": "sanitize", "version": version, "schema_version": 1,
                     "generated_at": now.isoformat(), "profile": "aggregate-only",
                     "publication_approved": False},
        "summary": {"selected_modules": len(selected), "verified_modules": len(reports),
                    "unselected_modules": len(MODULES) - len(selected),
                    "partial_modules": sum(r["partial_collection"] is True for r in reports.values()),
                    "unknown_completeness_modules": sum(r["partial_collection"] is None for r in reports.values()),
                    "modules": list(selected)},
        "reports": reports,
        "limitations": [
            "Aggregate inventory only; not anonymous, not a backup and not a restore manifest.",
            "All input strings and dynamic keys are excluded; approved numeric metrics and flags remain.",
            "Counts and technology categories can still reveal operational information.",
            "Missing legacy metrics are omitted; unknown states are null, not zero.",
            "Checksum verification detects corruption, not malicious replacement of a report and manifest.",
            "Snapshots may represent different collection times; no new discovery or freshness guarantee.",
            "Review before sharing. No publication or management authorization is granted.",
        ],
    }
    tmp = Path(tempfile.mkdtemp(prefix=".pending-", dir=parent))
    try:
        payloads = {"sanitized.json": formatted(snapshot).encode("utf-8"),
                    "sanitized.txt": ("AKWI v0.3.0 — SANITIZED INVENTORY\n"
                                      "Private aggregate-only export\n\n" + formatted(snapshot)).encode("utf-8")}
        for filename, data in payloads.items():
            write_private(tmp / filename, data)
        manifest = "".join(hashlib.sha256(data).hexdigest() + "  " + filename + "\n"
                           for filename, data in payloads.items())
        write_private(tmp / "SHA256SUMS", manifest.encode("ascii"))
        # Verify actual bytes before the directory becomes visible.
        for filename, data in payloads.items():
            require((tmp / filename).read_bytes() == data, "output verification failed")
        require((tmp / "SHA256SUMS").read_text(encoding="ascii") == manifest, "output manifest verification failed")
        require(not target.exists() and not target.is_symlink(), "snapshot name collision")
        os.rename(tmp, target)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)
    print("Private snapshot:", target)
    print(formatted(snapshot["summary"]), end="")

def main():
    root = Path(sys.argv[1])
    version = sys.argv[2]
    class SafeParser(argparse.ArgumentParser):
        def error(self, _message):
            self.print_usage(sys.stderr)
            self.exit(2, "[ERROR] Invalid options; see --help.\n")
    parser = SafeParser(description="AKWI offline aggregate-only export")
    parser.add_argument("--module", action="append", choices=MODULES)
    args = parser.parse_args(sys.argv[3:])
    selected = tuple(m for m in MODULES if args.module is None or m in args.module)
    require(version == "0.3.0", "unsupported AKWI version")
    require(os.geteuid() != 0, "run as workstation owner, not root")
    current = "reports"
    try:
        with contextlib.ExitStack() as stack:
            # reports must already exist and be private. No chmod on inputs.
            reports_fd = directory_at(stack, root / "reports")
            discovery_fd = directory_at(stack, "discovery", reports_fd) if any(m != "registry" for m in selected) else None
            reports = {}
            for current in selected:
                parent = reports_fd if current == "registry" else discovery_fd
                data = verified_report(stack, parent, current)
                reports[current] = project(current, data, version)
            current = "output"
            publish(root, reports, selected, version)
    except (Refusal, OSError, ValueError, UnicodeError, RecursionError) as exc:
        # Never print untrusted source values, JSON excerpts or filenames.
        reason = str(exc) if isinstance(exc, Refusal) else type(exc).__name__
        print(f"[ERROR] {current}: {reason}; no completed new snapshot published.", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except Refusal as exc:
        print("[ERROR] " + str(exc), file=sys.stderr)
        sys.exit(1)
PYTHON
log_success "Sanitized snapshot saved; original inventories and applications unchanged"
