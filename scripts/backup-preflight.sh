#!/usr/bin/env bash
# AKWI v0.3.0 — BACKUP PREFLIGHT (read-only assessment, private reports only)
set -Eeuo pipefail
umask 077

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    cat <<'HELP'
Usage: bash scripts/backup-preflight.sh [--destination PATH] [--policy PATH] [--strict]
  --destination PATH  Inspect an existing local directory; never create or write there.
  --policy PATH       Read a private (600) local policy override outside tracked config.
  --strict            Exit 2 if planning is blocked; default reports blockers with exit 0.
Default policy: config/backup-policy.yml; exclusions: config/exclusions.yml.
Reads verified application, database and registry reports. No dump, backup,
repository initialization, credentials, service commands or application changes.
Output: reports/backup-preflight/<unique-id>/ (preflight.json, preflight.txt, SHA256SUMS).
Exit 1 for invalid policy, unsafe/corrupt inventory or operational errors.
HELP
    exit 0
fi
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
print_header "AKWI v0.3.0 — BACKUP PREFLIGHT"
validate_project
for tool in python3 timeout; do require_command "$tool"; done
# PyYAML is already available on the Ansible workstation. Isolated mode ignores
# user Python paths; do not install anything automatically.
timeout --kill-after=5s 120s python3 -I - "$AKWI_ROOT" "$AKWI_VERSION" "$@" <<'PYTHON'
import argparse
import contextlib
import datetime
import fcntl
import fnmatch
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

try:
    import yaml
except ImportError:
    print("[ERROR] PyYAML unavailable; use the existing Ansible Python environment.", file=sys.stderr)
    sys.exit(1)

MODULES = ("application", "database", "registry")
MAX_REPORT = 64 * 1024 * 1024
GIB = 1024**3
ID = re.compile(r"(?:compose|filesystem)-[0-9a-f]{20}")
ENGINES = ("mysql", "mariadb", "postgresql")
SOURCE_STATES = ("observed_path_match", "possible_relocation", "ambiguous_relocation",
                 "source_not_observed", "candidate_only")
TOOLS = {"mysql": "mysqldump", "mariadb": "mariadb-dump", "postgresql": "pg_dump"}
# Mandatory baseline rules: a custom policy cannot silently disable them.
REQUIRED_DIRS = {".git", ".ssh", ".gnupg", "secrets", "credentials", "node_modules",
                 "backups", "database_backups", "reports", "logs", "exports"}
REQUIRED_FILES = {".env", ".env.*", "*.pem", "*.key", "*.sql", "*.dump",
                  "*.sqlite", "*.sqlite3", "*.db", "id_rsa", "id_ed25519"}

class Refusal(Exception):
    pass

def require(condition, reason):
    if not condition:
        raise Refusal(reason)

class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(1, "[ERROR] Invalid arguments; see --help.\n")

class UniqueYaml(yaml.SafeLoader):
    pass

def unique_yaml(loader, node):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        require(type(key) is str and key not in result, "invalid or duplicate YAML key")
        result[key] = loader.construct_object(value_node)
    return result

UniqueYaml.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_yaml)

def unique_json(pairs):
    result = {}
    for k, v in pairs:
        require(k not in result, "duplicate JSON key")
        result[k] = v
    return result

def finite(value):
    number = float(value)
    require(math.isfinite(number), "nonfinite JSON value")
    return number

def reject_constant(_):
    raise Refusal("nonfinite JSON value")

def exact(obj, keys):
    require(type(obj) is dict and set(obj) == set(keys.split()), "unexpected or missing policy fields")
    return obj

def integer(value, low, high):
    require(type(value) is int and low <= value <= high, "invalid policy integer")
    return value

def boolean(value):
    require(type(value) is bool, "invalid policy boolean")
    return value

def require_value(obj, key, value):
    require(type(obj[key]) is type(value) and obj[key] == value, "unsafe or unsupported policy setting")

def clean_path(value):
    require(type(value) is str and 0 < len(value) <= 4096
            and not any(ord(c) < 32 or ord(c) == 127 for c in value), "invalid absolute path")
    path = Path(value)
    require(path.is_absolute() and path != Path("/") and ".." not in path.parts
            and str(path) == value, "path must be canonical absolute non-root path")
    return path

def stat_id(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode, s.st_uid, s.st_nlink)

def private_dir(path, create=False):
    if create:
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            pass
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.geteuid()
            and stat.S_IMODE(s.st_mode) == 0o700, "unsafe report directory")

def safe_read(path, maximum, private=True):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and s.st_nlink == 1,
                "unsafe input file")
        require(stat.S_IMODE(s.st_mode) == 0o600 if private else not s.st_mode & 0o022,
                "unsafe input permissions")
        require(s.st_size <= maximum, "input exceeds size limit")
        chunks, total = [], 0
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            total += len(block)
            require(total <= maximum, "input exceeds size limit")
            chunks.append(block)
        require(stat_id(s) == stat_id(os.fstat(fd)) == stat_id(path.lstat()) and total == s.st_size,
                "input changed during read")
        return b"".join(chunks)
    finally:
        os.close(fd)

def load_yaml(path, private=False):
    require(path.resolve(strict=True) == path, "symlinked policy path refused")
    raw = safe_read(path, 65536, private)
    for token in yaml.scan(raw):
        require(not isinstance(token, (yaml.AliasToken, yaml.AnchorToken)), "YAML aliases forbidden")
    data = yaml.load(raw, Loader=UniqueYaml)
    return data, hashlib.sha256(raw).hexdigest()

def load_policy(path, private):
    p, sha = load_yaml(path, private)
    exact(p, "schema_version policy_version backup_execution_enabled inventory destination approved_projects applications databases retention")
    require_value(p, "schema_version", 1)
    require_value(p, "policy_version", "0.3.0")
    require_value(p, "backup_execution_enabled", False)
    inv = exact(p["inventory"], "max_age_hours max_application_database_skew_minutes require_complete_application_database")
    integer(inv["max_age_hours"], 1, 24)
    integer(inv["max_application_database_skew_minutes"], 1, 60)
    require_value(inv, "require_complete_application_database", True)
    dest = exact(p["destination"], "path require_distinct_filesystem independent_storage_confirmed minimum_free_gib reserved_free_gib encryption_required repository_backend")
    if dest["path"] is not None:
        clean_path(dest["path"])
    require_value(dest, "require_distinct_filesystem", True)
    boolean(dest["independent_storage_confirmed"])
    integer(dest["minimum_free_gib"], 1, 1048576)
    integer(dest["reserved_free_gib"], 1, 1048576)
    require_value(dest, "encryption_required", True)
    require_value(dest, "repository_backend", "restic")
    app = exact(p["applications"], "supported_kind require_observed_source_match allow_live_filesystem_copy")
    require_value(app, "supported_kind", "compose")
    require_value(app, "require_observed_source_match", True)
    require_value(app, "allow_live_filesystem_copy", False)
    db = exact(p["databases"], "supported_logical_engines require_persistent_storage_evidence require_healthy_observation allow_live_database_directory_copy require_engine_consistent_dump require_separate_restore_test native_and_sqlite_manual_review")
    require_value(db, "supported_logical_engines", list(ENGINES))
    for key in ("require_persistent_storage_evidence", "require_healthy_observation",
                "require_engine_consistent_dump", "require_separate_restore_test", "native_and_sqlite_manual_review"):
        require_value(db, key, True)
    require_value(db, "allow_live_database_directory_copy", False)
    retention = exact(p["retention"], "daily weekly monthly automatic_prune_enabled")
    for key in ("daily", "weekly", "monthly"):
        integer(retention[key], 1, 365)
    require_value(retention, "automatic_prune_enabled", False)
    approvals = p["approved_projects"]
    require(type(approvals) is list and len(approvals) <= 1000, "invalid approvals")
    seen, approved_paths = set(), set()
    for row in approvals:
        exact(row, "id source_path estimated_backup_bytes")
        require(type(row["id"]) is str and ID.fullmatch(row["id"]) and row["id"].startswith("compose-")
                and row["id"] not in seen, "invalid or duplicate approval ID")
        seen.add(row["id"])
        clean_path(row["source_path"])
        require(row["source_path"] not in approved_paths, "duplicate approved source path")
        approved_paths.add(row["source_path"])
        integer(row["estimated_backup_bytes"], 1, 2**60)
    return p, sha

def patterns(value, baseline):
    require(type(value) is list and 0 < len(value) <= 256, "invalid exclusion list")
    seen = set()
    for rule in value:
        require(type(rule) is str and re.fullmatch(r"[a-zA-Z0-9_.?*%-]{1,100}", rule)
                and rule not in (".", "..", "*") and rule.casefold() not in seen,
                "invalid or duplicate basename pattern")
        seen.add(rule.casefold())
    require(baseline <= seen, "mandatory exclusion rules missing")
    return seen

def load_exclusions(path):
    p, sha = load_yaml(path)
    exact(p, "schema_version policy_version source_archive")
    require_value(p, "schema_version", 1)
    require_value(p, "policy_version", "0.3.0")
    rules = exact(p["source_archive"], "follow_symlinks allow_special_files allow_hardlinked_files allow_cross_filesystem scan_file_contents_for_secrets excluded_directory_basenames excluded_file_basenames")
    for key in ("follow_symlinks", "allow_special_files", "allow_hardlinked_files",
                "allow_cross_filesystem", "scan_file_contents_for_secrets"):
        require_value(rules, key, False)
    return (patterns(rules["excluded_directory_basenames"], REQUIRED_DIRS),
            patterns(rules["excluded_file_basenames"], REQUIRED_FILES), sha)

def excluded(relative, directories, files):
    # Reference semantics for the future archive engine, not a filesystem scan.
    parts = Path(relative).parts
    require(parts and not Path(relative).is_absolute() and ".." not in parts, "invalid relative test path")
    return (any(fnmatch.fnmatchcase(p.casefold(), pattern) for p in parts[:-1] for pattern in directories)
            or any(fnmatch.fnmatchcase(parts[-1].casefold(), pattern) for pattern in files))

def lock(stack, path, create=False):
    fd = os.open(path, (os.O_RDWR | os.O_CREAT if create else os.O_RDONLY) |
                 os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    stack.callback(os.close, fd)
    s = os.fstat(fd)
    require(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and s.st_nlink == 1
            and stat.S_IMODE(s.st_mode) == 0o600, "unsafe lock")
    try:
        fcntl.flock(fd, (fcntl.LOCK_EX if create else fcntl.LOCK_SH) | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Refusal("inventory or preflight lock busy") from None

def load_report(folder, module, now, policy):
    private_dir(folder)
    manifest = safe_read(folder/"SHA256SUMS", 4096).decode("ascii")
    expected = {module+".json", module+".txt"}
    checksums = {}
    for line in manifest.splitlines():
        m = re.fullmatch(r"([a-fA-F0-9]{64}) [ *]([a-z]+\.(?:json|txt))", line)
        require(m is not None and m[2] in expected and m[2] not in checksums, "invalid checksum manifest")
        checksums[m[2]] = m[1].lower()
    require(set(checksums) == expected, "missing checksum entry")
    raw = None
    for name, sha in checksums.items():
        payload = safe_read(folder/name, MAX_REPORT)
        require(hashlib.sha256(payload).hexdigest() == sha, "inventory checksum mismatch")
        if name.endswith(".json"):
            raw = payload
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_json,
                      parse_float=finite, parse_constant=reject_constant)
    require(type(data) is dict and type(data.get("metadata")) is dict
            and type(data.get("summary")) is dict, "invalid inventory")
    meta = data["metadata"]
    require(meta.get("module") == ("project-registry" if module == "registry" else module+"-discovery")
            and meta.get("version") == "0.3.0" and type(meta.get("schema_version")) is int
            and meta["schema_version"] == 1, "unsupported inventory schema")
    generated = datetime.datetime.fromisoformat(meta["generated_at"])
    require(generated.tzinfo is not None, "missing timestamp timezone")
    age = (now-generated).total_seconds()
    stale = age < -300 or age > policy["inventory"]["max_age_hours"]*3600
    partial = None
    if module != "registry":
        status = data.get("collection_status")
        require(type(status) is dict, "invalid collection status")
        partial = data["summary"].get("partial_collection") is not False or not status or any(v != "ok" for v in status.values())
    return data, {"checksum_verified": True, "sha256": checksums[module+".json"],
                  "age_hours": round(age/3600, 2), "stale": stale, "partial": partial}, generated

def array(data, name):
    value = data.get(name)
    require(type(value) is list and all(type(row) is dict for row in value), "invalid inventory array")
    return value

def existing_directory(path):
    try:
        require(path.resolve(strict=True) == path, "symlinked directory")
        s = path.lstat()
        require(stat.S_ISDIR(s.st_mode), "not a directory")
        return s
    except (OSError, Refusal, RuntimeError):
        return None

def contains(parent, child):
    return parent == child or parent in child.parents

def destination_check(root, path, policy, source_paths, approved_bytes):
    settings = policy["destination"]
    result = {"configured": path is not None, "exists_safe_directory": False,
              "free_bytes": None, "required_free_bytes": max(settings["minimum_free_gib"]*GIB,
                                         approved_bytes + settings["reserved_free_gib"]*GIB),
              "distinct_from_root_and_sources": None, "independent_storage_confirmed": False,
              "writable_mode_hint": None, "encryption_verified": False,
              "repository_initialized_verified": False, "findings": []}
    f = result["findings"]
    if path is None:
        f.append("DESTINATION_NOT_CONFIGURED")
        return result
    if contains(root, path) or contains(path, root) or any(
            contains(src, path) or contains(path, src) for src in source_paths):
        f.append("DESTINATION_OVERLAPS_PROJECT_OR_AKWI")
        return result
    s = existing_directory(path)
    if s is None:
        f.append("DESTINATION_MISSING_OR_UNSAFE")
        return result
    result["exists_safe_directory"] = True
    if s.st_uid != os.geteuid() or stat.S_IMODE(s.st_mode) != 0o700:
        f.append("DESTINATION_NOT_PRIVATE_OWNER_DIRECTORY")
    result["writable_mode_hint"] = os.access(path, os.W_OK | os.X_OK)
    if not result["writable_mode_hint"]:
        f.append("DESTINATION_ACCESS_NOT_OBSERVED")
    v = os.statvfs(path)
    result["free_bytes"] = v.f_bavail*v.f_frsize
    if v.f_flag & getattr(os, "ST_RDONLY", 1):
        f.append("DESTINATION_READ_ONLY")
    if result["free_bytes"] < result["required_free_bytes"]:
        f.append("DESTINATION_INSUFFICIENT_FREE_SPACE")
    devices = {Path("/").stat().st_dev, root.stat().st_dev}
    for src in source_paths:
        observed = existing_directory(src)
        if observed is not None:
            devices.add(observed.st_dev)
        # Missing relocated paths are already identified by project assessment.
    result["distinct_from_root_and_sources"] = s.st_dev not in devices
    if not result["distinct_from_root_and_sources"]:
        f.append("DESTINATION_SAME_FILESYSTEM")
    # Attestation is valid only for the configured path, not a different CLI override.
    confirmed = settings["independent_storage_confirmed"] and settings["path"] == str(path)
    result["independent_storage_confirmed"] = bool(confirmed)
    if not confirmed:
        f.append("INDEPENDENT_STORAGE_NOT_CONFIRMED")
    return result

def name_hint(value):
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value):
        return None
    return None if re.match(r"(?i)(github_pat_|gh[pousr]_|sk-)", value) else value

def assess_database(row):
    engine = row.get("engine")
    engine = engine if engine in ENGINES else "unsupported_or_unknown"
    tool = TOOLS.get(engine)
    tools = row.get("backup_tools")
    probe = tools.get(tool, {}) if type(tools) is dict and tool else {}
    probe_ok = type(probe) is dict and probe.get("status") == "ok"
    mounts = array(row, "mounts")
    expected = "/var/lib/postgresql/data" if engine == "postgresql" else "/var/lib/mysql"
    persistent = any(m.get("Type") in ("volume", "bind") and m.get("RW") is True
                     and type(m.get("Destination")) is str and
                     (m["Destination"] == expected or (engine == "postgresql" and
                          m["Destination"] == str(Path(expected).parent)))
                     and (bool(m.get("Name")) if m.get("Type") == "volume" else bool(m.get("Source")))
                     for m in mounts)
    findings = []
    if engine not in ENGINES:
        findings.append("DATABASE_ENGINE_UNSUPPORTED")
    if row.get("association") != "compose_label_and_container_metadata" or row.get("evidence") != "image-name":
        findings.append("DATABASE_IDENTITY_REVIEW")
    if row.get("state") != "running" or row.get("health") != "healthy":
        findings.append("DATABASE_HEALTH_NOT_CONFIRMED")
    if not persistent:
        findings.append("DATABASE_PERSISTENT_STORAGE_NOT_OBSERVED")
    return {"engine": engine, "running_observed": row.get("state") == "running",
            "healthy_observed": row.get("health") == "healthy", "persistent_storage_hint": persistent,
            "logical_tool": tool, "tool_version_probe_ok": probe_ok,
            "authentication_verified": False, "backup_verified": False, "findings": findings}

def assess(root, docs, inputs, times, policy, directories, files, destination):
    reg = docs["registry"]
    summary = reg["summary"]
    provenance = reg.get("input_reports")
    require(type(provenance) is dict, "missing registry provenance")
    for m in ("application", "database"):
        record = provenance.get(m)
        require(type(record) is dict and record.get("checksum_verified") is True
                and record.get("sha256") == inputs[m]["sha256"], "registry provenance mismatch; refresh audit")
    require(type(summary.get("input_review_required")) is bool, "invalid registry input review flag")
    skew = abs((times["application"]-times["database"]).total_seconds())/60
    global_findings = []
    if any(row["stale"] for row in inputs.values()):
        global_findings.append("STALE_OR_FUTURE_INVENTORY")
    if any(inputs[m]["partial"] for m in ("application", "database")):
        global_findings.append("PARTIAL_APPLICATION_DATABASE_INVENTORY")
    if skew > policy["inventory"]["max_application_database_skew_minutes"] or summary["input_review_required"]:
        global_findings.append("REGISTRY_INPUT_REVIEW_REQUIRED")
    approved = {a["id"]: a for a in policy["approved_projects"]}
    if not approved:
        global_findings.append("NO_EXPLICIT_PROJECT_APPROVAL")
    projects, paths, seen = [], [], set()
    rows = array(reg, "projects")
    require(type(summary.get("project_records")) is int and summary["project_records"] == len(rows), "registry project count mismatch")
    for row in rows:
        ident = row.get("id")
        require(type(ident) is str and ID.fullmatch(ident) and ident not in seen, "invalid registry project ID")
        seen.add(ident)
        state = row.get("source_status")
        require(state in SOURCE_STATES, "unknown source status")
        kind = row.get("kind")
        require(kind in ("compose", "filesystem_candidate"), "unknown project kind")
        path = None
        if row.get("working_directory") is not None:
            path = clean_path(row["working_directory"])
            paths.append(path)
        approval = approved.get(ident)
        findings = []
        if not approval:
            findings.append("PROJECT_NOT_APPROVED")
        if kind != "compose":
            findings.append("FILESYSTEM_CANDIDATE_MANUAL_REVIEW")
        if state != "observed_path_match":
            findings.append("SOURCE_ASSOCIATION_REVIEW")
        candidate = row.get("source_candidate")
        exact_source = (type(candidate) is dict and path is not None and candidate.get("path") == str(path))
        source_ok = bool(exact_source and existing_directory(path) is not None and os.access(path, os.R_OK | os.X_OK))
        if not source_ok:
            findings.append("SOURCE_NOT_VERIFIED_ACCESSIBLE")
        if approval and (path is None or approval["source_path"] != str(path)):
            findings.append("APPROVED_SOURCE_PATH_MISMATCH")
        databases = [assess_database(db) for db in array(row, "databases")]
        if any(db["findings"] for db in databases):
            findings.append("ASSOCIATED_DATABASE_REVIEW")
        if array(row, "sqlite_candidates"):
            findings.append("SQLITE_MANUAL_REVIEW")
        # A database hint without a resolved association must not be silently skipped.
        if any(c.get("database_hint") and not any(d.get("name") == c.get("name")
               for d in row["databases"]) for c in array(row, "containers")):
            findings.append("DATABASE_ASSOCIATION_MISSING")
        projects.append({"id": ident, "name": name_hint(row.get("name")), "kind": kind,
                         "source_status": state, "source_accessible_observed": source_ok,
                         "explicitly_approved": approval is not None,
                         "planning_candidate": not findings,
                         "estimated_backup_bytes": approval["estimated_backup_bytes"] if approval else None,
                         "databases": databases, "findings": findings})
    if set(approved)-seen:
        global_findings.append("APPROVAL_ID_NOT_OBSERVED")
    if any(p["explicitly_approved"] and not p["planning_candidate"] for p in projects):
        global_findings.append("APPROVED_PROJECT_REVIEW_REQUIRED")
    # Native and unassigned data sources are not automatic backup targets.
    native = array(reg, "native_services")
    orphan = array(reg, "unassigned_docker_databases")
    sqlite = array(reg, "unassigned_sqlite_candidates")
    approved_names = {row.get("name") for row in rows if row.get("id") in approved
                      and type(row.get("name")) is str}
    if any(type(row.get("project")) is str and row["project"] in approved_names for row in orphan):
        global_findings.append("APPROVED_PROJECT_HAS_UNASSIGNED_DATABASE")
    native_tools = docs["database"].get("native_backup_tools", {})
    require(type(native_tools) is dict, "invalid native tool inventory")
    native_tool_hints = {}
    for engine, tool in TOOLS.items():
        available = native_tools.get(engine, {})
        value = available.get(tool) if type(available) is dict else None
        native_tool_hints[tool] = value if type(value) is bool else None
    # Conventional database and Docker storage locations are never destinations.
    paths.extend(Path(p) for p in ("/var/lib/docker", "/var/lib/mysql",
                                 "/var/lib/postgresql", "/var/lib/redis", "/var/lib/mongodb"))
    # Include observed mount source paths in overlap/device checks when available.
    for db in array(docs["database"], "docker_databases"):
        for m in array(db, "mounts"):
            if type(m.get("Source")) is str and m["Source"].startswith("/"):
                paths.append(clean_path(m["Source"]))
    target = destination_check(root, destination, policy, paths,
                               sum(a["estimated_backup_bytes"] for a in approved.values()))
    global_findings.extend(target["findings"])
    restic = shutil.which("restic") is not None
    if not restic:
        global_findings.append("RESTIC_NOT_ON_PATH")
    v = os.statvfs(root)
    return {"metadata": {"module": "backup-preflight", "version": "0.3.0", "schema_version": 1,
                         "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                         "backup_execution_authorized": False, "publication_approved": False},
            "summary": {"status": "blocked" if global_findings else "ready_for_planning",
                        "verified_inputs": len(inputs), "project_records": len(projects),
                        "explicitly_approved_projects": len(approved),
                        "planning_candidates": sum(p["planning_candidate"] for p in projects),
                        "native_active_service_candidates": sum(x.get("active") == "active" and x.get("unit_file_state") != "alias" for x in native),
                        "associated_docker_database_candidates": sum(len(p["databases"]) for p in projects),
                        "unassigned_docker_database_candidates": len(orphan),
                        "unassigned_sqlite_candidates": len(sqlite),
                        "blocker_count": len(global_findings)},
            "inputs": inputs, "application_database_skew_minutes": round(skew, 2),
            "destination": target, "local_project_filesystem_free_bytes": v.f_bavail*v.f_frsize,
            "restic_path_candidate": restic, "native_logical_tool_hints": native_tool_hints,
            "retention_policy": policy["retention"], "projects": projects,
            "exclusion_policy": {"directory_rule_count": len(directories), "file_rule_count": len(files)},
            "blockers": global_findings,
            "required_before_backup_execution": [
                "Verify actual independent encrypted repository and access without exposing credentials.",
                "Review live database identity, engine-consistent dump privileges and tool availability.",
                "Define a consistent application source capture procedure and separate excluded data recovery.",
                "Reassess actual backup sizes, free space, runtime impact and explicit execution approval.",
                "Test isolated restoration before declaring any backup recoverable.",
            ],
            "limitations": [
                "Registry and database observations are snapshots, not live health or current permissions.",
                "Different filesystem device IDs do not prove different physical drives.",
                "Free space is a point-in-time estimate; approved estimates are user-supplied.",
                "Filename exclusions cannot prove secret-free source and are not applied to any files here.",
                "No repository, credential, database contents, application files or backup data read.",
                "Native and unassigned database candidates require separate manual planning.",
                "Checksums detect corruption, not malicious replacement of both data and manifest.",
            ]}

def publish(root, report):
    base = root/"reports"/"backup-preflight"
    private_dir(base, create=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+secrets.token_hex(8)
    target = base/stamp
    tmp = Path(tempfile.mkdtemp(prefix=".pending-", dir=base))
    try:
        raw = (json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False)+"\n").encode()
        files = {"preflight.json": raw, "preflight.txt": b"AKWI v0.3.0 - BACKUP PREFLIGHT\nPrivate planning report\n\n"+raw}
        files["SHA256SUMS"] = "".join(hashlib.sha256(data).hexdigest()+"  "+name+"\n" for name,data in files.items()).encode()
        for name,data in files.items():
            with (tmp/name).open("xb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            require(safe_read(tmp/name, MAX_REPORT) == data, "output verification failed")
        require(not target.exists() and not target.is_symlink(), "snapshot name collision")
        os.rename(tmp,target)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)
    print("Private preflight snapshot:", target)
    print(json.dumps(report["summary"], indent=2))
    print(json.dumps({"blockers": report["blockers"]}, indent=2))

def main():
    root = Path(sys.argv[1])
    require(sys.argv[2] == "0.3.0" and os.geteuid() != 0, "run as AKWI workstation owner")
    parser = Parser()
    parser.add_argument("--destination")
    parser.add_argument("--policy")
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args(sys.argv[3:])
    policy_path = root/"config"/"backup-policy.yml" if args.policy is None else clean_path(args.policy)
    if args.policy:
        # Local overrides must not reside in tracked project directories.
        require(not contains(root, policy_path) or contains(root/"backups", policy_path),
                "private policy override must be outside project or under ignored backups/")
    policy, policy_sha = load_policy(policy_path, args.policy is not None)
    directories, files, excl_sha = load_exclusions(root/"config"/"exclusions.yml")
    path = args.destination if args.destination is not None else policy["destination"]["path"]
    dest = clean_path(path) if path is not None else None
    reports = root/"reports"
    private_dir(reports)
    private_dir(reports/"discovery")
    with contextlib.ExitStack() as stack:
        lock(stack, reports/".backup-preflight.lock", create=True)
        for m in MODULES:
            parent = reports if m == "registry" else reports/"discovery"
            lock(stack, parent/("."+m+".lock"))
        docs, inputs, times = {}, {}, {}
        now = datetime.datetime.now(datetime.timezone.utc)
        for m in MODULES:
            folder = reports/m if m == "registry" else reports/"discovery"/m
            docs[m], inputs[m], times[m] = load_report(folder,m,now,policy)
        result = assess(root,docs,inputs,times,policy,directories,files,dest)
        result["policy_integrity"] = {"policy_sha256":policy_sha,"exclusions_sha256":excl_sha}
        publish(root,result)
    return 2 if args.strict and result["summary"]["status"] == "blocked" else 0

try:
    sys.exit(main())
except (Refusal, OSError, ValueError, TypeError, KeyError, UnicodeError, RecursionError,
        RuntimeError, yaml.YAMLError) as exc:
    print("[ERROR] " + (str(exc) if isinstance(exc,Refusal) else type(exc).__name__)
          + "; no new completed preflight published.",file=sys.stderr)
    sys.exit(1)
PYTHON
