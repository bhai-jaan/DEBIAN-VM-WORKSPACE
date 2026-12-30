#!/usr/bin/env bash
# AKWI v0.3.0 — database logical backup planning (no archive execution).
set -Eeuo pipefail
umask 077
if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    cat <<'HELP'
Usage: bash scripts/backup-databases.sh [--dry-run] [--policy PATH]
       [--destination PATH] [--project ID ...] [--strict]
  Default and --dry-run: metadata-only database backup planning.
  --policy PATH       Private (600) local preflight policy override.
  --destination PATH  Existing destination for metadata assessment only.
  --project ID        Restrict to explicitly approved registry IDs (repeatable).
  --strict            Exit 2 if planning has blockers; otherwise exit 0.
  --help              Show this help.
Runs a fresh backup preflight using existing inventory reports.
Reviews discovered database metadata; no connections, data access or dumps.
No archive, restic operation, Docker command, database query or data copy.
Reports: reports/backup-databases/<unique-id>/ (JSON, TXT, SHA256SUMS).
Exit 1 for unsafe input, integrity failure or operational errors.
HELP
    exit 0
fi
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
print_header "AKWI v0.3.0 — DATABASE BACKUP PLANNING"
validate_project
for tool in python3 timeout; do require_command "$tool"; done
timeout --kill-after=5s 300s python3 -I - "$AKWI_ROOT" "$AKWI_VERSION" "$@" <<'PYTHON'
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
import subprocess
import sys
import tempfile

try:
    import yaml
except ImportError:
    print("[ERROR] PyYAML is required (no automatic installation).", file=sys.stderr)
    sys.exit(1)

MODULES = ("application", "database", "registry")
MAX_REPORT = 64 * 1024 * 1024
ID = re.compile(r"compose-[0-9a-f]{20}")
SNAPSHOT = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}")
HEX = re.compile(r"[0-9a-f]{64}")
DEST_BLOCKERS = {
    "DESTINATION_NOT_CONFIGURED", "DESTINATION_OVERLAPS_PROJECT_OR_AKWI",
    "DESTINATION_MISSING_OR_UNSAFE", "DESTINATION_NOT_PRIVATE_OWNER_DIRECTORY",
    "DESTINATION_ACCESS_NOT_OBSERVED", "DESTINATION_READ_ONLY",
    "DESTINATION_INSUFFICIENT_FREE_SPACE", "DESTINATION_SAME_FILESYSTEM",
    "INDEPENDENT_STORAGE_NOT_CONFIRMED", "RESTIC_NOT_ON_PATH",
}
PREFLIGHT_BLOCKERS = DEST_BLOCKERS | {
    "STALE_OR_FUTURE_INVENTORY", "PARTIAL_APPLICATION_DATABASE_INVENTORY",
    "REGISTRY_INPUT_REVIEW_REQUIRED", "NO_EXPLICIT_PROJECT_APPROVAL",
    "APPROVAL_ID_NOT_OBSERVED", "APPROVED_PROJECT_REVIEW_REQUIRED",
    "APPROVED_PROJECT_HAS_UNASSIGNED_DATABASE",
}
class Refusal(Exception):
    pass

def require(value, message):
    if not value:
        raise Refusal(message)

class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(1, "[ERROR] Invalid arguments; see --help.\n")

def contains(parent, child):
    return parent == child or parent in child.parents

def overlap(a, b):
    return contains(a, b) or contains(b, a)

def clean_path(value):
    require(type(value) is str and 0 < len(value) <= 4096 and
            not any(ord(c) < 32 or ord(c) == 127 for c in value), "invalid absolute path")
    p = Path(value)
    require(p.is_absolute() and p != Path("/") and str(p) == value and
            ".." not in p.parts, "invalid canonical path")
    return p

def stamp(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
            s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

def private_dir(p, create=False):
    if create:
        try:
            p.mkdir(mode=0o700)
        except FileExistsError:
            pass
    s = p.lstat()
    require(p.resolve(strict=True) == p and stat.S_ISDIR(s.st_mode) and
            s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o700,
            "unsafe private directory")

def read(p, limit=MAX_REPORT, private=True):
    require(p.resolve(strict=True) == p, "symlinked input")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and
                s.st_nlink == 1 and s.st_size <= limit, "unsafe input file")
        require(stat.S_IMODE(s.st_mode) == 0o600 if private else not s.st_mode & 0o022,
                "unsafe input mode")
        parts, total = [], 0
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            total += len(b)
            require(total <= limit, "input too large")
            parts.append(b)
        require(total == s.st_size and stamp(s) == stamp(os.fstat(fd)) ==
                stamp(p.lstat()), "input changed while reading")
        return b"".join(parts)
    finally:
        os.close(fd)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def unique(pairs):
    obj = {}
    for k, v in pairs:
        require(k not in obj, "duplicate JSON key")
        obj[k] = v
    return obj

def finite(value):
    n = float(value)
    require(math.isfinite(n), "nonfinite JSON number")
    return n

def reject_constant(_):
    raise Refusal("nonfinite JSON number")

def document(raw):
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                      parse_float=finite, parse_constant=reject_constant)
    require(type(data) is dict, "invalid document")
    return data

def pair(folder, module):
    private_dir(folder)
    expected = {module+".json", module+".txt"}
    entries = {}
    for line in read(folder/"SHA256SUMS", 4096).decode("ascii").splitlines():
        m = re.fullmatch(r"([a-fA-F0-9]{64}) [ *]([a-z-]+\.(?:json|txt))", line)
        require(m is not None and m[2] in expected and m[2] not in entries,
                "invalid checksum manifest")
        entries[m[2]] = m[1].lower()
    require(set(entries) == expected, "incomplete checksum manifest")
    result = None
    for name, digest in entries.items():
        raw = read(folder/name)
        require(sha(raw) == digest, "report checksum mismatch")
        if name.endswith(".json"):
            result = document(raw)
    return result, entries[module+".json"]

def lock(stack, p, exclusive=False):
    fd = os.open(p, (os.O_RDWR | os.O_CREAT if exclusive else os.O_RDONLY) |
                 os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    stack.callback(os.close, fd)
    s = os.fstat(fd)
    require(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and
            s.st_nlink == 1 and stat.S_IMODE(s.st_mode) == 0o600 and
            stamp(s) == stamp(p.lstat()), "unsafe lock")
    try:
        fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Refusal("another inventory or backup planner is active") from None

def fresh_preflight(root, args):
    script = root/"scripts/backup-preflight.sh"
    s = script.lstat()
    require(script.resolve(strict=True) == script and stat.S_ISREG(s.st_mode) and
            s.st_uid == os.geteuid() and not s.st_mode & 0o022 and s.st_size > 0
            and os.access(script, os.X_OK), "unsafe or missing backup preflight")
    cmd = [str(script)]
    for key in ("policy", "destination"):
        value = getattr(args, key)
        if value is not None:
            clean_path(value)
            cmd.extend(["--"+key, value])
    result = subprocess.run(cmd, cwd=root, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=135)
    require(result.returncode == 0, "backup preflight failed; inspect it separately")
    paths = [line.removeprefix("Private preflight snapshot: ")
             for line in result.stdout.splitlines()
             if line.startswith("Private preflight snapshot: ")]
    require(len(paths) == 1, "missing or ambiguous preflight snapshot")
    p = clean_path(paths[0])
    base = root/"reports/backup-preflight"
    private_dir(base)
    require(p.parent == base and SNAPSHOT.fullmatch(p.name), "invalid preflight snapshot path")
    return p

def rows(doc, key):
    value = doc[key]
    require(type(value) is list and all(type(x) is dict for x in value), "invalid report rows")
    return value

def validate_preflight(pre):
    m, summary = pre["metadata"], pre["summary"]
    require(m["module"] == "backup-preflight" and m["version"] == "0.3.0" and
            type(m["schema_version"]) is int and m["schema_version"] == 1 and
            m["backup_execution_authorized"] is False and m["publication_approved"] is False,
            "unsupported or unsafe preflight")
    age = (datetime.datetime.now(datetime.timezone.utc) -
           datetime.datetime.fromisoformat(m["generated_at"])).total_seconds()
    require(-5 <= age <= 300, "preflight is not fresh")
    blockers = pre["blockers"]
    require(type(blockers) is list and all(type(b) is str and b in PREFLIGHT_BLOCKERS for b in blockers)
            and len(set(blockers)) == len(blockers), "unsupported preflight blocker")
    require(summary["status"] == ("blocked" if blockers else "ready_for_planning")
            and summary["verified_inputs"] == 3 and summary["blocker_count"] == len(blockers)
            and summary["project_records"] == len(rows(pre, "projects")),
            "inconsistent preflight summary")
    require(set(pre["inputs"]) == set(MODULES) and all(
        x["checksum_verified"] is True and type(x["sha256"]) is str and HEX.fullmatch(x["sha256"])
        for x in pre["inputs"].values()), "unverified preflight inputs")
    return blockers

def safe_config(root, args, pre):
    p = clean_path(args.policy) if args.policy else root/"config/backup-policy.yml"
    if args.policy:
        require(not contains(root,p) or contains(root/"backups",p), "unsafe private override location")
    raw = read(p, 65536, private=args.policy is not None)
    rules_raw = read(root/"config/exclusions.yml", 65536, private=False)
    require(sha(raw) == pre["policy_integrity"]["policy_sha256"] and
            sha(rules_raw) == pre["policy_integrity"]["exclusions_sha256"], "policy changed after preflight")
    # The fresh preflight validated strict YAML schema, duplicate keys, and baseline rules.
    policy = yaml.safe_load(raw)
    require(policy["backup_execution_enabled"] is False and
            policy["databases"]["allow_live_database_directory_copy"] is False, "execution must stay disabled")
    require(policy["databases"]["supported_logical_engines"] == ["mysql", "mariadb", "postgresql"] and
            policy["databases"]["require_engine_consistent_dump"] is True and
            policy["databases"]["require_separate_restore_test"] is True and
            policy["databases"]["native_and_sqlite_manual_review"] is True,
            "unsafe database policy")
    return policy

def publish(root, result):
    base = root/"reports/backup-databases"
    private_dir(base, create=True)
    name = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+secrets.token_hex(8)
    target = base/name
    result["metadata"]["run_id"] = name
    tmp = Path(tempfile.mkdtemp(prefix=".pending-", dir=base))
    try:
        raw = (json.dumps(result, indent=2, allow_nan=False)+"\n").encode()
        out = {"databases.json": raw,
               "databases.txt": b"AKWI v0.3.0 - DATABASE BACKUP PLAN (NOT A BACKUP)\n\n"+raw}
        out["SHA256SUMS"] = "".join(sha(v)+"  "+k+"\n" for k,v in out.items()).encode()
        for k,v in out.items():
            with (tmp/k).open("xb") as f:
                f.write(v)
                f.flush()
                os.fsync(f.fileno())
            require(read(tmp/k) == v, "output verification failed")
        require(not target.exists() and not target.is_symlink(), "snapshot collision")
        os.rename(tmp,target)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)
    print("Private database backup plan:", target)
    print(json.dumps(result["summary"], indent=2))
    print(json.dumps({"blockers":result["blockers"]}, indent=2))

# Static planning vocabulary, not executable command lines.
ENGINES = {
    "mysql": {
        "tool": "mysqldump", "format": "logical_sql",
        "restore_tool": "mysql",
        "review": ["Confirm application database scope and exact server/client versions.",
                   "Verify transactional tables; plan consistent snapshot and concurrent DDL controls.",
                   "Review routines, triggers, events, views, definers and grants separately.",
                   "Confirm least-privilege dump and isolated restore accounts."],
    },
    "mariadb": {
        "tool": "mariadb-dump", "format": "logical_sql",
        "restore_tool": "mariadb",
        "review": ["Confirm MariaDB-specific client/server compatibility and database scope.",
                   "Review transactional and nontransactional tables, DDL and consistency.",
                   "Review routines, triggers, events, views, definers and grants separately.",
                   "Confirm least-privilege dump and isolated restore accounts."],
    },
    "postgresql": {
        "tool": "pg_dump", "format": "custom_archive_candidate",
        "restore_tool": "pg_restore",
        "review": ["Confirm exact server and compatible dump/restore client versions.",
                   "Plan consistent per-database snapshot and concurrent DDL controls.",
                   "Review roles, tablespaces, extensions, ownership and privileges separately.",
                   "Confirm least-privilege dump and isolated restore accounts; review cluster globals separately."],
    },
}
DB_KEYS = ("name", "engine", "image", "image_tag", "state", "project", "service", "health", "evidence")
MOUNT_KEYS = ("Type", "Name", "Source", "Destination")
NATIVE_KEYS = ("engine", "unit", "load", "active", "sub", "unit_file_state")
TOOL_NAMES = {"mysqldump", "mariadb-dump", "pg_dump", "pg_dumpall", "pg_restore",
              "redis-cli", "mongodump", "mongorestore", "sqlite3"}
KNOWN_ENGINES = set(ENGINES) | {"redis", "mongodb", "sqlite"}

def safe_label(value):
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9_.@:-]{1,160}", value):
        return None
    if re.search(r"(?i)(github_pat_|gh[pousr]_|sk-|password|passwd|secret|token|api[_-]?key)", value):
        return None
    return value

def clean_observed(value):
    # Same normalization as the validated registry; never echo source values.
    if type(value) is not str or not value or len(value) > 4096:
        return None
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        return None
    if re.search(r"(?i)(github_pat_|gh[pousr]_|://[^/\s]*:[^/\s]*@|\b(?:password|passwd|token|secret|api[_-]?key)=)", value):
        return None
    return None if value == "[redacted]" else value

def project_fields(row, keys):
    return {k:clean_observed(row.get(k)) for k in keys}

def db_projection(row):
    out = project_fields(row, DB_KEYS)
    out["mounts"] = [project_fields(m, MOUNT_KEYS) | {"RW":m.get("RW") is True}
                     for m in rows(row,"mounts")]
    tools = row["backup_tools"]
    require(type(tools) is dict, "invalid database tool inventory")
    out["backup_tools"] = {k:project_fields(v,("status","version")) for k,v in tools.items()
                           if k in TOOL_NAMES and type(v) is dict}
    return out

def indexed(items, key):
    result = {}
    for row in items:
        value = row.get(key)
        require(type(value) is str and value and len(value) <= 4096 and value not in result,
                "missing or duplicate database identity")
        result[value] = row
    return result

def candidate_id(kind,*parts):
    return kind+"-"+sha(json.dumps(parts,ensure_ascii=True,separators=(",",":")).encode())[:24]

def engine_hint(value):
    return value if value in KNOWN_ENGINES else "unsupported_or_unknown"

def sqlite_projection(row):
    path = clean_observed(row.get("path"))
    require(path is not None and path.startswith("/") and ".." not in Path(path).parts,
            "unsafe SQLite candidate path")
    path = str(Path(path))
    n = row.get("size_bytes")
    require(type(n) is int and n >= 0, "invalid SQLite size hint")
    require(row.get("classification") == "filename_candidate", "invalid SQLite classification")
    return path,n

def reconcile(db, registry):
    # Check all observed candidates against the registry, including unassigned entries.
    # This detects accidental omission, duplicate associations or changed metadata,
    # in addition to preflight's hash/provenance verification.
    raw = indexed(rows(db,"docker_databases"),"name")
    docker = []
    seen = set()
    for p in rows(registry,"projects"):
        for d in rows(p,"databases"):
            docker.append((p,d))
    docker.extend((None,d) for d in rows(registry,"unassigned_docker_databases"))
    for p,d in docker:
        name = d.get("name")
        require(name in raw and name not in seen and
                db_projection(raw[name]) == db_projection(d), "database registry association mismatch")
        seen.add(name)
        if p is None:
            require(d.get("association") == "unresolved", "unexpected unassigned association")
        else:
            require(p["kind"] == "compose" and d.get("project") == p.get("name")
                    and d.get("association") == "compose_label_and_container_metadata",
                    "invalid Compose database association")
            matches = [c for c in rows(p,"containers") if c.get("name") == name]
            require(len(matches) == 1 and all(
                d.get(k) is not None and matches[0].get(k) == d.get(k)
                for k in ("image","service","state")), "database container identity mismatch")
    require(seen == set(raw), "database registry omitted candidates")
    native = indexed(rows(db,"native_services"),"unit")
    reg_native = indexed(rows(registry,"native_services"),"unit")
    require(set(native) == set(reg_native) and all(
        project_fields(native[u],NATIVE_KEYS) == project_fields(reg_native[u],NATIVE_KEYS)
        for u in native), "native service registry mismatch")
    raw_sqlite = {}
    for d in rows(db,"sqlite_candidates"):
        path,n = sqlite_projection(d)
        require(path not in raw_sqlite and d.get("header_checked") is False,"invalid SQLite observation")
        raw_sqlite[path] = n
    sqlite = [(p,d) for p in rows(registry,"projects") for d in rows(p,"sqlite_candidates")]
    sqlite.extend((None,d) for d in rows(registry,"unassigned_sqlite_candidates"))
    seen_sql = set()
    for _p,d in sqlite:
        path,n = sqlite_projection(d)
        require(path not in seen_sql and raw_sqlite.get(path) == n,"SQLite registry mismatch")
        seen_sql.add(path)
    require(seen_sql == set(raw_sqlite),"SQLite registry omitted candidates")
    return docker,list(native.values()),sqlite

def persistent_storage(row, engine):
    # Only conventional writable mount destinations, not raw volume data.
    prefixes = {"mysql":{"/var/lib/mysql"}, "mariadb":{"/var/lib/mysql"},
                "postgresql":{"/var/lib/postgresql/data","/var/lib/postgresql"}}
    return any(m.get("Type") in ("volume","bind") and m.get("RW") is True and
               m.get("Destination") in prefixes.get(engine,set()) and
               (bool(m.get("Name")) if m.get("Type") == "volume" else
                type(m.get("Source")) is str and m["Source"].startswith("/"))
               for m in rows(row,"mounts"))

def tool_evidence(row, tool):
    observed = row.get("backup_tools",{}).get(tool,{})
    status = observed.get("status") if type(observed) is dict else None
    version = observed.get("version") if type(observed) is dict else None
    version = version if type(version) is str and re.fullmatch(r"\d{1,5}\.\d{1,5}(?:\.\d{1,5})?",version) else None
    return {"tool":tool, "observed_probe_ok":status == "ok",
            "observed_version":version if status == "ok" else None}

def logical_method(engine):
    return ENGINES.get(engine)

def docker_plan(p,d,approval,selected,check,source_safe):
    engine = engine_hint(d.get("engine"))
    method = logical_method(engine)
    findings = []
    if p is None:
        findings.append("DATABASE_ASSOCIATION_UNRESOLVED")
    if method is None:
        findings.append("DATABASE_ENGINE_MANUAL_REVIEW")
    if d.get("evidence") != "image-name":
        findings.append("DATABASE_ENGINE_IDENTITY_REVIEW")
    if d.get("state") != "running":
        findings.append("DATABASE_NOT_OBSERVED_RUNNING")
    if d.get("health") != "healthy":
        findings.append("DATABASE_HEALTH_NOT_CONFIRMED")
    persisted = persistent_storage(d,engine)
    if not persisted:
        findings.append("DATABASE_PERSISTENT_STORAGE_NOT_CONFIRMED")
    tool = method["tool"] if method else None
    evidence = tool_evidence(d,tool) if tool else None
    restore = tool_evidence(d,"pg_restore") if engine == "postgresql" else None
    if method and not (evidence["observed_probe_ok"] and evidence["observed_version"]):
        findings.append("LOGICAL_DUMP_TOOL_REVIEW")
    if restore and not (restore["observed_probe_ok"] and restore["observed_version"]):
        findings.append("LOGICAL_RESTORE_TOOL_REVIEW")
    if selected:
        if not source_safe:
            findings.append("PREFLIGHT_SOURCE_REVIEW_REQUIRED")
        if not (approval and check.get("explicitly_approved") is True and
                check.get("planning_candidate") is True and check.get("source_accessible_observed") is True and
                p.get("source_status") == "observed_path_match" and
                p.get("working_directory") == approval["source_path"]):
            findings.append("APPROVED_PROJECT_REVIEW_REQUIRED")
    candidate = bool(selected and not findings)
    return {"id":candidate_id("docker",d.get("name"),d.get("project"),d.get("service")),
            "kind":"docker_database", "name":safe_label(d.get("name")),
            "project_id":p["id"] if p else None, "engine":engine,
            "image_tag_hint":safe_label(d.get("image_tag")),
            "association_verified":p is not None, "project_approved":approval is not None,
            "selected":selected, "running_observed":d.get("state") == "running",
            "healthy_observed":d.get("health") == "healthy", "persistent_storage_hint":persisted,
            "logical_method":method, "dump_tool_observation":evidence,"restore_tool_observation":restore,
            "logical_plan_candidate":candidate,
            "status":"logical_plan_candidate" if candidate else ("manual_review" if findings else "not_selected"),
            "database_scope_approved":False, "authentication_verified":False,
            "consistency_verified":False, "dump_created":False,"restore_verified":False,
            "findings":findings}

def native_plan(row,db):
    engine = engine_hint(row.get("engine"))
    alias = row.get("unit_file_state") == "alias"
    template = isinstance(row.get("unit"),str) and row["unit"].endswith("@.service")
    active = row.get("active") == "active" and row.get("sub") == "running" and not alias and not template
    method = logical_method(engine)
    tool = method["tool"] if method else None
    native_tools = db["native_backup_tools"]
    require(type(native_tools) is dict,"invalid native tool hints")
    hints = native_tools.get(engine,{})
    require(type(hints) is dict,"invalid native tool hints")
    value = hints.get(tool)
    findings = ["NATIVE_SERVICE_MANUAL_APPROVAL_REQUIRED"]
    if alias:
        findings = ["SERVICE_ALIAS_NOT_SEPARATE_INSTANCE"]
    elif template:
        findings = ["SERVICE_TEMPLATE_NOT_INSTANCE"]
    elif not active:
        findings.append("NATIVE_SERVICE_NOT_OBSERVED_RUNNING")
    if method and not alias and not template and value is not True:
        findings.append("LOGICAL_DUMP_TOOL_REVIEW")
    return {"id":candidate_id("native",row["unit"]), "kind":"native_service",
            "unit":safe_label(row.get("unit")), "engine":engine, "alias":alias,
            "template":template,"active_running_observed":active,
            "logical_method":method,"dump_tool_on_path_hint":value if type(value) is bool else None,
            "status":"alias_metadata_only" if alias else ("template_metadata_only" if template else "manual_review"),
            "selected":False,"logical_plan_candidate":False,"database_scope_approved":False,
            "authentication_verified":False,"dump_created":False,"restore_verified":False,
            "findings":findings}

def sqlite_plan(project,row):
    path,n = sqlite_projection(row)
    return {"id":candidate_id("sqlite",path), "kind":"sqlite_filename_candidate",
            "project_id":project["id"] if project else None,"engine":"sqlite",
            "size_bytes_hint":n,"header_checked":False,"selected":False,
            "logical_plan_candidate":False,"status":"manual_review",
            "database_scope_approved":False,"authentication_verified":False,"dump_created":False,
            "restore_verified":False,"findings":["SQLITE_FILENAME_ONLY_MANUAL_REVIEW"],
            "review":["Confirm database format and application ownership.",
                      "Use a supported consistent SQLite backup procedure; do not copy a live database or WAL files.",
                      "Verify isolated restoration before any recovery claim."]}

def make_plan(docs,pre,policy,args,snapshot,pre_sha):
    reg,db = docs["registry"],docs["database"]
    approvals = indexed(policy["approved_projects"],"id")
    require(set(args.project) <= set(approvals),"selected project lacks explicit approval")
    selected = set(args.project) if args.project else set(approvals)
    observed = indexed(rows(reg,"projects"),"id")
    assessed = indexed(rows(pre,"projects"),"id")
    require(set(observed) == set(assessed) and len(observed) == pre["summary"]["project_records"],
            "project registry mismatch")
    require(all(type(x) is str and re.fullmatch(r"(?:compose|filesystem)-[a-f0-9]{20}",x)
                for x in observed),"invalid registry identity")
    docker,native,sqlite = reconcile(db,reg)
    blockers = list(pre["blockers"])
    source_safe = not (set(blockers)-DEST_BLOCKERS)
    docker_rows = [docker_plan(p,d,approvals.get(p["id"]) if p else None,
                    p is not None and p["id"] in selected, assessed.get(p["id"],{}) if p else {},
                    source_safe) for p,d in docker]
    native_rows = [native_plan(d,db) for d in native]
    sqlite_rows = [sqlite_plan(p,d) for p,d in sqlite]
    all_rows = docker_rows+native_rows+sqlite_rows
    require(len({x["id"] for x in all_rows}) == len(all_rows),"duplicate plan identity")
    chosen = [x for x in docker_rows if x["selected"]]
    if not chosen:
        blockers.append("NO_APPROVED_DATABASE_TARGETS")
    if any(not x["logical_plan_candidate"] for x in chosen):
        blockers.append("SELECTED_DATABASE_REVIEW_REQUIRED")
    # Native/SQLite and unassigned DBs remain separate manual-review scope,
    # not silent approvals or automatic execution targets.
    return {
        "metadata":{"module":"backup-databases","version":"0.3.0","schema_version":1,
                    "generated_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "mode":"metadata_only","backup_execution_authorized":False,
                    "database_connections_attempted":False,"dump_created":False,
                    "publication_approved":False},
        "summary":{"status":"blocked" if blockers else "ready_for_review",
                   "verified_inputs":3,"project_records":len(observed),
                   "docker_database_candidates":len(docker_rows),
                   "associated_docker_databases":sum(x["association_verified"] for x in docker_rows),
                   "unassigned_docker_databases":sum(not x["association_verified"] for x in docker_rows),
                   "native_service_units":len(native_rows),
                   "native_active_non_alias_units":sum(x["active_running_observed"] for x in native_rows),
                   "native_alias_units":sum(x["alias"] for x in native_rows),
                   "native_template_units":sum(x["template"] for x in native_rows),
                   "sqlite_candidates":len(sqlite_rows),
                   "explicitly_approved_projects":len(approvals),
                   "selected_docker_databases":len(chosen),
                   "logical_plan_candidates":sum(x["logical_plan_candidate"] for x in chosen),
                   "manual_review_records":sum(x["status"] == "manual_review" for x in all_rows),
                   "blocker_count":len(blockers)},
        "preflight":{"run_id":snapshot.name,"sha256":pre_sha,"status":pre["summary"]["status"]},
        "inputs":pre["inputs"],"policy_integrity":pre["policy_integrity"],
        "docker_databases":docker_rows,"native_services":native_rows,"sqlite_candidates":sqlite_rows,
        "blockers":blockers,
        "required_before_execution":[
            "Explicitly approve each database scope and independent encrypted repository.",
            "Confirm live identity, health, engine version and compatible tools using separate approved checks.",
            "Verify least-privilege credential handling and engine-specific snapshot consistency.",
            "Estimate actual dump size, space, resource overhead and maintenance constraints.",
            "Never read or copy live database storage directories; verify logical restore in isolation.",
        ],
        "limitations":[
            "This is an inventory-based plan only: no live database connections, tool probes or dump commands.",
            "Observed container labels, versions, health and mount paths are historical metadata, not live confirmation.",
            "Database scope, dump size, credentials, snapshot consistency and restoration remain unverified.",
            "Native systemd aliases/templates do not establish independent database instances.",
            "SQLite candidates are filename hints; no database header or contents were opened.",
            "Checksums detect corruption but do not authenticate maliciously replaced inputs.",
        ],
    }

def main():
    root = Path(sys.argv[1])
    require(sys.argv[2] == "0.3.0" and os.geteuid() != 0,"run as workstation owner, not root")
    parser = Parser(allow_abbrev=False)
    parser.add_argument("--dry-run",action="store_true")
    parser.add_argument("--policy")
    parser.add_argument("--destination")
    parser.add_argument("--project",action="append",default=[])
    parser.add_argument("--strict",action="store_true")
    args = parser.parse_args(sys.argv[3:])
    require(all(ID.fullmatch(x) for x in args.project) and
            len(set(args.project)) == len(args.project),"invalid or duplicate project selection")
    reports = root/"reports"
    private_dir(reports)
    private_dir(reports/"discovery")
    with contextlib.ExitStack() as stack:
        lock(stack,reports/".backup-databases.lock",exclusive=True)
        snapshot = fresh_preflight(root,args)
        lock(stack,reports/".backup-preflight.lock")
        for module in MODULES:
            parent = reports if module == "registry" else reports/"discovery"
            lock(stack,parent/("."+module+".lock"))
        pre,pre_sha = pair(snapshot,"preflight")
        validate_preflight(pre)
        policy = safe_config(root,args,pre)
        docs = {}
        for module in MODULES:
            folder = reports/module if module == "registry" else reports/"discovery"/module
            docs[module],digest = pair(folder,module)
            require(digest == pre["inputs"][module]["sha256"],"inventory changed since preflight")
        result = make_plan(docs,pre,policy,args,snapshot,pre_sha)
        publish(root,result)
    return 2 if args.strict and result["blockers"] else 0

try:
    sys.exit(main())
except (Refusal,OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,
        UnicodeError,RecursionError,subprocess.SubprocessError,yaml.YAMLError) as exc:
    print("[ERROR] "+(str(exc) if isinstance(exc,Refusal) else type(exc).__name__)
          +"; no new completed database plan published.",file=sys.stderr)
    sys.exit(1)
PYTHON
