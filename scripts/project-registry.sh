#!/usr/bin/env bash
# AKWI v0.3.0 — DYNAMIC PROJECT REGISTRY
# Read verified discovery reports; never execute applications or database tools.
set -Eeuo pipefail
umask 077

if (($#)); then
    if [[ $# == 1 && ( "$1" == --help || "$1" == -h ) ]]; then
        printf '%s\n' 'Usage: bash scripts/project-registry.sh' \
            'Read the existing application and database inventories.' \
            'No Docker commands, SQL, backups, service changes or automatic approval.'
        exit 0
    fi
    printf 'Unsupported arguments. Use --help.\n' >&2
    exit 2
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

print_header "AKWI v0.3.0 — PROJECT REGISTRY"
validate_project
for path in "$AKWI_REPORT_DIR" "$AKWI_LOG_DIR" "$AKWI_BACKUP_DIR" "$AKWI_DISCOVERY_DIR"; do
    if [[ -L "$path" ]]; then log_error "Refusing symlink: $path"; exit 1; fi
done
initialize_directories
for tool in python3 jq sha256sum flock mktemp; do require_command "$tool"; done

# Shared locks coordinate with the existing discovery writers.
for module in application database; do
    if [[ -L "$AKWI_DISCOVERY_DIR/$module" ||
          -L "$AKWI_DISCOVERY_DIR/.$module.lock" ||
          ! -f "$AKWI_DISCOVERY_DIR/.$module.lock" ]]; then
        log_error "Missing or unsafe $module inventory lock; run discovery first."
        exit 1
    fi
done
exec 7<"$AKWI_DISCOVERY_DIR/.application.lock"
exec 8<"$AKWI_DISCOVERY_DIR/.database.lock"
flock -s -n 7 || { log_error "Application discovery is running"; exit 1; }
flock -s -n 8 || { log_error "Database discovery is running"; exit 1; }

OUTPUT_DIR="$AKWI_REPORT_DIR/registry"
LOCK="$AKWI_REPORT_DIR/.registry.lock"
if [[ -L "$OUTPUT_DIR" || -L "$LOCK" ]]; then
    log_error "Unsafe registry output or lock"; exit 1
fi
mkdir -p -- "$OUTPUT_DIR"
chmod 700 -- "$OUTPUT_DIR"
exec 9>"$LOCK"
flock -n 9 || { log_error "Registry generation is running"; exit 1; }

TEMP_DIR="$(mktemp -d "$OUTPUT_DIR/.pending-XXXXXXXX")"
cleanup() {
    rm -f -- "$TEMP_DIR/registry.json" "$TEMP_DIR/registry.txt" "$TEMP_DIR/SHA256SUMS"
    rmdir -- "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

print_section "01. VERIFY INPUTS AND BUILD REGISTRY"
python3 - "$TEMP_DIR" "$AKWI_VERSION" "$AKWI_DISCOVERY_DIR" <<'PYTHON'
import collections
import datetime
import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath

out, version, discovery = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
now = datetime.datetime.now(datetime.timezone.utc)
sources = {}
findings = []
MAX_BYTES = 64 * 1024 * 1024

class InventoryError(ValueError):
    pass

def fail(message):
    raise InventoryError(message)

def read_private(path, limit=MAX_BYTES):
    if path.is_symlink() or not path.is_file():
        fail("Missing or unsafe input: " + path.name)
    with path.open("rb") as handle:
        raw = handle.read(limit + 1)
    if len(raw) > limit:
        fail("Input size limit exceeded: " + path.name)
    return raw

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def load_inventory(module, arrays):
    folder = discovery / module
    if folder.is_symlink() or not folder.is_dir():
        fail("Missing or unsafe inventory: " + module)
    expected = {module + ".json", module + ".txt"}
    manifest = read_private(folder / "SHA256SUMS", 4096).decode("ascii")
    checksums = {}
    for line in manifest.splitlines():
        match = re.fullmatch(r"([a-f0-9]{64}) [ *]([a-z]+\.(?:json|txt))", line)
        if not match or match[2] not in expected or match[2] in checksums:
            fail("Invalid checksum manifest: " + module)
        checksums[match[2]] = match[1]
    if set(checksums) != expected:
        fail("Incomplete checksum manifest: " + module)
    verified = {}
    for name, sha in checksums.items():
        raw = read_private(folder / name)
        if digest(raw) != sha:
            fail("Checksum verification failed: " + name)
        if name.endswith(".json"):
            verified = json.loads(raw)
    if not isinstance(verified, dict):
        fail("Invalid report object: " + module)
    meta = verified.get("metadata", {})
    if (not isinstance(meta, dict) or meta.get("module") != module + "-discovery"
            or meta.get("schema_version") != 1 or meta.get("version") != version):
        fail("Unsupported inventory schema/version: " + module)
    for key in arrays:
        if not isinstance(verified.get(key), list) or not all(
                isinstance(row, dict) for row in verified[key]):
            fail("Invalid report array: " + module + "/" + key)
    summary, status = verified.get("summary"), verified.get("collection_status")
    if not isinstance(summary, dict) or not isinstance(status, dict):
        fail("Missing summary/status: " + module)
    generated = datetime.datetime.fromisoformat(meta["generated_at"])
    if generated.tzinfo is None:
        fail("Missing timestamp timezone: " + module)
    age = (now - generated).total_seconds()
    partial = (summary.get("partial_collection") is not False or not status
               or any(value != "ok" for value in status.values()))
    sources[module] = {
        "generated_at": generated.isoformat(), "sha256": checksums[module + ".json"],
        "checksum_verified": True, "partial": partial,
        "age_hours": round(age / 3600, 2), "stale": age > 86400 or age < -300,
    }
    for flag in ("partial", "stale"):
        if sources[module][flag]:
            findings.append({"code": "INPUT_" + flag.upper(), "inventory": module})
    return verified, generated

# Project paths are strings from verified reports: never open project files.
def clean(value):
    if not isinstance(value, str) or not value or len(value) > 4096:
        return None
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        return None
    if re.search(r"(?i)(github_pat_|gh[pousr]_|://[^/\s]*:[^/\s]*@|\b(?:password|passwd|token|secret|api[_-]?key)=)", value):
        return None
    return None if value == "[redacted]" else value

def path_value(value):
    value = clean(value)
    if value and value.startswith("/") and ".." not in PurePosixPath(value).parts:
        return str(PurePosixPath(value))
    return None

def values(value):
    return value if isinstance(value, list) else []

def texts(value):
    return sorted({s for x in values(value) if (s := clean(x)) is not None})

def pick(row, keys):
    return {key: clean(row.get(key)) for key in keys}

def project_id(kind, *parts):
    return kind + "-" + digest(json.dumps(parts, ensure_ascii=False).encode())[:20]

def normalize(name):
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())

def container(row):
    return pick(row, ("name", "image", "state", "service", "database_hint"))

def db_record(row):
    result = pick(row, ("name", "engine", "image", "image_tag", "state", "project",
                        "service", "health", "evidence"))
    result["mounts"] = []
    for mount in values(row.get("mounts")):
        if isinstance(mount, dict):
            result["mounts"].append(pick(mount, ("Type", "Name", "Source", "Destination"))
                                    | {"RW": mount.get("RW") is True})
    result["backup_tools"] = {}
    tools = row.get("backup_tools", {})
    if isinstance(tools, dict):
        for name in ("mysqldump", "mariadb-dump", "pg_dump", "pg_dumpall", "pg_restore",
                     "redis-cli", "mongodump", "mongorestore", "sqlite3"):
            item = tools.get(name)
            if isinstance(item, dict):
                result["backup_tools"][name] = pick(item, ("status", "version"))
    result["backup_status"] = "not_verified"
    return result

def build(app, db):
    candidates = {}
    for row in app["filesystem_candidates"]:
        path = path_value(row.get("path"))
        if not path or path in candidates:
            fail("Missing or duplicate filesystem candidate path")
        candidates[path] = {
            "name": clean(row.get("name")), "path": path,
            "parent_candidate": path_value(row.get("parent_candidate")),
            "technologies": texts(row.get("technologies")),
            "manifest_names": texts(row.get("manifest_names")),
        }
    projects = []
    matched_paths = set()
    for row in app["compose_projects"]:
        name = clean(row.get("name"))
        workdir = path_value(row.get("working_directory"))
        if not name:
            fail("Missing Compose project name")
        if any(p["id"] == project_id("compose", name, workdir) for p in projects):
            fail("Duplicate Compose project identity")
        exact = candidates.get(workdir)
        # Same-name suggestions include nested and backup copies, not auto matches.
        aliases = {normalize(name)}
        if workdir:
            aliases.add(normalize(PurePosixPath(workdir).name))
        possible = sorted(p for p, c in candidates.items()
                          if p != workdir and "docker-compose" in c["technologies"]
                          and normalize(PurePosixPath(p).name) in aliases)
        if exact:
            matched_paths.add(workdir)
            source_status = "observed_path_match"
        elif len(possible) == 1:
            source_status = "possible_relocation"
        elif len(possible) > 1:
            source_status = "ambiguous_relocation"
        else:
            source_status = "source_not_observed"
        if source_status != "observed_path_match":
            findings.append({"code": "SOURCE_REVIEW", "project": name, "status": source_status})
        rows = row.get("containers")
        if not isinstance(rows, list) or not all(isinstance(c, dict) for c in rows):
            fail("Invalid Compose container list")
        containers = [container(c) for c in rows]
        projects.append({
            "id": project_id("compose", name, workdir), "name": name,
            "kind": "compose", "working_directory": workdir,
            "source_status": source_status, "source_candidate": exact,
            "possible_source_paths": possible,
            "containers": containers, "container_count": len(containers),
            "running_count": sum(c["state"] == "running" for c in containers),
            "databases": [], "sqlite_candidates": [], "components": [],
            "source_approved": False, "management_enabled": False,
            "backup_status": "not_verified",
        })
    # Preserve top-level and independent nested Compose candidates as projects.
    # Ordinary nested frontend/backend markers remain components.
    for path, candidate in sorted(candidates.items()):
        if path in matched_paths:
            continue
        if (candidate["parent_candidate"] in candidates
                and "docker-compose" not in candidate["technologies"]):
            continue
        projects.append({
            "id": project_id("filesystem", path), "name": candidate["name"],
            "kind": "filesystem_candidate", "working_directory": path,
            "source_status": "candidate_only", "source_candidate": candidate,
            "possible_source_paths": [], "containers": [], "container_count": 0,
            "running_count": 0, "databases": [], "sqlite_candidates": [],
            "components": [], "source_approved": False, "management_enabled": False,
            "backup_status": "not_verified",
        })
    by_path = collections.defaultdict(list)
    for p in projects:
        if p["source_candidate"]:
            by_path[p["source_candidate"]["path"]].append(p)
    def owners(path):
        if not path:
            return []
        for parent in (PurePosixPath(path), *PurePosixPath(path).parents):
            if str(parent) in by_path:
                return by_path[str(parent)]
        return []
    unassigned_components = []
    for path, candidate in sorted(candidates.items()):
        if path in by_path:
            continue
        matches = owners(path)
        if len(matches) == 1:
            matches[0]["components"].append(candidate)
        else:
            unassigned_components.append(candidate)
    standalone = [container(c) for c in app["standalone_containers"]]
    unassigned_databases = []
    for row in db["docker_databases"]:
        record = db_record(row)
        # Require both Compose label and exact observed container name.
        matches = [p for p in projects if p["kind"] == "compose"
                   and p["name"] == record["project"] and record["name"]
                   and sum(c["name"] == record["name"] for c in p["containers"]) == 1]
        if len(matches) == 1:
            observed = next(c for c in matches[0]["containers"] if c["name"] == record["name"])
            if all(observed[k] is not None and observed[k] == record[k]
                   for k in ("image", "state", "service")):
                record["association"] = "compose_label_and_container_metadata"
                matches[0]["databases"].append(record)
                continue
        record["association"] = "unresolved"
        unassigned_databases.append(record)
        findings.append({"code": "DATABASE_ASSOCIATION_REVIEW", "container": record["name"]})
    unassigned_sqlite = []
    for row in db["sqlite_candidates"]:
        path = path_value(row.get("path"))
        size = row.get("size_bytes")
        record = {"path": path, "size_bytes": size if type(size) is int and size >= 0 else None,
                  "classification": "filename_candidate", "backup_status": "not_verified"}
        matches = owners(path)
        if len(matches) == 1:
            matches[0]["sqlite_candidates"].append(record)
        else:
            unassigned_sqlite.append(record)
    native = [pick(row, ("engine", "unit", "load", "active", "sub", "unit_file_state"))
              for row in db["native_services"]]
    return projects, standalone, unassigned_databases, native, unassigned_sqlite, unassigned_components

try:
    app, app_time = load_inventory("application", ("filesystem_candidates", "compose_projects",
                                                  "standalone_containers"))
    db, db_time = load_inventory("database", ("docker_databases", "native_services", "sqlite_candidates"))
    skew = round(abs((app_time - db_time).total_seconds()) / 60, 2)
    if skew > 60:
        findings.append({"code": "INPUT_TIME_SKEW", "difference_minutes": skew})
    projects, standalone, orphan_db, native, orphan_sqlite, orphan_components = build(app, db)
    projects.sort(key=lambda p: (p["kind"], p["name"] or "", p["id"]))
    report = {
        "metadata": {"module": "project-registry", "version": version, "schema_version": 1,
                     "generated_at": now.isoformat(), "mode": "observation-only"},
        "summary": {
            "project_records": len(projects),
            "compose_projects": sum(p["kind"] == "compose" for p in projects),
            "running_compose_projects": sum(p["kind"] == "compose" and p["running_count"] > 0 for p in projects),
            "filesystem_only_candidates": sum(p["kind"] == "filesystem_candidate" for p in projects),
            "source_review_required": sum(p["kind"] == "compose" and p["source_status"] != "observed_path_match" for p in projects),
            "associated_docker_databases": sum(len(p["databases"]) for p in projects),
            "unassigned_docker_databases": len(orphan_db),
            "native_service_units": len(native),
            "active_native_non_alias_units": sum(x["active"] == "active" and x["unit_file_state"] != "alias" for x in native),
            "standalone_containers": len(standalone),
            "unassigned_sqlite_candidates": len(orphan_sqlite),
            "input_review_required": skew > 60 or any(s["partial"] or s["stale"] for s in sources.values()),
            "management_approved_projects": 0,
        },
        "input_reports": sources, "input_time_difference_minutes": skew,
        "projects": projects, "standalone_containers": standalone,
        "unassigned_docker_databases": orphan_db, "native_services": native,
        "unassigned_sqlite_candidates": orphan_sqlite,
        "unassigned_components": orphan_components, "findings": findings,
        "limitations": [
            "Snapshot correlation only; no live project files, Docker or database connections.",
            "Path and name matches do not prove deployed source identity.",
            "Filesystem candidates can be duplicate copies; no source is automatically approved.",
            "IDs are stable for unchanged names/paths, not across renames or relocation.",
            "Native service units and SQLite names do not prove distinct database instances.",
            "Checksums detect corruption, not malicious changes to both report and manifest.",
            "Reports older than 24 hours or separated by more than 60 minutes require review.",
            "Not a backup plan, access grant or proof of recoverability. All management disabled.",
        ],
    }
    def formatted(value):
        return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)
    (out / "registry.json").write_text(formatted(report) + "\n", encoding="utf-8")
    lines = ["╔════════════════════════════════════════════════════════════╗",
             f"  AKWI v{version} — PROJECT REGISTRY",
             "╚════════════════════════════════════════════════════════════╝",
             "Private observations | Explicit approval required | No actions executed"]
    for key, value in report.items():
        lines.extend(["", "══ " + key.replace("_", " ").upper() + " ══", formatted(value)])
    (out / "registry.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
except InventoryError as exc:
    print("Registry input validation failed: " + str(exc), file=sys.stderr)
    sys.exit(1)
except (OSError, ValueError, TypeError, KeyError) as exc:
    # Do not echo arbitrary input contents or parser errors.
    print("Registry input validation failed (" + type(exc).__name__ + "). "
          "Verify discovery reports and refresh them if necessary.", file=sys.stderr)
    sys.exit(1)
PYTHON

print_section "02. VALIDATE REGISTRY"
jq -e '
    .metadata.module == "project-registry" and .metadata.schema_version == 1 and
    (.summary | type == "object") and
    (.projects | type == "array") and
    all(.projects[]; .management_enabled == false and .source_approved == false) and
    (.summary.project_records == (.projects | length))
' "$TEMP_DIR/registry.json" >/dev/null
log_success "Registry structure validated"

print_section "03. GENERATE AND VERIFY CHECKSUMS"
(
    cd "$TEMP_DIR"
    sha256sum registry.json registry.txt > SHA256SUMS
    sha256sum --strict -c SHA256SUMS
)

print_section "04. FINALIZE PRIVATE REPORTS"
chmod 600 -- "$TEMP_DIR/"*
for report in registry.json registry.txt SHA256SUMS; do
    mv -T -- "$TEMP_DIR/$report" "$OUTPUT_DIR/$report"
done
print_section "05. REGISTRY SUMMARY"
jq '.summary, .findings' "$OUTPUT_DIR/registry.json"
print_section "06. REPORT LOCATION AND PERMISSIONS"
stat -c '%A %a %n' "$OUTPUT_DIR" "$OUTPUT_DIR/registry.json" "$OUTPUT_DIR/registry.txt" "$OUTPUT_DIR/SHA256SUMS"
log_success "Registry saved; no applications or databases modified"
print_header "PROJECT REGISTRY COMPLETED"
