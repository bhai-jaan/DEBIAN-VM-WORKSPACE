#!/usr/bin/env bash
# AKWI v0.3.0 — DATABASE DISCOVERY ENGINE
# Read-only inventory; no database connections, dumps or service changes.
set -Eeuo pipefail
umask 077

usage() {
    cat <<'HELP'
Usage: bash scripts/database-discovery.sh [options]
  --root PATH    Search SQLite candidates (repeatable; default: ~/Downloads).
  --depth N      Maximum scan depth (0–10; default: 4).
  --timeout N    Per-command timeout (1–60 seconds; default: 15).
  --probe-tools  Run backup utility --version inside recognized running DB containers.
  --help         Show this help.
Default: metadata only; no docker exec, SQL queries or credential collection.
HELP
}
roots=()
depth=4
timeout=15
probe=0
while (($#)); do
    case "$1" in
        --root)
            if (($# < 2)) || [[ -z "$2" ]]; then
                printf 'Missing --root path\n' >&2; exit 2
            fi
            roots+=("$2"); shift 2 ;;
        --depth)
            if (($# < 2)) || [[ ! "$2" =~ ^([0-9]|10)$ ]]; then
                printf 'Invalid depth (0–10)\n' >&2; exit 2
            fi
            depth="$2"; shift 2 ;;
        --timeout)
            if (($# < 2)) || [[ ! "$2" =~ ^([1-9]|[1-5][0-9]|60)$ ]]; then
                printf 'Invalid timeout (1–60)\n' >&2; exit 2
            fi
            timeout="$2"; shift 2 ;;
        --probe-tools) probe=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
    esac
done
if (("${#roots[@]}" == 0)); then roots=("$HOME/Downloads"); fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
print_header "AKWI v0.3.0 — DATABASE DISCOVERY"
validate_project
for path in "$AKWI_REPORT_DIR" "$AKWI_LOG_DIR" "$AKWI_BACKUP_DIR" "$AKWI_DISCOVERY_DIR"; do
    if [[ -L "$path" ]]; then log_error "Refusing symlink: $path"; exit 1; fi
done
initialize_directories
for tool in python3 jq sha256sum flock mktemp; do require_command "$tool"; done

OUTPUT_DIR="$AKWI_DISCOVERY_DIR/database"
LOCK="$AKWI_DISCOVERY_DIR/.database.lock"
if [[ -L "$OUTPUT_DIR" || -L "$LOCK" ]]; then
    log_error "Refusing symlinked output directory or lock"; exit 1
fi
mkdir -p -- "$OUTPUT_DIR"
chmod 700 -- "$OUTPUT_DIR"
exec 9>"$LOCK"
flock -n 9 || { log_error "Database discovery already running"; exit 1; }
TEMP_DIR="$(mktemp -d "$OUTPUT_DIR/.pending-XXXXXXXX")"
cleanup() {
    rm -f -- "$TEMP_DIR/database.json" "$TEMP_DIR/database.txt" "$TEMP_DIR/SHA256SUMS"
    rmdir -- "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

print_section "01. DISCOVER DATABASE INFRASTRUCTURE"
python3 - "$TEMP_DIR" "$AKWI_VERSION" "$AKWI_ROOT" "$depth" "$timeout" "$probe" "${roots[@]}" <<'PYTHON'
import collections
import datetime
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

out = Path(sys.argv[1])
version = sys.argv[2]
akwi_root = Path(sys.argv[3]).resolve()
depth, timeout, probe = map(int, sys.argv[4:7])
roots = sys.argv[7:]
status = {}
env = {**os.environ, "LC_ALL": "C"}
for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
    env.pop(key, None)

# Never save stderr, environment values, command arguments, config or DB data.
def clean(value):
    if not isinstance(value, str) or len(value) > 4096:
        return None
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        return None
    if re.search(r"(?i)(github_pat_|gh[pousr]_|://[^/\s]*:[^/\s]*@)", value):
        return "[redacted]"
    return value

def run(key, args):
    binary = shutil.which(args[0])
    if not binary:
        status[key] = "unavailable"
        return None
    try:
        result = subprocess.run([binary, *args[1:]], stdin=subprocess.DEVNULL,
                                capture_output=True, encoding="utf-8", errors="replace",
                                timeout=timeout, check=False, env=env)
    except subprocess.TimeoutExpired:
        status[key] = "timeout"
        return None
    except OSError:
        status[key] = "failed: execution error"
        return None
    if result.returncode:
        status[key] = f"failed: exit {result.returncode}"
        return None
    status[key] = "ok"
    return result.stdout

def rows(key, raw):
    result = []
    for line in (raw or "").splitlines():
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError()
            result.append(row)
        except ValueError:
            status[key] = "partial: invalid JSON"
    return result

engines = {
    "mysql": ["mysqldump"],
    "mariadb": ["mariadb-dump", "mysqldump"],
    "postgresql": ["pg_dump", "pg_dumpall", "pg_restore"],
    "redis": ["redis-cli"],
    "mongodb": ["mongodump", "mongorestore"],
    "sqlite": ["sqlite3"],
}
aliases = {
    "mysql": "mysql", "mysql-server": "mysql", "percona": "mysql",
    "mariadb": "mariadb", "postgres": "postgresql", "postgresql": "postgresql",
    "redis": "redis", "mongo": "mongodb", "mongodb": "mongodb",
}
def image_hint(image):
    if not isinstance(image, str):
        return None, None
    tail = image.rsplit("/", 1)[-1].split("@", 1)[0]
    base, sep, tag = tail.partition(":")
    return aliases.get(base.lower()), clean(tag) if sep else None

# Native packages and systemd units are observations, not authenticated servers.
def native_engine(name):
    name = name.lower().split(":", 1)[0]
    if re.match(r"^mariadb(?:-server|-client|-backup|@|\.service|$)", name):
        return "mariadb"
    if re.match(r"^mysql(?:d|-server|-client|@|\.service|$)", name):
        return "mysql"
    if re.match(r"^postgresql(?:-\d+|-client|@|\.service|$)", name):
        return "postgresql"
    if re.match(r"^redis(?:-server|-tools|@|\.service|$)", name):
        return "redis"
    if re.match(r"^mongo(?:db|d)(?:-|@|\.service|$)", name):
        return "mongodb"
    if re.match(r"^sqlite3(?:-|$)", name):
        return "sqlite"
    return None

packages = []
# dpkg's format is literal, not a shell expansion.
raw = run("native_packages", ["dpkg-query", "-W",
                              "-f=${binary:Package}\t${Version}\t${db:Status-Status}\n"])
for line in (raw or "").splitlines():
    fields = line.split("\t")
    if len(fields) == 3 and fields[2] == "installed":
        engine = native_engine(fields[0])
        if engine:
            packages.append({"engine":engine, "package":clean(fields[0]), "version":clean(fields[1])})

units = {}
raw = run("systemd_units", ["systemctl","list-units","--all","--type=service",
                            "--no-legend","--plain","--no-pager"])
for line in (raw or "").splitlines():
    fields = line.split()
    if len(fields) >= 4 and fields[0].endswith(".service"):
        engine = native_engine(fields[0])
        if engine:
            units[fields[0]] = {"engine":engine,"unit":clean(fields[0]),
                                "load":clean(fields[1]),"active":clean(fields[2]),"sub":clean(fields[3])}
raw = run("systemd_unit_files", ["systemctl","list-unit-files","--type=service",
                                 "--no-legend","--no-pager"])
for line in (raw or "").splitlines():
    fields = line.split()
    if len(fields) >= 2 and fields[0].endswith(".service"):
        engine = native_engine(fields[0])
        if engine:
            units.setdefault(fields[0], {"engine":engine,"unit":clean(fields[0]),
                                         "active":None})["unit_file_state"] = clean(fields[1])

native_tools = {engine: {tool: bool(shutil.which(tool)) for tool in tools}
                for engine, tools in engines.items()}

# Conventional host data directories: existence only, not effective configuration.
native_storage = []
for path, possible_engines in (
    ("/var/lib/mysql", ["mysql", "mariadb"]),
    ("/var/lib/postgresql", ["postgresql"]),
    ("/var/lib/redis", ["redis"]),
    ("/var/lib/mongodb", ["mongodb"]),
):
    try:
        info = Path(path).stat()
        state = "directory" if stat.S_ISDIR(info.st_mode) else "not_directory"
    except FileNotFoundError:
        state = "absent"
    except OSError:
        state = "unavailable"
    native_storage.append({"path":path, "possible_engines":possible_engines,
                           "status":state, "classification":"conventional_path_only"})

# Local Docker only. Select metadata fields; do not read container Env or logs.
docker = ["docker","--host","unix:///var/run/docker.sock"]
containers = []
if not shutil.which("docker") or not Path("/var/run/docker.sock").exists():
    status["docker_inventory"] = "unavailable: local CLI/socket absent"
else:
    template = ('{"id":{{json .ID}},"name":{{json .Names}},"image":{{json .Image}},'
                '"state":{{json .State}},"project":{{json (.Label "com.docker.compose.project")}},'
                '"service":{{json (.Label "com.docker.compose.service")}}}')
    raw = run("docker_inventory", docker+["ps","--all","--no-trunc","--format",template])
    for row in rows("docker_inventory", raw):
        ident = row.get("id")
        if not isinstance(ident,str) or not re.fullmatch(r"[a-f0-9]{12,64}",ident):
            status["docker_inventory"] = "partial: invalid container ID"; continue
        engine, tag = image_hint(row.get("image"))
        evidence = "image-name" if engine else "compose-service-name"
        if not engine:
            engine = aliases.get(str(row.get("service","")).lower())
        if not engine:
            continue
        item = {k:clean(row.get(k)) for k in ("name","image","state","project","service")}
        item.update(engine=engine, evidence=evidence, image_tag=tag,
                    mounts=[], health=None, backup_tools={}, authentication="not_checked",
                    backup_status="not_verified")
        fmt = ('{"mounts":{{json .Mounts}},"health":'
               '{{if .State.Health}}{{json .State.Health.Status}}{{else}}null{{end}}}')
        details = rows("docker_inspect_"+ident[:12],
                       run("docker_inspect_"+ident[:12],docker+
                           ["inspect","--type","container","--format",fmt,ident]))
        if details:
            item["health"] = clean(details[0].get("health"))
            for mount in details[0].get("mounts") or []:
                if isinstance(mount,dict):
                    item["mounts"].append({
                        k:clean(mount.get(k)) for k in ("Type","Name","Source","Destination")
                    } | {"RW":mount.get("RW") is True})
        for tool in engines[engine]:
            tool_status = "not_checked"
            if probe and row.get("state") == "running" and evidence == "image-name":
                key = "tool_"+ident[:12]+"_"+tool
                reply = run(key,docker+["exec",ident,tool,"--version"])
                # Do not retain arbitrary output; only a numeric version when present.
                match = re.search(r"\b\d+\.\d+(?:\.\d+)?\b",reply or "")
                tool_status = status[key]
                item["backup_tools"][tool] = {"status":tool_status,
                                              "version":match.group(0) if match else None}
            else:
                item["backup_tools"][tool] = {"status":tool_status,"version":None}
        containers.append(item)

# SQLite candidates: file names plus size only, no database contents opened.
excluded = {".git","node_modules",".venv","venv","vendor","__pycache__",
            "backups","database_backups","reports","logs","exports","secrets",
            "credentials","dist","build","target",".cache"}
sqlite_files = []
scan_roots = []
visited = set()
file_count = 0
for arg in roots:
    root = Path(arg).expanduser().absolute()
    entry = {"root":clean(str(root)),"visited":0,"errors":0}
    scan_roots.append(entry)
    if root.is_symlink() or not root.is_dir():
        entry["status"] = "unavailable"; continue
    root = root.resolve()
    if root == Path("/") or root.is_relative_to(akwi_root):
        entry["status"] = "skipped: system root or AKWI"; continue
    def onerror(_error):
        entry["errors"] += 1
    for directory, dirs, files in os.walk(root, topdown=True, followlinks=False,onerror=onerror):
        path = Path(directory)
        if len(visited) >= 10000 or file_count >= 100000:
            entry["status"] = "partial: scan budget reached"; break
        if path.is_relative_to(akwi_root):
            dirs[:] = []; continue
        if directory in visited:
            continue
        visited.add(directory)
        entry["visited"] += 1
        dirs[:] = sorted(d for d in dirs if not d.startswith(".")
                         and d not in excluded and not (path/d).is_symlink())
        if len(path.relative_to(root).parts) >= depth:
            dirs[:] = []
        for filename in files:
            file_count += 1
            if file_count > 100000:
                entry["status"] = "partial: scan budget reached"; break
            if not filename.lower().endswith((".sqlite",".sqlite3",".db",".db3")):
                continue
            candidate = path/filename
            try:
                info = candidate.lstat()
                if stat.S_ISREG(info.st_mode):
                    sqlite_files.append({"path":clean(str(candidate)),"size_bytes":info.st_size,
                                         "classification":"filename_candidate","header_checked":False})
            except OSError:
                entry["errors"] += 1
        if file_count >= 100000:
            entry["status"] = "partial: scan budget reached"; break
    entry.setdefault("status","partial: inaccessible paths" if entry["errors"] else "ok")
status["sqlite_scan"] = "ok" if all(x["status"] == "ok" for x in scan_roots) else "partial"

findings = []
for item in containers:
    if item["state"] == "running" and not item["mounts"]:
        findings.append({"container":item["name"],"message":"No mount metadata observed; persistent storage unverified."})
    if item["health"] == "unhealthy":
        findings.append({"container":item["name"],"message":"Container health reports unhealthy."})
    if item["evidence"] != "image-name":
        findings.append({"container":item["name"],"message":"Engine inferred from service name only; manually verify."})
report = {
    "metadata":{"module":"database-discovery","version":version,"schema_version":1,
                "generated_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "mode":"metadata-only" if not probe else "metadata-and-tool-probes"},
    "summary":{"docker_database_candidates":len(containers),
               "running_database_containers":sum(c["state"] == "running" for c in containers),
               "docker_engines":dict(collections.Counter(c["engine"] for c in containers)),
               "native_service_units":len(units),"native_database_packages":len(packages),
               "sqlite_candidates":len(sqlite_files),
               "partial_collection":any(v != "ok" for v in status.values())},
    "docker_databases":containers,"native_services":list(units.values()),
    "native_packages":packages,"native_backup_tools":native_tools,
    "native_storage_candidates":native_storage,
    "sqlite_candidates":sqlite_files,"scan_roots":scan_roots,
    "findings":findings,"collection_status":status,
    "limitations":["Engine and version tags are hints, not authenticated server versions.",
                   "Package and unit counts do not equal live database instance counts.",
                   "Conventional native data paths are not verified effective storage locations.",
                   "SQLite extensions are candidates; no file contents are read.",
                   "Tool availability and mounts do not establish recoverability.",
                   "No SQL, passwords, database dumps, remote services or VM guest inspection.",
                   "Native manually launched services and custom Docker images may be missed.",
                   "Paths and identifiers are private; do not publish reports."]
}
(out/"database.json").write_text(json.dumps(report,ensure_ascii=False,indent=2,allow_nan=False)+"\n",encoding="utf-8")
lines = ["╔════════════════════════════════════════════════════════════╗",
         f"  AKWI v{version} — DATABASE DISCOVERY REPORT",
         "╚════════════════════════════════════════════════════════════╝",
         "Private inventory | Backup and restore verification pending"]
for key,value in report.items():
    lines.extend(["","══ "+key.replace("_"," ").upper()+" ══",
                  json.dumps(value,ensure_ascii=False,indent=2,allow_nan=False)])
(out/"database.txt").write_text("\n".join(lines)+"\n",encoding="utf-8")
PYTHON

print_section "02. VALIDATE DATABASE INVENTORY"
jq -e '
    .metadata.module == "database-discovery" and
    .metadata.schema_version == 1 and
    (.summary | type == "object") and
    (.docker_databases | type == "array") and
    (.native_services | type == "array") and
    (.sqlite_candidates | type == "array") and
    (.collection_status | type == "object")
' "$TEMP_DIR/database.json" >/dev/null
log_success "JSON structure validated"

print_section "03. GENERATE AND VERIFY CHECKSUMS"
(
    cd "$TEMP_DIR"
    sha256sum database.json database.txt > SHA256SUMS
    sha256sum --strict -c SHA256SUMS
)
print_section "04. FINALIZE PRIVATE REPORTS"
chmod 600 -- "$TEMP_DIR/"*
for report in database.json database.txt SHA256SUMS; do
    mv -T -- "$TEMP_DIR/$report" "$OUTPUT_DIR/$report"
done
print_section "05. DATABASE SUMMARY"
jq '.summary, .collection_status' "$OUTPUT_DIR/database.json"
print_section "06. REPORT LOCATION AND PERMISSIONS"
stat -c '%A %a %n' "$OUTPUT_DIR" "$OUTPUT_DIR/database.json" "$OUTPUT_DIR/database.txt" "$OUTPUT_DIR/SHA256SUMS"
log_success "Database inventory saved; no database connections or service changes"
print_header "DATABASE DISCOVERY COMPLETED"
