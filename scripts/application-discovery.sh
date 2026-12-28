#!/usr/bin/env bash
# AKWI v0.3.0 — APPLICATION DISCOVERY ENGINE
# Read-only inventory; no application execution or registration.
set -Eeuo pipefail
umask 077

usage() {
    cat <<'HELP'
Usage: bash scripts/application-discovery.sh [options]
  --root PATH    Search a local directory (repeatable; default: ~/Downloads).
  --depth N      Maximum directory depth (0–10; default: 4).
  --timeout N    Docker command timeout (1–60 seconds; default: 15).
  --help         Display this help.
Discovery uses manifest filenames and local Docker metadata only.
No manifest contents, credentials, environment values or logs are read.
HELP
}

roots=()
depth=4
timeout=15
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
        -h|--help) usage; exit 0 ;;
        *) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
    esac
done
if (("${#roots[@]}" == 0)); then roots=("$HOME/Downloads"); fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

print_header "AKWI v0.3.0 — APPLICATION DISCOVERY"
validate_project
for path in "$AKWI_REPORT_DIR" "$AKWI_LOG_DIR" "$AKWI_BACKUP_DIR" "$AKWI_DISCOVERY_DIR"; do
    if [[ -L "$path" ]]; then log_error "Refusing symlink: $path"; exit 1; fi
done
initialize_directories
for tool in python3 jq sha256sum flock mktemp; do require_command "$tool"; done

OUTPUT_DIR="$AKWI_DISCOVERY_DIR/application"
LOCK="$AKWI_DISCOVERY_DIR/.application.lock"
if [[ -L "$OUTPUT_DIR" || -L "$LOCK" ]]; then
    log_error "Refusing symlinked output directory or lock"; exit 1
fi
mkdir -p -- "$OUTPUT_DIR"
chmod 700 -- "$OUTPUT_DIR"
exec 9>"$LOCK"
flock -n 9 || { log_error "Application discovery already running"; exit 1; }
TEMP_DIR="$(mktemp -d "$OUTPUT_DIR/.pending-XXXXXXXX")"
cleanup() {
    rm -f -- "$TEMP_DIR/application.json" "$TEMP_DIR/application.txt" "$TEMP_DIR/SHA256SUMS"
    rmdir -- "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

print_section "01. DISCOVER LOCAL PROJECTS AND DOCKER APPLICATIONS"
python3 - "$TEMP_DIR" "$AKWI_VERSION" "$AKWI_ROOT" "$depth" "$timeout" "${roots[@]}" <<'PYTHON'
import collections
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

out = Path(sys.argv[1])
version = sys.argv[2]
akwi_root = Path(sys.argv[3]).resolve()
depth, timeout = map(int, sys.argv[4:6])
roots = sys.argv[6:]
status = {}
candidates = {}
groups = {}
standalone = []
warnings = []

# Filename-based signals only; never load project source or configuration.
markers = {
    "compose.yml": "docker-compose",
    "compose.yaml": "docker-compose",
    "docker-compose.yml": "docker-compose",
    "docker-compose.yaml": "docker-compose",
    "Dockerfile": "docker",
    "Containerfile": "container",
    "package.json": "nodejs",
    "pyproject.toml": "python",
    "requirements.txt": "python",
    "Pipfile": "python",
    "manage.py": "python-django-candidate",
    "go.mod": "go",
    "Cargo.toml": "rust",
    "pom.xml": "java-maven",
    "build.gradle": "java-gradle",
    "build.gradle.kts": "java-gradle",
    "composer.json": "php",
    "Gemfile": "ruby",
}
excluded = {
    ".git", "node_modules", ".venv", "venv", "vendor", "__pycache__",
    ".cache", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build",
    "target", "bin", "obj", "reports", "backups", "logs", "exports",
    "secrets", "credentials", "site-packages"
}

def clean(value):
    # Keep metadata printable; omit obvious token-like strings.
    if not isinstance(value, str):
        return None
    if len(value) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        return None
    if re.search(r"(?i)(github_pat_|gh[pousr]_|://[^/\s]*:[^/\s]*@)", value):
        return "[redacted]"
    return value

def display_path(path):
    return clean(str(path))

# A bounded scan of user-selected roots, without following directory symlinks.
# Nested component directories are recorded separately with a parent candidate.
MAX_DIRS = 10000
visited = set()
scan_stats = []
for root_arg in roots:
    root = Path(root_arg).expanduser().absolute()
    entry = {"root": display_path(root), "visited": 0, "errors": 0}
    scan_stats.append(entry)
    if root.is_symlink() or not root.is_dir():
        entry["status"] = "unavailable"
        continue
    root = root.resolve()
    if root == Path("/") or root == akwi_root or root.is_relative_to(akwi_root):
        entry["status"] = "skipped: system root or AKWI repository"
        continue

    def onerror(_error):
        entry["errors"] += 1

    for directory, dirs, files in os.walk(root, topdown=True, followlinks=False, onerror=onerror):
        path = Path(directory)
        if len(visited) >= MAX_DIRS:
            entry["status"] = "partial: directory budget reached"
            break
        if path == akwi_root or path.is_relative_to(akwi_root):
            dirs[:] = []
            continue
        if directory in visited:
            continue
        visited.add(directory)
        entry["visited"] += 1
        relative_depth = len(path.relative_to(root).parts)
        dirs[:] = sorted(d for d in dirs if not d.startswith(".")
                         and d not in excluded and not (path / d).is_symlink())
        if relative_depth >= depth:
            dirs[:] = []
        signals = {}
        for f in files:
            kind = markers.get(f)
            if kind is None and f.endswith((".csproj", ".fsproj", ".sln")):
                kind = "dotnet"
            if kind and not (path / f).is_symlink():
                signals[f] = kind
        if signals:
            candidates[directory] = {
                "name": clean(path.name), "path": display_path(path),
                "technologies": sorted(set(signals.values())),
                "manifest_names": sorted(signals),
                "git_repository": (path / ".git").exists(),
                "classification": "candidate",
            }
    entry.setdefault("status", "partial: inaccessible directories" if entry["errors"] else "ok")
status["filesystem_scan"] = "ok" if all(x["status"] == "ok" for x in scan_stats) else "partial"

# Docker local engine only, including stopped containers. No full inspect,
# environment, command arguments, labels other than selected Compose metadata.
docker = shutil.which("docker")
env = {**os.environ, "LC_ALL": "C"}
for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
    env.pop(key, None)

def docker_rows():
    if not docker or not Path("/var/run/docker.sock").exists():
        status["docker_inventory"] = "unavailable: local CLI/socket absent"
        return []
    template = (
        '{"name":{{json .Names}},"state":{{json .State}},'
        '"image":{{json .Image}},'
        '"project":{{json (.Label "com.docker.compose.project")}},'
        '"service":{{json (.Label "com.docker.compose.service")}},'
        '"working_dir":{{json (.Label "com.docker.compose.project.working_dir")}},'
        '"config_files":{{json (.Label "com.docker.compose.project.config_files")}}}'
    )
    try:
        proc = subprocess.run(
            [docker, "--host", "unix:///var/run/docker.sock",
             "ps", "--all", "--format", template],
            stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8",
            errors="replace", timeout=timeout, check=False, env=env
        )
    except subprocess.TimeoutExpired:
        status["docker_inventory"] = "timeout"
        return []
    except OSError:
        status["docker_inventory"] = "failed: execution error"
        return []
    if proc.returncode:
        status["docker_inventory"] = f"failed: exit {proc.returncode}"
        return []
    rows = []
    status["docker_inventory"] = "ok"
    for line in proc.stdout.splitlines():
        try:
            row = json.loads(line)
            if not isinstance(row, dict) or not isinstance(row.get("name"), str):
                raise ValueError()
            rows.append(row)
        except ValueError:
            status["docker_inventory"] = "partial: unexpected JSON row"
    return rows

def database_hint(image):
    # Heuristic based on image name, not a database connection or detection.
    if not isinstance(image, str):
        return None
    basename = image.rsplit("/", 1)[-1].split(":", 1)[0].split("@", 1)[0].lower()
    return {"postgres": "postgresql", "postgresql": "postgresql",
            "mysql": "mysql", "mariadb": "mariadb", "redis": "redis",
            "mongo": "mongodb", "mongodb": "mongodb"}.get(basename)

for row in docker_rows():
    project, workdir = row.get("project"), row.get("working_dir")
    container = {key: clean(row.get(key)) for key in ("name", "state", "image", "service")}
    container["database_hint"] = database_hint(row.get("image"))
    if not isinstance(project, str) or not project:
        standalone.append(container)
        continue
    workdir = workdir if isinstance(workdir, str) else ""
    key = (project, workdir)
    if key not in groups:
        groups[key] = {"name": clean(project), "working_directory": clean(workdir),
                       "compose_file_labels": [], "containers": [],
                       "classification": "compose-runtime-observed"}
    group = groups[key]
    cfg = row.get("config_files")
    # Keep label intact (commas can be part of paths). Never open it.
    if isinstance(cfg, str) and cfg and clean(cfg) is not None:
        group["compose_file_labels"].append(clean(cfg))
    group["containers"].append(container)

compose_projects = list(groups.values())
for group in compose_projects:
    group["compose_file_labels"] = sorted(set(group["compose_file_labels"]))
    group["container_count"] = len(group["containers"])
    group["running_count"] = sum(c["state"] == "running" for c in group["containers"])
    group["database_hints"] = sorted({c["database_hint"] for c in group["containers"] if c["database_hint"]})

for directory, item in candidates.items():
    item["parent_candidate"] = next(
        (display_path(p) for p in Path(directory).parents if str(p) in candidates), None)
    item["observed_compose_projects"] = [
        p["name"] for p in compose_projects if p["working_directory"] == directory
    ]

if not compose_projects and status["docker_inventory"] != "ok":
    warnings.append("Docker projects could not be fully inventoried.")
if status["filesystem_scan"] != "ok":
    warnings.append("Filesystem discovery was incomplete.")
report = {
    "metadata": {
        "module": "application-discovery", "version": version, "schema_version": 1,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "mode": "read-only", "privacy": "private infrastructure metadata",
    },
    "summary": {
        "filesystem_candidates": len(candidates),
        "top_level_candidates": sum(x["parent_candidate"] is None for x in candidates.values()),
        "compose_projects": len(compose_projects),
        "compose_containers": sum(x["container_count"] for x in compose_projects),
        "standalone_containers": len(standalone),
        "running_containers": sum(x["running_count"] for x in compose_projects)
                              + sum(x["state"] == "running" for x in standalone),
        "database_hints": dict(collections.Counter(
            c["database_hint"] for c in standalone +
            [c for g in compose_projects for c in g["containers"]] if c["database_hint"]
        )),
        "partial_collection": any(s != "ok" for s in status.values()),
    },
    "filesystem_candidates": sorted(candidates.values(), key=lambda x: x["path"] or ""),
    "compose_projects": sorted(compose_projects, key=lambda x: (x["name"] or "", x["working_directory"] or "")),
    "standalone_containers": standalone,
    "scan_roots": scan_stats, "collection_status": status, "warnings": warnings,
    "limitations": [
        "Candidates are filename-based observations, not registered applications.",
        "Nested components may belong to one application; review before registration.",
        "Database hints are image-name heuristics, not verified database connections.",
        "Compose projects with no containers are detectable only as filesystem candidates.",
        "Native runtime processes, database contents, manifest contents and VM guests are not inspected.",
        "Paths and identifiers are private; report is not a backup or proof of recoverability.",
    ],
}
(out / "application.json").write_text(
    json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")
lines = ["╔════════════════════════════════════════════════════════════╗",
         f"  AKWI v{version} — APPLICATION DISCOVERY REPORT",
         "╚════════════════════════════════════════════════════════════╝",
         "Mode: read-only | Private report | Explicit registration required"]
for k, v in report.items():
    lines.extend(["", "══ " + k.replace("_", " ").upper() + " ══",
                  json.dumps(v, ensure_ascii=False, indent=2, allow_nan=False)])
(out / "application.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
PYTHON

print_section "02. VALIDATE APPLICATION INVENTORY"
jq -e '
    .metadata.module == "application-discovery" and
    .metadata.schema_version == 1 and
    (.summary | type == "object") and
    (.filesystem_candidates | type == "array") and
    (.compose_projects | type == "array") and
    (.standalone_containers | type == "array") and
    (.collection_status | type == "object")
' "$TEMP_DIR/application.json" >/dev/null
log_success "JSON structure validated"

print_section "03. GENERATE AND VERIFY CHECKSUMS"
(
    cd "$TEMP_DIR"
    sha256sum application.json application.txt > SHA256SUMS
    sha256sum --strict -c SHA256SUMS
)
print_section "04. FINALIZE PRIVATE REPORTS"
chmod 600 -- "$TEMP_DIR/"*
for report in application.json application.txt SHA256SUMS; do
    mv -T -- "$TEMP_DIR/$report" "$OUTPUT_DIR/$report"
done
print_section "05. DISCOVERY SUMMARY"
jq '.summary, .collection_status' "$OUTPUT_DIR/application.json"
print_section "06. REPORT LOCATION AND PERMISSIONS"
stat -c '%A %a %n' "$OUTPUT_DIR" "$OUTPUT_DIR/application.json" "$OUTPUT_DIR/application.txt" "$OUTPUT_DIR/SHA256SUMS"
log_success "Application inventory saved; no applications modified or registered"
print_header "APPLICATION DISCOVERY COMPLETED"
