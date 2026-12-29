#!/usr/bin/env bash
# AKWI v0.3.0 — DEVELOPMENT DISCOVERY ENGINE
# Metadata only. Never execute project code, developer CLIs or builds.
set -Eeuo pipefail
umask 077

usage() {
    cat <<'HELP'
Usage: bash scripts/development-discovery.sh [options]
  --root PATH    Project/venv search root (repeatable; defaults to existing
                 ~/Downloads, ~/Projects, ~/projects, ~/workspace, ~/workspaces).
  --depth N      Maximum directory depth (0–10; default: 4).
  --timeout N    Total collection timeout (1–120 seconds; default: 45).
  --help         Display this help.
Inspects PATH candidates, installed dpkg versions, standard development
environment directories, manifest filenames and editor extension markers.
No project contents, package installations, version-manager execution,
credential configuration, Git remotes, network queries or service changes.
HELP
}
roots=()
depth=4
timeout_seconds=45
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
            if (($# < 2)) || [[ ! "$2" =~ ^([1-9]|[1-9][0-9]|1[01][0-9]|120)$ ]]; then
                printf 'Invalid timeout (1–120)\n' >&2; exit 2
            fi
            timeout_seconds="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
    esac
done
if ((${#roots[@]} == 0)); then
    for path in "$HOME/Downloads" "$HOME/Projects" "$HOME/projects" "$HOME/workspace" "$HOME/workspaces"; do
        if [[ -d "$path" ]]; then roots+=("$path"); fi
    done
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
print_header "AKWI v0.3.0 — DEVELOPMENT DISCOVERY"
validate_project
for path in "$AKWI_REPORT_DIR" "$AKWI_LOG_DIR" "$AKWI_BACKUP_DIR" "$AKWI_DISCOVERY_DIR"; do
    if [[ -L "$path" ]]; then log_error "Refusing symlink: $path"; exit 1; fi
done
initialize_directories
for tool in python3 jq sha256sum flock mktemp timeout; do require_command "$tool"; done

OUTPUT_DIR="$AKWI_DISCOVERY_DIR/development"
LOCK="$AKWI_DISCOVERY_DIR/.development.lock"
if [[ -L "$OUTPUT_DIR" || -L "$LOCK" || ( -e "$LOCK" && ! -f "$LOCK" ) ]]; then
    log_error "Refusing unsafe output directory or lock"; exit 1
fi
mkdir -p -- "$OUTPUT_DIR"
chmod 700 -- "$OUTPUT_DIR"
exec 9>"$LOCK"
flock -n 9 || { log_error "Development discovery already running"; exit 1; }
TEMP_DIR="$(mktemp -d "$OUTPUT_DIR/.pending-XXXXXXXX")"
cleanup() {
    rm -f -- "$TEMP_DIR/development.json" "$TEMP_DIR/development.txt" "$TEMP_DIR/SHA256SUMS"
    rmdir -- "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

print_section "01. COLLECT DEVELOPMENT METADATA"
if ! timeout --kill-after=5s "${timeout_seconds}s" python3 -I -S - "$TEMP_DIR" "$AKWI_VERSION" "$AKWI_ROOT" "$depth" "${roots[@]}" <<'PYTHON'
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

MAX_DIRS = 10000
MAX_FILES = 100000
MAX_MARKERS = 2000
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~-]{0,199}\Z")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]*\Z")
ARCH = re.compile(r"[a-z0-9][a-z0-9-]*\Z")
VERSION = re.compile(r"[A-Za-z0-9.+:~_-]+\Z")
SECRET = re.compile(r"(?i)(github_pat_|gh[pousr]_|(?:password|passwd|secret|token|api[_-]?key)=|://)")
MARKERS = {
    "pyproject.toml": "python", "requirements.txt": "python", "requirements-dev.txt": "python",
    "Pipfile": "python", "Pipfile.lock": "python", "poetry.lock": "python",
    "uv.lock": "python", "setup.py": "python", "setup.cfg": "python",
    "environment.yml": "conda", "environment.yaml": "conda",
    "package.json": "nodejs", "package-lock.json": "nodejs", "yarn.lock": "nodejs",
    "pnpm-lock.yaml": "nodejs", "bun.lock": "nodejs", "bun.lockb": "nodejs",
    "tsconfig.json": "typescript", "go.mod": "go", "go.sum": "go",
    "Cargo.toml": "rust", "Cargo.lock": "rust", "pom.xml": "java",
    "build.gradle": "java", "build.gradle.kts": "java", "settings.gradle": "java",
    "settings.gradle.kts": "java", "Gemfile": "ruby", "Gemfile.lock": "ruby",
    "composer.json": "php", "composer.lock": "php", "CMakeLists.txt": "c-cpp",
    "meson.build": "c-cpp", "Makefile": "build", "makefile": "build",
    "Dockerfile": "container", "Containerfile": "container",
    "compose.yml": "container", "compose.yaml": "container",
    "docker-compose.yml": "container", "docker-compose.yaml": "container",
    "ansible.cfg": "ansible", ".python-version": "python", ".node-version": "nodejs",
    ".nvmrc": "nodejs", ".tool-versions": "version-manager", "rust-toolchain.toml": "rust",
    "deno.json": "deno", "deno.jsonc": "deno", "pubspec.yaml": "dart",
    "global.json": "dotnet", ".git": "git",
}
EXCLUDED = {
    "node_modules", "vendor", "__pycache__", "dist", "build", "target",
    "backups", "backup", "database_backups", "reports", "logs", "exports",
    "secrets", "credentials", "site-packages", "coverage", "bin", "obj",
}
# Package versions are candidates, not claims about the exact PATH executable.
TOOLS = {
    "python3": ("language", ("python3", "python3-minimal")),
    "python": ("language", ("python-is-python3", "python3")),
    "pip3": ("package_manager", ("python3-pip",)),
    "pip": ("package_manager", ("python3-pip",)),
    "pipx": ("package_manager", ("pipx",)),
    "uv": ("package_manager", ("uv",)),
    "poetry": ("package_manager", ("python3-poetry", "poetry")),
    "conda": ("environment_manager", ("conda",)),
    "pyenv": ("environment_manager", ("pyenv",)),
    "node": ("language", ("nodejs",)),
    "npm": ("package_manager", ("npm",)),
    "npx": ("package_manager", ("npm",)),
    "yarn": ("package_manager", ("yarnpkg",)),
    "pnpm": ("package_manager", ("pnpm",)),
    "bun": ("language", ("bun",)),
    "deno": ("language", ("deno",)),
    "tsc": ("compiler", ("node-typescript",)),
    "gcc": ("compiler", ("gcc",)),
    "g++": ("compiler", ("g++",)),
    "clang": ("compiler", ("clang",)),
    "clang++": ("compiler", ("clang",)),
    "make": ("build_tool", ("make",)),
    "cmake": ("build_tool", ("cmake",)),
    "ninja": ("build_tool", ("ninja-build",)),
    "meson": ("build_tool", ("meson",)),
    "pkg-config": ("build_tool", ("pkg-config", "pkgconf")),
    "gdb": ("debugger", ("gdb",)),
    "java": ("language", ("default-jre", "default-jre-headless")),
    "javac": ("compiler", ("default-jdk", "default-jdk-headless")),
    "mvn": ("build_tool", ("maven",)),
    "gradle": ("build_tool", ("gradle",)),
    "go": ("language", ("golang-go", "golang")),
    "rustc": ("compiler", ("rustc",)),
    "cargo": ("build_tool", ("cargo",)),
    "rustup": ("environment_manager", ("rustup",)),
    "ruby": ("language", ("ruby",)),
    "gem": ("package_manager", ("rubygems", "ruby-rubygems")),
    "php": ("language", ("php-cli", "php")),
    "composer": ("package_manager", ("composer",)),
    "perl": ("language", ("perl",)),
    "dotnet": ("language", ("dotnet-sdk",)),
    "dart": ("language", ("dart",)),
    "flutter": ("build_tool", ("flutter",)),
    "git": ("version_control", ("git",)),
    "gh": ("version_control", ("gh",)),
    "code": ("editor", ("code",)),
    "code-oss": ("editor", ("code-oss",)),
    "codium": ("editor", ("codium",)),
    "vim": ("editor", ("vim", "vim-tiny")),
    "nvim": ("editor", ("neovim",)),
    "shellcheck": ("quality", ("shellcheck",)),
    "yamllint": ("quality", ("yamllint",)),
    "ansible": ("automation", ("ansible", "ansible-core")),
    "ansible-playbook": ("automation", ("ansible", "ansible-core")),
    "docker": ("container", ("docker.io", "docker-ce", "docker-ce-cli")),
    "docker-compose": ("container", ("docker-compose", "docker-compose-plugin")),
    "podman": ("container", ("podman",)),
    "buildah": ("container", ("buildah",)),
    "kubectl": ("container", ("kubectl",)),
    "helm": ("container", ("helm",)),
    "terraform": ("automation", ("terraform",)),
    "tofu": ("automation", ("opentofu",)),
    "qemu-system-x86_64": ("virtualization", ("qemu-system-x86",)),
    "virsh": ("virtualization", ("libvirt-clients",)),
    "virt-manager": ("virtualization", ("virt-manager",)),
    "restic": ("backup", ("restic",)),
}
DYNAMIC_PACKAGES = {
    "python3": r"python3\.\d+(?:-minimal|-venv)?",
    "java": r"openjdk-\d+-jre(?:-headless)?",
    "javac": r"openjdk-\d+-jdk(?:-headless)?",
    "gcc": r"gcc-\d+", "g++": r"g\+\+-\d+", "clang": r"clang-\d+",
    "clang++": r"clang-\d+", "go": r"golang-\d+\.\d+-go",
    "php": r"php\d+\.\d+-cli", "dotnet": r"dotnet-sdk-\d+\.\d+",
}
EXTENSION_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9-]*\.[A-Za-z0-9][A-Za-z0-9._-]*?)-(\d+\.\d+(?:\.\d+)?[A-Za-z0-9.+_-]*)\Z")

def clean(value):
    if (not isinstance(value, str) or not value or len(value) > 4096
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or any(0xD800 <= ord(c) <= 0xDFFF for c in value) or SECRET.search(value)):
        return None
    return value

def safe_token(value, pattern=TOKEN):
    return value if clean(value) and pattern.fullmatch(value) else None

def regular_marker(path):
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except OSError:
        return False

def directory_marker(path):
    try:
        return stat.S_ISDIR(path.lstat().st_mode)
    except OSError:
        return False

class Collector:
    def __init__(self, version, akwi_root, roots, depth, home=None, system_root=Path("/"),
                 environ=None):
        self.version = version
        self.akwi_root = Path(akwi_root).absolute()
        self.roots = roots
        self.depth = depth
        self.home = Path.home() if home is None else Path(home)
        self.system_root = Path(system_root)
        self.env = dict(os.environ if environ is None else environ)
        self.status = {}
        self.findings = []

    def dpkg_packages(self):
        binary = self.system_root / "usr/bin/dpkg-query"
        # Use the distro executable, never a project/PATH wrapper.
        if not binary.is_file():
            self.status["dpkg_versions"] = "unavailable: distro dpkg-query absent"
            return []
        try:
            result = subprocess.run(
                [str(binary), "-W", "-f=${Package}\t${Architecture}\t${Version}\t${db:Status-Status}\n"],
                stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8", errors="replace",
                timeout=12, check=False, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
                cwd="/",
            )
        except subprocess.TimeoutExpired:
            self.status["dpkg_versions"] = "timeout"
            return []
        except OSError:
            self.status["dpkg_versions"] = "failed: execution error"
            return []
        if result.returncode:
            self.status["dpkg_versions"] = f"failed: exit {result.returncode}"
            return []
        packages = {}
        bad = 0
        for line in result.stdout.splitlines():
            fields = line.split("\t")
            if len(fields) != 4:
                bad += 1
                continue
            name, arch, version, state = fields
            if state != "installed":
                continue
            if not (safe_token(name, PACKAGE) and safe_token(arch, ARCH) and safe_token(version, VERSION)):
                bad += 1
                continue
            packages[(name, arch)] = {"name": name, "architecture": arch, "version": version}
        self.status["dpkg_versions"] = ("partial: malformed rows" if bad else
                                        "ok" if packages else "partial: no installed records")
        if bad:
            self.findings.append({"code": "DPKG_ROWS_REVIEW", "count": bad})
        return sorted(packages.values(), key=lambda p: (p["name"], p["architecture"]))

    def tool_inventory(self, packages):
        # Ignore relative PATH entries; do not execute any discovered candidate.
        path_dirs = [p for p in self.env.get("PATH", "").split(os.pathsep)
                     if os.path.isabs(p) and clean(p)]
        tools = []
        for name, (category, package_names) in TOOLS.items():
            candidate = shutil.which(name, path=os.pathsep.join(path_dirs)) if path_dirs else None
            safe_path = clean(candidate) if candidate else None
            pattern = DYNAMIC_PACKAGES.get(name)
            matches = [pkg for pkg in packages if pkg["name"] in package_names or
                       (pattern and re.fullmatch(pattern, pkg["name"]))]
            tools.append({
                "name": name, "category": category, "path_candidate": safe_path,
                "on_absolute_path": bool(safe_path), "dpkg_package_candidates": matches,
                "runtime_version_verified": False,
            })
        self.status["tool_path_scan"] = "ok" if path_dirs else "partial: no absolute PATH directories"
        return tools

    @staticmethod
    def directory_status(path):
        # Check ancestors first; do not follow symlinked directory components.
        for part in (*reversed(path.parents), path):
            try:
                if not stat.S_ISDIR(part.lstat().st_mode):
                    return "skipped: unsafe or symlinked directory"
            except FileNotFoundError:
                return "absent"
            except OSError:
                return "unavailable"
        return "ok"

    def safe_directory(self, path):
        return self.directory_status(path) == "ok"

    def directory_entries(self, path):
        # Return a bounded list of entries; no file contents are opened.
        state = self.directory_status(path)
        if state != "ok":
            return [], state
        entries = []
        try:
            with os.scandir(path) as scan:
                for index, entry in enumerate(scan):
                    if index >= MAX_MARKERS:
                        return sorted(entries), "partial: entry limit"
                    if entry.is_dir(follow_symlinks=False) and safe_token(entry.name):
                        entries.append(entry.name)
        except OSError:
            return sorted(entries), "unavailable"
        return sorted(entries), "ok"

    def manager_inventory(self):
        locations = [
            ("pyenv", ".pyenv/versions"), ("nvm", ".nvm/versions/node"),
            ("asdf", ".asdf/installs"), ("mise", ".local/share/mise/installs"),
            ("rustup", ".rustup/toolchains"), ("sdkman", ".sdkman/candidates"),
            ("conda", ".conda/envs"), ("miniconda", "miniconda3/envs"),
            ("anaconda", "anaconda3/envs"), ("miniforge", "miniforge3/envs"),
            ("mambaforge", "mambaforge/envs"), ("pipx", ".local/share/pipx/venvs"),
            ("pipx_legacy", ".local/pipx/venvs"), ("virtualenvwrapper", ".virtualenvs"),
            ("local_jdks", ".jdks"),
        ]
        rows, scans = [], []
        for manager, relative in locations:
            root = self.home / relative
            entries, status = self.directory_entries(root)
            scans.append({"manager": manager, "path": clean(str(root)), "status": status,
                          "directory_candidates": len(entries)})
            for entry in entries:
                # asdf/mise/SDKMAN use language first, versions second.
                if manager in ("asdf", "mise", "sdkman"):
                    versions, state = self.directory_entries(root / entry)
                    scans.append({"manager": manager, "path": clean(str(root / entry)),
                                  "status": state, "directory_candidates": len(versions)})
                    for version in versions:
                        if len(rows) >= MAX_MARKERS:
                            self.status["version_manager_markers"] = "partial: entry limit"
                            return rows, scans
                        rows.append({"manager": manager, "tool": entry, "name": version,
                                     "path": clean(str(root / entry / version)),
                                     "classification": "directory_candidate"})
                else:
                    if len(rows) >= MAX_MARKERS:
                        self.status["version_manager_markers"] = "partial: entry limit"
                        return rows, scans
                    rows.append({"manager": manager, "tool": None, "name": entry,
                                 "path": clean(str(root / entry)), "classification": "directory_candidate"})
        self.status["version_manager_markers"] = ("ok" if all(r["status"] in ("ok", "absent") for r in scans)
                                                  else "partial: inaccessible or bounded directories")
        return rows, scans

    def editor_extensions(self):
        locations = [
            ("vscode", ".vscode/extensions"), ("vscode_oss", ".vscode-oss/extensions"),
            ("vscode_server", ".vscode-server/extensions"),
            ("vscode_insiders", ".vscode-insiders/extensions"),
            ("vscode_server_insiders", ".vscode-server-insiders/extensions"),
            ("cursor", ".cursor/extensions"),
        ]
        rows, scans, seen = [], [], set()
        for editor, relative in locations:
            root = self.home / relative
            if root in seen:
                continue
            seen.add(root)
            entries, status = self.directory_entries(root)
            scans.append({"editor": editor, "path": clean(str(root)), "status": status})
            for entry in entries:
                match = EXTENSION_RE.fullmatch(entry)
                if match and safe_token(match[1]) and safe_token(match[2]):
                    if len(rows) >= MAX_MARKERS:
                        self.status["editor_extension_markers"] = "partial: entry limit"
                        return rows, scans
                    rows.append({"editor": editor, "extension_id": match[1], "version_hint": match[2],
                                 "directory_name": entry, "classification": "directory_name_candidate"})
        self.status["editor_extension_markers"] = ("ok" if all(r["status"] in ("ok", "absent") for r in scans)
                                                   else "partial: inaccessible or bounded directories")
        return rows, scans

    def project_inventory(self):
        projects, venvs, scans = {}, {}, []
        visited_count = 0
        file_count = 0
        def record_venv(path):
            if not regular_marker(path / "pyvenv.cfg"):
                return False
            label = clean(str(path))
            if label:
                # Only filenames, not pyvenv.cfg contents or environment binaries.
                lib_names, marker_status = self.directory_entries(path / "lib")
                venvs[label] = {
                    "path": label, "classification": "pyvenv_cfg_marker",
                    "python_directory_hints": [n for n in lib_names if re.fullmatch(r"python\d+\.\d+", n)],
                    "library_marker_status": marker_status,
                    "contents_read": False,
                }
            return True
        for raw in self.roots:
            root = Path(raw).expanduser().absolute()
            entry = {"root": clean(str(root)), "visited_directories": 0, "errors": 0, "status": "ok"}
            scans.append(entry)
            # Normalize lexical traversal and exclude the AKWI project and system root.
            if ".." in root.parts or root == Path("/") or root.is_relative_to(self.akwi_root):
                entry["status"] = "skipped: unsafe root or AKWI repository"
                continue
            if not self.safe_directory(root):
                entry["status"] = "unavailable: missing, inaccessible or symlinked root"
                continue
            def onerror(_error):
                entry["errors"] += 1
            for directory, dirs, files in os.walk(root, topdown=True, followlinks=False, onerror=onerror):
                path = Path(directory)
                if visited_count >= MAX_DIRS or file_count >= MAX_FILES:
                    entry["status"] = "partial: scan budget reached"
                    break
                if path.is_relative_to(self.akwi_root):
                    dirs[:] = []
                    continue
                visited_count += 1
                entry["visited_directories"] += 1
                file_count += len(files) + len(dirs)
                if file_count > MAX_FILES:
                    entry["status"] = "partial: scan budget reached"
                    break
                if record_venv(path):
                    dirs[:] = []
                    continue
                # Inspect only immediate venv markers, including .venv, before pruning.
                depth = len(path.relative_to(root).parts)
                keep = []
                if depth < self.depth:
                    for name in sorted(dirs):
                        child = path / name
                        if name in EXCLUDED or not directory_marker(child) or child.is_relative_to(self.akwi_root):
                            continue
                        if name in (".venv", "venv", "env") and record_venv(child):
                            continue
                        if not name.startswith("."):
                            keep.append(name)
                git_marker = regular_marker(path / ".git") or directory_marker(path / ".git")
                dirs[:] = keep
                markers = {}
                for filename in files:
                    kind = MARKERS.get(filename)
                    if kind is None and filename.endswith((".csproj", ".fsproj", ".sln")) and safe_token(filename):
                        kind = "dotnet"
                    if kind and filename != ".git" and regular_marker(path / filename):
                        markers[filename] = kind
                if git_marker:
                    markers[".git"] = "git"
                label = clean(str(path))
                if markers and label:
                    projects[label] = {"name": clean(path.name), "path": label,
                                       "technologies": sorted(set(markers.values())),
                                       "manifest_names": sorted(markers),
                                       "git_marker": git_marker,
                                       "classification": "filename_candidate"}
            if entry["errors"] and entry["status"] == "ok":
                entry["status"] = "partial: inaccessible paths"
        self.status["project_scan"] = ("not_requested: no default project roots available" if not scans
                                       else "ok" if all(r["status"] == "ok" for r in scans) else "partial")
        for label, project in projects.items():
            project["parent_candidate"] = next((str(parent) for parent in Path(label).parents if str(parent) in projects), None)
        for label, venv in venvs.items():
            venv["parent_project_candidate"] = next((str(parent) for parent in Path(label).parents if str(parent) in projects), None)
        if any(v["library_marker_status"] not in ("ok", "absent") for v in venvs.values()):
            self.status["venv_library_markers"] = "partial: inaccessible or bounded directories"
        else:
            self.status["venv_library_markers"] = "ok"
        return sorted(projects.values(), key=lambda p: p["path"]), sorted(venvs.values(), key=lambda p: p["path"]), scans

    def git_config_markers(self):
        # Existence/type only; do not read Git configuration or remotes.
        rows = []
        for path in (self.home / ".gitconfig", self.home / ".config/git/config",
                     self.system_root / "etc/gitconfig"):
            parent_status = self.directory_status(path.parent)
            if parent_status != "ok":
                rows.append({"path": clean(str(path)), "status": parent_status, "contents_read": False})
                continue
            status = "absent"
            try:
                kind = path.lstat().st_mode
                status = ("regular_file_marker" if stat.S_ISREG(kind) else
                          "symlink_not_followed" if stat.S_ISLNK(kind) else "other")
            except FileNotFoundError:
                pass
            except OSError:
                status = "unavailable"
            rows.append({"path": clean(str(path)), "status": status, "contents_read": False})
        self.status["git_config_markers"] = ("partial: inaccessible markers" if any(r["status"] == "unavailable" or r["status"].startswith("skipped:") for r in rows)
                                             else "ok")
        return rows

    def collect(self):
        packages = self.dpkg_packages()
        tools = self.tool_inventory(packages)
        managers, manager_scans = self.manager_inventory()
        extensions, editor_scans = self.editor_extensions()
        projects, venvs, project_scans = self.project_inventory()
        git_markers = self.git_config_markers()
        found = [t for t in tools if t["on_absolute_path"]]
        # Only booleans: never persist arbitrary environment variable values.
        environment_presence = {name: bool(self.env.get(name)) for name in
                                ("VIRTUAL_ENV", "CONDA_PREFIX", "PYENV_ROOT", "NVM_DIR", "JAVA_HOME",
                                 "GOPATH", "RUSTUP_HOME", "CARGO_HOME", "SDKMAN_DIR", "ASDF_DIR",
                                 "MISE_DATA_DIR", "PIPX_HOME")}
        return {
            "metadata": {"module": "development-discovery", "version": self.version, "schema_version": 1,
                         "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                         "mode": "metadata-only", "max_depth": self.depth},
            "summary": {
                "tool_names_checked": len(tools), "path_tool_candidates": len(found),
                "tools_with_dpkg_candidates": sum(bool(t["dpkg_package_candidates"]) for t in tools),
                "tool_categories": dict(collections.Counter(t["category"] for t in found)),
                "version_manager_candidates": len(managers), "editor_extension_candidates": len(extensions),
                "project_candidates": len(projects), "top_level_project_candidates": sum(p["parent_candidate"] is None for p in projects),
                "python_venv_candidates": len(venvs),
                "partial_collection": any(v != "ok" and not v.startswith("not_requested:") for v in self.status.values()),
            },
            "collector_python": {"version": ".".join(map(str, sys.version_info[:3])),
                                 "executable": clean(sys.executable)},
            "tools": tools, "environment_variable_presence": environment_presence,
            "version_manager_candidates": managers, "version_manager_scans": manager_scans,
            "editor_extensions": extensions, "editor_extension_scans": editor_scans,
            "project_candidates": projects, "python_venv_candidates": venvs,
            "scan_roots": project_scans, "git_config_markers": git_markers,
            "collection_status": self.status, "findings": self.findings,
            "limitations": [
                "PATH candidates are not executed; installed package versions do not prove executable versions.",
                "Only the collector Python version is directly observed.",
                "Known tool/manager locations only; custom installations and non-default roots may be missed.",
                "Manifest and virtual environment filenames are candidates, not validated project requirements.",
                "Editor extension IDs and version hints are directory names, not verified enabled extensions.",
                "No reading .env, package manifests, lockfile contents, Git config contents or SSH keys.",
                "No dependency installation, package registry queries, project code, container commands or service changes.",
                "Directory scans are bounded and skip symlinks, dependency trees, AKWI and sensitive directories.",
                "Private metadata: paths, tool choices and identifiers may be sensitive.",
            ],
        }

def write_reports(report, out):
    def formatted(value):
        return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)
    (out / "development.json").write_text(formatted(report) + "\n", encoding="utf-8")
    lines = ["╔════════════════════════════════════════════════════════════╗",
             "  AKWI v" + report["metadata"]["version"] + " — DEVELOPMENT DISCOVERY",
             "╚════════════════════════════════════════════════════════════╝",
             "Private toolchain metadata | No project execution"]
    for key, value in report.items():
        lines.extend(["", "══ " + key.replace("_", " ").upper() + " ══", formatted(value)])
    (out / "development.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

def main():
    out, version, root = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
    depth = int(sys.argv[4])
    write_reports(Collector(version, root, sys.argv[5:], depth).collect(), out)

if __name__ == "__main__":
    main()
PYTHON
then
    log_error "Development discovery failed or timed out; previous reports retained"
    exit 1
fi

print_section "02. VALIDATE DEVELOPMENT INVENTORY"
jq -e '
    .metadata.module == "development-discovery" and .metadata.schema_version == 1 and
    (.tools | type == "array") and (.project_candidates | type == "array") and
    (.python_venv_candidates | type == "array") and (.collection_status | type == "object") and
    (.summary.tool_names_checked == (.tools | length)) and
    (.summary.project_candidates == (.project_candidates | length)) and
    (.summary.python_venv_candidates == (.python_venv_candidates | length))
' "$TEMP_DIR/development.json" >/dev/null
log_success "JSON structure validated"

print_section "03. GENERATE AND VERIFY CHECKSUMS"
(
    cd "$TEMP_DIR"
    sha256sum development.json development.txt > SHA256SUMS
    sha256sum --strict -c SHA256SUMS
)
print_section "04. FINALIZE PRIVATE REPORTS"
chmod 600 -- "$TEMP_DIR/"*
for report in development.json development.txt SHA256SUMS; do
    mv -T -- "$TEMP_DIR/$report" "$OUTPUT_DIR/$report"
done
print_section "05. DEVELOPMENT SUMMARY"
jq '.summary, .collection_status, .findings' "$OUTPUT_DIR/development.json"
print_section "06. REPORT LOCATION AND PERMISSIONS"
stat -c '%A %a %n' "$OUTPUT_DIR" "$OUTPUT_DIR/development.json" "$OUTPUT_DIR/development.txt" "$OUTPUT_DIR/SHA256SUMS"
log_success "Development inventory saved; no projects or applications modified"
print_header "DEVELOPMENT DISCOVERY COMPLETED"
