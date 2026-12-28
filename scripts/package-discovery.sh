#!/usr/bin/env bash
# AKWI v0.3.0 — PACKAGE DISCOVERY ENGINE
# Metadata only: no installations, upgrades, downloads or service changes.
set -Eeuo pipefail
umask 077

usage() {
    cat <<'HELP'
Usage: bash scripts/package-discovery.sh [options]
  --root PATH   AppImage search root (repeatable; default: ~/Downloads and
                ~/Applications when those directories exist).
  --depth N     Maximum AppImage scan depth (0–10; default: 4).
  --timeout N   Per-command timeout (1–60 seconds; default: 20).
  --help        Show this help.
Reads local dpkg/APT metadata and optional package-manager file markers.
No apt update, apt install, snap/flatpak execution, network or sudo.
HELP
}
roots=()
depth=4
timeout=20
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
if ((${#roots[@]} == 0)); then
    for path in "$HOME/Downloads" "$HOME/Applications"; do
        if [[ -d "$path" ]]; then roots+=("$path"); fi
    done
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
print_header "AKWI v0.3.0 — PACKAGE DISCOVERY"
validate_project
for path in "$AKWI_REPORT_DIR" "$AKWI_LOG_DIR" "$AKWI_BACKUP_DIR" "$AKWI_DISCOVERY_DIR"; do
    if [[ -L "$path" ]]; then log_error "Refusing symlink: $path"; exit 1; fi
done
initialize_directories
for tool in python3 jq sha256sum flock mktemp dpkg-query; do require_command "$tool"; done

OUTPUT_DIR="$AKWI_DISCOVERY_DIR/package"
LOCK="$AKWI_DISCOVERY_DIR/.package.lock"
if [[ -L "$OUTPUT_DIR" || -L "$LOCK" || ( -e "$LOCK" && ! -f "$LOCK" ) ]]; then
    log_error "Refusing unsafe output directory or lock"; exit 1
fi
mkdir -p -- "$OUTPUT_DIR"
chmod 700 -- "$OUTPUT_DIR"
exec 9>"$LOCK"
flock -n 9 || { log_error "Package discovery already running"; exit 1; }
TEMP_DIR="$(mktemp -d "$OUTPUT_DIR/.pending-XXXXXXXX")"
cleanup() {
    rm -f -- "$TEMP_DIR/package.json" "$TEMP_DIR/package.txt" "$TEMP_DIR/SHA256SUMS"
    rmdir -- "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

print_section "01. COLLECT PACKAGE METADATA"
python3 - "$TEMP_DIR" "$AKWI_VERSION" "$AKWI_ROOT" "$depth" "$timeout" "${roots[@]}" <<'PYTHON'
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
from urllib.parse import urlsplit

MAX_SOURCE_BYTES = 1024 * 1024
MAX_DIRS = 10000
MAX_FILES = 100000
PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]*\Z")
ARCH = re.compile(r"[a-z0-9][a-z0-9-]*\Z")
VERSION = re.compile(r"[A-Za-z0-9.+:~_-]+\Z")
FIELD = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._/~*-]*\Z")
SECRET = re.compile(r"(?i)(github_pat_|gh[pousr]_|-----BEGIN .*PRIVATE KEY|"
                    r"://[^/\s]*:[^/\s]*@|\b(?:password|passwd|token|secret|api[_-]?key)=)")
INSTALLED_FORMAT = (
    "${Package}\t${Architecture}\t${Version}\t${db:Status-Status}\t"
    "${db:Status-Want}\t${db:Status-Eflag}\t${Installed-Size}\t"
    "${Essential}\t${Priority}\t${Section}\n"
)

class InventoryError(Exception):
    pass

def clean(value):
    if (not isinstance(value, str) or not value or len(value) > 4096
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or SECRET.search(value)):
        return None
    return value

def safe_field(value, pattern=FIELD):
    return value if isinstance(value, str) and pattern.fullmatch(value) and clean(value) else None

def safe_words(value, pattern=FIELD):
    return [word for word in value.split() if safe_field(word, pattern)]

class Collector:
    def __init__(self, version, akwi_root, roots, depth, timeout,
                 system_root=Path("/"), home=None):
        self.version = version
        self.akwi_root = Path(akwi_root).resolve()
        self.roots = roots
        self.depth = depth
        self.timeout = timeout
        self.system_root = Path(system_root)
        self.home = Path.home() if home is None else Path(home)
        self.status = {}
        self.findings = []
        self.env = {**os.environ, "LC_ALL": "C"}
        for key in ("APT_CONFIG", "DPKG_ROOT", "DPKG_ADMINDIR", "DPKG_FORCE"):
            self.env.pop(key, None)

    def run(self, key, args):
        binary = shutil.which(args[0])
        if not binary:
            self.status[key] = "unavailable"
            return None
        try:
            result = subprocess.run(
                [binary, *args[1:]], stdin=subprocess.DEVNULL,
                capture_output=True, encoding="utf-8", errors="replace",
                timeout=self.timeout, check=False, env=self.env,
            )
        except subprocess.TimeoutExpired:
            self.status[key] = "timeout"
            return None
        except OSError:
            self.status[key] = "failed: execution error"
            return None
        if result.returncode:
            self.status[key] = f"failed: exit {result.returncode}"
            return None
        self.status[key] = "ok"
        return result.stdout

    def packages(self):
        raw = self.run("dpkg_inventory", ["dpkg-query", "-W", "-f=" + INSTALLED_FORMAT])
        if raw is None:
            raise InventoryError("Required dpkg query failed; previous reports retained")
        installed = {}
        other_states = collections.Counter()
        incomplete = []
        malformed = 0
        for line in raw.splitlines():
            fields = line.split("\t")
            if len(fields) != 10:
                malformed += 1
                continue
            name, arch, ver, state, want, error, size, essential, priority, section = fields
            if not (safe_field(name, PACKAGE) and safe_field(arch, ARCH)
                    and safe_field(state) and safe_field(want) and safe_field(error)):
                malformed += 1
                continue
            identity = name + ":" + arch
            if state != "installed":
                other_states[state] += 1
                if state not in ("not-installed", "config-files"):
                    incomplete.append({"name": name, "architecture": arch, "state": state})
                continue
            if not safe_field(ver, VERSION) or identity in installed:
                malformed += 1
                continue
            installed[identity] = {
                "id": identity, "name": name, "architecture": arch, "version": ver,
                "selection": want, "error_flag": error,
                "installed_size_kib": int(size) if size.isascii() and size.isdigit() and len(size) <= 12 else None,
                "essential": essential == "yes", "priority": safe_field(priority),
                "section": safe_field(section), "install_reason": "unknown", "held": None,
            }
        if malformed:
            self.status["dpkg_inventory"] = "partial: malformed rows"
            self.findings.append({"code": "DPKG_MALFORMED_ROWS", "count": malformed})
        if not installed:
            raise InventoryError("No valid installed packages; previous reports retained")
        return installed, dict(other_states), incomplete

    def architectures(self):
        native_raw = self.run("native_architecture", ["dpkg", "--print-architecture"])
        native = safe_field((native_raw or "").strip(), ARCH)
        if native_raw is not None and native is None:
            self.status["native_architecture"] = "partial: invalid architecture"
        foreign_raw = self.run("foreign_architectures", ["dpkg", "--print-foreign-architectures"])
        foreign = sorted(set(safe_words(foreign_raw or "", ARCH)))
        return {"native": native, "foreign": foreign}

    def marks(self, packages, native):
        by_name = collections.defaultdict(list)
        for identity, item in packages.items():
            by_name[item["name"]].append(identity)
        membership = {}
        unresolved = {}
        for kind, operation in (("manual", "showmanual"), ("automatic", "showauto"), ("held", "showhold")):
            # Suppress generation of on-disk APT package caches.
            raw = self.run("apt_mark_" + kind, [
                "apt-mark", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", operation])
            if raw is None:
                membership[kind] = None
                unresolved[kind] = None
                continue
            matched = set()
            count = 0
            for line in raw.splitlines():
                value = line.strip()
                if not value:
                    continue
                if ":" in value:
                    matches = [value] if value in packages else []
                else:
                    candidates = by_name.get(value, [])
                    preferred = [x for x in candidates if packages[x]["architecture"] in (native, "all")]
                    matches = preferred if len(preferred) == 1 else candidates
                if len(matches) == 1:
                    matched.add(matches[0])
                else:
                    count += 1
            membership[kind] = matched
            unresolved[kind] = count
            if count:
                self.status["apt_mark_" + kind] = "partial: unresolved names"
        manual, auto, held = (membership[k] for k in ("manual", "automatic", "held"))
        conflicts = 0
        for identity, item in packages.items():
            is_manual = manual is not None and identity in manual
            is_auto = auto is not None and identity in auto
            if is_manual and is_auto:
                conflicts += 1
            elif is_manual:
                item["install_reason"] = "manual"
            elif is_auto:
                item["install_reason"] = "automatic"
            # A dpkg hold is positive evidence even if apt-mark is unavailable.
            item["held"] = (True if item["selection"] == "hold" or (held is not None and identity in held)
                            else False if held is not None and unresolved["held"] == 0 else None)
        if conflicts:
            self.status["apt_mark_consistency"] = "partial: conflicting marks"
            self.findings.append({"code": "APT_MARK_CONFLICT", "count": conflicts})
        return unresolved

    @staticmethod
    def endpoint(uri):
        # Never retain a full URI, password, query string, fragment or URI path.
        try:
            parsed = urlsplit(uri)
            scheme = parsed.scheme.lower()
            if scheme not in ("http", "https", "ftp", "file", "cdrom", "mirror", "mirror+file",
                              "mirror+http", "mirror+https"):
                return {"scheme": "other", "host": None}
            host = parsed.hostname
            if not host or not re.fullmatch(r"[a-zA-Z0-9.:-]{1,253}", host) or not clean(host):
                host = None
            return {"scheme": scheme, "host": host}
        except ValueError:
            return {"scheme": "invalid", "host": None}

    def repositories(self):
        base = self.system_root / "etc/apt"
        files = []
        issues = 0
        default = base / "sources.list"
        if default.exists() or default.is_symlink():
            files.append(default)
        directory = base / "sources.list.d"
        try:
            if directory.is_symlink():
                issues += 1
            elif directory.is_dir():
                files.extend(sorted(p for p in directory.iterdir()
                                    if p.suffix in (".list", ".sources") and not p.name.startswith(".")))
        except OSError:
            issues += 1
        records = []
        def add(path, types, uris, suites, components, enabled, signed_by, architectures, trusted):
            nonlocal issues
            types = [t for t in types if t in ("deb", "deb-src")]
            suites = [s for s in suites if safe_field(s) and "://" not in s]
            if not types or not uris or not suites:
                issues += 1
                return
            records.append({
                "source_file": clean(str(path.relative_to(self.system_root))),
                "format": "deb822" if path.suffix == ".sources" else "one-line",
                "types": types, "endpoints": [self.endpoint(u) for u in uris],
                "suites": suites, "components": [c for c in components if safe_field(c)],
                "enabled": enabled, "signed_by_configured": signed_by,
                "architectures": [a for a in architectures if safe_field(a, ARCH)],
                "trusted_override": trusted,
            })
        for path in files[:1000]:
            try:
                if path.is_symlink() or not path.is_file():
                    issues += 1
                    continue
                with path.open("rb") as handle:
                    data = handle.read(MAX_SOURCE_BYTES + 1)
                if len(data) > MAX_SOURCE_BYTES:
                    issues += 1
                    continue
                text = data.decode("utf-8")
            except (OSError, UnicodeError):
                issues += 1
                continue
            if path.suffix == ".list":
                for line in text.splitlines():
                    line = line.strip()
                    enabled = not line.startswith("#")
                    if not enabled:
                        line = line[1:].lstrip()
                    if not re.match(r"^deb(?:-src)?(?:\s|$)", line):
                        if enabled and line:
                            issues += 1
                        continue
                    match = re.fullmatch(r"(deb(?:-src)?)\s+(?:\[([^\]]*)\]\s+)?(\S+)\s+(\S+)(?:\s+(.*))?", line)
                    if not match:
                        issues += 1
                        continue
                    typ, opts, uri, suite, components = match.groups()
                    opt = dict(re.findall(r"([a-zA-Z-]+)=([^\s]+)", opts or ""))
                    add(path, [typ], [uri], [suite], (components or "").split("#", 1)[0].split(),
                        enabled, "signed-by" in opt, opt.get("arch", "").split(","),
                        True if opt.get("trusted") == "yes" else False if opt.get("trusted") == "no" else None)
            else:
                # Only allowed fields. Ignore key blocks and unknown fields.
                stanza = {}
                current = None
                allowed = {"types", "uris", "suites", "components", "enabled",
                           "signed-by", "architectures", "trusted"}
                def finish():
                    if stanza:
                        enabled_value = stanza.get("enabled", "yes").lower()
                        trusted_value = stanza.get("trusted", "").lower()
                        add(path, stanza.get("types", "").split(), stanza.get("uris", "").split(),
                            stanza.get("suites", "").split(), stanza.get("components", "").split(),
                            False if enabled_value == "no" else True if enabled_value == "yes" else None,
                            "signed-by" in stanza, stanza.get("architectures", "").split(),
                            True if trusted_value == "yes" else False if trusted_value == "no" else None)
                for line in [*text.splitlines(), ""]:
                    if not line.strip():
                        finish()
                        stanza = {}
                        current = None
                    elif line.lstrip().startswith("#"):
                        continue
                    elif line[0].isspace():
                        if current in allowed and current != "signed-by":
                            stanza[current] += " " + line.strip()
                    elif ":" in line:
                        key, value = line.split(":", 1)
                        current = key.lower()
                        if current in allowed:
                            stanza[current] = "" if current == "signed-by" else value.strip()
                    else:
                        issues += 1
        if len(files) > 1000:
            issues += 1
        self.status["apt_sources"] = "partial: unreadable or unsupported entries" if issues else "ok"
        if issues:
            self.findings.append({"code": "APT_SOURCES_REVIEW", "count": issues})
        return records

    def optional_packages(self):
        # No snap or flatpak CLI invocation (avoid activating their services).
        snap_names = []
        flatpak = []
        errors = 0
        snap_dir = self.system_root / "var/lib/snapd/sequence"
        try:
            if snap_dir.is_symlink():
                errors += 1
            elif snap_dir.is_dir():
                for entry in sorted(snap_dir.iterdir()):
                    if len(snap_names) >= 10000:
                        errors += 1
                        break
                    if entry.suffix == ".json" and not entry.is_symlink() and entry.is_file() and safe_field(entry.stem, PACKAGE):
                        snap_names.append(entry.stem)
        except OSError:
            errors += 1
        for label, root in (("system", self.system_root / "var/lib/flatpak"),
                            ("user", self.home / ".local/share/flatpak")):
            for kind in ("app", "runtime"):
                folder = root / kind
                try:
                    if root.is_symlink() or folder.is_symlink():
                        errors += 1
                        continue
                    if not folder.is_dir():
                        continue
                    for app in sorted(folder.iterdir()):
                        if len(flatpak) >= 10000:
                            errors += 1
                            break
                        if app.is_dir() and not app.is_symlink() and safe_field(app.name):
                            flatpak.append({"id": app.name, "kind": kind, "scope": label,
                                            "classification": "directory_candidate"})
                except OSError:
                    errors += 1
        self.status["optional_package_markers"] = "partial: inaccessible or bounded" if errors else "ok"
        return {
            "snap": {"cli_available": bool(shutil.which("snap")), "sequence_candidates": snap_names,
                     "classification": "filename_candidate"},
            "flatpak": {"cli_available": bool(shutil.which("flatpak")), "directory_candidates": flatpak},
        }

    def appimages(self):
        excluded = {".git", "node_modules", "venv", ".venv", "vendor", "__pycache__",
                    "backups", "database_backups", "reports", "logs", "exports", "secrets",
                    "credentials", "dist", "build", "target"}
        candidates = []
        seen = set()
        scans = []
        files_seen = 0
        for arg in self.roots:
            root = Path(arg).expanduser().absolute()
            entry = {"root": clean(str(root)), "directories": 0, "errors": 0, "status": "ok"}
            scans.append(entry)
            if root.is_symlink() or not root.is_dir():
                entry["status"] = "unavailable"
                continue
            root = root.resolve()
            if root == Path("/") or root == self.akwi_root or root.is_relative_to(self.akwi_root):
                entry["status"] = "skipped: system root or AKWI"
                continue
            def onerror(_error):
                entry["errors"] += 1
            for directory, dirs, files in os.walk(root, followlinks=False, onerror=onerror):
                path = Path(directory)
                if len(seen) >= MAX_DIRS or files_seen >= MAX_FILES:
                    entry["status"] = "partial: scan budget reached"
                    break
                if path.is_relative_to(self.akwi_root):
                    dirs[:] = []
                    continue
                if path in seen:
                    continue
                seen.add(path)
                entry["directories"] += 1
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in excluded
                                  and not (path / d).is_symlink())
                if len(path.relative_to(root).parts) >= self.depth:
                    dirs[:] = []
                for name in files:
                    files_seen += 1
                    if files_seen > MAX_FILES:
                        entry["status"] = "partial: scan budget reached"
                        break
                    if not name.lower().endswith(".appimage"):
                        continue
                    item = path / name
                    try:
                        info = item.lstat()
                        if stat.S_ISREG(info.st_mode) and clean(str(item)):
                            candidates.append({"path": str(item), "size_bytes": info.st_size,
                                               "executable_bit": bool(info.st_mode & 0o111),
                                               "classification": "filename_candidate"})
                    except OSError:
                        entry["errors"] += 1
                if files_seen >= MAX_FILES:
                    entry["status"] = "partial: scan budget reached"
                    break
            if entry["errors"] and entry["status"] == "ok":
                entry["status"] = "partial: inaccessible paths"
        self.status["appimage_scan"] = ("not_requested: no default roots available" if not scans
                                        else "ok" if all(x["status"] == "ok" for x in scans) else "partial")
        return sorted(candidates, key=lambda c: c["path"]), scans

    def collect(self):
        packages, other_states, incomplete = self.packages()
        arches = self.architectures()
        unresolved = self.marks(packages, arches["native"])
        repositories = self.repositories()
        optional = self.optional_packages()
        images, scans = self.appimages()
        rows = sorted(packages.values(), key=lambda row: row["id"])
        reasons = collections.Counter(row["install_reason"] for row in rows)
        if incomplete:
            self.findings.append({"code": "DPKG_INCOMPLETE_STATES", "count": len(incomplete)})
        errors = sum(row["error_flag"] != "ok" for row in rows)
        if errors:
            self.findings.append({"code": "DPKG_ERROR_FLAGS", "count": errors})
        if any(r["trusted_override"] is True for r in repositories):
            self.findings.append({"code": "APT_TRUST_OVERRIDE_REVIEW"})
        return {
            "metadata": {"module": "package-discovery", "version": self.version, "schema_version": 1,
                         "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                         "mode": "read-only"},
            "summary": {
                "installed_packages": len(rows), "manual_packages": reasons["manual"],
                "automatic_packages": reasons["automatic"], "unknown_install_reason": reasons["unknown"],
                "held_packages": sum(row["held"] is True for row in rows),
                "unknown_hold_status": sum(row["held"] is None for row in rows),
                "essential_packages": sum(row["essential"] for row in rows),
                "recorded_installed_size_kib": sum(row["installed_size_kib"] or 0 for row in rows),
                "incomplete_dpkg_records": len(incomplete), "apt_source_records": len(repositories),
                "enabled_source_records": sum(r["enabled"] is True for r in repositories),
                "snap_candidates": len(optional["snap"]["sequence_candidates"]),
                "flatpak_candidates": len(optional["flatpak"]["directory_candidates"]),
                "appimage_candidates": len(images),
                "partial_collection": any(v != "ok" and not v.startswith("not_requested:") for v in self.status.values()),
            },
            "architectures": arches, "packages": rows, "other_dpkg_states": other_states,
            "incomplete_dpkg_records": incomplete, "unresolved_apt_marks": unresolved,
            "apt_sources": repositories, "optional_packages": optional, "appimage_candidates": images,
            "scan_roots": scans, "collection_status": self.status, "findings": self.findings,
            "limitations": [
                "Package identity is name plus architecture; versions are installed snapshots.",
                "APT marks are local evidence; ambiguous and unavailable marks are unknown.",
                "Repository scheme/host and selected fields only; URI paths, userinfo, query strings and keys omitted.",
                "APT source records reflect conventional files, not effective custom APT configuration or network reachability.",
                "Snap, Flatpak and AppImage entries are candidates only; no application or daemon is started.",
                "Installed size is declared metadata, not actual disk consumption.",
                "No upgrades, dependency resolution, remote repository checks or install manifest generated.",
                "No package availability, dependency consistency or reconstruction guarantee.",
                "Private report; identifiers and paths can still be sensitive.",
            ],
        }

def write_reports(report, out):
    def formatted(value):
        return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)
    (out / "package.json").write_text(formatted(report) + "\n", encoding="utf-8")
    lines = ["╔════════════════════════════════════════════════════════════╗",
             "  AKWI v" + report["metadata"]["version"] + " — PACKAGE DISCOVERY",
             "╚════════════════════════════════════════════════════════════╝",
             "Private metadata inventory | No package changes"]
    for key, value in report.items():
        lines.extend(["", "══ " + key.replace("_", " ").upper() + " ══", formatted(value)])
    (out / "package.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

def main():
    out, version, akwi_root = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
    depth, timeout = map(int, sys.argv[4:6])
    try:
        write_reports(Collector(version, akwi_root, sys.argv[6:], depth, timeout).collect(), out)
    except InventoryError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
PYTHON

print_section "02. VALIDATE PACKAGE INVENTORY"
jq -e '
    .metadata.module == "package-discovery" and .metadata.schema_version == 1 and
    (.packages | type == "array") and (.apt_sources | type == "array") and
    (.collection_status | type == "object") and
    (.summary.installed_packages == (.packages | length)) and
    (.summary.installed_packages > 0) and
    (.summary.installed_packages == (.summary.manual_packages + .summary.automatic_packages + .summary.unknown_install_reason))
' "$TEMP_DIR/package.json" >/dev/null
log_success "JSON structure validated"

print_section "03. GENERATE AND VERIFY CHECKSUMS"
(
    cd "$TEMP_DIR"
    sha256sum package.json package.txt > SHA256SUMS
    sha256sum --strict -c SHA256SUMS
)
print_section "04. FINALIZE PRIVATE REPORTS"
chmod 600 -- "$TEMP_DIR/"*
for report in package.json package.txt SHA256SUMS; do
    mv -T -- "$TEMP_DIR/$report" "$OUTPUT_DIR/$report"
done
print_section "05. PACKAGE SUMMARY"
jq '.summary, .collection_status, .findings' "$OUTPUT_DIR/package.json"
print_section "06. REPORT LOCATION AND PERMISSIONS"
stat -c '%A %a %n' "$OUTPUT_DIR" "$OUTPUT_DIR/package.json" "$OUTPUT_DIR/package.txt" "$OUTPUT_DIR/SHA256SUMS"
log_success "Package inventory saved; no package or service changes"
print_header "PACKAGE DISCOVERY COMPLETED"
