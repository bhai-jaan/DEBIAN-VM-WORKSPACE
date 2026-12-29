#!/usr/bin/env bash
# AKWI v0.3.0 — SERVICE DISCOVERY ENGINE
# Read-only local systemd metadata; never start, stop, reload or enable units.
set -Eeuo pipefail
umask 077

usage() {
    cat <<'HELP'
Usage: bash scripts/service-discovery.sh [options]
  --system-only      Skip current-user systemd manager.
  --timeout N        Per-command timeout (1–60 seconds; default: 15).
  --max-details N    Maximum loaded units detailed per scope (0–1000;
                     default: 500; 0 disables property queries).
  --help             Show this help.
No sudo, remote connections, unit contents, environment values, logs,
job commands, service state changes or automatic access grants.
HELP
}
timeout=15
max_details=500
system_only=0
while (($#)); do
    case "$1" in
        --system-only) system_only=1; shift ;;
        --timeout)
            if (($# < 2)) || [[ ! "$2" =~ ^([1-9]|[1-5][0-9]|60)$ ]]; then
                printf 'Invalid timeout (1–60)\n' >&2; exit 2
            fi
            timeout="$2"; shift 2 ;;
        --max-details)
            if (($# < 2)) || [[ ! "$2" =~ ^(0|[1-9][0-9]{0,2}|1000)$ ]]; then
                printf 'Invalid detail limit (0–1000)\n' >&2; exit 2
            fi
            max_details="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
    esac
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
print_header "AKWI v0.3.0 — SERVICE DISCOVERY"
validate_project
for path in "$AKWI_REPORT_DIR" "$AKWI_LOG_DIR" "$AKWI_BACKUP_DIR" "$AKWI_DISCOVERY_DIR"; do
    if [[ -L "$path" ]]; then log_error "Refusing symlink: $path"; exit 1; fi
done
initialize_directories
for tool in python3 jq sha256sum flock mktemp systemctl; do require_command "$tool"; done

OUTPUT_DIR="$AKWI_DISCOVERY_DIR/service"
LOCK="$AKWI_DISCOVERY_DIR/.service.lock"
if [[ -L "$OUTPUT_DIR" || -L "$LOCK" || ( -e "$LOCK" && ! -f "$LOCK" ) ]]; then
    log_error "Refusing unsafe output directory or lock"; exit 1
fi
mkdir -p -- "$OUTPUT_DIR"
chmod 700 -- "$OUTPUT_DIR"
exec 9>"$LOCK"
flock -n 9 || { log_error "Service discovery already running"; exit 1; }
TEMP_DIR="$(mktemp -d "$OUTPUT_DIR/.pending-XXXXXXXX")"
cleanup() {
    rm -f -- "$TEMP_DIR/service.json" "$TEMP_DIR/service.txt" "$TEMP_DIR/SHA256SUMS"
    rmdir -- "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

print_section "01. COLLECT SERVICE AND SCHEDULER METADATA"
python3 - "$TEMP_DIR" "$AKWI_VERSION" "$timeout" "$max_details" "$system_only" <<'PYTHON'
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

TYPES = ("service", "timer", "socket", "path")
UNIT = re.compile(r"(?:[A-Za-z0-9_.:@-]|\\x[0-9a-fA-F]{2}){1,255}\.[a-z]+\Z")
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}\Z")
SECRET = re.compile(r"(?i)(github_pat_|gh[pousr]_|(?:password|passwd|secret|token|api[_-]?key)=)")
DEPENDENCIES = ("Requires", "Wants", "After", "Before", "Triggers", "TriggeredBy")
PROPERTIES = ("Id", "Names", "LoadState", "ActiveState", "SubState", "UnitFileState",
              "Type", "Restart", "Result", "NRestarts", "Persistent",
              "NextElapseUSecRealtime", "LastTriggerUSec", *DEPENDENCIES)
BATCH = 40
MAX_ROWS = 20000
MAX_MARKERS = 10000

class InventoryError(Exception):
    pass

def unit_name(value):
    if not isinstance(value, str) or len(value) > 255 or not UNIT.fullmatch(value):
        return None
    if value.startswith("-") or SECRET.search(value):
        return None
    return value

def token(value):
    return value if isinstance(value, str) and TOKEN.fullmatch(value) and not SECRET.search(value) else None

def names(value):
    return sorted({x for s in value.split() if (x := unit_name(s))})

def timestamp(value):
    # Accept only standard systemd date/time strings or known null markers.
    if value in ("", "n/a", "0", "never", "infinity"):
        return None
    if re.fullmatch(r"(?:[A-Z][a-z]{2} )?\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?: [A-Za-z0-9+:/_-]{1,32})?", value):
        return value
    return None

def category(name):
    base = name.split(".", 1)[0].split("@", 1)[0]
    if base in ("docker", "containerd", "podman", "cri-o"):
        return "container_runtime"
    if base in ("mariadb", "mysql", "mysqld", "postgresql", "redis", "redis-server", "mongod", "mongodb"):
        return "database"
    if base in ("nginx", "apache2", "httpd", "caddy", "haproxy"):
        return "web_gateway"
    if base in ("ssh", "sshd", "xrdp", "tailscaled", "wg-quick", "openvpn", "openvpn-client", "openvpn-server"):
        return "remote_access"
    if base in ("NetworkManager", "systemd-networkd", "systemd-resolved", "networking", "nftables", "ufw", "firewalld"):
        return "network_security"
    if base in ("libvirtd", "virtqemud", "virtnetworkd", "virtstoraged", "virtlogd", "virtlockd"):
        return "virtualization"
    if base in ("cron", "crond", "atd", "anacron"):
        return "scheduler"
    if base in ("restic", "borg", "akwi-backup"):
        return "backup"
    return None

class Collector:
    def __init__(self, version, timeout, max_details, system_only,
                 system_root=Path("/"), uid=None):
        self.version = version
        self.timeout = timeout
        self.max_details = max_details
        self.system_only = system_only
        self.system_root = Path(system_root)
        self.uid = os.getuid() if uid is None else uid
        self.status = {}
        self.findings = []
        # Never inherit a caller-supplied remote bus or runtime directory.
        self.env = {**os.environ, "LC_ALL": "C", "SYSTEMD_COLORS": "0",
                    "SYSTEMD_URLIFY": "0", "SYSTEMD_PAGER": "cat"}
        for key in tuple(self.env):
            if (key.startswith("DBUS_") or key.startswith("SYSTEMD_")
                    and key not in ("SYSTEMD_COLORS", "SYSTEMD_URLIFY", "SYSTEMD_PAGER")
                    or key == "XDG_RUNTIME_DIR"):
                self.env.pop(key, None)

    def user_manager_available(self):
        # The private socket indicates a local manager already exists.
        # Never launch a user session or activate a missing manager.
        path = self.system_root / f"run/user/{self.uid}/systemd/private"
        try:
            return stat.S_ISSOCK(path.lstat().st_mode)
        except OSError:
            return False

    def run(self, scope, key, arguments):
        name = scope + "_" + key
        binary = shutil.which("systemctl")
        if not binary:
            self.status[name] = "unavailable"
            return None
        env = dict(self.env)
        if scope == "user":
            runtime = f"/run/user/{self.uid}"
            env["XDG_RUNTIME_DIR"] = runtime
            env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + runtime + "/bus"
        args = [binary, "--" + scope, "--no-pager", "--no-ask-password", *arguments]
        try:
            result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                                    encoding="utf-8", errors="replace", timeout=self.timeout,
                                    check=False, env=env)
        except subprocess.TimeoutExpired:
            self.status[name] = "timeout"
            return None
        except OSError:
            self.status[name] = "failed: execution error"
            return None
        if result.returncode:
            self.status[name] = f"failed: exit {result.returncode}"
            return None
        self.status[name] = "ok"
        return result.stdout

    def parse_units(self, scope, raw):
        units = {}
        bad = 0
        for line in (raw or "").splitlines():
            fields = line.split()
            if fields and fields[0] in ("●", "*"):
                fields = fields[1:]
            if not fields:
                continue
            if len(units) >= MAX_ROWS:
                bad += 1
                break
            if len(fields) < 4 or not unit_name(fields[0]) or not all(token(s) for s in fields[1:4]):
                bad += 1
                continue
            name, load, active, sub = fields[:4]
            kind = name.rsplit(".", 1)[-1]
            if kind not in TYPES:
                bad += 1
                continue
            units[name] = {"name": name, "scope": scope, "kind": kind,
                           "load": load, "active": active, "sub": sub,
                           "unit_file_state": None, "preset": None,
                           "template": name.endswith("@." + kind),
                           "alias": False, "runtime_observed": True,
                           "details_status": "not_checked", "details": None,
                           "category_hint": category(name)}
        if bad:
            self.status[scope + "_units"] = "partial: invalid or bounded rows"
        return units

    def merge_files(self, scope, raw, units):
        bad = 0
        count = 0
        for line in (raw or "").splitlines():
            fields = line.split()
            if not fields:
                continue
            count += 1
            if count > MAX_ROWS:
                bad += 1
                break
            if len(fields) < 2 or not unit_name(fields[0]) or not token(fields[1]):
                bad += 1
                continue
            name, state = fields[:2]
            kind = name.rsplit(".", 1)[-1]
            if kind not in TYPES:
                bad += 1
                continue
            entry = units.setdefault(name, {"name": name, "scope": scope, "kind": kind,
                         "load": None, "active": None, "sub": None,
                         "template": name.endswith("@." + kind),
                         "runtime_observed": False, "details_status": "not_checked",
                         "details": None, "category_hint": category(name)})
            entry["unit_file_state"] = state
            entry["preset"] = token(fields[2]) if len(fields) > 2 else None
            entry["alias"] = state == "alias"
        if bad:
            self.status[scope + "_unit_files"] = "partial: invalid or bounded rows"

    def parse_details(self, scope, raw, expected, units):
        # Match blocks by Id, not output order. Ignore every unapproved property.
        blocks = []
        block = {}
        for line in [*(raw or "").splitlines(), ""]:
            if not line:
                if block:
                    blocks.append(block)
                    block = {}
                continue
            key, sep, value = line.partition("=")
            if sep and key in PROPERTIES:
                block[key] = value
        seen = set()
        expected = set(expected)
        for data in blocks:
            ident = unit_name(data.get("Id"))
            if ident not in expected or ident in seen:
                continue
            seen.add(ident)
            row = units[ident]
            # Runtime list is the primary snapshot. Expose differences, not overwrite.
            changed = any(data.get(prop) and data[prop] != row[key] for prop, key in
                          (("LoadState", "load"), ("ActiveState", "active"), ("SubState", "sub")))
            detail = {
                "names": names(data.get("Names", "")),
                "dependencies": {key: names(data[key]) if key in data else None
                                 for key in DEPENDENCIES},
                "state_changed_during_collection": changed,
            }
            if row["unit_file_state"] is None:
                row["unit_file_state"] = token(data.get("UnitFileState"))
                row["alias"] = row["unit_file_state"] == "alias"
            if row["kind"] == "service":
                count = data.get("NRestarts", "")
                detail.update({
                    "type": token(data.get("Type")), "restart_policy": token(data.get("Restart")),
                    "result": token(data.get("Result")),
                    "restart_count": int(count) if count.isascii() and count.isdigit() and len(count) <= 12 else None,
                })
            elif row["kind"] == "timer":
                persistent = data.get("Persistent")
                detail.update({
                    "persistent": True if persistent == "yes" else False if persistent == "no" else None,
                    "next_realtime": timestamp(data.get("NextElapseUSecRealtime", "")),
                    "last_trigger": timestamp(data.get("LastTriggerUSec", "")),
                })
            row["details"] = detail
            row["details_status"] = "ok"
        for ident in expected - seen:
            units[ident]["details_status"] = "unavailable"
        return seen == expected

    def scope_inventory(self, scope):
        raw_units = self.run(scope, "units", ["list-units", "--all", "--type=" + ",".join(TYPES),
                                             "--plain", "--no-legend", "--full"])
        raw_files = self.run(scope, "unit_files", ["list-unit-files", "--type=" + ",".join(TYPES),
                                                 "--no-legend", "--full"])
        if scope == "system" and raw_units is None and raw_files is None:
            raise InventoryError("System unit queries failed; previous reports retained")
        units = self.parse_units(scope, raw_units)
        self.merge_files(scope, raw_files, units)
        if scope == "system" and not units:
            raise InventoryError("No valid system unit metadata; previous reports retained")
        # Query only units already observed as loaded, never arbitrary unit names.
        eligible = sorted((n for n, u in units.items()
                           if u["runtime_observed"] and u["load"] == "loaded" and not u["alias"]
                           and not u["template"]),
                          key=lambda n: (units[n]["kind"] != "timer",
                                         units[n]["active"] not in ("active", "failed"), n))
        if not self.max_details:
            self.status[scope + "_details"] = "not_requested: disabled"
        else:
            limit = min(len(eligible), self.max_details)
            complete = limit == len(eligible)
            for start in range(0, limit, BATCH):
                batch = eligible[start:min(start + BATCH, limit)]
                key = "detail_batch_" + str(start // BATCH + 1)
                raw = self.run(scope, key, ["show", "--all", "--property=" + ",".join(PROPERTIES),
                                           "--", *batch])
                if raw is None:
                    for ident in batch:
                        units[ident]["details_status"] = "unavailable"
                    complete = False
                    # Bound repeated failures or timeout cost.
                    break
                if not self.parse_details(scope, raw, batch, units):
                    self.status[scope + "_" + key] = "partial: missing or changed unit IDs"
                    complete = False
            self.status[scope + "_details"] = "ok" if complete else "partial: bounded or unavailable details"
        rows = sorted(units.values(), key=lambda u: u["name"])
        changes = sum(bool(u["details"] and u["details"]["state_changed_during_collection"]) for u in rows)
        if changes:
            if self.status[scope + "_details"] == "ok":
                self.status[scope + "_details"] = "partial: unit state changed"
            self.findings.append({"code": "UNIT_STATE_CHANGED", "scope": scope, "count": changes})
        return rows

    def scheduler_markers(self):
        # Only stat/scandir. Never read crontabs, job bodies or command strings.
        locations = [
            ("/etc/crontab", "file"), ("/etc/anacrontab", "file"),
            ("/etc/cron.d", "directory"), ("/etc/cron.hourly", "directory"),
            ("/etc/cron.daily", "directory"), ("/etc/cron.weekly", "directory"),
            ("/etc/cron.monthly", "directory"), ("/var/spool/cron/crontabs", "directory"),
            ("/var/spool/cron/atjobs", "directory"), ("/var/spool/at", "directory"),
        ]
        result = []
        issues = False
        for label, kind in locations:
            path = self.system_root / label.lstrip("/")
            row = {"path": label, "kind": kind, "status": "absent",
                   "regular_file_markers": None, "symlink_markers": None}
            try:
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode):
                    row["status"] = "skipped: symlink"
                    issues = True
                elif kind == "file" and stat.S_ISREG(info.st_mode):
                    row["status"] = "present"
                elif kind == "directory" and stat.S_ISDIR(info.st_mode):
                    regular = links = 0
                    bounded = False
                    with os.scandir(path) as entries:
                        for index, entry in enumerate(entries):
                            if index >= MAX_MARKERS:
                                bounded = True
                                break
                            if entry.is_symlink():
                                links += 1
                            elif entry.is_file(follow_symlinks=False):
                                regular += 1
                    row.update(status="partial: bounded" if bounded else "present",
                               regular_file_markers=regular, symlink_markers=links)
                    issues |= bounded
                else:
                    row["status"] = "unexpected_type"
                    issues = True
            except FileNotFoundError:
                pass
            except PermissionError:
                row["status"] = "unavailable: permission denied"
                issues = True
            except OSError:
                row["status"] = "unavailable"
                issues = True
            result.append(row)
        self.status["scheduler_markers"] = "partial: inaccessible or bounded paths" if issues else "ok"
        return result

    @staticmethod
    def summarize(rows):
        real = [u for u in rows if not u["alias"] and not u["template"]]
        services = [u for u in real if u["kind"] == "service"]
        return {
            "unit_records": len(rows), "service_records": sum(u["kind"] == "service" for u in rows),
            "timer_records": sum(u["kind"] == "timer" for u in rows),
            "socket_records": sum(u["kind"] == "socket" for u in rows),
            "path_records": sum(u["kind"] == "path" for u in rows),
            "running_services": sum(u["active"] == "active" and u["sub"] == "running" for u in services),
            "active_services": sum(u["active"] == "active" for u in services),
            "inactive_services": sum(u["active"] == "inactive" for u in services),
            "failed_services": sum(u["active"] == "failed" for u in services),
            "unknown_service_runtime_state": sum(u["active"] is None for u in services),
            "enabled_units": sum(u["unit_file_state"] in ("enabled", "enabled-runtime") for u in real),
            "disabled_units": sum(u["unit_file_state"] == "disabled" for u in real),
            "masked_units": sum(u["unit_file_state"] in ("masked", "masked-runtime") for u in real),
            "alias_records": sum(u["alias"] for u in rows),
            "template_records": sum(u["template"] for u in rows),
            "active_timers": sum(u["kind"] == "timer" and u["active"] == "active" for u in real),
            "details_collected": sum(u["details_status"] == "ok" for u in rows),
        }

    def collect(self):
        system = self.scope_inventory("system")
        if self.system_only:
            user = []
            self.status["user_manager"] = "not_requested: system-only"
        elif not self.user_manager_available():
            user = []
            self.status["user_manager"] = "not_requested: no existing local user manager socket"
        else:
            self.status["user_manager"] = "ok"
            user = self.scope_inventory("user")
        markers = self.scheduler_markers()
        all_rows = system + user
        failed = [{"name": u["name"], "scope": u["scope"], "kind": u["kind"]}
                  for u in all_rows if u["active"] == "failed" and not u["alias"] and not u["template"]]
        if failed:
            self.findings.append({"code": "FAILED_UNITS_REVIEW", "count": len(failed)})
        unavailable_markers = sum(r["status"].startswith("unavailable") for r in markers)
        if unavailable_markers:
            self.findings.append({"code": "SCHEDULER_VISIBILITY_LIMITED", "count": unavailable_markers})
        infrastructure = [{"name": u["name"], "scope": u["scope"], "category_hint": u["category_hint"],
                           "active": u["active"], "unit_file_state": u["unit_file_state"]}
                          for u in all_rows if u["category_hint"] and u["kind"] == "service"
                          and not u["alias"] and not u["template"]]
        return {
            "metadata": {"module": "service-discovery", "version": self.version, "schema_version": 1,
                         "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                         "mode": "read-only", "max_details_per_scope": self.max_details,
                         "current_user_uid": self.uid},
            "summary": {"system": self.summarize(system), "user": self.summarize(user),
                        "user_manager_observed": self.status["user_manager"] == "ok",
                        "infrastructure_service_candidates": len(infrastructure),
                        "scheduler_marker_locations": len(markers),
                        "partial_collection": any(v != "ok" and not v.startswith("not_requested:")
                                                  for v in self.status.values())},
            "system_units": system, "user_units": user,
            "failed_units": failed, "infrastructure_services": infrastructure,
            "scheduler_markers": markers, "collection_status": self.status, "findings": self.findings,
            "limitations": [
                "Counts are unit records, not unique processes or application instances.",
                "Runtime state is a point-in-time observation; file-only state is unknown, not inactive.",
                "Alias and template records excluded from running/active/enablement counts.",
                "Current-user scope only when an existing local manager socket is present; no other users queried.",
                "Property queries are bounded and only target already observed loaded units.",
                "Dependency names describe systemd relationships, not application readiness; no recursive traversal.",
                "Timer timestamps are manager-reported realtime values; monotonic-only timers may have no timestamp.",
                "Cron/anacron/at markers are path metadata, not job counts or command/schedule contents.",
                "Unit descriptions, command lines, environment, credentials, file contents and logs are not saved.",
                "Infrastructure categories are name-based hints; no service health or authorization is inferred.",
                "Private report; unit names may contain sensitive instance identifiers. Review before exporting.",
            ],
        }

def write_reports(report, out):
    def formatted(value):
        return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)
    (out / "service.json").write_text(formatted(report) + "\n", encoding="utf-8")
    lines = ["╔════════════════════════════════════════════════════════════╗",
             "  AKWI v" + report["metadata"]["version"] + " — SERVICE DISCOVERY",
             "╚════════════════════════════════════════════════════════════╝",
             "Private service metadata | No service changes"]
    for key, value in report.items():
        lines.extend(["", "══ " + key.replace("_", " ").upper() + " ══", formatted(value)])
    (out / "service.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

def main():
    out, version = Path(sys.argv[1]), sys.argv[2]
    timeout, max_details, system_only = map(int, sys.argv[3:6])
    try:
        report = Collector(version, timeout, max_details, bool(system_only)).collect()
        write_reports(report, out)
    except InventoryError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
PYTHON

print_section "02. VALIDATE SERVICE INVENTORY"
jq -e '
    .metadata.module == "service-discovery" and .metadata.schema_version == 1 and
    (.system_units | type == "array") and (.user_units | type == "array") and
    (.collection_status | type == "object") and
    (.summary.system.unit_records == (.system_units | length)) and
    (.summary.user.unit_records == (.user_units | length))
' "$TEMP_DIR/service.json" >/dev/null
log_success "JSON structure validated"

print_section "03. GENERATE AND VERIFY CHECKSUMS"
(
    cd "$TEMP_DIR"
    sha256sum service.json service.txt > SHA256SUMS
    sha256sum --strict -c SHA256SUMS
)
print_section "04. FINALIZE PRIVATE REPORTS"
chmod 600 -- "$TEMP_DIR/"*
for report in service.json service.txt SHA256SUMS; do
    mv -T -- "$TEMP_DIR/$report" "$OUTPUT_DIR/$report"
done
print_section "05. SERVICE SUMMARY"
jq '.summary, .collection_status, .findings' "$OUTPUT_DIR/service.json"
print_section "06. REPORT LOCATION AND PERMISSIONS"
stat -c '%A %a %n' "$OUTPUT_DIR" "$OUTPUT_DIR/service.json" "$OUTPUT_DIR/service.txt" "$OUTPUT_DIR/SHA256SUMS"
log_success "Service inventory saved; no service or scheduler changes"
print_header "SERVICE DISCOVERY COMPLETED"
