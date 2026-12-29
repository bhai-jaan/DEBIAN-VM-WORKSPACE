#!/usr/bin/env bash
# AKWI v0.3.0 — USER DISCOVERY ENGINE
# Read-only local account and permission metadata. No authentication or changes.
set -Eeuo pipefail
umask 077

usage() {
    cat <<'HELP'
Usage: bash scripts/user-discovery.sh [options]
  --max-homes N   Inspect up to N root/regular-UID home directories
                  (0–1000; default: 200; 0 disables home inspection).
  --timeout N     Total Python collection timeout (1–120 seconds; default: 30).
  --help          Display this help.
Local passwd/group records, login UID policy, privilege group hints, home
and SSH metadata, and Docker/KVM/libvirt access metadata only.
No NSS/LDAP enumeration, shadow files, password hashes, sudo policy contents,
SSH key contents, authentication, network connections or account changes.
HELP
}
max_homes=200
timeout_seconds=30
while (($#)); do
    case "$1" in
        --max-homes)
            if (($# < 2)) || [[ ! "$2" =~ ^(0|[1-9][0-9]{0,2}|1000)$ ]]; then
                printf 'Invalid home limit (0–1000)\n' >&2; exit 2
            fi
            max_homes="$2"; shift 2 ;;
        --timeout)
            if (($# < 2)) || [[ ! "$2" =~ ^([1-9]|[1-9][0-9]|1[01][0-9]|120)$ ]]; then
                printf 'Invalid timeout (1–120)\n' >&2; exit 2
            fi
            timeout_seconds="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
    esac
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
print_header "AKWI v0.3.0 — USER DISCOVERY"
validate_project
for path in "$AKWI_REPORT_DIR" "$AKWI_LOG_DIR" "$AKWI_BACKUP_DIR" "$AKWI_DISCOVERY_DIR"; do
    if [[ -L "$path" ]]; then log_error "Refusing symlink: $path"; exit 1; fi
done
initialize_directories
for tool in python3 jq sha256sum flock mktemp timeout; do require_command "$tool"; done

OUTPUT_DIR="$AKWI_DISCOVERY_DIR/user"
LOCK="$AKWI_DISCOVERY_DIR/.user.lock"
if [[ -L "$OUTPUT_DIR" || -L "$LOCK" || ( -e "$LOCK" && ! -f "$LOCK" ) ]]; then
    log_error "Refusing unsafe output directory or lock"; exit 1
fi
mkdir -p -- "$OUTPUT_DIR"
chmod 700 -- "$OUTPUT_DIR"
exec 9>"$LOCK"
flock -n 9 || { log_error "User discovery already running"; exit 1; }
TEMP_DIR="$(mktemp -d "$OUTPUT_DIR/.pending-XXXXXXXX")"
cleanup() {
    rm -f -- "$TEMP_DIR/user.json" "$TEMP_DIR/user.txt" "$TEMP_DIR/SHA256SUMS"
    rmdir -- "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

print_section "01. COLLECT LOCAL USER AND PERMISSION METADATA"
if ! timeout --kill-after=5s "${timeout_seconds}s" python3 - "$TEMP_DIR" "$AKWI_VERSION" "$max_homes" <<'PYTHON'
import collections
import datetime
import json
import os
import re
import stat
import sys
from pathlib import Path, PurePosixPath

MAX_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 50000
MAX_ID = 4294967294
NAME = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.@-]{0,126}\$?\Z")
SECRET = re.compile(r"(?i)(github_pat_|gh[pousr]_|(?:password|passwd|secret|token|api[_-]?key)=|://)")
POLICY_KEYS = ("UID_MIN", "UID_MAX", "SYS_UID_MIN", "SYS_UID_MAX",
               "GID_MIN", "GID_MAX", "SYS_GID_MIN", "SYS_GID_MAX")
PRIVILEGE_GROUPS = {
    "sudo": "administrative_group_hint", "wheel": "administrative_group_hint",
    "admin": "administrative_group_hint", "root": "root_group_hint",
    "docker": "container_control_hint", "lxd": "container_control_hint",
    "incus": "container_control_hint", "libvirt": "virtualization_control_hint",
    "libvirt-qemu": "virtualization_service_hint", "kvm": "virtualization_device_hint",
    "disk": "raw_storage_hint", "shadow": "credential_store_group_hint",
    "adm": "log_reading_hint", "systemd-journal": "log_reading_hint",
    "staff": "local_software_write_hint", "netdev": "network_management_hint",
    "wireshark": "packet_capture_hint",
}

class InventoryError(Exception):
    pass

def clean(value):
    if not isinstance(value, str) or not value or len(value) > 4096:
        return None
    if any(ord(c) < 32 or ord(c) == 127 for c in value) or SECRET.search(value):
        return None
    return value

def name_value(value):
    return value if clean(value) and NAME.fullmatch(value) and value not in (".", "..") else None

def id_value(value):
    if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 10:
        parsed = int(value)
        if 0 <= parsed <= MAX_ID:
            return parsed
    return None

def absolute_path(value):
    value = clean(value)
    if value and value.startswith("/") and ".." not in PurePosixPath(value).parts:
        return "/" + "/".join(part for part in PurePosixPath(value).parts if part not in ("/", "//"))
    return None

def file_kind(mode):
    for label, check in (("directory", stat.S_ISDIR), ("regular", stat.S_ISREG),
                         ("symlink", stat.S_ISLNK), ("socket", stat.S_ISSOCK),
                         ("character_device", stat.S_ISCHR), ("block_device", stat.S_ISBLK),
                         ("fifo", stat.S_ISFIFO)):
        if check(mode):
            return label
    return "other"

class Collector:
    def __init__(self, version, max_homes, system_root=Path("/"), process_identity=None):
        self.version = version
        self.max_homes = max_homes
        self.root = Path(system_root)
        self.status = {}
        self.findings = []
        self.identity = process_identity if process_identity is not None else {
            "real_uid": os.getuid(), "effective_uid": os.geteuid(),
            "real_gid": os.getgid(), "effective_gid": os.getegid(),
            "supplementary_gids": sorted(set(os.getgroups())),
        }

    def open_parent(self, label):
        # Descriptor-relative traversal refuses symlink ancestors, including homes.
        # O_PATH does not open a device or read directory contents.
        if not hasattr(os, "O_PATH"):
            raise InventoryError("Linux O_PATH support required")
        parts = PurePosixPath(label).parts
        if not label.startswith("/") or ".." in parts or len(parts) < 2:
            raise InventoryError("Unsafe metadata path")
        flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(self.root, flags)
        try:
            for part in parts[1:-1]:
                new = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = new
            return fd, parts[-1]
        except BaseException:
            os.close(fd)
            raise

    def read_allowed(self, label):
        # Only these four non-secret policy/inventory files may be read.
        if label not in ("/etc/passwd", "/etc/group", "/etc/login.defs", "/etc/shells"):
            raise InventoryError("Unapproved content read")
        parent, basename = self.open_parent(label)
        try:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            # O_PATH first guarantees a regular file; open the same inode through
            # its descriptor rather than following a replacement path.
            probe = os.open(basename, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            try:
                if not stat.S_ISREG(os.fstat(probe).st_mode):
                    raise InventoryError("Non-regular inventory input")
                # /proc/self/fd refers to the already validated local inode.
                fd = os.open(f"/proc/self/fd/{probe}", flags & ~os.O_NOFOLLOW)
                with os.fdopen(fd, "rb") as handle:
                    raw = handle.read(MAX_BYTES + 1)
                if len(raw) > MAX_BYTES:
                    raise InventoryError("Inventory file exceeds size limit")
                return raw.decode("utf-8")
            finally:
                os.close(probe)
        finally:
            os.close(parent)

    def load(self, key, label, required=False):
        try:
            data = self.read_allowed(label)
            self.status[key] = "ok"
            return data
        except (OSError, UnicodeError, InventoryError):
            self.status[key] = "unavailable: unreadable or unsafe input"
            if required:
                raise InventoryError("Required " + key + " unavailable; previous reports retained") from None
            return None

    def metadata(self, label):
        row = {"path": label, "status": "unknown", "type": None, "mode": None,
               "uid": None, "gid": None}
        try:
            parent, basename = self.open_parent(label)
            try:
                info = os.stat(basename, dir_fd=parent, follow_symlinks=False)
            finally:
                os.close(parent)
            kind = file_kind(info.st_mode)
            row.update(status="symlink_not_followed" if kind == "symlink" else "present",
                       type=kind, mode=f"{stat.S_IMODE(info.st_mode):04o}",
                       uid=info.st_uid, gid=info.st_gid)
        except FileNotFoundError:
            row["status"] = "absent"
        except PermissionError:
            row["status"] = "unavailable: permission denied"
        except (OSError, InventoryError):
            row["status"] = "unavailable: unsafe or inaccessible path"
        return row

    def uid_policy(self):
        raw = self.load("login_defs", "/etc/login.defs")
        values = {}
        invalid = False
        for line in (raw or "").splitlines():
            fields = line.split("#", 1)[0].split()
            if fields and fields[0] in POLICY_KEYS:
                value = id_value(fields[1]) if len(fields) == 2 else None
                if value is None or fields[0] in values:
                    invalid = True
                else:
                    values[fields[0]] = value
        ranges = {}
        for prefix in ("UID", "SYS_UID", "GID", "SYS_GID"):
            lower, upper = values.get(prefix + "_MIN"), values.get(prefix + "_MAX")
            if lower is not None and upper is not None and 0 < lower <= upper < MAX_ID:
                ranges[prefix.lower()] = {"min": lower, "max": upper}
            else:
                ranges[prefix.lower()] = None
        if raw is not None and (invalid or ranges["uid"] is None):
            self.status["login_defs"] = "partial: missing or invalid policy"
        return {"configured_values": values, "ranges": ranges,
                "classification_policy": "configured_uid_ranges_only"}

    def shells(self):
        raw = self.load("shells_file", "/etc/shells")
        if raw is None:
            return None
        return sorted({p for line in raw.splitlines() if (p := absolute_path(line.split("#", 1)[0].strip()))})

    def accounts(self, policy, listed_shells):
        raw = self.load("local_passwd", "/etc/passwd", required=True)
        result = []
        bad = 0
        for line in raw.splitlines():
            if not line.strip() or line.startswith("#"):
                continue
            fields = line.split(":")
            if len(fields) != 7 or len(result) >= MAX_RECORDS:
                bad += 1
                continue
            # Never persist fields 1 (password placeholder) or 4 (GECOS).
            name, uid, gid = name_value(fields[0]), id_value(fields[2]), id_value(fields[3])
            if name is None or uid is None or gid is None:
                bad += 1
                continue
            home, shell = absolute_path(fields[5]), absolute_path(fields[6])
            classification = "uid_zero" if uid == 0 else "other_uid"
            if uid == 65534:
                classification = "nobody_uid"
            elif uid != 0:
                for kind in ("uid", "sys_uid"):
                    bounds = policy["ranges"][kind]
                    if bounds and bounds["min"] <= uid <= bounds["max"]:
                        classification = "regular_uid_range" if kind == "uid" else "system_uid_range"
                        break
                if policy["ranges"]["uid"] is None and classification == "other_uid":
                    classification = "unknown_uid_range"
            shell_kind = ("unknown" if shell is None and fields[6]
                          else "default_shell_unspecified" if not fields[6]
                          else "non_login_shell_hint" if PurePosixPath(shell).name in ("nologin", "false")
                          else "listed_shell" if listed_shells is not None and shell in listed_shells
                          else "other_shell")
            result.append({"name": name, "uid": uid, "primary_gid": gid, "home": home,
                           "shell": shell, "shell_classification": shell_kind,
                           "account_classification": classification,
                           "primary_groups": [], "explicit_group_memberships": [],
                           "privilege_hints": [], "home_inspection": {"status": "not_requested"}})
        if bad:
            self.status["local_passwd"] = "partial: malformed or bounded rows"
            self.findings.append({"code": "PASSWD_ROWS_REVIEW", "count": bad})
        if not result:
            raise InventoryError("No valid local accounts; previous reports retained")
        return result

    def groups(self, account_names):
        raw = self.load("local_group", "/etc/group", required=True)
        groups = []
        bad = 0
        for line in raw.splitlines():
            if not line.strip() or line.startswith("#"):
                continue
            fields = line.split(":")
            if len(fields) != 4 or len(groups) >= MAX_RECORDS:
                bad += 1
                continue
            # Never persist the group password field.
            name, gid = name_value(fields[0]), id_value(fields[2])
            if name is None or gid is None:
                bad += 1
                continue
            members = set()
            for value in fields[3].split(","):
                if not value:
                    continue
                member = name_value(value)
                if member is None:
                    bad += 1
                else:
                    members.add(member)
            groups.append({"name": name, "gid": gid, "explicit_members": sorted(members),
                           "members_not_in_local_passwd": sorted(members - account_names),
                           "privilege_hint": PRIVILEGE_GROUPS.get(name)})
        if bad:
            self.status["local_group"] = "partial: malformed or bounded rows"
            self.findings.append({"code": "GROUP_ROWS_REVIEW", "count": bad})
        if not groups:
            raise InventoryError("No valid local groups; previous reports retained")
        return groups

    def relate(self, accounts, groups):
        by_gid = collections.defaultdict(list)
        explicit = collections.defaultdict(list)
        for group in groups:
            by_gid[group["gid"]].append(group)
            for member in group["explicit_members"]:
                explicit[member].append(group)
        missing_primary = 0
        for account in accounts:
            primary = by_gid[account["primary_gid"]]
            supplement = explicit[account["name"]]
            account["primary_groups"] = sorted({g["name"] for g in primary})
            account["explicit_group_memberships"] = sorted({g["name"] for g in supplement})
            hints = {g["privilege_hint"] for g in primary + supplement if g["privilege_hint"]}
            if account["uid"] == 0:
                hints.add("uid_zero")
            account["privilege_hints"] = sorted(hints)
            missing_primary += not primary
        for key, rows, field in (("DUPLICATE_UID", accounts, "uid"),
                                  ("DUPLICATE_ACCOUNT_NAME", accounts, "name"),
                                  ("DUPLICATE_GID", groups, "gid"),
                                  ("DUPLICATE_GROUP_NAME", groups, "name")):
            repeats = sum(count > 1 for count in collections.Counter(r[field] for r in rows).values())
            if repeats:
                self.findings.append({"code": key, "count": repeats})
        if missing_primary:
            self.findings.append({"code": "PRIMARY_GROUP_NOT_IN_LOCAL_FILES", "count": missing_primary})
        non_root_uid_zero = sum(a["uid"] == 0 and a["name"] != "root" for a in accounts)
        if non_root_uid_zero:
            self.findings.append({"code": "ADDITIONAL_UID_ZERO_ACCOUNTS_REVIEW", "count": non_root_uid_zero})
        return by_gid

    def homes(self, accounts):
        # Only conventional /home descendants or /root, and only UID zero,
        # configured regular UID-range accounts, or the current real UID.
        candidates = [a for a in accounts if a["uid"] == 0 or
                      a["uid"] == self.identity["real_uid"] or a["account_classification"] == "regular_uid_range"]
        candidates.sort(key=lambda a: (a["uid"] != self.identity["real_uid"], a["uid"], a["name"]))
        if not self.max_homes:
            self.status["home_metadata"] = "not_requested: disabled"
            return
        partial = False
        permission_review = 0
        checked = 0
        for account in candidates:
            home = account["home"]
            if not home or not (home == "/root" or home.startswith("/home/")):
                account["home_inspection"] = {"status": "skipped: non-conventional home"}
                continue
            if checked >= self.max_homes:
                account["home_inspection"] = {"status": "skipped: limit reached"}
                partial = True
                continue
            checked += 1
            meta = self.metadata(home)
            result = {"status": meta["status"], "home_directory": meta, "ssh_directory": None,
                      "authorized_keys": [], "permission_review": []}
            account["home_inspection"] = result
            if meta["status"] != "present" or meta["type"] != "directory":
                partial |= meta["status"].startswith("unavailable") or meta["status"] == "symlink_not_followed"
                continue
            if meta["uid"] != account["uid"]:
                result["permission_review"].append("home_owner_differs")
            if int(meta["mode"], 8) & 0o022:
                result["permission_review"].append("home_group_or_other_writable")
            ssh = self.metadata(home + "/.ssh")
            result["ssh_directory"] = ssh
            partial |= ssh["status"].startswith("unavailable") or ssh["status"] == "symlink_not_followed"
            if ssh["status"] == "present" and ssh["type"] == "directory":
                if ssh["uid"] not in (0, account["uid"]):
                    result["permission_review"].append("ssh_directory_owner_review")
                if int(ssh["mode"], 8) & 0o022:
                    result["permission_review"].append("ssh_directory_group_or_other_writable")
                for basename in ("authorized_keys", "authorized_keys2"):
                    keymeta = self.metadata(home + "/.ssh/" + basename)
                    result["authorized_keys"].append(keymeta)
                    partial |= keymeta["status"].startswith("unavailable") or keymeta["status"] == "symlink_not_followed"
                    if keymeta["status"] == "present" and keymeta["type"] == "regular":
                        if keymeta["uid"] not in (0, account["uid"]):
                            result["permission_review"].append(basename + "_owner_review")
                        if int(keymeta["mode"], 8) & 0o022:
                            result["permission_review"].append(basename + "_group_or_other_writable")
            permission_review += bool(result["permission_review"])
        self.status["home_metadata"] = "partial: inaccessible or bounded homes" if partial else "ok"
        if permission_review:
            self.findings.append({"code": "HOME_SSH_PERMISSION_REVIEW", "count": permission_review})

    def access_resources(self, by_gid):
        # Metadata only; no socket connection, device opening or access test.
        resources = [
            ("docker_socket", "/run/docker.sock"), ("kvm_device", "/dev/kvm"),
            ("libvirt_socket", "/run/libvirt/libvirt-sock"),
            ("virtqemud_socket", "/run/libvirt/virtqemud-sock"),
            ("current_user_docker_socket", f"/run/user/{self.identity['real_uid']}/docker.sock"),
            ("sudoers_metadata", "/etc/sudoers"), ("sudoers_directory", "/etc/sudoers.d"),
            ("ssh_server_config_metadata", "/etc/ssh/sshd_config"),
            ("ssh_server_config_directory", "/etc/ssh/sshd_config.d"),
        ]
        result = []
        partial = False
        process_gids = {self.identity["effective_gid"], *self.identity["supplementary_gids"]}
        for kind, path in resources:
            row = self.metadata(path)
            row["resource"] = kind
            row["local_group_names"] = sorted({g["name"] for g in by_gid.get(row["gid"], [])})
            # A mode-bit estimate is NOT effective access: ACLs, LSMs, namespaces,
            # root privileges and service policy can override or restrict it.
            row["current_process_rw_mode_hint"] = None
            if kind.endswith(("socket", "device")) and row["status"] == "present" and row["type"] in ("socket", "character_device"):
                mode = int(row["mode"], 8)
                shift = 6 if row["uid"] == self.identity["effective_uid"] else 3 if row["gid"] in process_gids else 0
                row["current_process_rw_mode_hint"] = (mode >> shift) & 0o6 == 0o6
            partial |= row["status"].startswith("unavailable") or row["status"] == "symlink_not_followed"
            result.append(row)
        self.status["access_resource_metadata"] = "partial: inaccessible or symlinked paths" if partial else "ok"
        return result

    def collect(self):
        policy = self.uid_policy()
        shells = self.shells()
        accounts = self.accounts(policy, shells)
        groups = self.groups({a["name"] for a in accounts})
        by_gid = self.relate(accounts, groups)
        self.homes(accounts)
        resources = self.access_resources(by_gid)
        current = dict(self.identity)
        current["matching_local_accounts"] = sorted({a["name"] for a in accounts if a["uid"] == current["real_uid"]})
        current["effective_group_names"] = sorted({g["name"] for gid in {current["effective_gid"], *current["supplementary_gids"]}
                                                   for g in by_gid.get(gid, [])})
        accounts.sort(key=lambda a: (a["uid"], a["name"], a["primary_gid"]))
        groups.sort(key=lambda g: (g["gid"], g["name"]))
        kinds = collections.Counter(a["account_classification"] for a in accounts)
        return {
            "metadata": {"module": "user-discovery", "version": self.version, "schema_version": 1,
                         "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                         "mode": "read-only", "scope": "local_files_only", "max_homes": self.max_homes},
            "summary": {
                "local_account_records": len(accounts), "local_group_records": len(groups),
                "uid_zero_accounts": kinds["uid_zero"], "regular_uid_range_accounts": kinds["regular_uid_range"],
                "system_uid_range_accounts": kinds["system_uid_range"],
                "other_or_unknown_uid_accounts": kinds["other_uid"] + kinds["unknown_uid_range"] + kinds["nobody_uid"],
                "accounts_with_privilege_hints": sum(bool(a["privilege_hints"]) for a in accounts),
                "privilege_group_records": sum(g["privilege_hint"] is not None for g in groups),
                "listed_shell_accounts": sum(a["shell_classification"] == "listed_shell" for a in accounts),
                "home_metadata_attempted": sum("home_directory" in a["home_inspection"] for a in accounts),
                "ssh_directory_candidates": sum(bool(a["home_inspection"].get("ssh_directory") and
                    a["home_inspection"]["ssh_directory"]["status"] == "present" and
                    a["home_inspection"]["ssh_directory"]["type"] == "directory") for a in accounts),
                "partial_collection": any(s != "ok" and not s.startswith("not_requested:") for s in self.status.values()),
            },
            "uid_policy": policy, "listed_shells": shells, "current_process": current,
            "accounts": accounts, "groups": groups, "access_resources": resources,
            "collection_status": self.status, "findings": self.findings,
            "limitations": [
                "Local /etc/passwd and /etc/group records only; NSS/LDAP/SSSD identities not enumerated.",
                "UID ranges classify records, not real people, login eligibility or account lock status.",
                "No password fields, GECOS, shadow/gshadow, SSH keys or sudoers contents are retained or read except ignored local passwd/group fields.",
                "Group names are privilege hints, not proof of effective sudo, Docker, KVM or other authorization.",
                "Explicit group lists may differ from live process memberships or externally resolved groups.",
                "Only root, configured regular-range and current-user conventional homes are considered; inaccessible paths stay unknown.",
                "SSH observations cover conventional .ssh/authorized_keys metadata only; effective sshd settings, authentication and custom paths are not tested.",
                "Mode-bit hints exclude ACLs, capabilities, root bypass, LSMs, namespaces and daemon authorization.",
                "No login attempts, directory recursion, device opens, socket connections or permission changes.",
                "Private account identifiers and access metadata must not be published.",
            ],
        }

def write_reports(report, out):
    def formatted(value):
        return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)
    (out / "user.json").write_text(formatted(report) + "\n", encoding="utf-8")
    lines = ["╔════════════════════════════════════════════════════════════╗",
             "  AKWI v" + report["metadata"]["version"] + " — USER DISCOVERY",
             "╚════════════════════════════════════════════════════════════╝",
             "Private account inventory | Authorization not inferred"]
    for key, value in report.items():
        lines.extend(["", "══ " + key.replace("_", " ").upper() + " ══", formatted(value)])
    (out / "user.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

def main():
    try:
        out, version, max_homes = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
        write_reports(Collector(version, max_homes).collect(), out)
    except InventoryError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
PYTHON
then
    log_error "User discovery failed or timed out; previous reports retained"
    exit 1
fi

print_section "02. VALIDATE USER INVENTORY"
jq -e '
    .metadata.module == "user-discovery" and .metadata.schema_version == 1 and
    (.accounts | type == "array") and (.groups | type == "array") and
    (.collection_status | type == "object") and
    (.summary.local_account_records == (.accounts | length)) and
    (.summary.local_group_records == (.groups | length)) and
    (.summary.local_account_records > 0) and (.summary.local_group_records > 0)
' "$TEMP_DIR/user.json" >/dev/null
log_success "JSON structure validated"

print_section "03. GENERATE AND VERIFY CHECKSUMS"
(
    cd "$TEMP_DIR"
    sha256sum user.json user.txt > SHA256SUMS
    sha256sum --strict -c SHA256SUMS
)
print_section "04. FINALIZE PRIVATE REPORTS"
chmod 600 -- "$TEMP_DIR/"*
for report in user.json user.txt SHA256SUMS; do
    mv -T -- "$TEMP_DIR/$report" "$OUTPUT_DIR/$report"
done
print_section "05. USER SUMMARY"
jq '.summary, .collection_status, .findings' "$OUTPUT_DIR/user.json"
print_section "06. REPORT LOCATION AND PERMISSIONS"
stat -c '%A %a %n' "$OUTPUT_DIR" "$OUTPUT_DIR/user.json" "$OUTPUT_DIR/user.txt" "$OUTPUT_DIR/SHA256SUMS"
log_success "User inventory saved; no accounts or permissions modified"
print_header "USER DISCOVERY COMPLETED"
