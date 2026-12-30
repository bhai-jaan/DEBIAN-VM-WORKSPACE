#!/usr/bin/env bash
# AKWI v0.3.0 — local repository readiness (no initialization or execution).
set -Eeuo pipefail
umask 077
if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    cat <<'HELP'
Usage: bash scripts/backup-repository.sh [--dry-run] [--policy PATH]
       [--destination PATH] [--password-file PATH] [--strict]
  Default and --dry-run: metadata-only repository readiness assessment.
  --policy PATH       Private (600) local preflight policy override.
  --destination PATH  Existing destination for metadata assessment only.
  --password-file PATH Inspect private password-file metadata only; never read it.
  --strict            Exit 2 if planning has blockers; otherwise exit 0.
  --help              Show this help.
Runs a fresh backup preflight using existing inventory reports.
Inspects existing local repository root and password file metadata only.
No initialization, Restic invocation, repository writes, credentials or backups.
Reports: reports/backup-repository/<unique-id>/ (JSON, TXT, SHA256SUMS).
Exit 1 for unsafe input, integrity failure or operational errors.
HELP
    exit 0
fi
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
print_header "AKWI v0.3.0 — BACKUP REPOSITORY READINESS"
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
MAX_LAYOUT_ENTRIES = 256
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
STORAGE = tuple(Path(p) for p in ("/var/lib/docker", "/var/lib/containers",
                "/var/lib/mysql", "/var/lib/postgresql", "/var/lib/redis",
                "/var/lib/mongodb", "/var/lib/mariadb"))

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
                            capture_output=True, text=True, timeout=135,
                            env={k:v for k,v in os.environ.items() if not k.startswith("RESTIC_")})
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
            policy["applications"]["allow_live_filesystem_copy"] is False, "execution must stay disabled")
    require(policy["destination"]["repository_backend"] == "restic" and
            policy["destination"]["encryption_required"] is True and
            policy["destination"]["require_distinct_filesystem"] is True and
            policy["retention"]["automatic_prune_enabled"] is False,
            "unsafe repository policy")
    return policy

def open_directory(path):
    # Resolve each component via a directory descriptor; never follow symlinks.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            new = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = new
        return fd
    except BaseException:
        os.close(fd)
        raise

def publish(root, result):
    base = root/"reports/backup-repository"
    private_dir(base, create=True)
    name = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+secrets.token_hex(8)
    target = base/name
    result["metadata"]["run_id"] = name
    tmp = Path(tempfile.mkdtemp(prefix=".pending-", dir=base))
    try:
        raw = (json.dumps(result, indent=2, allow_nan=False)+"\n").encode()
        out = {"repository.json": raw,
               "repository.txt": b"AKWI v0.3.0 - BACKUP REPOSITORY READINESS (NO INITIALIZATION)\n\n"+raw}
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
    print("Private repository readiness snapshot:", target)
    print(json.dumps(result["summary"], indent=2))
    print(json.dumps({"blockers":result["blockers"]}, indent=2))

# Heuristic top-level layout only; never open repository config, keys or packs.
# A plausible layout is NOT cryptographic authentication or proof of a repository.
REQUIRED_LAYOUT = {"config","data","index","keys","locks","snapshots"}
OPTIONAL_LAYOUT = {"tmp"}
INVENTORY_BLOCKERS = {"STALE_OR_FUTURE_INVENTORY","PARTIAL_APPLICATION_DATABASE_INVENTORY",
                      "REGISTRY_INPUT_REVIEW_REQUIRED"}

def protected_paths(root,docs):
    paths = set(STORAGE) | {root,Path("/etc"),Path("/usr"),Path("/boot"),
                           Path("/proc"),Path("/sys"),Path("/dev"),Path("/run")}
    for row in rows(docs["registry"],"projects"):
        if row.get("working_directory") is not None:
            paths.add(clean_path(row["working_directory"]))
        for path in row.get("possible_source_paths",[]):
            paths.add(clean_path(path))
    for row in rows(docs["database"],"docker_databases"):
        for mount in rows(row,"mounts"):
            p = mount.get("Source")
            if type(p) is str and p.startswith("/"):
                paths.add(clean_path(p))
    return paths

def layout(fd,device):
    names = set()
    with os.scandir(fd) as it:
        for entry in it:
            names.add(entry.name)
            if len(names) > MAX_LAYOUT_ENTRIES:
                return "entry_limit_exceeded"
    if not names:
        return "empty"
    if not names & REQUIRED_LAYOUT:
        return "foreign_nonempty"
    if not REQUIRED_LAYOUT <= names or not names <= REQUIRED_LAYOUT | OPTIONAL_LAYOUT:
        return "partial_or_unsafe"
    for name in names:
        try:
            info = os.stat(name,dir_fd=fd,follow_symlinks=False)
        except OSError:
            return "partial_or_unsafe"
        if (info.st_dev != device or info.st_uid != os.geteuid() or
                info.st_mode & 0o077):
            return "partial_or_unsafe"
        if name == "config":
            if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size > 0):
                return "partial_or_unsafe"
        elif not stat.S_ISDIR(info.st_mode):
            return "partial_or_unsafe"
    return "restic_layout_unverified"

def mountpoints():
    points = set()
    with open("/proc/self/mountinfo",encoding="utf-8",errors="surrogateescape") as f:
        for line in f:
            fields = line.split()
            require(len(fields) >= 10 and "-" in fields,"invalid mount metadata")
            points.add(Path(re.sub(r"\\([0-7]{3})",lambda m:chr(int(m[1],8)),fields[4])))
    require(Path("/") in points,"mount metadata unavailable")
    return points

def inspect_destination(path,policy,protected,root,pre):
    settings = policy["destination"]
    required = max(settings["minimum_free_gib"]*1024**3,
                   sum(a["estimated_backup_bytes"] for a in policy["approved_projects"]) +
                   settings["reserved_free_gib"]*1024**3)
    require(pre["destination"]["required_free_bytes"] == required,
            "preflight capacity calculation mismatch")
    result = {"configured":path is not None,"layout_status":"not_inspected",
              "exists_safe_directory":False,"owner_private_mode":False,
              "free_bytes":None,"required_free_bytes":required,
              "distinct_from_root_and_sources":None,
              "independent_storage_confirmed":False,"nested_mount_observed":None,
              "writable_mode_hint":None,"read_only_filesystem":None,
              "repository_initialized_verified":False,"encryption_verified":False,
              "repository_authentication_verified":False,"findings":[]}
    findings = result["findings"]
    if path is None:
        findings.append("DESTINATION_NOT_CONFIGURED")
        return result
    if any(overlap(path,p) for p in protected):
        findings.append("DESTINATION_OVERLAPS_PROTECTED_PATH")
        return result
    if set(pre["blockers"]) & INVENTORY_BLOCKERS:
        findings.append("DESTINATION_INSPECTION_DEFERRED_INVENTORY_REVIEW")
        return result
    try:
        fd = open_directory(path)
    except OSError:
        findings.append("DESTINATION_MISSING_OR_UNSAFE")
        return result
    try:
        info = os.fstat(fd)
        if not (stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and
                stat.S_IMODE(info.st_mode) == 0o700):
            findings.append("DESTINATION_NOT_PRIVATE_OWNER_DIRECTORY")
            return result
        result["exists_safe_directory"] = True
        result["owner_private_mode"] = True
        result["writable_mode_hint"] = os.access(".",os.W_OK|os.X_OK,dir_fd=fd)
        if not result["writable_mode_hint"]:
            findings.append("DESTINATION_ACCESS_NOT_OBSERVED")
        v = os.fstatvfs(fd)
        result["free_bytes"] = v.f_bavail*v.f_frsize
        result["read_only_filesystem"] = bool(v.f_flag & getattr(os,"ST_RDONLY",1))
        if result["read_only_filesystem"]:
            findings.append("DESTINATION_READ_ONLY")
        if result["free_bytes"] < required:
            findings.append("DESTINATION_INSUFFICIENT_FREE_SPACE")
        devices = {Path("/").stat().st_dev,root.stat().st_dev}
        for source in protected:
            try:
                # Only metadata; never descend into protected directories.
                if source.resolve(strict=True) == source:
                    devices.add(source.stat().st_dev)
            except OSError:
                pass
        # The conventional protected paths include pseudo-filesystems. Their
        # device IDs are conservative exclusions, not proof of independent disks.
        distinct = info.st_dev not in devices
        result["distinct_from_root_and_sources"] = distinct
        if not distinct:
            findings.append("DESTINATION_SAME_FILESYSTEM")
        attested = (settings["independent_storage_confirmed"] is True and
                    settings["path"] == str(path))
        result["independent_storage_confirmed"] = attested
        if not attested:
            findings.append("INDEPENDENT_STORAGE_NOT_CONFIRMED")
        mounts = mountpoints()
        nested = any(p != path and contains(path,p) for p in mounts)
        result["nested_mount_observed"] = nested
        if nested:
            findings.append("DESTINATION_NESTED_MOUNT_REVIEW")
        else:
            result["layout_status"] = layout(fd,info.st_dev)
            state = result["layout_status"]
            if state == "restic_layout_unverified":
                findings.append("EXISTING_REPOSITORY_REQUIRES_AUTHENTICATED_VERIFICATION")
            elif state == "foreign_nonempty":
                findings.append("REPOSITORY_DIRECTORY_NOT_EMPTY")
            elif state != "empty":
                findings.append("REPOSITORY_LAYOUT_INCOMPLETE_OR_UNSAFE")
        require(stamp(info) == stamp(os.fstat(fd)) == stamp(path.lstat()) and
                path.resolve(strict=True) == path and mounts == mountpoints(),
                "destination or mount topology changed during inspection")
    finally:
        os.close(fd)
    return result

def inspect_password_file(path,dest,protected):
    # Only stat the leaf via a no-follow parent directory descriptor.
    # Do not open the password file, inspect its contents, or record its path.
    result = {"configured":path is not None,"safe_metadata_observed":False,
              "contents_read":False,"password_validated":False,"findings":[]}
    f = result["findings"]
    if path is None:
        f.append("PASSWORD_FILE_NOT_CONFIGURED")
        return result
    if (dest is not None and overlap(path,dest)) or any(overlap(path,p) for p in protected):
        f.append("PASSWORD_FILE_OVERLAPS_PROTECTED_PATH")
        return result
    parent_fd = None
    try:
        parent_fd = open_directory(path.parent)
        info = os.stat(path.name,dir_fd=parent_fd,follow_symlinks=False)
        parent = os.fstat(parent_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600 or
                not 0 < info.st_size <= 65536 or
                parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700 or
                not os.access(path.name,os.R_OK,dir_fd=parent_fd,follow_symlinks=False)):
            f.append("PASSWORD_FILE_METADATA_UNSAFE")
            return result
        require(stamp(info) == stamp(path.lstat()) and path.resolve(strict=True) == path and
                stamp(parent) == stamp(path.parent.lstat()),"password-file metadata changed")
        result["safe_metadata_observed"] = True
    except OSError:
        f.append("PASSWORD_FILE_MISSING_OR_UNSAFE")
    finally:
        if parent_fd is not None:
            os.close(parent_fd)
    return result

def make_plan(root,docs,pre,policy,args,snapshot,pre_sha):
    protected = protected_paths(root,docs)
    effective = args.destination if args.destination is not None else policy["destination"]["path"]
    dest = clean_path(effective) if effective is not None else None
    password = clean_path(args.password_file) if args.password_file is not None else None
    require(pre["destination"]["configured"] is (dest is not None),"destination configuration mismatch")
    storage = inspect_destination(dest,policy,protected,root,pre)
    credential = inspect_password_file(password,dest,protected)
    restic = shutil.which("restic") is not None
    blockers = list(dict.fromkeys(pre["blockers"]+storage["findings"]+credential["findings"]+
                                  ([] if restic else ["RESTIC_NOT_ON_PATH"])))
    # Nothing here can initialize, authenticate, write, or approve execution.
    candidate = not blockers and storage["layout_status"] == "empty"
    return {
        "metadata":{"module":"backup-repository","version":"0.3.0","schema_version":1,
                    "generated_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "mode":"metadata_only","backup_execution_authorized":False,
                    "repository_initialization_authorized":False,"repository_initialized":False,
                    "repository_write_attempted":False,"restic_invoked":False,
                    "publication_approved":False},
        "summary":{"status":"ready_for_initialization_review" if candidate else "blocked",
                   "verified_inputs":3,"repository_backend":"restic",
                   "destination_configured":dest is not None,
                   "repository_layout_status":storage["layout_status"],
                   "password_file_configured":password is not None,
                   "password_file_metadata_safe":credential["safe_metadata_observed"],
                   "independent_storage_confirmed":storage["independent_storage_confirmed"],
                   "restic_path_candidate":restic,"initialization_review_candidate":candidate,
                   "blocker_count":len(blockers)},
        "preflight":{"run_id":snapshot.name,"sha256":pre_sha,"status":pre["summary"]["status"]},
        "inputs":pre["inputs"],"policy_integrity":pre["policy_integrity"],
        "destination":storage,"credential":credential,"retention_policy":policy["retention"],
        "blockers":blockers,
        "required_before_initialization":[
            "Verify physical independence and mount identity; do not rely on distinct filesystem IDs alone.",
            "Approve the exact dedicated empty repository directory and recheck it before initialization.",
            "Arrange a strong unique password and offline recovery of it; never commit or log passwords.",
            "Verify Restic binary version and trusted installation separately before execution.",
            "Require separate explicit initialization authorization and authenticated repository verification.",
            "Do not initialize an existing, partial, foreign, or nonempty directory.",
        ],
        "limitations":[
            "No Restic command was invoked; binary PATH presence is not a version or trust check.",
            "Only local filesystem paths are supported; remote Restic endpoints are not contacted.",
            "Repository layout is a top-level heuristic, not proof of valid encryption, keys or recoverability.",
            "Password-file metadata says nothing about contents, strength, correctness or recovery.",
            "Free space and mount metadata are point-in-time; no reservation or write test is performed.",
            "Independent storage confirmation is manual, path-bound policy attestation, not hardware verification.",
            "Repository and credential contents are never opened; directory scans may update directory access times.",
            "Checksums detect corruption, not malicious replacement of reports and manifests.",
        ],
    }

def main():
    root = Path(sys.argv[1])
    require(sys.argv[2] == "0.3.0" and os.geteuid() != 0,"run as workstation owner, not root")
    parser = Parser(allow_abbrev=False)
    parser.add_argument("--dry-run",action="store_true")
    parser.add_argument("--policy")
    parser.add_argument("--destination")
    parser.add_argument("--password-file")
    parser.add_argument("--strict",action="store_true")
    args = parser.parse_args(sys.argv[3:])
    if args.password_file is not None:
        clean_path(args.password_file)
    reports = root/"reports"
    private_dir(reports)
    private_dir(reports/"discovery")
    with contextlib.ExitStack() as stack:
        lock(stack,reports/".backup-repository.lock",exclusive=True)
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
        result = make_plan(root,docs,pre,policy,args,snapshot,pre_sha)
        publish(root,result)
    return 2 if args.strict and result["blockers"] else 0

try:
    sys.exit(main())
except (Refusal,OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,
        UnicodeError,RecursionError,subprocess.SubprocessError,yaml.YAMLError) as exc:
    print("[ERROR] "+(str(exc) if isinstance(exc,Refusal) else type(exc).__name__)
          +"; no new completed repository readiness snapshot published.",file=sys.stderr)
    sys.exit(1)
PYTHON
