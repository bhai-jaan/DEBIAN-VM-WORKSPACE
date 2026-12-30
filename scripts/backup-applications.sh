#!/usr/bin/env bash
# AKWI v0.3.0 — application source backup planning (no archive execution).
set -Eeuo pipefail
umask 077
if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    cat <<'HELP'
Usage: bash scripts/backup-applications.sh [--dry-run] [--policy PATH]
       [--destination PATH] [--project ID ...] [--strict]
  Default and --dry-run: metadata-only source backup planning.
  --policy PATH       Private (600) local preflight policy override.
  --destination PATH  Existing destination for metadata assessment only.
  --project ID        Restrict to explicitly approved registry IDs (repeatable).
  --strict            Exit 2 if planning has blockers; otherwise exit 0.
  --help              Show this help.
Runs a fresh backup preflight using existing inventory reports.
Only approved, verified sources can be scanned; no file contents are read.
No archive, restic operation, Docker command, database query or source write.
Reports: reports/backup-applications/<unique-id>/ (JSON, TXT, SHA256SUMS).
Exit 1 for unsafe input, integrity failure or operational errors.
HELP
    exit 0
fi
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
print_header "AKWI v0.3.0 — APPLICATION BACKUP PLANNING"
validate_project
for tool in python3 timeout; do require_command "$tool"; done
timeout --kill-after=5s 300s python3 -I - "$AKWI_ROOT" "$AKWI_VERSION" "$@" <<'PYTHON'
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
MAX_ENTRIES = 250000
MAX_DEPTH = 64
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
    policy, exclusion = yaml.safe_load(raw), yaml.safe_load(rules_raw)
    require(policy["backup_execution_enabled"] is False and
            policy["applications"]["allow_live_filesystem_copy"] is False, "execution must stay disabled")
    r = exclusion["source_archive"]
    for key in ("follow_symlinks", "allow_special_files", "allow_hardlinked_files",
                "allow_cross_filesystem", "scan_file_contents_for_secrets"):
        require(r[key] is False, "unsafe source policy")
    return policy, tuple(x.casefold() for x in r["excluded_directory_basenames"]), tuple(
        x.casefold() for x in r["excluded_file_basenames"])

def mountpoints():
    # Includes same-device bind mounts; st_dev alone cannot detect these.
    result = set()
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as f:
        for line in f:
            fields = line.split()
            require(len(fields) >= 10 and "-" in fields, "invalid mount metadata")
            raw = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1],8)), fields[4])
            result.add(Path(raw))
    require(Path("/") in result, "mount metadata unavailable")
    return result

def open_source(path):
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

def match(name, patterns):
    return any(fnmatch.fnmatchcase(name.casefold(), p) for p in patterns)

def scan(source, directories, files, mounts, protected, budget):
    counts = {k:0 for k in ("included_files", "included_bytes", "included_directories",
        "excluded_directories", "excluded_files", "excluded_symlinks",
        "excluded_special_files", "excluded_hardlinked_files", "excluded_mounts",
        "excluded_protected_paths", "excluded_unsafe_names", "unreadable_entries",
        "changed_entries")}
    digest = hashlib.sha256()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    root_fd = open_source(source)
    try:
        st = os.fstat(root_fd)
        require(st.st_uid == os.geteuid(), "approved source must be owned by workstation user")
        device = st.st_dev
        def walk(fd, rel, depth):
            require(depth <= MAX_DEPTH, "source scan depth limit exceeded")
            before = os.fstat(fd)
            # Bound memory before sorting names to make metadata digest reproducible.
            entries = []
            with os.scandir(fd) as it:
                for entry in it:
                    budget[0] -= 1
                    require(budget[0] >= 0, "source scan entry limit exceeded")
                    entries.append(entry.name)
            for name in sorted(entries):
                path = source.joinpath(*rel, name)
                if any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in name):
                    counts["excluded_unsafe_names"] += 1
                    continue
                if path in mounts:
                    counts["excluded_mounts"] += 1
                    continue
                if any(contains(p, path) for p in protected):
                    counts["excluded_protected_paths"] += 1
                    continue
                try:
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except OSError:
                    counts["unreadable_entries"] += 1
                    continue
                mode = info.st_mode
                if stat.S_ISLNK(mode):
                    counts["excluded_symlinks"] += 1
                elif info.st_dev != device:
                    counts["excluded_mounts"] += 1
                elif stat.S_ISDIR(mode):
                    if match(name, directories) or match(name, files):
                        counts["excluded_directories"] += 1
                        continue
                    try:
                        child = os.open(name, flags, dir_fd=fd)
                    except OSError:
                        counts["unreadable_entries"] += 1
                        continue
                    try:
                        if stamp(info) != stamp(os.fstat(child)):
                            counts["changed_entries"] += 1
                            continue
                        counts["included_directories"] += 1
                        walk(child, (*rel,name), depth+1)
                        if stamp(info) != stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)):
                            counts["changed_entries"] += 1
                    finally:
                        os.close(child)
                elif not stat.S_ISREG(mode):
                    counts["excluded_special_files"] += 1
                elif info.st_nlink != 1:
                    counts["excluded_hardlinked_files"] += 1
                elif match(name, files):
                    counts["excluded_files"] += 1
                elif not os.access(name, os.R_OK, dir_fd=fd, follow_symlinks=False):
                    counts["unreadable_entries"] += 1
                else:
                    counts["included_files"] += 1
                    counts["included_bytes"] += info.st_size
                    digest.update(json.dumps([list((*rel,name)), list(stamp(info))],
                                             ensure_ascii=True, separators=(",",":")).encode()+b"\n")
            if stamp(before) != stamp(os.fstat(fd)):
                counts["changed_entries"] += 1
        walk(root_fd, (), 0)
        if stamp(st) != stamp(source.lstat()):
            counts["changed_entries"] += 1
    finally:
        os.close(root_fd)
    return counts, digest.hexdigest()

def publish(root, result):
    base = root/"reports/backup-applications"
    private_dir(base, create=True)
    name = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+secrets.token_hex(8)
    target = base/name
    result["metadata"]["run_id"] = name
    tmp = Path(tempfile.mkdtemp(prefix=".pending-", dir=base))
    try:
        raw = (json.dumps(result, indent=2, allow_nan=False)+"\n").encode()
        out = {"applications.json": raw,
               "applications.txt": b"AKWI v0.3.0 - APPLICATION BACKUP PLAN (NOT A BACKUP)\n\n"+raw}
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
    print("Private application backup plan:", target)
    print(json.dumps(result["summary"], indent=2))
    print(json.dumps({"blockers":result["blockers"]}, indent=2))

def main():
    root = Path(sys.argv[1])
    require(sys.argv[2] == "0.3.0" and os.geteuid() != 0, "run as workstation owner, not root")
    parser = Parser(allow_abbrev=False)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--policy")
    parser.add_argument("--destination")
    parser.add_argument("--project", action="append", default=[])
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args(sys.argv[3:])
    require(all(ID.fullmatch(x) for x in args.project) and
            len(set(args.project)) == len(args.project), "invalid or duplicate project selection")
    reports = root/"reports"
    private_dir(reports)
    private_dir(reports/"discovery")
    with contextlib.ExitStack() as stack:
        lock(stack, reports/".backup-applications.lock", exclusive=True)
        snapshot = fresh_preflight(root,args)
        lock(stack, reports/".backup-preflight.lock")
        for module in MODULES:
            parent = reports if module == "registry" else reports/"discovery"
            lock(stack,parent/("."+module+".lock"))
        pre, pre_sha = pair(snapshot,"preflight")
        blockers = list(validate_preflight(pre))
        policy, directories, files = safe_config(root,args,pre)
        docs = {}
        for module in MODULES:
            folder = reports/module if module == "registry" else reports/"discovery"/module
            docs[module], digest = pair(folder,module)
            require(digest == pre["inputs"][module]["sha256"], "inventory changed since preflight")
        approvals = {x["id"]:x for x in policy["approved_projects"]}
        require(set(args.project) <= set(approvals), "selected project lacks explicit approval")
        selected = set(args.project) if args.project else set(approvals)
        observed = {x["id"]:x for x in rows(docs["registry"],"projects")}
        assessed = {x["id"]:x for x in rows(pre,"projects")}
        require(len(observed) == len(assessed) == pre["summary"]["project_records"]
                and set(observed) == set(assessed), "project registry mismatch")
        protected = list(STORAGE) + [root]
        for db in rows(docs["database"],"docker_databases"):
            for mount in rows(db,"mounts"):
                value = mount.get("Source")
                if type(value) is str and value.startswith("/"):
                    protected.append(clean_path(value))
        # Never traverse a configured destination, even if preflight flags overlap.
        dest = args.destination if args.destination is not None else policy["destination"]["path"]
        if dest is not None:
            protected.append(clean_path(dest))
        output, budget = [], [MAX_ENTRIES]
        # Destination blockers do not authorize execution; they need not prevent
        # a metadata-only estimate for explicitly approved, verified projects.
        global_safe = not (set(blockers)-DEST_BLOCKERS)
        mounts = mountpoints() if selected and global_safe else set()
        for ident in sorted(selected):
            approval = approvals[ident]
            row, check = observed.get(ident,{}), assessed.get(ident,{})
            record = {"id":ident,"status":"not_scanned","estimated_backup_bytes":approval["estimated_backup_bytes"],
                      "metadata_fingerprint_sha256":None,"counts":None,"findings":[]}
            findings = record["findings"]
            source = clean_path(approval["source_path"])
            if not global_safe:
                findings.append("PREFLIGHT_SOURCE_REVIEW_REQUIRED")
            if not (check.get("planning_candidate") is True and check.get("explicitly_approved") is True
                    and check.get("source_accessible_observed") is True and
                    check.get("estimated_backup_bytes") == approval["estimated_backup_bytes"] and
                    row.get("kind") == "compose" and row.get("source_status") == "observed_path_match" and
                    row.get("working_directory") == str(source) and
                    isinstance(row.get("source_candidate"),dict) and
                    row["source_candidate"].get("path") == str(source)):
                findings.append("PROJECT_SOURCE_NOT_VERIFIED")
            if any(overlap(source,p) for p in protected):
                findings.append("SOURCE_OVERLAPS_PROTECTED_STORAGE")
            if any(overlap(source,clean_path(other["source_path"])) for key,other in approvals.items() if key != ident):
                findings.append("APPROVED_SOURCE_OVERLAP")
            if any(match(p,directories) or match(p,files) for p in source.parts[1:]):
                findings.append("SOURCE_MATCHES_EXCLUSION")
            if not findings:
                counts, fingerprint = scan(source,directories,files,mounts,protected,budget)
                record.update(status="metadata_scanned",counts=counts,metadata_fingerprint_sha256=fingerprint)
                if counts["included_files"] == 0:
                    findings.append("NO_ELIGIBLE_SOURCE_FILES")
                if counts["unreadable_entries"] or counts["changed_entries"] or counts["excluded_unsafe_names"]:
                    findings.append("SOURCE_SCAN_INCOMPLETE_OR_CHANGED")
                if counts["included_bytes"] > approval["estimated_backup_bytes"]:
                    findings.append("APPROVED_ESTIMATE_EXCEEDED")
            output.append(record)
        if mounts:
            require(mounts == mountpoints(), "mount topology changed during scan")
        if any(x["findings"] for x in output):
            blockers.append("APPLICATION_SOURCE_REVIEW_REQUIRED")
        scanned = [x for x in output if x["counts"] is not None]
        result = {
            "metadata":{"module":"backup-applications","version":"0.3.0","schema_version":1,
                        "generated_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
                        "mode":"metadata_only","backup_execution_authorized":False,
                        "archive_created":False,"publication_approved":False},
            "summary":{"status":"blocked" if blockers else "ready_for_review",
                       "verified_inputs":3,"project_records":len(observed),
                       "explicitly_approved_projects":len(approvals),"selected_projects":len(selected),
                       "metadata_scanned_projects":len(scanned),
                       "included_files":sum(x["counts"]["included_files"] for x in scanned),
                       "included_bytes":sum(x["counts"]["included_bytes"] for x in scanned),
                       "blocker_count":len(blockers)},
            "preflight":{"run_id":snapshot.name,"sha256":pre_sha,"status":pre["summary"]["status"]},
            "inputs":pre["inputs"],"policy_integrity":pre["policy_integrity"],
            "projects":output,"blockers":blockers,
            "limitations":[
                "No source file content read, copied, hashed or archived; fingerprint covers metadata only.",
                "Sizes are logical file sizes, not compressed/archive sizes or a consistent filesystem snapshot.",
                "Excluded paths and filenames are not proof of secret-free source.",
                "No repository encryption, database consistency, backup or restoration verified.",
                "A successful plan is not execution authorization; excluded data needs separate recovery.",
                "Metadata-only scan may update directory access times and consume limited I/O.",
            ],
        }
        publish(root,result)
    return 2 if args.strict and blockers else 0

try:
    sys.exit(main())
except (Refusal,OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,
        UnicodeError,RecursionError,subprocess.SubprocessError,yaml.YAMLError) as exc:
    print("[ERROR] "+(str(exc) if isinstance(exc,Refusal) else type(exc).__name__)
          +"; no new completed application plan published.",file=sys.stderr)
    sys.exit(1)
PYTHON
