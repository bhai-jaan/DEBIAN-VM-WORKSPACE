#!/usr/bin/env bash
# AKWI v0.3.0 — CENTRALIZED READ-ONLY AUDIT CONTROLLER
set -Eeuo pipefail
umask 077

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    cat <<'HELP'
AKWI v0.3.0 — Centralized audit
Usage: bash scripts/audit.sh [--dry-run] [--existing] [--timeout SECONDS] [--strict]
  --dry-run   Print the execution plan; no reports, logs or collectors run.
  --existing  Verify existing discovery and registry reports; run sanitizer only.
  --timeout   Maximum seconds per child script (1–900; default 180).
  --strict    Return exit 2 when collection or registry review is required.
Default: sequentially run ten collectors, registry, then sanitizer.
No sudo, privileged flags, backups, restore, deployment or service changes.
Outputs: reports/audit/<unique-run>/ with audit.json, audit.txt, logs and checksums.
Exit: 0 completed (review may be needed), 1 failure, 2 strict review, 130 interrupted.
HELP
    exit 0
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
print_header "AKWI v0.3.0 — CENTRALIZED AUDIT"
validate_project
require_command python3

python3 -I -S - "$AKWI_ROOT" "$AKWI_VERSION" "$@" <<'PYTHON'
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
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time

MODULES = ("os", "hardware", "storage", "network", "application", "database",
           "package", "service", "user", "development")
INPUTS = MODULES + ("registry",)
STAGES = INPUTS + ("sanitize",)
LEGACY = frozenset(("os", "hardware", "storage"))
SCRIPTS = {m: m + "-discovery.sh" for m in MODULES}
SCRIPTS.update(registry="project-registry.sh", sanitize="sanitize.sh")
MAX_REPORT = 64 * 1024 * 1024
MAX_LOG = 2 * 1024 * 1024
ID_PATTERN = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}")

class AuditError(Exception):
    pass

class Interrupted(Exception):
    pass

class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(1, "[ERROR] Invalid arguments; see --help.\n")

def ensure(condition, reason):
    if not condition:
        raise AuditError(reason)

def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def mode_check(info, directory=False):
    ensure(info.st_uid == os.geteuid(), "unexpected owner")
    if directory:
        ensure(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700,
               "unsafe directory type or permissions")
    else:
        ensure(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
               and info.st_nlink == 1, "unsafe file type, permissions or hard link")

def private_dir(path, create=False):
    if create:
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            pass
    mode_check(path.lstat(), directory=True)

def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_mode, info.st_uid, info.st_nlink)

def read_private(path, limit, retain=True):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        mode_check(before)
        ensure(before.st_size <= limit, "report size limit exceeded")
        h = hashlib.sha256()
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            ensure(total <= limit, "report size limit exceeded")
            h.update(chunk)
            if retain:
                chunks.append(chunk)
        stamp = identity(os.fstat(fd))
        ensure(identity(before) == stamp == identity(path.lstat()) and total == before.st_size,
               "report changed while being read")
        return b"".join(chunks), h.hexdigest(), stamp
    finally:
        os.close(fd)

def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        ensure(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def nonfinite(_value):
    raise AuditError("non-finite JSON value")

def finite(value):
    number = float(value)
    ensure(math.isfinite(number), "non-finite JSON value")
    return number

def parse_json(raw):
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys,
                      parse_constant=nonfinite, parse_float=finite)
    ensure(type(data) is dict, "JSON root is not an object")
    return data

def verify_pair(folder, stem, retain_txt=False):
    private_dir(folder)
    names = (stem + ".json", stem + ".txt")
    manifest, _, manifest_id = read_private(folder / "SHA256SUMS", 4096)
    expected = {}
    for line in manifest.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-fA-F]{64}) [ *]([a-z]+\.(?:json|txt))", line)
        ensure(match is not None, "invalid checksum manifest")
        digest, name = match.groups()
        ensure(name in names and name not in expected, "unexpected checksum entry")
        expected[name] = digest.lower()
    ensure(set(expected) == set(names), "missing checksum entry")
    raw, digest, json_id = read_private(folder / names[0], MAX_REPORT)
    txt, txt_hash, txt_id = read_private(folder / names[1], MAX_REPORT, retain_txt)
    ensure(digest == expected[names[0]] and txt_hash == expected[names[1]],
           "report checksum mismatch")
    stamps = (json_id, txt_id, manifest_id)
    ensure(stamps == tuple(identity((folder / name).lstat())
                          for name in (*names, "SHA256SUMS")), "report replaced during verification")
    return parse_json(raw), stamps, digest, (raw, txt, manifest)

def validate_metadata(data, module, version):
    meta = data.get("metadata")
    expected = "project-registry" if module == "registry" else module + "-discovery"
    ensure(type(meta) is dict and meta.get("module") == expected, "unexpected report identity")
    if module in LEGACY:
        ensure("schema_version" not in meta or (type(meta["schema_version"]) is int and
               meta["schema_version"] == 1), "unsupported legacy schema")
        for key in ("version", "akwi_version"):
            if key in meta:
                ensure(meta[key] == version, "unsupported legacy version")
    else:
        ensure(type(meta.get("schema_version")) is int and meta["schema_version"] == 1
               and meta.get("version") == version, "unsupported report schema or version")

def acquire_lock(stack, path, exclusive, create=False):
    flags = os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    flags |= os.O_RDWR | os.O_CREAT if create else os.O_RDONLY
    fd = os.open(path, flags, 0o600)
    stack.callback(os.close, fd)
    mode_check(os.fstat(fd))
    try:
        fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
    except BlockingIOError:
        raise AuditError("audit or discovery lock is busy") from None

def script_check(root, stage):
    path = root / "scripts" / SCRIPTS[stage]
    info = path.lstat()
    ensure(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
           and not info.st_mode & 0o022 and info.st_size > 0,
           "missing, empty or unsafe collector script")
    return path

def write_file(path, data):
    with path.open("xb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    mode_check(path.lstat())

def json_bytes(data):
    return (json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")

def signal_session(sid, sig):
    # GNU timeout can create a nested process group. Limit signals to this
    # child session, including nested groups; never target other sessions.
    with contextlib.suppress(ProcessLookupError):
        os.killpg(sid, sig)
    for entry in Path("/proc").iterdir():
        if entry.name.isdecimal():
            pid = int(entry.name)
            try:
                if os.getsid(pid) == sid:
                    os.kill(pid, sig)
            except (ProcessLookupError, PermissionError):
                continue

def stop_process(proc):
    signal_session(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass
    # The leader may have exited while descendants still hold stdout open.
    signal_session(proc.pid, signal.SIGKILL)
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=2)

def run_stage(root, stage, logfile, timeout_seconds):
    started = time.monotonic()
    saved = bytearray()
    truncated = False
    timed_out = False
    proc = None
    status = "failed"
    code = None
    try:
        proc = subprocess.Popen(["bash", str(script_check(root, stage))],
                                cwd=root, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                start_new_session=True)
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while selector.get_map() or proc.poll() is None:
                remaining = timeout_seconds - (time.monotonic() - started)
                if remaining <= 0:
                    timed_out = True
                    stop_process(proc)
                    break
                if not selector.get_map():
                    time.sleep(min(remaining, 0.05))
                    continue
                for key, _ in selector.select(min(remaining, 0.2)):
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                    else:
                        room = max(0, MAX_LOG - len(saved))
                        saved.extend(chunk[:room])
                        truncated |= len(chunk) > room
        code = proc.wait(timeout=4)
        status = "timeout" if timed_out else ("completed" if code == 0 else "failed")
    except (Interrupted, KeyboardInterrupt):
        if proc is not None:
            stop_process(proc)
        raise
    except BaseException:
        if proc is not None:
            stop_process(proc)
        raise
    finally:
        if proc is not None and proc.stdout is not None:
            proc.stdout.close()
        write_file(logfile, bytes(saved) + (b"\n[AKWI: log truncated]\n" if truncated else b""))
    return {"status": status, "exit_code": 124 if timed_out else code,
            "duration_seconds": round(time.monotonic() - started, 3),
            "log_truncated": truncated}, bytes(saved)

def signal_handler(_signum, _frame):
    raise Interrupted()

class Audit:
    def __init__(self, root, version, options):
        self.root = root
        self.version = version
        self.options = options
        self.reports = root / "reports"
        self.discovery = self.reports / "discovery"
        self.audit_dir = self.reports / "audit"
        self.sanitized_dir = self.reports / "sanitized"
        self.run_id = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(8)
        self.generated = utc_now()
        self.records = {m: {"status": "not_run"} for m in STAGES}
        self.verified = {}
        self.current = "preflight"
        self.reason = None
        self.sanitized = None
        self.sanitized_files = None
        self.snapshot_name = None
        self.pending = None

    def folder(self, module):
        return self.reports / "registry" if module == "registry" else self.discovery / module

    def parent(self, module):
        return self.reports if module == "registry" else self.discovery

    def preflight(self):
        ensure(self.version == "0.3.0", "unsupported AKWI version")
        ensure(os.geteuid() != 0, "run as workstation owner, not root")
        ensure(not (self.root / "scripts").is_symlink(), "unsafe scripts directory")
        for stage in (("sanitize",) if self.options.existing else STAGES):
            script_check(self.root, stage)
        # All paths touched by existing common.sh must be real private directories.
        for path in (self.reports, self.discovery, self.root / "logs", self.root / "backups",
                     self.audit_dir, self.sanitized_dir):
            if path.exists() or path.is_symlink():
                private_dir(path)
        for m in INPUTS:
            folder = self.folder(m)
            if folder.exists() or folder.is_symlink():
                private_dir(folder)
                for name in (m + ".json", m + ".txt", "SHA256SUMS"):
                    path = folder / name
                    if path.exists() or path.is_symlink():
                        mode_check(path.lstat())
            lock = self.parent(m) / ("." + m + ".lock")
            if lock.exists() or lock.is_symlink():
                mode_check(lock.lstat())

    def stamp_before(self, module):
        path = self.folder(module) / (module + ".json")
        try:
            return identity(path.lstat())
        except FileNotFoundError:
            return None

    def observe(self, stack, module, before=None, refresh=False):
        lock = self.parent(module) / ("." + module + ".lock")
        try:
            acquire_lock(stack, lock, exclusive=False)
        except FileNotFoundError:
            ensure(module in LEGACY, "required discovery lock missing")
        data, stamps, digest, _ = verify_pair(self.folder(module), module)
        validate_metadata(data, module, self.version)
        if refresh:
            ensure(stamps[0] != before, "collector did not publish a new JSON report")
        if module == "registry":
            self.check_registry(data)
        self.verified[module] = {"stamps": stamps, "sha256": digest}
        self.records[module]["integrity_verified"] = True

    def check_registry(self, data):
        sources = data.get("input_reports")
        ensure(type(sources) is dict, "missing registry input provenance")
        for m in ("application", "database"):
            entry = sources.get(m)
            ensure(type(entry) is dict and entry.get("checksum_verified") is True
                   and entry.get("sha256") == self.verified[m]["sha256"],
                   "registry does not match application/database reports; refresh audit")

    def recheck(self):
        for m in INPUTS:
            data, stamps, digest, _ = verify_pair(self.folder(m), m)
            validate_metadata(data, m, self.version)
            ensure(stamps == self.verified[m]["stamps"] and digest == self.verified[m]["sha256"],
                   "discovery input changed during audit")
            if m == "registry":
                self.check_registry(data)

    def child(self, stage):
        self.current = stage
        self.records[stage]["status"] = "running"
        print("[RUN]", stage, flush=True)
        result, raw = run_stage(self.root, stage, self.pending / "logs" / (stage + ".log"),
                                self.options.timeout)
        self.records[stage] = result
        ensure(result["status"] == "completed", stage + " " + result["status"])
        return raw

    def accept_sanitized(self, raw, previous):
        # Bind to the specific new snapshot reported by this sanitizer invocation,
        # not the lexicographically latest folder (another run could exist).
        prefix = "Private snapshot: "
        lines = raw.decode("utf-8", errors="replace").splitlines()
        paths = [line[len(prefix):] for line in lines if line.startswith(prefix)]
        ensure(len(paths) == 1, "sanitizer did not identify exactly one snapshot")
        path = Path(paths[0])
        ensure(path.parent == self.sanitized_dir and ID_PATTERN.fullmatch(path.name)
               and path.name not in previous, "unexpected or reused sanitizer snapshot")
        data, _, _, files = verify_pair(path, "sanitized", retain_txt=True)
        meta = data.get("metadata")
        summary = data.get("summary")
        reports = data.get("reports")
        ensure(type(meta) is dict and meta.get("module") == "sanitize"
               and meta.get("version") == self.version and type(meta.get("schema_version")) is int
               and meta["schema_version"] == 1 and meta.get("profile") == "aggregate-only"
               and meta.get("publication_approved") is False, "unsupported sanitizer metadata")
        ensure(type(summary) is dict and summary.get("selected_modules") == len(INPUTS)
               and summary.get("verified_modules") == len(INPUTS) and summary.get("unselected_modules") == 0
               and type(summary.get("modules")) is list and summary["modules"] == list(INPUTS)
               and type(reports) is dict and set(reports) == set(INPUTS), "incomplete sanitizer snapshot")
        flags = {}
        for m in INPUTS:
            row = reports[m]
            ensure(type(row) is dict and row.get("checksum_verified") is True
                   and "partial_collection" in row, "unverified sanitized input")
            flag = row["partial_collection"]
            ensure(flag is None or type(flag) is bool, "invalid completeness flag")
            flags[m] = flag
        partial = [m for m, flag in flags.items() if flag is True]
        unknown = [m for m, flag in flags.items() if flag is None]
        ensure(summary.get("partial_modules") == len(partial)
               and summary.get("unknown_completeness_modules") == len(unknown), "inconsistent completeness totals")
        registry_metrics = reports["registry"].get("summary_metrics")
        ensure(type(registry_metrics) is dict, "invalid registry summary")
        review = registry_metrics.get("input_review_required")
        source_review = registry_metrics.get("source_review_required")
        ensure(type(review) is bool and type(source_review) is int and source_review >= 0,
               "unknown registry review state")
        self.sanitized = {"partial_modules": partial, "unknown_completeness_modules": unknown,
                          "registry_input_review_required": review,
                          "registry_source_review_required": source_review}
        self.snapshot_name = path.name
        self.sanitized_files = files
        self.records["sanitize"]["integrity_verified"] = True

    def execute(self, stack):
        for m in INPUTS:
            self.current = m
            if self.options.existing:
                self.records[m]["status"] = "verifying"
                self.observe(stack, m)
                self.records[m]["status"] = "existing_verified"
            else:
                before = self.stamp_before(m)
                self.child(m)
                self.observe(stack, m, before, refresh=True)
            print("[OK]", m, "verified", flush=True)
        self.current = "sanitize"
        self.recheck()
        private_dir(self.sanitized_dir, create=True)
        previous = {p.name for p in self.sanitized_dir.iterdir()}
        raw = self.child("sanitize")
        self.accept_sanitized(raw, previous)
        self.recheck()
        print("[OK] Sanitizer snapshot verified", flush=True)

    def finalize(self, outcome):
        # Failed runs retain diagnostic logs, but are not successful audits.
        # Only copy the sanitized bundle after all verification has succeeded.
        if outcome != "failed" and outcome != "interrupted":
            folder = self.pending / "sanitized"
            folder.mkdir(mode=0o700)
            for name, data in zip(("sanitized.json", "sanitized.txt", "SHA256SUMS"),
                                  self.sanitized_files):
                write_file(folder / name, data)
        verified_count = len(self.verified)
        result = {
            "metadata": {"module": "audit", "version": self.version, "schema_version": 1,
                         "run_id": self.run_id, "started_at": self.generated, "finished_at": utc_now(),
                         "mode": "existing" if self.options.existing else "refresh",
                         "publication_approved": False},
            "summary": {"status": outcome, "expected_inputs": len(INPUTS),
                        "verified_inputs": verified_count,
                        "sanitized_snapshot": self.snapshot_name if outcome.startswith("completed") else None,
                        "review": self.sanitized if outcome.startswith("completed") else None,
                        "failed_stage": self.current if self.reason else None, "failure_reason": self.reason},
            "stages": self.records,
            "limitations": [
                "Observational audit, not a backup, restore test, security certification or deployment approval.",
                "Private logs may contain original inventory identifiers; do not publish any audit files.",
                "Refresh runs replace individual discovery reports via existing collectors; not a transactional refresh.",
                "Legacy reports without locks use fingerprint checks; do not run standalone discovery concurrently.",
                "Checksums detect corruption, not malicious changes to both report and manifest.",
                "Existing mode does not establish freshness; unknown or partial collection requires review.",
            ],
        }
        write_file(self.pending / "audit.json", json_bytes(result))
        write_file(self.pending / "audit.txt", b"AKWI v0.3.0 - CENTRALIZED AUDIT\nPrivate report\n\n" + json_bytes(result))
        entries = []
        for path in sorted(self.pending.rglob("*")):
            if path.is_dir():
                continue
            _, digest, _ = read_private(path, MAX_REPORT, retain=False)
            entries.append(digest + "  " + path.relative_to(self.pending).as_posix() + "\n")
        write_file(self.pending / "SHA256SUMS", "".join(entries).encode("ascii"))
        destination = self.audit_dir / self.run_id
        ensure(not destination.exists() and not destination.is_symlink(), "audit run name collision")
        os.rename(self.pending, destination)
        self.pending = None
        print("Audit snapshot:", destination)
        print(json_bytes(result["summary"]).decode("utf-8"), end="")

    def run(self):
        self.preflight()
        private_dir(self.reports, create=True)
        private_dir(self.discovery, create=True)
        private_dir(self.audit_dir, create=True)
        with contextlib.ExitStack() as stack:
            acquire_lock(stack, self.reports / ".audit.lock", exclusive=True, create=True)
            self.pending = Path(tempfile.mkdtemp(prefix=".pending-", dir=self.audit_dir))
            (self.pending / "logs").mkdir(mode=0o700)
            outcome = "failed"
            try:
                self.execute(stack)
                review = self.sanitized
                needs_review = bool(review["partial_modules"] or review["unknown_completeness_modules"]
                                    or review["registry_input_review_required"] or review["registry_source_review_required"])
                outcome = "completed_with_review" if needs_review else "completed"
            except (KeyboardInterrupt, Interrupted):
                outcome = "interrupted"
                self.reason = "interrupted by signal"
            except (AuditError, OSError, ValueError, RecursionError) as exc:
                self.reason = str(exc) if isinstance(exc, AuditError) else type(exc).__name__
            if self.reason and self.current in self.records:
                row = self.records[self.current]
                if row["status"] not in ("timeout", "failed"):
                    row["status"] = "interrupted" if outcome == "interrupted" else "failed"
                row["integrity_verified"] = False
            try:
                self.finalize(outcome)
            finally:
                if self.pending is not None and self.pending.exists():
                    # Keep a private incomplete staging directory on publication failure.
                    print("[ERROR] Audit publication incomplete; private staging retained.", file=sys.stderr)
            if outcome == "interrupted":
                return 130
            if outcome == "failed":
                return 1
            return 2 if self.options.strict and outcome == "completed_with_review" else 0

def main():
    root = Path(sys.argv[1])
    version = sys.argv[2]
    parser = Parser(description="AKWI centralized audit")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--existing", action="store_true")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--timeout", type=int, default=180)
    options = parser.parse_args(sys.argv[3:])
    ensure(1 <= options.timeout <= 900, "timeout must be 1–900 seconds")
    if options.dry_run:
        print("Mode:", "existing" if options.existing else "refresh")
        print("Timeout per script:", options.timeout, "seconds")
        for m in STAGES:
            print("VERIFY" if options.existing and m != "sanitize" else "RUN", SCRIPTS[m])
        print("Dry run: no collectors, reports or logs created.")
        return 0
    signal.signal(signal.SIGTERM, signal_handler)
    signal.signal(signal.SIGINT, signal_handler)
    return Audit(root, version, options).run()

try:
    sys.exit(main())
except (KeyboardInterrupt, Interrupted):
    print("[ERROR] Audit interrupted.", file=sys.stderr)
    sys.exit(130)
except (AuditError, OSError, ValueError, RecursionError) as exc:
    print("[ERROR] " + (str(exc) if isinstance(exc, AuditError) else type(exc).__name__),
          file=sys.stderr)
    sys.exit(1)
PYTHON
