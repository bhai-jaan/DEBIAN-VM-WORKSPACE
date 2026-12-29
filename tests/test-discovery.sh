#!/usr/bin/env bash
# AKWI v0.3.0 — OFFLINE CENTRALIZED AUDIT INTEGRATION TESTS
# Runs only synthetic collectors and the actual sanitizer in temporary repos.
set -Eeuo pipefail
umask 077

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    printf '%s\n' 'Usage: bash tests/test-discovery.sh [scripts/audit.sh]'
    exit 0
fi
if (($# > 1)); then
    printf '%s\n' 'Only one optional audit script path is supported.' >&2
    exit 1
fi
TEST_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
AUDIT_SCRIPT="${1:-$TEST_DIR/../scripts/audit.sh}"
python3 -I -S - "$AUDIT_SCRIPT" <<'PYTHON'
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

AUDIT = Path(sys.argv.pop(1)).resolve()
SANITIZE = AUDIT.parent / "sanitize.sh"
COMMON = AUDIT.parent / "lib" / "common.sh"
MODULES = ("os", "hardware", "storage", "network", "application", "database",
           "package", "service", "user", "development", "registry")
SCRIPTS = {m: m + "-discovery.sh" for m in MODULES if m != "registry"}
SCRIPTS["registry"] = "project-registry.sh"
SECRET = "PRIVATE_FIXTURE_USERNAME_AND_TOKEN"

# Only the fixture paths inside the temporary repo are accessed by this program.
COLLECTOR = r'''
import hashlib, json, os, sys, tempfile
from pathlib import Path
root, module = Path(sys.argv[1]), sys.argv[2]
folder = root / "reports" / ("registry" if module == "registry" else "discovery/" + module)
folder.mkdir(mode=0o700, parents=True, exist_ok=True)
folder.chmod(0o700)
if module not in ("os", "hardware", "storage"):
    lock = folder.parent / ("." + module + ".lock")
    lock.touch()
    lock.chmod(0o600)
with (root / "order").open("a") as f:
    f.write(module + "\n")
if (root / ("fail-" + module)).exists():
    print("PRIVATE_FIXTURE_USERNAME_AND_TOKEN")
    sys.exit(17)
if (root / ("no-refresh-" + module)).exists():
    sys.exit(0)
meta = {"module": "project-registry" if module == "registry" else module + "-discovery",
        "version": "0.3.0", "schema_version": 1}
partial = (root / ("partial-" + module)).exists()
data = {"metadata": meta, "summary": {"partial_collection": partial},
        "collection_status": {"fixture": "unavailable" if partial else "ok"},
        "private": "PRIVATE_FIXTURE_USERNAME_AND_TOKEN", "findings": []}
if module == "registry":
    data["summary"].update(source_review_required=int((root/"source-review").exists()),
                           input_review_required=(root/"input-review").exists())
    data["input_reports"] = {}
    for source in ("application", "database"):
        p = root / "reports" / "discovery" / source / (source + ".json")
        data["input_reports"][source] = {"checksum_verified": True,
                                            "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
    if (root / "bad-registry").exists():
        data["input_reports"]["application"]["sha256"] = "0"*64
    if (root / "unknown-registry").exists():
        data["summary"].pop("partial_collection")
        data.pop("collection_status")
payloads = {module + ".json": (json.dumps(data)+"\n").encode(),
            module + ".txt": b"PRIVATE_FIXTURE_USERNAME_AND_TOKEN\n"}
payloads["SHA256SUMS"] = "".join(hashlib.sha256(v).hexdigest()+"  "+k+"\n"
                              for k,v in payloads.items()).encode()
for name, payload in payloads.items():
    fd, temp = tempfile.mkstemp(dir=folder)
    with os.fdopen(fd, "wb") as f:
        f.write(payload)
    os.replace(temp, folder/name)
if (root / ("corrupt-" + module)).exists():
    with (folder / (module + ".txt")).open("ab") as f:
        f.write(b"corrupt")
print("PRIVATE_FIXTURE_USERNAME_AND_TOKEN")
'''

def mode(p):
    return stat.S_IMODE(p.stat().st_mode)

class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.scripts = self.root / "scripts"
        (self.scripts / "lib").mkdir(parents=True)
        (self.root / ".git").mkdir()
        (self.root / "ansible.cfg").touch()
        for source, target in ((AUDIT, self.scripts/"audit.sh"),
                               (SANITIZE, self.scripts/"sanitize.sh"),
                               (COMMON, self.scripts/"lib/common.sh")):
            shutil.copyfile(source, target)
            target.chmod(0o755 if target.name != "common.sh" else 0o644)
        (self.root/"fixture.py").write_text(COLLECTOR, encoding="utf-8")
        for m, filename in SCRIPTS.items():
            self.script(filename, '#!/usr/bin/env bash\nset -euo pipefail\numask 077\n'
                        'exec python3 -I -S fixture.py "$PWD" ' + m + '\n')
        self.reports = self.root/"reports"
        self.audit_dir = self.reports/"audit"
        self.bin = self.root/"bin"
        self.bin.mkdir()
        for name in ("sudo", "docker", "mysql", "psql", "apt", "systemctl",
                     "curl", "ssh", "virsh", "restic", "ansible-playbook"):
            p = self.bin/name
            p.write_text('#!/bin/sh\nprintf "%s\\n" called >> unexpected-command\nexit 99\n')
            p.chmod(0o755)
        self.env = dict(os.environ, PATH=str(self.bin)+os.pathsep+os.environ["PATH"])

    def script(self, name, content):
        p = self.scripts/name
        p.write_text(content, encoding="utf-8")
        p.chmod(0o755)

    def touch(self, name):
        (self.root/name).touch()

    def invoke(self, *args, code=0):
        result = subprocess.run(["bash", str(self.scripts/"audit.sh"), *args],
                                cwd=self.root, env=self.env, capture_output=True,
                                text=True, timeout=35)
        self.assertEqual(result.returncode, code, result.stdout+result.stderr)
        self.assertNotIn(SECRET, result.stdout+result.stderr)
        self.assertFalse((self.root/"unexpected-command").exists())
        return result

    def snapshots(self):
        return sorted(p for p in self.audit_dir.glob("*") if p.is_dir() and not p.name.startswith("."))

    def result(self, folder=None):
        if folder is None:
            folder = self.snapshots()[-1]
        return json.loads((folder/"audit.json").read_text())

    def order(self):
        p = self.root/"order"
        return p.read_text().splitlines() if p.exists() else []

    def check_integrity(self, folder):
        p = subprocess.run(["sha256sum", "--strict", "--check", "SHA256SUMS"],
                           cwd=folder, capture_output=True, text=True, timeout=5)
        self.assertEqual(p.returncode, 0, p.stdout+p.stderr)
        self.assertEqual(mode(folder), 0o700)
        for child in folder.rglob("*"):
            self.assertEqual(mode(child), 0o700 if child.is_dir() else 0o600)

    def test_dry_run_help_and_argument_validation(self):
        self.invoke("--help")
        self.invoke("--dry-run")
        self.invoke("--dry-run", "--existing")
        self.invoke("--timeout", "0", code=1)
        self.invoke("--module", SECRET, code=1)
        self.assertFalse(self.reports.exists())
        self.assertEqual(self.order(), [])

    def test_refresh_success_order_integrity_and_private_logs(self):
        self.invoke()
        self.assertEqual(self.order(), list(MODULES))
        self.assertEqual(len(self.snapshots()), 1)
        folder = self.snapshots()[0]
        result = self.result(folder)
        self.assertEqual(result["summary"]["status"], "completed")
        self.assertEqual(result["summary"]["verified_inputs"], 11)
        self.assertEqual(set(result["stages"]), set(MODULES)|{"sanitize"})
        self.assertTrue(all(v["integrity_verified"] for v in result["stages"].values()))
        self.assertNotIn(SECRET, (folder/"audit.json").read_text())
        self.assertNotIn(SECRET, (folder/"sanitized/sanitized.json").read_text())
        self.assertIn(SECRET, (folder/"logs/os.log").read_text())
        self.check_integrity(folder)
        self.assertEqual(mode(self.audit_dir), 0o700)

    def test_existing_snapshot_preserves_inputs_and_previous_run(self):
        self.invoke()
        previous = self.snapshots()[0]
        saved = (previous/"audit.json").read_bytes()
        before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for d in
                  (self.reports/"discovery", self.reports/"registry")
                  for p in d.rglob("*") if p.is_file()}
        self.invoke("--existing")
        self.assertEqual(self.order(), list(MODULES))
        self.assertEqual(len(self.snapshots()), 2)
        self.assertEqual((previous/"audit.json").read_bytes(), saved)
        self.assertEqual(before, {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in before})
        current = next(p for p in self.snapshots() if p != previous)
        self.assertEqual(self.result(current)["metadata"]["mode"], "existing")
        self.assertEqual(self.result(current)["stages"]["os"]["status"], "existing_verified")
        self.assertEqual([p.name for p in (current/"logs").iterdir()], ["sanitize.log"])
        self.check_integrity(current)

    def test_partial_unknown_and_registry_review_strict(self):
        self.touch("partial-network")
        self.touch("source-review")
        self.touch("input-review")
        self.touch("unknown-registry")
        self.invoke("--strict", code=2)
        result = self.result()
        self.assertEqual(result["summary"]["status"], "completed_with_review")
        review = result["summary"]["review"]
        self.assertEqual(review["partial_modules"], ["network"])
        self.assertEqual(review["unknown_completeness_modules"], ["registry"])
        self.assertTrue(review["registry_input_review_required"])
        self.assertEqual(review["registry_source_review_required"], 1)
        self.check_integrity(self.snapshots()[0])
        self.invoke("--existing")  # review is not a collection failure by default

    def test_failure_skips_downstream_and_preserves_previous(self):
        self.invoke()
        previous = self.snapshots()[0]
        saved = (previous/"audit.json").read_bytes()
        self.touch("fail-database")
        self.invoke(code=1)
        failed = next(p for p in self.snapshots() if p != previous)
        result = self.result(failed)
        self.assertEqual(result["summary"]["status"], "failed")
        self.assertEqual(result["summary"]["failed_stage"], "database")
        self.assertEqual(result["stages"]["database"]["exit_code"], 17)
        self.assertEqual(result["stages"]["registry"]["status"], "not_run")
        self.assertEqual(result["stages"]["sanitize"]["status"], "not_run")
        self.assertFalse((failed/"sanitized").exists())
        self.assertEqual((previous/"audit.json").read_bytes(), saved)
        self.check_integrity(failed)

    def test_corruption_and_no_new_report(self):
        self.invoke()
        previous = set(self.snapshots())
        self.touch("no-refresh-os")
        self.invoke(code=1)
        run = (set(self.snapshots())-previous).pop()
        self.assertEqual(self.result(run)["summary"]["failure_reason"],
                         "collector did not publish a new JSON report")
        (self.root/"no-refresh-os").unlink()
        self.touch("corrupt-storage")
        previous = set(self.snapshots())
        self.invoke(code=1)
        run = (set(self.snapshots())-previous).pop()
        self.assertEqual(self.result(run)["summary"]["failure_reason"], "report checksum mismatch")

    def test_registry_mismatch_and_missing_existing_inputs(self):
        self.invoke("--existing", code=1)
        self.touch("bad-registry")
        previous = set(self.snapshots())
        self.invoke(code=1)
        run = (set(self.snapshots())-previous).pop()
        result = self.result(run)
        self.assertEqual(result["summary"]["failed_stage"], "registry")
        self.assertEqual(result["stages"]["sanitize"]["status"], "not_run")

    def test_lock_contention_and_unsafe_input(self):
        self.invoke()
        lock = self.reports/".audit.lock"
        previous = set(self.snapshots())
        with lock.open("rb") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.invoke(code=1)
        self.assertEqual(set(self.snapshots()), previous)
        unit_lock = self.reports/"discovery/.network.lock"
        with unit_lock.open("rb") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.invoke("--existing", code=1)
        source = self.reports/"discovery/user/user.json"
        source.chmod(0o644)
        self.invoke("--existing", code=1)
        self.assertEqual(mode(source), 0o644)
        source.chmod(0o600)
        target = self.root/"original"
        source.rename(target)
        source.symlink_to(target)
        self.invoke("--existing", code=1)

    def test_timeout_including_nested_process_group(self):
        # A nested GNU timeout has its own process group in the child session.
        self.script("os-discovery.sh", '#!/usr/bin/env bash\n'
                    "timeout 20s bash -c 'sleep 3; touch late-marker'\n")
        started = time.monotonic()
        self.invoke("--timeout", "1", code=1)
        self.assertLess(time.monotonic()-started, 8)
        result = self.result()
        self.assertEqual(result["stages"]["os"]["status"], "timeout")
        self.assertEqual(result["stages"]["os"]["exit_code"], 124)
        time.sleep(3)
        self.assertFalse((self.root/"late-marker").exists())
        self.check_integrity(self.snapshots()[0])

    def test_reject_missing_sanitizer_snapshot_and_bounded_log(self):
        self.script("sanitize.sh", '#!/usr/bin/env bash\n'
                    "printf '%s\\n' 'PRIVATE_FIXTURE_USERNAME_AND_TOKEN'\n")
        self.invoke(code=1)
        self.assertEqual(self.result()["summary"]["failed_stage"], "sanitize")
        self.script("os-discovery.sh", '#!/usr/bin/env bash\n'
                    'python3 -c "print(\x27x\x27*3000000)"\n'
                    'exit 3\n')
        previous = set(self.snapshots())
        self.invoke(code=1)
        run = (set(self.snapshots())-previous).pop()
        self.assertTrue(self.result(run)["stages"]["os"]["log_truncated"])
        self.assertLess((run/"logs/os.log").stat().st_size, 2*1024*1024+100)

if __name__ == "__main__":
    if not all(p.is_file() for p in (AUDIT, SANITIZE, COMMON)):
        sys.exit("Expected audit.sh, sanitize.sh and lib/common.sh in scripts/")
    if os.geteuid() == 0:
        sys.exit("Run tests as workstation owner, not root")
    unittest.main(verbosity=2)
PYTHON
