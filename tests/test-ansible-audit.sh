#!/usr/bin/env bash
# AKWI v0.3.0 — Ansible audit tests. No real discovery or service commands.
set -Eeuo pipefail
umask 077
if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    printf '%s\n' 'Usage: bash tests/test-ansible-audit.sh [--offline] [playbooks/audit.yml]'
    exit 0
fi
TEST_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
python3 -I - "$TEST_DIR/../playbooks/audit.yml" "$@" <<'PYTHON'
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is required (normally installed with Ansible).")

parser = argparse.ArgumentParser()
parser.add_argument("--offline", action="store_true",
                    help="YAML and independent verifier tests only")
parser.add_argument("playbook", nargs="?", default=sys.argv[1])
args = parser.parse_args(sys.argv[2:])
PLAYBOOK = Path(args.playbook).resolve()
ANSIBLE = shutil.which("ansible-playbook")
if not args.offline and not ANSIBLE:
    sys.exit("ansible-playbook missing; use --offline for verifier tests only.")
if os.geteuid() == 0:
    sys.exit("Run as workstation owner, not root.")

# Reject duplicate YAML mapping keys, instead of silently accepting them.
class StrictLoader(yaml.SafeLoader):
    pass

def unique_mapping(loader, node):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        if key in result:
            raise ValueError("duplicate YAML key")
        result[key] = loader.construct_object(value_node)
    return result

StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)
PLAY = yaml.load(PLAYBOOK.read_text(encoding="utf-8"), Loader=StrictLoader)[0]
TASKS = PLAY["tasks"]
BLOCK = TASKS[-1]["block"]
COMMANDS = [task for task in BLOCK if "ansible.builtin.command" in task]
VERIFIER = COMMANDS[1]["ansible.builtin.command"]["argv"][4]
compile(VERIFIER, str(PLAYBOOK), "exec")

MODULES = ("os", "hardware", "storage", "network", "application", "database",
           "package", "service", "user", "development", "registry")
STAGES = MODULES + ("sanitize",)
SECRET = "PRIVATE_FIXTURE_SECRET_DO_NOT_PRINT"
RUN_ID = "20261229T051649Z-0123456789abcdef"

# Embed the fixture generator in the temporary repository. Only this mock
# executes during Ansible runtime tests; it never invokes the real audit.
FIXTURE = r'''
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys

MODULES = ("os", "hardware", "storage", "network", "application", "database",
           "package", "service", "user", "development", "registry")
STAGES = MODULES + ("sanitize",)
SECRET = "PRIVATE_FIXTURE_SECRET_DO_NOT_PRINT"

def private_dir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    path.chmod(0o700)

def put(path, data):
    path.write_bytes(data)
    path.chmod(0o600)

def serialized(data):
    return (json.dumps(data)+"\n").encode()

def manifest(root, names):
    lines = [hashlib.sha256((root/name).read_bytes()).hexdigest()+"  "+name+"\n"
             for name in sorted(names)]
    put(root/"SHA256SUMS", "".join(lines).encode())

def build(root, mode, review=False, issue="none", run_id=None):
    run_id = run_id or ("20261229T051649Z-"+secrets.token_hex(8))
    for directory in (root/"reports",root/"reports/audit"):
        private_dir(directory)
    path = root/"reports/audit"/run_id
    for directory in (path,path/"logs",path/"sanitized"):
        private_dir(directory)
    partial = ["network"] if review else []
    unknown = ["registry"] if review else []
    rows = {m: {"checksum_verified": True,
                "partial_collection": True if m in partial else None if m in unknown else False}
            for m in MODULES}
    rows["registry"]["summary_metrics"] = {
        "input_review_required": review, "source_review_required": int(review)}
    sanitized = {
        "metadata": {"module":"sanitize","version":"0.3.0","schema_version":1,
                     "profile":"aggregate-only","publication_approved":False},
        "summary": {"selected_modules":11,"verified_modules":11,"unselected_modules":0,
                    "modules":list(MODULES),"partial_modules":len(partial),
                    "unknown_completeness_modules":len(unknown)},
        "reports":rows,
    }
    audit = {
        "metadata":{"module":"audit","version":"0.3.0","schema_version":1,
                    "run_id":run_id,"mode":mode,"publication_approved":False},
        "summary":{"status":"completed_with_review" if review else "completed",
                   "expected_inputs":11,"verified_inputs":11,
                   "sanitized_snapshot":"20261229T051709Z-abcdef0123456789",
                   "failed_stage":None,"failure_reason":None,
                   "review":{"partial_modules":partial,"unknown_completeness_modules":unknown,
                             "registry_input_review_required":review,
                             "registry_source_review_required":int(review)}},
        "stages":{m:{"status":"existing_verified" if mode=="existing" and m!="sanitize"
                              else "completed","integrity_verified":True,
                     **({} if mode=="existing" and m!="sanitize" else {"exit_code":0})}
                  for m in STAGES},
    }
    if issue=="wrong-mode":
        audit["metadata"]["mode"]="refresh" if mode=="existing" else "existing"
    if issue=="wrong-stage":
        audit["stages"]["network"]["integrity_verified"]=False
    if issue=="wrong-count":
        sanitized["summary"]["verified_modules"]=10
    if issue=="wrong-review":
        audit["summary"]["review"]["registry_source_review_required"]=42
    put(path/"audit.json", serialized(audit))
    put(path/"audit.txt", b"private audit report\n")
    put(path/"sanitized/sanitized.json",serialized(sanitized))
    put(path/"sanitized/sanitized.txt", b"private sanitized report\n")
    manifest(path/"sanitized",["sanitized.json","sanitized.txt"])
    for m in (STAGES if mode=="refresh" else ("sanitize",)):
        put(path/"logs"/(m+".log"),SECRET.encode())
    names=[p.relative_to(path).as_posix() for p in path.rglob("*") if p.is_file()]
    manifest(path,names)
    if issue=="corrupt":
        put(path/"audit.txt",b"corrupt\n")
    if issue=="permissions":
        (path/"audit.json").chmod(0o644)
    if issue=="traversal":
        with (path/"SHA256SUMS").open("ab") as f:
            f.write(("0"*64+"  ../outside\n").encode())
    if issue=="symlink":
        old=path/"audit.txt"
        outside=root/"outside"
        old.rename(outside)
        old.symlink_to(outside)
    if issue=="duplicate":
        put(path/"audit.json", b'{"metadata":{},"metadata":{}}')
        manifest(path,names)
    return path

if __name__=="__main__":
    root=Path.cwd()
    argv=sys.argv[1:]
    (root/"invoked.json").write_text(json.dumps(argv))
    issue=(root/"issue").read_text().strip() if (root/"issue").exists() else "none"
    print(SECRET)
    if issue=="controller-failure":
        sys.exit(1)
    mode="existing" if "--existing" in argv else "refresh"
    review=issue=="review"
    path=build(root,mode,review,issue)
    if issue=="foreign-path":
        print("Audit snapshot: "+str(root/"other"/path.name))
    elif issue=="duplicate-path":
        print("Audit snapshot: "+str(path))
        print("Audit snapshot: "+str(path))
    else:
        print("Audit snapshot: "+str(path))
    sys.exit(2 if review and "--strict" in argv else 0)
'''

fixture_namespace = {"__name__":"fixture"}
exec(compile(FIXTURE, "fixture", "exec"), fixture_namespace)
build = fixture_namespace["build"]

class VerifierTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def verify(self, path, mode="existing", code=0, strict="false", ok=True):
        result = subprocess.run([sys.executable,"-I","-S","-c",VERIFIER,
                                 str(self.root),str(path),mode,str(code),strict],
                                capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode==0,ok,result.stdout+result.stderr)
        self.assertNotIn(SECRET,result.stdout+result.stderr)
        return json.loads(result.stdout) if ok else None

    def test_yaml_structure_and_safe_defaults(self):
        self.assertEqual(PLAY["hosts"],"localhost")
        self.assertEqual(PLAY["connection"],"local")
        self.assertIs(PLAY["become"],False)
        self.assertIs(PLAY["gather_facts"],False)
        self.assertEqual(PLAY["vars"]["akwi_audit_mode"],"existing")
        self.assertIs(PLAY["vars"]["akwi_audit_strict"],False)
        self.assertIn("not ansible_check_mode",TASKS[-1]["when"])
        for command in COMMANDS:
            self.assertTrue(command["no_log"])
            self.assertIn("argv",command["ansible.builtin.command"])
            self.assertFalse(command["ansible.builtin.command"]["expand_argument_vars"])

    def test_existing_snapshot_and_aggregate_output(self):
        path=build(self.root,"existing",run_id=RUN_ID)
        result=self.verify(path)
        self.assertEqual(result["verified_inputs"],11)
        self.assertEqual(result["verified_stages"],12)
        self.assertEqual(result["verified_files"],6)
        self.assertEqual(result["run_id"],RUN_ID)

    def test_refresh_snapshot_with_all_logs(self):
        path=build(self.root,"refresh")
        result=self.verify(path,"refresh")
        self.assertEqual(result["verified_files"],17)

    def test_review_and_strict_exit_consistency(self):
        path=build(self.root,"existing",review=True)
        result=self.verify(path)
        self.assertEqual(result["status"],"completed_with_review")
        self.assertEqual(result["partial_modules"],["network"])
        self.assertEqual(result["unknown_completeness_modules"],["registry"])
        self.verify(path,code=2,strict="true")
        self.verify(path,code=0,strict="true",ok=False)
        self.verify(path,code=2,ok=False)

    def test_checksum_manifest_and_duplicate_json_rejections(self):
        for issue in ("corrupt","traversal","duplicate"):
            with self.subTest(issue=issue):
                self.verify(build(self.root,"existing",issue=issue),ok=False)

    def test_schema_mode_stage_and_review_mismatch(self):
        for issue in ("wrong-mode","wrong-stage","wrong-count","wrong-review"):
            with self.subTest(issue=issue):
                self.verify(build(self.root,"existing",issue=issue),ok=False)

    def test_unsafe_path_permissions_symlink_and_extra_file(self):
        for issue in ("permissions","symlink"):
            with self.subTest(issue=issue):
                self.verify(build(self.root,"existing",issue=issue),ok=False)
        path=build(self.root,"existing")
        self.verify(self.root/"other"/path.name,ok=False)
        (path/"extra").touch()
        self.verify(path,ok=False)

@unittest.skipIf(args.offline,"offline mode: Ansible runtime tests not executed")
class AnsibleRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="akwi-ansible-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        (self.root/"playbooks").mkdir()
        (self.root/"scripts").mkdir()
        shutil.copyfile(PLAYBOOK,self.root/"playbooks/audit.yml")
        (self.root/"fixture.py").write_text(FIXTURE)
        script=self.root/"scripts/audit.sh"
        script.write_text('#!/usr/bin/env bash\nset -euo pipefail\numask 077\n'
                          'exec python3 -I -S fixture.py "$@"\n')
        script.chmod(0o755)
        (self.root/"inventory.ini").write_text(
            "[workstations]\nlocalhost ansible_connection=local "
            "ansible_python_interpreter="+sys.executable+"\n")
        (self.root/"ansible.cfg").write_text(
            "[defaults]\nretry_files_enabled=False\n"
            "host_key_checking=True\ninterpreter_python=auto_silent\n")
        self.env={k:v for k,v in os.environ.items() if not k.startswith("ANSIBLE_")}
        self.env.update(ANSIBLE_CONFIG=str(self.root/"ansible.cfg"),
                        ANSIBLE_LOCAL_TEMP=str(self.root/"local-tmp"),
                        ANSIBLE_REMOTE_TEMP=str(self.root/"remote-tmp"),
                        ANSIBLE_NOCOLOR="1",ANSIBLE_STDOUT_CALLBACK="default")
        self.cmd=[ANSIBLE,"-i",str(self.root/"inventory.ini"),
                  str(self.root/"playbooks/audit.yml")]

    def run_play(self,*extra,ok=True):
        result=subprocess.run(self.cmd+list(extra),cwd=self.root,env=self.env,
                              text=True,capture_output=True,timeout=90)
        self.assertEqual(result.returncode==0,ok,result.stdout+result.stderr)
        self.assertNotIn(SECRET,result.stdout+result.stderr)
        return result.stdout+result.stderr

    def invocation(self):
        return json.loads((self.root/"invoked.json").read_text())

    def issue(self,value):
        (self.root/"issue").write_text(value)

    def test_ansible_syntax_and_check_mode(self):
        self.run_play("--syntax-check")
        self.run_play("--check")
        self.assertFalse((self.root/"invoked.json").exists())
        self.assertFalse((self.root/"reports").exists())

    def test_default_existing_and_explicit_refresh(self):
        out=self.run_play()
        self.assertEqual(self.invocation(),["--existing","--timeout","180"])
        self.assertIn("verified_inputs",out)
        out=self.run_play("-e","akwi_audit_mode=refresh","-e","akwi_audit_timeout=300")
        self.assertEqual(self.invocation(),["--timeout","300"])
        self.assertIn("verified_stages",out)

    def test_plan_and_invalid_options_never_invoke(self):
        self.run_play("-e","akwi_audit_plan_only=true")
        self.run_play("-e","akwi_audit_mode=unknown",ok=False)
        self.run_play("-e","akwi_audit_timeout=0",ok=False)
        self.run_play("-e","akwi_audit_strict=maybe",ok=False)
        self.run_play("-e","ansible_connection=ssh",ok=False)
        self.run_play("-e","ansible_become=true",ok=False)
        self.assertFalse((self.root/"invoked.json").exists())
        self.assertFalse((self.root/"reports").exists())

    def test_strict_review_verifies_then_fails(self):
        self.issue("review")
        self.run_play()
        out=self.run_play("-e","akwi_audit_strict=true",ok=False)
        self.assertIn("--strict",self.invocation())
        self.assertIn("strict mode requires",out)
        self.assertIn("completed_with_review",out)

    def test_controller_failure_and_wrong_snapshot_rejected(self):
        for issue in ("controller-failure","foreign-path","duplicate-path","corrupt"):
            with self.subTest(issue=issue):
                self.issue(issue)
                self.run_play(ok=False)

if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]],verbosity=2)
PYTHON
