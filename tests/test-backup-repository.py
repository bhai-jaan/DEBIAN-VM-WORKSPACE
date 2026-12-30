#!/usr/bin/env python3
"""AKWI offline repository readiness regression tests: synthetic inventories, no backups."""
import datetime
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
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import yaml

SCRIPT = Path(sys.argv.pop(1) if len(sys.argv)>1 and not sys.argv[1].startswith("-")
              else "scripts/backup-repository.sh").resolve()
ROOT = SCRIPT.parent.parent
COMMON = SCRIPT.parent/"lib/common.sh"
PRE = ROOT/"scripts/backup-preflight.sh"
POLICY = ROOT/"config/backup-policy.yml"
EXCLUSIONS = ROOT/"config/exclusions.yml"
CODE = SCRIPT.read_text().split("<<'PYTHON'\n",1)[1].split("\nPYTHON\n",1)[0]
NAMESPACE = {"__name__":"fixture"}
# Load functions only, without the executable entrypoint.
exec(compile(CODE.rsplit("\ntry:\n    sys.exit(main())",1)[0],str(SCRIPT),"exec"),NAMESPACE)
SECRET = "PRIVATE_FIXTURE_PASSWORD_DO_NOT_LEAK"
ID = "compose-"+"a"*20
CID = "filesystem-"+"b"*20
GIB = 1024**3

def mkdir(path):
    path.mkdir(mode=0o700,parents=True,exist_ok=True)
    path.chmod(0o700)

def put(path,data):
    path.write_bytes(data)
    path.chmod(0o600)

def dump(path,data):
    put(path,(json.dumps(data)+"\n").encode())

class RepositoryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name)
        self.root=self.base/"akwi"
        self.source=self.base/"project"
        self.target=self.base/"destination"
        for path in (self.root, self.source, self.target, self.root/".git",
                     self.root/"scripts/lib",self.root/"config",
                     self.root/"reports",self.root/"reports/discovery",self.root/"reports/registry"):
            mkdir(path)
        (self.root/"ansible.cfg").touch()
        for source,dest in ((SCRIPT,self.root/"scripts/backup-repository.sh"),
                            (PRE,self.root/"scripts/backup-preflight.sh"),
                            (COMMON,self.root/"scripts/lib/common.sh"),
                            (POLICY,self.root/"config/backup-policy.yml"),
                            (EXCLUSIONS,self.root/"config/exclusions.yml")):
            shutil.copyfile(source,dest)
            dest.chmod(0o600)
        (self.root/"scripts/backup-preflight.sh").chmod(0o755)
        (self.root/"scripts/backup-repository.sh").chmod(0o755)
        self.reports=self.root/"reports"
        self.output=self.reports/"backup-repository"
        self.bin=self.base/"bin"
        self.bin.mkdir()
        for name in ("docker","mysql","psql","mysqldump","pg_dump","restic","systemctl","sudo","tar","rsync"):
            path=self.bin/name
            path.write_text("#!/bin/sh\nprintf called >> '"+str(self.base/"unexpected")+"'; exit 91\n")
            path.chmod(0o755)
        self.env=dict(os.environ,PATH=str(self.bin)+os.pathsep+os.environ["PATH"])
        self.fixture()
        self.password_dir=self.base/"private-credentials"
        mkdir(self.password_dir)
        self.password=self.password_dir/"password"
        put(self.password,SECRET.encode())

    def folder(self,m):
        return self.reports/m if m=="registry" else self.reports/"discovery"/m

    def pair(self,m,data):
        folder=self.folder(m)
        mkdir(folder)
        lock=folder.parent/("."+m+".lock")
        put(lock,b"")
        dump(folder/(m+".json"),data)
        put(folder/(m+".txt"),SECRET.encode())
        self.rehash(m)

    def rehash(self,m):
        folder=self.folder(m)
        manifest="".join(hashlib.sha256((folder/n).read_bytes()).hexdigest()+"  "+n+"\n"
                         for n in (m+".json",m+".txt"))
        put(folder/"SHA256SUMS",manifest.encode())
        return hashlib.sha256((folder/(m+".json")).read_bytes()).hexdigest()

    def fixture(self,stale=False,partial=False,skew=False,mismatch=False,ambiguous=False):
        now=datetime.datetime.now(datetime.timezone.utc)
        if stale:
            now-=datetime.timedelta(hours=25)
        def metadata(m,offset=0):
            return {"module":"project-registry" if m=="registry" else m+"-discovery",
                    "version":"0.3.0","schema_version":1,
                    "generated_at":(now+datetime.timedelta(minutes=offset)).isoformat()}
        db={"name":"mysql-1","engine":"mysql","state":"running","health":"healthy",
            "evidence":"image-name","association":"compose_label_and_container_metadata",
            "mounts":[{"Type":"volume","Name":"demo_data","Source":str(self.base/"data"),
                       "Destination":"/var/lib/mysql","RW":True}],
            "backup_tools":{"mysqldump":{"status":"not_checked","version":None}},"secret":SECRET}
        self.pair("application",{"metadata":metadata("application"),
                   "summary":{"partial_collection":partial},"collection_status":{"scan":"unavailable" if partial else "ok"}})
        self.pair("database",{"metadata":metadata("database",-90 if skew else 0),
                   "summary":{"partial_collection":False},"collection_status":{"scan":"ok"},
                   "docker_databases":[db]})
        row={"id":ID,"name":"demo","kind":"compose","working_directory":str(self.source),
             "source_status":"ambiguous_relocation" if ambiguous else "observed_path_match",
             "source_candidate":None if ambiguous else {"path":str(self.source)},
             "containers":[{"name":"mysql-1","database_hint":"mysql"}],"databases":[db],
             "sqlite_candidates":[],"management_enabled":False,"source_approved":False}
        candidate={"id":CID,"name":"copy","kind":"filesystem_candidate",
                   "working_directory":str(self.base/"copy"),"source_status":"candidate_only",
                   "source_candidate":None,"containers":[],"databases":[],"sqlite_candidates":[]}
        self.pair("registry",{"metadata":metadata("registry"),
                  "summary":{"project_records":2,"input_review_required":False},
                  "input_reports":{m:{"checksum_verified":True,"sha256":"0"*64 if mismatch else self.rehash(m)}
                                   for m in ("application","database")},
                  "projects":[row,candidate],"native_services":[{"active":"active","unit_file_state":"enabled"},
                                {"active":"active","unit_file_state":"alias"}],
                  "unassigned_docker_databases":[],"unassigned_sqlite_candidates":[]})

    def invoke(self,*args,code=0):
        p=subprocess.run(["bash",str(self.root/"scripts/backup-repository.sh"),*args],
                         cwd=self.root,env=self.env,capture_output=True,text=True,timeout=15)
        self.assertEqual(p.returncode,code,p.stdout+p.stderr)
        self.assertFalse((self.base/"unexpected").exists())
        self.assertNotIn(SECRET,p.stdout+p.stderr)
        return p

    def snapshots(self):
        return set(p for p in self.output.glob("*") if p.is_dir() and not p.name.startswith("."))

    def run_report(self,*args,code=0):
        old=self.snapshots()
        self.invoke(*args,code=code)
        new=self.snapshots()-old
        self.assertEqual(len(new),1)
        path=new.pop()
        for p in (self.output,path):
            self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o700)
        for p in path.iterdir():
            self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o600)
            self.assertNotIn(SECRET,p.read_text())
        check=subprocess.run(["sha256sum","--check","--strict","SHA256SUMS"],cwd=path,
                             capture_output=True,text=True,timeout=5)
        self.assertEqual(check.returncode,0,check.stdout+check.stderr)
        data = json.loads((path/"repository.json").read_text())
        self.assertFalse(data["metadata"]["repository_initialization_authorized"])
        self.assertFalse(data["metadata"]["repository_initialized"])
        self.assertFalse(data["metadata"]["repository_write_attempted"])
        self.assertFalse(data["metadata"]["restic_invoked"])
        self.assertFalse(data["metadata"]["backup_execution_authorized"])
        self.assertFalse(data["credential"]["contents_read"])
        pre = self.reports/"backup-preflight"/data["preflight"]["run_id"]/"preflight.json"
        self.assertEqual(hashlib.sha256(pre.read_bytes()).hexdigest(),data["preflight"]["sha256"])
        return data

    def policy(self):
        return yaml.safe_load((self.root/"config/backup-policy.yml").read_text())

    def override(self,policy):
        path=self.base/"local-policy.yml"
        put(path,yaml.safe_dump(policy).encode())
        return str(path)

    def approve(self,policy):
        policy["approved_projects"]=[{"id":ID,"source_path":str(self.source),
                                      "estimated_backup_bytes":GIB}]
        return policy

    def test_default_blocked_and_strict(self):
        data = self.run_report("--dry-run")
        self.assertEqual(data["summary"]["status"],"blocked")
        self.assertEqual(data["summary"]["verified_inputs"],3)
        self.assertEqual(data["destination"]["layout_status"],"not_inspected")
        self.assertEqual(set(data["blockers"]),{"NO_EXPLICIT_PROJECT_APPROVAL",
                       "DESTINATION_NOT_CONFIGURED","PASSWORD_FILE_NOT_CONFIGURED"})
        self.assertEqual(list(self.target.iterdir()),[])
        self.run_report("--strict",code=2)

    def test_empty_same_filesystem_password_metadata(self):
        old = self.password.stat()
        result = self.run_report("--destination",str(self.target),"--password-file",str(self.password))
        self.assertTrue(result["credential"]["safe_metadata_observed"])
        self.assertFalse(result["credential"]["password_validated"])
        self.assertEqual(result["destination"]["layout_status"],"empty")
        self.assertIn("DESTINATION_SAME_FILESYSTEM",result["blockers"])
        self.assertIn("INDEPENDENT_STORAGE_NOT_CONFIRMED",result["blockers"])
        self.assertFalse(result["summary"]["initialization_review_candidate"])
        self.assertNotIn(str(self.password),json.dumps(result))
        self.assertNotIn(str(self.target),json.dumps(result))
        self.assertEqual(old.st_atime_ns,self.password.stat().st_atime_ns)
        self.assertEqual(old.st_mtime_ns,self.password.stat().st_mtime_ns)
        self.assertEqual(list(self.target.iterdir()),[])

    def layout_fixture(self):
        for name in ("data","index","keys","locks","snapshots"):
            mkdir(self.target/name)
        put(self.target/"config",SECRET.encode())

    def test_existing_layout_never_authenticates_or_initializes(self):
        self.layout_fixture()
        put(self.target/"keys"/"keydata",SECRET.encode())
        before = {p:(p.stat().st_atime_ns,p.stat().st_mtime_ns,p.stat().st_size)
                  for p in (self.target/"config",self.target/"keys"/"keydata")}
        data = self.run_report("--destination",str(self.target),"--password-file",str(self.password))
        self.assertEqual(data["destination"]["layout_status"],"restic_layout_unverified")
        self.assertIn("EXISTING_REPOSITORY_REQUIRES_AUTHENTICATED_VERIFICATION",data["blockers"])
        self.assertFalse(data["destination"]["repository_initialized_verified"])
        self.assertFalse(data["destination"]["encryption_verified"])
        self.assertFalse(data["destination"]["repository_authentication_verified"])
        self.assertEqual(before,{p:(p.stat().st_atime_ns,p.stat().st_mtime_ns,p.stat().st_size) for p in before})

    def test_foreign_partial_and_symlink_layout(self):
        put(self.target/"unrelated",b"keep")
        data = self.run_report("--destination",str(self.target))
        self.assertEqual(data["destination"]["layout_status"],"foreign_nonempty")
        self.assertIn("REPOSITORY_DIRECTORY_NOT_EMPTY",data["blockers"])
        self.assertTrue((self.target/"unrelated").exists())
        (self.target/"unrelated").unlink()
        put(self.target/"config",SECRET.encode())
        data = self.run_report("--destination",str(self.target))
        self.assertEqual(data["destination"]["layout_status"],"partial_or_unsafe")
        self.layout_fixture()
        (self.target/"config").unlink()
        (self.target/"config").symlink_to(self.password)
        data = self.run_report("--destination",str(self.target))
        self.assertEqual(data["destination"]["layout_status"],"partial_or_unsafe")

    def test_unsafe_layout_permissions_and_hardlink(self):
        self.layout_fixture()
        (self.target/"keys").chmod(0o755)
        data = self.run_report("--destination",str(self.target))
        self.assertEqual(data["destination"]["layout_status"],"partial_or_unsafe")
        (self.target/"keys").chmod(0o700)
        os.link(self.target/"config",self.base/"hardlink")
        data = self.run_report("--destination",str(self.target))
        self.assertEqual(data["destination"]["layout_status"],"partial_or_unsafe")

    def test_destination_missing_overlap_symlink_permissions(self):
        missing = self.base/"missing"
        data = self.run_report("--destination",str(missing))
        self.assertIn("DESTINATION_MISSING_OR_UNSAFE",data["blockers"])
        self.assertFalse(missing.exists())
        data = self.run_report("--destination",str(self.source))
        self.assertIn("DESTINATION_OVERLAPS_PROTECTED_PATH",data["blockers"])
        link = self.base/"link"
        link.symlink_to(self.target,target_is_directory=True)
        data = self.run_report("--destination",str(link))
        self.assertIn("DESTINATION_MISSING_OR_UNSAFE",data["blockers"])
        self.target.chmod(0o755)
        data = self.run_report("--destination",str(self.target))
        self.assertIn("DESTINATION_NOT_PRIVATE_OWNER_DIRECTORY",data["blockers"])
        self.assertEqual(data["destination"]["layout_status"],"not_inspected")

    def test_password_unsafe_missing_and_overlap(self):
        p = self.password
        p.chmod(0o644)
        data = self.run_report("--password-file",str(p))
        self.assertIn("PASSWORD_FILE_METADATA_UNSAFE",data["blockers"])
        p.chmod(0o600)
        self.password_dir.chmod(0o755)
        data = self.run_report("--password-file",str(p))
        self.assertIn("PASSWORD_FILE_METADATA_UNSAFE",data["blockers"])
        self.password_dir.chmod(0o700)
        link = self.password_dir/"link"
        link.symlink_to(p)
        data = self.run_report("--password-file",str(link))
        self.assertIn("PASSWORD_FILE_METADATA_UNSAFE",data["blockers"])
        link.unlink()
        os.link(p,link)
        data = self.run_report("--password-file",str(p))
        self.assertIn("PASSWORD_FILE_METADATA_UNSAFE",data["blockers"])
        data = self.run_report("--password-file",str(self.password_dir/"missing"))
        self.assertIn("PASSWORD_FILE_MISSING_OR_UNSAFE",data["blockers"])
        put(self.target/"password",SECRET.encode())
        data = self.run_report("--destination",str(self.target),"--password-file",str(self.target/"password"))
        self.assertIn("PASSWORD_FILE_OVERLAPS_PROTECTED_PATH",data["blockers"])

    def test_stale_and_partial_defer_inspection(self):
        self.fixture(stale=True,partial=True)
        data = self.run_report("--destination",str(self.target))
        self.assertIn("DESTINATION_INSPECTION_DEFERRED_INVENTORY_REVIEW",data["blockers"])
        self.assertEqual(data["destination"]["layout_status"],"not_inspected")

    def test_path_bound_attestation(self):
        policy = self.policy()
        policy["destination"].update(path=str(self.target),independent_storage_confirmed=True)
        data = self.run_report("--policy",self.override(policy),"--password-file",str(self.password))
        self.assertTrue(data["destination"]["independent_storage_confirmed"])
        self.assertIn("DESTINATION_SAME_FILESYSTEM",data["blockers"])
        other = self.base/"other"
        mkdir(other)
        data = self.run_report("--policy",self.override(policy),"--destination",str(other))
        self.assertFalse(data["destination"]["independent_storage_confirmed"])
        self.assertIn("INDEPENDENT_STORAGE_NOT_CONFIRMED",data["blockers"])

    def test_capacity_math_and_nested_mount_deferral(self):
        policy = self.approve(self.policy())
        policy["approved_projects"][0]["estimated_backup_bytes"] = 20*GIB
        fake_pre = {"destination":{"required_free_bytes":25*GIB},"blockers":[]}
        fake_vfs = SimpleNamespace(f_bavail=1,f_frsize=1,f_flag=0)
        with patch.object(os,"fstatvfs",return_value=fake_vfs), \
             patch.dict(NAMESPACE,{"mountpoints":lambda:{Path("/"),self.target/"nested"}}):
            result = NAMESPACE["inspect_destination"](self.target,policy,{self.source},self.root,fake_pre)
        self.assertEqual(result["required_free_bytes"],25*GIB)
        self.assertIn("DESTINATION_INSUFFICIENT_FREE_SPACE",result["findings"])
        self.assertIn("DESTINATION_NESTED_MOUNT_REVIEW",result["findings"])
        self.assertEqual(result["layout_status"],"not_inspected")
        fake_pre["destination"]["required_free_bytes"] = 1
        with self.assertRaises(NAMESPACE["Refusal"]):
            NAMESPACE["inspect_destination"](self.target,policy,{self.source},self.root,fake_pre)

    def test_layout_and_password_never_open_regular_files(self):
        self.layout_fixture()
        real_open = os.open
        def directory_only(path,flags,*args,**kwargs):
            self.assertTrue(flags & os.O_DIRECTORY)
            return real_open(path,flags,*args,**kwargs)
        with patch.object(os,"open",side_effect=directory_only):
            fd = NAMESPACE["open_directory"](self.target)
            try:
                self.assertEqual(NAMESPACE["layout"](fd,os.fstat(fd).st_dev),"restic_layout_unverified")
            finally:
                os.close(fd)
            data = NAMESPACE["inspect_password_file"](self.password,self.target,{self.source,self.root})
        self.assertTrue(data["safe_metadata_observed"])

    def test_layout_entry_limit(self):
        for n in range(257):
            (self.target/("x"+str(n))).touch()
        data = self.run_report("--destination",str(self.target))
        self.assertEqual(data["destination"]["layout_status"],"entry_limit_exceeded")
        self.assertEqual(len(list(self.target.iterdir())),257)

    def test_corruption_and_policy_change_preserve_previous(self):
        self.run_report()
        before = {p:(p/"repository.json").read_bytes() for p in self.snapshots()}
        self.fixture(mismatch=True)
        self.invoke(code=1)
        self.fixture()
        with (self.folder("database")/"database.txt").open("ab") as f:
            f.write(b"corrupt")
        self.invoke(code=1)
        self.assertEqual(before,{p:(p/"repository.json").read_bytes() for p in self.snapshots()})

    def test_lock_and_unsafe_output(self):
        p = self.reports/".backup-repository.lock"
        put(p,b"")
        with p.open("rb") as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.invoke(code=1)
        self.output.symlink_to(self.target,target_is_directory=True)
        self.invoke(code=1)
        self.assertEqual(list(self.target.iterdir()),[])

    def test_unsafe_policy_and_mutation_options_refused(self):
        for arg in ("--init","--execute","--prune","--check"):
            self.invoke(arg,code=1)
        p = self.policy()
        p["backup_execution_enabled"] = True
        self.invoke("--policy",self.override(p),code=1)
        p = self.policy()
        p["destination"]["encryption_required"] = False
        self.invoke("--policy",self.override(p),code=1)
        self.assertEqual(self.snapshots(),set())

    def test_preflight_manifest_and_policy_binding(self):
        self.run_report()
        folder = next((self.reports/"backup-preflight").iterdir())
        data,digest = NAMESPACE["pair"](folder,"preflight")
        args = SimpleNamespace(policy=None)
        NAMESPACE["safe_config"](self.root,args,data)
        with (self.root/"config/exclusions.yml").open("ab") as f:
            f.write(b"# changed\n")
        with self.assertRaises(NAMESPACE["Refusal"]):
            NAMESPACE["safe_config"](self.root,args,data)
        with (folder/"preflight.txt").open("ab") as f:
            f.write(b"corrupt")
        with self.assertRaises(NAMESPACE["Refusal"]):
            NAMESPACE["pair"](folder,"preflight")

    def test_simulated_ready_never_authorizes_initialization(self):
        policy = self.approve(self.policy())
        policy["destination"].update(path=str(self.target),independent_storage_confirmed=True)
        actual = self.run_report("--policy",self.override(policy),"--password-file",str(self.password))
        path = self.reports/"backup-preflight"/actual["preflight"]["run_id"]
        pre = json.loads((path/"preflight.json").read_text())
        pre["blockers"] = []
        pre["summary"]["status"] = "ready_for_planning"
        docs = {m:json.loads((self.folder(m)/(m+".json")).read_text()) for m in ("application","database","registry")}
        fake_storage = {"layout_status":"empty","findings":[],"independent_storage_confirmed":True}
        args = SimpleNamespace(destination=None,password_file=str(self.password))
        with patch.dict(NAMESPACE,{"inspect_destination":lambda *a:fake_storage}), \
             patch.object(shutil,"which",return_value="/mock/restic"):
            data = NAMESPACE["make_plan"](self.root,docs,pre,policy,args,path,actual["preflight"]["sha256"])
        self.assertEqual(data["summary"]["status"],"ready_for_initialization_review")
        self.assertTrue(data["summary"]["initialization_review_candidate"])
        self.assertFalse(data["metadata"]["repository_initialization_authorized"])
        self.assertFalse(data["metadata"]["backup_execution_authorized"])
        self.assertFalse(data["metadata"]["repository_initialized"])

if __name__=="__main__":
    unittest.main(verbosity=2)
