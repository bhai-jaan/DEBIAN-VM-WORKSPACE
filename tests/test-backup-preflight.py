#!/usr/bin/env python3
"""AKWI offline preflight regression tests: synthetic inventories, no backups."""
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
              else "scripts/backup-preflight.sh").resolve()
ROOT = SCRIPT.parent.parent
COMMON = SCRIPT.parent/"lib/common.sh"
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

class PreflightTests(unittest.TestCase):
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
        for source,dest in ((SCRIPT,self.root/"scripts/backup-preflight.sh"),
                            (COMMON,self.root/"scripts/lib/common.sh"),
                            (POLICY,self.root/"config/backup-policy.yml"),
                            (EXCLUSIONS,self.root/"config/exclusions.yml")):
            shutil.copyfile(source,dest)
            dest.chmod(0o600)
        (self.root/"scripts/backup-preflight.sh").chmod(0o755)
        self.reports=self.root/"reports"
        self.output=self.reports/"backup-preflight"
        self.bin=self.base/"bin"
        self.bin.mkdir()
        for name in ("docker","mysql","psql","mysqldump","pg_dump","restic","systemctl","sudo","tar","rsync"):
            path=self.bin/name
            path.write_text("#!/bin/sh\nprintf called >> '"+str(self.base/"unexpected")+"'; exit 91\n")
            path.chmod(0o755)
        self.env=dict(os.environ,PATH=str(self.bin)+os.pathsep+os.environ["PATH"])
        self.fixture()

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
        p=subprocess.run(["bash",str(self.root/"scripts/backup-preflight.sh"),*args],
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
        return json.loads((path/"preflight.json").read_text())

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

    def test_default_blocked_private_report_and_unchanged_sources(self):
        before={p:(p.read_bytes(),p.stat().st_mtime_ns) for p in self.reports.rglob("*") if p.is_file()}
        result=self.run_report()
        self.assertEqual(result["summary"]["status"],"blocked")
        self.assertEqual(result["summary"]["verified_inputs"],3)
        self.assertEqual(result["summary"]["native_active_service_candidates"],1)
        self.assertEqual(result["summary"]["explicitly_approved_projects"],0)
        self.assertFalse(result["metadata"]["backup_execution_authorized"])
        self.assertIn("DESTINATION_NOT_CONFIGURED",result["blockers"])
        self.assertIn("NO_EXPLICIT_PROJECT_APPROVAL",result["blockers"])
        self.assertEqual(before,{p:(p.read_bytes(),p.stat().st_mtime_ns) for p in before})
        self.assertEqual(list(self.source.iterdir()),[])
        self.assertEqual(list(self.target.iterdir()),[])
        self.run_report("--strict",code=2)

    def test_destination_same_filesystem_overlap_and_missing(self):
        result=self.run_report("--destination",str(self.target))
        self.assertIn("DESTINATION_SAME_FILESYSTEM",result["blockers"])
        self.assertIn("INDEPENDENT_STORAGE_NOT_CONFIRMED",result["blockers"])
        self.assertTrue(result["destination"]["exists_safe_directory"])
        self.assertEqual(list(self.target.iterdir()),[])
        for path,blocker in ((self.source,"DESTINATION_OVERLAPS_PROJECT_OR_AKWI"),
                             (self.base/"missing","DESTINATION_MISSING_OR_UNSAFE")):
            self.assertIn(blocker,self.run_report("--destination",str(path))["blockers"])

    def test_approval_and_ambiguous_source(self):
        pol=self.approve(self.policy())
        result=self.run_report("--policy",self.override(pol))
        p=next(p for p in result["projects"] if p["id"]==ID)
        self.assertTrue(p["planning_candidate"])
        self.assertTrue(p["databases"][0]["persistent_storage_hint"])
        self.assertFalse(p["databases"][0]["tool_version_probe_ok"])
        self.assertFalse(p["databases"][0]["authentication_verified"])
        self.fixture(ambiguous=True)
        result=self.run_report("--policy",self.override(pol))
        p=next(p for p in result["projects"] if p["id"]==ID)
        self.assertIn("SOURCE_ASSOCIATION_REVIEW",p["findings"])
        self.assertFalse(p["planning_candidate"])
        self.assertIn("APPROVED_PROJECT_REVIEW_REQUIRED",result["blockers"])

    def test_mismatched_and_unknown_approval(self):
        pol=self.approve(self.policy())
        pol["approved_projects"][0]["source_path"]=str(self.base/"different")
        result=self.run_report("--policy",self.override(pol))
        self.assertIn("APPROVED_SOURCE_PATH_MISMATCH",result["projects"][0]["findings"])
        pol["approved_projects"][0]["id"]="compose-"+"c"*20
        result=self.run_report("--policy",self.override(pol))
        self.assertIn("APPROVAL_ID_NOT_OBSERVED",result["blockers"])

    def test_stale_partial_and_skew(self):
        self.fixture(stale=True,partial=True,skew=True)
        result=self.run_report()
        for code in ("STALE_OR_FUTURE_INVENTORY","PARTIAL_APPLICATION_DATABASE_INVENTORY",
                     "REGISTRY_INPUT_REVIEW_REQUIRED"):
            self.assertIn(code,result["blockers"])

    def test_corruption_provenance_and_previous_preservation(self):
        self.run_report()
        previous=self.snapshots()
        saved={p:(p/"preflight.json").read_bytes() for p in previous}
        self.fixture(mismatch=True)
        self.invoke(code=1)
        self.fixture()
        with (self.folder("database")/"database.txt").open("ab") as f:
            f.write(b"corrupt")
        self.invoke(code=1)
        self.assertEqual(previous,self.snapshots())
        self.assertEqual(saved,{p:(p/"preflight.json").read_bytes() for p in previous})

    def test_policy_and_exclusion_fail_closed(self):
        for change in ("execution","prune","bad_type","unsafe_copy"):
            p=self.policy()
            if change=="execution":
                p["backup_execution_enabled"]=True
            if change=="prune":
                p["retention"]["automatic_prune_enabled"]=True
            if change=="bad_type":
                p["destination"]["minimum_free_gib"]=True
            if change=="unsafe_copy":
                p["databases"]["allow_live_database_directory_copy"]=True
            self.invoke("--policy",self.override(p),code=1)
        p=Path(self.override(self.policy()))
        with p.open("ab") as f:
            f.write(b"schema_version: 1\n")
        self.invoke("--policy",str(p),code=1)
        p=self.root/"config/exclusions.yml"
        rules=yaml.safe_load(p.read_text())
        rules["source_archive"]["excluded_file_basenames"].remove(".env")
        put(p,yaml.safe_dump(rules).encode())
        self.invoke(code=1)
        self.assertEqual(self.snapshots(),set())

    def test_lock_unsafe_permissions_and_symlinks(self):
        with (self.reports/"discovery/.database.lock").open("rb") as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.invoke(code=1)
        p=self.folder("application")/"application.json"
        p.chmod(0o644)
        self.invoke(code=1)
        p.chmod(0o600)
        old=self.base/"original"
        p.rename(old)
        p.symlink_to(old)
        self.invoke(code=1)
        self.assertEqual(self.snapshots(),set())

    def test_exclusion_reference_and_destination_capacity_math(self):
        dirs,files,_=NAMESPACE["load_exclusions"](self.root/"config/exclusions.yml")
        for path in ("backend/.env","src/.ENV.production","keys/private.pem","node_modules/x.js",
                     "a/BACKUPS/dump.sql","db/data.sqlite-wal","logs/a.txt"):
            self.assertTrue(NAMESPACE["excluded"](path,dirs,files),path)
        for path in ("package-lock.json","backend/requirements.txt","Dockerfile","compose.yaml","src/index.py"):
            self.assertFalse(NAMESPACE["excluded"](path,dirs,files),path)
        pol=self.approve(self.policy())
        pol["destination"]["minimum_free_gib"]=10
        pol["destination"]["reserved_free_gib"]=5
        result=NAMESPACE["destination_check"](self.root,self.target,pol,[self.source],20*GIB)
        self.assertEqual(result["required_free_bytes"],25*GIB)
        fake=type("FakeVFS",(),{"f_bavail":1,"f_frsize":1,"f_flag":0})()
        with patch.object(os,"statvfs",return_value=fake):
            result=NAMESPACE["destination_check"](self.root,self.target,pol,[self.source],GIB)
        self.assertIn("DESTINATION_INSUFFICIENT_FREE_SPACE",result["findings"])

    def test_distinct_destination_requires_path_bound_attestation(self):
        pol=self.approve(self.policy())
        pol["destination"].update(path=str(self.target),independent_storage_confirmed=True)
        source_dev=self.root.stat().st_dev
        fake_dir=SimpleNamespace(st_dev=source_dev+1,st_uid=os.geteuid(),st_mode=stat.S_IFDIR|0o700)
        real=NAMESPACE["existing_directory"]
        vfs=SimpleNamespace(f_bavail=200*GIB,f_frsize=1,f_flag=0)
        with patch.dict(NAMESPACE,{"existing_directory":lambda p: fake_dir if p==self.target else real(p)}), \
             patch.object(os,"statvfs",return_value=vfs):
            result=NAMESPACE["destination_check"](self.root,self.target,pol,[self.source],GIB)
            self.assertEqual(result["findings"],[])
            pol["destination"]["path"]=str(self.base/"other")
            result=NAMESPACE["destination_check"](self.root,self.target,pol,[self.source],GIB)
            self.assertIn("INDEPENDENT_STORAGE_NOT_CONFIRMED",result["findings"])

    def test_database_review_gates(self):
        row={"engine":"postgresql","state":"running","health":None,
             "association":"compose_label_and_container_metadata","evidence":"image-name",
             "mounts":[],"backup_tools":{}}
        result=NAMESPACE["assess_database"](row)
        self.assertIn("DATABASE_HEALTH_NOT_CONFIRMED",result["findings"])
        self.assertIn("DATABASE_PERSISTENT_STORAGE_NOT_OBSERVED",result["findings"])
        self.assertFalse(result["backup_verified"])

if __name__=="__main__":
    unittest.main(verbosity=2)
