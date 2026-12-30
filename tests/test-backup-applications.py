#!/usr/bin/env python3
"""Offline application planner tests; real preflight with synthetic inventories."""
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
from unittest.mock import patch

import yaml

SCRIPT = Path(sys.argv.pop(1) if len(sys.argv)>1 and not sys.argv[1].startswith("-")
              else "scripts/backup-applications.sh").resolve()
ROOT = SCRIPT.parent.parent
PRE = ROOT/"scripts/backup-preflight.sh"
POL = ROOT/"config/backup-policy.yml"
EXC = ROOT/"config/exclusions.yml"
COMMON = ROOT/"scripts/lib/common.sh"
CODE = SCRIPT.read_text().split("<<'PYTHON'\n",1)[1].split("\nPYTHON\n",1)[0]
NS = {"__name__":"fixture"}
exec(compile(CODE.rsplit("\ntry:\n    sys.exit(main())",1)[0],str(SCRIPT),"exec"),NS)
ID = "compose-"+"a"*20
OTHER = "compose-"+"b"*20
SECRET = "AKWI_PRIVATE_FIXTURE_VALUE_DO_NOT_PRINT"

def mkdir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.chmod(0o700)

def put(path,data):
    path.write_bytes(data)
    path.chmod(0o600)

def dump(path,data):
    put(path,(json.dumps(data)+"\n").encode())

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

class PlannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.root = self.base/"akwi"
        self.source = self.base/"project"
        self.other = self.base/"other"
        self.target = self.base/"destination"
        self.reports = self.root/"reports"
        self.output = self.reports/"backup-applications"
        for path in (self.source,self.other,self.target,self.root/".git",
                     self.root/"scripts/lib",self.root/"config",self.reports,
                     self.reports/"discovery",self.reports/"registry"):
            mkdir(path)
        (self.root/"ansible.cfg").touch()
        for src,dst in ((SCRIPT,"scripts/backup-applications.sh"),(PRE,"scripts/backup-preflight.sh"),
                        (COMMON,"scripts/lib/common.sh"),(POL,"config/backup-policy.yml"),
                        (EXC,"config/exclusions.yml")):
            shutil.copyfile(src,self.root/dst)
            (self.root/dst).chmod(0o755 if dst.startswith("scripts/") else 0o600)
        self.bin = self.base/"bin"
        mkdir(self.bin)
        for name in ("docker","mysql","psql","mysqldump","pg_dump","restic","systemctl","sudo","tar","rsync"):
            p = self.bin/name
            p.write_text("#!/bin/sh\nprintf called >> '"+str(self.base/"unexpected")+"'; exit 91\n")
            p.chmod(0o755)
        self.env = dict(os.environ,PATH=str(self.bin)+os.pathsep+os.environ["PATH"])
        self.fixture()
        put(self.source/"compose.yaml",b"services: {}\n")
        put(self.source/"package-lock.json",b"{}\n")

    def folder(self,module):
        return self.reports/module if module=="registry" else self.reports/"discovery"/module

    def pair(self,module,data):
        p = self.folder(module)
        mkdir(p)
        put(p.parent/("."+module+".lock"),b"")
        dump(p/(module+".json"),data)
        put(p/(module+".txt"),SECRET.encode())
        put(p/"SHA256SUMS","".join(sha(p/n)+"  "+n+"\n" for n in
                                  (module+".json",module+".txt")).encode())
        return sha(p/(module+".json"))

    def fixture(self,ambiguous=False,stale=False,partial=False,protected=None):
        now = datetime.datetime.now(datetime.timezone.utc)
        if stale:
            now -= datetime.timedelta(hours=25)
        def meta(m):
            return {"module":"project-registry" if m=="registry" else m+"-discovery",
                    "version":"0.3.0","schema_version":1,"generated_at":now.isoformat()}
        mounts = [] if protected is None else [{"Source":str(protected)}]
        a = self.pair("application",{"metadata":meta("application"),
                "summary":{"partial_collection":partial},"collection_status":{"scan":"ok"}})
        d = self.pair("database",{"metadata":meta("database"),
                "summary":{"partial_collection":False},"collection_status":{"scan":"ok"},
                "docker_databases":[{"mounts":mounts}] if mounts else []})
        def project(id_,path,state):
            return {"id":id_,"name":"demo","kind":"compose","working_directory":str(path),
                    "source_status":state,"source_candidate":{"path":str(path)} if state=="observed_path_match" else None,
                    "databases":[],"sqlite_candidates":[],"containers":[]}
        self.pair("registry",{"metadata":meta("registry"),
                    "summary":{"project_records":2,"input_review_required":False},
                    "input_reports":{"application":{"sha256":a,"checksum_verified":True},
                                     "database":{"sha256":d,"checksum_verified":True}},
                    "projects":[project(ID,self.source,"ambiguous_relocation" if ambiguous else "observed_path_match"),
                                project(OTHER,self.other,"observed_path_match")],
                    "native_services":[],"unassigned_docker_databases":[],"unassigned_sqlite_candidates":[]})

    def override(self,*ids,estimate=1024**3):
        policy = yaml.safe_load((self.root/"config/backup-policy.yml").read_text())
        policy["approved_projects"] = [{"id":i,"source_path":str(self.source if i==ID else self.other),
                                         "estimated_backup_bytes":estimate} for i in ids]
        path = self.base/"policy.yml"
        put(path,yaml.safe_dump(policy).encode())
        return str(path)

    def snapshots(self):
        return {p for p in self.output.glob("*") if p.is_dir() and not p.name.startswith(".")}

    def invoke(self,*args,code=0):
        result = subprocess.run(["bash",str(self.root/"scripts/backup-applications.sh"),*args],
                         cwd=self.root,env=self.env,stdin=subprocess.DEVNULL,
                         capture_output=True,text=True,timeout=25)
        self.assertEqual(result.returncode,code,result.stdout+result.stderr)
        self.assertNotIn(SECRET,result.stdout+result.stderr)
        self.assertFalse((self.base/"unexpected").exists())
        self.assertEqual(list(self.target.iterdir()),[])
        return result

    def report(self,*args,code=0):
        old = self.snapshots()
        self.invoke(*args,code=code)
        new = self.snapshots()-old
        self.assertEqual(len(new),1)
        path = new.pop()
        self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o700)
        self.assertEqual(set(p.name for p in path.iterdir()),{"applications.json","applications.txt","SHA256SUMS"})
        for p in path.iterdir():
            self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o600)
            self.assertNotIn(SECRET,p.read_text())
        for line in (path/"SHA256SUMS").read_text().splitlines():
            digest,name = line.split()
            self.assertEqual(sha(path/name),digest)
        data = json.loads((path/"applications.json").read_text())
        self.assertFalse(data["metadata"]["archive_created"])
        self.assertFalse(data["metadata"]["backup_execution_authorized"])
        self.assertFalse(data["metadata"]["publication_approved"])
        pre = self.reports/"backup-preflight"/data["preflight"]["run_id"]/"preflight.json"
        self.assertEqual(sha(pre),data["preflight"]["sha256"])
        return data

    def test_default_blocked_no_scan_and_strict(self):
        with (self.source/"sensitive").open("wb") as f:
            f.write(SECRET.encode())
        before = {p:(sha(p),p.stat().st_mtime_ns) for p in self.source.iterdir()}
        data = self.report("--dry-run")
        self.assertEqual(data["summary"]["status"],"blocked")
        self.assertEqual(data["summary"]["metadata_scanned_projects"],0)
        self.assertEqual(data["projects"],[])
        self.assertIn("NO_EXPLICIT_PROJECT_APPROVAL",data["blockers"])
        self.assertEqual(before,{p:(sha(p),p.stat().st_mtime_ns) for p in self.source.iterdir()})
        self.report("--strict",code=2)

    def test_approved_metadata_only_exclusions(self):
        for name in ("backend","NODE_MODULES","database_backups",".git","keys"):
            mkdir(self.source/name)
            put(self.source/name/"secret.txt",SECRET.encode())
        put(self.source/"backend/.ENV.production",SECRET.encode())
        put(self.source/"keys/private.pem",SECRET.encode())
        put(self.source/"backup.sql",SECRET.encode())
        put(self.source/"src.py",b"print(1)\n")
        # The retained backend/secret.txt and keys/secret.txt illustrate basename
        # exclusion limits; contents must not appear in reports.
        (self.source/"link").symlink_to(self.other,target_is_directory=True)
        os.mkfifo(self.source/"fifo")
        os.link(self.source/"src.py",self.source/"alias.py")
        before = {p:(p.lstat().st_mtime_ns,p.lstat().st_size) for p in self.source.rglob("*")}
        row = self.report("--policy",self.override(ID))["projects"][0]
        self.assertEqual(row["status"],"metadata_scanned")
        counts = row["counts"]
        self.assertEqual(counts["included_files"],4)
        self.assertEqual(counts["excluded_directories"],3)
        self.assertEqual(counts["excluded_files"],3)
        self.assertEqual(counts["excluded_symlinks"],1)
        self.assertEqual(counts["excluded_special_files"],1)
        self.assertEqual(counts["excluded_hardlinked_files"],2)
        self.assertEqual(before,{p:(p.lstat().st_mtime_ns,p.lstat().st_size) for p in before})
        self.assertRegex(row["metadata_fingerprint_sha256"],r"^[a-f0-9]{64}$")

    def test_selection_and_unknown_approval(self):
        put(self.other/"Dockerfile",b"FROM scratch\n")
        policy = self.override(ID,OTHER)
        r = self.report("--policy",policy,"--project",OTHER)
        self.assertEqual([x["id"] for x in r["projects"]],[OTHER])
        self.assertEqual(r["summary"]["metadata_scanned_projects"],1)
        self.invoke("--policy",policy,"--project","compose-"+"c"*20,code=1)
        self.invoke("--policy",policy,"--project",ID,"--project",ID,code=1)

    def test_ambiguous_stale_partial_prevent_scanning(self):
        policy = self.override(ID)
        for opts in ({"ambiguous":True},{"stale":True},{"partial":True}):
            self.fixture(**opts)
            data = self.report("--policy",policy)
            self.assertIsNone(data["projects"][0]["counts"])
            self.assertIn("PREFLIGHT_SOURCE_REVIEW_REQUIRED",data["projects"][0]["findings"])

    def test_estimate_and_empty_source(self):
        row = self.report("--policy",self.override(ID,estimate=1))["projects"][0]
        self.assertIn("APPROVED_ESTIMATE_EXCEEDED",row["findings"])
        for p in self.source.iterdir():
            p.unlink()
        row = self.report("--policy",self.override(ID))["projects"][0]
        self.assertIn("NO_ELIGIBLE_SOURCE_FILES",row["findings"])

    def test_protected_storage_overlap(self):
        protected = self.source/"active-data"
        mkdir(protected)
        self.fixture(protected=protected)
        row = self.report("--policy",self.override(ID))["projects"][0]
        self.assertIn("SOURCE_OVERLAPS_PROTECTED_STORAGE",row["findings"])
        self.assertIsNone(row["counts"])

    def test_symlink_source_and_destination_overlap(self):
        self.source.rename(self.base/"moved")
        self.source.symlink_to(self.base/"moved",target_is_directory=True)
        r = self.report("--policy",self.override(ID))
        self.assertIsNone(r["projects"][0]["counts"])
        self.source.unlink()
        (self.base/"moved").rename(self.source)
        r = self.report("--policy",self.override(ID),"--destination",str(self.source))
        self.assertIn("SOURCE_OVERLAPS_PROTECTED_STORAGE",r["projects"][0]["findings"])

    def test_corrupt_inventory_and_preserve_previous(self):
        self.report()
        before = {p:sha(p/"applications.json") for p in self.snapshots()}
        with (self.folder("database")/"database.txt").open("ab") as f:
            f.write(b"corrupt")
        self.invoke(code=1)
        self.assertEqual(before,{p:sha(p/"applications.json") for p in self.snapshots()})

    def test_lock_and_unsafe_report_directory(self):
        p = self.reports/".backup-applications.lock"
        put(p,b"")
        with p.open("rb") as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.invoke(code=1)
        self.output.symlink_to(self.target,target_is_directory=True)
        self.invoke(code=1)
        self.assertFalse(self.snapshots())

    def test_execution_request_and_unsafe_policy_refused(self):
        self.invoke("--execute",code=1)
        policy = Path(self.override(ID))
        p = yaml.safe_load(policy.read_text())
        p["backup_execution_enabled"] = True
        put(policy,yaml.safe_dump(p).encode())
        self.invoke("--policy",str(policy),code=1)
        self.assertFalse(self.snapshots())

    def test_metadata_scan_never_opens_files_mount_exclusion_and_limit(self):
        mkdir(self.source/"mounted")
        put(self.source/"mounted"/"data",b"not visited")
        real_open = os.open
        def directories_only(path,flags,*a,**kw):
            self.assertTrue(flags & os.O_DIRECTORY)
            return real_open(path,flags,*a,**kw)
        with patch.object(os,"open",side_effect=directories_only):
            c,f = NS["scan"](self.source,(),(),{self.source/"mounted"},[],[100])
        self.assertEqual(c["included_files"],2)
        self.assertEqual(c["excluded_mounts"],1)
        self.assertRegex(f,r"^[0-9a-f]{64}$")
        with self.assertRaises(NS["Refusal"]):
            NS["scan"](self.source,(),(),set(),[],[0])

    def test_preflight_manifest_corruption_and_policy_binding(self):
        self.report()
        folder = next((self.reports/"backup-preflight").iterdir())
        pre,digest = NS["pair"](folder,"preflight")
        self.assertEqual(digest,sha(folder/"preflight.json"))
        args = type("Args",(),{"policy":None})()
        NS["safe_config"](self.root,args,pre)
        with (self.root/"config/exclusions.yml").open("ab") as f:
            f.write(b"# modified\n")
        with self.assertRaises(NS["Refusal"]):
            NS["safe_config"](self.root,args,pre)
        with (folder/"preflight.txt").open("ab") as f:
            f.write(b"tamper")
        with self.assertRaises(NS["Refusal"]):
            NS["pair"](folder,"preflight")

if __name__ == "__main__":
    unittest.main(verbosity=2)
