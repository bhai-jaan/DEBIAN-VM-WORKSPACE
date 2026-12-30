#!/usr/bin/env python3
"""Offline database planner tests; real preflight with synthetic inventories."""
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
              else "scripts/backup-databases.sh").resolve()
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
        self.output = self.reports/"backup-databases"
        for path in (self.source,self.other,self.target,self.root/".git",
                     self.root/"scripts/lib",self.root/"config",self.reports,
                     self.reports/"discovery",self.reports/"registry"):
            mkdir(path)
        (self.root/"ansible.cfg").touch()
        for src,dst in ((SCRIPT,"scripts/backup-databases.sh"),(PRE,"scripts/backup-preflight.sh"),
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

    def fixture(self,ambiguous=False,stale=False,partial=False,health="healthy",
                mount=True,probe=True,engine="mysql",orphan=False,sqlite=False,
                mismatch=False,native_tool=True,pg_restore=True,unsupported=False):
        now = datetime.datetime.now(datetime.timezone.utc)
        if stale:
            now -= datetime.timedelta(hours=25)
        def meta(m):
            return {"module":"project-registry" if m=="registry" else m+"-discovery",
                    "version":"0.3.0","schema_version":1,"generated_at":now.isoformat()}
        def container(name,eng,project,healthy):
            tool = {"mysql":"mysqldump","postgresql":"pg_dump","redis":"redis-cli",
                    "mariadb":"mariadb-dump"}[eng]
            image = {"mysql":"mysql:8.4","postgresql":"postgres:16-alpine",
                     "redis":"redis:7","mariadb":"mariadb:11"}[eng]
            dest = "/var/lib/postgresql/data" if eng=="postgresql" else "/var/lib/mysql"
            row = {"name":name,"engine":eng,"image":image,"image_tag":image.split(":")[1],
                   "state":"running","project":project,"service":"db","health":healthy,
                   "evidence":"image-name","mounts":[{"Type":"volume","Name":name+"_data",
                       "Source":str(self.base/"data"/name),"Destination":dest,"RW":True}] if mount else [],
                   "backup_tools":{tool:{"status":"ok" if probe else "not_checked",
                       "version":"16.4" if probe else None}},"authentication":"not_checked",
                   "backup_status":"not_verified","secret":SECRET}
            if eng=="postgresql":
                row["backup_tools"]["pg_restore"]={"status":"ok" if pg_restore and probe else "not_checked",
                    "version":"16.4" if pg_restore and probe else None}
            return row
        first = container("mysql-db","redis" if unsupported else engine,"demo",health)
        second = container("postgres-db","postgresql","other","healthy")
        extra = container("orphan-db","mysql","orphan","healthy")
        raw = [first,second]+([extra] if orphan else [])
        native = [
            {"engine":"mariadb","unit":"mariadb.service","load":"loaded","active":"active",
             "sub":"running","unit_file_state":"enabled"},
            {"engine":"mariadb","unit":"mariadb@.service","active":None,"unit_file_state":"disabled"},
            {"engine":"mysql","unit":"mysql.service","active":None,"unit_file_state":"alias"},
            {"engine":"mysql","unit":"mysqld.service","active":None,"unit_file_state":"alias"},
        ]
        sq = [{"path":str(self.base/"secret.db"),"size_bytes":123,
               "classification":"filename_candidate","header_checked":False}] if sqlite else []
        a = self.pair("application",{"metadata":meta("application"),
                "summary":{"partial_collection":partial},"collection_status":{"scan":"ok"}})
        d = self.pair("database",{"metadata":meta("database"),
                "summary":{"partial_collection":False},"collection_status":{"scan":"ok"},
                "docker_databases":raw,"native_services":native,
                "native_backup_tools":{"mariadb":{"mariadb-dump":native_tool},"mysql":{"mysqldump":True}},
                "sqlite_candidates":sq})
        def project(id_,path,state,name,db):
            record = dict(db,association="compose_label_and_container_metadata")
            if mismatch and id_==ID:
                record["health"]="different"
            return {"id":id_,"name":name,"kind":"compose","working_directory":str(path),
                    "source_status":state,"source_candidate":{"path":str(path)} if state=="observed_path_match" else None,
                    "databases":[record],"sqlite_candidates":[],
                    "containers":[{"name":db["name"],"image":db["image"],"state":db["state"],
                                   "service":db["service"],"database_hint":db["engine"]}]}
        self.pair("registry",{"metadata":meta("registry"),
                    "summary":{"project_records":2,"input_review_required":False},
                    "input_reports":{"application":{"sha256":a,"checksum_verified":True},
                                     "database":{"sha256":d,"checksum_verified":True}},
                    "projects":[project(ID,self.source,"ambiguous_relocation" if ambiguous else "observed_path_match","demo",first),
                                project(OTHER,self.other,"observed_path_match","other",second)],
                    "native_services":native,
                    "unassigned_docker_databases":[dict(extra,association="unresolved")] if orphan else [],
                    "unassigned_sqlite_candidates":sq})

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
        result = subprocess.run(["bash",str(self.root/"scripts/backup-databases.sh"),*args],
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
        self.assertEqual(set(p.name for p in path.iterdir()),{"databases.json","databases.txt","SHA256SUMS"})
        for p in path.iterdir():
            self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o600)
            self.assertNotIn(SECRET,p.read_text())
        for line in (path/"SHA256SUMS").read_text().splitlines():
            digest,name = line.split()
            self.assertEqual(sha(path/name),digest)
        data = json.loads((path/"databases.json").read_text())
        self.assertFalse(data["metadata"]["dump_created"])
        self.assertFalse(data["metadata"]["database_connections_attempted"])
        self.assertFalse(data["metadata"]["backup_execution_authorized"])
        self.assertFalse(data["metadata"]["publication_approved"])
        pre = self.reports/"backup-preflight"/data["preflight"]["run_id"]/"preflight.json"
        self.assertEqual(sha(pre),data["preflight"]["sha256"])
        return data

    def test_default_blocked_dynamic_inventory_and_strict(self):
        data = self.report("--dry-run")
        s = data["summary"]
        self.assertEqual(s["status"],"blocked")
        self.assertEqual(s["docker_database_candidates"],2)
        self.assertEqual(s["associated_docker_databases"],2)
        self.assertEqual(s["native_service_units"],4)
        self.assertEqual(s["native_active_non_alias_units"],1)
        self.assertEqual(s["native_alias_units"],2)
        self.assertEqual(s["native_template_units"],1)
        self.assertEqual(s["selected_docker_databases"],0)
        self.assertEqual(s["logical_plan_candidates"],0)
        self.assertEqual(set(data["blockers"]),{"NO_EXPLICIT_PROJECT_APPROVAL",
                         "DESTINATION_NOT_CONFIGURED","NO_APPROVED_DATABASE_TARGETS"})
        self.report("--strict",code=2)

    def test_engine_methods_and_approved_selection(self):
        data = self.report("--policy",self.override(ID,OTHER))
        self.assertEqual(data["summary"]["logical_plan_candidates"],2)
        by_engine = {r["engine"]:r for r in data["docker_databases"]}
        self.assertEqual(by_engine["mysql"]["logical_method"]["tool"],"mysqldump")
        self.assertEqual(by_engine["postgresql"]["logical_method"]["tool"],"pg_dump")
        self.assertEqual(by_engine["postgresql"]["logical_method"]["restore_tool"],"pg_restore")
        self.assertTrue(by_engine["postgresql"]["restore_tool_observation"]["observed_probe_ok"])
        for row in by_engine.values():
            self.assertFalse(row["database_scope_approved"])
            self.assertFalse(row["authentication_verified"])
            self.assertFalse(row["consistency_verified"])
            self.assertFalse(row["dump_created"])
        self.assertEqual(data["summary"]["status"],"blocked")
        self.fixture(engine="mariadb")
        data = self.report("--policy",self.override(ID),"--project",ID)
        selected = [r for r in data["docker_databases"] if r["selected"]]
        self.assertEqual(len(selected),1)
        self.assertEqual(selected[0]["logical_method"]["tool"],"mariadb-dump")
        self.assertTrue(selected[0]["logical_plan_candidate"])

    def test_project_selection_and_unknown_approval(self):
        policy = self.override(ID,OTHER)
        r = self.report("--policy",policy,"--project",OTHER)
        self.assertEqual(r["summary"]["selected_docker_databases"],1)
        self.assertEqual([x["project_id"] for x in r["docker_databases"] if x["selected"]],[OTHER])
        self.invoke("--policy",self.override(ID),"--project",OTHER,code=1)
        self.invoke("--policy",policy,"--project",ID,"--project",ID,code=1)

    def test_ambiguous_stale_partial_prevent_candidates(self):
        policy = self.override(ID)
        for opts in ({"ambiguous":True},{"stale":True},{"partial":True}):
            self.fixture(**opts)
            data = self.report("--policy",policy)
            row = next(r for r in data["docker_databases"] if r["selected"])
            self.assertFalse(row["logical_plan_candidate"])
            self.assertIn("PREFLIGHT_SOURCE_REVIEW_REQUIRED",row["findings"])
            self.assertIn("SELECTED_DATABASE_REVIEW_REQUIRED",data["blockers"])

    def test_health_mount_and_tool_review(self):
        for opts,expected in (({"health":"unhealthy"},"DATABASE_HEALTH_NOT_CONFIRMED"),
                              ({"mount":False},"DATABASE_PERSISTENT_STORAGE_NOT_CONFIRMED"),
                              ({"probe":False},"LOGICAL_DUMP_TOOL_REVIEW"),
                              ({"unsupported":True},"DATABASE_ENGINE_MANUAL_REVIEW")):
            self.fixture(**opts)
            data = self.report("--policy",self.override(ID))
            row = next(r for r in data["docker_databases"] if r["selected"])
            self.assertIn(expected,row["findings"])
            self.assertFalse(row["logical_plan_candidate"])
        self.fixture(pg_restore=False)
        data = self.report("--policy",self.override(OTHER))
        row = next(r for r in data["docker_databases"] if r["selected"])
        self.assertIn("LOGICAL_RESTORE_TOOL_REVIEW",row["findings"])

    def test_native_alias_template_and_sqlite_manual_review(self):
        self.fixture(sqlite=True,native_tool=False)
        data = self.report()
        active = next(r for r in data["native_services"] if r["active_running_observed"])
        self.assertEqual(active["engine"],"mariadb")
        self.assertEqual(active["logical_method"]["tool"],"mariadb-dump")
        self.assertIn("LOGICAL_DUMP_TOOL_REVIEW",active["findings"])
        self.assertFalse(active["selected"])
        self.assertTrue(all(not r["active_running_observed"] for r in data["native_services"]
                            if r["alias"] or r["template"]))
        row = data["sqlite_candidates"][0]
        self.assertFalse(row["header_checked"])
        self.assertFalse(row["selected"])
        self.assertEqual(row["size_bytes_hint"],123)
        self.assertNotIn(str(self.base/"secret.db"),json.dumps(data))

    def test_orphan_database_remains_unassigned(self):
        self.fixture(orphan=True)
        data = self.report("--policy",self.override(ID))
        self.assertEqual(data["summary"]["unassigned_docker_databases"],1)
        orphan = next(r for r in data["docker_databases"] if not r["association_verified"])
        self.assertFalse(orphan["selected"])
        self.assertIn("DATABASE_ASSOCIATION_UNRESOLVED",orphan["findings"])

    def test_registry_mismatch_and_corruption_preserve_previous(self):
        self.report()
        before = {p:sha(p/"databases.json") for p in self.snapshots()}
        self.fixture(mismatch=True)
        self.invoke(code=1)
        self.fixture()
        with (self.folder("database")/"database.txt").open("ab") as f:
            f.write(b"corrupt")
        self.invoke(code=1)
        self.assertEqual(before,{p:sha(p/"databases.json") for p in self.snapshots()})

    def test_lock_and_unsafe_report_directory(self):
        p = self.reports/".backup-databases.lock"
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

    def test_reconcile_duplicate_and_omitted_rows(self):
        db = json.loads((self.folder("database")/"database.json").read_text())
        reg = json.loads((self.folder("registry")/"registry.json").read_text())
        NS["reconcile"](db,reg)
        reg["projects"][0]["databases"] = []
        with self.assertRaises(NS["Refusal"]):
            NS["reconcile"](db,reg)
        reg = json.loads((self.folder("registry")/"registry.json").read_text())
        reg["unassigned_docker_databases"] = [reg["projects"][0]["databases"][0]]
        with self.assertRaises(NS["Refusal"]):
            NS["reconcile"](db,reg)

    def test_plan_does_not_read_source_or_invoke_commands(self):
        data = self.report("--policy",self.override(ID,OTHER))
        pre_path = self.reports/"backup-preflight"/data["preflight"]["run_id"]
        pre = json.loads((pre_path/"preflight.json").read_text())
        docs = {m:json.loads((self.folder(m)/(m+".json")).read_text())
                for m in ("application","database","registry")}
        policy = yaml.safe_load(Path(self.override(ID,OTHER)).read_text())
        args = type("Args",(),{"project":[]})()
        with patch.object(os,"open",side_effect=AssertionError("file opened")), \
             patch.object(subprocess,"run",side_effect=AssertionError("command run")), \
             patch.object(Path,"open",side_effect=AssertionError("file opened")):
            result = NS["make_plan"](docs,pre,policy,args,pre_path,data["preflight"]["sha256"])
        self.assertEqual(result["summary"]["logical_plan_candidates"],2)
        self.assertFalse(result["metadata"]["database_connections_attempted"])

    def test_ready_for_review_never_authorizes_dump(self):
        data = self.report("--policy",self.override(ID,OTHER))
        pre_path = self.reports/"backup-preflight"/data["preflight"]["run_id"]
        pre = json.loads((pre_path/"preflight.json").read_text())
        docs = {m:json.loads((self.folder(m)/(m+".json")).read_text())
                for m in ("application","database","registry")}
        policy = yaml.safe_load(Path(self.override(ID,OTHER)).read_text())
        # Simulated independent destination clearance; no real disk attestation.
        pre["blockers"] = []
        pre["summary"].update(status="ready_for_planning",blocker_count=0)
        args = type("Args",(),{"project":[]})()
        result = NS["make_plan"](docs,pre,policy,args,pre_path,data["preflight"]["sha256"])
        self.assertEqual(result["summary"]["status"],"ready_for_review")
        self.assertEqual(result["summary"]["logical_plan_candidates"],2)
        self.assertFalse(result["metadata"]["backup_execution_authorized"])
        self.assertFalse(result["metadata"]["dump_created"])
        self.assertTrue(all(not r["database_scope_approved"] for r in result["docker_databases"]))

    def test_native_and_sqlite_consistency(self):
        self.fixture(sqlite=True)
        db = json.loads((self.folder("database")/"database.json").read_text())
        reg = json.loads((self.folder("registry")/"registry.json").read_text())
        NS["reconcile"](db,reg)
        reg["native_services"].pop()
        with self.assertRaises(NS["Refusal"]):
            NS["reconcile"](db,reg)
        reg = json.loads((self.folder("registry")/"registry.json").read_text())
        reg["unassigned_sqlite_candidates"][0]["size_bytes"] += 1
        with self.assertRaises(NS["Refusal"]):
            NS["reconcile"](db,reg)

if __name__ == "__main__":
    unittest.main(verbosity=2)
