#!/usr/bin/env python3
"""AKWI database discovery offline tests; no actual Docker or SQL commands."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(sys.argv.pop(1) if len(sys.argv) > 1 else "scripts/database-discovery.sh").resolve()
CODE = compile(SCRIPT.read_text(encoding="utf-8").split("<<'PYTHON'\n",1)[1].split("\nPYTHON\n",1)[0], str(SCRIPT), "exec")
REAL_EXISTS = Path.exists
SECRET = "PRIVATE_TEST_VALUE_MUST_NOT_APPEAR"

class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.projects = self.root / "projects"
        self.projects.mkdir()
        self.out = self.root / "out"
        self.out.mkdir()

    def collect(self, mode="ok", probe="0"):
        def exists(path):
            if str(path) == "/var/run/docker.sock":
                return mode != "missing"
            return REAL_EXISTS(path)

        def fixture(args, **kwargs):
            cmd = Path(args[0]).name
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertNotIn("DOCKER_HOST", kwargs["env"])
            if cmd == "dpkg-query":
                result = "mariadb-server\t11.8.9\tinstalled\npostgresql-16\t16.4\tconfig-files\n"
            elif cmd == "systemctl":
                result = ("mariadb.service loaded active running MariaDB\n"
                          if args[1] == "list-units" else "mariadb.service enabled enabled\n")
            elif cmd == "docker":
                self.assertEqual(args[1:3], ["--host", "unix:///var/run/docker.sock"])
                if mode == "timeout":
                    raise subprocess.TimeoutExpired(args, 2)
                if args[3] == "ps":
                    result = "\n".join(json.dumps(dict(id=c*64,name=n,image=i,state=s,
                                             project="demo",service=svc,Env=SECRET))
                                       for c,n,i,s,svc in [
                                           ("a","mysql-db","mysql:8.4","running","mysql"),
                                           ("b","pg-db","postgres:16","exited","db"),
                                           ("c","custom-db","example/custom:1","running","redis"),
                                           ("d","frontend","nginx:latest","running","web")])
                elif args[3] == "inspect":
                    self.assertIn("--format",args)
                    result = json.dumps({"health":"healthy","mounts":[
                        {"Type":"volume","Name":"demo_data","Source":"/var/lib/docker/volumes/demo_data/_data",
                         "Destination":"/var/lib/mysql","RW":True,"secret":SECRET}]})
                elif args[3] == "exec":
                    self.assertEqual(probe,"1")
                    self.assertEqual(args[4],"a"*64)
                    self.assertEqual(args[5:],["mysqldump","--version"])
                    result = "mysqldump Ver 8.4.13 "+SECRET
                else:
                    self.fail("Unexpected Docker command")
            else:
                self.fail("Unexpected command "+cmd)
            return subprocess.CompletedProcess(args,0,result,SECRET)
        argv = [str(SCRIPT),str(self.out),"0.3.0",str(self.root/"akwi"),"2","2",probe,str(self.projects)]
        with patch.object(sys,"argv",argv), patch.object(shutil,"which",side_effect=lambda n: None if n=="docker" and mode=="missing" else "/mock/"+n), patch.object(Path,"exists",exists), patch.object(subprocess,"run",side_effect=fixture), patch.dict(os.environ,{"DOCKER_HOST":"tcp://example.invalid:2375"}):
            exec(CODE,{"__name__":"__main__"})
        raw = (self.out/"database.json").read_text(encoding="utf-8")
        self.assertNotIn(SECRET,raw+(self.out/"database.txt").read_text(encoding="utf-8"))
        return json.loads(raw)

    def test_default_metadata_only(self):
        data = self.collect()
        self.assertEqual(data["summary"]["docker_engines"],{"mysql":1,"postgresql":1,"redis":1})
        self.assertEqual(data["summary"]["running_database_containers"],2)
        self.assertEqual(data["native_services"][0]["active"],"active")
        self.assertEqual(data["native_packages"][0]["version"],"11.8.9")
        self.assertEqual(data["summary"]["native_database_packages"],1)
        self.assertEqual(data["docker_databases"][0]["mounts"][0]["Name"],"demo_data")
        self.assertEqual(data["docker_databases"][0]["backup_tools"]["mysqldump"]["status"],"not_checked")
        self.assertEqual(data["docker_databases"][2]["evidence"],"compose-service-name")

    def test_opt_in_tool_version(self):
        data = self.collect(probe="1")
        self.assertEqual(data["docker_databases"][0]["backup_tools"]["mysqldump"],{"status":"ok","version":"8.4.13"})
        self.assertEqual(data["docker_databases"][1]["backup_tools"]["pg_dump"]["status"],"not_checked")
        self.assertEqual(data["docker_databases"][2]["backup_tools"]["redis-cli"]["status"],"not_checked")

    def test_sqlite_candidates_and_exclusions(self):
        (self.projects/"local.db").write_text(SECRET)
        (self.projects/"backups").mkdir()
        (self.projects/"backups"/"archive.db").touch()
        (self.projects/"linked.db").symlink_to(self.projects/"local.db")
        data = self.collect()
        self.assertEqual(data["summary"]["sqlite_candidates"],1)
        self.assertFalse(data["sqlite_candidates"][0]["header_checked"])

    def test_missing_and_timeout_docker(self):
        for mode in ("missing","timeout"):
            with self.subTest(mode=mode):
                data = self.collect(mode=mode)
                self.assertTrue(data["summary"]["partial_collection"])
                self.assertEqual(data["summary"]["docker_database_candidates"],0)
                self.assertEqual(data["summary"]["native_database_packages"],1)

if __name__ == "__main__":
    unittest.main(verbosity=2)
