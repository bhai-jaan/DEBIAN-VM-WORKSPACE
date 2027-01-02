#!/usr/bin/env python3
"""Offline tests of authorization intents; fixtures only, no real home or SSH."""
import contextlib
import copy
import datetime
import fcntl
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import yaml

DEFAULTS = ("scripts/ssh-authorization.sh", "config/ssh-authorization-policy.yml",
            "config/ssh-execution-policy.yml", "config/remote-node-policy.yml",
            "config/ssh-security-policy.yml", "config/ssh-connectivity-policy.yml")
FILES = [Path(sys.argv[i] if len(sys.argv)>i else v).resolve() for i,v in enumerate(DEFAULTS,1)]
SCRIPT = FILES[0]
SOURCE = SCRIPT.read_text().split("<<'PYTHON'\n",1)[1].rsplit("\nPYTHON",1)[0]
NS = {"__name__":"akwi_authorization_test"}
exec(compile(SOURCE,str(SCRIPT),"exec"),NS)
KEYS = NS["POLICY_NAMES"]
RAW = dict(zip(KEYS,(p.read_bytes() for p in FILES[1:])))
HASHES = {k:NS["digest"](v) for k,v in RAW.items()}
P = NS["load_policy"](RAW["ssh-authorization"])
NOW = datetime.datetime.now(datetime.timezone.utc)


def encode(value):
    return yaml.safe_dump(value).encode()


def node(**kw):
    return dict(id="node-b",address="192.168.1.200",ssh_port=22,ssh_user="fixture-user",
                os_hint="ubuntu",role="development",enabled=True,ownership_confirmed=True)|kw


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name).resolve()
        self.home = base/"home"
        self.root = base/"project"
        for p in (self.home,self.root,self.root/"config",self.root/".git"):
            p.mkdir(mode=0o700)
        self.write(self.root/"ansible.cfg",b"[defaults]\n",0o644)
        for k,raw in RAW.items():
            self.write(self.root/"config"/(k+"-policy.yml"),raw,0o644)
        self.parent = self.root/"reports"
        self.parent.mkdir(mode=0o700)
        self.disc = self.parent/"discovery/remote-node"
        self.disc.parent.mkdir(mode=0o700)
        self.sec = self.parent/"ssh-security-preflight"
        self.conn = self.parent/"ssh-connectivity-preflight"
        self.exe = self.parent/"ssh-execution"
        for p in (self.disc,self.sec,self.conn,self.exe):
            p.mkdir(mode=0o700)
        self.registry = self.home/".config/akwi/remote-nodes.yml"
        self.ledger = self.registry.parent/NS["LEDGER"]
        self.target = self.parent/"ssh-authorization"

    def write(self,p,raw,mode=0o600):
        p.write_bytes(raw)
        p.chmod(mode)

    def register(self,rows):
        self.registry.parent.parent.mkdir(mode=0o700,exist_ok=True)
        self.registry.parent.mkdir(mode=0o700,exist_ok=True)
        self.write(self.registry,encode({"schema_version":1,"nodes":rows}))

    def report(self,folder,base,data):
        files = {base+".json":json.dumps(data).encode(),base+".txt":b"fixture\n"}
        for name,val in files.items():
            self.write(folder/name,val)
        self.write(folder/"SHA256SUMS","".join(NS["digest"](v)+"  "+k+"\n" for k,v in files.items()).encode())
        return NS["digest"](files[base+".json"])

    def fixtures(self,rows=(),present=False,when=NOW):
        counts = {"registered_definitions":len(rows),"enabled_definitions":sum(r["enabled"] for r in rows),
                  "verified_remote_nodes":0}
        def meta(module):
            return {"project":"AKWI","module":module,"mode":"metadata_only","schema_version":1,
                    "generated_at":when.isoformat(),**dict.fromkeys(NS["FLAGS"][module],False)}
        def sanitized(conn=False):
            return [{"id":r["id"],"enabled":r["enabled"],"ownership_declared":r["ownership_confirmed"],
                     "role":r["role"],"os_hint":r["os_hint"],
                     **dict.fromkeys(("host_key_verified","authentication_verified","remote_access_authorized"),False),
                     **({"endpoint_binding_verified":False,"connection_attempted":False} if conn else {"reachability_verified":False})}
                    for r in rows]
        disc = {"metadata":meta("remote-node-discovery"),"policy_sha256":HASHES["remote-node"],
                "registry_present":present,"summary":{"status":"blocked","partial_collection":False,**counts},
                "nodes":sanitized()}
        dh = self.report(self.disc,"remote-node",disc)
        sec = {"metadata":meta("ssh-security-preflight"),"policy_sha256":HASHES["ssh-security"],
               "remote_node_policy_sha256":HASHES["remote-node"],
               "summary":{"status":"blocked","effective_configuration_verified":False,"verified_remote_nodes":0},
               "upstream":{"status":"verified","sha256":dh,"discovery_readiness":"blocked","registry_present":present,**counts}}
        sh = self.report(self.sec,"preflight",sec)
        conn = {"metadata":meta("ssh-connectivity-preflight"),"policy_sha256":HASHES["ssh-connectivity"],
                "remote_node_policy_sha256":HASHES["remote-node"],"ssh_security_policy_sha256":HASHES["ssh-security"],
                "summary":{"status":"blocked","authorized_nodes":0,"endpoint_binding_verified":False,
                           "registry_metadata_matches_discovery":True,"registry_present":present,**counts},
                "nodes":sanitized(True),
                "upstream":{"remote_discovery":{"status":"verified","readiness":"blocked","sha256":dh},
                            "ssh_security":{"status":"verified","readiness":"blocked","sha256":sh,"bound_discovery_sha256":dh}}}
        ch = self.report(self.conn,"preflight",conn)
        ex = {"metadata":{"project":"AKWI","module":"ssh-execution","mode":"planning_only","schema_version":1,
                           "generated_at":when.isoformat(),"execute_requested":False,"execution_refused":False,
                           **dict.fromkeys(NS["EXEC_FLAGS"],False)},
              "policy_sha256":HASHES["ssh-execution"],
              "upstream_policy_sha256":{k:HASHES[k] for k in ("remote-node","ssh-security","ssh-connectivity")},
              "upstream":{k:{"status":"verified","readiness":"blocked","sha256":h}
                          for k,h in (("remote_discovery",dh),("ssh_security",sh),("ssh_connectivity",ch))},
              "summary":{"status":"blocked","requested_action":"dry_run","transport_available":False,
                         "operation_id":"verify-session","authorized_nodes":0,"connection_attempts":0,
                         "registry_present":present,**counts}}
        self.report(self.exe,"execution",ex)

    def action(self,*argv,now=NOW):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = NS["run"](self.root,self.home,NS["parse_args"](argv),now)
        return rc,json.loads(out.getvalue())

    def ready(self,rows=None):
        rows = [node()] if rows is None else rows
        self.register(rows)
        self.fixtures(rows,True)

    def grant(self):
        self.ready()
        rc,data = self.action("--grant","node-b","--apply")
        self.assertEqual(rc,0)
        self.assertTrue(data["metadata"]["ledger_modified"])
        return data

    def test_01_policy_default_denied(self):
        self.assertTrue(all(P[k] is False for k in NS["DENY"]))
        self.assertEqual(NS["upstream_policies"](RAW)[3],5)
        NS["load_execution_policy"](RAW["ssh-execution"])

    def test_02_policy_cannot_authorize(self):
        for k in NS["DENY"]:
            with self.assertRaises(ValueError):
                NS["load_policy"](encode(P|{k:True}))

    def test_03_policy_limits_and_unknown_fields(self):
        for k,v in (("max_intent_minutes",61),("default_intent_minutes",True),("max_records",0)):
            p=copy.deepcopy(P)
            p["limits"][k]=v
            with self.assertRaises(ValueError):
                NS["load_policy"](encode(p))
        with self.assertRaises(ValueError):
            NS["load_policy"](encode(P|{"unknown":True}))

    def test_04_unsafe_yaml(self):
        for val in (b"a: 1\na: 2\n",b"a: &x 1\nb: *x\n",b"a: !!str 1\n"):
            with self.assertRaises((ValueError,yaml.YAMLError)):
                NS["yaml_document"](val)

    def test_05_missing_registry_read_only(self):
        self.fixtures()
        rc,d=self.action()
        self.assertEqual(rc,0)
        self.assertEqual(d["summary"]["verified_input_reports"],4)
        self.assertEqual(list(self.home.iterdir()),[])
        self.assertFalse(self.target.exists())

    def test_06_strict_is_blocked(self):
        self.fixtures()
        self.assertEqual(self.action("--strict")[0],2)

    def test_07_report_permissions_and_hashes(self):
        self.fixtures()
        rc,d=self.action("--dry-run")
        self.assertEqual(rc,0)
        self.assertEqual(self.target.stat().st_mode&0o777,0o700)
        for p in self.target.iterdir():
            self.assertEqual(p.stat().st_mode&0o777,0o600)
        obj,h=NS["report_bytes"](self.target,"authorization")
        self.assertEqual(obj,d)
        self.assertEqual(h,NS["digest"]((self.target/"authorization.json").read_bytes()))
        self.assertEqual(list(self.home.iterdir()),[])

    def test_08_report_refresh(self):
        self.fixtures()
        self.action("--dry-run")
        self.action("--dry-run",now=NOW+datetime.timedelta(seconds=1))
        self.assertEqual(len(list(self.target.iterdir())),3)

    def test_09_grant_preview_no_write(self):
        self.ready()
        rc,d=self.action("--grant","node-b")
        self.assertEqual(rc,0)
        self.assertTrue(d["summary"]["request_allowed"])
        self.assertFalse(self.ledger.exists())

    def test_10_grant_apply_private(self):
        d=self.grant()
        self.assertEqual(self.ledger.stat().st_mode&0o777,0o600)
        self.assertEqual(d["summary"]["current_intents"],1)
        self.assertFalse(d["metadata"]["execution_authorized"])
        self.assertFalse(d["summary"]["transport_available"])
        self.assertEqual(d["summary"]["authorized_nodes"],0)

    def test_11_missing_node_refused(self):
        self.fixtures()
        self.assertEqual(self.action("--grant","node-b","--apply")[0],2)
        self.assertFalse(self.ledger.exists())

    def test_12_disabled_unconfirmed_node(self):
        for rows in ([node(enabled=False)],[node(ownership_confirmed=False)]):
            self.ready(rows)
            self.assertEqual(self.action("--grant","node-b","--apply")[0],2)
        self.assertFalse(self.ledger.exists())

    def test_13_expiry_exact_boundary(self):
        self.grant()
        t=NOW+datetime.timedelta(minutes=P["limits"]["default_intent_minutes"])
        self.assertEqual(self.action(now=t)[1]["summary"]["expired_intents"],1)

    def test_14_clock_rollback(self):
        self.grant()
        self.assertEqual(self.action(now=NOW-datetime.timedelta(seconds=1))[1]["summary"]["stale_intents"],1)

    def test_15_duplicate_current_grant_refused(self):
        self.grant()
        old=self.ledger.read_bytes()
        self.assertEqual(self.action("--grant","node-b","--apply")[0],2)
        self.assertEqual(self.ledger.read_bytes(),old)

    def test_16_revocation_preview_and_apply(self):
        self.grant()
        old=self.ledger.read_bytes()
        self.assertEqual(self.action("--revoke","node-b")[0],0)
        self.assertEqual(self.ledger.read_bytes(),old)
        self.assertEqual(self.action("--revoke","node-b","--apply")[1]["summary"]["revoked_intents"],1)
        old=self.ledger.read_bytes()
        self.assertFalse(self.action("--revoke","node-b","--apply")[1]["metadata"]["ledger_modified"])
        self.assertEqual(self.ledger.read_bytes(),old)

    def test_17_revoke_with_missing_upstream(self):
        self.grant()
        (self.exe/"execution.json").unlink()
        self.registry.unlink()
        self.assertEqual(self.action("--revoke","node-b","--apply")[0],0)

    def test_18_registry_change_invalidates_intent(self):
        self.grant()
        self.register([node(address="192.168.1.201")])
        self.assertEqual(self.action()[1]["summary"]["stale_intents"],1)

    def test_19_report_refresh_invalidates_intent(self):
        self.grant()
        when=NOW+datetime.timedelta(seconds=2)
        self.fixtures([node()],True,when)
        self.assertEqual(self.action(now=when)[1]["summary"]["stale_intents"],1)

    def test_20_corrupt_report_refuses_grant(self):
        self.ready()
        (self.exe/"execution.json").write_text("{}")
        self.assertEqual(self.action("--grant","node-b","--apply")[0],2)
        self.assertFalse(self.ledger.exists())

    def test_21_policy_binding_invalidates(self):
        self.grant()
        p=self.root/"config/ssh-authorization-policy.yml"
        p.write_bytes(p.read_bytes()+b"# changed\n")
        self.assertEqual(self.action()[1]["summary"]["stale_intents"],1)

    def test_22_forged_execution_authorization_refuses(self):
        self.ready()
        data=json.loads((self.exe/"execution.json").read_text())
        data["metadata"]["execution_authorized"]=True
        self.report(self.exe,"execution",data)
        self.assertEqual(self.action("--grant","node-b","--apply")[0],2)

    def test_23_stale_chain_refuses_grant(self):
        self.ready()
        self.assertEqual(self.action("--grant","node-b","--apply",now=NOW+datetime.timedelta(days=8))[0],2)

    def test_24_unsafe_ledger_symlink_permissions_hardlink(self):
        self.grant()
        self.ledger.chmod(0o644)
        with self.assertRaises(ValueError): self.action()
        self.ledger.chmod(0o600)
        other=self.ledger.with_name("other")
        os.link(self.ledger,other)
        with self.assertRaises(ValueError): self.action()
        other.unlink()
        self.ledger.rename(other)
        self.ledger.symlink_to(other)
        with self.assertRaises(ValueError): self.action()

    def test_25_duplicate_ledger_keys(self):
        self.ready()
        self.write(self.ledger,b'{"schema_version":1,"intents":{},"intents":{}}')
        with self.assertRaises(ValueError): self.action()

    def test_26_lock_contention(self):
        self.ready()
        fd=NS["locked_directory"](self.registry.parent)
        try:
            with self.assertRaises(BlockingIOError):
                self.action("--grant","node-b","--apply")
        finally:
            os.close(fd)

    def test_27_atomic_replace_failure_preserves_ledger(self):
        self.grant()
        old=self.ledger.read_bytes()
        with patch("os.replace",side_effect=OSError("fixture")):
            with self.assertRaises(OSError):
                self.action("--revoke","node-b","--apply")
        self.assertEqual(self.ledger.read_bytes(),old)
        self.assertFalse(list(self.ledger.parent.glob(".ssh-authorization-stage-*")))

    def test_28_invalid_cli(self):
        for args in (("--apply",),("--check","--minutes","5"),("--grant","bad;command"),
                     ("--grant","node-b","--strict"),("--execute",),("--grant","node-b","--revoke","node-b")):
            with self.assertRaises(ValueError): NS["parse_args"](args)

    def test_29_duration_bounds(self):
        self.ready()
        for minutes in ("0",str(P["limits"]["max_intent_minutes"]+1)):
            with self.assertRaises(ValueError): self.action("--grant","node-b","--minutes",minutes)

    def test_30_privacy_and_no_transport(self):
        self.ready()
        with patch("socket.socket",side_effect=AssertionError("socket")),patch("subprocess.Popen",side_effect=AssertionError("process")):
            _,d=self.action("--grant","node-b","--apply")
        raw=json.dumps(d)
        for val in ("node-b","fixture-user","192.168.1.200","registry_sha256"):
            self.assertNotIn(val,raw)
        self.assertTrue(all(d["metadata"][k] is False for k in NS["EXEC_FLAGS"]))

    def test_31_wrapper_help(self):
        result=subprocess.run(["bash",str(SCRIPT),"--help"],capture_output=True,text=True,check=True)
        self.assertIn("local approval intent",result.stdout)


if __name__=="__main__":
    unittest.main(argv=[sys.argv[0]],verbosity=2)
