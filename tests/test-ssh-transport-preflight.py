#!/usr/bin/env python3
"""Offline tests: temporary fixtures only, never actual SSH or user ledgers."""
import contextlib
import copy
import datetime
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
import yaml

SCRIPT=Path(sys.argv[1] if len(sys.argv)>1 else "scripts/ssh-transport-preflight.sh").resolve()
POLICY=Path(sys.argv[2] if len(sys.argv)>2 else "config/ssh-transport-policy.yml").resolve()
CONFIG=Path(sys.argv[3] if len(sys.argv)>3 else "config").resolve()
source=SCRIPT.read_text().split("<<'PYTHON'\n",1)[1].rsplit("\nPYTHON",1)[0]
m=types.ModuleType("transport")
exec(compile(source,str(SCRIPT),"exec"),m.__dict__)
NOW=datetime.datetime(2027,1,2,6,0,tzinfo=datetime.timezone.utc)
NODE={"id":"fixture-node","address":"192.168.199.23","ssh_port":22,"ssh_user":"fixture-user",
      "os_hint":"debian","role":"development","enabled":True,"ownership_confirmed":True}
REPORTS={"remote_discovery":("discovery/remote-node","remote-node"),
         "ssh_security":("ssh-security-preflight","preflight"),
         "ssh_connectivity":("ssh-connectivity-preflight","preflight"),
         "ssh_execution":("ssh-execution","execution"),
         "ssh_authorization":("ssh-authorization","authorization"),
         "ssh_host_trust":("ssh-host-trust","trust"),
         "ssh_client_auth":("ssh-client-auth","auth")}

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)/"repo"
        self.home=Path(self.tmp.name)/"home"
        self.root.mkdir(mode=0o700); self.home.mkdir(mode=0o700)
        self.config=self.root/"config"; self.config.mkdir(mode=0o700)
        self.parent=self.root/"reports"; self.parent.mkdir(mode=0o700)
        for k in m.POLICIES:
            path=POLICY if k=="ssh-transport" else CONFIG/(k+"-policy.yml")
            shutil.copyfile(path,self.config/(k+"-policy.yml"))
            (self.config/(k+"-policy.yml")).chmod(0o644)
        self.hashes={k:m.digest((self.config/(k+"-policy.yml")).read_bytes()) for k in m.POLICIES}
        self.rows=[]; self.present=False; self.docs={}; self.up={}
        self.build()

    def private(self,path,raw):
        path.write_bytes(raw); path.chmod(0o600)
    def registry(self,rows):
        self.rows=copy.deepcopy(rows); self.present=True
        self.regdir=self.home/".config/akwi"
        self.regdir.parent.mkdir(mode=0o700,exist_ok=True)
        self.regdir.mkdir(mode=0o700,exist_ok=True)
        self.private(self.regdir/"remote-nodes.yml",yaml.safe_dump({"schema_version":1,"nodes":self.rows}).encode())
    def write(self,key,d):
        folder,base=REPORTS[key]
        path=self.parent/folder
        if key=="remote_discovery": path.parent.mkdir(mode=0o700,exist_ok=True)
        path.mkdir(mode=0o700,exist_ok=True)
        raw=json.dumps(d).encode()
        txt=b"fixture"
        self.private(path/(base+".json"),raw)
        self.private(path/(base+".txt"),txt)
        self.private(path/"SHA256SUMS",f"{m.digest(raw)}  {base}.json\n{m.digest(txt)}  {base}.txt\n".encode())
        self.docs[key]=copy.deepcopy(d)
        self.up[key]={"status":"verified","readiness":"blocked","sha256":m.digest(raw)}
    def meta(self,module,mode,flags):
        return {"project":"AKWI","module":module,"mode":mode,"schema_version":1,
                "generated_at":NOW.isoformat(),**dict.fromkeys(flags,False)}
    def build(self):
        self.up={}
        count={"registered_definitions":len(self.rows),"enabled_definitions":sum(r["enabled"] for r in self.rows),
               "registry_present":self.present,"status":"blocked","verified_remote_nodes":0}
        rows=[{"id":r["id"],"enabled":r["enabled"],"ownership_declared":r["ownership_confirmed"],
               "role":r["role"],"os_hint":r["os_hint"],"host_key_verified":False,"authentication_verified":False,
               "remote_access_authorized":False,"reachability_verified":False,"endpoint_binding_verified":False,
               "connection_attempted":False} for r in self.rows]
        self.write("remote_discovery",{"metadata":self.meta("remote-node-discovery","metadata_only",m.FLAGS["remote-node-discovery"]),
            "policy_sha256":self.hashes["remote-node"],"registry_present":self.present,
            "summary":count|{"partial_collection":False},"nodes":rows})
        self.write("ssh_security",{"metadata":self.meta("ssh-security-preflight","metadata_only",m.FLAGS["ssh-security-preflight"]),
            "policy_sha256":self.hashes["ssh-security"],"remote_node_policy_sha256":self.hashes["remote-node"],
            "summary":count|{"effective_configuration_verified":False},
            "upstream":count|{"status":"verified","discovery_readiness":"blocked","sha256":self.up["remote_discovery"]["sha256"]}})
        self.write("ssh_connectivity",{"metadata":self.meta("ssh-connectivity-preflight","metadata_only",m.FLAGS["ssh-connectivity-preflight"]),
            "policy_sha256":self.hashes["ssh-connectivity"],"remote_node_policy_sha256":self.hashes["remote-node"],
            "ssh_security_policy_sha256":self.hashes["ssh-security"],"nodes":rows,
            "summary":count|{"authorized_nodes":0,"endpoint_binding_verified":False,"registry_metadata_matches_discovery":True},
            "upstream":{"remote_discovery":self.up["remote_discovery"],"ssh_security":self.up["ssh_security"]|
                        {"bound_discovery_sha256":self.up["remote_discovery"]["sha256"]}}})
        self.write("ssh_execution",{"metadata":self.meta("ssh-execution","planning_only",m.EXEC_FLAGS)|
                    {"execute_requested":False,"execution_refused":False},
            "policy_sha256":self.hashes["ssh-execution"],
            "upstream_policy_sha256":{k:self.hashes[k] for k in ("remote-node","ssh-security","ssh-connectivity")},
            "upstream":copy.deepcopy(self.up),"summary":count|{"requested_action":"dry_run","transport_available":False,
                    "operation_id":"verify-session","authorized_nodes":0,"connection_attempts":0}})
        for key,mode,current,record,suffix,extras in (
            ("ssh_authorization","local_intent_only","current_intents","intent_record_count","intents",
             {"registry_assessed":True,"verified_input_reports":4}),
            ("ssh_host_trust","offline_fingerprint_only","current_pins","record_count","pins",
             {"registry_assessed":True,"live_host_identity_verified":False}),
            ("ssh_client_auth","offline_identity_metadata_only","metadata_current_associations","record_count","associations",
             {"authentication_verified":False,"private_public_correspondence_verified":False})):
            module=key.replace("_","-")
            self.write(key,{"metadata":self.meta(module,mode,m.EXTRA_FLAGS[module])|
                {"action":"dry_run","apply_requested":False,"ledger_modified":False},
                "policy_sha256":self.hashes[module],"remote_node_policy_sha256":self.hashes["remote-node"],
                "upstream":{k:v for k,v in self.up.items() if k in ("remote_discovery","ssh_security","ssh_connectivity","ssh_execution")},
                "summary":count|extras|{"transport_available":False,"ledger_present":False,"authorized_nodes":0,
                    "connection_attempts":0,current:0,record:0,**dict.fromkeys((st+"_"+suffix for st in ("expired","revoked","stale","unassessed")),0)}})

    def snap(self): return m.snapshot(self.root,self.home,NOW)
    def assess(self,ident=None): return m.assess(self.snap(),ident,NOW,False)
    def run_cli(self,*argv):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc=m.run(self.root,self.home,m.parse_args(list(argv)),NOW)
        return rc,json.loads(out.getvalue())
    def mutate(self,key,fn):
        d=copy.deepcopy(self.docs[key]); fn(d); self.write(key,d)
    def report_bad(self,key): self.assertEqual(self.snap()["upstream"][key]["status"],"missing_or_unverified")
    def change_policy(self,key,fn):
        p=self.config/(key+"-policy.yml")
        d=yaml.safe_load(p.read_bytes()); fn(d); p.write_text(yaml.safe_dump(d))
    def enroll(self):
        self.registry([NODE]); self.build()
        hashes=self.hashes
        reg=(self.regdir/"remote-nodes.yml").read_bytes()
        self.identity=self.home/".ssh"; self.identity.mkdir(mode=0o700)
        self.private(self.identity/"akwi-fixture-node",b"not a key: never read")
        self.private(self.identity/"akwi-fixture-node.pub",b"not a key: never read")
        _,ih=m.metadata_candidate(self.identity/"akwi-fixture-node",(0o600,))
        auth={"operation_id":"verify-session","created_at":NOW.isoformat(),
          "expires_at":(NOW+datetime.timedelta(minutes=15)).isoformat(),"revoked_at":None,
          "registry_sha256":m.digest(reg),"policy_sha256":{k:hashes[k] for k in m.AUTH_POLICY_NAMES},
          "report_sha256":{k:self.up[k]["sha256"] for k in ("remote_discovery","ssh_security","ssh_connectivity","ssh_execution")}}
        common={"algorithm":"ssh-ed25519","fingerprint":"SHA256:"+"A"*43,"revoked_at":None,
                "node_sha256":m.row_hash(NODE),"remote_policy_sha256":hashes["remote-node"]}
        pin=common|{"enrolled_at":NOW.isoformat(),"independent_source_declared":True,"policy_sha256":hashes["ssh-host-trust"]}
        ident=common|{"associated_at":NOW.isoformat(),"identity_declared":True,"policy_sha256":hashes["ssh-client-auth"],
                     "identity_metadata_sha256":ih}
        for key,rec,field,report,current,count in (
            ("ssh-authorization",auth,"intents","ssh_authorization","current_intents","intent_record_count"),
            ("ssh-host-trust",pin,"records","ssh_host_trust","current_pins","record_count"),
            ("ssh-client-auth",ident,"records","ssh_client_auth","metadata_current_associations","record_count")):
            self.private(self.regdir/(key+".json"),json.dumps({"schema_version":1,field:{NODE["id"]:rec}}).encode())
            self.mutate(report,lambda d:d["summary"].update({"ledger_present":True,current:1,count:1}))

    def test_all_seven_reports(self):
        d=self.assess(); self.assertEqual(d["summary"]["verified_input_reports"],7)
        self.assertEqual(d["summary"]["status"],"blocked")
    def test_check_no_report_writes(self):
        self.assertEqual(self.run_cli("--check")[0],0)
        self.assertFalse((self.parent/m.MODULE).exists())
        self.assertFalse((self.parent/".ssh-transport-preflight.lock").exists())
    def test_strict(self): self.assertEqual(self.run_cli("--strict")[0],2)
    def test_dry_run_private_reports(self):
        rc,d=self.run_cli("--dry-run")
        self.assertEqual(rc,0)
        f=self.parent/m.MODULE
        self.assertEqual(f.stat().st_mode&0o777,0o700)
        for p in f.iterdir(): self.assertEqual(p.stat().st_mode&0o777,0o600)
        self.assertEqual(m.report_bytes(f,"preflight")[0],d)
    def test_refresh(self):
        self.run_cli("--dry-run"); self.run_cli("--dry-run","--node","absent")
        self.assertTrue(m.report_bytes(self.parent/m.MODULE,"preflight")[0]["selected_node"]["explicit_selection"])
    def test_missing_report(self):
        shutil.rmtree(self.parent/"ssh-client-auth"); self.report_bad("ssh_client_auth")
    def test_invalid_checksum(self):
        (self.parent/"ssh-host-trust/trust.txt").write_text("changed"); self.report_bad("ssh_host_trust")
    def test_manifest_traversal(self):
        (self.parent/"ssh-host-trust/SHA256SUMS").write_text("0"*64+"  ../x\n"); self.report_bad("ssh_host_trust")
    def test_report_permission(self):
        (self.parent/"ssh-client-auth/auth.json").chmod(0o644); self.report_bad("ssh_client_auth")
    def test_report_symlink(self):
        f=self.parent/"ssh-host-trust/trust.txt"; f.rename(f.with_suffix(".old")); f.symlink_to(f.with_suffix(".old")); self.report_bad("ssh_host_trust")
    def test_stale(self):
        self.mutate("ssh_client_auth",lambda d:d["metadata"].update(generated_at=(NOW-datetime.timedelta(days=2)).isoformat()))
        self.report_bad("ssh_client_auth")
    def test_future(self):
        self.mutate("ssh_host_trust",lambda d:d["metadata"].update(generated_at=(NOW+datetime.timedelta(seconds=1)).isoformat()))
        self.report_bad("ssh_host_trust")
    def test_authorization_chain_mismatch(self):
        self.mutate("ssh_authorization",lambda d:d["upstream"].clear()); self.report_bad("ssh_authorization")
    def test_execution_chain_mismatch(self):
        self.mutate("ssh_execution",lambda d:d["upstream"].clear()); self.report_bad("ssh_execution"); self.report_bad("ssh_authorization")
    def test_policy_binding(self):
        self.mutate("ssh_client_auth",lambda d:d.update(policy_sha256="0"*64)); self.report_bad("ssh_client_auth")
    def test_forged_authentication(self):
        self.mutate("ssh_client_auth",lambda d:d["summary"].update(authentication_verified=True)); self.report_bad("ssh_client_auth")
    def test_forged_host_identity(self):
        self.mutate("ssh_host_trust",lambda d:d["summary"].update(live_host_identity_verified=True)); self.report_bad("ssh_host_trust")
    def test_forged_authorization(self):
        self.mutate("ssh_authorization",lambda d:d["summary"].update(authorized_nodes=1)); self.report_bad("ssh_authorization")
    def test_transport_policy_deny(self):
        self.change_policy("ssh-transport",lambda d:d.update(execution_authorized=True))
        with self.assertRaises(ValueError): self.snap()
    def test_policy_command(self):
        self.change_policy("ssh-transport",lambda d:d["operation"].update(remote_command="id"))
        with self.assertRaises(ValueError): self.snap()
    def test_policy_parallel(self):
        self.change_policy("ssh-transport",lambda d:d["limits"].update(future_max_parallel_connections=2))
        with self.assertRaises(ValueError): self.snap()
    def test_unsafe_ledger(self):
        self.registry([]); p=self.regdir/"ssh-host-trust.json"; self.private(p,b"{}"); p.chmod(0o644)
        with self.assertRaises(ValueError): self.snap()
    def test_unknown_selection(self):
        d=self.assess("missing-node"); self.assertFalse(d["selected_node"]["registered"])
        self.assertNotIn("missing-node",json.dumps(d))
    def test_current_ledgers_never_authorize(self):
        self.enroll(); d=self.assess(NODE["id"])
        self.assertEqual(d["summary"]["verified_input_reports"],7)
        self.assertTrue(all(d["selected_node"].values()))
        self.assertEqual(d["summary"]["authorized_nodes"],0)
        self.assertEqual(d["summary"]["connection_attempts"],0)
        self.assertFalse(d["summary"]["transport_available"])
        self.assertNotIn(NODE["address"],json.dumps(d)); self.assertNotIn(NODE["ssh_user"],json.dumps(d))
        self.assertNotIn(NODE["id"],json.dumps(d))
    def test_identity_change(self):
        self.enroll(); (self.identity/"akwi-fixture-node").write_bytes(b"changed")
        self.assertFalse(self.assess(NODE["id"])["selected_node"]["current_client_identity_metadata"])
        self.report_bad("ssh_client_auth")
    def test_expiring_intent(self):
        self.enroll(); s=m.snapshot(self.root,self.home,NOW+datetime.timedelta(minutes=16))
        self.assertEqual(s["states"][0][NODE["id"]],"expired")
    def test_no_key_open(self):
        self.enroll(); original=m.read_regular
        def guarded(path,*args):
            self.assertNotIn(".ssh",path.parts)
            return original(path,*args)
        with patch.object(m,"read_regular",side_effect=guarded): self.assess(NODE["id"])
    def test_snapshot_change_refuses_publish(self):
        self.run_cli("--dry-run")
        f=self.parent/m.MODULE/"preflight.json"; old=f.read_bytes()
        s=self.snap()
        with patch.object(m,"snapshot",side_effect=[s,s|{"registry":b"changed"}]):
            with self.assertRaises(ValueError): self.run_cli("--dry-run")
        self.assertEqual(f.read_bytes(),old)
    def test_atomic_failure_preserves_old(self):
        self.run_cli("--dry-run")
        f=self.parent/m.MODULE/"preflight.json"; old=f.read_bytes()
        with patch.object(m,"exchange",side_effect=OSError("fixture")):
            with self.assertRaises(OSError): self.run_cli("--dry-run","--node","absent")
        self.assertEqual(f.read_bytes(),old)
    def test_unexpected_output_file_preserved(self):
        self.run_cli("--dry-run"); f=self.parent/m.MODULE/"extra"; f.write_text("keep")
        with self.assertRaises(ValueError): self.run_cli("--dry-run")
        self.assertEqual(f.read_text(),"keep")
    def test_lock(self):
        fd=m.lock_directory(self.parent)
        try:
            with self.assertRaises(BlockingIOError): self.run_cli("--dry-run")
        finally: os.close(fd)
    def test_cli_rejects_execution(self):
        for args in (["--execute"],["--apply"],["--node","192.168.1.3"],["--node","-oProxyCommand=x"],["--check","--dry-run"]):
            with self.assertRaises(ValueError): m.parse_args(args)
    def test_wrapper_help(self):
        result=subprocess.run(["bash",str(SCRIPT),"--help"],capture_output=True,text=True,timeout=5)
        self.assertEqual(result.returncode,0); self.assertIn("No execution mode",result.stdout)
    def test_no_process_or_network_api(self):
        import ast
        imports=[a.name for n in ast.walk(ast.parse(source)) if isinstance(n,ast.Import) for a in n.names]
        self.assertTrue(set(imports).isdisjoint({"socket","subprocess","paramiko","requests","urllib.request"}))
        self.assertNotIn("os.system(",source); self.assertNotIn("os.exec",source)
    def test_duplicate_yaml(self):
        p=self.config/"ssh-transport-policy.yml"; p.write_bytes(p.read_bytes()+b"mode: offline_transport_preflight\n")
        with self.assertRaises(ValueError): self.snap()

if __name__=="__main__":
    unittest.main(argv=[sys.argv[0]],verbosity=2)
