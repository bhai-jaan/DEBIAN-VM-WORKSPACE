#!/usr/bin/env python3
"""Offline client identity tests; private candidates are synthetic placeholders."""
import base64
import contextlib
import copy
import datetime
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

DEFAULTS=("scripts/ssh-client-auth.sh","config/ssh-client-auth-policy.yml","config/remote-node-policy.yml")
FILES=[Path(sys.argv[i] if len(sys.argv)>i else default).resolve()
       for i,default in enumerate(DEFAULTS,1)]
SCRIPT=FILES[0]
RAW=FILES[1].read_bytes()
REMOTE=FILES[2].read_bytes()
SOURCE=SCRIPT.read_text().split("<<'PYTHON'\n",1)[1].rsplit("\nPYTHON",1)[0]
NS={"__name__":"akwi_client_auth_tests"}
exec(compile(SOURCE,str(SCRIPT),"exec"),NS)
P=NS["load_policy"](RAW)
NOW=datetime.datetime.now(datetime.timezone.utc)


def node(**changes):
    return dict(id="node-b",address="192.168.1.200",ssh_port=22,ssh_user="fixture-user",
                os_hint="ubuntu",role="development",enabled=True,ownership_confirmed=True)|changes


def encode(value):
    return yaml.safe_dump(value).encode()


def ssh_string(raw):
    return struct.pack(">I",len(raw))+raw


def key_blob(key=b"\x01"*32,alg=b"ssh-ed25519",tail=b""):
    return ssh_string(alg)+ssh_string(key)+tail


def public_key(key=b"\x01"*32,alg=b"ssh-ed25519",tail=b""):
    return b"ssh-ed25519 "+base64.b64encode(key_blob(key,alg,tail))+b" fixture-comment\n"


class ClientAuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base=Path(self.tmp.name).resolve()
        self.home=base/"home"
        self.root=base/"project"
        for p in (self.home,self.root,self.root/"config",self.root/".git"):
            p.mkdir(mode=0o700)
        self.write(self.root/"ansible.cfg",b"[defaults]\n",0o644)
        self.write(self.root/"config/ssh-client-auth-policy.yml",RAW,0o644)
        self.write(self.root/"config/remote-node-policy.yml",REMOTE,0o644)
        self.parent=self.home/".config/akwi"
        self.registry=self.parent/"remote-nodes.yml"
        self.ledger=self.parent/NS["LEDGER"]
        self.input=self.parent/"client-auth-inputs"
        self.target=self.root/"reports/ssh-client-auth"
        self.ssh=self.home/".ssh"

    def write(self,p,raw,mode=0o600):
        p.write_bytes(raw)
        p.chmod(mode)

    def register(self,rows):
        self.parent.parent.mkdir(mode=0o700,exist_ok=True)
        self.parent.mkdir(mode=0o700,exist_ok=True)
        self.write(self.registry,encode({"schema_version":1,"nodes":rows}))

    def material(self,ident="node-b",key=b"\x01"*32,expected=None):
        self.input.mkdir(mode=0o700,exist_ok=True)
        self.ssh.mkdir(mode=0o700,exist_ok=True)
        private=self.ssh/("akwi-"+ident)
        if not private.exists(): self.write(private,b"synthetic private placeholder; not a key")
        self.write(self.ssh/("akwi-"+ident+".pub"),public_key(key),0o644)
        fp=expected if expected is not None else NS["b64_digest"](key_blob(key))
        self.write(self.input/(ident+".fingerprint"),fp.encode()+b"\n")

    def action(self,*args,now=NOW):
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            rc=NS["run"](self.root,self.home,NS["parse_args"](args),now)
        return rc,json.loads(out.getvalue())

    def ready(self,rows=None):
        self.register([node()] if rows is None else rows)
        self.material()

    def associate(self,apply=True):
        args=["--associate","node-b","--confirm-identity"]
        if apply:
            args.append("--apply")
        return self.action(*args)

    def pin(self):
        self.ready()
        rc,d=self.associate()
        self.assertEqual(rc,0)
        self.assertEqual(d["summary"]["metadata_current_associations"],1)
        return d

    def test_01_policy_and_remote_compatibility(self):
        self.assertTrue(all(P[k] is False for k in NS["DENY"]))
        self.assertGreater(NS["remote_policy"](REMOTE),0)

    def test_02_policy_authorization_refused(self):
        for k in NS["DENY"]:
            with self.assertRaises(ValueError):
                NS["load_policy"](encode(P|{k:True}))

    def test_03_policy_requirements_and_limits(self):
        for key,val in (("max_records",65),("max_record_age_days",0),("max_public_key_bytes",99999)):
            p=copy.deepcopy(P)
            p["limits"][key]=val
            with self.assertRaises(ValueError): NS["load_policy"](encode(p))
        for changes in ({"algorithm":"ssh-rsa"},{"unknown":True},{"requirements":{}}):
            with self.assertRaises(ValueError): NS["load_policy"](encode(P|changes))

    def test_04_unsafe_yaml(self):
        for val in (b"a: 1\na: 2\n",b"a: &x 1\nb: *x\n",b"a: !!str 1\n"):
            with self.assertRaises((ValueError,yaml.YAMLError)): NS["yaml_document"](val)

    def test_05_default_check_missing_registry(self):
        rc,d=self.action()
        self.assertEqual(rc,0)
        self.assertFalse(d["summary"]["registry_present"])
        self.assertEqual(d["summary"]["metadata_current_associations"],0)
        self.assertEqual(list(self.home.iterdir()),[])
        self.assertFalse(self.target.exists())

    def test_06_strict_status(self):
        self.assertEqual(self.action("--check","--strict")[0],2)

    def test_07_report_permissions_hashes_and_refresh(self):
        for i in range(2):
            rc,d=self.action("--dry-run",now=NOW+datetime.timedelta(seconds=i))
            self.assertEqual(rc,0)
            self.assertEqual(self.target.stat().st_mode&0o777,0o700)
            for f in self.target.iterdir(): self.assertEqual(f.stat().st_mode&0o777,0o600)
            result,h=NS["report_bytes"](self.target,"auth")
            self.assertEqual(result,d)
            self.assertEqual(h,NS["digest"]((self.target/"auth.json").read_bytes()))
        self.assertFalse(self.ledger.exists())

    def test_08_report_atomic_failure_preserves_previous(self):
        self.action("--dry-run")
        old=(self.target/"auth.json").read_bytes()
        with patch.dict(NS,{"exchange":lambda *_: (_ for _ in ()).throw(OSError("fixture"))}):
            with self.assertRaises(OSError):
                self.action("--dry-run",now=NOW+datetime.timedelta(seconds=1))
        self.assertEqual((self.target/"auth.json").read_bytes(),old)

    def test_09_public_key_fingerprint_matches_wire_hash(self):
        fp=NS["public_fingerprint"](public_key())
        self.assertEqual(fp,NS["b64_digest"](key_blob()))
        self.assertEqual(NS["expected_fingerprint"]((fp+"\n").encode()),fp)

    def test_10_fingerprint_crosscheck_openssh(self):
        # Only fixture bytes are passed to local ssh-keygen; no real key files.
        if not __import__("shutil").which("ssh-keygen"):
            self.skipTest("local ssh-keygen not installed")
        self.ready()
        p=self.ssh/"akwi-node-b.pub"
        r=subprocess.run(["ssh-keygen","-lf",str(p),"-E","sha256"],capture_output=True,text=True,check=True)
        self.assertEqual(r.stdout.split()[1],NS["public_fingerprint"](p.read_bytes()))

    def test_11_malformed_key_rejected(self):
        for raw in (b"-----BEGIN OPENSSH PRIVATE KEY-----\n",b"ssh-rsa AA==",
                    b"ssh-ed25519 !!!",public_key(key=b"\x00"*32),public_key(key=b"\x01"*31),
                    public_key(alg=b"ssh-rsa"),public_key(tail=b"x"),public_key()+b"second\n"):
            with self.assertRaises(ValueError): NS["public_fingerprint"](raw)

    def test_12_fingerprint_format_rejected(self):
        for raw in (b"MD5:00",b"SHA256:abc",b" SHA256:"+b"A"*43,b"SHA256:"+b"A"*43+b"="):
            with self.assertRaises(ValueError): NS["expected_fingerprint"](raw)

    def test_13_associate_preview_no_write(self):
        self.ready()
        rc,d=self.associate(False)
        self.assertEqual(rc,0)
        self.assertTrue(d["summary"]["local_public_fingerprint_match"])
        self.assertFalse(self.ledger.exists())

    def test_14_associate_apply_private(self):
        d=self.pin()
        self.assertEqual(self.ledger.stat().st_mode&0o777,0o600)
        self.assertTrue(d["metadata"]["ledger_modified"])
        self.assertFalse(d["summary"]["authentication_verified"])
        self.assertEqual(d["summary"]["authorized_nodes"],0)

    def test_15_missing_and_disabled_node_refused(self):
        self.assertEqual(self.associate()[0],2)
        for row in (node(enabled=False),node(ownership_confirmed=False)):
            self.ready([row])
            self.assertEqual(self.associate()[0],2)
        self.assertFalse(self.ledger.exists())

    def test_16_expected_fingerprint_mismatch(self):
        self.ready()
        self.material(expected=NS["b64_digest"](key_blob(b"\x02"*32)))
        rc,d=self.associate()
        self.assertEqual(rc,2)
        self.assertFalse(d["summary"]["local_public_fingerprint_match"])
        self.assertFalse(self.ledger.exists())

    def test_17_verify_and_mismatch_no_write(self):
        self.pin()
        old=self.ledger.read_bytes()
        self.assertTrue(self.action("--verify","node-b")[1]["summary"]["local_public_fingerprint_match"])
        self.material(key=b"\x03"*32)
        rc,d=self.action("--verify","node-b")
        self.assertEqual(rc,2)
        self.assertFalse(d["summary"]["local_public_fingerprint_match"])
        self.assertEqual(self.ledger.read_bytes(),old)

    def test_18_no_silent_rotation(self):
        self.pin()
        old=self.ledger.read_bytes()
        self.material(key=b"\x02"*32)
        self.assertEqual(self.associate()[0],2)
        self.assertEqual(self.ledger.read_bytes(),old)

    def test_19_revoke_preview_and_apply(self):
        self.pin()
        old=self.ledger.read_bytes()
        self.assertEqual(self.action("--revoke","node-b")[0],0)
        self.assertEqual(self.ledger.read_bytes(),old)
        self.assertEqual(self.action("--revoke","node-b","--apply")[1]["summary"]["revoked_associations"],1)
        self.assertEqual(self.action("--verify","node-b")[0],2)

    def test_20_revoke_without_registry(self):
        self.pin()
        self.registry.unlink()
        self.assertEqual(self.action("--revoke","node-b","--apply")[0],0)

    def test_21_rotation_after_revoke(self):
        self.pin()
        self.action("--revoke","node-b","--apply")
        self.assertEqual(self.associate()[0],2)  # same revoked pin
        self.material(key=b"\x02"*32)
        self.assertEqual(self.associate()[0],0)
        self.assertEqual(self.action("--verify","node-b")[0],0)

    def test_22_shared_fingerprint_refused(self):
        self.ready([node(),node(id="node-c",address="192.168.1.201")])
        self.assertEqual(self.associate()[0],0)
        self.material(ident="node-c")
        self.assertEqual(self.action("--associate","node-c","--confirm-identity","--apply")[0],2)

    def test_23_expiration_and_clock_rollback(self):
        self.pin()
        end=NOW+datetime.timedelta(days=P["limits"]["max_record_age_days"])
        self.assertEqual(self.action(now=end)[1]["summary"]["expired_associations"],1)
        self.assertEqual(self.action(now=NOW-datetime.timedelta(seconds=1))[1]["summary"]["stale_associations"],1)

    def test_24_endpoint_drift_refused(self):
        self.pin()
        self.register([node(address="192.168.1.201")])
        self.assertEqual(self.action()[1]["summary"]["stale_associations"],1)
        self.assertEqual(self.action("--verify","node-b")[0],2)

    def test_25_policy_binding(self):
        self.pin()
        p=self.root/"config/remote-node-policy.yml"
        p.write_bytes(p.read_bytes()+b"# policy change\n")
        self.assertEqual(self.action()[1]["summary"]["stale_associations"],1)

    def test_26_input_safety(self):
        self.ready()
        p=self.ssh/"akwi-node-b.pub"
        p.chmod(0o666)
        self.assertEqual(self.associate()[0],2)
        p.chmod(0o644)
        other=self.ssh/"other"
        os.link(p,other)
        self.assertEqual(self.associate()[0],2)
        other.unlink()
        p.rename(other)
        p.symlink_to(other)
        self.assertEqual(self.associate()[0],2)

    def test_27_ledger_safety(self):
        self.pin()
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

    def test_28_lock_contention_and_atomic_failure(self):
        self.pin()
        fd=NS["lock_directory"](self.parent)
        try:
            with self.assertRaises(BlockingIOError): self.action("--revoke","node-b","--apply")
        finally:
            os.close(fd)
        old=self.ledger.read_bytes()
        with patch("os.replace",side_effect=OSError("fixture")):
            with self.assertRaises(OSError): self.action("--revoke","node-b","--apply")
        self.assertEqual(self.ledger.read_bytes(),old)

    def test_29_bad_cli(self):
        for args in (("--apply",),("--associate","node-b"),("--verify","node-b","--apply"),
                     ("--associate","bad;cmd","--confirm-identity"),("--check","--confirm-identity"),
                     ("--revoke","node-b","--strict"),("--execute",)):
            with self.assertRaises(ValueError): NS["parse_args"](args)

    def test_30_privacy_and_no_network(self):
        self.ready()
        with patch("socket.socket",side_effect=AssertionError("socket")),patch("subprocess.Popen",side_effect=AssertionError("process")):
            _,d=self.associate()
            self.action("--verify","node-b")
            self.action("--dry-run")
        raw=json.dumps(d)
        for val in ("node-b","fixture-user","192.168.1.200",NS["public_fingerprint"](public_key()),"node_sha256"):
            self.assertNotIn(val,raw)
        self.assertTrue(all(d["metadata"][k] is False for k in NS["DENY"]))
        self.assertFalse(d["metadata"]["ssh_invoked"])

    def test_31_wrapper_help(self):
        result=subprocess.run(["bash",str(SCRIPT),"--help"],capture_output=True,text=True,check=True)
        self.assertIn("No SSH",result.stdout)

    def test_32_missing_inputs(self):
        self.register([node()])
        rc,d=self.associate()
        self.assertEqual(rc,2)
        self.assertFalse(self.ledger.exists())

    def test_33_check_does_not_read_public_key_inputs(self):
        self.ready()
        with patch.dict(NS,{"inputs":lambda *_: (_ for _ in ()).throw(AssertionError("input"))}):
            self.action("--check")
            self.action("--dry-run")

    def test_34_private_identity_never_opened(self):
        self.ready()
        private=self.ssh/"akwi-node-b"
        original=os.open
        def guarded(path,*args,**kwargs):
            if os.fspath(path)==os.fspath(private):
                raise AssertionError("private identity opened")
            return original(path,*args,**kwargs)
        with patch("os.open",side_effect=guarded):
            self.assertEqual(self.associate()[0],0)
            self.assertEqual(self.action("--verify","node-b")[0],0)
            self.action("--dry-run")

    def test_35_private_metadata_drift_and_permissions(self):
        self.pin()
        private=self.ssh/"akwi-node-b"
        private.chmod(0o644)
        self.assertEqual(self.action()[1]["summary"]["stale_associations"],1)
        self.assertEqual(self.action("--verify","node-b")[0],2)
        private.chmod(0o600)
        private.write_bytes(b"different placeholder")
        self.assertEqual(self.action()[1]["summary"]["stale_associations"],1)

    def test_36_standard_metadata_counts(self):
        self.ready()
        self.write(self.ssh/"id_rsa",b"placeholder",0o600)
        self.write(self.ssh/"id_rsa.pub",b"placeholder",0o644)
        self.write(self.ssh/"id_ed25519",b"placeholder",0o644)
        self.write(self.ssh/"id_ecdsa",b"",0o600)
        d=self.action()[1]["identity_metadata"]
        self.assertEqual(d["standard_private_candidates"],{"safe":1,"unsafe":1,"empty":1,"missing":3})
        self.assertEqual(d["dedicated_private_candidates"]["safe"],1)

    def test_37_unsafe_ssh_directory(self):
        self.ready()
        self.ssh.chmod(0o755)
        self.assertEqual(self.action()[1]["identity_metadata"]["ssh_directory_status"],"unsafe")
        self.assertEqual(self.associate()[0],2)


if __name__=="__main__":
    unittest.main(argv=[sys.argv[0]],verbosity=2)
