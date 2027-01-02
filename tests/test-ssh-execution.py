#!/usr/bin/env python3
"""Offline safety tests. No real transport, registered host or user home is accessed."""
import contextlib
import copy
import datetime
import fcntl
import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

DEFAULTS = ("scripts/ssh-execution.sh", "config/ssh-execution-policy.yml",
            "config/remote-node-policy.yml", "config/ssh-security-policy.yml",
            "config/ssh-connectivity-policy.yml")
FILES = [Path(sys.argv[i] if len(sys.argv) > i else default).resolve()
         for i, default in enumerate(DEFAULTS, 1)]
SCRIPT = FILES[0]
KEYS = ("ssh-execution", "remote-node", "ssh-security", "ssh-connectivity")
RAW = dict(zip(KEYS, (p.read_bytes() for p in FILES[1:])))
SOURCE = SCRIPT.read_text().split("<<'PYTHON'\n", 1)[1].rsplit("\nPYTHON", 1)[0]
NS = {"__name__": "akwi_execution_test"}
exec(compile(SOURCE, str(SCRIPT), "exec"), NS)
P = NS["load_policy"](RAW["ssh-execution"])
HASHES = {k: NS["digest"](v) for k, v in RAW.items()}
NOW = datetime.datetime.now(datetime.timezone.utc)


def encode(value):
    return yaml.safe_dump(value).encode()


def node(**changes):
    return dict(id="node-b", address="192.168.1.200", ssh_user="private-test-user", ssh_port=22,
                role="development", os_hint="ubuntu", enabled=True, ownership_confirmed=True) | changes


def registry(rows):
    return encode({"schema_version": 1, "nodes": rows})


def metadata(module):
    return {"project": "AKWI", "module": module, "mode": "metadata_only",
            "schema_version": 1, "generated_at": NOW.isoformat(),
            **dict.fromkeys(NS["FLAGS"][module], False)}


def sanitized(rows, connectivity=False):
    return [{"id": r["id"], "enabled": r["enabled"], "ownership_declared": r["ownership_confirmed"],
             "role": r["role"], "os_hint": r["os_hint"],
             **dict.fromkeys(("host_key_verified", "authentication_verified", "remote_access_authorized"), False),
             **({"endpoint_binding_verified": False, "connection_attempted": False} if connectivity
                else {"reachability_verified": False})} for r in rows]


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.home = self.base / "home"
        self.home.mkdir(mode=0o700)
        self.root = self.base / "project"
        self.root.mkdir(mode=0o700)
        (self.root / "config").mkdir(mode=0o700)
        (self.root / ".git").mkdir(mode=0o700)
        self.write(self.root / "ansible.cfg", b"[defaults]\n", 0o644)
        for key, raw in RAW.items():
            self.write(self.root / "config" / (key + "-policy.yml"), raw, 0o644)
        self.parent = self.root / "reports"
        self.parent.mkdir(mode=0o700)
        self.disc = self.parent / "discovery/remote-node"
        self.disc.parent.mkdir(mode=0o700)
        self.disc.mkdir(mode=0o700)
        self.sec = self.parent / "ssh-security-preflight"
        self.sec.mkdir(mode=0o700)
        self.conn = self.parent / "ssh-connectivity-preflight"
        self.conn.mkdir(mode=0o700)
        self.target = self.parent / "ssh-execution"
        self.registry = self.home / ".config/akwi/remote-nodes.yml"

    def write(self, path, raw, mode=0o600):
        path.write_bytes(raw)
        path.chmod(mode)
        return path

    def write_registry(self, rows):
        (self.home / ".config").mkdir(mode=0o700, exist_ok=True)
        self.registry.parent.mkdir(mode=0o700, exist_ok=True)
        self.write(self.registry, registry(rows))

    def report(self, folder, basename, data):
        raw = json.dumps(data).encode()
        files = {basename + ".json": raw, basename + ".txt": b"fixture\n"}
        for name, value in files.items():
            self.write(folder / name, value)
        self.write(folder / "SHA256SUMS", "".join(NS["digest"](value) + "  " + name + "\n"
                                                for name, value in files.items()).encode())
        return NS["digest"](raw)

    def fixtures(self, rows=(), present=False, readiness="blocked"):
        counts = {"registered_definitions": len(rows), "enabled_definitions": sum(r["enabled"] for r in rows),
                  "verified_remote_nodes": 0}
        disc = {"metadata": metadata("remote-node-discovery"), "policy_sha256": HASHES["remote-node"],
                "registry_present": present, "summary": {"status": readiness, "partial_collection": False, **counts},
                "nodes": sanitized(rows)}
        dh = self.report(self.disc, "remote-node", disc)
        sec = {"metadata": metadata("ssh-security-preflight"), "policy_sha256": HASHES["ssh-security"],
               "remote_node_policy_sha256": HASHES["remote-node"],
               "summary": {"status": readiness, "effective_configuration_verified": False, "verified_remote_nodes": 0},
               "upstream": {"status": "verified", "sha256": dh, "discovery_readiness": readiness,
                            "registry_present": present, **counts}}
        sh = self.report(self.sec, "preflight", sec)
        conn = {"metadata": metadata("ssh-connectivity-preflight"), "policy_sha256": HASHES["ssh-connectivity"],
                "remote_node_policy_sha256": HASHES["remote-node"], "ssh_security_policy_sha256": HASHES["ssh-security"],
                "summary": {"status": "blocked", "authorized_nodes": 0, "endpoint_binding_verified": False,
                            "registry_metadata_matches_discovery": True, "registry_present": present, **counts},
                "nodes": sanitized(rows, True),
                "upstream": {"remote_discovery": {"status": "verified", "readiness": readiness, "sha256": dh},
                             "ssh_security": {"status": "verified", "readiness": readiness, "sha256": sh,
                                              "bound_discovery_sha256": dh}}}
        self.report(self.conn, "preflight", conn)
        return disc, sec, conn

    def run_action(self, *argv):
        with contextlib.redirect_stdout(io.StringIO()):
            rc = NS["run"](self.root, self.home, NS["parse_args"](argv))
        return rc, json.loads((self.target / "execution.json").read_text())

    def chain(self, rows=(), present=False):
        return NS["chain"](self.parent, HASHES, rows, present, NOW, 1440)

    def test_policy_compatible_and_default_denied(self):
        self.assertFalse(P["execution_authorized"])
        self.assertEqual(P["operation"]["remote_command"], "true")
        self.assertEqual(NS["upstream_policies"](RAW)[3], 5)

    def test_policy_cannot_enable_actions(self):
        for key in ("execution_authorized", "remote_access_authorized", "network_probes_authorized",
                    "configuration_changes_authorized"):
            with self.assertRaises(ValueError):
                NS["load_policy"](encode(P | {key: True}))

    def test_policy_command_requirements_and_limits(self):
        for key in P["requirements"]:
            data = copy.deepcopy(P)
            data["requirements"][key] = False
            with self.assertRaises(ValueError):
                NS["load_policy"](encode(data))
        for change in ({"operation": {"id": "verify-session", "remote_command": "anything"}},
                       {"unknown": True}):
            with self.assertRaises(ValueError):
                NS["load_policy"](encode(P | change))
        for key, value in (("future_total_timeout_seconds", 0), ("future_max_parallel_connections", 2),
                           ("max_report_age_minutes", True)):
            data = copy.deepcopy(P)
            data["limits"][key] = value
            with self.assertRaises(ValueError):
                NS["load_policy"](encode(data))

    def test_unsafe_yaml_refused(self):
        for raw in (b"a: 1\na: 2\n", b"a: &x 1\nb: *x\n", b"a: !!str 1\n"):
            with self.assertRaises((ValueError, yaml.YAMLError)):
                NS["yaml_document"](raw)

    def test_upstream_policy_cannot_authorize(self):
        for key in ("remote-node", "ssh-security", "ssh-connectivity"):
            policy = yaml.safe_load(RAW[key])
            policy["remote_access_authorized"] = True
            with self.assertRaises(ValueError):
                NS["upstream_policies"](RAW | {key: encode(policy)})

    def test_absent_registry_and_verified_chain(self):
        self.fixtures()
        rc, data = self.run_action()
        self.assertEqual(rc, 0)
        self.assertFalse(data["summary"]["registry_present"])
        self.assertEqual(list(self.home.iterdir()), [])
        self.assertTrue(all(v["status"] == "verified" for v in data["upstream"].values()))
        self.assertIn("NO_EXPLICIT_NODE_SELECTION", data["summary"]["blockers"])

    def test_selected_enabled_node_still_refused(self):
        rows = [node()]
        self.write_registry(rows)
        self.fixtures(rows, True, "review_required")
        rc, data = self.run_action("--execute", "--node", "node-b")
        self.assertEqual(rc, 2)
        self.assertTrue(data["metadata"]["execution_refused"])
        self.assertTrue(data["summary"]["selected_node_enabled"])
        self.assertEqual(data["summary"]["authorized_nodes"], 0)
        self.assertEqual(data["summary"]["connection_attempts"], 0)
        self.assertFalse(data["summary"]["transport_available"])
        self.assertIn("EXECUTION_TRANSPORT_NOT_IMPLEMENTED", data["summary"]["blockers"])

    def test_selected_node_unknown_disabled_unconfirmed(self):
        rows = [node(enabled=False, ownership_confirmed=False)]
        self.write_registry(rows)
        self.fixtures(rows, True)
        _, data = self.run_action("--node", "node-b")
        self.assertIn("SELECTED_NODE_DISABLED", data["summary"]["blockers"])
        self.assertIn("SELECTED_NODE_OWNERSHIP_NOT_CONFIRMED", data["summary"]["blockers"])
        _, data = self.run_action("--execute", "--node", "unknown")
        self.assertIn("SELECTED_NODE_NOT_REGISTERED", data["summary"]["blockers"])

    def test_cli_refuses_missing_selection_and_injected_values(self):
        for args in (["--execute"], ["--node", "192.168.1.200"], ["--node", "bad;cmd"],
                     ["--command", "true"], ["--apply"], ["--execute", "--dry-run"]):
            with self.assertRaises(ValueError):
                NS["parse_args"](args)

    def test_registry_rejects_unsafe_values(self):
        for rows in ([node(address="8.8.8.8")], [node(ssh_user="root")],
                     [node(ssh_port=True)], [node(), node(id="other")], [node(enabled=1)]):
            with self.assertRaises(ValueError):
                NS["load_registry"](registry(rows), 32)

    def test_registry_permissions_and_symlink(self):
        self.write_registry([node()])
        self.registry.chmod(0o644)
        with self.assertRaises(ValueError):
            self.run_action()
        self.registry.chmod(0o600)
        other = self.registry.parent / "other"
        self.registry.rename(other)
        self.registry.symlink_to(other)
        with self.assertRaises(ValueError):
            self.run_action()

    def test_registry_mismatch(self):
        self.write_registry([node()])
        self.fixtures([node(enabled=False)], True)
        _, data = self.run_action()
        self.assertEqual(data["upstream"]["remote_discovery"]["status"], "missing_or_unverified")

    def test_endpoint_drift_does_not_claim_verification(self):
        self.write_registry([node(address="10.0.0.5")])
        self.fixtures([node()], True, "review_required")
        _, data = self.run_action("--node", "node-b")
        self.assertIn("ENDPOINT_BINDING_NOT_VERIFIED", data["summary"]["blockers"])

    def test_report_privacy_no_network_calls(self):
        rows = [node()]
        self.write_registry(rows)
        self.fixtures(rows, True)
        with patch.object(socket, "socket", side_effect=AssertionError("socket")), \
             patch.object(socket, "getaddrinfo", side_effect=AssertionError("dns")), \
             patch.object(subprocess, "Popen", side_effect=AssertionError("process")):
            _, data = self.run_action("--execute", "--node", "node-b")
        for key, val in data["metadata"].items():
            if key.endswith(("_authorized", "_attempted", "_invoked", "_read", "_modified", "_approved")):
                self.assertIs(val, False)
        serialized = json.dumps(data)
        for private in ("192.168.1.200", "private-test-user", str(self.home), "node-b"):
            self.assertNotIn(private, serialized)

    def test_missing_chain_is_blocked(self):
        _, data = self.run_action()
        self.assertEqual(data["summary"]["status"], "blocked")
        self.assertIn("SSH_CONNECTIVITY_MISSING_OR_UNVERIFIED", data["summary"]["blockers"])

    def test_corruption_and_manifest_traversal(self):
        self.fixtures()
        self.write(self.disc / "remote-node.txt", b"changed")
        self.assertEqual(self.chain()["remote_discovery"]["status"], "missing_or_unverified")
        self.fixtures()
        self.write(self.disc / "SHA256SUMS", b"0"*64 + b"  ../secret\n")
        self.assertEqual(self.chain()["remote_discovery"]["status"], "missing_or_unverified")

    def test_stale_and_future_report(self):
        for minutes in (-1441, 6):
            disc, _, _ = self.fixtures()
            disc["metadata"]["generated_at"] = (NOW + datetime.timedelta(minutes=minutes)).isoformat()
            self.report(self.disc, "remote-node", disc)
            self.assertEqual(self.chain()["remote_discovery"]["status"], "missing_or_unverified")

    def test_security_and_connectivity_binding_mismatch(self):
        _, sec, _ = self.fixtures()
        sec["upstream"]["sha256"] = "0"*64
        self.report(self.sec, "preflight", sec)
        self.assertEqual(self.chain()["ssh_security"]["status"], "missing_or_unverified")
        _, _, conn = self.fixtures()
        conn["upstream"]["ssh_security"]["sha256"] = "0"*64
        self.report(self.conn, "preflight", conn)
        self.assertEqual(self.chain()["ssh_connectivity"]["status"], "missing_or_unverified")

    def test_connectivity_cannot_claim_authorization(self):
        for key, value in (("authorized_nodes", 1), ("endpoint_binding_verified", True)):
            _, _, conn = self.fixtures()
            conn["summary"][key] = value
            self.report(self.conn, "preflight", conn)
            self.assertEqual(self.chain()["ssh_connectivity"]["status"], "missing_or_unverified")

    def test_strict_report_permissions_checksums_and_policy_binding(self):
        self.fixtures()
        rc, data = self.run_action("--strict")
        self.assertEqual(rc, 2)
        self.assertEqual(data["policy_sha256"], HASHES["ssh-execution"])
        self.assertEqual(data["upstream_policy_sha256"], {k: v for k, v in HASHES.items() if k != "ssh-execution"})
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o700)
        for file in self.target.iterdir():
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
        for line in (self.target / "SHA256SUMS").read_text().splitlines():
            checksum, name = line.split("  ")
            self.assertEqual(checksum, NS["digest"]((self.target / name).read_bytes()))

    def test_atomic_refresh_failure_preserves_previous(self):
        self.fixtures()
        self.run_action()
        old = (self.target / "execution.json").read_bytes()
        with patch.dict(NS, {"exchange": unittest.mock.Mock(side_effect=OSError("fixture"))}):
            with self.assertRaises(OSError):
                self.run_action()
        self.assertEqual((self.target / "execution.json").read_bytes(), old)
        self.assertFalse(list(self.parent.glob(".ssh-execution-stage-*")))
        self.assertEqual(self.run_action()[0], 0)

    def test_lock_and_unsafe_output(self):
        self.fixtures()
        self.run_action()
        with (self.parent / ".ssh-execution.lock").open("rb") as hold:
            fcntl.flock(hold, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.run_action()
        extra = self.write(self.target / "unexpected", b"preserve")
        with self.assertRaises(ValueError):
            self.run_action()
        self.assertEqual(extra.read_bytes(), b"preserve")

    def test_policy_drift_preserves_report(self):
        self.fixtures()
        self.run_action()
        before = (self.target / "execution.json").read_bytes()
        self.write(self.root / "config/ssh-execution-policy.yml", b"bad: true", 0o644)
        with self.assertRaises(ValueError):
            self.run_action()
        self.assertEqual((self.target / "execution.json").read_bytes(), before)

    def test_changed_chain_refuses_publication(self):
        self.fixtures()
        original = NS["chain"]
        calls = []
        def changed(*args):
            data = original(*args)
            calls.append(1)
            if len(calls) == 2:
                data["ssh_connectivity"] = {"status": "missing_or_unverified"}
            return data
        with patch.dict(NS, {"chain": changed}):
            with self.assertRaises(ValueError):
                self.run_action()
        self.assertFalse(self.target.exists())

    def test_wrapper_help_and_invalid_arguments(self):
        for args, rc in ((["--help"], 0), (["--execute"], 1), (["--command", "true"], 1),
                         (["--scan"], 1), (["--apply"], 1)):
            proc = subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, timeout=5)
            self.assertEqual(proc.returncode, rc)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
