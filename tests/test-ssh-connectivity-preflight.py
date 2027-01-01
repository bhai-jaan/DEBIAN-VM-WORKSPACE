#!/usr/bin/env python3
"""Offline tests for AKWI SSH connectivity planning; no actual sockets or SSH."""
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

SCRIPT = Path(sys.argv[1] if len(sys.argv) > 1 else "scripts/ssh-connectivity-preflight.sh").resolve()
POLICY = Path(sys.argv[2] if len(sys.argv) > 2 else "config/ssh-connectivity-policy.yml").resolve()
REMOTE = Path(sys.argv[3] if len(sys.argv) > 3 else "config/remote-node-policy.yml").resolve()
SECURITY = Path(sys.argv[4] if len(sys.argv) > 4 else "config/ssh-security-policy.yml").resolve()
RAW, REMOTE_RAW, SECURITY_RAW = POLICY.read_bytes(), REMOTE.read_bytes(), SECURITY.read_bytes()
SOURCE = SCRIPT.read_text().split("<<'PYTHON'\n", 1)[1].rsplit("\nPYTHON", 1)[0]
NS = {"__name__": "akwi_connectivity_test"}
exec(compile(SOURCE, str(SCRIPT), "exec"), NS)
P = NS["load_policy"](RAW)
RP = NS["load_remote_policy"](REMOTE_RAW)
NOW = datetime.datetime.now(datetime.timezone.utc)


def encode(value):
    return yaml.safe_dump(value).encode()


def node(**changes):
    return dict(id="node-b", address="192.168.1.200", ssh_user="private-test-user",
                ssh_port=22, os_hint="ubuntu", role="development",
                enabled=True, ownership_confirmed=True) | changes


def registry(rows):
    return encode({"schema_version": 1, "nodes": rows})


def metadata(module, flags, timestamp=NOW):
    return {"project": "AKWI", "module": module, "mode": "metadata_only",
            "schema_version": 1, "generated_at": timestamp.isoformat(),
            **dict.fromkeys(flags, False)}


def discovery(rows, present=True, readiness="review_required"):
    return {"metadata": metadata("remote-node-discovery", NS["DISCOVERY_FLAGS"]),
            "registry_present": present, "policy_sha256": NS["digest"](REMOTE_RAW),
            "summary": {"status": readiness, "partial_collection": False,
                        "registered_definitions": len(rows),
                        "enabled_definitions": sum(x["enabled"] for x in rows),
                        "verified_remote_nodes": 0},
            "nodes": [{"id": x["id"], "enabled": x["enabled"],
                       "ownership_declared": x["ownership_confirmed"], "role": x["role"],
                       "os_hint": x["os_hint"],
                       "status": "review_required" if x["enabled"] else "disabled",
                       **dict.fromkeys(("reachability_verified", "host_key_verified",
                                        "authentication_verified", "remote_access_authorized"), False)}
                      for x in rows]}


def security(disc, checksum, readiness="review_required"):
    return {"metadata": metadata("ssh-security-preflight", NS["SECURITY_FLAGS"]),
            "policy_sha256": NS["digest"](SECURITY_RAW),
            "remote_node_policy_sha256": NS["digest"](REMOTE_RAW),
            "summary": {"status": readiness, "verified_remote_nodes": 0,
                        "effective_configuration_verified": False},
            "upstream": {"status": "verified", "sha256": checksum,
                         "discovery_readiness": disc["summary"]["status"],
                         "registry_present": disc["registry_present"],
                         **{key: disc["summary"][key] for key in
                            ("registered_definitions", "enabled_definitions", "verified_remote_nodes")}}}


class ConnectivityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.home = self.base / "home"
        self.home.mkdir(mode=0o700)
        self.project = self.base / "project"
        self.project.mkdir(mode=0o700)
        (self.project / "config").mkdir(mode=0o700)
        (self.project / ".git").mkdir(mode=0o700)
        self.write(self.project / "ansible.cfg", b"[defaults]\n", 0o644)
        self.policy = self.write(self.project / "config/ssh-connectivity-policy.yml", RAW, 0o644)
        self.remote = self.write(self.project / "config/remote-node-policy.yml", REMOTE_RAW, 0o644)
        self.sec_policy = self.write(self.project / "config/ssh-security-policy.yml", SECURITY_RAW, 0o644)
        self.parent = self.project / "reports"
        self.parent.mkdir(mode=0o700)
        self.disc = self.parent / "discovery/remote-node"
        self.disc.parent.mkdir(mode=0o700)
        self.disc.mkdir(mode=0o700)
        self.sec = self.parent / "ssh-security-preflight"
        self.sec.mkdir(mode=0o700)
        self.target = self.parent / "ssh-connectivity-preflight"
        self.registry = self.home / ".config/akwi/remote-nodes.yml"

    def write(self, path, raw, mode=0o600):
        path.write_bytes(raw)
        path.chmod(mode)
        return path

    def registry_fixture(self, rows):
        (self.home / ".config").mkdir(mode=0o700, exist_ok=True)
        self.registry.parent.mkdir(mode=0o700, exist_ok=True)
        self.write(self.registry, registry(rows))

    def report(self, folder, basename, value):
        data = json.dumps(value).encode()
        files = {basename + ".json": data, basename + ".txt": b"synthetic fixture\n"}
        for name, raw in files.items():
            self.write(folder / name, raw)
        self.write(folder / "SHA256SUMS", "".join(
            NS["digest"](raw) + "  " + name + "\n" for name, raw in files.items()).encode())
        return NS["digest"](data)

    def chain(self, rows=(), present=False, readiness="blocked"):
        disc = discovery(rows, present, readiness)
        checksum = self.report(self.disc, "remote-node", disc)
        sec = security(disc, checksum, readiness)
        self.report(self.sec, "preflight", sec)
        return disc, sec

    def run_preflight(self, strict=False):
        with contextlib.redirect_stdout(io.StringIO()):
            rc = NS["run"](self.project, self.home, strict)
        return rc, json.loads((self.target / "preflight.json").read_text())

    def snapshots(self):
        return NS["snapshots"](self.parent, NS["digest"](REMOTE_RAW), NS["digest"](SECURITY_RAW),
                               NOW, 1440, RP["limits"]["max_nodes"])

    def test_policy_defaults_and_upstream_compatibility(self):
        self.assertEqual(P["mode"], "metadata_only")
        self.assertFalse(P["remote_access_authorized"])
        self.assertEqual(RP["limits"]["local_ssh_port"],
                         NS["load_security_policy"](SECURITY_RAW)["limits"]["local_ssh_port"])

    def test_policy_never_allows_execution_or_weakened_requirements(self):
        for key in ("remote_access_authorized", "network_probes_authorized",
                    "remote_commands_authorized", "configuration_changes_authorized"):
            with self.assertRaises(ValueError):
                NS["load_policy"](encode(P | {key: True}))
        for key in P["requirements"]:
            changed = copy.deepcopy(P)
            changed["requirements"][key] = False
            with self.assertRaises(ValueError):
                NS["load_policy"](encode(changed))

    def test_policy_limits_types_unknown_and_yaml_features(self):
        for key, value in (("max_report_age_minutes", True), ("max_future_connection_seconds", 11),
                           ("max_future_parallel_connections", 2)):
            changed = copy.deepcopy(P)
            changed["limits"][key] = value
            with self.assertRaises(ValueError):
                NS["load_policy"](encode(changed))
        with self.assertRaises(ValueError):
            NS["load_policy"](encode(P | {"unknown": 1}))
        for raw in (b"a: 1\na: 2\n", b"a: &x 1\nb: *x\n", b"a: !!str 1\n"):
            with self.assertRaises((ValueError, yaml.YAMLError)):
                NS["yaml_document"](raw)

    def test_missing_registry_remains_absent(self):
        self.chain()
        rc, data = self.run_preflight()
        self.assertEqual(rc, 0)
        self.assertFalse(data["summary"]["registry_present"])
        self.assertTrue(data["summary"]["registry_metadata_matches_discovery"])
        self.assertEqual(list(self.home.iterdir()), [])
        self.assertIn("NO_ENABLED_REMOTE_NODES", data["blockers"])

    def test_verified_blocked_upstream_propagates(self):
        self.chain()
        _, data = self.run_preflight()
        self.assertEqual(data["upstream"]["remote_discovery"]["status"], "verified")
        self.assertEqual(data["upstream"]["ssh_security"]["status"], "verified")
        self.assertIn("REMOTE_DISCOVERY_REPORT_BLOCKED", data["blockers"])
        self.assertIn("SSH_SECURITY_REPORT_BLOCKED", data["blockers"])
        self.assertEqual(data["summary"]["status"], "blocked")

    def test_valid_candidates_never_authorize_or_expose_endpoint(self):
        rows = [node()]
        self.registry_fixture(rows)
        self.chain(rows, True, "review_required")
        _, data = self.run_preflight()
        self.assertEqual(data["summary"]["metadata_candidates"], 1)
        self.assertEqual(data["summary"]["authorized_nodes"], 0)
        self.assertEqual(data["summary"]["verified_remote_nodes"], 0)
        for key in ("endpoint_binding_verified", "host_key_verified", "authentication_verified",
                    "remote_access_authorized", "connection_attempted"):
            self.assertIs(data["nodes"][0][key], False)
        rendered = json.dumps(data)
        for value in ("192.168.1.200", "private-test-user", str(self.home)):
            self.assertNotIn(value, rendered)
        self.assertIn("PER_NODE_OPERATOR_AUTHORIZATION_NOT_VERIFIED", data["blockers"])

    def test_disabled_and_unconfirmed_nodes(self):
        rows = [node(enabled=False), node(id="node-c", address="10.0.0.7", ownership_confirmed=False)]
        self.registry_fixture(rows)
        self.chain(rows, True)
        _, data = self.run_preflight()
        self.assertEqual(data["summary"]["metadata_candidates"], 0)
        self.assertIn("ENABLED_NODE_OWNERSHIP_NOT_CONFIRMED", data["blockers"])

    def test_registry_discovery_mismatch(self):
        rows = [node()]
        self.registry_fixture(rows)
        self.chain([node(enabled=False)], True, "review_required")
        _, data = self.run_preflight()
        self.assertFalse(data["summary"]["registry_metadata_matches_discovery"])
        self.assertIn("REGISTRY_DISCOVERY_METADATA_MISMATCH", data["blockers"])
        self.assertEqual(data["summary"]["metadata_candidates"], 0)

    def test_endpoint_changes_not_claimed_verified(self):
        self.registry_fixture([node(address="10.0.0.8")])
        self.chain([node()], True, "review_required")
        _, data = self.run_preflight()
        self.assertTrue(data["summary"]["registry_metadata_matches_discovery"])
        self.assertFalse(data["summary"]["endpoint_binding_verified"])
        self.assertIn("SANITIZED_DISCOVERY_CANNOT_BIND_CURRENT_ENDPOINTS", data["findings"])

    def test_registry_rejects_public_ip_root_duplicate_and_boolean_port(self):
        for rows in ([node(address="8.8.8.8")], [node(ssh_user="root")],
                     [node(ssh_port=True)], [node(), node(id="other")]):
            with self.assertRaises(ValueError):
                NS["load_registry"](registry(rows), RP)

    def test_registry_unsafe_permissions_and_symlink(self):
        self.registry_fixture([node()])
        self.registry.chmod(0o644)
        with self.assertRaises(ValueError):
            self.run_preflight()
        self.registry.chmod(0o600)
        other = self.registry.parent / "other"
        self.registry.rename(other)
        self.registry.symlink_to(other)
        with self.assertRaises(ValueError):
            self.run_preflight()
        self.assertFalse(self.target.exists())

    def test_missing_report_chain_is_blocked(self):
        _, data = self.run_preflight()
        self.assertIn("REMOTE_DISCOVERY_MISSING_OR_UNVERIFIED", data["blockers"])
        self.assertIn("SSH_SECURITY_CHAIN_MISSING_OR_UNVERIFIED", data["blockers"])

    def test_manifest_corruption_traversal_and_duplicates(self):
        self.chain()
        self.write(self.disc / "remote-node.txt", b"changed")
        self.assertEqual(self.snapshots()[0]["status"], "missing_or_unverified")
        for manifest in (b"0"*64 + b"  ../secret\n",
                         (b"0"*64 + b"  remote-node.json\n")*2):
            self.chain()
            self.write(self.disc / "SHA256SUMS", manifest)
            self.assertEqual(self.snapshots()[0]["status"], "missing_or_unverified")

    def test_discovery_bad_counts_or_actions(self):
        for edit in ("count", "action", "partial", "node_action"):
            disc = discovery([node()], True)
            if edit == "count":
                disc["summary"]["enabled_definitions"] = 0
            elif edit == "action":
                disc["metadata"]["ssh_connection_attempted"] = True
            elif edit == "partial":
                disc["summary"]["partial_collection"] = True
            else:
                disc["nodes"][0]["host_key_verified"] = True
            self.report(self.disc, "remote-node", disc)
            self.assertEqual(self.snapshots()[0]["status"], "missing_or_unverified")

    def test_upstream_timestamp_and_policy_mismatch(self):
        for minutes in (-1441, 6):
            disc = discovery([], False, "blocked")
            disc["metadata"]["generated_at"] = (NOW + datetime.timedelta(minutes=minutes)).isoformat()
            self.report(self.disc, "remote-node", disc)
            self.assertEqual(self.snapshots()[0]["status"], "missing_or_unverified")
        disc = discovery([], False, "blocked")
        disc["policy_sha256"] = "0"*64
        self.report(self.disc, "remote-node", disc)
        self.assertEqual(self.snapshots()[0]["status"], "missing_or_unverified")

    def test_security_chain_mismatch_and_report_order(self):
        for edit in ("hash", "count", "time", "policy", "authorization"):
            disc, sec = self.chain()
            if edit == "hash":
                sec["upstream"]["sha256"] = "0"*64
            elif edit == "count":
                sec["upstream"]["enabled_definitions"] = 1
            elif edit == "time":
                sec["metadata"]["generated_at"] = (NOW - datetime.timedelta(seconds=30)).isoformat()
            elif edit == "policy":
                sec["policy_sha256"] = "0"*64
            else:
                sec["metadata"]["remote_access_authorized"] = True
            self.report(self.sec, "preflight", sec)
            self.assertEqual(self.snapshots()[0]["status"], "verified")
            self.assertEqual(self.snapshots()[1]["status"], "missing_or_unverified")

    def test_security_effective_configuration_cannot_claim_verified(self):
        _, sec = self.chain()
        sec["summary"]["effective_configuration_verified"] = True
        self.report(self.sec, "preflight", sec)
        self.assertEqual(self.snapshots()[1]["status"], "missing_or_unverified")

    def test_report_no_network_or_subprocess_invocation(self):
        self.chain()
        with patch.object(socket, "socket", side_effect=AssertionError("socket called")), \
             patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS called")), \
             patch.object(subprocess, "Popen", side_effect=AssertionError("process called")):
            _, data = self.run_preflight()
        for key, val in data["metadata"].items():
            if key.endswith(("_authorized", "_attempted", "_invoked", "_read", "_modified", "_approved")):
                self.assertIs(val, False)

    def test_strict_returns_two_and_report_hashes_permissions(self):
        self.chain()
        rc, data = self.run_preflight(True)
        self.assertEqual(rc, 2)
        self.assertEqual(data["policy_sha256"], NS["digest"](RAW))
        self.assertEqual(data["remote_node_policy_sha256"], NS["digest"](REMOTE_RAW))
        self.assertEqual(data["ssh_security_policy_sha256"], NS["digest"](SECURITY_RAW))
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o700)
        for item in self.target.iterdir():
            self.assertEqual(stat.S_IMODE(item.stat().st_mode), 0o600)
        for line in (self.target / "SHA256SUMS").read_text().splitlines():
            checksum, name = line.split("  ")
            self.assertEqual(checksum, NS["digest"]((self.target / name).read_bytes()))

    def test_upstream_file_permission_refused(self):
        self.chain()
        (self.sec / "preflight.json").chmod(0o644)
        self.assertEqual(self.snapshots()[1]["status"], "missing_or_unverified")

    def test_atomic_refresh_and_failed_exchange_preservation(self):
        self.chain()
        self.run_preflight()
        before = (self.target / "preflight.json").read_bytes()
        with patch.dict(NS, {"exchange": unittest.mock.Mock(side_effect=OSError("fixture"))}):
            with self.assertRaises(OSError):
                self.run_preflight()
        self.assertEqual((self.target / "preflight.json").read_bytes(), before)
        self.assertFalse(list(self.parent.glob(".ssh-connectivity-stage-*")))
        self.assertEqual(self.run_preflight()[0], 0)

    def test_lock_and_unexpected_output_preserved(self):
        self.chain()
        self.run_preflight()
        lock = self.parent / ".ssh-connectivity-preflight.lock"
        with lock.open("rb") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.run_preflight()
        unexpected = self.write(self.target / "unexpected", b"preserve")
        with self.assertRaises(ValueError):
            self.run_preflight()
        self.assertEqual(unexpected.read_bytes(), b"preserve")

    def test_policy_corruption_preserves_report(self):
        self.chain()
        self.run_preflight()
        before = (self.target / "preflight.json").read_bytes()
        self.write(self.policy, b"invalid: true", 0o644)
        with self.assertRaises(ValueError):
            self.run_preflight()
        self.assertEqual((self.target / "preflight.json").read_bytes(), before)

    def test_changed_upstream_refuses_publication(self):
        self.chain()
        original = NS["snapshots"]
        calls = []
        def changed(*args):
            snapshot = original(*args)
            calls.append(1)
            if len(calls) == 2:
                return ({"status": "missing_or_unverified"}, snapshot[1], None)
            return snapshot
        with patch.dict(NS, {"snapshots": changed}):
            with self.assertRaises(ValueError):
                self.run_preflight()
        self.assertFalse(self.target.exists())

    def test_wrapper_refuses_connection_and_mutation(self):
        for args, code in ((["--help"], 0), (["--apply"], 1), (["--connect"], 1),
                           (["--scan"], 1), (["--authorize"], 1), (["--host", "node-b"], 1)):
            result = subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, code)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
