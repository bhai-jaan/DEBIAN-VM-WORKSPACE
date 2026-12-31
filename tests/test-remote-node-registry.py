#!/usr/bin/env python3
"""Offline registry tests: no actual home directory, SSH or network actions."""
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

SCRIPT = Path(sys.argv[1] if len(sys.argv) > 1 else "scripts/remote-node-registry.sh").resolve()
EXAMPLE = Path(sys.argv[2] if len(sys.argv) > 2 else "config/remote-node-registry.example.yml").resolve()
POLICY = Path(sys.argv[3] if len(sys.argv) > 3 else "config/remote-node-policy.yml").resolve()
RAW_POLICY = POLICY.read_bytes()
RAW_EXAMPLE = EXAMPLE.read_bytes()
SOURCE = SCRIPT.read_text().split("<<'PYTHON'\n", 1)[1].rsplit("\nPYTHON", 1)[0]
NS = {"__name__": "akwi_registry_test"}
exec(compile(SOURCE, str(SCRIPT), "exec"), NS)
P = NS["load_policy"](RAW_POLICY)


def node(**changes):
    return dict(id="node-b", address="192.168.1.200", ssh_user="private-test-user",
                ssh_port=22, os_hint="ubuntu", role="development",
                enabled=False, ownership_confirmed=False) | changes


def encode(value):
    return yaml.safe_dump(value).encode()


def registry(*nodes):
    return encode({"schema_version": 1, "nodes": list(nodes)})


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.root = self.base / "project"
        self.home = self.base / "home"
        self.root.mkdir(mode=0o700)
        self.home.mkdir(mode=0o700)
        (self.root / "config").mkdir(mode=0o700)
        (self.root / ".git").mkdir(mode=0o700)
        self.write(self.root / "ansible.cfg", b"[defaults]\n", 0o644)
        self.policy = self.write(self.root / "config/remote-node-policy.yml", RAW_POLICY, 0o644)
        self.example = self.write(self.root / "config/remote-node-registry.example.yml", RAW_EXAMPLE, 0o644)
        self.folder = self.home / ".config/akwi"
        self.target = self.folder / "remote-nodes.yml"

    def write(self, path, raw, mode=0o600):
        path.write_bytes(raw)
        path.chmod(mode)
        return path

    def run_action(self, *argv):
        args, action = NS["parse_args"](argv)
        return NS["run"](self.root, self.home, args, action)

    def init(self):
        output, rc = self.run_action("--init", "--apply")
        self.assertEqual(rc, 0)
        self.assertTrue(output["metadata"]["registry_modified"])

    def candidate(self, *rows):
        token = self.home / "candidate"
        token.mkdir(mode=0o700, exist_ok=True)
        return self.write(token / "node.yml", registry(*rows))

    def add(self, **changes):
        path = self.candidate(node(**changes))
        return self.run_action("--add-from", str(path), "--apply")

    def rows(self):
        return NS["load_registry"](self.target.read_bytes(), P)

    def test_example_is_empty_and_readonly(self):
        data, rc = self.run_action("--validate-example")
        self.assertEqual(rc, 0)
        self.assertTrue(data["example_valid"])
        self.assertEqual(list(self.home.iterdir()), [])
        self.write(self.example, registry(node()), 0o644)
        with self.assertRaises(ValueError):
            self.run_action("--validate-example")

    def test_default_missing_and_strict_no_writes(self):
        result, rc = self.run_action()
        self.assertEqual(rc, 0)
        self.assertEqual(result["summary"]["status"], "blocked")
        self.assertIn("PRIVATE_NODE_REGISTRY_NOT_CONFIGURED", result["blockers"])
        self.assertEqual(self.run_action("--check", "--strict")[1], 2)
        self.assertEqual(list(self.home.iterdir()), [])

    def test_init_preview_and_apply(self):
        result, rc = self.run_action("--init")
        self.assertEqual(rc, 0)
        self.assertFalse(result["metadata"]["registry_modified"])
        self.assertFalse(result["preview"]["write_performed"])
        self.assertEqual(list(self.home.iterdir()), [])
        self.init()
        self.assertEqual(self.rows(), [])
        for path, mode in ((self.home / ".config", 0o700), (self.folder, 0o700),
                           (self.target, 0o600), (self.folder / ".remote-nodes.lock", 0o600)):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
        self.assertEqual(set(p.name for p in self.folder.iterdir()),
                         {"remote-nodes.yml", ".remote-nodes.lock"})

    def test_init_refuses_existing_and_no_overwrite(self):
        self.init()
        self.add()
        before = self.target.read_bytes()
        with self.assertRaises(ValueError):
            self.run_action("--init", "--apply")
        self.assertEqual(self.target.read_bytes(), before)

    def test_add_preview_does_not_change_registry(self):
        self.init()
        candidate = self.candidate(node())
        before = self.target.read_bytes()
        data, rc = self.run_action("--add-from", str(candidate))
        self.assertEqual(rc, 0)
        self.assertEqual(data["preview"]["registered_definitions"], 1)
        self.assertEqual(data["summary"]["registered_definitions"], 0)
        self.assertEqual(self.target.read_bytes(), before)

    def test_add_candidate_and_privacy(self):
        self.init()
        output, rc = self.add()
        self.assertEqual(rc, 0)
        self.assertEqual(self.rows(), [node()])
        self.assertTrue(output["metadata"]["registry_modified"])
        self.assertEqual(output["summary"]["enabled_definitions"], 0)
        for raw in ("192.168.1.200", "private-test-user", str(self.home)):
            self.assertNotIn(raw, json.dumps(output))
        self.assertEqual(output["policy_sha256"], hashlib.sha256(RAW_POLICY).hexdigest())

    def test_add_requires_one_disabled_unconfirmed_node(self):
        self.init()
        for rows in ([], [node(), node(id="node-c", address="10.1.2.3")],
                     [node(enabled=True)], [node(ownership_confirmed=True)]):
            with self.subTest(rows=len(rows)):
                candidate = self.candidate(*rows)
                with self.assertRaises(ValueError):
                    self.run_action("--add-from", str(candidate), "--apply")
                self.assertEqual(self.rows(), [])

    def test_ownership_enable_disable_revoke_lifecycle(self):
        self.init()
        self.add()
        with self.assertRaises(ValueError):
            self.run_action("--enable", "node-b", "--apply")
        self.run_action("--confirm-ownership", "node-b")
        self.assertFalse(self.rows()[0]["ownership_confirmed"])
        self.run_action("--confirm-ownership", "node-b", "--apply")
        self.assertTrue(self.rows()[0]["ownership_confirmed"])
        self.assertFalse(self.rows()[0]["enabled"])
        self.run_action("--enable", "node-b", "--apply")
        self.assertTrue(self.rows()[0]["enabled"])
        self.assertEqual(self.run_action("--check")[0]["summary"]["status"], "review_required")
        self.run_action("--disable", "node-b", "--apply")
        self.assertFalse(self.rows()[0]["enabled"])
        self.assertTrue(self.rows()[0]["ownership_confirmed"])
        self.run_action("--enable", "node-b", "--apply")
        self.run_action("--revoke-ownership", "node-b", "--apply")
        self.assertFalse(self.rows()[0]["ownership_confirmed"])
        self.assertFalse(self.rows()[0]["enabled"])

    def test_remove_only_disabled(self):
        self.init()
        self.add()
        self.run_action("--confirm-ownership", "node-b", "--apply")
        self.run_action("--enable", "node-b", "--apply")
        with self.assertRaises(ValueError):
            self.run_action("--remove", "node-b", "--apply")
        self.run_action("--disable", "node-b", "--apply")
        self.run_action("--remove", "node-b")
        self.assertEqual(len(self.rows()), 1)
        self.run_action("--remove", "node-b", "--apply")
        self.assertEqual(self.rows(), [])

    def test_noop_preserves_bytes(self):
        self.init()
        self.add()
        before = self.target.stat().st_ino
        output, _ = self.run_action("--disable", "node-b", "--apply")
        self.assertFalse(output["metadata"]["registry_modified"])
        self.assertEqual(self.target.stat().st_ino, before)

    def test_missing_registry_and_unknown_node(self):
        with self.assertRaises(ValueError):
            self.run_action("--disable", "node-b", "--apply")
        self.assertFalse(self.folder.exists())
        self.init()
        with self.assertRaises(ValueError):
            self.run_action("--remove", "missing", "--apply")

    def test_invalid_addresses_accounts_types_and_unknown_fields(self):
        for changes in ({"address": "8.8.8.8"}, {"address": "127.0.0.1"}, {"address": "::1"},
                        {"address": "localhost"}, {"address": "192.168.001.1"},
                        {"ssh_user": "root"}, {"ssh_user": "-o"}, {"ssh_port": True},
                        {"ssh_port": 0}, {"enabled": 1}, {"id": "Node B"},
                        {"os_hint": "windows"}, {"role": "admin"}, {"password": "not-allowed"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                NS["load_registry"](registry(node(**changes)), P)

    def test_duplicate_id_endpoint_capacity(self):
        for another in (node(address="10.0.0.3"), node(id="node-c")):
            with self.assertRaises(ValueError):
                NS["load_registry"](registry(node(), another), P)
        restricted = copy.deepcopy(P)
        restricted["limits"]["max_nodes"] = 1
        with self.assertRaises(ValueError):
            NS["load_registry"](registry(node(), node(id="node-c", address="10.0.0.3")), restricted)
        self.init()
        self.add()
        with self.assertRaises(ValueError):
            self.add()
        self.assertEqual(self.rows(), [node()])

    def test_yaml_unsafe_features_and_size(self):
        for raw in (b"a: 1\na: 2\n", b"a: &x 1\nb: *x\n",
                    b"a: !!str 1\n", b"---\na: 1\n---\nb: 2\n", b"x"*32769):
            with self.subTest(raw=raw[:20]), self.assertRaises((ValueError, yaml.YAMLError)):
                NS["yaml_document"](raw)

    def test_policy_cannot_authorize_remote_actions(self):
        for key, value in (("remote_access_authorized", True), ("network_probes_authorized", True),
                           ("require_nonroot_account", False), ("require_host_key_verification", False)):
            changed = dict(P) | {key: value}
            self.write(self.policy, encode(changed), 0o644)
            with self.assertRaises(ValueError):
                self.run_action("--init", "--apply")
        self.assertFalse(self.folder.exists())

    def test_registry_file_permissions_hardlink_symlink_fifo(self):
        self.init()
        raw = self.target.read_bytes()
        self.target.chmod(0o644)
        with self.assertRaises(ValueError):
            self.run_action("--check")
        self.target.chmod(0o600)
        other = self.folder / "other"
        os.link(self.target, other)
        with self.assertRaises(ValueError):
            self.run_action("--check")
        other.unlink()
        self.target.rename(other)
        self.target.symlink_to(other)
        with self.assertRaises(ValueError):
            self.run_action("--check")
        self.target.unlink()
        os.mkfifo(self.target, 0o600)
        with self.assertRaises(ValueError):
            self.run_action("--check")
        self.assertEqual(other.read_bytes(), raw)

    def test_unsafe_private_directory_and_symlink(self):
        (self.home / ".config").mkdir(mode=0o700)
        self.folder.mkdir(mode=0o755)
        with self.assertRaises(ValueError):
            self.run_action("--init", "--apply")
        self.folder.rmdir()
        self.folder.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.run_action("--init", "--apply")
        self.assertFalse((self.root / "remote-nodes.yml").exists())

    def test_candidate_file_safety(self):
        self.init()
        path = self.candidate(node())
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.run_action("--add-from", str(path), "--apply")
        path.chmod(0o600)
        other = path.parent / "link"
        other.symlink_to(path)
        with self.assertRaises(ValueError):
            self.run_action("--add-from", str(other), "--apply")
        with self.assertRaises(ValueError):
            self.run_action("--add-from", str(self.example), "--apply")
        self.assertEqual(self.rows(), [])

    def test_lock_contention_and_unsafe_lock(self):
        self.init()
        path = self.candidate(node())
        lock = self.folder / ".remote-nodes.lock"
        with lock.open("rb") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.run_action("--add-from", str(path), "--apply")
        self.assertEqual(self.rows(), [])
        lock.unlink()
        lock.symlink_to(self.target)
        with self.assertRaises(OSError):
            self.run_action("--add-from", str(path), "--apply")
        self.assertEqual(self.rows(), [])

    def test_corrupt_registry_preserved(self):
        self.init()
        raw = b"schema_version: 1\nnodes: ["
        self.write(self.target, raw)
        with self.assertRaises(yaml.YAMLError):
            self.run_action("--init", "--apply")
        self.assertEqual(self.target.read_bytes(), raw)

    def test_atomic_failure_preserves_original(self):
        self.init()
        before = self.target.read_bytes()
        path = self.candidate(node())
        with patch.object(NS["os"], "replace", side_effect=OSError("simulated")):
            with self.assertRaises(OSError):
                self.run_action("--add-from", str(path), "--apply")
        self.assertEqual(self.target.read_bytes(), before)
        self.assertFalse(list(self.folder.glob(".remote-nodes-*")))

    def test_changed_input_and_noreplace(self):
        self.init()
        before = self.target.read_bytes()
        raw = registry(node())
        with self.assertRaises(ValueError):
            NS["publish"](self.folder, raw, b"different")
        self.assertEqual(self.target.read_bytes(), before)
        source = self.write(self.folder / "stage", raw)
        with self.assertRaises(FileExistsError):
            NS["rename_noreplace"](source, self.target)
        self.assertEqual(self.target.read_bytes(), before)

    def test_legacy_unconfirmed_enabled_record_is_blocked(self):
        self.init()
        self.write(self.target, registry(node(enabled=True)))
        data, rc = self.run_action("--check")
        self.assertEqual(rc, 0)
        self.assertIn("ENABLED_NODE_OWNERSHIP_NOT_CONFIRMED", data["blockers"])
        self.assertEqual(data["summary"]["verified_remote_nodes"], 0)

    def test_no_remote_authorization_even_after_enable(self):
        self.init()
        self.add()
        self.run_action("--confirm-ownership", "node-b", "--apply")
        output, _ = self.run_action("--enable", "node-b", "--apply")
        for key in ("remote_access_authorized", "network_probes_attempted", "ssh_connection_attempted",
                    "remote_commands_attempted", "service_changes_attempted", "publication_approved"):
            self.assertIs(output["metadata"][key], False)
        self.assertEqual(output["summary"]["verified_remote_nodes"], 0)
        self.assertEqual(self.run_action("--check", "--strict")[1], 2)

    def test_wrapper_help_and_refusal(self):
        for argv, code in ((["--help"], 0), (["--apply"], 2), (["--connect"], 2),
                           (["--scan"], 2), (["--init", "--disable", "node-b"], 2),
                           (["--init", "--strict"], 2)):
            result = subprocess.run(["bash", str(SCRIPT), *argv], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, code)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
