#!/usr/bin/env python3
"""Offline AKWI tests: temporary directories and simulated local metadata only."""
import contextlib
import copy
import fcntl
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

import yaml

SCRIPT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path("scripts/remote-node-discovery.sh").resolve()
POLICY = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else Path("config/remote-node-policy.yml").resolve()
RAW = POLICY.read_bytes()
SOURCE = SCRIPT.read_text().split("<<'PYTHON'\n", 1)[1].rsplit("\nPYTHON", 1)[0]
NS = {"__name__": "akwi_remote_node_test"}
exec(compile(SOURCE, str(SCRIPT), "exec"), NS)
P = NS["load_policy"](RAW)


def encode(value):
    return yaml.safe_dump(value).encode()


def node(**changes):
    return dict(id="node-b", address="192.168.1.200", ssh_port=22,
                ssh_user="operator", os_hint="ubuntu", role="development",
                enabled=True, ownership_confirmed=True) | changes


def registry(*nodes):
    return encode({"schema_version": 1, "nodes": list(nodes)})


def local():
    return {"tools": dict.fromkeys(NS["TOOLS"], True),
            "addresses": [(ipaddress.IPv4Interface("192.168.1.10/24"), True),
                          (ipaddress.IPv4Interface("172.18.0.1/16"), False)],
            "listeners": {"ipv4": 1, "ipv6": 0}, "os_hint": "kali",
            "status": dict.fromkeys(("ipv4_addresses", "tcp_ipv4", "tcp_ipv6", "os_hint"), "ok")}


def assessment(nodes=(), present=True, snapshot=None):
    return NS["assess"](P, list(nodes), present, local() if snapshot is None else snapshot)


class RemoteNodeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()

    def write(self, path, content, mode=0o600):
        path.write_bytes(content)
        path.chmod(mode)
        return path

    def fixture(self):
        (self.root / "config").mkdir(mode=0o700)
        self.write(self.root / "config/remote-node-policy.yml", RAW, 0o644)
        (self.root / ".git").mkdir()
        self.write(self.root / "ansible.cfg", b"[defaults]\n")
        home = self.root / "home"
        home.mkdir(mode=0o700)
        return home

    def main(self, home, *args):
        with patch.object(NS["sys"], "argv", ["script", str(self.root), *args]), \
             patch.object(NS["pwd"], "getpwuid", return_value=types.SimpleNamespace(pw_dir=str(home))), \
             patch.dict(NS, {"collect_local": lambda policy: local()}), \
             contextlib.redirect_stdout(io.StringIO()):
            # If tests run as root in a CI sandbox, skip the normal-user integration.
            # The real main() still rejects root; tests never call the live collector.
            if os.geteuid() == 0:
                self.skipTest("main integration requires an unprivileged test user")
            return NS["main"]()

    def test_policy_defaults_and_authorization(self):
        self.assertEqual(P["mode"], "metadata_only")
        self.assertFalse(P["remote_access_authorized"])
        self.assertFalse(P["network_probes_authorized"])
        self.assertEqual(P["limits"]["max_nodes"], 32)

    def test_policy_unknown_and_unsafe_fields(self):
        for name, value in (("remote_access_authorized", True),
                            ("network_probes_authorized", True),
                            ("require_host_key_verification", False),
                            ("require_private_ipv4", False), ("require_nonroot_account", False),
                            ("schema_version", True), ("unknown", 1)):
            with self.subTest(name=name), self.assertRaises(ValueError):
                NS["load_policy"](encode(P | {name: value}))

    def test_policy_numeric_bounds(self):
        for name, value in (("max_nodes", 65), ("max_nodes", True),
                            ("local_command_timeout_seconds", 0), ("local_ssh_port", 65536)):
            changed = copy.deepcopy(P)
            changed["limits"][name] = value
            with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                NS["load_policy"](encode(changed))

    def test_yaml_duplicate_alias_anchor_tag_refused(self):
        for raw in (b"a: 1\na: 2\n", b"a: &x 1\nb: *x\n",
                    b"a: !!str 1\n", b"1: item\n", b"---\na: 1\n---\nb: 2\n"):
            with self.subTest(raw=raw), self.assertRaises((ValueError, yaml.YAMLError)):
                NS["yaml_document"](raw)

    def test_registry_valid_and_empty(self):
        self.assertEqual(NS["load_registry"](registry(node()), P), [node()])
        self.assertEqual(NS["load_registry"](registry(), P), [])

    def test_registry_invalid_address(self):
        for address in ("8.8.8.8", "127.0.0.1", "169.254.1.1", "100.64.0.1",
                        "localhost", "::1", "192.168.001.1", "192.168.1.0/24", 123):
            with self.subTest(address=address), self.assertRaises(ValueError):
                NS["load_registry"](registry(node(address=address)), P)

    def test_registry_invalid_user_role_and_fields(self):
        for changes in ({"ssh_user": "root"}, {"ssh_user": "-o"},
                        {"id": "Node B"}, {"role": "admin"}, {"os_hint": "windows"},
                        {"enabled": 1}, {"ownership_confirmed": "true"}, {"ssh_port": True},
                        {"ssh_port": 0}, {"password": "not-allowed"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                NS["load_registry"](registry(node(**changes)), P)

    def test_registry_duplicate_and_limit(self):
        for rows in [(node(), node(address="10.0.0.2")), (node(), node(id="node-c"))]:
            with self.assertRaises(ValueError):
                NS["load_registry"](registry(*rows), P)
        policy = copy.deepcopy(P)
        policy["limits"]["max_nodes"] = 1
        with self.assertRaises(ValueError):
            NS["load_registry"](registry(node(), node(id="c", address="10.0.0.3")), policy)

    def test_missing_registry_never_created(self):
        self.assertIsNone(NS["registry_bytes"](self.root))
        self.assertEqual(list(self.root.iterdir()), [])
        result = assessment(present=False)
        self.assertIn("PRIVATE_NODE_REGISTRY_NOT_CONFIGURED", result["blockers"])
        self.assertIn("NO_ENABLED_REMOTE_NODES", result["blockers"])

    def test_registry_permissions_symlink_hardlink(self):
        config = self.root / ".config"
        config.mkdir(mode=0o700)
        folder = config / "akwi"
        folder.mkdir(mode=0o700)
        file = self.write(folder / "remote-nodes.yml", registry(node()))
        self.assertEqual(NS["registry_bytes"](self.root), registry(node()))
        file.chmod(0o644)
        with self.assertRaises(ValueError):
            NS["registry_bytes"](self.root)
        file.chmod(0o600)
        duplicate = folder / "hardlink"
        os.link(file, duplicate)
        with self.assertRaises(ValueError):
            NS["registry_bytes"](self.root)
        duplicate.unlink()
        file.rename(duplicate)
        file.symlink_to(duplicate)
        with self.assertRaises(OSError):
            NS["registry_bytes"](self.root)
        file.unlink()
        folder.chmod(0o755)
        with self.assertRaises(ValueError):
            NS["registry_bytes"](self.root)

    def test_ready_still_review_only_and_privacy(self):
        data = assessment([node(ssh_user="private-test-user")])
        self.assertEqual(data["summary"]["status"], "review_required")
        self.assertEqual(data["summary"]["verified_remote_nodes"], 0)
        self.assertTrue(data["nodes"][0]["same_up_interface_subnet_hint"])
        for k, v in data["metadata"].items():
            if k.endswith(("_authorized", "_attempted", "_modified", "_approved")):
                self.assertIs(v, False)
        for k in ("reachability_verified", "host_key_verified", "authentication_verified",
                  "remote_access_authorized"):
            self.assertIs(data["nodes"][0][k], False)
        rendered = json.dumps(data)
        for secret in ("192.168.1.200", "192.168.1.10", "private-test-user"):
            self.assertNotIn(secret, rendered)

    def test_local_collision_network_broadcast_and_ownership(self):
        for row, issue in [(node(address="192.168.1.10"), "NODE_ADDRESS_EQUALS_LOCAL_ADDRESS"),
                           (node(address="192.168.1.0"), "NODE_ADDRESS_IS_LOCAL_NETWORK_OR_BROADCAST"),
                           (node(address="192.168.1.255"), "NODE_ADDRESS_IS_LOCAL_NETWORK_OR_BROADCAST"),
                           (node(ownership_confirmed=False), "NODE_OWNERSHIP_NOT_CONFIRMED")]:
            with self.subTest(issue=issue):
                result = assessment([row])
                self.assertEqual(result["summary"]["status"], "blocked")
                self.assertIn(issue, result["nodes"][0]["issues"])

    def test_disabled_off_subnet_and_down_interface(self):
        result = assessment([node(enabled=False, ownership_confirmed=False)])
        self.assertEqual(result["nodes"][0]["status"], "disabled")
        self.assertIn("NO_ENABLED_REMOTE_NODES", result["blockers"])
        for address in ("10.0.0.2", "172.18.0.2"):
            result = assessment([node(address=address)])
            self.assertFalse(result["nodes"][0]["same_up_interface_subnet_hint"])
            self.assertEqual(result["summary"]["status"], "review_required")

    def test_partial_metadata_and_missing_tools(self):
        snapshot = local()
        snapshot["addresses"] = None
        snapshot["status"]["ipv4_addresses"] = "timeout"
        snapshot["tools"]["ssh"] = False
        snapshot["tools"]["ansible"] = False
        result = assessment([node()], snapshot=snapshot)
        self.assertTrue(result["summary"]["partial_collection"])
        self.assertIn("LOCAL_METADATA_INCOMPLETE", result["blockers"])
        self.assertIn("SSH_CLIENT_NOT_OBSERVED", result["blockers"])
        self.assertIn("ANSIBLE_CONTROLLER_NOT_OBSERVED", result["findings"])
        self.assertIn("LOCAL_ADDRESS_COMPARISON_UNAVAILABLE", result["nodes"][0]["issues"])

    def test_parse_local_addresses(self):
        rows = [{"ifindex": 2, "flags": ["UP"], "addr_info": [
            {"family": "inet", "local": "192.168.1.10", "prefixlen": 24}]}]
        parsed = NS["parse_addresses"](json.dumps(rows).encode())
        self.assertEqual(parsed, local()["addresses"][:1])
        for bad in (b"[]", b'[{"ifindex":2,"ifindex":3}]', json.dumps(rows * 2).encode()):
            with self.assertRaises(ValueError):
                NS["parse_addresses"](bad)

    def test_listener_counts(self):
        header = "sl local_address rem_address st\n"
        raw = header + "0: 00000000:0016 00000000:0000 0A\n"
        raw += "1: 0100007F:0016 00000000:0000 01\n"
        raw += "2: 00000000000000000000000000000000:0016 00000000:0000 0A\n"
        self.assertEqual(NS["listener_count"](raw, 22), 2)
        self.assertEqual(NS["listener_count"](raw, 23), 0)
        with self.assertRaises(ValueError):
            NS["listener_count"]("invalid", 22)

    def test_collector_only_fixed_local_metadata(self):
        raw = b'[{"ifindex":1,"flags":["UP"],"addr_info":[]}]'
        with patch.object(NS["shutil"], "which", side_effect=lambda name: "/usr/bin/" + name), \
             patch.dict(NS, {"bounded_ip": unittest.mock.Mock(return_value=("ok", raw)),
                             "read_proc": unittest.mock.Mock(return_value="sl local_address st\n"),
                             "read_os_hint": lambda: "kali"}), \
             patch.object(NS["subprocess"], "Popen") as popen:
            result = NS["collect_local"](P)
            NS["bounded_ip"].assert_called_once_with("/usr/bin/ip", 5)
            self.assertEqual([x.args[0] for x in NS["read_proc"].call_args_list],
                             ["/proc/net/tcp", "/proc/net/tcp6"])
            self.assertEqual(result["addresses"], [])
            popen.assert_not_called()
        self.assertEqual(NS["IP_ARGS"], ("-j", "-4", "address", "show"))

    def test_bounded_local_reader(self):
        # Only starts Python fixture subprocesses, never real network tools.
        for program, expected in (("print('ok')", "ok"), ("raise SystemExit(4)", "failed"),
                                  ("print('x'*1024)", "output_limit"),
                                  ("import time; time.sleep(3)", "timeout")):
            with self.subTest(expected=expected), patch.dict(NS, {"IP_ARGS": ("-c", program),
                                                                    "MAX_OUTPUT": 128}):
                status, raw = NS["bounded_ip"](sys.executable, 1)
                self.assertEqual(status, expected)
                self.assertEqual(raw, b"ok\n" if expected == "ok" else None)

    def test_report_integrity_permissions_and_refresh(self):
        result = assessment([node()])
        target = NS["publish"](self.root, result)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        for entry in target.iterdir():
            self.assertEqual(stat.S_IMODE(entry.stat().st_mode), 0o600)
        for line in (target / "SHA256SUMS").read_text().splitlines():
            sha, name = line.split("  ")
            self.assertEqual(hashlib.sha256((target / name).read_bytes()).hexdigest(), sha)
        NS["publish"](self.root, assessment(present=False))
        self.assertEqual(json.loads((target / "remote-node.json").read_text())["summary"]["status"], "blocked")
        self.assertEqual(set(self.root.iterdir()), {target})

    def test_failed_exchange_preserves_report(self):
        target = NS["publish"](self.root, assessment([node()]))
        old = (target / "remote-node.json").read_bytes()
        with patch.dict(NS, {"exchange": unittest.mock.Mock(side_effect=OSError("test"))}):
            with self.assertRaises(OSError):
                NS["publish"](self.root, assessment())
        self.assertEqual((target / "remote-node.json").read_bytes(), old)
        self.assertEqual(set(self.root.iterdir()), {target})

    def test_unsafe_report_symlink_and_extra_file(self):
        target = self.root / "remote-node"
        target.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            NS["publish"](self.root, assessment())
        target.unlink()
        NS["publish"](self.root, assessment())
        extra = target / "unexpected"
        self.write(extra, b"preserve")
        with self.assertRaises(ValueError):
            NS["publish"](self.root, assessment())
        self.assertEqual(extra.read_bytes(), b"preserve")

    def test_main_strict_lock_and_changed_policy(self):
        home = self.fixture()
        self.assertEqual(self.main(home, "--dry-run"), 0)
        self.assertEqual(self.main(home, "--strict"), 2)
        parent = self.root / "reports/discovery"
        target = parent / "remote-node/remote-node.json"
        before = target.read_bytes()
        data = json.loads(before)
        self.assertEqual(data["policy_sha256"], hashlib.sha256(RAW).hexdigest())
        self.assertFalse((home / ".config").exists())
        with (parent / ".remote-node.lock").open("rb") as hold:
            fcntl.flock(hold, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.main(home)
        self.assertEqual(target.read_bytes(), before)
        self.write(self.root / "config/remote-node-policy.yml", b"bad: true", 0o644)
        with self.assertRaises(ValueError):
            self.main(home)
        self.assertEqual(target.read_bytes(), before)

    def test_wrapper_help_and_refusal(self):
        for args, rc in ((["--help"], 0), (["--apply"], 1), (["--scan"], 1),
                         (["--connect"], 1), (["--register"], 1)):
            result = subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, rc)
        self.assertIn(b"No LAN scan", subprocess.run(["bash", str(SCRIPT), "--help"],
                        capture_output=True, timeout=5).stdout)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
