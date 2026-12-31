#!/usr/bin/env python3
"""Offline AKWI VM network tests: synthetic ip JSON, no host network queries."""
import contextlib
import copy
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(sys.argv.pop(1) if len(sys.argv) > 1 and not sys.argv[1].startswith("-")
              else "scripts/vm-network-discovery.sh").resolve()
SOURCE = SCRIPT.read_text(encoding="utf-8").split("<<'PYTHON'\n", 1)[1].split("\nPYTHON\n", 1)[0]
NS = {"__name__": "fixture"}
exec(compile(SOURCE, str(SCRIPT), "exec"), NS)


class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        (self.root / "ansible.cfg").touch()
        (self.root / ".git").mkdir()
        self.proposal = NS["subnet_arg"]("192.168.150.0/24")
        self.rows = {
            "links": [
                {"ifindex": 1, "ifname": "lo", "link_type": "loopback", "flags": ["UP"]},
                {"ifindex": 2, "ifname": "wlan0", "link_type": "ether", "flags": ["UP"],
                 "address": "SECRET_MAC_FIXTURE"},
                {"ifindex": 3, "ifname": "docker0", "flags": [],
                 "linkinfo": {"info_kind": "bridge"}},
                {"ifindex": 4, "ifname": "br-26cad4b60e1d", "flags": ["UP"],
                 "linkinfo": {"info_kind": "bridge"}},
            ],
            "addresses": [
                {"ifindex": 1, "ifname": "lo", "addr_info": [
                    {"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
                {"ifindex": 2, "ifname": "wlan0", "addr_info": [
                    {"family": "inet", "local": "192.168.1.169", "prefixlen": 24,
                     "valid_life_time": 3600},
                    {"family": "inet6", "local": "2001:db8::123", "prefixlen": 64}]},
                {"ifindex": 3, "ifname": "docker0", "addr_info": [
                    {"family": "inet", "local": "172.17.0.1", "prefixlen": 16}]},
                {"ifindex": 4, "ifname": "br-26cad4b60e1d", "addr_info": [
                    {"family": "inet", "local": "172.18.0.1", "prefixlen": 16}]},
            ],
            "ipv4_routes": [
                {"dst": "default", "gateway": "192.168.1.1", "dev": "wlan0"},
                {"dst": "192.168.1.0/24", "dev": "wlan0"},
                {"dst": "172.17.0.0/16", "dev": "docker0"},
                {"dst": "172.18.0.0/16", "dev": "br-26cad4b60e1d"},
            ],
            "ipv6_routes": [
                {"dst": "2001:db8::/64", "dev": "wlan0"},
                {"dst": "default", "dev": "wlan0", "expires": 42}
            ],
            "ipv4_rules": [
                {"priority": 0, "src": "all", "table": "local"},
                {"priority": 32766, "src": "all", "table": "main"},
                {"priority": 32767, "src": "all", "table": "default"},
            ],
            "ipv6_rules": [
                {"priority": 0, "src": "all", "table": "local"},
                {"priority": 32766, "src": "all", "table": "main"},
            ],
        }
        self.by_argv = {value: key for key, value in NS["QUERIES"].items()}

    def observation(self, rows=None, failures=None):
        rows = self.rows if rows is None else rows
        failures = failures or {}

        def fake_read(executable, argv):
            self.assertEqual(executable, "/mock/ip")
            name = self.by_argv[argv]  # Reject any unexpected command.
            if name in failures:
                return failures[name], None
            return "ok", json.dumps(rows[name]).encode()

        with patch.dict(NS, {"read_command": fake_read}):
            return NS["observe"]("/mock/ip")

    def collect(self, first=None, second=None, proposal=None, forward=True):
        first = self.observation() if first is None else first
        second = self.observation() if second is None else second
        return NS["assemble"](self.proposal if proposal is None else proposal,
                              first, second, {"ipv4": forward, "ipv6": False}, {"ip": True})

    def test_default_review_only_no_authorization(self):
        data = self.collect()
        self.assertEqual(data["summary"]["status"], "review_required")
        self.assertFalse(data["summary"]["partial_collection"])
        self.assertTrue(data["proposal"]["observed_overlap_free"])
        self.assertEqual(data["proposal"]["gateway"], "192.168.150.1")
        self.assertEqual(data["proposal"]["dhcp_start"], "192.168.150.100")
        self.assertEqual(data["proposal"]["dhcp_end"], "192.168.150.199")
        self.assertFalse(data["proposal"]["network_created"])
        self.assertFalse(data["proposal"]["isolation_verified"])
        for flag in ("provisioning_authorized", "network_changes_attempted",
                     "firewall_changes_attempted", "docker_invoked", "libvirt_invoked",
                     "network_probes_attempted", "publication_approved"):
            self.assertIs(data["metadata"][flag], False)
        self.assertIn("DOCKER_DAEMON_INVENTORY_NOT_VERIFIED", data["findings"])
        self.assertIn("FIREWALL_NAT_POLICY_NOT_VERIFIED", data["findings"])

    def test_host_docker_overlap_and_custom_subnet(self):
        for subnet in ("192.168.1.0/24", "172.18.12.0/24"):
            with self.subTest(subnet=subnet):
                data = self.collect(proposal=NS["subnet_arg"](subnet))
                self.assertEqual(data["summary"]["status"], "blocked")
                self.assertIn("PROPOSED_SUBNET_OVERLAP", data["blockers"])
                self.assertFalse(data["proposal"]["observed_overlap_free"])
        self.assertEqual(self.collect()["summary"]["docker_interface_hints"], 2)

    def test_non_main_routes_and_reject_routes(self):
        self.rows["ipv4_routes"].append({"dst": "192.168.128.0/17", "table": 120,
                                         "type": "blackhole"})
        result = self.collect()
        self.assertEqual(result["overlaps"][0]["table"], 120)
        self.assertEqual(result["overlaps"][0]["type"], "blackhole")

    def test_vpn_split_default_and_policy_rules(self):
        self.rows["links"].append({"ifindex": 5, "ifname": "wg0",
                                  "linkinfo": {"info_kind": "wireguard"}, "flags": ["UP"]})
        self.rows["addresses"].append({"ifindex": 5, "ifname": "wg0", "addr_info": []})
        self.rows["ipv4_routes"].append({"dst": "128.0.0.0/1", "dev": "wg0", "table": 500})
        self.rows["ipv4_rules"].append({"priority": 100, "src": "all",
                                        "dst": "192.168.150.0/24", "table": 500, "fwmark": "0x7"})
        data = self.collect()
        self.assertIn("wg0", data["vpn_interface_hints"])
        self.assertIn("NONSTANDARD_POLICY_RULES_PRESENT", data["findings"])
        self.assertEqual({row["source"] for row in data["overlaps"]},
                         {"route", "policy_destination_selector"})
        self.assertNotIn("0x7", json.dumps(data))

    def test_bridge_name_collision(self):
        self.rows["links"].append({"ifindex": 5, "ifname": "akwi-vm0",
                                  "linkinfo": {"info_kind": "bridge"}})
        self.rows["addresses"].append({"ifindex": 5, "ifname": "akwi-vm0", "addr_info": []})
        data = self.collect()
        self.assertIn("PROPOSED_BRIDGE_NAME_IN_USE", data["blockers"])

    def test_ipv6_and_multipath_inventory(self):
        self.rows["ipv4_routes"].append({"dst": "10.0.0.0/8",
                                       "nexthops": [{"dev": "wg0"}, {"dev": "wlan0"}]})
        data = self.collect()
        self.assertEqual(data["summary"]["ipv6_routes"], 2)
        route = next(x for x in data["inventory"]["ipv4_routes"] if x["destination"] == "10.0.0.0/8")
        self.assertEqual(route["interfaces"], ["wg0", "wlan0"])
        self.assertTrue(data["proposal"]["observed_overlap_free"])

    def test_peer_and_host_route_overlap(self):
        self.rows["addresses"][1]["addr_info"].append(
            {"family": "inet", "local": "10.1.1.1", "prefixlen": 32, "peer": "192.168.150.5"})
        self.rows["ipv4_routes"].append({"dst": "192.168.150.9", "table": 100})
        data = self.collect()
        self.assertEqual({r["source"] for r in data["overlaps"]}, {"interface_peer_network", "route"})

    def test_missing_failed_timeout_and_overflow(self):
        for state in ("unavailable", "failed", "timeout", "output_limit"):
            with self.subTest(state=state):
                observation = self.observation(failures={"ipv4_routes": state})
                data = self.collect(observation, observation)
                self.assertTrue(data["summary"]["partial_collection"])
                self.assertIsNone(data["proposal"]["observed_overlap_free"])
                self.assertIsNone(data["summary"]["ipv4_routes"])
                self.assertIn("NETWORK_INVENTORY_INCOMPLETE", data["blockers"])
        with patch.dict(NS, {"read_command": lambda *args: self.fail("unexpected command")}):
            status, inventory = NS["observe"](None)
        self.assertTrue(all(v == "unavailable" for v in status.values()))
        self.assertTrue(all(v is None for v in inventory.values()))

    def test_malformed_json_duplicate_keys_and_types(self):
        for raw in (b"[] trailing", b'{"dst":"default"}', b'[{"dst":"a","dst":"b"}]',
                    b'[{"dst":NaN}]', b"[1]", b"\xff"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                NS["parse_rows"](raw)
        self.rows["ipv4_routes"].append({"dst": "not-a-network"})
        status, inventory = self.observation()
        self.assertEqual(status["ipv4_routes"], "invalid_metadata")
        self.assertIsNone(inventory["ipv4_routes"])

    def test_metadata_change_and_volatile_fields(self):
        before = self.observation()
        rows = copy.deepcopy(self.rows)
        rows["addresses"][1]["addr_info"][0]["valid_life_time"] = 1
        rows["ipv6_routes"][1]["expires"] = 1
        rows["links"].reverse()
        self.assertTrue(self.collect(before, self.observation(rows))["collection_status"]["normalized_metadata_stable"])
        rows["ipv4_routes"].append({"dst": "10.0.0.0/8", "dev": "wlan0"})
        data = self.collect(before, self.observation(rows))
        self.assertIn("NETWORK_METADATA_CHANGED", data["blockers"])
        self.assertIsNone(data["proposal"]["observed_overlap_free"])

    def test_interface_mismatch_and_duplicate_link(self):
        self.rows["addresses"][1]["ifindex"] = 999
        self.assertIn("INTERFACE_ADDRESS_MISMATCH", self.collect()["blockers"])
        self.rows["links"].append(self.rows["links"][0].copy())
        self.assertEqual(self.observation()[0]["links"], "invalid_metadata")

    def test_unaddressed_interface_and_missing_address_rows(self):
        self.rows["links"].append({"ifindex": 5, "ifname": "dummy0", "flags": []})
        self.assertIn("INTERFACE_ADDRESS_MISMATCH", self.collect()["blockers"])
        self.rows["addresses"].append({"ifindex": 5, "ifname": "dummy0", "addr_info": []})
        data = self.collect()
        self.assertFalse(data["summary"]["partial_collection"])
        self.assertEqual(data["summary"]["address_records"], 5)
        self.rows["addresses"] = []
        self.assertEqual(self.observation()[0]["addresses"], "invalid_metadata")

    def test_privacy_and_forwarding(self):
        data = self.collect(forward=None)
        dump = json.dumps(data)
        self.assertNotIn("SECRET_MAC_FIXTURE", dump)
        self.assertNotIn("192.168.1.1", dump.replace("192.168.1.169", ""))
        self.assertIn("IPV4_FORWARDING_NOT_CONFIRMED", data["findings"])

    def test_subnet_and_mutation_arguments(self):
        for value in ("8.8.8.0/24", "192.168.150.1/24", "10.0.0.0/8", "fd00::/64",
                      "100.64.0.0/24", "127.0.0.0/24"):
            with self.subTest(value=value), self.assertRaises(NS["argparse"].ArgumentTypeError):
                NS["subnet_arg"](value)
        for args in (["--apply"], ["--create"], ["--subnet", "bad"], ["--dry"]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                NS["arguments"](args)
        self.assertEqual(str(NS["arguments"]([]).subnet), "192.168.150.0/24")

    def test_fixed_argv_and_no_other_processes(self):
        seen = []
        def fake(executable, argv):
            seen.append(argv)
            return "ok", json.dumps(self.rows[self.by_argv[argv]]).encode()
        with patch.dict(NS, {"read_command": fake}):
            NS["observe"]("/mock/ip")
        self.assertEqual(seen, list(NS["QUERIES"].values()))
        self.assertTrue(all("show" in argv for argv in seen))

    def test_bounded_reader(self):
        # Exercise process I/O with the Python interpreter; no live ip command.
        status, raw = NS["read_command"](sys.executable, ("-c", "print('[]')"))
        self.assertEqual((status, raw), ("ok", b"[]\n"))
        with patch.dict(NS, {"MAX_OUTPUT": 32}):
            self.assertEqual(NS["read_command"](sys.executable, ("-c", "print('x'*100)"))[0],
                             "output_limit")
        with patch.dict(NS, {"COMMAND_TIMEOUT": 0.1}):
            self.assertEqual(NS["read_command"](sys.executable, ("-c", "import time; time.sleep(2)"))[0],
                             "timeout")
        self.assertEqual(NS["read_command"](sys.executable, ("-c", "raise SystemExit(3)"))[0], "failed")

    def parent(self):
        parent = self.root / "reports"
        NS["private_dir"](parent)
        NS["private_dir"](parent / "discovery")
        return parent / "discovery"

    def test_report_integrity_permissions_and_refresh(self):
        parent = self.parent()
        data = self.collect()
        target = NS["publish"](parent, data)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        self.assertEqual({p.name for p in target.iterdir()}, NS["NAMES"])
        for file in target.iterdir():
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
        for line in (target / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((target / name).read_bytes()).hexdigest(), digest)
        data["summary"]["status"] = "fixture_refresh"
        NS["publish"](parent, data)
        self.assertEqual(json.loads((target / "vm-network.json").read_text())["summary"]["status"],
                         "fixture_refresh")

    def test_failed_exchange_preserves_previous(self):
        parent = self.parent()
        target = NS["publish"](parent, self.collect())
        original = (target / "vm-network.json").read_bytes()
        with patch.dict(NS, {"exchange": lambda *args: (_ for _ in ()).throw(OSError("fixture"))}):
            with self.assertRaises(OSError):
                NS["publish"](parent, self.collect())
        self.assertEqual((target / "vm-network.json").read_bytes(), original)
        self.assertEqual(list(parent.iterdir()), [target])
        (target / "unexpected").touch()
        with self.assertRaises(ValueError):
            NS["publish"](parent, self.collect())
        self.assertTrue((target / "unexpected").exists())

    def test_unsafe_symlink_and_permissions(self):
        parent = self.parent()
        outside = self.root / "outside"
        outside.mkdir()
        target = parent / "vm-network"
        target.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValueError):
            NS["publish"](parent, self.collect())
        self.assertEqual(list(outside.iterdir()), [])
        target.unlink()
        target = NS["publish"](parent, self.collect())
        (target / "vm-network.json").chmod(0o644)
        with self.assertRaises(ValueError):
            NS["publish"](parent, self.collect())

    def test_main_lock_and_strict(self):
        parent = self.parent()
        observation = self.observation()
        def run(strict=False):
            argv = [str(SCRIPT), str(self.root)] + (["--strict"] if strict else [])
            with patch.object(sys, "argv", argv), patch.dict(NS, {
                "observe": lambda *a: observation, "forwarding": lambda *a: True,
            }), contextlib.redirect_stdout(io.StringIO()):
                return NS["main"]()
        if os.geteuid() == 0:
            self.skipTest("production main refuses root")
        self.assertEqual(run(), 0)
        self.assertEqual(run(True), 2)
        lock = parent / ".vm-network.lock"
        with lock.open("r+") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                run()

    def test_wrapper_help_and_refusal(self):
        good = subprocess.run(["bash", str(SCRIPT), "--help"], capture_output=True, timeout=5)
        self.assertEqual(good.returncode, 0)
        self.assertIn(b"metadata", good.stdout)
        result = subprocess.run(["bash", str(SCRIPT), "--create"], capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
