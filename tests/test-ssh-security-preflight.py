#!/usr/bin/env python3
"""Offline preflight tests using synthetic keys, configs and discovery reports."""
import contextlib
import copy
import datetime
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

import yaml

SCRIPT = Path(sys.argv[1] if len(sys.argv) > 1 else "scripts/ssh-security-preflight.sh").resolve()
POLICY = Path(sys.argv[2] if len(sys.argv) > 2 else "config/ssh-security-policy.yml").resolve()
REMOTE = Path(sys.argv[3] if len(sys.argv) > 3 else "config/remote-node-policy.yml").resolve()
RAW = POLICY.read_bytes()
REMOTE_RAW = REMOTE.read_bytes()
SOURCE = SCRIPT.read_text().split("<<'PYTHON'\n", 1)[1].rsplit("\nPYTHON", 1)[0]
NS = {"__name__": "akwi_ssh_test"}
exec(compile(SOURCE, str(SCRIPT), "exec"), NS)
P = NS["load_policy"](RAW)
NOW = datetime.datetime.now(datetime.timezone.utc)


def encode(value):
    return yaml.safe_dump(value).encode()


def discovery(**changes):
    meta = {"module": "remote-node-discovery", "mode": "metadata_only",
            "schema_version": 1, "generated_at": NOW.isoformat()}
    for key in ("remote_access_authorized", "network_probes_attempted", "ssh_connection_attempted",
                "remote_commands_attempted", "service_changes_attempted", "network_changes_attempted",
                "registry_modified", "publication_approved"):
        meta[key] = False
    data = {"metadata": meta, "policy_sha256": NS["digest"](REMOTE_RAW),
            "registry_present": False, "summary": {"registered_definitions": 0,
            "enabled_definitions": 0, "verified_remote_nodes": 0, "partial_collection": False,
            "status": "blocked"}}
    return data | changes


def local_fixture():
    observed = NS["config_observations"](b"PermitRootLogin no\n", NS["SERVER"])
    return {"tool_availability": {"ssh": True, "sshd": True, "ssh-keygen": True, "ansible": True},
            "configurations": {"system_server": {"status": "observed", **observed}},
            "key_metadata": {"ssh_directory_status": "safe",
                "identity_candidates": {"present": 1, "missing": 5, "empty": 0,
                                        "unsafe": 0, "unavailable": 0}, "known_hosts": "present"},
            "listener_counts": {"ipv4": 0, "ipv6": 0}, "local_ssh_port_hint": 22}


class SSHPreflightTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)
        self.project = self.root / "project"
        self.project.mkdir(mode=0o700)
        (self.project / "config").mkdir(mode=0o700)
        (self.project / ".git").mkdir(mode=0o700)
        self.write(self.project / "ansible.cfg", b"[defaults]\n", 0o644)
        self.policy = self.write(self.project / "config/ssh-security-policy.yml", RAW, 0o644)
        self.remote = self.write(self.project / "config/remote-node-policy.yml", REMOTE_RAW, 0o644)
        self.reports = self.project / "reports"
        self.upstream = self.reports / "discovery/remote-node"
        self.reports.mkdir(mode=0o700)
        self.upstream.parent.mkdir(mode=0o700)
        self.upstream.mkdir(mode=0o700)
        self.target = self.reports / "ssh-security-preflight"

    def write(self, path, raw, mode=0o600):
        path.write_bytes(raw)
        path.chmod(mode)
        return path

    def upstream_fixture(self, data=None):
        raw = json.dumps(discovery() if data is None else data).encode()
        files = {"remote-node.json": raw, "remote-node.txt": b"synthetic discovery\n"}
        for name, value in files.items():
            self.write(self.upstream / name, value)
        self.write(self.upstream / "SHA256SUMS", "".join(
            NS["digest"](value) + "  " + name + "\n" for name, value in files.items()).encode())

    def verify(self):
        return NS["verify_discovery"](self.upstream, NS["digest"](REMOTE_RAW), 1440, NOW)

    def run_preflight(self, strict=False):
        with patch.dict(NS, {"collect_local": lambda home, policy: local_fixture()}), \
                contextlib.redirect_stdout(io.StringIO()):
            return NS["run"](self.project, self.home, strict)

    def test_policy_defaults_and_remote_compatibility(self):
        self.assertEqual(P["mode"], "metadata_only")
        self.assertFalse(P["remote_access_authorized"])
        NS["load_remote_policy"](REMOTE_RAW, P)
        remote = yaml.safe_load(REMOTE_RAW)
        remote["limits"]["local_ssh_port"] = 2222
        with self.assertRaises(ValueError):
            NS["load_remote_policy"](encode(remote), P)

    def test_policy_refuses_authorization_and_weakened_expectations(self):
        for key in ("remote_access_authorized", "network_probes_authorized", "configuration_changes_authorized"):
            with self.assertRaises(ValueError):
                NS["load_policy"](encode(P | {key: True}))
        altered = copy.deepcopy(P)
        altered["server_expectations"]["permit_root_login"] = "yes"
        with self.assertRaises(ValueError):
            NS["load_policy"](encode(altered))

    def test_policy_numeric_bounds_and_unknown_keys(self):
        for key, value in (("local_ssh_port", True), ("max_config_bytes", 0),
                           ("max_discovery_age_minutes", 10081)):
            altered = copy.deepcopy(P)
            altered["limits"][key] = value
            with self.assertRaises(ValueError):
                NS["load_policy"](encode(altered))
        with self.assertRaises(ValueError):
            NS["load_policy"](encode(P | {"unknown": 1}))

    def test_yaml_unsafe_features(self):
        for raw in (b"a: 1\na: 2\n", b"a: &x 1\nb: *x\n", b"a: !!str 1\n",
                    b"---\na: 1\n---\nb: 2\n"):
            with self.assertRaises((ValueError, yaml.YAMLError)):
                NS["yaml_document"](raw)

    def test_client_literal_observations_not_effective(self):
        result = NS["config_observations"](b'StrictHostKeyChecking yes\n'
                  b'PasswordAuthentication=no\nPubkeyAuthentication = yes\n'
                  b'KbdInteractiveAuthentication no\nForwardAgent no\n', NS["CLIENT"])
        for control in result["controls"].values():
            self.assertEqual(control["matching"], 1)
            self.assertEqual(control["different"], 0)
        self.assertFalse(result["effective_configuration_verified"])

    def test_include_match_exec_and_host_never_evaluated(self):
        result = NS["config_observations"](b'Include /private/file\n'
                  b'Host secret-host\nStrictHostKeyChecking no\n'
                  b'Match exec "touch /private/forbidden"\nProxyCommand secret-command\n'
                  b'ForwardAgent yes\n', NS["CLIENT"])
        self.assertEqual(result["include_directives"], 1)
        self.assertEqual(result["host_sections"], 1)
        self.assertEqual(result["match_sections"], 1)
        self.assertEqual(result["execution_directive_hints"], 2)
        self.assertEqual(result["controls"]["strict_host_key_checking"]["scoped"], 1)
        for private in ("secret-host", "secret-command", "/private"):
            self.assertNotIn(private, json.dumps(result))

    def test_server_differences_and_deprecated_alias(self):
        result = NS["config_observations"](b"PermitRootLogin prohibit-password\n"
                  b"PasswordAuthentication yes\nChallengeResponseAuthentication no\n"
                  b"Match User example\nPermitRootLogin no\n", NS["SERVER"])
        self.assertEqual(result["controls"]["permit_root_login"], {"matching": 1, "different": 1, "scoped": 1})
        self.assertEqual(result["controls"]["keyboard_interactive_authentication"]["matching"], 1)
        self.assertFalse(result["effective_configuration_verified"])

    def test_comments_malformed_and_long_lines(self):
        result = NS["config_observations"](b'# PermitRootLogin yes\n'
                  b'PermitRootLogin no # comment\nPermitRootLogin\n'
                  b'PasswordAuthentication "no\n' + b'x'*8193, NS["SERVER"])
        self.assertEqual(result["controls"]["permit_root_login"]["matching"], 1)
        self.assertEqual(result["unparsed_lines"], 3)

    def test_metadata_never_opens_key_files(self):
        folder = self.home / ".ssh"
        folder.mkdir(mode=0o700)
        key = self.write(folder / "id_ed25519", b"FAKE-PRIVATE-KEY")
        self.write(folder / "known_hosts", b"FAKE-HOST-KEY")
        with patch.dict(NS, {"read_regular": unittest.mock.Mock(side_effect=AssertionError("opened"))}):
            self.assertEqual(NS["inspect_metadata"](key, os.geteuid(), (0o600,)), "present")
            values = NS["aggregate_metadata"](folder, NS["IDENTITIES"], os.geteuid(), (0o600,))
        self.assertEqual(values["present"], 1)

    def test_key_metadata_unsafe_empty_and_links(self):
        folder = self.home / ".ssh"
        folder.mkdir(mode=0o700)
        key = self.write(folder / "id_ed25519", b"", 0o600)
        inspect = lambda path: NS["inspect_metadata"](path, os.geteuid(), (0o400, 0o600))
        self.assertEqual(inspect(key), "empty")
        key.chmod(0o644)
        self.assertEqual(inspect(key), "unsafe")
        key.chmod(0o600)
        other = folder / "hardlink"
        os.link(key, other)
        self.assertEqual(inspect(key), "unsafe")
        other.unlink()
        other.symlink_to(key)
        self.assertEqual(inspect(other), "unsafe")

    def test_config_permission_symlink_fifo_size(self):
        folder = self.home / ".ssh"
        folder.mkdir(mode=0o700)
        config = self.write(folder / "config", b"ForwardAgent no\n")
        inspect = lambda path: NS["inspect_config"](path, os.geteuid(), (0o600, 0o644), 4096, NS["CLIENT"])
        self.assertEqual(inspect(config)["status"], "observed")
        config.chmod(0o666)
        self.assertEqual(inspect(config)["status"], "unavailable_or_unsafe")
        config.unlink()
        os.mkfifo(config, 0o600)
        self.assertEqual(inspect(config)["status"], "unavailable_or_unsafe")
        config.unlink()
        self.write(config, b"x"*4097)
        self.assertEqual(inspect(config)["status"], "unavailable_or_unsafe")

    def test_local_collection_no_subprocess_or_secret_reads(self):
        folder = self.home / ".ssh"
        folder.mkdir(mode=0o700)
        self.write(folder / "config", b"StrictHostKeyChecking yes\n")
        self.write(folder / "id_ed25519", b"FAKE_SECRET")
        self.write(folder / "known_hosts", b"FAKE_HOST")
        original = NS["read_regular"]
        requests = []
        def audited(path, *args):
            requests.append(path.name)
            self.assertEqual(path.name, "config")
            return original(path, *args)
        with patch.dict(NS, {"read_regular": audited, "read_proc": lambda path: "sl local_address rem_address st\n"}), \
             patch.object(subprocess, "Popen", side_effect=AssertionError("process invoked")):
            local = NS["collect_local"](self.home, P, self.home / "missing-system")
        self.assertEqual(requests, ["config"])
        self.assertEqual(local["key_metadata"]["known_hosts"], "present")
        self.assertNotIn("FAKE", json.dumps(local))

    def test_unsafe_ssh_directory_prevents_inspection(self):
        folder = self.home / ".ssh"
        folder.mkdir(mode=0o755)
        with patch.dict(NS, {"read_regular": unittest.mock.Mock(side_effect=AssertionError("read")),
                             "read_proc": lambda path: "sl local_address rem_address st\n"}):
            data = NS["collect_local"](self.home, P, self.home / "missing-system")
        self.assertEqual(data["key_metadata"]["ssh_directory_status"], "unsafe_or_unavailable")
        self.assertIsNone(data["key_metadata"]["identity_candidates"])

    def test_listener_count(self):
        raw = "sl local_address rem_address st\n0: 00000000:0016 00000000:0000 0A\n"
        raw += "1: 0100007F:0016 00000000:0000 01\n"
        raw += "2: 00000000000000000000000000000000:0016 00000000:0000 0A\n"
        self.assertEqual(NS["listener_count"](raw, 22), 2)
        self.assertEqual(NS["listener_count"](raw, 23), 0)
        with self.assertRaises(ValueError):
            NS["listener_count"]("invalid", 22)

    def test_discovery_valid_integrity_and_schema(self):
        self.upstream_fixture()
        result = self.verify()
        self.assertEqual(result["status"], "verified")
        self.assertFalse(result["registry_present"])
        self.assertEqual(result["enabled_definitions"], 0)
        self.assertEqual(result["discovery_readiness"], "blocked")

    def test_discovery_corruption_and_manifest_traversal(self):
        self.upstream_fixture()
        self.write(self.upstream / "remote-node.txt", b"changed")
        with self.assertRaises(ValueError):
            self.verify()
        self.upstream_fixture()
        self.write(self.upstream / "SHA256SUMS", b"0"*64 + b"  ../anything\n")
        with self.assertRaises(ValueError):
            self.verify()

    def test_discovery_stale_future_unauthorized_policy_mismatch(self):
        self.upstream_fixture(discovery(policy_sha256="0"*64))
        with self.assertRaises(ValueError):
            self.verify()
        for seconds in (-172800, 3600):
            data = discovery()
            data["metadata"]["generated_at"] = (NOW + datetime.timedelta(seconds=seconds)).isoformat()
            self.upstream_fixture(data)
            with self.assertRaises(ValueError):
                self.verify()
        data = discovery()
        data["metadata"]["ssh_connection_attempted"] = True
        self.upstream_fixture(data)
        with self.assertRaises(ValueError):
            self.verify()

    def test_discovery_partial_counts_permissions(self):
        data = discovery()
        data["summary"]["partial_collection"] = True
        self.upstream_fixture(data)
        with self.assertRaises(ValueError):
            self.verify()
        data = discovery()
        data["summary"]["enabled_definitions"] = 1
        self.upstream_fixture(data)
        with self.assertRaises(ValueError):
            self.verify()
        self.upstream_fixture()
        (self.upstream / "remote-node.json").chmod(0o644)
        with self.assertRaises(ValueError):
            self.verify()

    def test_assessment_blockers_and_review_never_authorizes(self):
        local = local_fixture()
        blockers, findings = NS["assess"](local, {"status": "verified", "enabled_definitions": 0})
        self.assertIn("NO_ENABLED_REMOTE_NODES", blockers)
        blockers, _ = NS["assess"](local, {"status": "verified", "enabled_definitions": 1,
                                              "discovery_readiness": "blocked"})
        self.assertIn("REMOTE_DISCOVERY_REPORT_BLOCKED", blockers)
        self.assertIn("EFFECTIVE_SSH_CONFIGURATION_NOT_EVALUATED", findings)
        blockers, findings = NS["assess"](local, {"status": "verified", "enabled_definitions": 1})
        self.assertEqual(blockers, [])
        self.assertIn("REMOTE_HOST_KEYS_AND_AUTHENTICATION_NOT_VERIFIED", findings)

    def test_missing_tools_and_unsafe_key(self):
        local = local_fixture()
        local["tool_availability"]["ssh"] = False
        local["key_metadata"]["identity_candidates"]["unsafe"] = 1
        blockers, _ = NS["assess"](local, {"status": "missing_or_unverified"})
        for key in ("REMOTE_DISCOVERY_MISSING_OR_UNVERIFIED", "SSH_CLIENT_NOT_OBSERVED",
                    "PRIVATE_KEY_CANDIDATE_METADATA_UNSAFE"):
            self.assertIn(key, blockers)

    def test_report_permissions_checksums_refresh_and_strict(self):
        self.upstream_fixture()
        self.assertEqual(self.run_preflight(), 0)
        data = json.loads((self.target / "preflight.json").read_text())
        self.assertEqual(data["upstream"]["status"], "verified")
        self.assertEqual(data["policy_sha256"], hashlib.sha256(RAW).hexdigest())
        self.assertEqual(data["summary"]["status"], "blocked")
        for key, value in data["metadata"].items():
            if key.endswith(("_authorized", "_attempted", "_invoked", "_read", "_approved")):
                self.assertIs(value, False)
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o700)
        for item in self.target.iterdir():
            self.assertEqual(stat.S_IMODE(item.stat().st_mode), 0o600)
        for line in (self.target / "SHA256SUMS").read_text().splitlines():
            checksum, name = line.split("  ")
            self.assertEqual(checksum, NS["digest"]((self.target / name).read_bytes()))
        self.assertEqual(self.run_preflight(True), 2)

    def test_missing_upstream_publishes_blocked(self):
        self.assertEqual(self.run_preflight(), 0)
        result = json.loads((self.target / "preflight.json").read_text())
        self.assertIn("REMOTE_DISCOVERY_MISSING_OR_UNVERIFIED", result["blockers"])

    def test_failed_exchange_preserves_previous(self):
        self.upstream_fixture()
        self.run_preflight()
        before = (self.target / "preflight.json").read_bytes()
        with patch.dict(NS, {"exchange": unittest.mock.Mock(side_effect=OSError("fixture"))}):
            with self.assertRaises(OSError):
                self.run_preflight()
        self.assertEqual((self.target / "preflight.json").read_bytes(), before)
        self.assertFalse(list(self.reports.glob(".ssh-preflight-*")))

    def test_lock_and_unsafe_output(self):
        self.upstream_fixture()
        self.run_preflight()
        lock = self.reports / ".ssh-security-preflight.lock"
        with lock.open("rb") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.run_preflight()
        unexpected = self.write(self.target / "unexpected", b"preserve")
        with self.assertRaises(ValueError):
            self.run_preflight()
        self.assertEqual(unexpected.read_bytes(), b"preserve")

    def test_policy_corruption_preserves_existing_report(self):
        self.upstream_fixture()
        self.run_preflight()
        before = (self.target / "preflight.json").read_bytes()
        self.write(self.policy, b"unexpected: true", 0o644)
        with self.assertRaises(ValueError):
            self.run_preflight()
        self.assertEqual((self.target / "preflight.json").read_bytes(), before)

    def test_wrapper_refuses_mutation_and_remote_actions(self):
        for args, code in ((["--help"], 0), (["--apply"], 1), (["--connect"], 1),
                           (["--generate-key"], 1), (["--enable-ssh"], 1)):
            result = subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, code)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
