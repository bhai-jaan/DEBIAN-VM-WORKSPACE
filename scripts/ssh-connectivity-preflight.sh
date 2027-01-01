#!/usr/bin/env bash
# AKWI v0.3.0 — local SSH connectivity planning.
set -Eeuo pipefail
umask 077
if [[ $# -eq 1 && ( $1 == --help || $1 == -h ) ]]; then
    cat <<'HELP'
Usage: scripts/ssh-connectivity-preflight.sh [--dry-run] [--strict]
  Default/--dry-run: review local metadata and publish private report.
  --strict: exit 2 when blocked or review remains.
  --help: show help.
Policy: config/ssh-connectivity-policy.yml (Python 3, PyYAML required).
Inputs: local registry, remote discovery, SSH security report and their policies.
Reports: reports/ssh-connectivity-preflight/{preflight.json,preflight.txt,SHA256SUMS}
No sockets, DNS, SSH/sshd invocation, key reads, remote commands or changes.
Exit 1: unsafe input, invalid arguments or report failure.
HELP
    exit 0
fi
for arg in "$@"; do
    case "$arg" in
        --dry-run|--strict) ;;
        *) printf '[ERROR] Invalid argument; see --help.\n' >&2; exit 1 ;;
    esac
done
for tool in python3 timeout; do
    command -v "$tool" >/dev/null || {
        printf '[ERROR] Missing tool: %s\n' "$tool" >&2
        exit 1
    }
done
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
exec timeout --kill-after=5s 45s python3 -I - "$ROOT" "$@" <<'PYTHON'
import ctypes
import datetime
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import stat
import sys
import tempfile

try:
    import yaml
except ImportError:
    yaml = None

MODULE = "ssh-connectivity-preflight"
NAMES = {"preflight.json", "preflight.txt", "SHA256SUMS"}
MAX_REPORT = 4 * 1024 * 1024
MAX_YAML = 32768
PRIVATE = tuple(ipaddress.ip_network(value) for value in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
ROLES = {"controller", "development", "application", "backup", "virtualization", "client"}
OS_HINTS = {"kali", "debian", "ubuntu", "unknown"}
CLIENT = {"strict_host_key_checking": "yes", "pubkey_authentication": "yes",
          "password_authentication": "no", "keyboard_interactive_authentication": "no",
          "forward_agent": "no"}
SERVER = {"permit_root_login": "no", "pubkey_authentication": "yes",
          "password_authentication": "no", "keyboard_interactive_authentication": "no",
          "permit_empty_passwords": "no", "allow_agent_forwarding": "no"}
REQUIREMENTS = {"registered_node", "enabled_node", "ownership_declaration", "private_ipv4",
                "nonroot_account", "per_node_operator_authorization", "independently_verified_host_key",
                "verified_effective_ssh_configuration", "noninteractive_key_authentication"}


def require(condition, message="invalid metadata"):
    if not condition:
        raise ValueError(message)


def integer(value, low, high):
    require(type(value) is int and low <= value <= high)
    return value


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(type(key) is str and key not in result, "duplicate or invalid key")
        result[key] = value
    return result


def yaml_document(raw):
    require(yaml is not None)
    require(len(raw) <= 32768)

    class StrictLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            require(isinstance(node, yaml.MappingNode))
            return unique([(self.construct_object(k, deep=deep),
                            self.construct_object(v, deep=deep)) for k, v in node.value])

    text = raw.decode("utf-8")
    for event in yaml.parse(text, Loader=StrictLoader):
        require(not isinstance(event, yaml.AliasEvent) and
                getattr(event, "anchor", None) is None and
                getattr(event, "tag", None) is None, "unsupported YAML feature")
    data = yaml.load(text, Loader=StrictLoader)
    require(type(data) is dict)
    return data


def load_security_policy(raw):
    data = yaml_document(raw)
    require(set(data) == {"schema_version", "policy_id", "mode", "remote_access_authorized",
                         "network_probes_authorized", "configuration_changes_authorized",
                         "require_nonroot_account", "client_expectations", "server_expectations", "limits"})
    require(type(data["schema_version"]) is int and data["schema_version"] == 1)
    require(data["policy_id"] == "akwi-ssh-security" and data["mode"] == "metadata_only")
    for key in ("remote_access_authorized", "network_probes_authorized", "configuration_changes_authorized"):
        require(data[key] is False)
    require(data["require_nonroot_account"] is True)
    require(data["client_expectations"] == CLIENT and data["server_expectations"] == SERVER)
    limits = data["limits"]
    require(type(limits) is dict and set(limits) ==
            {"local_ssh_port", "max_config_bytes", "max_discovery_age_minutes"})
    integer(limits["local_ssh_port"], 1, 65535)
    integer(limits["max_config_bytes"], 4096, 1048576)
    integer(limits["max_discovery_age_minutes"], 1, 10080)
    return data


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_mode, info.st_uid, info.st_nlink)


def checked_dir(path, private=True, owner=None):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and path.resolve() == path and
            info.st_uid == (os.geteuid() if owner is None else owner), "unsafe directory")
    mode = stat.S_IMODE(info.st_mode)
    require(mode == 0o700 if private else not (mode & 0o022), "unsafe directory permissions")


def project_dir(path):
    info = path.lstat()
    mode = stat.S_IMODE(info.st_mode)
    require(stat.S_ISDIR(info.st_mode) and path.resolve() == path and info.st_uid == os.geteuid()
            and not (mode & 0o002) and (not (mode & 0o020) or info.st_gid == os.getegid()))


def read_regular(path, limit, owner, modes):
    # Check before open: never read devices, FIFOs, symlinks or hardlinks.
    info = path.lstat()
    require(path.resolve() == path and stat.S_ISREG(info.st_mode) and info.st_uid == owner
            and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) in modes and info.st_size <= limit)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stamp(info) == stamp(before))
        raw = bytearray()
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            raw.extend(block)
            require(len(raw) <= limit)
        require(stamp(before) == stamp(os.fstat(fd)) == stamp(path.lstat())
                and len(raw) == before.st_size)
        return bytes(raw)
    finally:
        os.close(fd)


def private_dir(path):
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    checked_dir(path)


def exchange(left, right):
    call = ctypes.CDLL(None, use_errno=True).renameat2
    call.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    call.restype = ctypes.c_int
    if call(-100, os.fsencode(left), -100, os.fsencode(right), 2) != 0:
        raise OSError(ctypes.get_errno(), "atomic report exchange failed")


def publish(parent, data):
    target = parent / MODULE
    previous = os.path.lexists(target)
    if previous:
        checked_dir(target)
        require({path.name for path in target.iterdir()} == NAMES)
        for name in NAMES:
            read_regular(target / name, MAX_REPORT, os.geteuid(), (0o600,))
    stage = Path(tempfile.mkdtemp(prefix=".ssh-connectivity-stage-", dir=parent))
    try:
        raw = (json.dumps(data, indent=2, allow_nan=False) + "\n").encode()
        files = {"preflight.json": raw, "preflight.txt": b"AKWI SSH CONNECTIVITY PREFLIGHT\n\n" + raw}
        files["SHA256SUMS"] = "".join(digest(value) + "  " + name + "\n"
                                     for name, value in files.items()).encode()
        for name, value in files.items():
            fd = os.open(stage / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(value)
                stream.flush()
                os.fsync(stream.fileno())
            require(read_regular(stage / name, MAX_REPORT, os.geteuid(), (0o600,)) == value)
        if previous:
            exchange(stage, target)
        else:
            stage.rename(target)
    finally:
        if stage.exists():
            for name in NAMES:
                (stage / name).unlink(missing_ok=True)
            stage.rmdir()
    return target


def load_remote_policy(raw):
    value = yaml_document(raw)
    expected = {"schema_version", "policy_id", "mode", "remote_access_authorized",
                "network_probes_authorized", "require_private_ipv4",
                "require_host_key_verification", "require_nonroot_account", "limits"}
    require(set(value) == expected)
    require(type(value["schema_version"]) is int and value["schema_version"] == 1)
    require(value["policy_id"] == "akwi-remote-nodes" and value["mode"] == "metadata_only")
    for name in ("remote_access_authorized", "network_probes_authorized"):
        require(value[name] is False, "remote actions not supported")
    for name in ("require_private_ipv4", "require_host_key_verification", "require_nonroot_account"):
        require(value[name] is True)
    limits = value["limits"]
    require(type(limits) is dict and set(limits) ==
            {"max_nodes", "local_command_timeout_seconds", "local_ssh_port"})
    integer(limits["max_nodes"], 1, 64)
    integer(limits["local_command_timeout_seconds"], 1, 10)
    integer(limits["local_ssh_port"], 1, 65535)
    return value


def node_id(value):
    require(type(value) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", value),
            "invalid node ID")
    return value


def node_address(value):
    require(type(value) is str and len(value) <= 15)
    address = ipaddress.IPv4Address(value)
    require(str(address) == value and any(address in net for net in PRIVATE),
            "only private literal IPv4 supported")
    return address


def load_registry(raw, policy):
    # Keep this exact schema compatible with remote-node-discovery.sh.
    value = yaml_document(raw)
    require(set(value) == {"schema_version", "nodes"} and
            type(value["schema_version"]) is int and value["schema_version"] == 1)
    rows = value["nodes"]
    require(type(rows) is list and len(rows) <= policy["limits"]["max_nodes"])
    ids, endpoints = set(), set()
    for node in rows:
        require(type(node) is dict and set(node) ==
                {"id", "address", "ssh_port", "ssh_user", "os_hint", "role",
                 "enabled", "ownership_confirmed"})
        ident = node_id(node["id"])
        require(ident not in ids, "duplicate node ID")
        ids.add(ident)
        address = node_address(node["address"])
        port = integer(node["ssh_port"], 1, 65535)
        require((address, port) not in endpoints, "duplicate node endpoint")
        endpoints.add((address, port))
        user = node["ssh_user"]
        require(type(user) is str and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user)
                and user != "root", "invalid non-root account")
        require(type(node["os_hint"]) is str and node["os_hint"] in OS_HINTS)
        require(type(node["role"]) is str and node["role"] in ROLES)
        require(type(node["enabled"]) is bool and type(node["ownership_confirmed"]) is bool)
    return rows


def load_policy(raw):
    data = yaml_document(raw)
    require(set(data) == {"schema_version", "policy_id", "mode", "remote_access_authorized",
                         "network_probes_authorized", "remote_commands_authorized",
                         "configuration_changes_authorized", "requirements", "limits"})
    require(type(data["schema_version"]) is int and data["schema_version"] == 1)
    require(data["policy_id"] == "akwi-ssh-connectivity" and data["mode"] == "metadata_only")
    for key in ("remote_access_authorized", "network_probes_authorized",
                "remote_commands_authorized", "configuration_changes_authorized"):
        require(data[key] is False, "execution not supported")
    require(type(data["requirements"]) is dict and set(data["requirements"]) == REQUIREMENTS
            and all(value is True for value in data["requirements"].values()))
    limits = data["limits"]
    require(type(limits) is dict and set(limits) ==
            {"max_report_age_minutes", "max_future_connection_seconds", "max_future_parallel_connections"})
    integer(limits["max_report_age_minutes"], 1, 10080)
    integer(limits["max_future_connection_seconds"], 1, 10)
    integer(limits["max_future_parallel_connections"], 1, 1)
    return data


def registry_bytes(home):
    for path, private in ((home / ".config", False), (home / ".config/akwi", True)):
        try:
            if private:
                checked_dir(path)
            else:
                project_dir(path)
        except FileNotFoundError:
            return None
    try:
        return read_regular(home / ".config/akwi/remote-nodes.yml", MAX_YAML, os.geteuid(), (0o600,))
    except FileNotFoundError:
        return None


def parse_manifest(raw, names):
    result = {}
    for line in raw.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([a-z0-9.-]+)", line)
        require(match and match[2] in names and match[2] not in result, "unsafe manifest")
        result[match[2]] = match[1]
    require(set(result) == names)
    return result


def invalid_constant(_):
    raise ValueError("invalid JSON constant")


def read_report(folder, basename):
    checked_dir(folder)
    uid = os.geteuid()
    names = {basename + ".json", basename + ".txt"}
    manifest = read_regular(folder / "SHA256SUMS", 4096, uid, (0o600,))
    expected = parse_manifest(manifest, names)
    raw = {}
    for name, checksum in expected.items():
        raw[name] = read_regular(folder / name, MAX_REPORT, uid, (0o600,))
        require(digest(raw[name]) == checksum, "checksum mismatch")
    require(read_regular(folder / "SHA256SUMS", 4096, uid, (0o600,)) == manifest)
    data = json.loads(raw[basename + ".json"].decode("utf-8"), object_pairs_hook=unique,
                      parse_constant=invalid_constant)
    require(type(data) is dict)
    return data, expected[basename + ".json"]


def verify_metadata(data, module, flags, now, max_age):
    metadata = data["metadata"]
    require(metadata["project"] == "AKWI" and metadata["module"] == module
            and metadata["mode"] == "metadata_only"
            and type(metadata["schema_version"]) is int and metadata["schema_version"] == 1)
    for key in flags:
        require(metadata.get(key) is False, "unsafe authorization or action flag")
    timestamp = datetime.datetime.fromisoformat(metadata["generated_at"])
    require(timestamp.tzinfo is not None)
    age = (now - timestamp).total_seconds() / 60
    require(-5 <= age <= max_age, "stale or future report")
    summary = data["summary"]
    require(summary["status"] in ("blocked", "review_required"))
    require(type(summary["verified_remote_nodes"]) is int and summary["verified_remote_nodes"] == 0)
    # A review-only snapshot can never grant connectivity.
    return summary, timestamp


DISCOVERY_FLAGS = ("remote_access_authorized", "network_probes_attempted", "ssh_connection_attempted",
                   "remote_commands_attempted", "service_changes_attempted", "network_changes_attempted",
                   "registry_modified", "publication_approved")
SECURITY_FLAGS = ("remote_access_authorized", "network_probes_attempted", "ssh_connection_attempted",
                  "ssh_invoked", "sshd_invoked", "key_contents_read", "key_generation_attempted",
                  "configuration_changes_attempted", "service_changes_attempted",
                  "firewall_changes_attempted", "publication_approved")


def discovery_snapshot(folder, remote_hash, now, max_age, max_nodes):
    data, checksum = read_report(folder, "remote-node")
    summary, timestamp = verify_metadata(data, "remote-node-discovery", DISCOVERY_FLAGS, now, max_age)
    require(data["policy_sha256"] == remote_hash)
    require(summary["partial_collection"] is False and type(data["registry_present"]) is bool)
    registered = integer(summary["registered_definitions"], 0, max_nodes)
    enabled = integer(summary["enabled_definitions"], 0, registered)
    rows = data["nodes"]
    require(type(rows) is list and len(rows) == registered)
    require(data["registry_present"] or registered == 0)
    identities = {}
    for row in rows:
        ident = node_id(row["id"])
        require(ident not in identities and type(row["enabled"]) is bool
                and type(row["ownership_declared"]) is bool)
        require(row["role"] in ROLES and row["os_hint"] in OS_HINTS)
        require(row["status"] in ("blocked", "disabled", "review_required"))
        require((row["status"] == "disabled") == (not row["enabled"]))
        for key in ("reachability_verified", "host_key_verified", "authentication_verified",
                    "remote_access_authorized"):
            require(row.get(key) is False)
        identities[ident] = (row["enabled"], row["ownership_declared"], row["role"], row["os_hint"])
    require(sum(item[0] for item in identities.values()) == enabled)
    return {"status": "verified", "readiness": summary["status"], "sha256": checksum,
            "registry_present": data["registry_present"], "registered_definitions": registered,
            "enabled_definitions": enabled}, identities, timestamp


def security_snapshot(folder, ssh_hash, remote_hash, discovery, discovery_time, now, max_age):
    data, checksum = read_report(folder, "preflight")
    summary, timestamp = verify_metadata(data, "ssh-security-preflight", SECURITY_FLAGS, now, max_age)
    require(data["policy_sha256"] == ssh_hash and data["remote_node_policy_sha256"] == remote_hash)
    require(summary["effective_configuration_verified"] is False)
    upstream = data["upstream"]
    require(discovery["status"] == "verified" and upstream["status"] == "verified"
            and upstream["sha256"] == discovery["sha256"]
            and upstream["discovery_readiness"] == discovery["readiness"])
    for key in ("registry_present", "registered_definitions", "enabled_definitions"):
        require(type(upstream[key]) is type(discovery[key]) and upstream[key] == discovery[key])
    require(type(upstream["verified_remote_nodes"]) is int and upstream["verified_remote_nodes"] == 0)
    require(timestamp >= discovery_time - datetime.timedelta(seconds=5), "report order mismatch")
    return {"status": "verified", "readiness": summary["status"], "sha256": checksum,
            "bound_discovery_sha256": discovery["sha256"], "effective_configuration_verified": False}


def snapshots(parent, remote_hash, ssh_hash, now, max_age, max_nodes):
    discovery = {"status": "missing_or_unverified"}
    security = {"status": "missing_or_unverified"}
    identities = None
    try:
        checked_dir(parent / "discovery")
        discovery, identities, discovery_time = discovery_snapshot(
            parent / "discovery/remote-node", remote_hash, now, max_age, max_nodes)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return discovery, security, identities
    try:
        security = security_snapshot(parent / "ssh-security-preflight", ssh_hash, remote_hash,
                                     discovery, discovery_time, now, max_age)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        pass
    return discovery, security, identities


def assess(rows, present, discovery, security, identities):
    current = {row["id"]: (row["enabled"], row["ownership_confirmed"], row["role"], row["os_hint"])
               for row in rows}
    agreement = (identities is not None and current == identities and
                 present == discovery.get("registry_present"))
    blockers = ["REMOTE_CONNECTIONS_NOT_IMPLEMENTED_OR_AUTHORIZED",
                "PER_NODE_OPERATOR_AUTHORIZATION_NOT_VERIFIED",
                "HOST_KEY_IDENTITY_NOT_VERIFIED",
                "EFFECTIVE_SSH_CONFIGURATION_NOT_VERIFIED",
                "KEY_AUTHENTICATION_NOT_VERIFIED"]
    if not present:
        blockers.append("PRIVATE_NODE_REGISTRY_NOT_CONFIGURED")
    if not any(row["enabled"] for row in rows):
        blockers.append("NO_ENABLED_REMOTE_NODES")
    if any(row["enabled"] and not row["ownership_confirmed"] for row in rows):
        blockers.append("ENABLED_NODE_OWNERSHIP_NOT_CONFIRMED")
    if discovery["status"] != "verified":
        blockers.append("REMOTE_DISCOVERY_MISSING_OR_UNVERIFIED")
    elif discovery["readiness"] == "blocked":
        blockers.append("REMOTE_DISCOVERY_REPORT_BLOCKED")
    if security["status"] != "verified":
        blockers.append("SSH_SECURITY_CHAIN_MISSING_OR_UNVERIFIED")
    elif security["readiness"] == "blocked":
        blockers.append("SSH_SECURITY_REPORT_BLOCKED")
    if identities is not None and not agreement:
        blockers.append("REGISTRY_DISCOVERY_METADATA_MISMATCH")
    candidates = []
    for row in rows:
        # Never export endpoints, usernames, credentials or raw registry bytes.
        eligible = bool(row["enabled"] and row["ownership_confirmed"] and agreement and
                        discovery.get("readiness") == "review_required" and
                        security.get("readiness") == "review_required")
        candidates.append({"id": row["id"], "enabled": row["enabled"],
                           "ownership_declared": row["ownership_confirmed"],
                           "role": row["role"], "os_hint": row["os_hint"],
                           "metadata_candidate_only": eligible,
                           "endpoint_binding_verified": False, "host_key_verified": False,
                           "authentication_verified": False, "remote_access_authorized": False,
                           "connection_attempted": False})
    findings = ["REGISTRY_DECLARATIONS_DO_NOT_VERIFY_OWNERSHIP",
                "SANITIZED_DISCOVERY_CANNOT_BIND_CURRENT_ENDPOINTS",
                "REMOTE_REACHABILITY_AND_FIREWALL_NOT_VERIFIED",
                "NO_CONNECTION_TIMEOUT_OR_PARALLELISM_ENFORCED_WITHOUT_EXECUTION",
                "CHECKSUMS_CHECK_LOCAL_INTEGRITY_NOT_AUTHENTICITY",
                "FUTURE_AUTHORIZATION_REQUIRES_SEPARATE_REVIEW"]
    return blockers, findings, candidates, agreement


def run(root, home, strict=False):
    require(root.resolve() == root and (root / "ansible.cfg").is_file() and (root / ".git").exists())
    project_dir(root)
    project_dir(root / "config")
    uid = os.geteuid()
    paths = {name: root / "config" / (name + ".yml") for name in
             ("ssh-connectivity-policy", "remote-node-policy", "ssh-security-policy")}
    raw = {key: read_regular(path, MAX_YAML, uid, (0o600, 0o644)) for key, path in paths.items()}
    policy = load_policy(raw["ssh-connectivity-policy"])
    remote = load_remote_policy(raw["remote-node-policy"])
    ssh = load_security_policy(raw["ssh-security-policy"])
    require(remote["limits"]["local_ssh_port"] == ssh["limits"]["local_ssh_port"],
            "upstream port policy mismatch")
    hashes = {key: digest(value) for key, value in raw.items()}
    raw_registry = registry_bytes(home)
    rows = [] if raw_registry is None else load_registry(raw_registry, remote)
    parent = root / "reports"
    private_dir(parent)
    lock = parent / ".ssh-connectivity-preflight.lock"
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600 and stamp(info) == stamp(lock.lstat()))
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        now = datetime.datetime.now(datetime.timezone.utc)
        max_age = min(policy["limits"]["max_report_age_minutes"], ssh["limits"]["max_discovery_age_minutes"])
        args = (parent, hashes["remote-node-policy"], hashes["ssh-security-policy"],
                now, max_age, remote["limits"]["max_nodes"])
        discovery, security, identities = snapshots(*args)
        blockers, findings, candidates, agreement = assess(rows, raw_registry is not None,
                                                            discovery, security, identities)
        data = {
            "metadata": {"project": "AKWI", "version": "0.3.0", "module": MODULE,
                         "schema_version": 1, "generated_at": now.isoformat(),
                         "classification": "private-host-specific", "mode": "metadata_only",
                         "remote_access_authorized": False, "network_probes_attempted": False,
                         "ssh_connection_attempted": False, "ssh_invoked": False,
                         "dns_lookup_attempted": False, "socket_connection_attempted": False,
                         "remote_commands_attempted": False, "key_contents_read": False,
                         "configuration_changes_attempted": False, "service_changes_attempted": False,
                         "firewall_changes_attempted": False, "registry_modified": False,
                         "publication_approved": False},
            "policy_sha256": hashes["ssh-connectivity-policy"],
            "remote_node_policy_sha256": hashes["remote-node-policy"],
            "ssh_security_policy_sha256": hashes["ssh-security-policy"],
            "summary": {"status": "blocked", "registry_present": raw_registry is not None,
                        "registered_definitions": len(rows),
                        "enabled_definitions": sum(row["enabled"] for row in rows),
                        "metadata_candidates": sum(row["metadata_candidate_only"] for row in candidates),
                        "authorized_nodes": 0, "verified_remote_nodes": 0,
                        "registry_metadata_matches_discovery": agreement,
                        "endpoint_binding_verified": False,
                        "blocker_count": len(blockers), "review_count": len(findings)},
            "upstream": {"remote_discovery": discovery, "ssh_security": security},
            "future_limits": policy["limits"], "nodes": candidates,
            "blockers": blockers, "findings": findings}
        # Recheck snapshots and input bytes before publication. No registry digest is exported.
        require(all(read_regular(paths[key], MAX_YAML, uid, (0o600, 0o644)) == value
                    for key, value in raw.items()) and registry_bytes(home) == raw_registry,
                "policy or registry changed")
        require(snapshots(*args) == (discovery, security, identities), "upstream reports changed")
        target = publish(parent, data)
    finally:
        os.close(fd)
    print("Private SSH connectivity preflight:", target)
    for key in ("summary", "upstream", "blockers", "findings"):
        print(json.dumps(data[key], indent=2))
    return 2 if strict else 0


def main():
    require(os.geteuid() != 0 and all(arg in ("--dry-run", "--strict") for arg in sys.argv[2:]))
    home = Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve(strict=True)
    return run(Path(sys.argv[1]), home, "--strict" in sys.argv[2:])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as error:
        print("[ERROR] SSH connectivity preflight failed:", type(error).__name__, file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        if yaml is not None and isinstance(error, yaml.YAMLError):
            print("[ERROR] Invalid YAML input", file=sys.stderr)
            sys.exit(1)
        raise
PYTHON
