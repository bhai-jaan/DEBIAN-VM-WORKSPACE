#!/usr/bin/env bash
# AKWI v0.3.0 — local readiness and explicitly defined remote node metadata.
set -Eeuo pipefail
umask 077

if [[ $# -eq 1 && ( $1 == --help || $1 == -h ) ]]; then
    cat <<'HELP'
Usage: scripts/remote-node-discovery.sh [--dry-run] [--strict]
  Default and --dry-run: inspect local readiness and optional private node registry.
  --strict: exit 2 when blocked or review remains.
  --help: display help.
Policy: config/remote-node-policy.yml (Python 3 and PyYAML required).
Registry: ~/.config/akwi/remote-nodes.yml (optional, never created).
Reports: reports/discovery/remote-node/{remote-node.json,remote-node.txt,SHA256SUMS}
No LAN scan, DNS lookup, ping, SSH connection, service or network changes.
Exit 1: invalid options, unsafe inputs or operational/report failure.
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
        printf '[ERROR] Missing required tool: %s\n' "$tool" >&2
        exit 1
    }
done
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
timeout --kill-after=5s 45s python3 -I - "$ROOT" "$@" <<'PYTHON'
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
import selectors
import shutil
import stat
import subprocess
import sys
import tempfile
import time

try:
    import yaml
except ImportError:
    yaml = None

MODULE = "remote-node"
NAMES = {"remote-node.json", "remote-node.txt", "SHA256SUMS"}
MAX_YAML = 32768
MAX_OUTPUT = 4 * 1024 * 1024
PRIVATE = tuple(ipaddress.ip_network(x) for x in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
ROLES = {"controller", "development", "application", "backup", "virtualization", "client"}
OS_HINTS = {"kali", "debian", "ubuntu", "unknown"}
TOOLS = ("ip", "ssh", "sshd", "ssh-keygen", "ansible", "ansible-playbook", "moonlight", "sunshine")
IP_ARGS = ("-j", "-4", "address", "show")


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
    require(yaml is not None, "PyYAML unavailable")
    require(len(raw) <= MAX_YAML)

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


def load_policy(raw):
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


def node_address(value):
    require(type(value) is str and len(value) <= 15)
    address = ipaddress.IPv4Address(value)
    require(str(address) == value and any(address in net for net in PRIVATE))
    return address


def load_registry(raw, policy):
    value = yaml_document(raw)
    require(set(value) == {"schema_version", "nodes"} and
            type(value["schema_version"]) is int and value["schema_version"] == 1)
    rows = value["nodes"]
    require(type(rows) is list and len(rows) <= policy["limits"]["max_nodes"])
    ids, endpoints = set(), set()
    for node in rows:
        require(type(node) is dict and set(node) ==
                {"id", "address", "ssh_port", "ssh_user", "os_hint", "role", "enabled", "ownership_confirmed"})
        node_id = node["id"]
        require(type(node_id) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", node_id))
        require(node_id not in ids)
        ids.add(node_id)
        address = node_address(node["address"])
        port = integer(node["ssh_port"], 1, 65535)
        require((address, port) not in endpoints, "duplicate node endpoint")
        endpoints.add((address, port))
        user = node["ssh_user"]
        require(type(user) is str and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user)
                and user != "root")
        require(type(node["os_hint"]) is str and node["os_hint"] in OS_HINTS)
        require(type(node["role"]) is str and node["role"] in ROLES)
        require(type(node["enabled"]) is bool and type(node["ownership_confirmed"]) is bool)
    return rows


def identity(info):
    return info.st_dev, info.st_ino


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_mode, info.st_uid, info.st_nlink)


def checked_dir(directory, private=True):
    info = directory.lstat()
    require(stat.S_ISDIR(info.st_mode) and directory.resolve() == directory
            and info.st_uid == os.geteuid(), "unsafe directory")
    mode = stat.S_IMODE(info.st_mode)
    require(mode == 0o700 if private else
            not (mode & 0o002) and (not (mode & 0o020) or info.st_gid == os.getegid()),
            "unsafe directory mode")


def read_regular(path, limit, private=True):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        mode = stat.S_IMODE(before.st_mode)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                and before.st_nlink == 1 and before.st_size <= limit, "unsafe input")
        require(mode == 0o600 if private else mode in (0o600, 0o644), "unsafe input mode")
        data = bytearray()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data.extend(chunk)
            require(len(data) <= limit)
        require(stamp(before) == stamp(os.fstat(fd)) == stamp(path.lstat())
                and len(data) == before.st_size, "input changed")
        return bytes(data)
    finally:
        os.close(fd)


def registry_bytes(home):
    # Check every existing component; never create directories or follow symlinks.
    config = home / ".config"
    folder = config / "akwi"
    for directory, private in ((config, False), (folder, True)):
        try:
            checked_dir(directory, private)
        except FileNotFoundError:
            return None
    try:
        return read_regular(folder / "remote-nodes.yml", MAX_YAML)
    except FileNotFoundError:
        return None


def bounded_ip(executable, seconds):
    # Fixed local netlink metadata query. No addresses from registry enter argv.
    deadline = time.monotonic() + seconds
    with subprocess.Popen([executable, *IP_ARGS], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={**os.environ, "LC_ALL": "C"}) as child:
        try:
            raw = bytearray()
            with selectors.DefaultSelector() as sel:
                sel.register(child.stdout, selectors.EVENT_READ)
                while True:
                    left = deadline - time.monotonic()
                    if left <= 0 or not sel.select(left):
                        return "timeout", None
                    block = os.read(child.stdout.fileno(), 65536)
                    if not block:
                        break
                    raw.extend(block)
                    if len(raw) > MAX_OUTPUT:
                        return "output_limit", None
            left = deadline - time.monotonic()
            if left <= 0:
                return "timeout", None
            return ("ok", bytes(raw)) if child.wait(timeout=left) == 0 else ("failed", None)
        except subprocess.TimeoutExpired:
            return "timeout", None
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


def parse_addresses(raw):
    rows = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(type(rows) is list and 0 < len(rows) <= 20000)
    addresses = []
    seen = set()
    for row in rows:
        require(type(row) is dict)
        index = integer(row["ifindex"], 1, 2**32 - 1)
        require(index not in seen)
        seen.add(index)
        flags = row["flags"]
        require(type(flags) is list and all(type(x) is str for x in flags))
        require(type(row["addr_info"]) is list)
        for item in row["addr_info"]:
            require(type(item) is dict and item["family"] == "inet")
            address = ipaddress.IPv4Address(item["local"])
            prefix = integer(item["prefixlen"], 0, 32)
            iface = ipaddress.IPv4Interface(f"{address}/{prefix}")
            addresses.append((iface, "UP" in flags))
            require(len(addresses) <= 20000)
    return addresses


def read_proc(filename):
    with open(filename, encoding="ascii") as stream:
        raw = stream.read(MAX_OUTPUT + 1)
    require(len(raw) <= MAX_OUTPUT)
    return raw


def listener_count(raw, port):
    # /proc/net/tcp and tcp6: only count LISTEN entries at configured port.
    lines = raw.splitlines()
    require(bool(lines) and "local_address" in lines[0] and "st" in lines[0])
    count = 0
    for line in lines[1:]:
        fields = line.split()
        require(len(fields) >= 4)
        local = re.fullmatch(r"(?:[0-9A-Fa-f]{8}|[0-9A-Fa-f]{32}):([0-9A-Fa-f]{4})", fields[1])
        require(local is not None and re.fullmatch(r"[0-9A-Fa-f]{2}", fields[3]))
        if fields[3].upper() == "0A" and int(local.group(1), 16) == port:
            count += 1
    return count


def read_os_hint():
    # Do not source os-release, and do not export arbitrary release text.
    raw = read_proc("/etc/os-release")
    matches = re.findall(r'^ID=(?:"([a-z0-9_-]+)"|([a-z0-9_-]+))$', raw, re.M)
    require(len(matches) == 1)
    value = matches[0][0] or matches[0][1]
    return value if value in OS_HINTS else "unknown"


def collect_local(policy):
    tools = {name: shutil.which(name) is not None for name in TOOLS}
    status, addresses = {}, None
    if not tools["ip"]:
        status["ipv4_addresses"] = "unavailable"
    else:
        try:
            state, raw = bounded_ip(shutil.which("ip"), policy["limits"]["local_command_timeout_seconds"])
            status["ipv4_addresses"] = state
            if state == "ok":
                addresses = parse_addresses(raw)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            status["ipv4_addresses"] = "failed_or_invalid"
    listeners = {}
    for key, filename in (("ipv4", "/proc/net/tcp"), ("ipv6", "/proc/net/tcp6")):
        try:
            listeners[key] = listener_count(read_proc(filename), policy["limits"]["local_ssh_port"])
            status["tcp_" + key] = "ok"
        except (OSError, ValueError):
            listeners[key] = None
            status["tcp_" + key] = "unavailable_or_invalid"
    try:
        os_hint = read_os_hint()
        status["os_hint"] = "ok"
    except (OSError, ValueError):
        os_hint = "unknown"
        status["os_hint"] = "unavailable_or_invalid"
    return {"tools": tools, "addresses": addresses, "listeners": listeners,
            "os_hint": os_hint, "status": status}


def assess(policy, nodes, registry_present, local):
    blockers, findings, results = [], [], []
    addresses = local["addresses"]
    partial = any(value != "ok" for value in local["status"].values())
    if partial:
        blockers.append("LOCAL_METADATA_INCOMPLETE")
    if not local["tools"]["ssh"]:
        blockers.append("SSH_CLIENT_NOT_OBSERVED")
    if not local["tools"]["ansible"]:
        findings.append("ANSIBLE_CONTROLLER_NOT_OBSERVED")
    if not registry_present:
        blockers.append("PRIVATE_NODE_REGISTRY_NOT_CONFIGURED")
    if not any(row["enabled"] for row in nodes):
        blockers.append("NO_ENABLED_REMOTE_NODES")
    for node in nodes:
        address = node_address(node["address"])
        conflict = None if addresses is None else any(address == iface.ip for iface, _ in addresses)
        same = None if addresses is None else any(up and iface.network.prefixlen > 0 and
                                                address in iface.network for iface, up in addresses)
        network_boundary = None if addresses is None else any(
            iface.network.prefixlen < 31 and address in (iface.network.network_address,
                                                        iface.network.broadcast_address)
            for iface, _ in addresses)
        issues = []
        if node["enabled"]:
            if node["ownership_confirmed"] is not True:
                issues.append("NODE_OWNERSHIP_NOT_CONFIRMED")
            if conflict:
                issues.append("NODE_ADDRESS_EQUALS_LOCAL_ADDRESS")
            if network_boundary:
                issues.append("NODE_ADDRESS_IS_LOCAL_NETWORK_OR_BROADCAST")
            if addresses is None:
                issues.append("LOCAL_ADDRESS_COMPARISON_UNAVAILABLE")
            if issues:
                blockers.append("ENABLED_NODE_REQUIRES_REVIEW")
        results.append({"id": node["id"], "enabled": node["enabled"], "role": node["role"],
                        "os_hint": node["os_hint"], "ownership_declared": node["ownership_confirmed"],
                        "address_equals_local": conflict, "same_up_interface_subnet_hint": same,
                        "local_network_or_broadcast_hint": network_boundary,
                        "status": "disabled" if not node["enabled"] else "blocked" if issues else "review_required",
                        "issues": issues, "reachability_verified": False, "host_key_verified": False,
                        "authentication_verified": False, "remote_access_authorized": False})
    findings.extend(["REMOTE_REACHABILITY_NOT_TESTED", "REMOTE_HOST_KEYS_NOT_VERIFIED",
                     "REMOTE_ACCOUNT_AND_PROJECT_PERMISSIONS_NOT_VERIFIED",
                     "FIREWALL_AND_ROUTING_POLICY_NOT_VERIFIED",
                     "LOCAL_LISTENER_IDENTITY_NOT_VERIFIED"])
    blockers = list(dict.fromkeys(blockers))
    return {
        "metadata": {"project": "AKWI", "version": "0.3.0", "module": "remote-node-discovery",
                     "schema_version": 1, "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                     "classification": "private-host-specific", "mode": "metadata_only",
                     "remote_access_authorized": False, "network_probes_attempted": False,
                     "ssh_connection_attempted": False, "remote_commands_attempted": False,
                     "service_changes_attempted": False, "network_changes_attempted": False,
                     "registry_modified": False, "publication_approved": False},
        "summary": {"status": "blocked" if blockers else "review_required",
                    "partial_collection": partial, "registered_definitions": len(nodes),
                    "enabled_definitions": sum(x["enabled"] for x in nodes),
                    "verified_remote_nodes": 0, "blocker_count": len(blockers),
                    "review_count": len(findings)},
        "policy": policy, "registry_present": registry_present,
        "local": {"os_hint": local["os_hint"], "tool_availability": local["tools"],
                  "ipv4_address_records": None if addresses is None else len(addresses),
                  "local_ssh_port_hint": policy["limits"]["local_ssh_port"],
                  "listener_counts": local["listeners"], "collection_status": local["status"]},
        "nodes": results, "blockers": blockers, "findings": findings,
        "limitations": [
            "Node definitions are operator declarations, not verified identities or authorization.",
            "No remote packets, DNS queries, SSH commands, host-key reads or LAN scanning.",
            "Only private literal IPv4 node endpoints are supported by this initial module.",
            "Same-subnet hints are not reachability tests; bridges, VPNs and routes can change.",
            "Local listener counts do not identify sshd or prove that a client can connect.",
            "No node addresses, usernames, keys, raw command output or credentials are exported.",
            "No remote registration, host setup, account creation or access grants occur."
        ],
    }


def private_dir(directory):
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        pass
    checked_dir(directory)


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
        require({p.name for p in target.iterdir()} == NAMES, "unexpected report entries")
        for name in NAMES:
            info = (target / name).lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)
    stage = Path(tempfile.mkdtemp(prefix=".remote-node-", dir=parent))
    try:
        raw = (json.dumps(data, indent=2, allow_nan=False) + "\n").encode()
        files = {"remote-node.json": raw, "remote-node.txt": b"AKWI - REMOTE NODE DISCOVERY\n\n" + raw}
        files["SHA256SUMS"] = "".join(digest(value) + "  " + name + "\n"
                                     for name, value in files.items()).encode()
        for name, value in files.items():
            fd = os.open(stage / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(value)
                stream.flush()
                os.fsync(stream.fileno())
            require(read_regular(stage / name, MAX_OUTPUT) == value)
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


def main():
    require(yaml is not None, "PyYAML unavailable")
    root = Path(sys.argv[1])
    require(os.geteuid() != 0 and root.resolve() == root and
            (root / "ansible.cfg").is_file() and (root / ".git").exists(), "run as project owner")
    require(all(arg in ("--dry-run", "--strict") for arg in sys.argv[2:]))
    checked_dir(root, False)
    checked_dir(root / "config", False)
    home = Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve(strict=True)
    policy_path = root / "config" / "remote-node-policy.yml"
    raw_policy = read_regular(policy_path, MAX_YAML, False)
    policy = load_policy(raw_policy)
    registry = registry_bytes(home)
    nodes = [] if registry is None else load_registry(registry, policy)
    reports = root / "reports"
    private_dir(reports)
    parent = reports / "discovery"
    private_dir(parent)
    lock = parent / ".remote-node.lock"
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                and identity(info) == identity(lock.lstat()), "unsafe lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        data = assess(policy, nodes, registry is not None, collect_local(policy))
        require(read_regular(policy_path, MAX_YAML, False) == raw_policy
                and registry_bytes(home) == registry, "policy or registry changed")
        data["policy_sha256"] = digest(raw_policy)
        # Registry digest intentionally omitted: no private endpoints or credentials.
        target = publish(parent, data)
    finally:
        os.close(fd)
    print("Private remote node report:", target)
    for key in ("summary", "local", "blockers", "findings"):
        print(json.dumps(data[key], indent=2))
    print("[OK] Metadata report saved; no remote connections or service changes.")
    return 2 if "--strict" in sys.argv[2:] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        print("[ERROR] Remote node discovery failed:", type(error).__name__, file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        if yaml is not None and isinstance(error, yaml.YAMLError):
            print("[ERROR] Invalid YAML input", file=sys.stderr)
            sys.exit(1)
        raise
PYTHON
