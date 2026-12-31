#!/usr/bin/env bash
# AKWI v0.3.0 — local private registry management; no remote actions.
set -Eeuo pipefail
umask 077

if ! command -v python3 >/dev/null; then
    printf '[ERROR] Python 3 is required.\n' >&2
    exit 1
fi
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
exec python3 -I - "$ROOT" "$@" <<'PYTHON'
import argparse
import ctypes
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

MAX_YAML = 32768
PRIVATE = tuple(ipaddress.ip_network(value) for value in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
ROLES = {"controller", "development", "application", "backup", "virtualization", "client"}
OS_HINTS = {"kali", "debian", "ubuntu", "unknown"}
REGISTRY_NAME = "remote-nodes.yml"
LOCK_NAME = ".remote-nodes.lock"


def require(condition, message="invalid metadata"):
    if not condition:
        raise ValueError(message)


def integer(value, low, high):
    require(type(value) is int and low <= value <= high)
    return value


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(type(key) is str and key not in result, "duplicate or invalid key")
        result[key] = value
    return result


def yaml_document(raw):
    require(yaml is not None, "PyYAML unavailable")
    require(len(raw) <= MAX_YAML, "YAML exceeds limit")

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


def encode_registry(rows, policy):
    raw = yaml.safe_dump({"schema_version": 1, "nodes": rows},
                         sort_keys=False, allow_unicode=False).encode("utf-8")
    require(load_registry(raw, policy) == rows)
    return raw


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


def read_regular(path, private=True):
    # Check metadata before opening to avoid devices and FIFOs.
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode), "non-regular input")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                and before.st_nlink == 1 and before.st_size <= MAX_YAML
                and stamp(info) == stamp(before), "unsafe input")
        mode = stat.S_IMODE(before.st_mode)
        require(mode == 0o600 if private else mode in (0o600, 0o644), "unsafe input mode")
        data = bytearray()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data.extend(chunk)
            require(len(data) <= MAX_YAML)
        require(stamp(before) == stamp(os.fstat(fd)) == stamp(path.lstat())
                and len(data) == before.st_size, "input changed")
        return bytes(data)
    finally:
        os.close(fd)


def private_folder(home, create=False):
    # Only --init --apply can create these directories.
    checked_dir(home, False)
    for directory, private in ((home / ".config", False), (home / ".config/akwi", True)):
        if create:
            try:
                directory.mkdir(mode=0o700)
            except FileExistsError:
                pass
        try:
            checked_dir(directory, private)
        except FileNotFoundError:
            return None
    return home / ".config/akwi"


def registry_bytes(home):
    directory = private_folder(home)
    if directory is None:
        return None
    try:
        return read_regular(directory / REGISTRY_NAME)
    except FileNotFoundError:
        return None


def candidate_bytes(path, home, root):
    path = Path(path).expanduser()
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "candidate path must be absolute and non-symlinked")
    require(path.is_relative_to(home) and not path.is_relative_to(root),
            "candidate must be private, under home and outside project")
    require(path.name not in (REGISTRY_NAME, LOCK_NAME), "reserved candidate filename")
    checked_dir(path.parent)
    return read_regular(path)


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="remote-node-registry.sh",
        description="Validate and manage LOCAL private node metadata. No network or SSH operations.",
        allow_abbrev=False)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="read-only registry status (default)")
    group.add_argument("--validate-example", action="store_true", help="validate the empty public template")
    group.add_argument("--init", action="store_true", help="plan empty private registry creation")
    group.add_argument("--add-from", metavar="ABSOLUTE_PRIVATE_YAML", help="plan adding one disabled candidate")
    group.add_argument("--confirm-ownership", metavar="ID", help="declare operator-confirmed ownership")
    group.add_argument("--revoke-ownership", metavar="ID", help="clear ownership declaration and disable")
    group.add_argument("--enable", metavar="ID", help="enable metadata after ownership declaration")
    group.add_argument("--disable", metavar="ID", help="disable metadata")
    group.add_argument("--remove", metavar="ID", help="remove a disabled metadata record")
    parser.add_argument("--apply", action="store_true", help="authorize only the requested local metadata write")
    parser.add_argument("--strict", action="store_true", help="check only: exit 2 if blocked or review remains")
    args = parser.parse_args(argv)
    actions = ("init", "add_from", "confirm_ownership", "revoke_ownership", "enable", "disable", "remove")
    action = next((key for key in actions if getattr(args, key) is not None and
                   getattr(args, key) is not False), None)
    if action is None:
        action = "validate_example" if args.validate_example else "check"
    if args.apply and action in ("check", "validate_example"):
        parser.error("--apply requires one explicit mutation action")
    if args.strict and action != "check":
        parser.error("--strict is supported only for --check")
    return args, action


def plan(action, rows, present, policy, ident=None, candidate=None):
    # Input records are never modified in place.
    result = [dict(row) for row in rows]
    if action == "init":
        require(not present, "registry already exists")
        return []
    require(present, "initialize private registry first")
    if action == "add_from":
        require(candidate is not None and len(candidate) == 1, "exactly one candidate required")
        row = candidate[0]
        require(row["enabled"] is False and row["ownership_confirmed"] is False,
                "new candidate must be disabled and ownership unconfirmed")
        result.append(dict(row))
    else:
        ident = node_id(ident)
        matches = [row for row in result if row["id"] == ident]
        require(len(matches) == 1, "node ID not found")
        row = matches[0]
        if action == "confirm_ownership":
            row["ownership_confirmed"] = True
        elif action == "revoke_ownership":
            row["ownership_confirmed"] = False
            row["enabled"] = False
        elif action == "enable":
            require(row["ownership_confirmed"] is True, "ownership declaration required")
            row["enabled"] = True
        elif action == "disable":
            row["enabled"] = False
        elif action == "remove":
            require(row["enabled"] is False, "disable node before removing")
            result.remove(row)
        else:
            raise ValueError("unknown action")
    encode_registry(result, policy)  # duplicates, maximum count and schema
    return result


def acquire_lock(folder):
    lock = folder / LOCK_NAME
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                and identity(info) == identity(lock.lstat()), "unsafe lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise


def rename_noreplace(source, target):
    # Linux renameat2(RENAME_NOREPLACE): initialization may never replace a file.
    call = ctypes.CDLL(None, use_errno=True).renameat2
    call.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    call.restype = ctypes.c_int
    if call(-100, os.fsencode(source), -100, os.fsencode(target), 1) != 0:
        raise OSError(ctypes.get_errno(), "atomic initialization failed")


def publish(folder, raw, expected):
    target = folder / REGISTRY_NAME
    fd, name = tempfile.mkstemp(prefix=".remote-nodes-", dir=folder)
    stage = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        require(read_regular(stage) == raw, "staged bytes differ")
        try:
            current = read_regular(target)
        except FileNotFoundError:
            current = None
        require(current == expected, "registry changed; retry after review")
        if expected is None:
            rename_noreplace(stage, target)
        else:
            # Cooperative writers are serialized by the private lock.
            os.replace(stage, target)
        require(read_regular(target) == raw, "published bytes differ")
        dfd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        stage.unlink(missing_ok=True)


def describe(action, rows, present, changed, applied, raw_policy, planned_rows=None):
    enabled = sum(row["enabled"] for row in rows)
    unconfirmed_enabled = sum(row["enabled"] and not row["ownership_confirmed"] for row in rows)
    blockers = []
    if not present:
        blockers.append("PRIVATE_NODE_REGISTRY_NOT_CONFIGURED")
    if not enabled:
        blockers.append("NO_ENABLED_REMOTE_NODES")
    if unconfirmed_enabled:
        blockers.append("ENABLED_NODE_OWNERSHIP_NOT_CONFIRMED")
    output = {
        "metadata": {
            "project": "AKWI", "module": "remote-node-registry", "schema_version": 1,
            "mode": "local_metadata_only", "action": action.replace("_", "-"),
            "apply_requested": applied, "registry_modified": changed,
            "remote_access_authorized": False, "network_probes_attempted": False,
            "ssh_connection_attempted": False, "remote_commands_attempted": False,
            "service_changes_attempted": False, "publication_approved": False,
        },
        "policy_sha256": hashlib.sha256(raw_policy).hexdigest(),
        "summary": {"status": "blocked" if blockers else "review_required",
                    "registry_present": present, "registered_definitions": len(rows),
                    "enabled_definitions": enabled, "verified_remote_nodes": 0},
        "nodes": [{key: row[key] for key in ("id", "role", "os_hint", "enabled",
                                            "ownership_confirmed")} for row in rows],
        "blockers": blockers,
        "findings": ["OWNERSHIP_IS_OPERATOR_DECLARATION_ONLY",
                     "REMOTE_REACHABILITY_AND_HOST_KEYS_NOT_VERIFIED",
                     "REGISTRY_ENABLEMENT_IS_NOT_ACCESS_AUTHORIZATION"],
    }
    if planned_rows is not None:
        output["preview"] = {"registered_definitions": len(planned_rows),
                             "enabled_definitions": sum(row["enabled"] for row in planned_rows),
                             "write_performed": False}
    return output


def run(root, home, args, action):
    require(yaml is not None, "PyYAML unavailable")
    require(root.resolve() == root and (root / "ansible.cfg").is_file()
            and (root / ".git").exists(), "run inside AKWI project")
    checked_dir(root, False)
    checked_dir(root / "config", False)
    policy_path = root / "config/remote-node-policy.yml"
    raw_policy = read_regular(policy_path, False)
    policy = load_policy(raw_policy)
    if action == "validate_example":
        raw = read_regular(root / "config/remote-node-registry.example.yml", False)
        require(load_registry(raw, policy) == [], "public example must be empty")
        return {"example_valid": True, "registry_modified": False,
                "remote_access_authorized": False}, 0

    previous = registry_bytes(home)
    present = previous is not None
    rows = load_registry(previous, policy) if present else []
    if action == "check":
        data = describe(action, rows, present, False, False, raw_policy)
        return data, 2 if args.strict else 0

    candidate_raw = None
    candidate = None
    if action == "add_from":
        candidate_raw = candidate_bytes(args.add_from, home, root)
        candidate = load_registry(candidate_raw, policy)
    planned = plan(action, rows, present, policy, getattr(args, action), candidate)
    if not args.apply:
        return describe(action, rows, present, False, False, raw_policy, planned), 0
    if present and planned == rows:
        return describe(action, rows, True, False, True, raw_policy), 0

    folder = private_folder(home, create=action == "init")
    require(folder is not None, "private registry directory unavailable")
    fd = acquire_lock(folder)
    try:
        require(read_regular(policy_path, False) == raw_policy, "policy changed")
        require(registry_bytes(home) == previous, "registry changed")
        if action == "add_from":
            require(candidate_bytes(args.add_from, home, root) == candidate_raw, "candidate changed")
        raw = encode_registry(planned, policy)
        publish(folder, raw, previous)
    finally:
        os.close(fd)
    return describe(action, planned, True, True, True, raw_policy), 0


def main():
    args, action = parse_args(sys.argv[2:])
    require(os.geteuid() != 0, "run as project owner, not root")
    root = Path(sys.argv[1])
    home = Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve(strict=True)
    data, rc = run(root, home, args, action)
    print(json.dumps(data, indent=2, allow_nan=False))
    return rc


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        # Avoid printing private input values or exception pathnames.
        print("[ERROR] Local registry operation refused or failed:", type(error).__name__, file=sys.stderr)
        print("Review --help, private permissions, schema and current registry state.", file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        if yaml is not None and isinstance(error, yaml.YAMLError):
            print("[ERROR] Invalid YAML input", file=sys.stderr)
            sys.exit(1)
        raise
PYTHON
