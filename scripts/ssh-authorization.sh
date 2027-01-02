#!/usr/bin/env bash
# AKWI v0.3.0 — local intent ledger and offline authorization assessment.
set -Eeuo pipefail
umask 077
if [[ $# -eq 1 && ( $1 == --help || $1 == -h ) ]]; then
    cat <<'HELP'
Usage: scripts/ssh-authorization.sh [--check | --dry-run | --grant ID | --revoke ID]
       [--minutes N] [--apply] [--strict]
  --check (default): read-only status, no reports or ledger writes.
  --dry-run: publish a private assessment report, no ledger writes.
  --grant ID: preview local approval intent; --apply records it.
  --minutes N: intent duration (grant only; default 15, maximum 30 by default).
  --revoke ID: preview revocation; --apply records revocation.
  --strict: check/dry-run only; exit 2 for blocked readiness.
  No actual SSH access, credentials, probes, transport, or service changes.
  Private ledger: ~/.config/akwi/ssh-authorization.json (600).
  Reports: reports/ssh-authorization/{authorization.json,authorization.txt,SHA256SUMS}
  Exit 0: successful assessment/preview or local applied change.
  Exit 1: unsafe/invalid input or I/O failure; exit 2: blocked request/strict.
HELP
    exit 0
fi
for tool in python3 timeout; do
    command -v "$tool" >/dev/null || { printf '[ERROR] Missing tool: %s\n' "$tool" >&2; exit 1; }
done
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
exec timeout --kill-after=5s 45s python3 -I - "$ROOT" "$@" <<'PYTHON'
import argparse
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

MODULE = "ssh-authorization"
NAMES = {"authorization.json", "authorization.txt", "SHA256SUMS"}
MAX_YAML = 32768
MAX_REPORT = 4 * 1024 * 1024
PRIVATE = tuple(ipaddress.ip_network(s) for s in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
ROLES = {"controller", "development", "application", "backup", "virtualization", "client"}
OS_HINTS = {"kali", "debian", "ubuntu", "unknown"}
REQUIREMENTS = {"explicit_node_selection", "registered_enabled_node", "ownership_declaration",
                "private_ipv4", "nonroot_account", "per_node_operator_authorization",
                "independently_verified_host_key", "verified_effective_ssh_configuration",
                "noninteractive_key_authentication", "verified_endpoint_binding"}
FLAGS = {
    "remote-node-discovery": ("remote_access_authorized", "network_probes_attempted",
        "ssh_connection_attempted", "remote_commands_attempted", "service_changes_attempted",
        "network_changes_attempted", "registry_modified", "publication_approved"),
    "ssh-security-preflight": ("remote_access_authorized", "network_probes_attempted",
        "ssh_connection_attempted", "ssh_invoked", "sshd_invoked", "key_contents_read",
        "key_generation_attempted", "configuration_changes_attempted", "service_changes_attempted",
        "firewall_changes_attempted", "publication_approved"),
    "ssh-connectivity-preflight": ("remote_access_authorized", "network_probes_attempted",
        "ssh_connection_attempted", "ssh_invoked", "dns_lookup_attempted",
        "socket_connection_attempted", "remote_commands_attempted", "key_contents_read",
        "configuration_changes_attempted", "service_changes_attempted", "firewall_changes_attempted",
        "registry_modified", "publication_approved"),
}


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
        require(type(key) is str and key not in result)
        result[key] = value
    return result


def yaml_document(raw):
    require(yaml is not None and len(raw) <= MAX_YAML)

    class StrictLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            require(isinstance(node, yaml.MappingNode))
            return unique([(self.construct_object(k, deep=deep),
                            self.construct_object(v, deep=deep)) for k, v in node.value])

    text = raw.decode("utf-8")
    for event in yaml.parse(text, Loader=StrictLoader):
        require(not isinstance(event, yaml.AliasEvent) and
                getattr(event, "anchor", None) is None and getattr(event, "tag", None) is None)
    data = yaml.load(text, Loader=StrictLoader)
    require(type(data) is dict)
    return data


def node_id(value):
    require(type(value) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", value))
    return value


def load_execution_policy(raw):
    data = yaml_document(raw)
    require(set(data) == {"schema_version", "policy_id", "mode", "execution_authorized",
                         "remote_access_authorized", "network_probes_authorized",
                         "configuration_changes_authorized", "requirements", "operation", "limits"})
    require(type(data["schema_version"]) is int and data["schema_version"] == 1
            and data["policy_id"] == "akwi-ssh-execution" and data["mode"] == "planning_only")
    for key in ("execution_authorized", "remote_access_authorized", "network_probes_authorized",
                "configuration_changes_authorized"):
        require(data[key] is False, "live execution not supported")
    require(type(data["requirements"]) is dict and set(data["requirements"]) == REQUIREMENTS
            and all(x is True for x in data["requirements"].values()))
    require(data["operation"] == {"id": "verify-session", "remote_command": "true"})
    limits = data["limits"]
    require(type(limits) is dict and set(limits) == {"max_report_age_minutes",
            "future_connection_timeout_seconds", "future_total_timeout_seconds",
            "future_max_parallel_connections"})
    integer(limits["max_report_age_minutes"], 1, 10080)
    integer(limits["future_connection_timeout_seconds"], 1, 10)
    integer(limits["future_total_timeout_seconds"], limits["future_connection_timeout_seconds"], 30)
    integer(limits["future_max_parallel_connections"], 1, 1)
    return data


def upstream_policies(raw):
    remote, security, connectivity = (yaml_document(raw[k]) for k in
                                     ("remote-node", "ssh-security", "ssh-connectivity"))
    for data, ident in ((remote, "akwi-remote-nodes"), (security, "akwi-ssh-security"),
                        (connectivity, "akwi-ssh-connectivity")):
        require(type(data["schema_version"]) is int and data["schema_version"] == 1
                and data["mode"] == "metadata_only" and data["policy_id"] == ident)
        require(data["remote_access_authorized"] is False and data["network_probes_authorized"] is False)
    for key in ("require_private_ipv4", "require_nonroot_account", "require_host_key_verification"):
        require(remote[key] is True)
    require(security["require_nonroot_account"] is True and
            security["configuration_changes_authorized"] is False)
    require(connectivity["remote_commands_authorized"] is False and connectivity["configuration_changes_authorized"] is False)
    expected = {"registered_node", "enabled_node", "ownership_declaration", "private_ipv4",
                "nonroot_account", "per_node_operator_authorization", "independently_verified_host_key",
                "verified_effective_ssh_configuration", "noninteractive_key_authentication"}
    require(set(connectivity["requirements"]) == expected and
            all(v is True for v in connectivity["requirements"].values()))
    require(integer(remote["limits"]["local_ssh_port"], 1, 65535) ==
            integer(security["limits"]["local_ssh_port"], 1, 65535))
    return (integer(remote["limits"]["max_nodes"], 1, 64),
            integer(security["limits"]["max_discovery_age_minutes"], 1, 10080),
            integer(connectivity["limits"]["max_report_age_minutes"], 1, 10080),
            integer(connectivity["limits"]["max_future_connection_seconds"], 1, 10))


def load_registry(raw, max_nodes):
    doc = yaml_document(raw)
    require(set(doc) == {"schema_version", "nodes"} and type(doc["schema_version"]) is int
            and doc["schema_version"] == 1)
    rows = doc["nodes"]
    require(type(rows) is list and len(rows) <= max_nodes)
    ids, endpoints = set(), set()
    for row in rows:
        require(type(row) is dict and set(row) == {"id", "address", "ssh_port", "ssh_user",
                "os_hint", "role", "enabled", "ownership_confirmed"})
        ident = node_id(row["id"])
        require(ident not in ids)
        ids.add(ident)
        require(type(row["address"]) is str)
        address = ipaddress.IPv4Address(row["address"])
        require(str(address) == row["address"] and any(address in net for net in PRIVATE))
        port = integer(row["ssh_port"], 1, 65535)
        require((address, port) not in endpoints)
        endpoints.add((address, port))
        user = row["ssh_user"]
        require(type(user) is str and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user) and user != "root")
        require(row["role"] in ROLES and row["os_hint"] in OS_HINTS)
        require(type(row["enabled"]) is bool and type(row["ownership_confirmed"]) is bool)
    return rows


def checked_dir(path, private=True):
    info = path.lstat()
    mode = stat.S_IMODE(info.st_mode)
    require(stat.S_ISDIR(info.st_mode) and path.resolve() == path and info.st_uid == os.geteuid())
    require(mode == 0o700 if private else
            not (mode & 0o002) and (not (mode & 0o020) or info.st_gid == os.getegid()))


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
            info.st_mode, info.st_uid, info.st_nlink)


def read_regular(path, limit, modes):
    info = path.lstat()
    require(path.resolve() == path and stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) in modes and info.st_size <= limit)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stamp(info) == stamp(before))
        data = bytearray()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data.extend(chunk)
            require(len(data) <= limit)
        require(stamp(before) == stamp(os.fstat(fd)) == stamp(path.lstat())
                and len(data) == before.st_size)
        return bytes(data)
    finally:
        os.close(fd)


def registry_bytes(home):
    for folder, private in ((home / ".config", False), (home / ".config/akwi", True)):
        try:
            checked_dir(folder, private)
        except FileNotFoundError:
            return None
    try:
        return read_regular(home / ".config/akwi/remote-nodes.yml", MAX_YAML, (0o600,))
    except FileNotFoundError:
        return None


def parse_manifest(raw, names):
    result = {}
    for line in raw.decode("ascii").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  ([a-z0-9.-]+)", line)
        require(m and m[2] in names and m[2] not in result)
        result[m[2]] = m[1]
    require(set(result) == names)
    return result


def invalid_constant(_):
    raise ValueError("invalid JSON constant")


def report_bytes(folder, basename):
    checked_dir(folder)
    manifest = read_regular(folder / "SHA256SUMS", 4096, (0o600,))
    expected = parse_manifest(manifest, {basename + ".json", basename + ".txt"})
    files = {}
    for name, checksum in expected.items():
        files[name] = read_regular(folder / name, MAX_REPORT, (0o600,))
        require(digest(files[name]) == checksum)
    require(read_regular(folder / "SHA256SUMS", 4096, (0o600,)) == manifest)
    raw = files[basename + ".json"]
    data = json.loads(raw.decode(), object_pairs_hook=unique, parse_constant=invalid_constant)
    require(type(data) is dict)
    return data, digest(raw)


def check_report(data, module, now, age):
    meta = data["metadata"]
    require(meta["project"] == "AKWI" and meta["module"] == module and meta["mode"] == "metadata_only"
            and type(meta["schema_version"]) is int and meta["schema_version"] == 1)
    require(all(meta.get(key) is False for key in FLAGS[module]))
    when = datetime.datetime.fromisoformat(meta["generated_at"])
    require(when.tzinfo is not None and -5 <= (now - when).total_seconds()/60 <= age)
    summary = data["summary"]
    require(summary["status"] in ("blocked", "review_required")
            and type(summary["verified_remote_nodes"]) is int and summary["verified_remote_nodes"] == 0)
    return summary, when


def same_rows(report_rows, rows):
    require(type(report_rows) is list and len(report_rows) == len(rows))
    expected = {row["id"]: (row["enabled"], row["ownership_confirmed"], row["role"], row["os_hint"])
                for row in rows}
    observed = {}
    for row in report_rows:
        ident = node_id(row["id"])
        require(ident not in observed and type(row["enabled"]) is bool and type(row["ownership_declared"]) is bool)
        require(row["role"] in ROLES and row["os_hint"] in OS_HINTS)
        observed[ident] = (row["enabled"], row["ownership_declared"], row["role"], row["os_hint"])
        for key in ("host_key_verified", "authentication_verified", "remote_access_authorized"):
            require(row.get(key) is False)
    return observed == expected


def count_binding(summary, present, rows, registry_present):
    require(type(present) is bool and present == registry_present)
    for key, expected in (("registered_definitions", len(rows)),
                          ("enabled_definitions", sum(row["enabled"] for row in rows))):
        require(type(summary[key]) is int and summary[key] == expected)


def chain(parent, hashes, rows, present, now, age):
    result = {"remote_discovery": {"status": "missing_or_unverified"},
              "ssh_security": {"status": "missing_or_unverified"},
              "ssh_connectivity": {"status": "missing_or_unverified"}}
    try:
        checked_dir(parent / "discovery")
        disc, dh = report_bytes(parent / "discovery/remote-node", "remote-node")
        dsum, dt = check_report(disc, "remote-node-discovery", now, age)
        require(disc["policy_sha256"] == hashes["remote-node"] and dsum["partial_collection"] is False)
        count_binding(dsum, disc["registry_present"], rows, present)
        require(same_rows(disc["nodes"], rows))
        require(all(r.get("reachability_verified") is False for r in disc["nodes"]))
        result["remote_discovery"] = {"status": "verified", "readiness": dsum["status"], "sha256": dh}
        sec, sh = report_bytes(parent / "ssh-security-preflight", "preflight")
        ssum, st = check_report(sec, "ssh-security-preflight", now, age)
        require(sec["policy_sha256"] == hashes["ssh-security"] and
                sec["remote_node_policy_sha256"] == hashes["remote-node"] and
                ssum["effective_configuration_verified"] is False and st >= dt - datetime.timedelta(seconds=5))
        up = sec["upstream"]
        require(up["status"] == "verified" and up["sha256"] == dh and
                up["discovery_readiness"] == dsum["status"])
        count_binding(up, up["registry_present"], rows, present)
        require(type(up["verified_remote_nodes"]) is int and up["verified_remote_nodes"] == 0)
        result["ssh_security"] = {"status": "verified", "readiness": ssum["status"], "sha256": sh}
        conn, ch = report_bytes(parent / "ssh-connectivity-preflight", "preflight")
        csum, ct = check_report(conn, "ssh-connectivity-preflight", now, age)
        require(conn["policy_sha256"] == hashes["ssh-connectivity"] and
                conn["remote_node_policy_sha256"] == hashes["remote-node"] and
                conn["ssh_security_policy_sha256"] == hashes["ssh-security"] and
                csum["status"] == "blocked" and type(csum["authorized_nodes"]) is int and
                csum["authorized_nodes"] == 0 and csum["endpoint_binding_verified"] is False and
                csum["registry_metadata_matches_discovery"] is True and ct >= st - datetime.timedelta(seconds=5))
        count_binding(csum, csum["registry_present"], rows, present)
        require(same_rows(conn["nodes"], rows))
        require(all(r.get("endpoint_binding_verified") is False and r.get("connection_attempted") is False
                    for r in conn["nodes"]))
        up = conn["upstream"]
        require(up["remote_discovery"]["status"] == "verified" and up["remote_discovery"]["sha256"] == dh
                and up["remote_discovery"]["readiness"] == dsum["status"]
                and up["ssh_security"]["status"] == "verified" and up["ssh_security"]["sha256"] == sh
                and up["ssh_security"]["readiness"] == ssum["status"]
                and up["ssh_security"]["bound_discovery_sha256"] == dh)
        result["ssh_connectivity"] = {"status": "verified", "readiness": "blocked", "sha256": ch}
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        pass
    return result
def private_dir(path):
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    checked_dir(path)


def exchange(left, right):
    fn = ctypes.CDLL(None, use_errno=True).renameat2
    fn.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    fn.restype = ctypes.c_int
    if fn(-100, os.fsencode(left), -100, os.fsencode(right), 2) != 0:
        raise OSError(ctypes.get_errno(), "atomic exchange failed")


def publish(parent, data):
    target = parent / MODULE
    previous = os.path.lexists(target)
    if previous:
        checked_dir(target)
        require({p.name for p in target.iterdir()} == NAMES)
        for name in NAMES:
            read_regular(target / name, MAX_REPORT, (0o600,))
    stage = Path(tempfile.mkdtemp(prefix=".ssh-authorization-stage-", dir=parent))
    try:
        raw = (json.dumps(data, indent=2, allow_nan=False) + "\n").encode()
        files = {"authorization.json": raw, "authorization.txt": b"AKWI SSH AUTHORIZATION ASSESSMENT\n\n" + raw}
        files["SHA256SUMS"] = "".join(digest(value) + "  " + name + "\n"
                                     for name, value in files.items()).encode()
        for name, value in files.items():
            fd = os.open(stage / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(value)
                stream.flush()
                os.fsync(stream.fileno())
            require(read_regular(stage / name, MAX_REPORT, (0o600,)) == value)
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

POLICY_NAMES = ("ssh-authorization", "ssh-execution", "remote-node", "ssh-security", "ssh-connectivity")
DENY = ("execution_authorized", "remote_access_authorized", "network_probes_authorized",
        "configuration_changes_authorized")
AUTH_REQ = {"explicit_node_selection", "registered_enabled_node", "ownership_declaration",
            "explicit_apply", "current_verified_report_chain", "exact_registry_and_policy_binding",
            "expiration_required"}
EXEC_FLAGS = ("execution_authorized", "remote_access_authorized", "ssh_invoked",
              "network_probes_attempted", "socket_connection_attempted", "dns_lookup_attempted",
              "remote_commands_attempted", "ssh_connection_attempted", "key_contents_read",
              "configuration_changes_attempted", "service_changes_attempted",
              "firewall_changes_attempted", "registry_modified", "publication_approved")
LEDGER = "ssh-authorization.json"
MAX_LEDGER = 131072
UTC = datetime.timezone.utc


def load_policy(raw):
    doc = yaml_document(raw)
    require(set(doc) == {"schema_version", "policy_id", "mode", *DENY,
                        "requirements", "operation_id", "limits"})
    require(type(doc["schema_version"]) is int and doc["schema_version"] == 1
            and doc["policy_id"] == "akwi-ssh-authorization" and doc["mode"] == "local_intent_only")
    require(all(doc[k] is False for k in DENY))
    require(type(doc["requirements"]) is dict and set(doc["requirements"]) == AUTH_REQ
            and all(v is True for v in doc["requirements"].values()))
    require(doc["operation_id"] == "verify-session")
    limits = doc["limits"]
    require(type(limits) is dict and set(limits) == {"default_intent_minutes", "max_intent_minutes",
                                                      "max_report_age_minutes", "max_records"})
    maximum = integer(limits["max_intent_minutes"], 1, 60)
    integer(limits["default_intent_minutes"], 1, maximum)
    integer(limits["max_report_age_minutes"], 1, 1440)
    integer(limits["max_records"], 1, 64)
    return doc


def parse_args(argv):
    class QuietParser(argparse.ArgumentParser):
        def error(self, message):
            raise ValueError("invalid arguments")
    p = QuietParser(allow_abbrev=False)
    m = p.add_mutually_exclusive_group()
    m.add_argument("--check", action="store_true")
    m.add_argument("--dry-run", action="store_true")
    m.add_argument("--grant")
    m.add_argument("--revoke")
    p.add_argument("--minutes", type=int)
    p.add_argument("--apply", action="store_true")
    p.add_argument("--strict", action="store_true")
    a = p.parse_args(argv)
    action = a.grant is not None or a.revoke is not None
    require(not a.apply or action)
    require(a.minutes is None or a.grant is not None)
    require(not a.strict or not action)
    if action:
        node_id(a.grant if a.grant is not None else a.revoke)
    return a


def timestamp(value):
    require(type(value) is str)
    dt = datetime.datetime.fromisoformat(value)
    require(dt.tzinfo is not None and dt.utcoffset() == datetime.timedelta(0))
    return dt


def hex_digest(value):
    require(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value))


def ledger_path(home):
    for path, private in ((home, False), (home / ".config", False), (home / ".config/akwi", True)):
        try:
            checked_dir(path, private)
        except FileNotFoundError:
            return None
    return home / ".config/akwi" / LEDGER


def ledger_read(path):
    if path is None:
        return None, {}
    try:
        raw = read_regular(path, MAX_LEDGER, (0o600,))
    except FileNotFoundError:
        return None, {}
    data = json.loads(raw.decode(), object_pairs_hook=unique, parse_constant=invalid_constant)
    require(type(data) is dict and set(data) == {"schema_version", "intents"}
            and type(data["schema_version"]) is int and data["schema_version"] == 1)
    require(type(data["intents"]) is dict and len(data["intents"]) <= 64)
    for ident, rec in data["intents"].items():
        node_id(ident)
        require(type(rec) is dict and set(rec) == {"operation_id", "created_at", "expires_at",
                    "revoked_at", "registry_sha256", "policy_sha256", "report_sha256"})
        require(rec["operation_id"] == "verify-session")
        created, expires = timestamp(rec["created_at"]), timestamp(rec["expires_at"])
        require(datetime.timedelta(minutes=1) <= expires-created <= datetime.timedelta(minutes=60))
        if rec["revoked_at"] is not None:
            require(timestamp(rec["revoked_at"]) >= created)
        hex_digest(rec["registry_sha256"])
        require(type(rec["policy_sha256"]) is dict and set(rec["policy_sha256"]) == set(POLICY_NAMES))
        require(type(rec["report_sha256"]) is dict and set(rec["report_sha256"]) ==
                {"remote_discovery", "ssh_security", "ssh_connectivity", "ssh_execution"})
        for value in (*rec["policy_sha256"].values(), *rec["report_sha256"].values()):
            hex_digest(value)
    return raw, data["intents"]


def execution_chain(parent, hashes, rows, present, now, age):
    upstream = chain(parent, hashes, rows, present, now, age)
    upstream["ssh_execution"] = {"status": "missing_or_unverified"}
    if any(x["status"] != "verified" for k,x in upstream.items() if k != "ssh_execution"):
        return upstream
    try:
        data, checksum = report_bytes(parent / "ssh-execution", "execution")
        m = data["metadata"]
        require(m["project"] == "AKWI" and m["module"] == "ssh-execution"
                and m["mode"] == "planning_only" and type(m["schema_version"]) is int
                and m["schema_version"] == 1 and m["execute_requested"] is False
                and m["execution_refused"] is False and all(m.get(k) is False for k in EXEC_FLAGS))
        require(0 <= (now - timestamp(m["generated_at"])).total_seconds() <= age*60)
        require(data["policy_sha256"] == hashes["ssh-execution"])
        require(data["upstream_policy_sha256"] == {k:hashes[k] for k in
                ("remote-node", "ssh-security", "ssh-connectivity")})
        require(data["upstream"] == {k:v for k,v in upstream.items() if k != "ssh_execution"})
        s = data["summary"]
        require(s["status"] == "blocked" and s["requested_action"] == "dry_run"
                and s["transport_available"] is False and s["operation_id"] == "verify-session")
        for k in ("authorized_nodes", "verified_remote_nodes", "connection_attempts"):
            require(type(s[k]) is int and s[k] == 0)
        count_binding(s, s["registry_present"], rows, present)
        upstream["ssh_execution"] = {"status": "verified", "readiness": "blocked", "sha256": checksum}
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        pass
    return upstream


def snapshot(root, home, raw_auth, now):
    paths = {k: root/"config"/(k+"-policy.yml") for k in POLICY_NAMES}
    raw = {k:read_regular(p, MAX_YAML, (0o600,0o644)) for k,p in paths.items()}
    require(raw["ssh-authorization"] == raw_auth)
    p = load_policy(raw_auth)
    ex = load_execution_policy(raw["ssh-execution"])
    max_nodes, sec_age, conn_age, conn_timeout = upstream_policies(raw)
    require(ex["limits"]["future_connection_timeout_seconds"] <= conn_timeout)
    age = min(p["limits"]["max_report_age_minutes"], ex["limits"]["max_report_age_minutes"], sec_age, conn_age)
    reg = registry_bytes(home)
    rows = [] if reg is None else load_registry(reg,max_nodes)
    hashes = {k:digest(v) for k,v in raw.items()}
    parent = root/"reports"
    if parent.exists() or parent.is_symlink():
        checked_dir(parent)
    upstream = execution_chain(parent, hashes, rows, reg is not None, now, age)
    reports = {k:v["sha256"] for k,v in upstream.items() if v["status"] == "verified"}
    return {"rows":rows, "registry":reg, "hashes":hashes, "upstream":upstream, "reports":reports}


def intent_state(ident, rec, snap, now, policy):
    if rec["revoked_at"] is not None:
        return "revoked"
    created, expires = timestamp(rec["created_at"]), timestamp(rec["expires_at"])
    if now < created or expires-created > datetime.timedelta(minutes=policy["limits"]["max_intent_minutes"]):
        return "stale"
    if now >= expires:
        return "expired"
    if snap is None:
        return "unassessed"
    row = next((x for x in snap["rows"] if x["id"] == ident), None)
    if (not row or not row["enabled"] or not row["ownership_confirmed"] or
        snap["registry"] is None or rec["registry_sha256"] != digest(snap["registry"]) or
        rec["policy_sha256"] != snap["hashes"] or len(snap["reports"]) != 4 or
        rec["report_sha256"] != snap["reports"]):
        return "stale"
    return "current_intent"


def write_ledger(path, old, records):
    require(path is not None and len(records) <= 64)
    checked_dir(path.parent)
    require(ledger_read(path)[0] == old, "ledger changed")
    raw = (json.dumps({"schema_version":1,"intents":records}, sort_keys=True, indent=2)+"\n").encode()
    require(len(raw) <= MAX_LEDGER)
    fd, name = tempfile.mkstemp(prefix=".ssh-authorization-stage-", dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd,"wb") as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        require(read_regular(tmp, MAX_LEDGER, (0o600,)) == raw)
        require(ledger_read(path)[0] == old, "ledger changed")
        # New ledger uses a no-clobber link; existing ledger is atomically replaced.
        if old is None:
            os.link(tmp,path,follow_symlinks=False)
            tmp.unlink()
        else:
            os.replace(tmp,path)
    finally:
        tmp.unlink(missing_ok=True)


def locked_directory(path):
    checked_dir(path)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require(stamp(os.fstat(fd)) == stamp(path.lstat()))
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise


def run(root, home, args, now=None):
    now = now or datetime.datetime.now(UTC)
    require(root.resolve() == root and home.resolve() == home and not home.is_relative_to(root)
            and (root/"ansible.cfg").is_file() and (root/".git").exists())
    checked_dir(root,False)
    checked_dir(root/"config",False)
    raw = read_regular(root/"config/ssh-authorization-policy.yml",MAX_YAML,(0o600,0o644))
    policy = load_policy(raw)
    path = ledger_path(home)
    if path is not None:
        require(not path.is_relative_to(root))
    action = "grant" if args.grant is not None else "revoke" if args.revoke is not None else "dry_run" if args.dry_run else "check"
    ident = args.grant if action == "grant" else args.revoke
    fd = None
    if args.apply and path is not None:
        fd = locked_directory(path.parent)
    try:
        old, records = ledger_read(path)
        # Revocation remains available even when discovery, registry or execution reports are stale.
        snap = None if action == "revoke" else snapshot(root,home,raw,now)
        row = next((r for r in snap["rows"] if r["id"] == ident),None) if snap else None
        blockers = []
        changed = False
        request_ok = True
        if action == "grant":
            minutes = integer(args.minutes if args.minutes is not None else policy["limits"]["default_intent_minutes"],
                              1,policy["limits"]["max_intent_minutes"])
            if not row or not row["enabled"] or not row["ownership_confirmed"]:
                blockers.append("SELECTED_NODE_NOT_ENABLED_OR_OWNERSHIP_NOT_DECLARED")
            if len(snap["reports"]) != 4:
                blockers.append("UPSTREAM_REPORT_CHAIN_NOT_VERIFIED")
            if ident in records and intent_state(ident,records[ident],snap,now,policy) == "current_intent":
                blockers.append("CURRENT_INTENT_EXISTS_REVOKE_FIRST")
            if ident not in records and len(records) >= policy["limits"]["max_records"]:
                blockers.append("LEDGER_RECORD_LIMIT_REACHED")
            if path is None:
                blockers.append("PRIVATE_REGISTRY_DIRECTORY_NOT_CONFIGURED")
            request_ok = not blockers
            if request_ok and args.apply:
                require(snapshot(root,home,raw,now) == snap and ledger_path(home) == path)
                rec = {"operation_id":"verify-session","created_at":now.isoformat(),
                       "expires_at":(now+datetime.timedelta(minutes=minutes)).isoformat(),"revoked_at":None,
                       "registry_sha256":digest(snap["registry"]),"policy_sha256":snap["hashes"],
                       "report_sha256":snap["reports"]}
                records[ident] = rec
                write_ledger(path,old,records)
                changed = True
        elif action == "revoke":
            request_ok = ident in records
            if not request_ok:
                blockers.append("NO_SUCH_INTENT")
            elif args.apply and records[ident]["revoked_at"] is None:
                rec = records[ident]
                require(now >= timestamp(rec["created_at"]), "clock rollback")
                records[ident] = rec | {"revoked_at":now.isoformat()}
                write_ledger(path,old,records)
                changed = True
        if snap is not None and action in ("check", "dry_run"):
            if snap["registry"] is None:
                blockers.append("PRIVATE_NODE_REGISTRY_NOT_CONFIGURED")
            if not any(r["enabled"] and r["ownership_confirmed"] for r in snap["rows"]):
                blockers.append("NO_ENABLED_OWNERSHIP_DECLARED_NODES")
            if len(snap["reports"]) != 4:
                blockers.append("UPSTREAM_REPORT_CHAIN_NOT_VERIFIED")
        states = [intent_state(k,v,snap,now,policy) for k,v in records.items()]
        metadata = {"project":"AKWI","version":"0.3.0","module":MODULE,"schema_version":1,
                    "mode":"local_intent_only","classification":"private-host-specific",
                    "generated_at":now.isoformat(),"action":action,"apply_requested":args.apply,
                    "ledger_modified":changed, **dict.fromkeys(EXEC_FLAGS,False)}
        data = {"metadata":metadata,"policy_sha256":digest(raw),
                "summary":{"status":"blocked","ledger_present":old is not None or changed,
                           "intent_record_count":len(records),"current_intents":states.count("current_intent"),
                           "expired_intents":states.count("expired"),"revoked_intents":states.count("revoked"),
                           "stale_intents":states.count("stale"),"unassessed_intents":states.count("unassessed"),
                           "registry_assessed":snap is not None,
                           "registry_present":snap["registry"] is not None if snap is not None else None,
                           "registered_definitions":len(snap["rows"]) if snap is not None else None,
                           "verified_input_reports":len(snap["reports"]) if snap is not None else 0,
                           "authorized_nodes":0,"verified_remote_nodes":0,"transport_available":False,
                           "connection_attempts":0,"request_allowed":request_ok if ident else None},
                "upstream":snap["upstream"] if snap else {},
                "blockers":["EXECUTION_TRANSPORT_NOT_IMPLEMENTED","EXECUTION_NOT_AUTHORIZED",
                            "ENDPOINT_IDENTITY_AND_AUTHENTICATION_NOT_VERIFIED"]+blockers,
                "findings":["APPROVAL_INTENT_IS_NOT_REMOTE_ACCESS_AUTHORIZATION",
                            "LEDGER_IS_LOCAL_OPERATOR_DECLARATION_NOT_CRYPTOGRAPHIC_PROOF",
                            "REPORT_OR_REGISTRY_MISMATCH_MAKES_INTENT_STALE",
                            "INTENT_STATUS_IS_POINT_IN_TIME_NOT_IRREVERSIBLE_INVALIDATION",
                            "LATEST_LEDGER_NOT_APPEND_ONLY_OR_TAMPER_PROOF",
                            "NO_SSH_EXECUTION_CONSUMER_IMPLEMENTED"]}
        if args.dry_run:
            require(snapshot(root,home,raw,now)==snap and ledger_read(path)[0]==old)
            parent = root/"reports"
            private_dir(parent)
            lock = locked_directory(parent)
            try:
                publish(parent,data)
            finally:
                os.close(lock)
        print(json.dumps(data,indent=2))
        return 2 if not request_ok or args.strict else 0
    finally:
        if fd is not None:
            os.close(fd)


def main():
    require(os.geteuid()!=0)
    args = parse_args(sys.argv[2:])
    home = Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve(strict=True)
    return run(Path(sys.argv[1]),home,args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as error:
        print("[ERROR] SSH authorization assessment failed:",type(error).__name__,file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        if yaml is not None and isinstance(error,yaml.YAMLError):
            print("[ERROR] Invalid YAML input",file=sys.stderr)
            sys.exit(1)
        raise
PYTHON
