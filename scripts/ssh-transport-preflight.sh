#!/usr/bin/env bash
# AKWI v0.3.0 — offline transport preflight; no SSH execution.
set -Eeuo pipefail
umask 077
if [[ $# -eq 1 && ( $1 == --help || $1 == -h ) ]]; then
    cat <<'HELP'
Usage: scripts/ssh-transport-preflight.sh [--check | --dry-run] [--node ID] [--strict]
  Default/--check: read-only assessment, JSON to stdout, no report writes.
  --dry-run: publish private transport preflight reports.
  --node ID: select one registered node; no address or command accepted.
  --strict: exit 2 for blocked readiness; normal assessments exit 0.
  --help: display help.
Inputs: eight policies, seven existing reports, private registry and three ledgers.
Reports: reports/ssh-transport-preflight/{preflight.json,preflight.txt,SHA256SUMS}
No network, SSH, key contents, ledger changes or service changes.
Exit 1: unsafe/invalid inputs or I/O failure. No execution mode.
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
import base64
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

YAML_ERROR = yaml.YAMLError if yaml is not None else ValueError

MODULE = "ssh-transport-preflight"
NAMES = {"preflight.json", "preflight.txt", "SHA256SUMS"}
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
    require(when.tzinfo is not None and 0 <= (now - when).total_seconds()/60 <= age)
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

AUTH_POLICY_NAMES = ("ssh-authorization", "ssh-execution", "remote-node", "ssh-security", "ssh-connectivity")
AUTH_DENY = ("execution_authorized", "remote_access_authorized", "network_probes_authorized",
        "configuration_changes_authorized")
AUTH_REQ = {"explicit_node_selection", "registered_enabled_node", "ownership_declaration",
            "explicit_apply", "current_verified_report_chain", "exact_registry_and_policy_binding",
            "expiration_required"}
EXEC_FLAGS = ("execution_authorized", "remote_access_authorized", "ssh_invoked",
              "network_probes_attempted", "socket_connection_attempted", "dns_lookup_attempted",
              "remote_commands_attempted", "ssh_connection_attempted", "key_contents_read",
              "configuration_changes_attempted", "service_changes_attempted",
              "firewall_changes_attempted", "registry_modified", "publication_approved")
AUTH_LEDGER = "ssh-authorization.json"
MAX_LEDGER = 131072
UTC = datetime.timezone.utc


def load_auth_policy(raw):
    doc = yaml_document(raw)
    require(set(doc) == {"schema_version", "policy_id", "mode", *AUTH_DENY,
                        "requirements", "operation_id", "limits"})
    require(type(doc["schema_version"]) is int and doc["schema_version"] == 1
            and doc["policy_id"] == "akwi-ssh-authorization" and doc["mode"] == "local_intent_only")
    require(all(doc[k] is False for k in AUTH_DENY))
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
    return home / ".config/akwi" / AUTH_LEDGER

def auth_ledger_read(path):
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
        require(type(rec["policy_sha256"]) is dict and set(rec["policy_sha256"]) == set(AUTH_POLICY_NAMES))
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

HOST_DENY = ("remote_access_authorized", "execution_authorized", "network_probes_authorized",
        "configuration_changes_authorized", "known_hosts_changes_authorized")
HOST_REQ = {"explicit_node_selection","registered_enabled_node","ownership_declaration",
       "independently_obtained_fingerprint_declaration","exact_node_and_policy_binding",
       "explicit_apply","revoke_before_rotation"}
HOST_LEDGER = "ssh-host-trust.json"
MAX_LEDGER = 131072
UTC = datetime.timezone.utc
ALG = "ssh-ed25519"


def load_host_policy(raw):
    d = yaml_document(raw)
    require(set(d) == {"schema_version","policy_id","mode",*HOST_DENY,"requirements",
                       "algorithm","fingerprint_format","limits"})
    require(type(d["schema_version"]) is int and d["schema_version"] == 1 and
            d["policy_id"] == "akwi-ssh-host-trust" and d["mode"] == "offline_fingerprint_only")
    require(all(d[k] is False for k in HOST_DENY))
    require(type(d["requirements"]) is dict and set(d["requirements"]) == HOST_REQ and
            all(v is True for v in d["requirements"].values()))
    require(d["algorithm"] == ALG and d["fingerprint_format"] == "SHA256")
    limits = d["limits"]
    require(type(limits) is dict and set(limits) == {"max_records","max_record_age_days","max_public_key_bytes"})
    integer(limits["max_records"],1,64)
    integer(limits["max_record_age_days"],1,365)
    integer(limits["max_public_key_bytes"],128,4096)
    return d

def fingerprint_value(value):
    require(type(value) is str and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}",value))
    encoded = value[7:]
    decoded = base64.b64decode(encoded+"=",validate=True)
    require(len(decoded)==32 and base64.b64encode(decoded).decode().rstrip("=")==encoded)
    return value

def time_value(s):
    require(type(s) is str)
    dt=datetime.datetime.fromisoformat(s)
    require(dt.tzinfo is not None and dt.utcoffset()==datetime.timedelta(0))
    return dt

def hash_value(s):
    require(type(s) is str and re.fullmatch(r"[a-f0-9]{64}",s))

def private_parent(home):
    for p,private in ((home,False),(home/".config",False),(home/".config/akwi",True)):
        try:
            checked_dir(p,private)
        except FileNotFoundError:
            return None
    return home/".config/akwi"

def host_ledger_read(parent):
    if parent is None:
        return None,{}
    try:
        raw=read_regular(parent/HOST_LEDGER,MAX_LEDGER,(0o600,))
    except FileNotFoundError:
        return None,{}
    d=json.loads(raw.decode(),object_pairs_hook=unique,parse_constant=invalid_constant)
    require(type(d) is dict and set(d)=={"schema_version","records"} and
            type(d["schema_version"]) is int and d["schema_version"]==1)
    records=d["records"]
    require(type(records) is dict and len(records)<=64)
    seen=set()
    for ident,r in records.items():
        node_id(ident)
        require(type(r) is dict and set(r)=={"algorithm","fingerprint","enrolled_at","revoked_at",
                                          "independent_source_declared","node_sha256","policy_sha256",
                                          "remote_policy_sha256"})
        require(r["algorithm"]==ALG and r["independent_source_declared"] is True)
        fp=fingerprint_value(r["fingerprint"])
        require(fp not in seen)
        seen.add(fp)
        created=time_value(r["enrolled_at"])
        if r["revoked_at"] is not None:
            require(time_value(r["revoked_at"])>=created)
        for k in ("node_sha256","policy_sha256","remote_policy_sha256"):
            hash_value(r[k])
    return raw,records

def row_hash(row):
    return digest(json.dumps(row,sort_keys=True,separators=(",",":")).encode())

def host_state(ident,rec,snap,p,now):
    if rec["revoked_at"] is not None:
        return "revoked"
    created=time_value(rec["enrolled_at"])
    if now<created:
        return "stale"
    if now>=created+datetime.timedelta(days=p["limits"]["max_record_age_days"]):
        return "expired"
    if snap is None:
        return "unassessed"
    row=next((r for r in snap["rows"] if r["id"]==ident),None)
    if (row is None or not row["enabled"] or not row["ownership_confirmed"] or
        row_hash(row)!=rec["node_sha256"] or
        any(rec[k]!=snap[k] for k in ("policy_sha256","remote_policy_sha256"))):
        return "stale"
    return "current_pin"

CLIENT_DENY=("remote_access_authorized","execution_authorized","network_probes_authorized",
      "configuration_changes_authorized","authentication_attempts_authorized","key_generation_authorized")
CLIENT_REQ={"explicit_node_selection","registered_enabled_node","ownership_declaration","nonroot_account",
     "private_identity_metadata_safe","expected_public_fingerprint","explicit_apply","revoke_before_reassociation"}
CLIENT_LEDGER="ssh-client-auth.json"
MAX_LEDGER=131072
UTC=datetime.timezone.utc
ALG="ssh-ed25519"
STANDARD=("id_ed25519","id_rsa","id_ecdsa","id_dsa","id_ed25519_sk","id_ecdsa_sk")


def load_client_policy(raw):
    d=yaml_document(raw)
    require(set(d)=={"schema_version","policy_id","mode",*CLIENT_DENY,"requirements","algorithm","fingerprint_format","limits"})
    require(type(d["schema_version"]) is int and d["schema_version"]==1 and
            d["policy_id"]=="akwi-ssh-client-auth" and d["mode"]=="offline_identity_metadata_only")
    require(all(d[k] is False for k in CLIENT_DENY))
    require(type(d["requirements"]) is dict and set(d["requirements"])==CLIENT_REQ and
            all(v is True for v in d["requirements"].values()))
    require(d["algorithm"]==ALG and d["fingerprint_format"]=="SHA256")
    limits=d["limits"]
    require(type(limits) is dict and set(limits)=={"max_records","max_record_age_days","max_public_key_bytes"})
    integer(limits["max_records"],1,64)
    integer(limits["max_record_age_days"],1,365)
    integer(limits["max_public_key_bytes"],128,4096)
    return d

def client_ledger_read(parent):
    if parent is None: return None,{}
    try:
        raw=read_regular(parent/CLIENT_LEDGER,MAX_LEDGER,(0o600,))
    except FileNotFoundError:
        return None,{}
    d=json.loads(raw.decode(),object_pairs_hook=unique,parse_constant=invalid_constant)
    require(type(d) is dict and set(d)=={"schema_version","records"} and
            type(d["schema_version"]) is int and d["schema_version"]==1)
    records=d["records"]
    require(type(records) is dict and len(records)<=64)
    seen=set()
    for ident,r in records.items():
        node_id(ident)
        require(type(r) is dict and set(r)=={"algorithm","fingerprint","associated_at","revoked_at",
          "identity_declared","node_sha256","policy_sha256","remote_policy_sha256","identity_metadata_sha256"})
        require(r["algorithm"]==ALG and r["identity_declared"] is True)
        fp=fingerprint_value(r["fingerprint"])
        require(fp not in seen)
        seen.add(fp)
        created=time_value(r["associated_at"])
        if r["revoked_at"] is not None: require(time_value(r["revoked_at"])>=created)
        for k in ("node_sha256","policy_sha256","remote_policy_sha256","identity_metadata_sha256"):
            hash_value(r[k])
    return raw,records

def metadata_candidate(path,modes):
    # This function NEVER opens an identity file. lstat only; no symlink following.
    try:
        info=path.lstat()
    except FileNotFoundError:
        return "missing",None
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1 or stat.S_IMODE(info.st_mode) not in modes:
        return "unsafe",None
    if info.st_size==0: return "empty",None
    return "safe",digest(json.dumps(stamp(info)).encode())

def ssh_inventory(home,rows):
    folder=home/".ssh"
    try:
        checked_dir(folder)
    except FileNotFoundError:
        status="missing"
    except ValueError:
        status="unsafe"
    else:
        status="safe"
    ids={r["id"] for r in rows}
    result={}
    standard={}
    def pair(basename):
        if status!="safe":
            return (status,None,status,None)
        a,ah=metadata_candidate(folder/basename,(0o400,0o600))
        b,bh=metadata_candidate(folder/(basename+".pub"),(0o600,0o644))
        return a,ah,b,bh
    for ident in sorted(ids): result[ident]=pair("akwi-"+ident)
    for name in STANDARD: standard[name]=pair(name)
    return status,result,standard

def client_state(ident,rec,snap,p,now):
    if rec["revoked_at"] is not None: return "revoked"
    created=time_value(rec["associated_at"])
    if now<created: return "stale"
    if now>=created+datetime.timedelta(days=p["limits"]["max_record_age_days"]): return "expired"
    if snap is None: return "unassessed"
    row=next((r for r in snap["rows"] if r["id"]==ident),None)
    pair=snap["identities"].get(ident,("missing",None,"missing",None))
    if (not row or not row["enabled"] or not row["ownership_confirmed"] or
        row_hash(row)!=rec["node_sha256"] or pair[0]!="safe" or pair[2]!="safe" or
        pair[1]!=rec["identity_metadata_sha256"] or
        any(rec[k]!=snap[k] for k in ("policy_sha256","remote_policy_sha256"))):
        return "stale"
    # Public key contents are not read by check; verify is still necessary.
    return "metadata_current"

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
    stage = Path(tempfile.mkdtemp(prefix=".ssh-transport-stage-", dir=parent))
    try:
        raw = (json.dumps(data, indent=2, allow_nan=False) + "\n").encode()
        files = {"preflight.json": raw, "preflight.txt": b"AKWI SSH TRANSPORT PREFLIGHT\n\n" + raw}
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

TRANSPORT_REQ = {"explicit_node_selection","registered_enabled_node","ownership_declaration",
    "current_verified_report_chain","current_local_intent","current_host_pin",
    "current_client_identity_metadata","independently_verified_live_host_identity",
    "verified_effective_ssh_configuration","verified_key_authentication","verified_endpoint_binding"}
POLICIES = (*AUTH_POLICY_NAMES,"ssh-host-trust","ssh-client-auth","ssh-transport")
EXTRA_FLAGS = {
    "ssh-authorization": EXEC_FLAGS,
    "ssh-host-trust": (*HOST_DENY,"ssh_invoked","ssh_connection_attempted","network_probes_attempted",
        "socket_connection_attempted","dns_lookup_attempted","known_hosts_modified","registry_modified",
        "service_changes_attempted","remote_commands_attempted","publication_approved",
        "local_public_key_comparison_performed"),
    "ssh-client-auth": (*CLIENT_DENY,"ssh_invoked","ssh_connection_attempted","network_probes_attempted",
        "private_identity_contents_opened","authentication_attempted","key_generation_attempted",
        "agent_contacted","configuration_changes_attempted","known_hosts_modified","registry_modified",
        "service_changes_attempted","remote_commands_attempted","publication_approved",
        "local_public_key_comparison_performed")
}

def load_transport_policy(raw):
    d = yaml_document(raw)
    require(set(d)=={"schema_version","policy_id","mode",*AUTH_DENY,"requirements","operation","limits"})
    require(type(d["schema_version"]) is int and d["schema_version"]==1 and
            d["policy_id"]=="akwi-ssh-transport" and d["mode"]=="offline_transport_preflight")
    require(all(d[k] is False for k in AUTH_DENY))
    require(type(d["requirements"]) is dict and set(d["requirements"])==TRANSPORT_REQ and
            all(v is True for v in d["requirements"].values()))
    require(d["operation"]=={"id":"verify-session","remote_command":"true"})
    lim=d["limits"]
    require(type(lim) is dict and set(lim)=={"max_report_age_minutes","future_connection_timeout_seconds",
            "future_total_timeout_seconds","future_max_parallel_connections"})
    integer(lim["max_report_age_minutes"],1,1440)
    integer(lim["future_connection_timeout_seconds"],1,5)
    integer(lim["future_total_timeout_seconds"],lim["future_connection_timeout_seconds"],15)
    integer(lim["future_max_parallel_connections"],1,1)
    return d

def exact_count(s,key,expected):
    require(type(s[key]) is int and s[key]==expected)

def extra_report(parent,module,basename,mode,hashes,rows,present,old,states,now,age,upstream):
    invalid={"status":"missing_or_unverified"}
    try:
        d,h=report_bytes(parent/module,basename)
        m,s=d["metadata"],d["summary"]
        require(m["project"]=="AKWI" and m["module"]==module and m["mode"]==mode and
                type(m["schema_version"]) is int and m["schema_version"]==1 and
                m["action"]=="dry_run" and m["apply_requested"] is False and m["ledger_modified"] is False)
        require(all(m.get(k) is False for k in EXTRA_FLAGS[module]))
        require(0 <= (now-timestamp(m["generated_at"])).total_seconds() <= age*60)
        require(d["policy_sha256"]==hashes[module] and s["status"]=="blocked" and
                s["transport_available"] is False and s["registry_present"] is present and
                s["ledger_present"] is (old is not None))
        exact_count(s,"registered_definitions",len(rows))
        for k in ("authorized_nodes","verified_remote_nodes","connection_attempts"):
            exact_count(s,k,0)
        if module=="ssh-authorization":
            require(s["registry_assessed"] is True and d["upstream"]==upstream and
                    all(v["status"]=="verified" for v in upstream.values()))
            exact_count(s,"verified_input_reports",4)
            count_key,current_key,suffix,current="intent_record_count","current_intents","intents","current_intent"
        elif module=="ssh-host-trust":
            require(s["registry_assessed"] is True and s["live_host_identity_verified"] is False and
                    d["remote_node_policy_sha256"]==hashes["remote-node"])
            count_key,current_key,suffix,current="record_count","current_pins","pins","current_pin"
        else:
            require(s["authentication_verified"] is False and s["private_public_correspondence_verified"] is False and
                    d["remote_node_policy_sha256"]==hashes["remote-node"])
            count_key,current_key,suffix,current="record_count","metadata_current_associations","associations","metadata_current"
        exact_count(s,count_key,len(states))
        exact_count(s,current_key,list(states.values()).count(current))
        for st in ("expired","revoked","stale","unassessed"):
            exact_count(s,st+"_"+suffix,list(states.values()).count(st))
        return {"status":"verified","readiness":"blocked","sha256":h}
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,OverflowError):
        return invalid

def snapshot(root,home,now):
    checked_dir(home,False)
    checked_dir(root/"config",False)
    raw={k:read_regular(root/"config"/(k+"-policy.yml"),MAX_YAML,(0o600,0o644)) for k in POLICIES}
    hashes={k:digest(v) for k,v in raw.items()}
    p=load_transport_policy(raw["ssh-transport"])
    e=load_execution_policy(raw["ssh-execution"])
    a=load_auth_policy(raw["ssh-authorization"])
    h=load_host_policy(raw["ssh-host-trust"])
    c=load_client_policy(raw["ssh-client-auth"])
    max_nodes,sa,ca,ct=upstream_policies(raw)
    limits=p["limits"]
    require(limits["future_connection_timeout_seconds"]<=min(ct,e["limits"]["future_connection_timeout_seconds"])
            and limits["future_total_timeout_seconds"]<=e["limits"]["future_total_timeout_seconds"])
    age=min(limits["max_report_age_minutes"],e["limits"]["max_report_age_minutes"],
            a["limits"]["max_report_age_minutes"],sa,ca)
    reg=registry_bytes(home)
    rows=[] if reg is None else load_registry(reg,max_nodes)
    parent=root/"reports"
    if os.path.lexists(parent): checked_dir(parent)
    up=execution_chain(parent,hashes,rows,reg is not None,now,age)
    auth_raw,auth=auth_ledger_read(ledger_path(home))
    host_raw,host=host_ledger_read(private_parent(home))
    client_raw,client=client_ledger_read(private_parent(home))
    require(len(auth)<=a["limits"]["max_records"] and len(host)<=h["limits"]["max_records"] and
            len(client)<=c["limits"]["max_records"])
    auth_snap={"rows":rows,"registry":reg,"hashes":{k:hashes[k] for k in AUTH_POLICY_NAMES},
               "reports":{k:v["sha256"] for k,v in up.items() if v["status"]=="verified"}}
    status,identities,standard=ssh_inventory(home,rows)
    host_snap={"rows":rows,"policy_sha256":hashes["ssh-host-trust"],"remote_policy_sha256":hashes["remote-node"]}
    client_snap=host_snap|{"policy_sha256":hashes["ssh-client-auth"],"identities":identities}
    states=[{k:fn(k,v,snap,policy,now) if fn is not intent_state else fn(k,v,snap,now,policy)
             for k,v in records.items()} for fn,records,snap,policy in
            ((intent_state,auth,auth_snap,a),(host_state,host,host_snap,h),(client_state,client,client_snap,c))]
    extra={}
    for key,module,base,mode,old,st in (
        ("ssh_authorization","ssh-authorization","authorization","local_intent_only",auth_raw,states[0]),
        ("ssh_host_trust","ssh-host-trust","trust","offline_fingerprint_only",host_raw,states[1]),
        ("ssh_client_auth","ssh-client-auth","auth","offline_identity_metadata_only",client_raw,states[2])):
        extra[key]=extra_report(parent,module,base,mode,hashes,rows,reg is not None,old,st,now,age,up)
    return {"policy":p,"hashes":hashes,"registry":reg,"rows":rows,"upstream":up|extra,
            "ledgers":(auth_raw,host_raw,client_raw),"states":states,"ssh":(status,identities,standard)}

def assess(snap,ident,now,dry_run):
    rows=snap["rows"]
    row=next((r for r in rows if r["id"]==ident),None)
    states=snap["states"]
    selected={"explicit_selection":ident is not None,"registered":row is not None,
              "enabled":bool(row and row["enabled"]),"ownership_declared":bool(row and row["ownership_confirmed"]),
              "current_local_intent":states[0].get(ident)=="current_intent",
              "current_host_pin":states[1].get(ident)=="current_pin",
              "current_client_identity_metadata":states[2].get(ident)=="metadata_current"}
    verified=sum(v["status"]=="verified" for v in snap["upstream"].values())
    blockers=["SSH_TRANSPORT_NOT_IMPLEMENTED","REMOTE_ACCESS_NOT_AUTHORIZED",
              "LIVE_HOST_IDENTITY_NOT_VERIFIED","EFFECTIVE_SSH_CONFIGURATION_NOT_VERIFIED",
              "PRIVATE_PUBLIC_CORRESPONDENCE_NOT_VERIFIED","KEY_AUTHENTICATION_NOT_VERIFIED",
              "ENDPOINT_BINDING_NOT_VERIFIED"]
    if snap["registry"] is None: blockers.append("PRIVATE_NODE_REGISTRY_NOT_CONFIGURED")
    if not any(r["enabled"] and r["ownership_confirmed"] for r in rows): blockers.append("NO_ENABLED_OWNERSHIP_DECLARED_NODES")
    if verified!=7: blockers.append("UPSTREAM_REPORT_CHAIN_NOT_VERIFIED")
    if ident is None: blockers.append("NO_EXPLICIT_NODE_SELECTION")
    else:
        for field in selected:
            if not selected[field]: blockers.append("SELECTED_NODE_"+field.upper()+"_NOT_SATISFIED")
    return {"metadata":{"project":"AKWI","version":"0.3.0","module":MODULE,"schema_version":1,
                "mode":"offline_transport_preflight","classification":"private-host-specific",
                "generated_at":now.isoformat(),"action":"dry_run" if dry_run else "check",
                **dict.fromkeys((*AUTH_DENY,"transport_invoked","ssh_invoked","ssh_connection_attempted",
                "network_probes_attempted","socket_connection_attempted","dns_lookup_attempted",
                "remote_commands_attempted","key_contents_read","agent_contacted","registry_modified",
                "ledger_modified","known_hosts_modified","configuration_changes_attempted",
                "service_changes_attempted","firewall_changes_attempted","publication_approved"),False)},
            "policy_sha256":snap["hashes"]["ssh-transport"],
            "upstream_policy_sha256":{k:v for k,v in snap["hashes"].items() if k!="ssh-transport"},
            "summary":{"status":"blocked","verified_input_reports":verified,
               "expected_input_reports":7,"registry_present":snap["registry"] is not None,
               "registered_definitions":len(rows),"enabled_definitions":sum(r["enabled"] for r in rows),
               "current_intents":list(states[0].values()).count("current_intent"),
               "current_pins":list(states[1].values()).count("current_pin"),
               "metadata_current_associations":list(states[2].values()).count("metadata_current"),
               "authorized_nodes":0,"verified_remote_nodes":0,"connection_attempts":0,
               "transport_available":False,"live_host_identity_verified":False,
               "authentication_verified":False,"endpoint_binding_verified":False,
               "effective_configuration_verified":False,"blocker_count":len(blockers)},
            "selected_node":selected,"upstream":snap["upstream"],
            "future_specification":{"operation_id":"verify-session","remote_command":"true",
                  **snap["policy"]["limits"],"limits_enforced":False},
            "blockers":blockers,
            "findings":["LOCAL_INTENTS_PINS_AND_IDENTITY_METADATA_ARE_NOT_REMOTE_ACCESS_GRANTS",
                "UPSTREAM_CHECKSUMS_PROVE_LOCAL_INTEGRITY_NOT_AUTHENTICITY",
                "AGGREGATE_REPORT_COUNTS_DO_NOT_BIND_INDIVIDUAL_LEDGER_BYTES",
                "CURRENT_LEDGER_STATES_RECOMPUTED_LOCALLY_WITHOUT_READING_KEYS",
                "NO_TRANSPORT_OR_TIMEOUT_ENFORCEMENT_IN_THIS_RELEASE",
                "SNAPSHOT_IS_POINT_IN_TIME_NOT_A_TRANSACTION_OR_APPEND_ONLY_AUDIT"]}

def parse_args(argv):
    class QuietParser(argparse.ArgumentParser):
        def error(self,message): raise ValueError("invalid arguments")
    p=QuietParser(allow_abbrev=False)
    m=p.add_mutually_exclusive_group()
    m.add_argument("--check",action="store_true")
    m.add_argument("--dry-run",action="store_true")
    p.add_argument("--node")
    p.add_argument("--strict",action="store_true")
    a=p.parse_args(argv)
    if a.node is not None: node_id(a.node)
    return a

def lock_directory(parent):
    fd=os.open(parent/".ssh-transport-preflight.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0o600)
    try:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and info.st_nlink==1 and
                stat.S_IMODE(info.st_mode)==0o600 and stamp(info)==stamp((parent/".ssh-transport-preflight.lock").lstat()))
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise

def run(root,home,args,now=None):
    now=now or datetime.datetime.now(UTC)
    lock=None
    try:
        if args.dry_run:
            parent=root/"reports"
            private_dir(parent)
            lock=lock_directory(parent)
        snap=snapshot(root,home,now)
        data=assess(snap,args.node,now,args.dry_run)
        require(snapshot(root,home,now)==snap,"inputs changed")
        if args.dry_run: publish(parent,data)
        print(json.dumps(data,indent=2))
        return 2 if args.strict else 0
    finally:
        if lock is not None: os.close(lock)

def main():
    require(os.geteuid()!=0)
    home=Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve(strict=True)
    return run(Path(sys.argv[1]),home,parse_args(sys.argv[2:]))

if __name__=="__main__":
    try:
        sys.exit(main())
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,OverflowError,RuntimeError,YAML_ERROR) as exc:
        print("[ERROR] SSH transport preflight failed: "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
PYTHON
