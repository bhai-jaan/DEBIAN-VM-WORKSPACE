#!/usr/bin/env bash
# AKWI v0.3.0 — local SSH security metadata preflight.
set -Eeuo pipefail
umask 077
if [[ $# -eq 1 && ( $1 == --help || $1 == -h ) ]]; then
    cat <<'HELP'
Usage: scripts/ssh-security-preflight.sh [--dry-run] [--strict]
  Default/--dry-run: read local metadata and publish private report.
  --strict: exit 2 when blocked or review remains.
  --help: show help.
Policy: config/ssh-security-policy.yml (Python 3, PyYAML required).
Inputs: remote-node policy and existing verified remote-node discovery report.
Reports: reports/ssh-security-preflight/{preflight.json,preflight.txt,SHA256SUMS}
No SSH/sshd invocation, probes, credential reads, configuration or service changes.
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
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import shutil
import stat
import sys
import tempfile

try:
    import yaml
except ImportError:
    yaml = None

MODULE = "ssh-security-preflight"
NAMES = {"preflight.json", "preflight.txt", "SHA256SUMS"}
MAX_REPORT = 4 * 1024 * 1024
CLIENT = {"strict_host_key_checking": "yes", "pubkey_authentication": "yes",
          "password_authentication": "no", "keyboard_interactive_authentication": "no",
          "forward_agent": "no"}
SERVER = {"permit_root_login": "no", "pubkey_authentication": "yes",
          "password_authentication": "no", "keyboard_interactive_authentication": "no",
          "permit_empty_passwords": "no", "allow_agent_forwarding": "no"}
IDENTITIES = ("id_ed25519", "id_ecdsa", "id_rsa", "id_ed25519_sk", "id_ecdsa_sk", "id_dsa")
HOST_KEYS = ("ssh_host_ed25519_key", "ssh_host_ecdsa_key", "ssh_host_rsa_key", "ssh_host_dsa_key")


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


def load_policy(raw):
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


def load_remote_policy(raw, policy):
    data = yaml_document(raw)
    require(data.get("policy_id") == "akwi-remote-nodes" and data.get("mode") == "metadata_only")
    require(type(data.get("schema_version")) is int and data["schema_version"] == 1)
    for key in ("remote_access_authorized", "network_probes_authorized"):
        require(data.get(key) is False)
    for key in ("require_private_ipv4", "require_host_key_verification", "require_nonroot_account"):
        require(data.get(key) is True)
    require(type(data.get("limits")) is dict and
            integer(data["limits"]["local_ssh_port"], 1, 65535) == policy["limits"]["local_ssh_port"],
            "SSH port policy mismatch")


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


def inspect_metadata(path, owner, modes):
    # Metadata only. This function never opens any key or known_hosts file.
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or path.resolve() != path or
                info.st_uid != owner or info.st_nlink != 1 or
                stat.S_IMODE(info.st_mode) not in modes):
            return "unsafe"
        return "present" if info.st_size > 0 else "empty"
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unavailable"


def aggregate_metadata(folder, names, owner, modes):
    result = dict.fromkeys(("present", "missing", "empty", "unsafe", "unavailable"), 0)
    for name in names:
        result[inspect_metadata(folder / name, owner, modes)] += 1
    return result


def config_observations(raw, expected):
    # Intentionally NOT an OpenSSH parser. Never evaluate Include/Host/Match.
    # Count literal declarations, including scoped ones, without exporting values.
    aliases = {key.replace("_", ""): key for key in expected}
    if "keyboard_interactive_authentication" in expected:
        aliases["kbdinteractiveauthentication"] = "keyboard_interactive_authentication"
        aliases["challengeresponseauthentication"] = "keyboard_interactive_authentication"
    controls = {key: {"matching": 0, "different": 0, "scoped": 0} for key in expected}
    counts = {"include_directives": 0, "host_sections": 0, "match_sections": 0,
              "execution_directive_hints": 0, "unparsed_lines": 0}
    scoped = False
    for line in raw.decode("utf-8").splitlines():
        if len(line) > 8192:
            counts["unparsed_lines"] += 1
            continue
        try:
            parts = shlex.split(line, comments=True, posix=True)
        except ValueError:
            counts["unparsed_lines"] += 1
            continue
        if not parts:
            continue
        first = parts.pop(0)
        if "=" in first:
            key, val = first.split("=", 1)
            if val:
                parts.insert(0, val)
        else:
            key = first
            if parts and parts[0] == "=":
                parts.pop(0)
            elif parts and parts[0].startswith("="):
                parts[0] = parts[0][1:]
        key = key.lower()
        if key == "include":
            counts["include_directives"] += 1
        if key in ("host", "match"):
            counts["host_sections" if key == "host" else "match_sections"] += 1
            scoped = True
        if key in ("proxycommand", "localcommand", "knownhostscommand", "authorizedkeyscommand",
                   "authorizedprincipalscommand", "forcecommand") or (
                       key == "match" and any(part.lower() == "exec" for part in parts)):
            counts["execution_directive_hints"] += 1
        if key in aliases:
            label = aliases[key]
            if len(parts) != 1 or not parts[0]:
                counts["unparsed_lines"] += 1
                continue
            if scoped:
                controls[label]["scoped"] += 1
            controls[label]["matching" if parts[0].lower() == expected[label] else "different"] += 1
    return {"controls": controls, **counts, "effective_configuration_verified": False}


def inspect_config(path, owner, modes, limit, expected):
    try:
        raw = read_regular(path, limit, owner, modes)
        return {"status": "observed", **config_observations(raw, expected)}
    except FileNotFoundError:
        return {"status": "missing", "effective_configuration_verified": False}
    except (OSError, ValueError):
        return {"status": "unavailable_or_unsafe", "effective_configuration_verified": False}


def listener_count(raw, port):
    rows = raw.splitlines()
    require(rows and "local_address" in rows[0] and "st" in rows[0])
    count = 0
    for line in rows[1:]:
        fields = line.split()
        require(len(fields) >= 4)
        match = re.fullmatch(r"(?:[0-9A-Fa-f]{8}|[0-9A-Fa-f]{32}):([0-9A-Fa-f]{4})", fields[1])
        require(match and re.fullmatch(r"[0-9A-Fa-f]{2}", fields[3]))
        if fields[3].upper() == "0A" and int(match.group(1), 16) == port:
            count += 1
    return count


def read_proc(path):
    with open(path, encoding="ascii") as stream:
        text = stream.read(MAX_REPORT + 1)
    require(len(text) <= MAX_REPORT)
    return text


def collect_local(home, policy, system=Path("/etc/ssh")):
    uid = os.geteuid()
    limit = policy["limits"]["max_config_bytes"]
    tools = {key: shutil.which(key) is not None for key in ("ssh", "sshd", "ssh-keygen", "ansible")}
    folder = home / ".ssh"
    user_status = "safe"
    try:
        checked_dir(folder)
    except FileNotFoundError:
        user_status = "missing"
    except (OSError, ValueError):
        user_status = "unsafe_or_unavailable"
    configs = {}
    keys = {"ssh_directory_status": user_status, "identity_candidates": None,
            "public_key_candidates": None, "known_hosts": None, "authorized_keys": None,
            "system_host_key_candidates": None}
    if user_status == "safe":
        configs["user_client"] = inspect_config(folder / "config", uid, (0o600, 0o644), limit, CLIENT)
        keys["identity_candidates"] = aggregate_metadata(folder, IDENTITIES, uid, (0o400, 0o600))
        keys["public_key_candidates"] = aggregate_metadata(folder, tuple(x + ".pub" for x in IDENTITIES),
                                                           uid, (0o600, 0o644))
        keys["known_hosts"] = inspect_metadata(folder / "known_hosts", uid, (0o600, 0o644))
        keys["authorized_keys"] = inspect_metadata(folder / "authorized_keys", uid, (0o600, 0o644))
    else:
        configs["user_client"] = {"status": user_status, "effective_configuration_verified": False}
    # Only standard top-level files; do not follow includes or inspect secret contents.
    try:
        checked_dir(system, False, owner=0)
        configs["system_client"] = inspect_config(system / "ssh_config", 0, (0o600, 0o644), limit, CLIENT)
        configs["system_server"] = inspect_config(system / "sshd_config", 0, (0o600, 0o644), limit, SERVER)
        keys["system_host_key_candidates"] = aggregate_metadata(system, HOST_KEYS, 0, (0o400, 0o600))
    except (OSError, ValueError):
        for name in ("system_client", "system_server"):
            configs[name] = {"status": "unavailable_or_unsafe", "effective_configuration_verified": False}
    listeners = {}
    for version, filename in (("ipv4", "/proc/net/tcp"), ("ipv6", "/proc/net/tcp6")):
        try:
            listeners[version] = listener_count(read_proc(filename), policy["limits"]["local_ssh_port"])
        except (OSError, ValueError):
            listeners[version] = None
    return {"tool_availability": tools, "configurations": configs, "key_metadata": keys,
            "listener_counts": listeners, "local_ssh_port_hint": policy["limits"]["local_ssh_port"]}


def parse_manifest(raw):
    lines = raw.decode("ascii").splitlines()
    result = {}
    for line in lines:
        match = re.fullmatch(r"([0-9a-f]{64})  (remote-node\.(?:json|txt))", line)
        require(match and match[2] not in result, "unsafe manifest")
        result[match[2]] = match[1]
    require(set(result) == {"remote-node.json", "remote-node.txt"})
    return result


def verify_discovery(folder, remote_hash, age_minutes, now):
    checked_dir(folder)
    uid = os.geteuid()
    manifest = read_regular(folder / "SHA256SUMS", 4096, uid, (0o600,))
    expected = parse_manifest(manifest)
    raw = {}
    for name, checksum in expected.items():
        raw[name] = read_regular(folder / name, MAX_REPORT, uid, (0o600,))
        require(digest(raw[name]) == checksum, "discovery checksum mismatch")
    require(read_regular(folder / "SHA256SUMS", 4096, uid, (0o600,)) == manifest)
    data = json.loads(raw["remote-node.json"].decode(), object_pairs_hook=unique)
    metadata = data["metadata"]
    require(metadata["module"] == "remote-node-discovery" and metadata["mode"] == "metadata_only"
            and type(metadata["schema_version"]) is int and metadata["schema_version"] == 1)
    for key in ("remote_access_authorized", "network_probes_attempted", "ssh_connection_attempted",
                "remote_commands_attempted", "service_changes_attempted", "network_changes_attempted",
                "registry_modified", "publication_approved"):
        require(metadata.get(key) is False)
    require(data["policy_sha256"] == remote_hash, "remote policy binding mismatch")
    timestamp = datetime.datetime.fromisoformat(metadata["generated_at"])
    require(timestamp.tzinfo is not None)
    age = (now - timestamp).total_seconds() / 60
    require(-5 <= age <= age_minutes, "stale or future discovery")
    summary = data["summary"]
    for key in ("registered_definitions", "enabled_definitions", "verified_remote_nodes"):
        integer(summary[key], 0, 64)
    require(summary["enabled_definitions"] <= summary["registered_definitions"]
            and summary["verified_remote_nodes"] == 0 and type(data["registry_present"]) is bool)
    require(data["registry_present"] or summary["registered_definitions"] == 0)
    require(summary["partial_collection"] is False)
    require(summary["status"] in ("blocked", "review_required"))
    return {"status": "verified", "discovery_readiness": summary["status"],
            "sha256": expected["remote-node.json"],
            "registry_present": data["registry_present"],
            **{key: summary[key] for key in ("registered_definitions", "enabled_definitions",
                                            "verified_remote_nodes")}}


def assess(local, upstream):
    blockers = []
    findings = ["EFFECTIVE_SSH_CONFIGURATION_NOT_EVALUATED",
                "CONFIG_INCLUDES_AND_CONDITIONAL_SECTIONS_NOT_RESOLVED",
                "KEY_CONTENTS_AND_CRYPTOGRAPHIC_VALIDITY_NOT_VERIFIED",
                "REMOTE_HOST_KEYS_AND_AUTHENTICATION_NOT_VERIFIED",
                "LISTENER_IDENTITY_AND_FIREWALL_NOT_VERIFIED",
                "REMOTE_ACCOUNT_AND_PROJECT_PERMISSIONS_NOT_VERIFIED"]
    if upstream["status"] != "verified":
        blockers.append("REMOTE_DISCOVERY_MISSING_OR_UNVERIFIED")
    else:
        if not upstream["enabled_definitions"]:
            blockers.append("NO_ENABLED_REMOTE_NODES")
        if upstream.get("discovery_readiness") == "blocked":
            blockers.append("REMOTE_DISCOVERY_REPORT_BLOCKED")
    if not local["tool_availability"]["ssh"]:
        blockers.append("SSH_CLIENT_NOT_OBSERVED")
    if not local["tool_availability"]["sshd"]:
        findings.append("SSH_SERVER_EXECUTABLE_NOT_OBSERVED")
    keys = local["key_metadata"]
    if keys["ssh_directory_status"] == "unsafe_or_unavailable":
        blockers.append("SSH_DIRECTORY_UNSAFE_OR_UNAVAILABLE")
    identities = keys["identity_candidates"]
    if identities is None or not identities["present"]:
        findings.append("NO_STANDARD_PRIVATE_KEY_CANDIDATE_OBSERVED")
    if identities and (identities["unsafe"] or identities["unavailable"]):
        blockers.append("PRIVATE_KEY_CANDIDATE_METADATA_UNSAFE")
    if keys["known_hosts"] != "present":
        findings.append("KNOWN_HOSTS_METADATA_NOT_READY")
    for source, cfg in local["configurations"].items():
        if cfg["status"] == "unavailable_or_unsafe":
            findings.append(source.upper() + "_CONFIG_UNAVAILABLE_OR_UNSAFE")
        if cfg.get("unparsed_lines"):
            findings.append(source.upper() + "_CONFIG_PARSE_REVIEW")
        if any(control["different"] for control in cfg.get("controls", {}).values()):
            findings.append(source.upper() + "_LITERAL_POLICY_DIFFERENCE")
    if any(value is None for value in local["listener_counts"].values()):
        findings.append("LOCAL_LISTENER_METADATA_INCOMPLETE")
    elif not sum(local["listener_counts"].values()):
        findings.append("NO_LISTENER_AT_POLICY_PORT")
    return blockers, findings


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
    stage = Path(tempfile.mkdtemp(prefix=".ssh-preflight-", dir=parent))
    try:
        raw = (json.dumps(data, indent=2, allow_nan=False) + "\n").encode()
        files = {"preflight.json": raw, "preflight.txt": b"AKWI SSH SECURITY PREFLIGHT\n\n" + raw}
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


def run(root, home, strict=False):
    require(root.resolve() == root and (root / "ansible.cfg").is_file() and (root / ".git").exists())
    project_dir(root)
    project_dir(root / "config")
    uid = os.geteuid()
    policy_path = root / "config/ssh-security-policy.yml"
    remote_path = root / "config/remote-node-policy.yml"
    raw_policy = read_regular(policy_path, 32768, uid, (0o600, 0o644))
    policy = load_policy(raw_policy)
    raw_remote = read_regular(remote_path, 32768, uid, (0o600, 0o644))
    load_remote_policy(raw_remote, policy)
    parent = root / "reports"
    private_dir(parent)
    lock = parent / ".ssh-security-preflight.lock"
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600 and stamp(info) == stamp(lock.lstat()))
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        now = datetime.datetime.now(datetime.timezone.utc)
        try:
            checked_dir(parent / "discovery")
            upstream = verify_discovery(parent / "discovery/remote-node", digest(raw_remote),
                                        policy["limits"]["max_discovery_age_minutes"], now)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            upstream = {"status": "missing_or_unverified"}
        local = collect_local(home, policy)
        blockers, findings = assess(local, upstream)
        data = {"metadata": {"project": "AKWI", "version": "0.3.0", "module": MODULE,
                             "schema_version": 1, "generated_at": now.isoformat(),
                             "classification": "private-host-specific", "mode": "metadata_only",
                             "remote_access_authorized": False, "network_probes_attempted": False,
                             "ssh_connection_attempted": False, "ssh_invoked": False,
                             "sshd_invoked": False, "key_contents_read": False,
                             "key_generation_attempted": False, "configuration_changes_attempted": False,
                             "service_changes_attempted": False, "firewall_changes_attempted": False,
                             "publication_approved": False},
                "policy_sha256": digest(raw_policy), "remote_node_policy_sha256": digest(raw_remote),
                "summary": {"status": "blocked" if blockers else "review_required",
                            "blocker_count": len(blockers), "review_count": len(findings),
                            "verified_remote_nodes": 0, "effective_configuration_verified": False},
                "upstream": upstream, "local": local, "blockers": blockers, "findings": findings}
        require(read_regular(policy_path, 32768, uid, (0o600, 0o644)) == raw_policy
                and read_regular(remote_path, 32768, uid, (0o600, 0o644)) == raw_remote)
        target = publish(parent, data)
    finally:
        os.close(fd)
    print("Private SSH security preflight:", target)
    for key in ("summary", "upstream", "local", "blockers", "findings"):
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
        print("[ERROR] SSH security preflight failed:", type(error).__name__, file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        if yaml is not None and isinstance(error, yaml.YAMLError):
            print("[ERROR] Invalid YAML input", file=sys.stderr)
            sys.exit(1)
        raise
PYTHON
