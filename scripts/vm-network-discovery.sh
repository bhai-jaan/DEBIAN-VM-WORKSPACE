#!/usr/bin/env bash
# AKWI v0.3.0 - inspect host network metadata for future VM NAT planning.
set -Eeuo pipefail
umask 077

if [[ $# -eq 1 && ( $1 == --help || $1 == -h ) ]]; then
    cat <<'HELP'
Usage: scripts/vm-network-discovery.sh [--dry-run] [--subnet CIDR] [--strict]
  Default and --dry-run: collect read-only network metadata and private reports.
  --subnet CIDR   Proposed RFC1918 IPv4 /24; default 192.168.150.0/24.
  --strict        Exit 2 for conflicts, incomplete collection or review.
  --help          Display this help.
Reads interfaces, addresses, all visible IPv4/IPv6 routing tables and rules.
Docker/VPN hints are inferred from host metadata only; no daemon is contacted.
No network probes, firewall commands, bridge creation or service changes.
Reports: reports/discovery/vm-network/{vm-network.json,vm-network.txt,SHA256SUMS}
Exit 1: invalid arguments, operational error or report publication failure.
HELP
    exit 0
fi

for tool in python3 timeout; do
    command -v "$tool" >/dev/null || {
        printf '[ERROR] Missing required tool: %s\n' "$tool" >&2
        exit 1
    }
done
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
timeout --kill-after=5s 150s python3 -I - "$ROOT" "$@" <<'PYTHON'
import argparse
import ctypes
import datetime
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import stat
import subprocess
import sys
import tempfile
import time

MODULE = "vm-network"
NAMES = {"vm-network.json", "vm-network.txt", "SHA256SUMS"}
DEFAULT_SUBNET = "192.168.150.0/24"
PROPOSED_BRIDGE = "akwi-vm0"
MAX_OUTPUT = 4 * 1024 * 1024
MAX_ROWS = 20000
COMMAND_TIMEOUT = 8
PRIVATE_RANGES = tuple(ipaddress.ip_network(value) for value in
                       ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
QUERIES = {
    "links": ("-j", "-d", "link", "show"),
    "addresses": ("-j", "address", "show"),
    "ipv4_routes": ("-j", "-4", "route", "show", "table", "all"),
    "ipv6_routes": ("-j", "-6", "route", "show", "table", "all"),
    "ipv4_rules": ("-j", "-4", "rule", "show"),
    "ipv6_rules": ("-j", "-6", "rule", "show"),
}
VPN_KINDS = {"wireguard", "tun", "tap", "gre", "gretap", "ipip", "sit",
             "ip6tnl", "vti", "vti6", "xfrm", "erspan", "ip6gre"}
RULE_COMMON = {"priority", "src", "dst", "table", "protocol"}


def require(condition):
    if not condition:
        raise ValueError("invalid network metadata")


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def reject_constant(_value):
    raise ValueError("nonfinite JSON")


def parse_rows(raw):
    rows = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                      parse_constant=reject_constant)
    require(type(rows) is list and len(rows) <= MAX_ROWS)
    require(all(type(row) is dict for row in rows))
    return rows


def subnet_arg(value):
    try:
        network = ipaddress.ip_network(value, strict=True)
        require(network.version == 4 and network.prefixlen == 24 and
                any(network.subnet_of(parent) for parent in PRIVATE_RANGES))
        return network
    except ValueError as error:
        raise argparse.ArgumentTypeError(
            "subnet must be a canonical RFC1918 IPv4 /24") from error


def arguments(argv):
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False,
                                     usage="vm-network-discovery.sh [--dry-run] [--subnet CIDR] [--strict]")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--subnet", type=subnet_arg, default=DEFAULT_SUBNET)
    return parser.parse_args(argv)


def token(value):
    # Do not emit arbitrary attributes, descriptions, credentials or control characters.
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:@+-]{1,128}", value))
    return value


def integer(value, minimum=0, maximum=2**32 - 1):
    require(type(value) is int and minimum <= value <= maximum)
    return value


def network_value(value, version):
    require(type(value) is str and len(value) <= 128 and "%" not in value)
    network = ipaddress.ip_network(value, strict=False)
    require(network.version == version)
    return str(network)


def address_value(value, version):
    require(type(value) is str and len(value) <= 128 and "%" not in value)
    address = ipaddress.ip_address(value)
    require(address.version == version)
    return str(address)


def canonical(rows):
    return sorted(rows, key=lambda row: json.dumps(row, sort_keys=True))


def normalize_links(rows):
    result = []
    indices, names = set(), set()
    for row in rows:
        index = integer(row["ifindex"], 1)
        name = token(row["ifname"])
        require(index not in indices and name not in names)
        indices.add(index)
        names.add(name)
        info = row.get("linkinfo", {})
        require(type(info) is dict)
        kind = token(info.get("info_kind", row.get("link_type", "unknown")))
        flags = row.get("flags", [])
        require(type(flags) is list and all(type(flag) is str for flag in flags))
        master = row.get("master")
        if master is not None:
            master = token(master) if type(master) is str else integer(master, 1)
        docker_hint = (name == "docker0" or name.startswith("docker_gwbridge") or
                       re.fullmatch(r"br-[0-9a-f]{12}", name) is not None)
        vpn_hint = (kind in VPN_KINDS or
                    re.match(r"^(tun|tap|wg|tailscale|zt|ppp|vpn)", name, re.I) is not None)
        result.append({"index": index, "name": name, "kind": kind,
                       "administratively_up": "UP" in flags,
                       "master": master, "bridge": kind == "bridge",
                       "docker_name_hint": docker_hint, "vpn_hint": vpn_hint})
    require(bool(result))
    return canonical(result)


def normalize_addresses(rows):
    result = []
    require(bool(rows))
    interfaces = set()
    for row in rows:
        index = integer(row["ifindex"], 1)
        name = token(row["ifname"])
        require((index, name) not in interfaces)
        interfaces.add((index, name))
        items = row["addr_info"]
        require(type(items) is list)
        if not items:
            result.append({"index": index, "interface": name, "version": None,
                           "address": None, "network": None, "peer_network": None})
        for item in items:
            require(type(item) is dict)
            family = item.get("family")
            require(family in ("inet", "inet6"))
            version = 4 if family == "inet" else 6
            prefix = integer(item["prefixlen"], 0, 32 if version == 4 else 128)
            local = address_value(item["local"], version)
            peer = item.get("peer")
            # Point-to-point peers can be represented with a prefix in ip JSON.
            peer_net = None if peer is None else network_value(
                peer if "/" in peer else f"{peer}/{prefix}", version)
            result.append({"index": index, "interface": name, "version": version,
                           "address": local, "network": network_value(f"{local}/{prefix}", version),
                           "peer_network": peer_net})
            require(len(result) <= MAX_ROWS)
    return canonical(result)


def table_value(value):
    return integer(value) if type(value) is int else token(value)


def normalize_routes(rows, version):
    result = []
    for row in rows:
        # iproute2 omits the destination for some default routes.
        dst = row.get("dst", "default")
        destination = network_value("0.0.0.0/0" if version == 4 else "::/0", version) if dst == "default" else network_value(dst, version)
        table = table_value(row.get("table", "main"))
        kind = token(row.get("type", "unicast"))
        dev = row.get("dev")
        interfaces = [] if dev is None else [token(dev)]
        nexthops = row.get("nexthops", [])
        require(type(nexthops) is list)
        for hop in nexthops:
            require(type(hop) is dict)
            if "dev" in hop:
                interfaces.append(token(hop["dev"]))
        src = row.get("from")
        result.append({"version": version, "destination": destination,
                       "table": table, "type": kind,
                       "interfaces": sorted(set(interfaces)),
                       "source_selector": None if src in (None, "all") else network_value(src, version),
                       "unresolved_nexthop_hint": "nhid" in row})
    return canonical(result)


def normalize_rules(rows, version):
    result = []
    for row in rows:
        src, dst = row.get("src", "all"), row.get("dst", "all")
        table = row.get("table")
        priority = integer(row["priority"])
        source = None if src == "all" else network_value(src, version)
        destination = None if dst == "all" else network_value(dst, version)
        table = None if table is None else table_value(table)
        extra = sorted(set(row) - RULE_COMMON)
        standard = (source is None and destination is None and not extra and
                    (priority, table) in ((0, "local"), (0, 255),
                                          (32766, "main"), (32766, 254),
                                          (32767, "default"), (32767, 253)))
        result.append({"version": version, "priority": priority, "table": table,
                       "source_selector": source, "destination_selector": destination,
                       "additional_selectors_or_actions": bool(extra),
                       "standard_rule_hint": standard})
    return canonical(result)


def read_command(executable, args):
    # Use only fixed read-only ip argv; bounded output and runtime, no shell.
    deadline = time.monotonic() + COMMAND_TIMEOUT
    with subprocess.Popen([executable, *args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={**os.environ, "LC_ALL": "C"}) as process:
        try:
            chunks = bytearray()
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        return "timeout", None
                    chunk = os.read(process.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    chunks.extend(chunk)
                    if len(chunks) > MAX_OUTPUT:
                        return "output_limit", None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return "timeout", None
            if process.wait(timeout=remaining) != 0:
                return "failed", None
            return "ok", bytes(chunks)
        except subprocess.TimeoutExpired:
            return "timeout", None
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def observe(executable):
    status, inventory = {}, {}
    for name, argv in QUERIES.items():
        if executable is None:
            status[name], inventory[name] = "unavailable", None
            continue
        try:
            state, raw = read_command(executable, argv)
            status[name], inventory[name] = state, None
            if state != "ok":
                continue
            rows = parse_rows(raw)
            if name == "links":
                inventory[name] = normalize_links(rows)
            elif name == "addresses":
                inventory[name] = normalize_addresses(rows)
            elif name.endswith("_routes"):
                inventory[name] = normalize_routes(rows, 4 if name.startswith("ipv4") else 6)
            else:
                inventory[name] = normalize_rules(rows, 4 if name.startswith("ipv4") else 6)
        except (ValueError, TypeError, KeyError, AttributeError, UnicodeError, RecursionError):
            status[name], inventory[name] = "invalid_metadata", None
        except OSError:
            status[name], inventory[name] = "failed", None
    return status, inventory


def forwarding(filename):
    # Fixed procfs metadata only; never use sysctl -w or change forwarding.
    try:
        with open(filename, encoding="ascii") as stream:
            value = stream.read(16).strip()
        return {"0": False, "1": True}.get(value)
    except (OSError, UnicodeError):
        return None


def overlap_records(inventory, proposal):
    matches = []
    for row in inventory.get("addresses") or []:
        if row["version"] != 4:
            continue
        for key in ("network", "peer_network"):
            value = row[key]
            if value is not None and proposal.overlaps(ipaddress.ip_network(value)):
                matches.append({"source": "interface_" + key, "network": value,
                                "interface": row["interface"]})
    for row in inventory.get("ipv4_routes") or []:
        network = ipaddress.ip_network(row["destination"])
        # Ordinary default routes necessarily overlap every subnet. Other routes,
        # including split defaults and reject routes, conservatively block.
        if network.prefixlen and proposal.overlaps(network):
            matches.append({"source": "route", "network": str(network),
                            "table": row["table"], "type": row["type"],
                            "interfaces": row["interfaces"]})
    for row in inventory.get("ipv4_rules") or []:
        for key in ("source_selector", "destination_selector"):
            value = row[key]
            if value is not None:
                network = ipaddress.ip_network(value)
                if network.prefixlen and proposal.overlaps(network):
                    matches.append({"source": "policy_" + key, "network": value,
                                    "priority": row["priority"], "table": row["table"]})
    return canonical(matches)


def assemble(proposal, first, second, forward, tools):
    first_status, first_inventory = first
    second_status, inventory = second
    blockers, findings = [], []
    complete = all(first_status[key] == second_status[key] == "ok" for key in QUERIES)
    stable = complete and first_inventory == inventory
    if not complete:
        blockers.append("NETWORK_INVENTORY_INCOMPLETE")
    elif not stable:
        blockers.append("NETWORK_METADATA_CHANGED")
    links = inventory["links"] or []
    addresses = inventory["addresses"] or []
    if inventory["links"] is not None and inventory["addresses"] is not None:
        observed = {(row["index"], row["name"]) for row in links}
        if {(row["index"], row["interface"]) for row in addresses} != observed:
            blockers.append("INTERFACE_ADDRESS_MISMATCH")
            complete = False
    conflicts = overlap_records(inventory, proposal)
    if conflicts:
        blockers.append("PROPOSED_SUBNET_OVERLAP")
    if any(row["name"] == PROPOSED_BRIDGE for row in links):
        blockers.append("PROPOSED_BRIDGE_NAME_IN_USE")
    docker = [row["name"] for row in links if row["docker_name_hint"]]
    vpn = [row["name"] for row in links if row["vpn_hint"]]
    custom = [row for key in ("ipv4_rules", "ipv6_rules") for row in inventory[key] or []
              if not row["standard_rule_hint"]]
    if vpn:
        findings.append("VPN_OR_TUNNEL_HINTS_PRESENT")
    if custom:
        findings.append("NONSTANDARD_POLICY_RULES_PRESENT")
    if any(row["unresolved_nexthop_hint"] for key in ("ipv4_routes", "ipv6_routes")
           for row in inventory[key] or []):
        findings.append("NEXTHOP_OBJECT_REVIEW_REQUIRED")
    if forward["ipv4"] is not True:
        findings.append("IPV4_FORWARDING_NOT_CONFIRMED")
    # Deliberately remain review-only. Current namespace views cannot prove
    # disconnected Docker networks, future VPN routes or firewall/NAT safety.
    findings.extend(["DOCKER_DAEMON_INVENTORY_NOT_VERIFIED",
                     "OTHER_NAMESPACES_AND_REMOTE_ROUTES_NOT_VERIFIED",
                     "FIREWALL_NAT_POLICY_NOT_VERIFIED",
                     "LIBVIRT_NETWORK_INVENTORY_NOT_VERIFIED"])
    status = "blocked" if blockers else "review_required"
    return {
        "metadata": {"project": "AKWI", "version": "0.3.0", "module": "vm-network-discovery",
                     "schema_version": 1, "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                     "classification": "private-host-specific", "mode": "metadata_only",
                     "provisioning_authorized": False, "network_changes_attempted": False,
                     "firewall_changes_attempted": False, "docker_invoked": False,
                     "libvirt_invoked": False, "network_probes_attempted": False,
                     "publication_approved": False},
        "summary": {"status": status, "partial_collection": not complete or not stable,
                    "blocker_count": len(blockers), "review_count": len(findings),
                    "interfaces": None if inventory["links"] is None else len(links),
                    "address_records": None if inventory["addresses"] is None else sum(
                        row["version"] is not None for row in addresses),
                    "ipv4_routes": None if inventory["ipv4_routes"] is None else len(inventory["ipv4_routes"]),
                    "ipv6_routes": None if inventory["ipv6_routes"] is None else len(inventory["ipv6_routes"]),
                    "docker_interface_hints": None if inventory["links"] is None else len(docker),
                    "vpn_interface_hints": None if inventory["links"] is None else len(vpn),
                    "overlap_records": len(conflicts)},
        "collection_status": {"first_pass": first_status, "second_pass": second_status,
                              "normalized_metadata_stable": stable},
        "inventory": inventory, "docker_interface_hints": docker, "vpn_interface_hints": vpn,
        "forwarding_observed": forward, "tool_availability": tools,
        "proposal": {"mode": "nat_candidate", "subnet": str(proposal), "bridge_name": PROPOSED_BRIDGE,
                     "gateway": str(proposal.network_address + 1),
                     "dhcp_start": str(proposal.network_address + 100),
                     "dhcp_end": str(proposal.network_address + 199),
                     "observed_overlap_free": None if not complete or not stable else not conflicts,
                     "network_created": False, "isolation_verified": False,
                     "docker_inventory_verified": False, "firewall_verified": False},
        "overlaps": conflicts, "blockers": blockers, "findings": findings,
        "limitations": [
            "Only the calling process network namespace and visible route/rule tables are observed.",
            "Address rows with null version identify interfaces without observed IP addresses.",
            "Docker and VPN interface names are hints, not authoritative network inventories.",
            "Disconnected Docker/Libvirt networks, other namespaces, remote and future VPN routes are not checked.",
            "Default /0 routes are not considered subnet occupation; non-default broad routes are conservative conflicts.",
            "Policy rule selectors beyond source/destination are not evaluated; routing and NAT behavior are not simulated.",
            "Two identical normalized observations are not an atomic snapshot; network state may change afterwards.",
            "No MAC addresses, route gateways, raw command output, DNS configuration or firewall rules are exported.",
            "Host IPs and subnet metadata are private. No network is approved for provisioning."
        ],
    }


def identity(info):
    return info.st_dev, info.st_ino

def private_dir(directory):
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        pass
    info = directory.lstat()
    if (directory.resolve() != directory or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("unsafe report directory")


def safe_existing(directory):
    private_dir(directory)
    if {entry.name for entry in directory.iterdir()} != NAMES:
        raise ValueError("unexpected existing report entries")
    for name in NAMES:
        info = (directory / name).lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError("unsafe existing report file")


def exchange(left, right):
    # Linux atomic directory exchange: never expose a mixed report generation.
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.renameat2
    call.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    call.restype = ctypes.c_int
    if call(-100, os.fsencode(left), -100, os.fsencode(right), 2) != 0:
        raise OSError(ctypes.get_errno(), "atomic report exchange failed")


def publish(parent, data):
    target = parent / MODULE
    previous = os.path.lexists(target)
    if previous:
        safe_existing(target)
    stage = Path(tempfile.mkdtemp(prefix=".vm-network-", dir=parent))
    try:
        raw = (json.dumps(data, indent=2, allow_nan=False) + "\n").encode()
        files = {"vm-network.json": raw,
                 "vm-network.txt": b"AKWI - VM NETWORK DISCOVERY\n\n" + raw}
        manifest = "".join(hashlib.sha256(value).hexdigest() + "  " + name + "\n"
                           for name, value in files.items()).encode()
        files["SHA256SUMS"] = manifest
        for name, value in files.items():
            with (stage / name).open("xb") as stream:
                stream.write(value)
                stream.flush()
                os.fsync(stream.fileno())
            (stage / name).chmod(0o600)
            if (stage / name).read_bytes() != value:
                raise ValueError("report verification failed")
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
    args = arguments(sys.argv[2:])
    root = Path(sys.argv[1])
    if (os.geteuid() == 0 or not (root / "ansible.cfg").is_file()
            or not (root / ".git").exists() or root.resolve() != root):
        raise ValueError("run from an AKWI checkout as its normal owner")
    reports = root / "reports"
    private_dir(reports)
    parent = reports / "discovery"
    private_dir(parent)
    lock = parent / ".vm-network.lock"
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or identity(info) != identity(lock.lstat())):
            raise ValueError("unsafe report lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        executable = shutil.which("ip")
        first = observe(executable)
        second = observe(executable)
        forward = {"ipv4": forwarding("/proc/sys/net/ipv4/ip_forward"),
                   "ipv6": forwarding("/proc/sys/net/ipv6/conf/all/forwarding")}
        tools = {name: shutil.which(name) is not None for name in
                 ("ip", "bridge", "docker", "virsh", "nft", "iptables")}
        data = assemble(args.subnet, first, second, forward, tools)
        target = publish(parent, data)
    finally:
        os.close(fd)
    print("Private VM network report:", target)
    for key in ("summary", "collection_status", "proposal", "blockers", "findings"):
        print(json.dumps(data[key], indent=2))
    print("[OK] Metadata reports saved; no network or application changes requested.")
    return 2 if args.strict else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, AttributeError) as error:
        print("[ERROR] VM network discovery or publication failed:",
              type(error).__name__, file=sys.stderr)
        sys.exit(1)
PYTHON
