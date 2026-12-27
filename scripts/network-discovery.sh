#!/usr/bin/env bash
# AKWI v0.3.0 — NETWORK DISCOVERY ENGINE
# Read-only host inventory; writes private reports only.
set -Eeuo pipefail
umask 077

usage() {
    cat <<'HELP'
AKWI v0.3.0 — Network discovery
Usage: bash scripts/network-discovery.sh [--privileged] [--timeout SECONDS]
  --privileged       Allow non-interactive sudo for local nft/iptables inspection.
                     Run sudo -v separately first if needed; no password collected.
  --timeout N        Per-command timeout, 1–60 seconds (default 10).
  -h, --help         Show this help.
Reports: reports/discovery/network/{network.json,network.txt,SHA256SUMS}
No installations, scans, connectivity probes or network changes.
Reports contain private infrastructure metadata; do not publish them.
HELP
}
privileged=0
timeout_seconds=10
while (($#)); do
    case "$1" in
        --privileged) privileged=1; shift ;;
        --timeout)
            if (($# < 2)) || [[ ! "$2" =~ ^([1-9]|[1-5][0-9]|60)$ ]]; then
                printf 'Invalid --timeout (use 1–60 seconds).\n' >&2; exit 2
            fi
            timeout_seconds="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
    esac
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

print_header "AKWI v0.3.0 — NETWORK DISCOVERY"
validate_project
# Do not follow symlinked report directories in an otherwise trusted project.
for path in "$AKWI_REPORT_DIR" "$AKWI_LOG_DIR" "$AKWI_BACKUP_DIR" "$AKWI_DISCOVERY_DIR"; do
    if [[ -L "$path" ]]; then log_error "Refusing symlink: $path"; exit 1; fi
done
initialize_directories
for tool in python3 jq sha256sum flock mktemp; do require_command "$tool"; done

OUTPUT_DIR="$AKWI_DISCOVERY_DIR/network"
LOCK="$AKWI_DISCOVERY_DIR/.network.lock"
if [[ -L "$OUTPUT_DIR" || -L "$LOCK" ]]; then
    log_error "Refusing symlinked network report directory or lock"; exit 1
fi
mkdir -p -- "$OUTPUT_DIR"
chmod 700 -- "$OUTPUT_DIR"
exec 9>"$LOCK"
flock -n 9 || { log_error "Another network discovery is running"; exit 1; }
TEMP_DIR="$(mktemp -d "$OUTPUT_DIR/.pending-XXXXXXXX")"
cleanup() { rm -f -- "$TEMP_DIR/network.json" "$TEMP_DIR/network.txt" "$TEMP_DIR/SHA256SUMS"; rmdir -- "$TEMP_DIR"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

print_section "01. COLLECT NETWORK INFORMATION"
python3 - "$TEMP_DIR" "$AKWI_VERSION" "$privileged" "$timeout_seconds" <<'PYTHON'
import datetime
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

out = Path(sys.argv[1])
version, privileged, timeout = sys.argv[2], sys.argv[3] == "1", int(sys.argv[4])
status = {}
# Never persist raw command output, stderr, environment, process arguments,
# NetworkManager profile contents, firewall comments or VPN peer/key data.
# Only explicitly selected fields are written.
ENV = {**os.environ, "LC_ALL": "C", "LANG": "C"}
for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
            "LIBVIRT_DEFAULT_URI", "VIRSH_DEFAULT_CONNECT_URI"):
    ENV.pop(key, None)

def run(name, args, elevate=False):
    exe = shutil.which(args[0])
    if not exe:
        status[name] = "unavailable"
        return None
    argv = [exe, *args[1:]]
    if elevate and os.geteuid() != 0:
        if not privileged:
            status[name] = "skipped: use --privileged for firewall inspection"
            return None
        sudo = shutil.which("sudo")
        if not sudo:
            status[name] = "unavailable: sudo"
            return None
        argv = [sudo, "-n", "--", *argv]
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, encoding="utf-8", errors="replace",
                           timeout=timeout, check=False, env=ENV)
    except subprocess.TimeoutExpired:
        status[name] = "timeout"
        return None
    except OSError:
        status[name] = "failed: execution error"
        return None
    if r.returncode:
        status[name] = f"failed: exit {r.returncode}"
        return None
    status[name] = "ok"
    return r.stdout

def parsed(name, args, expected=list, elevate=False):
    raw = run(name, args, elevate)
    if raw is None:
        return None
    try:
        value = json.loads(raw)
        if not isinstance(value, expected):
            raise ValueError()
        return value
    except (ValueError, TypeError):
        status[name] = "failed: unexpected JSON"
        return None

def records(value):
    return [v for v in value or [] if isinstance(v, dict)]

def name(value):
    # Restrict identifiers; reject potential credential-like literals.
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:@+-]{1,128}", value):
        return None
    if re.search(r"(?i)(password|passwd|secret|token|private.?key|api.?key|github_pat|gh[pousr]_)", value):
        return "[redacted]"
    return value

def ip(value, network=False):
    if not isinstance(value, str):
        return None
    try:
        if network:
            return str(ipaddress.ip_network(value, strict=False))
        return str(ipaddress.ip_address(value.split("%")[0]))
    except ValueError:
        return None

def integer(value):
    return value if type(value) is int and value >= 0 else None

def choose(obj, names=(), nums=(), ips=()):
    result = {}
    for k in names:
        if k in obj:
            result[k] = name(obj[k])
    for k in nums:
        if k in obj:
            result[k] = integer(obj[k])
    for k in ips:
        if k in obj:
            result[k] = ip(obj[k])
    return result

# NET-01/02: links and IP address configuration.
links = parsed("interfaces", ["ip", "-j", "-d", "link", "show"])
addresses = parsed("addresses", ["ip", "-j", "addr", "show"])
interfaces = []
for row in records(links):
    item = choose(row, ("ifname", "operstate", "link_type"), ("ifindex", "mtu"))
    info = row.get("linkinfo")
    item["kind"] = name(info.get("info_kind")) if isinstance(info, dict) else None
    item["flags"] = [name(x) for x in row.get("flags", []) if isinstance(x, str)]
    interfaces.append(item)
address_inventory = []
for row in records(addresses):
    entries = []
    for x in records(row.get("addr_info")):
        entries.append(choose(x, ("family", "scope"), ("prefixlen",), ("local", "broadcast")))
    address_inventory.append({"interface": name(row.get("ifname")), "addresses": entries})

# NET-03: all routing tables, default routes and policy rule metadata.
routes = {}
rules = {}
for family in ("4", "6"):
    data = parsed("routes_ipv"+family, ["ip", "-j", "-"+family, "route", "show", "table", "all"])
    routes["ipv"+family] = []
    for row in records(data):
        entry = choose(row, ("dev", "protocol", "scope", "type"), ("metric",),
                       ("gateway", "prefsrc"))
        dst = row.get("dst", "default")
        entry["destination"] = "default" if dst == "default" else ip(dst, True)
        table = row.get("table", "main")
        entry["table"] = integer(table) if isinstance(table, int) else name(table)
        routes["ipv"+family].append(entry)
    data = parsed("rules_ipv"+family, ["ip", "-j", "-"+family, "rule", "show"])
    rules["ipv"+family] = []
    for row in records(data):
        entry = choose(row, ("action", "iif", "oif"), ("priority",))
        for k in ("src", "dst"):
            v = row.get(k)
            if v is not None:
                entry[k] = "all" if v == "all" else ip(v, True)
        t = row.get("table")
        entry["table"] = integer(t) if isinstance(t, int) else name(t)
        rules["ipv"+family].append(entry)

# NET-04: resolver addresses only; omit search domains and arbitrary comments.
resolvers = []
try:
    for line in Path("/etc/resolv.conf").read_text(errors="replace").splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "nameserver" and ip(fields[1]):
            resolvers.append(ip(fields[1]))
    status["resolv_conf"] = "ok"
except OSError:
    status["resolv_conf"] = "unavailable"
dns_raw = run("resolved_dns", ["resolvectl", "dns"])
resolved = []
for line in (dns_raw or "").splitlines():
    # Global: or Link N (interface): IP...
    match = re.match(r"^(Global|Link \d+ \([^)]+\)):\s*(.*)$", line)
    if match:
        resolved.extend(x for x in (ip(v) for v in match[2].split()) if x)

# NET-05/06: NM device state and profile types; no names, UUIDs, SSID or secrets.
nm_devices = run("nm_devices", ["nmcli", "-t", "-e", "no", "-f", "DEVICE,TYPE,STATE", "device", "status"])
nm_profiles = run("nm_profiles", ["nmcli", "-t", "-f", "TYPE", "connection", "show"])
nm_active = run("nm_active_profiles", ["nmcli", "-t", "-f", "TYPE", "connection", "show", "--active"])
nm = {"devices": [], "profile_types": [name(s) for s in (nm_profiles or "").splitlines()],
      "active_profile_types": [name(s) for s in (nm_active or "").splitlines()]}
for line in (nm_devices or "").splitlines():
    fields = line.split(":", 2)
    if len(fields) == 3:
        nm["devices"].append(dict(zip(("interface","type","state"), map(name, fields))))
wifi_raw = run("wireless", ["iw", "dev"])
wireless = []
for line in (wifi_raw or "").splitlines():
    fields = line.strip().split()
    if len(fields) == 2 and fields[0] == "Interface":
        wireless.append({"interface": name(fields[1])})
    elif len(fields) == 2 and fields[0] == "type" and wireless:
        wireless[-1]["type"] = name(fields[1])

# NET-07: hardware class and vendor/device IDs, driver names, no serial/MAC.
pci_raw = run("pci_network_hardware", ["lspci", "-Dn"])
hardware = []
for line in (pci_raw or "").splitlines():
    m = re.match(r"^(\S+)\s+(02[0-9a-fA-F]{2}):\s+([0-9a-fA-F]{4}:[0-9a-fA-F]{4})", line)
    if m:
        hardware.append({"pci_slot": name(m[1]), "class": m[2], "vendor_device": m[3]})
drivers = []
if not shutil.which("ethtool"):
    status["ethtool"] = "unavailable"
else:
    for idx, row in enumerate(interfaces):
        nic = row.get("ifname")
        # Don't pass option-like strings to programs; virtual interfaces are skipped.
        if not nic or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", nic):
            continue
        if not (Path("/sys/class/net") / nic / "device").exists():
            continue
        raw = run("ethtool_"+str(idx), ["ethtool", "-i", nic])
        fields = {"interface": nic}
        for line in (raw or "").splitlines():
            k, _, v = line.partition(":")
            if k in ("driver", "version"):
                fields[k] = name(v.strip())
        drivers.append(fields)

# NET-08: listening/bound sockets; retain endpoint and process name only.
def endpoint(value):
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdecimal() or not 0 <= int(port) <= 65535:
        return None
    host = host.strip("[]")
    address = "*" if host == "*" else ip(host)
    if address is None:
        return None
    scope = "wildcard" if address in ("*", "0.0.0.0", "::") else (
        "loopback" if ipaddress.ip_address(address).is_loopback else "specific")
    return {"address": address, "port": int(port), "scope": scope}

sockets_raw = run("listening_sockets", ["ss", "-H", "-l", "-t", "-u", "-n", "-p"])
listeners = []
for line in (sockets_raw or "").splitlines():
    fields = line.split(None, 6)
    if len(fields) < 6 or fields[0] not in ("tcp", "udp"):
        continue
    ep = endpoint(fields[4])
    if ep:
        processes = re.findall(r'\("([^"]+)",pid=', fields[6]) if len(fields) == 7 else []
        listeners.append({**ep, "protocol": fields[0], "state": name(fields[1]),
                          "processes": [name(p) for p in processes]})

# NET-09: firewall metadata only, never save raw rules or arbitrary expressions.
# Non-root default avoids sudo; successful root read or explicit --privileged.
fw = {"nft_chains": [], "nft_rule_count": None, "iptables_policies": [],
      "ip6tables_policies": [], "inspection": "metadata only"}
nft = parsed("nftables", ["nft", "-j", "list", "ruleset"], dict, elevate=True)
if nft is not None:
    objects = records(nft.get("nftables"))
    fw["nft_rule_count"] = sum("rule" in x for x in objects)
    for obj in objects:
        chain = obj.get("chain")
        if isinstance(chain, dict):
            fw["nft_chains"].append(choose(chain, ("family","table","name","type","hook","policy")))
for binary, key in (("iptables", "iptables_policies"), ("ip6tables", "ip6tables_policies")):
    raw = run(binary, [binary, "-S"], elevate=True)
    for line in (raw or "").splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[0] == "-P":
            fw[key].append({"chain": name(fields[1]), "policy": name(fields[2])})

# NET-10/11: use local Docker socket only. Don't inspect containers' env/labels.
docker = {"networks": [], "containers": [], "local_socket": Path("/var/run/docker.sock").exists()}
docker_prefix = ["docker", "--host", "unix:///var/run/docker.sock"]
if docker["local_socket"]:
    ids = run("docker_network_list", docker_prefix+["network","ls","--quiet","--no-trunc"])
    for idx, ident in enumerate((ids or "").splitlines()):
        if not re.fullmatch(r"[0-9a-f]{12,64}", ident):
            continue
        # Docker formats only these selected fields; omit labels, options and endpoint details.
        template = ('{"name":{{json .Name}},"driver":{{json .Driver}},'
                    '"scope":{{json .Scope}},"internal":{{json .Internal}},'
                    '"ipv6":{{json .EnableIPv6}},"ipam":{{json .IPAM.Config}},'
                    '"attached_count":{{len .Containers}}}')
        row = parsed("docker_network_"+str(idx), docker_prefix+
                     ["network","inspect","--format",template,ident], dict)
        if row is None:
            continue
        subnets = [{"subnet":ip(x.get("Subnet"), True), "gateway":ip(x.get("Gateway"))}
                   for x in records(row.get("ipam"))]
        docker["networks"].append({"name":name(row.get("name")), "driver":name(row.get("driver")),
            "scope":name(row.get("scope")), "internal":row.get("internal") is True,
            "ipv6_enabled":row.get("ipv6") is True, "subnets":subnets,
            "attached_count":integer(row.get("attached_count"))})
    ids = run("docker_containers", docker_prefix+["ps","--quiet","--no-trunc"])
    for idx, ident in enumerate((ids or "").splitlines()):
        if not re.fullmatch(r"[0-9a-f]{12,64}", ident):
            continue
        template = '{"name":{{json .Name}},"ports":{{json .NetworkSettings.Ports}}}'
        row = parsed("docker_container_"+str(idx), docker_prefix+
                     ["container","inspect","--format",template,ident], dict)
        if row is None:
            continue
        ports = []
        mappings = row.get("ports")
        if isinstance(mappings, dict):
            for key, bindings in mappings.items():
                match = re.fullmatch(r"(\d+)/(tcp|udp|sctp)", key)
                if not match or not 0 <= int(match[1]) <= 65535:
                    continue
                for binding in records(bindings):
                    host = binding.get("HostIp")
                    port = binding.get("HostPort")
                    if not isinstance(host, str) or not isinstance(port, str):
                        continue
                    ep = endpoint(host+":"+port)
                    if ep:
                        ports.append({**ep, "container_port":int(match[1]), "protocol":match[2]})
        container_name = row.get("name")
        docker["containers"].append({"name":name(container_name.lstrip("/") if isinstance(container_name,str)
                                                else None), "ports":ports})
else:
    status["docker_network_list"] = status["docker_containers"] = "unavailable: local socket absent"

# NET-12/13/14: VPN, virtualization and remote access readiness.
tools = ("ip","nmcli","iw","ethtool","lspci","ss","resolvectl","nft","iptables","ip6tables",
         "docker","wg","openvpn","tailscale","virsh","qemu-system-x86_64","ssh","sshd","xrdp","systemctl")
available = {t: shutil.which(t) is not None for t in tools}
wg = run("wireguard_interfaces", ["wg","show","interfaces"])
vpn = {"wireguard_interfaces": [name(x) for x in (wg or "").split()],
       "tools": {t: available[t] for t in ("wg","openvpn","tailscale")}}
services = {}
for unit in ("NetworkManager","systemd-resolved","docker","libvirtd","virtqemud","virtnetworkd",
             "ssh","sshd","xrdp","tailscaled","wg-quick.target","openvpn"):
    unit = unit if "." in unit else unit+".service"
    raw = run("service_"+unit, ["systemctl","show","--property=LoadState,ActiveState,UnitFileState","--",unit])
    fields = {}
    for line in (raw or "").splitlines():
        k, _, v = line.partition("=")
        if k in ("LoadState","ActiveState","UnitFileState"):
            fields[k] = name(v)
    services[unit] = fields
# Avoid socket activation of a stopped virtualization stack.
virt = {"kvm_device": Path("/dev/kvm").exists(), "kvm_access": os.access("/dev/kvm", os.R_OK|os.W_OK),
        "kvm_module_loaded": Path("/sys/module/kvm").exists(), "libvirt_tool": available["virsh"],
        "qemu_tool": available["qemu-system-x86_64"], "active_networks": []}
if any(services.get(s,{}).get("ActiveState") == "active" for s in ("libvirtd.service","virtnetworkd.service")):
    raw = run("libvirt_networks", ["virsh","--readonly","--connect","qemu:///system","net-list","--name"])
    virt["active_networks"] = [name(x) for x in (raw or "").splitlines() if x.strip()]
else:
    status["libvirt_networks"] = "skipped: no active local network daemon detected"
remote = {"services": {k:v for k,v in services.items() if k in ("ssh.service","sshd.service","xrdp.service")},
          "candidate_listeners": [x for x in listeners if x["port"] in (22,3389) or 5900 <= x["port"] <= 5999]}

# NET-15: observations, not claims of external reachability or firewall effectiveness.
findings = []
def finding(code, severity, message, evidence=None):
    item = {"id": code, "severity": severity, "message": message}
    if evidence is not None:
        item["evidence"] = evidence
    findings.append(item)
for listener in listeners:
    if listener["scope"] == "wildcard":
        finding("WILDCARD_SOCKET", "review", "Wildcard listener; verify IPv4/IPv6 reachability and firewall.", listener)
    if listener["port"] in (3306,5432,6379,27017) and listener["scope"] != "loopback":
        finding("DATABASE_BIND", "review", "Database-associated port on a non-loopback address; verify service and access controls.", listener)
for container in docker["containers"]:
    for binding in container["ports"]:
        if binding["scope"] != "loopback":
            finding("DOCKER_PUBLISHED", "review", "Non-loopback Docker port; check gateway bypass and forwarding rules.",
                    {"container": container["name"], **binding})
if status["nftables"] != "ok" and status["iptables"] != "ok":
    finding("FIREWALL_UNKNOWN", "review", "Firewall policy could not be inspected; no conclusion about protection.")
else:
    input_chains = [x for x in fw["nft_chains"] if x.get("hook") == "input"]
    if not any(x.get("policy") == "drop" and x.get("family") in ("ip", "inet") for x in input_chains) and not any(
        x["chain"] == "INPUT" and x["policy"] == "DROP" for x in fw["iptables_policies"]):
        finding("INPUT_POLICY_REVIEW", "review", "No default-drop IPv4/inet input policy observed in collected metadata; rule-level protection is unknown.")
if any(x.get("family") == "inet6" and x.get("scope") == "global"
       for row in address_inventory for x in row["addresses"]):
    finding("IPV6_REVIEW", "review", "Global-scope IPv6 configured; review IPv6 firewall and router exposure.")
if virt["kvm_device"] and not virt["kvm_access"]:
    finding("KVM_ACCESS", "info", "KVM device exists but current user lacks read/write access.")
if not virt["libvirt_tool"]:
    finding("LIBVIRT_MISSING", "info", "libvirt CLI unavailable.")

report = {
    "metadata": {"module":"network-discovery", "version":version, "schema_version":1,
                 "generated_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
                 "mode":"read-only", "privileged_firewall_requested":privileged,
                 "privacy":"private infrastructure metadata; not anonymized"},
    "summary": {"interface_count":len(interfaces), "listener_count":len(listeners),
                "docker_network_count":len(docker["networks"]), "docker_container_count":len(docker["containers"]),
                "finding_count":len(findings), "partial_collection":any(v != "ok" for v in status.values()),
                "collection_ok":sum(v == "ok" for v in status.values()),
                "collection_not_ok":sum(v != "ok" for v in status.values())},
    "interfaces":interfaces, "addresses":address_inventory, "routes":routes, "routing_rules":rules,
    "dns":{"resolv_conf_nameservers":resolvers,"resolved_nameservers":list(dict.fromkeys(resolved))},
    "network_manager":nm, "wireless":wireless, "hardware":{"pci":hardware,"drivers":drivers},
    "listening_services":listeners, "firewall":fw, "docker":docker, "vpn":vpn,
    "virtualization":virt, "remote_access":remote, "services":services, "tools":available,
    "security_findings":findings, "collection_status":status,
    "limitations":["No active probes; exposure is inferred from local bindings, not verified.",
                   "Firewall data is summarized, not a complete rule audit or restore backup.",
                   "Unavailable/failed collections are not evidence of absence.",
                   "Profile names, SSIDs, MAC addresses, process arguments, keys and raw config files are omitted.",
                   "Identifiers and IP topology are retained; private reports must not be published."]
}
# NET-16: strict JSON and UTF-8 text from the same filtered object.
(out/"network.json").write_text(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False)+"\n", encoding="utf-8")
sections = [
    "╔════════════════════════════════════════════════════════════╗",
    "  AKWI v"+version+" — NETWORK DISCOVERY REPORT",
    "╚════════════════════════════════════════════════════════════╝",
    "Mode: read-only | Private report | No active scanning",
]
for key, value in report.items():
    sections.extend(["", "══ "+key.replace("_"," ").upper()+" ══",
                     json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)])
(out/"network.txt").write_text("\n".join(sections)+"\n", encoding="utf-8")
PYTHON

print_section "02. VALIDATE NETWORK INVENTORY"
jq -e '
    .metadata.module == "network-discovery" and
    .metadata.schema_version == 1 and
    (.summary | type == "object") and
    (.interfaces | type == "array") and
    (.addresses | type == "array") and
    (.routes | type == "object") and
    (.dns | type == "object") and
    (.firewall | type == "object") and
    (.docker | type == "object") and
    (.security_findings | type == "array") and
    (.collection_status | type == "object")
' "$TEMP_DIR/network.json" >/dev/null
log_success "JSON structure validated"

print_section "03. GENERATE AND VERIFY CHECKSUMS"
(
    cd "$TEMP_DIR"
    sha256sum network.json network.txt > SHA256SUMS
    sha256sum --strict -c SHA256SUMS
)
print_section "04. FINALIZE PRIVATE REPORTS"
chmod 600 -- "$TEMP_DIR/"*
# Individual file replacements are atomic; lock serializes writers.
# Publish manifest last; readers must verify checksums before consuming reports.
for report in network.json network.txt SHA256SUMS; do
    mv -T -- "$TEMP_DIR/$report" "$OUTPUT_DIR/$report"
done
log_success "Private network inventory saved"
print_section "05. NETWORK SUMMARY"
jq '.summary' "$OUTPUT_DIR/network.json"
print_section "06. COLLECTION STATUS"
jq '.collection_status' "$OUTPUT_DIR/network.json"
print_section "07. SECURITY FINDINGS"
jq -r '.security_findings[] | "[\(.severity)] \(.id): \(.message)"' "$OUTPUT_DIR/network.json"
print_section "08. REPORT LOCATION AND PERMISSIONS"
stat -c '%A %a %n' "$OUTPUT_DIR" "$OUTPUT_DIR/network.json" "$OUTPUT_DIR/network.txt" "$OUTPUT_DIR/SHA256SUMS"
log_info "System configuration unchanged; reports are private."
print_header "NETWORK DISCOVERY COMPLETED"
