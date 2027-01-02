#!/usr/bin/env bash
# AKWI v0.3.0 — offline client identity readiness and local associations.
set -Eeuo pipefail
umask 077
if [[ $# -eq 1 && ( $1 == --help || $1 == -h ) ]]; then
    cat <<'HELP'
Usage: scripts/ssh-client-auth.sh [--check | --dry-run | --associate ID | --verify ID | --revoke ID]
       [--confirm-identity] [--apply] [--strict]
  --check (default): read-only permission metadata; no key contents read.
  --dry-run: write private readiness report only.
  --associate ID: preview a local identity association (requires --confirm-identity).
  --verify ID: compare local public fingerprint and private identity metadata.
  --revoke ID: preview revocation; --apply changes local ledger only.
  --apply: explicit local association or revocation; never remote authorization.
  --strict: check/dry-run only; exit 2 for blocked readiness.
  Candidate: ~/.ssh/akwi-ID (400/600) and ~/.ssh/akwi-ID.pub (600/644).
  Expected fingerprint: ~/.config/akwi/client-auth-inputs/ID.fingerprint (600).
  Ledger: ~/.config/akwi/ssh-client-auth.json (600); never commit.
  Reports: reports/ssh-client-auth/{auth.json,auth.txt,SHA256SUMS}
  No SSH, private identity reads, key generation, probes or service changes.
  Exit 0: successful assessment or permitted offline operation.
  Exit 1: unsafe/invalid input or I/O failure. Exit 2: blocked/mismatch/strict.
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

MODULE = "ssh-client-auth"
NAMES = {"auth.json", "auth.txt", "SHA256SUMS"}
MAX_YAML = 32768
MAX_REPORT = 4 * 1024 * 1024
PRIVATE = tuple(ipaddress.ip_network(s) for s in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
ROLES = {"controller", "development", "application", "backup", "virtualization", "client"}
OS_HINTS = {"kali", "debian", "ubuntu", "unknown"}
import base64
import binascii
import hmac
import struct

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
    stage = Path(tempfile.mkdtemp(prefix=".ssh-client-auth-stage-", dir=parent))
    try:
        raw = (json.dumps(data, indent=2, allow_nan=False) + "\n").encode()
        files = {"auth.json": raw, "auth.txt": b"AKWI SSH CLIENT AUTH ASSESSMENT\n\n" + raw}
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

def remote_policy(raw):
    d = yaml_document(raw)
    require(type(d["schema_version"]) is int and d["schema_version"] == 1 and
            d["policy_id"] == "akwi-remote-nodes" and d["mode"] == "metadata_only")
    require(d["remote_access_authorized"] is False and d["network_probes_authorized"] is False)
    require(all(d[k] is True for k in ("require_private_ipv4","require_nonroot_account","require_host_key_verification")))
    return integer(d["limits"]["max_nodes"],1,64)


def b64_digest(raw):
    return "SHA256:"+base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")


def fingerprint_value(value):
    require(type(value) is str and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}",value))
    encoded = value[7:]
    decoded = base64.b64decode(encoded+"=",validate=True)
    require(len(decoded)==32 and base64.b64encode(decoded).decode().rstrip("=")==encoded)
    return value


def public_fingerprint(raw):
    # OpenSSH public key file only; no options, certs, PEM, known_hosts or private keys.
    text = raw.decode("ascii")
    if text.endswith("\n"):
        text=text[:-1]
    require(text and all(32 <= ord(c) < 127 or c=="\t" for c in text))
    fields = text.split(None,2)
    require(len(fields)>=2 and fields[0]==ALG)
    encoded=fields[1]
    require(re.fullmatch(r"[A-Za-z0-9+/]+={0,2}",encoded))
    blob=base64.b64decode(encoded,validate=True)
    require(base64.b64encode(blob).decode()==encoded)
    def ssh_string(offset):
        require(offset+4<=len(blob))
        n=struct.unpack_from(">I",blob,offset)[0]
        require(n<=len(blob)-offset-4)
        return blob[offset+4:offset+4+n],offset+4+n
    alg,pos=ssh_string(0)
    key,pos=ssh_string(pos)
    require(alg==ALG.encode() and len(key)==32 and pos==len(blob) and any(key))
    # Structural validation only, no mathematical curve or possession proof.
    return b64_digest(blob)


def expected_fingerprint(raw):
    text=raw.decode("ascii")
    if text.endswith("\n"):
        text=text[:-1]
    return fingerprint_value(text)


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


def lock_directory(path):
    checked_dir(path)
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        require(stamp(os.fstat(fd))==stamp(path.lstat()))
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise


def write_ledger(parent,old,records):
    checked_dir(parent)
    require(read_ledger(parent)[0]==old)
    raw=(json.dumps({"schema_version":1,"records":records},sort_keys=True,indent=2)+"\n").encode()
    require(len(raw)<=MAX_LEDGER)
    fd,name=tempfile.mkstemp(prefix=".ssh-client-auth-ledger-",dir=parent)
    tmp=Path(name)
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        require(read_regular(tmp,MAX_LEDGER,(0o600,))==raw and read_ledger(parent)[0]==old)
        target=parent/LEDGER
        if old is None:
            os.link(tmp,target,follow_symlinks=False)
            tmp.unlink()
        else:
            os.replace(tmp,target)
    finally:
        tmp.unlink(missing_ok=True)



DENY=("remote_access_authorized","execution_authorized","network_probes_authorized",
      "configuration_changes_authorized","authentication_attempts_authorized","key_generation_authorized")
REQ={"explicit_node_selection","registered_enabled_node","ownership_declaration","nonroot_account",
     "private_identity_metadata_safe","expected_public_fingerprint","explicit_apply","revoke_before_reassociation"}
LEDGER="ssh-client-auth.json"
MAX_LEDGER=131072
UTC=datetime.timezone.utc
ALG="ssh-ed25519"
STANDARD=("id_ed25519","id_rsa","id_ecdsa","id_dsa","id_ed25519_sk","id_ecdsa_sk")


def load_policy(raw):
    d=yaml_document(raw)
    require(set(d)=={"schema_version","policy_id","mode",*DENY,"requirements","algorithm","fingerprint_format","limits"})
    require(type(d["schema_version"]) is int and d["schema_version"]==1 and
            d["policy_id"]=="akwi-ssh-client-auth" and d["mode"]=="offline_identity_metadata_only")
    require(all(d[k] is False for k in DENY))
    require(type(d["requirements"]) is dict and set(d["requirements"])==REQ and
            all(v is True for v in d["requirements"].values()))
    require(d["algorithm"]==ALG and d["fingerprint_format"]=="SHA256")
    limits=d["limits"]
    require(type(limits) is dict and set(limits)=={"max_records","max_record_age_days","max_public_key_bytes"})
    integer(limits["max_records"],1,64)
    integer(limits["max_record_age_days"],1,365)
    integer(limits["max_public_key_bytes"],128,4096)
    return d


def parse_args(argv):
    class Quiet(argparse.ArgumentParser):
        def error(self,message):
            raise ValueError("invalid arguments")
    p=Quiet(allow_abbrev=False)
    m=p.add_mutually_exclusive_group()
    for k in ("check","dry-run"):
        m.add_argument("--"+k,action="store_true")
    for k in ("associate","verify","revoke"):
        m.add_argument("--"+k)
    p.add_argument("--confirm-identity",action="store_true")
    p.add_argument("--apply",action="store_true")
    p.add_argument("--strict",action="store_true")
    a=p.parse_args(argv)
    require(not a.apply or a.associate is not None or a.revoke is not None)
    require(a.confirm_identity == (a.associate is not None))
    require(not a.strict or all(x is None for x in (a.associate,a.verify,a.revoke)))
    for ident in (a.associate,a.verify,a.revoke):
        if ident is not None: node_id(ident)
    return a


def read_ledger(parent):
    if parent is None: return None,{}
    try:
        raw=read_regular(parent/LEDGER,MAX_LEDGER,(0o600,))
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


def snapshot(root,home,raw):
    require(read_regular(root/"config/ssh-client-auth-policy.yml",MAX_YAML,(0o600,0o644))==raw)
    remote=read_regular(root/"config/remote-node-policy.yml",MAX_YAML,(0o600,0o644))
    max_nodes=remote_policy(remote)
    reg=registry_bytes(home)
    rows=[] if reg is None else load_registry(reg,max_nodes)
    status,identities,standard=ssh_inventory(home,rows)
    return {"registry":reg,"rows":rows,"policy_sha256":digest(raw),"remote_policy_sha256":digest(remote),
            "ssh_directory_status":status,"identities":identities,"standard":standard}


def row_hash(row):
    return digest(json.dumps(row,sort_keys=True,separators=(",",":")).encode())


def state(ident,rec,snap,p,now):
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


def inputs(home,parent,ident,p,associate):
    checked_dir(home/".ssh")
    pub=home/".ssh"/("akwi-"+ident+".pub")
    raw=read_regular(pub,p["limits"]["max_public_key_bytes"],(0o600,0o644))
    if not associate: return raw,None
    require(parent is not None)
    folder=parent/"client-auth-inputs"
    checked_dir(folder)
    expected=read_regular(folder/(ident+".fingerprint"),64,(0o600,))
    return raw,expected


def count_states(values,index):
    return {k:sum(v[index]==k for v in values) for k in ("safe","missing","empty","unsafe")}


def run(root,home,a,now=None):
    now=now or datetime.datetime.now(UTC)
    require(root.resolve()==root and home.resolve()==home and not home.is_relative_to(root)
            and (root/"ansible.cfg").is_file() and (root/".git").exists())
    checked_dir(root,False)
    checked_dir(root/"config",False)
    raw=read_regular(root/"config/ssh-client-auth-policy.yml",MAX_YAML,(0o600,0o644))
    p=load_policy(raw)
    parent=private_parent(home)
    if parent is not None: require(not parent.is_relative_to(root))
    action="associate" if a.associate else "verify" if a.verify else "revoke" if a.revoke else "dry_run" if a.dry_run else "check"
    ident=a.associate or a.verify or a.revoke
    fd=lock_directory(parent) if a.apply and parent is not None else None
    try:
        old,records=read_ledger(parent)
        snap=None if action=="revoke" else snapshot(root,home,raw)
        row=next((x for x in snap["rows"] if x["id"]==ident),None) if snap else None
        pair=snap["identities"].get(ident,("missing",None,"missing",None)) if snap else None
        blockers=[]
        changed=False
        compared=False
        match=None
        if action=="associate":
            if not row or not row["enabled"] or not row["ownership_confirmed"]:
                blockers.append("SELECTED_NODE_NOT_ENABLED_OR_OWNERSHIP_NOT_DECLARED")
            elif pair[0]!="safe" or pair[2]!="safe":
                blockers.append("DEDICATED_IDENTITY_METADATA_NOT_READY")
            elif ident in records and records[ident]["revoked_at"] is None:
                blockers.append("REVOKE_EXISTING_ASSOCIATION_FIRST")
            elif ident not in records and len(records)>=p["limits"]["max_records"]:
                blockers.append("LEDGER_RECORD_LIMIT_REACHED")
            else:
                try: material=inputs(home,parent,ident,p,True)
                except FileNotFoundError: blockers.append("EXPECTED_PUBLIC_FINGERPRINT_INPUT_MISSING")
                else:
                    fp=public_fingerprint(material[0])
                    match=hmac.compare_digest(fp,expected_fingerprint(material[1]))
                    compared=True
                    if not match: blockers.append("PUBLIC_FINGERPRINT_MISMATCH")
                    if any(hmac.compare_digest(r["fingerprint"],fp) for r in records.values()):
                        blockers.append("FINGERPRINT_ALREADY_RECORDED_OR_REVOKED")
                    if not blockers and a.apply:
                        require(snapshot(root,home,raw)==snap and private_parent(home)==parent
                                and inputs(home,parent,ident,p,True)==material)
                        records[ident]={"algorithm":ALG,"fingerprint":fp,"associated_at":now.isoformat(),
                          "revoked_at":None,"identity_declared":True,"node_sha256":row_hash(row),
                          "identity_metadata_sha256":pair[1],"policy_sha256":snap["policy_sha256"],
                          "remote_policy_sha256":snap["remote_policy_sha256"]}
                        write_ledger(parent,old,records)
                        changed=True
        elif action=="verify":
            if ident not in records or state(ident,records[ident],snap,p,now)!="metadata_current":
                blockers.append("NO_CURRENT_METADATA_ASSOCIATION")
            else:
                try: material=inputs(home,parent,ident,p,False)
                except FileNotFoundError: blockers.append("PUBLIC_KEY_INPUT_MISSING")
                else:
                    match=hmac.compare_digest(public_fingerprint(material[0]),records[ident]["fingerprint"])
                    compared=True
                    if not match: blockers.append("PUBLIC_FINGERPRINT_MISMATCH")
                    require(snapshot(root,home,raw)==snap and read_ledger(parent)[0]==old
                            and inputs(home,parent,ident,p,False)==material)
        elif action=="revoke":
            if ident not in records: blockers.append("NO_SUCH_ASSOCIATION")
            elif a.apply and records[ident]["revoked_at"] is None:
                rec=records[ident]
                require(now>=time_value(rec["associated_at"]))
                records[ident]=rec|{"revoked_at":now.isoformat()}
                write_ledger(parent,old,records)
                changed=True
        else:
            if snap["registry"] is None: blockers.append("PRIVATE_NODE_REGISTRY_NOT_CONFIGURED")
            if not any(r["enabled"] and r["ownership_confirmed"] for r in snap["rows"]):
                blockers.append("NO_ENABLED_OWNERSHIP_DECLARED_NODES")
            if snap["ssh_directory_status"]!="safe": blockers.append("SSH_DIRECTORY_NOT_READY")
        request_ok=not blockers if ident else None
        states=[state(k,v,snap,p,now) for k,v in records.items()]
        inventory=None
        if snap:
            inventory={"ssh_directory_status":snap["ssh_directory_status"],
                       "standard_private_candidates":count_states(snap["standard"].values(),0),
                       "standard_public_candidates":count_states(snap["standard"].values(),2),
                       "dedicated_private_candidates":count_states(snap["identities"].values(),0),
                       "dedicated_public_candidates":count_states(snap["identities"].values(),2)}
        data={"metadata":{"project":"AKWI","version":"0.3.0","module":MODULE,"schema_version":1,
                          "mode":"offline_identity_metadata_only","classification":"private-host-specific",
                          "generated_at":now.isoformat(),"action":action,"apply_requested":a.apply,
                          "ledger_modified":changed,"local_public_key_comparison_performed":compared,
                          **dict.fromkeys((*DENY,"ssh_invoked","ssh_connection_attempted","network_probes_attempted",
                             "private_identity_contents_opened","authentication_attempted","key_generation_attempted",
                             "agent_contacted","configuration_changes_attempted","known_hosts_modified",
                             "registry_modified","service_changes_attempted","remote_commands_attempted",
                             "publication_approved"),False)},
              "policy_sha256":digest(raw),"remote_node_policy_sha256":snap["remote_policy_sha256"] if snap else None,
              "summary":{"status":"blocked","ledger_present":old is not None or changed,
                         "record_count":len(records),"metadata_current_associations":states.count("metadata_current"),
                         "expired_associations":states.count("expired"),"revoked_associations":states.count("revoked"),
                         "stale_associations":states.count("stale"),"unassessed_associations":states.count("unassessed"),
                         "registry_present":snap["registry"] is not None if snap else None,
                         "registered_definitions":len(snap["rows"]) if snap else None,"request_allowed":request_ok,
                         "local_public_fingerprint_match":match,"private_public_correspondence_verified":False,
                         "authentication_verified":False,"verified_remote_nodes":0,"authorized_nodes":0,
                         "connection_attempts":0,"transport_available":False},
              "identity_metadata":inventory,
              "blockers":["REMOTE_AUTHENTICATION_NOT_VERIFIED","PRIVATE_PUBLIC_CORRESPONDENCE_NOT_VERIFIED",
                          "SSH_TRANSPORT_NOT_IMPLEMENTED","REMOTE_ACCESS_NOT_AUTHORIZED"]+blockers,
              "findings":["PRIVATE_IDENTITY_METADATA_ONLY_NOT_KEY_VALIDATION",
                          "PUBLIC_KEY_STRUCTURE_AND_FINGERPRINT_ONLY_NOT_POSSESSION",
                          "PASSPHRASE_AND_REMOTE_ACCOUNT_ACCEPTANCE_NOT_VERIFIED",
                          "ASSOCIATION_STATUS_IS_POINT_IN_TIME_NOT_REMOTE_AUTHORIZATION",
                          "CHECK_DOES_NOT_READ_PUBLIC_KEY_CONTENTS_USE_EXPLICIT_VERIFY",
                          "LATEST_LEDGER_NOT_TAMPER_PROOF_OR_COMPLETE_HISTORY"]}
        if a.dry_run:
            require(snapshot(root,home,raw)==snap and private_parent(home)==parent and read_ledger(parent)[0]==old)
            report_parent=root/"reports"
            private_dir(report_parent)
            lock=lock_directory(report_parent)
            try: publish(report_parent,data)
            finally: os.close(lock)
        print(json.dumps(data,indent=2))
        return 2 if request_ok is False or a.strict else 0
    finally:
        if fd is not None: os.close(fd)


def main():
    require(os.geteuid()!=0)
    a=parse_args(sys.argv[2:])
    home=Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve(strict=True)
    return run(Path(sys.argv[1]),home,a)


if __name__=="__main__":
    try: sys.exit(main())
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,binascii.Error) as error:
        print("[ERROR] SSH client authentication assessment failed:",type(error).__name__,file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        if yaml is not None and isinstance(error,yaml.YAMLError):
            print("[ERROR] Invalid YAML input",file=sys.stderr)
            sys.exit(1)
        raise
PYTHON
