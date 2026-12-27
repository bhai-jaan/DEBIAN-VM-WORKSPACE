#!/usr/bin/env bash

# ============================================================
# AKWI - STORAGE DISCOVERY ENGINE
# Version : 0.3.0
# Mode    : Read-only storage discovery
# ============================================================

set -Eeuo pipefail
umask 077

# -------------------- SHARED LIBRARY ------------------------

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

# -------------------- INITIALIZATION ------------------------

print_header "AKWI v0.3.0 - STORAGE DISCOVERY"

validate_project
initialize_directories

require_command python3
require_command jq
require_command sha256sum

# -------------------- OUTPUT CONFIGURATION ------------------

OUTPUT_DIR="$AKWI_DISCOVERY_DIR/storage"

mkdir -p -- "$OUTPUT_DIR"
chmod 700 "$OUTPUT_DIR"

TEMP_DIR="$(mktemp -d "$OUTPUT_DIR/.pending-XXXXXXXX")"

cleanup() {
    rm -f -- \
        "$TEMP_DIR/storage.json" \
        "$TEMP_DIR/storage.txt" \
        "$TEMP_DIR/SHA256SUMS"

    rmdir -- "$TEMP_DIR"
}

trap cleanup EXIT

# -------------------- STORAGE DISCOVERY ---------------------

print_section "01. COLLECT STORAGE INFORMATION"

python3 - \
    "$TEMP_DIR" \
    "$AKWI_VERSION" \
    "$AKWI_ROOT" <<'PYTHON'

import json
import os
import stat
import pwd
import grp
import shutil
import subprocess
import sys

from pathlib import Path
from datetime import datetime, timezone

output_dir = Path(sys.argv[1])
version = sys.argv[2]
project_root = Path(sys.argv[3])

collection_status = {}


# ============================================================
# 01. SAFE COMMAND EXECUTION
# ============================================================

def run(name, *args):

    if not shutil.which(args[0]):
        collection_status[name] = "unavailable"
        return None

    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            env={**os.environ, "LC_ALL": "C"}
        )

        if result.returncode != 0:
            collection_status[name] = (
                f"failed: exit code {result.returncode}"
            )
            return None

        collection_status[name] = "success"

        return result.stdout.strip()

    except subprocess.TimeoutExpired:
        collection_status[name] = "timeout"
        return None

    except (OSError, UnicodeError):
        collection_status[name] = "execution_error"
        return None


def run_json(name, *args):

    result = run(name, *args)

    if result is None:
        return None

    try:
        return json.loads(result)

    except json.JSONDecodeError:
        collection_status[name] = "invalid_json"
        return None


# ============================================================
# 02. PHYSICAL AND LOGICAL BLOCK DEVICES
# ============================================================

block_raw = run_json(
    "block_devices",
    "lsblk",
    "--json",
    "--bytes",
    "--output",
    "NAME,PKNAME,TYPE,SIZE,MODEL,TRAN,"
    "ROTA,RO,RM,FSTYPE,PTTYPE,MOUNTPOINTS,MAJ:MIN"
)

block_devices = (
    block_raw.get("blockdevices", [])
    if isinstance(block_raw, dict)
    else None
)

flat_devices = []


def flatten_devices(devices):

    for device in devices:

        flat_devices.append({
            key: value
            for key, value in device.items()
            if key != "children"
        })

        flatten_devices(
            device.get("children") or []
        )


if block_devices is not None:
    flatten_devices(block_devices)


# Deduplicate devices that appear in multiple tree branches.

device_index = {
    device["maj:min"]: device
    for device in flat_devices
    if device.get("maj:min")
}

unique_devices = list(device_index.values())

physical_disks = [
    device for device in unique_devices
    if device.get("type") == "disk"
]

partitions = [
    device for device in unique_devices
    if device.get("type") == "part"
]

total_physical_bytes = (
    sum(
        device.get("size") or 0
        for device in physical_disks
    )
    if block_devices is not None
    else None
)


# ============================================================
# 03. MOUNTED FILESYSTEM DISCOVERY
# ============================================================

mount_raw = run_json(
    "mounted_filesystems",
    "findmnt",
    "--json",
    "--bytes",
    "--real",
    "--output",
    "TARGET,FSTYPE,SIZE,USED,AVAIL,USE%,MAJ:MIN"
)

mounted_filesystems = (
    mount_raw.get("filesystems", [])
    if isinstance(mount_raw, dict)
    else None
)


# ============================================================
# 04. SWAP INFRASTRUCTURE
# ============================================================


# ============================================================
# KERNEL SWAP DISCOVERY PATCH - v0.3.1
# ============================================================

swap_devices = None

try:

    lines = Path("/proc/swaps").read_text(
        encoding="utf-8"
    ).splitlines()

    expected_header = [
        "Filename",
        "Type",
        "Size",
        "Used",
        "Priority"
    ]

    if not lines or lines[0].split() != expected_header:
        raise ValueError("Unexpected swap header")

    parsed_devices = []

    for line in lines[1:]:

        if not line.strip():
            continue

        fields = line.rsplit(None, 4)

        if len(fields) != 5:
            raise ValueError("Invalid swap entry")

        name, device_type, size, used, priority = fields

        size_bytes = int(size) * 1024
        used_bytes = int(used) * 1024

        if not 0 <= used_bytes <= size_bytes:
            raise ValueError("Invalid swap capacity")

        parsed_devices.append({

            "name": name,

            "type": device_type,

            "size": size_bytes,

            "used": used_bytes,

            "prio": int(priority),

            "available_bytes": (
                size_bytes - used_bytes
            ),

            "utilization_percent": (
                round(
                    used_bytes / size_bytes * 100,
                    2
                )
                if size_bytes > 0
                else None
            )
        })

    swap_devices = parsed_devices

    collection_status["swap"] = "success"

except (OSError, UnicodeError, ValueError):

    collection_status["swap"] = "failed"

# ============================================================
# 05. STORAGE LOCATION DISCOVERY
# ============================================================

def owner_name(uid):

    try:
        return pwd.getpwuid(uid).pw_name

    except KeyError:
        return str(uid)


def group_name(gid):

    try:
        return grp.getgrgid(gid).gr_name

    except KeyError:
        return str(gid)


def inspect_path(label, path):

    path = Path(path)

    result = {
        "label": label,
        "path": str(path),
        "exists": path.exists()
    }

    if not result["exists"]:
        result["status"] = "unavailable"
        return result

    try:
        attributes = path.stat()
        filesystem = os.statvfs(path)

        major_minor = (
            f"{os.major(attributes.st_dev)}:"
            f"{os.minor(attributes.st_dev)}"
        )

        total_bytes = (
            filesystem.f_blocks
            * filesystem.f_frsize
        )

        free_bytes = (
            filesystem.f_bfree
            * filesystem.f_frsize
        )

        available_bytes = (
            filesystem.f_bavail
            * filesystem.f_frsize
        )

        used_bytes = total_bytes - free_bytes

        usable_bytes = used_bytes + available_bytes

        result.update({

            "status": "success",

            "permissions": format(
                stat.S_IMODE(attributes.st_mode),
                "04o"
            ),

            "owner": owner_name(attributes.st_uid),

            "group": group_name(attributes.st_gid),

            "device_id": major_minor,

            "block_device": device_index.get(
                major_minor, {}
            ).get("name"),

            "filesystem_type": device_index.get(
                major_minor, {}
            ).get("fstype"),

            "total_bytes": total_bytes,

            "used_bytes": used_bytes,

            "free_bytes": free_bytes,

            "available_bytes": available_bytes,

            "reserved_or_unavailable_bytes": (
                free_bytes - available_bytes
            ),

            "utilization_percent": (
                round(
                    used_bytes / usable_bytes * 100,
                    2
                )
                if usable_bytes > 0
                else None
            ),

            "inode_total": (
                filesystem.f_files
                if filesystem.f_files > 0
                else None
            ),

            "inode_free": (
                filesystem.f_ffree
                if filesystem.f_files > 0
                else None
            ),

            "inode_used": (
                filesystem.f_files
                - filesystem.f_ffree
                if filesystem.f_files > 0
                else None
            ),

            "inode_utilization_percent": (
                round(
                    (
                        filesystem.f_files
                        - filesystem.f_ffree
                    )
                    / filesystem.f_files * 100,
                    2
                )
                if filesystem.f_files > 0
                else None
            ),

            "writable_by_current_user": os.access(
                path, os.W_OK
            )
        })

    except OSError:

        result["status"] = "inaccessible"

    return result


locations = {

    "root": Path("/"),

    "home": Path.home(),

    "system_backup": Path("/backup"),

    "boot": Path("/boot"),

    "efi": Path("/boot/efi"),

    "akwi_project": project_root,

    "akwi_reports": project_root / "reports",

    "akwi_backups": project_root / "backups",

    "akwi_logs": project_root / "logs"
}

location_inventory = {
    label: inspect_path(label, path)
    for label, path in locations.items()
}

location_results = [
    entry.get("status")
    for entry in location_inventory.values()
]

collection_status["storage_locations"] = (
    "success"
    if all(
        status == "success"
        for status in location_results
    )
    else "partial"
)


# ============================================================
# 06. PHYSICAL DISK RELATIONSHIP
# ============================================================

devices_by_name = {
    device["name"]: device
    for device in unique_devices
    if device.get("name")
}


def physical_parent(device_name):

    visited = set()

    while device_name and device_name not in visited:

        visited.add(device_name)

        device = devices_by_name.get(device_name)

        if device is None:
            return None

        if device.get("type") == "disk":
            return device_name

        # Only resolve simple partition-to-disk layouts.
        # Complex RAID, LVM and device mapper layouts
        # require additional dependency analysis.

        if device.get("type") != "part":
            return None

        device_name = device.get("pkname")

    return None


for location in location_inventory.values():

    location["physical_disk"] = physical_parent(
        location.get("block_device")
    )


# ============================================================
# 07. BACKUP DESTINATION ASSESSMENT
# ============================================================

root_location = location_inventory["root"]

root_device = root_location.get("device_id")

root_disk = root_location.get("physical_disk")

backup_assessment = {}


for label in ("system_backup", "akwi_backups"):

    destination = location_inventory[label]

    destination_device = destination.get("device_id")

    destination_disk = destination.get("physical_disk")

    same_filesystem = (
        destination_device == root_device
        if destination_device and root_device
        else None
    )

    same_physical_disk = (
        destination_disk == root_disk
        if destination_disk and root_disk
        else None
    )

    if same_filesystem is True:

        assessment = "same_filesystem_as_root"

    elif same_physical_disk is True:

        assessment = "same_physical_disk_as_root"

    elif same_physical_disk is False:

        assessment = "different_detected_physical_disk"

    else:

        assessment = "independence_not_verified"

    backup_assessment[label] = {

        "path": destination["path"],

        "exists": destination["exists"],

        "block_device": destination.get(
            "block_device"
        ),

        "physical_disk": destination_disk,

        "same_filesystem_as_root": same_filesystem,

        "same_physical_disk_as_root": (
            same_physical_disk
        ),

        "available_bytes": destination.get(
            "available_bytes"
        ),

        "writable_by_current_user": destination.get(
            "writable_by_current_user"
        ),

        "assessment": assessment
    }


# ============================================================
# 08. STORAGE ENCRYPTION INDICATORS
# ============================================================

encrypted_devices = [
    device for device in unique_devices
    if (
        device.get("type") == "crypt"
        or device.get("fstype") == "crypto_LUKS"
    )
]

lvm_devices = [
    device for device in unique_devices
    if (
        device.get("type") == "lvm"
        or device.get("fstype") == "LVM2_member"
    )
]

storage_security = {

    "visible_encryption_indicators": (
        bool(encrypted_devices)
        if block_devices is not None
        else None
    ),

    "encrypted_devices": (
        encrypted_devices
        if block_devices is not None
        else None
    ),

    "visible_lvm_indicators": (
        bool(lvm_devices)
        if block_devices is not None
        else None
    ),

    "lvm_devices": (
        lvm_devices
        if block_devices is not None
        else None
    ),

    "encryption_assessment_scope": (
        "Visible block device indicators only"
    )
}


# ============================================================
# 09. STORAGE HEALTH TOOL AVAILABILITY
# ============================================================

health_tools = {

    "smartctl_available": bool(
        shutil.which("smartctl")
    ),

    "nvme_available": bool(
        shutil.which("nvme")
    ),

    "health_test_performed": False,

    "health_status": "not_assessed"
}

collection_status["health_tool_availability"] = (
    "success"
)


# ============================================================
# 10. CONSTRUCT STORAGE INVENTORY
# ============================================================

inventory = {

    "metadata": {

        "project": "AKWI",

        "version": version,

        "module": "storage-discovery",

        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "classification": "private-host-specific"
    },

    "summary": {

        "physical_disk_count": (
            len(physical_disks)
            if block_devices is not None
            else None
        ),

        "partition_count": (
            len(partitions)
            if block_devices is not None
            else None
        ),

        "total_physical_bytes": total_physical_bytes
    },

    "physical_disks": (
        physical_disks
        if block_devices is not None
        else None
    ),

    "block_devices": block_devices,

    "mounted_filesystems": mounted_filesystems,

    "swap_devices": swap_devices,

    "storage_locations": location_inventory,

    "backup_assessment": backup_assessment,

    "storage_security": storage_security,

    "health_tools": health_tools,

    "collection_status": collection_status
}


# ============================================================
# 11. GENERATE JSON REPORT
# ============================================================

with (output_dir / "storage.json").open(
    "w", encoding="utf-8"
) as file:

    json.dump(
        inventory,
        file,
        indent=4,
        ensure_ascii=False,
        allow_nan=False
    )

    file.write("\n")


# ============================================================
# 12. GENERATE HUMAN-READABLE REPORT
# ============================================================

with (output_dir / "storage.txt").open(
    "w", encoding="utf-8"
) as file:

    file.write("=" * 60 + "\n")
    file.write("          AKWI STORAGE DISCOVERY\n")
    file.write("=" * 60 + "\n")

    for index, (section, values) in enumerate(
        inventory.items(), start=1
    ):

        heading = section.replace("_", " ").upper()

        file.write(
            f"\n===== {index:02d}. {heading} =====\n\n"
        )

        file.write(
            json.dumps(
                values,
                indent=4,
                ensure_ascii=False,
                allow_nan=False
            )
        )

        file.write("\n")

    file.write("\n" + "=" * 60 + "\n")
    file.write("          STORAGE DISCOVERY COMPLETE\n")
    file.write("=" * 60 + "\n")


print("[OK] Storage collection completed")
print("[OK] JSON report generated")
print("[OK] TXT report generated")

for name, status in collection_status.items():

    if status == "success":
        print(f"[OK] {name}: {status}")
    else:
        print(f"[WARNING] {name}: {status}")

PYTHON

# -------------------- INVENTORY VALIDATION ------------------

print_section "02. VALIDATE STORAGE INVENTORY"

jq -e '
    .metadata.module == "storage-discovery" and
    (.summary | type == "object") and
    (.storage_locations | type == "object") and
    (.backup_assessment | type == "object") and
    (.storage_security | type == "object") and
    (.collection_status | type == "object")
' "$TEMP_DIR/storage.json" >/dev/null

log_success "JSON structure validated"

# -------------------- CHECKSUM GENERATION -------------------

print_section "03. GENERATE AND VERIFY CHECKSUMS"

(
    cd "$TEMP_DIR"

    sha256sum storage.json storage.txt > SHA256SUMS

    sha256sum --strict -c SHA256SUMS
)

# -------------------- FINALIZE REPORTS -----------------------

print_section "04. FINALIZE STORAGE REPORTS"

chmod 600 "$TEMP_DIR/"*

mv -- "$TEMP_DIR/storage.json" "$OUTPUT_DIR/"
mv -- "$TEMP_DIR/storage.txt" "$OUTPUT_DIR/"
mv -- "$TEMP_DIR/SHA256SUMS" "$OUTPUT_DIR/"

log_success "Storage inventory reports saved"

# -------------------- STORAGE SUMMARY -----------------------

print_section "05. STORAGE SUMMARY"

jq '{
    physical_disks: .summary.physical_disk_count,
    partitions: .summary.partition_count,
    physical_capacity_gib: (
        .summary.total_physical_bytes |
        if . == null then null
        else . / 1073741824 end
    ),
    root_filesystem: .storage_locations.root,
    collection_status: .collection_status
}' "$OUTPUT_DIR/storage.json"

# -------------------- BACKUP ASSESSMENT ---------------------

print_section "06. BACKUP DESTINATION ASSESSMENT"

jq .backup_assessment "$OUTPUT_DIR/storage.json"

if jq -e '
    [.backup_assessment[] |
    .same_filesystem_as_root == true] |
    any
' "$OUTPUT_DIR/storage.json" >/dev/null; then

    log_warning "Local backup shares the root filesystem"

    log_warning "Independent backup storage recommended"

fi

# -------------------- STORAGE SECURITY ----------------------

print_section "07. STORAGE SECURITY"

jq .storage_security "$OUTPUT_DIR/storage.json"

print_section "08. STORAGE HEALTH TOOL STATUS"

jq .health_tools "$OUTPUT_DIR/storage.json"

# -------------------- REPORT PERMISSIONS --------------------

print_section "09. REPORT SECURITY PERMISSIONS"

stat -c '%A %a %U:%G %n' \
    "$OUTPUT_DIR" \
    "$OUTPUT_DIR/"*

print_section "10. REPORT LOCATION"

printf '%s\n' "$OUTPUT_DIR"

print_header "STORAGE DISCOVERY COMPLETED"

# ============================================================
# END OF STORAGE DISCOVERY MODULE
# ============================================================
