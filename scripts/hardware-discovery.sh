#!/usr/bin/env bash

# ============================================================
# AKWI - HARDWARE DISCOVERY ENGINE
# Version : 0.3.0
# Mode    : Read-only hardware discovery
# ============================================================

set -Eeuo pipefail
umask 077

# -------------------- SHARED LIBRARY ------------------------

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

# -------------------- INITIALIZATION ------------------------

print_header "AKWI v0.3.0 - HARDWARE DISCOVERY"

validate_project
initialize_directories

require_command python3
require_command jq
require_command sha256sum

# -------------------- OUTPUT CONFIGURATION ------------------

OUTPUT_DIR="$AKWI_DISCOVERY_DIR/hardware"

mkdir -p -- "$OUTPUT_DIR"
chmod 700 "$OUTPUT_DIR"

TEMP_DIR="$(mktemp -d "$OUTPUT_DIR/.pending-XXXXXXXX")"

cleanup() {
    rm -f -- \
        "$TEMP_DIR/hardware.json" \
        "$TEMP_DIR/hardware.txt" \
        "$TEMP_DIR/SHA256SUMS"

    rmdir -- "$TEMP_DIR"
}

trap cleanup EXIT

# -------------------- HARDWARE DISCOVERY --------------------

print_section "01. COLLECT HARDWARE INFORMATION"

python3 - "$TEMP_DIR" "$AKWI_VERSION" <<'PYTHON'

import json
import os
import shutil
import subprocess
import sys

from pathlib import Path
from datetime import datetime, timezone

output_dir = Path(sys.argv[1])
version = sys.argv[2]

collection_status = {}


# ============================================================
# SAFE COMMAND EXECUTION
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
            timeout=15,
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

    except OSError:
        collection_status[name] = "execution_error"
        return None


# ============================================================
# STRUCTURED JSON COMMAND EXECUTION
# ============================================================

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
# SAFE SYSFS ATTRIBUTE READING
# ============================================================

def read_attribute(path):

    try:
        return Path(path).read_text(
            encoding="utf-8"
        ).strip()

    except (OSError, UnicodeError):
        return None


# ============================================================
# 01. PROCESSOR DISCOVERY
# ============================================================

cpu_raw = run_json("cpu", "lscpu", "--json")

cpu_fields = {}


# Handle both flat and nested lscpu JSON structures.
def flatten_cpu(entries):

    for entry in entries:

        field = entry.get("field")

        if field:
            field = field.rstrip(":").strip()
            cpu_fields[field] = entry.get("data")

        flatten_cpu(entry.get("children") or [])


if cpu_raw:
    flatten_cpu(cpu_raw.get("lscpu", []))


def integer(value):

    try:
        return int(value)

    except (ValueError, TypeError):
        return None


def number(value):

    try:
        return float(value)

    except (ValueError, TypeError):
        return None


cpu = {
    "model": cpu_fields.get("Model name"),
    "vendor": cpu_fields.get("Vendor ID"),
    "architecture": cpu_fields.get("Architecture"),
    "logical_processors": integer(
        cpu_fields.get("CPU(s)")
    ),
    "cores_per_socket": integer(
        cpu_fields.get("Core(s) per socket")
    ),
    "threads_per_core": integer(
        cpu_fields.get("Thread(s) per core")
    ),
    "sockets": integer(cpu_fields.get("Socket(s)")),
    "available_processors": integer(
        run("nproc", "nproc")
    ),
    "virtualization": cpu_fields.get("Virtualization"),
    "maximum_frequency_mhz": number(
        cpu_fields.get("CPU max MHz")
    ),
    "minimum_frequency_mhz": number(
        cpu_fields.get("CPU min MHz")
    ),
    "numa_nodes": integer(
        cpu_fields.get("NUMA node(s)")
    ),
    "cache": {
        "l1_data": cpu_fields.get("L1d"),
        "l1_instruction": cpu_fields.get("L1i"),
        "l2": cpu_fields.get("L2"),
        "l3": cpu_fields.get("L3")
    }
}


# ============================================================
# DEDICATED CPU CACHE DISCOVERY - v0.3.1
# ============================================================

cache_raw = run_json(
    "cpu_cache",
    "lscpu",
    "--caches",
    "--json"
)

cache_names = {
    "L1d": "l1_data",
    "L1i": "l1_instruction",
    "L2": "l2",
    "L3": "l3"
}

cache_details = {}

if isinstance(cache_raw, dict):

    for entry in cache_raw.get("caches", []):

        name = entry.get("name")

        if name not in cache_names:
            continue

        key = cache_names[name]

        cache_details[key] = {
            "name": name,
            "individual_size": entry.get("one-size"),
            "aggregate_size": entry.get("all-size"),
            "associativity_ways": entry.get("ways"),
            "type": entry.get("type"),
            "level": entry.get("level"),
            "sets": entry.get("sets"),
            "coherency_size_bytes": entry.get(
                "coherency-size"
            )
        }

        # Preserve the existing aggregate cache fields.
        aggregate = entry.get("all-size")

        if aggregate is not None:
            cpu["cache"][key] = aggregate

cpu["cache_details"] = cache_details

if collection_status.get("cpu_cache") == "success":

    if not cache_details:
        collection_status["cpu_cache"] = "empty"

    elif len(cache_details) < len(cache_names):
        collection_status["cpu_cache"] = "partial"


cores = cpu["cores_per_socket"]
sockets = cpu["sockets"]

cpu["physical_cores"] = (
    cores * sockets
    if cores is not None and sockets is not None
    else None
)


# ============================================================
# 02. MEMORY AND SWAP DISCOVERY
# ============================================================

memory_fields = {}

try:
    with open(
        "/proc/meminfo", encoding="utf-8"
    ) as file:

        for line in file:

            key, value = line.split(":", 1)
            parts = value.split()

            if len(parts) == 2 and parts[1] == "kB":
                memory_fields[key] = int(parts[0]) * 1024

    collection_status["memory"] = "success"

except (OSError, ValueError):
    collection_status["memory"] = "failed"


memory = {
    "total_bytes": memory_fields.get("MemTotal"),
    "available_bytes": memory_fields.get("MemAvailable"),
    "free_bytes": memory_fields.get("MemFree"),
    "cached_bytes": memory_fields.get("Cached"),
    "buffers_bytes": memory_fields.get("Buffers"),
    "swap_total_bytes": memory_fields.get("SwapTotal"),
    "swap_free_bytes": memory_fields.get("SwapFree")
}

if (
    memory["swap_total_bytes"] is not None
    and memory["swap_free_bytes"] is not None
):
    memory["swap_used_bytes"] = (
        memory["swap_total_bytes"]
        - memory["swap_free_bytes"]
    )
else:
    memory["swap_used_bytes"] = None


# ============================================================
# 03. PCI AND GRAPHICS DISCOVERY
# ============================================================

pci_output = run("pci", "lspci", "-nnk")

pci_devices = []
graphics_devices = []

if pci_output is not None:

    current_device = None

    for line in pci_output.splitlines():

        if not line.strip():
            continue

        if not line[0].isspace():

            current_device = {
                "description": line.strip(),
                "kernel_driver": None,
                "kernel_modules": None
            }

            pci_devices.append(current_device)

            if any(
                identifier in line
                for identifier in (
                    "[0300]",
                    "[0302]",
                    "[0380]"
                )
            ):
                graphics_devices.append(current_device)

        elif current_device is not None:

            detail = line.strip()

            if detail.startswith("Kernel driver in use:"):
                current_device["kernel_driver"] = (
                    detail.split(":", 1)[1].strip()
                )

            elif detail.startswith("Kernel modules:"):
                current_device["kernel_modules"] = (
                    detail.split(":", 1)[1].strip()
                )


# ============================================================
# 04. USB HARDWARE DISCOVERY
# ============================================================

usb_output = run("usb", "lsusb")

usb_devices = (
    usb_output.splitlines()
    if usb_output is not None
    else None
)


# ============================================================
# 05. MANUFACTURER AND FIRMWARE
# ============================================================

dmi_path = Path("/sys/class/dmi/id")

allowed_attributes = [
    "sys_vendor",
    "product_name",
    "product_version",
    "board_vendor",
    "board_name",
    "bios_vendor",
    "bios_version",
    "bios_date"
]

manufacturer = {
    attribute: read_attribute(dmi_path / attribute)
    for attribute in allowed_attributes
}

collection_status["manufacturer"] = (
    "success"
    if all(value is not None for value in manufacturer.values())
    else "partial"
    if any(value is not None for value in manufacturer.values())
    else "unavailable"
)


# ============================================================
# 06. THERMAL AND FAN SENSORS
# ============================================================

thermal_sensors = run_json(
    "thermal_sensors",
    "sensors",
    "-j"
)


# ============================================================
# 07. POWER SUPPLY AND BATTERY
# ============================================================

power_devices = []

power_path = Path("/sys/class/power_supply")

for device in sorted(power_path.glob("*")):

    if not device.is_dir():
        continue

    properties = {
        "device": device.name
    }

    for attribute in (
        "type",
        "status",
        "capacity",
        "technology",
        "online"
    ):

        properties[attribute] = read_attribute(
            device / attribute
        )

    power_devices.append(properties)

collection_status["power_supply"] = (
    "success" if power_devices else "not_detected"
)


# ============================================================
# 08. CONSTRUCT UNIFIED HARDWARE INVENTORY
# ============================================================

inventory = {

    "metadata": {
        "project": "AKWI",
        "version": version,
        "module": "hardware-discovery",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "classification": "private-host-specific"
    },

    "cpu": cpu,

    "memory": memory,

    "graphics": {
        "device_count": (
            len(graphics_devices)
            if pci_output is not None
            else None
        ),
        "devices": graphics_devices
    },

    "pci": {
        "device_count": (
            len(pci_devices)
            if pci_output is not None
            else None
        ),
        "devices": pci_devices
    },

    "usb": {
        "device_count": (
            len(usb_devices)
            if usb_devices is not None
            else None
        ),
        "devices": usb_devices
    },

    "manufacturer": manufacturer,

    "thermal_sensors": thermal_sensors,

    "power_supply": power_devices,

    "collection_status": collection_status
}


# ============================================================
# 09. GENERATE JSON REPORT
# ============================================================

with (output_dir / "hardware.json").open(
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
# 10. GENERATE HUMAN-READABLE REPORT
# ============================================================

with (output_dir / "hardware.txt").open(
    "w", encoding="utf-8"
) as file:

    file.write("=" * 60 + "\n")
    file.write("          AKWI HARDWARE DISCOVERY\n")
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
    file.write("          HARDWARE DISCOVERY COMPLETE\n")
    file.write("=" * 60 + "\n")


print("[OK] Hardware collection completed")
print("[OK] JSON report generated")
print("[OK] TXT report generated")

for name, status in collection_status.items():

    if status == "success":
        print(f"[OK] {name}: {status}")
    else:
        print(f"[WARNING] {name}: {status}")

PYTHON

# -------------------- VALIDATE INVENTORY --------------------

print_section "02. VALIDATE HARDWARE INVENTORY"

jq -e '
    .metadata.module == "hardware-discovery" and
    (.cpu | type == "object") and
    (.memory | type == "object") and
    (.graphics | type == "object") and
    (.collection_status | type == "object")
' "$TEMP_DIR/hardware.json" >/dev/null

log_success "JSON structure validated"

# -------------------- CHECKSUM GENERATION -------------------

print_section "03. GENERATE AND VERIFY CHECKSUMS"

(
    cd "$TEMP_DIR"

    sha256sum hardware.json hardware.txt > SHA256SUMS

    sha256sum --strict -c SHA256SUMS
)

# -------------------- FINALIZE REPORTS ----------------------

print_section "04. FINALIZE HARDWARE REPORTS"

chmod 600 "$TEMP_DIR/"*

mv -- "$TEMP_DIR/hardware.json" "$OUTPUT_DIR/"
mv -- "$TEMP_DIR/hardware.txt" "$OUTPUT_DIR/"
mv -- "$TEMP_DIR/SHA256SUMS" "$OUTPUT_DIR/"

log_success "Hardware inventory reports saved"

# -------------------- HARDWARE SUMMARY ----------------------

print_section "05. HARDWARE SUMMARY"

jq '{
    processor: .cpu.model,
    physical_cores: .cpu.physical_cores,
    logical_processors: .cpu.logical_processors,
    memory_gib: (
        .memory.total_bytes |
        if . == null then null else . / 1073741824 end
    ),
    graphics_devices: .graphics.device_count,
    pci_devices: .pci.device_count,
    usb_devices: .usb.device_count,
    manufacturer: .manufacturer.sys_vendor,
    product: .manufacturer.product_name,
    bios_version: .manufacturer.bios_version,
    collection_status: .collection_status
}' "$OUTPUT_DIR/hardware.json"

# -------------------- SECURITY VALIDATION -------------------

print_section "06. REPORT SECURITY PERMISSIONS"

stat -c '%A %a %U:%G %n' \
    "$OUTPUT_DIR" \
    "$OUTPUT_DIR/"*

print_section "07. REPORT LOCATION"

printf '%s\n' "$OUTPUT_DIR"

print_header "HARDWARE DISCOVERY COMPLETED"

# ============================================================
# END OF HARDWARE DISCOVERY MODULE
# ============================================================
