#!/usr/bin/env bash

# ============================================================
# AKWI - OPERATING SYSTEM DISCOVERY MODULE
# Version : 0.3.0
# Mode    : Read-only discovery
# ============================================================

set -Eeuo pipefail
umask 077

# -------------------- SHARED LIBRARY ------------------------

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

# shellcheck source=scripts/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

# -------------------- INITIALIZATION ------------------------

print_header "AKWI v0.3.0 - OPERATING SYSTEM DISCOVERY"

validate_project
initialize_directories

require_command python3
require_command jq
require_command sha256sum

# -------------------- OUTPUT CONFIGURATION ------------------

OUTPUT_DIR="$AKWI_DISCOVERY_DIR/os"

mkdir -p -- "$OUTPUT_DIR"
chmod 700 "$OUTPUT_DIR"

TEMP_DIR="$(mktemp -d "$OUTPUT_DIR/.pending-XXXXXXXX")"

cleanup() {
    rm -f -- "$TEMP_DIR/os.json" \
             "$TEMP_DIR/os.txt" \
             "$TEMP_DIR/SHA256SUMS"
    rmdir -- "$TEMP_DIR"
}

trap cleanup EXIT

# -------------------- SYSTEM DISCOVERY ----------------------

print_section "01. COLLECT OPERATING SYSTEM INFORMATION"

python3 - "$TEMP_DIR" "$AKWI_VERSION" <<'PYTHON'

import json
import locale
import os
import platform
import shutil
import subprocess
import sys

from pathlib import Path
from datetime import datetime, timezone

output_dir = Path(sys.argv[1])
version = sys.argv[2]


# Execute read-only system commands safely.
def run(*args):

    if not shutil.which(args[0]):
        return None

    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=10,
            check=False
        )

        if result.returncode != 0:
            return None

        return result.stdout.strip()

    except (OSError, subprocess.TimeoutExpired):
        return None


# Operating system information.
os_release = platform.freedesktop_os_release()

virtualization = run("systemd-detect-virt")

if virtualization is None:
    if run("systemd-detect-virt", "--quiet") is None:
        # systemd-detect-virt returns 1 on bare metal.
        try:
            result = subprocess.run(
                ["systemd-detect-virt"],
                capture_output=True,
                text=True,
                timeout=10
            )

            if result.returncode == 1:
                virtualization = "none"

        except (OSError, subprocess.TimeoutExpired):
            pass


# Construct the structured inventory.
inventory = {

    "metadata": {
        "project": "AKWI",
        "version": version,
        "module": "os-discovery",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat()
    },

    "operating_system": {
        "name": os_release.get("NAME"),
        "distribution_id": os_release.get("ID"),
        "version": os_release.get("VERSION_ID"),
        "pretty_name": os_release.get("PRETTY_NAME"),
        "os_family": os_release.get("ID_LIKE")
    },

    "kernel": {
        "name": platform.system(),
        "release": platform.release(),
        "version": platform.version()
    },

    "architecture": {
        "machine": platform.machine(),
        "processor": platform.processor() or None,
        "native_package_architecture": run(
            "dpkg", "--print-architecture"
        ),
        "foreign_package_architectures": (
            run("dpkg", "--print-foreign-architectures")
            or ""
        ).splitlines()
    },

    "system": {
        "hostname": platform.node(),
        "boot_time": run("uptime", "-s"),
        "uptime": run("uptime", "-p"),
        "virtualization": virtualization,
        "init_process": run(
            "ps", "-p", "1", "-o", "comm="
        )
    },

    "regional_configuration": {
        "language": os.environ.get("LANG"),
        "locale_override": os.environ.get("LC_ALL"),
        "encoding": locale.getencoding(),
        "timezone": run(
            "timedatectl", "show",
            "--property=Timezone", "--value"
        )
    },

    "shell_environment": {
        "configured_shell": os.environ.get("SHELL"),
        "bash_version": (
            run("bash", "--version") or ""
        ).splitlines()[:1],
        "python_version": platform.python_version()
    }
}


# Generate JSON inventory.
json_file = output_dir / "os.json"

with json_file.open("w", encoding="utf-8") as file:
    json.dump(
        inventory,
        file,
        indent=4,
        ensure_ascii=False
    )
    file.write("\n")


# Generate human-readable TXT inventory.
text_file = output_dir / "os.txt"

with text_file.open("w", encoding="utf-8") as file:

    file.write("=" * 60 + "\n")
    file.write("       AKWI OPERATING SYSTEM DISCOVERY\n")
    file.write("=" * 60 + "\n")

    for number, (section, values) in enumerate(
        inventory.items(), start=1
    ):

        heading = section.replace("_", " ").upper()

        file.write(
            f"\n===== {number:02d}. {heading} =====\n\n"
        )

        for key, value in values.items():

            label = key.replace("_", " ").title()

            if isinstance(value, list):
                value = ", ".join(value) or "None"

            if value is None:
                value = "Unavailable"

            file.write(f"{label:30s}: {value}\n")

    file.write("\n" + "=" * 60 + "\n")
    file.write("             DISCOVERY COMPLETE\n")
    file.write("=" * 60 + "\n")

print("[OK] Operating system information collected")
print("[OK] JSON report generated")
print("[OK] TXT report generated")

PYTHON

# -------------------- INVENTORY VALIDATION ------------------

print_section "02. VALIDATE GENERATED INVENTORY"

jq -e '
    .metadata.module == "os-discovery" and
    (.operating_system | type == "object") and
    (.kernel | type == "object") and
    (.architecture | type == "object")
' "$TEMP_DIR/os.json" >/dev/null

log_success "JSON structure validated"

# -------------------- CHECKSUM GENERATION -------------------

print_section "03. GENERATE INVENTORY CHECKSUMS"

(
    cd "$TEMP_DIR"

    sha256sum os.json os.txt > SHA256SUMS

    sha256sum --strict -c SHA256SUMS
)

# -------------------- FINALIZE REPORTS ----------------------

print_section "04. FINALIZE DISCOVERY REPORTS"

chmod 600 "$TEMP_DIR/"*

mv -- "$TEMP_DIR/os.json" "$OUTPUT_DIR/os.json"
mv -- "$TEMP_DIR/os.txt" "$OUTPUT_DIR/os.txt"
mv -- "$TEMP_DIR/SHA256SUMS" "$OUTPUT_DIR/SHA256SUMS"

log_success "Operating system reports saved"

# -------------------- DISPLAY RESULTS -----------------------

print_section "05. OPERATING SYSTEM INVENTORY"

cat "$OUTPUT_DIR/os.txt"

print_section "06. REPORT SECURITY PERMISSIONS"

stat -c '%A %a %U:%G %n' \
    "$OUTPUT_DIR" "$OUTPUT_DIR/"*

print_section "07. REPORT LOCATION"

printf '%s\n' "$OUTPUT_DIR"

print_header "OPERATING SYSTEM DISCOVERY COMPLETED"

# ============================================================
# END OF OPERATING SYSTEM DISCOVERY MODULE
# ============================================================
