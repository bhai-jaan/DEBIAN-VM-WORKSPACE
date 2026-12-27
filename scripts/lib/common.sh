#!/usr/bin/env bash

# ============================================================
# AKWI - SHARED DISCOVERY LIBRARY
# Version: 0.3.0
# ============================================================

# -------------------- PROJECT CONFIGURATION -----------------

AKWI_VERSION="0.3.0"

AKWI_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"

AKWI_REPORT_DIR="$AKWI_ROOT/reports"
AKWI_LOG_DIR="$AKWI_ROOT/logs"
AKWI_BACKUP_DIR="$AKWI_ROOT/backups"
AKWI_DISCOVERY_DIR="$AKWI_REPORT_DIR/discovery"
AKWI_TIMESTAMP="$(date +%Y%m%d-%H%M%S)"

# -------------------- TERMINAL COLORS ------------------------

GREEN=$'\033[1;32m'
RED=$'\033[1;31m'
CYAN=$'\033[1;36m'
YELLOW=$'\033[1;33m'
BLUE=$'\033[1;34m'
RESET=$'\033[0m'

# -------------------- LOGGING FUNCTIONS -----------------------

log_info() {
    printf '%s[INFO]%s %s\n' "$CYAN" "$RESET" "$*"
}

log_success() {
    printf '%s[OK]%s %s\n' "$GREEN" "$RESET" "$*"
}

log_warning() {
    printf '%s[WARNING]%s %s\n' "$YELLOW" "$RESET" "$*" >&2
}

log_error() {
    printf '%s[ERROR]%s %s\n' "$RED" "$RESET" "$*" >&2
}

# -------------------- VISUAL HEADINGS -------------------------

print_header() {
    printf '\n%s' "$CYAN"
    printf '%s\n' \
        "============================================================"
    printf '  %s\n' "$1"
    printf '%s\n' \
        "============================================================"
    printf '%s\n' "$RESET"
}

print_section() {
    printf '\n%s===== %s =====%s\n' \
        "$BLUE" "$1" "$RESET"
}

# -------------------- COMMAND VALIDATION ----------------------

command_available() {
    command -v "$1" >/dev/null 2>&1
}

require_command() {
    if command_available "$1"; then
        log_success "Available: $1"
        return 0
    fi

    log_error "Required command unavailable: $1"
    return 1
}

# -------------------- PRIVATE STORAGE -------------------------

initialize_directories() {
    umask 077

    mkdir -p -- \
        "$AKWI_REPORT_DIR" \
        "$AKWI_LOG_DIR" \
        "$AKWI_BACKUP_DIR" \
        "$AKWI_DISCOVERY_DIR" || return 1

    chmod 700 -- \
        "$AKWI_REPORT_DIR" \
        "$AKWI_LOG_DIR" \
        "$AKWI_BACKUP_DIR" \
        "$AKWI_DISCOVERY_DIR" || return 1

    log_success "Private storage initialized"
}

# -------------------- PROJECT VALIDATION ----------------------

validate_project() {
    if [[ ! -d "$AKWI_ROOT/.git" ]]; then
        log_error "Git repository not found"
        return 1
    fi

    if [[ ! -f "$AKWI_ROOT/ansible.cfg" ]]; then
        log_error "Ansible configuration not found"
        return 1
    fi

    log_success "AKWI project structure validated"
}

# -------------------- SYSTEM INFORMATION ----------------------

show_environment() {
    print_section "AKWI ENVIRONMENT"

    printf '%-22s : %s\n' \
        "Version" "$AKWI_VERSION" \
        "Project root" "$AKWI_ROOT" \
        "Report directory" "$AKWI_REPORT_DIR" \
        "Discovery directory" "$AKWI_DISCOVERY_DIR" \
        "Log directory" "$AKWI_LOG_DIR" \
        "Backup directory" "$AKWI_BACKUP_DIR" \
        "Execution timestamp" "$AKWI_TIMESTAMP"
}

# ============================================================
# END OF SHARED LIBRARY
# ============================================================
