#!/bin/bash

# Debian and Ubuntu Server Hardening Interactive Script
# Version: 0.82.3 | 2026-12-08
# Changelog:
# - v0.82.3: Clarified sudo password prompts. A local password is required for 'sudo' (SSH password login remains disabled — SSH uses keys only).
# - v0.82.2: Normalize system PATH at startup (/usr/local/sbin, /usr/sbin, /sbin) to fix 'command not found' (e.g., usermod) under minimal root shells.
#            Expand minimal-server dependency checks (ca-certificates, passwd, adduser, iproute2, procps) and refresh Bash command cache after installs.
#            Safely handle missing locales package, text editor fallback in cleanup, and unguarded wget fallback.
# - v0.82.1: OpenSSH 10.4+ / Ubuntu 26.10 sshd -T case-insensitive compatibility.
#            Optimized package installation and eliminated redundant apt-get update calls.
#            Switched to netcat-openbsd and moved skopeo into Docker setup.
#            Fast, resilient public IP detection with timeouts and protocol short-circuiting.
# - v0.82.0: Add safe unattended automation (--config <file> + --quiet) with strict DU_* parser and pre-flight validation.
#            Fix SIGPIPE crash in random password generation under pipefail, ERR/EXIT trap clobbering, and Tailscale key log leak.
#            Prevent SSH/2FA/SUDO_USER lockouts, harden Fail2Ban ufw-probes against spoofed UDP DoS, and add Docker + UFW DOCKER-USER protection.
# - v0.81.4: Fix silent script abort on IPv6-only servers, improve local IP detection and IPv6 route fallbacks.
#            Safely handle immutable/locked /etc/resolv.conf files (common on VPS providers) to prevent aborts during Secure DNS setup.
# - v0.81.3: Switch Fail2Ban UFW banaction to native nftables (nftables-allports) for maximum performance and modern standard compliance.
#            Ensure 'nftables' package is installed for minimal server compatibility.
# - v0.81.2: Switch Fail2Ban UFW banaction to ipset for improved performance when handling large ban lists.
#            Update UFW SSH rule from allow to limit to provide native brute-force protection.
# - v0.81.1: Fix IPv6 connectivity issues with Secure DNS.
#            Implement Docker-compatible IPv6 SLAAC sysctl configuration and enable native IPv6 networking in Docker daemon.
# - v0.81.0: Added optional encrypted DNS (DoT) setup using Quad9 and Cloudflare.
#            Includes automatic installation of systemd-resolved if needed and configuration to block tracking protocols.
# - v0.80.8: Tested and verified compatibility with Ubuntu 26.04 LTS.
#            Gracefully handle swap creation failures to prevent script aborts, ensuring setup carries on.
# - v0.80.7: Choose between tailscale/netbird or both. Improve SSH hardening flow to skip redundant checks if port is unchanged.
# - v0.80.6: Fix Docker config, private Docker network to use a private ip range.
# - v0.80.5: Fixed a crash in timezone validation by checking for files (-f) instead of directories.
#            Resolved unexpected set -e terminations during 'pretty hostname' assignment and SSH port detection.
# - v0.80.4: Warn and finish the script if Docker, Tailscale and Netbird fail to install properly.
# - v0.80.3: Warn about password-less sudo and offer to generate password for the user if they choose to do so.
#            Improve SSH service detection for Debian systems.
# - v0.80.2: Added an optional install of netbird (https://netbird.io/) as an alternative to tailscale.
# - v0.80.1: Added a safety check to trigger the SSH rollback function if user is disconnected during SSH port change, preventing lockout.
#            Implement a check for a validated ssh key for the sudo user before revoking root access.
#            Perform changes to sshd config in a low-lexical-order file (10-hardening.conf) to minimize risk of conflicts with existing provider configs.
# - v0.80.0: Added 2FA, optionally set 2FA for SSH Login.
# - v0.79.1: Added CrowdSec collections install to CrowdSec setup.
# - v0.79.0: Added CrowdSec, now you can choose between fail2ban and CrowdSec for system level firewall.
# - v0.78.5: Switched to using nano as the default editor in .bashrc.
# - v0.78.4: Improved configure_swap to detect swap partitions vs files.
#            Prevents 'fallocate' crashes on physical partitions by offering to disable them or skip.
# - v0.78.3: Update the summary to try to show the right environment detection based on finding personal VMs and cloud VPS.
#            Run update & upgrade in the final step to ensure system is fully updated after restart.
# - v0.78.2: In configure_system set chosen hostname from collect_config in the /etc/hosts
# - v0.78.1: Collect config failure fixed on IPv6 only VPS.
# - v0.78: Script tries to handles different environments: Direct Public IP, NAT/Router and Local VM only
#          The configure_ssh function provides context-aware instructions based on different environments.
#          In setup_user handle if group exists but user doesn't - attach user to existing group.
# - v0.77.2: Fixed an unbound variable for SSH when on a local virtual machine;
#            check_dependencies should come before check_system to keep minimal servers from failing.
# - v0.77.1: Auto SSH connection whitelist feat & whitelist deduplication.
# - v0.77: User-configurable ignoreip functionality for configure_fail2ban function.
#          Add a few more core packages in install_packages function.
# - v0.76: Improve the flexibility of the built-in Docker daemon.json file to prevent any potential Docker issues.
# - v0.75: Updated Docker daemon.json file to be more secure.
# - v0.74: Add optional dtop (https://github.com/amir20/dtop) after docker installation.
#.         Update .bashrc
# - v0.73: Revised/improved logic in .bashrc for memory and system updates.
# - v0.72: Added configure_custom_bashrc() function that creates and installs a feature-rich .bashrc file during user creation.
# - v0.71: Simplify test backup function to work reliably with Hetzner storagebox
# - v0.70.1: Fix SSH port validation and improve firewall handling during SSH port transitions.
# - v0.70: Option to remove cloud VPS provider packages (like cloud-init).
#          New operational modes: --cleanup-preview, --cleanup-only, --skip-cleanup.
#          Add help and usage instructions with --help flag.
#          Improve SSH port validation and rollback logic.
# - v0.69: Ensure .ssh directory ownership is set for new user.
# - v0.68: Enable UFW IPv6 support if available
# - v0.67: Do not log taiscale auth key in log file
# - v0.66: While configuring and in the summary, display both IPv6 and IPv4.
# - v0.65: If reconfigure locales - apply newly configured locale to the current environment.
# - v0.64: Tested at Debian 13 to confirm it works as expected
# - v0.63: Added ssh install in key packages
# - v0.62: Added fix for fail2ban by creating empty ufw log file
# - v0.61: Display Lynis suggestions in summary, hide tailscale auth key, cleanup temp files
# - v0.60: CI for shellcheck
# - v0.59: Add a new optional function that applies a set of recommended sysctl security settings to harden the kernel.
#          Script can now check for update and can run self-update.
# - v0.58: improved fail2ban to parse ufw logs
# - v0.57: Fix for silent failure at test_backup()
#          Option to choose which directories to back up.
# - v0.56: Make tailscale config optional
# - v0.55: Improving setup_user() - ssh-keygen replaced the option to skip ssh key
# - v0.54: Fix for rollback_ssh_changes() - more reliable on newer Ubuntu
#          Better error message if script is executed by non-root or without sudo
# - v0.53: Fix for test_backup() - was failing if run as non root sudo user
# - v0.52: Roll-back SSH config on failure to configure SSH port, confirmed SSH config support for Ubuntu 24.10
# - v0.51: corrected repo links
# - v0.50: versioning format change and repo name change
# - v4.3: Add SHA256 integrity verification
# - v4.2: Added Security Audit Tools (Integrating Lynis and Optionally Debsecan) & option to do Backup Testing
#         Fixed debsecan compatibility (Debian-only), added global BACKUP_LOG, added backup testing
# - v4.1: Added tailscale config to connect to tailscale or headscale server
# - v4.0: Added automated backup config. Mainly for Hetzner Storage Box but can be used for any rsync/SSH enabled remote solution.
# - v3.*: Improvements to script flow and fixed bugs which were found in tests at Oracle Cloud
#
# Description:
# This script provisions and hardens a fresh Debian 12 or Ubuntu server with essential security
# configurations, user management, SSH hardening, firewall setup, and optional features
# like Docker and Tailscale and automated backups to Hetzner storage box or any rsync location.
# It is designed to be idempotent, safe.
# README at GitHub: https://github.com/buildplan/du_setup/blob/main/README.md
#
# Prerequisites:
# - Run as root on a fresh Debian 12 or Ubuntu server (e.g., sudo ./du_setup.sh or run as root -E ./du_setup.sh).
# - Internet connectivity is required for package installation.
#
# Usage:
#   Download: wget https://raw.githubusercontent.com/buildplan/du_setup/refs/heads/main/du_setup.sh
#   Make it executable: chmod +x du_setup.sh
#   Run it: sudo -E ./du_setup.sh [--config <file>] [--quiet]
#
# Options:
#   --config <file>: Load DU_* configuration variables for automated or pre-filled runs.
#   --quiet: Suppress interactive prompts using DU_* config/env values and safe defaults.
#
# Notes:
# - The script creates a log file in /var/log/du_setup_*.log.
# - Critical configurations are backed up before modification. Backup files are at /root/setup_harden_backup_*.
# - A new admin user is created with a mandatory password or SSH key for authentication.
# - Root SSH login is disabled; all access is via the new user with sudo privileges.
# - The user will be prompted to select a timezone, swap size, and custom firewall ports.
# - A reboot is recommended at the end to apply all changes.
# - Test the script in a VM before production use.
#
# Troubleshooting:
# - Check the log file for errors if the script fails.
# - If SSH access is lost, use the server console to restore /etc/ssh/sshd_config.backup_*.
# - Ensure sufficient disk space (>2GB) for swap file creation.

set -euo pipefail

# Ensure standard system and admin binary directories are in PATH.
# Minimal Debian/Ubuntu root environments (e.g., 'su' without '-', 'sudo su', or non-login SSH)
# often omit /usr/sbin and /sbin, breaking commands such as usermod, adduser, ufw, sshd, and sysctl.
ensure_system_path() {
    local dir
    for dir in /usr/local/sbin /usr/sbin /sbin /usr/local/bin /usr/bin /bin; do
        case ":${PATH:-}:" in
            *":${dir}:"*) ;;
            *) PATH="${PATH:+${PATH}:}${dir}" ;;
        esac
    done
    export PATH
}
ensure_system_path

# --- Update Configuration ---
CURRENT_VERSION="0.82.3"
SCRIPT_URL="https://raw.githubusercontent.com/buildplan/du_setup/refs/heads/main/du_setup.sh"
CHECKSUM_URL="${SCRIPT_URL}.sha256"

# --- GLOBAL VARIABLES & CONFIGURATION ---

# --- Colors for output ---
if command -v tput >/dev/null 2>&1 && tput setaf 1 >/dev/null 2>&1; then
    RED=$(tput setaf 1)
    GREEN=$(tput setaf 2)
    YELLOW="$(tput bold)$(tput setaf 3)"
    BLUE=$(tput setaf 4)
    PURPLE=$(tput setaf 5)
    CYAN=$(tput setaf 6)
    BOLD=$(tput bold)
    NC=$(tput sgr0)
else
    RED=$'\e[0;31m'
    GREEN=$'\e[0;32m'
    YELLOW=$'\e[1;33m'
    BLUE=$'\e[0;34m'
    PURPLE=$'\e[0;35m'
    CYAN=$'\e[0;36m'
    NC=$'\e[0m'
    BOLD=$'\e[1m'
fi


# Script variables
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_FILE="/var/log/du_setup_$(date +%Y%m%d_%H%M%S).log"
BACKUP_LOG="/var/log/backup_rsync.log"
REPORT_FILE="/var/log/du_setup_report_$(date +%Y%m%d_%H%M%S).txt"
VERBOSE=true
BACKUP_DIR="/root/setup_harden_backup_$(date +%Y%m%d_%H%M%S)"
ORIGINAL_ARGS="$*"
CONFIG_FILE=""
RUN_TMP_DIR=""
DTOP_TMP_INSTALLER=""

CLEANUP_PREVIEW=false # If true, show what would be cleaned up without making changes
CLEANUP_ONLY=false # If true, only perform cleanup tasks
SKIP_CLEANUP=false # If true, skip cleanup tasks

USERNAME=""
USER_EXISTS=false
SERVER_NAME=""
PRETTY_NAME=""
OS_PRETTY_NAME="Unknown"
SSH_PORT=""
TIMEZONE="Etc/UTC"
GENERATED_SUDO_PASS_FILE=""
SUDO_PASSWORD_STATUS=""

DETECTED_VIRT_TYPE=""
DETECTED_MANUFACTURER=""
DETECTED_PRODUCT=""
DETECTED_BIOS_VENDOR="unknown"
IS_CONTAINER=false
ENVIRONMENT_TYPE="unknown"
DETECTED_PROVIDER_NAME=""

SERVER_IP_V4="Unknown"
SERVER_IP_V6="Not available"
LOCAL_IP_V4=""

SSHD_BACKUP_FILE=""
LOCAL_KEY_ADDED=false
SSH_SERVICE=""
ID="" # This will be populated from /etc/os-release
FAILED_SERVICES=()
PREVIOUS_SSH_PORT=""

IDS_INSTALLED=""
TWO_FACTOR_ENABLED="false"

DOCKER_INSTALL_WARN=false
DOCKER_SANITY_WARN=false
DOCKER_UFW_HARDENED=false
TAILSCALE_INSTALL_WARN=false
NETBIRD_INSTALL_WARN=false

AUDIT_RAN=false
AUDIT_LOG=""
HARDENING_INDEX=""
DEBSECAN_VULNS="Not run"
KEY_COPY_CHOICE="2"
TS_COMMAND=""

# --- --help ---
show_usage() {
    printf "\n"
    printf "%s%s%s\n" "$CYAN" "Debian/Ubuntu Server Setup & Hardening Script" "$NC"

    printf "\n%sUsage:%s\n" "$BOLD" "$NC"
    printf "  sudo -E %s [OPTIONS]\n" "$(basename "$0")"

    printf "\n%sDescription:%s\n" "$BOLD" "$NC"
    printf "  This script provisions a fresh Debian or Ubuntu server with secure base configurations.\n"
    printf "  It handles updates, firewall, SSH hardening, user creation, and optional tools.\n"

    printf "\n%sOperational Modes:%s\n" "$BOLD" "$NC"
    printf "  %-22s %s\n" "--cleanup-preview" "Show which provider packages/users would be cleaned without making changes."
    printf "  %-22s %s\n" "--cleanup-only" "Run only the provider cleanup function (for existing servers)."

    printf "\n%sModifiers:%s\n" "$BOLD" "$NC"
    printf "  %-22s %s\n" "--config <file>" "Load DU_* automation variables from an environment file."
    printf "  %-22s %s\n" "--skip-cleanup" "Skip provider cleanup entirely during a full setup run."
    printf "  %-22s %s\n" "--quiet" "Suppress interactive prompts using --config / DU_* env vars and safe defaults."
    printf "  %-22s %s\n" "-h, --help" "Display this help message and exit."

    printf "\n%sUsage Examples:%s\n" "$BOLD" "$NC"
    printf "  # Run the full interactive setup\n"
    printf "  %ssudo -E ./%s%s\n\n" "$YELLOW" "$(basename "$0")" "$NC"
    printf "  # Preview provider cleanup actions without applying them\n"
    printf "  %ssudo -E ./%s --cleanup-preview%s\n\n" "$YELLOW" "$(basename "$0")" "$NC"
    printf "  # Run a full setup but skip the provider cleanup step\n"
    printf "  %ssudo -E ./%s --skip-cleanup%s\n\n" "$YELLOW" "$(basename "$0")" "$NC"
    printf "  # Run unattended in quiet mode with an environment file\n"
    printf "  %ssudo -E ./%s --config ./du_setup.env --quiet%s\n" "$YELLOW" "$(basename "$0")" "$NC"

    printf "\n%sImportant Notes:%s\n" "$BOLD" "$NC"
    printf "  - The -E flag preserves your environment variables (recommended)\n"
    printf "  - See %sdu_setup.env.example%s for all supported DU_* automation variables\n" "$BOLD" "$NC"
    printf "  - Logs are saved to %s/var/log/du_setup_*.log%s\n" "$BOLD" "$NC"
    printf "  - Backups of modified configs are in %s/root/setup_harden_backup_*%s\n" "$BOLD" "$NC"
    printf "  - For full documentation, see the project repository:\n"
    printf "    %s%s%s\n" "$CYAN" "https://github.com/buildplan/du_setup" "$NC"

    printf "\n"
    exit 0
}

# --- SAFE ENVIRONMENT CONFIG LOADER ---
load_config_file() {
    local cfg_file="$1"
    if [[ ! -f "$cfg_file" || ! -r "$cfg_file" ]]; then
        printf '%s\n' "${RED}✗ Configuration file not found or not readable: $cfg_file${NC}" >&2
        exit 1
    fi

    local line key val
    local line_num=0
    while IFS= read -r line || [[ -n "$line" ]]; do
        (( line_num += 1 ))
        line="${line%$'\r'}"
        line="${line#"${line%%[![:space:]]*}"}"
        if [[ -z "$line" || "$line" == \#* ]]; then
            continue
        fi
        if [[ "$line" == export[[:space:]]* ]]; then
            line="${line#export}"
            line="${line#"${line%%[![:space:]]*}"}"
        fi
        if [[ ! "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
            printf '%s\n' "${RED}✗ Invalid syntax in $cfg_file on line $line_num (expected DU_VAR=value).${NC}" >&2
            exit 1
        fi
        key="${BASH_REMATCH[1]}"
        val="${BASH_REMATCH[2]}"
        if [[ ! "$key" =~ ^DU_[A-Z0-9_]+$ ]]; then
            printf '%s\n' "${RED}✗ Unsupported variable '$key' in $cfg_file (line $line_num). Only DU_* variables are permitted.${NC}" >&2
            exit 1
        fi
        if [[ "$val" =~ ^\"([^\"]*)\"[[:space:]]*(#.*)?$ ]]; then
            val="${BASH_REMATCH[1]}"
        elif [[ "$val" =~ ^\'([^\']*)\'[[:space:]]*(#.*)?$ ]]; then
            val="${BASH_REMATCH[1]}"
        else
            if [[ "$val" =~ ^([^#]*[^[:space:]#])[[:space:]]+#.*$ ]]; then
                val="${BASH_REMATCH[1]}"
            elif [[ "$val" =~ ^[[:space:]]*#.*$ ]]; then
                val=""
            fi
            val="${val%"${val##*[![:space:]]}"}"
        fi
        # Preserve explicit CLI/environment overrides if already set
        if ! declare -p "$key" >/dev/null 2>&1; then
            printf -v "$key" '%s' "$val"
            export "${key?}"
        fi
    done < "$cfg_file"
}

# --- PARSE ARGUMENTS ---
while [[ $# -gt 0 ]]; do
    case $1 in
        --quiet) VERBOSE=false; shift ;;
        --config)
            if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == --* ]]; then
                printf '%s\n' "${RED}✗ Error: --config requires a file path argument.${NC}" >&2
                exit 1
            fi
            CONFIG_FILE="$2"
            shift 2
            ;;
        --config=*)
            CONFIG_FILE="${1#*=}"
            if [[ -z "$CONFIG_FILE" ]]; then
                printf '%s\n' "${RED}✗ Error: --config requires a non-empty file path.${NC}" >&2
                exit 1
            fi
            shift
            ;;
        --cleanup-preview) CLEANUP_PREVIEW=true; shift ;;
        --cleanup-only) CLEANUP_ONLY=true; shift ;;
        --skip-cleanup) SKIP_CLEANUP=true; shift ;;
        -h|--help) show_usage ;;
        *)
            printf '%s\n' "${RED}✗ Error: Unknown option '$1'. Run '$(basename "$0") --help' for usage.${NC}" >&2
            exit 1
            ;;
    esac
done

if [[ -n "$CONFIG_FILE" ]]; then
    load_config_file "$CONFIG_FILE"
fi

# --- Root Check ---
if [[ $EUID -ne 0 ]]; then
    printf "\n"
    printf "%s✗ You are running as user '%s'. This script must be run as root.%s\n" "$RED" "$(whoami)" "$NC"
    printf "\n"
    printf "This script makes system-level changes including:\n"
    printf "  - Package installation/removal\n"
    printf "  - Firewall configuration\n"
    printf "  - SSH hardening\n"
    printf "  - User account management\n"
    printf "\n"
    printf "Choose one of the following methods to run this script:\n"
    printf "\n"
    printf "%s%sRun with sudo (-E preserves environment):%s\n" "$BOLD" "$GREEN" "$NC"
    if [[ -n "$ORIGINAL_ARGS" ]]; then
        printf "  %ssudo -E %s %s%s\n" "$CYAN" "$0" "$ORIGINAL_ARGS" "$NC"
    else
        printf "  %ssudo -E %s%s\n" "$CYAN" "$0" "$NC"
    fi
    printf "\n"
    printf "%s%sAlternative methods:%s\n" "$BOLD" "$YELLOW" "$NC"
    printf "  %ssudo -i%s     # Switch to root with a full login PATH (or: su -)\n" "$CYAN" "$NC"
    if [[ -n "$ORIGINAL_ARGS" ]]; then
        printf "  And run: %s%s %s%s\n" "$CYAN" "$0" "$ORIGINAL_ARGS" "$NC"
    else
        printf "  And run: %s%s%s\n" "$CYAN" "$0" "$NC"
    fi
    printf "\n"
    exit 1
fi

# --- LOGGING & PRINT FUNCTIONS ---

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $1" >> "$LOG_FILE"
}

print_header() {
    [[ $VERBOSE == false ]] && return
    printf '\n'
    printf '%s\n' "${CYAN}╔═════════════════════════════════════════════════════════════════╗${NC}"
    printf '%s\n' "${CYAN}║                                                                 ║${NC}"
    printf '%s\n' "${CYAN}║       DEBIAN/UBUNTU SERVER SETUP AND HARDENING SCRIPT           ║${NC}"
    printf '%s\n' "${CYAN}║                      v0.82.3 | 2026-12-09                       ║${NC}"
    printf '%s\n' "${CYAN}║                                                                 ║${NC}"
    printf '%s\n' "${CYAN}╚═════════════════════════════════════════════════════════════════╝${NC}"
    printf '\n'
}

print_section() {
    [[ $VERBOSE == false ]] && return
    printf '\n%s\n' "${BLUE}▓▓▓ $1 ▓▓▓${NC}" | tee -a "$LOG_FILE"
    printf '%s\n' "${BLUE}$(printf '═%.0s' {1..65})${NC}"
}

print_success() {
    [[ $VERBOSE == false ]] && return
    printf '%s\n' "${GREEN}✓ $1${NC}" | tee -a "$LOG_FILE"
}

print_error() {
    printf '%s\n' "${RED}✗ $1${NC}" | tee -a "$LOG_FILE"
}

print_warning() {
    [[ $VERBOSE == false ]] && return
    printf '%s\n' "${YELLOW}⚠ $1${NC}" | tee -a "$LOG_FILE"
}

print_info() {
    [[ $VERBOSE == false ]] && return
    printf '%s\n' "${PURPLE}ℹ $1${NC}" | tee -a "$LOG_FILE"
}

print_separator() {
    local header_text="$1"
    local color="${2:-$YELLOW}"
    local separator_char="${3:-=}"

    printf '%s\n' "${color}${header_text}${NC}"
    printf "${separator_char}%.0s" $(seq 1 ${#header_text})
    printf '\n'
}

# --- CLEANUP HELPER FUNCTIONS ---

execute_check() {
    "$@"
}

execute_command() {
    local cmd_string="$*"

    if [[ "$CLEANUP_PREVIEW" == "true" ]]; then
        printf '%s Would execute: %s\n' "${CYAN}[PREVIEW]${NC}" "${BOLD}$cmd_string${NC}" | tee -a "$LOG_FILE"
        return 0
    else
        "$@"
        return $?
    fi
}

# --- ENVIRONMENT DETECTION (Cloud VPS or Trusted VM) ---

detect_environment() {
    local VIRT_TYPE=""
    local MANUFACTURER=""
    local PRODUCT=""
    local IS_CLOUD_VPS=false

    # systemd-detect-virt
    if command -v systemd-detect-virt &>/dev/null; then
        VIRT_TYPE=$(systemd-detect-virt 2>/dev/null || echo "none")
    fi

    # dmidecode for hardware info
    if command -v dmidecode &>/dev/null && [[ $(id -u) -eq 0 ]]; then
        MANUFACTURER=$(dmidecode -s system-manufacturer 2>/dev/null | tr '[:upper:]' '[:lower:]' || echo "unknown")
        PRODUCT=$(dmidecode -s system-product-name 2>/dev/null | tr '[:upper:]' '[:lower:]' || echo "unknown")
    fi

    # Check /sys/class/dmi/id/ (fallback, doesn't require dmidecode)
    if [[ -z "$MANUFACTURER" || "$MANUFACTURER" == "unknown" ]]; then
        if [[ -r /sys/class/dmi/id/sys_vendor ]]; then
            MANUFACTURER=$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/sys_vendor 2>/dev/null || echo "unknown")
        fi
    fi

    if [[ -z "$PRODUCT" || "$PRODUCT" == "unknown" ]]; then
        if [[ -r /sys/class/dmi/id/product_name ]]; then
            PRODUCT=$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_name 2>/dev/null || echo "unknown")
        fi
    fi

    if command -v dmidecode &>/dev/null && [[ $(id -u) -eq 0 ]]; then
        DETECTED_BIOS_VENDOR=$(dmidecode -s bios-vendor 2>/dev/null | tr '[:upper:]' '[:lower:]' || echo "unknown")
    elif [[ -r /sys/class/dmi/id/bios_vendor ]]; then
        DETECTED_BIOS_VENDOR=$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/bios_vendor 2>/dev/null || echo "unknown")
    fi

    # Cloud provider detection patterns
    local CLOUD_PATTERNS=(
        # VPS/Cloud Providers
        "digitalocean"
        "linode"
        "vultr"
        "hetzner"
        "ovh"
        "scaleway"
        "contabo"
        "netcup"
        "ionos"
        "hostinger"
        "racknerd"
        "upcloud"
        "dreamhost"
        "kimsufi"
        "online.net"
        "equinix metal"
        "lightsail"
        "scaleway"
        # Major Cloud Platforms
        "amazon"
        "amazon ec2"
        "aws"
        "google"
        "gce"
        "google compute engine"
        "microsoft"
        "azure"
        "oracle cloud"
        "alibaba"
        "tencent"
        "rackspace"
        # Virtualization indicating cloud VPS
        "droplet"
        "linodekvm"
        "kvm"
        "openstack"
    )

    # Check if manufacturer or product matches cloud patterns
    for pattern in "${CLOUD_PATTERNS[@]}"; do
        if [[ "$MANUFACTURER" == *"$pattern"* ]] || [[ "$PRODUCT" == *"$pattern"* ]]; then
            IS_CLOUD_VPS=true
            break
        fi
    done

    # Additional checks based on virtualization type
    case "$VIRT_TYPE" in
        kvm|qemu)
            if [[ -z "$IS_CLOUD_VPS" ]] || [[ "$IS_CLOUD_VPS" == "false" ]]; then
                if [[ -d /etc/cloud/cloud.cfg.d ]] && grep -qE "(Hetzner|DigitalOcean|Vultr|OVH)" /etc/cloud/cloud.cfg.d/* 2>/dev/null; then
                    IS_CLOUD_VPS=true
                fi
            fi
            ;;
        vmware)
            IS_CLOUD_VPS=false
            ;;
        oracle|virtualbox)
            IS_CLOUD_VPS=false
            ;;
        xen)
            IS_CLOUD_VPS=true
            ;;
        hyperv|microsoft)
            if [[ "$MANUFACTURER" == *"microsoft"* ]] && [[ "$PRODUCT" == *"virtual machine"* ]]; then
                IS_CLOUD_VPS=false
            fi
            ;;
        none)
            IS_CLOUD_VPS=false
            ;;
    esac

    # Determine environment type based on detection
    if [[ "$VIRT_TYPE" == "none" ]]; then
        ENVIRONMENT_TYPE="bare-metal"
    elif [[ "$IS_CLOUD_VPS" == "true" ]]; then
        ENVIRONMENT_TYPE="commercial-cloud"
    elif [[ "$VIRT_TYPE" =~ ^(kvm|qemu)$ ]]; then
        if [[ "$MANUFACTURER" == "qemu" && "$PRODUCT" =~ ^(standard pc|pc-|pc ) ]]; then
            ENVIRONMENT_TYPE="uncertain-kvm"
        else
            ENVIRONMENT_TYPE="commercial-cloud"
        fi
    elif [[ "$VIRT_TYPE" =~ ^(vmware|virtualbox|oracle)$ ]]; then
        ENVIRONMENT_TYPE="personal-vm"
    elif [[ "$VIRT_TYPE" == "xen" ]]; then
        ENVIRONMENT_TYPE="uncertain-xen"
    else
        ENVIRONMENT_TYPE="unknown"
    fi

    DETECTED_PROVIDER_NAME=""
    case "$ENVIRONMENT_TYPE" in
        commercial-cloud)
            if [[ "$MANUFACTURER" =~ digitalocean ]]; then
                DETECTED_PROVIDER_NAME="DigitalOcean"
            elif [[ "$MANUFACTURER" =~ hetzner ]]; then
                DETECTED_PROVIDER_NAME="Hetzner Cloud"
            elif [[ "$MANUFACTURER" =~ vultr ]]; then
                DETECTED_PROVIDER_NAME="Vultr"
            elif [[ "$MANUFACTURER" =~ linode || "$PRODUCT" =~ akamai ]]; then
                DETECTED_PROVIDER_NAME="Linode/Akamai"
            elif [[ "$MANUFACTURER" =~ ovh ]]; then
                DETECTED_PROVIDER_NAME="OVH"
            elif [[ "$MANUFACTURER" =~ amazon || "$PRODUCT" =~ "ec2" ]]; then
                DETECTED_PROVIDER_NAME="Amazon Web Services (AWS)"
            elif [[ "$MANUFACTURER" =~ google ]]; then
                DETECTED_PROVIDER_NAME="Google Cloud Platform"
            elif [[ "$MANUFACTURER" =~ microsoft ]]; then
                DETECTED_PROVIDER_NAME="Microsoft Azure"
            else
                DETECTED_PROVIDER_NAME="Cloud VPS Provider"
            fi
            ;;
        personal-vm)
            if [[ "$VIRT_TYPE" == "virtualbox" || "$MANUFACTURER" =~ innotek ]]; then
                DETECTED_PROVIDER_NAME="VirtualBox"
            elif [[ "$VIRT_TYPE" == "vmware" ]]; then
                DETECTED_PROVIDER_NAME="VMware"
            else
                DETECTED_PROVIDER_NAME="Personal VM"
            fi
            ;;
        uncertain-kvm)
            DETECTED_PROVIDER_NAME="KVM/QEMU Hypervisor"
            ;;
    esac

    # Export results as global variables
    export ENVIRONMENT_TYPE
    DETECTED_VIRT_TYPE="$VIRT_TYPE"
    DETECTED_MANUFACTURER="$MANUFACTURER"
    DETECTED_PRODUCT="$PRODUCT"
    DETECTED_BIOS_VENDOR="${DETECTED_BIOS_VENDOR:-unknown}"

    log "Environment detection: VIRT=$VIRT_TYPE, MANUFACTURER=$MANUFACTURER, PRODUCT=$PRODUCT, IS_CLOUD=$IS_CLOUD_VPS, TYPE=$ENVIRONMENT_TYPE"
}

cleanup_provider_packages() {
    print_section "Provider Package Cleanup (Optional)"

    # --quiet mode check
    if [[ "$VERBOSE" == "false" ]]; then
        print_warning "Provider cleanup cannot be run in --quiet mode due to its interactive nature. Skipping."
        log "Provider cleanup skipped due to --quiet mode."
        return 0
    fi

    # Validate required variables
    if [[ -z "${LOG_FILE:-}" ]]; then
        LOG_FILE="/var/log/du_setup_$(date +%Y%m%d_%H%M%S).log"
        echo "Warning: LOG_FILE not set, using: $LOG_FILE"
    fi

    if [[ -z "${USERNAME:-}" ]]; then
        USERNAME="${SUDO_USER:-root}"
        log "USERNAME defaulted to '$USERNAME' for cleanup-only mode"
    fi

    if [[ -z "${BACKUP_DIR:-}" ]]; then
        BACKUP_DIR="/root/setup_harden_backup_$(date +%Y%m%d_%H%M%S)"
        mkdir -p "$BACKUP_DIR"
        log "Created backup directory: $BACKUP_DIR"
    fi

    # Ensure cleanup mode variables are set
    CLEANUP_PREVIEW="${CLEANUP_PREVIEW:-false}"
    CLEANUP_ONLY="${CLEANUP_ONLY:-false}"
    VERBOSE="${VERBOSE:-true}"

    # Detect environment first
    detect_environment

    # Display environment information
    printf '%s\n' "${CYAN}=== Environment Detection ===${NC}"
    printf 'Virtualization Type: %s\n' "${DETECTED_VIRT_TYPE:-unknown}"
    printf 'System Manufacturer: %s\n' "${DETECTED_MANUFACTURER:-unknown}"
    printf 'Product Name: %s\n' "${DETECTED_PRODUCT:-unknown}"
    printf 'Environment Type: %s\n' "${ENVIRONMENT_TYPE:-unknown}"
    if [[ -n "${DETECTED_BIOS_VENDOR}" && "${DETECTED_BIOS_VENDOR}" != "unknown" ]]; then
        printf 'BIOS Vendor: %s\n' "${DETECTED_BIOS_VENDOR}"
    fi
    if [[ -n "${DETECTED_PROVIDER_NAME}" ]]; then
        printf 'Detected Provider: %s\n' "${DETECTED_PROVIDER_NAME}"
    fi
    printf '\n'

    # Determine recommendation based on three-way detection
    local CLEANUP_RECOMMENDED=false
    local DEFAULT_ANSWER="n"
    local RECOMMENDATION_TEXT=""
    local ENVIRONMENT_CONFIDENCE="${ENVIRONMENT_CONFIDENCE:-low}"

    case "$ENVIRONMENT_TYPE" in
        commercial-cloud)
            CLEANUP_RECOMMENDED=true
            DEFAULT_ANSWER="y"
            printf '%s\n' "${YELLOW}☁  Commercial Cloud VPS Detected${NC}"
            if [[ -n "${DETECTED_PROVIDER_NAME}" ]]; then
                printf 'Provider: %s\n' "${CYAN}${DETECTED_PROVIDER_NAME}${NC}"
            fi
            printf 'This is a commercial VPS from an external provider.\n'
            RECOMMENDATION_TEXT="Provider cleanup is ${BOLD}RECOMMENDED${NC} for security."
            printf '%s\n' "$RECOMMENDATION_TEXT"
            printf 'Providers may install monitoring agents, pre-configured users, and management tools.\n'
            ;;

        uncertain-kvm)
            CLEANUP_RECOMMENDED=false
            DEFAULT_ANSWER="n"
            printf '%s\n' "${YELLOW}⚠  KVM/QEMU Virtualization Detected (Uncertain)${NC}"
            printf 'This environment could be:\n'
            printf '  %s A commercial cloud provider VPS (Hetzner, Vultr, OVH, smaller providers)\n' "${CYAN}•${NC}"
            printf '  %s A personal VM on Proxmox, KVM, or QEMU\n' "${CYAN}•${NC}"
            printf '  %s A VPS from a regional/unlisted provider\n' "${CYAN}•${NC}"
            printf '\n'
            RECOMMENDATION_TEXT="Cleanup is ${BOLD}OPTIONAL${NC} - review packages carefully before proceeding."
            printf '%s\n' "$RECOMMENDATION_TEXT"
            printf 'If this is a commercial VPS, cleanup is recommended.\n'
            printf 'If you control the hypervisor (Proxmox/KVM), cleanup is optional.\n'
            ;;

        personal-vm)
            CLEANUP_RECOMMENDED=false
            DEFAULT_ANSWER="n"
            printf '%s\n' "${CYAN}ℹ  Personal/Private Virtualization Detected${NC}"
            if [[ -n "${DETECTED_PROVIDER_NAME}" ]]; then
                printf 'Platform: %s\n' "${CYAN}${DETECTED_PROVIDER_NAME}${NC}"
            fi
            printf 'This appears to be a personal VM (VirtualBox, VMware Workstation, etc.)\n'
            RECOMMENDATION_TEXT="Provider cleanup is ${BOLD}NOT RECOMMENDED${NC} for trusted environments."
            printf '%s\n' "$RECOMMENDATION_TEXT"
            printf 'If you control the hypervisor/host, you likely don'\''t need cleanup.\n'
            ;;

        bare-metal)
            printf '%s\n' "${GREEN}✓ Bare Metal Server Detected${NC}"
            printf 'This appears to be a physical (bare metal) server.\n'
            RECOMMENDATION_TEXT="Provider cleanup is ${BOLD}NOT NEEDED${NC} for bare metal."
            printf '%s\n' "$RECOMMENDATION_TEXT"
            printf 'No virtualization layer detected - skipping cleanup.\n'
            log "Provider package cleanup skipped: bare metal server detected."
            return 0
            ;;

        uncertain-xen|unknown|*)
            CLEANUP_RECOMMENDED=false
            DEFAULT_ANSWER="n"
            printf '%s\n' "${YELLOW}⚠  Virtualization Environment: Uncertain${NC}"
            printf 'Could not definitively identify the hosting provider or environment.\n'
            RECOMMENDATION_TEXT="Cleanup is ${BOLD}OPTIONAL${NC} - proceed with caution."
            printf '%s\n' "$RECOMMENDATION_TEXT"
            printf 'Review packages carefully before removing anything.\n'
            ;;
    esac
    printf '\n'

    # Decision point based on environment and flags
    if [[ "$CLEANUP_PREVIEW" == "false" ]] && [[ "$CLEANUP_ONLY" == "false" ]]; then
        local PROMPT_TEXT=""

        if [[ "$ENVIRONMENT_TYPE" == "commercial-cloud" ]]; then
            PROMPT_TEXT="Run provider package cleanup? (Recommended for cloud VPS)"
        elif [[ "$ENVIRONMENT_TYPE" == "uncertain-kvm" ]]; then
            PROMPT_TEXT="Run provider package cleanup? (Verify your environment first)"
        else
            PROMPT_TEXT="Run provider package cleanup? (Not recommended for trusted environments)"
        fi

        if ! confirm "$PROMPT_TEXT" "$DEFAULT_ANSWER"; then
            print_info "Skipping provider package cleanup."
            log "Provider package cleanup skipped by user (environment: $ENVIRONMENT_TYPE)."
            return 0
        fi

        # Extra warning for non-cloud environments
        if [[ "$CLEANUP_RECOMMENDED" == "false" ]] && [[ "$ENVIRONMENT_TYPE" != "uncertain-kvm" ]]; then
            echo
            print_warning "⚠  You chose to run cleanup on a trusted/personal environment."
            print_warning "This may remove useful tools or break functionality."
            echo
            if ! confirm "Are you sure you want to continue?" "n"; then
                print_info "Cleanup cancelled."
                log "User cancelled cleanup after warning."
                return 0
            fi
        fi
    fi

    if [[ "$CLEANUP_PREVIEW" == "true" ]]; then
        print_warning "=== PREVIEW MODE ENABLED ==="
        print_info "No changes will be made. This is a simulation only."
        printf '\n'
    fi

    if [[ "$CLEANUP_PREVIEW" == "false" ]]; then
        print_warning "RECOMMENDED: Create a snapshot/backup via provider dashboard before cleanup."
        if ! confirm "Have you created a backup snapshot?" "n"; then
            print_info "Please create a backup first. Exiting cleanup."
            log "User declined to proceed without backup snapshot."
            return 0
        fi
    fi

    print_warning "This will identify packages and configurations installed by your VPS provider."
    if [[ "$CLEANUP_PREVIEW" == "false" ]]; then
        print_warning "Removing critical packages can break system functionality."
    fi

    local PROVIDER_PACKAGES=()
    local PROVIDER_SERVICES=()
    local PROVIDER_USERS=()
    local ROOT_SSH_KEYS=()

    # List of common provider and virtualization packages
    local COMMON_PROVIDER_PKGS=(
        "qemu-guest-agent"
        "virtio-utils"
        "virt-what"
        "cloud-init"
        "cloud-guest-utils"
        "cloud-initramfs-growroot"
        "cloud-utils"
        "open-vm-tools"
        "xe-guest-utilities"
        "xen-tools"
        "hyperv-daemons"
        "oracle-cloud-agent"
        "aws-systems-manager-agent"
        "amazon-ssm-agent"
        "google-compute-engine"
        "google-osconfig-agent"
        "walinuxagent"
        "hetzner-needrestart"
        "digitalocean-agent"
        "do-agent"
        "linode-agent"
        "vultr-monitoring"
        "scaleway-ecosystem"
        "ovh-rtm"
        "openstack-guest-utils"
        "openstack-nova-agent"
    )

    # Common provider-created default users
    local COMMON_PROVIDER_USERS=(
        "ubuntu"
        "debian"
        "admin"
        "cloud-user"
        "ec2-user"
        "linuxuser"
    )

    print_info "Scanning for provider-installed packages..."

    for pkg in "${COMMON_PROVIDER_PKGS[@]}"; do
        if execute_check dpkg -l "$pkg" 2>/dev/null | grep -q '^ii'; then
            PROVIDER_PACKAGES+=("$pkg")
        fi
    done

    # Detect associated services
    print_info "Scanning for provider-related services..."
    for pkg in "${PROVIDER_PACKAGES[@]}"; do
        local service_name="${pkg}.service"
        if execute_check systemctl list-unit-files "$service_name" 2>/dev/null | grep -q "$service_name"; then
            if execute_check systemctl is-enabled "$service_name" 2>/dev/null | grep -qE 'enabled|static'; then
                PROVIDER_SERVICES+=("$service_name")
            fi
        fi
    done

    # Check for provider-created users (excluding current admin user and script-managed user)
    print_info "Scanning for default provisioning users..."
    local MANAGED_USER=""
    if [[ -f /root/.du_setup_managed_user ]]; then
        MANAGED_USER=$(tr -d '[:space:]' < /root/.du_setup_managed_user 2>/dev/null)
        log "Script-managed user detected: $MANAGED_USER (will be excluded from cleanup)"
    fi

    for user in "${COMMON_PROVIDER_USERS[@]}"; do
        if execute_check id "$user" &>/dev/null && \
           [[ "$user" != "$USERNAME" ]] && \
           [[ "$user" != "$MANAGED_USER" ]]; then
            if [[ -n "${SUDO_USER:-}" && "$user" == "$SUDO_USER" && "$CLEANUP_PREVIEW" == "false" ]]; then
                print_warning "Default provisioning user '$user' is running this active sudo session — skipping mid-run removal to avoid disconnecting you."
                print_info "After rebooting and logging in as '$USERNAME', remove '$user' safely with: sudo ./$(basename "$0") --cleanup-only"
                log "Skipped active SUDO_USER '$user' during provider cleanup to prevent session disconnect."
                continue
            fi
            PROVIDER_USERS+=("$user")
        fi
    done

    # Audit root SSH keys
    print_info "Auditing /root/.ssh/authorized_keys for unexpected keys..."
    if [[ -f /root/.ssh/authorized_keys ]]; then
        local key_count
        key_count=$( (grep -cE '^ssh-(rsa|ed25519|ecdsa)' /root/.ssh/authorized_keys 2>/dev/null || echo 0) | tr -dc '0-9' )
        if [ "$key_count" -gt 0 ]; then
            print_warning "Found $key_count SSH key(s) in /root/.ssh/authorized_keys"
            ROOT_SSH_KEYS=("present")
        fi
    fi

    # Summary of findings
    echo
    print_info "=== Scan Results ==="
    echo "Packages found: ${#PROVIDER_PACKAGES[@]}"
    echo "Services found: ${#PROVIDER_SERVICES[@]}"
    echo "Default users found: ${#PROVIDER_USERS[@]}"
    echo "Root SSH keys: ${#ROOT_SSH_KEYS[@]}"
    echo

    if [[ ${#PROVIDER_PACKAGES[@]} -eq 0 && ${#PROVIDER_USERS[@]} -eq 0 && ${#ROOT_SSH_KEYS[@]} -eq 0 ]]; then
        print_success "No common provider packages or users detected."
        return 0
    fi

    if [[ "$CLEANUP_PREVIEW" == "true" ]]; then
        print_info "=== PREVIEW: Showing what would be done ==="
        printf '\n'
    fi

    # Audit and optionally clean up root SSH keys
    if [[ ${#ROOT_SSH_KEYS[@]} -gt 0 ]]; then
        print_section "Root SSH Key Audit"
        print_warning "SSH keys in /root/.ssh/authorized_keys can allow provider or previous admins access."
        printf '\n'
        printf '%s\n' "${YELLOW}Current keys in /root/.ssh/authorized_keys:${NC}"
        awk '{print NR". "$0}' /root/.ssh/authorized_keys 2>/dev/null | head -20
        printf '\n'

        if [[ "$CLEANUP_PREVIEW" == "true" ]]; then
            print_info "[PREVIEW] Would offer to review and edit /root/.ssh/authorized_keys"
            print_info "[PREVIEW] Would backup to $BACKUP_DIR/root_authorized_keys.backup.<timestamp>"

        else
            if confirm "Review and potentially remove root SSH keys?" "n"; then
                local backup_file
                backup_file="$BACKUP_DIR/root_authorized_keys.backup.$(date +%Y%m%d_%H%M%S)"
                cp /root/.ssh/authorized_keys "$backup_file"
                log "Backed up /root/.ssh/authorized_keys to $backup_file"

                local editor_bin=""
                local candidate_editor
                for candidate_editor in "${EDITOR:-}" nano vim vi; do
                    if [[ -n "$candidate_editor" ]] && command -v "$candidate_editor" >/dev/null 2>&1; then
                        editor_bin="$candidate_editor"
                        break
                    fi
                done
                if [[ -n "$editor_bin" ]]; then
                    print_warning "IMPORTANT: Do NOT delete ALL keys or you'll be locked out!"
                    print_info "Opening /root/.ssh/authorized_keys with '$editor_bin' for manual review..."
                    read -rp "Press Enter to continue..."

                    "$editor_bin" /root/.ssh/authorized_keys
                else
                    print_warning "No text editor found (checked EDITOR, nano, vim, vi). Please review /root/.ssh/authorized_keys manually."
                fi

                if [[ ! -s /root/.ssh/authorized_keys ]]; then
                    print_error "WARNING: authorized_keys is empty! This could lock you out."
                    if [[ -f "$backup_file" ]] && confirm "Restore from backup?" "y"; then
                        cp "$backup_file" /root/.ssh/authorized_keys
                        print_info "Restored backup."
                        log "Restored /root/.ssh/authorized_keys from backup due to empty file."
                    fi
                fi

                local new_key_count
                new_key_count=$(grep -cE '^ssh-(rsa|ed25519|ecdsa)' /root/.ssh/authorized_keys 2>/dev/null || echo 0)
                print_info "Keys remaining: $new_key_count"
                log "Root SSH keys audit completed. Keys remaining: $new_key_count"
            else
                print_info "Skipping root SSH key audit."
            fi
        fi
        printf '\n'
    fi

    # Special handling for cloud-init due to its complexity
    if [[ " ${PROVIDER_PACKAGES[*]} " =~ " cloud-init " ]]; then
        print_section "Cloud-Init Management"
        printf '%s\n' "${CYAN}ℹ cloud-init${NC}"
        printf '   Purpose: Initial VM provisioning (SSH keys, hostname, network)\n'
        printf '   %s\n' "${YELLOW}Official recommendation: DISABLE rather than remove${NC}"
        printf '   Benefits of disabling vs removing:\n'
        printf '     - Can be re-enabled if needed for reprovisioning\n'
        printf '     - Safer than package removal\n'
        printf '     - No dependency issues\n'
        printf '\n'

        if [[ "$CLEANUP_PREVIEW" == "true" ]] || confirm "Disable cloud-init (recommended over removal)?" "y"; then
            print_info "Disabling cloud-init..."

            if ! [[ -f /etc/cloud/cloud-init.disabled ]]; then
                if [[ "$CLEANUP_PREVIEW" == "true" ]]; then
                    print_info "[PREVIEW] Would create /etc/cloud/cloud-init.disabled"
                else
                    execute_command touch /etc/cloud/cloud-init.disabled
                    print_success "Created /etc/cloud/cloud-init.disabled"
                    log "Created /etc/cloud/cloud-init.disabled"
                fi
            else
                print_info "/etc/cloud/cloud-init.disabled already exists."
            fi

            local cloud_services=(
                "cloud-init.service"
                "cloud-init-local.service"
                "cloud-config.service"
                "cloud-final.service"
            )

            for service in "${cloud_services[@]}"; do
                if execute_check systemctl is-enabled "$service" &>/dev/null; then
                    if [[ "$CLEANUP_PREVIEW" == "true" ]]; then
                        print_info "[PREVIEW] Would stop and disable $service"
                    else
                        execute_command systemctl stop "$service" 2>/dev/null || true
                        execute_command systemctl disable "$service" 2>/dev/null || true
                        print_success "Disabled $service"
                        log "Disabled $service"
                    fi
                fi
            done

            if [[ "$CLEANUP_PREVIEW" == "false" ]]; then
                print_success "cloud-init disabled successfully."
                print_info "To re-enable: sudo rm /etc/cloud/cloud-init.disabled && systemctl enable cloud-init.service"
            fi
            local filtered_packages=()
            for pkg in "${PROVIDER_PACKAGES[@]}"; do
                if [[ "$pkg" != "cloud-init" && -n "$pkg" ]]; then
                    filtered_packages+=("$pkg")
                fi
            done
            PROVIDER_PACKAGES=("${filtered_packages[@]}")
        else
            print_info "Keeping cloud-init enabled."
        fi
        printf '\n'
    fi

    # Remove identified provider packages
    if [[ ${#PROVIDER_PACKAGES[@]} -gt 0 ]]; then
        print_section "Provider Package Removal"

        for pkg in "${PROVIDER_PACKAGES[@]}"; do
            [[ -z "$pkg" ]] && continue

            case "$pkg" in
                qemu-guest-agent)
                    printf '%s\n' "${RED}⚠ $pkg${NC}"
                    printf '   Purpose: VM-host communication for snapshots and graceful shutdowns\n'
                    printf '   %s\n' "${RED}CRITICAL RISKS if removed:${NC}"
                    printf '     - Snapshot backups will FAIL or be inconsistent\n'
                    printf '     - Console access may break\n'
                    printf '     - Graceful shutdowns replaced with forced stops\n'
                    printf '     - Provider backup systems will malfunction\n'
                    printf '   %s\n' "${RED}STRONGLY RECOMMENDED to keep${NC}"
                    ;;
                *-agent|*-monitoring)
                    printf '%s\n' "${YELLOW}⚠ $pkg${NC}"
                    printf '   Purpose: Provider monitoring/management\n'
                    printf '   Risks if removed:\n'
                    printf '     - Provider dashboard metrics will disappear\n'
                    printf '     - May affect support troubleshooting\n'
                    printf '   %s\n' "${YELLOW}Remove only if you don't need provider monitoring${NC}"
                    ;;
                *)
                    printf '%s\n' "${CYAN}ℹ $pkg${NC}"
                    printf '   Purpose: Provider-specific tooling\n'
                    printf '  %s\n' "${YELLOW}Review before removing${NC}"
                    ;;
            esac
            printf '\n'

            if [[ "$CLEANUP_PREVIEW" == "true" ]] || confirm "Remove $pkg?" "n"; then
                if [[ "$pkg" == "qemu-guest-agent" && "$CLEANUP_PREVIEW" == "false" ]]; then
                    print_error "FINAL WARNING: Removing qemu-guest-agent will break backups and console access!"
                    if ! confirm "Are you ABSOLUTELY SURE?" "n"; then
                        print_info "Keeping $pkg (wise choice)."
                        continue
                    fi
                fi

                local service_name="${pkg}.service"
                if execute_check systemctl is-active "$service_name" &>/dev/null; then
                    if [[ "$CLEANUP_PREVIEW" == "true" ]]; then
                        print_info "[PREVIEW] Would stop and disable $service_name"
                    else
                        print_info "Stopping $service_name..."
                        execute_command systemctl stop "$service_name" 2>/dev/null || true
                        execute_command systemctl disable "$service_name" 2>/dev/null || true
                        log "Stopped and disabled $service_name"
                    fi
                fi

                if [[ "$CLEANUP_PREVIEW" == "true" ]]; then
                    print_info "[PREVIEW] Would remove package: $pkg (with --purge flag)"
                    log "[PREVIEW] Would remove provider package: $pkg"
                else
                    print_info "Removing $pkg..."
                    if execute_command apt-get remove --purge -y "$pkg" 2>&1 | tee -a "$LOG_FILE"; then
                        print_success "$pkg removed."
                        log "Removed provider package: $pkg"
                    else
                        print_error "Failed to remove $pkg. Check logs."
                        log "Failed to remove: $pkg"
                    fi
                fi
            else
                print_info "Keeping $pkg."
            fi
        done
        printf '\n'
    fi

    # Check and remove default users
    if [[ ${#PROVIDER_USERS[@]} -gt 0 ]]; then
        print_section "Provider User Cleanup"
        print_warning "Default users created during provisioning can be security risks."
        printf '\n'

        for user in "${PROVIDER_USERS[@]}"; do
            printf '%s\n' "${YELLOW}Found user: $user${NC}"

            local proc_count
            proc_count=$( (ps -u "$user" --no-headers 2>/dev/null || true) | wc -l)
            if [[ $proc_count -gt 0 ]]; then
                print_warning "User $user has $proc_count running process(es)."
            fi

            if [[ -d "/home/$user" ]] && [[ -f "/home/$user/.ssh/authorized_keys" ]]; then
                local key_count=0
                key_count=$( (grep -cE '^ssh-(rsa|ed25519|ecdsa)' "/home/$user/.ssh/authorized_keys" 2>/dev/null || echo 0) | tr -dc '0-9' )
                if [ "$key_count" -gt 0 ]; then
                    print_warning "User $user has $key_count SSH key(s) configured."
                fi
            fi

            if id -nG "$user" 2>/dev/null | grep -qwE '(sudo|admin)'; then
                print_warning "User $user has sudo/admin privileges!"
            fi

            printf '\n'

            if [[ "$CLEANUP_PREVIEW" == "true" ]] || confirm "Remove user $user and their home directory?" "n"; then
                if [[ "$CLEANUP_PREVIEW" == "true" ]]; then
                    print_info "[PREVIEW] Would terminate processes owned by $user"
                    print_info "[PREVIEW] Would remove user $user with home directory"
                    if [[ -f "/etc/sudoers.d/$user" ]]; then
                        print_info "[PREVIEW] Would remove /etc/sudoers.d/$user"
                    fi
                    log "[PREVIEW] Would remove provider user: $user"
                else
                    if [[ $proc_count -gt 0 ]]; then
                        print_info "Terminating processes owned by $user..."

                        execute_command pkill -u "$user" 2>/dev/null || true
                        sleep 2

                        if ps -u "$user" &>/dev/null; then
                            print_warning "Some processes didn't terminate gracefully. Force killing..."
                            execute_command pkill -9 -u "$user" 2>/dev/null || true
                            sleep 1
                        fi

                        if ps -u "$user" &>/dev/null; then
                            print_error "Unable to kill all processes for $user. Manual intervention needed."
                            log "Failed to terminate all processes for user: $user"
                            continue
                        fi
                    fi

                    print_info "Removing user $user..."

                    local user_removed=false
                    if command -v deluser &>/dev/null; then
                        if execute_command deluser --remove-home "$user" 2>&1 | tee -a "$LOG_FILE"; then
                            user_removed=true
                        fi
                    else
                        if execute_command userdel -r "$user" 2>&1 | tee -a "$LOG_FILE"; then
                            user_removed=true
                        fi
                    fi

                    if [[ "$user_removed" == "true" ]]; then
                        print_success "User $user removed."
                        log "Removed provider user: $user"

                        if [[ -f "/etc/sudoers.d/$user" ]]; then
                            execute_command rm -f "/etc/sudoers.d/$user"
                            print_info "Removed sudo configuration for $user."
                        fi
                    else
                        print_error "Failed to remove user $user. Check logs."
                        log "Failed to remove user: $user"
                    fi
                fi
            else
                print_info "Keeping user $user."
            fi
        done
        printf '\n'
    fi

    # Final cleanup step
    if [[ "$CLEANUP_PREVIEW" == "true" ]] || confirm "Remove residual configuration files and unused dependencies?" "y"; then
        if [[ "$CLEANUP_PREVIEW" == "true" ]]; then
            print_info "[PREVIEW] Would run: apt-get autoremove --purge -y"
            print_info "[PREVIEW] Would run: apt-get autoclean -y"
        else
            print_info "Cleaning up..."
            execute_command apt-get autoremove --purge -y 2>&1 | tee -a "$LOG_FILE" || true
            execute_command apt-get autoclean -y 2>&1 | tee -a "$LOG_FILE" || true
            print_success "Cleanup complete."
            log "Ran apt autoremove and autoclean."
        fi
    fi

    log "Provider package cleanup completed."

    if [[ "$CLEANUP_PREVIEW" == "true" ]]; then
        printf '\n'
        print_success "=== PREVIEW COMPLETED ==="
        print_info "No changes were made to the system."
        print_info "Run without --cleanup-preview flag to execute these actions."
    else
        print_success "Cleanup function completed successfully."
    fi
}

configure_custom_bashrc() {
    local USER_HOME="$1"
    local USERNAME="$2"
    local BASHRC_PATH="$USER_HOME/.bashrc"
    local temp_source_bashrc=""

    trap 'rm -f "$temp_source_bashrc" 2>/dev/null' INT TERM

    if ! confirm_with_env "DU_INSTALL_CUSTOM_BASHRC" "Replace default .bashrc for '$USERNAME' with a custom one?" "n"; then
        print_info "Skipping custom .bashrc configuration."
        log "Skipped custom .bashrc for $USERNAME."
        return 0
    fi

    print_info "Preparing custom .bashrc for '$USERNAME'..."

    temp_source_bashrc=$(mktemp "${RUN_TMP_DIR:-/tmp}/custom_bashrc_source.XXXXXX")
    if [[ -z "$temp_source_bashrc" || ! -f "$temp_source_bashrc" ]]; then
        print_error "Failed to create temporary file for .bashrc content."
        log "Error: mktemp failed for bashrc source."
        return 0
    fi
    chmod 600 "$temp_source_bashrc"

    if ! cat > "$temp_source_bashrc" <<'EOF'
# shellcheck shell=bash
# ===================================================================
#   Universal Portable .bashrc
#   For Debian/Ubuntu servers with multi-terminal support
# ===================================================================

# If not running interactively, don't do anything.
case $- in
    *i*) ;;
      *) return;;
esac

# --- History Control ---
# Don't put duplicate lines or lines starting with space in the history.
HISTCONTROL=ignoreboth:erasedups
# Append to the history file, don't overwrite it.
shopt -s histappend
# Set history length with reasonable values for server use.
HISTSIZE=10000
HISTFILESIZE=20000
# Allow editing of commands recalled from history.
shopt -s histverify
# Add timestamp to history entries for audit trail (ISO 8601 format).
HISTTIMEFORMAT="%Y-%m-%d %H:%M:%S  "
# Ignore common commands from history to reduce clutter.
HISTIGNORE="ls:ll:la:l:cd:pwd:exit:clear:c:history:h"

# --- General Shell Behavior & Options ---
# Check the window size after each command and update LINES and COLUMNS.
shopt -s checkwinsize
# Allow using '**' for recursive globbing (Bash 4.0+, suppress errors on older versions).
shopt -s globstar 2>/dev/null
# Allow changing to a directory by just typing its name (Bash 4.0+).
shopt -s autocd 2>/dev/null
# Autocorrect minor spelling errors in directory names (Bash 4.0+).
shopt -s cdspell 2>/dev/null
shopt -s dirspell 2>/dev/null
# Correct multi-line command editing.
shopt -s cmdhist 2>/dev/null
# Case-insensitive globbing (commented out to avoid unexpected behavior).
# shopt -s nocaseglob 2>/dev/null

# Set command-line editing mode. Emacs (default) or Vi.
set -o emacs
# For vi keybindings, uncomment the following line and comment the one above:
# set -o vi

# Make `less` more friendly for non-text input files.
[ -x /usr/bin/lesspipe ] && eval "$(SHELL=/bin/sh lesspipe)"

# --- Better Less Configuration ---
# Make less more friendly - R shows colors, F quits if one screen, X prevents screen clear.
export LESS='-R -F -X -i -M -w'
# Colored man pages using less (TERMCAP sequences).
export LESS_TERMCAP_mb=$'\e[1;31m'      # begin blink
export LESS_TERMCAP_md=$'\e[1;36m'      # begin bold
export LESS_TERMCAP_me=$'\e[0m'         # reset bold/blink
export LESS_TERMCAP_so=$'\e[01;44;33m'  # begin reverse video
export LESS_TERMCAP_se=$'\e[0m'         # reset reverse video
export LESS_TERMCAP_us=$'\e[1;32m'      # begin underline
export LESS_TERMCAP_ue=$'\e[0m'         # reset underline

# --- Terminal & SSH Compatibility Fixes ---
# Handle Kitty terminal over SSH - fallback to xterm-256color if terminfo unavailable.
if [[ "$TERM" == "xterm-kitty" ]]; then
    # Check if kitty terminfo is available, otherwise fallback.
    if ! infocmp xterm-kitty &>/dev/null; then
        export TERM=xterm-256color
    fi
    # Ensure the shell looks for user-specific terminfo files.
    [[ -d "$HOME/.terminfo" ]] && export TERMINFO="$HOME/.terminfo"
fi

# Fix for other modern terminals that might not be recognized on older servers.
case "$TERM" in
    alacritty|wezterm)
        if ! infocmp "$TERM" &>/dev/null; then
            export TERM=xterm-256color
        fi
        ;;
esac

# Optional: if kitty exists locally, provide a convenience alias for SSH.
# (No effect on hosts without kitty installed.)
if command -v kitty &>/dev/null; then
    alias kssh='kitty +kitten ssh'
fi

# --- Prompt Configuration ---
# Set variable identifying the chroot you work in (used in the prompt below).
if [ -z "${debian_chroot:-}" ] && [ -r /etc/debian_chroot ]; then
    debian_chroot=$(</etc/debian_chroot)
fi

# Set a colored prompt only if the terminal has color capability.
case "$TERM" in
    xterm-color|*-256color|xterm-kitty|alacritty|wezterm) color_prompt=yes;;
esac

# Force color prompt support check using tput.
if [ -z "${color_prompt}" ] && [ -x /usr/bin/tput ] && tput setaf 1 &>/dev/null; then
    color_prompt=yes
fi

# --- Function to parse git branch only if in a git repo ---
parse_git_branch() {
    if git rev-parse --git-dir &>/dev/null; then
        git branch 2>/dev/null | sed -n '/^\*/s/* \(.*\)/\1/p'
    fi
    return 0
}

# --- Main prompt command function ---
__bash_prompt_command() {
    local rc=$?  # Capture last command exit status
    history -a
    history -n

    # --- Initialize prompt components ---
    local prompt_err="" prompt_git="" prompt_jobs="" prompt_venv=""
    local git_branch job_count

    # Error indicator
    (( rc != 0 )) && prompt_err="\[\e[31m\]✗\[\e[0m\]"

    # Git branch (dim yellow)
    git_branch=$(parse_git_branch)
    [[ -n "$git_branch" ]] && prompt_git="\[\e[2;33m\]($git_branch)\[\e[0m\]"

    # Background jobs (cyan)
    job_count=$(jobs -p | wc -l)
    (( job_count > 0 )) && prompt_jobs="\[\e[36m\]⚡${job_count}\[\e[0m\]"

    # Python virtualenv (dim green)
    [[ -n "$VIRTUAL_ENV" ]] && prompt_venv="\[\e[2;32m\][${VIRTUAL_ENV##*/}]\[\e[0m\]"

    # Ensure spacing between components
    [[ -n "$prompt_venv" ]] && prompt_venv=" $prompt_venv"
    [[ -n "$prompt_git" ]] && prompt_git=" $prompt_git"
    [[ -n "$prompt_jobs" ]] && prompt_jobs=" $prompt_jobs"
    [[ -n "$prompt_err" ]] && prompt_err=" $prompt_err"

    # --- Assemble PS1 ---
    if [ "$color_prompt" = yes ]; then
        PS1='${debian_chroot:+($debian_chroot)}\[\e[32m\]\u@\h\[\e[0m\]:\[\e[34m\]\w\[\e[0m\]'"${prompt_venv}${prompt_git}${prompt_jobs}${prompt_err}"' \$ '
    else
        PS1='${debian_chroot:+($debian_chroot)}\u@\h:\w'"${prompt_venv}${git_branch}${prompt_jobs}${prompt_err}"' \$ '
    fi

    # --- Set Terminal Window Title ---
    case "$TERM" in
      xterm*|rxvt*|xterm-kitty|alacritty|wezterm)
        PS1="\[\e]0;${debian_chroot:+($debian_chroot)}\u@\h: \w\a\]$PS1"
        ;;
    esac
}

# --- Activate dynamic prompt ---
PROMPT_COMMAND=__bash_prompt_command

# --- Editor Configuration ---
if command -v nano &>/dev/null; then
    export EDITOR=nano
    export VISUAL=nano
elif command -v vim &>/dev/null; then
    export EDITOR=vim
    export VISUAL=vim
else
    export EDITOR=vi
    export VISUAL=vi
fi

# --- Additional Environment Variables ---
# Set default pager.
export PAGER=less
# Prevent Ctrl+S from freezing the terminal.
stty -ixon 2>/dev/null

# --- Useful Functions ---
# Create a directory and change into it.
mkcd() {
    mkdir -p "$1" && cd "$1"
}

# Create a backup of a file with timestamp.
backup() {
    if [ -f "$1" ]; then
        local backup_file; backup_file="$1.backup-$(date +%Y%m%d-%H%M%S)"
        cp "$1" "$backup_file"
        echo "Backup created: $backup_file"
    else
        echo "'$1' is not a valid file" >&2
        return 1
    fi
}

# Extract any archive file with a single command.
extract() {
    if [ -f "$1" ]; then
        case "$1" in
            *.tar.bz2)   tar xjf "$1"      ;;
            *.tar.gz)    tar xzf "$1"      ;;
            *.tar.xz)    tar xJf "$1"      ;;
            *.bz2)       bunzip2 "$1"      ;;
            *.rar)       unrar x "$1"      ;;
            *.gz)        gunzip "$1"       ;;
            *.tar)       tar xf "$1"       ;;
            *.tbz2)      tar xjf "$1"      ;;
            *.tgz)       tar xzf "$1"      ;;
            *.zip)       unzip "$1"        ;;
            *.Z)         uncompress "$1"   ;;
            *.7z)        7z x "$1"         ;;
            *.deb)       ar x "$1"         ;;
            *.tar.zst)
                if command -v zstd &>/dev/null; then
                    zstd -dc "$1" | tar xf -
                else
                    tar --zstd -xf "$1"
                fi
                ;;
            *)
                echo "'$1' cannot be extracted via extract()" >&2
                return 1 # Add return 1 for consistency
                ;;
        esac
    else
        echo "'$1' is not a valid file" >&2
        return 1
    fi
}

# Quick directory navigation up multiple levels.
up() {
    local d=""
    local limit="${1:-1}"
    for ((i=1; i<=limit; i++)); do
        d="../$d"
    done
    cd "$d" || return
}

# Find files by name in current directory tree.
ff() {
    find . -type f -iname "*$1*" 2>/dev/null
}

# Find directories by name in current directory tree.
fd() {
    find . -type d -iname "*$1*" 2>/dev/null
}

# Search for text in files recursively.
ftext() {
    grep -rnw . -e "$1" 2>/dev/null
}

# Search history easily
hgrep() { history | grep -i --color=auto "$@"; }

# Create a tarball of a directory.
targz() {
    if [ -d "$1" ]; then
        tar czf "${1%%/}.tar.gz" "${1%%/}"
        echo "Created ${1%%/}.tar.gz"
    else
        echo "'$1' is not a valid directory" >&2
        return 1
    fi
}

# Show disk usage of current directory, sorted by size.
duh() {
    du -h --max-depth=1 "${1:-.}" | sort -hr
}

# Get the size of a file or directory.
sizeof() {
    du -sh "$1" 2>/dev/null
}

# Show most used commands from history.
histop() {
    history | awk -v ig="$HISTIGNORE" 'BEGIN{OFS="\t";gsub(/:/,"|",ig);ir="^("ig")($| )";sr="(^|\\s)\\./"}
    {cmd=$4;for(i=5;i<=NF;i++)cmd=cmd" "$i}
    (cmd==""||cmd~ir||cmd~sr){next}
    {C[cmd]++;t++}
    END{if(t>0)for(a in C)printf"%d\t%.2f%%\t%s\n",C[a],(C[a]/t*100),a}' |
    sort -nr | head -n20 |
    awk 'BEGIN{
        FS="\t";
        maxc=length("COUNT");
        maxp=length("PERCENT");
    }
    {
        data[NR]=$0;
        len1=length($1);
        len2=length($2);
        if(len1>maxc)maxc=len1;
        if(len2>maxp)maxp=len2;
    }
    END{
        fmt="  %-4s %-*s  %-*s  %s\n";
        printf fmt,"RANK",maxc,"COUNT",maxp,"PERCENT","COMMAND";
        sep_c=sep_p="";
        for(i=1;i<=maxc;i++)sep_c=sep_c"-";
        for(i=1;i<=maxp;i++)sep_p=sep_p"-";
        printf fmt,"----",maxc,sep_c,maxp,sep_p,"-------";
        for(i=1;i<=NR;i++){
            split(data[i],f,"\t");
            printf fmt,i".",maxc,f[1],maxp,f[2],f[3]
        }
    }'
}

# Quick server info display
sysinfo() {
    # --- Self-Contained Color Detection ---
    local color_support=""
    case "$TERM" in
        xterm-color|*-256color|xterm-kitty|alacritty|wezterm) color_support="yes";;
    esac
    if [ -z "$color_support" ] && [ -x /usr/bin/tput ] && tput setaf 1 &>/dev/null; then
        color_support="yes"
    fi

    # --- Color Definitions ---
    if [ "$color_support" = "yes" ]; then
        local CYAN='\e[1;36m'
        local YELLOW='\e[1;33m'
        local BOLD_RED='\e[1;31m'
        local BOLD_WHITE='\e[1;37m'
        local GREEN='\e[1;32m'
        local DIM='\e[2m'
        local RESET='\e[0m'
    else
        local CYAN='' YELLOW='' BOLD_RED='' BOLD_WHITE='' GREEN='' DIM='' RESET=''
    fi

    # --- Header ---
    printf "\n${BOLD_WHITE}=== System Information ===${RESET}\n"

    # --- CPU Info ---
    local cpu_info
    cpu_info=$(lscpu | awk -F: '/Model name/ {print $2; exit}' | xargs || grep -m1 'model name' /proc/cpuinfo | cut -d ':' -f2 | xargs)
    [ -z "$cpu_info" ] && cpu_info="Unknown"

    # --- IP Detection ---
    local ip_addr public_ipv4 public_ipv6

    # Try to get public IPv4 first
    public_ipv4=$(curl -4 -sf -m 2 --connect-timeout 1 https://ip.wiredalter.com 2>/dev/null || \
                  curl -4 -sf -m 2 --connect-timeout 1 https://checkip.amazonaws.com 2>/dev/null || \
                  curl -4 -sf -m 2 --connect-timeout 1 https://ipconfig.io 2>/dev/null || \
                  curl -4 -sf -m 2 --connect-timeout 1 https://api.ipify.org 2>/dev/null || true)
    # If no IPv4, try IPv6
    if [ -z "$public_ipv4" ]; then
        public_ipv6=$(curl -6 -sf -m 2 --connect-timeout 1 https://ip.wiredalter.com 2>/dev/null || \
                      curl -6 -sf -m 2 --connect-timeout 1 https://ipconfig.io 2>/dev/null || \
                      curl -6 -sf -m 2 --connect-timeout 1 https://icanhazip.co 2>/dev/null || \
                      curl -6 -sf -m 2 --connect-timeout 1 https://api64.ipify.org 2>/dev/null || true)
    fi
    # Get local/internal IP as fallback
    for iface in eth0 ens3 enp0s3 enp0s6 wlan0 ens33 eno1; do
        ip_addr=$(ip -4 addr show "$iface" 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1)
        [ -n "$ip_addr" ] && break
    done
    [ -z "$ip_addr" ] && ip_addr=$(ip -4 addr show scope global 2>/dev/null | awk '/inet/ {print $2}' | cut -d/ -f1 | head -n1)

    # --- System Info ---
    if [ -n "$public_ipv4" ]; then
        # Show public IPv4 (preferred)
        printf "${CYAN}%-15s${RESET} %s  ${YELLOW}[%s]${RESET}" "Hostname:" "$(hostname)" "$public_ipv4"
        # Show local IP if different from public
        if [ -n "$ip_addr" ] && [ "$ip_addr" != "$public_ipv4" ]; then
            printf " ${DIM}(local: %s)${RESET}\n" "$ip_addr"
        else
            printf "\n"
        fi
    elif [ -n "$public_ipv6" ]; then
        # Show public IPv6 if no IPv4
        printf "${CYAN}%-15s${RESET} %s  ${YELLOW}[%s]${RESET}" "Hostname:" "$(hostname)" "$public_ipv6"
        [ -n "$ip_addr" ] && printf " ${DIM}(local: %s)${RESET}\n" "$ip_addr" || printf "\n"
    elif [ -n "$ip_addr" ]; then
        # Show local IP only
        printf "${CYAN}%-15s${RESET} %s  ${YELLOW}[%s]${RESET}\n" "Hostname:" "$(hostname)" "$ip_addr"
    else
        # No IP detected
        printf "${CYAN}%-15s${RESET} %s\n" "Hostname:" "$(hostname)"
    fi
    printf "${CYAN}%-15s${RESET} %s\n" "OS:" "$(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d'"' -f2 || echo 'Unknown')"
    printf "${CYAN}%-15s${RESET} %s\n" "Kernel:" "$(uname -r)"
    printf "${CYAN}%-15s${RESET} %s\n" "Uptime:" "$(uptime -p 2>/dev/null || uptime | sed 's/.*up //' | sed 's/,.*//')"
    printf "${CYAN}%-15s${RESET} %s\n" "Server time:" "$(date '+%Y-%m-%d %H:%M:%S %Z')"
    printf "${CYAN}%-15s${RESET} %s\n" "CPU:" "$cpu_info"
    printf "${CYAN}%-15s${RESET} " "Memory:"
    free -m | awk '/Mem/ {
        used = $3; total = $2; percent = int((used/total)*100);
        if (used >= 1024) { used_fmt = sprintf("%.1fGi", used/1024); } else { used_fmt = sprintf("%dMi", used); }
        if (total >= 1024) { total_fmt = sprintf("%.1fGi", total/1024); } else { total_fmt = sprintf("%dMi", total); }
        printf "%s / %s (%d%% used)\n", used_fmt, total_fmt, percent;
    }'
    printf "${CYAN}%-15s${RESET} %s\n" "Disk (/):" "$(df -h / | awk 'NR==2 {print $3 " / " $2 " (" $5 " used)"}')"

    # --- Reboot Status ---
    if [ -f /var/run/reboot-required ]; then
        printf "${CYAN}%-15s${RESET} ${BOLD_RED}⚠ REBOOT REQUIRED${RESET}\n" "System:"
        [ -s /var/run/reboot-required.pkgs ] && \
            printf "               ${DIM}Reason:${RESET} %s\n" "$(paste -sd ' ' /var/run/reboot-required.pkgs)"
    fi

    # --- Available Updates (APT) ---
    if command -v apt-get &>/dev/null; then
        local total security
        local upgradable_all upgradable_list security_list
        if [ -x /usr/lib/update-notifier/apt-check ]; then
            local apt_check_output
            apt_check_output=$(/usr/lib/update-notifier/apt-check 2>/dev/null)
            if [ -n "$apt_check_output" ]; then
                total="${apt_check_output%%;*}"
                security="${apt_check_output##*;}"
            fi
        fi

        # Fallback if apt-check didn't provide values
        if [ -z "$total" ] && [ -r /var/lib/update-notifier/updates-available ]; then
            total=$(awk '/[0-9]+ (update|package)s? can be (updated|applied|installed)/ {print $1; exit}' /var/lib/update-notifier/updates-available 2>/dev/null)
            security=$(awk '/[0-9]+ (update|package)s? .*security/ {print $1; exit}' /var/lib/update-notifier/updates-available 2>/dev/null)
        fi

        # Final fallback
        if [ -z "$total" ]; then
            total=$(apt list --upgradable 2>/dev/null | grep -c upgradable)
            security=$(apt list --upgradable 2>/dev/null | grep -ci security)
        fi

        total="${total:-0}"
        security="${security:-0}"

        # Display updates if available
        if [ -n "$total" ] && [ "$total" -gt 0 ] 2>/dev/null; then
            printf "${CYAN}%-15s${RESET} " "Updates:"
            if [ -n "$security" ] && [ "$security" -gt 0 ] 2>/dev/null; then
                printf "${YELLOW}%s packages (%s security)${RESET}\n" "$total" "$security"
            else
                printf "%s packages available\n" "$total"
            fi

            # List upgradable packages (up to 5) and highlight security
            mapfile -t upgradable_all < <(apt list --upgradable 2>/dev/null | tail -n +2)
            upgradable_list=$(printf "%s\n" "${upgradable_all[@]}" | head -n5 | awk -F/ '{print $1}')
            security_list=$(printf "%s\n" "${upgradable_all[@]}" | grep -i security | head -n5 | awk -F/ '{print $1}')

            [ -n "$upgradable_list" ] && \
                printf "               ${DIM}Upgradable:${RESET} %s" "$(echo "$upgradable_list" | paste -sd ', ')"
            [ "$total" -gt 5 ] && printf " ... (+%s more)\n" $((total - 5)) || printf "\n"

            [ -n "$security_list" ] && \
                printf "               ${YELLOW}Security:${RESET} %s" "$(echo "$security_list" | paste -sd ', ')"
            [ "$security" -gt 5 ] && printf " ... (+%s more)\n" $((security - 5)) || printf "\n"
        fi
    fi

    # --- Docker Info ---
    if command -v docker &>/dev/null; then
        mapfile -t docker_states < <(docker ps -a --format '{{.State}}' 2>/dev/null)
        total=${#docker_states[@]}
        if (( total > 0 )); then
            running=$(printf "%s\n" "${docker_states[@]}" | grep -c '^running$')
            printf "${CYAN}%-15s${RESET} ${GREEN}%s running${RESET} / %s total containers\n" "Docker:" "$running" "$total"
        fi
    fi

    # --- Tailscale Info (if installed and connected) ---
    if command -v tailscale &>/dev/null; then
        local ts_ipv4 ts_ipv6 ts_hostname
        # Get Tailscale IPs
        ts_ipv4=$(tailscale ip -4 2>/dev/null)
        ts_ipv6=$(tailscale ip -6 2>/dev/null)
        # Only show if connected
        if [ -n "$ts_ipv4" ] || [ -n "$ts_ipv6" ]; then
            # Get hostname from status (FIXED: use head -n1 to get only first line)
            ts_hostname=$(tailscale status --self --peers=false 2>/dev/null | head -n1 | awk '{print $2}')
            printf "${CYAN}%-15s${RESET} " "Tailscale:"
            printf "${GREEN}Connected${RESET}"
            [ -n "$ts_ipv4" ] && printf " - %s" "$ts_ipv4"
            [ -n "$ts_hostname" ] && printf " ${DIM}(%s)${RESET}" "$ts_hostname"
            printf "\n"
            # Optional: Show IPv6 on second line if available
            if [ -n "$ts_ipv6" ]; then
                printf "                ${DIM}IPv6: %s${RESET}\n" "$ts_ipv6"
            fi
        fi
    fi

    printf "\n"
}

# Check for available updates
checkupdates() {
    if [ -x /usr/lib/update-notifier/apt-check ]; then
        echo "Checking for updates..."
        /usr/lib/update-notifier/apt-check --human-readable
    elif command -v apt &>/dev/null; then
        apt list --upgradable 2>/dev/null
    else
        echo "No package manager found"
        return 1
    fi
}

# Disk space alert (warns if any partition > 80%)
diskcheck() {
    df -h | awk '
        NR > 1 {
            usage = $5
            gsub(/%/, "", usage)
            if (usage > 80) {
                printf "⚠️  %s\n", $0
                found = 1
            }
        }
        END {
            if (!found) print "✓ All disks below 80%"
        }
    '
}

# Directory bookmarks
export MARKPATH=$HOME/.marks
[ -d "$MARKPATH" ] || mkdir -p "$MARKPATH"
mark() { ln -sfn "$(pwd)" "$MARKPATH/${1:-$(basename "$PWD")}"; }
jump() { cd -P "$MARKPATH/$1" 2>/dev/null || ls -l "$MARKPATH"; }

# Service status shortcut (cleaner output)
svc() { sudo systemctl status "$1" --no-pager -l | head -20; }
alias failed='systemctl --failed --no-pager'

# Show top 10 processes by CPU
topcpu() { ps aux --sort=-%cpu | head -11; }

# Show top 10 processes by memory
topmem() { ps aux --sort=-%mem | head -11; }

# Network connections summary
netsum() {
    echo "=== Active Connections ==="
    ss -s
    echo -e "\n=== Listening Ports ==="
    sudo ss -tulnp | grep LISTEN | awk '{print $5, $7}' | sort -u
}

# --- Aliases ---
# Enable color support for common commands.
if [ -x /usr/bin/dircolors ]; then
    test -r ~/.dircolors && eval "$(dircolors -b ~/.dircolors)" || eval "$(dircolors -b)"
    alias ls='ls --color=auto'
    alias dir='dir --color=auto'
    alias vdir='vdir --color=auto'
    alias grep='grep --color=auto'
    alias egrep='grep -E --color=auto'
    alias fgrep='grep -F --color=auto'
    alias diff='diff --color=auto'
    alias ip='ip --color=auto'
fi

# Standard ls aliases with human-readable sizes.
alias ll='ls -alFh'
alias la='ls -A'
alias l='ls -CF'
alias lt='ls -alFht'       # Sort by modification time, newest first
alias ltr='ls -alFhtr'     # Sort by modification time, oldest first
alias lS='ls -alFhS'       # Sort by size, largest first

# Last command with sudo
alias please='eval sudo "$(history -p !!)"'

# Safety aliases to prompt before overwriting.
alias rm='rm -i'
alias cp='cp -i'
alias mv='mv -i'
alias ln='ln -i'
alias mkdir='mkdir -p'

# Convenience & Navigation aliases.
alias ..='cd ..'
alias ...='cd ../..'
alias ....='cd ../../..'
alias .....='cd ../../../..'
alias -- -='cd -'           # Go to previous directory
alias ~='cd ~'
alias h='history'
alias c='clear'
alias cls='clear'
alias reload='source ~/.bashrc && echo "Bashrc reloaded!"'

# PATH printer as a function (portable, no echo -e)
unalias path 2>/dev/null
path() {
    printf '%s\n' "${PATH//:/$'\n'}"
}

# Enhanced directory listing.
alias lsd='ls -d */ 2>/dev/null'      # List only directories
alias lsf='find . -maxdepth 1 -type f -printf "%f\n"'

# System resource helpers.
alias df='df -h'
alias du='du -h'
alias free='free -h'
# psgrep as a function to accept patterns reliably
# Ensure no alias conflict before defining the function
unalias psgrep 2>/dev/null
psgrep() {
    if [ $# -eq 0 ]; then
        echo "Usage: psgrep <pattern>" >&2
        return 1
    fi
    # Build a pattern like '[n]ginx' to avoid matching the grep process itself
    local pattern
    local term="$1"
    pattern="[${term:0:1}]${term:1}"
    ps aux | grep -i "$pattern"
}
alias ports='ss -tuln'
alias listening='ss -tlnp'
alias meminfo='free -h -l -t'
alias psmem='ps auxf | sort -nr -k 4 | head -10'
alias pscpu='ps auxf | sort -nr -k 3 | head -10'
alias top10='ps aux --sort=-%mem | head -n 11'

# Quick network info.
# Get public IP with timeouts (3s), fallbacks, and newline formatting
alias myip='curl -sf --connect-timeout 3 ip.me || curl -sf --connect-timeout 3 icanhazip.com || curl -sf --connect-timeout 3 ifconfig.me; echo'
alias myip4='curl -4 -sf --connect-timeout 3 ip.me || curl -4 -sf --connect-timeout 3 icanhazip.com || curl -4 -sf --connect-timeout 3 ifconfig.me; echo'
alias myip6='curl -6 -sf --connect-timeout 3 ip.me || curl -6 -sf --connect-timeout 3 icanhazip.com || curl -6 -sf --connect-timeout 3 ifconfig.me; echo'
# Show local IP address(es), excluding loopback.
localip() {
    ip -4 addr | awk '/inet/ {print $2}' | cut -d/ -f1 | grep -v '127.0.0.1'
}

alias netstat='ss'
alias ping='ping -c 5'
alias fastping='ping -c 100 -i 0.2'

# Date and time helpers.
alias now='date +"%Y-%m-%d %H:%M:%S"'
alias nowdate='date +"%Y-%m-%d"'
alias timestamp='date +%s'

# File operations.
alias count='find . -type f | wc -l'  # Count files in current directory
alias cpv='rsync -ah --info=progress2'  # Copy with progress
alias wget='wget -c'  # Resume wget by default

# Git shortcuts (if git is available).
if command -v git &>/dev/null; then
    alias gs='git status'
    alias ga='git add'
    alias gc='git commit'
    alias gp='git push'
    alias gl='git log --oneline --graph --decorate'
    alias gd='git diff'
    alias gb='git branch'
    alias gco='git checkout'
fi

# --- Docker Shortcuts and Functions ---
if command -v docker &>/dev/null; then
    # Core Docker aliases
    alias d='docker'
    alias dps='docker ps'
    alias dpsa='docker ps -a'
    alias dpsn="docker ps --format '{{.Names}}'"
    alias dpsq='docker ps -q'
    alias di='docker images'
    alias dv='docker volume ls'
    alias dn='docker network ls'
    alias dex='docker exec -it'
    alias dlog='docker logs -f'
    alias dins='docker inspect'
    alias drm='docker rm'
    alias drmi='docker rmi'
    alias dpull='docker pull'

    # Docker system management
    alias dprune='docker system prune -f'
    alias dprunea='docker system prune -af'
    alias ddf='docker system df'
    alias dvprune='docker volume prune -f'
    alias diprune='docker image prune -af'

    # Docker stats
    alias dstats='docker stats --no-stream'
    alias dstatsa='docker stats'
    dst() {
        docker stats --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}\t{{.BlockIO}}'
    }

    # Safe stop all (shows command instead of executing)
    alias dstopa='echo "To stop all containers, run: docker stop \$(docker ps -q)"'
    # Start all stopped containers
    alias dstarta='docker start $(docker ps -aq)'

    # Docker Compose v2 aliases (check if the compose plugin exists)
    if docker compose version &>/dev/null; then
        alias dc='docker compose'
        alias dcup='docker compose up -d'
        alias dcdown='docker compose down'
        alias dclogs='docker compose logs -f'
        alias dcps='docker compose ps'
        alias dcex='docker compose exec'
        alias dcbuild='docker compose build'
        alias dcbn='docker compose build --no-cache'
        alias dcrestart='docker compose restart'
        alias dcrecreate='docker compose up -d --force-recreate'
        alias dcpull='docker compose pull'
        alias dcstop='docker compose stop'
        alias dcstart='docker compose start'
        alias dcconfig='docker compose config'
        alias dcvalidate='docker compose config --quiet && echo "✓ docker-compose.yml is valid" || echo "✗ docker-compose.yml has errors"'
    fi

# --- Docker Functions ---

# Enter container shell (bash or sh fallback)
dsh() {
    if [ -z "$1" ]; then
        echo "Usage: dsh <container-name-or-id>" >&2
        return 1
    fi
    docker exec -it "$1" bash 2>/dev/null || docker exec -it "$1" sh
}

# Docker Compose enter shell (bash or sh fallback)
dcsh() {
    if [ -z "$1" ]; then
        echo "Usage: dcsh <service-name>" >&2
        return 1
    fi
    docker compose exec "$1" bash 2>/dev/null || docker compose exec "$1" sh
}

# Follow logs for a specific container with tail
dfollow() {
    if [ -z "$1" ]; then
        echo "Usage: dfollow <container-name-or-id> [lines]" >&2
        return 1
    fi
    local lines="${2:-100}"
    docker logs -f --tail "$lines" "$1"
}

# Show container IP addresses
dip() {
    if [ -z "$1" ]; then
        docker ps -q | xargs -I {} docker inspect -f '{{.Name}} - {{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' {} 2>/dev/null
    else
        docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1" 2>/dev/null
    fi
}

# Show bind mounts for containers
dbinds() {
    if [ -z "$1" ]; then
        printf "\n\033[1;32mContainer Bind Mounts:\033[0m\n"
        printf "═══════════════════════════════════════════════════════════════\n"
        docker ps --format '{{.Names}}' | while IFS= read -r container; do
            printf "\n\033[1;32m%s\033[0m:\n" "$container"
            docker inspect "$container" --format '{{range .Mounts}}{{if eq .Type "bind"}}  {{.Source}} → {{.Destination}}{{println}}{{end}}{{end}}' 2>/dev/null
        done
        printf "\n"
    else
        printf "\nBind mounts for %s:\n" "$1"
        docker inspect "$1" --format '{{range .Mounts}}{{if eq .Type "bind"}}  {{.Source}} → {{.Destination}}{{println}}{{end}}{{end}}' 2>/dev/null
    fi
}

# Show disk usage by containers (enable size reporting)
dsize() {
    printf "\n%-40s %s\n" "Container" "Size"
    printf "═══════════════════════════════════════════════════════════════\n"
    docker ps -a --size --format '{{.Names}}\t{{.Size}}' | column -t
    printf "\n"
}

# Restart a compose service and follow logs
dcreload() {
    if [ -z "$1" ]; then
        echo "Usage: dcreload <service-name>" >&2
        return 1
    fi
    docker compose restart "$1" && docker compose logs -f "$1"
}

# Update and restart a single compose service
dcupdate() {
    if [ -z "$1" ]; then
        echo "Usage: dcupdate <service-name>" >&2
        return 1
    fi
    docker compose pull "$1" && docker compose up -d "$1" && docker compose logs -f "$1"
}

# Show Docker Compose services status with detailed info
dcstatus() {
    printf "\n=== Docker Compose Services ===\n\n"
    docker compose ps --format 'table {{.Name}}\t{{.Status}}\t{{.Ports}}'
    printf "\n=== Resource Usage ===\n\n"
    docker stats --no-stream --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}'
    printf "\n"
}

# Watch Docker Compose logs for specific service with grep
dcgrep() {
    if [ -z "$1" ] || [ -z "$2" ]; then
        echo "Usage: dcgrep <service-name> <search-pattern>" >&2
        return 1
    fi
    docker compose logs -f "$1" | grep --color=auto -i "$2"
}

# Show environment variables for a container
denv() {
    if [ -z "$1" ]; then
        echo "Usage: denv <container-name-or-id>" >&2
        return 1
    fi
    docker inspect "$1" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null | sort
}

# Remove all stopped containers
drmall() {
    # Using the modern, direct command
    docker container prune -f
}

fi

# Systemd shortcuts.
if command -v systemctl &>/dev/null; then
    alias sysstart='sudo systemctl start'
    alias sysstop='sudo systemctl stop'
    alias sysrestart='sudo systemctl restart'
    alias sysstatus='sudo systemctl status'
    alias sysenable='sudo systemctl enable'
    alias sysdisable='sudo systemctl disable'
    alias sysreload='sudo systemctl daemon-reload'
fi

# Apt aliases for Debian/Ubuntu (only if apt is available).
if command -v apt &>/dev/null; then
    alias aptup='sudo apt update && sudo apt upgrade'
    alias aptin='sudo apt install'
    alias aptrm='sudo apt remove'
    alias aptsearch='apt search'
    alias aptshow='apt show'
    alias aptclean='sudo apt autoremove && sudo apt autoclean'
    alias aptlist='apt list --installed'
fi

# --- PATH Configuration ---
# Add user's local bin directories to PATH if they exist.
[ -d "$HOME/.local/bin" ] && export PATH="$HOME/.local/bin:$PATH"
[ -d "$HOME/bin" ] && export PATH="$HOME/bin:$PATH"

# --- Server-Specific Configuration ---
# Load hostname-specific configurations if they exist.
# This allows per-server customization without modifying the main bashrc.
if [ -f ~/.bashrc."$(hostname -s)" ]; then
    # shellcheck disable=SC1090
    source ~/.bashrc."$(hostname -s)"
fi

# --- Bash Completion & Personal Aliases ---
# Enable programmable completion features.
if ! shopt -oq posix; then
  if [ -f /usr/share/bash-completion/bash_completion ]; then
      # shellcheck disable=SC1091
      . /usr/share/bash-completion/bash_completion
  elif [ -f /etc/bash_completion ]; then
      # shellcheck disable=SC1091
      . /etc/bash_completion
  fi
fi

# Source personal aliases if the file exists.
if [ -f ~/.bash_aliases ]; then
    # shellcheck disable=SC1090
    . ~/.bash_aliases
fi

# Source local machine-specific settings that shouldn't be in version control.
if [ -f ~/.bashrc.local ]; then
    # shellcheck disable=SC1090
    . ~/.bashrc.local
fi

# --- Welcome Message for SSH Sessions ---
# Show system info and context on login for SSH sessions.
if [ -n "$SSH_CONNECTION" ]; then
    # Use the existing sysinfo function for a full system overview.
    sysinfo

    # Display previous login information (skip current session)
    last_login=$(last -R "$USER" 2>/dev/null | sed -n '2p' | awk '{$1=""; print}' | xargs)
    [ -n "$last_login" ] && printf "Last login: %s\n" "$last_login"

    # Show active sessions
    printf "Active sessions: %s\n" "$(who | wc -l)"
    printf -- "-----------------------------------------------------\n\n"
fi

# --- Help System ---
# Display all custom functions and aliases with descriptions
bashhelp() {
    local category="${1:-all}"

    case "$category" in
        all|"")
            cat << 'HELPTEXT'

╔════════════════════════════════════════════════════════╗
║               .bashrc - Quick Reference                ║
╚════════════════════════════════════════════════════════╝

Usage: bashhelp [category]
Categories: navigation, files, system, docker, git, network

═══════════════════════════════════════════════════════════════════
📁 NAVIGATION & DIRECTORY
═══════════════════════════════════════════════════════════════════
  ..                Go up one directory
  ...               Go up two directories
  ....              Go up three directories
  .....             Go up four directories
  -                 Go to previous directory
  ~                 Go to home directory

  mkcd <dir>        Create directory and cd into it
  up <n>            Go up N directories (e.g., up 3)
  path              Display PATH variable (one per line)
  mark <name>       Bookmark current directory
  jump <name>       Jump to a bookmarked directory

═══════════════════════════════════════════════════════════════════
📄 FILE OPERATIONS
═══════════════════════════════════════════════════════════════════
  ll                List all files with details (human-readable)
  la                List all files including hidden
  l                 List files in column format
  lt                List by time, newest first
  ltr               List by time, oldest first
  lS                List by size, largest first
  lsd               List only directories
  lsf               List only files

  ff <name>         Find files by name (case-insensitive)
  fd <name>         Find directories by name (case-insensitive)
  ftext <text>      Search for text in files recursively

  extract <file>    Extract any archive (tar, zip, 7z, etc.)
  targz <dir>       Create tar.gz of directory
  backup <file>     Create timestamped backup of file

  sizeof <path>     Get size of file or directory
  duh [path]        Disk usage sorted by size
  count             Count files in current directory
  cpv <src> <dst>   Copy with progress bar (rsync)

═══════════════════════════════════════════════════════════════════
💻 SYSTEM & MONITORING
═══════════════════════════════════════════════════════════════════
  sysinfo           Display comprehensive system information
  checkupdates      Check for available system updates
  diskcheck         Check for disk partitions over 80%

  psgrep <pat>      Search for process by name
  topcpu            Show top 10 processes by CPU
  topmem            Show top 10 processes by Memory
  pscpu             Show top 10 processes by CPU (tree view)
  psmem             Show top 10 processes by Memory (tree view)

  ports             Show all listening ports (TCP/UDP)
  listening         Show listening ports with process info
  meminfo           Display detailed memory information

  h                 Show command history
  hgrep <pat>       Search command history
  histop            Show most used commands
  c, cls            Clear the screen
  reload            Reload bashrc configuration

═══════════════════════════════════════════════════════════════════
🐳 DOCKER & DOCKER COMPOSE
═══════════════════════════════════════════════════════════════════
Docker Commands:
  d                 docker (shortcut)
  dps               List running containers
  dpsa              List all containers
  di                List images
  dv                List volumes
  dn                List networks
  dex <id>          Execute interactive shell in container
  dlog <id>         Follow container logs

  dsh <id>          Enter container shell (bash/sh)
  dip [id]          Show container IP addresses
  dsize             Show disk usage by containers
  dbinds [id]       Show bind mounts for containers
  denv <id>         Show environment variables
  dfollow <id>      Follow logs with tail (default 100 lines)

  dstats            Container stats snapshot
  dstatsa           Container stats live
  dst               Container stats formatted table

  dprune            Prune system (remove unused data)
  dprunea           Prune all (including images)
  dvprune           Prune unused volumes
  diprune           Prune unused images
  drmall            Remove all stopped containers

Docker Compose:
  dc                docker compose (shortcut)
  dcup              Start services in background
  dcdown            Stop and remove services
  dclogs            Follow compose logs
  dcps              List compose services
  dcex <srv>        Execute command in service
  dcsh <srv>        Enter service shell (bash/sh)

  dcbuild           Build services
  dcbn              Build with no cache
  dcrestart         Restart services
  dcrecreate        Recreate services
  dcpull            Pull service images
  dcstop            Stop services
  dcstart           Start services

  dcstatus          Show service status & resource usage
  dcreload <srv>    Restart service and follow logs
  dcupdate <srv>    Pull, restart service, follow logs
  dcgrep <srv> <pattern>  Filter service logs
  dcconfig          Show resolved compose configuration
  dcvalidate        Validate compose file syntax

═══════════════════════════════════════════════════════════════════
🔀 GIT SHORTCUTS
═══════════════════════════════════════════════════════════════════
  gs                git status
  ga                git add
  gc                git commit
  gp                git push
  gl                git log (graph view)
  gd                git diff
  gb                git branch
  gco               git checkout

═══════════════════════════════════════════════════════════════════
🌐 NETWORK
═══════════════════════════════════════════════════════════════════
  myip              Show external IP address
  localip           Show local IP address(es)
  netsum            Network connections summary
  kssh              SSH wrapper for kitty terminal
  ping              Ping with 5 packets (default)
  fastping          Fast ping (100 packets, 0.2s interval)
  netstat           Show network connections (ss)

═══════════════════════════════════════════════════════════════════
⚙️  SYSTEM ADMINISTRATION
═══════════════════════════════════════════════════════════════════
Systemd:
  svc <srv>         Show service status (brief)
  failed            List failed systemd services
  sysstart <srv>    Start service
  sysstop <srv>     Stop service
  sysrestart <srv>  Restart service
  sysstatus <srv>   Show service status
  sysenable <srv>   Enable service
  sysdisable <srv>  Disable service
  sysreload         Reload systemd daemon

APT (Debian/Ubuntu):
  aptup             Update and upgrade packages
  aptin <pkg>       Install package
  aptrm <pkg>       Remove package
  aptsearch <term>  Search for packages
  aptshow <pkg>     Show package information
  aptclean          Remove unused packages
  aptlist           List installed packages

Sudo:
  please            Run last command with sudo

═══════════════════════════════════════════════════════════════════
🕒 DATE & TIME
═══════════════════════════════════════════════════════════════════
  now               Current date and time (YYYY-MM-DD HH:MM:SS)
  nowdate           Current date (YYYY-MM-DD)
  timestamp         Unix timestamp

═══════════════════════════════════════════════════════════════════
ℹ️  HELP & INFORMATION
═══════════════════════════════════════════════════════════════════
  bashhelp          Show this help (all categories)
  bh                Alias for bashhelp
  commands          List all custom functions and aliases
  bashhelp navigation Show navigation commands only
  bashhelp files    Show file operation commands
  bashhelp system   Show system monitoring commands
  bashhelp docker   Show docker commands only
  bashhelp git      Show git shortcuts
  bashhelp network  Show network commands

═══════════════════════════════════════════════════════════════════

💡 TIP: Most commands support --help or -h for more information
     The prompt shows: ✗ for failed commands, (git branch) when in repo

HELPTEXT
            ;;

        navigation)
            cat << 'HELPTEXT'

═══ NAVIGATION & DIRECTORY COMMANDS ═══

  ..                Go up one directory
  ...               Go up two directories
  ....              Go up three directories
  .....             Go up four directories
  -                 Go to previous directory
  ~                 Go to home directory

  mkcd <dir>        Create directory and cd into it
  up <n>            Go up N directories
  path              Display PATH variable
  mark <name>       Bookmark current directory
  jump <name>       Jump to a bookmarked directory

Examples:
  mkcd ~/projects/newapp    # Create and enter directory
  up 3                      # Go up 3 levels
  mark proj1                # Bookmark current dir as 'proj1'
  jump proj1                # Jump back to 'proj1'

HELPTEXT
            ;;

        files)
            cat << 'HELPTEXT'

═══ FILE OPERATION COMMANDS ═══

Listing:
  ll, la, l, lt, ltr, lS, lsd, lsf

Finding:
  ff <name>         Find files by name
  fd <name>         Find directories by name
  ftext <text>      Search text in files

Archives:
  extract <file>    Extract any archive type
  targz <dir>       Create tar.gz archive
  backup <file>     Create timestamped backup

Size Info:
  sizeof <path>     Get size of file/directory
  duh [path]        Disk usage sorted by size
  count             Count files in directory
  cpv               Copy with progress (rsync)

Examples:
  ff README         # Find files named *README*
  extract data.tar.gz
  backup ~/.bashrc

HELPTEXT
            ;;

        system)
            cat << 'HELPTEXT'

═══ SYSTEM MONITORING COMMANDS ═══

Overview:
  sysinfo           Comprehensive system info
  checkupdates      Check for package updates
  diskcheck         Check for disks > 80%

Processes:
  psgrep <pat>      Search processes
  topcpu            Top 10 by CPU
  topmem            Top 10 by Memory
  pscpu             Top 10 by CPU (tree view)
  psmem             Top 10 by Memory (tree view)

Network:
  ports             Listening ports
  listening         Ports with process info

Memory:
  meminfo           Detailed memory info
  free              Free memory (human-readable)

Shell:
  h                 Show history
  hgrep <pat>       Search history
  histop            Most used commands
  c, cls            Clear screen
  reload            Reload bashrc

Examples:
  psgrep nginx
  psmem | grep docker

HELPTEXT
            ;;

        docker)
            cat << 'HELPTEXT'

═══ DOCKER COMMANDS ═══

Basic:
  dps, dpsa, di, dv, dn, dex, dlog

Management:
  dsh <id>          Enter container shell
  dip [id]          Show IP addresses
  dsize             Show disk usage
  dbinds [id]       Show bind mounts
  denv <id>         Show environment variables
  dfollow <id>      Follow logs

Stats & Cleanup:
  dstats, dstatsa, dst
  dprune, dprunea, dvprune, diprune
  drmall            Remove stopped containers

Docker Compose:
  dcup, dcdown, dclogs, dcps, dcex, dcsh
  dcbuild, dcrestart, dcrecreate
  dcstatus          Status & resource usage
  dcreload <srv>    Restart & follow logs
  dcupdate <srv>    Pull & update service
  dcgrep <s> <p>    Filter logs
  dcvalidate        Validate compose file

Examples:
  dsh mycontainer
  dcsh web bash
  dcupdate nginx
  dcgrep app "error"

HELPTEXT
            ;;

        git)
            cat << 'HELPTEXT'

═══ GIT SHORTCUTS ═══

  gs                git status
  ga                git add
  gc                git commit
  gp                git push
  gl                git log (graph)
  gd                git diff
  gb                git branch
  gco               git checkout

Examples:
  gs                # Check status
  ga .              # Add all changes
  gc -m "Update docs"   # Commit
  gp                # Push to remote

HELPTEXT
            ;;

        network)
            cat << 'HELPTEXT'

═══ NETWORK COMMANDS ═══

  myip              Show external IP
  localip           Show local IP(s)
  netsum            Network connection summary
  kssh              SSH wrapper for kitty
  ports             Show listening ports
  listening         Ports with process info
  ping              Ping (5 packets)
  fastping          Fast ping (100 packets)
  netstat           Network connections (ss)

Examples:
  myip              # Get public IP
  listening | grep 80
  ping google.com

HELPTEXT
            ;;

        *)
            echo "Unknown category: $category"
            echo "Available categories: navigation, files, system, docker, git, network"
            echo "Use 'bashhelp' or 'bashhelp all' for complete reference"
            return 1
            ;;
    esac
}

# Preserve Bash's builtin `help` while integrating bashhelp
# This wrapper routes custom help to bashhelp, bash builtins to builtin help
help() {
    case "${1:-}" in
        ""|all|navigation|files|system|docker|git|network)
            bashhelp "$@"
            ;;
        *)
            command help "$@" 2>/dev/null || builtin help "$@"
            ;;
    esac
}

# Shorter alias for bashhelp (not for help - that's a function now)
alias bh='bashhelp'

# Quick command list (compact)
alias commands='compgen -A function -A alias | grep -v "^_" | sort | column'


# --- Performance Note ---
# This configuration is optimized for performance using built-in bash operations
# and minimizing external command calls. If startup feels slow, check:
# - ~/.bash_aliases and ~/.bashrc.local for expensive operations
# - Consider moving rarely-used functions to separate files
# - Use 'time bash -i -c exit' to measure startup time
EOF
    then
        print_error "Failed to write .bashrc content to temporary file $temp_source_bashrc."
        log "Critical error: Failed to write bashrc content to $temp_source_bashrc."
        rm -f "$temp_source_bashrc" 2>/dev/null
        return 0
    fi

    log "Successfully created temporary .bashrc source at $temp_source_bashrc"

    if [[ -L "$BASHRC_PATH" ]]; then
        print_warning "$BASHRC_PATH is a symlink; skipping custom .bashrc overwrite to preserve linked dotfiles."
        log "Skipped custom .bashrc overwrite because $BASHRC_PATH is a symlink."
        rm -f "$temp_source_bashrc" 2>/dev/null
        return 0
    fi

    if [[ -f "$BASHRC_PATH" ]] && ! grep -q "generated by /usr/sbin/adduser" "$BASHRC_PATH" 2>/dev/null; then
	    local BASHRC_BACKUP
        BASHRC_BACKUP="$BASHRC_PATH.backup_$(date +%Y%m%d_%H%M%S)"
        print_info "Backing up existing non-default .bashrc to $BASHRC_BACKUP"
        cp "$BASHRC_PATH" "$BASHRC_BACKUP"
        log "Backed up existing .bashrc to $BASHRC_BACKUP"
    fi

    if ! tee "$BASHRC_PATH" < "$temp_source_bashrc" > /dev/null
    then
        print_error "Failed to automatically write custom .bashrc to $BASHRC_PATH."
        log "Error writing custom .bashrc for $USERNAME to $BASHRC_PATH (likely permissions issue)."

        local temp_fallback_path=""
        temp_fallback_path=$(mktemp "/tmp/custom_bashrc_for_${USERNAME}.XXXXXX" 2>/dev/null || true)
        if [[ -n "$temp_fallback_path" ]] && cp "$temp_source_bashrc" "$temp_fallback_path"; then
            chmod 644 "$temp_fallback_path"
            print_warning "ACTION REQUIRED: The custom .bashrc content has been saved to:"
            print_warning "  ${temp_fallback_path}"
            print_info "After setup, please manually copy it:"
            print_info "  sudo cp ${temp_fallback_path} ${BASHRC_PATH}"
            print_info "  sudo chown ${USERNAME}:$(id -gn "$USERNAME" 2>/dev/null || printf '%s' "$USERNAME") ${BASHRC_PATH}"
            print_info "  sudo chmod 644 ${BASHRC_PATH}"
            log "Saved custom .bashrc content to $temp_fallback_path for manual installation."
        else
            rm -f "${temp_fallback_path:-}" 2>/dev/null || true
            print_error "Also failed to save custom .bashrc recovery file in /tmp."
            log "Critical error: Failed both writing to $BASHRC_PATH and saving recovery copy."
        fi
    else
        local user_primary_group
        user_primary_group=$(id -gn "$USERNAME")
        if [[ -L "$BASHRC_PATH" ]] || ! chown -h "${USERNAME}:${user_primary_group}" "$BASHRC_PATH" || ! chmod 644 "$BASHRC_PATH"; then
            print_warning "Failed to set correct ownership/permissions on $BASHRC_PATH."
            log "Failed to chown/chmod $BASHRC_PATH"
            local temp_recovery_path=""
            temp_recovery_path=$(mktemp "/tmp/custom_bashrc_for_${USERNAME}.XXXXXX" 2>/dev/null || true)
            print_warning "ACTION REQUIRED: Please manually set ownership/permissions:"
            print_info "  sudo chown ${USERNAME}:${user_primary_group} ${BASHRC_PATH}"
            print_info "  sudo chmod 644 ${BASHRC_PATH}"
            if [[ -n "$temp_recovery_path" ]] && cp "$temp_source_bashrc" "$temp_recovery_path"; then
                chmod 644 "$temp_recovery_path"
                print_info "  (Recovery source content saved to ${temp_recovery_path})"
                log "Saved custom .bashrc recovery copy to $temp_recovery_path."
            fi
        else
            print_success "Custom .bashrc created for '$USERNAME'."
            log "Custom .bashrc configuration completed for $USERNAME."
        fi
    fi

    rm -f "$temp_source_bashrc" 2>/dev/null

    trap - INT TERM

    return 0
}

# --- USER INTERACTION ---

# Parse boolean environment variable: returns 0 (true), 1 (false), or 2 (unset/invalid)
env_bool_status() {
    local var_name="$1"
    local raw_val="${!var_name:-}"
    if [[ -z "$raw_val" ]]; then
        return 2
    fi
    case "${raw_val,,}" in
        1|y|yes|true|on) return 0 ;;
        0|n|no|false|off) return 1 ;;
        *)
            print_warning "Invalid boolean value '${raw_val}' for ${var_name} (expected true/false). Ignoring override."
            log "Ignored invalid boolean override ${var_name}=${raw_val}"
            return 2
            ;;
    esac
}

confirm() {
    local prompt="$1"
    local default="${2:-n}"
    local timeout_secs="${3:-}" # Optional timeout
    local response

    if [[ $VERBOSE == false ]]; then
        if [[ "${default,,}" == "y" ]]; then
            return 0
        else
            return 1
        fi
    fi

    if [[ -n "$timeout_secs" ]]; then
        prompt="$prompt (Auto-No in ${timeout_secs}s)"
    fi

    if [[ $default == "y" ]]; then
        prompt="$prompt [Y/n]: "
    else
        prompt="$prompt [y/N]: "
    fi

    while true; do
        if [[ -n "$timeout_secs" ]]; then
            if ! read -t "$timeout_secs" -rp "$(printf '%s' "${CYAN}$prompt${NC}")" response; then
                printf '\n%s\n' "${RED}Timeout reached. Assuming NO.${NC}"
                return 1
            fi
        else
            read -rp "$(printf '%s' "${CYAN}$prompt${NC}")" response
        fi

        response=${response,,}

        if [[ -z $response ]]; then
            response=$default
        fi

        case $response in
            y|yes) return 0 ;;
            n|no) return 1 ;;
            *) printf '%s\n' "${RED}Please answer yes or no.${NC}" ;;
        esac
    done
}

# Check optional DU_* boolean variable first; fall back to confirm()
confirm_with_env() {
    local env_var="$1"
    local prompt="$2"
    local default="${3:-n}"
    local timeout_secs="${4:-}"
    local rc=0

    env_bool_status "$env_var" || rc=$?
    if [[ $rc -eq 0 ]]; then
        log "Auto-confirmed YES via ${env_var}=${!env_var}"
        return 0
    elif [[ $rc -eq 1 ]]; then
        log "Auto-confirmed NO via ${env_var}=${!env_var}"
        return 1
    fi

    confirm "$prompt" "$default" "$timeout_secs"
}

# --- VALIDATION FUNCTIONS ---

validate_username() {
    local username="$1"
    [[ "$username" =~ ^[a-z_][a-z0-9_-]*$ && ${#username} -le 32 ]] || return 1
    if [[ "$username" == "root" ]] || [[ "$(id -u "$username" 2>/dev/null || true)" == "0" ]]; then
        return 1
    fi
    return 0
}

ensure_and_validate_ssh_strict_modes() {
    local username="$1"
    local user_home="$2"
    local repair="${3:-true}"
    local stop_root="${4:-/}"
    local ssh_dir="${user_home}/.ssh"
    local auth_keys="${ssh_dir}/authorized_keys"

    if [[ -z "$user_home" || ! -d "$user_home" || -L "$user_home" ]]; then
        print_error "SSH StrictModes check failed: Home directory '$user_home' is missing or a symlink."
        return 1
    fi
    if [[ ! -d "$ssh_dir" || -L "$ssh_dir" ]]; then
        print_error "SSH StrictModes check failed: '$ssh_dir' is missing or a symlink."
        return 1
    fi
    if [[ ! -f "$auth_keys" || -L "$auth_keys" ]]; then
        print_error "SSH StrictModes check failed: '$auth_keys' is missing or a symlink."
        return 1
    fi

    local target_uid target_group
    target_uid=$(id -u "$username")
    target_group=$(id -gn "$username")

    if [[ "$repair" == "true" ]]; then
        chown -h "${username}:${target_group}" "$user_home"
        chmod go-w "$user_home"
        chown -h "${username}:${target_group}" "$ssh_dir"
        chmod 700 "$ssh_dir"
        chown -h "${username}:${target_group}" "$auth_keys"
        chmod 600 "$auth_keys"
    fi

    local check_path stat_out path_uid path_mode
    for check_path in "$auth_keys" "$ssh_dir" "$user_home"; do
        stat_out=$(stat -c '%u %a' "$check_path" 2>/dev/null || stat -f '%u %Lp' "$check_path")
        path_uid="${stat_out%% *}"
        path_mode="${stat_out##* }"
        if [[ "$path_uid" != "$target_uid" && "$path_uid" != "0" ]]; then
            print_error "SSH StrictModes check failed: '$check_path' is owned by UID $path_uid (expected '$username' or root)."
            return 1
        fi
        if (( (8#$path_mode & 8#022) != 0 )); then
            print_error "SSH StrictModes check failed: '$check_path' has group/world-writable permissions ($path_mode)."
            return 1
        fi
    done

    # Match OpenSSH secure_filename(): resolve canonical ancestor path when walking to '/'
    # so legitimate root-owned '/home -> /data/home' symlinks on partitioned servers are supported.
    local parent_dir="$user_home"
    if [[ "$stop_root" == "/" ]] && command -v realpath >/dev/null 2>&1; then
        parent_dir=$(realpath "$user_home" 2>/dev/null || printf '%s' "$user_home")
    fi
    while [[ "$parent_dir" != "$stop_root" ]]; do
        local next_parent
        next_parent=$(dirname "$parent_dir")
        [[ "$next_parent" == "$parent_dir" ]] && break
        parent_dir="$next_parent"

        if [[ "$stop_root" != "/" && -L "$parent_dir" ]]; then
            print_error "SSH StrictModes check failed: Ancestor directory '$parent_dir' is a symlink."
            return 1
        fi
        stat_out=$(stat -c '%u %a' "$parent_dir" 2>/dev/null || stat -f '%u %Lp' "$parent_dir")
        path_uid="${stat_out%% *}"
        path_mode="${stat_out##* }"
        if [[ "$path_uid" != "0" && "$path_uid" != "$target_uid" ]]; then
            print_error "SSH StrictModes check failed: Ancestor '$parent_dir' is owned by UID $path_uid (expected root)."
            return 1
        fi
        if (( (8#$path_mode & 8#022) != 0 )); then
            print_error "SSH StrictModes check failed: Ancestor '$parent_dir' has group/world-writable permissions ($path_mode)."
            return 1
        fi
        [[ "$parent_dir" == "/" ]] && break
    done

    return 0
}

validate_hostname() {
    local hostname="$1"
    [[ "$hostname" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]{0,253}[a-zA-Z0-9]$ && ! "$hostname" =~ \.\. ]]
}

validate_port() {
    local port="$1"
    if [[ -n "$PREVIOUS_SSH_PORT" && "$port" == "$PREVIOUS_SSH_PORT" ]]; then
        return 0
    fi
    if [[ ! "$port" =~ ^[0-9]+$ || "$port" -lt 1024 || "$port" -gt 65535 ]]; then
        print_error "Invalid port. Choose a port between 1024-65535."
        return 1
    fi
    if ss -tuln | awk '{print $5}' | grep -oP ':\K\d+' | grep -qx "$port"; then
        print_error "Port $port is already in use by another service."
        return 1
    fi
    return 0
}

validate_backup_port() {
    local port="$1"
    [[ "$port" =~ ^[0-9]+$ && "$port" -ge 1 && "$port" -le 65535 ]]
}

user_has_valid_login_shell() {
    local username="$1"
    local passwd_entry=""
    if command -v getent >/dev/null 2>&1; then
        passwd_entry=$(getent passwd "$username" 2>/dev/null || true)
    elif [[ -r /etc/passwd ]]; then
        passwd_entry=$(awk -F: -v u="$username" '$1 == u { print; exit }' /etc/passwd)
    fi
    # If account cannot be looked up via passwd database (e.g. non-existent user), caller handles existence separately
    [[ -n "$passwd_entry" ]] || return 0

    local user_shell="${passwd_entry##*:}"
    # Per POSIX/OpenSSH, an empty shell field defaults to /bin/sh
    if [[ -z "$user_shell" ]]; then
        [[ -x /bin/sh ]]
        return $?
    fi
    case "$user_shell" in
        */nologin|*/false|*/sync|*/halt|*/shutdown|/dev/null)
            return 1
            ;;
    esac
    [[ -x "$user_shell" ]]
}

validate_authorized_key_option_value() {
    local opt_name="${1,,}"
    local opt_val="$2"

    case "$opt_name" in
        command)
            [[ -n "$opt_val" ]] || return 1
            ;;
        principals)
            [[ -n "$opt_val" && ! "$opt_val" =~ [[:space:][:cntrl:]] ]] || return 1
            local -a princs=()
            local p
            IFS=',' read -ra princs <<< "$opt_val"
            (( ${#princs[@]} > 0 )) || return 1
            for p in "${princs[@]}"; do
                [[ -n "$p" ]] || return 1
            done
            ;;
        from)
            [[ -n "$opt_val" && ! "$opt_val" =~ [[:space:][:cntrl:]] && "$opt_val" != *"," ]] || return 1
            local -a pats=()
            local pat clean_pat
            IFS=',' read -ra pats <<< "$opt_val"
            (( ${#pats[@]} > 0 )) || return 1
            for pat in "${pats[@]}"; do
                [[ -n "$pat" ]] || return 1
                clean_pat="${pat#!}"
                [[ -n "$clean_pat" ]] || return 1
                if [[ "$clean_pat" == *"/"* ]]; then
                    validate_ip_or_cidr "$clean_pat" || return 1
                fi
            done
            ;;
        expiry-time)
            local exp_re='^([0-9]{4})(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])(([01][0-9]|2[0-3])([0-5][0-9])([0-5][0-9])?)?([Zz])?$'
            [[ "$opt_val" =~ $exp_re ]] || return 1
            local yr="${BASH_REMATCH[1]}" mo="${BASH_REMATCH[2]}" dy="${BASH_REMATCH[3]}"
            local hh="${BASH_REMATCH[5]:-00}" mm="${BASH_REMATCH[6]:-00}" ss="${BASH_REMATCH[7]:-00}"
            local tz_z="${BASH_REMATCH[8]:-}"
            local max_day=31
            case "$mo" in
                04|06|09|11) max_day=30 ;;
                02)
                    if (( 10#$yr % 4 == 0 && (10#$yr % 100 != 0 || 10#$yr % 400 == 0) )); then
                        max_day=29
                    else
                        max_day=28
                    fi
                    ;;
            esac
            (( 10#$dy <= max_day )) || return 1
            local exp_ts="${yr}${mo}${dy}${hh}${mm}${ss}"
            local now_ts
            if [[ -n "$tz_z" ]]; then
                now_ts=$(date -u +%Y%m%d%H%M%S)
            else
                now_ts=$(date +%Y%m%d%H%M%S)
            fi
            [[ "$exp_ts" > "$now_ts" ]] || return 1
            ;;
        environment)
            [[ "$opt_val" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] || return 1
            ;;
        tunnel)
            if [[ "${opt_val,,}" != "any" ]]; then
                [[ "$opt_val" =~ ^[0-9]+$ ]] && (( 10#$opt_val <= 2147483647 )) || return 1
            fi
            ;;
        permitopen)
            local po_host="" po_port=""
            if [[ "$opt_val" =~ ^\[([^][[:space:]]+)\]:(\*|[0-9]{1,5})$ ]]; then
                po_host="${BASH_REMATCH[1]}"
                po_port="${BASH_REMATCH[2]}"
            elif [[ "$opt_val" =~ ^([^][[:space:]:]+):(\*|[0-9]{1,5})$ ]]; then
                po_host="${BASH_REMATCH[1]}"
                po_port="${BASH_REMATCH[2]}"
            else
                return 1
            fi
            [[ -n "$po_host" ]] || return 1
            if [[ "$po_port" != "*" ]]; then
                (( 10#$po_port >= 1 && 10#$po_port <= 65535 )) || return 1
            fi
            ;;
        permitlisten)
            local pl_port=""
            if [[ "$opt_val" =~ ^(\*|[0-9]{1,5})$ ]]; then
                pl_port="${BASH_REMATCH[1]}"
            elif [[ "$opt_val" =~ ^\[([^][[:space:]]+)\]:(\*|[0-9]{1,5})$ ]]; then
                pl_port="${BASH_REMATCH[2]}"
            elif [[ "$opt_val" =~ ^([^][[:space:]:]+):(\*|[0-9]{1,5})$ ]]; then
                pl_port="${BASH_REMATCH[2]}"
            else
                return 1
            fi
            if [[ "$pl_port" != "*" ]]; then
                (( 10#$pl_port >= 1 && 10#$pl_port <= 65535 )) || return 1
            fi
            ;;
        *)
            return 1
            ;;
    esac
    return 0
}

validate_authorized_keys_options() {
    local opts="$1"
    [[ -n "$opts" ]] || return 1
    local flag_re='^(restrict|cert-authority|no-touch-required|verify-required|(no-)?(port-forwarding|agent-forwarding|x11-forwarding|pty|user-rc))(,(.*))?$'
    local val_re='^(command|principals|from|expiry-time|environment|permitopen|permitlisten|tunnel)="(([^"\\]|\\.)*)"(,(.*))?$'
    local rem="$opts"
    local seen_command=false seen_principals=false seen_from=false
    local had_nocasematch=false
    if shopt -q nocasematch; then
        had_nocasematch=true
    else
        shopt -s nocasematch
    fi
    local rc=0
    while [[ -n "$rem" ]]; do
        if [[ "$rem" =~ $flag_re ]]; then
            if [[ -n "${BASH_REMATCH[4]}" && -z "${BASH_REMATCH[5]}" ]]; then
                rc=1
                break
            fi
            rem="${BASH_REMATCH[5]}"
        elif [[ "$rem" =~ $val_re ]]; then
            local matched_opt="${BASH_REMATCH[1],,}"
            local matched_val="${BASH_REMATCH[2]}"
            local has_comma="${BASH_REMATCH[4]}"
            local next_rem="${BASH_REMATCH[5]}"
            if [[ -n "$has_comma" && -z "$next_rem" ]]; then
                rc=1
                break
            fi
            case "$matched_opt" in
                command)
                    [[ "$seen_command" == false ]] || { rc=1; break; }
                    seen_command=true
                    ;;
                principals)
                    [[ "$seen_principals" == false ]] || { rc=1; break; }
                    seen_principals=true
                    ;;
                from)
                    [[ "$seen_from" == false ]] || { rc=1; break; }
                    seen_from=true
                    ;;
            esac
            if ! validate_authorized_key_option_value "$matched_opt" "$matched_val"; then
                rc=1
                break
            fi
            rem="$next_rem"
        else
            rc=1
            break
        fi
    done
    if [[ "$had_nocasematch" == false ]]; then
        shopt -u nocasematch
    fi
    return "$rc"
}

validate_ssh_key_wire_blob() {
    local key_type="$1"
    local key_blob="$2"
    if ! command -v base64 >/dev/null 2>&1 || ! command -v od >/dev/null 2>&1 || \
       ! command -v wc >/dev/null 2>&1 || ! command -v dd >/dev/null 2>&1; then
        return 1
    fi
    local tmp_bin
    tmp_bin=$(mktemp "${RUN_TMP_DIR:-/tmp}/sshblob_validate.XXXXXX")
    if ! printf '%s' "$key_blob" | base64 -d > "$tmp_bin" 2>/dev/null; then
        rm -f "$tmp_bin" 2>/dev/null || true
        return 1
    fi
    local blob_len b1=0 b2=0 b3=0 b4=0 hdr_len embedded_type rc=0
    blob_len=$(wc -c < "$tmp_bin" | tr -d '[:space:]')
    if [[ ! "$blob_len" =~ ^[0-9]+$ ]] || (( blob_len < 32 )); then
        rm -f "$tmp_bin" 2>/dev/null || true
        return 1
    fi
    read -r b1 b2 b3 b4 < <(od -An -tu1 -N4 "$tmp_bin")
    hdr_len=$(( (b1 << 24) | (b2 << 16) | (b3 << 8) | b4 ))
    if (( hdr_len != ${#key_type} || blob_len <= 4 + hdr_len )); then
        rm -f "$tmp_bin" 2>/dev/null || true
        return 1
    fi
    embedded_type=$(dd if="$tmp_bin" bs=1 skip=4 count="$hdr_len" 2>/dev/null)
    if [[ "$embedded_type" != "$key_type" ]]; then
        rm -f "$tmp_bin" 2>/dev/null || true
        return 1
    fi
    case "$key_type" in
        ssh-ed25519)
            local k1=0 k2=0 k3=0 k4=0 klen
            read -r k1 k2 k3 k4 < <(dd if="$tmp_bin" bs=1 skip=15 count=4 2>/dev/null | od -An -tu1 -N4)
            klen=$(( (k1 << 24) | (k2 << 16) | (k3 << 8) | k4 ))
            (( blob_len == 51 && klen == 32 )) || rc=1
            ;;
        sk-ssh-ed25519@openssh.com)
            local k1=0 k2=0 k3=0 k4=0 klen a1=0 a2=0 a3=0 a4=0 alen
            read -r k1 k2 k3 k4 < <(dd if="$tmp_bin" bs=1 skip=30 count=4 2>/dev/null | od -An -tu1 -N4)
            klen=$(( (k1 << 24) | (k2 << 16) | (k3 << 8) | k4 ))
            if (( blob_len >= 71 && klen == 32 )); then
                read -r a1 a2 a3 a4 < <(dd if="$tmp_bin" bs=1 skip=66 count=4 2>/dev/null | od -An -tu1 -N4)
                alen=$(( (a1 << 24) | (a2 << 16) | (a3 << 8) | a4 ))
                (( alen >= 1 && 70 + alen == blob_len )) || rc=1
            else
                rc=1
            fi
            ;;
        ssh-rsa)
            # Validate both RFC 4253 mpint wire fields (e and n), exact blob length, and >= 1024-bit modulus
            local e1=0 e2=0 e3=0 e4=0 elen=0
            read -r e1 e2 e3 e4 < <(dd if="$tmp_bin" bs=1 skip=11 count=4 2>/dev/null | od -An -tu1 -N4)
            elen=$(( (e1 << 24) | (e2 << 16) | (e3 << 8) | e4 ))
            if (( elen < 1 || elen > 512 || 19 + elen >= blob_len )); then
                rc=1
            else
                local ef1=0 ef2=0 elast=0
                read -r ef1 ef2 < <(dd if="$tmp_bin" bs=1 skip=15 count=2 2>/dev/null | od -An -tu1 -N2)
                read -r elast < <(dd if="$tmp_bin" bs=1 skip=$(( 14 + elen )) count=1 2>/dev/null | od -An -tu1 -N1)
                if (( ef1 >= 128 )) || (( ef1 == 0 && (elen < 2 || ef2 < 128) )) || \
                   (( (elast & 1) == 0 )) || (( elen == 1 && ef1 < 3 )); then
                    rc=1
                else
                    local n1=0 n2=0 n3=0 n4=0 nlen=0 n_off=$(( 19 + elen ))
                    read -r n1 n2 n3 n4 < <(dd if="$tmp_bin" bs=1 skip=$(( 15 + elen )) count=4 2>/dev/null | od -An -tu1 -N4)
                    nlen=$(( (n1 << 24) | (n2 << 16) | (n3 << 8) | n4 ))
                    if (( nlen < 128 || n_off + nlen != blob_len )); then
                        rc=1
                    else
                        local nf1=0 nf2=0 sig_bytes=$nlen msb=0
                        read -r nf1 nf2 < <(dd if="$tmp_bin" bs=1 skip="$n_off" count=2 2>/dev/null | od -An -tu1 -N2)
                        if (( nf1 >= 128 )) || (( nf1 == 0 && (nlen < 2 || nf2 < 128) )); then
                            rc=1
                        else
                            msb=$nf1
                            if (( nf1 == 0 )); then
                                (( sig_bytes -= 1 ))
                                msb=$nf2
                            fi
                            (( sig_bytes > 128 || (sig_bytes == 128 && msb >= 128) )) || rc=1
                        fi
                    fi
                fi
            fi
            ;;
        ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521)
            local expected_curve="${key_type#ecdsa-sha2-}"
            local c1=0 c2=0 c3=0 c4=0 clen=0 curve q1=0 q2=0 q3=0 q4=0 qlen=0 qfirst=0
            read -r c1 c2 c3 c4 < <(dd if="$tmp_bin" bs=1 skip=23 count=4 2>/dev/null | od -An -tu1 -N4)
            clen=$(( (c1 << 24) | (c2 << 16) | (c3 << 8) | c4 ))
            curve=$(dd if="$tmp_bin" bs=1 skip=27 count=8 2>/dev/null)
            read -r q1 q2 q3 q4 < <(dd if="$tmp_bin" bs=1 skip=35 count=4 2>/dev/null | od -An -tu1 -N4)
            qlen=$(( (q1 << 24) | (q2 << 16) | (q3 << 8) | q4 ))
            read -r qfirst < <(dd if="$tmp_bin" bs=1 skip=39 count=1 2>/dev/null | od -An -tu1 -N1)
            if (( clen != 8 || 39 + qlen != blob_len )) || [[ "$curve" != "$expected_curve" ]]; then
                rc=1
            else
                case "$expected_curve" in
                    nistp256) (( (qlen == 65 && qfirst == 4) || (qlen == 33 && (qfirst == 2 || qfirst == 3)) )) || rc=1 ;;
                    nistp384) (( (qlen == 97 && qfirst == 4) || (qlen == 49 && (qfirst == 2 || qfirst == 3)) )) || rc=1 ;;
                    nistp521) (( (qlen == 133 && qfirst == 4) || (qlen == 67 && (qfirst == 2 || qfirst == 3)) )) || rc=1 ;;
                esac
            fi
            ;;
        sk-ecdsa-sha2-nistp256@openssh.com)
            local c1=0 c2=0 c3=0 c4=0 clen=0 curve q1=0 q2=0 q3=0 q4=0 qlen=0 qfirst=0 a1=0 a2=0 a3=0 a4=0 alen=0
            read -r c1 c2 c3 c4 < <(dd if="$tmp_bin" bs=1 skip=38 count=4 2>/dev/null | od -An -tu1 -N4)
            clen=$(( (c1 << 24) | (c2 << 16) | (c3 << 8) | c4 ))
            curve=$(dd if="$tmp_bin" bs=1 skip=42 count=8 2>/dev/null)
            read -r q1 q2 q3 q4 < <(dd if="$tmp_bin" bs=1 skip=50 count=4 2>/dev/null | od -An -tu1 -N4)
            qlen=$(( (q1 << 24) | (q2 << 16) | (q3 << 8) | q4 ))
            read -r qfirst < <(dd if="$tmp_bin" bs=1 skip=54 count=1 2>/dev/null | od -An -tu1 -N1)
            if (( clen != 8 || 58 + qlen >= blob_len )) || [[ "$curve" != "nistp256" ]] || \
               ! (( (qlen == 65 && qfirst == 4) || (qlen == 33 && (qfirst == 2 || qfirst == 3)) )); then
                rc=1
            else
                read -r a1 a2 a3 a4 < <(dd if="$tmp_bin" bs=1 skip=$(( 54 + qlen )) count=4 2>/dev/null | od -An -tu1 -N4)
                alen=$(( (a1 << 24) | (a2 << 16) | (a3 << 8) | a4 ))
                (( alen >= 1 && 58 + qlen + alen == blob_len )) || rc=1
            fi
            ;;
        *)
            rc=1
            ;;
    esac
    rm -f "$tmp_bin" 2>/dev/null || true
    return "$rc"
}

validate_ssh_key() {
    local key="$1"
    local require_keygen="${2:-false}"
    key="${key#"${key%%[![:space:]]*}"}"
    if [[ -z "$key" || "$key" == *$'\n'* || "$key" == *$'\r'* || "$key" == \#* ]]; then
        return 1
    fi
    local keytype_re='^(ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|ssh-ed25519|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:space:]]+[A-Za-z0-9+/]{32,}={0,3}([[:space:]].*)?$'
    local key_rest="$key"
    if [[ ! "$key" =~ $keytype_re ]]; then
        local i len=${#key} ch in_quote=false escaped=false split_idx=-1
        for (( i = 0; i < len; i++ )); do
            ch="${key:i:1}"
            if [[ "$escaped" == true ]]; then
                escaped=false
                continue
            fi
            if [[ "$in_quote" == true ]]; then
                if [[ "$ch" == "\\" ]]; then
                    escaped=true
                elif [[ "$ch" == '"' ]]; then
                    in_quote=false
                fi
            else
                if [[ "$ch" == '"' ]]; then
                    in_quote=true
                elif [[ "$ch" == ' ' || "$ch" == $'\t' ]]; then
                    split_idx=$i
                    break
                fi
            fi
        done
        if [[ "$in_quote" == true || "$split_idx" -le 0 ]]; then
            return 1
        fi
        local opts_part="${key:0:split_idx}"
        key_rest="${key:split_idx}"
        key_rest="${key_rest#"${key_rest%%[![:space:]]*}"}"
        validate_authorized_keys_options "$opts_part" || return 1
        [[ "$key_rest" =~ $keytype_re ]] || return 1
    fi
    if command -v ssh-keygen >/dev/null 2>&1; then
        local tmp_key
        tmp_key=$(mktemp "${RUN_TMP_DIR:-/tmp}/sshkey_validate.XXXXXX")
        printf '%s\n' "$key_rest" > "$tmp_key"
        if ! ssh-keygen -lf "$tmp_key" >/dev/null 2>&1; then
            rm -f "$tmp_key" 2>/dev/null || true
            return 1
        fi
        rm -f "$tmp_key" 2>/dev/null || true
        return 0
    fi
    if [[ "$require_keygen" == "true" ]]; then
        print_error "SSH key verification requires ssh-keygen (openssh-client)."
        return 1
    fi
    # On minimal netinst/LXC hosts where pre-flight runs before install_packages installs openssh-client,
    # strictly validate the decoded RFC 4253 binary wire format (failing closed on malformed key blobs).
    local key_type="" key_blob=""
    read -r key_type key_blob _ <<< "$key_rest"
    validate_ssh_key_wire_blob "$key_type" "$key_blob"
}

has_valid_authorized_keys_file() {
    local auth_file="$1"
    local require_keygen="${2:-false}"
    [[ -f "$auth_file" && ! -L "$auth_file" && -s "$auth_file" ]] || return 1
    local line
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        line="${line#"${line%%[![:space:]]*}"}"
        [[ -z "$line" || "$line" == \#* ]] && continue
        if validate_ssh_key "$line" "$require_keygen"; then
            return 0
        fi
    done < "$auth_file"
    return 1
}

prepare_user_ssh_dir() {
    local target_user="$1"
    local user_home="$2"
    local ssh_dir="${user_home}/.ssh"
    local auth_keys="${ssh_dir}/authorized_keys"

    if [[ -z "$user_home" || ! -d "$user_home" || -L "$user_home" ]]; then
        print_error "Refusing SSH key setup: Home directory '$user_home' is missing or a symlink."
        return 1
    fi
    if [[ -L "$ssh_dir" ]] || { [[ -e "$ssh_dir" ]] && [[ ! -d "$ssh_dir" ]]; }; then
        print_error "Refusing SSH key setup: '$ssh_dir' is a symlink or not a directory."
        return 1
    fi
    if [[ -L "$auth_keys" ]] || { [[ -e "$auth_keys" ]] && [[ ! -f "$auth_keys" ]]; }; then
        print_error "Refusing SSH key setup: '$auth_keys' is a symlink or not a regular file."
        return 1
    fi

    local target_group
    target_group=$(id -gn "$target_user")
    chown -h "${target_user}:${target_group}" "$user_home"
    if [[ ! -d "$ssh_dir" ]]; then
        sudo -u "$target_user" mkdir -m 700 "$ssh_dir" || return 1
    fi
    if [[ -L "$ssh_dir" || ! -d "$ssh_dir" ]]; then
        print_error "Refusing SSH key setup: '$ssh_dir' failed directory verification."
        return 1
    fi
    chown -h "${target_user}:${target_group}" "$ssh_dir"
    chmod 700 "$ssh_dir"
    if [[ -e "$auth_keys" ]]; then
        if [[ -L "$auth_keys" || ! -f "$auth_keys" ]]; then
            print_error "Refusing SSH key setup: '$auth_keys' failed regular-file verification."
            return 1
        fi
        chown -h "${target_user}:${target_group}" "$auth_keys"
        chmod 600 "$auth_keys"
    fi
    return 0
}

append_and_dedup_authorized_keys() {
    local target_user="$1"
    local user_home="$2"
    local new_keys="$3"
    local ssh_dir="${user_home}/.ssh"
    local auth_keys="${ssh_dir}/authorized_keys"

    prepare_user_ssh_dir "$target_user" "$user_home" || return 1

    local raw_stage dedup_stage
    raw_stage=$(mktemp "${RUN_TMP_DIR:-/tmp}/auth_keys_raw.XXXXXX")
    dedup_stage=$(mktemp "${RUN_TMP_DIR:-/tmp}/auth_keys_dedup.XXXXXX")

    if [[ -f "$auth_keys" && ! -L "$auth_keys" ]]; then
        if ! sudo -u "$target_user" cat "$auth_keys" | tee "$raw_stage" > /dev/null; then
            rm -f "$raw_stage" "$dedup_stage" 2>/dev/null || true
            return 1
        fi
        if [[ -s "$raw_stage" ]] && [[ "$(tail -c 1 "$raw_stage" | wc -l | tr -d '[:space:]')" == "0" ]]; then
            printf '\n' >> "$raw_stage"
        fi
    fi
    printf '%s\n' "$new_keys" >> "$raw_stage"
    awk 'NF == 0 || !seen[$0]++' "$raw_stage" > "$dedup_stage"
    rm -f "$raw_stage" 2>/dev/null || true

    # Write and atomically replace authorized_keys with the target user's unprivileged credentials
    # shellcheck disable=SC2016
    if ! cat "$dedup_stage" | sudo -u "$target_user" sh -c '
        umask 077
        auth="$1"
        dir=$(dirname "$auth")
        [ ! -L "$dir" ] && [ -d "$dir" ] || exit 1
        [ ! -L "$auth" ] || exit 1
        tmp=$(mktemp "$auth.tmp.XXXXXX") || exit 1
        if cat > "$tmp" && chmod 600 "$tmp" && [ ! -L "$auth" ] && mv -f "$tmp" "$auth"; then
            exit 0
        fi
        rm -f "$tmp" 2>/dev/null || true
        exit 1
    ' _ "$auth_keys"; then
        rm -f "$dedup_stage" 2>/dev/null || true
        print_error "Failed to safely update '$auth_keys' as user '$target_user'."
        return 1
    fi
    rm -f "$dedup_stage" 2>/dev/null || true
    return 0
}

expand_sshd_auth_keys_token() {
    local token="$1"
    local username="$2"
    local user_home="$3"
    local user_uid="$4"
    [[ -n "$token" && "${token,,}" != "none" ]] || return 1

    local out="" i=0 len=${#token} ch next_ch
    while (( i < len )); do
        ch="${token:i:1}"
        if [[ "$ch" == "%" ]] && (( i + 1 < len )); then
            next_ch="${token:i+1:1}"
            case "$next_ch" in
                "%") out+="%" ;;
                h)   out+="$user_home" ;;
                u)   out+="$username" ;;
                U)   out+="$user_uid" ;;
                *)   out+="%${next_ch}" ;;
            esac
            (( i += 2 ))
        else
            out+="$ch"
            (( i += 1 ))
        fi
    done

    if [[ "$out" != /* ]]; then
        out="${user_home%/}/${out}"
    fi
    printf '%s\n' "$out"
}

verify_sshd_effective_pubkey_config() {
    local username="$1"
    local user_home="$2"
    local expected_auth_keys="$3"
    local target_port="${4:-${SSH_PORT:-22}}"
    local sshd_bin="${DU_SSHD_BIN:-}"
    if [[ -z "$sshd_bin" ]]; then
        if [[ -x /usr/sbin/sshd ]]; then
            sshd_bin="/usr/sbin/sshd"
        elif command -v sshd >/dev/null 2>&1; then
            sshd_bin=$(command -v sshd)
        else
            print_error "sshd binary not found while verifying effective SSH configuration."
            return 1
        fi
    fi

    # Detect intended client IP/hostname and local server IP/port when connected via SSH,
    # while preserving full support for local VNC/serial console and cloud-init runs.
    local client_ip="" local_ip="" client_host=""
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        local sc_client="" sc_local=""
        read -r sc_client _ sc_local _ <<< "${SSH_CONNECTION}"
        if validate_ip_or_cidr "$sc_client" && [[ "$sc_client" != *"/"* ]]; then
            client_ip="$sc_client"
        fi
        if validate_ip_or_cidr "$sc_local" && [[ "$sc_local" != *"/"* ]]; then
            local_ip="$sc_local"
        fi
    fi
    if [[ -z "$client_ip" ]]; then
        local who_ip=""
        who_ip=$(who -m 2>/dev/null | awk '{print $NF}' | tr -d '()' || true)
        if [[ -n "$who_ip" ]] && validate_ip_or_cidr "$who_ip" && [[ "$who_ip" != *"/"* ]]; then
            client_ip="$who_ip"
        fi
    fi
    if [[ -z "$local_ip" ]]; then
        if [[ -n "${LOCAL_IP_V4:-}" ]] && validate_ip_or_cidr "${LOCAL_IP_V4}" && [[ "${LOCAL_IP_V4}" != *"/"* ]]; then
            local_ip="${LOCAL_IP_V4}"
        elif [[ -n "${SERVER_IP_V4:-}" ]] && validate_ip_or_cidr "${SERVER_IP_V4}" && [[ "${SERVER_IP_V4}" != *"/"* ]]; then
            local_ip="${SERVER_IP_V4}"
        else
            local_ip="127.0.0.1"
        fi
    fi

    local -a conn_specs=()
    if [[ -n "$client_ip" ]]; then
        if command -v getent >/dev/null 2>&1; then
            client_host=$(getent hosts "$client_ip" 2>/dev/null | awk '{print $2; exit}' || true)
        fi
        client_host="${client_host:-$client_ip}"
        conn_specs+=("user=${username},host=${client_host},addr=${client_ip},laddr=${local_ip},lport=${target_port}")
    else
        # Console / cloud-init run (no active SSH client): verify external public, private LAN/VPN,
        # and any Match Address subnets configured in sshd_config so remote Match rules cannot lock out SSH.
        local probe_ip
        for probe_ip in "198.51.100.1" "10.0.0.1" "192.168.1.1" "100.64.0.1"; do
            conn_specs+=("user=${username},host=${probe_ip},addr=${probe_ip},laddr=${local_ip},lport=${target_port}")
        done
        local -a ssh_cfg_files=("/etc/ssh/sshd_config")
        local dropin_f
        for dropin_f in /etc/ssh/sshd_config.d/*.conf; do
            [[ -f "$dropin_f" ]] && ssh_cfg_files+=("$dropin_f")
        done
        local raw_tok cand_ip match_added=0
        while IFS= read -r raw_tok; do
            cand_ip="${raw_tok#!}"
            cand_ip="${cand_ip%%/*}"
            if [[ -n "$cand_ip" ]] && validate_ip_or_cidr "$cand_ip" && [[ "$cand_ip" != *"/"* ]]; then
                conn_specs+=("user=${username},host=${cand_ip},addr=${cand_ip},laddr=${local_ip},lport=${target_port}")
                (( match_added += 1 ))
                (( match_added >= 8 )) && break
            fi
        done < <(awk 'tolower($1) == "match" { for (i = 2; i <= NF; i++) print $i }' "${ssh_cfg_files[@]}" 2>/dev/null | tr ',' '\n')
    fi

    local user_uid expected_canon="$expected_auth_keys"
    user_uid=$(id -u "$username")
    if command -v realpath >/dev/null 2>&1; then
        expected_canon=$(realpath "$expected_auth_keys" 2>/dev/null || printf '%s' "$expected_auth_keys")
    fi

    local spec sshd_dump pubkey_auth auth_files_line
    for spec in "${conn_specs[@]}"; do
        if ! sshd_dump=$("$sshd_bin" -T -C "$spec" 2>/dev/null); then
            print_error "Failed to query effective sshd configuration via '$sshd_bin -T -C $spec'."
            return 1
        fi

        pubkey_auth=$(awk 'tolower($1) == "pubkeyauthentication" { print tolower($2); exit }' <<< "$sshd_dump")
        if [[ "$pubkey_auth" != "yes" ]]; then
            print_error "Effective sshd configuration has 'PubkeyAuthentication ${pubkey_auth:-unknown}' for '$spec' (check /etc/ssh/sshd_config.d/ or Match blocks)."
            return 1
        fi

        auth_files_line=$(awk 'tolower($1) == "authorizedkeysfile" { $1=""; sub(/^[[:space:]]+/, ""); print; exit }' <<< "$sshd_dump")
        if [[ -z "$auth_files_line" ]]; then
            print_error "Effective sshd configuration returned an empty AuthorizedKeysFile setting for '$spec'."
            return 1
        fi

        local -a tokens=()
        local tok expanded expanded_canon matched=false
        read -ra tokens <<< "$auth_files_line"
        for tok in "${tokens[@]}"; do
            expanded=$(expand_sshd_auth_keys_token "$tok" "$username" "$user_home" "$user_uid" || true)
            [[ -z "$expanded" ]] && continue
            expanded_canon="$expanded"
            if command -v realpath >/dev/null 2>&1; then
                expanded_canon=$(realpath "$expanded" 2>/dev/null || printf '%s' "$expanded")
            fi
            if [[ "$expanded" == "$expected_auth_keys" || "$expanded_canon" == "$expected_canon" ]]; then
                matched=true
                break
            fi
        done

        if [[ "$matched" == false ]]; then
            print_error "Effective sshd AuthorizedKeysFile ('$auth_files_line') for '$spec' does not include '$expected_auth_keys'."
            print_info "An earlier /etc/ssh/sshd_config.d/*.conf file or Match block may be overriding AuthorizedKeysFile."
            return 1
        fi
    done

    return 0
}

validate_quiet_mode_config() {
    [[ $VERBOSE == true ]] && return 0

    if [[ -z "${DU_USERNAME:-}" ]] || ! validate_username "${DU_USERNAME}"; then
        print_error "Quiet mode requires a valid non-root DU_USERNAME (set via --config <file> or environment)."
        exit 1
    fi

    local existing_home=""
    local has_valid_existing_key=false
    if id "$DU_USERNAME" &>/dev/null; then
        local use_existing_rc=0
        env_bool_status "DU_USE_EXISTING_USER" || use_existing_rc=$?
        if [[ $use_existing_rc -eq 1 ]]; then
            print_error "Quiet mode aborted: User '$DU_USERNAME' already exists and DU_USE_EXISTING_USER is false."
            exit 1
        fi
        if ! user_has_valid_login_shell "$DU_USERNAME"; then
            local bad_shell
            bad_shell=$(getent passwd "$DU_USERNAME" 2>/dev/null | cut -d: -f7 || true)
            print_error "Quiet mode aborted: Existing user '$DU_USERNAME' has a non-login shell ('${bad_shell:-unknown}'). Choose a login-capable admin account."
            exit 1
        fi
        existing_home=$(getent passwd "$DU_USERNAME" | cut -d: -f6)
        if [[ -n "$existing_home" ]] && has_valid_authorized_keys_file "$existing_home/.ssh/authorized_keys"; then
            has_valid_existing_key=true
        fi
    fi

    if [[ -n "${DU_SSH_PUBLIC_KEY:-}" ]]; then
        local raw_keys="${DU_SSH_PUBLIC_KEY//|/$'\n'}"
        local key_line valid_count=0
        while IFS= read -r key_line || [[ -n "$key_line" ]]; do
            key_line="${key_line#"${key_line%%[![:space:]]*}"}"
            key_line="${key_line%"${key_line##*[![:space:]]}"}"
            [[ -z "$key_line" ]] && continue
            if ! validate_ssh_key "$key_line"; then
                print_error "Invalid DU_SSH_PUBLIC_KEY entry detected. Replace any placeholder with a real SSH public key."
                exit 1
            fi
            (( valid_count += 1 ))
        done <<< "$raw_keys"
        if (( valid_count == 0 )) && [[ "$has_valid_existing_key" == false ]]; then
            print_error "Quiet mode requires at least one valid SSH public key in DU_SSH_PUBLIC_KEY."
            exit 1
        fi
    elif [[ "$has_valid_existing_key" == false ]]; then
        print_error "Quiet mode requires DU_SSH_PUBLIC_KEY (unless existing user '$DU_USERNAME' already has valid authorized_keys) to prevent SSH lockout."
        exit 1
    fi

    if [[ -n "${DU_HOSTNAME:-}" ]] && ! validate_hostname "${DU_HOSTNAME}"; then
        print_error "Invalid DU_HOSTNAME '${DU_HOSTNAME}'."
        exit 1
    fi

    if [[ -n "${DU_TIMEZONE:-}" ]] && ! validate_timezone "${DU_TIMEZONE}"; then
        print_error "Invalid DU_TIMEZONE '${DU_TIMEZONE}'."
        exit 1
    fi

    if [[ -n "${DU_SSH_PORT:-}" ]]; then
        if [[ ! "${DU_SSH_PORT}" =~ ^[0-9]+$ || "${DU_SSH_PORT}" -lt 1024 || "${DU_SSH_PORT}" -gt 65535 ]]; then
            local detected_port
            detected_port=$(ss -tlpn 2>/dev/null | grep -E 'sshd|ssh\.socket' | awk '{print $4}' | grep -oP ':\K\d+' | grep -vE '^60[1-9][0-9]$' | head -n 1 || true)
            if [[ -z "$detected_port" || "${DU_SSH_PORT}" != "$detected_port" ]]; then
                print_error "Invalid DU_SSH_PORT '${DU_SSH_PORT}'. Must be 1024-65535 (or current active SSH port)."
                exit 1
            fi
        fi
    fi

    log "Quiet mode pre-flight configuration validated for user '${DU_USERNAME}'."
}

validate_timezone() {
    local tz="$1"
    [[ -f "/usr/share/zoneinfo/$tz" ]]
}

validate_ufw_port() {
    local port="$1"
    # Matches port (e.g., 8080) or port/protocol (e.g., 8080/tcp, 123/udp)
    [[ "$port" =~ ^[0-9]+(/tcp|/udp)?$ ]]
}

is_pkg_installed() {
    local pkg="$1"
    [[ -n "$pkg" ]] || return 1
    dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "ok installed"
}

validate_ip_or_cidr() {
    local input="$1"
    # IPv4 address (simple check)
    if [[ "$input" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        local -a octets
        IFS='.' read -ra octets <<< "$input"
        for octet in "${octets[@]}"; do
            if [[ "$octet" -gt 255 ]]; then
                return 1
            fi
        done
        return 0
    fi
    # IPv4 CIDR (e.g., 10.0.0.0/8)
    if [[ "$input" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$ ]]; then
        local ip="${input%/*}"
        local cidr="${input##*/}"
        local -a octets
        IFS='.' read -ra octets <<< "$ip"
        for octet in "${octets[@]}"; do
            if [[ "$octet" -gt 255 ]]; then
                return 1
            fi
        done
        if [[ "$cidr" -ge 0 && "$cidr" -le 32 ]]; then
            return 0
        fi
        return 1
    fi
    # IPv6 address (basic check)
    if [[ "$input" =~ ^[0-9a-fA-F:]+$ && "$input" == *":"* && "$input" != *"/"* ]]; then
        return 0
    fi
    # IPv6 CIDR (permissive check, allows compressed ::)
    if [[ "$input" =~ ^[0-9a-fA-F:]+/[0-9]{1,3}$ && "$input" == *":"* ]]; then
        local cidr="${input##*/}"
        if [[ "$cidr" -ge 0 && "$cidr" -le 128 ]]; then
            return 0
        fi
        return 1
    fi
    return 1
}

detect_public_ip() {
    local family="$1" # 4 or 6
    local default_val="$2"
    local cand="" url
    for url in "https://icanhazip.com" "https://ifconfig.me" "https://ip.me" "https://ip.wiredalter.com"; do
        cand=$(curl "-$family" -sf --connect-timeout 3 --max-time 5 "$url" 2>/dev/null | tr -d '[:space:]' || true)
        if [[ -n "$cand" ]] && validate_ip_or_cidr "$cand" && [[ "$cand" != *"/"* ]]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    printf '%s\n' "$default_val"
}

# Convert size (e.g., 2G) to MB for validation/dd
convert_to_mb() {
    local input="${1:-}"
    local size="${input^^}"
    size="${size// /}"
    local num="${size%[MG]}"
    local unit="${size: -1}"
    if ! [[ "$num" =~ ^[0-9]+$ ]]; then
        print_error "Invalid swap size format: '$input'. Expected format: 2G, 512M." >&2
        return 1
    fi
    case "$unit" in
        G) echo "$((num * 1024))" ;;
        M) echo "$num" ;;
        *)
           print_error "Unknown or missing unit in swap size: '$input'. Use 'M' or 'G'." >&2
           return 1
           ;;
    esac
}

# --- script update check ---
run_update_check() {
    print_section "Checking for Script Updates"
    local latest_version

    # Fetch the latest script from GitHub and parse the version number from it.
    if ! latest_version=$(curl -sL "$SCRIPT_URL" | grep '^CURRENT_VERSION=' | head -n 1 | awk -F'"' '{print $2}'); then
        print_warning "Could not check for updates. Please check your internet connection."
        log "Update check failed: Could not fetch script from $SCRIPT_URL"
        return
    fi

    if [[ -z "$latest_version" ]]; then
        print_warning "Failed to find the version number in the remote script."
        log "Update check failed: Could not parse version string from remote script."
        return
    fi

    local lower_version
    lower_version=$(printf '%s\n' "$CURRENT_VERSION" "$latest_version" | sort -V | head -n 1)

    if [[ "$lower_version" == "$CURRENT_VERSION" && "$CURRENT_VERSION" != "$latest_version" ]]; then
        print_success "A new version ($latest_version) is available!"

        if ! confirm "Would you like to update to version $latest_version now?"; then
            return
        fi

        local temp_dir
        if ! temp_dir=$(mktemp -d "${RUN_TMP_DIR:-/tmp}/du_update.XXXXXX"); then
            print_error "Failed to create temporary directory. Update aborted."
            exit 1
        fi

        local temp_script="$temp_dir/du_setup.sh"
        local temp_checksum="$temp_dir/checksum.sha256"

        print_info "Downloading new script version..."
        if ! curl -sL "$SCRIPT_URL" -o "$temp_script"; then
            print_error "Failed to download the new script. Update aborted."
            exit 1
        fi

        print_info "Downloading checksum..."
        if ! curl -sL "$CHECKSUM_URL" -o "$temp_checksum"; then
            print_error "Failed to download the checksum file. Update aborted."
            exit 1
        fi

        print_info "Verifying checksum..."
        if ! (cd "$temp_dir" && sha256sum -c "checksum.sha256" --quiet); then
            print_error "Checksum verification failed! The downloaded file may be corrupt. Update aborted."
            exit 1
        fi
        print_success "Checksum verified successfully."

        print_info "Checking script syntax..."
        if ! bash -n "$temp_script"; then
            print_error "Downloaded file has a syntax error. Update aborted to prevent issues."
            exit 1
        fi
        print_success "Syntax check passed."

        if ! mv "$temp_script" "$0"; then
            print_error "Failed to replace the old script file. You may need to run 'mv' manually."
            exit 1
        fi
        chmod +x "$0"

        rm -rf -- "$temp_dir"

        print_success "Update successful. Please run the script again to use the new version."
        exit 0
    else
        print_info "You are running the latest version ($CURRENT_VERSION)."
        log "No new version found. Current: $CURRENT_VERSION, Latest: $latest_version"
    fi
}

# --- CORE FUNCTIONS ---

check_dependencies() {
    print_section "Checking Dependencies"
    local missing_deps=()
    command -v curl >/dev/null || missing_deps+=("curl")
    is_pkg_installed ca-certificates || missing_deps+=("ca-certificates")
    command -v sudo >/dev/null || missing_deps+=("sudo")
    command -v gpg >/dev/null || missing_deps+=("gpg")
    if ! command -v usermod >/dev/null || ! command -v chpasswd >/dev/null || \
       ! command -v groupadd >/dev/null || ! command -v userdel >/dev/null; then
        missing_deps+=("passwd")
    fi
    command -v adduser >/dev/null || missing_deps+=("adduser")
    if ! command -v ip >/dev/null || ! command -v ss >/dev/null; then
        missing_deps+=("iproute2")
    fi
    if ! command -v ps >/dev/null || ! command -v pgrep >/dev/null || \
       ! command -v pkill >/dev/null || ! command -v sysctl >/dev/null || \
       ! command -v free >/dev/null; then
        missing_deps+=("procps")
    fi

    if [[ ${#missing_deps[@]} -gt 0 ]]; then
        print_info "Installing missing dependencies: ${missing_deps[*]}"
        if ! apt-get update -qq || ! apt-get install -y -qq "${missing_deps[@]}"; then
            print_error "Failed to install dependencies: ${missing_deps[*]}"
            exit 1
        fi
        hash -r
        print_success "Dependencies installed."
    else
        print_success "All essential dependencies are installed."
    fi
    log "Dependency check completed."
}

check_system() {
    print_section "System Compatibility Check"

    if [[ $(id -u) -ne 0 ]]; then
        print_error "This script must be run as root (e.g., sudo ./du_setup.sh)."
        exit 1
    fi
    print_success "Running with root privileges."

    if [[ -f /proc/1/cgroup ]] && grep -qE '(docker|lxc|kubepod)' /proc/1/cgroup; then
        IS_CONTAINER=true
        print_warning "Container environment detected. Some features (like swap) will be skipped."
    fi

    if [[ -f /etc/os-release ]]; then
        # shellcheck source=/dev/null
        source /etc/os-release
        ID=${ID:-unknown} # Populate global ID variable
        OS_PRETTY_NAME="${PRETTY_NAME:-Unknown}"
	if [[ $ID == "debian" && $VERSION_ID =~ ^(12|13)$ ]] || \
           [[ $ID == "ubuntu" && $VERSION_ID =~ ^(20.04|22.04|24.04|24.10|25.04|25.10|26.04|26.10)$ ]]; then
            print_success "Compatible OS detected: $PRETTY_NAME"
        else
            print_warning "Script not tested on $PRETTY_NAME. This is for Debian 12/13 or Ubuntu 20.04-26.10."
            if ! confirm "Continue anyway?"; then exit 1; fi
        fi
    else
        print_error "This does not appear to be a Debian or Ubuntu system."
        exit 1
    fi

    # Preliminary SSH service check
    if ! dpkg -l openssh-server | grep -q ^ii; then
        print_warning "openssh-server not installed. It will be installed in the next step."
    else
        if systemctl is-enabled ssh.service >/dev/null 2>&1 || systemctl is-active ssh.service >/dev/null 2>&1; then
            print_info "Preliminary check: ssh.service detected."
        elif systemctl is-enabled sshd.service >/dev/null 2>&1 || systemctl is-active sshd.service >/dev/null 2>&1; then
            print_info "Preliminary check: sshd.service detected."
        elif pgrep -q sshd; then
            print_warning "Preliminary check: SSH daemon running but no standard service detected."
        else
            print_warning "No SSH service or daemon detected. Ensure SSH is working after package installation."
        fi
    fi

    if curl -s --head https://deb.debian.org >/dev/null || \
       curl -s --head https://archive.ubuntu.com >/dev/null || \
       { command -v wget >/dev/null 2>&1 && wget -q --spider https://deb.debian.org; } || \
       { command -v wget >/dev/null 2>&1 && wget -q --spider https://archive.ubuntu.com; }; then
        print_success "Internet connectivity confirmed."
    else
        print_error "No internet connectivity. Please check your network."
        exit 1
    fi

    if [[ ! -w /var/log ]]; then
        print_error "Failed to write to /var/log. Cannot create log file."
        exit 1
    fi

    # Check /etc/shadow permissions
    if [[ ! -w /etc/shadow ]]; then
        print_error "/etc/shadow is not writable. Check permissions (should be 640, root:shadow)."
        exit 1
    fi
    local SHADOW_PERMS
    SHADOW_PERMS=$(stat -c %a /etc/shadow)
    if [[ "$SHADOW_PERMS" != "640" ]]; then
        print_info "Fixing /etc/shadow permissions to 640..."
        chmod 640 /etc/shadow
        chown root:shadow /etc/shadow
        log "Fixed /etc/shadow permissions to 640."
    fi

    log "System compatibility check completed."
}

collect_config() {
    print_section "Configuration Setup"
    # --- Input Collection ---
    if [[ -n "${DU_USERNAME:-}" ]] && validate_username "${DU_USERNAME}"; then
        USERNAME="${DU_USERNAME}"
        if id "$USERNAME" &>/dev/null; then
            if ! user_has_valid_login_shell "$USERNAME"; then
                print_error "Existing user '$USERNAME' has a non-login shell and cannot be used for SSH administration."
                if [[ $VERBOSE == false ]]; then
                    exit 1
                fi
                USERNAME=""
            else
                print_warning "User '$USERNAME' already exists."
                if confirm_with_env "DU_USE_EXISTING_USER" "Use this existing user?" "y"; then
                    USER_EXISTS=true
                elif [[ $VERBOSE == false ]]; then
                    print_error "User '$USERNAME' already exists and DU_USE_EXISTING_USER is false."
                    exit 1
                fi
            fi
        else
            USER_EXISTS=false
        fi
    fi

    if [[ -z "$USERNAME" ]] || { id "$USERNAME" &>/dev/null && [[ "$USER_EXISTS" == false ]]; }; then
        while true; do
            read -rp "$(printf '%s' "${CYAN}Enter username for new admin user: ${NC}")" USERNAME
            if validate_username "$USERNAME"; then
                if id "$USERNAME" &>/dev/null; then
                    if ! user_has_valid_login_shell "$USERNAME"; then
                        print_error "User '$USERNAME' has a non-login shell (e.g., nologin/false). Choose or create a login-capable user."
                        continue
                    fi
                    print_warning "User '$USERNAME' already exists."
                    if confirm "Use this existing user?"; then USER_EXISTS=true; break; fi
                else
                    USER_EXISTS=false; break
                fi
            else
                if [[ "$USERNAME" == "root" ]] || [[ "$(id -u "$USERNAME" 2>/dev/null || true)" == "0" ]]; then
                    print_error "Cannot use 'root' (or any UID 0 account) as the admin user because root SSH login will be disabled."
                else
                    print_error "Invalid username. Use lowercase letters, numbers, hyphens, underscores (max 32 chars)."
                fi
            fi
        done
    fi

    if [[ -n "${DU_HOSTNAME:-}" ]] && validate_hostname "${DU_HOSTNAME}"; then
        SERVER_NAME="${DU_HOSTNAME}"
    elif [[ $VERBOSE == false ]]; then
        SERVER_NAME="$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo "server")"
        if ! validate_hostname "$SERVER_NAME"; then
            SERVER_NAME="server"
        fi
    else
        while true; do
            read -rp "$(printf '%s' "${CYAN}Enter server hostname: ${NC}")" SERVER_NAME
            if validate_hostname "$SERVER_NAME"; then break; else print_error "Invalid hostname."; fi
        done
    fi

    if [[ -n "${DU_PRETTY_HOSTNAME:-}" ]]; then
        PRETTY_NAME="${DU_PRETTY_HOSTNAME}"
    elif [[ $VERBOSE == false ]]; then
        PRETTY_NAME="$SERVER_NAME"
    else
        read -rp "$(printf '%s' "${CYAN}Enter a 'pretty' hostname (optional): ${NC}")" PRETTY_NAME
        PRETTY_NAME="${PRETTY_NAME:-$SERVER_NAME}"
    fi

    # --- SSH Port Detection ---
    PREVIOUS_SSH_PORT=$(ss -tlpn | grep -E 'sshd|ssh\.socket' | awk '{print $4}' | grep -oP ':\K\d+' | grep -vE '^60[1-9][0-9]$' | head -n 1 || true)
    local PROMPT_DEFAULT_PORT=${PREVIOUS_SSH_PORT:-2222}
    if [[ -n "${DU_SSH_PORT:-}" ]]; then
        if validate_port "${DU_SSH_PORT}"; then
            SSH_PORT="${DU_SSH_PORT}"
        elif [[ $VERBOSE == false ]]; then
            print_error "Configured DU_SSH_PORT '${DU_SSH_PORT}' failed validation or is already in use."
            exit 1
        fi
    elif [[ $VERBOSE == false ]]; then
        if validate_port "$PROMPT_DEFAULT_PORT"; then
            SSH_PORT="$PROMPT_DEFAULT_PORT"
        else
            print_error "Default SSH port '$PROMPT_DEFAULT_PORT' is invalid or in use. Specify DU_SSH_PORT."
            exit 1
        fi
    fi

    if [[ -z "$SSH_PORT" ]]; then
        while true; do
            read -rp "$(printf '%s' "${CYAN}Enter custom SSH port (1024-65535) [$PROMPT_DEFAULT_PORT]: ${NC}")" SSH_PORT
            SSH_PORT=${SSH_PORT:-$PROMPT_DEFAULT_PORT}
            if validate_port "$SSH_PORT"; then
                break
            fi
        done
    fi
    # --- IP Detection ---
    print_info "Detecting network configuration..."
    # 1. Get Local LAN IPv4 and Public IPv4 with explicit route check
    if ip -4 route get 8.8.8.8 >/dev/null 2>&1; then
        LOCAL_IP_V4=$(ip -4 route get 8.8.8.8 | head -1 | awk -F'src ' '{print $2}' | awk '{print $1}')
        SERVER_IP_V4=$(detect_public_ip 4 "Unknown")
    else
        LOCAL_IP_V4=""
        SERVER_IP_V4="Not available"
    fi

    # 2. Get Public IPv6 with explicit route check
    if ip -6 route get 2001:4860:4860::8888 >/dev/null 2>&1; then
        SERVER_IP_V6=$(detect_public_ip 6 "Not available")
    else
        SERVER_IP_V6="Not available"
    fi

    # --- Display Summary ---
    printf '\n%s\n' "${YELLOW}Configuration Summary:${NC}"
    printf "  %-22s %s\n" "Username:" "$USERNAME"
    printf "  %-22s %s\n" "Hostname:" "$SERVER_NAME"
    if [[ -n "$PREVIOUS_SSH_PORT" && "$SSH_PORT" != "$PREVIOUS_SSH_PORT" ]]; then
        printf "  %-22s %s (change from current: %s)\n" "SSH Port:" "$SSH_PORT" "$PREVIOUS_SSH_PORT"
    else
        printf "  %-22s %s\n" "SSH Port:" "$SSH_PORT"
    fi
    # --- IP Display Logic ---
    if [[ "$SERVER_IP_V4" != "Unknown" ]]; then
        if [[ "$SERVER_IP_V4" == "$LOCAL_IP_V4" ]]; then
            # 1: Direct Public IP
            printf "  %-22s %s (Direct)\n" "Server IPv4:" "$SERVER_IP_V4"
        else
            # 2: NAT
            printf "  %-22s %s (Internet)\n" "Public IPv4:" "$SERVER_IP_V4"
            if [[ -n "$LOCAL_IP_V4" ]]; then
                printf "  %-22s %s (Internal)\n" "Local IPv4:" "$LOCAL_IP_V4"
            fi
        fi
    else
        # Fallback if public check failed
        if [[ -n "$LOCAL_IP_V4" ]]; then
            printf "  %-22s %s (Local)\n" "Server IPv4:" "$LOCAL_IP_V4"
        fi
    fi
    if [[ "$SERVER_IP_V6" != "Not available" ]]; then
        printf "  %-22s %s\n" "Public IPv6:" "$SERVER_IP_V6"
    fi
    if ! confirm $'\nContinue with this configuration?' "y"; then print_info "Exiting."; exit 0; fi
    log "Configuration collected: USER=$USERNAME, HOST=$SERVER_NAME, PORT=$SSH_PORT, IPV4=$SERVER_IP_V4, IPV6=$SERVER_IP_V6, LOCAL=$LOCAL_IP_V4"
}

install_packages() {
    print_section "Package Installation"
    print_info "Updating package lists and upgrading system..."
    print_info "This may take a moment. Please wait..."
    if ! apt-get update -qq || ! DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -qq; then
        print_error "Failed to update or upgrade system packages."
        exit 1
    fi
    print_info "Installing essential packages..."
    local -a candidate_packages=(
        ufw unattended-upgrades chrony rsync wget
        vim htop iotop nethogs netcat-openbsd ncdu
        tree rsyslog cron jq gawk coreutils perl git
        apt-listchanges ca-certificates gnupg logrotate make
        ssh openssh-client openssh-server
    )
    local -a missing_pkgs=()
    local pkg
    for pkg in "${candidate_packages[@]}"; do
        if ! is_pkg_installed "$pkg"; then
            missing_pkgs+=("$pkg")
        fi
    done

    if [[ ${#missing_pkgs[@]} -gt 0 ]]; then
        if ! apt-get install -y -qq "${missing_pkgs[@]}"; then
            print_error "Failed to install one or more essential packages: ${missing_pkgs[*]}"
            exit 1
        fi
        hash -r
        print_success "Installed essential packages: ${missing_pkgs[*]}"
    else
        print_success "All essential packages are already installed."
    fi
    log "Package installation completed."
}

setup_ssh_keys() {
    local USER_HOME="$1"
    local SSH_DIR="$USER_HOME/.ssh"

    if ! prepare_user_ssh_dir "$USERNAME" "$USER_HOME"; then
        exit 1
    fi

    if [[ -n "${DU_SSH_PUBLIC_KEY:-}" ]]; then
        local raw_keys="${DU_SSH_PUBLIC_KEY//|/$'\n'}"
        local key_line added_count=0 valid_keys_buf=""
        while IFS= read -r key_line || [[ -n "$key_line" ]]; do
            key_line="${key_line#"${key_line%%[![:space:]]*}"}"
            key_line="${key_line%"${key_line##*[![:space:]]}"}"
            [[ -z "$key_line" ]] && continue
            if validate_ssh_key "$key_line" "true"; then
                if [[ -z "$valid_keys_buf" ]]; then
                    valid_keys_buf="$key_line"
                else
                    valid_keys_buf+=$'\n'"$key_line"
                fi
                (( added_count += 1 ))
            else
                print_error "Invalid SSH key in DU_SSH_PUBLIC_KEY."
                if [[ $VERBOSE == false ]]; then
                    exit 1
                fi
            fi
        done <<< "$raw_keys"
        if (( added_count > 0 )); then
            if ! append_and_dedup_authorized_keys "$USERNAME" "$USER_HOME" "$valid_keys_buf"; then
                exit 1
            fi
            print_success "Added $added_count SSH public key(s) from DU_SSH_PUBLIC_KEY."
            log "Added $added_count SSH public key(s) from DU_SSH_PUBLIC_KEY for '$USERNAME'."
            LOCAL_KEY_ADDED=true
            return 0
        fi
    fi

    if [[ $VERBOSE == false ]]; then
        print_error "No SSH public key configured for '$USERNAME' in --quiet mode. Set DU_SSH_PUBLIC_KEY."
        exit 1
    fi

    if confirm "Add SSH public key(s) from your local machine now?"; then
        while true; do
            local SSH_PUBLIC_KEY
            read -rp "$(printf '%s' "${CYAN}Paste your full SSH public key: ${NC}")" SSH_PUBLIC_KEY

            if validate_ssh_key "$SSH_PUBLIC_KEY" "true"; then
                if ! append_and_dedup_authorized_keys "$USERNAME" "$USER_HOME" "$SSH_PUBLIC_KEY"; then
                    exit 1
                fi
                print_success "SSH public key added."
                log "Added SSH public key for '$USERNAME'."
                LOCAL_KEY_ADDED=true
            else
                print_error "Invalid SSH key format. Provide a valid 'ssh-ed25519', 'ecdsa-*', or 'ssh-rsa' public key."
            fi

            if ! confirm "Do you have another SSH public key to add?" "n"; then
                print_info "Finished adding SSH keys."
                break
            fi
        done
    else
        print_info "No local SSH key provided. Generating a new key pair for '$USERNAME'."
        log "User opted not to provide a local SSH key. Generating a new one."

        if ! command -v ssh-keygen >/dev/null 2>&1; then
            print_error "ssh-keygen not found. Please install openssh-client."
            exit 1
        fi
        if [[ ! -w "${RUN_TMP_DIR:-/tmp}" ]]; then
            print_error "Cannot write to temporary directory. Unable to create temporary key file."
            exit 1
        fi

        # Generate user key pair for login
        if ! sudo -u "$USERNAME" ssh-keygen -t ed25519 -f "$SSH_DIR/id_ed25519_user" -N "" -q; then
            print_error "Failed to generate user SSH key for '$USERNAME'."
            exit 1
        fi
        local generated_pubkey
        generated_pubkey=$(sudo -u "$USERNAME" cat "$SSH_DIR/id_ed25519_user.pub")
        if ! append_and_dedup_authorized_keys "$USERNAME" "$USER_HOME" "$generated_pubkey"; then
            exit 1
        fi
        print_success "SSH key generated and added to authorized_keys."
        log "Generated and added user SSH key for '$USERNAME'."

        if ! sudo -u "$USERNAME" ssh-keygen -t ed25519 -f "$SSH_DIR/id_ed25519_server" -N "" -q; then
            print_error "Failed to generate server SSH key for '$USERNAME'."
            exit 1
        fi
        print_success "Server SSH key generated (not shared)."
        log "Generated server SSH key for '$USERNAME'."

        local TEMP_KEY_FILE
        TEMP_KEY_FILE=$(mktemp "${RUN_TMP_DIR:-/tmp}/${USERNAME}_ssh_key.XXXXXX")
        chmod 600 "$TEMP_KEY_FILE"
        chown root:root "$TEMP_KEY_FILE"
        sudo -u "$USERNAME" cat "$SSH_DIR/id_ed25519_user" | tee "$TEMP_KEY_FILE" > /dev/null

        printf '\n'
        printf '%s\n' "${YELLOW}⚠ SECURITY WARNING: The SSH key pair below is your only chance to access '$USERNAME' via SSH.${NC}"
        printf '%s\n' "${YELLOW}⚠ Anyone with the private key can access your server. Secure it immediately.${NC}"
        printf '\n'
        printf '%s\n' "${PURPLE}ℹ ACTION REQUIRED: Save the keys to your local machine:${NC}"
        printf '%s\n' "${CYAN}1. Save the PRIVATE key to ~/.ssh/${USERNAME}_key:${NC}"
        printf '%s\n' "${RED} vvvv PRIVATE KEY BELOW THIS LINE vvvv  ${NC}"
        cat "$TEMP_KEY_FILE"
        printf '%s\n' "${RED} ^^^^ PRIVATE KEY ABOVE THIS LINE ^^^^^ ${NC}"
        printf '\n'
        printf '%s\n' "${CYAN}2. Save the PUBLIC key to verify or use elsewhere:${NC}"
        printf '====SSH PUBLIC KEY BELOW THIS LINE====\n'
        printf '%s\n' "$generated_pubkey"
        printf '====SSH PUBLIC KEY END====\n'
        printf '\n'
        printf '%s\n' "${CYAN}3. On your local machine, set permissions for the private key:${NC}"
        printf '%s\n' "${CYAN}   chmod 600 ~/.ssh/${USERNAME}_key${NC}"
        printf '%s\n' "${CYAN}4. Connect to the server using:${NC}"
        if [[ "$SERVER_IP_V4" != "unknown" && "$SERVER_IP_V4" != "Unknown" ]]; then
            printf '%s\n' "${CYAN}   ssh -i ~/.ssh/${USERNAME}_key -p $SSH_PORT $USERNAME@$SERVER_IP_V4${NC}"
        fi
        if [[ "$SERVER_IP_V6" != "not available" && "$SERVER_IP_V6" != "Not available" ]]; then
            printf '%s\n' "${CYAN}   ssh -i ~/.ssh/${USERNAME}_key -p $SSH_PORT $USERNAME@$SERVER_IP_V6${NC}"
        fi
        printf '\n'
        printf '%s\n' "${PURPLE}ℹ The private key file ($TEMP_KEY_FILE) will be deleted after this step.${NC}"
        read -rp "$(printf '%s' "${CYAN}Press Enter after you have saved the keys securely...${NC}")"
        rm -f "$TEMP_KEY_FILE" 2>/dev/null
        print_info "Temporary key file deleted."
        LOCAL_KEY_ADDED=true
    fi
}

save_initial_sudo_password() {
    local user_home="$1"
    local username="$2"
    local rand_pass="$3"
    local notice_script="${DU_PASS_NOTICE_PATH:-/etc/profile.d/du-setup-pass-notice.sh}"

    if [[ -z "$user_home" || ! -d "$user_home" || -L "$user_home" ]]; then
        print_error "Refusing to save initial sudo password: '$user_home' is missing or a symlink."
        return 1
    fi

    local pass_file="${user_home}/.du_initial_sudo_password"
    if [[ -L "$pass_file" ]]; then
        print_error "Refusing to overwrite symlink at '$pass_file'."
        return 1
    fi

    local file_content
    file_content=$(cat <<EOF
# ==============================================================================
# du_setup.sh — Initial Auto-Generated Sudo Password for '${username}'
# ==============================================================================
# Save this password to your password manager (or change it with 'passwd'),
# then delete this file immediately:
#   shred -u ~/.du_initial_sudo_password
# ==============================================================================
${rand_pass}
EOF
)

    if [[ $(id -u) -eq 0 ]] && id "$username" >/dev/null 2>&1; then
        if ! sudo -u "$username" rm -f -- "$pass_file" || \
           ! printf '%s\n' "$file_content" | sudo -u "$username" sh -c 'umask 077 && cat > "$1" && chmod 600 "$1"' _ "$pass_file"; then
            print_error "Failed to write initial sudo password file '$pass_file' as '$username'."
            return 1
        fi
    else
        rm -f -- "$pass_file"
        (
            umask 077
            printf '%s\n' "$file_content" > "$pass_file"
        )
        chmod 600 "$pass_file"
        local user_primary_group
        user_primary_group=$(id -gn "$username" 2>/dev/null || printf '%s' "$username")
        chown -h "${username}:${user_primary_group}" "$pass_file" 2>/dev/null || true
    fi

    if [[ ! -f "$pass_file" || -L "$pass_file" ]]; then
        print_error "Verification failed for initial sudo password file '$pass_file'."
        return 1
    fi
    GENERATED_SUDO_PASS_FILE="$pass_file"

    if [[ -d "$(dirname "$notice_script")" && ! -L "$notice_script" ]]; then
        cat <<'EOF' > "$notice_script"
# Managed by du_setup.sh — self-clearing initial sudo password reminder
if [ -n "${HOME:-}" ] && [ -f "$HOME/.du_initial_sudo_password" ]; then
    case "$-" in
        *i*)
            printf '\n\033[1;33m[du_setup] NOTICE:\033[0m Initial sudo password is saved in \033[1m~/.du_initial_sudo_password\033[0m — save it (or change with \033[1mpasswd\033[0m), then delete it: \033[0;36mshred -u ~/.du_initial_sudo_password\033[0m\n\n'
            ;;
    esac
fi
EOF
        chmod 644 "$notice_script"
    fi
}

user_has_usable_password() {
    local target_user="$1"
    local shadow_entry="" shadow_field=""

    if [[ -n "${DU_SHADOW_FILE:-}" ]]; then
        [[ -r "${DU_SHADOW_FILE}" ]] || return 1
        shadow_entry=$(awk -F: -v u="$target_user" '$1 == u { print; exit }' "$DU_SHADOW_FILE")
        [[ -n "$shadow_entry" ]] || return 1
        shadow_field=$(printf '%s\n' "$shadow_entry" | cut -d: -f2)
        [[ -n "$shadow_field" && "$shadow_field" != "!"* && "$shadow_field" != "*"* ]]
        return $?
    fi

    shadow_entry=$(getent shadow "$target_user" 2>/dev/null || true)
    if [[ -n "$shadow_entry" ]]; then
        shadow_field=$(printf '%s\n' "$shadow_entry" | cut -d: -f2)
        if [[ -n "$shadow_field" && "$shadow_field" != "!"* && "$shadow_field" != "*"* ]]; then
            return 0
        fi
        return 1
    fi

    local pw_status=""
    pw_status=$(passwd -S "$target_user" 2>/dev/null | awk '{print $2}' || true)
    [[ "$pw_status" == "P" ]]
}

apply_user_password() {
    local target_user="$1"
    local raw_pass="$2"
    if [[ -z "$target_user" || -z "$raw_pass" || "$raw_pass" == *$'\n'* || "$raw_pass" == *$'\r'* || "$target_user" == *:* ]]; then
        return 1
    fi
    printf '%s:%s\n' "$target_user" "$raw_pass" | chpasswd >/dev/null 2>&1
}

write_nopasswd_sudoers() {
    local target_user="$1"
    local sudoers_dir="${DU_SUDOERS_D_DIR:-/etc/sudoers.d}"
    local target_file="${sudoers_dir}/99-${target_user}-nopasswd"
    mkdir -p "$sudoers_dir"
    if [[ -L "$target_file" ]]; then
        print_error "Refusing to overwrite symlink at '$target_file'."
        return 1
    fi
    (
        umask 0337
        printf '%s ALL=(ALL:ALL) NOPASSWD: ALL\n' "$target_user" > "$target_file"
    )
    chmod 0440 "$target_file"
}

find_external_nopasswd_sudoers_files() {
    local target_user="$1"
    local sudoers_dir="${DU_SUDOERS_D_DIR:-/etc/sudoers.d}"
    local managed_file="${sudoers_dir}/99-${target_user}-nopasswd"
    [[ -n "$target_user" && -d "$sudoers_dir" ]] || return 0

    local user_groups=""
    user_groups=" $(id -nG "$target_user" 2>/dev/null || true) sudo "

    local f base line first_tok grp_name
    for f in "$sudoers_dir"/*; do
        [[ -f "$f" && -r "$f" ]] || continue
        [[ "$f" == "$managed_file" ]] && continue
        base=$(basename "$f")
        # sudoers includedir ignores README, backup (~), and filenames containing '.'
        [[ "$base" == "README" || "$base" == *.* || "$base" == *~ ]] && continue
        while IFS= read -r line || [[ -n "$line" ]]; do
            line="${line#"${line%%[![:space:]]*}"}"
            [[ -z "$line" || "$line" == \#* || "$line" == Defaults* ]] && continue
            if [[ "$line" == *NOPASSWD* ]]; then
                first_tok="${line%%[[:space:]]*}"
                if [[ "$first_tok" == "$target_user" || "$first_tok" == "ALL" ]]; then
                    printf '%s\n' "$f"
                    break
                elif [[ "$first_tok" == %* ]]; then
                    grp_name="${first_tok#%}"
                    if [[ -n "$grp_name" && "$user_groups" == *" ${grp_name} "* ]]; then
                        printf '%s\n' "$f"
                        break
                    fi
                fi
            fi
        done < "$f"
    done
}

setup_user() {
    print_section "User Management"
    local USER_HOME SSH_DIR AUTH_KEYS PASS1 PASS2

    if [[ -z "$USERNAME" ]]; then
        print_error "USERNAME variable is not set. Cannot proceed with user setup."
        exit 1
    fi

    if [[ $USER_EXISTS == false ]]; then
        print_info "Creating user '$USERNAME'..."
        # Check if group exists but user doesn't (common with 'admin' on Ubuntu)
        local -a ADDUSER_OPTS=("--disabled-password" "--gecos" "")
        if getent group "$USERNAME" >/dev/null 2>&1; then
            print_warning "Group '$USERNAME' already exists. Attaching new user to this existing group."
            ADDUSER_OPTS+=("--ingroup" "$USERNAME")
        fi
        if ! adduser "${ADDUSER_OPTS[@]}" "$USERNAME"; then
            print_error "Failed to create user '$USERNAME'."
            exit 1
        fi
        if ! id "$USERNAME" &>/dev/null; then
            print_error "User '$USERNAME' creation verification failed."
            exit 1
        fi

        USER_HOME=$(getent passwd "$USERNAME" | cut -d: -f6)
        if [[ -z "$USER_HOME" || ! -d "$USER_HOME" ]]; then
            print_error "Home directory for '$USERNAME' was not found (${USER_HOME:-empty})."
            exit 1
        fi
        chown "$USERNAME:$(id -gn "$USERNAME")" "$USER_HOME"
        chmod 700 "$USER_HOME"

        # Check if home directory is writable
        if [[ ! -w "$USER_HOME" ]]; then
            print_error "Home directory $USER_HOME is not writable. Check filesystem permissions."
            exit 1
        fi

        local password_configured=false
        if [[ -n "${DU_USER_PASSWORD:-}" ]]; then
            if apply_user_password "$USERNAME" "${DU_USER_PASSWORD}"; then
                SUDO_PASSWORD_STATUS="explicit"
                print_success "Password for '$USERNAME' set from DU_USER_PASSWORD."
                log "Password set for '$USERNAME' via DU_USER_PASSWORD."
                password_configured=true
            else
                print_error "Failed to apply DU_USER_PASSWORD via chpasswd (check system password policy or invalid characters)."
                if [[ $VERBOSE == false ]]; then
                    exit 1
                fi
            fi
        elif [[ $VERBOSE == false ]]; then
            local nopasswd_rc=0
            env_bool_status "DU_PASSWORDLESS_SUDO" || nopasswd_rc=$?
            if [[ $nopasswd_rc -eq 0 ]]; then
                write_nopasswd_sudoers "$USERNAME"
                SUDO_PASSWORD_STATUS="nopasswd"
                log "Passwordless sudo enabled for '$USERNAME' via DU_PASSWORDLESS_SUDO."
                password_configured=true
            elif confirm_with_env "DU_GENERATE_RANDOM_PASSWORD" "Generate a secure random sudo password for '$USERNAME'? (Recommended)" "y"; then
                local RAND_PASS
                RAND_PASS=$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 24 || true)
                if [[ ${#RAND_PASS} -eq 24 ]] && apply_user_password "$USERNAME" "$RAND_PASS" && save_initial_sudo_password "$USER_HOME" "$USERNAME" "$RAND_PASS"; then
                    SUDO_PASSWORD_STATUS="generated"
                    log "Generated random password for '$USERNAME' (saved to $GENERATED_SUDO_PASS_FILE, mode 0600, owned by $USERNAME:$(id -gn "$USERNAME" 2>/dev/null || printf '%s' "$USERNAME"))."
                    password_configured=true
                else
                    print_error "Failed to generate and set random password for '$USERNAME' in --quiet mode."
                    exit 1
                fi
            else
                SUDO_PASSWORD_STATUS="none"
                log "Password skipped in --quiet mode (no sudo password or passwordless sudo configured for '$USERNAME')."
                password_configured=true
            fi
        fi

        if [[ "$password_configured" == false ]]; then
            print_info "Set a sudo password for '$USERNAME' (SSH password login is always disabled — SSH uses keys only)."
            print_info "Required for 'sudo' admin tasks (recommended), or press Enter twice to auto-generate one or skip:"
            while true; do
                read -rsp "$(printf '%s' "${CYAN}New password: ${NC}")" PASS1
                printf '\n'
                read -rsp "$(printf '%s' "${CYAN}Retype new password: ${NC}")" PASS2
                printf '\n'
                if [[ -z "$PASS1" && -z "$PASS2" ]]; then
                    print_warning "No password entered for '$USERNAME'."
                    print_warning "Without a sudo password (or NOPASSWD), '$USERNAME' will NOT be able to run 'sudo' for administrative tasks."
                    if confirm_with_env "DU_GENERATE_RANDOM_PASSWORD" "Generate a secure random sudo password for '$USERNAME'? (Recommended)" "y"; then
                        local RAND_PASS
                        RAND_PASS=$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 24 || true)
                        if [[ ${#RAND_PASS} -eq 24 ]] && apply_user_password "$USERNAME" "$RAND_PASS" && save_initial_sudo_password "$USER_HOME" "$USERNAME" "$RAND_PASS"; then
                            SUDO_PASSWORD_STATUS="generated"
                            print_success "Generated random sudo password for '$USERNAME' (saved to $GENERATED_SUDO_PASS_FILE)."
                            printf '\n%s\n' "${YELLOW}⚠ SAVE THIS PASSWORD FOR SUDO ACCESS (also saved to $GENERATED_SUDO_PASS_FILE):${NC}"
                            printf '  %s\n\n' "${BOLD}$RAND_PASS${NC}"
                            log "Generated random password for '$USERNAME' (saved to $GENERATED_SUDO_PASS_FILE)."
                            break
                        else
                            print_error "Failed to set random password. Please try again."
                            continue
                        fi
                    elif confirm_with_env "DU_PASSWORDLESS_SUDO" "Enable passwordless sudo? (WARNING: Security Risk)" "n"; then
                        write_nopasswd_sudoers "$USERNAME"
                        SUDO_PASSWORD_STATUS="nopasswd"
                        print_warning "Passwordless sudo enabled for '$USERNAME'."
                        log "Passwordless sudo explicitly enabled for '$USERNAME'."
                        break
                    elif confirm "Would you like to manually type a password instead?" "y"; then
                        print_info "Returning to password prompt..."
                        continue
                    else
                        SUDO_PASSWORD_STATUS="none"
                        print_warning "Proceeding with NO password for '$USERNAME' ('sudo' will not work until a password or NOPASSWD rule is set)."
                        log "Password setting skipped for '$USERNAME'; sudo will require a password or NOPASSWD rule."
                        break
                    fi
                elif [[ "$PASS1" == "$PASS2" ]]; then
                    if apply_user_password "$USERNAME" "$PASS1"; then
                        SUDO_PASSWORD_STATUS="explicit"
                        print_success "Sudo password set for '$USERNAME' (SSH login remains key-only)."
                        break
                    else
                        print_error "Failed to set password. Possible causes:"
                        print_info "  • permissions issue or password policy restrictions."
                        print_info "  • VPS provider password requirements (min. 8-12 chars, complexity rules)"
                        printf '\n'
                        print_info "Try again or press Enter twice to auto-generate one or skip."
                        log "Failed to set password for '$USERNAME'."
                    fi
                else
                    print_error "Passwords do not match. Please try again."
                fi
            done
        fi

        setup_ssh_keys "$USER_HOME"

        print_success "User '$USERNAME' created."
        echo "$USERNAME" > /root/.du_setup_managed_user
        chmod 600 /root/.du_setup_managed_user
        log "Marked '$USERNAME' as script-managed user (excluded from provider cleanup)"
    else
        print_info "Using existing user: $USERNAME"
        if [[ ! -f /root/.du_setup_managed_user ]]; then
            echo "$USERNAME" > /root/.du_setup_managed_user
            chmod 600 /root/.du_setup_managed_user
            log "Marked existing user '$USERNAME' as script-managed"
        fi
        USER_HOME=$(getent passwd "$USERNAME" | cut -d: -f6)
        if [[ -z "$USER_HOME" || ! -d "$USER_HOME" ]]; then
            print_error "Home directory for existing user '$USERNAME' was not found (${USER_HOME:-empty})."
            exit 1
        fi
        SSH_DIR="$USER_HOME/.ssh"
        AUTH_KEYS="$SSH_DIR/authorized_keys"
        if [[ -n "${DU_SSH_PUBLIC_KEY:-}" ]]; then
            setup_ssh_keys "$USER_HOME"
        elif ! has_valid_authorized_keys_file "$AUTH_KEYS"; then
            print_warning "No valid SSH keys found in $AUTH_KEYS for existing user '$USERNAME'."
            print_info "You must add or generate a key now to prevent lockout."

            setup_ssh_keys "$USER_HOME"
        else
            LOCAL_KEY_ADDED=true
            print_success "Valid SSH keys found for existing user '$USERNAME'."
        fi
        if ! ensure_and_validate_ssh_strict_modes "$USERNAME" "$USER_HOME" "true"; then
            print_error "Existing user '$USERNAME' home/SSH directory permissions violate OpenSSH StrictModes. Aborting to prevent lockout."
            exit 1
        fi

        # Idempotent password & sudo policy for pre-existing accounts (e.g., Proxmox Cloud-Init / Cloud VPS)
        local existing_nopasswd_rc=0
        env_bool_status "DU_PASSWORDLESS_SUDO" || existing_nopasswd_rc=$?

        if [[ -n "${DU_USER_PASSWORD:-}" ]]; then
            if apply_user_password "$USERNAME" "${DU_USER_PASSWORD}"; then
                SUDO_PASSWORD_STATUS="explicit"
                if [[ -f "${USER_HOME}/.du_initial_sudo_password" && ! -L "${USER_HOME}/.du_initial_sudo_password" ]]; then
                    if [[ $(id -u) -eq 0 ]]; then
                        sudo -u "$USERNAME" rm -f -- "${USER_HOME}/.du_initial_sudo_password" 2>/dev/null || true
                    else
                        rm -f -- "${USER_HOME}/.du_initial_sudo_password" 2>/dev/null || true
                    fi
                fi
                print_success "Password for existing user '$USERNAME' set from DU_USER_PASSWORD."
                log "Password set for existing user '$USERNAME' via DU_USER_PASSWORD."
            else
                print_error "Failed to apply DU_USER_PASSWORD for existing user '$USERNAME' via chpasswd (check system password policy or invalid characters)."
                if [[ $VERBOSE == false ]]; then
                    exit 1
                fi
            fi
        elif [[ $existing_nopasswd_rc -eq 0 ]]; then
            write_nopasswd_sudoers "$USERNAME"
            SUDO_PASSWORD_STATUS="nopasswd"
            print_warning "Passwordless sudo enabled for existing user '$USERNAME'."
            log "Passwordless sudo enabled for existing user '$USERNAME' via DU_PASSWORDLESS_SUDO."
        elif ! user_has_usable_password "$USERNAME"; then
            print_info "Existing user '$USERNAME' has no active local password set (locked or passwordless account)."
            print_info "A local password is required for 'sudo' (SSH password login remains disabled — SSH uses keys only)."
            if confirm_with_env "DU_GENERATE_RANDOM_PASSWORD" "Existing user '$USERNAME' has no password set. Generate a secure random sudo password? (Recommended)" "y"; then
                local RAND_PASS
                RAND_PASS=$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 24 || true)
                if [[ ${#RAND_PASS} -eq 24 ]] && apply_user_password "$USERNAME" "$RAND_PASS" && save_initial_sudo_password "$USER_HOME" "$USERNAME" "$RAND_PASS"; then
                    SUDO_PASSWORD_STATUS="generated"
                    print_success "Generated initial sudo password for existing user '$USERNAME' (saved to $GENERATED_SUDO_PASS_FILE)."
                    if [[ $VERBOSE == true ]]; then
                        printf '\n%s\n' "${YELLOW}⚠ SAVE THIS PASSWORD FOR SUDO ACCESS (also saved to $GENERATED_SUDO_PASS_FILE):${NC}"
                        printf '  %s\n\n' "${BOLD}$RAND_PASS${NC}"
                    fi
                    log "Generated random password for existing user '$USERNAME' (saved to $GENERATED_SUDO_PASS_FILE, mode 0600, owned by $USERNAME:$(id -gn "$USERNAME" 2>/dev/null || printf '%s' "$USERNAME"))."
                else
                    print_error "Failed to generate and set initial sudo password for existing user '$USERNAME'."
                    if [[ $VERBOSE == false ]]; then
                        exit 1
                    fi
                fi
            elif [[ $VERBOSE == true ]] && confirm_with_env "DU_PASSWORDLESS_SUDO" "Enable passwordless sudo for '$USERNAME'? (WARNING: Security Risk)" "n"; then
                write_nopasswd_sudoers "$USERNAME"
                SUDO_PASSWORD_STATUS="nopasswd"
                print_warning "Passwordless sudo enabled for existing user '$USERNAME'."
                log "Passwordless sudo explicitly enabled for existing user '$USERNAME'."
            else
                SUDO_PASSWORD_STATUS="none"
                print_warning "No password configured for existing user '$USERNAME' ('sudo' will require a password or NOPASSWD rule)."
                log "Password generation skipped for existing passwordless user '$USERNAME'."
            fi
        else
            SUDO_PASSWORD_STATUS="retained"
            if [[ -f "${USER_HOME}/.du_initial_sudo_password" && ! -L "${USER_HOME}/.du_initial_sudo_password" ]]; then
                GENERATED_SUDO_PASS_FILE="${USER_HOME}/.du_initial_sudo_password"
            fi
            print_info "Existing user '$USERNAME' already has an active password; retaining existing password."
            log "Existing user '$USERNAME' already has an active password; retained unchanged."
        fi
    fi

    # Add custom .bashrc
    configure_custom_bashrc "$USER_HOME" "$USERNAME"

    print_info "Adding '$USERNAME' to sudo group..."
    if ! groups "$USERNAME" | grep -qw sudo; then
        if ! usermod -aG sudo "$USERNAME"; then
            print_error "Failed to add '$USERNAME' to sudo group."
            exit 1
        fi
        print_success "User added to sudo group."
    else
        print_info "User '$USERNAME' is already in the sudo group."
    fi

    if getent group sudo | grep -qw "$USERNAME"; then
        print_success "Sudo group membership confirmed for '$USERNAME'."
    else
        print_warning "Sudo group membership verification failed. Please check manually with 'sudo -l' as $USERNAME."
    fi
    log "User management completed."
}

configure_system() {
    print_section "System Configuration"

    # Warn about /tmp being a RAM-backed filesystem on Debian 13+
    print_info "Note: Debian 13 uses tmpfs for /tmp by default (stored in RAM)"
    print_info "Large temporary files may consume system memory"

    mkdir -p "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR"
    log "Backing up script itself for audit trail"
    cp "${SCRIPT_DIR}/$(basename "$0")" "$BACKUP_DIR/du_setup_v${CURRENT_VERSION}.sh"
    cp /etc/hosts "$BACKUP_DIR/hosts.backup"
    cp /etc/fstab "$BACKUP_DIR/fstab.backup"
    cp /etc/sysctl.conf "$BACKUP_DIR/sysctl.conf.backup" 2>/dev/null || true

    print_info "Configuring timezone..."
    if [[ -n "${DU_TIMEZONE:-}" ]] && validate_timezone "${DU_TIMEZONE}"; then
        TIMEZONE="${DU_TIMEZONE}"
        if [[ $(timedatectl status | grep "Time zone" | awk '{print $3}') != "$TIMEZONE" ]]; then
            timedatectl set-timezone "$TIMEZONE"
            print_success "Timezone set to $TIMEZONE."
            log "Timezone set to $TIMEZONE."
        else
            print_info "Timezone already set to $TIMEZONE."
        fi
    elif [[ $VERBOSE == false ]]; then
        TIMEZONE="Etc/UTC"
        if validate_timezone "$TIMEZONE" && [[ $(timedatectl status | grep "Time zone" | awk '{print $3}') != "$TIMEZONE" ]]; then
            timedatectl set-timezone "$TIMEZONE"
            log "Timezone defaulted to $TIMEZONE in --quiet mode."
        fi
    else
        while true; do
            read -rp "$(printf '%s' "${CYAN}Enter desired timezone (e.g., Europe/London, America/New_York) [Etc/UTC]: ${NC}")" TIMEZONE
            TIMEZONE=${TIMEZONE:-Etc/UTC}
            if validate_timezone "$TIMEZONE"; then
                if [[ $(timedatectl status | grep "Time zone" | awk '{print $3}') != "$TIMEZONE" ]]; then
                    timedatectl set-timezone "$TIMEZONE"
                    print_success "Timezone set to $TIMEZONE."
                    log "Timezone set to $TIMEZONE."
                else
                    print_info "Timezone already set to $TIMEZONE."
                fi
                break
            else
                print_error "Invalid timezone. View list with 'timedatectl list-timezones'."
            fi
        done
    fi

    if confirm "Configure system locales interactively?"; then
        if ! is_pkg_installed locales; then
            print_info "Installing 'locales' package..."
            if ! apt-get install -y -qq locales; then
                print_warning "Failed to install 'locales' package. Skipping locale configuration."
                log "Skipped locale configuration: failed to install locales package."
            fi
        fi
        if is_pkg_installed locales; then
            dpkg-reconfigure locales
            print_info "Applying new locale settings to the current session..."
            if [[ -f /etc/default/locale ]]; then
                # shellcheck disable=SC1091
                . /etc/default/locale
                # shellcheck disable=SC2046
                export $(grep -v '^#' /etc/default/locale | cut -d= -f1)
                print_success "Locale environment updated for this session."
                log "Sourced /etc/default/locale to update script's environment."
            else
                print_warning "Could not find /etc/default/locale to update session environment."
            fi
        fi
    else
        print_info "Skipping locale configuration."
    fi

    print_info "Configuring hostname..."

    # System Hostname
    if [[ $(hostnamectl --static) != "$SERVER_NAME" ]]; then
        hostnamectl set-hostname "$SERVER_NAME"
        hostnamectl set-hostname "$PRETTY_NAME" --pretty
        print_success "Hostname updated to: $SERVER_NAME"
    else
        print_info "Hostname is already set to $SERVER_NAME."
    fi
    if [[ -d /etc/cloud/cloud.cfg.d ]]; then
        print_info "Disabling cloud-init host management via override file..."
        echo "manage_etc_hosts: false" > /etc/cloud/cloud.cfg.d/99-du-setup-hosts.cfg
        echo "preserve_hostname: true" >> /etc/cloud/cloud.cfg.d/99-du-setup-hosts.cfg
        log "Created /etc/cloud/cloud.cfg.d/99-du-setup-hosts.cfg"
    elif [[ -f /etc/cloud/cloud.cfg ]]; then
        if grep -q "manage_etc_hosts: true" /etc/cloud/cloud.cfg; then
            print_info "Disabling cloud-init 'manage_etc_hosts' in main config..."
            sed -i 's/manage_etc_hosts: true/manage_etc_hosts: false/g' /etc/cloud/cloud.cfg
            log "Disabled manage_etc_hosts in /etc/cloud/cloud.cfg"
        fi
    fi

    # Stop cloud-init from overwriting /etc/hosts
    local TEMPLATE_FILE=""
    if [[ -n "$ID" && -f "/etc/cloud/templates/hosts.${ID}.tmpl" ]]; then
        TEMPLATE_FILE="/etc/cloud/templates/hosts.${ID}.tmpl"
    elif [[ -f "/etc/cloud/templates/hosts.tmpl" ]]; then
        TEMPLATE_FILE="/etc/cloud/templates/hosts.tmpl"
    fi
    if [[ -n "$TEMPLATE_FILE" ]]; then
        print_info "Patching cloud-init hosts template ($TEMPLATE_FILE) to enforce persistence..."
        cp "$TEMPLATE_FILE" "$BACKUP_DIR/$(basename "$TEMPLATE_FILE").backup"
        sed -i "s/^127.0.1.1.*/127.0.1.1\t$SERVER_NAME/g" "$TEMPLATE_FILE"
        log "Hardcoded hostname into $TEMPLATE_FILE"
    else
        if [[ -d /etc/cloud/templates ]]; then
            print_warning "Could not locate a standard hosts template in /etc/cloud/templates."
            log "Warning: Cloud-init template patching skipped (no matching template found)."
        fi
    fi

    if grep -q "^127.0.1.1" /etc/hosts; then
        if ! grep -qE "^127.0.1.1[[:space:]]+$SERVER_NAME" /etc/hosts; then
             sed -i "s/^127.0.1.1.*/127.0.1.1\t$SERVER_NAME/" /etc/hosts
             print_success "Fixed /etc/hosts to map 127.0.1.1 to $SERVER_NAME."
        else
             print_info "/etc/hosts is already correct."
        fi
    else
        echo "127.0.1.1 $SERVER_NAME" >> /etc/hosts
        print_success "Added missing 127.0.1.1 entry to /etc/hosts."
    fi

    log "System configuration completed."
}

cleanup_and_exit() {
    local exit_code=$?
    if [[ $exit_code -ne 0 && $(type -t rollback_ssh_changes) == "function" ]]; then
        print_error "An error occurred. Rolling back SSH changes to port $PREVIOUS_SSH_PORT..."
        print_info "Rolling back firewall rules..."
        ufw delete allow "$SSH_PORT"/tcp 2>/dev/null || true
        ufw delete limit "$SSH_PORT"/tcp 2>/dev/null || true
        if [[ -n "$PREVIOUS_SSH_PORT" ]]; then
            ufw limit "$PREVIOUS_SSH_PORT"/tcp comment 'SSH Rollback' 2>/dev/null || true
            print_info "Firewall rolled back to allow port $PREVIOUS_SSH_PORT."
        else
            print_warning "Could not determine previous SSH port for firewall rollback."
        fi
        if ! rollback_ssh_changes; then
            print_error "Rollback failed. SSH may not be accessible. Please check 'systemctl status $SSH_SERVICE' and 'journalctl -u $SSH_SERVICE'."
        fi
    fi
    trap - ERR
    exit $exit_code
}

show_connection_options() {
    local port="$1"
    local public_ip="$2"

    local TS_IP=""
    if command -v tailscale >/dev/null 2>&1 && tailscale ip >/dev/null 2>&1; then
        TS_IP=$(tailscale ip -4 2>/dev/null || true)
    fi

    local NB_IP=""
    if command -v netbird >/dev/null 2>&1 && netbird status 2>/dev/null | grep -q "Connected"; then
        NB_IP=$(ip -4 addr show wt0 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1 | head -1 || true)
    fi

    printf "\n"

    # 1. Public IP (Internet)
    if [[ -n "$public_ip" && "$public_ip" != "Unknown" ]]; then
         printf "  %-20s ${CYAN}ssh -p %s %s@%s${NC}\n" "Public (Internet):" "$port" "$USERNAME" "$public_ip"
    fi

    # 2. Internal/LAN IPs
    local found_internal=false
    while read -r ip_addr; do
        local clean_ip="${ip_addr%/*}"
        if [[ -n "$clean_ip" && "$clean_ip" != "127.0.0.1" && "$clean_ip" != "$public_ip" ]]; then
             printf "  %-20s ${CYAN}ssh -p %s %s@%s${NC}\n" "Internal/Private:" "$port" "$USERNAME" "$clean_ip"
             found_internal=true
        fi
    done < <(ip -4 -o addr show scope global | awk '{print $4}')

    # show the detected local IP from route (Home VM scenario)
    if [[ "$found_internal" == false && "$public_ip" == "Unknown" ]]; then
         local fallback_ip
         fallback_ip=$(ip -4 route get 8.8.8.8 2>/dev/null | head -1 | awk -F'src ' '{print $2}' | awk '{print $1}' || true)
         if [[ -z "$fallback_ip" ]]; then
             fallback_ip=$(ip -6 route get 2001:4860:4860::8888 2>/dev/null | head -1 | awk -F'src ' '{print $2}' | awk '{print $1}' || true)
         fi
         if [[ -n "$fallback_ip" ]]; then
            printf "  %-20s ${CYAN}ssh -p %s %s@%s${NC}\n" "Local (LAN):" "$port" "$USERNAME" "$fallback_ip"
         fi
    fi

    # 3. IPv6
    if [[ -n "$SERVER_IP_V6" && "$SERVER_IP_V6" != "Not available" ]]; then
        printf "  %-20s ${CYAN}ssh -p %s %s@%s${NC}\n" "IPv6:" "$port" "$USERNAME" "$SERVER_IP_V6"
    fi

    # 4. Tailscale IP (VPN)
    if [[ -n "$TS_IP" ]]; then
        printf "  %-20s ${CYAN}ssh -p %s %s@%s${NC}\n" "Tailscale (VPN):" "$port" "$USERNAME" "$TS_IP"
    fi

    # 5. NetBird IP (VPN)
    if [[ -n "$NB_IP" ]]; then
        printf "  %-20s ${CYAN}ssh -p %s %s@%s${NC}\n" "NetBird (VPN):" "$port" "$USERNAME" "$NB_IP"
    fi

    printf "\n"
}

configure_ssh() {
    trap cleanup_and_exit ERR

    print_section "SSH Hardening"
    local CURRENT_SSH_PORT USER_HOME SSH_DIR AUTH_KEYS

    # Ensure openssh-server is installed
    if ! dpkg -l openssh-server | grep -q ^ii; then
        print_error "openssh-server package is not installed."
        return 1
    fi

    # Detect SSH service name
    if systemctl is-active ssh.socket >/dev/null 2>&1 || systemctl is-enabled ssh.socket >/dev/null 2>&1; then
        SSH_SERVICE="ssh.socket"
        print_info "Using SSH socket activation: $SSH_SERVICE"
    elif systemctl is-active ssh.service >/dev/null 2>&1 || systemctl is-enabled ssh.service >/dev/null 2>&1; then
        SSH_SERVICE="ssh.service"
    elif systemctl is-active sshd.service >/dev/null 2>&1 || systemctl is-enabled sshd.service >/dev/null 2>&1; then
        SSH_SERVICE="sshd.service"
    else
        print_error "No SSH service or daemon detected."
        return 1
    fi
    print_info "Using SSH service: $SSH_SERVICE"
    log "Detected SSH service: $SSH_SERVICE"

    print_info "Backing up original SSH config..."
    SSHD_BACKUP_FILE="$BACKUP_DIR/sshd_config.backup_$(date +%Y%m%d_%H%M%S)"
    cp /etc/ssh/sshd_config "$SSHD_BACKUP_FILE"

    # Check globally detected port, falling back to 22 if detection failed
    if [[ -z "$PREVIOUS_SSH_PORT" ]]; then
        print_warning "Could not detect an active SSH port. Assuming port 22 for the initial test."
        log "Could not detect active SSH port, fell back to 22."
        PREVIOUS_SSH_PORT="22"
    fi
    CURRENT_SSH_PORT=$PREVIOUS_SSH_PORT
    USER_HOME=$(getent passwd "$USERNAME" | cut -d: -f6)
    SSH_DIR="$USER_HOME/.ssh"
    AUTH_KEYS="$SSH_DIR/authorized_keys"

    if [[ $LOCAL_KEY_ADDED == false ]] && [[ ! -s "$AUTH_KEYS" ]]; then
        print_info "No local key provided. Generating new SSH key..."
        prepare_user_ssh_dir "$USERNAME" "$USER_HOME" || return 1
        sudo -u "$USERNAME" ssh-keygen -t ed25519 -f "$SSH_DIR/id_ed25519" -N "" -q || return 1
        local fallback_pubkey
        fallback_pubkey=$(sudo -u "$USERNAME" cat "$SSH_DIR/id_ed25519.pub")
        append_and_dedup_authorized_keys "$USERNAME" "$USER_HOME" "$fallback_pubkey" || return 1
        # Verify the key was added
        if [[ ! -s "$AUTH_KEYS" ]]; then
            print_error "Failed to create authorized_keys file."
            return 1
        fi
        print_success "SSH key generated."
        printf '%s\n' "${YELLOW}Public key for remote access:${NC}"; printf '%s\n' "$fallback_pubkey"
    fi

    if ! ensure_and_validate_ssh_strict_modes "$USERNAME" "$USER_HOME" "true"; then
        print_error "SSH StrictModes permission validation failed for '$USERNAME'. Aborting SSH hardening to prevent lockout."
        return 1
    fi

    if [[ $VERBOSE == false ]]; then
        if ! has_valid_authorized_keys_file "$AUTH_KEYS" "true"; then
            print_error "Quiet mode aborted: No valid SSH public key verified in $AUTH_KEYS."
            return 1
        fi
        print_info "Quiet mode: Verified valid SSH public key(s) and StrictModes permissions in $AUTH_KEYS."
        log "Quiet mode: Pre-hardening authorized_keys and StrictModes validation passed for $USERNAME."
    else
        print_warning "SSH Key Authentication Required for Next Steps!"
        printf '%s\n' "${CYAN}Test SSH access from a SEPARATE terminal now.${NC}"

        # Show options for CURRENT port
        show_connection_options "$CURRENT_SSH_PORT" "$SERVER_IP_V4"

        if ! confirm "Can you successfully log in using your SSH key?" "n" 300; then
            print_error "SSH key authentication is mandatory to proceed."
            return 1
        fi
    fi

    # Apply port override
    # Apply systemd socket/service port overrides
    if [[ "$SSH_SERVICE" == "ssh.socket" ]]; then
        print_info "Configuring SSH socket to listen on port $SSH_PORT..."
        mkdir -p /etc/systemd/system/ssh.socket.d
        printf '%s\n' "[Socket]" "ListenStream=" "ListenStream=0.0.0.0:$SSH_PORT" "ListenStream=[::]:$SSH_PORT" > /etc/systemd/system/ssh.socket.d/override.conf
    else
        print_info "Configuring SSH service to listen on port $SSH_PORT via systemd..."
        mkdir -p "/etc/systemd/system/${SSH_SERVICE}.d"
        printf '%s\n' "[Service]" "ExecStart=" "ExecStart=/usr/sbin/sshd -D -p $SSH_PORT" > "/etc/systemd/system/${SSH_SERVICE}.d/override.conf"
    fi

    # Apply port override and hardening to a single drop-in config file
    print_info "Applying SSH hardening and port configuration to drop-in file..."
    mkdir -p /etc/ssh/sshd_config.d
    tee /etc/ssh/sshd_config.d/10-hardening.conf > /dev/null <<EOF
Port $SSH_PORT
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
MaxAuthTries 3
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
PrintMotd no
Banner /etc/issue.net
EOF
    tee /etc/issue.net > /dev/null <<'EOF'
******************************************************************************
                       🔒AUTHORIZED ACCESS ONLY
            ════ all attempts are logged and reviewed ════
******************************************************************************
EOF
    print_info "Testing SSH configuration syntax..."
	if ! sshd -t 2>&1 | tee -a "$LOG_FILE"; then
        print_warning "SSH configuration test detected potential issues (see above)."
        print_info "This may be due to existing configuration files on the system."
        if ! confirm "Continue despite configuration warnings?"; then
            print_error "Aborting SSH configuration."
            rm -f /etc/ssh/sshd_config.d/10-hardening.conf
            rm -f /etc/issue.net
            rm -f /etc/systemd/system/ssh.socket.d/override.conf
            rm -f /etc/systemd/system/ssh.service.d/override.conf
            rm -f /etc/systemd/system/sshd.service.d/override.conf
            systemctl daemon-reload
            return 1
        fi
    fi
    if ! verify_sshd_effective_pubkey_config "$USERNAME" "$USER_HOME" "$AUTH_KEYS" "$SSH_PORT"; then
        print_error "Aborting SSH hardening to prevent lockout because sshd will not read '$AUTH_KEYS' for '$USERNAME'."
        rm -f /etc/ssh/sshd_config.d/10-hardening.conf
        rm -f /etc/issue.net
        rm -f /etc/systemd/system/ssh.socket.d/override.conf
        rm -f /etc/systemd/system/ssh.service.d/override.conf
        rm -f /etc/systemd/system/sshd.service.d/override.conf
        systemctl daemon-reload
        return 1
    fi
    print_info "Reloading systemd and restarting SSH service..."
    systemctl daemon-reload
    systemctl restart "$SSH_SERVICE"
    sleep 5
    if ! ss -tuln | awk '{print $5}' | grep -qE "(^|:)${SSH_PORT}$"; then
        print_error "SSH not listening on port $SSH_PORT after restart!"
        return 1
    fi
    print_success "SSH service restarted on port $SSH_PORT."

    # Verify root SSH is disabled
    print_info "Verifying root SSH login is disabled..."
    sleep 2
    if ssh -p "$SSH_PORT" -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=5 root@localhost true 2>/dev/null; then
        print_error "Root SSH login is still possible! Check configuration."
        return 1
    else
        print_success "Confirmed: Root SSH login is disabled."
    fi

    if [[ $VERBOSE == false ]]; then
        if ! sshd -t >/dev/null 2>&1 || ! ss -tuln | awk '{print $5}' | grep -qE "(^|:)${SSH_PORT}$"; then
            print_error "Quiet mode SSH verification failed. Initiating rollback..."
            rollback_ssh_changes
            return 1
        fi
        if [[ "$SSH_PORT" != "$PREVIOUS_SSH_PORT" ]]; then
            print_info "Removing temporary UFW rule for old SSH port $PREVIOUS_SSH_PORT..."
            ufw delete allow "$PREVIOUS_SSH_PORT"/tcp 2>/dev/null || true
            ufw delete limit "$PREVIOUS_SSH_PORT"/tcp 2>/dev/null || true
        fi
        print_success "Quiet mode: SSH hardening verified on port $SSH_PORT."
        log "Quiet mode: SSH hardening verified on port $SSH_PORT."
    elif [[ "$SSH_PORT" != "$PREVIOUS_SSH_PORT" ]]; then
        print_warning "CRITICAL: Test new SSH connection on port $SSH_PORT in a SEPARATE terminal NOW!"
        print_warning "ACTION REQUIRED: Check your VPS provider's edge/network firewall to allow $SSH_PORT/tcp."

        # Show options for NEW port
        show_connection_options "$SSH_PORT" "$SERVER_IP_V4"

        # Retry loop for SSH connection test
        local retry_count=0
        local max_retries=3
        while (( retry_count < max_retries )); do
            if confirm "Was the new SSH connection successful?" "n" 300; then
                print_success "SSH port change and hardening confirmed."
                # Remove temporary UFW rule
                print_info "Removing temporary UFW rule for old SSH port $PREVIOUS_SSH_PORT..."
                ufw delete allow "$PREVIOUS_SSH_PORT"/tcp 2>/dev/null || true
                ufw delete limit "$PREVIOUS_SSH_PORT"/tcp 2>/dev/null || true
                break
            else
                (( retry_count += 1 ))
                if (( retry_count < max_retries )); then
                    print_info "Retrying SSH connection test ($retry_count/$max_retries)..."
                    sleep 5
                else
                    print_error "All retries failed. Initiating rollback to port $PREVIOUS_SSH_PORT..."
                    rollback_ssh_changes
                    if ! ss -tuln | awk '{print $5}' | grep -qE "(^|:)${PREVIOUS_SSH_PORT}$"; then
                        print_error "Rollback failed. SSH not restored on original port $PREVIOUS_SSH_PORT."
                    else
                        print_success "Rollback successful. SSH restored on original port $PREVIOUS_SSH_PORT."
                    fi
                    return 1
                fi
            fi
        done
    else
        print_success "SSH hardening applied successfully on existing port $SSH_PORT."
        print_warning "Verify you can still connect via SSH key in a separate terminal."

        if confirm "Is your SSH connection still working?" "y" 300; then
            print_success "SSH hardening confirmed and finalized."
        else
            print_error "Connection failed. Initiating rollback..."
            rollback_ssh_changes
            return 1
        fi
    fi

    trap 'handle_error $LINENO' ERR
    log "SSH hardening completed."
}

rollback_ssh_changes() {
    print_info "Rolling back SSH configuration changes to port $PREVIOUS_SSH_PORT..."
    local tmp_dir="${RUN_TMP_DIR:-/tmp}"

    # Ensure SSH_SERVICE is set and valid
    local SSH_SERVICE=${SSH_SERVICE:-"sshd.service"}
    local USE_SOCKET=false
    # Check if socket activation is used
    if systemctl list-units --full -all --no-pager | grep -E "[[:space:]]ssh.socket[[:space:]]" >/dev/null 2>&1; then
        USE_SOCKET=true
        SSH_SERVICE="ssh.socket"
        print_info "Detected SSH socket activation: using ssh.socket."
        log "Rollback: Using ssh.socket for SSH service."
    elif ! systemctl list-units --full -all --no-pager | grep -E "[[:space:]]${SSH_SERVICE}[[:space:]]" >/dev/null 2>&1; then
        local initial_service_check="$SSH_SERVICE"
        SSH_SERVICE="ssh.service" # Fallback for Ubuntu
        print_warning "SSH service '$initial_service_check' not found, falling back to '$SSH_SERVICE'."
        log "Rollback warning: Using fallback SSH service ssh.service."
        # Verify fallback service exists
        if ! systemctl list-units --full -all --no-pager | grep -E "[[:space:]]ssh.service[[:space:]]" >/dev/null 2>&1; then
            print_error "No valid SSH service (sshd.service or ssh.service) found."
            log "Rollback failed: No valid SSH service detected."
            print_info "Action: Verify SSH service with 'systemctl list-units --full -all | grep ssh' and manually configure /etc/ssh/sshd_config."
            return 0
        fi
    fi

    # Remove systemd overrides for both service and socket
    if ! rm -rf /etc/systemd/system/ssh.service.d /etc/systemd/system/sshd.service.d /etc/systemd/system/ssh.socket.d 2>/dev/null; then
        print_warning "Could not remove one or more systemd override directories."
        log "Rollback warning: Failed to remove systemd overrides."
    else
        log "Removed all potential systemd override directories for SSH."
    fi

    # Remove custom SSH configuration
    if ! rm -f /etc/ssh/sshd_config.d/10-hardening.conf 2>/dev/null; then
        print_warning "Failed to remove /etc/ssh/sshd_config.d/10-hardening.conf."
        log "Rollback warning: Failed to remove /etc/ssh/sshd_config.d/10-hardening.conf."
    else
        log "Removed /etc/ssh/sshd_config.d/10-hardening.conf"
    fi

    # Restore original sshd_config
    if [[ -f "$SSHD_BACKUP_FILE" ]]; then
        if ! cp "$SSHD_BACKUP_FILE" /etc/ssh/sshd_config 2>/dev/null; then
            print_error "Failed to restore sshd_config from $SSHD_BACKUP_FILE."
            log "Rollback failed: Cannot copy $SSHD_BACKUP_FILE to /etc/ssh/sshd_config."
            print_info "Action: Manually restore with 'cp $SSHD_BACKUP_FILE /etc/ssh/sshd_config' and verify with 'sshd -t'."
            return 0
        fi
        print_info "Restored original sshd_config from $SSHD_BACKUP_FILE."
        log "Restored sshd_config from $SSHD_BACKUP_FILE."
        # Ensure correct port rollback if already using custom port
        print_info "Applying a systemd override to ensure rollback to port $PREVIOUS_SSH_PORT..."
        log "Rollback: Creating override to enforce port $PREVIOUS_SSH_PORT."
        if [[ "$USE_SOCKET" == true ]]; then
            mkdir -p /etc/systemd/system/ssh.socket.d
            printf '%s\n' "[Socket]" "ListenStream=" "ListenStream=0.0.0.0:$PREVIOUS_SSH_PORT" "ListenStream=[::]:$PREVIOUS_SSH_PORT" > /etc/systemd/system/ssh.socket.d/override.conf
        else
            local service_for_rollback="ssh.service"
            if systemctl list-units --full -all --no-pager | grep -qE "[[:space:]]sshd.service[[:space:]]"; then
                service_for_rollback="sshd.service"
            fi
            mkdir -p "/etc/systemd/system/${service_for_rollback}.d"
            printf '%s\n' "[Service]" "ExecStart=" "ExecStart=/usr/sbin/sshd -D -p $PREVIOUS_SSH_PORT" > "/etc/systemd/system/${service_for_rollback}.d/override.conf"
        fi
    else
        print_error "Backup file not found at $SSHD_BACKUP_FILE."
        log "Rollback failed: $SSHD_BACKUP_FILE not found."
        print_info "Action: Manually configure /etc/ssh/sshd_config to use port $PREVIOUS_SSH_PORT and verify with 'sshd -t'."
        return 0
    fi

    # Validate restored sshd_config
    if ! /usr/sbin/sshd -t >"${tmp_dir}/sshd_config_test.log" 2>&1; then
        print_error "Restored sshd_config is invalid. Check ${tmp_dir}/sshd_config_test.log for details."
        log "Rollback failed: Invalid sshd_config after restoration. See ${tmp_dir}/sshd_config_test.log."
        print_info "Action: Fix /etc/ssh/sshd_config manually and test with 'sshd -t', then restart with 'systemctl restart ssh.service'."
        return 0
    fi

    # Reload systemd
    print_info "Reloading systemd..."
    if ! systemctl daemon-reload 2>/dev/null; then
        print_warning "Failed to reload systemd. Continuing with restart attempt..."
        log "Rollback warning: Failed to reload systemd."
    fi

    # Handle socket activation or direct service restart
    if [[ "$USE_SOCKET" == true ]]; then
        # Stop ssh.socket to avoid conflicts
        if systemctl is-active --quiet ssh.socket; then
            if ! systemctl stop ssh.socket 2>"${tmp_dir}/ssh_socket_stop.log"; then
                print_warning "Failed to stop ssh.socket. May affect port binding."
                log "Rollback warning: Failed to stop ssh.socket. See ${tmp_dir}/ssh_socket_stop.log."
            else
                log "Stopped ssh.socket to ensure correct port binding."
            fi
        fi
        # Restart ssh.service to ensure sshd starts
        print_info "Restarting ssh.service..."
        if ! systemctl restart ssh.service 2>"${tmp_dir}/sshd_restart.log"; then
            print_warning "Failed to restart ssh.service. Attempting manual start..."
            log "Rollback warning: Failed to restart ssh.service. See ${tmp_dir}/sshd_restart.log."
            # Ensure no other sshd processes are running
            pkill -f "sshd:.*" 2>/dev/null || true
            # Manual start in foreground to verify
            local TIMEOUT_EXIT=0
            timeout 5 /usr/sbin/sshd -D -f /etc/ssh/sshd_config >"${tmp_dir}/sshd_manual_start.log" 2>&1 || TIMEOUT_EXIT=$?
            if [[ $TIMEOUT_EXIT -eq 0 || $TIMEOUT_EXIT -eq 124 ]]; then
                log "Manual SSH start succeeded (exit code $TIMEOUT_EXIT)."
                # Restart ssh.service to ensure systemd management
                if ! systemctl restart ssh.service 2>"${tmp_dir}/sshd_restart_manual.log"; then
                    print_error "Failed to restart ssh.service after manual start."
                    log "Rollback failed: Failed to restart ssh.service after manual start. See ${tmp_dir}/sshd_restart_manual.log."
                    print_info "Action: Check service status with 'systemctl status ssh.service' and logs with 'journalctl -u ssh.service'."
                    return 0
                fi
            else
                print_error "Manual SSH start failed (exit code $TIMEOUT_EXIT). Check ${tmp_dir}/sshd_manual_start.log."
                log "Rollback failed: Manual SSH start failed (exit code $TIMEOUT_EXIT). See ${tmp_dir}/sshd_manual_start.log."
                print_info "Action: Check service status with 'systemctl status ssh.service' and logs with 'journalctl -u ssh.service'."
                return 0
            fi
        fi
        # Restart ssh.socket to re-enable socket activation
        print_info "Restarting ssh.socket..."
        if ! systemctl restart ssh.socket 2>"${tmp_dir}/ssh_socket_restart.log"; then
            print_warning "Failed to restart ssh.socket. SSH service may still be running."
            log "Rollback warning: Failed to restart ssh.socket. See ${tmp_dir}/ssh_socket_restart.log."
        else
            log "Restarted ssh.socket for socket activation."
        fi
    else
        # Direct service restart for non-socket systems
        print_info "Restarting $SSH_SERVICE..."
        if ! systemctl restart "$SSH_SERVICE" 2>"${tmp_dir}/sshd_restart.log"; then
            print_warning "Failed to restart $SSH_SERVICE. Attempting manual start..."
            log "Rollback warning: Failed to restart $SSH_SERVICE. See ${tmp_dir}/sshd_restart.log."
            # Ensure no other sshd processes are running
            pkill -f "sshd:.*" 2>/dev/null || true
            # Manual start in foreground to verify
            local TIMEOUT_EXIT=0
            timeout 5 /usr/sbin/sshd -D -f /etc/ssh/sshd_config >"${tmp_dir}/sshd_manual_start.log" 2>&1 || TIMEOUT_EXIT=$?
            if [[ $TIMEOUT_EXIT -eq 0 || $TIMEOUT_EXIT -eq 124 ]]; then
                log "Manual SSH start succeeded (exit code $TIMEOUT_EXIT)."
                # Restart service to ensure systemd management
                if ! systemctl restart "$SSH_SERVICE" 2>"${tmp_dir}/sshd_restart_manual.log"; then
                    print_error "Failed to restart $SSH_SERVICE after manual start."
                    log "Rollback failed: Failed to restart $SSH_SERVICE after manual start. See ${tmp_dir}/sshd_restart_manual.log."
                    print_info "Action: Check service status with 'systemctl status $SSH_SERVICE' and logs with 'journalctl -u $SSH_SERVICE'."
                    return 0
                fi
            else
                print_error "Manual SSH start failed (exit code $TIMEOUT_EXIT). Check ${tmp_dir}/sshd_manual_start.log."
                log "Rollback failed: Manual SSH start failed (exit code $TIMEOUT_EXIT). See ${tmp_dir}/sshd_manual_start.log."
                print_info "Action: Check service status with 'systemctl status $SSH_SERVICE' and logs with 'journalctl -u $SSH_SERVICE'."
                return 0
            fi
        fi
    fi

    # Verify rollback with retries
    local rollback_verified=false
    print_info "Verifying SSH rollback to port $PREVIOUS_SSH_PORT..."
    for ((i=1; i<=10; i++)); do
        if ss -tuln | awk '{print $5}' | grep -qE "(^|:)${PREVIOUS_SSH_PORT}$"; then
            rollback_verified=true
            break
        fi
        log "Rollback verification attempt $i/10: SSH not listening on port $PREVIOUS_SSH_PORT."
        sleep 3
    done

    if [[ $rollback_verified == true ]]; then
        print_success "Rollback successful. SSH is now listening on port $PREVIOUS_SSH_PORT."
        log "Rollback successful: SSH listening on port $PREVIOUS_SSH_PORT."
    else
        print_error "Rollback failed. SSH service is not listening on port $PREVIOUS_SSH_PORT."
        log "Rollback failed: SSH not listening on port $PREVIOUS_SSH_PORT."
        print_info "Action: Check service status with 'systemctl status ssh.service' or 'systemctl status ssh.socket', logs with 'journalctl -u ssh.service' or 'journalctl -u ssh.socket', and test config with 'sshd -t'."
        print_info "Manually verify port with 'ss -tuln | grep :$PREVIOUS_SSH_PORT'."
        print_info "Try starting SSH with 'sudo systemctl start ssh.service'."
    fi

    return 0
}

configure_2fa() {
    if [[ $VERBOSE == false ]]; then
        print_info "Quiet mode enabled. Skipping interactive 2FA (TOTP) setup."
        log "2FA setup skipped due to quiet mode."
        return 0
    fi

    print_section "Two-Factor Authentication (2FA) Setup"
    print_info "2FA adds an extra layer of security by requiring a time-based code (TOTP) along with your SSH key."
    print_info "Note: This will be configured specifically for the user '$USERNAME'."

    if ! confirm "Setup 2FA (Google Authenticator) for user '$USERNAME'?"; then
        print_info "Skipping 2FA setup."
        return 0
    fi

    # 1. Install Dependencies
    print_info "Installing libpam-google-authenticator and qrencode..."
    local -a missing_2fa_pkgs=()
    is_pkg_installed libpam-google-authenticator || missing_2fa_pkgs+=("libpam-google-authenticator")
    is_pkg_installed qrencode || missing_2fa_pkgs+=("qrencode")
    if [[ ${#missing_2fa_pkgs[@]} -gt 0 ]]; then
        if ! apt-get install -y -qq "${missing_2fa_pkgs[@]}"; then
            print_error "Failed to install required packages: ${missing_2fa_pkgs[*]}. Aborting 2FA setup."
            return 1
        fi
    fi

    local USER_HOME
    USER_HOME=$(getent passwd "$USERNAME" | cut -d: -f6)
    local GA_FILE="$USER_HOME/.google_authenticator"
    local SETUP_SUCCESS=false

    # 2. Generate Secret
    if [[ -f "$GA_FILE" ]]; then
        print_warning "2FA configuration already exists for $USERNAME."
        if ! confirm "Regenerate secret (this will invalidate old codes)?"; then
            print_info "Keeping existing 2FA configuration."
            SETUP_SUCCESS=true
        else
            rm -f "$GA_FILE"
        fi
    fi

    if [[ "$SETUP_SUCCESS" == "false" ]]; then
        print_info "Generating 2FA secret for $USERNAME..."

        # Run google-authenticator non-interactively
        # -t: time-based, -d: disallow reuse, -f: force to file, -r 3 -R 30: rate limit, -w 3: window size
        if ! sudo -u "$USERNAME" google-authenticator -t -d -f -r 3 -R 30 -w 3 -q; then
             print_error "Failed to generate 2FA configuration."
             return 1
        fi

        # Extract secret for display
        local SECRET
        SECRET=$(head -n 1 "$GA_FILE")
        local QR_LABEL="${USERNAME}@${SERVER_NAME}"
        local QR_URL; QR_URL="otpauth://totp/${QR_LABEL}?secret=${SECRET}&issuer=$(hostname)"

        print_section "ACTION REQUIRED: Setup Authenticator App"
        printf '%s\n' "${YELLOW}1. Open your Authenticator App (Google Auth, Authy, etc.)${NC}"
        printf '%s\n' "${YELLOW}2. Scan the QR Code below:${NC}"
        printf '\n'

        # Display QR Code in terminal
        qrencode -t ANSIUTF8 "$QR_URL"

        printf '\n'
        printf "   %s: %s\n" "${CYAN}Secret Key (if QR fails)${NC}" "${BOLD}$SECRET${NC}"
        printf '\n'
        printf '%s\n' "${RED}SAVE THESE EMERGENCY SCRATCH CODES:${NC}"
        grep -E '^[0-9]{8}$' "$GA_FILE"
        printf '\n'

        if ! confirm "Have you saved the secret/codes and set up your app?"; then
             print_warning "Aborting 2FA setup to prevent lockout."
             rm -f "$GA_FILE"
             return 1
        fi
        SETUP_SUCCESS=true
    fi

    # 3. Configure PAM (backup stored in $BACKUP_DIR, common-auth disabled so key-only users work cleanly)
    local PAM_FILE="/etc/pam.d/sshd"
    local PAM_BACKUP_FILE
    PAM_BACKUP_FILE="$BACKUP_DIR/pam_sshd.backup_$(date +%Y%m%d_%H%M%S)"
    print_info "Configuring PAM ($PAM_FILE)..."
    cp "$PAM_FILE" "$PAM_BACKUP_FILE"
    if ! grep -q "pam_google_authenticator.so" "$PAM_FILE"; then
        sed -i '1i auth required pam_google_authenticator.so nullok' "$PAM_FILE"
    fi
    # Comment @include common-auth so SSH requires strictly SSH Key + TOTP (preventing pam_unix lockout for key-only users)
    sed -i 's/^[[:space:]]*@include[[:space:]]\+common-auth/#@include common-auth/' "$PAM_FILE"
    print_success "Updated PAM configuration (backup saved to $PAM_BACKUP_FILE)."

    # 4. Configure SSH
    print_info "Configuring SSH to enforce 2FA for '$USERNAME'..."
    local SSH_DROPIN_DIR="/etc/ssh/sshd_config.d"
    local HARDENING_DROPIN="$SSH_DROPIN_DIR/10-hardening.conf"
    local SSH_2FA_CONF="$SSH_DROPIN_DIR/95-2fa-${USERNAME}.conf"
    local SSHD_2FA_BACKUP
    SSHD_2FA_BACKUP="$BACKUP_DIR/sshd_config.2fa_backup_$(date +%Y%m%d_%H%M%S)"
    local USE_DROPIN=false
    local HARDENING_UPDATED=false

    # Check if drop-in directory exists and is included (standard on Ubuntu 20.04+/Debian 12)
    if [[ -d "$SSH_DROPIN_DIR" ]] && grep -q "^Include /etc/ssh/sshd_config.d/\*.conf" /etc/ssh/sshd_config; then
        USE_DROPIN=true
    fi

    local CONFIG_CONTENT="Match User $USERNAME
    AuthenticationMethods publickey,keyboard-interactive
    KbdInteractiveAuthentication yes
"

    if [[ "$USE_DROPIN" == "true" ]]; then
        # Because 10-hardening.conf loads lexically first (first-match-wins), enable KbdInteractiveAuthentication
        # globally while requiring publickey globally so non-2FA users cannot authenticate via PAM alone.
        if [[ -f "$HARDENING_DROPIN" ]]; then
            sed -i 's/^KbdInteractiveAuthentication[[:space:]]\+no/KbdInteractiveAuthentication yes/' "$HARDENING_DROPIN"
            if ! grep -q '^AuthenticationMethods[[:space:]]' "$HARDENING_DROPIN"; then
                echo "AuthenticationMethods publickey" >> "$HARDENING_DROPIN"
            fi
            HARDENING_UPDATED=true
        fi
        echo "$CONFIG_CONTENT" > "$SSH_2FA_CONF"
        print_success "Created SSH user config: $SSH_2FA_CONF"
    else
        # Fallback for older systems: Append to main config
        print_warning "Drop-in config not supported. Appending to /etc/ssh/sshd_config."
        cp /etc/ssh/sshd_config "$SSHD_2FA_BACKUP"
        # Ensure global KbdInteractive is enabled if not already
        if ! grep -q "^KbdInteractiveAuthentication yes" /etc/ssh/sshd_config && ! grep -q "^ChallengeResponseAuthentication yes" /etc/ssh/sshd_config; then
             echo "KbdInteractiveAuthentication yes" >> /etc/ssh/sshd_config
        fi
        if ! grep -q "^AuthenticationMethods[[:space:]]" /etc/ssh/sshd_config; then
             echo "AuthenticationMethods publickey" >> /etc/ssh/sshd_config
        fi
        if ! grep -q "Match User $USERNAME" /etc/ssh/sshd_config; then
             echo "$CONFIG_CONTENT" >> /etc/ssh/sshd_config
        fi
    fi

    # 5. Validate, Restart, and Verify
    print_info "Validating and restarting SSH service..."
    if ! sshd -t 2>&1 | tee -a "$LOG_FILE" || ! systemctl restart "$SSH_SERVICE"; then
        print_error "Failed to validate or restart SSH service. Reverting 2FA changes..."
        if [[ "$USE_DROPIN" == "true" ]]; then
            rm -f "$SSH_2FA_CONF"
            if [[ "$HARDENING_UPDATED" == "true" && -f "$HARDENING_DROPIN" ]]; then
                sed -i 's/^KbdInteractiveAuthentication[[:space:]]\+yes/KbdInteractiveAuthentication no/' "$HARDENING_DROPIN"
                sed -i '/^AuthenticationMethods publickey$/d' "$HARDENING_DROPIN"
            fi
        elif [[ -f "$SSHD_2FA_BACKUP" ]]; then
            cp "$SSHD_2FA_BACKUP" /etc/ssh/sshd_config
        fi
        cp "$PAM_BACKUP_FILE" "$PAM_FILE"
        systemctl restart "$SSH_SERVICE" 2>/dev/null || true
        return 1
    fi

    print_warning "CRITICAL VERIFICATION STEP"
    print_info "Do NOT close this terminal."
    print_info "Open a NEW terminal window and try to SSH in as $USERNAME."
    print_info "You should be asked for your SSH Key passphrase (if set) FOLLOWED by the Verification Code (no account password required)."

    show_connection_options "$SSH_PORT" "$SERVER_IP_V4"

    if confirm "Was the login successful?" "n" 300; then
        print_success "2FA setup verified and active."
        TWO_FACTOR_ENABLED=true
        log "2FA enabled for user $USERNAME."
    else
        print_error "Login verification failed. Reverting 2FA changes..."
        if [[ "$USE_DROPIN" == "true" ]]; then
            rm -f "$SSH_2FA_CONF"
            if [[ "$HARDENING_UPDATED" == "true" && -f "$HARDENING_DROPIN" ]]; then
                sed -i 's/^KbdInteractiveAuthentication[[:space:]]\+yes/KbdInteractiveAuthentication no/' "$HARDENING_DROPIN"
                sed -i '/^AuthenticationMethods publickey$/d' "$HARDENING_DROPIN"
            fi
        elif [[ -f "$SSHD_2FA_BACKUP" ]]; then
            cp "$SSHD_2FA_BACKUP" /etc/ssh/sshd_config
        else
            sed -i "/Match User $USERNAME/,+3d" /etc/ssh/sshd_config
        fi
        cp "$PAM_BACKUP_FILE" "$PAM_FILE"
        systemctl restart "$SSH_SERVICE"
        print_info "2FA changes reverted. Your SSH access should be standard."
    fi
}

configure_firewall() {
    print_section "Firewall Configuration (UFW)"
    if ufw status | grep -q "Status: active"; then
        print_info "UFW already enabled."
    else
        print_info "Configuring UFW default policies..."
        ufw default deny incoming
        ufw default allow outgoing
    fi
    if ! ufw status | grep -qw "$SSH_PORT/tcp"; then
        print_info "Adding SSH rule for port $SSH_PORT..."
        ufw limit "$SSH_PORT"/tcp comment 'Custom SSH'
    else
        print_info "SSH rule for port $SSH_PORT already exists."
    fi
    if confirm_with_env "DU_ALLOW_HTTP" "Allow HTTP traffic (port 80)?" "n"; then
        if ! ufw status | grep -qw "80/tcp"; then
            ufw allow http comment 'HTTP'
            print_success "HTTP traffic allowed."
        else
            print_info "HTTP rule already exists."
        fi
    fi
    if confirm_with_env "DU_ALLOW_HTTPS" "Allow HTTPS traffic (port 443)?" "n"; then
        if ! ufw status | grep -qw "443/tcp"; then
            ufw allow https comment 'HTTPS'
            print_success "HTTPS traffic allowed."
        else
            print_info "HTTPS rule already exists."
        fi
    fi
    if confirm_with_env "DU_ALLOW_TAILSCALE_UDP" "Allow Tailscale traffic (UDP 41641)?" "n"; then
        if ! ufw status | grep -qw "41641/udp"; then
            ufw allow 41641/udp comment 'Tailscale VPN'
            print_success "Tailscale traffic (UDP 41641) allowed."
            log "Added UFW rule for Tailscale (41641/udp)."
        else
            print_info "Tailscale rule (UDP 41641) already exists."
        fi
    fi
    if [[ -n "${DU_CUSTOM_UFW_PORTS:-}" ]]; then
        local -a env_custom_ports=()
        local port
        read -ra env_custom_ports <<< "${DU_CUSTOM_UFW_PORTS}"
        for port in "${env_custom_ports[@]}"; do
            if ! validate_ufw_port "$port"; then
                print_warning "Skipping invalid DU_CUSTOM_UFW_PORTS entry '$port' (expected <port>[/tcp|/udp])."
                log "Skipped invalid DU_CUSTOM_UFW_PORTS entry: $port"
                continue
            fi
            if ufw status | grep -qw "$port"; then
                print_info "Rule for $port already exists."
            else
                ufw allow "$port" comment "Custom port $port"
                print_success "Added rule for $port with comment 'Custom port $port'."
                log "Added UFW rule for $port via DU_CUSTOM_UFW_PORTS."
            fi
        done
    elif confirm "Add additional custom ports (e.g., 8080/tcp, 123/udp)?"; then
        while true; do
            local CUSTOM_PORTS # Make variable local to the loop
            read -rp "$(printf '%s' "${CYAN}Enter ports (space-separated, e.g., 8080/tcp 123/udp): ${NC}")" CUSTOM_PORTS
            if [[ -z "$CUSTOM_PORTS" ]]; then
                print_info "No custom ports entered. Skipping."
                break
            fi
            local valid=true
            for port in $CUSTOM_PORTS; do
                if ! validate_ufw_port "$port"; then
                    print_error "Invalid port format: $port. Use <port>[/tcp|/udp]."
                    valid=false
                    break
                fi
            done
            if [[ "$valid" == true ]]; then
                for port in $CUSTOM_PORTS; do
                    if ufw status | grep -qw "$port"; then
                        print_info "Rule for $port already exists."
                    else
                        local CUSTOM_COMMENT
                        read -rp "$(printf '%s' "${CYAN}Enter comment for $port (e.g., 'My App Port'): ${NC}")" CUSTOM_COMMENT
                        if [[ -z "$CUSTOM_COMMENT" ]]; then
                            CUSTOM_COMMENT="Custom port $port"
                        fi
                        # Sanitize comment to avoid breaking UFW command
                        CUSTOM_COMMENT=$(echo "$CUSTOM_COMMENT" | tr -d "'\"\\")
                        ufw allow "$port" comment "$CUSTOM_COMMENT"
                        print_success "Added rule for $port with comment '$CUSTOM_COMMENT'."
                        log "Added UFW rule for $port with comment '$CUSTOM_COMMENT'."
                    fi
                done
                break
            else
                print_info "Please try again."
            fi
        done
    fi

    # --- Enable IPv6 Support if Available ---
    if [[ -f /proc/net/if_inet6 ]]; then
        print_info "IPv6 detected. Ensuring UFW is configured for IPv6..."
        if grep -q '^IPV6=yes' /etc/default/ufw; then
            print_info "UFW IPv6 support is already enabled."
        else
            sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw
            if ! grep -q '^IPV6=yes' /etc/default/ufw; then
                echo "IPV6=yes" >> /etc/default/ufw
            fi
            print_success "Enabled IPv6 support in /etc/default/ufw."
            log "Enabled UFW IPv6 support."
        fi
    else
        print_info "No IPv6 detected on this system. Skipping UFW IPv6 configuration."
        log "UFW IPv6 configuration skipped as no kernel support was detected."
    fi

    # Add temporary rule for current SSH port
    if [[ -n "$PREVIOUS_SSH_PORT" && "$PREVIOUS_SSH_PORT" != "$SSH_PORT" ]]; then
        print_info "Temporarily adding UFW rule for current SSH port $PREVIOUS_SSH_PORT for transition..."
        if ! ufw status | grep -qw "$PREVIOUS_SSH_PORT/tcp"; then
            ufw limit "$PREVIOUS_SSH_PORT"/tcp comment 'Temporary SSH for transition'
        fi
    fi
    print_info "Enabling firewall..."
    if ! ufw --force enable; then
        print_error "Failed to enable UFW. Check 'journalctl -u ufw' for details."
        exit 1
    fi
    if ufw status | grep -q "Status: active"; then
        print_success "Firewall is active."
    else
        print_error "UFW failed to activate. Check 'journalctl -u ufw' for details."
        exit 1
    fi
    print_warning "ACTION REQUIRED: Check your VPS provider's edge firewall to allow opened ports (e.g., $SSH_PORT/tcp, 41641/udp for Tailscale)."
    ufw status verbose | tee -a "$LOG_FILE"
    log "Firewall configuration completed."
}

ensure_ufw_logfile() {
    local ufw_log="/var/log/ufw.log"
    local created=false
    if [[ ! -f "$ufw_log" ]]; then
        touch "$ufw_log"
        created=true
    fi
    if id -u syslog >/dev/null 2>&1 && getent group adm >/dev/null 2>&1; then
        chown syslog:adm "$ufw_log"
    elif getent group adm >/dev/null 2>&1; then
        chown root:adm "$ufw_log"
    else
        chown root:root "$ufw_log"
    fi
    chmod 640 "$ufw_log"
    if systemctl is-active --quiet rsyslog.service 2>/dev/null; then
        systemctl kill -s HUP rsyslog.service 2>/dev/null || true
    fi
    if [[ "$created" == true ]]; then
        print_info "Initialized $ufw_log with rsyslog-compatible permissions."
    fi
}

configure_fail2ban() {
    print_section "Fail2Ban Configuration"

    if ! dpkg -l fail2ban 2>/dev/null | grep -q ^ii || \
       ! dpkg -l nftables 2>/dev/null | grep -q ^ii || \
       ! dpkg -l python3-systemd 2>/dev/null | grep -q ^ii; then
        print_info "Installing Fail2Ban, nftables, and python3-systemd..."
        if ! apt-get install -y -qq fail2ban nftables python3-systemd; then
            print_error "Failed to install Fail2Ban, nftables, or python3-systemd."
            return 1
        fi
    fi

    # --- Collect User IPs to Ignore ---
    local -a IGNORE_IPS=("127.0.0.1/8" "::1") # Array for easier dedup.
    local -a INVALID_IPS=()
    local prompt_change=""

    # Auto-detect and offer to whitelist current SSH connection
    local DETECTED_IP=""
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        DETECTED_IP="${SSH_CONNECTION%% *}"
    fi
    if [[ -z "$DETECTED_IP" ]]; then
        local WHO_IP
        WHO_IP=$(who -m 2>/dev/null | awk '{print $NF}' | tr -d '()')
        if validate_ip_or_cidr "$WHO_IP"; then
            DETECTED_IP="$WHO_IP"
        fi
    fi
    if [[ -z "$DETECTED_IP" ]]; then
        local SS_IP
        SS_IP=$(ss -tnH state established '( dport = :22 or sport = :22 )' 2>/dev/null | head -n 1 | awk '{print $NF}' | cut -d: -f1 | cut -d] -f1)
        if validate_ip_or_cidr "$SS_IP"; then
             DETECTED_IP="$SS_IP"
        fi
    fi
    if [[ -n "$DETECTED_IP" ]]; then
        print_info "Detected SSH connection from: $DETECTED_IP"

        if confirm_with_env "DU_FAIL2BAN_WHITELIST_CURRENT_IP" "Whitelist your current IP ($DETECTED_IP) in Fail2Ban?" "n"; then
            IGNORE_IPS+=("$DETECTED_IP")
            print_success "Added your current IP to whitelist."
            log "Auto-whitelisted SSH connection IP: $DETECTED_IP"
        fi
        prompt_change=" additional"
    else
        print_warning "Could not auto-detect current SSH IP. (This is normal in some VM/sudo environments)"
        print_info "You can manually add your IP in the next step."
    fi

    if [[ -n "${DU_FAIL2BAN_IGNORE_IPS:-}" ]]; then
        local -a env_ignore_ips=()
        local ip
        read -ra env_ignore_ips <<< "${DU_FAIL2BAN_IGNORE_IPS}"
        for ip in "${env_ignore_ips[@]}"; do
            if validate_ip_or_cidr "$ip"; then
                IGNORE_IPS+=("$ip")
            else
                print_warning "Skipping invalid DU_FAIL2BAN_IGNORE_IPS entry '$ip'."
                log "Skipped invalid DU_FAIL2BAN_IGNORE_IPS entry: $ip"
            fi
        done
    elif [[ $VERBOSE != false ]] && \
        confirm "Add$prompt_change IP addresses or CIDR ranges to Fail2Ban ignore list (e.g., Tailscale)?"; then
        while true; do
            local -a WHITELIST_IPS=()
            log "Prompting user for IP addresses or CIDR ranges to whitelist via Fail2Ban ignore list..."
            printf '%s\n' "${CYAN}Enter IP addresses or CIDR ranges to whitelist, separated by spaces.${NC}"
            printf '%s\n' "Examples:"
            printf '  %-24s %s\n' "Single IP:" "192.168.1.100"
            printf '  %-24s %s\n' "CIDR Range:" "10.0.0.0/8"
            printf '  %-24s %s\n' "IPv6 Address:" "2606:4700::1111"
            printf '  %-24s %s\n' "Tailscale Range:" "100.64.0.0/10"
            read -ra WHITELIST_IPS -p "  > "
            if (( ${#WHITELIST_IPS[@]} == 0 )); then
                print_info "No IP addresses entered. Skipping."
                break
            fi
            local valid=true
            INVALID_IPS=()
            for ip in "${WHITELIST_IPS[@]}"; do
                if ! validate_ip_or_cidr "$ip"; then
                    valid=false
                    INVALID_IPS+=("$ip")
                fi
            done
            if [[ "$valid" == true ]]; then
                IGNORE_IPS+=( "${WHITELIST_IPS[@]}" )
                break
            else
                local s=""
                (( ${#INVALID_IPS[@]} > 1 )) && s="s" # Plural if > 1
                print_error "Invalid IP$s: ${INVALID_IPS[*]}"
                printf '%s\n\n' "Please try again. Leave blank to skip."
            fi
        done
    fi
    # Deduplicate final IGNORE_IPS
    if (( ${#IGNORE_IPS[@]} > 0 )); then
        local -A seen=()
        local -a unique=()
        for ip in "${IGNORE_IPS[@]}"; do
            if [[ ! -v seen[$ip] ]]; then
                seen[$ip]=1
                unique+=( "$ip" )
            fi
        done
        IGNORE_IPS=( "${unique[@]}" )
    fi
    if (( ${#IGNORE_IPS[@]} > 2 )); then
        local WHITELIST_STR
        printf -v WHITELIST_STR "Whitelisting:\n"
        for ip in "${IGNORE_IPS[@]:2}"; do # Skip first two entries in console output ("127.0.0.1/8" "::1").
            printf -v WHITELIST_STR "%s  %s\n" "$WHITELIST_STR" "$ip"
        done
        print_info "$WHITELIST_STR"
    fi

    # Optional ufw-probes port-scan jail (disabled by default to avoid spoofed pre-handshake SYN bans)
    local UFW_PROBES_ENABLED="false"
    print_info "Note: UFW already drops traffic to closed ports, and [sshd] protects SSH after real failed logins."
    print_info "Optional 'ufw-probes' jail bans port scanners across all ports, but spoofed SYN packets could ban non-whitelisted IPs."
    if confirm_with_env "DU_FAIL2BAN_UFW_PROBES" "Enable optional Fail2Ban 'ufw-probes' port-scan jail? (Whitelist your admin IP first if enabling)" "n"; then
        UFW_PROBES_ENABLED="true"
        print_warning "Enabled 'ufw-probes' jail. Ensure your static/VPN admin IPs are included in 'ignoreip'."
        log "Enabled optional Fail2Ban ufw-probes jail."
    else
        log "Fail2Ban ufw-probes jail left disabled (default)."
    fi

    # --- Define Desired Configurations ---
    local UFW_PROBES_CONFIG
    UFW_PROBES_CONFIG=$(cat <<'EOF'
[Definition]
# Match blocked inbound TCP SYN probes in /var/log/ufw.log (ignores spoofable stateless UDP traffic)
failregex = \[UFW BLOCK\] IN=.* OUT=.* SRC=<HOST> .* PROTO=TCP .* SYN
ignoreregex =
EOF
)

    local NFTABLES_ALLPORTS_LOCAL
    NFTABLES_ALLPORTS_LOCAL=$(cat <<'EOF'
[Init]
# Ensure Fail2Ban silently drops packets
blocktype = drop
# Drop all protocols for a banned IP (older Fail2Ban versions)
nftables_match =

[Definition]
# Drop all protocols for a banned IP (newer Fail2Ban versions)
rule_match-allports =
EOF
)

    local JAIL_LOCAL_CONFIG
    JAIL_LOCAL_CONFIG=$(cat <<EOF
[DEFAULT]
ignoreip = ${IGNORE_IPS[*]}
bantime = 1d
findtime = 10m
maxretry = 5
banaction = nftables-allports

[sshd]
enabled = true
port = $SSH_PORT
backend = systemd

# Optional jail monitoring UFW logs for rejected TCP SYN port-scan packets.
# Disabled by default because pre-handshake SYN source IPs can be spoofed unless admin IPs are whitelisted in ignoreip.
[ufw-probes]
enabled = $UFW_PROBES_ENABLED
port = all
filter = ufw-probes
logpath = /var/log/ufw.log
maxretry = 3
EOF
)

    local UFW_FILTER_PATH="/etc/fail2ban/filter.d/ufw-probes.conf"
    local JAIL_LOCAL_PATH="/etc/fail2ban/jail.local"
    local NFTABLES_LOCAL_PATH="/etc/fail2ban/action.d/nftables-allports.local"

    # --- Ensure the log file exists and has rsyslog permissions ---
    ensure_ufw_logfile

    # --- Idempotency Check ---
    if [[ -f "$UFW_FILTER_PATH" && -f "$JAIL_LOCAL_PATH" && -f "$NFTABLES_LOCAL_PATH" ]] && \
       cmp -s "$UFW_FILTER_PATH" <<<"$UFW_PROBES_CONFIG" && \
       cmp -s "$JAIL_LOCAL_PATH" <<<"$JAIL_LOCAL_CONFIG" && \
       cmp -s "$NFTABLES_LOCAL_PATH" <<<"$NFTABLES_ALLPORTS_LOCAL"; then
        print_info "Fail2Ban is already configured correctly. Skipping."
        log "Fail2Ban configuration is already correct."
        return 0
    fi

    # --- Apply Configuration ---
    print_info "Applying new Fail2Ban configuration..."
    mkdir -p /etc/fail2ban/filter.d /etc/fail2ban/action.d
    rm -f /etc/fail2ban/action.d/nftables-common.local 2>/dev/null || true
    echo "$UFW_PROBES_CONFIG" > "$UFW_FILTER_PATH"
    echo "$JAIL_LOCAL_CONFIG" > "$JAIL_LOCAL_PATH"
    echo "$NFTABLES_ALLPORTS_LOCAL" > "$NFTABLES_LOCAL_PATH"

    # --- Restart and Verify Fail2ban ---
    print_info "Enabling and restarting Fail2Ban to apply new rules..."
    systemctl enable fail2ban
    systemctl restart fail2ban
    sleep 2

    if systemctl is-active --quiet fail2ban; then
        print_success "Fail2Ban is active with the new configuration."
        fail2ban-client status | tee -a "$LOG_FILE"

        # Show how to add IPs later
        if (( ${#INVALID_IPS[@]} > 0 )) || confirm "Show instructions for adding IPs later?" "n"; then
            printf "\n"
            if [[ $VERBOSE == false ]]; then
                printf '%s\n' "${PURPLE}ℹ Fail2Ban ignore list modification:${NC}"
            fi
            print_info "To add more IP addresses to Fail2Ban ignore list later:"
            printf "%s1. Edit the configuration file:%s\n" "$CYAN" "$NC"
            printf "   %ssudo nano /etc/fail2ban/jail.local%s\n" "$BOLD" "$NC"
            printf "%s2. Update the 'ignoreip' line under [DEFAULT]:%s\n" "$CYAN" "$NC"
            printf "   %signoreip = 127.0.0.1/8 ::1 YOUR_IP_HERE%s\n" "$BOLD" "$NC"
            printf "%s3. Restart Fail2Ban:%s\n" "$CYAN" "$NC"
            printf "   %ssudo systemctl restart fail2ban%s\n" "$BOLD" "$NC"
            printf "%s4. Verify the configuration:%s\n" "$CYAN" "$NC"
            printf "   %ssudo fail2ban-client status%s\n" "$BOLD" "$NC"
            printf "\n"
            log "Displayed post-installation Fail2Ban instructions."
        fi
    else
        print_error "Fail2Ban service failed to start. Check 'journalctl -u fail2ban' for errors."
        FAILED_SERVICES+=("fail2ban")
    fi
    log "Fail2Ban configuration completed."
}

configure_crowdsec() {
    print_section "CrowdSec Configuration"

    # Check if already installed
    if command -v crowdsec >/dev/null 2>&1; then
        print_info "CrowdSec is already installed."
    else
        print_info "Setting up CrowdSec repository..."
        if ! curl -s https://install.crowdsec.net | sh >> "$LOG_FILE" 2>&1; then
             print_error "Failed to setup CrowdSec repository."
             return 1
        fi

        print_info "Installing CrowdSec agent..."
        if ! apt-get update -qq || ! apt-get install -y -qq crowdsec; then
            print_error "Failed to install CrowdSec."
            return 1
        fi
        print_success "CrowdSec agent installed."
    fi

    # Install Firewall Bouncer
    if ! dpkg -l crowdsec-firewall-bouncer-iptables | grep -q ^ii; then
        print_info "Installing CrowdSec Firewall Bouncer (iptables/UFW support)..."
        if ! apt-get install -y -qq crowdsec-firewall-bouncer-iptables; then
             print_warning "Failed to install firewall bouncer. CrowdSec will detect but NOT block attacks."
        else
             print_success "CrowdSec Firewall Bouncer installed."
        fi
    else
        print_info "CrowdSec Firewall Bouncer already installed."
    fi

    # Core Collections
    print_info "Installing base collections (Linux & Iptables)..."
    if cscli collections install crowdsecurity/linux crowdsecurity/iptables 2>&1 | tee -a "$LOG_FILE"; then
        print_success "Base collections installed."
    else
        print_warning "Failed to install base collections. Check logs."
    fi

    # UFW Log Acquisition (Parity with Fail2Ban)
    mkdir -p /etc/crowdsec/acquis.d
    print_info "Configuring UFW log acquisition..."
    ensure_ufw_logfile
    cat <<EOF > /etc/crowdsec/acquis.d/ufw.yaml
filenames:
  - /var/log/ufw.log
labels:
  type: syslog
EOF
    print_success "Added /var/log/ufw.log to CrowdSec acquisition."

    # Optional Additional Collections
    if [[ -n "${DU_CROWDSEC_COLLECTIONS:-}" ]]; then
        local -a env_collections=()
        local col
        read -ra env_collections <<< "${DU_CROWDSEC_COLLECTIONS}"
        for col in "${env_collections[@]}"; do
            print_info "Installing CrowdSec collection '$col'..."
            if cscli collections install "$col" 2>&1 | tee -a "$LOG_FILE"; then
                print_success "Collection $col installed."
            else
                print_warning "Failed to install CrowdSec collection '$col'."
            fi
        done
    elif confirm "Install additional CrowdSec collections (e.g., Nginx, Apache, HTTP-CVE)?" "n"; then
        while true; do
            printf '\n'
            print_info "Browse collections at: https://app.crowdsec.net/hub/collections"
            local COLLECTION_NAME
            read -rp "$(printf '%s' "${CYAN}Enter collection name (e.g. crowdsecurity/nginx) or 'done': ${NC}")" COLLECTION_NAME

            [[ "$COLLECTION_NAME" == "done" || -z "$COLLECTION_NAME" ]] && break

            print_info "Installing $COLLECTION_NAME..."
            if cscli collections install "$COLLECTION_NAME" 2>&1 | tee -a "$LOG_FILE"; then
                print_success "Collection $COLLECTION_NAME installed."

                # Interactive Acquisition Setup
                if confirm "Configure log file monitoring for $COLLECTION_NAME?" "y"; then
                    local LOG_PATH LOG_TYPE
                    print_info "Example Log Path: /var/log/nginx/*.log"
                    read -rp "$(printf '%s' "${CYAN}Enter log file path: ${NC}")" LOG_PATH

                    print_info "Example Label Type: nginx (must match the collection's parser)"
                    read -rp "$(printf '%s' "${CYAN}Enter label type: ${NC}")" LOG_TYPE

                    if [[ -n "$LOG_PATH" && -n "$LOG_TYPE" ]]; then
                        # Sanitize filename from the type
                        local SAFE_NAME=${LOG_TYPE//[^a-zA-Z0-9]/_}
                        local ACQUIS_FILE="/etc/crowdsec/acquis.d/${SAFE_NAME}.yaml"

                        mkdir -p /etc/crowdsec/acquis.d
                        cat <<EOF > "$ACQUIS_FILE"
filenames:
  - $LOG_PATH
labels:
  type: $LOG_TYPE
EOF
                        print_success "Acquisition configured: $ACQUIS_FILE"
                        log "Created custom acquisition for $COLLECTION_NAME at $ACQUIS_FILE"
                    else
                        print_warning "Skipped acquisition config due to empty input."
                    fi
                fi
            else
                print_error "Failed to install $COLLECTION_NAME. Check spelling or connection."
            fi
        done
    fi

    # Enrollment
    if [[ -n "${DU_CROWDSEC_ENROLL_KEY:-}" ]]; then
        print_info "Enrolling instance in CrowdSec Console via DU_CROWDSEC_ENROLL_KEY..."
        if cscli console enroll "${DU_CROWDSEC_ENROLL_KEY}" >> "$LOG_FILE" 2>&1; then
            print_success "Instance enrolled successfully."
        else
            print_warning "CrowdSec Console enrollment failed. Check log for details."
        fi
    elif confirm "Enroll this instance in the CrowdSec Console (optional)?" "n"; then
        local ENROLL_KEY
        while true; do
            read -rp "$(printf '%s' "${CYAN}Enter your CrowdSec Enrollment Key: ${NC}")" ENROLL_KEY
            if [[ -n "$ENROLL_KEY" ]]; then
                print_info "Enrolling instance..."
                if cscli console enroll "$ENROLL_KEY" 2>&1 | tee -a "$LOG_FILE"; then
                    print_success "Instance enrolled successfully."
                    break
                else
                    print_error "Enrollment failed. Check the key and try again."
                    if confirm "Skip enrollment?" "n"; then break; fi
                fi
            else
                print_error "Key cannot be empty."
            fi
        done
    fi

    # Reload to ensure everything is active
    systemctl restart crowdsec
    print_info "Restarted CrowdSec service to apply configurations."
    print_success "CrowdSec configuration completed."

    # Help Section
    printf '\n%s\n' "${YELLOW}CrowdSec Quick Reference:${NC}"
    printf "  %-30s %s\n" "sudo cscli metrics" "# View local metrics"
    printf "  %-30s %s\n" "sudo cscli decisions list" "# View active bans/decisions"
    printf "  %-30s %s\n" "sudo cscli bouncers list" "# Check bouncer status"
    printf "  %-30s %s\n" "sudo cscli collections list" "# View installed collections"
    printf "  %-30s %s\n" "sudo cscli parsers list" "# View installed parsers"
    printf "  %-30s %s\n" "sudo cscli scenarios list" "# View active scenarios"
    printf "  %-30s %s\n" "sudo cscli alerts list" "# View recent alerts"
    printf "  %-30s %s\n" "sudo cscli hub update && sudo cscli hub upgrade" "# Update CrowdSec scenarios"
    printf '\n'
    log "CrowdSec configuration completed."
}

configure_auto_updates() {
    print_section "Automatic Security Updates"
    if confirm_with_env "DU_ENABLE_AUTO_UPDATES" "Enable automatic security updates via unattended-upgrades?" "n"; then
        if ! dpkg -l unattended-upgrades | grep -q ^ii; then
            print_error "unattended-upgrades package is not installed."
            exit 1
        fi
        # Check for existing unattended-upgrades configuration
        if [[ -f /etc/apt/apt.conf.d/50unattended-upgrades ]] && grep -q "Unattended-Upgrade::Allowed-Origins" /etc/apt/apt.conf.d/50unattended-upgrades; then
            print_info "Existing unattended-upgrades configuration found. Verify with 'cat /etc/apt/apt.conf.d/50unattended-upgrades'."
        fi
        print_info "Configuring unattended upgrades..."
        echo "unattended-upgrades unattended-upgrades/enable_auto_updates boolean true" | debconf-set-selections
        DEBIAN_FRONTEND=noninteractive dpkg-reconfigure -f noninteractive unattended-upgrades
        print_success "Automatic security updates enabled."
    else
        print_info "Skipping automatic security updates."
    fi
    log "Automatic updates configuration completed."
}

configure_secure_dns() {
    print_section "Secure DNS Configuration (DNS-over-TLS)"

    if ! confirm_with_env "DU_ENABLE_SECURE_DNS" "Configure secure, encrypted DNS (Quad9 + Cloudflare fallback) and disable local tracking protocols?" "n"; then
        print_info "Skipping secure DNS configuration."
        log "Secure DNS skipped by user."
        return 0
    fi

    # Ensure systemd-resolved is installed and active
    if ! command -v systemd-resolve >/dev/null 2>&1 && ! command -v resolvectl >/dev/null 2>&1; then
         print_warning "systemd-resolved is not installed on this system."
         if confirm "Install and enable systemd-resolved to handle encrypted DNS?" "y"; then
             if ! apt-get install -y -qq systemd-resolved; then
                 print_error "Failed to install systemd-resolved."
                 log "Failed to install systemd-resolved for secure DNS."
                 return 0
             fi
         else
             print_info "Skipping secure DNS setup."
             log "Secure DNS skipped (systemd-resolved not installed)."
             return 0
         fi
    fi

    print_info "Backing up current resolved config (if exists)..."
    if [[ -f /etc/systemd/resolved.conf ]]; then
        cp /etc/systemd/resolved.conf "$BACKUP_DIR/resolved.conf.backup"
        log "Backed up /etc/systemd/resolved.conf"
    fi

    print_info "Applying secure DNS settings (Quad9 with Cloudflare Fallback)..."
    # Using Domains=~. forces global DNS to override DHCP interface-specific DNS safely
    mkdir -p /etc/systemd/resolved.conf.d
    tee /etc/systemd/resolved.conf.d/99-secure-dns.conf > /dev/null <<SECURE_DNS_CONFIG
[Resolve]
DNS=9.9.9.9#dns.quad9.net 149.112.112.112#dns.quad9.net 2620:fe::fe#dns.quad9.net 2620:fe::9#dns.quad9.net
FallbackDNS=1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com 2606:4700:4700::1111#cloudflare-dns.com 2606:4700:4700::1001#cloudflare-dns.com
Domains=~.
DNSSEC=allow-downgrade
DNSOverTLS=opportunistic
MulticastDNS=no
LLMNR=no
SECURE_DNS_CONFIG

    print_info "Enabling and restarting systemd-resolved..."
    systemctl enable --now systemd-resolved
    systemctl restart systemd-resolved

    # Ensure the OS is actually pointing to systemd-resolved for DNS queries
    if [[ ! -L /etc/resolv.conf ]] || [[ "$(readlink /etc/resolv.conf)" != "../run/systemd/resolve/stub-resolv.conf" && "$(readlink /etc/resolv.conf)" != "/run/systemd/resolve/stub-resolv.conf" ]]; then
        print_info "Symlinking /etc/resolv.conf to the secure stub resolver..."
        # Attempt to unlock the file if it's protected (common on VPS providers)
        chattr -i /etc/resolv.conf 2>/dev/null || true

        if rm -f /etc/resolv.conf 2>/dev/null; then
            ln -s /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf || true
        else
            print_warning "Could not modify /etc/resolv.conf (locked by provider). Secure DNS may not apply locally."
        fi
    fi

    print_success "Secure DNS configured and activated."
    log "Secure DNS (Quad9+Cloudflare DoT) successfully configured with Domains=~. override."
}

configure_kernel_hardening() {
    print_section "Kernel Parameter Hardening (sysctl)"
    if ! confirm_with_env "DU_ENABLE_KERNEL_HARDENING" "Apply recommended kernel security settings (sysctl)?" "n"; then
        print_info "Skipping kernel hardening."
        log "Kernel hardening skipped by user."
        return 0
    fi

    # Detect the main network interface
    local MAIN_IFACE
    MAIN_IFACE=$(ip route show default | awk '/default/ {print $5}' | head -1)

    # Fallback to IPv6 default route if IPv4 is missing
    if [[ -z "$MAIN_IFACE" ]]; then
        MAIN_IFACE=$(ip -6 route show default | awk '/default/ {print $5}' | head -1)
    fi

    # Fallback just in case
    MAIN_IFACE=${MAIN_IFACE:-eth0}

    log "Detected main interface for sysctl SLAAC fix: $MAIN_IFACE"

    local KERNEL_HARDENING_CONFIG
    KERNEL_HARDENING_CONFIG=$(mktemp "${RUN_TMP_DIR:-/tmp}/sysctl_hardening.XXXXXX")
    # create the config in a temporary file
    tee "$KERNEL_HARDENING_CONFIG" > /dev/null <<KERNEL_HARDENING_CONFIG
# Recommended Security Settings managed by du_setup.sh
# For details, see: https://www.kernel.org/doc/Documentation/sysctl/

# --- IPV4 Networking ---
# Protect against IP spoofing
net.ipv4.conf.default.rp_filter=1
net.ipv4.conf.all.rp_filter=1
# Block SYN-FLOOD attacks
net.ipv4.tcp_syncookies=1
# Ignore ICMP redirects
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.default.accept_redirects=0
net.ipv4.conf.all.secure_redirects=1
net.ipv4.conf.default.secure_redirects=1
# Ignore source-routed packets
net.ipv4.conf.all.accept_source_route=0
net.ipv4.conf.default.accept_source_route=0
# Log martian packets (packets with impossible source addresses)
net.ipv4.conf.all.log_martians=1
net.ipv4.conf.default.log_martians=1

# --- IPV6 Networking (if enabled) ---
net.ipv6.conf.all.accept_redirects=0
net.ipv6.conf.default.accept_redirects=0
net.ipv6.conf.all.accept_source_route=0
net.ipv6.conf.default.accept_source_route=0

# --- IPv6 SLAAC Fix for Docker ---
# Allow IPv6 SLAAC to function while Docker forwarding is enabled
net.ipv6.conf.all.accept_ra=2
net.ipv6.conf.default.accept_ra=2
net.ipv6.conf.${MAIN_IFACE}.accept_ra=2

# --- Kernel Security ---
# Enable ASLR (Address Space Layout Randomization) for better security
kernel.randomize_va_space=2
# Restrict access to kernel pointers in /proc to prevent leaks
kernel.kptr_restrict=2
# Restrict access to dmesg for unprivileged users
kernel.dmesg_restrict=1
# Restrict ptrace scope to prevent process injection attacks
kernel.yama.ptrace_scope=1

# --- Filesystem Security ---
# Protect against TOCTOU (Time-of-Check to Time-of-Use) race conditions
fs.protected_hardlinks=1
fs.protected_symlinks=1
KERNEL_HARDENING_CONFIG

    local SYSCTL_CONF_FILE="/etc/sysctl.d/99-du-hardening.conf"

    # Idempotency check: only update if the file doesn't exist or has changed
    if [[ -f "$SYSCTL_CONF_FILE" ]] && cmp -s "$KERNEL_HARDENING_CONFIG" "$SYSCTL_CONF_FILE"; then
        print_info "Kernel security settings are already configured correctly."
        rm -f "$KERNEL_HARDENING_CONFIG"
        log "Kernel hardening settings already in place."
        return 0
    fi

    print_info "Applying settings to $SYSCTL_CONF_FILE..."
    # Move the new config into place
    mv "$KERNEL_HARDENING_CONFIG" "$SYSCTL_CONF_FILE"
    chmod 644 "$SYSCTL_CONF_FILE"

    print_info "Loading new settings..."
    if sysctl -p "$SYSCTL_CONF_FILE" >/dev/null 2>&1; then
        print_success "Kernel security settings applied successfully."
        log "Applied kernel hardening settings."
    else
        print_error "Failed to apply kernel settings. Check for kernel compatibility."
        log "sysctl -p failed for kernel hardening config."
    fi
}

discover_docker_container_port() {
    local host_port="$1"
    if ! command -v docker >/dev/null 2>&1 || ! systemctl is-active --quiet docker 2>/dev/null; then
        printf '%s\n' "$host_port"
        return 0
    fi
    local detected=""
    detected=$(docker ps --format '{{.Ports}}' 2>/dev/null \
        | tr ',' '\n' \
        | grep -v '127\.0\.0\.1:' \
        | sed -nE "s/.*:${host_port}->([0-9]+)\/tcp.*/\1/p" \
        | head -n 1 || true)
    printf '%s\n' "${detected:-$host_port}"
}

upsert_ufw_managed_block() {
    local rules_file="$1"
    local new_block="$2"
    local marker_begin="# BEGIN UFW AND DOCKER (managed by du_setup.sh)"
    local marker_end="# END UFW AND DOCKER (managed by du_setup.sh)"
    local tmp_out
    tmp_out=$(mktemp "${RUN_TMP_DIR:-/tmp}/ufw_rules.XXXXXX")

    awk -v mb="$marker_begin" -v me="$marker_end" '
        $0 == mb { skip = 1; next }
        $0 == me { skip = 0; next }
        !skip { lines[++n] = $0 }
        END {
            while (n > 0 && lines[n] ~ /^[[:space:]]*$/) n--
            for (i = 1; i <= n; i++) print lines[i]
        }
    ' "$rules_file" > "$tmp_out"

    printf '\n%s\n' "$new_block" >> "$tmp_out"

    if cmp -s "$tmp_out" "$rules_file"; then
        rm -f "$tmp_out"
        return 1
    fi

    cat "$tmp_out" > "$rules_file"
    rm -f "$tmp_out"
    return 0
}

configure_docker_ufw_hardening() {
    # Part A: Always display explicit Docker + UFW port-binding security notice
    printf '\n'
    print_warning "SECURITY NOTICE: Docker + UFW Firewall Behavior"
    print_info "By default, publishing container ports with '-p 8080:8080' modifies iptables/ip6tables"
    print_info "directly and BYPASSES UFW incoming rules, exposing the port to the public internet."
    print_info "Best practice: Bind internal container ports to localhost:"
    printf '  %s\n\n' "${CYAN}docker run -p 127.0.0.1:8080:8080 ...${NC}"

    # Part B: Optional DOCKER-USER firewall chain hardening in UFW
    local after_rules="/etc/ufw/after.rules"
    local after6_rules="/etc/ufw/after6.rules"
    if ! [[ -f "$after_rules" ]]; then
        print_warning "/etc/ufw/after.rules not found. Skipping UFW DOCKER-USER hardening."
        return 0
    fi

    local ipv6_enabled=false
    if [[ -f "$after6_rules" ]] && grep -q '^IPV6=yes' /etc/default/ufw 2>/dev/null; then
        ipv6_enabled=true
    fi

    # Match DNAT conntrack state after UFW route evaluation so published container ports (-p)
    # on any current or future Docker bridge require an explicit 'ufw route allow' rule,
    # without trusting bridge name prefixes (like br-+) or static subnet lists.
    local desired_v4_block desired_v6_block
    desired_v4_block=$(cat <<'EOF'
# BEGIN UFW AND DOCKER (managed by du_setup.sh)
*filter
:ufw-user-forward - [0:0]
:ufw-docker-logging-deny - [0:0]
:DOCKER-USER - [0:0]
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A DOCKER-USER -m conntrack --ctstate INVALID -j DROP
-A DOCKER-USER -j ufw-user-forward
-A DOCKER-USER -m conntrack --ctstate DNAT -j ufw-docker-logging-deny
-A DOCKER-USER -j RETURN
-A ufw-docker-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW DOCKER BLOCK] "
-A ufw-docker-logging-deny -j DROP
COMMIT
# END UFW AND DOCKER (managed by du_setup.sh)
EOF
)

    desired_v6_block=$(cat <<'EOF'
# BEGIN UFW AND DOCKER (managed by du_setup.sh)
*filter
:ufw6-user-forward - [0:0]
:ufw6-docker-logging-deny - [0:0]
:DOCKER-USER - [0:0]
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A DOCKER-USER -m conntrack --ctstate INVALID -j DROP
-A DOCKER-USER -j ufw6-user-forward
-A DOCKER-USER -m conntrack --ctstate DNAT -j ufw6-docker-logging-deny
-A DOCKER-USER -j RETURN
-A ufw6-docker-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW DOCKER BLOCK] "
-A ufw6-docker-logging-deny -j DROP
COMMIT
# END UFW AND DOCKER (managed by du_setup.sh)
EOF
)

    if ! confirm_with_env "DU_DOCKER_UFW_HARDEN" "Harden UFW (DOCKER-USER chain) so published Docker container ports cannot bypass UFW?" "y"; then
        print_info "Skipping UFW DOCKER-USER hardening. Remember to bind container ports to 127.0.0.1!"
        log "UFW DOCKER-USER hardening skipped by user."
        return 0
    fi

    local after_backup after6_backup="" changed=false
    after_backup="$BACKUP_DIR/ufw_after.rules.backup_$(date +%Y%m%d_%H%M%S)"
    cp "$after_rules" "$after_backup"
    if upsert_ufw_managed_block "$after_rules" "$desired_v4_block"; then
        changed=true
    fi

    if [[ "$ipv6_enabled" == true ]]; then
        after6_backup="$BACKUP_DIR/ufw_after6.rules.backup_$(date +%Y%m%d_%H%M%S)"
        cp "$after6_rules" "$after6_backup"
        if upsert_ufw_managed_block "$after6_rules" "$desired_v6_block"; then
            changed=true
        fi
    fi

    if [[ "$changed" == false ]]; then
        rm -f "$after_backup" "${after6_backup:-}" 2>/dev/null || true
        print_info "UFW DOCKER-USER firewall hardening is already configured and up to date."
        DOCKER_UFW_HARDENED=true
        return 0
    fi

    print_info "Reloading UFW to activate DOCKER-USER rules..."
    if ! ufw reload >> "$LOG_FILE" 2>&1; then
        print_error "UFW reload failed with DOCKER-USER rules. Restoring original UFW after.rules..."
        cp "$after_backup" "$after_rules"
        if [[ -n "$after6_backup" && -f "$after6_backup" ]]; then
            cp "$after6_backup" "$after6_rules"
        fi
        ufw reload >> "$LOG_FILE" 2>&1 || true
        log "UFW DOCKER-USER hardening failed on reload; restored backups."
        return 0
    fi

    DOCKER_UFW_HARDENED=true
    print_success "UFW DOCKER-USER firewall hardening enabled (IPv4/IPv6)."
    log "Enabled UFW DOCKER-USER firewall hardening."

    # Offer to allow forwarded traffic for HTTP/HTTPS mapped against the container destination port
    if ufw status | grep -qw "80/tcp"; then
        if confirm "HTTP (80/tcp) is open on the host. Also allow public routed traffic to a Docker container for HTTP?" "n"; then
            local default_http_cport http_cport=""
            default_http_cport=$(discover_docker_container_port "80")
            while true; do
                read -rp "$(printf '%s' "${CYAN}Enter the internal container port for HTTP (e.g., 8080 for '-p 80:8080') [default: ${default_http_cport}]: ${NC}")" http_cport
                http_cport="${http_cport:-$default_http_cport}"
                if [[ "$http_cport" =~ ^[0-9]+$ ]] && (( http_cport >= 1 && http_cport <= 65535 )); then
                    break
                fi
                print_error "Invalid port '$http_cport'. Enter a TCP port between 1 and 65535."
            done
            ufw route allow proto tcp from any to any port "$http_cport" comment 'Docker HTTP' >> "$LOG_FILE" 2>&1 || true
            print_success "Added UFW route rule for Docker container destination port ${http_cport}/tcp (HTTP)."
        fi
    fi
    if ufw status | grep -qw "443/tcp"; then
        if confirm "HTTPS (443/tcp) is open on the host. Also allow public routed traffic to a Docker container for HTTPS?" "n"; then
            local default_https_cport https_cport=""
            default_https_cport=$(discover_docker_container_port "443")
            while true; do
                read -rp "$(printf '%s' "${CYAN}Enter the internal container port for HTTPS (e.g., 8443 for '-p 443:8443') [default: ${default_https_cport}]: ${NC}")" https_cport
                https_cport="${https_cport:-$default_https_cport}"
                if [[ "$https_cport" =~ ^[0-9]+$ ]] && (( https_cport >= 1 && https_cport <= 65535 )); then
                    break
                fi
                print_error "Invalid port '$https_cport'. Enter a TCP port between 1 and 65535."
            done
            ufw route allow proto tcp from any to any port "$https_cport" comment 'Docker HTTPS' >> "$LOG_FILE" 2>&1 || true
            print_success "Added UFW route rule for Docker container destination port ${https_cport}/tcp (HTTPS)."
        fi
    fi

    print_info "To publicly expose a Docker container port later (use the INTERNAL container port, e.g. 8080 for '-p 80:8080'):"
    printf '  %s\n\n' "${CYAN}sudo ufw route allow proto tcp from any to any port <CONTAINER_PORT>${NC}"
}

install_docker() {
    if ! confirm_with_env "DU_INSTALL_DOCKER" "Install Docker Engine (Optional)?" "n"; then
        print_info "Skipping Docker installation."
        return 0
    fi
    print_section "Docker Installation"
    if command -v docker >/dev/null 2>&1; then
        print_info "Docker already installed."
        if ! is_pkg_installed skopeo; then
            print_info "Installing skopeo for container image inspection..."
            apt-get install -y -qq skopeo 2>/dev/null || true
        fi
        configure_docker_ufw_hardening
        install_dtop_optional
        return 0
    fi
    print_info "Removing old container runtimes..."
    apt-get remove -y -qq docker docker-engine docker.io containerd runc 2>/dev/null || true
    print_info "Adding Docker's official GPG key and repository..."
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL "https://download.docker.com/linux/${ID}/gpg" | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    chmod a+r /etc/apt/keyrings/docker.gpg
    # shellcheck source=/dev/null
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/${ID} $(. /etc/os-release && echo "$VERSION_CODENAME") stable" > /etc/apt/sources.list.d/docker.list
    print_info "Installing Docker packages and skopeo..."
    if ! apt-get update -qq || ! apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin skopeo; then
        print_error "Docker package installation failed. Once the script is complete, manually check and install it."
        DOCKER_INSTALL_WARN=true
        return 0
    fi
    print_info "Adding '$USERNAME' to docker group..."
    getent group docker >/dev/null || groupadd docker
    if ! groups "$USERNAME" | grep -qw docker; then
        usermod -aG docker "$USERNAME"
        print_success "User '$USERNAME' added to docker group."
    else
        print_info "User '$USERNAME' is already in docker group."
    fi
    print_info "Configuring Docker daemon..."
    local NEW_DOCKER_CONFIG
    NEW_DOCKER_CONFIG=$(mktemp "${RUN_TMP_DIR:-/tmp}/docker_daemon.XXXXXX")
    tee "$NEW_DOCKER_CONFIG" > /dev/null <<DAEMONFILE
{
    "log-driver": "json-file",
    "log-opts": {
        "max-size": "10m",
        "max-file": "5",
        "compress": "true"
    },
    "live-restore": true,
    "ipv6": true,
    "ip6tables": true,
    "experimental": true,
    "dns": [
        "9.9.9.9",
        "1.1.1.1",
        "2620:fe::fe",
        "2606:4700:4700::1111"
    ],
    "default-address-pools": [
        {
            "base": "172.20.0.0/16",
            "size": 24
        },
        {
            "base": "fd00::/80",
            "size": 96
        }
    ],
    "userland-proxy": false,
    "default-ulimits": {
        "nofile": {
            "Name": "nofile",
            "Hard": 64000,
            "Soft": 64000
        }
    },
    "features": {
        "buildkit": true
    }
}
DAEMONFILE
    mkdir -p /etc/docker
    if [[ -f /etc/docker/daemon.json ]] && cmp -s "$NEW_DOCKER_CONFIG" /etc/docker/daemon.json; then
        print_info "Docker daemon configuration already correct. Skipping."
        rm -f "$NEW_DOCKER_CONFIG"
    else
        mv "$NEW_DOCKER_CONFIG" /etc/docker/daemon.json
        chmod 644 /etc/docker/daemon.json
    fi
    systemctl daemon-reload
    systemctl enable --now docker

    # Apply Docker + UFW security warning and DOCKER-USER firewall guard BEFORE smoke test
    # so transient image-pull failures never leave a running Docker daemon unhardened.
    configure_docker_ufw_hardening

    print_info "Running Docker sanity check..."
    if sudo -u "$USERNAME" docker run --rm hello-world 2>&1 | tee -a "$LOG_FILE" | grep -q "Hello from Docker"; then
        print_success "Docker sanity check passed."
    else
        print_error "Docker hello-world test failed. Please verify installation once the script is complete."
        DOCKER_SANITY_WARN=true
    fi
    print_warning "NOTE: '$USERNAME' must log out and back in to use Docker without sudo."
    log "Docker installation completed."

    # Offer dtop installation
    install_dtop_optional
}

install_dtop_optional() {
    if sudo sh -c 'command -v dtop' >/dev/null 2>&1 || command -v dtop >/dev/null 2>&1; then
        print_info "dtop is already installed."
        return 0
    fi
    if ! confirm_with_env "DU_INSTALL_DTOP" "Install 'dtop' (Docker container monitoring TUI)?" "n"; then
        print_info "Skipping dtop installation."
        return 0
    fi
    print_info "Installing dtop for user '$USERNAME'..."
    local DTOP_INSTALLER
    DTOP_INSTALLER=$(mktemp /tmp/dtop-installer.XXXXXX)
    DTOP_TMP_INSTALLER="$DTOP_INSTALLER"
    if ! curl -fsSL "https://github.com/amir20/dtop/releases/latest/download/dtop-installer.sh" -o "$DTOP_INSTALLER"; then
        print_warning "Failed to download dtop installer. Continuing setup..."
        log "Failed to download dtop installer."
        rm -f "$DTOP_INSTALLER"
        DTOP_TMP_INSTALLER=""
        return 0
    fi
    chmod 755 "$DTOP_INSTALLER"
    local USER_HOME
    USER_HOME=$(getent passwd "$USERNAME" | cut -d: -f6)
    local USER_LOCAL_BIN="$USER_HOME/.local/bin"
    if [[ ! -d "$USER_LOCAL_BIN" ]]; then
        print_info "Creating $USER_LOCAL_BIN..."
        if ! sudo -u "$USERNAME" mkdir -p "$USER_LOCAL_BIN"; then
            print_warning "Failed to create $USER_LOCAL_BIN. Skipping dtop."
            rm -f "$DTOP_INSTALLER"
            DTOP_TMP_INSTALLER=""
            return 0
        fi
    fi
    # shellcheck disable=SC2024
    if sudo -u "$USERNAME" bash "$DTOP_INSTALLER" < /dev/null >> "$LOG_FILE" 2>&1; then
        # Verify installation
        if [[ -f "$USER_LOCAL_BIN/dtop" ]]; then
            sudo -u "$USERNAME" chmod +x "$USER_LOCAL_BIN/dtop"
            local BASHRC="$USER_HOME/.bashrc"
            if [[ -f "$BASHRC" ]] && ! grep -q "\.local/bin" "$BASHRC"; then
                print_info "Adding ~/.local/bin to PATH in $BASHRC..."
                {
                    echo ''
                    echo '# Add local bin to PATH'
                    # shellcheck disable=SC2016
                    echo 'if [ -d "$HOME/.local/bin" ]; then PATH="$HOME/.local/bin:$PATH"; fi'
                } | sudo -u "$USERNAME" tee -a "$BASHRC" > /dev/null
                if grep -q "\.local/bin" "$BASHRC"; then
                    print_info "PATH configuration updated successfully."
                else
                    print_warning "Failed to update PATH, but dtop is still installed."
                fi
            fi
            print_success "dtop installed successfully to $USER_LOCAL_BIN."
            log "dtop installed to $USER_LOCAL_BIN for user $USERNAME"
        else
            print_warning "dtop installer finished, but binary not found at $USER_LOCAL_BIN/dtop"
            log "dtop binary missing after user installation attempt."
        fi
    else
        print_warning "dtop installation script failed. Continuing setup..."
        log "dtop installation script failed."
    fi
    rm -f "$DTOP_INSTALLER"
    DTOP_TMP_INSTALLER=""
}

configure_mesh_vpn() {
    if [[ -n "${DU_VPN:-}" ]]; then
        case "${DU_VPN,,}" in
            tailscale|1)
                install_tailscale
                return 0
                ;;
            netbird|2)
                install_netbird
                return 0
                ;;
            both|3)
                install_tailscale
                install_netbird
                return 0
                ;;
            none|skip|4)
                print_info "Skipping Mesh VPN installation (DU_VPN=${DU_VPN})."
                log "Mesh VPN installation skipped via DU_VPN=${DU_VPN}."
                return 0
                ;;
            *)
                print_warning "Invalid DU_VPN value '${DU_VPN}' (expected none|tailscale|netbird|both)."
                ;;
        esac
    fi

    # Bypass for automated runs when DU_VPN is unset/invalid
    if [[ "$VERBOSE" == "false" ]]; then
        print_info "Quiet mode enabled. Skipping interactive Mesh VPN setup."
        log "Mesh VPN setup skipped due to quiet mode."
        return 0
    fi

    print_section "Mesh VPN Configuration"
    printf '%s\n' "${CYAN}Choose a Mesh VPN to install and configure (Optional):${NC}"
    printf '  1) Tailscale (Recommended, widely used)\n'
    printf '  2) NetBird (Open-source WireGuard alternative)\n'
    printf '  3) Both Tailscale and NetBird\n'
    printf '  4) Skip VPN setup\n'

    local VPN_CHOICE
    read -rp "$(printf '%s' "${CYAN}Enter choice (1-4) [4]: ${NC}")" VPN_CHOICE
    VPN_CHOICE=${VPN_CHOICE:-4}

    case "$VPN_CHOICE" in
        1)
            install_tailscale
            ;;
        2)
            install_netbird
            ;;
        3)
            install_tailscale
            install_netbird
            ;;
        *)
            print_info "Skipping Mesh VPN installation."
            log "Mesh VPN installation skipped by user."
            ;;
    esac
}

apply_configured_tailscale_flags_if_connected() {
    local tmp_dir="$1"
    [[ -n "${DU_TAILSCALE_FLAGS:-}" ]] || return 0

    local -a raw_ts_flags=() ts_set_flags=()
    local flag
    read -ra raw_ts_flags <<< "${DU_TAILSCALE_FLAGS}"
    for flag in "${raw_ts_flags[@]}"; do
        case "$flag" in
            --ssh|--advertise-exit-node|--accept-dns|--accept-routes)
                ts_set_flags+=("$flag")
                ;;
            *)
                print_warning "Ignoring unsupported DU_TAILSCALE_FLAGS option '$flag'."
                ;;
        esac
    done

    (( ${#ts_set_flags[@]} > 0 )) || return 0

    # Use 'tailscale set' on already-connected nodes so specified flags apply idempotently
    # without requiring --auth-key or resetting existing non-default preferences.
    print_info "Applying configured DU_TAILSCALE_FLAGS to connected Tailscale node: ${ts_set_flags[*]}"
    if tailscale set --operator="$USERNAME" "${ts_set_flags[@]}"; then
        local ts_flags_str="${ts_set_flags[*]}"
        printf '%s\n' "${ts_flags_str//--/}" > "${tmp_dir}/tailscale_flags"
        print_success "Applied Tailscale options: ${ts_set_flags[*]}"
        log "Applied DU_TAILSCALE_FLAGS via 'tailscale set': ${ts_set_flags[*]}"
    else
        print_warning "Failed to apply DU_TAILSCALE_FLAGS (${ts_set_flags[*]}) via 'tailscale set'."
        log "Failed to apply DU_TAILSCALE_FLAGS via 'tailscale set': ${ts_set_flags[*]}"
    fi
}

install_tailscale() {
    print_section "Tailscale VPN Installation and Configuration"
    local tmp_dir="${RUN_TMP_DIR:-/tmp}"

    # Check if Tailscale is already installed and active
    if command -v tailscale >/dev/null 2>&1; then
        if systemctl is-active --quiet tailscaled && tailscale ip >/dev/null 2>&1; then
            local TS_IPS TS_IPV4
            TS_IPS=$(tailscale ip 2>/dev/null || echo "Unknown")
            TS_IPV4=$(echo "$TS_IPS" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -1 || echo "Unknown")
            print_success "Service tailscaled is active and connected. Node IPv4 in tailnet: $TS_IPV4"
            echo "$TS_IPS" > "${tmp_dir}/tailscale_ips.txt"
            apply_configured_tailscale_flags_if_connected "$tmp_dir"
            return 0
        else
            print_warning "Service tailscaled is installed but not active or connected."
        fi
    else
        print_info "Installing Tailscale..."
        local ts_installer="${tmp_dir}/tailscale_install.sh"
        # Gracefully handle download failures
        if ! curl -fsSL https://tailscale.com/install.sh -o "$ts_installer"; then
            print_error "Failed to download the Tailscale installation script."
            print_info "After setup completes, please try installing it manually: curl -fsSL https://tailscale.com/install.sh | sh"
            rm -f "$ts_installer" # Clean up partial download
            TAILSCALE_INSTALL_WARN=true
            return 0 # Exit the function without exiting the main script
        fi

        # Execute the downloaded script with 'sh'
        if ! sh "$ts_installer"; then
            print_error "Tailscale installation script failed to execute."
            log "Tailscale installation failed."
            rm -f "$ts_installer" # Clean up
            TAILSCALE_INSTALL_WARN=true
            return 0 # Exit the function gracefully
        fi

        rm -f "$ts_installer" # Clean up successful install
        print_success "Tailscale installation complete."
        log "Tailscale installation completed."
    fi

    if systemctl is-active --quiet tailscaled && tailscale ip >/dev/null 2>&1; then
        local TS_IPS TS_IPV4
        TS_IPS=$(tailscale ip 2>/dev/null || echo "Unknown")
        TS_IPV4=$(echo "$TS_IPS" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -1 || echo "Unknown")
        print_info "Tailscale is already connected. Node IPv4 in tailnet: $TS_IPV4"
        echo "$TS_IPS" > "${tmp_dir}/tailscale_ips.txt"
        apply_configured_tailscale_flags_if_connected "$tmp_dir"
        return 0
    fi

    if [[ -z "${DU_TAILSCALE_AUTH_KEY:-}" ]] && ! confirm "Configure Tailscale now?"; then
        print_info "You can configure Tailscale later by running: sudo tailscale up"
        print_info "If you are using a custom Tailscale server, use: sudo tailscale up --login-server=<your_server_url>"
        return 0
    fi

    local TS_CONNECTION="1"
    local AUTH_KEY=""
    local LOGIN_SERVER=""

    if [[ -n "${DU_TAILSCALE_AUTH_KEY:-}" ]]; then
        print_info "Configuring Tailscale connection via environment settings..."
        AUTH_KEY="${DU_TAILSCALE_AUTH_KEY}"
        if [[ -n "${DU_TAILSCALE_LOGIN_SERVER:-}" ]]; then
            if [[ "${DU_TAILSCALE_LOGIN_SERVER}" =~ ^https://[a-zA-Z0-9.-]+(:[0-9]+)?$ ]]; then
                LOGIN_SERVER="${DU_TAILSCALE_LOGIN_SERVER}"
                TS_CONNECTION="2"
            else
                print_error "Invalid DU_TAILSCALE_LOGIN_SERVER '${DU_TAILSCALE_LOGIN_SERVER}'. Must start with https://."
                return 0
            fi
        elif [[ ! "$AUTH_KEY" =~ ^tskey-auth- ]]; then
            print_error "Invalid DU_TAILSCALE_AUTH_KEY format (standard Tailscale keys must start with 'tskey-auth-')."
            return 0
        fi
    else
        print_info "Configuring Tailscale connection..."
        printf '%s\n' "${CYAN}Choose Tailscale connection method:${NC}"
        printf '  1) Standard Tailscale (requires pre-auth key from https://login.tailscale.com/admin )\n'
        printf '  2) Custom Tailscale server (requires server URL and pre-auth key)\n'
        read -rp "$(printf '%s' "${CYAN}Enter choice (1-2) [1]: ${NC}")" TS_CONNECTION
        TS_CONNECTION=${TS_CONNECTION:-1}
        if [[ "$TS_CONNECTION" == "2" ]]; then
            while true; do
                read -rp "$(printf '%s' "${CYAN}Enter Tailscale server URL (e.g., https://ts.mydomain.cloud): ${NC}")" LOGIN_SERVER
                if [[ "$LOGIN_SERVER" =~ ^https://[a-zA-Z0-9.-]+(:[0-9]+)?$ ]]; then break; else print_error "Invalid URL. Must start with https://. Try again."; fi
            done
        fi
        while true; do
            read -rsp "$(printf '%s' "${CYAN}Enter Tailscale pre-auth key: ${NC}")" AUTH_KEY
            printf '\n'
            if [[ "$TS_CONNECTION" == "1" && "$AUTH_KEY" =~ ^tskey-auth- ]]; then break
            elif [[ "$TS_CONNECTION" == "2" && -n "$AUTH_KEY" ]]; then
                print_warning "Ensure the pre-auth key is valid for your custom Tailscale server ($LOGIN_SERVER)."
                break
            else
                print_error "Invalid key format. For standard connection, key must start with 'tskey-auth-'. For custom server, key cannot be empty."
            fi
        done
    fi

    local -a ts_cmd=("tailscale" "up")
    local TS_COMMAND_SAFE="tailscale up"
    if [[ "$TS_CONNECTION" == "2" && -n "$LOGIN_SERVER" ]]; then
        ts_cmd+=("--login-server=$LOGIN_SERVER")
        TS_COMMAND_SAFE="$TS_COMMAND_SAFE --login-server=$LOGIN_SERVER"
    fi
    ts_cmd+=("--auth-key=$AUTH_KEY" "--operator=$USERNAME")
    TS_COMMAND_SAFE="$TS_COMMAND_SAFE --auth-key=REDACTED --operator=$USERNAME"

    print_info "Connecting to Tailscale with: $TS_COMMAND_SAFE"
    if ! "${ts_cmd[@]}"; then
        print_warning "Failed to connect to Tailscale. Possible issues: invalid pre-auth key, network restrictions, or server unavailability."
        print_info "Please run the following command manually after resolving the issue:"
        printf '%s\n' "${CYAN}  $TS_COMMAND_SAFE${NC}"
        log "Tailscale connection failed: $TS_COMMAND_SAFE"
    else
        # Verify connection status with retries
        local RETRIES=3
        local DELAY=5
        local CONNECTED=false
        local TS_IPS TS_IPV4
        for ((i=1; i<=RETRIES; i++)); do
            if tailscale ip >/dev/null 2>&1; then
                TS_IPS=$(tailscale ip 2>/dev/null || echo "Unknown")
                TS_IPV4=$(echo "$TS_IPS" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -1 || echo "Unknown")
                if [[ -n "$TS_IPV4" && "$TS_IPV4" != "Unknown" ]]; then
                    CONNECTED=true
                    break
                fi
            fi
            print_info "Waiting for Tailscale to connect ($i/$RETRIES)..."
            sleep "$DELAY"
        done
        if $CONNECTED; then
            print_success "Tailscale connected successfully. Node IPv4 in tailnet: $TS_IPV4"
            log "Tailscale connected: $TS_COMMAND_SAFE"
            # Store connection details for summary
            echo "${LOGIN_SERVER:-https://controlplane.tailscale.com}" > "${tmp_dir}/tailscale_server"
            echo "$TS_IPS" > "${tmp_dir}/tailscale_ips.txt"
            echo "None" > "${tmp_dir}/tailscale_flags"
        else
            print_warning "Tailscale connection attempt succeeded, but no IPs assigned."
            print_info "Please verify with 'tailscale ip' and run the following command manually if needed:"
            printf '%s\n' "${CYAN}  $TS_COMMAND_SAFE${NC}"
            log "Tailscale connection not verified: $TS_COMMAND_SAFE"
            tailscale status > "${tmp_dir}/tailscale_status.txt" 2>&1
            log "Tailscale status output saved to ${tmp_dir}/tailscale_status.txt for debugging"
        fi
    fi

    # --- Configure Additional Flags ---
    local -a ts_extra_flags=()
    if [[ -n "${DU_TAILSCALE_FLAGS:-}" ]]; then
        local -a raw_ts_flags=()
        local flag
        read -ra raw_ts_flags <<< "${DU_TAILSCALE_FLAGS}"
        for flag in "${raw_ts_flags[@]}"; do
            case "$flag" in
                --ssh|--advertise-exit-node|--accept-dns|--accept-routes)
                    ts_extra_flags+=("$flag")
                    ;;
                *)
                    print_warning "Ignoring unsupported DU_TAILSCALE_FLAGS option '$flag'."
                    ;;
            esac
        done
    elif [[ "$VERBOSE" != "false" ]]; then
        local TS_FLAG_CHOICES=""
        print_info "Select additional Tailscale options to configure (comma-separated, e.g., 1,3):"
        printf '%s\n' "${CYAN}  1) SSH (--ssh) - WARNING: May restrict server access to Tailscale connections only${NC}"
        printf '%s\n' "${CYAN}  2) Advertise as Exit Node (--advertise-exit-node)${NC}"
        printf '%s\n' "${CYAN}  3) Accept DNS (--accept-dns)${NC}"
        printf '%s\n' "${CYAN}  4) Accept Routes (--accept-routes)${NC}"
        printf '%s\n' "${CYAN}  Enter numbers (1-4) or leave blank to skip:${NC}"
        read -rp "  " TS_FLAG_CHOICES
        if [[ -n "$TS_FLAG_CHOICES" ]]; then
            if echo "$TS_FLAG_CHOICES" | grep -q "1"; then
                ts_extra_flags+=("--ssh")
            fi
            if echo "$TS_FLAG_CHOICES" | grep -q "2"; then
                ts_extra_flags+=("--advertise-exit-node")
            fi
            if echo "$TS_FLAG_CHOICES" | grep -q "3"; then
                ts_extra_flags+=("--accept-dns")
            fi
            if echo "$TS_FLAG_CHOICES" | grep -q "4"; then
                ts_extra_flags+=("--accept-routes")
            fi
        fi
    fi

    if (( ${#ts_extra_flags[@]} > 0 )); then
        ts_cmd=("tailscale" "up")
        TS_COMMAND_SAFE="tailscale up"
        if [[ "$TS_CONNECTION" == "2" && -n "$LOGIN_SERVER" ]]; then
            ts_cmd+=("--login-server=$LOGIN_SERVER")
            TS_COMMAND_SAFE="$TS_COMMAND_SAFE --login-server=$LOGIN_SERVER"
        fi
        ts_cmd+=("--auth-key=$AUTH_KEY" "--operator=$USERNAME" "${ts_extra_flags[@]}")
        TS_COMMAND_SAFE="$TS_COMMAND_SAFE --auth-key=REDACTED --operator=$USERNAME ${ts_extra_flags[*]}"
        print_info "Reconfiguring Tailscale with additional options: $TS_COMMAND_SAFE"
        if ! "${ts_cmd[@]}"; then
            print_warning "Failed to reconfigure Tailscale with additional options."
            print_info "Please run the following command manually after resolving the issue:"
            printf '%s\n' "${CYAN}  $TS_COMMAND_SAFE${NC}"
            log "Tailscale reconfiguration failed: $TS_COMMAND_SAFE"
        else
            # Verify reconfiguration status with retries
            local RETRIES=3
            local DELAY=5
            local CONNECTED=false
            local TS_IPS TS_IPV4
            for ((i=1; i<=RETRIES; i++)); do
                if tailscale ip >/dev/null 2>&1; then
                    TS_IPS=$(tailscale ip 2>/dev/null || echo "Unknown")
                    TS_IPV4=$(echo "$TS_IPS" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -1 || echo "Unknown")
                    if [[ -n "$TS_IPV4" && "$TS_IPV4" != "Unknown" ]]; then
                        CONNECTED=true
                        break
                    fi
                fi
                print_info "Waiting for Tailscale to connect ($i/$RETRIES)..."
                sleep "$DELAY"
            done
            if $CONNECTED; then
                print_success "Tailscale reconfigured with additional options. Node IPv4 in tailnet: $TS_IPV4"
                log "Tailscale reconfigured: $TS_COMMAND_SAFE"
                # Store flags and IPs for summary
                local ts_flags_str="${ts_extra_flags[*]}"
                printf '%s\n' "${ts_flags_str//--/}" > "${tmp_dir}/tailscale_flags"
                echo "$TS_IPS" > "${tmp_dir}/tailscale_ips.txt"
            else
                print_warning "Tailscale reconfiguration attempt succeeded, but no IPs assigned."
                print_info "Please verify with 'tailscale ip' and run the following command manually if needed:"
                printf '%s\n' "${CYAN}  $TS_COMMAND_SAFE${NC}"
                log "Tailscale reconfiguration not verified: $TS_COMMAND_SAFE"
                tailscale status > "${tmp_dir}/tailscale_status.txt" 2>&1
                log "Tailscale status output saved to ${tmp_dir}/tailscale_status.txt for debugging"
            fi
        fi
    else
        print_info "No additional Tailscale options selected."
        log "No additional Tailscale options applied."
    fi
    print_success "Tailscale setup complete."
    print_info "Verify status: tailscale ip"
    log "Tailscale setup completed."
}

install_netbird() {
    print_section "NetBird VPN Installation and Configuration"
    local tmp_dir="${RUN_TMP_DIR:-/tmp}"

    # Check if NetBird is already installed
    if command -v netbird >/dev/null 2>&1; then
        if systemctl is-active --quiet netbird && netbird status 2>/dev/null | grep -q "Connected"; then
            local NB_IPV4
            NB_IPV4=$(ip -4 addr show wt0 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1 | head -1 || echo "Unknown")
            print_success "NetBird is active and connected. Node IPv4: $NB_IPV4"
            echo "$NB_IPV4" > "${tmp_dir}/netbird_ips.txt"
            return 0
        else
            print_warning "NetBird is installed but not active or connected."
        fi
    else
        print_info "Adding NetBird repository and installing package..."
        local -a missing_nb_deps=()
        local dep
        for dep in ca-certificates curl gnupg; do
            is_pkg_installed "$dep" || missing_nb_deps+=("$dep")
        done
        if [[ ${#missing_nb_deps[@]} -gt 0 ]]; then
            if ! apt-get install -y -qq "${missing_nb_deps[@]}"; then
                print_error "Failed to install dependencies for NetBird."
                NETBIRD_INSTALL_WARN=true
                return 0
            fi
        fi

        curl -sSL https://pkgs.netbird.io/debian/public.key | gpg --dearmor --output /usr/share/keyrings/netbird-archive-keyring.gpg 2>/dev/null
        echo 'deb [signed-by=/usr/share/keyrings/netbird-archive-keyring.gpg] https://pkgs.netbird.io/debian stable main' | tee /etc/apt/sources.list.d/netbird.list >/dev/null

        if ! apt-get update -qq || ! apt-get install -y -qq netbird; then
            print_error "Failed to install NetBird package."
            log "NetBird installation failed."
            NETBIRD_INSTALL_WARN=true
            return 0
        fi
        print_success "NetBird installation complete."
        log "NetBird installation completed."
    fi

    if [[ -z "${DU_NETBIRD_SETUP_KEY:-}" ]] && ! confirm "Configure NetBird now?"; then
        print_info "You can configure NetBird later by running: sudo netbird up"
        return 0
    fi

    local NB_CONNECTION="1"
    local SETUP_KEY=""
    local MANAGEMENT_URL=""

    if [[ -n "${DU_NETBIRD_SETUP_KEY:-}" ]]; then
        print_info "Configuring NetBird connection via environment settings..."
        SETUP_KEY="${DU_NETBIRD_SETUP_KEY}"
        if [[ -n "${DU_NETBIRD_MANAGEMENT_URL:-}" ]]; then
            if [[ "${DU_NETBIRD_MANAGEMENT_URL}" =~ ^https?://[a-zA-Z0-9.-]+(:[0-9]+)?$ ]]; then
                MANAGEMENT_URL="${DU_NETBIRD_MANAGEMENT_URL}"
                NB_CONNECTION="2"
            else
                print_error "Invalid DU_NETBIRD_MANAGEMENT_URL '${DU_NETBIRD_MANAGEMENT_URL}'."
                return 0
            fi
        fi
    else
        print_info "Configuring NetBird connection..."
        printf '%s\n' "${CYAN}Choose NetBird connection method:${NC}"
        printf '  1) Standard NetBird Cloud (requires setup key from https://app.netbird.io/setup-keys )\n'
        printf '  2) Custom/Self-hosted NetBird server (requires server URL and setup key)\n'

        read -rp "$(printf '%s' "${CYAN}Enter choice (1-2) [1]: ${NC}")" NB_CONNECTION
        NB_CONNECTION=${NB_CONNECTION:-1}

        if [[ "$NB_CONNECTION" == "2" ]]; then
            while true; do
                read -rp "$(printf '%s' "${CYAN}Enter NetBird management URL (e.g., https://netbird.mydomain.com:33073): ${NC}")" MANAGEMENT_URL
                if [[ "$MANAGEMENT_URL" =~ ^https?://[a-zA-Z0-9.-]+(:[0-9]+)?$ ]]; then break; else print_error "Invalid URL. Try again."; fi
            done
        fi

        while true; do
            read -rsp "$(printf '%s' "${CYAN}Enter NetBird setup key: ${NC}")" SETUP_KEY
            printf '\n'
            if [[ -n "$SETUP_KEY" ]]; then break; else print_error "Setup key cannot be empty."; fi
        done
    fi

    local -a nb_cmd=("netbird" "up" "--setup-key" "$SETUP_KEY")
    local NB_COMMAND_SAFE="netbird up --setup-key REDACTED"
    if [[ "$NB_CONNECTION" == "2" && -n "$MANAGEMENT_URL" ]]; then
        nb_cmd+=("--management-url" "$MANAGEMENT_URL")
        NB_COMMAND_SAFE="$NB_COMMAND_SAFE --management-url $MANAGEMENT_URL"
    fi

    print_info "Connecting to NetBird with: $NB_COMMAND_SAFE"

    if ! "${nb_cmd[@]}"; then
        print_warning "Failed to connect to NetBird. Check setup key or network."
        log "NetBird connection failed: $NB_COMMAND_SAFE"
    else
        # Verify connection
        local RETRIES=3 DELAY=5 CONNECTED=false NB_IPV4=""
        for ((i=1; i<=RETRIES; i++)); do
            if netbird status 2>/dev/null | grep -q "Connected"; then
                NB_IPV4=$(ip -4 addr show wt0 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1 | head -1 || echo "Unknown")
                if [[ -n "$NB_IPV4" && "$NB_IPV4" != "Unknown" ]]; then
                    CONNECTED=true
                    break
                fi
            fi
            print_info "Waiting for NetBird to connect ($i/$RETRIES)..."
            sleep "$DELAY"
        done

        if $CONNECTED; then
            print_success "NetBird connected successfully. Node IPv4 in VPN: $NB_IPV4"
            log "NetBird connected: $NB_COMMAND_SAFE"
            echo "${MANAGEMENT_URL:-https://api.netbird.io}" > "${tmp_dir}/netbird_server"
            echo "$NB_IPV4" > "${tmp_dir}/netbird_ips.txt"
        else
            print_warning "NetBird connection attempt finished, but could not verify IP."
            log "NetBird connection not verified: $NB_COMMAND_SAFE"
        fi
    fi
}

setup_backup() {
    print_section "Backup Configuration (rsync over SSH)"

    if ! confirm "Configure rsync-based backups to a remote SSH server?"; then
        print_info "Skipping backup configuration."
        log "Backup configuration skipped by user."
        return 0
    fi

    # --- Pre-flight Check ---
    if [[ -z "$USERNAME" ]] || ! id "$USERNAME" >/dev/null 2>&1; then
        print_error "Cannot configure backup: valid admin user ('$USERNAME') not found."
        log "Backup configuration failed: USERNAME variable not set or user does not exist."
        return 1
    fi

    local ROOT_SSH_DIR="/root/.ssh"
    local ROOT_SSH_KEY="$ROOT_SSH_DIR/id_ed25519"
    local BACKUP_SCRIPT_PATH="/root/run_backup.sh"
    local EXCLUDE_FILE_PATH="/root/rsync_exclude.txt"
    local CRON_MARKER="#-*- installed by du_setup script -*-"

    # --- Generate SSH Key for Root ---
    if [[ ! -f "$ROOT_SSH_KEY" ]]; then
        print_info "Generating a dedicated SSH key for root's backup job..."
        mkdir -p "$ROOT_SSH_DIR" && chmod 700 "$ROOT_SSH_DIR"
        ssh-keygen -t ed25519 -f "$ROOT_SSH_KEY" -N "" -q
        chown -R root:root "$ROOT_SSH_DIR"
        print_success "Root SSH key generated at $ROOT_SSH_KEY"
        log "Generated root SSH key for backups."
    else
        print_info "Existing root SSH key found at $ROOT_SSH_KEY."
    fi

    # --- Collect Backup Destination Details with Retry Loops ---
    local BACKUP_DEST BACKUP_PORT REMOTE_BACKUP_PATH SSH_COPY_ID_FLAGS=""

    while true; do
        read -rp "$(printf '%s' "${CYAN}Enter backup destination (e.g., u12345@u12345.your-storagebox.de): ${NC}")" BACKUP_DEST
        if [[ "$BACKUP_DEST" =~ ^[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+$ ]]; then break; else print_error "Invalid format. Expected user@host. Please try again."; fi
    done

    while true; do
        read -rp "$(printf '%s' "${CYAN}Enter destination SSH port (Hetzner uses 23) [22]: ${NC}")" BACKUP_PORT
        BACKUP_PORT=${BACKUP_PORT:-22}
        if [[ "$BACKUP_PORT" =~ ^[0-9]+$ && "$BACKUP_PORT" -ge 1 && "$BACKUP_PORT" -le 65535 ]]; then break; else print_error "Invalid port. Must be between 1 and 65535. Please try again."; fi
    done

    while true; do
        read -rp "$(printf '%s' "${CYAN}Enter remote backup path (e.g., /home/my_backups/): ${NC}")" REMOTE_BACKUP_PATH
        if [[ "$REMOTE_BACKUP_PATH" =~ ^/[^[:space:]]*/$ ]]; then break; else print_error "Invalid path. Must start and end with '/' and contain no spaces. Please try again."; fi
    done

    print_info "Backup target set to: ${BACKUP_DEST}:${REMOTE_BACKUP_PATH} on port ${BACKUP_PORT}"

    # --- Hetzner Specific Handling ---
    if confirm "Is this backup destination a Hetzner Storage Box (requires special -s flag for key copy)?"; then
        SSH_COPY_ID_FLAGS="-s"
        print_info "Hetzner Storage Box mode enabled. Using '-s' for ssh-copy-id."
    fi

    # --- Handle SSH Key Copy ---
    printf '%s\n' "${CYAN}Choose how to copy the root SSH key:${NC}"
    printf '  1) Automate with password (requires sshpass, password stored briefly in memory)\n'
    printf '  2) Manual copy (recommended)\n'
    read -rp "$(printf '%s' "${CYAN}Enter choice (1-2) [2]: ${NC}")" KEY_COPY_CHOICE
    KEY_COPY_CHOICE=${KEY_COPY_CHOICE:-2}
    if [[ "$KEY_COPY_CHOICE" == "1" ]]; then
        if ! command -v sshpass >/dev/null 2>&1; then
            print_info "Installing sshpass for automated key copying..."
            if ! apt-get install -y -qq sshpass; then
                print_warning "Failed to install sshpass. Falling back to manual copy."
                KEY_COPY_CHOICE=2
            fi
        fi
        if [[ "$KEY_COPY_CHOICE" == "1" ]]; then
            local ssh_copy_log="${RUN_TMP_DIR:-/tmp}/ssh-copy-id.log"
            local -a ssh_copy_args=("-p" "$BACKUP_PORT" "-i" "$ROOT_SSH_KEY.pub")
            if [[ -n "$SSH_COPY_ID_FLAGS" ]]; then
                ssh_copy_args+=("$SSH_COPY_ID_FLAGS")
            fi
            ssh_copy_args+=("$BACKUP_DEST")
            read -rsp "$(printf '%s' "${CYAN}Enter password for $BACKUP_DEST: ${NC}")" BACKUP_PASSWORD; printf '\n'
            # Ensure ~/.ssh/ exists on remote for Hetzner
            if [[ -n "$SSH_COPY_ID_FLAGS" ]]; then
                ssh -p "$BACKUP_PORT" "$BACKUP_DEST" "mkdir -p ~/.ssh && chmod 700 ~/.ssh" 2>/dev/null || print_warning "Failed to create ~/.ssh on remote server."
            fi
            if SSHPASS="$BACKUP_PASSWORD" sshpass -e ssh-copy-id "${ssh_copy_args[@]}" 2>&1 | tee "$ssh_copy_log"; then
                print_success "SSH key copied successfully."
            else
                print_error "Automated SSH key copy failed. Error details in $ssh_copy_log."
                print_info "Please verify the password and ensure ~/.ssh/authorized_keys is writable on the remote server."
                KEY_COPY_CHOICE=2
            fi
        fi
    fi
    if [[ "$KEY_COPY_CHOICE" == "2" ]]; then
        print_warning "ACTION REQUIRED: Copy the root SSH key to the backup destination."
        printf 'This will allow the root user to connect without a password for automated backups.\n'
        printf '%s' "${YELLOW}The root user's public key is:${NC}"; cat "${ROOT_SSH_KEY}.pub"; printf '\n'
        printf '%s\n' "${YELLOW}Run the following command from this server's terminal to copy the key:${NC}"
        printf '%s\n' "${CYAN}ssh-copy-id -p \"${BACKUP_PORT}\" -i \"${ROOT_SSH_KEY}.pub\" ${SSH_COPY_ID_FLAGS} \"${BACKUP_DEST}\"${NC}"; printf '\n'
        if [[ -n "$SSH_COPY_ID_FLAGS" ]]; then
            print_info "For Hetzner, ensure ~/.ssh/ exists on the remote server: ssh -p \"$BACKUP_PORT\" \"$BACKUP_DEST\" \"mkdir -p ~/.ssh && chmod 700 ~/.ssh\""
        fi
    fi

    # --- SSH Connection Test ---
    if confirm "Test SSH connection to the backup destination (recommended)?"; then
        print_info "Testing SSH connection (timeout: 10 seconds)..."
        if [[ ! -f "$ROOT_SSH_DIR/known_hosts" ]] || ! grep -q "$BACKUP_DEST" "$ROOT_SSH_DIR/known_hosts"; then
            print_warning "SSH key may not be copied yet. Connection test may fail."
        fi
        local test_command="ssh -p \"$BACKUP_PORT\" -o BatchMode=yes -o ConnectTimeout=10 \"$BACKUP_DEST\" true"
        if [[ -n "$SSH_COPY_ID_FLAGS" ]]; then
            test_command="sftp -P \"$BACKUP_PORT\" -o BatchMode=yes -o ConnectTimeout=10 \"$BACKUP_DEST\" <<< 'quit'"
        fi
        if eval "$test_command" 2>/dev/null; then
            print_success "SSH connection to backup destination successful!"
        else
            print_error "SSH connection test failed. Please ensure the key was copied correctly and the port is open."
            print_info "  - Copy key: ssh-copy-id -p \"$BACKUP_PORT\" -i \"$ROOT_SSH_KEY.pub\" $SSH_COPY_ID_FLAGS \"$BACKUP_DEST\""
            print_info "  - Check port: nc -zv $(echo "$BACKUP_DEST" | cut -d'@' -f2) \"$BACKUP_PORT\""
            print_info "  - Ensure key is in ~/.ssh/authorized_keys on the backup server."
            if [[ -n "$SSH_COPY_ID_FLAGS" ]]; then
                print_info "  - For Hetzner, ensure ~/.ssh/ exists: ssh -p \"$BACKUP_PORT\" \"$BACKUP_DEST\" \"mkdir -p ~/.ssh && chmod 700 ~/.ssh\""
            fi
        fi
    fi

    # --- Collect Backup Source Directories ---
    local BACKUP_DIRS_ARRAY=()
    while true; do
        print_info "Enter the full paths of directories to back up, separated by spaces."
        read -rp "$(printf '%s' "${CYAN}Default is '/home/${USERNAME}/'. Press Enter for default or provide your own: ${NC}")" -a user_input_dirs

        if [ ${#user_input_dirs[@]} -eq 0 ]; then
            BACKUP_DIRS_ARRAY=("/home/${USERNAME}/")
            break
        fi

        local all_valid=true
        for dir in "${user_input_dirs[@]}"; do
            if [[ ! "$dir" =~ ^/ ]]; then
                print_error "Invalid path: '$dir'. All paths must be absolute (start with '/'). Please try again."
                all_valid=false
                break
            fi
        done

        if [[ "$all_valid" == true ]]; then
            BACKUP_DIRS_ARRAY=("${user_input_dirs[@]}")
            break
        fi
    done
    # Convert array to a space-separated string for the backup script
    local BACKUP_DIRS_STRING="${BACKUP_DIRS_ARRAY[*]}"
    print_info "Directories to be backed up: $BACKUP_DIRS_STRING"

    # --- Create Exclude File ---
    print_info "Creating rsync exclude file at $EXCLUDE_FILE_PATH..."
    tee "$EXCLUDE_FILE_PATH" > /dev/null <<'EOF'
# Default Exclusions
.cache/
.docker/
.local/
.npm/
.ssh/
.vscode-server/
*.log
*.tmp
node_modules/
.bashrc
.bash_history
.bash_logout
.cloud-locale-test.skip
.profile
.wget-hsts
EOF
    if confirm "Add more directories/files to the exclude list?"; then
        read -rp "$(printf '%s' "${CYAN}Enter items separated by spaces (e.g., Videos/ 'My Documents/'): ${NC}")" -a extra_excludes
        for item in "${extra_excludes[@]}"; do echo "$item" >> "$EXCLUDE_FILE_PATH"; done
    fi
    chmod 600 "$EXCLUDE_FILE_PATH"
    print_success "Rsync exclude file created."

    # --- Collect Cron Schedule ---
    local CRON_SCHEDULE="5 3 * * *"
    print_info "Enter a cron schedule for the backup. Use https://crontab.guru for help."
    read -rp "$(printf '%s' "${CYAN}Enter schedule (default: daily at 3:05 AM) [${CRON_SCHEDULE}]: ${NC}")" input
    CRON_SCHEDULE="${input:-$CRON_SCHEDULE}"
    if ! echo "$CRON_SCHEDULE" | grep -qE '^((\*\/)?[0-9,-]+|\*)\s+(((\*\/)?[0-9,-]+|\*)\s+){3}((\*\/)?[0-9,-]+|\*|[0-6])$'; then
        print_error "Invalid cron expression. Using default: ${CRON_SCHEDULE}"
    fi

    # --- Collect Notification Details ---
    local NOTIFICATION_SETUP="none" NTFY_URL="" NTFY_TOKEN="" DISCORD_WEBHOOK=""
    if confirm "Enable backup status notifications?"; then
        printf '%s' "${CYAN}Select notification method: 1) ntfy.sh  2) Discord  [1]: ${NC}"; read -r n_choice
        if [[ "$n_choice" == "2" ]]; then
            NOTIFICATION_SETUP="discord"
            read -rp "$(printf '%s' "${CYAN}Enter Discord Webhook URL: ${NC}")" DISCORD_WEBHOOK
            if [[ ! "$DISCORD_WEBHOOK" =~ ^https://discord.com/api/webhooks/ ]]; then
                print_error "Invalid Discord webhook URL."
                log "Invalid Discord webhook URL provided."
                return 1
            fi
        else
            NOTIFICATION_SETUP="ntfy"
            read -rp "$(printf '%s' "${CYAN}Enter ntfy URL/topic (e.g., https://ntfy.sh/my-backups): ${NC}")" NTFY_URL
            read -rp "$(printf '%s' "${CYAN}Enter ntfy Access Token (optional): ${NC}")" NTFY_TOKEN
            if [[ ! "$NTFY_URL" =~ ^https?:// ]]; then
                print_error "Invalid ntfy URL."
                log "Invalid ntfy URL provided."
                return 1
            fi
        fi
    fi

    # --- Generate the Backup Script ---
    print_info "Generating the backup script at $BACKUP_SCRIPT_PATH..."
    if ! tee "$BACKUP_SCRIPT_PATH" > /dev/null <<EOF
#!/bin/bash
# Generated by server setup script on $(date)
set -Euo pipefail; umask 077
# --- CONFIGURATION ---
BACKUP_DIRS="${BACKUP_DIRS_STRING}"
REMOTE_DEST="${BACKUP_DEST}"
REMOTE_PATH="${REMOTE_BACKUP_PATH}"
SSH_PORT="${BACKUP_PORT}"
EXCLUDE_FILE="${EXCLUDE_FILE_PATH}"
LOG_FILE="/var/log/backup_rsync.log"
LOCK_FILE="/tmp/backup_rsync.lock"
HOSTNAME="\$(hostname -f)"
NOTIFICATION_SETUP="${NOTIFICATION_SETUP}"
NTFY_URL="${NTFY_URL}"
NTFY_TOKEN="${NTFY_TOKEN}"
DISCORD_WEBHOOK="${DISCORD_WEBHOOK}"
EOF
    then
        print_error "Failed to create backup script at $BACKUP_SCRIPT_PATH."
        log "Failed to create backup script at $BACKUP_SCRIPT_PATH."
        return 1
    fi
    if ! tee -a "$BACKUP_SCRIPT_PATH" > /dev/null <<'EOF'
# --- BACKUP SCRIPT LOGIC ---
send_notification() {
    local status="$1" message="$2" title color
    if [[ "$status" == "SUCCESS" ]]; then title="✅ Backup SUCCESS: $HOSTNAME"; color=3066993; else title="❌ Backup FAILED: $HOSTNAME"; color=15158332; fi
    if [[ "$NOTIFICATION_SETUP" == "ntfy" ]]; then
        curl -s -H "Title: $title" ${NTFY_TOKEN:+-H "Authorization: Bearer $NTFY_TOKEN"} -d "$message" "$NTFY_URL" > /dev/null 2>&1
    elif [[ "$NOTIFICATION_SETUP" == "discord" ]]; then
        local escaped_message=$(echo "$message" | sed 's/"/\\"/g' | sed 's/\\/\\\\/g' | sed ':a;N;$!ba;s/\n/\\n/g')
        local json_payload=$(printf '{"embeds": [{"title": "%s", "description": "%s", "color": %d}]}' "$title" "$escaped_message" "$color")
        curl -s -H "Content-Type: application/json" -d "$json_payload" "$DISCORD_WEBHOOK" > /dev/null 2>&1
    fi
}
# --- DEPENDENCY & LOCKING ---
for cmd in rsync flock numfmt awk; do if ! command -v "$cmd" &>/dev/null; then send_notification "FAILURE" "FATAL: '$cmd' not found."; exit 10; fi; done
exec 200>"$LOCK_FILE"; flock -n 200 || { echo "Backup already running."; exit 1; }
# --- LOG ROTATION ---
touch "$LOG_FILE"; chmod 600 "$LOG_FILE"; if [[ -f "$LOG_FILE" && $(stat -c%s "$LOG_FILE") -gt 10485760 ]]; then mv "$LOG_FILE" "${LOG_FILE}.1"; fi
echo "--- Starting Backup at $(date) ---" >> "$LOG_FILE"
# --- RSYNC COMMAND ---
rsync_output=$(rsync -avz --delete --stats --exclude-from="$EXCLUDE_FILE" -e "ssh -p $SSH_PORT" $BACKUP_DIRS "${REMOTE_DEST}:${REMOTE_PATH}" 2>&1)
rsync_exit_code=$?; echo "$rsync_output" >> "$LOG_FILE"
# --- NOTIFICATION ---
if [[ $rsync_exit_code -eq 0 ]]; then
    data_transferred=$(echo "$rsync_output" | grep 'Total transferred file size' | awk '{print $5}' | sed 's/,//g')
    human_readable=$(numfmt --to=iec-i --suffix=B --format="%.2f" "$data_transferred" 2>/dev/null || echo "0 B")
    printf -v message "Backup completed successfully.\nData Transferred: %s" "${human_readable}"
    send_notification "SUCCESS" "$message"
else
    message="rsync failed with exit code ${rsync_exit_code}. Check log for details."
    send_notification "FAILURE" "$message"
fi
EOF
    then
        print_error "Failed to append to backup script at $BACKUP_SCRIPT_PATH."
        log "Failed to append to backup script at $BACKUP_SCRIPT_PATH."
        return 1
    fi
    if ! chmod 700 "$BACKUP_SCRIPT_PATH"; then
        print_error "Failed to set permissions on $BACKUP_SCRIPT_PATH."
        log "Failed to set permissions on $BACKUP_SCRIPT_PATH."
        return 1
    fi
    print_success "Backup script created."

    # --- Backup test ---
    test_backup

    # --- Configure Cron Job ---
    print_info "Configuring root cron job..."
    # Ensure crontab is writable
    local CRON_DIR="/var/spool/cron/crontabs"
    mkdir -p "$CRON_DIR"
    chmod 1730 "$CRON_DIR"
    chown root:crontab "$CRON_DIR"
    # Validate inputs
    if [[ -z "$CRON_SCHEDULE" || -z "$BACKUP_SCRIPT_PATH" ]]; then
        print_error "Cron schedule or backup script path is empty."
        log "Cron configuration failed: CRON_SCHEDULE='$CRON_SCHEDULE', BACKUP_SCRIPT_PATH='$BACKUP_SCRIPT_PATH'"
        return 1
    fi
    if [[ ! -f "$BACKUP_SCRIPT_PATH" ]]; then
        print_error "Backup script $BACKUP_SCRIPT_PATH does not exist."
        log "Cron configuration failed: Backup script $BACKUP_SCRIPT_PATH not found."
        return 1
    fi
    # Create temporary cron file
    local TEMP_CRON
    TEMP_CRON=$(mktemp "${RUN_TMP_DIR:-/tmp}/cron.XXXXXX")
    if ! crontab -u root -l 2>/dev/null | grep -v "$CRON_MARKER" > "$TEMP_CRON"; then
        print_warning "No existing crontab found or error reading crontab. Creating new one."
        : > "$TEMP_CRON" # Create empty file
    fi
    echo "$CRON_SCHEDULE $BACKUP_SCRIPT_PATH $CRON_MARKER" >> "$TEMP_CRON"
    if ! crontab -u root "$TEMP_CRON" 2>&1 | tee -a "$LOG_FILE"; then
        print_error "Failed to configure cron job."
        log "Cron configuration failed: Error updating crontab."
        rm -f "$TEMP_CRON"
        return 1
    fi
    rm -f "$TEMP_CRON"
    print_success "Backup cron job scheduled: $CRON_SCHEDULE"
    log "Backup configuration completed."
}

test_backup() {
    print_section "Backup Configuration Test"

    # Ensure script is running with effective root privileges
    if [[ $(id -u) -ne 0 ]]; then
        print_error "Backup test must be run as root. Re-run with 'sudo -E' or as root."
        log "Backup test failed: Script not run as root (UID $(id -u))."
        return 0
    fi

    local BACKUP_SCRIPT_PATH="/root/run_backup.sh"
    if [[ ! -f "$BACKUP_SCRIPT_PATH" || ! -r "$BACKUP_SCRIPT_PATH" ]]; then
        print_error "Backup script not found or not readable at $BACKUP_SCRIPT_PATH."
        log "Backup test failed: Script not found or not readable."
        return 0
    fi

    if ! command -v timeout >/dev/null 2>&1; then
        print_error "The 'timeout' command is not available. Please install coreutils."
        log "Backup test failed: 'timeout' command not found."
        return 0
    fi

    if ! confirm "Run a test backup to verify configuration?"; then
        print_info "Skipping backup test."
        log "Backup test skipped by user."
        return 0
    fi

    # Extract backup configuration from the generated backup script
    local BACKUP_DEST REMOTE_BACKUP_PATH BACKUP_PORT
    BACKUP_DEST=$(grep "^REMOTE_DEST=" "$BACKUP_SCRIPT_PATH" | cut -d'"' -f2 2>/dev/null || echo "unknown")
    BACKUP_PORT=$(grep "^SSH_PORT=" "$BACKUP_SCRIPT_PATH" | cut -d'"' -f2 2>/dev/null || echo "22")
    REMOTE_BACKUP_PATH=$(grep "^REMOTE_PATH=" "$BACKUP_SCRIPT_PATH" | cut -d'"' -f2 2>/dev/null || echo "unknown")
    local BACKUP_LOG="/var/log/backup_rsync.log"

    if [[ "$BACKUP_DEST" == "unknown" || "$REMOTE_BACKUP_PATH" == "unknown" ]]; then
        print_error "Could not parse backup configuration from $BACKUP_SCRIPT_PATH."
        log "Backup test failed: Invalid configuration in $BACKUP_SCRIPT_PATH."
        return 0
    fi

    # Create a temporary directory and file for the test
    local TEST_DIR TEST_FILE
    TEST_DIR="/root/test_backup_$(date +%Y%m%d_%H%M%S)"
    TEST_FILE="$TEST_DIR/test_backup_verification_$(date +%s).txt"
    if ! mkdir -p "$TEST_DIR" || ! echo "Test file for backup verification - $(date)" > "$TEST_FILE"; then
        print_error "Failed to create test directory or file in /root/."
        log "Backup test failed: Cannot create test directory/file."
        rm -rf "$TEST_DIR" 2>/dev/null
        return 0
    fi

    print_info "Running test backup of single file to ${BACKUP_DEST}:${REMOTE_BACKUP_PATH}..."
    local RSYNC_OUTPUT RSYNC_EXIT_CODE TIMEOUT_DURATION=60
    local SSH_KEY="/root/.ssh/id_ed25519"
    local SSH_COMMAND="ssh -p $BACKUP_PORT -i $SSH_KEY -o BatchMode=yes -o StrictHostKeyChecking=no"

    set +e
    RSYNC_OUTPUT=$(timeout "$TIMEOUT_DURATION" rsync -avz -e "$SSH_COMMAND" "$TEST_FILE" "${BACKUP_DEST}:${REMOTE_BACKUP_PATH}" 2>&1)
    RSYNC_EXIT_CODE=$?
    set -e

    {
        echo "--- Test Backup at $(date) ---"
        echo "Command: rsync -avz -e \"$SSH_COMMAND\" \"$TEST_FILE\" \"${BACKUP_DEST}:${REMOTE_BACKUP_PATH}\""
        echo "Output:"
        echo "$RSYNC_OUTPUT"
        echo "Exit Code: $RSYNC_EXIT_CODE"
    } >> "$BACKUP_LOG"

    if [[ $RSYNC_EXIT_CODE -eq 0 ]]; then
        print_success "Test backup (single file) successful! Check $BACKUP_LOG for details."
        log "Test backup successful (single file)."
        ssh -p "$BACKUP_PORT" -i "$SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=no "$BACKUP_DEST" "rm -f '${REMOTE_BACKUP_PATH}$(basename "$TEST_FILE")'" > /dev/null 2>&1 || true
        log "Attempted cleanup of remote test file: ${REMOTE_BACKUP_PATH}$(basename "$TEST_FILE")"

    else
        print_warning "The backup test (single file transfer) failed. This is not critical, and the script will continue."
        print_info "You can troubleshoot this after the server setup is complete."

        if [[ $RSYNC_EXIT_CODE -eq 124 ]]; then
            print_error "Test backup timed out after $TIMEOUT_DURATION seconds."
            log "Test backup failed: Timeout after $TIMEOUT_DURATION seconds."
        else
            print_error "Test backup failed (exit code: $RSYNC_EXIT_CODE). See $BACKUP_LOG for details."
            log "Test backup failed with exit code $RSYNC_EXIT_CODE."
            # Hints based on common rsync errors
            case "$RSYNC_OUTPUT" in
                *"Permission denied"*)
                    print_info "Hint: Check SSH key authentication and permissions on the remote path."
                    ;;
                *"Connection timed out"*|*"Connection refused"*|*"Network is unreachable"*)
                    print_info "Hint: Check network connectivity, firewall rules (local and remote), and the SSH port."
                    ;;
                *"No such file or directory"*)
                    print_info "Hint: Verify the remote path '${REMOTE_BACKUP_PATH}' is correct and accessible."
                    ;;
            esac
        fi

        print_info "Common troubleshooting steps:"
        print_info "  - Ensure the root SSH key is copied: ssh-copy-id -p \"$BACKUP_PORT\" -i \"$SSH_KEY.pub\" \"$BACKUP_DEST\""
        print_info "  - Manually test SSH connection: ssh -p \"$BACKUP_PORT\" -i \"$SSH_KEY\" \"$BACKUP_DEST\""
        print_info "  - Check permissions on the remote path: '${REMOTE_BACKUP_PATH}'"
    fi

    # Clean up the local temporary test directory and file
    rm -rf "$TEST_DIR" 2>/dev/null
    print_info "Local test directory cleaned up."
    print_success "Backup test completed."
    log "Backup test completed."
    return 0
}

configure_swap() {
    if [[ "$IS_CONTAINER" == true ]]; then
        print_info "Swap configuration skipped in container."
        return 0
    fi
    print_section "Swap Configuration"

    # Check for existing swap partition entries in fstab
    if lsblk -r | grep -q '\[SWAP\]'; then
        print_warning "Existing swap partition found on disk."
    fi

    # Detect active swap
    local existing_swap swap_type
    existing_swap=$(swapon --show=NAME,TYPE,SIZE --noheadings --bytes 2>/dev/null | head -n 1 | awk '{print $1}' || true)

    if [[ -n "$existing_swap" ]]; then
        swap_type=$(swapon --show=NAME,TYPE,SIZE --noheadings | head -n 1 | awk '{print $2}')
        local display_size
        display_size=$(du -h "$existing_swap" 2>/dev/null | awk '{print $1}' || echo "Unknown")

        print_info "Existing swap detected: $existing_swap (Type: $swap_type, Size: $display_size)"

        # --- Case 1: Partition detected ---
        if [[ "$swap_type" == "partition" ]] || [[ "$existing_swap" =~ ^/dev/ ]]; then
            print_warning "The detected swap is a disk partition, which cannot be resized by this script."

            if confirm "Disable this swap partition and create a standard /swapfile instead?" "n"; then
                print_info "Disabling swap partition $existing_swap..."
                if ! swapoff "$existing_swap"; then
                    print_error "Failed to disable swap partition. Keeping it active."
                    return 0
                fi

                sed -i "s|^${existing_swap}[[:space:]]|#&|" /etc/fstab
                local swap_uuid
                swap_uuid=$(blkid -s UUID -o value "$existing_swap" 2>/dev/null || true)
                if [[ -n "$swap_uuid" ]]; then
                    sed -i "s|^UUID=${swap_uuid}[[:space:]]|#&|" /etc/fstab
                fi

                print_success "Swap partition disabled and removed from fstab."
                existing_swap=""
            else
                print_info "Keeping existing swap partition."
                configure_swap_settings
                return 0
            fi
        else
            # --- Case 2: Resize Existing Swap File ---
            if confirm_with_env "DU_CONFIGURE_SWAP" "Modify existing swap file size?" "n"; then
                local SWAP_SIZE REQUIRED_MB

                while true; do
                    if [[ -n "${DU_SWAP_SIZE:-}" || "$VERBOSE" == "false" ]]; then
                        SWAP_SIZE="${DU_SWAP_SIZE:-$display_size}"
                    else
                        read -rp "$(printf '%s' "${CYAN}Enter new swap size (e.g., 2G, 512M) [current: $display_size]: ${NC}")" SWAP_SIZE
                        SWAP_SIZE=${SWAP_SIZE:-$display_size}
                    fi
                    # 1. Validate Format
                    if ! REQUIRED_MB=$(convert_to_mb "$SWAP_SIZE"); then
                        [[ -n "${DU_SWAP_SIZE:-}" || "$VERBOSE" == "false" ]] && return 0
                        continue
                    fi
                    # 2. Min Size
                    if (( REQUIRED_MB < 128 )); then
                        print_error "Swap size too small (minimum: 128M)."
                        [[ -n "${DU_SWAP_SIZE:-}" || "$VERBOSE" == "false" ]] && return 0
                        continue
                    fi
                    # 3. Disk Space Check
                    local AVAILABLE_KB AVAILABLE_MB
                    AVAILABLE_KB=$(df -k / | tail -n 1 | awk '{print $4}')
                    AVAILABLE_MB=$((AVAILABLE_KB / 1024))
                    if (( AVAILABLE_MB < REQUIRED_MB )); then
                        print_error "Insufficient disk space. Required: ${REQUIRED_MB}MB, Available: ${AVAILABLE_MB}MB"
                        # Suggest Max Safe Size (80% of free space)
                        local MAX_SAFE_MB=$(( AVAILABLE_MB * 80 / 100 ))
                        if (( MAX_SAFE_MB >= 128 )); then
                            print_info "Suggested maximum: ${MAX_SAFE_MB}M (leaves 20% free space)"
                        fi
                        [[ -n "${DU_SWAP_SIZE:-}" || "$VERBOSE" == "false" ]] && return 0
                        continue
                    fi
                    break
                done

                print_info "Disabling existing swap file..."
                swapoff "$existing_swap" || { print_error "Failed to disable swap file. Continuing without resizing."; return 0; }

                print_info "Resizing swap file to $SWAP_SIZE..."
                rm -f "$existing_swap"
                # Try fallocate, fallback to dd
                if ! fallocate -l "$SWAP_SIZE" "$existing_swap" 2>/dev/null; then
                    print_warning "fallocate failed. Using dd (slower)..."
                    rm -f "$existing_swap"

                    local -a dd_args=("if=/dev/zero" "of=$existing_swap" "bs=1M" "count=$REQUIRED_MB")
                    if [[ "$VERBOSE" != "false" ]] && dd --version 2>&1 | grep -q "progress"; then
                        dd_args+=("status=progress")
                    fi

                    if ! dd "${dd_args[@]}"; then
                        print_error "Failed to create swap file with dd. Swap creation aborted."
                        return 0
                    fi
                fi

                if ! chmod 600 "$existing_swap" || ! mkswap "$existing_swap" >/dev/null || ! swapon "$existing_swap"; then
                    print_error "Failed to configure swap file. Swap configuration aborted."
                    return 0
                fi
                print_success "Swap file resized to $SWAP_SIZE."
            else
                print_info "Keeping existing swap file."
            fi
            configure_swap_settings
            return 0
        fi
    fi

    # --- Case 3: Create New Swap ---
    if [[ -z "$existing_swap" ]]; then
        if ! confirm_with_env "DU_CONFIGURE_SWAP" "Configure a swap file (recommended for < 4GB RAM)?" "n"; then
            print_info "Skipping swap configuration."
            return 0
        fi

        local SWAP_SIZE REQUIRED_MB

        while true; do
            if [[ -n "${DU_SWAP_SIZE:-}" || "$VERBOSE" == "false" ]]; then
                SWAP_SIZE="${DU_SWAP_SIZE:-2G}"
            else
                read -rp "$(printf '%s' "${CYAN}Enter swap file size (e.g., 2G, 512M) [2G]: ${NC}")" SWAP_SIZE
                SWAP_SIZE=${SWAP_SIZE:-2G}
            fi
            # 1. Validate Format
            if ! REQUIRED_MB=$(convert_to_mb "$SWAP_SIZE"); then
                [[ -n "${DU_SWAP_SIZE:-}" || "$VERBOSE" == "false" ]] && return 0
                continue
            fi
            # 2. Min Size
            if (( REQUIRED_MB < 128 )); then
                print_error "Swap size too small (minimum: 128M)."
                [[ -n "${DU_SWAP_SIZE:-}" || "$VERBOSE" == "false" ]] && return 0
                continue
            fi
            # 3. Disk Space Check
            local AVAILABLE_KB AVAILABLE_MB
            AVAILABLE_KB=$(df -k / | tail -n 1 | awk '{print $4}')
            AVAILABLE_MB=$((AVAILABLE_KB / 1024))
            if (( AVAILABLE_MB < REQUIRED_MB )); then
                print_error "Insufficient disk space. Required: ${REQUIRED_MB}MB, Available: ${AVAILABLE_MB}MB"
                # Suggest Max Safe Size
                local MAX_SAFE_MB=$(( AVAILABLE_MB * 80 / 100 ))
                if (( MAX_SAFE_MB >= 128 )); then
                    print_info "Suggested maximum: ${MAX_SAFE_MB}M (leaves 20% free space)"
                fi
                [[ -n "${DU_SWAP_SIZE:-}" || "$VERBOSE" == "false" ]] && return 0
                continue
            fi
            break
        done

        print_info "Creating $SWAP_SIZE swap file at /swapfile..."
        if ! fallocate -l "$SWAP_SIZE" /swapfile 2>/dev/null; then
            print_warning "fallocate failed. Using dd (slower)..."
            local -a dd_args=("if=/dev/zero" "of=/swapfile" "bs=1M" "count=$REQUIRED_MB")
            if [[ "$VERBOSE" != "false" ]] && dd --version 2>&1 | grep -q "progress"; then
                dd_args+=("status=progress")
            fi
            if ! dd "${dd_args[@]}"; then
                print_error "Failed to create swap file. Swap creation aborted."
                rm -f /swapfile || true
                return 0
            fi
        fi
        if ! chmod 600 /swapfile || ! mkswap /swapfile >/dev/null || ! swapon /swapfile; then
            print_error "Failed to enable swap file. Swap configuration aborted."
            rm -f /swapfile || true
            return 0
        fi
        if ! grep -q '^/swapfile ' /etc/fstab; then
            echo '/swapfile none swap sw 0 0' >> /etc/fstab
            print_success "Swap entry added to /etc/fstab."
        else
            print_info "Swap entry already exists in /etc/fstab."
        fi
        print_success "Swap file created: $SWAP_SIZE"
    fi

    configure_swap_settings
}

# Helper: Apply Sysctl Settings for Swap
configure_swap_settings() {
    print_info "Configuring swap settings..."
    local SWAPPINESS=10
    local CACHE_PRESSURE=50
    local INPUT=""

    if [[ -n "${DU_SWAPPINESS:-}" ]]; then
        if [[ "${DU_SWAPPINESS}" =~ ^[0-9]+$ && "${DU_SWAPPINESS}" -ge 0 && "${DU_SWAPPINESS}" -le 100 ]]; then
            SWAPPINESS="${DU_SWAPPINESS}"
        else
            print_warning "Invalid DU_SWAPPINESS='${DU_SWAPPINESS}' (expected 0-100). Using default $SWAPPINESS."
        fi
    fi
    if [[ -n "${DU_VFS_CACHE_PRESSURE:-}" ]]; then
        if [[ "${DU_VFS_CACHE_PRESSURE}" =~ ^[0-9]+$ && "${DU_VFS_CACHE_PRESSURE}" -ge 1 && "${DU_VFS_CACHE_PRESSURE}" -le 1000 ]]; then
            CACHE_PRESSURE="${DU_VFS_CACHE_PRESSURE}"
        else
            print_warning "Invalid DU_VFS_CACHE_PRESSURE='${DU_VFS_CACHE_PRESSURE}' (expected 1-1000). Using default $CACHE_PRESSURE."
        fi
    fi

    if [[ -z "${DU_SWAPPINESS:-}" && -z "${DU_VFS_CACHE_PRESSURE:-}" ]] && confirm "Customize swap settings (vm.swappiness and vm.vfs_cache_pressure)?"; then
        while true; do
            read -rp "$(printf '%s' "${CYAN}Enter vm.swappiness (0-100) [default: $SWAPPINESS]: ${NC}")" INPUT
            INPUT=${INPUT:-$SWAPPINESS}
            if [[ "$INPUT" =~ ^[0-9]+$ && "$INPUT" -ge 0 && "$INPUT" -le 100 ]]; then SWAPPINESS=$INPUT; break; fi
            print_error "Invalid value (0-100)."
        done
        while true; do
            read -rp "$(printf '%s' "${CYAN}Enter vm.vfs_cache_pressure (1-1000) [default: $CACHE_PRESSURE]: ${NC}")" INPUT
            INPUT=${INPUT:-$CACHE_PRESSURE}
            if [[ "$INPUT" =~ ^[0-9]+$ && "$INPUT" -ge 1 && "$INPUT" -le 1000 ]]; then CACHE_PRESSURE=$INPUT; break; fi
            print_error "Invalid value (1-1000)."
        done
    else
        print_info "Using swap settings (vm.swappiness=$SWAPPINESS, vm.vfs_cache_pressure=$CACHE_PRESSURE)."
    fi

    local NEW_SWAP_CONFIG
    NEW_SWAP_CONFIG=$(mktemp "${RUN_TMP_DIR:-/tmp}/swap_sysctl.XXXXXX")
    tee "$NEW_SWAP_CONFIG" > /dev/null <<EOF
vm.swappiness=$SWAPPINESS
vm.vfs_cache_pressure=$CACHE_PRESSURE
EOF

    if [[ -f /etc/sysctl.d/99-swap.conf ]] && cmp -s "$NEW_SWAP_CONFIG" /etc/sysctl.d/99-swap.conf; then
        print_info "Swap settings already correct. Skipping."
        rm -f "$NEW_SWAP_CONFIG"
    else
        # Scan for conflicts
        for file in /etc/sysctl.conf /etc/sysctl.d/*.conf; do
            [[ -f "$file" && "$file" != "/etc/sysctl.d/99-swap.conf" ]] && \
            grep -E '^(vm\.swappiness|vm\.vfs_cache_pressure)=' "$file" >/dev/null && \
            print_warning "Note: Duplicate swap settings found in $file."
        done

        mv "$NEW_SWAP_CONFIG" /etc/sysctl.d/99-swap.conf
        chmod 644 /etc/sysctl.d/99-swap.conf
        sysctl -p /etc/sysctl.d/99-swap.conf >/dev/null
        print_success "Swap settings applied to /etc/sysctl.d/99-swap.conf."
    fi

    swapon --show | tee -a "$LOG_FILE"
    free -h | tee -a "$LOG_FILE"
    log "Swap configuration completed."
}

configure_time_sync() {
    print_section "Time Synchronization"
    print_info "Ensuring chrony is active..."
    systemctl enable --now chrony
    sleep 2
    if systemctl is-active --quiet chrony; then
        print_success "Chrony is active for time synchronization."
        chronyc tracking | tee -a "$LOG_FILE"
    else
        print_error "Chrony service failed to start."
        exit 1
    fi
    log "Time synchronization completed."
}

configure_security_audit() {
    print_section "Security Audit Configuration"
    if ! confirm_with_env "DU_RUN_SECURITY_AUDIT" "Run a security audit with Lynis (and optionally debsecan on Debian)?" "n"; then
        print_info "Security audit skipped."
        log "Security audit skipped by user."
        AUDIT_RAN=false
        return 0
    fi

    AUDIT_LOG="/var/log/setup_harden_security_audit_$(date +%Y%m%d_%H%M%S).log"
    touch "$AUDIT_LOG" && chmod 600 "$AUDIT_LOG"
    AUDIT_RAN=true
    HARDENING_INDEX=""
    DEBSECAN_VULNS="Not run"

    # Install and run Lynis
    if ! command -v lynis >/dev/null 2>&1 && ! is_pkg_installed lynis; then
        print_info "Installing Lynis..."
        if ! apt-get install -y -qq lynis; then
            print_warning "Failed to install Lynis. Skipping Lynis audit."
            log "Lynis installation failed."
            return 1
        fi
    fi

    if command -v lynis >/dev/null 2>&1; then
        print_info "Running Lynis audit (non-interactive mode, this will take a few minutes)..."
        print_info "Note: Lynis audit may flag developer tools (e.g., make, git). These are intentionally retained for system administration and build tasks."
        print_warning "Review audit results in $AUDIT_LOG for security recommendations."
        if lynis audit system --quick >> "$AUDIT_LOG" 2>&1; then
            print_success "Lynis audit completed. Check $AUDIT_LOG for details."
            log "Lynis audit completed successfully."
            # Extract hardening index
            HARDENING_INDEX=$(grep -oP "Hardening index : \K\d+" "$AUDIT_LOG" || echo "Unknown")
            # Extract top suggestions
            grep "Suggestion:" /var/log/lynis-report.dat | head -n 5 > "${RUN_TMP_DIR:-/tmp}/lynis_suggestions.txt" 2>/dev/null || true
            # Append Lynis system log for persistence
            cat /var/log/lynis.log >> "$AUDIT_LOG" 2>/dev/null || true
        else
            print_error "Lynis audit failed. Check $AUDIT_LOG for details."
            log "Lynis audit failed."
        fi
    else
        print_warning "Lynis binary not found. Skipping Lynis audit."
        log "Lynis binary missing."
    fi

    # Check if system is Debian before running debsecan
    # shellcheck source=/dev/null
    source /etc/os-release
    if [[ "$ID" == "debian" ]]; then
        if confirm_with_env "DU_RUN_DEBSECAN" "Also run debsecan to check for package vulnerabilities?" "n"; then
            print_info "Installing debsecan..."
            if ! apt-get install -y -qq debsecan; then
                print_warning "Failed to install debsecan. Skipping debsecan audit."
                log "debsecan installation failed."
            else
                print_info "Running debsecan audit..."
                if debsecan --suite "$VERSION_CODENAME" >> "$AUDIT_LOG" 2>&1; then
                    DEBSECAN_VULNS=$(grep -c "CVE-" "$AUDIT_LOG" 2>/dev/null || true)
                    DEBSECAN_VULNS=${DEBSECAN_VULNS:-0}
                    print_success "debsecan audit completed. Found $DEBSECAN_VULNS vulnerabilities."
                    log "debsecan audit completed with $DEBSECAN_VULNS vulnerabilities."
                else
                    print_error "debsecan audit failed. Check $AUDIT_LOG for details."
                    log "debsecan audit failed."
                    DEBSECAN_VULNS="Failed"
                fi
            fi
        else
            print_info "debsecan audit skipped."
            log "debsecan audit skipped by user."
        fi
    else
        print_info "debsecan is not supported on Ubuntu. Skipping debsecan audit."
        log "debsecan audit skipped (Ubuntu detected)."
        DEBSECAN_VULNS="Not supported on Ubuntu"
    fi

    print_warning "Review audit results in $AUDIT_LOG for security recommendations."
    log "Security audit configuration completed."
}

final_cleanup() {
    print_section "Final System Update & Cleanup"
    print_info "Performing final system upgrade (dist-upgrade) and cleanup..."
    print_info "This may take a moment. Please wait..."
    # Upgrade ALL packages (including kernels)
    if ! apt-get update -qq >/dev/null 2>&1; then
        print_warning "Failed to update package lists during final cleanup."
        log "Final apt-get update failed."
    fi
    if ! DEBIAN_FRONTEND=noninteractive apt-get dist-upgrade -y -qq -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" >> "$LOG_FILE" 2>&1; then
        print_warning "Final system upgrade encountered issues. Check log for details."
        log "Final apt-get dist-upgrade failed."
    else
        print_success "System packages (including kernels) upgraded successfully."
        log "Final apt-get dist-upgrade completed."
    fi
    # Final cleanup
    print_info "Removing unused packages..."
    if ! apt-get --purge autoremove -y -qq >> "$LOG_FILE" 2>&1 || ! apt-get autoclean -y -qq >> "$LOG_FILE" 2>&1; then
        print_warning "Cleanup commands encountered minor issues."
    else
        print_success "Unused packages removed."
    fi
    systemctl daemon-reload
    print_success "Final cleanup complete."
    log "Final system cleanup completed."
}

summary_warning() {
    printf '%s\n' "${YELLOW}⚠ $1${NC}"
    log "WARNING: $1"
}

summary_info() {
    printf '%s\n' "${PURPLE}ℹ $1${NC}"
    log "INFO: $1"
}

generate_summary() {
    local tmp_dir="${RUN_TMP_DIR:-/tmp}"
    # Create the report file and set permissions first
    touch "$REPORT_FILE" && chmod 600 "$REPORT_FILE"

    # Using a subshell to group all output and tee it to the report file
    (
    printf '\n%s\n' "${BLUE}▓▓▓ Setup Complete! ▓▓▓${NC}"
    printf '%s\n' "${BLUE}$(printf '═%.0s' {1..65})${NC}"

    printf '\n%s\n\n' "${GREEN}Server setup and hardening script has finished successfully.${NC}"
    printf '%s %s\n' "${CYAN}📋 A detailed report has been saved to:${NC}" "${BOLD}$REPORT_FILE${NC}"
    printf '%s    %s\n' "${CYAN}📜 The full execution log is available at:${NC}" "${BOLD}$LOG_FILE${NC}"
    printf '\n'

    print_separator "Final Service Status Check:"
    for service in "$SSH_SERVICE" chrony; do
        if systemctl is-active --quiet "$service"; then
            printf "  %-20s ${GREEN}✓ Active${NC}\n" "$service"
        else
            printf "  %-20s ${RED}✗ INACTIVE${NC}\n" "$service"
            FAILED_SERVICES+=("$service")
        fi
    done
    if [[ "$IDS_INSTALLED" == "fail2ban" ]] || systemctl is-active --quiet fail2ban; then
         if systemctl is-active --quiet fail2ban; then
            printf "  %-20s ${GREEN}✓ Active${NC}\n" "Fail2Ban"
         else
            printf "  %-20s ${RED}✗ INACTIVE${NC}\n" "Fail2Ban"
            FAILED_SERVICES+=("fail2ban")
         fi
    fi

    if [[ "$IDS_INSTALLED" == "crowdsec" ]] || systemctl is-active --quiet crowdsec; then
         if systemctl is-active --quiet crowdsec; then
            printf "  %-20s ${GREEN}✓ Active${NC}\n" "CrowdSec"
            # Check bouncer
            if command -v cscli >/dev/null; then
                if cscli bouncers list -o json | grep -q "firewall-bouncer"; then
                     printf "  %-20s ${GREEN}✓ Active${NC}\n" "CrowdSec Firewall"
                else
                     printf "  %-20s ${YELLOW}⚠ Bouncer Missing${NC}\n" "CrowdSec Firewall"
                fi
            fi
         else
            printf "  %-20s ${RED}✗ INACTIVE${NC}\n" "CrowdSec"
            FAILED_SERVICES+=("crowdsec")
         fi
    fi
    if ufw status | grep -q "Status: active"; then
        printf "  %-20s ${GREEN}✓ Active${NC}\n" "ufw (firewall)"
    else
        printf "  %-20s ${RED}✗ INACTIVE${NC}\n" "ufw (firewall)"
        FAILED_SERVICES+=("ufw")
    fi
    if command -v docker >/dev/null 2>&1; then
        if systemctl is-active --quiet docker; then
            printf "  %-20s ${GREEN}✓ Active${NC}\n" "docker"
        else
            printf "  %-20s ${RED}✗ INACTIVE${NC}\n" "docker"
            FAILED_SERVICES+=("docker")
        fi
    fi
    if command -v tailscale >/dev/null 2>&1; then
        if systemctl is-active --quiet tailscaled && tailscale ip >/dev/null 2>&1; then
            printf "  %-20s ${GREEN}✓ Active & Connected${NC}\n" "tailscaled"
            tailscale ip 2>/dev/null > "${tmp_dir}/tailscale_ips.txt" || true
        else
            if grep -q "Tailscale connection failed: tailscale up" "$LOG_FILE"; then
                printf "  %-20s ${RED}✗ INACTIVE (Connection Failed)${NC}\n" "tailscaled"
                FAILED_SERVICES+=("tailscaled")
                TS_COMMAND=$(grep "Tailscale connection failed: tailscale up" "$LOG_FILE" | tail -1 | sed 's/.*Tailscale connection failed: //')
                TS_COMMAND=${TS_COMMAND:-""}
            else
                printf "  %-20s ${YELLOW}⚠ Installed but not configured${NC}\n" "tailscaled"
                TS_COMMAND=""
            fi
        fi
    fi
    if command -v netbird >/dev/null 2>&1; then
        if systemctl is-active --quiet netbird && netbird status 2>/dev/null | grep -q "Connected"; then
            printf "  %-20s ${GREEN}✓ Active & Connected${NC}\n" "netbird"
        else
            printf "  %-20s ${YELLOW}⚠ Installed but not connected${NC}\n" "netbird"
        fi
    fi
    if [[ "${AUDIT_RAN:-false}" == true ]]; then
        printf "  %-20s ${GREEN}✓ Performed${NC}\n" "Security Audit"
    else
        printf "  %-20s ${YELLOW}⚠ Not Performed${NC}\n" "Security Audit"
    fi
    printf '\n'

    local -a EXTERNAL_NOPASSWD_FILES=()
    local ext_sudo_file
    while IFS= read -r ext_sudo_file; do
        [[ -n "$ext_sudo_file" ]] && EXTERNAL_NOPASSWD_FILES+=("$ext_sudo_file")
    done < <(find_external_nopasswd_sudoers_files "$USERNAME")

    # --- Main Configuration Summary ---
    print_separator "Configuration Summary:"
    printf "  %-15s %s\n" "Admin User:" "$USERNAME"
    printf "  %-15s %s\n" "Hostname:" "$SERVER_NAME"
    printf "  %-15s %s\n" "SSH Port:" "$SSH_PORT"
    if [[ "${SERVER_IP_V4:-}" != "unknown" && "${SERVER_IP_V4:-}" != "Unknown" ]]; then
        printf "  %-15s %s\n" "Server IPv4:" "$SERVER_IP_V4"
    fi
    if [[ "${SERVER_IP_V6:-}" != "not available" && "${SERVER_IP_V6:-}" != "Not available" ]]; then
        printf "  %-15s %s\n" "Server IPv6:" "$SERVER_IP_V6"
    fi
    if [[ -n "${GENERATED_SUDO_PASS_FILE:-}" && -f "${GENERATED_SUDO_PASS_FILE}" ]]; then
        printf "  %-20s ${YELLOW}Saved to %s (mode 0600, owned by %s)${NC}\n" "Sudo Password:" "$GENERATED_SUDO_PASS_FILE" "$USERNAME"
    elif [[ "${SUDO_PASSWORD_STATUS:-}" == "explicit" ]]; then
        printf "  %-20s ${GREEN}Configured${NC}\n" "Sudo Password:"
    elif [[ "${SUDO_PASSWORD_STATUS:-}" == "retained" ]]; then
        printf "  %-20s ${GREEN}Existing account password retained${NC}\n" "Sudo Password:"
    elif [[ "${SUDO_PASSWORD_STATUS:-}" == "nopasswd" ]]; then
        printf "  %-20s ${YELLOW}Passwordless sudo (NOPASSWD enabled)${NC}\n" "Sudo Password:"
    elif [[ "${SUDO_PASSWORD_STATUS:-}" == "none" ]]; then
        printf "  %-20s ${RED}Not set (no usable password configured)${NC}\n" "Sudo Password:"
    fi
    if [[ ${#EXTERNAL_NOPASSWD_FILES[@]} -gt 0 ]]; then
        printf "  %-20s ${YELLOW}NOPASSWD active via %s${NC}\n" "Sudoers Notice:" "${EXTERNAL_NOPASSWD_FILES[*]}"
    fi

    # --- DNS Status ---
    if grep -q "Domains=~." /etc/systemd/resolved.conf 2>/dev/null || grep -q "Domains=~." /etc/systemd/resolved.conf.d/*.conf 2>/dev/null; then
        printf "  %-20s ${GREEN}Encrypted (Quad9 + Cloudflare)${NC}\n" "DNS Resolution:"
    else
        printf "  %-20s ${YELLOW}Standard/Provider Default${NC}\n" "DNS Resolution:"
    fi

    # --- 2FA Status ---
    if [[ "$TWO_FACTOR_ENABLED" == "true" ]]; then
        printf "  %-20s ${GREEN}Enabled (SSH Key + TOTP)${NC}\n" "2FA/MFA:"
    else
        printf "  %-20s ${YELLOW}Disabled${NC}\n" "2FA/MFA:"
    fi

    # --- Kernel Hardening Status ---
    if [[ -f /etc/sysctl.d/99-du-hardening.conf ]]; then
        printf "  %-20s${GREEN}Applied${NC}\n" "Kernel Hardening:"
    else
        printf "  %-20s${YELLOW}Not Applied${NC}\n" "Kernel Hardening:"
    fi

    # --- Docker UFW Guard Status ---
    if command -v docker >/dev/null 2>&1; then
        if [[ "${DOCKER_UFW_HARDENED:-false}" == "true" ]] || grep -qF "# BEGIN UFW AND DOCKER (managed by du_setup.sh)" /etc/ufw/after.rules 2>/dev/null; then
            printf "  %-20s${GREEN}Enabled (DOCKER-USER protected)${NC}\n" "Docker UFW Guard:"
        else
            printf "  %-20s${YELLOW}Standard (bind ports to 127.0.0.1)${NC}\n" "Docker UFW Guard:"
        fi
    fi

    # --- Backup Configuration Summary ---
    if [[ -f /root/run_backup.sh ]]; then
        local CRON_SCHEDULE NOTIFICATION_STATUS BACKUP_DEST BACKUP_PORT REMOTE_BACKUP_PATH
        CRON_SCHEDULE=$(crontab -u root -l 2>/dev/null | grep -F "/root/run_backup.sh" | awk '{print $1, $2, $3, $4, $5}' || echo "Not configured")
        NOTIFICATION_STATUS="None"
        BACKUP_DEST=$(grep "^REMOTE_DEST=" /root/run_backup.sh | cut -d'"' -f2 || echo "Unknown")
        BACKUP_PORT=$(grep "^SSH_PORT=" /root/run_backup.sh | cut -d'"' -f2 || echo "Unknown")
        REMOTE_BACKUP_PATH=$(grep "^REMOTE_PATH=" /root/run_backup.sh | cut -d'"' -f2 || echo "Unknown")
        if grep -q "NTFY_URL=" /root/run_backup.sh && ! grep -q 'NTFY_URL=""' /root/run_backup.sh; then
            NOTIFICATION_STATUS="ntfy"
        elif grep -q "DISCORD_WEBHOOK=" /root/run_backup.sh && ! grep -q 'DISCORD_WEBHOOK=""' /root/run_backup.sh; then
            NOTIFICATION_STATUS="Discord"
        fi
        printf '%s\n' "  Remote Backup:      ${GREEN}Enabled${NC}"
        printf "    %-17s%s\n" "- Backup Script:" "/root/run_backup.sh"
        printf "    %-17s%s\n" "- Destination:" "$BACKUP_DEST"
        printf "    %-17s%s\n" "- SSH Port:" "$BACKUP_PORT"
        printf "    %-17s%s\n" "- Remote Path:" "$REMOTE_BACKUP_PATH"
        printf "    %-17s%s\n" "- Cron Schedule:" "$CRON_SCHEDULE"
        printf "    %-17s%s\n" "- Notifications:" "$NOTIFICATION_STATUS"
        if [[ -f "$BACKUP_LOG" ]] && grep -q "Test backup successful" "$BACKUP_LOG" 2>/dev/null; then
            printf "    %-17s%s\n" "- Test Status:" "${GREEN}Successful${NC}"
        elif [[ -f "$BACKUP_LOG" ]]; then
            printf "    %-17s%s\n" "- Test Status:" "Failed (check $BACKUP_LOG)"
        else
            printf "    %-17s%s\n" "- Test Status:" "Not run"
        fi
    else
        printf '%s\n' "  Remote Backup:      ${RED}Not configured${NC}"
    fi

    # --- Tailscale Summary ---
    if command -v tailscale >/dev/null 2>&1; then
        local TS_CONFIGURED=false
        if [[ -f "${tmp_dir}/tailscale_ips.txt" ]] && grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' "${tmp_dir}/tailscale_ips.txt" 2>/dev/null; then
            TS_CONFIGURED=true
        fi
        if $TS_CONFIGURED; then
            local TS_SERVER TS_IPS_RAW TS_IPS TS_FLAGS
            TS_SERVER=$(cat "${tmp_dir}/tailscale_server" 2>/dev/null || echo "https://controlplane.tailscale.com")
            TS_IPS_RAW=$(cat "${tmp_dir}/tailscale_ips.txt" 2>/dev/null || echo "Not connected")
            TS_IPS=$(echo "$TS_IPS_RAW" | paste -sd ", " -)
            TS_FLAGS=$(cat "${tmp_dir}/tailscale_flags" 2>/dev/null || echo "None")
            printf '%s\n' "  Tailscale:          ${GREEN}Configured and connected${NC}"
            printf "    %-17s%s\n" "- Server:" "${TS_SERVER:-Not set}"
            printf "    %-17s%s\n" "- Tailscale IPs:" "${TS_IPS:-Not connected}"
            printf "    %-17s%s\n" "- Flags:" "${TS_FLAGS:-None}"
        else
            printf '%s\n' "  Tailscale:          ${YELLOW}Installed but not configured${NC}"
        fi
    else
        printf '%s\n' "  Tailscale:          ${RED}Not installed${NC}"
    fi

    # --- NetBird Summary ---
    if command -v netbird >/dev/null 2>&1; then
        local NB_CONFIGURED=false
        if [[ -f "${tmp_dir}/netbird_ips.txt" ]] && grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' "${tmp_dir}/netbird_ips.txt" 2>/dev/null; then
            NB_CONFIGURED=true
        fi
        if $NB_CONFIGURED; then
            local NB_SERVER NB_IPS
            NB_SERVER=$(cat "${tmp_dir}/netbird_server" 2>/dev/null || echo "https://api.netbird.io")
            NB_IPS=$(cat "${tmp_dir}/netbird_ips.txt" 2>/dev/null || echo "Not connected")
            printf '%s\n' "  NetBird:            ${GREEN}Configured and connected${NC}"
            printf "    %-17s%s\n" "- Server:" "${NB_SERVER}"
            printf "    %-17s%s\n" "- NetBird IPv4:" "${NB_IPS}"
        else
            printf '%s\n' "  NetBird:            ${YELLOW}Installed but not configured${NC}"
        fi
    else
        printf '%s\n' "  NetBird:            ${RED}Not installed${NC}"
    fi

    # --- Security Audit Summary ---
    if [[ "${AUDIT_RAN:-false}" == true ]]; then
        printf '%s\n' "  Security Audit:     ${GREEN}Performed${NC}"
        printf "    %-17s%s\n" "- Audit Log:" "${AUDIT_LOG:-N/A}"
        printf "    %-17s%s\n" "- Hardening Index:" "${HARDENING_INDEX:-Unknown}"
        printf "    %-17s%s\n" "- Vulnerabilities:" "${DEBSECAN_VULNS:-N/A}"
        if [[ -s "${tmp_dir}/lynis_suggestions.txt" ]]; then
            printf '%s\n' "    ${YELLOW}- Top Lynis Suggestions:${NC}"
            sed 's/^/      /' "${tmp_dir}/lynis_suggestions.txt"
        fi
    else
        printf '%s\n' "  Security Audit:     ${RED}Not run${NC}"
    fi
    printf '\n'

    # --- System & Environment Information ---
    print_separator "System & Environment Information"

    # OS and Kernel Info
    printf "%-20s %s\n" "OS:" "${OS_PRETTY_NAME:-Unknown}"
    printf "%-20s %s\n" "Kernel:" "$(uname -r)"
    printf "%-20s %s\n" "Uptime:" "$(uptime -p 2>/dev/null || uptime | sed 's/.*up //;s/,.*//')"

    # Hardware/Virtualization Info
    printf "%-20s %s\n" "Virtualization:" "${DETECTED_VIRT_TYPE:-unknown}"
    if [[ "${DETECTED_MANUFACTURER:-unknown}" != "unknown" ]]; then
        printf "%-20s %s\n" "Manufacturer:" "$DETECTED_MANUFACTURER"
    fi
    if [[ "${DETECTED_PRODUCT:-unknown}" != "unknown" ]]; then
        printf "%-20s %s\n" "Product:" "$DETECTED_PRODUCT"
    fi
    if [[ "${DETECTED_BIOS_VENDOR:-unknown}" != "unknown" ]]; then
        printf "%-20s %s\n" "BIOS Vendor:" "$DETECTED_BIOS_VENDOR"
    fi

    # Environment Classification
    printf "%-20s " "Environment:"
    case "$ENVIRONMENT_TYPE" in
        commercial-cloud) printf "%sCloud VPS%s\n" "$YELLOW" "$NC" ;;
        bare-metal)       printf "%sBare Metal%s\n" "$GREEN" "$NC" ;;
        uncertain-kvm)    printf "%sGeneric KVM (Likely Cloud VPS)%s\n" "$YELLOW" "$NC" ;;
        personal-vm)      printf "%sPersonal VM%s\n" "$CYAN" "$NC" ;;
        *)                printf "Unknown\n" ;;
    esac

    if [[ -n "$DETECTED_PROVIDER_NAME" ]]; then
        printf "%-20s %s\n" "Detected Provider:" "$DETECTED_PROVIDER_NAME"
    fi
    printf '\n'

    # --- Post-Reboot Verification Steps ---
    print_separator "Post-Reboot Verification Steps:"
    printf '  - SSH access:\n'

    # 1. Public Access
    if [[ "${SERVER_IP_V4:-}" != "unknown" && "${SERVER_IP_V4:-}" != "Unknown" ]]; then
        printf "    %-26s ${CYAN}%s${NC}\n" "- Public (Internet):" "ssh -p $SSH_PORT $USERNAME@$SERVER_IP_V4"
    fi

    # 2. Local Access
    if [[ -n "${LOCAL_IP_V4:-}" ]]; then
        # Show local if public is unknown OR if they are different IPs
        if [[ "${SERVER_IP_V4:-}" == "Unknown" || "${SERVER_IP_V4:-}" == "unknown" || "${LOCAL_IP_V4:-}" != "${SERVER_IP_V4:-}" ]]; then
            printf "    %-26s ${CYAN}%s${NC}\n" "- Local (LAN):" "ssh -p $SSH_PORT $USERNAME@$LOCAL_IP_V4"
        fi
    fi

    # 3. Tailscale Access
    if [[ -f "${tmp_dir}/tailscale_ips.txt" ]]; then
        local TS_SUMMARY_IP
        TS_SUMMARY_IP=$(grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' "${tmp_dir}/tailscale_ips.txt" | head -n 1 || true)
        if [[ -n "$TS_SUMMARY_IP" ]]; then
            printf "    %-26s ${CYAN}%s${NC}\n" "- Tailscale (VPN):" "ssh -p $SSH_PORT $USERNAME@$TS_SUMMARY_IP"
        fi
    fi

    # 3.1. NetBird Access
    if [[ -f "${tmp_dir}/netbird_ips.txt" ]]; then
        local NB_SUMMARY_IP
        NB_SUMMARY_IP=$(head -n 1 "${tmp_dir}/netbird_ips.txt" || true)
        if [[ -n "$NB_SUMMARY_IP" ]]; then
            printf "    %-26s ${CYAN}%s${NC}\n" "- NetBird (VPN):" "ssh -p $SSH_PORT $USERNAME@$NB_SUMMARY_IP"
        fi
    fi

    # 4. IPv6 Access
    if [[ "${SERVER_IP_V6:-}" != "not available" && "${SERVER_IP_V6:-}" != "Not available" ]]; then
        printf "    %-26s ${CYAN}%s${NC}\n" "- IPv6:" "ssh -p $SSH_PORT $USERNAME@$SERVER_IP_V6"
    fi

    # Other verification commands
    printf "  %-28s ${CYAN}%s${NC}\n" "- Firewall rules:" "sudo ufw status verbose"
    printf "  %-28s ${CYAN}%s${NC}\n" "- Time sync:" "chronyc tracking"
    # Adjust verification commands based on selection
    if [[ "$IDS_INSTALLED" == "fail2ban" ]]; then
        printf "  %-28s ${CYAN}%s${NC}\n" "- Fail2Ban sshd jail:" "sudo fail2ban-client status sshd"
        printf "  %-28s ${CYAN}%s${NC}\n" "- nftables drop counters:" "sudo nft list table inet f2b-table"
    elif [[ "$IDS_INSTALLED" == "crowdsec" ]]; then
        printf "  %-28s ${CYAN}%s${NC}\n" "- CrowdSec status:" "sudo cscli metrics"
        printf "  %-28s ${CYAN}%s${NC}\n" "- CrowdSec bans:" "sudo cscli decisions list"
    fi
    printf "  %-28s ${CYAN}%s${NC}\n" "- Swap status:" "sudo swapon --show && free -h"
    printf "  %-28s ${CYAN}%s${NC}\n" "- Kernel settings:" "sudo sysctl fs.protected_hardlinks kernel.yama.ptrace_scope"
    if command -v docker >/dev/null 2>&1; then
        printf "  %-28s ${CYAN}%s${NC}\n" "- Docker status:" "docker ps"
        if [[ "${DOCKER_UFW_HARDENED:-false}" == "true" ]]; then
            printf "  %-28s ${CYAN}%s${NC}\n" "- Allow Docker port:" "sudo ufw route allow proto tcp from any to any port <PORT>"
        fi
    fi
    if command -v tailscale >/dev/null 2>&1; then
        printf "  %-28s ${CYAN}%s${NC}\n" "- Tailscale status:" "tailscale status"
    fi
    if command -v netbird >/dev/null 2>&1; then
        printf "  %-28s ${CYAN}%s${NC}\n" "- NetBird status:" "netbird status"
    fi
    if [[ -f /root/run_backup.sh ]]; then
        printf '  Remote Backup:\n'
        printf "    %-23s ${CYAN}%s${NC}\n" "- Test backup:" "sudo /root/run_backup.sh"
        printf "    %-23s ${CYAN}%s${NC}\n" "- Check logs:" "sudo less $BACKUP_LOG"
    fi
    if [[ "${AUDIT_RAN:-false}" == true ]]; then
        printf '%s\n' "  ${YELLOW}Security Audit:${NC}"
        printf "    %-23s ${CYAN}%s${NC}\n" "- Check results:" "sudo less ${AUDIT_LOG:-/var/log/syslog}"
    fi
    printf '\n'

    # --- Final Warnings and Actions ---
    if [[ ${#FAILED_SERVICES[@]} -gt 0 ]]; then
        summary_warning "ACTION REQUIRED: The following services failed: ${FAILED_SERVICES[*]}. Verify with 'systemctl status <service>'."
    fi
    if [[ "${DOCKER_INSTALL_WARN:-false}" == true ]]; then
        summary_warning "ACTION REQUIRED: Docker packages failed to install. Review '$LOG_FILE' and reinstall Docker manually."
    fi
    if [[ "${DOCKER_SANITY_WARN:-false}" == true ]]; then
        summary_warning "ACTION REQUIRED: Docker sanity check failed. Run 'docker run --rm hello-world' after reboot to verify."
    fi
    if [[ "${TAILSCALE_INSTALL_WARN:-false}" == true ]]; then
        summary_warning "ACTION REQUIRED: Tailscale installation failed. Re-run the official installer and configure Tailscale manually."
    fi
    if [[ "${NETBIRD_INSTALL_WARN:-false}" == true ]]; then
        summary_warning "ACTION REQUIRED: NetBird installation failed. Reinstall NetBird and run 'netbird up' manually."
    fi
    if [[ -n "${TS_COMMAND:-}" ]]; then
        summary_warning "ACTION REQUIRED: Tailscale connection failed. Run the following command to connect manually:"
        printf '%s\n' "${CYAN}  $TS_COMMAND${NC}"
    fi
    if [[ -f /root/run_backup.sh ]] && [[ "${KEY_COPY_CHOICE:-2}" != "1" ]]; then
        summary_warning "ACTION REQUIRED: Ensure the root SSH key (/root/.ssh/id_ed25519.pub) is copied to the backup destination."
    fi
    if [[ -n "${GENERATED_SUDO_PASS_FILE:-}" && -f "${GENERATED_SUDO_PASS_FILE}" ]]; then
        summary_warning "ACTION REQUIRED: Log in as '$USERNAME', save the initial sudo password from ~/.du_initial_sudo_password, and delete it with 'shred -u ~/.du_initial_sudo_password'."
    fi
    if [[ ${#EXTERNAL_NOPASSWD_FILES[@]} -gt 0 && "${SUDO_PASSWORD_STATUS:-}" != "nopasswd" ]]; then
        summary_warning "NOTE: Pre-existing passwordless sudo rule detected for '$USERNAME' in: ${EXTERNAL_NOPASSWD_FILES[*]} (left untouched; review if you want sudo to require a password)."
    fi

    summary_warning "A reboot is required to apply all changes cleanly."
    if [[ $VERBOSE == true ]]; then
        if confirm_with_env "DU_AUTO_REBOOT" "Reboot now?" "y"; then
            summary_info "Rebooting, bye!..."
            sleep 3
            reboot
        else
            summary_warning "Please reboot manually with 'sudo reboot'."
        fi
    else
        local auto_reboot_rc=0
        env_bool_status "DU_AUTO_REBOOT" || auto_reboot_rc=$?
        if [[ $auto_reboot_rc -eq 0 ]]; then
            summary_info "Quiet mode: DU_AUTO_REBOOT=true — rebooting now..."
            sleep 3
            reboot
        else
            summary_warning "Quiet mode enabled. Please reboot manually with 'sudo reboot'."
        fi
    fi

    ) | tee -a "$REPORT_FILE"

    log "Script finished successfully. Report generated at $REPORT_FILE"
}

cleanup_on_exit() {
    if [[ -n "${DTOP_TMP_INSTALLER:-}" && -f "$DTOP_TMP_INSTALLER" ]]; then
        rm -f -- "$DTOP_TMP_INSTALLER" 2>/dev/null || true
    fi
    if [[ -n "${RUN_TMP_DIR:-}" && -d "$RUN_TMP_DIR" ]]; then
        rm -rf -- "$RUN_TMP_DIR" 2>/dev/null || true
    fi
}

handle_error() {
    local exit_code=$?
    local line_no="$1"
    print_error "An error occurred on line $line_no (exit code: $exit_code)."
    print_info "Log file: $LOG_FILE"
    print_info "Backups: $BACKUP_DIR"
    exit $exit_code
}

main() {
    trap 'handle_error $LINENO' ERR
    trap cleanup_on_exit EXIT

    if [[ $(id -u) -ne 0 ]]; then
        printf '\n%s\n' "${RED}✗ Error: This script must be run with root privileges.${NC}"
        printf 'You are running as user '\''%s'\'', but root is required for system changes.\n' "$(whoami)"
        printf 'Please re-run the script using '\''sudo -E'\'':\n'
        printf '  %s\n\n' "${CYAN}sudo -E ./du_setup.sh${NC}"
        exit 1
    fi

    RUN_TMP_DIR=$(mktemp -d /tmp/du_setup.XXXXXX)
    chmod 700 "$RUN_TMP_DIR"

    touch "$LOG_FILE" && chmod 600 "$LOG_FILE"
    log "Starting Debian/Ubuntu hardening script."

    # --- PRELIMINARY CHECKS ---
    print_header
    if [[ "$CLEANUP_ONLY" != "true" && "$CLEANUP_PREVIEW" != "true" ]]; then
        # Validate required unattended settings before any mutating dependency or system checks
        validate_quiet_mode_config
    fi
    check_dependencies
    check_system
    run_update_check

    # --- HANDLE SPECIAL OPERATIONAL MODES ---
    if [[ "$CLEANUP_ONLY" == "true" ]]; then
        print_info "Running in cleanup-only mode..."
        detect_environment
        cleanup_provider_packages
        print_success "Cleanup-only mode completed."
        exit 0
    fi

    if [[ "$CLEANUP_PREVIEW" == "true" ]]; then
        print_info "Running cleanup preview mode..."
        detect_environment
        cleanup_provider_packages
        print_success "Cleanup preview completed."
        exit 0
    fi

    # --- NORMAL EXECUTION FLOW ---
    # Detect environment used for the summary report at the end.
    detect_environment
    # --- CORE SETUP AND HARDENING ---
    collect_config
    install_packages
    setup_user
    configure_system
    configure_firewall
    # --- Choose Firewall fail2ban/CrowdSec ---
    print_section "Intrusion Detection System (IDS)"
    local IDS_CHOICE=""
    if [[ -n "${DU_IDS:-}" ]]; then
        case "${DU_IDS,,}" in
            fail2ban|1) IDS_CHOICE="1" ;;
            crowdsec|2) IDS_CHOICE="2" ;;
            none|skip|3) IDS_CHOICE="3" ;;
            *)
                print_warning "Invalid DU_IDS value '${DU_IDS}' (expected fail2ban|crowdsec|none). Defaulting to Fail2Ban."
                IDS_CHOICE="1"
                ;;
        esac
        print_info "Selected IDS via DU_IDS=${DU_IDS}."
    elif [[ "$VERBOSE" == "false" ]]; then
        IDS_CHOICE="1"
        print_info "Quiet mode: Defaulting to Fail2Ban for Intrusion Detection."
    else
        printf '%s\n' "${CYAN}Choose an Intrusion Detection/Prevention System:${NC}"
        printf '  1) Fail2Ban (Classic, simple log parsing, standalone)\n'
        printf '  2) CrowdSec (Modern, collaborative reputation database, highly recommended)\n'
        printf '  3) Skip IDS setup\n'

        read -rp "$(printf '%s' "${CYAN}Enter choice [1]: ${NC}")" IDS_CHOICE
        IDS_CHOICE=${IDS_CHOICE:-1}
    fi

    case "$IDS_CHOICE" in
        1)
            configure_fail2ban
            IDS_INSTALLED="fail2ban"
            ;;
        2)
            configure_crowdsec
            IDS_INSTALLED="crowdsec"
            ;;
        *)
            print_info "Skipping Intrusion Detection System setup."
            IDS_INSTALLED="none"
            ;;
    esac
    configure_ssh
    configure_2fa
    configure_auto_updates
    configure_time_sync
    configure_secure_dns
    configure_kernel_hardening
    install_docker
    configure_mesh_vpn
    setup_backup
    configure_swap
    configure_security_audit

    # --- PROVIDER PACKAGE CLEANUP ---
    if [[ "$SKIP_CLEANUP" == "false" ]]; then
        cleanup_provider_packages
    else
        print_info "Skipping provider cleanup (--skip-cleanup flag set)."
        log "Provider cleanup skipped via --skip-cleanup flag."
    fi

    # --- FINAL STEPS ---
    final_cleanup
    generate_summary
}

# Run main function
main "$@"
