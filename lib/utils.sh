#!/usr/bin/env bash
# lib/utils.sh - Core utility functions for vmsec
# Part of vmsec — VM Security Scanner
# License: GPL v3

# ─── Colors ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
WHITE='\033[1;37m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m'

# ─── Banner ───────────────────────────────────────────────────────────────────
print_banner() {
    clear 2>/dev/null || true
    echo -e "${CYAN}"
    echo "  ╔══════════════════════════════════════════════════════════════╗"
    echo "  ║                                                              ║"
    echo "  ║   ██╗   ██╗███╗   ███╗███████╗███████╗ ██████╗             ║"
    echo "  ║   ██║   ██║████╗ ████║██╔════╝██╔════╝██╔════╝             ║"
    echo "  ║   ██║   ██║██╔████╔██║███████╗█████╗  ██║                  ║"
    echo "  ║   ╚██╗ ██╔╝██║╚██╔╝██║╚════██║██╔══╝  ██║                  ║"
    echo "  ║    ╚████╔╝ ██║ ╚═╝ ██║███████║███████╗╚██████╗             ║"
    echo "  ║     ╚═══╝  ╚═╝     ╚═╝╚══════╝╚══════╝ ╚═════╝             ║"
    echo "  ║                                                              ║"
    echo -e "  ║   ${WHITE}VM Security Scanner v${VMSEC_VERSION:-1.0.0}${CYAN}                                ║"
    echo "  ║   Open Source | GPL v3 | Kali Linux VM Security Suite      ║"
    echo "  ║                                                              ║"
    echo "  ╚══════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

# ─── Print Functions ──────────────────────────────────────────────────────────
print_info()     { echo -e "  ${BLUE}[INFO]${NC}     $1"; _log "INFO" "$1"; }
print_success()  { echo -e "  ${GREEN}[✓]${NC}        $1"; _log "SUCCESS" "$1"; }
print_warning()  { echo -e "  ${YELLOW}[WARNING]${NC}  $1"; _log "WARNING" "$1"; }
print_error()    { echo -e "  ${RED}[ERROR]${NC}    $1" >&2; _log "ERROR" "$1"; }
print_critical() { echo -e "  ${RED}${BOLD}[CRITICAL]${NC} ${RED}$1${NC}"; _log "CRITICAL" "$1"; }
print_step()     { echo -e "  ${CYAN}[→]${NC}        $1"; _log "STEP" "$1"; }

print_section() {
    echo ""
    echo -e "  ${MAGENTA}${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "  ${MAGENTA}${BOLD}  $1${NC}"
    echo -e "  ${MAGENTA}${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""
}

print_divider() {
    echo -e "  ${DIM}──────────────────────────────────────────────────────────${NC}"
}

# ─── Logging ──────────────────────────────────────────────────────────────────
_log() {
    local level="$1"
    local message="$2"
    local ts
    ts=$(date '+%Y-%m-%d %H:%M:%S')
    echo "[${ts}] [${level}] ${message}" >> "${VMSEC_LOG_FILE:-/tmp/vmsec.log}" 2>/dev/null || true
}

# ─── Findings Database ────────────────────────────────────────────────────────
# Format: SEVERITY|MODULE|DESCRIPTION|LOCATION|REMEDIABLE|REMEDY_CMD
# SEVERITY: CRITICAL HIGH MEDIUM LOW INFO
# REMEDIABLE: yes no partial

record_finding() {
    local severity="$1"      # CRITICAL|HIGH|MEDIUM|LOW|INFO
    local module="$2"        # Scanner name
    local description="$3"  # Human-readable description
    local location="$4"     # File, process, or '-'
    local remediable="$5"   # yes|no|partial
    local remedy_cmd="$6"   # Shell command to fix it, or ''

    # Sanitize — replace pipes in user-facing fields with semicolons
    description="${description//|/;}"
    location="${location//|/;}"
    remedy_cmd="${remedy_cmd//|/;}"

    echo "${severity}|${module}|${description}|${location}|${remediable}|${remedy_cmd}" \
        >> "${VMSEC_FINDINGS_FILE}"

    case "$severity" in
        CRITICAL) print_critical "${description}" ;;
        HIGH)     print_warning  "${description}" ;;
        MEDIUM)   print_warning  "${description}" ;;
        LOW)      print_info     "${description}" ;;
        INFO)     print_info     "${description}" ;;
    esac
}

# Format: PRIORITY|MODULE|DESCRIPTION|COMMAND
# PRIORITY: MUST SHOULD OPTIONAL
record_suggestion() {
    local priority="$1"     # MUST|SHOULD|OPTIONAL
    local module="$2"
    local description="$3"
    local command="$4"

    description="${description//|/;}"
    command="${command//|/;}"

    echo "${priority}|${module}|${description}|${command}" \
        >> "${VMSEC_SUGGESTIONS_FILE}"
}

# ─── Severity Sort Order ──────────────────────────────────────────────────────
# Returns a numeric sort key for severity
severity_order() {
    case "$1" in
        CRITICAL) echo 1 ;;
        HIGH)     echo 2 ;;
        MEDIUM)   echo 3 ;;
        LOW)      echo 4 ;;
        INFO)     echo 5 ;;
        *)        echo 6 ;;
    esac
}

priority_order() {
    case "$1" in
        MUST)     echo 1 ;;
        SHOULD)   echo 2 ;;
        OPTIONAL) echo 3 ;;
        *)        echo 4 ;;
    esac
}

# ─── Root Check ───────────────────────────────────────────────────────────────
check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo ""
        print_error "vmsec requires root privileges."
        echo -e "  ${YELLOW}Please run: ${CYAN}sudo vmsec $*${NC}"
        echo ""
        exit 1
    fi
}

# ─── Tool Helpers ─────────────────────────────────────────────────────────────
is_tool_installed() {
    command -v "$1" &>/dev/null
}

require_tool() {
    local tool="$1"
    if ! is_tool_installed "$tool"; then
        print_warning "${tool} is not installed. Run: sudo vmsec install"
        return 1
    fi
    return 0
}

# ─── Spinner ──────────────────────────────────────────────────────────────────
spinner() {
    local pid="$1"
    local msg="$2"
    local spin=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
    local i=0
    tput civis 2>/dev/null || true
    while kill -0 "$pid" 2>/dev/null; do
        printf "  \r${CYAN}%s${NC} %s " "${spin[$i]}" "$msg"
        i=$(( (i + 1) % 10 ))
        sleep 0.12
    done
    tput cnorm 2>/dev/null || true
    printf "\r\033[K"
}

# Run a command with a spinner
run_with_spinner() {
    local msg="$1"
    shift
    ("$@") &>/dev/null &
    local pid=$!
    spinner "$pid" "$msg"
    wait "$pid"
    return $?
}

# ─── Confirmation ─────────────────────────────────────────────────────────────
confirm() {
    local msg="$1"
    local default="${2:-n}"
    local resp
    if [[ "$default" == "y" ]]; then
        echo -ne "  ${YELLOW}[?]${NC} ${msg} [Y/n]: "
    else
        echo -ne "  ${YELLOW}[?]${NC} ${msg} [y/N]: "
    fi
    read -r resp
    resp="${resp:-$default}"
    [[ "${resp,,}" == "y" || "${resp,,}" == "yes" ]]
}

# ─── Misc Helpers ─────────────────────────────────────────────────────────────
get_timestamp()    { date '+%Y-%m-%d_%H-%M-%S'; }
get_readable_date(){ date '+%Y-%m-%d %H:%M:%S'; }
get_os_info()      { grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d'"' -f2 || echo "Unknown Linux"; }
get_kernel()       { uname -r; }
get_hostname()     { hostname 2>/dev/null || echo "unknown"; }

check_internet() {
    ping -c 1 -W 3 8.8.8.8 &>/dev/null || \
    ping -c 1 -W 3 1.1.1.1 &>/dev/null
}

# Count findings by severity from findings file
count_by_severity() {
    local sev="$1"
    local file="${VMSEC_FINDINGS_FILE}"
    if [[ -f "$file" ]]; then
        grep -c "^${sev}|" "$file" 2>/dev/null || true
        return 0
    fi
    echo "0"
}

count_by_priority() {
    local pri="$1"
    local file="${VMSEC_SUGGESTIONS_FILE}"
    if [[ -f "$file" ]]; then
        grep -c "^${pri}|" "$file" 2>/dev/null || true
        return 0
    fi
    echo "0"
}
