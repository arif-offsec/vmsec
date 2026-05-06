#!/usr/bin/env bash
# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  vmsec installer                                                            ║
# ║  Usage: sudo bash install.sh                                                ║
# ║  Or:    curl -fsSL https://raw.githubusercontent.com/arif-offsec/         ║
# ║         vmsec/main/install.sh | sudo bash                                  ║
# ╚══════════════════════════════════════════════════════════════════════════════╝
set -euo pipefail

VMSEC_INSTALL_DIR="/opt/vmsec"
VMSEC_BIN="/usr/local/bin/vmsec"
VMSEC_MAN="/usr/share/man/man1/vmsec.1"
VMSEC_CONF_DIR="/etc/vmsec"
VMSEC_LOG="/var/log/vmsec.log"
VMSEC_REPO="https://github.com/arif-offsec/vmsec"

# Colors
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; WHITE='\033[1;37m'; BOLD='\033[1m'; NC='\033[0m'

_info()    { echo -e "  ${CYAN}[→]${NC} $1"; }
_ok()      { echo -e "  ${GREEN}[✓]${NC} $1"; }
_warn()    { echo -e "  ${YELLOW}[!]${NC} $1"; }
_err()     { echo -e "  ${RED}[✗]${NC} $1" >&2; }
_section() { echo -e "\n  ${WHITE}${BOLD}── $1 ──${NC}\n"; }

check_root() {
    if [[ $EUID -ne 0 ]]; then
        _err "This installer requires root. Run: sudo bash install.sh"
        exit 1
    fi
}

check_os() {
    if ! grep -qiE "kali|debian|ubuntu|parrot" /etc/os-release 2>/dev/null; then
        _warn "vmsec is optimized for Kali Linux / Debian-based systems."
        _warn "Continuing anyway — some tools may not install correctly."
    fi
}

print_header() {
    clear 2>/dev/null || true
    echo -e "${CYAN}"
    echo "  ╔══════════════════════════════════════════════════════════╗"
    echo "  ║          vmsec Installer — VM Security Scanner          ║"
    echo "  ║          Open Source | GPL v3 | Kali Linux VM           ║"
    echo "  ╚══════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

install_from_git() {
    _section "Installing vmsec from repository"

    if ! command -v git &>/dev/null; then
        _info "Installing git..."
        apt-get install -y -qq git
    fi

    if [[ -d "$VMSEC_INSTALL_DIR" ]]; then
        _info "Updating existing installation..."
        git -C "$VMSEC_INSTALL_DIR" pull --quiet 2>/dev/null || {
            _warn "Git pull failed. Reinstalling from scratch..."
            rm -rf "$VMSEC_INSTALL_DIR"
            git clone --quiet "$VMSEC_REPO" "$VMSEC_INSTALL_DIR"
        }
    else
        _info "Cloning vmsec to ${VMSEC_INSTALL_DIR}..."
        git clone --quiet "$VMSEC_REPO" "$VMSEC_INSTALL_DIR"
    fi

    _ok "Repository ready at: ${VMSEC_INSTALL_DIR}"
}

install_from_local() {
    # Called when install.sh is run from inside the repo directory
    local src_dir
    src_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

    _section "Installing vmsec from local directory: ${src_dir}"

    if [[ "$src_dir" != "$VMSEC_INSTALL_DIR" ]]; then
        mkdir -p "$VMSEC_INSTALL_DIR"
        cp -r "${src_dir}/." "$VMSEC_INSTALL_DIR/"
        _ok "Copied to: ${VMSEC_INSTALL_DIR}"
    else
        _ok "Already in install directory."
    fi
}

setup_symlink() {
    _section "Setting up vmsec command"

    ln -sf "${VMSEC_INSTALL_DIR}/vmsec" "$VMSEC_BIN"
    chmod +x "${VMSEC_INSTALL_DIR}/vmsec"
    chmod +x "${VMSEC_INSTALL_DIR}/lib/"*.sh
    chmod +x "${VMSEC_INSTALL_DIR}/scanners/"*.sh
    _ok "Command installed: ${VMSEC_BIN}"
    _info "You can now run: sudo vmsec"
}

setup_man() {
    _section "Installing man page"

    if [[ -f "${VMSEC_INSTALL_DIR}/man/vmsec.1" ]]; then
        cp "${VMSEC_INSTALL_DIR}/man/vmsec.1" "$VMSEC_MAN"
        gzip -f "$VMSEC_MAN" 2>/dev/null || true
        mandb -q 2>/dev/null || true
        _ok "Man page installed. Run: man vmsec"
    else
        _warn "Man page not found. Skipping."
    fi
}

setup_config() {
    _section "Setting up configuration"

    mkdir -p "$VMSEC_CONF_DIR"
    if [[ ! -f "${VMSEC_CONF_DIR}/vmsec.conf" ]]; then
        cp "${VMSEC_INSTALL_DIR}/conf/vmsec.conf" "${VMSEC_CONF_DIR}/vmsec.conf"
        _ok "Config installed: ${VMSEC_CONF_DIR}/vmsec.conf"
    else
        _warn "Config already exists — not overwriting: ${VMSEC_CONF_DIR}/vmsec.conf"
    fi

    # Create log file
    touch "$VMSEC_LOG"
    chmod 640 "$VMSEC_LOG"
    _ok "Log file: ${VMSEC_LOG}"

    # Create reports directory
    mkdir -p "${VMSEC_INSTALL_DIR}/reports"
    chmod 750 "${VMSEC_INSTALL_DIR}/reports"
    _ok "Reports directory: ${VMSEC_INSTALL_DIR}/reports"
}

run_tool_install() {
    _section "Installing security tools"
    _info "This will install all security scanning tools via apt..."
    echo ""
    "${VMSEC_BIN}" install
}

print_done() {
    echo ""
    echo -e "${GREEN}${BOLD}  ╔══════════════════════════════════════════════════╗"
    echo -e "  ║  ✓  vmsec installed successfully!               ║"
    echo -e "  ╚══════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "  ${WHITE}Quick start:${NC}"
    echo -e "    ${CYAN}sudo vmsec install${NC}   — Install all security tools"
    echo -e "    ${CYAN}sudo vmsec scan${NC}      — Run a full security scan"
    echo -e "    ${CYAN}man vmsec${NC}            — Read the full manual"
    echo -e "    ${CYAN}sudo vmsec help${NC}      — Show all commands"
    echo ""
}

main() {
    print_header
    check_root
    check_os

    # Detect if running from inside the cloned repo or as a remote install
    local script_dir
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

    if [[ -f "${script_dir}/vmsec" && -d "${script_dir}/lib" ]]; then
        install_from_local
    else
        install_from_git
    fi

    setup_symlink
    setup_man
    setup_config

    echo ""
    echo -ne "  ${YELLOW}[?]${NC} Install all security tools now? [Y/n]: "
    read -r resp
    resp="${resp:-y}"
    if [[ "${resp,,}" == "y" || "${resp,,}" == "yes" ]]; then
        run_tool_install
    else
        echo ""
        _info "Skipped. Run later: ${CYAN}sudo vmsec install${NC}"
    fi

    print_done
}

main "$@"
