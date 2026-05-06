#!/usr/bin/env bash
# lib/installer.sh - Install and update all vmsec dependencies
# License: GPL v3

# All tools managed by vmsec
declare -A VMSEC_TOOLS=(
    [clamav]="clamav clamav-daemon clamav-freshclam"
    [rkhunter]="rkhunter"
    [chkrootkit]="chkrootkit"
    [lynis]="lynis"
    [nethogs]="nethogs"
    [net-tools]="net-tools"
    [iproute2]="iproute2"
    [lsof]="lsof"
    [unhide]="unhide"
    [auditd]="auditd audispd-plugins"
    [aide]="aide"
    [ufw]="ufw"
    [fail2ban]="fail2ban"
    [logwatch]="logwatch"
    [psmisc]="psmisc"
    [procps]="procps"
)

install_all_tools() {
    print_banner
    print_section "Installing vmsec Security Tools"

    if ! check_internet; then
        print_error "No internet connection. Please connect and retry."
        exit 1
    fi

    print_step "Updating apt package lists..."
    if ! apt-get update -qq 2>/dev/null; then
        print_error "apt-get update failed. Check your package sources."
        exit 1
    fi
    print_success "Package lists updated."

    local failed=0
    local installed=0
    local skipped=0

    for tool_group in "${!VMSEC_TOOLS[@]}"; do
        local packages="${VMSEC_TOOLS[$tool_group]}"
        local all_installed=true

        for pkg in $packages; do
            if ! dpkg -s "$pkg" &>/dev/null; then
                all_installed=false
                break
            fi
        done

        if [[ "$all_installed" == "true" ]]; then
            print_success "[SKIP]    ${tool_group} — already installed"
            ((skipped++))
            continue
        fi

        print_step "Installing: ${tool_group} (${packages})..."
        if DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $packages > /tmp/vmsec_apt_out 2>&1; then
            print_success "[DONE]    ${tool_group}"
            ((installed++))
        else
            print_error "[FAILED]  ${tool_group} — check /tmp/vmsec_apt_out"
            ((failed++))
        fi
    done

    # Post-install setup
    _post_install_setup

    echo ""
    print_divider
    print_success "Installation complete."
    echo -e "  Installed : ${GREEN}${installed}${NC}"
    echo -e "  Skipped   : ${YELLOW}${skipped}${NC} (already present)"
    echo -e "  Failed    : ${RED}${failed}${NC}"
    echo ""

    if [[ $failed -gt 0 ]]; then
        print_warning "Some tools failed to install. Check apt logs."
        return 1
    fi

    print_info "Run: ${CYAN}sudo vmsec scan${NC} to start your first scan."
}

_post_install_setup() {
    print_step "Running post-install setup..."

    # ClamAV — update virus database
    if is_tool_installed freshclam; then
        print_step "Updating ClamAV virus definitions (this may take a moment)..."
        systemctl stop clamav-freshclam 2>/dev/null || true
        freshclam --quiet 2>/dev/null && print_success "ClamAV definitions updated." || \
            print_warning "ClamAV definition update failed — will retry on next scan."
        systemctl start clamav-freshclam 2>/dev/null || true
    fi

    # rkhunter — update database
    if is_tool_installed rkhunter; then
        print_step "Updating rkhunter database..."
        rkhunter --update --quiet 2>/dev/null && \
        rkhunter --propupd --quiet 2>/dev/null && \
            print_success "rkhunter database updated." || \
            print_warning "rkhunter update failed — run: sudo rkhunter --update"
    fi

    # AIDE — initialize baseline database
    if is_tool_installed aide; then
        if [[ ! -f /var/lib/aide/aide.db ]]; then
            print_step "Initializing AIDE file integrity database (this may take a few minutes)..."
            aideinit --yes 2>/dev/null && \
            cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db 2>/dev/null && \
                print_success "AIDE baseline created." || \
                print_warning "AIDE init failed — run: sudo aideinit"
        else
            print_success "AIDE database already exists."
        fi
    fi

    # UFW — enable with secure defaults if not active
    if is_tool_installed ufw; then
        if ! ufw status 2>/dev/null | grep -q "Status: active"; then
            ufw --force reset 2>/dev/null || true
            ufw default deny incoming 2>/dev/null
            ufw default allow outgoing 2>/dev/null
            ufw --force enable 2>/dev/null && \
                print_success "UFW firewall enabled (deny incoming / allow outgoing)." || \
                print_warning "UFW enable failed — run: sudo ufw enable"
        else
            print_success "UFW is already active."
        fi
    fi

    # auditd — enable service
    if is_tool_installed auditctl; then
        systemctl enable auditd 2>/dev/null && \
        systemctl start auditd 2>/dev/null && \
            print_success "auditd service enabled and started." || \
            print_warning "auditd failed to start."
    fi
}

update_all_tools() {
    print_section "Updating all vmsec security tools"

    if ! check_internet; then
        print_error "No internet connection."
        exit 1
    fi

    print_step "Running apt-get update..."
    apt-get update -qq 2>/dev/null
    print_success "Package lists updated."

    # Collect all package names
    local all_packages=""
    for pkgs in "${VMSEC_TOOLS[@]}"; do
        all_packages="${all_packages} ${pkgs}"
    done

    print_step "Upgrading packages..."
    if DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y -qq $all_packages > /tmp/vmsec_upgrade_out 2>&1; then
        print_success "All tools upgraded successfully."
    else
        print_warning "Some packages may not have upgraded. Check /tmp/vmsec_upgrade_out"
    fi

    # Refresh databases
    if is_tool_installed freshclam; then
        print_step "Refreshing ClamAV definitions..."
        systemctl stop clamav-freshclam 2>/dev/null || true
        freshclam --quiet 2>/dev/null && print_success "ClamAV definitions refreshed." || \
            print_warning "ClamAV definition update failed."
        systemctl start clamav-freshclam 2>/dev/null || true
    fi

    if is_tool_installed rkhunter; then
        print_step "Refreshing rkhunter database..."
        rkhunter --update --quiet 2>/dev/null && print_success "rkhunter database refreshed." || \
            print_warning "rkhunter update failed."
    fi

    print_success "Update complete."
}
