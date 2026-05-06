#!/usr/bin/env bash
# lib/remediator.sh - Remediation engine for vmsec findings
# License: GPL v3

# ─── Auto Remediation ─────────────────────────────────────────────────────────
remediate_auto() {
    print_section "Automatic Remediation"

    print_warning "CAUTION: Automatic remediation will execute fix commands."
    print_warning "On Kali Linux, many 'findings' are legitimate pentesting tools."
    print_warning "Only files in /tmp, /var/tmp, /home and unknown processes will be auto-removed."
    echo ""

    if ! confirm "Are you sure you want to proceed with automatic remediation?"; then
        print_info "Automatic remediation cancelled."
        return 0
    fi

    if [[ ! -f "${VMSEC_FINDINGS_FILE}" ]] || [[ ! -s "${VMSEC_FINDINGS_FILE}" ]]; then
        print_info "No findings to remediate."
        return 0
    fi

    # Sort by severity (CRITICAL first)
    local sorted_findings
    sorted_findings=$(awk -F'|' '{
        if($1=="CRITICAL") o=1; else if($1=="HIGH") o=2;
        else if($1=="MEDIUM") o=3; else if($1=="LOW") o=4; else o=5;
        print o"|"$0
    }' "${VMSEC_FINDINGS_FILE}" | sort -t'|' -k1,1n | cut -d'|' -f2-)

    local fixed=0 skipped=0 failed=0 total=0
    local log_file
    log_file="${VMSEC_REPORTS_DIR}/remediation_$(get_timestamp).log"

    echo "" | tee "$log_file"
    print_info "Remediation log: $log_file"
    echo ""

    while IFS='|' read -r sev module desc location remediable remedy; do
        ((total++))

        printf "  [%s] %s\n" "$sev" "$desc"
        printf "       Location: %s | Fixable: %s\n" "$location" "$remediable"

        if [[ "$remediable" == "no" ]]; then
            print_info "  → Skipping (manual review required)"
            echo "[SKIP] ${sev} | ${desc} | reason: not auto-remediable" >> "$log_file"
            ((skipped++))
            continue
        fi

        if [[ -z "$remedy" ]]; then
            print_info "  → Skipping (no remedy command)"
            ((skipped++))
            continue
        fi

        # Safety check: only auto-delete files in safe paths
        if echo "$remedy" | grep -qE "^(rm|shred|find.*-delete)"; then
            if ! _is_safe_path "$location"; then
                print_warning "  → Skipping auto-delete outside safe paths: $location"
                echo "[SKIP] ${sev} | ${desc} | reason: unsafe path" >> "$log_file"
                ((skipped++))
                continue
            fi
        fi

        # Execute the remedy
        print_step "  → Applying fix: ${remedy}"
        if eval "$remedy" >> "$log_file" 2>&1; then
            print_success "  → Fixed."
            echo "[FIXED] ${sev} | ${desc}" >> "$log_file"
            ((fixed++))
        else
            print_error "  → Fix failed. Check: $log_file"
            echo "[FAILED] ${sev} | ${desc}" >> "$log_file"
            ((failed++))
        fi

        # Clean associated caches
        _clean_caches "$location" "$log_file"
        echo ""

    done <<< "$sorted_findings"

    echo ""
    print_divider
    print_section "Remediation Summary"
    echo -e "  Total    : ${WHITE}${total}${NC}"
    echo -e "  Fixed    : ${GREEN}${fixed}${NC}"
    echo -e "  Skipped  : ${YELLOW}${skipped}${NC}"
    echo -e "  Failed   : ${RED}${failed}${NC}"
    echo ""
    print_info "Full log: ${log_file}"
}

# ─── Manual Remediation ───────────────────────────────────────────────────────
remediate_manual() {
    print_section "Manual Remediation"
    print_info "You will be shown each finding one by one. Choose what to do."
    echo ""

    if [[ ! -f "${VMSEC_FINDINGS_FILE}" ]] || [[ ! -s "${VMSEC_FINDINGS_FILE}" ]]; then
        print_info "No findings to remediate."
        return 0
    fi

    local sorted_findings
    sorted_findings=$(awk -F'|' '{
        if($1=="CRITICAL") o=1; else if($1=="HIGH") o=2;
        else if($1=="MEDIUM") o=3; else if($1=="LOW") o=4; else o=5;
        print o"|"$0
    }' "${VMSEC_FINDINGS_FILE}" | sort -t'|' -k1,1n | cut -d'|' -f2-)

    local total fixed skipped failed
    total=0; fixed=0; skipped=0; failed=0
    local log_file
    log_file="${VMSEC_REPORTS_DIR}/remediation_manual_$(get_timestamp).log"

    while IFS='|' read -r sev module desc location remediable remedy; do
        ((total++))

        clear 2>/dev/null || true
        print_divider
        echo ""
        echo -e "  ${BOLD}Finding ${total}${NC}"
        echo -e "  Severity    : $(colorize_severity "$sev")"
        echo -e "  Module      : ${CYAN}${module}${NC}"
        echo -e "  Description : ${WHITE}${desc}${NC}"
        echo -e "  Location    : ${YELLOW}${location}${NC}"
        echo -e "  Fixable     : ${remediable}"
        if [[ -n "$remedy" ]]; then
            echo -e "  Fix command : ${DIM}${remedy}${NC}"
        fi
        echo ""

        if [[ "$remediable" == "no" || -z "$remedy" ]]; then
            echo -e "  ${DIM}This finding requires manual investigation — no auto-fix available.${NC}"
            echo -e "  ${GREEN}[Enter]${NC} Skip and continue"
            read -r _
            ((skipped++))
            continue
        fi

        echo -e "  ${GREEN}[a]${NC} Apply fix automatically"
        echo -e "  ${YELLOW}[s]${NC} Skip this finding"
        echo -e "  ${BLUE}[v]${NC} View the fix command before running"
        echo -e "  ${RED}[q]${NC} Quit remediation"
        echo ""
        echo -ne "  ${YELLOW}Your choice [a/s/v/q]:${NC} "
        read -r choice

        case "${choice,,}" in
            a)
                print_step "Applying: ${remedy}"
                if eval "$remedy" >> "$log_file" 2>&1; then
                    print_success "Fixed successfully."
                    _clean_caches "$location" "$log_file"
                    ((fixed++))
                else
                    print_error "Fix failed. Check: $log_file"
                    ((failed++))
                fi
                sleep 1
                ;;
            s)
                print_info "Skipped."
                ((skipped++))
                ;;
            v)
                echo ""
                echo -e "  ${DIM}Command to run:${NC}"
                echo -e "  ${CYAN}${remedy}${NC}"
                echo ""
                if confirm "Run this command now?"; then
                    if eval "$remedy" >> "$log_file" 2>&1; then
                        print_success "Fixed successfully."
                        _clean_caches "$location" "$log_file"
                        ((fixed++))
                    else
                        print_error "Fix failed."
                        ((failed++))
                    fi
                else
                    ((skipped++))
                fi
                sleep 1
                ;;
            q)
                print_info "Remediation stopped by user."
                break
                ;;
            *)
                print_warning "Invalid choice. Skipping."
                ((skipped++))
                ;;
        esac
    done <<< "$sorted_findings"

    echo ""
    print_divider
    print_section "Manual Remediation Summary"
    echo -e "  Total    : ${WHITE}${total}${NC}"
    echo -e "  Fixed    : ${GREEN}${fixed}${NC}"
    echo -e "  Skipped  : ${YELLOW}${skipped}${NC}"
    echo -e "  Failed   : ${RED}${failed}${NC}"
    echo ""
    print_info "Log saved: ${log_file}"
}

# ─── Helpers ──────────────────────────────────────────────────────────────────

# Only auto-delete files in these paths — everything else is too risky
_is_safe_path() {
    local path="$1"
    local safe_patterns=(
        "^/tmp/"
        "^/var/tmp/"
        "^/home/[^/]+/Downloads/"
        "^/home/[^/]+/Desktop/"
        "^/home/[^/]+/\.cache/"
        "^/root/\.cache/"
        "^/root/Downloads/"
    )
    for pat in "${safe_patterns[@]}"; do
        if echo "$path" | grep -qE "$pat"; then
            return 0
        fi
    done
    return 1
}

# Clean associated cache files after remediation
_clean_caches() {
    local location="$1"
    local log_file="$2"

    # If a file in /tmp was removed, also clean related temp files
    if echo "$location" | grep -qE "^/tmp|^/var/tmp"; then
        find /tmp /var/tmp \
            \( -name "*.cache" -o -name "*.lock" -o -name "*.pid" \) \
            -exec rm -f {} + 2>/dev/null || true
        echo "[CACHE] Cleaned /tmp and /var/tmp cache files" >> "$log_file"
    fi

    # Clean apt cache on demand
    if echo "$location" | grep -qE "^/var/cache/apt"; then
        apt-get clean 2>/dev/null || true
        echo "[CACHE] Cleaned apt cache" >> "$log_file"
    fi
}

colorize_severity() {
    case "$1" in
        CRITICAL) echo -e "${RED}${BOLD}CRITICAL${NC}" ;;
        HIGH)     echo -e "${YELLOW}${BOLD}HIGH${NC}" ;;
        MEDIUM)   echo -e "${YELLOW}MEDIUM${NC}" ;;
        LOW)      echo -e "${BLUE}LOW${NC}" ;;
        INFO)     echo -e "${GREEN}INFO${NC}" ;;
        *)        echo "$1" ;;
    esac
}
