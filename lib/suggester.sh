#!/usr/bin/env bash
# lib/suggester.sh - Suggestion application engine for vmsec
# License: GPL v3

# ─── Auto Suggestions ─────────────────────────────────────────────────────────
apply_suggestions_auto() {
    print_section "Applying Suggestions Automatically"

    print_info "Only MUST-DO suggestions will be applied automatically."
    print_info "SHOULD and OPTIONAL suggestions require manual review."
    echo ""

    if ! confirm "Proceed with applying all MUST-DO suggestions?"; then
        print_info "Cancelled."
        return 0
    fi

    if [[ ! -f "${VMSEC_SUGGESTIONS_FILE}" ]] || [[ ! -s "${VMSEC_SUGGESTIONS_FILE}" ]]; then
        print_info "No suggestions to apply."
        return 0
    fi

    local sorted_suggestions
    sorted_suggestions=$(awk -F'|' '$1=="MUST"' "${VMSEC_SUGGESTIONS_FILE}")

    local applied=0 failed=0 skipped=0
    local log_file
    log_file="${VMSEC_REPORTS_DIR}/suggestions_$(get_timestamp).log"

    while IFS='|' read -r priority module desc cmd; do
        echo ""
        print_step "[${priority}] ${desc}"

        if [[ -z "$cmd" ]]; then
            print_info "  → No command available. Manual action required."
            ((skipped++))
            continue
        fi

        echo -e "  ${DIM}Running: ${cmd}${NC}"
        if eval "$cmd" >> "$log_file" 2>&1; then
            print_success "  → Applied successfully."
            echo "[APPLIED] ${priority} | ${module} | ${desc}" >> "$log_file"
            ((applied++))
        else
            print_error "  → Failed. Check: $log_file"
            echo "[FAILED] ${priority} | ${module} | ${desc}" >> "$log_file"
            ((failed++))
        fi
    done <<< "$sorted_suggestions"

    if [[ $(count_by_priority "SHOULD") -gt 0 || $(count_by_priority "OPTIONAL") -gt 0 ]]; then
        echo ""
        print_info "SHOULD-DO and OPTIONAL suggestions were skipped."
        print_info "Run: ${CYAN}sudo vmsec suggest --manual${NC} to review them."
    fi

    echo ""
    print_divider
    echo -e "  Applied : ${GREEN}${applied}${NC}"
    echo -e "  Skipped : ${YELLOW}${skipped}${NC}"
    echo -e "  Failed  : ${RED}${failed}${NC}"
    echo ""
    print_info "Log saved: ${log_file}"
}

# ─── Manual Suggestions ───────────────────────────────────────────────────────
apply_suggestions_manual() {
    print_section "Manual Suggestion Review"
    print_info "Review each suggestion and decide whether to apply it."
    echo ""

    if [[ ! -f "${VMSEC_SUGGESTIONS_FILE}" ]] || [[ ! -s "${VMSEC_SUGGESTIONS_FILE}" ]]; then
        print_info "No suggestions to apply."
        return 0
    fi

    local sorted_suggestions
    sorted_suggestions=$(awk -F'|' '{
        if($1=="MUST") o=1; else if($1=="SHOULD") o=2; else o=3;
        print o"|"$0
    }' "${VMSEC_SUGGESTIONS_FILE}" | sort -t'|' -k1,1n | cut -d'|' -f2-)

    local total applied skipped failed
    total=0; applied=0; skipped=0; failed=0
    local log_file
    log_file="${VMSEC_REPORTS_DIR}/suggestions_manual_$(get_timestamp).log"

    while IFS='|' read -r priority module desc cmd; do
        ((total++))

        clear 2>/dev/null || true
        print_divider
        echo ""
        echo -e "  ${BOLD}Suggestion ${total}${NC}"
        echo -e "  Priority    : $(colorize_priority "$priority")"
        echo -e "  Module      : ${CYAN}${module}${NC}"
        echo -e "  Description : ${WHITE}${desc}${NC}"
        if [[ -n "$cmd" ]]; then
            echo -e "  Command     : ${DIM}${cmd}${NC}"
        fi
        echo ""

        if [[ -z "$cmd" ]]; then
            echo -e "  ${DIM}This suggestion requires manual action — no command available.${NC}"
            echo -ne "  ${GREEN}[Enter]${NC} to continue: "
            read -r _
            ((skipped++))
            continue
        fi

        echo -e "  ${GREEN}[a]${NC} Apply this suggestion"
        echo -e "  ${YELLOW}[s]${NC} Skip"
        echo -e "  ${RED}[q]${NC} Quit"
        echo ""
        echo -ne "  ${YELLOW}Your choice [a/s/q]:${NC} "
        read -r choice

        case "${choice,,}" in
            a)
                print_step "Applying..."
                if eval "$cmd" >> "$log_file" 2>&1; then
                    print_success "Applied successfully."
                    ((applied++))
                else
                    print_error "Failed. Check: $log_file"
                    ((failed++))
                fi
                sleep 1
                ;;
            s)
                print_info "Skipped."
                ((skipped++))
                ;;
            q)
                print_info "Stopped by user."
                break
                ;;
            *)
                print_warning "Invalid choice. Skipping."
                ((skipped++))
                ;;
        esac
    done <<< "$sorted_suggestions"

    echo ""
    print_divider
    print_section "Suggestion Summary"
    echo -e "  Total   : ${WHITE}${total}${NC}"
    echo -e "  Applied : ${GREEN}${applied}${NC}"
    echo -e "  Skipped : ${YELLOW}${skipped}${NC}"
    echo -e "  Failed  : ${RED}${failed}${NC}"
    echo ""
    print_info "Log: ${log_file}"
}

colorize_priority() {
    case "$1" in
        MUST)     echo -e "${RED}${BOLD}MUST-DO${NC}" ;;
        SHOULD)   echo -e "${YELLOW}SHOULD-DO${NC}" ;;
        OPTIONAL) echo -e "${BLUE}OPTIONAL${NC}" ;;
        *)        echo "$1" ;;
    esac
}
