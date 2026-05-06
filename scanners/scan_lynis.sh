#!/usr/bin/env bash
# scanners/scan_lynis.sh - Lynis comprehensive system security audit
# Sourced by vmsec main — has access to all lib functions
# License: GPL v3

print_info "Lynis: Checking installation..."

if ! require_tool lynis; then
    record_finding "MEDIUM" "lynis" \
        "Lynis is not installed — system security audit unavailable." \
        "-" "yes" \
        "apt-get install -y lynis"
    record_suggestion "MUST" "lynis" \
        "Install Lynis for comprehensive system security auditing." \
        "apt-get install -y lynis"
    return 0
fi

LYNIS_LOG="${VMSEC_TMP_DIR}/lynis.log"
LYNIS_REPORT="${VMSEC_TMP_DIR}/lynis-report.dat"

# Update Lynis
print_step "Updating Lynis..."
lynis update info &>/dev/null || true

print_step "Running Lynis system audit (this will take 2-4 minutes)..."
lynis audit system \
    --no-colors \
    --quiet \
    --logfile "$LYNIS_LOG" \
    --report-file "$LYNIS_REPORT" \
    2>/dev/null &
local lynis_pid=$!
spinner "$lynis_pid" "Running Lynis system audit"
wait "$lynis_pid" || true

if [[ ! -f "$LYNIS_REPORT" ]]; then
    print_warning "Lynis report not generated. Trying alternate location..."
    LYNIS_REPORT="/var/log/lynis-report.dat"
    LYNIS_LOG="/var/log/lynis.log"
fi

# Extract hardening index / score
local hardening_index
hardening_index=$(grep "hardening_index" "$LYNIS_REPORT" 2>/dev/null | cut -d'=' -f2 | head -1)
if [[ -n "$hardening_index" ]]; then
    print_info "Lynis Hardening Index: ${hardening_index}/100"
    if [[ "$hardening_index" -lt 50 ]]; then
        record_finding "HIGH" "lynis" \
            "System hardening index is low: ${hardening_index}/100 — system needs significant hardening." \
            "-" "no" ""
    elif [[ "$hardening_index" -lt 70 ]]; then
        record_finding "MEDIUM" "lynis" \
            "System hardening index is moderate: ${hardening_index}/100 — improvements recommended." \
            "-" "no" ""
    else
        print_success "Lynis hardening index: ${hardening_index}/100 — good."
    fi
fi

# Parse warnings from lynis log
if [[ -f "$LYNIS_LOG" ]]; then
    local warning_count=0
    while IFS= read -r line; do
        if echo "$line" | grep -qE "^\[WARNING\]|^Warning:"; then
            ((warning_count++))
            local clean
            clean=$(echo "$line" | sed 's/\[WARNING\]//;s/Warning://g' | xargs)
            record_finding "MEDIUM" "lynis" \
                "Lynis warning: ${clean}" \
                "-" "no" ""
        fi
    done < "$LYNIS_LOG"

    if [[ "$warning_count" -gt 0 ]]; then
        print_warning "Lynis: ${warning_count} warning(s) found."
    fi
fi

# Parse suggestions from lynis report
if [[ -f "$LYNIS_REPORT" ]]; then
    local suggestion_count=0
    while IFS= read -r line; do
        if echo "$line" | grep -qE "^suggestion\["; then
            ((suggestion_count++))
            local sug_text
            sug_text=$(echo "$line" | cut -d'=' -f2- | tr -d '[]' | xargs)

            # Determine priority based on keywords
            local priority="OPTIONAL"
            if echo "$sug_text" | grep -qiE "firewall|ssh|root|password|kernel|update|patch"; then
                priority="MUST"
            elif echo "$sug_text" | grep -qiE "permission|log|audit|service|mount"; then
                priority="SHOULD"
            fi

            # Extract possible test ID as command reference
            local test_id
            test_id=$(echo "$line" | grep -oE '\[([A-Z]+-[0-9]+)\]' | head -1 | tr -d '[]')

            record_suggestion "$priority" "lynis" \
                "${sug_text}" \
                ""
        fi
    done < "$LYNIS_REPORT"

    print_info "Lynis: ${suggestion_count} suggestion(s) found."
fi

# Check for critical security issues in report
declare -A CRITICAL_CHECKS=(
    ["FIRE-4508"]="No firewall active"
    ["AUTH-9262"]="Root login permitted via SSH"
    ["KRNL-5820"]="Kernel needs update"
    ["MALW-3280"]="No malware scanner found"
    ["PKGS-7392"]="Vulnerable packages found"
)

for check_id in "${!CRITICAL_CHECKS[@]}"; do
    if grep -q "$check_id" "$LYNIS_REPORT" 2>/dev/null; then
        record_finding "HIGH" "lynis" \
            "Lynis critical check failed [${check_id}]: ${CRITICAL_CHECKS[$check_id]}" \
            "-" "no" ""
    fi
done

print_success "Lynis audit complete."
print_info "Full log: ${LYNIS_LOG}"
