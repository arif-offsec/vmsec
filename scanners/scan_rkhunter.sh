#!/usr/bin/env bash
# scanners/scan_rkhunter.sh - rkhunter rootkit & backdoor scanner
# Sourced by vmsec main — has access to all lib functions
# License: GPL v3

print_info "rkhunter: Checking installation..."

if ! require_tool rkhunter; then
    record_finding "HIGH" "rkhunter" \
        "rkhunter is not installed — rootkit scanning unavailable." \
        "-" "yes" \
        "apt-get install -y rkhunter"
    record_suggestion "MUST" "rkhunter" \
        "Install rkhunter for rootkit detection." \
        "apt-get install -y rkhunter && rkhunter --update"
    return 0
fi

RKHUNTER_LOG="${VMSEC_TMP_DIR}/rkhunter.log"

# Update database
print_step "Updating rkhunter database..."
rkhunter --update --quiet 2>/dev/null || print_warning "rkhunter database update failed."

# Update file properties database
print_step "Updating file properties baseline..."
rkhunter --propupd --quiet 2>/dev/null || true

print_step "Running rkhunter scan (this may take a moment)..."
rkhunter \
    --check \
    --skip-keypress \
    --quiet \
    --report-warnings-only \
    --logfile "$RKHUNTER_LOG" \
    2>/dev/null &

local rk_pid=$!
spinner "$rk_pid" "Running rkhunter rootkit scan"
wait "$rk_pid" || true  # rkhunter exits non-zero when it finds warnings — that's normal

if [[ ! -f "$RKHUNTER_LOG" ]]; then
    print_warning "rkhunter log not found. Scan may have failed."
    record_finding "MEDIUM" "rkhunter" \
        "rkhunter scan produced no log output — check rkhunter configuration." \
        "/var/log/rkhunter.log" "no" ""
    return 0
fi

# Parse warnings
local warning_count=0
while IFS= read -r line; do
    # Skip empty lines and headers
    [[ -z "$line" || "$line" =~ ^\[  ]] || true

    if echo "$line" | grep -qiE "warning|found|suspect"; then
        ((warning_count++))
        local severity="HIGH"

        if echo "$line" | grep -qiE "rootkit|trojan|backdoor|hidden"; then
            severity="CRITICAL"
        elif echo "$line" | grep -qiE "possible|suspect"; then
            severity="MEDIUM"
        fi

        # Extract file path if present
        local location="-"
        local filepath
        filepath=$(echo "$line" | grep -oE '/[a-zA-Z0-9/_.-]+' | head -1)
        if [[ -n "$filepath" ]]; then
            location="$filepath"
        fi

        local clean_line
        clean_line=$(echo "$line" | sed 's/\[.*\]//g' | xargs)

        record_finding "$severity" "rkhunter" \
            "rkhunter: ${clean_line}" \
            "${location}" \
            "partial" \
            ""
    fi
done < "$RKHUNTER_LOG"

# Check for rootkit-specific findings
local rootkit_count
rootkit_count=$(grep -ciE "rootkit" "$RKHUNTER_LOG" 2>/dev/null || echo "0")
if [[ "$rootkit_count" -gt 0 ]]; then
    record_finding "CRITICAL" "rkhunter" \
        "rkhunter detected potential rootkit activity (${rootkit_count} occurrences)" \
        "/var/log/rkhunter.log" "no" ""
fi

# Check hidden files in /tmp and /dev
local hidden_in_tmp
hidden_in_tmp=$(find /tmp /var/tmp -name ".*" -not -name ".." 2>/dev/null | head -10)
if [[ -n "$hidden_in_tmp" ]]; then
    while IFS= read -r hf; do
        record_finding "HIGH" "rkhunter" \
            "Hidden file found in /tmp or /var/tmp: ${hf}" \
            "$hf" "yes" \
            "rm -rf '${hf}'"
    done <<< "$hidden_in_tmp"
fi

# Suggestions
record_suggestion "SHOULD" "rkhunter" \
    "Schedule weekly rkhunter scans via cron for continuous rootkit monitoring." \
    "echo '0 3 * * 0 root /usr/bin/rkhunter --check --skip-keypress --report-warnings-only' >> /etc/cron.d/rkhunter"

if [[ "$warning_count" -eq 0 ]]; then
    print_success "rkhunter: No rootkits or warnings detected."
else
    print_warning "rkhunter: ${warning_count} warning(s) found. Review findings."
fi

print_info "Full rkhunter log: /var/log/rkhunter.log"
print_success "rkhunter scan complete."
