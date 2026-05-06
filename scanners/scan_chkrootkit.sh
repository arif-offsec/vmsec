#!/usr/bin/env bash
# scanners/scan_chkrootkit.sh - chkrootkit scanner (different engine from rkhunter)
# Sourced by vmsec main — has access to all lib functions
# License: GPL v3

print_info "chkrootkit: Checking installation..."

if ! require_tool chkrootkit; then
    record_finding "MEDIUM" "chkrootkit" \
        "chkrootkit is not installed — secondary rootkit scanner unavailable." \
        "-" "yes" \
        "apt-get install -y chkrootkit"
    record_suggestion "MUST" "chkrootkit" \
        "Install chkrootkit as a secondary rootkit detection engine." \
        "apt-get install -y chkrootkit"
    return 0
fi

CHKROOTKIT_LOG="${VMSEC_TMP_DIR}/chkrootkit.log"

print_step "Running chkrootkit scan..."
chkrootkit 2>/dev/null > "$CHKROOTKIT_LOG" &
local ck_pid=$!
spinner "$ck_pid" "Running chkrootkit"
wait "$ck_pid" || true

if [[ ! -f "$CHKROOTKIT_LOG" ]]; then
    print_warning "chkrootkit produced no output."
    return 0
fi

local infected_count=0

while IFS= read -r line; do
    # chkrootkit marks positives with "INFECTED"
    if echo "$line" | grep -q "INFECTED"; then
        ((infected_count++))
        local check_name
        check_name=$(echo "$line" | awk '{print $1}')
        local detail
        detail=$(echo "$line" | sed "s/^${check_name}//g" | xargs)

        record_finding "CRITICAL" "chkrootkit" \
            "chkrootkit INFECTED: ${check_name} — ${detail}" \
            "${check_name}" "no" ""
    fi

    # Suspicious findings (not definitive but worth noting)
    if echo "$line" | grep -qiE "suspicious|warning"; then
        local clean
        clean=$(echo "$line" | xargs)
        record_finding "MEDIUM" "chkrootkit" \
            "chkrootkit suspicious finding: ${clean}" \
            "-" "no" ""
    fi

    # Hidden processes (sign of rootkit)
    if echo "$line" | grep -qiE "hidden process"; then
        local hline
        hline=$(echo "$line" | xargs)
        record_finding "HIGH" "chkrootkit" \
            "chkrootkit: ${hline}" \
            "-" "no" ""
    fi

done < "$CHKROOTKIT_LOG"

# Specifically check for LKM (Loadable Kernel Module) rootkits
if grep -qiE "lkm|kernel module" "$CHKROOTKIT_LOG" 2>/dev/null; then
    record_finding "CRITICAL" "chkrootkit" \
        "chkrootkit detected possible LKM (Loadable Kernel Module) rootkit." \
        "/proc/modules" "no" ""
fi

# Check for packet sniffers (sign of network monitoring malware)
local sniffer_line
sniffer_line=$(grep -i "sniffer" "$CHKROOTKIT_LOG" 2>/dev/null | grep -v "not found" | head -1)
if [[ -n "$sniffer_line" ]]; then
    record_finding "HIGH" "chkrootkit" \
        "Possible packet sniffer detected: ${sniffer_line}" \
        "-" "no" ""
fi

if [[ "$infected_count" -eq 0 ]]; then
    print_success "chkrootkit: No rootkits detected."
else
    print_critical "chkrootkit: ${infected_count} infection(s) detected!"
fi

record_suggestion "SHOULD" "chkrootkit" \
    "Run chkrootkit weekly to catch rootkits not detected by rkhunter." \
    "echo '0 4 * * 0 root /usr/sbin/chkrootkit > /var/log/chkrootkit.log 2>&1' >> /etc/cron.d/chkrootkit"

print_success "chkrootkit scan complete."
