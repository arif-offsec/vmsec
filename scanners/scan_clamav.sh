#!/usr/bin/env bash
# scanners/scan_clamav.sh - ClamAV virus, trojan & malware scanner
# Sourced by vmsec main — has access to all lib functions
# License: GPL v3

print_info "ClamAV: Checking installation..."

if ! require_tool clamscan; then
    record_finding "HIGH" "clamav" \
        "ClamAV is not installed — malware scanning unavailable." \
        "-" "yes" \
        "apt-get install -y clamav clamav-daemon clamav-freshclam"
    record_suggestion "MUST" "clamav" \
        "Install ClamAV for malware detection." \
        "apt-get install -y clamav clamav-daemon && freshclam"
    return 0
fi

# Update virus definitions if allowed
if [[ "${VMSEC_AUTO_UPDATE_DEFS:-yes}" == "yes" ]]; then
    print_step "Updating ClamAV virus definitions..."
    systemctl stop clamav-freshclam 2>/dev/null || true
    freshclam --quiet 2>/dev/null || print_warning "ClamAV definition update failed — using existing."
    systemctl start clamav-freshclam 2>/dev/null || true
    print_success "ClamAV definitions ready."
fi

# Define scan targets
SCAN_TARGETS=(
    "/home"
    "/tmp"
    "/var/tmp"
    "/root"
    "/dev/shm"
)

CLAMAV_LOG="${VMSEC_TMP_DIR}/clamav_output.log"
INFECTED_LOG="${VMSEC_TMP_DIR}/clamav_infected.log"
> "$CLAMAV_LOG"
> "$INFECTED_LOG"

for target in "${SCAN_TARGETS[@]}"; do
    if [[ ! -d "$target" ]]; then
        continue
    fi

    print_step "Scanning: ${target}"

    clamscan \
        --recursive \
        --infected \
        --no-summary \
        --stdout \
        ${VMSEC_CLAMAV_EXTRA_OPTS:---suppress-ok-results} \
        "$target" \
        >> "$CLAMAV_LOG" 2>/dev/null &

    local clamav_pid=$!
    spinner "$clamav_pid" "Scanning ${target}"
    wait "$clamav_pid"
done

# Parse results
if grep -q "FOUND" "$CLAMAV_LOG" 2>/dev/null; then
    grep "FOUND" "$CLAMAV_LOG" > "$INFECTED_LOG"

    while IFS= read -r line; do
        local filepath
        filepath=$(echo "$line" | awk -F': ' '{print $1}')
        local threat
        threat=$(echo "$line" | awk -F': ' '{print $2}' | sed 's/ FOUND//')

        local severity="HIGH"
        if echo "$threat" | grep -qiE "trojan|ransomware|rootkit|backdoor"; then
            severity="CRITICAL"
        fi

        record_finding "$severity" "clamav" \
            "ClamAV detected: ${threat}" \
            "${filepath}" \
            "yes" \
            "shred -u -z '${filepath}' 2>/dev/null || rm -f '${filepath}'"
    done < "$INFECTED_LOG"

    local count
    count=$(wc -l < "$INFECTED_LOG")
    print_critical "ClamAV found ${count} infected file(s)!"
else
    print_success "ClamAV: No infections found in scanned directories."
fi

# Check if ClamAV daemon is running (optional)
if ! systemctl is-active clamav-daemon &>/dev/null; then
    record_suggestion "SHOULD" "clamav" \
        "Enable ClamAV daemon for real-time protection." \
        "systemctl enable clamav-daemon && systemctl start clamav-daemon"
fi

# Check definition age
local db_info
db_info=$(clamscan --version 2>/dev/null | head -1)
print_info "ClamAV version: ${db_info}"

print_success "ClamAV scan complete."
