#!/usr/bin/env bash
# scanners/scan_crontabs.sh - Detect malicious or suspicious cron jobs
# Sourced by vmsec main — has access to all lib functions
# License: GPL v3

print_step "Scanning cron jobs for malicious entries..."

CRON_LOG="${VMSEC_TMP_DIR}/crontabs.log"
> "$CRON_LOG"

# ─── Gather All Cron Sources ──────────────────────────────────────────────────
declare -a CRON_FILES=(
    "/etc/crontab"
    "/etc/cron.d/"
    "/etc/cron.daily/"
    "/etc/cron.hourly/"
    "/etc/cron.weekly/"
    "/etc/cron.monthly/"
    "/var/spool/cron/"
    "/var/spool/cron/crontabs/"
)

# Collect all cron content
for cron_path in "${CRON_FILES[@]}"; do
    if [[ -f "$cron_path" ]]; then
        echo "### FILE: $cron_path ###" >> "$CRON_LOG"
        cat "$cron_path" 2>/dev/null >> "$CRON_LOG"
        echo "" >> "$CRON_LOG"
    elif [[ -d "$cron_path" ]]; then
        for f in "${cron_path}"*; do
            if [[ -f "$f" ]]; then
                echo "### FILE: $f ###" >> "$CRON_LOG"
                cat "$f" 2>/dev/null >> "$CRON_LOG"
                echo "" >> "$CRON_LOG"
            fi
        done
    fi
done

# Also grab user crontabs
local users
users=$(cut -d: -f1 /etc/passwd 2>/dev/null)
for user in $users; do
    local user_cron
    user_cron=$(crontab -l -u "$user" 2>/dev/null)
    if [[ -n "$user_cron" ]]; then
        echo "### USER CRONTAB: $user ###" >> "$CRON_LOG"
        echo "$user_cron" >> "$CRON_LOG"
        echo "" >> "$CRON_LOG"
    fi
done

# ─── Suspicious Pattern Detection ─────────────────────────────────────────────
declare -A SUSPICIOUS_CRON_PATTERNS=(
    ["curl.*sh|wget.*sh|bash.*http|bash.*https"]="Downloading and executing scripts via cron"
    ["base64.*decode|base64 -d|echo.*|base64"]="Base64-encoded command in cron — common obfuscation"
    ["/tmp/|/dev/shm/|/var/tmp/"]="Cron executing from suspicious directories"
    ["rm -rf /|dd if=.*of=/dev"]="Destructive command in cron"
    ["chmod.*777|chmod.*4755"]="Dangerous permissions being set via cron"
    ["nc -|ncat -|netcat -|socat"]="Reverse shell in cron job"
    ["python.*socket|perl.*socket"]="Network socket script in cron"
    [">>/etc/passwd|>>/etc/shadow|>>.*sudoers"]="Cron modifying sensitive auth files"
    ["iptables -F|ufw disable"]="Cron disabling firewall"
    ["crontab -r"]="Cron removing crontab — self-deletion after persistence"
)

local found_suspicious=false
for pattern in "${!SUSPICIOUS_CRON_PATTERNS[@]}"; do
    local description="${SUSPICIOUS_CRON_PATTERNS[$pattern]}"
    local matches
    matches=$(grep -nE "$pattern" "$CRON_LOG" 2>/dev/null | grep -v "^#" | head -5)

    if [[ -n "$matches" ]]; then
        found_suspicious=true
        while IFS= read -r match; do
            local context
            context=$(echo "$match" | sed 's/###.*###//g' | xargs)
            [[ -z "$context" ]] && continue

            local severity="HIGH"
            if echo "$pattern" | grep -qE "rm -rf|dd if=|>>/etc/passwd|iptables -F"; then
                severity="CRITICAL"
            fi

            # Try to find the source file
            local source_file="-"
            local current_file=""
            while IFS= read -r log_line; do
                if echo "$log_line" | grep -q "^### FILE:"; then
                    current_file=$(echo "$log_line" | sed 's/### FILE: //;s/ ###//')
                fi
                if echo "$log_line" | grep -qE "$pattern"; then
                    source_file="$current_file"
                    break
                fi
            done < "$CRON_LOG"

            record_finding "$severity" "crontabs" \
                "Suspicious cron entry (${description}): ${context}" \
                "${source_file}" "yes" \
                "sed -i '/${pattern//\//\\/}/d' '${source_file}' 2>/dev/null || true"
        done <<< "$matches"
    fi
done

# ─── Check for World-Writable Cron Files ──────────────────────────────────────
print_step "Checking cron file permissions..."
for cron_path in "${CRON_FILES[@]}"; do
    if [[ -f "$cron_path" ]]; then
        local perms
        perms=$(stat -c "%a" "$cron_path" 2>/dev/null)
        if [[ "$perms" =~ [67][0-7][0-7]$ ]] || [[ "$perms" == "777" ]]; then
            record_finding "HIGH" "crontabs" \
                "Cron file ${cron_path} is world-writable (permissions: ${perms}) — any user can modify it." \
                "$cron_path" "yes" \
                "chmod 644 '${cron_path}'"
        fi
    fi
done

# ─── Check for * * * * * (every-minute) crons ─────────────────────────────────
local every_minute
every_minute=$(grep -E "^\*[[:space:]]+\*[[:space:]]+\*[[:space:]]+\*[[:space:]]+\*" "$CRON_LOG" 2>/dev/null | \
    grep -v "^#" | head -10)

if [[ -n "$every_minute" ]]; then
    while IFS= read -r line; do
        record_finding "MEDIUM" "crontabs" \
            "Cron job runs every minute — may indicate persistence mechanism: ${line}" \
            "crontab" "no" ""
    done <<< "$every_minute"
fi

if [[ "$found_suspicious" == "false" ]]; then
    print_success "No suspicious cron jobs found."
fi

record_suggestion "SHOULD" "crontabs" \
    "Regularly audit cron jobs with: crontab -l and ls /etc/cron.*" \
    ""

print_success "Cron job scan complete."
