#!/usr/bin/env bash
# scanners/scan_filesystem.sh - File system integrity, SUID/SGID, suspicious files
# Sourced by vmsec main — has access to all lib functions
# License: GPL v3

print_step "Scanning filesystem for suspicious files and integrity issues..."

FS_LOG="${VMSEC_TMP_DIR}/filesystem.log"

# ─── 1. Recently Modified System Files ────────────────────────────────────────
print_step "Checking recently modified system binaries (last 7 days)..."
local recently_modified
recently_modified=$(find /bin /sbin /usr/bin /usr/sbin /lib /usr/lib \
    -mtime -7 -type f 2>/dev/null | head -20)

if [[ -n "$recently_modified" ]]; then
    local count
    count=$(echo "$recently_modified" | wc -l)
    print_warning "${count} system binaries modified in the last 7 days."

    while IFS= read -r f; do
        local mod_time
        mod_time=$(stat -c "%y" "$f" 2>/dev/null | cut -d'.' -f1)
        local file_owner
        file_owner=$(stat -c "%U" "$f" 2>/dev/null)

        record_finding "MEDIUM" "filesystem" \
            "System binary recently modified: ${f} (at: ${mod_time}, owner: ${file_owner})" \
            "$f" "no" ""
    done <<< "$recently_modified"
else
    print_success "No recently modified system binaries found."
fi

# ─── 2. Files in /tmp and /var/tmp ────────────────────────────────────────────
print_step "Scanning /tmp and /var/tmp for suspicious files..."
local tmp_files
tmp_files=$(find /tmp /var/tmp -type f \
    \( -name "*.sh" -o -name "*.py" -o -name "*.pl" -o \
       -name "*.php" -o -name "*.elf" -o -name "*.bin" \
       -o -perm /u+x -o -perm /g+x -o -perm /o+x \) \
    2>/dev/null | head -20)

if [[ -n "$tmp_files" ]]; then
    while IFS= read -r f; do
        local ftype
        ftype=$(file -b "$f" 2>/dev/null | head -c50)

        local severity="MEDIUM"
        if echo "$ftype" | grep -qiE "ELF|executable"; then
            severity="HIGH"
        fi

        record_finding "$severity" "filesystem" \
            "Executable/script in temp directory: ${f} (${ftype})" \
            "$f" "yes" \
            "shred -u -z '${f}' 2>/dev/null || rm -f '${f}'"
    done <<< "$tmp_files"
fi

# ─── 3. SUID/SGID Files ───────────────────────────────────────────────────────
print_step "Checking SUID/SGID files..."
SUID_LOG="${VMSEC_TMP_DIR}/suid.log"

find / -type f \( -perm -4000 -o -perm -2000 \) \
    -not -path "/proc/*" \
    -not -path "/sys/*" \
    2>/dev/null > "$SUID_LOG"

# Known legitimate SUID binaries
declare -a LEGIT_SUID=(
    "/usr/bin/sudo" "/usr/bin/su" "/usr/bin/passwd"
    "/usr/bin/gpasswd" "/usr/bin/chfn" "/usr/bin/chsh"
    "/usr/bin/newgrp" "/usr/bin/mount" "/usr/bin/umount"
    "/usr/sbin/unix_chkpwd" "/usr/bin/pkexec"
    "/usr/lib/openssh/ssh-keysign"
    "/usr/bin/fusermount" "/usr/bin/fusermount3"
    "/usr/lib/dbus-1.0/dbus-daemon-launch-helper"
    "/usr/bin/ssh-agent" "/usr/bin/Xorg"
    "/bin/su" "/bin/mount" "/bin/umount" "/bin/ping"
    "/sbin/mount.nfs"
)

local unknown_suid_count=0
while IFS= read -r suid_file; do
    local is_legit=false
    for legit in "${LEGIT_SUID[@]}"; do
        if [[ "$suid_file" == "$legit" ]]; then
            is_legit=true
            break
        fi
    done

    if [[ "$is_legit" == "false" ]]; then
        ((unknown_suid_count++))
        local suid_owner
        suid_owner=$(stat -c "%U" "$suid_file" 2>/dev/null)
        record_finding "HIGH" "filesystem" \
            "Unknown SUID/SGID binary: ${suid_file} (owner: ${suid_owner}) — may be used for privilege escalation." \
            "$suid_file" "yes" \
            "chmod u-s '${suid_file}'"
    fi
done < "$SUID_LOG"

local total_suid
total_suid=$(wc -l < "$SUID_LOG" 2>/dev/null || echo 0)
print_info "SUID/SGID files: ${total_suid} total, ${unknown_suid_count} unknown."

if [[ "$unknown_suid_count" -eq 0 ]]; then
    print_success "All SUID/SGID files are known legitimate binaries."
fi

# ─── 4. World-Writable Files in Sensitive Locations ──────────────────────────
print_step "Checking for world-writable files in sensitive locations..."
local world_writable
world_writable=$(find /etc /bin /sbin /usr/bin /usr/sbin \
    -type f -perm -o+w 2>/dev/null | head -10)

if [[ -n "$world_writable" ]]; then
    while IFS= read -r f; do
        record_finding "HIGH" "filesystem" \
            "World-writable file in sensitive location: ${f}" \
            "$f" "yes" \
            "chmod o-w '${f}'"
    done <<< "$world_writable"
else
    print_success "No world-writable files in sensitive locations."
fi

# ─── 5. Files with No Owner ───────────────────────────────────────────────────
print_step "Checking for orphan files (no valid owner)..."
local orphan_files
orphan_files=$(find / -nouser -o -nogroup \
    -not -path "/proc/*" -not -path "/sys/*" \
    2>/dev/null | head -15)

if [[ -n "$orphan_files" ]]; then
    local orphan_count
    orphan_count=$(echo "$orphan_files" | wc -l)
    print_warning "${orphan_count} orphan files found."
    while IFS= read -r f; do
        record_finding "LOW" "filesystem" \
            "File with no valid owner (orphan): ${f}" \
            "$f" "partial" ""
    done <<< "$orphan_files"
else
    print_success "No orphan files found."
fi

# ─── 6. AIDE File Integrity Check ─────────────────────────────────────────────
print_step "Running AIDE file integrity check (if available)..."
if is_tool_installed aide; then
    if [[ -f /var/lib/aide/aide.db ]]; then
        AIDE_OUT="${VMSEC_TMP_DIR}/aide_check.log"
        aide --check 2>/dev/null > "$AIDE_OUT" || true

        local aide_changed
        aide_changed=$(grep -cE "^(Added|Changed|Removed)" "$AIDE_OUT" 2>/dev/null || echo "0")

        if [[ "$aide_changed" -gt 0 ]]; then
            record_finding "HIGH" "filesystem" \
                "AIDE detected ${aide_changed} file change(s) since baseline. Review: ${AIDE_OUT}" \
                "/var/lib/aide/aide.db" "no" ""
            print_warning "AIDE: ${aide_changed} changes detected since baseline!"
        else
            print_success "AIDE: File integrity baseline matches — no changes detected."
        fi
    else
        print_warning "AIDE installed but no baseline database found."
        record_suggestion "MUST" "filesystem" \
            "Initialize AIDE baseline database for file integrity monitoring." \
            "aideinit --yes && cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db"
    fi
else
    record_suggestion "MUST" "filesystem" \
        "Install AIDE for file integrity monitoring to detect unauthorized changes." \
        "apt-get install -y aide && aideinit --yes && cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db"
fi

# ─── 7. Suspicious Files in Home ──────────────────────────────────────────────
print_step "Scanning home directories for suspicious files..."
local suspicious_home
suspicious_home=$(find /home /root \
    \( -name "*.elf" -o -name "*.bin" -o -name "id_rsa*" \
       -o -name "*.pem" -o -name "*.key" -o -name "*.p12" \) \
    -type f 2>/dev/null | head -20)

if [[ -n "$suspicious_home" ]]; then
    while IFS= read -r f; do
        local ftype
        ftype=$(file -b "$f" 2>/dev/null | head -c40)
        local severity="LOW"
        if echo "$ftype" | grep -qiE "ELF|executable"; then
            severity="HIGH"
        fi
        record_finding "$severity" "filesystem" \
            "Potentially sensitive file in home directory: ${f} (${ftype})" \
            "$f" "no" ""
    done <<< "$suspicious_home"
fi

record_suggestion "SHOULD" "filesystem" \
    "Enable and configure AIDE to run weekly integrity checks." \
    "echo '0 1 * * 0 root aide --check >> /var/log/aide-weekly.log 2>&1' >> /etc/cron.d/aide"

record_suggestion "OPTIONAL" "filesystem" \
    "Use 'find / -perm /4000' periodically to audit SUID binaries." \
    ""

print_success "Filesystem scan complete."
