#!/usr/bin/env bash
# scanners/scan_users.sh - User accounts, SSH keys, sudo and privilege checks
# Sourced by vmsec main — has access to all lib functions
# License: GPL v3

print_step "Scanning user accounts and privilege configurations..."

# ─── 1. Root Login / UID 0 Users ──────────────────────────────────────────────
print_step "Checking for multiple root-level accounts..."
local root_uid_users
root_uid_users=$(awk -F: '$3==0 {print $1}' /etc/passwd 2>/dev/null)
local root_count
root_count=$(echo "$root_uid_users" | grep -c "." || echo 0)

if [[ "$root_count" -gt 1 ]]; then
    while IFS= read -r user; do
        if [[ "$user" != "root" ]]; then
            record_finding "CRITICAL" "users" \
                "Non-root user '${user}' has UID 0 (root privileges) — potential backdoor account." \
                "/etc/passwd" "yes" \
                "usermod -u \$(awk 'BEGIN{i=1000} NR>1 && \$3>=i{i=\$3+1} END{print i}' /etc/passwd) '${user}'"
        fi
    done <<< "$root_uid_users"
else
    print_success "Only one UID-0 account (root) found."
fi

# ─── 2. Users with Empty Passwords ────────────────────────────────────────────
print_step "Checking for accounts with empty passwords..."
local empty_pass_users
empty_pass_users=$(awk -F: '($2=="" || $2=="!!" || $2=="!") && $1!~/^[#$]/ {print $1}' /etc/shadow 2>/dev/null)

if [[ -n "$empty_pass_users" ]]; then
    while IFS= read -r user; do
        record_finding "CRITICAL" "users" \
            "User '${user}' has an empty or disabled password — unauthorized login possible." \
            "/etc/shadow" "yes" \
            "passwd -l '${user}'"
    done <<< "$empty_pass_users"
else
    print_success "All user accounts have passwords set."
fi

# ─── 3. Sudo Privilege Audit ──────────────────────────────────────────────────
print_step "Auditing sudo privileges..."
local sudo_users
sudo_users=$(grep -E "^[^#]" /etc/sudoers 2>/dev/null | \
    grep -v "^Defaults\|^Host_Alias\|^Cmnd_Alias\|^User_Alias\|^root" | head -20)

if [[ -n "$sudo_users" ]]; then
    while IFS= read -r line; do
        # NOPASSWD is a security risk
        if echo "$line" | grep -q "NOPASSWD"; then
            local who
            who=$(echo "$line" | awk '{print $1}')
            record_finding "HIGH" "users" \
                "NOPASSWD sudo entry found for '${who}' — no password needed for root commands: ${line}" \
                "/etc/sudoers" "no" ""
        fi
        # ALL=(ALL:ALL) ALL gives full root — flag if not expected
        if echo "$line" | grep -qE "ALL[[:space:]]*=.*ALL[[:space:]]*:[[:space:]]*ALL"; then
            local who
            who=$(echo "$line" | awk '{print $1}')
            if [[ "$who" != "root" && "$who" != "%sudo" && "$who" != "%wheel" ]]; then
                record_finding "HIGH" "users" \
                    "User/group '${who}' has full sudo access: ${line}" \
                    "/etc/sudoers" "no" ""
            fi
        fi
    done <<< "$sudo_users"
fi

# ─── 4. Unauthorized sudoers.d Entries ────────────────────────────────────────
if [[ -d /etc/sudoers.d ]]; then
    for f in /etc/sudoers.d/*; do
        [[ -f "$f" ]] || continue
        local f_perms
        f_perms=$(stat -c "%a" "$f" 2>/dev/null)
        if [[ "$f_perms" != "440" && "$f_perms" != "640" && "$f_perms" != "400" ]]; then
            record_finding "MEDIUM" "users" \
                "sudoers.d file ${f} has insecure permissions (${f_perms})" \
                "$f" "yes" \
                "chmod 440 '${f}'"
        fi
    done
fi

# ─── 5. Orphan Accounts (no home dir) ────────────────────────────────────────
print_step "Checking for orphan user accounts..."
while IFS=: read -r username _ uid gid _ homedir shell; do
    # Skip system accounts (uid < 1000) and nologin/false shells
    [[ "$uid" -lt 1000 ]] && continue
    if echo "$shell" | grep -qE "nologin|false"; then continue; fi

    if [[ ! -d "$homedir" ]]; then
        record_finding "LOW" "users" \
            "User '${username}' (UID:${uid}) has no home directory: ${homedir}" \
            "/etc/passwd" "no" ""
    fi
done < /etc/passwd 2>/dev/null

# ─── 6. SSH Authorized Keys Audit ────────────────────────────────────────────
print_step "Auditing SSH authorized_keys files..."
local ssh_key_files
ssh_key_files=$(find /home /root -name "authorized_keys" -type f 2>/dev/null)

if [[ -n "$ssh_key_files" ]]; then
    while IFS= read -r key_file; do
        local key_count
        key_count=$(grep -c "^ssh-" "$key_file" 2>/dev/null || echo 0)
        local file_owner
        file_owner=$(stat -c "%U" "$key_file" 2>/dev/null)
        print_info "Found authorized_keys: ${key_file} (${key_count} key(s), owner: ${file_owner})"

        # Check for command= restrictions (or lack thereof)
        if grep -q "^ssh-" "$key_file" 2>/dev/null; then
            record_finding "LOW" "users" \
                "SSH authorized_keys exists for ${file_owner} with ${key_count} key(s) — verify these are expected." \
                "$key_file" "no" ""
        fi

        # Check world-readable authorized_keys
        local key_perms
        key_perms=$(stat -c "%a" "$key_file" 2>/dev/null)
        if [[ "$key_perms" =~ [0-7][0-7][4-7]$ ]]; then
            record_finding "MEDIUM" "users" \
                "authorized_keys file is world-readable (${key_perms}): ${key_file}" \
                "$key_file" "yes" \
                "chmod 600 '${key_file}'"
        fi
    done <<< "$ssh_key_files"
fi

# ─── 7. SSH Config Hardening ─────────────────────────────────────────────────
print_step "Checking SSH server configuration..."
local sshd_config="/etc/ssh/sshd_config"

if [[ -f "$sshd_config" ]]; then
    # Check PermitRootLogin
    if grep -qE "^PermitRootLogin[[:space:]]+yes" "$sshd_config" 2>/dev/null; then
        record_finding "HIGH" "users" \
            "SSH allows direct root login (PermitRootLogin yes)." \
            "$sshd_config" "yes" \
            "sed -i 's/^PermitRootLogin.*/PermitRootLogin no/' '$sshd_config' && systemctl restart ssh"
        record_suggestion "MUST" "users" \
            "Disable SSH root login." \
            "sed -i 's/^PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl restart ssh"
    fi

    # Check PasswordAuthentication
    if grep -qE "^PasswordAuthentication[[:space:]]+yes" "$sshd_config" 2>/dev/null || \
       ! grep -qE "^PasswordAuthentication" "$sshd_config" 2>/dev/null; then
        record_suggestion "SHOULD" "users" \
            "Disable SSH password authentication — use key-based auth instead." \
            "sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && systemctl restart ssh"
    fi

    # Check X11Forwarding
    if grep -qE "^X11Forwarding[[:space:]]+yes" "$sshd_config" 2>/dev/null; then
        record_finding "MEDIUM" "users" \
            "SSH X11Forwarding is enabled — this increases attack surface." \
            "$sshd_config" "yes" \
            "sed -i 's/^X11Forwarding.*/X11Forwarding no/' '$sshd_config' && systemctl restart ssh"
    fi

    # Check Protocol
    if grep -qE "^Protocol[[:space:]]+1" "$sshd_config" 2>/dev/null; then
        record_finding "CRITICAL" "users" \
            "SSH is using Protocol 1 — critically insecure, upgrade to Protocol 2." \
            "$sshd_config" "yes" \
            "sed -i 's/^Protocol.*/Protocol 2/' '$sshd_config' && systemctl restart ssh"
    fi
else
    print_info "SSH server config not found (SSH may not be installed)."
fi

# ─── 8. /etc/passwd Integrity ─────────────────────────────────────────────────
print_step "Checking /etc/passwd integrity..."
local passwd_perms
passwd_perms=$(stat -c "%a" /etc/passwd 2>/dev/null)
if [[ "$passwd_perms" != "644" ]]; then
    record_finding "HIGH" "users" \
        "/etc/passwd has unexpected permissions: ${passwd_perms} (should be 644)." \
        "/etc/passwd" "yes" \
        "chmod 644 /etc/passwd"
fi

local shadow_perms
shadow_perms=$(stat -c "%a" /etc/shadow 2>/dev/null)
if [[ "$shadow_perms" != "640" && "$shadow_perms" != "000" && "$shadow_perms" != "600" ]]; then
    record_finding "HIGH" "users" \
        "/etc/shadow has unexpected permissions: ${shadow_perms} (should be 640 or 000)." \
        "/etc/shadow" "yes" \
        "chmod 640 /etc/shadow"
fi

print_success "User account scan complete."
