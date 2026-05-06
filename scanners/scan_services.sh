#!/usr/bin/env bash
# scanners/scan_services.sh - Unnecessary/dangerous service detection
# Sourced by vmsec main — has access to all lib functions
# License: GPL v3

print_step "Scanning running services for dangerous or unnecessary entries..."

# ─── 1. Enumerate Running Services ────────────────────────────────────────────
SERVICES_LOG="${VMSEC_TMP_DIR}/services.log"
systemctl list-units --type=service --state=running --no-legend --no-pager \
    2>/dev/null > "$SERVICES_LOG" || \
    service --status-all 2>/dev/null | grep '+' > "$SERVICES_LOG"

local running_count
running_count=$(wc -l < "$SERVICES_LOG" 2>/dev/null || echo 0)
print_info "Running services: ${running_count}"

# ─── 2. Dangerous Services (should NOT be running on a VM) ────────────────────
declare -A DANGEROUS_SERVICES=(
    ["telnet"]="Telnet transmits data in plaintext — use SSH instead"
    ["telnetd"]="Telnet daemon — plaintext remote access"
    ["rsh"]="Remote shell — unauthenticated remote access"
    ["rlogin"]="Remote login — insecure"
    ["rexec"]="Remote execution — no encryption"
    ["rpcbind"]="RPC portmapper — frequent exploit target"
    ["tftp"]="Trivial FTP — no authentication"
    ["tftpd"]="TFTP daemon — no authentication"
    ["finger"]="Finger protocol — leaks user info"
    ["fingerd"]="Finger daemon — user enumeration risk"
    ["chargen"]="Character generator — amplification attack risk"
    ["daytime"]="Daytime protocol — unnecessary"
    ["discard"]="Discard protocol — unnecessary"
    ["echo"]="Echo service — amplification attack risk"
    ["time"]="Time protocol — unencrypted"
    ["talk"]="Talk daemon — unnecessary"
    ["ntalk"]="NTalk daemon — unnecessary"
    ["snmpd"]="SNMP daemon — if using default community strings, severe risk"
    ["nis"]="NIS/YP — legacy, insecure authentication"
    ["nfs-server"]="NFS server — if not needed, exposes filesystem"
    ["nfs-kernel-server"]="NFS kernel server — network filesystem exposure"
)

for svc in "${!DANGEROUS_SERVICES[@]}"; do
    local reason="${DANGEROUS_SERVICES[$svc]}"
    if systemctl is-active "$svc" &>/dev/null || \
       grep -qiE "^${svc}[[:space:]]" "$SERVICES_LOG" 2>/dev/null; then
        record_finding "HIGH" "services" \
            "Dangerous service is running: ${svc} — ${reason}" \
            "service:${svc}" "yes" \
            "systemctl stop '${svc}' && systemctl disable '${svc}'"
    fi
done

# ─── 3. Unnecessary Services for a Kali VM ────────────────────────────────────
declare -A UNNECESSARY_SERVICES=(
    ["cups"]="CUPS print spooler — unnecessary on a VM with no printer"
    ["cups-browsed"]="CUPS browser — unnecessary"
    ["avahi-daemon"]="mDNS/DNS-SD — network discovery, unnecessary on isolated VM"
    ["bluetooth"]="Bluetooth — unnecessary on most VMs"
    ["ModemManager"]="Modem manager — unnecessary on VMs"
    ["wpa_supplicant"]="WiFi — usually unnecessary on bridged/NAT VMs"
    ["whoopsie"]="Ubuntu crash reporting — telemetry"
    ["apport"]="Apport crash handler — telemetry"
    ["kerneloops"]="Kernel oops reporter — telemetry"
    ["thermald"]="Thermal daemon — unnecessary on VM"
    ["fwupd"]="Firmware update — unnecessary on VM"
    ["packagekit"]="PackageKit — auto-update background service"
)

for svc in "${!UNNECESSARY_SERVICES[@]}"; do
    local reason="${UNNECESSARY_SERVICES[$svc]}"
    if systemctl is-active "$svc" &>/dev/null; then
        record_finding "LOW" "services" \
            "Unnecessary service running: ${svc} — ${reason}" \
            "service:${svc}" "yes" \
            "systemctl stop '${svc}' && systemctl disable '${svc}'"
        record_suggestion "OPTIONAL" "services" \
            "Disable ${svc}: ${reason}" \
            "systemctl stop '${svc}' && systemctl disable '${svc}'"
    fi
done

# ─── 4. Services Running as Root That Shouldn't ───────────────────────────────
print_step "Checking services running as root unnecessarily..."
local root_services
root_services=$(ps aux 2>/dev/null | awk '$1=="root" && $11!~/^\[/ {print $11}' | sort -u | head -30)

declare -a SHOULD_NOT_BE_ROOT=(
    "nginx" "apache2" "httpd" "lighttpd"  # Web servers
    "mysql" "mysqld" "postgres" "mongod"  # Databases
    "redis-server" "memcached"            # Cache servers
    "node" "nodejs" "python3" "ruby"      # App runtimes
)

for svc in "${SHOULD_NOT_BE_ROOT[@]}"; do
    if ps aux 2>/dev/null | awk '$1=="root" {print $11}' | grep -q "^.*${svc}"; then
        record_finding "MEDIUM" "services" \
            "Service '${svc}' is running as root — should use a dedicated service user." \
            "process:${svc}" "no" ""
    fi
done

# ─── 5. Web Servers Left Running ──────────────────────────────────────────────
print_step "Checking for web servers left running..."
declare -a WEB_SERVICES=("apache2" "nginx" "lighttpd" "httpd" "caddy")
for wsvc in "${WEB_SERVICES[@]}"; do
    if systemctl is-active "$wsvc" &>/dev/null; then
        record_finding "MEDIUM" "services" \
            "Web server '${wsvc}' is running — if not intentionally serving content, this is unnecessary attack surface." \
            "service:${wsvc}" "yes" \
            "systemctl stop '${wsvc}' && systemctl disable '${wsvc}'"
    fi
done

# ─── 6. Database Services Left Running ────────────────────────────────────────
declare -a DB_SERVICES=("mysql" "mariadb" "postgresql" "mongodb" "redis" "couchdb")
for dbsvc in "${DB_SERVICES[@]}"; do
    if systemctl is-active "$dbsvc" &>/dev/null; then
        record_finding "MEDIUM" "services" \
            "Database '${dbsvc}' is running — verify it is needed and bound to localhost only." \
            "service:${dbsvc}" "no" ""
        record_suggestion "SHOULD" "services" \
            "Ensure ${dbsvc} is bound to 127.0.0.1 only if running locally." \
            ""
    fi
done

# ─── 7. SSH Service Check ─────────────────────────────────────────────────────
print_step "Checking SSH service status..."
if systemctl is-active ssh &>/dev/null || systemctl is-active sshd &>/dev/null; then
    print_info "SSH service is running."
    record_suggestion "SHOULD" "services" \
        "If SSH is not needed for remote access, disable it to reduce attack surface." \
        "systemctl stop ssh && systemctl disable ssh"
    record_suggestion "MUST" "services" \
        "If SSH is running, ensure it is hardened (no root login, key auth only, Protocol 2)." \
        "grep -E 'PermitRootLogin|PasswordAuthentication|Protocol' /etc/ssh/sshd_config"
fi

# ─── 8. auditd Check ─────────────────────────────────────────────────────────
print_step "Checking auditd status..."
if ! systemctl is-active auditd &>/dev/null; then
    record_finding "MEDIUM" "services" \
        "auditd is not running — system activity is not being audited." \
        "service:auditd" "yes" \
        "systemctl enable auditd && systemctl start auditd"
    record_suggestion "MUST" "services" \
        "Enable auditd for full system activity logging and keylogger detection." \
        "systemctl enable auditd && systemctl start auditd"
else
    print_success "auditd is running — system activity is being audited."
fi

# ─── 9. Fail2Ban Check ────────────────────────────────────────────────────────
if is_tool_installed fail2ban-server; then
    if ! systemctl is-active fail2ban &>/dev/null; then
        record_finding "MEDIUM" "services" \
            "fail2ban is installed but not running — brute force protection is inactive." \
            "service:fail2ban" "yes" \
            "systemctl enable fail2ban && systemctl start fail2ban"
    else
        print_success "fail2ban is active."
    fi
else
    record_suggestion "SHOULD" "services" \
        "Install fail2ban to automatically block brute-force login attempts." \
        "apt-get install -y fail2ban && systemctl enable fail2ban && systemctl start fail2ban"
fi

# ─── 10. UFW / Firewall Final Check ──────────────────────────────────────────
if is_tool_installed ufw; then
    local ufw_status
    ufw_status=$(ufw status 2>/dev/null | head -1)
    print_info "UFW status: ${ufw_status}"
fi

print_success "Service scan complete."
