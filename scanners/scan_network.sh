#!/usr/bin/env bash
# scanners/scan_network.sh - Network, open ports, C2 connections & spyware detection
# Sourced by vmsec main — has access to all lib functions
# License: GPL v3

print_step "Analyzing network connections and open ports..."

NET_LOG="${VMSEC_TMP_DIR}/network.log"

# ─── 1. Open Listening Ports ──────────────────────────────────────────────────
print_step "Checking listening ports..."
ss -tulnp 2>/dev/null > "$NET_LOG" || netstat -tulnp 2>/dev/null > "$NET_LOG"

# Known dangerous ports that shouldn't be listening
declare -A DANGEROUS_PORTS=(
    [23]="Telnet — unencrypted remote access"
    [512]="rexec — unencrypted remote execution"
    [513]="rlogin — unencrypted remote login"
    [514]="rsh — unencrypted remote shell"
    [1099]="Java RMI — common exploit target"
    [1524]="Ingreslock backdoor"
    [4444]="Metasploit default listener"
    [5554]="Sasser worm"
    [6666]="IRC/malware"
    [6667]="IRC/malware"
    [6668]="IRC/malware"
    [6669]="IRC/malware"
    [31337]="Back Orifice backdoor"
    [12345]="NetBus backdoor"
    [27374]="SubSeven backdoor"
)

for port in "${!DANGEROUS_PORTS[@]}"; do
    if grep -qE ":${port}\b" "$NET_LOG" 2>/dev/null; then
        local service_desc="${DANGEROUS_PORTS[$port]}"
        local process
        process=$(grep -E ":${port}\b" "$NET_LOG" | awk '{print $NF}' | head -1)
        record_finding "CRITICAL" "network" \
            "Dangerous port ${port} is OPEN (${service_desc}) — Process: ${process}" \
            "port:${port}" "yes" \
            "fuser -k ${port}/tcp 2>/dev/null; fuser -k ${port}/udp 2>/dev/null"
    fi
done

# ─── 2. Active Established Connections to External IPs ────────────────────────
print_step "Checking active outbound connections..."
ESTAB_LOG="${VMSEC_TMP_DIR}/established.log"
ss -tupn state established 2>/dev/null > "$ESTAB_LOG" || \
    netstat -tupn 2>/dev/null | grep ESTABLISHED > "$ESTAB_LOG"

local ext_conn_count=0
while IFS= read -r line; do
    # Skip header and loopback
    echo "$line" | grep -qE "^(Netid|State|Local)" && continue
    echo "$line" | grep -qE "127\.0\.0\.|::1" && continue

    local remote_addr
    remote_addr=$(echo "$line" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+' | tail -1)
    local remote_ip
    remote_ip=$(echo "$remote_addr" | cut -d':' -f1)
    local remote_port
    remote_port=$(echo "$remote_addr" | cut -d':' -f2)
    local proc
    proc=$(echo "$line" | awk '{print $NF}' | grep -oE '"[^"]+"' | head -1 | tr -d '"')

    if [[ -z "$remote_ip" ]]; then continue; fi

    # Skip well-known safe ports
    if echo "$remote_port" | grep -qE "^(80|443|53|123|8080|8443)$"; then
        continue
    fi

    ((ext_conn_count++))

    # Flag very suspicious ports
    local severity="LOW"
    if echo "$remote_port" | grep -qE "^(4444|31337|1337|12345|6666|6667|1524|65535)$"; then
        severity="CRITICAL"
        record_finding "$severity" "network" \
            "Suspicious outbound connection to ${remote_ip}:${remote_port} (process: ${proc}) — known C2/backdoor port" \
            "${remote_ip}:${remote_port}" "partial" \
            "fuser -k ${remote_port}/tcp 2>/dev/null || true"
    elif [[ "$ext_conn_count" -gt 10 ]]; then
        # Many unknown connections could indicate botnet/C2
        severity="MEDIUM"
        record_finding "$severity" "network" \
            "Unusual number of outbound connections detected — process: ${proc} → ${remote_ip}:${remote_port}" \
            "${remote_ip}:${remote_port}" "no" ""
    fi
done < "$ESTAB_LOG"

if [[ "$ext_conn_count" -eq 0 ]]; then
    print_success "No suspicious external connections detected."
else
    print_info "Found ${ext_conn_count} external connection(s) on non-standard ports."
fi

# ─── 3. DNS Hijacking Check ───────────────────────────────────────────────────
print_step "Checking DNS configuration for hijacking..."
local dns_servers
dns_servers=$(cat /etc/resolv.conf 2>/dev/null | grep "^nameserver" | awk '{print $2}')
print_info "Current DNS servers: $(echo $dns_servers | tr '\n' ' ')"

declare -a SUSPICIOUS_DNS=(
    "77.88.8.1" "89.233.43.71"  # Known malicious DNS
)

for dns in $dns_servers; do
    for bad_dns in "${SUSPICIOUS_DNS[@]}"; do
        if [[ "$dns" == "$bad_dns" ]]; then
            record_finding "CRITICAL" "network" \
                "DNS server ${dns} is known malicious — possible DNS hijacking." \
                "/etc/resolv.conf" "yes" \
                "echo 'nameserver 1.1.1.1' > /etc/resolv.conf && echo 'nameserver 8.8.8.8' >> /etc/resolv.conf"
        fi
    done
done

# Check for DNS spoofing in /etc/hosts
local hosts_suspicious
hosts_suspicious=$(grep -vE "^(#|127\.|::1|fe80|0\.0\.0\.0|$)" /etc/hosts 2>/dev/null | \
    grep -vE "^(localhost|ip6)" | head -20)

if [[ -n "$hosts_suspicious" ]]; then
    print_warning "Non-standard entries in /etc/hosts:"
    while IFS= read -r entry; do
        print_info "  ${entry}"
        # Flag entries that redirect well-known domains
        if echo "$entry" | grep -qiE "google|facebook|paypal|bank|amazon|microsoft|apple"; then
            record_finding "CRITICAL" "network" \
                "Suspicious /etc/hosts entry redirecting known domain: ${entry}" \
                "/etc/hosts" "yes" \
                "sed -i '/$(echo "$entry" | awk '{print $2}')/d' /etc/hosts"
        fi
    done <<< "$hosts_suspicious"
fi

# ─── 4. Firewall Status ───────────────────────────────────────────────────────
print_step "Checking firewall status..."
if is_tool_installed ufw; then
    if ! ufw status 2>/dev/null | grep -q "Status: active"; then
        record_finding "HIGH" "network" \
            "UFW firewall is NOT active — system has no firewall protection." \
            "ufw" "yes" \
            "ufw default deny incoming && ufw default allow outgoing && ufw --force enable"
        record_suggestion "MUST" "network" \
            "Enable UFW firewall to block unauthorized incoming connections." \
            "ufw default deny incoming && ufw default allow outgoing && ufw --force enable"
    else
        print_success "UFW firewall is active."
    fi
elif is_tool_installed iptables; then
    local iptables_rules
    iptables_rules=$(iptables -L 2>/dev/null | grep -c "ACCEPT\|DROP\|REJECT")
    if [[ "$iptables_rules" -lt 3 ]]; then
        record_finding "MEDIUM" "network" \
            "iptables has minimal rules — firewall may not be properly configured." \
            "iptables" "no" ""
        record_suggestion "MUST" "network" \
            "Configure iptables firewall rules or install UFW." \
            "apt-get install -y ufw && ufw --force enable"
    else
        print_success "iptables has ${iptables_rules} rules configured."
    fi
else
    record_finding "HIGH" "network" \
        "No firewall (UFW or iptables) is installed or configured." \
        "-" "yes" \
        "apt-get install -y ufw && ufw default deny incoming && ufw --force enable"
    record_suggestion "MUST" "network" \
        "Install and enable a firewall immediately." \
        "apt-get install -y ufw && ufw default deny incoming && ufw --force enable"
fi

# ─── 5. ARP Cache Check ───────────────────────────────────────────────────────
print_step "Checking ARP cache for poisoning indicators..."
local arp_dups
arp_dups=$(arp -n 2>/dev/null | awk '{print $3}' | sort | uniq -d)
if [[ -n "$arp_dups" ]]; then
    while IFS= read -r dup_mac; do
        record_finding "HIGH" "network" \
            "Duplicate MAC address in ARP cache: ${dup_mac} — possible ARP poisoning / MITM attack." \
            "arp cache" "no" ""
    done <<< "$arp_dups"
else
    print_success "No ARP poisoning indicators found."
fi

# ─── 6. Promiscuous Mode Check ────────────────────────────────────────────────
print_step "Checking for network interfaces in promiscuous mode (sniffers)..."
local promisc_ifaces
promisc_ifaces=$(ip link show 2>/dev/null | grep -i "promisc" | grep -v "^[[:space:]]" | awk '{print $2}' | tr -d ':')

if [[ -n "$promisc_ifaces" ]]; then
    while IFS= read -r iface; do
        record_finding "HIGH" "network" \
            "Network interface '${iface}' is in PROMISCUOUS MODE — possible packet sniffer/malware." \
            "interface:${iface}" "yes" \
            "ip link set ${iface} promisc off"
    done <<< "$promisc_ifaces"
else
    print_success "No network interfaces in promiscuous mode."
fi

# Suggestions
record_suggestion "SHOULD" "network" \
    "Install and configure fail2ban to block brute force attacks." \
    "apt-get install -y fail2ban && systemctl enable fail2ban && systemctl start fail2ban"

record_suggestion "OPTIONAL" "network" \
    "Use dnscrypt-proxy to encrypt DNS queries and prevent DNS hijacking." \
    "apt-get install -y dnscrypt-proxy && systemctl enable dnscrypt-proxy"

print_success "Network scan complete."
