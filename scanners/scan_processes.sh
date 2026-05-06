#!/usr/bin/env bash
# scanners/scan_processes.sh - Suspicious process, keylogger & spyware detection
# Sourced by vmsec main — has access to all lib functions
# License: GPL v3

print_step "Scanning running processes for suspicious activity..."

PROC_LOG="${VMSEC_TMP_DIR}/processes.log"
ps auxf 2>/dev/null > "$PROC_LOG"

# ─── 1. Detect Hidden Processes ───────────────────────────────────────────────
print_step "Checking for hidden processes..."
if is_tool_installed unhide; then
    UNHIDE_LOG="${VMSEC_TMP_DIR}/unhide.log"
    unhide proc 2>/dev/null > "$UNHIDE_LOG" || true

    if grep -qiE "hidden|found" "$UNHIDE_LOG" 2>/dev/null; then
        while IFS= read -r line; do
            if echo "$line" | grep -qiE "hidden|found"; then
pid_info
                pid_info=$(echo "$line" | xargs)
                record_finding "CRITICAL" "processes" \
                    "Hidden process detected: ${pid_info}" \
                    "-" "no" ""
            fi
        done < "$UNHIDE_LOG"
    else
        print_success "No hidden processes detected."
    fi
else
    print_warning "unhide not installed — hidden process check skipped."
    record_suggestion "SHOULD" "processes" \
        "Install unhide to detect processes hidden by rootkits." \
        "apt-get install -y unhide"
fi

# ─── 2. Known Malicious Process Names ─────────────────────────────────────────
print_step "Checking for known malicious process names..."
declare -a MALICIOUS_PATTERNS=(
    "cryptominer" "xmrig" "minerd" "cpuminer" "cgminer"  # Crypto miners
    "nc -l" "ncat -l" "netcat -l"                          # Reverse shells
    "python.*-c.*socket" "bash.*>&.*dev/tcp"               # Shell spawners
    "socat.*exec"                                          # Socat shells
    "msfconsole" "meterpreter"                             # Metasploit payloads
    "keylogger" "logkeys"                                  # Keyloggers
    "wiretap" "sniffy"                                     # Sniffers
)

suspicious_found=false
for pattern in "${MALICIOUS_PATTERNS[@]}"; do
    if grep -qiE "$pattern" "$PROC_LOG" 2>/dev/null; then
matching_procs
        matching_procs=$(grep -iE "$pattern" "$PROC_LOG" | head -3)
        while IFS= read -r proc; do
pid
            pid=$(echo "$proc" | awk '{print $2}')
            record_finding "CRITICAL" "processes" \
                "Suspicious process matching pattern '${pattern}': ${proc}" \
                "PID:${pid}" "yes" \
                "kill -9 ${pid} 2>/dev/null || true"
            suspicious_found=true
        done <<< "$matching_procs"
    fi
done

[[ "$suspicious_found" == "false" ]] && print_success "No known malicious process names found."

# ─── 3. Processes Running from /tmp or /dev/shm ───────────────────────────────
print_step "Checking for processes running from suspicious locations..."
suspicious_paths
suspicious_paths=$(
    for exe_link in /proc/*/exe; do
        target=$(readlink "$exe_link" 2>/dev/null) || continue
        if echo "$target" | grep -qE "/tmp/|/dev/shm/|/var/tmp/"; then
            echo "$exe_link -> $target"
        fi
    done | head -20
)

if [[ -n "$suspicious_paths" ]]; then
    while IFS= read -r line; do
proc_path
        proc_path=$(echo "$line" | awk '{print $NF}')
proc_pid
        proc_pid=$(echo "$line" | grep -oE '/proc/[0-9]+' | grep -oE '[0-9]+')

        record_finding "CRITICAL" "processes" \
            "Process running from suspicious location: ${proc_path}" \
            "PID:${proc_pid} → ${proc_path}" "yes" \
            "kill -9 ${proc_pid} 2>/dev/null && rm -f '${proc_path}'"
    done <<< "$suspicious_paths"
else
    print_success "No processes running from /tmp or /dev/shm."
fi

# ─── 4. Keylogger Detection ───────────────────────────────────────────────────
print_step "Checking for keyloggers..."

# Check for processes accessing /dev/input
input_snoopers
input_snoopers=$(lsof /dev/input/* 2>/dev/null | grep -v "^COMMAND" | head -10)
if [[ -n "$input_snoopers" ]]; then
    while IFS= read -r line; do
cmd pid user
        cmd=$(echo "$line" | awk '{print $1}')
        pid=$(echo "$line" | awk '{print $2}')
        user=$(echo "$line" | awk '{print $3}')

        # Whitelist known legitimate programs
        if echo "$cmd" | grep -qiE "^(Xorg|X|gdm|lightdm|Xwayland|evtest|libinput|gnome)"; then
            continue
        fi

        record_finding "HIGH" "processes" \
            "Process '${cmd}' (PID:${pid}, user:${user}) is accessing keyboard input devices — possible keylogger." \
            "/dev/input" "no" ""
    done <<< "$input_snoopers"
fi

# Check for logkeys specifically
if pgrep -x logkeys &>/dev/null; then
    record_finding "CRITICAL" "processes" \
        "logkeys keylogger process is running." \
        "$(pgrep -x logkeys)" "yes" \
        "pkill -x logkeys && apt-get remove -y logkeys"
fi

# Check for auditd keyboard event monitoring (good — means auditd is watching)
if ! is_tool_installed auditctl; then
    record_suggestion "MUST" "processes" \
        "Install auditd to monitor keyboard input and detect keyloggers." \
        "apt-get install -y auditd && systemctl enable auditd && systemctl start auditd"
fi

# ─── 5. High CPU Processes (potential cryptominer) ────────────────────────────
print_step "Checking for high CPU usage processes (potential miners)..."
high_cpu_procs
high_cpu_procs=$(ps aux --sort=-%cpu 2>/dev/null | \
    awk 'NR>1 && $3>80 {print $0}' | head -5)

if [[ -n "$high_cpu_procs" ]]; then
    while IFS= read -r line; do
proc_cmd proc_pid proc_cpu
        proc_cmd=$(echo "$line" | awk '{print $11}')
        proc_pid=$(echo "$line" | awk '{print $2}')
        proc_cpu=$(echo "$line" | awk '{print $3}')

        # Skip known safe high-cpu processes
        if echo "$proc_cmd" | grep -qiE "^(kworker|ksoftirqd|migration|irq|bash|Xorg)"; then
            continue
        fi

        record_finding "HIGH" "processes" \
            "Process '${proc_cmd}' (PID:${proc_pid}) using ${proc_cpu}% CPU — possible crypto miner." \
            "PID:${proc_pid}" "partial" \
            "kill -9 ${proc_pid} 2>/dev/null || true"
    done <<< "$high_cpu_procs"
fi

# ─── 6. Processes with Deleted Executables ────────────────────────────────────
print_step "Checking for processes with deleted executables..."
deleted_exe
deleted_exe=$(
    for exe_link in /proc/*/exe; do
        target=$(readlink "$exe_link" 2>/dev/null) || continue
        if echo "$target" | grep -q "(deleted)"; then
            echo "$exe_link -> $target"
        fi
    done | head -10
)

if [[ -n "$deleted_exe" ]]; then
    while IFS= read -r line; do
del_pid
        del_pid=$(echo "$line" | grep -oE '/proc/[0-9]+' | grep -oE '[0-9]+')
del_path
        del_path=$(echo "$line" | awk '{print $NF}')

        record_finding "HIGH" "processes" \
            "Process PID:${del_pid} is running from a deleted executable: ${del_path} — common malware technique." \
            "PID:${del_pid}" "yes" \
            "kill -9 ${del_pid} 2>/dev/null || true"
    done <<< "$deleted_exe"
else
    print_success "No processes with deleted executables."
fi

# ─── 7. Loaded Kernel Modules (LKM rootkit check) ────────────────────────────
print_step "Checking loaded kernel modules..."
module_count
module_count=$(lsmod 2>/dev/null | wc -l)
print_info "Loaded kernel modules: ${module_count}"

# Check for suspicious module names
declare -a SUSPICIOUS_MODULES=("suckit" "adore" "knark" "rkit" "rial" "rcom" "snull" "phide")
for mod in "${SUSPICIOUS_MODULES[@]}"; do
    if lsmod 2>/dev/null | grep -qi "^${mod}"; then
        record_finding "CRITICAL" "processes" \
            "Suspicious kernel module loaded: ${mod} — known rootkit LKM name." \
            "/proc/modules" "no" ""
    fi
done

record_suggestion "SHOULD" "processes" \
    "Review all loaded kernel modules regularly with 'lsmod' for unexpected entries." \
    ""

print_success "Process scan complete."
