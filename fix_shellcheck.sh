#!/usr/bin/env bash
# fix_shellcheck.sh — fixes all ShellCheck warnings in vmsec
# Run from inside ~/Downloads/vmsec
# Usage: bash fix_shellcheck.sh

set -euo pipefail
RED='\033[0;31m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'; NC='\033[0m'

ok()   { echo -e "  ${GREEN}[✓]${NC} $1"; }
info() { echo -e "  ${CYAN}[→]${NC} $1"; }
err()  { echo -e "  ${RED}[✗]${NC} $1"; }

if [[ ! -f "./vmsec" ]]; then
    err "Run this from inside the vmsec repo directory."
    exit 1
fi

echo ""
echo "  Fixing all ShellCheck warnings..."
echo ""

# ─── FIX 1: SC2168 — 'local' only valid in functions ─────────────────────────
# Scanners are sourced at top-level, so 'local' is invalid everywhere in them.
# Solution: remove 'local' keyword from all scanner files.
info "SC2168 — removing 'local' from scanner files (sourced at top-level)..."
for f in scanners/*.sh; do
    sed -i 's/^[[:space:]]*local \([a-zA-Z_][a-zA-Z_0-9]*\)=\(.*\)$/\1=\2/' "$f"
    sed -i 's/^[[:space:]]*local \([a-zA-Z_][a-zA-Z_0-9 ]*\)$/\1/' "$f"
    # Handle 'local var1 var2 var3' patterns
    sed -i 's/^[[:space:]]*local //' "$f"
done
ok "SC2168 fixed in all scanner files"

# ─── FIX 2: SC2155 — declare and assign separately ───────────────────────────
# Affects: vmsec (main), lib/remediator.sh, lib/suggester.sh
info "SC2155 — splitting declare+assign in lib and main script..."

# vmsec main — VMSEC_DIR
sed -i 's/^export VMSEC_DIR="\$(cd "\$(dirname "\$(readlink -f "\${BASH_SOURCE\[0\]}")")" && pwd)"/export VMSEC_DIR\nexport VMSEC_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" \&\& pwd)"/' vmsec 2>/dev/null || true

# Simpler targeted fix for vmsec VMSEC_DIR line
python3 - <<'PYEOF'
import re

# Fix vmsec main script
with open('vmsec', 'r') as f:
    content = f.read()

# SC2155: split 'export VAR="$(cmd)"' into two lines
content = re.sub(
    r'^(export VMSEC_DIR)="(\$\(.*?\))"',
    r'\1\n\1="\2"',
    content, flags=re.MULTILINE
)

# Remove the unused MODULES_TO_RUN variable (SC2034)
content = re.sub(
    r'\n[[:space:]]*local -n MODULES_TO_RUN\n',
    '\n',
    content
)
content = content.replace('    local -n MODULES_TO_RUN\n', '')

with open('vmsec', 'w') as f:
    f.write(content)
print("  vmsec main: done")

# Fix lib/remediator.sh SC2155
with open('lib/remediator.sh', 'r') as f:
    content = f.read()

content = re.sub(
    r'    local (log_file)="\$\{VMSEC_REPORTS_DIR\}/(remediation[^"]*)"',
    r'    local \1\n    \1="${VMSEC_REPORTS_DIR}/\2"',
    content
)

with open('lib/remediator.sh', 'w') as f:
    f.write(content)
print("  lib/remediator.sh: done")

# Fix lib/suggester.sh SC2155
with open('lib/suggester.sh', 'r') as f:
    content = f.read()

content = re.sub(
    r'    local (log_file)="\$\{VMSEC_REPORTS_DIR\}/(suggestions[^"]*)"',
    r'    local \1\n    \1="${VMSEC_REPORTS_DIR}/\2"',
    content
)

with open('lib/suggester.sh', 'w') as f:
    f.write(content)
print("  lib/suggester.sh: done")
PYEOF
ok "SC2155 fixed"

# ─── FIX 3: SC2188 — standalone redirections ─────────────────────────────────
# '> "$FILE"' with no command → use ': > "$FILE"'
info "SC2188 — fixing standalone redirections..."
for f in scanners/scan_clamav.sh scanners/scan_crontabs.sh; do
    sed -i 's/^> "\$\(.*\)"$/: > "$\1"/' "$f"
    # Also handle the exact patterns
    sed -i 's/^> "\$CLAMAV_LOG"$/: > "$CLAMAV_LOG"/' "$f"
    sed -i 's/^> "\$INFECTED_LOG"$/: > "$INFECTED_LOG"/' "$f"
    sed -i 's/^> "\$CRON_LOG"$/: > "$CRON_LOG"/' "$f"
done
ok "SC2188 fixed"

# ─── FIX 4: SC2038 — find with xargs (non-safe filenames) ────────────────────
info "SC2038 — fixing find | xargs in remediator.sh..."
python3 - <<'PYEOF'
with open('lib/remediator.sh', 'r') as f:
    content = f.read()

old = '''        find /tmp /var/tmp -name "*.cache" -o -name "*.lock" -o -name "*.pid" \\
            2>/dev/null | xargs rm -f 2>/dev/null || true'''

new = '''        find /tmp /var/tmp \\
            \\( -name "*.cache" -o -name "*.lock" -o -name "*.pid" \\) \\
            -exec rm -f {} + 2>/dev/null || true'''

content = content.replace(old, new)
with open('lib/remediator.sh', 'w') as f:
    f.write(content)
print("  lib/remediator.sh SC2038: done")
PYEOF
ok "SC2038 fixed"

# ─── FIX 5: SC2010 — ls | grep (non-safe for filenames) ─────────────────────
info "SC2010 — fixing ls|grep patterns in scan_processes.sh..."
python3 - <<'PYEOF'
with open('scanners/scan_processes.sh', 'r') as f:
    content = f.read()

# Fix 1: ls -la /proc/*/exe | grep -E for suspicious paths
old1 = '''suspicious_paths=$(ls -la /proc/*/exe 2>/dev/null | \\
    grep -E "-> .*/tmp/|-> .*/dev/shm/|-> .*/var/tmp/" | \\
    head -20)'''
new1 = '''suspicious_paths=$(
    for exe_link in /proc/*/exe; do
        target=$(readlink "$exe_link" 2>/dev/null) || continue
        if echo "$target" | grep -qE "/tmp/|/dev/shm/|/var/tmp/"; then
            echo "$exe_link -> $target"
        fi
    done | head -20
)'''
content = content.replace(old1, new1)

# Fix 2: ls -la /proc/*/exe | grep "(deleted)"
old2 = '''deleted_exe=$(ls -la /proc/*/exe 2>/dev/null | grep "(deleted)" | head -10)'''
new2 = '''deleted_exe=$(
    for exe_link in /proc/*/exe; do
        target=$(readlink "$exe_link" 2>/dev/null) || continue
        if echo "$target" | grep -q "(deleted)"; then
            echo "$exe_link -> $target"
        fi
    done | head -10
)'''
content = content.replace(old2, new2)

with open('scanners/scan_processes.sh', 'w') as f:
    f.write(content)
print("  scan_processes.sh SC2010: done")
PYEOF
ok "SC2010 fixed"

# ─── FIX 6: SC2034 — unused variables ────────────────────────────────────────
info "SC2034 — removing/fixing unused variables..."

python3 - <<'PYEOF'
import re

# scan_lynis.sh — remove unused test_id assignment
with open('scanners/scan_lynis.sh', 'r') as f:
    content = f.read()
# Remove the test_id lines entirely (variable declared but never used)
content = re.sub(r'\n\s*# Extract possible test ID.*\n\s*test_id\s*=.*\n', '\n', content)
content = re.sub(r'\n\s*test_id\s*=.*\n', '\n', content)
with open('scanners/scan_lynis.sh', 'w') as f:
    f.write(content)
print("  scan_lynis.sh test_id: done")

# scan_services.sh — remove unused root_services
with open('scanners/scan_services.sh', 'r') as f:
    content = f.read()
content = re.sub(r'\nroot_services=.*\n', '\n', content)
with open('scanners/scan_services.sh', 'w') as f:
    f.write(content)
print("  scan_services.sh root_services: done")

# scan_filesystem.sh — remove unused FS_LOG assignment
with open('scanners/scan_filesystem.sh', 'r') as f:
    content = f.read()
content = re.sub(r'\nFS_LOG=.*\n', '\n', content)
with open('scanners/scan_filesystem.sh', 'w') as f:
    f.write(content)
print("  scan_filesystem.sh FS_LOG: done")

# scan_users.sh — replace 'gid' with '_' in read statement
with open('scanners/scan_users.sh', 'r') as f:
    content = f.read()
content = content.replace(
    'while IFS=: read -r username _ uid gid _ homedir shell; do',
    'while IFS=: read -r username _ uid _ _ homedir shell; do'
)
with open('scanners/scan_users.sh', 'w') as f:
    f.write(content)
print("  scan_users.sh gid: done")
PYEOF
ok "SC2034 fixed"

# ─── FIX 7: SC2034 unused MODULES_TO_RUN in vmsec main ───────────────────────
info "SC2034 — removing unused MODULES_TO_RUN from vmsec..."
sed -i '/local -n MODULES_TO_RUN/d' vmsec 2>/dev/null || true
ok "SC2034 MODULES_TO_RUN fixed"

# ─── VERIFY ───────────────────────────────────────────────────────────────────
echo ""
info "Running ShellCheck to verify all fixes..."
echo ""

remaining=$(find . -name "*.sh" -o -name "vmsec" | grep -v ".git" | \
    xargs shellcheck --severity=warning --shell=bash 2>&1 | wc -l)

if [[ "$remaining" -eq 0 ]]; then
    echo ""
    echo -e "  ${GREEN}╔══════════════════════════════════════════╗${NC}"
    echo -e "  ${GREEN}║  ✓  All ShellCheck warnings resolved!   ║${NC}"
    echo -e "  ${GREEN}╚══════════════════════════════════════════╝${NC}"
    echo ""
else
    echo ""
    info "Remaining issues ($remaining lines):"
    find . -name "*.sh" -o -name "vmsec" | grep -v ".git" | \
        xargs shellcheck --severity=warning --shell=bash 2>&1 | head -40
fi

echo ""
info "Now commit and push:"
echo ""
echo "    git add ."
echo "    git commit -m \"fix: resolve all ShellCheck warnings\""
echo "    git push"
echo ""
