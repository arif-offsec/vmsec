#!/usr/bin/env bash
# vmsec uninstaller
# Usage: sudo bash uninstall.sh
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'; BOLD='\033[1m'

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[✗]${NC} Please run as root: sudo bash uninstall.sh"
    exit 1
fi

echo ""
echo -e "${YELLOW}${BOLD}  vmsec Uninstaller${NC}"
echo ""
echo -e "  This will remove:"
echo -e "    /opt/vmsec           — program files"
echo -e "    /usr/local/bin/vmsec — command symlink"
echo -e "    /etc/vmsec/          — configuration"
echo -e "    /usr/share/man/man1/vmsec.1.gz — man page"
echo ""
echo -e "  Reports in /opt/vmsec/reports/ and /var/log/vmsec.log will also be removed."
echo ""
echo -ne "  ${YELLOW}Are you sure? [y/N]:${NC} "
read -r resp
if [[ "${resp,,}" != "y" && "${resp,,}" != "yes" ]]; then
    echo "  Cancelled."
    exit 0
fi

echo ""
rm -f  /usr/local/bin/vmsec          && echo -e "  ${GREEN}[✓]${NC} Removed /usr/local/bin/vmsec"
rm -f  /usr/share/man/man1/vmsec.1.gz && echo -e "  ${GREEN}[✓]${NC} Removed man page"
rm -rf /etc/vmsec                    && echo -e "  ${GREEN}[✓]${NC} Removed /etc/vmsec/"
rm -f  /var/log/vmsec.log            && echo -e "  ${GREEN}[✓]${NC} Removed /var/log/vmsec.log"
rm -rf /opt/vmsec                    && echo -e "  ${GREEN}[✓]${NC} Removed /opt/vmsec/"
mandb -q 2>/dev/null || true

echo ""
echo -e "  ${GREEN}${BOLD}vmsec has been removed.${NC}"
echo -e "  The security tools (clamav, rkhunter, etc.) were NOT removed."
echo -e "  To remove them: sudo apt-get remove clamav rkhunter chkrootkit lynis aide auditd ufw fail2ban"
echo ""
