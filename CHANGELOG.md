# Changelog

All notable changes to vmsec are documented here.
Format: [Semantic Versioning](https://semver.org)

---

## [1.0.0] — 2025-01-01

### Initial Release

#### Features
- 10 modular scanner modules: clamav, rkhunter, chkrootkit, lynis, processes, network, crontabs, filesystem, users, services
- Automated full scan (`vmsec scan`) and quick scan (`vmsec scan --quick`)
- Per-module scanning (`vmsec scan --module <name>`)
- Dual report formats: plain text and interactive dark-theme HTML
- Findings sorted CRITICAL → HIGH → MEDIUM → LOW → INFO
- Suggestions sorted MUST-DO → SHOULD-DO → OPTIONAL
- Auto-remediation engine with safety path restrictions (`vmsec fix --auto`)
- Interactive manual remediation (`vmsec fix --manual`)
- Auto suggestion application (`vmsec suggest --auto`)
- Interactive suggestion review (`vmsec suggest --manual`)
- One-command installer (`install.sh`) and uninstaller (`uninstall.sh`)
- Full man page (`man vmsec`)
- Configurable via `conf/vmsec.conf`
- Timestamped report files and remediation logs

#### Integrated Tools
- ClamAV (virus/malware)
- rkhunter (rootkits/backdoors)
- chkrootkit (rootkits, alternate engine)
- Lynis (full system audit)
- unhide (hidden processes)
- auditd (system auditing)
- AIDE (file integrity)
- UFW (firewall)
- fail2ban (brute force protection)
- nethogs, ss, lsof, netstat (network analysis)

---

## Roadmap

### [1.1.0] — Planned
- [ ] Suricata IDS integration
- [ ] Scheduled scan via systemd timer
- [ ] Email report delivery
- [ ] OpenSnitch integration check
- [ ] JSON report format

### [1.2.0] — Planned
- [ ] Web dashboard (local Flask app)
- [ ] Scan history and diff between reports
- [ ] Custom YARA rule scanning
- [ ] Slack/Discord webhook notifications
