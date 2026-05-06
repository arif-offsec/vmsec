# Contributing to vmsec

Thank you for considering contributing to vmsec! This project is community-driven and every contribution matters.

## Ways to Contribute

- **Bug reports** — Open an issue using the bug report template
- **Feature requests** — Open an issue using the feature request template
- **New scanner modules** — Add support for new security tools
- **Improved detection rules** — Better patterns for existing scanners
- **Documentation** — Improve the README, man page, or inline comments
- **Translations** — Help translate output messages

## Adding a New Scanner Module

1. Create `scanners/scan_yourmodule.sh`
2. Follow the existing module structure:

```bash
#!/usr/bin/env bash
# scanners/scan_yourmodule.sh - Description
# Sourced by vmsec main — has access to all lib functions
# License: GPL v3

print_step "Running yourmodule scan..."

# Check if the tool is installed
if ! require_tool yourtool; then
    record_finding "MEDIUM" "yourmodule" \
        "yourtool is not installed." \
        "-" "yes" \
        "apt-get install -y yourtool"
    return 0
fi

# Run your scan logic here

# Record a finding:
record_finding "SEVERITY" "yourmodule" \
    "Human-readable description of the issue." \
    "/path/to/affected/file" \
    "yes|no|partial" \
    "command to fix it"

# SEVERITY options: CRITICAL HIGH MEDIUM LOW INFO

# Record a suggestion:
record_suggestion "PRIORITY" "yourmodule" \
    "Human-readable suggestion text." \
    "command to apply it"

# PRIORITY options: MUST SHOULD OPTIONAL

print_success "yourmodule scan complete."
```

3. Register your module in `vmsec` (main script) in the `ALL_MODULES` array:

```bash
declare -A ALL_MODULES=(
    ...
    [yourmodule]="${VMSEC_SCANNERS}/scan_yourmodule.sh"
)
```

4. Add a description to `cmd_list_modules` in the main `vmsec` script.

5. Document it in `man/vmsec.1` under the SCANNER MODULES section.

## Code Style

- Use `#!/usr/bin/env bash` and `set -euo pipefail` in standalone scripts
- Use the `print_*` functions from `lib/utils.sh` for all output — never `echo` directly
- Always check if a tool is installed with `require_tool` before using it
- Prefer double quotes around variables
- Add comments explaining non-obvious logic
- Keep scanner modules self-contained and sourced (not executed as subshells)

## Pull Request Process

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/add-suricata-module`
3. Make your changes
4. Test on Kali Linux (real or VM)
5. Run ShellCheck: `shellcheck vmsec lib/*.sh scanners/*.sh`
6. Submit a pull request with a clear description

## Testing

```bash
# Lint all shell scripts
shellcheck --severity=warning --shell=bash vmsec lib/*.sh scanners/*.sh

# Test install
sudo bash install.sh

# Test a scan
sudo vmsec scan --quick

# Test a specific module
sudo vmsec scan --module processes
```

## Code of Conduct

Be respectful. This is a security tool — contributions must be defensive in nature. No offensive payload integration, no backdoors, no telemetry.
