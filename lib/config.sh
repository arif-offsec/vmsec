#!/usr/bin/env bash
# lib/config.sh - Configuration management for vmsec
# License: GPL v3

load_config() {
    # Defaults
    export VMSEC_SCAN_HOME="${VMSEC_SCAN_HOME:-/home}"
    export VMSEC_SCAN_TMP="${VMSEC_SCAN_TMP:-yes}"
    export VMSEC_CLAMAV_EXTRA_OPTS="${VMSEC_CLAMAV_EXTRA_OPTS:---suppress-ok-results}"
    export VMSEC_AUTO_UPDATE_DEFS="${VMSEC_AUTO_UPDATE_DEFS:-yes}"
    export VMSEC_REPORT_FORMAT="${VMSEC_REPORT_FORMAT:-both}"  # txt | html | both
    export VMSEC_LOG_LEVEL="${VMSEC_LOG_LEVEL:-INFO}"

    # Load user config if it exists
    if [[ -f "${VMSEC_CONF}" ]]; then
        # shellcheck disable=SC1090
        source "${VMSEC_CONF}"
    fi

    # Ensure reports dir exists
    mkdir -p "${VMSEC_REPORTS_DIR}" 2>/dev/null || true

    # Ensure log file is writable
    touch "${VMSEC_LOG_FILE}" 2>/dev/null || \
        export VMSEC_LOG_FILE="/tmp/vmsec.log"
}
