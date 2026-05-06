#!/usr/bin/env bash
# lib/reporter.sh - Generate comprehensive scan reports
# License: GPL v3

generate_report() {
    local ts
    ts=$(get_timestamp)
    local report_file="${VMSEC_REPORTS_DIR}/vmsec_report_${ts}.txt"
    local critical medium high low info
    critical=$(count_by_severity "CRITICAL")
    high=$(count_by_severity "HIGH")
    medium=$(count_by_severity "MEDIUM")
    low=$(count_by_severity "LOW")
    info=$(count_by_severity "INFO")

    local must should optional
    must=$(count_by_priority "MUST")
    should=$(count_by_priority "SHOULD")
    optional=$(count_by_priority "OPTIONAL")

    {
        _report_header "$ts"
        _report_summary "$critical" "$high" "$medium" "$low" "$info" \
                        "$must" "$should" "$optional"
        _report_findings
        _report_suggestions
        _report_footer
    } > "$report_file"

    export VMSEC_LAST_REPORT="$report_file"
    print_success "Text report saved: ${report_file}"
}

_report_header() {
    local ts="$1"
    cat <<EOF
╔══════════════════════════════════════════════════════════════════════════════╗
║              vmsec — VM Security Scanner Report                             ║
╚══════════════════════════════════════════════════════════════════════════════╝

  Tool Version  : vmsec v${VMSEC_VERSION}
  Hostname      : $(get_hostname)
  OS            : $(get_os_info)
  Kernel        : $(get_kernel)
  Scan Date     : $(get_readable_date)
  Report ID     : ${ts}

EOF
}

_report_summary() {
    local c="$1" h="$2" m="$3" l="$4" i="$5"
    local must="$6" should="$7" optional="$8"
    local total=$(( c + h + m + l + i ))
    local total_sug=$(( must + should + optional ))

    cat <<EOF
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  SCAN SUMMARY
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  FINDINGS (${total} total)
  ┌─────────────┬───────┐
  │ Severity    │ Count │
  ├─────────────┼───────┤
  │ CRITICAL    │  ${c}    │
  │ HIGH        │  ${h}    │
  │ MEDIUM      │  ${m}    │
  │ LOW         │  ${l}    │
  │ INFO        │  ${i}    │
  └─────────────┴───────┘

  SUGGESTIONS (${total_sug} total)
  ┌─────────────┬───────┐
  │ Priority    │ Count │
  ├─────────────┼───────┤
  │ MUST-DO     │  ${must}    │
  │ SHOULD-DO   │  ${should}    │
  │ OPTIONAL    │  ${optional}    │
  └─────────────┴───────┘

EOF
}

_report_findings() {
    cat <<EOF
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  FINDINGS  (sorted by severity: CRITICAL → HIGH → MEDIUM → LOW → INFO)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

EOF

    if [[ ! -f "${VMSEC_FINDINGS_FILE}" ]] || [[ ! -s "${VMSEC_FINDINGS_FILE}" ]]; then
        echo "  ✓ No findings recorded."
        echo ""
        return
    fi

    # Sort findings by severity
    local sorted_findings
    sorted_findings=$(awk -F'|' '{
        if ($1 == "CRITICAL") ord=1;
        else if ($1 == "HIGH") ord=2;
        else if ($1 == "MEDIUM") ord=3;
        else if ($1 == "LOW") ord=4;
        else ord=5;
        print ord "|" $0
    }' "${VMSEC_FINDINGS_FILE}" | sort -t'|' -k1,1n | cut -d'|' -f2-)

    local idx=1
    local current_sev=""
    while IFS='|' read -r sev module desc location remediable remedy; do
        if [[ "$sev" != "$current_sev" ]]; then
            echo ""
            echo "  ── ${sev} ────────────────────────────────────────────────────"
            echo ""
            current_sev="$sev"
        fi
        printf "  [%03d] [%s] Module: %-12s\n" "$idx" "$sev" "$module"
        printf "        Description : %s\n" "$desc"
        printf "        Location    : %s\n" "$location"
        printf "        Fixable     : %s\n" "$remediable"
        if [[ -n "$remedy" && "$remedy" != "" ]]; then
            printf "        Fix command : %s\n" "$remedy"
        fi
        echo ""
        ((idx++))
    done <<< "$sorted_findings"
}

_report_suggestions() {
    cat <<EOF
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  SUGGESTIONS  (sorted by priority: MUST → SHOULD → OPTIONAL)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

EOF

    if [[ ! -f "${VMSEC_SUGGESTIONS_FILE}" ]] || [[ ! -s "${VMSEC_SUGGESTIONS_FILE}" ]]; then
        echo "  ✓ No suggestions."
        echo ""
        return
    fi

    local sorted_suggestions
    sorted_suggestions=$(awk -F'|' '{
        if ($1 == "MUST") ord=1;
        else if ($1 == "SHOULD") ord=2;
        else ord=3;
        print ord "|" $0
    }' "${VMSEC_SUGGESTIONS_FILE}" | sort -t'|' -k1,1n | cut -d'|' -f2-)

    local idx=1
    local current_pri=""
    while IFS='|' read -r priority module desc cmd; do
        if [[ "$priority" != "$current_pri" ]]; then
            echo ""
            echo "  ── ${priority}-DO ──────────────────────────────────────────────────"
            echo ""
            current_pri="$priority"
        fi
        printf "  [%03d] [%s] Module: %-12s\n" "$idx" "$priority" "$module"
        printf "        Suggestion : %s\n" "$desc"
        if [[ -n "$cmd" && "$cmd" != "" ]]; then
            printf "        Command    : %s\n" "$cmd"
        fi
        echo ""
        ((idx++))
    done <<< "$sorted_suggestions"
}

_report_footer() {
    cat <<EOF
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  DISCLAIMER
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  This report is generated by vmsec using multiple open-source security tools.
  Results may contain false positives, especially on Kali Linux which ships
  many offensive security tools that trigger AV scanners.

  ALWAYS review findings before applying automatic remediation.
  Kali-bundled tools in /usr/share/, /opt/, /usr/bin/ are generally safe.
  Focus attention on /tmp/, /var/tmp/, /home/, and unknown processes.

  vmsec is provided as-is, under the GPL v3 license.
  https://github.com/arif-offsec/vmsec

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  END OF REPORT
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
EOF
}

# ─── HTML Report ──────────────────────────────────────────────────────────────
generate_html_report() {
    local ts
    ts=$(get_timestamp)
    local html_file="${VMSEC_REPORTS_DIR}/vmsec_report_${ts}.html"

    local critical high medium low info
    critical=$(count_by_severity "CRITICAL")
    high=$(count_by_severity "HIGH")
    medium=$(count_by_severity "MEDIUM")
    low=$(count_by_severity "LOW")
    info=$(count_by_severity "INFO")
    local total=$(( critical + high + medium + low + info ))

    local must should optional
    must=$(count_by_priority "MUST")
    should=$(count_by_priority "SHOULD")
    optional=$(count_by_priority "OPTIONAL")

    {
        cat <<'HTMLHEAD'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>vmsec Security Report</title>
<style>
  :root {
    --bg: #0d1117; --surface: #161b22; --border: #30363d;
    --text: #c9d1d9; --muted: #8b949e;
    --critical: #f85149; --high: #e3a638; --medium: #d29922;
    --low: #58a6ff; --info: #56d364; --green: #238636;
    --cyan: #79c0ff; --purple: #bc8cff;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif; padding: 2rem; }
  .container { max-width: 1100px; margin: 0 auto; }
  header { border-bottom: 1px solid var(--border); padding-bottom: 1.5rem; margin-bottom: 2rem; }
  header h1 { font-size: 2rem; color: var(--cyan); }
  header p { color: var(--muted); margin-top: 0.3rem; }
  .meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin: 1.5rem 0; }
  .meta-card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 1rem; }
  .meta-card label { font-size: 0.75rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .meta-card span { display: block; font-size: 1rem; color: var(--text); margin-top: 0.25rem; }
  .summary-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1.5rem; margin: 2rem 0; }
  .summary-card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 1.5rem; }
  .summary-card h2 { font-size: 1.1rem; color: var(--cyan); margin-bottom: 1rem; }
  .badge-row { display: flex; align-items: center; justify-content: space-between; padding: 0.5rem 0; border-bottom: 1px solid var(--border); }
  .badge-row:last-child { border-bottom: none; }
  .badge { display: inline-block; padding: 0.2rem 0.6rem; border-radius: 20px; font-size: 0.8rem; font-weight: 600; }
  .badge.CRITICAL { background: rgba(248,81,73,0.2); color: var(--critical); }
  .badge.HIGH { background: rgba(227,166,56,0.2); color: var(--high); }
  .badge.MEDIUM { background: rgba(210,153,34,0.2); color: var(--medium); }
  .badge.LOW { background: rgba(88,166,255,0.2); color: var(--low); }
  .badge.INFO { background: rgba(86,211,100,0.2); color: var(--info); }
  .badge.MUST { background: rgba(248,81,73,0.2); color: var(--critical); }
  .badge.SHOULD { background: rgba(227,166,56,0.2); color: var(--high); }
  .badge.OPTIONAL { background: rgba(88,166,255,0.2); color: var(--low); }
  .count { font-size: 1.4rem; font-weight: 700; }
  section { margin: 2rem 0; }
  section h2 { font-size: 1.3rem; color: var(--purple); border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; margin-bottom: 1rem; }
  .finding { background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--border); border-radius: 8px; padding: 1rem 1.25rem; margin: 0.75rem 0; }
  .finding.CRITICAL { border-left-color: var(--critical); }
  .finding.HIGH { border-left-color: var(--high); }
  .finding.MEDIUM { border-left-color: var(--medium); }
  .finding.LOW { border-left-color: var(--low); }
  .finding.INFO { border-left-color: var(--info); }
  .finding-header { display: flex; align-items: center; gap: 0.75rem; margin-bottom: 0.5rem; }
  .finding-title { font-weight: 600; }
  .finding-meta { font-size: 0.82rem; color: var(--muted); margin-top: 0.25rem; }
  .finding-meta span { margin-right: 1rem; }
  .code { background: #010409; border: 1px solid var(--border); border-radius: 6px; padding: 0.4rem 0.75rem; font-family: monospace; font-size: 0.85rem; color: var(--cyan); margin-top: 0.5rem; display: inline-block; }
  .suggestion { background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--border); border-radius: 8px; padding: 1rem 1.25rem; margin: 0.75rem 0; }
  .suggestion.MUST { border-left-color: var(--critical); }
  .suggestion.SHOULD { border-left-color: var(--high); }
  .suggestion.OPTIONAL { border-left-color: var(--low); }
  .disclaimer { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 1.25rem; margin-top: 2rem; font-size: 0.85rem; color: var(--muted); }
  footer { text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 2rem; padding-top: 1rem; border-top: 1px solid var(--border); }
  @media (max-width: 700px) { .summary-grid { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<div class="container">
HTMLHEAD

        echo "<header>"
        echo "  <h1>🛡️ vmsec Security Report</h1>"
        echo "  <p>VM Security Scanner v${VMSEC_VERSION} — Kali Linux VM Security Suite</p>"
        echo "</header>"

        echo '<div class="meta">'
        echo "  <div class='meta-card'><label>Hostname</label><span>$(get_hostname)</span></div>"
        echo "  <div class='meta-card'><label>OS</label><span>$(get_os_info)</span></div>"
        echo "  <div class='meta-card'><label>Kernel</label><span>$(get_kernel)</span></div>"
        echo "  <div class='meta-card'><label>Scan Date</label><span>$(get_readable_date)</span></div>"
        echo "</div>"

        # Summary cards
        echo '<div class="summary-grid">'
        echo '<div class="summary-card"><h2>🔍 Findings</h2>'
        for sev in CRITICAL HIGH MEDIUM LOW INFO; do
            local cnt
            cnt=$(count_by_severity "$sev")
            echo "<div class='badge-row'><span class='badge ${sev}'>${sev}</span><span class='count'>${cnt}</span></div>"
        done
        echo "<div class='badge-row'><strong>TOTAL</strong><span class='count'>${total}</span></div>"
        echo '</div>'

        echo '<div class="summary-card"><h2>💡 Suggestions</h2>'
        for pri in MUST SHOULD OPTIONAL; do
            local cnt
            cnt=$(count_by_priority "$pri")
            echo "<div class='badge-row'><span class='badge ${pri}'>${pri}</span><span class='count'>${cnt}</span></div>"
        done
        echo "<div class='badge-row'><strong>TOTAL</strong><span class='count'>$(( must + should + optional ))</span></div>"
        echo '</div></div>'

        # Findings section
        echo '<section><h2>🚨 Findings</h2>'
        if [[ -f "${VMSEC_FINDINGS_FILE}" ]] && [[ -s "${VMSEC_FINDINGS_FILE}" ]]; then
            local sorted_f
            sorted_f=$(awk -F'|' '{
                if($1=="CRITICAL") o=1; else if($1=="HIGH") o=2;
                else if($1=="MEDIUM") o=3; else if($1=="LOW") o=4; else o=5;
                print o"|"$0
            }' "${VMSEC_FINDINGS_FILE}" | sort -t'|' -k1,1n | cut -d'|' -f2-)
            local fidx=1
            while IFS='|' read -r sev mod desc loc rem remedy; do
                echo "<div class='finding ${sev}'>"
                echo "  <div class='finding-header'><span class='badge ${sev}'>${sev}</span><span class='finding-title'>${desc}</span></div>"
                echo "  <div class='finding-meta'>"
                echo "    <span>📦 Module: ${mod}</span>"
                echo "    <span>📍 Location: ${loc}</span>"
                echo "    <span>🔧 Fixable: ${rem}</span>"
                echo "  </div>"
                if [[ -n "$remedy" ]]; then
                    echo "  <div class='code'>${remedy}</div>"
                fi
                echo "</div>"
                ((fidx++))
            done <<< "$sorted_f"
        else
            echo "<p style='color:var(--info)'>✓ No findings recorded.</p>"
        fi
        echo '</section>'

        # Suggestions section
        echo '<section><h2>💡 Suggestions</h2>'
        if [[ -f "${VMSEC_SUGGESTIONS_FILE}" ]] && [[ -s "${VMSEC_SUGGESTIONS_FILE}" ]]; then
            local sorted_s
            sorted_s=$(awk -F'|' '{
                if($1=="MUST") o=1; else if($1=="SHOULD") o=2; else o=3;
                print o"|"$0
            }' "${VMSEC_SUGGESTIONS_FILE}" | sort -t'|' -k1,1n | cut -d'|' -f2-)
            while IFS='|' read -r pri mod desc cmd; do
                echo "<div class='suggestion ${pri}'>"
                echo "  <div class='finding-header'><span class='badge ${pri}'>${pri}</span><span class='finding-title'>${desc}</span></div>"
                echo "  <div class='finding-meta'><span>📦 Module: ${mod}</span></div>"
                if [[ -n "$cmd" ]]; then
                    echo "  <div class='code'>${cmd}</div>"
                fi
                echo "</div>"
            done <<< "$sorted_s"
        else
            echo "<p style='color:var(--info)'>✓ No suggestions.</p>"
        fi
        echo '</section>'

        cat <<'HTMLFOOT'
<div class="disclaimer">
  <strong>⚠️ Disclaimer:</strong> This report may contain false positives, especially on Kali Linux
  which ships many offensive security tools. Always review findings before applying automatic remediation.
  Focus attention on /tmp/, /var/tmp/, /home/, and unknown processes rather than Kali-bundled tools.
  vmsec is provided under the GPL v3 license.
</div>
<footer>Generated by vmsec — https://github.com/arif-offsec/vmsec</footer>
</div></body></html>
HTMLFOOT
    } > "$html_file"

    print_success "HTML report saved: ${html_file}"
}
