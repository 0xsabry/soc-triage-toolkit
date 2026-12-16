"""Incident report rendering (Markdown + JSON) from findings."""

from __future__ import annotations

import json
from collections import Counter

from .detectors import MAX_EVIDENCE_LINES
from .models import Finding, LogEvent

SEVERITY_NOTE = (
    "Severities are manually configured triage priorities assigned per "
    "rule, not computed risk scores."
)


def build_report(events: list[LogEvent], findings: list[Finding], unparsed: int) -> dict:
    """Assemble the structured report dict (the JSON output shape)."""
    iocs = {
        "source_ips": sorted({ip for f in findings for ip in f.source_ips}),
        "users": sorted({u for f in findings for u in f.users}),
        "hosts": sorted({e.host for e in events}),
    }
    return {
        "tool": "soc-triage-toolkit",
        "events_parsed": len(events),
        "lines_unparsed": unparsed,
        "time_range": {
            "first": events[0].timestamp.isoformat() if events else None,
            "last": events[-1].timestamp.isoformat() if events else None,
        },
        "findings_by_severity": dict(Counter(f.severity for f in findings)),
        "severity_note": SEVERITY_NOTE,
        "findings": [f.to_dict() for f in findings],
        "iocs": iocs,
        "mitre_techniques": sorted(
            {f.mitre_technique for f in findings if f.mitre_technique}),
    }


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2) + "\n"


def render_markdown(report: dict) -> str:
    lines = [
        "# SOC Triage Incident Report",
        "",
        f"- Events parsed: **{report['events_parsed']}** "
        f"(unparsed lines: {report['lines_unparsed']})",
        f"- Time range: {report['time_range']['first']} → {report['time_range']['last']}",
        f"- Findings: **{len(report['findings'])}** "
        f"({report['findings_by_severity'] or 'none'})",
        f"- MITRE ATT&CK techniques: {', '.join(report['mitre_techniques']) or 'none'}",
        f"- Severity note: {report['severity_note']}",
        "",
        "## Indicators of Compromise",
        "",
        f"- Source IPs: {', '.join(report['iocs']['source_ips']) or 'none'}",
        f"- Accounts: {', '.join(report['iocs']['users']) or 'none'}",
        f"- Hosts: {', '.join(report['iocs']['hosts']) or 'none'}",
        "",
        "## Findings",
        "",
    ]
    if not report["findings"]:
        lines.append("No findings. All detectors ran; nothing crossed a threshold.")
    for finding in report["findings"]:
        if finding["mitre_technique"]:
            mitre_line = (f"- MITRE ATT&CK: {finding['mitre_technique']} "
                          f"({finding['mitre_name']})")
        else:
            mitre_line = ("- MITRE ATT&CK: none assigned (informational "
                          "audit event; no automatic mapping)")
        lines += [
            f"### [{finding['rule_id']}] {finding['title']} — {finding['severity'].upper()}",
            "",
            mitre_line,
            f"- Window: {finding['first_seen']} → {finding['last_seen']} "
            f"({finding['event_count']} events)",
            f"- Summary: {finding['summary']}",
            f"- Evidence (first {MAX_EVIDENCE_LINES} lines max):",
            "",
            "```text",
            *finding["evidence"][:MAX_EVIDENCE_LINES],
            "```",
            "",
        ]
    lines += [
        "## Analyst notes",
        "",
        "- Findings are threshold-based indicators from log data only; confirm "
        "against asset context, change records and user verification before "
        "declaring an incident.",
        "- Rapid source-prefix change (ST-003) compares two-octet IPv4 "
        "prefixes only -- not a network boundary, subnet or location -- "
        "and has no GeoIP backing; VPN egress changes are a common "
        "benign explanation.",
        "- ST-004 (sudo) and ST-006 (EventID 4672) are informational "
        "audit events with no automatic MITRE mapping; legitimate "
        "administration, SYSTEM and service logons produce both.",
        "- ST-005 covers EventID 4728 (security-enabled global groups) "
        "only: local Administrators (4732) and universal groups (4756) "
        "are not covered, and no privileged-group filtering is applied.",
        f"- {SEVERITY_NOTE}",
        "",
    ]
    return "\n".join(lines)
