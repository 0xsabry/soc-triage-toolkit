"""Detection rules over normalized log events.

Each detector is a pure function: events in, findings out. Thresholds are
explicit constants so a reviewer can see exactly what fires and why.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from .models import EventType, Finding, LogEvent

BRUTE_FORCE_THRESHOLD = 5          # failures, same user + source IP
BRUTE_FORCE_WINDOW = timedelta(minutes=10)
SPRAY_DISTINCT_USERS = 5           # distinct users failed from one source IP
SPRAY_WINDOW = timedelta(minutes=10)
RAPID_SOURCE_WINDOW = timedelta(minutes=60)  # success from a new network


def _window(events: list[LogEvent], span: timedelta) -> list[LogEvent] | None:
    """Return the densest window of events within ``span``, or None if empty."""
    best: list[LogEvent] = []
    start = 0
    for end, event in enumerate(events):
        while event.timestamp - events[start].timestamp > span:
            start += 1
        if end - start + 1 > len(best):
            best = events[start : end + 1]
    return best or None


def _finding(rule_id, title, severity, technique, name, summary, events):
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        mitre_technique=technique,
        mitre_name=name,
        summary=summary,
        first_seen=events[0].timestamp,
        last_seen=events[-1].timestamp,
        event_count=len(events),
        users=sorted({e.user for e in events}),
        source_ips=sorted({e.source_ip for e in events if e.source_ip}),
        evidence=[e.raw for e in events[:5]],
    )


def detect_brute_force(events: list[LogEvent]) -> list[Finding]:
    """SSH/Windows password guessing: many failures for one account, one source."""
    groups: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.event_type is EventType.LOGIN_FAILED and event.source_ip:
            groups[(event.user, event.source_ip)].append(event)
    findings = []
    for (user, ip), group in sorted(groups.items()):
        window = _window(group, BRUTE_FORCE_WINDOW)
        if window and len(window) >= BRUTE_FORCE_THRESHOLD:
            findings.append(_finding(
                "ST-001", "Password brute force", "high",
                "T1110.001", "Brute Force: Password Guessing",
                f"{len(window)} failed logins for '{user}' from {ip} "
                f"within {BRUTE_FORCE_WINDOW.seconds // 60} minutes.",
                window,
            ))
    return findings


def detect_password_spraying(events: list[LogEvent]) -> list[Finding]:
    """One source failing against many distinct accounts in a short window."""
    by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.event_type is EventType.LOGIN_FAILED and event.source_ip:
            by_ip[event.source_ip].append(event)
    findings = []
    for ip, group in sorted(by_ip.items()):
        window = _window(group, SPRAY_WINDOW)
        if not window:
            continue
        users = sorted({e.user for e in window})
        if len(users) >= SPRAY_DISTINCT_USERS:
            findings.append(_finding(
                "ST-002", "Password spraying", "high",
                "T1110.003", "Brute Force: Password Spraying",
                f"{ip} failed logins against {len(users)} distinct accounts "
                f"({', '.join(users)}) within {SPRAY_WINDOW.seconds // 60} minutes.",
                window,
            ))
    return findings


def _network(ip: str) -> str:
    """Coarse network identity (first two octets) — no GeoIP database is used."""
    return ".".join(ip.split(".")[:2])


def detect_rapid_source_change(events: list[LogEvent]) -> list[Finding]:
    """Successful logins for one user from different networks close in time.

    This is an impossible-travel *indicator*, not proof: without a GeoIP
    database the toolkit cannot measure distance or speed. VPN egress
    changes are a common benign cause and are called out in the report.
    """
    by_user: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.event_type is EventType.LOGIN_SUCCESS and event.source_ip:
            by_user[event.user].append(event)
    findings = []
    for user, group in sorted(by_user.items()):
        for previous, current in zip(group, group[1:]):
            gap = current.timestamp - previous.timestamp
            if (
                gap <= RAPID_SOURCE_WINDOW
                and _network(previous.source_ip) != _network(current.source_ip)
            ):
                findings.append(_finding(
                    "ST-003", "Rapid login source change", "medium",
                    "T1078", "Valid Accounts",
                    f"'{user}' logged in from {previous.source_ip} and then "
                    f"{current.source_ip} {int(gap.total_seconds() // 60)} minutes "
                    "later (different networks; verify against VPN/travel).",
                    [previous, current],
                ))
    return findings


def detect_privilege_escalation(events: list[LogEvent]) -> list[Finding]:
    """sudo commands, special-privilege logons and privileged group additions."""
    findings = []
    for event in events:
        if event.event_type is EventType.SUDO_COMMAND:
            findings.append(_finding(
                "ST-004", "Sudo command execution", "medium",
                "T1548.003", "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
                f"'{event.user}' ran a command via sudo on {event.host}: {event.detail}",
                [event],
            ))
        elif event.event_type is EventType.GROUP_MEMBER_ADDED:
            findings.append(_finding(
                "ST-005", "Account added to privileged group", "high",
                "T1098", "Account Manipulation",
                f"'{event.user}' was added to a security group on {event.host} "
                f"({event.detail}).",
                [event],
            ))
        elif event.event_type is EventType.SPECIAL_PRIVILEGES:
            findings.append(_finding(
                "ST-006", "Special privileges assigned at logon", "low",
                "T1078.002", "Valid Accounts: Domain Accounts",
                f"'{event.user}' received special privileges at logon on {event.host}.",
                [event],
            ))
    return findings


def run_all_detectors(events: list[LogEvent]) -> list[Finding]:
    """Run every detector; findings sorted by first-seen time, then rule id."""
    findings = (
        detect_brute_force(events)
        + detect_password_spraying(events)
        + detect_rapid_source_change(events)
        + detect_privilege_escalation(events)
    )
    return sorted(findings, key=lambda f: (f.first_seen, f.rule_id))
