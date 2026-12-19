"""Detection rules over normalized log events.

Each detector is a pure function: events in, findings out. Thresholds are
explicit constants so a reviewer can see exactly what fires and why.

Severities are manually configured triage priorities assigned per rule in
this file. They are not computed risk scores: no asset criticality,
exposure, confidence or impact model feeds them.

Informational audit events (ST-004 sudo, ST-006 EventID 4672) carry no
automatic MITRE ATT&CK mapping: routine administration produces both, so
asserting an adversary technique from the event alone would overclaim.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from .models import EventType, Finding, LogEvent

BRUTE_FORCE_THRESHOLD = 5          # failures, same user + source IP
BRUTE_FORCE_WINDOW = timedelta(minutes=10)
SPRAY_DISTINCT_USERS = 5           # distinct users failed from one source IP
SPRAY_WINDOW = timedelta(minutes=10)
RAPID_SOURCE_WINDOW = timedelta(minutes=60)  # success, new source prefix
MAX_EVIDENCE_LINES = 5  # evidence excerpts in a finding are capped at 5 lines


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


def _most_diverse_window(events: list[LogEvent], span: timedelta) -> list[LogEvent] | None:
    """Return the time window with most distinct users, then most events.

    ``events`` must be sorted by timestamp. Password-spray qualification is
    based on distinct accounts, so unrelated volume against one account must
    not displace a smaller but more diverse qualifying window.
    """
    best: list[LogEvent] = []
    best_user_count = 0
    user_counts: dict[str, int] = {}
    start = 0
    for end, event in enumerate(events):
        user_counts[event.user] = user_counts.get(event.user, 0) + 1
        while event.timestamp - events[start].timestamp > span:
            expired_user = events[start].user
            user_counts[expired_user] -= 1
            if user_counts[expired_user] == 0:
                del user_counts[expired_user]
            start += 1
        candidate = events[start : end + 1]
        score = (len(user_counts), len(candidate))
        if score > (best_user_count, len(best)):
            best = candidate
            best_user_count = len(user_counts)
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
        evidence=[e.raw for e in events[:MAX_EVIDENCE_LINES]],
    )


def detect_brute_force(events: list[LogEvent]) -> list[Finding]:
    """SSH/Windows password guessing: many failures for one account, one source."""
    groups: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.event_type is EventType.LOGIN_FAILED and event.source_ip:
            groups[(event.user, event.source_ip)].append(event)
    findings = []
    for (user, ip), group in sorted(groups.items()):
        group.sort(key=lambda event: event.timestamp)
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
    """One source failing against many distinct accounts in a short window.

    This is only a *possible* password-spraying pattern: auth logs record
    failures per account, not the passwords tried, so password reuse
    (the same password tried across accounts) cannot be verified from
    logs alone.
    """
    by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.event_type is EventType.LOGIN_FAILED and event.source_ip:
            by_ip[event.source_ip].append(event)
    findings = []
    for ip, group in sorted(by_ip.items()):
        group.sort(key=lambda event: event.timestamp)
        window = _most_diverse_window(group, SPRAY_WINDOW)
        if not window:
            continue
        users = sorted({e.user for e in window})
        if len(users) >= SPRAY_DISTINCT_USERS:
            findings.append(_finding(
                "ST-002",
                "Possible password-spraying pattern (multi-account failures)",
                "high",
                "T1110.003", "Brute Force: Password Spraying",
                f"{ip} failed logins against {len(users)} distinct accounts "
                f"({', '.join(users)}) within {SPRAY_WINDOW.seconds // 60} "
                "minutes. Possible spraying pattern only: password reuse "
                "cannot be verified from auth logs, which do not record "
                "the passwords tried.",
                window,
            ))
    return findings


def _source_prefix(ip: str) -> str:
    """First two octets of an IPv4 address, used only as a coarse
    source-prefix comparison. A two-octet prefix is NOT a network
    boundary: it is not a subnet, not an ASN and not a location, and
    addresses sharing a prefix may be unrelated while one network may
    span many prefixes. No GeoIP database is used."""
    return ".".join(ip.split(".")[:2])


def detect_rapid_source_change(events: list[LogEvent]) -> list[Finding]:
    """Successful logins for one user from different source prefixes.

    "Source prefix" means the first two IPv4 octets (see
    ``_source_prefix``): a coarse comparison, not a network boundary,
    subnet, ASN or location. This is an impossible-travel *indicator*,
    not proof: without a GeoIP database the toolkit cannot measure
    distance or speed. VPN egress changes are a common benign cause and
    are called out in the report.
    """
    by_user: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.event_type is EventType.LOGIN_SUCCESS and event.source_ip:
            by_user[event.user].append(event)
    findings = []
    for user, group in sorted(by_user.items()):
        group.sort(key=lambda event: event.timestamp)
        for previous, current in zip(group, group[1:]):
            gap = current.timestamp - previous.timestamp
            if (
                gap <= RAPID_SOURCE_WINDOW
                and _source_prefix(previous.source_ip) != _source_prefix(current.source_ip)
            ):
                findings.append(_finding(
                    "ST-003", "Rapid login source-prefix change", "medium",
                    "T1078", "Valid Accounts",
                    f"'{user}' logged in from {previous.source_ip} and then "
                    f"{current.source_ip} {int(gap.total_seconds() // 60)} minutes "
                    "later (different two-octet source prefixes -- a coarse "
                    "comparison, not a network boundary; verify against "
                    "VPN/travel).",
                    [previous, current],
                ))
    return findings


def detect_privilege_escalation(events: list[LogEvent]) -> list[Finding]:
    """sudo audit events, 4728 group additions, 4672 special-privilege logons.

    ST-004 (sudo) and ST-006 (4672) are informational audit events with
    no automatic ATT&CK mapping: both occur constantly in legitimate
    administration. ST-005 (4728) is the only one mapped, to T1098.007.
    """
    findings = []
    for event in events:
        if event.event_type is EventType.SUDO_COMMAND:
            findings.append(_finding(
                "ST-004", "Sudo command execution (informational audit event)",
                "info", None, None,
                f"'{event.user}' ran a command via sudo on {event.host}: "
                f"{event.detail}. Informational audit event: sudo use is "
                "routine administration and is not, by itself, evidence "
                "of privilege-escalation abuse, so no MITRE ATT&CK "
                "technique is assigned automatically.",
                [event],
            ))
        elif event.event_type is EventType.GROUP_MEMBER_ADDED:
            member = event.member or event.user
            group = event.group or event.target
            group_text = f" to group '{group}'" if group else ""
            actor_text = (f" by Subject '{event.subject}'"
                          if event.subject else "")
            findings.append(_finding(
                "ST-005",
                "Account added to security-enabled global group (EventID 4728)",
                "high",
                "T1098.007",
                "Account Manipulation: Additional Local or Domain Groups",
                f"EventID 4728 on {event.host}: account '{member}' was "
                f"added{group_text}{actor_text} ({event.detail}). "
                "Coverage: 4728 covers security-enabled global groups "
                "only; local Administrators additions (EventID 4732) and "
                "universal-group additions (EventID 4756) are not "
                "covered. No privileged-group filtering is applied, so "
                "addition to any security-enabled global group fires, "
                "privileged or not. Modelling limitation: native 4728 "
                "separates Subject/Member/Target, but the simplified "
                "Account= export collapses them; unless Subject=/Member=/"
                "Target= keys are present, actor and member roles cannot "
                "be confirmed from Account= alone.",
                [event],
            ))
        elif event.event_type is EventType.SPECIAL_PRIVILEGES:
            findings.append(_finding(
                "ST-006",
                "Special privileges assigned at logon (EventID 4672, informational)",
                "info", None, None,
                f"'{event.user}' was assigned special privileges at logon "
                f"on {event.host} (EventID 4672). Informational: this is "
                "expected for legitimate administrator, SYSTEM and "
                "service-account logons and is not, by itself, evidence "
                "of compromise, so no MITRE ATT&CK technique is assigned "
                "automatically.",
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
