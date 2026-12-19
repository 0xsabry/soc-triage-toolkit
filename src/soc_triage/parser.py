"""Parsers for Linux sshd/sudo lines and Windows Security event exports.

Supported input shapes (one event per line, ISO-8601 timestamps with `Z` or
an explicit numeric offset; parsed instants are normalized to UTC):

Linux sshd::
    2026-12-01T02:14:03Z srv-01 sshd[811]: Failed password for admin from 203.0.113.9 port 51234 ssh2
    2026-12-01T02:15:10Z srv-01 sshd[811]: Accepted password for mohamed from 198.51.100.7 port 51240 ssh2

Linux sudo::
    2026-12-01T03:01:00Z srv-01 sudo: mohamed : TTY=pts/0 ; PWD=/home/mohamed ; USER=root ; COMMAND=/bin/bash

Windows Security (simplified normalized ``Account=`` key=value export)::
    2026-12-01T04:00:00Z WIN-DC01 Security EventID=4625 Account=admin SourceIP=203.0.113.9 LogonType=3
    EventIDs: 4624 success, 4625 failure, 4672 special privileges,
    4728 member added to a security-enabled global group.

This Windows shape is a simplified, normalized key=value export invented
for this toolkit. It is NOT native EVTX, NOT the Windows Event Log XML /
message format, and NOT a format Windows produces by itself: a real
deployment needs an adapter (e.g. an EVTX parser or a SIEM export) that
maps native fields onto these keys. In particular the single ``Account=``
field collapses roles that native events keep separate -- for 4728 the
Subject (actor), Member (account added) and Target (group). If an export
does carry ``Subject=`` / ``Member=`` / ``Target=`` / ``Group=`` keys the
parser preserves them as separate fields; when only ``Account=`` is
present, actor/member roles cannot be confirmed from it alone.

Only valid IPv4 values are exposed as ``source_ip`` for correlation. Invalid
or unsupported values remain in the raw event but are not used as addresses.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone

from .models import EventType, LogEvent

_SSHD = re.compile(
    r"^(?P<ts>\S+) (?P<host>\S+) sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)
_SUDO = re.compile(
    r"^(?P<ts>\S+) (?P<host>\S+) sudo:\s+(?P<user>\S+) : .*COMMAND=(?P<cmd>.+)$"
)
_WINDOWS = re.compile(
    r"^(?P<ts>\S+) (?P<host>\S+) Security EventID=(?P<eid>\d+) "
    r"Account=(?P<user>\S+)(?: SourceIP=(?P<ip>\S+))?(?P<rest>.*)$"
)

_WINDOWS_TYPES = {
    "4624": EventType.LOGIN_SUCCESS,
    "4625": EventType.LOGIN_FAILED,
    "4672": EventType.SPECIAL_PRIVILEGES,
    "4728": EventType.GROUP_MEMBER_ADDED,
}

_TIMESTAMP = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})$"
)


def _supported_source_ip(value: str | None) -> str | None:
    """Return a valid supported IPv4 address, or None for absent/invalid data."""
    if not value or value == "-":
        return None
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError:
        return None


def _parse_ts(value: str) -> datetime | None:
    """Parse an explicit-zone ISO timestamp and normalize its instant to UTC."""
    if not _TIMESTAMP.fullmatch(value):
        return None
    try:
        parsed = datetime.fromisoformat(
            value[:-1] + "+00:00" if value.endswith("Z") else value
        )
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def parse_line(line: str) -> LogEvent | None:
    """Parse one log line; return None for lines outside the supported shapes."""
    line = line.strip()
    if not line:
        return None

    match = _SSHD.match(line)
    if match:
        timestamp = _parse_ts(match["ts"])
        if timestamp is None:
            return None
        return LogEvent(
            timestamp=timestamp,
            host=match["host"],
            event_type=(
                EventType.LOGIN_FAILED
                if match["result"] == "Failed"
                else EventType.LOGIN_SUCCESS
            ),
            user=match["user"],
            source_ip=_supported_source_ip(match["ip"]),
            raw=line,
        )

    match = _SUDO.match(line)
    if match:
        timestamp = _parse_ts(match["ts"])
        if timestamp is None:
            return None
        return LogEvent(
            timestamp=timestamp,
            host=match["host"],
            event_type=EventType.SUDO_COMMAND,
            user=match["user"],
            source_ip=None,
            raw=line,
            detail=f"COMMAND={match['cmd'].strip()}",
        )

    match = _WINDOWS.match(line)
    if match and match["eid"] in _WINDOWS_TYPES:
        timestamp = _parse_ts(match["ts"])
        if timestamp is None:
            return None
        ip = match["ip"]
        extra = dict(re.findall(r"(Subject|Member|Target|Group)=(\S+)",
                                match["rest"]))
        return LogEvent(
            timestamp=timestamp,
            host=match["host"],
            event_type=_WINDOWS_TYPES[match["eid"]],
            user=match["user"],
            source_ip=_supported_source_ip(ip),
            raw=line,
            detail=f"EventID={match['eid']} {match['rest'].strip()}".strip(),
            subject=extra.get("Subject"),
            member=extra.get("Member"),
            target=extra.get("Target"),
            group=extra.get("Group"),
        )
    return None


def parse_lines(lines: list[str]) -> tuple[list[LogEvent], int]:
    """Parse many lines. Returns (events sorted by time, unparsed line count)."""
    events: list[LogEvent] = []
    unparsed = 0
    for line in lines:
        if not line.strip():
            continue
        event = parse_line(line)
        if event is None:
            unparsed += 1
        else:
            events.append(event)
    events.sort(key=lambda e: e.timestamp)
    return events, unparsed
