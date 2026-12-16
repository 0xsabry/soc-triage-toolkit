"""Data models for parsed log events and detection findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum


class EventType(str, Enum):
    """Normalized authentication/privilege event types."""

    LOGIN_FAILED = "login_failed"
    LOGIN_SUCCESS = "login_success"
    SUDO_COMMAND = "sudo_command"
    SPECIAL_PRIVILEGES = "special_privileges"
    GROUP_MEMBER_ADDED = "group_member_added"


@dataclass(frozen=True)
class LogEvent:
    """One normalized log line."""

    timestamp: datetime
    host: str
    event_type: EventType
    user: str
    source_ip: str | None
    raw: str
    detail: str = ""
    # Optional Windows fields, populated only when the simplified export
    # carries them explicitly (Subject=/Member=/Target=/Group=). Native
    # 4728 distinguishes Subject (actor), Member (account added) and
    # Target (group); the simplified Account= export collapses these, so
    # they stay None there and roles must not be inferred from Account=.
    subject: str | None = None
    member: str | None = None
    target: str | None = None
    group: str | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat()
        data["event_type"] = self.event_type.value
        return data


@dataclass
class Finding:
    """A detection result with evidence and MITRE ATT&CK mapping."""

    rule_id: str
    title: str
    # Manually configured triage priority for the rule, not a computed
    # risk score (see README "Severities").
    severity: str
    # None when no ATT&CK mapping is asserted (informational audit events
    # such as ST-004 sudo / ST-006 EventID 4672).
    mitre_technique: str | None
    mitre_name: str | None
    summary: str
    first_seen: datetime
    last_seen: datetime
    event_count: int
    users: list[str] = field(default_factory=list)
    source_ips: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["first_seen"] = self.first_seen.isoformat()
        data["last_seen"] = self.last_seen.isoformat()
        return data
