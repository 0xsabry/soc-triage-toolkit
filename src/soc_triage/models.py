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
    severity: str
    mitre_technique: str
    mitre_name: str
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
