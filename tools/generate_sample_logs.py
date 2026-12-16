#!/usr/bin/env python3
"""Generate the synthetic sample dataset (seeded, reproducible).

The dataset is synthetic: documentation-range IPs (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24 — RFC 5737) and invented accounts. It
plants one instance of each pattern the detectors look for, plus benign
noise that must NOT fire:

- SSH brute force against ``admin`` (8 failures / 6 minutes)
- Possible password-spraying pattern: one IP failing against 6 accounts
  (password reuse cannot be verified from auth logs)
- A user succeeding from two different two-octet source prefixes
  25 minutes apart (prefix comparison, not a network boundary)
- One sudo command (informational audit event), one Windows
  security-enabled global group addition (4728), one
  special-privileges logon (4672, informational)
- Benign: normal logins, 2 typos, a slow trickle of failures below threshold
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEED = 20261215
BASE = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)


def ts(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def sshd(moment: datetime, result: str, user: str, ip: str, port: int) -> str:
    return (f"{ts(moment)} srv-01 sshd[811]: {result} password for {user} "
            f"from {ip} port {port} ssh2")


def windows(moment: datetime, eid: int, user: str, ip: str = "-", extra: str = "") -> str:
    return f"{ts(moment)} WIN-DC01 Security EventID={eid} Account={user} SourceIP={ip}{extra}"


def generate() -> list[str]:
    rng = random.Random(SEED)
    lines: list[tuple[datetime, str]] = []

    def add(moment: datetime, line: str) -> None:
        lines.append((moment, line))

    # Benign morning logins + a couple of typos.
    for i, user in enumerate(["mohamed", "sara", "omar", "layla"]):
        moment = BASE + timedelta(minutes=5 * i + rng.randint(0, 3))
        add(moment, sshd(moment, "Accepted", user, "198.51.100.7", 51000 + i))
    add(BASE + timedelta(minutes=22), sshd(BASE + timedelta(minutes=22), "Failed", "sara", "198.51.100.7", 51020))
    add(BASE + timedelta(minutes=23), sshd(BASE + timedelta(minutes=23), "Accepted", "sara", "198.51.100.7", 51021))

    # Slow trickle below the brute-force threshold (4 failures over 3 hours).
    for i in range(4):
        moment = BASE + timedelta(hours=1 + i, minutes=7)
        add(moment, sshd(moment, "Failed", "backup", "192.0.2.44", 51100 + i))

    # Planted SSH brute force: 8 failures for admin in 6 minutes.
    start = BASE + timedelta(hours=2, minutes=14)
    for i in range(8):
        moment = start + timedelta(seconds=45 * i)
        add(moment, sshd(moment, "Failed", "admin", "203.0.113.9", 51200 + i))

    # Planted possible-spraying pattern: 6 accounts, one source, 4 minutes.
    start = BASE + timedelta(hours=3, minutes=2)
    for i, user in enumerate(["ahmed", "nour", "karim", "huda", "tarek", "mona"]):
        moment = start + timedelta(seconds=40 * i)
        add(moment, windows(moment, 4625, user, "203.0.113.66", " LogonType=3"))

    # Planted rapid source-prefix change: mohamed, new two-octet prefix.
    moment = BASE + timedelta(hours=4, minutes=30)
    add(moment, sshd(moment, "Accepted", "mohamed", "198.51.100.7", 51300))
    moment = BASE + timedelta(hours=4, minutes=55)
    add(moment, sshd(moment, "Accepted", "mohamed", "203.0.113.200", 51301))

    # Privilege events.
    moment = BASE + timedelta(hours=5, minutes=10)
    add(moment, f"{ts(moment)} srv-01 sudo: mohamed : TTY=pts/0 ; "
                "PWD=/home/mohamed ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx")
    moment = BASE + timedelta(hours=5, minutes=40)
    add(moment, windows(moment, 4728, "temp.contractor", "-", " Group=DomainAdmins"))
    moment = BASE + timedelta(hours=6, minutes=5)
    add(moment, windows(moment, 4672, "svc-backup", "-", " LogonType=3"))

    lines.sort(key=lambda item: item[0])
    return [line for _, line in lines]


def main() -> None:
    out = Path(__file__).resolve().parent.parent / "data" / "sample_auth.log"
    out.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(generate()) + "\n"
    out.write_text(content, encoding="utf-8")
    print(f"wrote {out} ({len(content.splitlines())} lines, seed={SEED})")


if __name__ == "__main__":
    main()
