# SOC Triage Toolkit

A defensive blue-team CLI that parses authentication logs, detects common
attack patterns, and produces a structured incident report (Markdown + JSON)
with MITRE ATT&CK mapping (where asserted) and an IOC list. The toolkit
itself is Python 3 standard library only — no dependencies, no network
calls. (Optional exception: `tools/generate_sample_pcap.py` uses Scapy,
only to regenerate the sample pcap; it is not needed to run the toolkit,
its tests, or to use the shipped pcap.)

Event timestamps accept ISO-8601 values with `Z` or an explicit numeric
UTC offset and are normalized to UTC. Naive local timestamps are rejected
because daylight-saving transitions can make them ambiguous.

**Author:** Mohamed Sabry Hamdan — SOC Analyst L1 candidate, Egypt.

## Evidence

Screenshots and video recorded from a real terminal running the real
tools, 15 Dec 2026. Full literal outputs and install commands:
[EVIDENCE.md](EVIDENCE.md). Video: [demo.mp4](docs/evidence/demo.mp4).

The toolkit CLI on the sample auth log (29 events, 6 findings) and the
incident report it writes:

![Toolkit CLI and incident report](docs/evidence/toolkit-real.png)

Real TShark 4.2.2 reading the synthetic possible SSH-port SYN-burst
pcap in `samples/` (12 SYNs to port 22 in 11 seconds, RFC 5737 IPs).
This pcap/Suricata check is a separate network experiment from the
auth-log experiment above: SYN packets alone show no SSH authentication
attempts or passwords, so they cannot by themselves show SSH brute
force. Packet timestamps in the pcap are fixed at
2025-12-15T12:00:00Z (epoch 1765800000 in the generator) for
reproducibility; the verification was executed on 2026-12-15, so
tool output showing 2025-12-15 is packet time, not execution time:

![Real TShark pcap analysis](docs/evidence/tshark-real.png)

Real Suricata 7.0.3 running the possible SSH-port SYN-burst rule in
`samples/suricata-ssh-port-syn-burst.rules` over the same pcap — alert
in `fast.log` and `eve.json` (screenshot predates the 16 Dec 2026 rule
rename; the alert text now reads "Possible SSH-port SYN burst"):

![Real Suricata alert](docs/evidence/suricata-real.png)

![Recorded terminal demo](docs/evidence/demo.gif)

Unit tests (25 passing; screenshot shows the earlier 21-test suite):

![Unit tests](docs/evidence/tests-real.png)

## Problem

First-pass SOC triage is repetitive: read hundreds of auth log lines, spot
the brute-force burst, separate it from a possible password-spraying
pattern, check whether a
success followed, and write it up with evidence. This toolkit automates that
first pass with explicit, inspectable thresholds — every finding shows the
raw log lines behind it, so an analyst can verify or dismiss it in seconds.

## Architecture

```
log file ──► parser.py ──► detectors.py ──► report.py ──► incident-report.md
 (sshd /      normalized     6 threshold      findings +     incident-report.json
  sudo /      LogEvents      rules            IOCs + MITRE
  Windows)
```

- `src/soc_triage/parser.py` — Linux `sshd`/`sudo` lines and a simplified
  normalized Windows `Account=` key=value export (EventIDs 4624, 4625,
  4672, 4728). That Windows shape is invented for this toolkit: it is not
  native EVTX and not a format Windows produces by itself — real EVTX
  ingestion needs an adapter mapping native fields onto these keys. The
  single `Account=` field collapses roles native events keep separate
  (for 4728: Subject/Member/Target); if an export carries
  `Subject=`/`Member=`/`Target=`/`Group=` keys the parser preserves them
  as separate fields, otherwise actor/member roles cannot be confirmed
  from `Account=` alone.
- `src/soc_triage/detectors.py` — pure-function detectors, thresholds as
  named constants.
- `src/soc_triage/report.py` — Markdown + JSON incident report.
- `tools/generate_sample_logs.py` — seeded generator for the synthetic
  sample dataset (RFC 5737 documentation IPs, invented accounts).
- `data/sample_auth.log` — generated sample: 29 lines with one planted
  instance of each pattern plus benign noise below threshold.

## Detections

| Rule | Detection | Threshold | MITRE ATT&CK |
|---|---|---|---|
| ST-001 | Password brute force | ≥5 failures, same user+IP, 10 min | T1110.001 |
| ST-002 | Possible password-spraying pattern (multi-account failures) | ≥5 distinct users failed from one IP, 10 min | T1110.003 |
| ST-003 | Rapid login source-prefix change | success from a different two-octet source prefix ≤60 min after previous | T1078 |
| ST-004 | Sudo command execution (informational audit event) | any sudo command | — none assigned |
| ST-005 | Account added to security-enabled global group (EventID 4728) | Windows 4728 | T1098.007 |
| ST-006 | Special privileges assigned at logon (EventID 4672, informational) | Windows 4672 | — none assigned |

Qualifications: ST-002 is a possible pattern only — password reuse cannot
be verified from auth logs, which do not record passwords tried. ST-003
compares two-octet IPv4 source prefixes, which is not a network
boundary, subnet, ASN or location. ST-004 (sudo) and ST-006 (4672) are
informational audit events with no automatic MITRE mapping: routine
administration, SYSTEM and service-account logons produce both. ST-005
covers EventID 4728 (security-enabled global groups) only — local
Administrators additions (4732) and universal groups (4756) are not
covered, and no privileged-group filtering is applied, so addition to
any security-enabled global group fires. Evidence excerpts in findings
are capped at 5 lines.

Only valid IPv4 source addresses are used for source-prefix correlation.
Malformed, non-IPv4, and placeholder values remain in the raw event but are
not treated as source IPs.

### Severities

Severities (`info`/`low`/`medium`/`high`) are manually configured triage
priorities assigned per rule in `detectors.py`. They are not computed
risk scores: no asset criticality, exposure, confidence or impact model
feeds them. The report output carries the same note.

## How to run

```bash
python3 tools/generate_sample_logs.py          # regenerate the sample dataset
PYTHONPATH=src python3 -m soc_triage.cli data/sample_auth.log --out out/
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Sample output (actual run, see EVIDENCE.md)

```text
events parsed: 29 (unparsed lines: 0)
findings: 6 {'high': 3, 'medium': 1, 'info': 2}
  [ST-001] HIGH   Password brute force — 8 failed logins for 'admin' from 203.0.113.9 within 10 minutes.
  [ST-002] HIGH   Possible password-spraying pattern (multi-account failures) — 203.0.113.66 failed logins against 6 distinct accounts (ahmed, huda, karim, mona, nour, tarek) within 10 minutes. Possible spraying pattern only: password reuse cannot be verified from auth logs, which do not record the passwords tried.
  [ST-003] MEDIUM Rapid login source-prefix change — 'mohamed' logged in from 198.51.100.7 and then 203.0.113.200 25 minutes later (different two-octet source prefixes -- a coarse comparison, not a network boundary; verify against VPN/travel).
  [ST-004] INFO   Sudo command execution (informational audit event) — 'mohamed' ran a command via sudo on srv-01: COMMAND=/usr/bin/systemctl restart nginx. Informational audit event: sudo use is routine administration and is not, by itself, evidence of privilege-escalation abuse, so no MITRE ATT&CK technique is assigned automatically.
  [ST-005] HIGH   Account added to security-enabled global group (EventID 4728) — EventID 4728 on WIN-DC01: account 'temp.contractor' was added to group 'DomainAdmins' (EventID=4728 Group=DomainAdmins). Coverage: 4728 covers security-enabled global groups only; local Administrators additions (EventID 4732) and universal-group additions (EventID 4756) are not covered. No privileged-group filtering is applied, so addition to any security-enabled global group fires, privileged or not. Modelling limitation: native 4728 separates Subject/Member/Target, but the simplified Account= export collapses them; unless Subject=/Member=/Target= keys are present, actor and member roles cannot be confirmed from Account= alone.
  [ST-006] INFO   Special privileges assigned at logon (EventID 4672, informational) — 'svc-backup' was assigned special privileges at logon on WIN-DC01 (EventID 4672). Informational: this is expected for legitimate administrator, SYSTEM and service-account logons and is not, by itself, evidence of compromise, so no MITRE ATT&CK technique is assigned automatically.
```

25 unit tests pass; the benign below-threshold trickle in the sample
(4 failures over 3 hours) correctly produces no finding.

## Honest limits

- Lab/portfolio project, tested on synthetic data only. Not validated
  against production log volumes or a live SIEM.
- ST-003 has no GeoIP database behind it: it flags two-octet
  source-prefix changes (not a network boundary), it cannot prove
  impossible travel. VPN egress changes will false-positive.
- The Windows input is a simplified normalized `Account=` key=value
  export, not EVTX/native Windows format; Subject/Member/Target roles
  for 4728 are only available if the export carries those keys.
- Thresholds are fixed constants, not tuned per environment; a busy
  bastion host would need different values.
- Parser covers the three documented line shapes only; real syslog/EVTX
  ingestion would need format adapters.

## License

MIT — see [LICENSE](LICENSE).
