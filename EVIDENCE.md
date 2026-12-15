# Evidence — soc-triage-toolkit

Literal command outputs from the local verification run on 15 Dec 2026 (Python 3.12.3, stdlib only). Synthetic sample data only; no live or production validation is claimed.

## Sample dataset generation

Command: `python3 tools/generate_sample_logs.py`

```text
wrote /home/hatch/workspace/soc-projects-2026-12-15/soc-triage-toolkit/data/sample_auth.log (29 lines, seed=20261215)
```

## Unit tests

Command: `PYTHONPATH=src python3 -m unittest discover -s tests -v`

```text
test_benign_trickle_does_not_fire (test_triage.DetectorTests.test_benign_trickle_does_not_fire) ... ok
test_brute_force_fires_once (test_triage.DetectorTests.test_brute_force_fires_once) ... ok
test_privilege_escalation_three_findings (test_triage.DetectorTests.test_privilege_escalation_three_findings) ... ok
test_rapid_source_change_fires_once (test_triage.DetectorTests.test_rapid_source_change_fires_once) ... ok
test_sample_dataset_fully_parses (test_triage.DetectorTests.test_sample_dataset_fully_parses) ... ok
test_spraying_fires_once_with_six_users (test_triage.DetectorTests.test_spraying_fires_once_with_six_users) ... ok
test_total_findings_on_sample (test_triage.DetectorTests.test_total_findings_on_sample) ... ok
test_sshd_failure (test_triage.ParserTests.test_sshd_failure) ... ok
test_sshd_invalid_user (test_triage.ParserTests.test_sshd_invalid_user) ... ok
test_sudo (test_triage.ParserTests.test_sudo) ... ok
test_unparsed_lines_counted (test_triage.ParserTests.test_unparsed_lines_counted) ... ok
test_windows_events (test_triage.ParserTests.test_windows_events) ... ok
test_report_shape_and_markdown (test_triage.ReportTests.test_report_shape_and_markdown) ... ok

----------------------------------------------------------------------
Ran 13 tests in 0.006s

OK
```

## Demo run

Command: `PYTHONPATH=src python3 -m soc_triage.cli data/sample_auth.log --out /tmp/p1-out`

```text
events parsed: 29 (unparsed lines: 0)
findings: 6 {'high': 3, 'medium': 2, 'low': 1}
  [ST-001] HIGH   Password brute force — 8 failed logins for 'admin' from 203.0.113.9 within 10 minutes.
  [ST-002] HIGH   Password spraying — 203.0.113.66 failed logins against 6 distinct accounts (ahmed, huda, karim, mona, nour, tarek) within 10 minutes.
  [ST-003] MEDIUM Rapid login source change — 'mohamed' logged in from 198.51.100.7 and then 203.0.113.200 25 minutes later (different networks; verify against VPN/travel).
  [ST-004] MEDIUM Sudo command execution — 'mohamed' ran a command via sudo on srv-01: COMMAND=/usr/bin/systemctl restart nginx
  [ST-005] HIGH   Account added to privileged group — 'temp.contractor' was added to a security group on WIN-DC01 (EventID=4728 Group=DomainAdmins).
  [ST-006] LOW    Special privileges assigned at logon — 'svc-backup' received special privileges at logon on WIN-DC01.
report written: /tmp/p1-out/incident-report.md
report written: /tmp/p1-out/incident-report.json
```

## Generated incident report (Markdown, first 30 lines)

Command: `head -n 30 /tmp/p1-out/incident-report.md`

```text
# SOC Triage Incident Report

- Events parsed: **29** (unparsed lines: 0)
- Time range: 2026-12-01T08:02:00+00:00 → 2026-12-01T14:05:00+00:00
- Findings: **6** ({'high': 3, 'medium': 2, 'low': 1})
- MITRE ATT&CK techniques: T1078, T1078.002, T1098, T1110.001, T1110.003, T1548.003

## Indicators of Compromise

- Source IPs: 198.51.100.7, 203.0.113.200, 203.0.113.66, 203.0.113.9
- Accounts: admin, ahmed, huda, karim, mohamed, mona, nour, svc-backup, tarek, temp.contractor
- Hosts: WIN-DC01, srv-01

## Findings

### [ST-001] Password brute force — HIGH

- MITRE ATT&CK: T1110.001 (Brute Force: Password Guessing)
- Window: 2026-12-01T10:14:00+00:00 → 2026-12-01T10:19:15+00:00 (8 events)
- Summary: 8 failed logins for 'admin' from 203.0.113.9 within 10 minutes.
- Evidence (first lines):

```text
2026-12-01T10:14:00Z srv-01 sshd[811]: Failed password for admin from 203.0.113.9 port 51200 ssh2
2026-12-01T10:14:45Z srv-01 sshd[811]: Failed password for admin from 203.0.113.9 port 51201 ssh2
2026-12-01T10:15:30Z srv-01 sshd[811]: Failed password for admin from 203.0.113.9 port 51202 ssh2
2026-12-01T10:16:15Z srv-01 sshd[811]: Failed password for admin from 203.0.113.9 port 51203 ssh2
2026-12-01T10:17:00Z srv-01 sshd[811]: Failed password for admin from 203.0.113.9 port 51204 ssh2
```

```
