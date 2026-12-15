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

## Real-tool verification (15 Dec 2026)

Screenshots/video in `docs/evidence/` are recordings of a real terminal
(xterm on Xvfb, scrot/ffmpeg x11grab), not rendered images. Tools:
TShark 4.2.2 and Suricata 7.0.3, installed with
`apt-get install tshark suricata`; pcap generated with scapy 2.8.0
(`tools/generate_sample_pcap.py`, synthetic RFC 5737 traffic:
12 TCP SYNs 203.0.113.9 -> 198.51.100.7:22 in 11 s + 3 benign SYNs).

```bash
$ tshark -r samples/ssh-bruteforce-synthetic.pcap -Y 'tcp.dstport==22' | head -13
    1   0.000000 203.0.113.9 -> 198.51.100.7 TCP 54 40000 -> 22 [SYN] Seq=0 Win=8192 Len=0
    ...
   12  11.000000 203.0.113.9 -> 198.51.100.7 TCP 54 40011 -> 22 [SYN] Seq=0 Win=8192 Len=0

$ suricata -V
This is Suricata version 7.0.3 RELEASE
$ mkdir -p /tmp/suri-out
$ suricata -r samples/ssh-bruteforce-synthetic.pcap -S samples/suricata-ssh-bruteforce.rules -l /tmp/suri-out -k none
i: pcap: read 1 file, 15 packets, 810 bytes
$ cat /tmp/suri-out/fast.log
12/15/2025-12:00:06.000000  [**] [1:1000001:1] SOC-LAB Possible SSH brute force - SYN burst from documentation IP [**] [Classification: (null)] [Priority: 3] {TCP} 203.0.113.9:40006 -> 198.51.100.7:22
$ jq -c 'select(.event_type=="alert") | {src_ip,dest_ip,dest_port,alert:.alert.signature}' /tmp/suri-out/eve.json
{"src_ip":"203.0.113.9","dest_ip":"198.51.100.7","dest_port":22,"alert":"SOC-LAB Possible SSH brute force - SYN burst from documentation IP"}
```
Toolkit numbers unchanged: 29 events parsed, 6 findings
(3 high / 2 medium / 1 low), 13 unit tests pass.
