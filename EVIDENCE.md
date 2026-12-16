# Evidence — soc-triage-toolkit

Literal command outputs from the revision re-run on 16 Dec 2026 (Python
3.12.3; toolkit standard-library only — optional Scapy is used only by
`tools/generate_sample_pcap.py` to regenerate the sample pcap).
Synthetic sample data only; no live or production validation is claimed.
Screenshots/video in `docs/evidence/` were recorded 15 Dec 2026 and
predate this revision's wording/severity changes.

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
test_windows_subject_member_target_fields (test_triage.ParserTests.test_windows_subject_member_target_fields) ... ok
test_evidence_capped_at_five_lines (test_triage.QualifiedFindingTests.test_evidence_capped_at_five_lines) ... ok
test_sample_severity_counts (test_triage.QualifiedFindingTests.test_sample_severity_counts) ... ok
test_st002_possible_spraying_wording (test_triage.QualifiedFindingTests.test_st002_possible_spraying_wording) ... ok
test_st003_source_prefix_not_network_boundary (test_triage.QualifiedFindingTests.test_st003_source_prefix_not_network_boundary) ... ok
test_st004_sudo_informational_no_mitre (test_triage.QualifiedFindingTests.test_st004_sudo_informational_no_mitre) ... ok
test_st005_t1098_007_and_coverage_limits (test_triage.QualifiedFindingTests.test_st005_t1098_007_and_coverage_limits) ... ok
test_st006_4672_informational_no_t1078_002 (test_triage.QualifiedFindingTests.test_st006_4672_informational_no_t1078_002) ... ok
test_report_shape_and_markdown (test_triage.ReportTests.test_report_shape_and_markdown) ... ok

----------------------------------------------------------------------
Ran 21 tests in 0.009s

OK
```

## Demo run

Command: `PYTHONPATH=src python3 -m soc_triage.cli data/sample_auth.log --out /tmp/p1-out`

```text
events parsed: 29 (unparsed lines: 0)
findings: 6 {'high': 3, 'medium': 1, 'info': 2}
  [ST-001] HIGH   Password brute force — 8 failed logins for 'admin' from 203.0.113.9 within 10 minutes.
  [ST-002] HIGH   Possible password-spraying pattern (multi-account failures) — 203.0.113.66 failed logins against 6 distinct accounts (ahmed, huda, karim, mona, nour, tarek) within 10 minutes. Possible spraying pattern only: password reuse cannot be verified from auth logs, which do not record the passwords tried.
  [ST-003] MEDIUM Rapid login source-prefix change — 'mohamed' logged in from 198.51.100.7 and then 203.0.113.200 25 minutes later (different two-octet source prefixes -- a coarse comparison, not a network boundary; verify against VPN/travel).
  [ST-004] INFO   Sudo command execution (informational audit event) — 'mohamed' ran a command via sudo on srv-01: COMMAND=/usr/bin/systemctl restart nginx. Informational audit event: sudo use is routine administration and is not, by itself, evidence of privilege-escalation abuse, so no MITRE ATT&CK technique is assigned automatically.
  [ST-005] HIGH   Account added to security-enabled global group (EventID 4728) — EventID 4728 on WIN-DC01: account 'temp.contractor' was added to group 'DomainAdmins' (EventID=4728 Group=DomainAdmins). Coverage: 4728 covers security-enabled global groups only; local Administrators additions (EventID 4732) and universal-group additions (EventID 4756) are not covered. No privileged-group filtering is applied, so addition to any security-enabled global group fires, privileged or not. Modelling limitation: native 4728 separates Subject/Member/Target, but the simplified Account= export collapses them; unless Subject=/Member=/Target= keys are present, actor and member roles cannot be confirmed from Account= alone.
  [ST-006] INFO   Special privileges assigned at logon (EventID 4672, informational) — 'svc-backup' was assigned special privileges at logon on WIN-DC01 (EventID 4672). Informational: this is expected for legitimate administrator, SYSTEM and service-account logons and is not, by itself, evidence of compromise, so no MITRE ATT&CK technique is assigned automatically.
report written: /tmp/p1-out/incident-report.md
report written: /tmp/p1-out/incident-report.json
```

Demo numbers after the revision: 29 events parsed, 6 findings
(3 high / 1 medium / 2 info; ST-004 sudo and ST-006 EventID 4672 are now
informational with no automatic MITRE mapping).

## Generated incident report (Markdown, first 30 lines)

Command: `head -n 30 /tmp/p1-out/incident-report.md`

```text
# SOC Triage Incident Report

- Events parsed: **29** (unparsed lines: 0)
- Time range: 2026-12-01T08:02:00+00:00 → 2026-12-01T14:05:00+00:00
- Findings: **6** ({'high': 3, 'medium': 1, 'info': 2})
- MITRE ATT&CK techniques: T1078, T1098.007, T1110.001, T1110.003
- Severity note: Severities are manually configured triage priorities assigned per rule, not computed risk scores.

## Indicators of Compromise

- Source IPs: 198.51.100.7, 203.0.113.200, 203.0.113.66, 203.0.113.9
- Accounts: admin, ahmed, huda, karim, mohamed, mona, nour, svc-backup, tarek, temp.contractor
- Hosts: WIN-DC01, srv-01

## Findings

### [ST-001] Password brute force — HIGH

- MITRE ATT&CK: T1110.001 (Brute Force: Password Guessing)
- Window: 2026-12-01T10:14:00+00:00 → 2026-12-01T10:19:15+00:00 (8 events)
- Summary: 8 failed logins for 'admin' from 203.0.113.9 within 10 minutes.
- Evidence (first 5 lines max):

```text
2026-12-01T10:14:00Z srv-01 sshd[811]: Failed password for admin from 203.0.113.9 port 51200 ssh2
2026-12-01T10:14:45Z srv-01 sshd[811]: Failed password for admin from 203.0.113.9 port 51201 ssh2
2026-12-01T10:15:30Z srv-01 sshd[811]: Failed password for admin from 203.0.113.9 port 51202 ssh2
2026-12-01T10:16:15Z srv-01 sshd[811]: Failed password for admin from 203.0.113.9 port 51203 ssh2
2026-12-01T10:17:00Z srv-01 sshd[811]: Failed password for admin from 203.0.113.9 port 51204 ssh2
```
```

## Real-tool verification (15 Dec 2026, historical)

Screenshots/video in `docs/evidence/` are recordings of a real terminal
(xterm on Xvfb, scrot/ffmpeg x11grab), not rendered images. Tools:
TShark 4.2.2 and Suricata 7.0.3, installed with
`apt-get install tshark suricata`; pcap generated with scapy 2.8.0
(`tools/generate_sample_pcap.py`, synthetic RFC 5737 traffic:
12 TCP SYNs 203.0.113.9 -> 198.51.100.7:22 in 11 s + 3 benign SYNs).
This pcap/Suricata check is a separate network experiment from the
auth-log experiment above: SYN packets show no SSH authentication
attempts or passwords, so the rule is a possible SSH-port SYN burst,
not proof of SSH brute force. The pcap and rule were renamed in the
16 Dec 2026 revision to `samples/ssh-port-syn-burst-synthetic.pcap` and
`samples/suricata-ssh-port-syn-burst.rules` (alert text now "SOC-LAB
Possible SSH-port SYN burst from documentation IP", rev 2); the
transcript below is the original 15 Dec run with the previous names and
alert text, and Suricata/TShark were not re-run for the rename.

Packet timestamps are fixed in the generator at epoch 1765800000
(2025-12-15T12:00:00Z) for reproducibility. The verification was
executed on 2026-12-15; the `12/15/2025` date in Suricata's fast.log
below is packet time, not execution time.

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
