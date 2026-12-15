# SOC Triage Toolkit

A defensive blue-team CLI that parses authentication logs, detects common
attack patterns, and produces a structured incident report (Markdown + JSON)
with MITRE ATT&CK mapping and an IOC list. Python 3 standard library only —
no dependencies, no network calls.

**Author:** Mohamed Sabry Hamdan — SOC Analyst L1 candidate, Egypt.

## Evidence

Screenshots and video recorded from a real terminal running the real
tools, 15 Dec 2026. Full literal outputs and install commands:
[EVIDENCE.md](EVIDENCE.md). Video: [demo.mp4](docs/evidence/demo.mp4).

The toolkit CLI on the sample auth log (29 events, 6 findings) and the
incident report it writes:

![Toolkit CLI and incident report](docs/evidence/toolkit-real.png)

Real TShark 4.2.2 reading the synthetic SSH brute-force pcap in
`samples/` (12 SYNs to port 22 in 11 seconds, RFC 5737 IPs):

![Real TShark pcap analysis](docs/evidence/tshark-real.png)

Real Suricata 7.0.3 running the rule in
`samples/suricata-ssh-bruteforce.rules` over the same pcap — alert in
`fast.log` and `eve.json`:

![Real Suricata alert](docs/evidence/suricata-real.png)

![Recorded terminal demo](docs/evidence/demo.gif)

Unit tests (13 passing):

![Unit tests](docs/evidence/tests-real.png)

## Problem

First-pass SOC triage is repetitive: read hundreds of auth log lines, spot
the brute-force burst, separate it from password spraying, check whether a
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

- `src/soc_triage/parser.py` — Linux `sshd`/`sudo` lines and Windows Security
  key=value exports (EventIDs 4624, 4625, 4672, 4728).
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
| ST-002 | Password spraying | ≥5 distinct users failed from one IP, 10 min | T1110.003 |
| ST-003 | Rapid login source change | success from a different network ≤60 min after previous | T1078 |
| ST-004 | Sudo command execution | any sudo command | T1548.003 |
| ST-005 | Privileged group addition | Windows 4728 | T1098 |
| ST-006 | Special privileges at logon | Windows 4672 | T1078.002 |

## How to run

```bash
python3 tools/generate_sample_logs.py          # regenerate the sample dataset
PYTHONPATH=src python3 -m soc_triage.cli data/sample_auth.log --out out/
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Sample output (actual run, see EVIDENCE.md)

```text
events parsed: 29 (unparsed lines: 0)
findings: 6 {'high': 3, 'medium': 2, 'low': 1}
  [ST-001] HIGH   Password brute force — 8 failed logins for 'admin' from 203.0.113.9 within 10 minutes.
  [ST-002] HIGH   Password spraying — 203.0.113.66 failed logins against 6 distinct accounts (ahmed, huda, karim, mona, nour, tarek) within 10 minutes.
  [ST-003] MEDIUM Rapid login source change — 'mohamed' logged in from 198.51.100.7 and then 203.0.113.200 25 minutes later (different networks; verify against VPN/travel).
```

13 unit tests pass; the benign below-threshold trickle in the sample
(4 failures over 3 hours) correctly produces no finding.

## Honest limits

- Lab/portfolio project, tested on synthetic data only. Not validated
  against production log volumes or a live SIEM.
- ST-003 has no GeoIP database behind it: it flags network changes, it
  cannot prove impossible travel. VPN egress changes will false-positive.
- Thresholds are fixed constants, not tuned per environment; a busy
  bastion host would need different values.
- Parser covers the three documented line shapes only; real syslog/EVTX
  ingestion would need format adapters.

## License

MIT — see [LICENSE](LICENSE).
## Usage example: Windows Security exports

Export the relevant Security events as one `key=value` line per event (the
shape used by `samples/windows_security_sample.log`). The parser recognises
EventIDs 4624 (successful logon), 4625 (failed logon), 4672 (special
privileges assigned) and 4728 (member added to a security-enabled global
group); other lines are counted as unparsed rather than silently dropped.

```bash
PYTHONPATH=src python3 -m soc_triage.cli path/to/windows_export.log --out out/
```

Then read `out/incident_report.md` for the analyst narrative (severity,
MITRE ATT&CK mapping, evidence lines and next steps) or
`out/incident_report.json` to feed the findings into another tool. Check the
"events parsed / unparsed lines" summary first: a high unparsed count usually
means the export format does not match the documented line shape yet.
