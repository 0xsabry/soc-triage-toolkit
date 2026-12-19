"""Unit tests for parser, detectors and report (stdlib unittest)."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

from generate_sample_logs import generate  # noqa: E402
from soc_triage.detectors import (  # noqa: E402
    detect_brute_force,
    detect_password_spraying,
    detect_privilege_escalation,
    detect_rapid_source_change,
    run_all_detectors,
)
from soc_triage.models import EventType  # noqa: E402
from soc_triage.parser import parse_line, parse_lines  # noqa: E402
from soc_triage.report import build_report, render_markdown  # noqa: E402


class ParserTests(unittest.TestCase):
    def test_sshd_failure(self):
        event = parse_line(
            "2026-12-01T02:14:03Z srv-01 sshd[811]: Failed password for admin "
            "from 203.0.113.9 port 51234 ssh2")
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, EventType.LOGIN_FAILED)
        self.assertEqual(event.user, "admin")
        self.assertEqual(event.source_ip, "203.0.113.9")

    def test_sshd_invalid_user(self):
        event = parse_line(
            "2026-12-01T02:14:03Z srv-01 sshd[811]: Failed password for "
            "invalid user oracle from 203.0.113.9 port 51234 ssh2")
        self.assertEqual(event.user, "oracle")

    def test_explicit_offsets_normalize_dst_fold_instants_to_utc(self):
        lines = [
            "2026-10-25T02:30:00+01:00 srv-01 sshd[812]: Failed password "
            "for admin from 203.0.113.9 port 51235 ssh2",
            "2026-10-25T02:30:00+02:00 srv-01 sshd[811]: Failed password "
            "for admin from 203.0.113.9 port 51234 ssh2",
        ]
        events, unparsed = parse_lines(lines)
        self.assertEqual(unparsed, 0)
        self.assertEqual(
            [event.timestamp.isoformat() for event in events],
            ["2026-10-25T00:30:00+00:00", "2026-10-25T01:30:00+00:00"],
        )

    def test_naive_or_overprecision_timestamp_is_rejected(self):
        for timestamp in ("2026-12-01T02:14:03", "2026-12-01T02:14:03.1234567Z"):
            line = (
                f"{timestamp} srv-01 sshd[811]: Failed password for admin "
                "from 203.0.113.9 port 51234 ssh2"
            )
            self.assertIsNone(parse_line(line))

    def test_invalid_source_ip_is_not_used_for_source_correlation(self):
        lines = [
            "2026-12-01T04:00:00Z WIN-DC01 Security EventID=4624 "
            "Account=admin SourceIP=999.1.1.1",
            "2026-12-01T04:01:00Z WIN-DC01 Security EventID=4624 "
            "Account=admin SourceIP=999.2.1.1",
            "2026-12-01T04:02:00Z WIN-DC01 Security EventID=4624 "
            "Account=admin SourceIP=2001:db8::1",
        ]
        events = [parse_line(line) for line in lines]
        self.assertTrue(all(event is not None for event in events))
        self.assertTrue(all(event.source_ip is None for event in events))
        self.assertTrue(all(event.raw == line
                            for event, line in zip(events, lines)))
        self.assertEqual(detect_rapid_source_change(events), [])

    def test_sshd_invalid_octets_preserve_event_without_source_ip(self):
        event = parse_line(
            "2026-12-01T02:14:03Z srv-01 sshd[811]: Failed password for admin "
            "from 999.1.1.1 port 51234 ssh2")
        self.assertIsNotNone(event)
        self.assertIsNone(event.source_ip)
        self.assertEqual(event.user, "admin")

    def test_sudo(self):
        event = parse_line(
            "2026-12-01T03:01:00Z srv-01 sudo: mohamed : TTY=pts/0 ; "
            "PWD=/home/mohamed ; USER=root ; COMMAND=/bin/bash")
        self.assertEqual(event.event_type, EventType.SUDO_COMMAND)
        self.assertIn("/bin/bash", event.detail)

    def test_windows_subject_member_target_fields(self):
        event = parse_line(
            "2026-12-01T04:00:00Z WIN-DC01 Security EventID=4728 "
            "Account=temp.contractor SourceIP=- Subject=admin1 "
            "Member=temp.contractor Target=DomainAdmins Group=DomainAdmins")
        self.assertEqual(event.subject, "admin1")
        self.assertEqual(event.member, "temp.contractor")
        self.assertEqual(event.target, "DomainAdmins")
        self.assertEqual(event.group, "DomainAdmins")
        plain = parse_line(
            "2026-12-01T04:00:00Z WIN-DC01 Security EventID=4728 "
            "Account=temp.contractor SourceIP=- Group=DomainAdmins")
        self.assertIsNone(plain.subject)
        self.assertIsNone(plain.member)

    def test_windows_events(self):
        for eid, expected in [(4624, EventType.LOGIN_SUCCESS),
                              (4625, EventType.LOGIN_FAILED),
                              (4672, EventType.SPECIAL_PRIVILEGES),
                              (4728, EventType.GROUP_MEMBER_ADDED)]:
            event = parse_line(
                f"2026-12-01T04:00:00Z WIN-DC01 Security EventID={eid} "
                "Account=admin SourceIP=203.0.113.9 LogonType=3")
            self.assertEqual(event.event_type, expected)

    def test_unparsed_lines_counted(self):
        events, unparsed = parse_lines([
            "garbage line",
            "",
            "2026-99-99T02:14:03Z srv-01 sshd[811]: Failed password for admin "
            "from 203.0.113.9 port 51234 ssh2",
            "2026-12-01T02:14:03Z srv-01 sshd[811]: Failed password for admin "
            "from 203.0.113.9 port 51234 ssh2",
        ])
        self.assertEqual(unparsed, 2)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].user, "admin")


class DetectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events, cls.unparsed = parse_lines(generate())

    def test_sample_dataset_fully_parses(self):
        self.assertEqual(self.unparsed, 0)
        self.assertEqual(len(self.events), len(generate()))

    def test_brute_force_fires_once(self):
        findings = detect_brute_force(self.events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].users, ["admin"])
        self.assertEqual(findings[0].event_count, 8)
        self.assertEqual(findings[0].mitre_technique, "T1110.001")

    def test_spraying_fires_once_with_six_users(self):
        findings = detect_password_spraying(self.events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(len(findings[0].users), 6)

    def test_spraying_uses_diverse_window_not_larger_single_user_burst(self):
        ip = "203.0.113.77"
        lines = [
            f"2026-12-01T00:00:0{i}Z host sshd[1]: Failed password "
            f"for admin from {ip} port {5000 + i} ssh2"
            for i in range(6)
        ]
        lines.extend(
            f"2026-12-01T00:20:0{i}Z host sshd[1]: Failed password "
            f"for user{i} from {ip} port {5100 + i} ssh2"
            for i in range(5)
        )
        events = [parse_line(line) for line in lines]

        findings = detect_password_spraying(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].users, [f"user{i}" for i in range(5)])
        self.assertEqual(findings[0].event_count, 5)
        self.assertEqual(findings[0].first_seen.minute, 20)

    def test_rapid_source_change_fires_once(self):
        findings = detect_rapid_source_change(self.events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].users, ["mohamed"])

    def test_privilege_escalation_three_findings(self):
        findings = detect_privilege_escalation(self.events)
        self.assertEqual([f.rule_id for f in findings],
                         ["ST-004", "ST-005", "ST-006"])

    def test_benign_trickle_does_not_fire(self):
        # 'backup' has 4 failures over 3 hours: below threshold and window.
        findings = detect_brute_force(self.events)
        self.assertNotIn("backup", [u for f in findings for u in f.users])

    def test_total_findings_on_sample(self):
        self.assertEqual(len(run_all_detectors(self.events)), 6)

    def test_brute_force_ignores_out_of_order_events(self):
        timestamps = [0, 20, 21, 1, 2, 3]
        events = [parse_line(
            f"2026-12-01T00:{minute:02}:00Z host sshd[1]: Failed password "
            f"for admin from 203.0.113.8 port {51000 + index} ssh2")
            for index, minute in enumerate(timestamps)]
        self.assertEqual(detect_brute_force(events), [])

    def test_spraying_ignores_out_of_order_events(self):
        timestamps = [0, 20, 21, 1, 2, 3]
        events = [parse_line(
            f"2026-12-01T00:{minute:02}:00Z host sshd[1]: Failed password "
            f"for user{index} from 203.0.113.8 port {51000 + index} ssh2")
            for index, minute in enumerate(timestamps)]
        self.assertEqual(detect_password_spraying(events), [])

    def test_rapid_source_change_ignores_reverse_chronology(self):
        events = [
            parse_line("2026-12-01T02:00:00Z host sshd[1]: Accepted password "
                       "for admin from 198.51.100.8 port 51002 ssh2"),
            parse_line("2026-12-01T00:00:00Z host sshd[1]: Accepted password "
                       "for admin from 203.0.113.8 port 51001 ssh2"),
        ]
        self.assertEqual(detect_rapid_source_change(events), [])


class QualifiedFindingTests(unittest.TestCase):
    """Revision regressions: informational events, qualified wording."""

    @classmethod
    def setUpClass(cls):
        events, _ = parse_lines(generate())
        cls.by_id = {f.rule_id: f for f in run_all_detectors(events)}

    def test_st004_sudo_informational_no_mitre(self):
        finding = self.by_id["ST-004"]
        self.assertEqual(finding.severity, "info")
        self.assertIsNone(finding.mitre_technique)
        self.assertIn("informational audit event", finding.title)
        self.assertNotIn("T1548.003", finding.summary)

    def test_st006_4672_informational_no_t1078_002(self):
        finding = self.by_id["ST-006"]
        self.assertEqual(finding.severity, "info")
        self.assertIsNone(finding.mitre_technique)
        self.assertIn("SYSTEM", finding.summary)
        self.assertIn("service-account", finding.summary)

    def test_st002_possible_spraying_wording(self):
        finding = self.by_id["ST-002"]
        self.assertEqual(
            finding.title,
            "Possible password-spraying pattern (multi-account failures)")
        self.assertIn("password reuse cannot be verified", finding.summary)

    def test_st003_source_prefix_not_network_boundary(self):
        finding = self.by_id["ST-003"]
        self.assertIn("source-prefix", finding.title)
        self.assertIn("not a network boundary", finding.summary)

    def test_st005_t1098_007_and_coverage_limits(self):
        finding = self.by_id["ST-005"]
        self.assertEqual(finding.mitre_technique, "T1098.007")
        for text in ("security-enabled global groups only", "4732", "4756",
                     "No privileged-group filtering",
                     "Subject/Member/Target"):
            self.assertIn(text, finding.summary)

    def test_evidence_capped_at_five_lines(self):
        # ST-001 has 8 events; evidence excerpt must cap at 5 lines.
        self.assertEqual(self.by_id["ST-001"].event_count, 8)
        self.assertEqual(len(self.by_id["ST-001"].evidence), 5)
        for finding in self.by_id.values():
            self.assertLessEqual(len(finding.evidence), 5)

    def test_sample_severity_counts(self):
        events, unparsed = parse_lines(generate())
        report = build_report(events, run_all_detectors(events), unparsed)
        self.assertEqual(report["findings_by_severity"],
                         {"high": 3, "medium": 1, "info": 2})
        self.assertNotIn("T1548.003", report["mitre_techniques"])
        self.assertNotIn("T1078.002", report["mitre_techniques"])
        self.assertIn("not computed risk scores", report["severity_note"])
        self.assertIn("not computed risk scores", render_markdown(report))


class ReportTests(unittest.TestCase):
    def test_report_shape_and_markdown(self):
        events, unparsed = parse_lines(generate())
        report = build_report(events, run_all_detectors(events), unparsed)
        self.assertEqual(len(report["findings"]), 6)
        self.assertIn("203.0.113.9", report["iocs"]["source_ips"])
        self.assertIn("T1110.003", report["mitre_techniques"])
        markdown = render_markdown(report)
        self.assertIn("# SOC Triage Incident Report", markdown)
        self.assertIn("ST-001", markdown)


if __name__ == "__main__":
    unittest.main()
