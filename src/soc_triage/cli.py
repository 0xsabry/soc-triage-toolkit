"""Command-line interface: ``python -m soc_triage.cli <logfile> [--out DIR]``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .detectors import run_all_detectors
from .parser import parse_lines
from .report import build_report, render_json, render_markdown


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="soc-triage",
        description="Parse auth logs, run SOC detections, emit an incident report.",
    )
    parser.add_argument("logfile", help="Path to a log file (sshd/sudo/Windows export)")
    parser.add_argument(
        "--out", default=".",
        help="Directory for incident-report.md / incident-report.json (default: .)",
    )
    args = parser.parse_args(argv)

    lines = Path(args.logfile).read_text(encoding="utf-8").splitlines()
    events, unparsed = parse_lines(lines)
    findings = run_all_detectors(events)
    report = build_report(events, findings, unparsed)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "incident-report.md").write_text(render_markdown(report), encoding="utf-8")
    (out_dir / "incident-report.json").write_text(render_json(report), encoding="utf-8")

    print(f"events parsed: {len(events)} (unparsed lines: {unparsed})")
    print(f"findings: {len(findings)} {report['findings_by_severity']}")
    for finding in findings:
        print(f"  [{finding.rule_id}] {finding.severity.upper():6} "
              f"{finding.title} — {finding.summary}")
    print(f"report written: {out_dir / 'incident-report.md'}")
    print(f"report written: {out_dir / 'incident-report.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
