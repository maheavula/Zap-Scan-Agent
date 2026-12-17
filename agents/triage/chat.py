"""Interactive Python front-end for triage & report regeneration."""

from __future__ import annotations

import json
import sys
from pathlib import Path

try:
    from . import report_generator, triage, ui
except ImportError:
    import report_generator
    import triage
    import ui


def run_interactive() -> int:
    ui.banner()
    ui.spin("ZAP Triage & Report Assistant")
    report_path = input("Path to ZAP XML/JSON report: ").strip()
    if not report_path or not Path(report_path).exists():
        ui.fail(f"Report file not found: {report_path}")
        return 1

    target_url = input("Target URL label for report header: ").strip() or "N/A"
    scan_mode = (input("Scan mode [quick/deep]: ").strip() or "quick").lower()
    use_ai = (input("Enable AI triage? [y/N]: ").strip().lower() == "y")
    out_dir = input("Output directory [./triage-out]: ").strip() or "./triage-out"

    confirm = input(f'Type "CONFIRM" to analyze {report_path}: ').strip()
    if confirm != "CONFIRM":
        ui.warn("Cancelled by user.")
        return 1

    findings = triage.load_report(report_path)
    ui.ok(f"Loaded {len(findings)} raw findings.")
    triaged = triage.triage_findings(findings, ai_enabled=use_ai)
    paths = report_generator.write_reports(
        {
            "scanMetadata": {"targetUrl": target_url, "scanMode": scan_mode, "runId": "manual-triage"},
            "findings": triaged,
        },
        out_dir,
    )
    ui.ok(f"Reports written: {json.dumps(paths)}")
    return 0


if __name__ == "__main__":
    sys.exit(run_interactive())
