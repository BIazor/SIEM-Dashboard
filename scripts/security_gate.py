#!/usr/bin/env python3
"""Turn a SARIF report into a security gate decision and a job summary.

The GitHub Actions pipeline runs the scanners, then calls this script so the
pass/fail decision is explicit, reproducible and testable outside CI.

    python3 scripts/security_gate.py --sarif semgrep.sarif --label "Semgrep SAST"
    python3 scripts/security_gate.py --sarif gitleaks.sarif --label "Gitleaks secrets" --fail-on-any
    python3 scripts/security_gate.py --aggregate reports

Gate policy
    * Findings with a high (SARIF ``error``) severity block the pipeline.
    * Medium (``warning``) and low (``note``) findings are reported in the job
      summary and as downloadable SARIF, but do not block a pull request.
    * A missing or unreadable report is a scanner error, never a pass.

Exit codes
    0  gate passed
    1  gate failed because findings exceeded the threshold
    2  scanner/report error (the scan did not produce usable results)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

SEVERITIES = ("high", "medium", "low")
LEVEL_TO_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "low"}
MAX_LISTED_FINDINGS = 20


class ReportError(RuntimeError):
    """The SARIF report is missing or malformed."""


def _rule_level(rules: dict[str, dict], rule_id: str) -> str:
    rule = rules.get(rule_id) or {}
    default = rule.get("defaultConfiguration") or {}
    return str(default.get("level") or "")


def _location(result: dict) -> tuple[str, int | None]:
    locations = result.get("locations") or []
    if not locations:
        return "<unknown>", None
    physical = (locations[0] or {}).get("physicalLocation") or {}
    uri = ((physical.get("artifactLocation") or {}).get("uri") or "<unknown>").removeprefix("file://")
    line = (physical.get("region") or {}).get("startLine")
    return uri, int(line) if isinstance(line, int) else None


def load_findings(path: Path, default_level: str) -> list[dict]:
    """Read SARIF results, dropping anything the report marks as suppressed."""
    if not path.is_file():
        raise ReportError(f"{path} was not produced; the scanner did not complete")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReportError(f"{path} is not valid SARIF: {exc}") from exc

    runs = document.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ReportError(f"{path} has no SARIF runs")

    findings: list[dict] = []
    for run in runs:
        rules = {
            str(rule.get("id")): rule
            for rule in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
            if isinstance(rule, dict)
        }
        for result in run.get("results") or []:
            if result.get("suppressions"):
                continue  # accepted alert (e.g. a documented false positive)
            rule_id = str(result.get("ruleId") or "<unknown rule>")
            level = str(result.get("level") or _rule_level(rules, rule_id) or default_level).lower()
            file_path, line = _location(result)
            findings.append(
                {
                    "rule": rule_id,
                    "severity": LEVEL_TO_SEVERITY.get(level, "medium"),
                    "file": file_path,
                    "line": line,
                    "message": str((result.get("message") or {}).get("text") or "").strip(),
                }
            )
    return findings


def render_markdown(label: str, findings: list[dict], status: str, note: str = "") -> str:
    counts = Counter(finding["severity"] for finding in findings)
    lines = [f"### {label} — {status}", ""]
    if note:
        lines += [note, ""]
    lines += ["| Severity | Findings | Blocks the pipeline |", "| --- | ---: | :---: |"]
    for severity in SEVERITIES:
        blocks = "yes" if severity == "high" else "no"
        lines.append(f"| {severity.capitalize()} | {counts.get(severity, 0)} | {blocks} |")
    lines.append(f"| **Total** | **{len(findings)}** | |")

    if findings:
        ordered = sorted(findings, key=lambda item: (SEVERITIES.index(item["severity"]), item["rule"]))
        lines += ["", f"<details><summary>Findings ({min(len(ordered), MAX_LISTED_FINDINGS)} shown)</summary>", ""]
        lines += ["| Severity | Rule | Location |", "| --- | --- | --- |"]
        for finding in ordered[:MAX_LISTED_FINDINGS]:
            location = finding["file"]
            if finding["line"]:
                location = f"{location}:{finding['line']}"
            rule = finding["rule"].replace("|", "/")
            lines.append(f"| {finding['severity']} | `{rule}` | `{location}` |")
        lines += ["", "</details>", ""]
        if len(ordered) > MAX_LISTED_FINDINGS:
            lines.append(f"_{len(ordered) - MAX_LISTED_FINDINGS} more findings are in the SARIF artifact._")
            lines.append("")
    return "\n".join(lines)


def write_summary(markdown: str) -> None:
    print(markdown)
    github_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if github_summary:
        with open(github_summary, "a", encoding="utf-8") as handle:
            handle.write(markdown + "\n")


def write_report(path: Path | None, label: str, findings: list[dict], status: str) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    counts = Counter(finding["severity"] for finding in findings)
    path.write_text(
        json.dumps(
            {
                "label": label,
                "status": status,
                "counts": {severity: counts.get(severity, 0) for severity in SEVERITIES},
                "total": len(findings),
                "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def evaluate(args: argparse.Namespace) -> int:
    try:
        findings = load_findings(Path(args.sarif), args.default_level)
    except ReportError as exc:
        message = f"Scanner error: {exc}."
        write_summary(f"### {args.label} — SCANNER ERROR\n\n{message}\n")
        write_report(Path(args.summary_out) if args.summary_out else None, args.label, [], "scanner-error")
        print(message, file=sys.stderr)
        return 2

    high = sum(1 for finding in findings if finding["severity"] == "high")
    failed_by_threshold = high > args.fail_on_high
    failed_on_any = args.fail_on_any and bool(findings)
    status = "FAIL" if (failed_by_threshold or failed_on_any) else "PASS"

    reasons = []
    if failed_on_any:
        reasons.append(f"{len(findings)} finding(s) detected; this scanner blocks on any finding")
    elif failed_by_threshold:
        reasons.append(f"{high} high-severity finding(s), threshold is {args.fail_on_high}")
    note = f"Gate failed: {'; '.join(reasons)}." if reasons else "No findings exceed the configured threshold."

    markdown = render_markdown(args.label, findings, status, note)
    write_summary(markdown)
    write_report(Path(args.summary_out) if args.summary_out else None, args.label, findings, status.lower())
    return 1 if status == "FAIL" else 0


def aggregate(directory: Path) -> int:
    summaries = sorted(directory.rglob("*-summary.json")) if directory.exists() else []
    if not summaries:
        write_summary("### Security result reporting\n\nNo scanner summaries were produced. Inspect the scanner jobs.\n")
        print(f"No summaries found under {directory}", file=sys.stderr)
        return 1

    rows = []
    failed = False
    for path in summaries:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            failed = True
            rows.append(f"| `{path.name}` | UNREADABLE | 0 | 0 | 0 |")
            continue
        counts = data.get("counts") or {}
        status = str(data.get("status", "unknown")).upper()
        failed = failed or status != "PASS"
        rows.append(
            f"| {data.get('label', path.stem)} | {status} | {counts.get('high', 0)} | "
            f"{counts.get('medium', 0)} | {counts.get('low', 0)} |"
        )

    markdown = "\n".join(
        [
            "### Security result reporting",
            "",
            "| Scanner | Result | High | Medium | Low |",
            "| --- | :---: | ---: | ---: | ---: |",
            *rows,
            "",
            "Full SARIF reports are attached to this workflow run as artifacts and, on public "
            "repositories, uploaded to the Security tab.",
        ]
    )
    write_summary(markdown)
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Apply security gates to a SARIF report.")
    parser.add_argument("--sarif", help="SARIF report to evaluate")
    parser.add_argument("--label", default="Security scan", help="Human readable scanner name")
    parser.add_argument(
        "--fail-on-high",
        type=int,
        default=0,
        help="Maximum number of high-severity findings allowed before failing (default: 0)",
    )
    parser.add_argument(
        "--fail-on-any",
        action="store_true",
        help="Fail on any finding regardless of severity (used for secret detection)",
    )
    parser.add_argument(
        "--default-level",
        default="warning",
        choices=("error", "warning", "note"),
        help="Severity used when a SARIF result has no level (default: warning)",
    )
    parser.add_argument("--summary-out", help="Write a machine-readable summary JSON here")
    parser.add_argument("--aggregate", help="Combine *-summary.json files from this directory")
    args = parser.parse_args(argv)

    if args.aggregate:
        return aggregate(Path(args.aggregate))
    if not args.sarif:
        parser.error("--sarif is required unless --aggregate is used")
    return evaluate(args)


if __name__ == "__main__":
    raise SystemExit(main())
