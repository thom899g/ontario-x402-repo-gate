#!/usr/bin/env python3
"""Portable x402 repository launch gate for local use and GitHub Actions."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = next(
    (
        candidate
        for candidate in (SCRIPT_DIR, SCRIPT_DIR.parent)
        if (candidate / "github_x402_repo_scanner.py").exists()
    ),
    SCRIPT_DIR.parent,
)
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import github_x402_repo_scanner as scanner  # noqa: E402


CRITICAL_CHECKS = {
    "x402_implementation",
    "payment_challenge_tests",
    "credential_hygiene",
}
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def _threshold(value: str) -> int:
    parsed = int(value)
    if not 0 <= parsed <= 100:
        raise argparse.ArgumentTypeError("threshold must be between 0 and 100")
    return parsed


def _safe_line(value: Any, *, limit: int = 1000) -> str:
    return " ".join(str(value or "").replace("\x00", "").splitlines())[:limit]


def _command_escape(value: Any, *, property_value: bool = False) -> str:
    text = str(value or "").replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if property_value:
        text = text.replace(":", "%3A").replace(",", "%2C")
    return text


def _sarif_level(status: str) -> str:
    return "error" if status == "fail" else "warning"


def build_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Convert non-passing evidence checks into SARIF 2.1.0."""
    checks = list(report.get("checks") or [])
    rules = []
    results = []
    for check in checks:
        check_id = str(check.get("id") or "x402_repository_check")
        name = _safe_line(check.get("name"), limit=160)
        remediation = _safe_line(check.get("remediation"), limit=1000)
        rules.append(
            {
                "id": check_id,
                "name": re_identifier(name or check_id),
                "shortDescription": {"text": name},
                "help": {"text": remediation},
                "defaultConfiguration": {
                    "level": "none" if check.get("status") == "pass" else _sarif_level(str(check.get("status")))
                },
                "properties": {
                    "points": int(check.get("points") or 0),
                    "maxPoints": int(check.get("max_points") or 0),
                },
            }
        )
        if check.get("status") == "pass":
            continue
        result: dict[str, Any] = {
            "ruleId": check_id,
            "level": _sarif_level(str(check.get("status"))),
            "message": {
                "text": f"{_safe_line(check.get('observed'))} Remediation: {remediation}".strip()
            },
            "properties": {
                "status": check.get("status"),
                "points": int(check.get("points") or 0),
                "maxPoints": int(check.get("max_points") or 0),
            },
        }
        paths = list(check.get("evidence_paths") or [])
        if paths:
            result["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": _safe_line(paths[0], limit=400)}
                    }
                }
            ]
        results.append(result)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Ontario x402 Repository Gate",
                        "informationUri": "https://ontarioprotocol.com/tools/github-x402-repo-scanner",
                        "semanticVersion": "1.0.0",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "schema": report.get("schema"),
                    "reportId": report.get("report_id"),
                    "score": int(report.get("score") or 0),
                    "grade": report.get("grade"),
                },
            }
        ],
    }


def re_identifier(value: str) -> str:
    cleaned = []
    for char in value:
        cleaned.append(char if char.isalnum() else "_")
    identifier = "".join(cleaned).strip("_") or "x402_repository_check"
    return identifier[:120]


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _append_github_output(values: dict[str, Any]) -> None:
    destination = str(os.getenv("GITHUB_OUTPUT") or "").strip()
    if not destination:
        return
    with open(destination, "a", encoding="utf-8") as handle:
        for key, value in values.items():
            handle.write(f"{key}={_safe_line(value, limit=2000)}\n")


def _append_step_summary(report: dict[str, Any], *, passed: bool, threshold: int) -> None:
    destination = str(os.getenv("GITHUB_STEP_SUMMARY") or "").strip()
    if not destination:
        return
    rows = [
        "## Ontario x402 repository gate",
        "",
        f"**Gate:** {'PASS' if passed else 'FAIL'}  ",
        f"**Score:** {int(report.get('score') or 0)}/100 (threshold {threshold})  ",
        f"**Grade:** `{report.get('grade')}`  ",
        f"**Report:** `{report.get('report_id')}`",
        "",
        "| Check | Status | Points |",
        "| --- | --- | ---: |",
    ]
    for check in report.get("checks") or []:
        rows.append(
            f"| {_safe_line(check.get('name'), limit=160)} | {str(check.get('status') or '').upper()} | "
            f"{int(check.get('points') or 0)}/{int(check.get('max_points') or 0)} |"
        )
    rows.extend(
        [
            "",
            "Repository evidence is not a runtime security or settlement guarantee. Run a live endpoint check after deployment.",
            "",
        ]
    )
    with open(destination, "a", encoding="utf-8") as handle:
        handle.write("\n".join(rows))


def _emit_annotations(report: dict[str, Any]) -> None:
    for check in report.get("checks") or []:
        if check.get("status") == "pass":
            continue
        level = "error" if check.get("status") == "fail" else "warning"
        title = _command_escape(f"Ontario x402: {_safe_line(check.get('name'), limit=120)}", property_value=True)
        paths = list(check.get("evidence_paths") or [])
        file_property = ""
        if paths:
            file_property = f",file={_command_escape(_safe_line(paths[0], limit=300), property_value=True)}"
        message = _command_escape(
            f"{_safe_line(check.get('observed'))} Remediation: {_safe_line(check.get('remediation'))}"
        )
        print(f"::{level} title={title}{file_property}::{message}")


def gate_decision(
    report: dict[str, Any],
    *,
    threshold: int,
    fail_on_warnings: bool = False,
) -> tuple[bool, list[str]]:
    reasons = []
    score = int(report.get("score") or 0)
    if score < threshold:
        reasons.append(f"score {score} is below threshold {threshold}")
    for check in report.get("checks") or []:
        if check.get("id") in CRITICAL_CHECKS and check.get("status") == "fail":
            reasons.append(f"critical check failed: {check.get('id')}")
        elif fail_on_warnings and check.get("status") == "warn":
            reasons.append(f"warning configured as failure: {check.get('id')}")
    return not reasons, reasons


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan the current repository for bounded x402 launch evidence without executing code."
    )
    parser.add_argument("--path", default=".", help="Repository directory (default: current directory).")
    parser.add_argument("--threshold", type=_threshold, default=70, help="Minimum score from 0 to 100.")
    parser.add_argument("--report", default=".ontario/x402-repo-scan.json", help="JSON report path.")
    parser.add_argument("--sarif", default=".ontario/x402-repo-scan.sarif", help="SARIF output path.")
    parser.add_argument("--fail-on-warnings", action="store_true", help="Treat every warning as a gate failure.")
    parser.add_argument("--no-annotations", action="store_true", help="Do not emit GitHub workflow annotations.")
    parser.add_argument("--quiet", action="store_true", help="Print only the final one-line gate result.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = scanner.scan_local(args.path)
    except scanner.ScannerError as exc:
        print(f"Ontario x402 repository gate error: {_safe_line(exc)}", file=sys.stderr)
        return 2

    passed, reasons = gate_decision(
        report,
        threshold=args.threshold,
        fail_on_warnings=args.fail_on_warnings,
    )
    report["gate"] = {
        "passed": passed,
        "threshold": args.threshold,
        "fail_on_warnings": bool(args.fail_on_warnings),
        "reasons": reasons,
    }
    report_path = Path(args.report).expanduser().resolve()
    sarif_path = Path(args.sarif).expanduser().resolve()
    _write_json(report_path, report)
    _write_json(sarif_path, build_sarif(report))

    if not args.no_annotations:
        _emit_annotations(report)
    if not args.quiet:
        for check in report.get("checks") or []:
            print(
                f"{str(check.get('status') or '').upper():4} "
                f"{int(check.get('points') or 0):2}/{int(check.get('max_points') or 0):2} "
                f"{_safe_line(check.get('name'), limit=160)}"
            )
    print(
        f"Ontario x402 repository gate: {'PASS' if passed else 'FAIL'} "
        f"score={int(report.get('score') or 0)}/100 grade={report.get('grade')} "
        f"report={report_path} sarif={sarif_path}"
    )

    _append_github_output(
        {
            "passed": str(passed).lower(),
            "score": int(report.get("score") or 0),
            "grade": report.get("grade"),
            "report_id": report.get("report_id"),
            "report_path": report_path,
            "sarif_path": sarif_path,
        }
    )
    _append_step_summary(report, passed=passed, threshold=args.threshold)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
