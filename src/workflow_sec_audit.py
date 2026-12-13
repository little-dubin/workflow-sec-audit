#!/usr/bin/env python3
"""Lightweight security auditor for GitHub Actions workflows and supply-chain risks."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

USES_RE = re.compile(r"^\s*(?:-\s*)?uses\s*:\s*['\"]?([^'\"#\s]+)['\"]?")
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
WRITE_ALL_RE = re.compile(r"^\s*permissions\s*:\s*['\"]?(write-all)['\"]?\s*(?:#.*)?$", re.IGNORECASE)
PR_TARGET_RE = re.compile(r"^\s*(?:-\s*)?pull_request_target\s*(?::|$|\])")
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:pull_request\.(?:title|body|head\.ref|head\.label)|issue\.(?:title|body)|comment\.body|commits\[[^}]+\]\.message)\s*\}\}"
)

SECRET_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "Hardcoded GitHub personal/access token detected"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"), "Hardcoded fine-grained GitHub PAT detected"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "Hardcoded AWS access key ID detected"),
    (re.compile(r"\bsk-(?:live|proj|test)?-?[A-Za-z0-9]{24,}\b"), "Hardcoded API secret key pattern detected"),
    (
        re.compile(
            r"^\s*(?:[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_KEY|PRIVATE_KEY))\s*:\s*['\"]?(?!\$\{\{)[A-Za-z0-9_/+=-]{16,}['\"]?\s*$"
        ),
        "Literal credential assigned in workflow env instead of ${{ secrets.* }}",
    ),
)

TRUSTED_FIRST_PARTY_OWNERS = {"actions", "github"}


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule: str
    severity: str
    message: str
    remediation: str


@dataclass
class AuditReport:
    scanned_files: int
    passed: bool
    high_count: int
    medium_count: int
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "scanned_files": self.scanned_files,
            "passed": self.passed,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "findings": [asdict(f) for f in self.findings],
        }


def _strip_inline_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def audit_workflow_text(
    content: str,
    file_label: str,
    strict_pinning: bool = False,
) -> List[Finding]:
    """Scan a GitHub Actions workflow YAML string for supply-chain and security risks."""
    findings: List[Finding] = []
    lines = content.splitlines()
    has_pr_target = False
    pr_target_line = 1

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        code_line = _strip_inline_comment(raw_line)

        if PR_TARGET_RE.search(code_line) or re.search(r"on\s*:\s*\[?[^\]]*\bpull_request_target\b", code_line):
            has_pr_target = True
            pr_target_line = idx
            findings.append(
                Finding(
                    file=file_label,
                    line=idx,
                    rule="pull-request-target-trigger",
                    severity="HIGH",
                    message="Workflow uses 'pull_request_target', which runs with base repository write tokens and secrets.",
                    remediation="Prefer 'pull_request' with read-only permissions, or never check out untrusted PR head code inside a 'pull_request_target' job.",
                )
            )

        if WRITE_ALL_RE.match(code_line):
            findings.append(
                Finding(
                    file=file_label,
                    line=idx,
                    rule="excessive-permissions",
                    severity="HIGH",
                    message="Workflow grants overly broad 'permissions: write-all' to GITHUB_TOKEN.",
                    remediation="Declare 'permissions: contents: read' at the top level and grant minimal write scopes per job.",
                )
            )

        uses_match = USES_RE.match(code_line)
        if uses_match:
            target = uses_match.group(1).strip()
            if not target.startswith("./") and not target.startswith("docker://"):
                if "@" not in target:
                    findings.append(
                        Finding(
                            file=file_label,
                            line=idx,
                            rule="unpinned-action",
                            severity="HIGH",
                            message=f"Action '{target}' has no version or commit SHA ref.",
                            remediation="Pin the action to an immutable 40-character commit SHA.",
                        )
                    )
                else:
                    action_slug, ref = target.rsplit("@", 1)
                    owner = action_slug.split("/", 1)[0].lower()
                    if not SHA40_RE.match(ref):
                        is_third_party = owner not in TRUSTED_FIRST_PARTY_OWNERS
                        if is_third_party or strict_pinning:
                            findings.append(
                                Finding(
                                    file=file_label,
                                    line=idx,
                                    rule="unpinned-third-party-action",
                                    severity="MEDIUM" if not is_third_party else "HIGH",
                                    message=f"Action '{target}' is pinned to mutable ref '{ref}' instead of a full commit SHA.",
                                    remediation=f"Pin '{action_slug}' to a full 40-character Git commit SHA (e.g., {action_slug}@<40-char-sha>).",
                                )
                            )
            if has_pr_target and "actions/checkout" in target:
                findings.append(
                    Finding(
                        file=file_label,
                        line=idx,
                        rule="dangerous-pr-target-checkout",
                        severity="HIGH",
                        message=f"Checking out code inside a 'pull_request_target' workflow (declared at line {pr_target_line}) risks arbitrary code execution.",
                        remediation="Do not check out PR head refs under 'pull_request_target'; separate untrusted builds from privileged workflows.",
                    )
                )

        if UNTRUSTED_EXPR_RE.search(code_line):
            findings.append(
                Finding(
                    file=file_label,
                    line=idx,
                    rule="untrusted-expression-injection",
                    severity="HIGH",
                    message="Untrusted GitHub event field interpolated directly via '${{ github.event.* }}'.",
                    remediation="Pass untrusted event text through an environment variable (`env:`) rather than inline `${{ ... }}` interpolation.",
                )
            )

        for secret_re, msg in SECRET_PATTERNS:
            if secret_re.search(code_line):
                findings.append(
                    Finding(
                        file=file_label,
                        line=idx,
                        rule="hardcoded-secret",
                        severity="HIGH",
                        message=msg,
                        remediation="Remove hardcoded credentials, rotate the leaked secret immediately, and reference '${{ secrets.YOUR_SECRET }}' instead.",
                    )
                )
                break

    return findings


def discover_workflows(repo_dir: Path) -> List[Path]:
    wf_dir = repo_dir / ".github" / "workflows"
    if not wf_dir.is_dir():
        return []
    files = list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))
    return sorted(set(files))


def audit_files(
    workflow_files: Iterable[Path],
    base_dir: Optional[Path] = None,
    strict_pinning: bool = False,
) -> AuditReport:
    files = list(workflow_files)
    all_findings: List[Finding] = []
    for wf in files:
        label = str(wf.relative_to(base_dir)).replace("\\", "/") if base_dir and wf.is_relative_to(base_dir) else str(wf).replace("\\", "/")
        content = wf.read_text(encoding="utf-8")
        all_findings.extend(audit_workflow_text(content, file_label=label, strict_pinning=strict_pinning))

    high_count = sum(1 for f in all_findings if f.severity == "HIGH")
    medium_count = sum(1 for f in all_findings if f.severity == "MEDIUM")
    return AuditReport(
        scanned_files=len(files),
        passed=len(all_findings) == 0,
        high_count=high_count,
        medium_count=medium_count,
        findings=all_findings,
    )


def format_human_report(report: AuditReport) -> str:
    status = "PASSED" if report.passed else "FAILED"
    lines = [
        f"Workflow Security Audit: {status} ({report.scanned_files} file(s) scanned, {report.high_count} HIGH, {report.medium_count} MEDIUM)"
    ]
    for finding in report.findings:
        lines.append(f"  [{finding.severity}] {finding.file}:{finding.line} ({finding.rule})")
        lines.append(f"    Issue: {finding.message}")
        lines.append(f"    Fix:   {finding.remediation}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="workflow-sec-audit",
        description="Audit GitHub Actions workflows for unpinned actions, excessive permissions, injection risks, and hardcoded secrets.",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path("."),
        help="Repository root directory containing .github/workflows/ (default: current directory).",
    )
    parser.add_argument(
        "--workflow",
        action="append",
        type=Path,
        default=[],
        help="Explicit workflow YAML file to scan (repeatable).",
    )
    parser.add_argument(
        "--strict-pinning",
        action="store_true",
        help="Also require 40-char commit SHA pinning for first-party actions/* and github/* actions.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.workflow:
            targets = args.workflow
            base_dir = None
        else:
            targets = discover_workflows(args.repo)
            base_dir = args.repo
        report = audit_files(targets, base_dir=base_dir, strict_pinning=args.strict_pinning)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_human_report(report))

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
