"""GitHub Actions policy, script-injection, CODEOWNERS, and health scorecard checker."""

from __future__ import annotations

import pathlib
import re
from dataclasses import asdict, dataclass
from typing import Any

from . import __version__

_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit|commits)\.|github\.head_ref\b)"
)


@dataclass(frozen=True)
class PolicyFinding:
    rule_id: str
    severity: str
    path: str
    line: int
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _check_workflow(root: pathlib.Path, wf: pathlib.Path) -> list[PolicyFinding]:
    rel = wf.relative_to(root).as_posix()
    text = wf.read_text(encoding="utf-8", errors="replace")
    findings: list[PolicyFinding] = []
    if not re.search(r"^permissions\s*:", text, re.MULTILINE):
        findings.append(PolicyFinding("POL-001", "warning", rel, 1, "Missing explicit top-level permissions block"))
    if re.search(r"permissions\s*:\s*write-all", text):
        findings.append(PolicyFinding("POL-002", "error", rel, 1, "Forbidden permissions: write-all"))
    if re.search(r"\bpull_request_target\b", text):
        findings.append(PolicyFinding("POL-003", "error", rel, 1, "pull_request_target trigger requires manual security review"))
    uses_reusable_only = bool(re.search(r"^\s*uses:\s*Senku-exe/\.github/\.github/workflows/", text, re.MULTILINE))
    if not uses_reusable_only and "timeout-minutes:" not in text:
        findings.append(PolicyFinding("POL-006", "warning", rel, 1, "Workflow job missing timeout-minutes safeguard"))

    in_run = False
    run_indent = 0
    for idx, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        indent = len(line) - len(stripped)
        if re.match(r"^(?:-\s+)?run\s*:", stripped):
            in_run = True
            run_indent = indent
            if _UNTRUSTED_EXPR_RE.search(stripped):
                findings.append(PolicyFinding("POL-004", "error", rel, idx, "Untrusted GitHub expression interpolated in run: command"))
            continue
        if in_run:
            if stripped and indent <= run_indent and not stripped.startswith("#"):
                in_run = False
            elif _UNTRUSTED_EXPR_RE.search(line):
                findings.append(PolicyFinding("POL-004", "error", rel, idx, "Untrusted GitHub expression interpolated in multi-line run: block"))
        m = re.match(r"^\s*-?\s*uses:\s*([^\s#]+)", line)
        if m:
            ref = m.group(1)
            if not ref.startswith("./") and not ref.startswith("Senku-exe/") and not re.search(r"@[0-9a-f]{40}$", ref):
                findings.append(PolicyFinding("POL-005", "warning", rel, idx, f"Action not SHA-pinned: {ref}"))
    return findings


def _check_codeowners(root: pathlib.Path) -> list[PolicyFinding]:
    for rel in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
        p = root / rel
        if p.is_file():
            findings: list[PolicyFinding] = []
            valid_rules = 0
            for idx, raw in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) < 2 or not any(tok.startswith("@") or "@" in tok for tok in parts[1:]):
                    findings.append(PolicyFinding("POL-007", "warning", rel, idx, f"Malformed CODEOWNERS entry: {line}"))
                else:
                    valid_rules += 1
            if valid_rules == 0:
                findings.append(PolicyFinding("POL-008", "warning", rel, 1, "CODEOWNERS file contains no active ownership rules"))
            return findings
    return [PolicyFinding("POL-008", "warning", "CODEOWNERS", 1, "Missing CODEOWNERS file")]


def evaluate_policy(path: str | pathlib.Path) -> dict[str, Any]:
    root = pathlib.Path(path).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Directory not found: {root}")
    findings: list[PolicyFinding] = []
    wf_dir = root / ".github" / "workflows"
    workflows = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))) if wf_dir.is_dir() else []
    for wf in workflows:
        findings.extend(_check_workflow(root, wf))
    findings.extend(_check_codeowners(root))
    for req in ("LICENSE", "README.md", "SECURITY.md", ".github/dependabot.yml"):
        if not (root / req).is_file():
            findings.append(PolicyFinding("POL-009", "warning", req, 1, f"Missing governance file: {req}"))
    findings.sort(key=lambda f: (0 if f.severity == "error" else 1, f.path, f.line, f.rule_id))
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    score = max(0, 100 - errors * 25 - warnings * 5)
    return {
        "target": str(root),
        "workflows_checked": len(workflows),
        "errors": errors,
        "warnings": warnings,
        "score": score,
        "grade": _grade(score),
        "findings": [f.to_dict() for f in findings],
    }


def to_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"## Policy Gate Scorecard: **{report['score']}/100 ({report['grade']})**",
        "",
        f"- Workflows checked: `{report['workflows_checked']}`",
        f"- Errors: `{report['errors']}` | Warnings: `{report['warnings']}`",
        "",
    ]
    if not report["findings"]:
        lines.append("All governance and workflow policy checks passed.")
    else:
        lines.extend(["| Severity | Rule | Location | Message |", "| :--- | :--- | :--- | :--- |"])
        for f in report["findings"]:
            lines.append(f"| {f['severity'].upper()} | `{f['rule_id']}` | `{f['path']}:{f['line']}` | {f['message']} |")
    return "\n".join(lines) + "\n"


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "policy-gate",
                        "version": __version__,
                        "informationUri": "https://github.com/Senku-exe/policy-gate",
                    }
                },
                "results": [
                    {
                        "ruleId": item["rule_id"],
                        "level": "error" if item["severity"] == "error" else "warning",
                        "message": {"text": item["message"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": item["path"]},
                                    "region": {"startLine": max(1, int(item["line"]))},
                                }
                            }
                        ],
                    }
                    for item in report["findings"]
                ],
            }
        ],
    }
