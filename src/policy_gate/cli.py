"""CLI entry point for policy-gate."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
from typing import Sequence

from . import __version__
from .checker import evaluate_policy, to_markdown, to_sarif


def _cmd_check(args: argparse.Namespace) -> int:
    report = evaluate_policy(args.path)
    if args.format == "sarif":
        print(json.dumps(to_sarif(report), indent=2))
    elif args.format == "json":
        print(json.dumps(report, indent=2))
    elif args.format == "markdown":
        print(to_markdown(report), end="")
    else:
        print(f"Policy Score: {report['score']}/100 ({report['grade']})")
        print(f"Workflows:    {report['workflows_checked']} ({report['errors']} errors, {report['warnings']} warnings)")
        for f in report["findings"]:
            print(f"  [{f['severity'].upper()}] {f['rule_id']} {f['path']}:{f['line']} - {f['message']}")
    if args.step_summary:
        summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_file:
            with pathlib.Path(summary_file).open("a", encoding="utf-8") as fh:
                fh.write(to_markdown(report))
    if report["errors"] > 0:
        return 1
    if report["score"] < args.min_score:
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="policy-gate", description="CI governance & GitHub Actions security policy gate.")
    parser.add_argument("--version", action="version", version=f"policy-gate {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_chk = sub.add_parser("check", help="Evaluate workflows, CODEOWNERS, and governance health")
    p_chk.add_argument("path", nargs="?", default=".")
    p_chk.add_argument("--format", choices=("text", "json", "sarif", "markdown"), default="text")
    p_chk.add_argument("--min-score", type=int, default=80)
    p_chk.add_argument("--step-summary", action="store_true")
    p_chk.set_defaults(func=_cmd_check)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
