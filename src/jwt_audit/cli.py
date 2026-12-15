"""Command line interface for jwt-audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from jwt_audit import __version__
from jwt_audit.core import (
    DEFAULT_MAX_LIFETIME,
    DEFAULT_SECRETS,
    SEVERITIES,
    TokenError,
    TokenReport,
    inspect_token,
    load_secrets,
)

FORMATS = ("text", "json")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jwt-audit",
        description="Inspect JWT tokens offline and report risky settings.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("tokens", nargs="*", help="JWT strings to inspect")
    parser.add_argument("--file", help="Read tokens from a file, one per line (# comments allowed)")
    parser.add_argument("--wordlist", help="File with candidate HMAC secrets, one per line")
    parser.add_argument(
        "--max-lifetime",
        dest="max_lifetime",
        type=int,
        default=DEFAULT_MAX_LIFETIME,
        help=f"Longest accepted exp-iat lifetime in seconds (default {DEFAULT_MAX_LIFETIME})",
    )
    parser.add_argument("--format", choices=FORMATS, default="text", help="Output format")
    return parser


def _summary(reports: Sequence[TokenReport]) -> dict[str, int]:
    counts = dict.fromkeys(SEVERITIES, 0)
    for report in reports:
        for finding in report.findings:
            counts[finding.severity] += 1
    counts["total"] = sum(counts[severity] for severity in SEVERITIES)
    return counts


def render_text(reports: Sequence[TokenReport]) -> str:
    lines: list[str] = []
    if not reports:
        return "No valid tokens."
    for report in reports:
        label = report.alg or "unknown"
        header = f"Token {report.index} (alg {label}, kid {report.kid or '-'})"
        if not report.findings:
            lines.append(f"{header}: no findings")
            continue
        lines.append(f"{header}: {len(report.findings)} finding(s)")
        for finding in report.findings:
            lines.append(f"  [{finding.severity}] {finding.code}: {finding.message}")
    counts = _summary(reports)
    summary = ", ".join(f"{counts[severity]} {severity}" for severity in SEVERITIES)
    lines.append("")
    lines.append(f"Summary: {summary} - {counts['total']} finding(s)")
    return "\n".join(lines)


def render_json(reports: Sequence[TokenReport]) -> str:
    payload = {
        "schema_version": 1,
        "tokens": [report.to_dict() for report in reports],
        "summary": _summary(reports),
    }
    return json.dumps(payload, indent=2)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.max_lifetime < 1:
        print("jwt-audit: error: --max-lifetime must be 1 or more", file=sys.stderr)
        return 2
    tokens = list(args.tokens)
    try:
        if args.file:
            text = Path(args.file).read_text(encoding="utf-8")
            tokens.extend(
                line.strip()
                for line in text.splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            )
        secrets = load_secrets(args.wordlist) if args.wordlist else DEFAULT_SECRETS
    except (OSError, ValueError) as exc:
        print(f"jwt-audit: error: {exc}", file=sys.stderr)
        return 2
    if not tokens:
        print("jwt-audit: error: provide at least one token or --file", file=sys.stderr)
        return 2
    reports: list[TokenReport] = []
    invalid = False
    for index, token in enumerate(tokens, 1):
        try:
            reports.append(
                inspect_token(token, index=index, secrets=secrets, max_lifetime=args.max_lifetime)
            )
        except TokenError as exc:
            invalid = True
            print(f"jwt-audit: token {index}: invalid token: {exc}", file=sys.stderr)
    if args.format == "json":
        print(render_json(reports))
    elif reports:
        print(render_text(reports))
    if invalid:
        return 2
    return 1 if any(report.blocking for report in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
