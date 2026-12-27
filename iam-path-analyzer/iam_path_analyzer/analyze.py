"""CLI: analyze an IAM authorization export for privilege-escalation paths."""

from __future__ import annotations

import argparse
from pathlib import Path

from .graph import load_account
from .rank import find_paths
from .render import build_report, render_html, render_json


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="aws iam get-account-authorization-details JSON")
    parser.add_argument("--format", choices=("json", "html"), default="json")
    parser.add_argument("--out", help="Output file (default: stdout)")
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args(argv)

    account = load_account(args.input)
    paths = find_paths(account, limit=args.limit)
    report = build_report(account, paths)
    text = render_html(report) if args.format == "html" else render_json(report)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
