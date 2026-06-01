from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import SEVERITY_ORDER, diff_configs, load_config, render_markdown, report_to_dict


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Diff MCP server config permission changes.")
    parser.add_argument("old", type=Path, help="Old MCP JSON config. Use /dev/null for empty.")
    parser.add_argument("new", type=Path, help="New MCP JSON config.")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of markdown.")
    parser.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high"],
        default="none",
        help="Exit 2 when the highest severity is at least this level.",
    )
    return parser


def _load_or_empty(path: Path):
    if str(path) == "/dev/null" or not path.exists() or path.stat().st_size == 0:
        return {"mcpServers": {}}
    return load_config(path)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = diff_configs(_load_or_empty(args.old), _load_or_empty(args.new))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"mcp-permission-diff: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report_to_dict(report), indent=2, sort_keys=True))
    else:
        print(render_markdown(report), end="")
    threshold = SEVERITY_ORDER[args.fail_on]
    if threshold and SEVERITY_ORDER[report.summary["highest_severity"]] >= threshold:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
