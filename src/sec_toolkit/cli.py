"""Command-line entrypoint for sec-toolkit."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from sec_toolkit import __version__
from sec_toolkit.ioc_defang import add_ioc_defang_parser, run_ioc_defang
from sec_toolkit.log_triage import add_log_triage_parser, run_log_triage
from sec_toolkit.sigma_convert import add_sigma_convert_parser, run_sigma_convert


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sec-toolkit",
        description=(
            "Security operations helpers: IOC defang/refang, JSONL log triage, "
            "and Sigma conversion through official pySigma backends."
        ),
    )
    parser.add_argument("--version", action="version", version=f"sec-toolkit {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    add_ioc_defang_parser(subparsers)
    add_log_triage_parser(subparsers)
    add_sigma_convert_parser(subparsers)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "ioc-defang":
            return run_ioc_defang(args)
        if args.command == "log-triage":
            return run_log_triage(args)
        if args.command == "sigma-convert":
            return run_sigma_convert(args)
    except BrokenPipeError:
        return 0
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
