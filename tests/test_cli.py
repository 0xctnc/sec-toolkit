"""CLI argument parsing and entrypoint tests."""

from __future__ import annotations

import pytest

from sec_toolkit.cli import build_parser, main


def test_parser_requires_subcommand() -> None:
    parser = build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args([])


def test_parser_accepts_ioc_defang_flags() -> None:
    parser = build_parser()
    args = parser.parse_args(["ioc-defang", "--mode", "refang", "--format", "json"])
    assert args.command == "ioc-defang"
    assert args.mode == "refang"
    assert args.output_format == "json"


def test_parser_accepts_log_triage_flags() -> None:
    parser = build_parser()
    args = parser.parse_args(
        [
            "log-triage",
            "--filter",
            "actor=user-alpha",
            "--status",
            "failure",
            "--since",
            "2026-03-01T12:00:00Z",
            "--format",
            "json",
        ]
    )
    assert args.command == "log-triage"
    assert args.filter == ["actor=user-alpha"]
    assert args.status == "failure"
    assert args.output_format == "json"


def test_parser_accepts_sigma_convert_flags() -> None:
    parser = build_parser()
    args = parser.parse_args(
        ["sigma-convert", "rule.yml", "--target", "kql", "--validate-only", "--format", "json"]
    )
    assert args.command == "sigma-convert"
    assert args.target == "kql"
    assert args.validate_only is True
    assert args.output_format == "json"


def test_parser_rejects_unknown_format() -> None:
    parser = build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["ioc-defang", "--format", "xml"])


def test_main_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert "sec-toolkit" in captured.out
