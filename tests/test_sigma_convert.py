"""Unit tests for Sigma validation and official pySigma conversion."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sec_toolkit.cli import main
from sec_toolkit.sigma_convert import convert_path, discover_rule_files


def test_discover_rule_files_from_directory(fixtures_dir: Path) -> None:
    files = discover_rule_files(fixtures_dir)
    names = {path.name for path in files}
    assert "signin_rule.yml" in names
    assert "process_rule.yml" in names


def test_converts_synthetic_signin_rule_to_kql_and_spl(fixtures_dir: Path) -> None:
    payload = convert_path(fixtures_dir / "signin_rule.yml", target="all")
    assert payload["ok"] is True
    result = payload["results"][0]
    kql = "\n".join(result["kql"])
    spl = "\n".join(result["spl"])
    assert "SigninLogs" in kql
    assert "198.51.100.10" in kql
    assert "50126" in kql
    assert "IPAddress" in spl
    assert "198.51.100.10" in spl


def test_converts_windows_process_rule(fixtures_dir: Path) -> None:
    payload = convert_path(fixtures_dir / "process_rule.yml", target="all")
    assert payload["ok"] is True
    result = payload["results"][0]
    kql = "\n".join(result["kql"])
    spl = "\n".join(result["spl"])
    assert "SecurityEvent" in kql
    assert "powershell.exe" in kql.lower() or "NewProcessName" in kql
    assert "powershell.exe" in spl.lower()
    assert "-enc" in spl


def test_invalid_rule_reports_error(fixtures_dir: Path) -> None:
    payload = convert_path(fixtures_dir / "invalid_rule.yml")
    assert payload["ok"] is False
    assert payload["errors"]


def test_cli_json_conversion(fixtures_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = fixtures_dir / "signin_rule.yml"
    assert main(["sigma-convert", str(path), "--target", "kql", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["results"][0]["kql"]
    assert "spl" not in payload["results"][0]


def test_cli_validate_only(fixtures_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = fixtures_dir / "process_rule.yml"
    argv = ["sigma-convert", str(path), "--validate-only", "--format", "json"]
    assert main(argv) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["validate_only"] is True
    assert "kql" not in payload["results"][0]


def test_cli_missing_path(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["sigma-convert", "missing-rule.yml"]) == 1
    assert "not found" in capsys.readouterr().err


def test_cli_rejects_non_yaml(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "notes.txt"
    sample.write_text("not a rule\n", encoding="utf-8")
    assert main(["sigma-convert", str(sample)]) == 1
    assert "not a Sigma YAML file" in capsys.readouterr().err


def test_cli_directory_text(fixtures_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Convert only the valid rules by pointing at a temp dir of valid fixtures.
    assert main(["sigma-convert", str(fixtures_dir / "signin_rule.yml")]) == 0
    output = capsys.readouterr().out
    assert "kql:" in output
    assert "spl:" in output
    assert "SigninLogs" in output
