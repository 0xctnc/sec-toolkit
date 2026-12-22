"""Unit tests for JSONL log triage aggregation and filters."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path

import pytest

from sec_toolkit.cli import main
from sec_toolkit.log_triage import detect_error_bursts, filter_events, parse_jsonl, summarize


def test_parse_and_summarize_fixture(fixtures_dir: Path) -> None:
    events = parse_jsonl((fixtures_dir / "sample_logs.jsonl").read_text(encoding="utf-8"))
    summary = summarize(
        events,
        total_events=len(events),
        top=5,
        rare_max=1,
        burst_window=300,
        burst_threshold=5,
    )
    assert summary["total_events"] == 10
    assert summary["top_actors"][0] == {"value": "user-alpha", "count": 6}
    assert summary["top_source_ips"][0]["value"] == "198.51.100.10"
    rare_values = {item["value"] for item in summary["rare_event_types"]}
    assert rare_values == {"token_refresh", "audit", "password_reset"}
    burst_keys = {item["key"] for item in summary["error_bursts"]}
    assert "actor:user-alpha" in burst_keys
    assert "source_ip:198.51.100.10" in burst_keys


def test_filters_by_field_status_and_time(fixtures_dir: Path) -> None:
    events = parse_jsonl((fixtures_dir / "sample_logs.jsonl").read_text(encoding="utf-8"))
    matched = filter_events(
        events,
        filters=[("actor", "user-bravo")],
        status="success",
    )
    assert len(matched) == 2
    timed = filter_events(
        events,
        since=parse_jsonl('{"timestamp": "2026-03-01T12:02:00Z", "event_type": "marker"}\n')[
            0
        ].timestamp,
        until=parse_jsonl('{"timestamp": "2026-03-01T12:03:00Z", "event_type": "marker"}\n')[
            0
        ].timestamp,
    )
    assert {event.event_type for event in timed} == {"token_refresh", "audit"}


def test_invalid_json_reports_line_number() -> None:
    with pytest.raises(ValueError, match="line 2"):
        parse_jsonl('{"ok": true}\n{bad json}\n')


def test_non_object_json_is_rejected() -> None:
    with pytest.raises(ValueError, match="not a JSON object"):
        parse_jsonl('["not", "an", "object"]\n')


def test_cli_json_summary(fixtures_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = fixtures_dir / "sample_logs.jsonl"
    argv = ["log-triage", str(path), "--format", "json", "--status", "failure"]
    assert main(argv) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["matched_events"] == 6
    assert payload["error_events"] == 6
    assert payload["top_actors"][0]["value"] == "user-alpha"


def test_cli_text_and_filter(fixtures_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = fixtures_dir / "sample_logs.jsonl"
    argv = ["log-triage", str(path), "--filter", "source_ip=203.0.113.25"]
    assert main(argv) == 0
    output = capsys.readouterr().out
    assert "matched_events: 2" in output
    assert "user-bravo" in output


def test_cli_invalid_filter(fixtures_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = fixtures_dir / "sample_logs.jsonl"
    assert main(["log-triage", str(path), "--filter", "actor"]) == 1
    assert "FIELD=VALUE" in capsys.readouterr().err


def test_cli_invalid_timestamp(fixtures_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = fixtures_dir / "sample_logs.jsonl"
    assert main(["log-triage", str(path), "--since", "not-a-time"]) == 1
    assert "invalid --since" in capsys.readouterr().err


def test_cli_stdin(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    line = (
        '{"timestamp": "2026-03-01T12:00:00Z", "actor": "user-alpha", '
        '"source_ip": "198.51.100.10", "event_type": "signin", "status": "success"}\n'
    )
    monkeypatch.setattr("sys.stdin", StringIO(line))
    assert main(["log-triage", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["matched_events"] == 1


def test_burst_requires_threshold() -> None:
    events = parse_jsonl(
        "\n".join(
            [
                '{"timestamp": "2026-03-01T12:00:00Z", "actor": "user-alpha", "status": "failure"}',
                '{"timestamp": "2026-03-01T12:00:10Z", "actor": "user-alpha", "status": "failure"}',
            ]
        )
    )
    assert detect_error_bursts(events, window_seconds=60, threshold=5) == []
