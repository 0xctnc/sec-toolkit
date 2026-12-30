"""Regression tests for terminal escaping, ReDoS, and malformed input."""

from __future__ import annotations

import json
import random
import re
import string
import time
from io import StringIO
from pathlib import Path

import pytest

from sec_toolkit.cli import main
from sec_toolkit.ioc_defang import _iter_domain_matches, extract_indicators
from sec_toolkit.log_triage import format_text, parse_jsonl, parse_timestamp, summarize

# Original domain pattern, retained only as an oracle for match equivalence.
_OLD_DOMAIN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\b"
)

_CONTROL_ACTOR = "user\x1b[31m\nalpha\rbravo"
_BIDI_EVENT = "sign\u202ein"
_C1_IP = "198.51.100.\x8510"


def _summary_with_log_values() -> dict[str, object]:
    events = parse_jsonl(
        json.dumps(
            {
                "timestamp": "2026-03-01T12:00:00Z",
                "actor": _CONTROL_ACTOR,
                "source_ip": _C1_IP,
                "event_type": _BIDI_EVENT,
                "status": "failure",
            }
        )
        + "\n"
    )
    return summarize(
        events,
        total_events=len(events),
        top=5,
        rare_max=1,
        burst_window=300,
        burst_threshold=1,
    )


def test_text_output_escapes_terminal_controls_from_logs(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    line = json.dumps(
        {
            "timestamp": "2026-03-01T12:00:00Z",
            "actor": _CONTROL_ACTOR,
            "source_ip": _C1_IP,
            "event_type": _BIDI_EVENT,
            "status": "failure",
        }
    )
    monkeypatch.setattr("sys.stdin", StringIO(line + "\n"))
    assert main(["log-triage"]) == 0
    output = capsys.readouterr().out
    assert "\x1b" not in output
    assert "\r" not in output
    assert "\x85" not in output
    assert "\u202e" not in output
    assert "user\\x1b[31m\\x0aalpha\\x0dbravo" in output
    assert "198.51.100.\\x8510" in output
    assert "sign\\u202ein" in output
    rendered = format_text(_summary_with_log_values())
    assert "\x1b" not in rendered
    assert "\\x1b" in rendered


def test_json_output_keeps_standard_escaping(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    line = json.dumps(
        {
            "timestamp": "2026-03-01T12:00:00Z",
            "actor": _CONTROL_ACTOR,
            "source_ip": "198.51.100.10",
            "event_type": "signin",
            "status": "success",
        }
    )
    monkeypatch.setattr("sys.stdin", StringIO(line + "\n"))
    assert main(["log-triage", "--format", "json"]) == 0
    raw = capsys.readouterr().out
    payload = json.loads(raw)
    assert payload["top_actors"][0]["value"] == _CONTROL_ACTOR
    assert "\\x1b" not in raw
    assert "\\u001b" in raw


def _old_domain_spans(text: str) -> list[tuple[int, int, str]]:
    return [(match.start(), match.end(), match.group(0)) for match in _OLD_DOMAIN_RE.finditer(text)]


def test_domain_extraction_matches_legacy_regex_on_corpus() -> None:
    structured = [
        "portal.example.com",
        "updates.example.net",
        "a.bc",
        "aa.bb.c",
        "foo.bar.com.12",
        "example.com-foo",
        "a.bc-def",
        "user@example.com",
        "https://portal.example.com/login",
        "café.example.com",
        "a.bc-def.example.com",
        "sub.domain.example.co.uk",
        ("a." * 40) + "com",
        ("a." * 40) + "!",
        "11." + ("2" * 61) + "-example.com",
        "aa.0-" + ("b" * 62) + ".com",
        "aa." + ("1" * 58) + "-portal.example.com",
    ]
    rng = random.Random(20261230)
    alphabet = string.ascii_letters + string.digits + "-._@/: " + "!"
    generated = [
        "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 80))) for _ in range(2000)
    ]
    mixed = structured + generated
    for sample in mixed:
        expected = _old_domain_spans(sample)
        actual = [(match.start, match.end, match.value) for match in _iter_domain_matches(sample)]
        assert actual == expected, sample

    baseline_inputs = [
        (
            "Contact 198.51.100.10 via https://portal.example.com/login "
            "host updates.example.net ipv6 2001:db8::10"
        ),
        "hxxps://portal[.]example[.]com 203.0.113[.]25",
        "beacon to 10.0.0.8 and 198.51.100.10",
        "see updates.example.net and portal.example.com",
    ]
    for sample in baseline_inputs:
        indicators = extract_indicators(sample, mode="defang")
        domains = [item.normalized for item in indicators if item.type == "domain"]
        for domain in domains:
            assert "." in domain


def test_domain_regex_pathological_input_is_bounded() -> None:
    payload_10k = (("a." * 5000)[:9999]) + "!"
    payload_80k = (("a." * 40000)[:79999]) + "!"
    start = time.perf_counter()
    extract_indicators(payload_10k)
    mid = time.perf_counter()
    extract_indicators(payload_80k)
    elapsed_80k = time.perf_counter() - mid
    elapsed_10k = mid - start
    hyphen_payload = ("1.2-" * 20000) + "portal.example.com"
    hyphen_start = time.perf_counter()
    extract_indicators(hyphen_payload)
    elapsed_hyphen = time.perf_counter() - hyphen_start
    # Old quadratic matcher took ~1s at 10 KB and ~45s at 80 KB. A linear
    # matcher finishes both well under this generous bound.
    assert elapsed_10k < 2.0
    assert elapsed_80k < 5.0
    assert elapsed_hyphen < 5.0


def test_domain_scanner_long_undotted_token_is_bounded() -> None:
    payload = "a" * 200_000
    start = time.perf_counter()
    matches = list(_iter_domain_matches(payload))
    elapsed = time.perf_counter() - start
    assert matches == []
    # The unskipped precompute walked up to 63 characters at every index and
    # took about 5.4 s on this input. The bound is generous for CI.
    assert elapsed < 2.0


def test_cli_non_utf8_file_fails_cleanly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sample = tmp_path / "latin1-iocs.txt"
    sample.write_bytes(b"portal.example.com \xff\xfe\n")
    assert main(["ioc-defang", str(sample)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "error:" in captured.err
    assert "Traceback" not in captured.err
    assert "UnicodeDecodeError" not in captured.err


def test_huge_numeric_timestamps_return_none() -> None:
    assert parse_timestamp(1e20) is None
    assert parse_timestamp(1e308) is None
    events = parse_jsonl(
        '{"timestamp": 1e20, "actor": "user-alpha", "event_type": "signin", "status": "success"}\n'
        '{"timestamp": 1e308, "actor": "user-bravo", "event_type": "signin", "status": "success"}\n'
    )
    assert [event.timestamp for event in events] == [None, None]
    assert [event.actor for event in events] == ["user-alpha", "user-bravo"]


def test_cli_huge_numeric_timestamps_end_cleanly(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    text = (
        '{"timestamp": 1e20, "actor": "user-alpha", "event_type": "signin", "status": "success"}\n'
        '{"timestamp": 1e308, "actor": "user-bravo", "event_type": "signin", "status": "success"}\n'
    )
    monkeypatch.setattr("sys.stdin", StringIO(text))
    assert main(["log-triage", "--format", "json"]) == 0
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
    payload = json.loads(captured.out)
    assert payload["matched_events"] == 2
    assert payload["top_actors"][0]["value"] in {"user-alpha", "user-bravo"}


def test_deeply_nested_json_is_invalid_line_and_later_lines_continue() -> None:
    nested = '{"a":' * 10000 + "1" + "}" * 10000
    text = nested + "\n" + '{"actor": "user-alpha", "event_type": "signin", "status": "success"}\n'
    events = parse_jsonl(text)
    assert len(events) == 1
    assert events[0].actor == "user-alpha"
    assert events[0].line_number == 2


def test_cli_deeply_nested_json_ends_cleanly(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    nested = '{"a":' * 10000 + "1" + "}" * 10000
    text = nested + "\n" + '{"actor": "user-alpha", "event_type": "signin", "status": "success"}\n'
    monkeypatch.setattr("sys.stdin", StringIO(text))
    assert main(["log-triage", "--format", "json"]) == 0
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
    assert "line 1" in captured.err
    payload = json.loads(captured.out)
    assert payload["matched_events"] == 1
    assert payload["top_actors"][0]["value"] == "user-alpha"
