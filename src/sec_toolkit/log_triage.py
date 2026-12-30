"""JSONL security log triage helper."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

TIME_FIELDS = (
    "timestamp",
    "time",
    "eventTime",
    "createdDateTime",
    "@timestamp",
    "TimeGenerated",
)
ACTOR_FIELDS = (
    "actor",
    "user",
    "username",
    "userPrincipalName",
    "identity",
    "UserId",
    "user_id",
)
IP_FIELDS = (
    "source_ip",
    "src_ip",
    "ipAddress",
    "clientIp",
    "ip",
    "IPAddress",
    "sourceIp",
)
EVENT_FIELDS = (
    "event_type",
    "eventType",
    "operationName",
    "action",
    "eventName",
    "Operation",
    "category",
)
STATUS_FIELDS = (
    "status",
    "result",
    "resultType",
    "outcome",
    "ResultType",
    "ResultStatus",
)

ERROR_TOKENS = {
    "fail",
    "failed",
    "failure",
    "error",
    "denied",
    "deny",
    "invalid",
    "unauthorized",
    "blocked",
}

# Unicode bidi controls that can reorder terminal output.
_BIDI_CONTROLS = frozenset(
    {
        "\u061c",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)


@dataclass(frozen=True)
class TriageEvent:
    line_number: int
    raw: dict[str, Any]
    timestamp: datetime | None
    actor: str | None
    source_ip: str | None
    event_type: str | None
    status: str | None
    is_error: bool


def add_log_triage_parser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "log-triage",
        help="Filter and summarize generic JSONL cloud audit or sign-in logs.",
    )
    parser.add_argument("path", nargs="?", help="JSONL file. Reads stdin when omitted.")
    parser.add_argument(
        "--filter",
        action="append",
        default=[],
        metavar="FIELD=VALUE",
        help="Keep events whose field equals VALUE. Repeatable.",
    )
    parser.add_argument("--since", help="Keep events at or after this ISO-8601 timestamp.")
    parser.add_argument("--until", help="Keep events at or before this ISO-8601 timestamp.")
    parser.add_argument("--status", help="Keep events whose status field matches this value.")
    parser.add_argument("--top", type=int, default=5, help="How many top actors/IPs to show.")
    parser.add_argument(
        "--rare-max",
        type=int,
        default=1,
        help="Treat event types with this many matches or fewer as rare.",
    )
    parser.add_argument(
        "--burst-window",
        type=int,
        default=300,
        help="Error-burst window in seconds. Default: 300.",
    )
    parser.add_argument(
        "--burst-threshold",
        type=int,
        default=5,
        help="Minimum error count in the window to flag a burst. Default: 5.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        dest="output_format",
        help="Output format. Default: text.",
    )


def escape_terminal_text(value: str) -> str:
    """Escape C0, C1, DEL, and bidi controls for safe terminal text output."""
    parts: list[str] = []
    for char in value:
        code = ord(char)
        if code <= 0x1F or code == 0x7F or 0x80 <= code <= 0x9F:
            parts.append(f"\\x{code:02x}")
        elif char in _BIDI_CONTROLS:
            parts.append(f"\\u{code:04x}")
        else:
            parts.append(char)
    return "".join(parts)


def parse_timestamp(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _first_field(record: Mapping[str, Any], names: Sequence[str]) -> Any:
    for name in names:
        if name in record and record[name] not in (None, ""):
            return record[name]
        lowered = {str(key).lower(): key for key in record}
        key = lowered.get(name.lower())
        if key is not None and record[key] not in (None, ""):
            return record[key]
    return None


def _as_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def is_error_status(status: str | None, record: Mapping[str, Any]) -> bool:
    if status is None:
        for key in ("error", "errorCode", "failureReason"):
            if record.get(key) not in (None, "", 0, "0"):
                return True
        return False
    lowered = status.lower()
    if lowered in ERROR_TOKENS or any(token in lowered for token in ERROR_TOKENS):
        return True
    if lowered in {"success", "succeeded", "ok", "0", "200"}:
        return False
    # Cloud sign-in logs often use numeric result codes; non-zero is a failure.
    return bool(status.isdigit() and status != "0")


def parse_jsonl(text: str) -> list[TriageEvent]:
    events: list[TriageEvent] = []
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON on line {line_number}: {exc.msg}") from exc
        except RecursionError:
            print(
                f"error: invalid JSON on line {line_number}: too deeply nested",
                file=sys.stderr,
            )
            continue
        if not isinstance(payload, dict):
            raise ValueError(f"line {line_number} is not a JSON object")
        status = _as_text(_first_field(payload, STATUS_FIELDS))
        events.append(
            TriageEvent(
                line_number=line_number,
                raw=payload,
                timestamp=parse_timestamp(_first_field(payload, TIME_FIELDS)),
                actor=_as_text(_first_field(payload, ACTOR_FIELDS)),
                source_ip=_as_text(_first_field(payload, IP_FIELDS)),
                event_type=_as_text(_first_field(payload, EVENT_FIELDS)),
                status=status,
                is_error=is_error_status(status, payload),
            )
        )
    return events


def _parse_filters(filters: Sequence[str]) -> list[tuple[str, str]]:
    parsed: list[tuple[str, str]] = []
    for item in filters:
        if "=" not in item:
            raise ValueError(f"invalid --filter {item!r}; expected FIELD=VALUE")
        field, value = item.split("=", 1)
        field = field.strip()
        if not field:
            raise ValueError(f"invalid --filter {item!r}; field name is empty")
        parsed.append((field, value))
    return parsed


def _field_equals(record: Mapping[str, Any], field: str, expected: str) -> bool:
    if field in record:
        return str(record[field]) == expected
    lowered = {str(key).lower(): key for key in record}
    key = lowered.get(field.lower())
    if key is None:
        return False
    return str(record[key]) == expected


def filter_events(
    events: Iterable[TriageEvent],
    *,
    filters: Sequence[tuple[str, str]] = (),
    since: datetime | None = None,
    until: datetime | None = None,
    status: str | None = None,
) -> list[TriageEvent]:
    matched: list[TriageEvent] = []
    for event in events:
        if since and (event.timestamp is None or event.timestamp < since):
            continue
        if until and (event.timestamp is None or event.timestamp > until):
            continue
        if status is not None and (event.status or "").lower() != status.lower():
            continue
        if any(not _field_equals(event.raw, field, value) for field, value in filters):
            continue
        matched.append(event)
    return matched


def _top_counts(values: Iterable[str | None], limit: int) -> list[dict[str, Any]]:
    counter = Counter(value for value in values if value)
    return [{"value": value, "count": count} for value, count in counter.most_common(limit)]


def rare_event_types(events: Sequence[TriageEvent], rare_max: int) -> list[dict[str, Any]]:
    counter = Counter(event.event_type for event in events if event.event_type)
    rare = [
        {"value": value, "count": count}
        for value, count in sorted(counter.items(), key=lambda item: (item[1], item[0]))
        if count <= rare_max
    ]
    return rare


def detect_error_bursts(
    events: Sequence[TriageEvent],
    *,
    window_seconds: int,
    threshold: int,
) -> list[dict[str, Any]]:
    grouped: dict[str, list[datetime]] = defaultdict(list)
    for event in events:
        if not event.is_error or event.timestamp is None:
            continue
        keys = []
        if event.actor:
            keys.append(f"actor:{event.actor}")
        if event.source_ip:
            keys.append(f"source_ip:{event.source_ip}")
        if not keys:
            keys.append("unattributed")
        for key in keys:
            grouped[key].append(event.timestamp)

    bursts: list[dict[str, Any]] = []
    for key, stamps in grouped.items():
        stamps.sort()
        left = 0
        best: dict[str, Any] | None = None
        for right, stamp in enumerate(stamps):
            while (stamp - stamps[left]).total_seconds() > window_seconds:
                left += 1
            count = right - left + 1
            if count >= threshold and (best is None or count > best["count"]):
                best = {
                    "key": key,
                    "count": count,
                    "window_start": stamps[left].isoformat().replace("+00:00", "Z"),
                    "window_end": stamp.isoformat().replace("+00:00", "Z"),
                    "window_seconds": window_seconds,
                }
        if best is not None:
            bursts.append(best)
    bursts.sort(key=lambda item: (-item["count"], item["key"]))
    return bursts


def summarize(
    events: Sequence[TriageEvent],
    *,
    total_events: int,
    top: int,
    rare_max: int,
    burst_window: int,
    burst_threshold: int,
) -> dict[str, Any]:
    return {
        "total_events": total_events,
        "matched_events": len(events),
        "error_events": sum(1 for event in events if event.is_error),
        "top_actors": _top_counts((event.actor for event in events), top),
        "top_source_ips": _top_counts((event.source_ip for event in events), top),
        "rare_event_types": rare_event_types(events, rare_max),
        "error_bursts": detect_error_bursts(
            events, window_seconds=burst_window, threshold=burst_threshold
        ),
    }


def format_text(summary: Mapping[str, Any]) -> str:
    lines = [
        f"total_events: {summary['total_events']}",
        f"matched_events: {summary['matched_events']}",
        f"error_events: {summary['error_events']}",
        "top_actors:",
    ]
    if summary["top_actors"]:
        lines.extend(
            f"  {escape_terminal_text(str(item['value']))}: {item['count']}"
            for item in summary["top_actors"]
        )
    else:
        lines.append("  (none)")
    lines.append("top_source_ips:")
    if summary["top_source_ips"]:
        lines.extend(
            f"  {escape_terminal_text(str(item['value']))}: {item['count']}"
            for item in summary["top_source_ips"]
        )
    else:
        lines.append("  (none)")
    lines.append("rare_event_types:")
    if summary["rare_event_types"]:
        lines.extend(
            f"  {escape_terminal_text(str(item['value']))}: {item['count']}"
            for item in summary["rare_event_types"]
        )
    else:
        lines.append("  (none)")
    lines.append("error_bursts:")
    if summary["error_bursts"]:
        for item in summary["error_bursts"]:
            lines.append(
                f"  {escape_terminal_text(str(item['key']))}: {item['count']} errors "
                f"from {escape_terminal_text(str(item['window_start']))} "
                f"to {escape_terminal_text(str(item['window_end']))}"
            )
    else:
        lines.append("  (none)")
    return "\n".join(lines) + "\n"


def _read_input(path: str | None, stdin: TextIO) -> str:
    if path is None or path == "-":
        return stdin.read()
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"input file not found: {path}")
    return file_path.read_text(encoding="utf-8")


def run_log_triage(args: argparse.Namespace, stdin: TextIO | None = None) -> int:
    if args.top < 1:
        print("error: --top must be >= 1", file=sys.stderr)
        return 1
    if args.rare_max < 0:
        print("error: --rare-max must be >= 0", file=sys.stderr)
        return 1
    if args.burst_window < 1 or args.burst_threshold < 1:
        print("error: burst window and threshold must be >= 1", file=sys.stderr)
        return 1

    try:
        filters = _parse_filters(args.filter)
        since = parse_timestamp(args.since) if args.since else None
        until = parse_timestamp(args.until) if args.until else None
        if args.since and since is None:
            raise ValueError(f"invalid --since timestamp: {args.since}")
        if args.until and until is None:
            raise ValueError(f"invalid --until timestamp: {args.until}")
        text = _read_input(args.path, stdin or sys.stdin)
        events = parse_jsonl(text)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    matched = filter_events(
        events,
        filters=filters,
        since=since,
        until=until,
        status=args.status,
    )
    summary = summarize(
        matched,
        total_events=len(events),
        top=args.top,
        rare_max=args.rare_max,
        burst_window=args.burst_window,
        burst_threshold=args.burst_threshold,
    )
    if args.output_format == "json":
        sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    else:
        sys.stdout.write(format_text(summary))
    return 0
