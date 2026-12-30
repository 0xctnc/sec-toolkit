"""Defang, refang, and classify indicators of compromise."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TextIO

# Common defang spellings. Order matters: longer tokens first.
_REFANG_REPLACEMENTS: tuple[tuple[str, str], ...] = (
    ("[.]", "."),
    ("(.)", "."),
    ("{.}", "."),
    ("[dot]", "."),
    ("(dot)", "."),
    ("[:]", ":"),
    ("[://]", "://"),
    ("[:]//", "://"),
    ("hxxps", "https"),
    ("hxxp", "http"),
    ("hXXps", "https"),
    ("hXXp", "http"),
    ("meow", "http"),
)

_SHA256_RE = re.compile(r"\b[A-Fa-f0-9]{64}\b")
_SHA1_RE = re.compile(r"\b[A-Fa-f0-9]{40}\b")
_MD5_RE = re.compile(r"\b[A-Fa-f0-9]{32}\b")
_URL_RE = re.compile(
    r"\b(?:https?|hxxps?|hXXps?)://[^\s<>\"']+",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IPV6_RE = re.compile(
    r"\b(?:(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}"
    r"|(?:[A-Fa-f0-9]{1,4}:){1,7}:"
    r"|(?:[A-Fa-f0-9]{1,4}:){1,6}:[A-Fa-f0-9]{1,4}"
    r"|(?:[A-Fa-f0-9]{1,4}:){1,5}(?::[A-Fa-f0-9]{1,4}){1,2}"
    r"|(?:[A-Fa-f0-9]{1,4}:){1,4}(?::[A-Fa-f0-9]{1,4}){1,3}"
    r"|(?:[A-Fa-f0-9]{1,4}:){1,3}(?::[A-Fa-f0-9]{1,4}){1,4}"
    r"|(?:[A-Fa-f0-9]{1,4}:){1,2}(?::[A-Fa-f0-9]{1,4}){1,5}"
    r"|[A-Fa-f0-9]{1,4}:(?::[A-Fa-f0-9]{1,4}){1,6}"
    r"|:(?::[A-Fa-f0-9]{1,4}){1,7}"
    r"|::(?:[Ff]{4}:)?(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
    r"|(?:[A-Fa-f0-9]{1,4}:){1,4}:(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d))\b"
)
_WORD_RE = re.compile(r"\w")


@dataclass(frozen=True)
class _DomainMatch:
    start: int
    end: int
    value: str

    def span(self) -> tuple[int, int]:
        return self.start, self.end

    def group(self, _index: int = 0) -> str:
        return self.value


_RFC1918 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_LOOPBACK_V4 = ipaddress.ip_network("127.0.0.0/8")
_LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")
_LOOPBACK_V6 = ipaddress.ip_network("::1/128")
_LINK_LOCAL_V6 = ipaddress.ip_network("fe80::/10")


@dataclass(frozen=True)
class Indicator:
    original: str
    normalized: str
    value: str
    type: str
    private: bool
    scope: str
    start: int
    end: int


def add_ioc_defang_parser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    parser = subparsers.add_parser(
        "ioc-defang",
        help="Defang, refang, and classify IOCs from stdin or a file.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        help="Input file. Reads stdin when omitted.",
    )
    parser.add_argument(
        "--mode",
        choices=("defang", "refang"),
        default="defang",
        help="Transform direction. Default: defang.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        dest="output_format",
        help="Output format. Default: text.",
    )


def refang_text(text: str) -> str:
    """Restore common defanged IOC spellings to a comparable form."""
    restored = text
    for src, dst in _REFANG_REPLACEMENTS:
        restored = restored.replace(src, dst)
        restored = restored.replace(src.upper(), dst)
    return restored


def classify_ip(value: str) -> tuple[bool, str]:
    """Return whether an address is non-public and a scope label."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False, "unknown"

    if isinstance(address, ipaddress.IPv4Address):
        if address in _LOOPBACK_V4:
            return True, "loopback"
        if address in _LINK_LOCAL_V4:
            return True, "link-local"
        if address in _CGNAT:
            return True, "cgnat"
        if any(address in network for network in _RFC1918):
            return True, "rfc1918"
        if address.is_multicast:
            return True, "multicast"
        if address.is_unspecified:
            return True, "unspecified"
        return False, "public"

    if address in _LOOPBACK_V6:
        return True, "loopback"
    if address in _LINK_LOCAL_V6:
        return True, "link-local"
    if address.is_private:
        return True, "unique-local"
    if address.is_multicast:
        return True, "multicast"
    if address.is_unspecified:
        return True, "unspecified"
    return False, "public"


def defang_value(ioc_type: str, value: str) -> str:
    if ioc_type in {"sha256", "sha1", "md5"}:
        return value
    if ioc_type == "url":
        defanged = value.replace("https://", "hxxps://").replace("http://", "hxxp://")
        defanged = defanged.replace("HTTPS://", "hxxps://").replace("HTTP://", "hxxp://")
        return defanged.replace(".", "[.]")
    if ioc_type == "ipv6":
        return value.replace(":", "[:]")
    if ioc_type in {"ipv4", "domain"}:
        return value.replace(".", "[.]")
    return value


def _overlaps(start: int, end: int, spans: Iterable[tuple[int, int]]) -> bool:
    return any(start < other_end and end > other_start for other_start, other_end in spans)


def _valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def _valid_ipv6(value: str) -> bool:
    try:
        ipaddress.IPv6Address(value)
    except ValueError:
        return False
    return True


def _is_word_char(char: str) -> bool:
    return _WORD_RE.fullmatch(char) is not None


def _is_ascii_alnum(char: str) -> bool:
    return ("A" <= char <= "Z") or ("a" <= char <= "z") or ("0" <= char <= "9")


def _is_ascii_alpha(char: str) -> bool:
    return ("A" <= char <= "Z") or ("a" <= char <= "z")


def _parse_domain_label(text: str, index: int) -> int | None:
    length = len(text)
    if index >= length or not _is_ascii_alnum(text[index]):
        return None
    end = index + 1
    limit = min(length, index + 63)
    while end < limit and (_is_ascii_alnum(text[end]) or text[end] == "-"):
        end += 1
    while end > index + 1 and text[end - 1] == "-":
        end -= 1
    return end


def _parse_domain_tld(text: str, index: int) -> int | None:
    length = len(text)
    if index >= length or not _is_ascii_alpha(text[index]):
        return None
    end = index + 1
    limit = min(length, index + 63)
    while end < limit and _is_ascii_alpha(text[end]):
        end += 1
    while end - index >= 2:
        if end == length or not _is_word_char(text[end]):
            return end
        end -= 1
    return None


def _can_start_domain(text: str, index: int) -> bool:
    if index >= len(text) or not _is_ascii_alnum(text[index]):
        return False
    return not (index > 0 and _is_word_char(text[index - 1]))


def _parse_domain_chain(text: str, start: int) -> list[tuple[int, int]]:
    labels: list[tuple[int, int]] = []
    pos = start
    length = len(text)
    while True:
        end = _parse_domain_label(text, pos)
        if end is None:
            break
        labels.append((pos, end))
        if end < length and text[end] == ".":
            pos = end + 1
            continue
        break
    return labels


def _iter_domain_matches(text: str) -> Iterable[_DomainMatch]:
    """Yield domain matches equivalent to the historical regex, in linear time."""
    index = 0
    length = len(text)
    while index < length:
        if not _can_start_domain(text, index):
            index += 1
            continue
        labels = _parse_domain_chain(text, index)
        if len(labels) < 2:
            index += 1
            continue
        tld_ends = [_parse_domain_tld(text, start) for start, _end in labels]
        rightmost: list[int | None] = [None] * (len(labels) + 1)
        for label_index in range(len(labels) - 1, -1, -1):
            if rightmost[label_index + 1] is not None:
                rightmost[label_index] = rightmost[label_index + 1]
            elif tld_ends[label_index] is not None:
                rightmost[label_index] = label_index
        search_from = index
        matched = False
        last_end = index
        for start_index, (label_start, _label_end) in enumerate(labels):
            if label_start < search_from or not _can_start_domain(text, label_start):
                continue
            tld_index = rightmost[start_index + 1]
            if tld_index is None:
                continue
            match_end = tld_ends[tld_index]
            if match_end is None:
                continue
            yield _DomainMatch(label_start, match_end, text[label_start:match_end])
            matched = True
            search_from = match_end
            last_end = match_end
        index = last_end if matched else max(index + 1, labels[-1][1])


def extract_indicators(text: str, mode: str = "defang") -> list[Indicator]:
    """Extract and classify IOCs from free-form text."""
    searchable = refang_text(text)
    occupied: list[tuple[int, int]] = []
    found: list[Indicator] = []

    def add(ioc_type: str, match: re.Match[str], normalized: str | None = None) -> None:
        start, end = match.span()
        if _overlaps(start, end, occupied):
            return
        original = match.group(0)
        canon = normalized if normalized is not None else original
        private = False
        scope = "n/a"
        if ioc_type in {"ipv4", "ipv6"}:
            private, scope = classify_ip(canon)
        elif ioc_type == "url":
            host = _url_host(canon)
            if host:
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    scope = "n/a"
                else:
                    private, scope = classify_ip(host)
        value = defang_value(ioc_type, canon) if mode == "defang" else canon
        found.append(
            Indicator(
                original=original,
                normalized=canon,
                value=value,
                type=ioc_type,
                private=private,
                scope=scope,
                start=start,
                end=end,
            )
        )
        occupied.append((start, end))

    for match in _URL_RE.finditer(searchable):
        url = match.group(0).rstrip(".,);]")
        add("url", match, url)

    for match in _IPV6_RE.finditer(searchable):
        candidate = match.group(0)
        if _valid_ipv6(candidate):
            add("ipv6", match, str(ipaddress.IPv6Address(candidate)))

    for match in _IPV4_RE.finditer(searchable):
        candidate = match.group(0)
        if _valid_ipv4(candidate):
            add("ipv4", match, candidate)

    for match in _SHA256_RE.finditer(searchable):
        add("sha256", match, match.group(0).lower())
    for match in _SHA1_RE.finditer(searchable):
        add("sha1", match, match.group(0).lower())
    for match in _MD5_RE.finditer(searchable):
        add("md5", match, match.group(0).lower())

    for match in _iter_domain_matches(searchable):
        domain = match.group(0).rstrip(".").lower()
        if _valid_ipv4(domain):
            continue
        add("domain", match, domain)

    found.sort(key=lambda item: item.start)
    return found


def _url_host(url: str) -> str | None:
    without_scheme = re.sub(r"^[A-Za-z]+://", "", url)
    hostport = without_scheme.split("/", 1)[0]
    hostport = hostport.split("?", 1)[0]
    if hostport.startswith("["):
        end = hostport.find("]")
        if end != -1:
            return hostport[1:end]
    if hostport.count(":") == 1:
        host, _port = hostport.rsplit(":", 1)
        return host
    return hostport or None


def _read_input(path: str | None, stdin: TextIO) -> str:
    if path is None or path == "-":
        return stdin.read()
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"input file not found: {path}")
    return file_path.read_text(encoding="utf-8")


def format_text(indicators: list[Indicator], mode: str) -> str:
    if not indicators:
        return "No indicators found.\n"
    lines = [f"mode: {mode}", f"count: {len(indicators)}"]
    for item in indicators:
        if item.private:
            private_flag = "private"
        elif item.scope == "public":
            private_flag = "public"
        else:
            private_flag = item.scope
        lines.append(
            f"{item.type:7} {item.value}  normalized={item.normalized}  "
            f"scope={item.scope}  flag={private_flag}"
        )
        if item.private:
            lines.append(
                f"         WARNING: {item.normalized} is a {item.scope} address; "
                "do not publish internal IPs."
            )
    return "\n".join(lines) + "\n"


def format_json(indicators: list[Indicator], mode: str) -> str:
    payload = {
        "mode": mode,
        "count": len(indicators),
        "private_count": sum(1 for item in indicators if item.private),
        "iocs": [
            {key: value for key, value in asdict(item).items() if key not in {"start", "end"}}
            for item in indicators
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def run_ioc_defang(args: argparse.Namespace, stdin: TextIO | None = None) -> int:
    try:
        text = _read_input(args.path, stdin or sys.stdin)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    indicators = extract_indicators(text, mode=args.mode)
    rendered = (
        format_json(indicators, args.mode)
        if args.output_format == "json"
        else format_text(indicators, args.mode)
    )
    sys.stdout.write(rendered)
    return 0
