"""Unit tests for IOC defang, refang, classification, and private-IP flags."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path

import pytest

from sec_toolkit.cli import main
from sec_toolkit.ioc_defang import classify_ip, extract_indicators, refang_text

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
EMPTY_SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e"


def test_refang_restores_common_spellings() -> None:
    text = "hxxps://portal[.]example[.]com and 198.51.100[.]10"
    assert "https://portal.example.com" in refang_text(text)
    assert "198.51.100.10" in refang_text(text)


def test_extracts_and_classifies_mixed_iocs() -> None:
    text = (
        "Contact 198.51.100.10 via https://portal.example.com/login "
        f"hash {EMPTY_SHA256} host updates.example.net ipv6 2001:db8::10"
    )
    indicators = extract_indicators(text, mode="defang")
    types = {item.type for item in indicators}
    assert types >= {"ipv4", "url", "sha256", "domain", "ipv6"}
    ipv4 = next(item for item in indicators if item.type == "ipv4")
    assert ipv4.normalized == "198.51.100.10"
    assert ipv4.value == "198[.]51[.]100[.]10"
    assert ipv4.private is False
    url = next(item for item in indicators if item.type == "url")
    assert url.value.startswith("hxxps://")
    sha256 = next(item for item in indicators if item.type == "sha256")
    assert sha256.value == EMPTY_SHA256


def test_classifies_sha1_and_md5() -> None:
    indicators = extract_indicators(f"{EMPTY_SHA1} {EMPTY_MD5}")
    types = {item.type: item.normalized for item in indicators}
    assert types["sha1"] == EMPTY_SHA1
    assert types["md5"] == EMPTY_MD5


@pytest.mark.parametrize(
    ("address", "scope"),
    [
        ("10.0.0.8", "rfc1918"),
        ("172.16.5.4", "rfc1918"),
        ("192.168.10.20", "rfc1918"),
        ("127.0.0.1", "loopback"),
        ("169.254.10.20", "link-local"),
        ("100.64.1.2", "cgnat"),
        ("::1", "loopback"),
        ("fe80::1", "link-local"),
    ],
)
def test_private_and_special_scopes(address: str, scope: str) -> None:
    private, detected = classify_ip(address)
    assert private is True
    assert detected == scope


def test_documentation_addresses_are_public() -> None:
    private, scope = classify_ip("198.51.100.10")
    assert private is False
    assert scope == "public"
    private, scope = classify_ip("203.0.113.25")
    assert private is False
    assert scope == "public"


def test_cli_flags_private_ip_in_text(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", StringIO("beacon to 10.0.0.8 and 198.51.100.10\n"))
    assert main(["ioc-defang"]) == 0
    output = capsys.readouterr().out
    assert "10[.]0[.]0[.]8" in output
    assert "WARNING" in output
    assert "rfc1918" in output
    assert "198[.]51[.]100[.]10" in output


def test_cli_json_from_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "iocs.txt"
    sample.write_text("hxxps://portal[.]example[.]com 203.0.113[.]25\n", encoding="utf-8")
    assert main(["ioc-defang", str(sample), "--mode", "refang", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["mode"] == "refang"
    values = {item["normalized"] for item in payload["iocs"]}
    assert "https://portal.example.com" in values
    assert "203.0.113.25" in values


def test_cli_missing_file(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["ioc-defang", "missing-iocs.txt"]) == 1
    err = capsys.readouterr().err
    assert "not found" in err


def test_cli_empty_input(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", StringIO(""))
    assert main(["ioc-defang", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 0
    assert payload["iocs"] == []
