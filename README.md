# sec-toolkit

[![Validate](https://github.com/0xctnc/sec-toolkit/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/0xctnc/sec-toolkit/actions/workflows/validate.yml)

Small Python 3.12 security operations CLI tools for IOC handling, JSONL log triage, and Sigma conversion.

`ioc-defang` and `log-triage` use only the Python standard library. `sigma-convert` is a thin wrapper around official [pySigma](https://github.com/SigmaHQ/pySigma) backends. It does not reimplement Sigma conversion.

## Installation

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.txt
python -m pip install --no-deps --no-build-isolation -e .
```

## Usage

All examples use RFC 5737 documentation addresses (`198.51.100.0/24`, `203.0.113.0/24`) and reserved example domains.

### ioc-defang

Defang, refang, and classify IPv4, IPv6, URLs, domains, and SHA-256/SHA-1/MD5 hashes. Private, loopback, link-local, and CGNAT addresses are flagged so internal IPs are not published by accident.

```bash
printf '%s\n' 'beacon 198.51.100.10 https://portal.example.com/login' | sec-toolkit ioc-defang
sec-toolkit ioc-defang indicators.txt --mode refang --format json
```

Example text output:

```text
mode: defang
count: 2
ipv4    198[.]51[.]100[.]10  normalized=198.51.100.10  scope=public  flag=public
url     hxxps://portal[.]example[.]com/login  normalized=https://portal.example.com/login  scope=n/a  flag=n/a
```

### log-triage

Summarize generic JSONL cloud audit or sign-in logs: field/time/status filters, top actors, top source IPs, rare event types, and suspicious error bursts.

```bash
sec-toolkit log-triage signins.jsonl --status failure --since 2026-03-01T12:00:00Z
sec-toolkit log-triage signins.jsonl --filter actor=user-alpha --format json
```

Recognized field aliases include `timestamp` / `createdDateTime`, `actor` / `userPrincipalName`, `source_ip` / `ipAddress`, `event_type` / `operationName`, and `status` / `resultType`.

### sigma-convert

Validate a Sigma `.yml` file or directory and convert it with:

- `pySigma-backend-kusto` for Sentinel KQL
- `pySigma-backend-splunk` for Splunk SPL

```bash
sec-toolkit sigma-convert rules/signin.yml --target kql
sec-toolkit sigma-convert rules/ --format json
sec-toolkit sigma-convert rules/signin.yml --validate-only
```

Azure sign-in rules are mapped onto the `SigninLogs` table. Windows process-creation rules use the Azure Monitor pipeline so KQL targets `SecurityEvent`. Other log sources fall back to generic Kusto output from the official backend.

## Architecture

```text
src/sec_toolkit/
  cli.py            argparse entrypoint: sec-toolkit <subcommand>
  ioc_defang.py     stdlib IOC extraction, defang/refang, private-IP flags
  log_triage.py     stdlib JSONL parsing, filters, and summaries
  sigma_convert.py  pySigma loader + official Kusto/Splunk backends
```

Pinned dependency versions live in `requirements-dev.txt`. `pySigma` is held at 1.5.1 because current `pySigma-backend-kusto` requires the 1.x API, while `pySigma-backend-splunk` 3.x requires 2.x. This repository therefore uses the latest mutually compatible official backends: Kusto 1.0.1 and Splunk 2.1.0.

PR #2 tried to take `pySigma` 2.5.0 and `pysigma-backend-splunk` 3.3.0 while leaving Kusto at 1.0.1. That set cannot install: Kusto 1.0.1 declares `pysigma<2.0.0`. PyPI and the AttackIQ Kusto backend still publish 1.0.1 as the latest release. Until a Kusto release supports pySigma 2, these pins stay on the 1.x line.

## Development

```bash
ruff check .
ruff format --check .
yamllint .
pytest -v
```

CI runs those checks plus a pinned gitleaks scan. See `.github/workflows/validate.yml`.

## License

MIT. Copyright (c) 2026 0xctnc.
