"""CLI wrapper around official pySigma Kusto and Splunk backends."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.azuremonitor import azure_monitor_pipeline
from sigma.pipelines.azuremonitor.mappings import CATEGORY_TO_TABLE_MAPPINGS
from sigma.rule import SigmaRule
from sigma.validation import SigmaValidator
from sigma.validators.core.metadata import IdentifierExistenceValidator
from sigma.validators.core.values import DoubleWildcardValidator

AZURE_SERVICE_TABLES = {
    "signinlogs": "SigninLogs",
    "auditlogs": "AuditLogs",
    "azureactivity": "AzureActivity",
}


def add_sigma_convert_parser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    parser = subparsers.add_parser(
        "sigma-convert",
        help="Validate Sigma YAML and convert it to KQL or SPL with official pySigma backends.",
    )
    parser.add_argument("path", help="Sigma .yml/.yaml file or directory of rules.")
    parser.add_argument(
        "--target",
        choices=("kql", "spl", "all"),
        default="all",
        help="Conversion target. Default: all.",
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Parse and validate rules without converting them.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        dest="output_format",
        help="Output format. Default: text.",
    )


def discover_rule_files(path: Path) -> list[Path]:
    if path.is_file():
        if path.suffix.lower() not in {".yml", ".yaml"}:
            raise ValueError(f"not a Sigma YAML file: {path}")
        return [path]
    if path.is_dir():
        files = sorted(
            candidate
            for candidate in path.rglob("*")
            if candidate.is_file() and candidate.suffix.lower() in {".yml", ".yaml"}
        )
        if not files:
            raise ValueError(f"no Sigma YAML files found in directory: {path}")
        return files
    raise FileNotFoundError(f"path not found: {path}")


def _validator() -> SigmaValidator:
    return SigmaValidator(validators=[IdentifierExistenceValidator, DoubleWildcardValidator])


def _issue_payload(issue: Any) -> dict[str, str]:
    severity = getattr(getattr(issue, "severity", None), "name", "unknown")
    return {"severity": str(severity), "message": str(issue)}


def _kusto_backend_for(rule: SigmaRule) -> KustoBackend:
    logsource = rule.logsource
    category = (logsource.category or "").lower()
    product = (logsource.product or "").lower()
    service = (logsource.service or "").lower()
    if category in CATEGORY_TO_TABLE_MAPPINGS:
        return KustoBackend(processing_pipeline=azure_monitor_pipeline())
    if product == "azure" and service in AZURE_SERVICE_TABLES:
        table = AZURE_SERVICE_TABLES[service]
        return KustoBackend(processing_pipeline=azure_monitor_pipeline(query_table=table))
    return KustoBackend()


def _convert_rule(rule: SigmaRule, target: str) -> list[str]:
    collection = SigmaCollection([rule])
    if target == "kql":
        queries = _kusto_backend_for(rule).convert(collection)
    elif target == "spl":
        queries = SplunkBackend().convert(collection)
    else:
        raise ValueError(f"unsupported target: {target}")
    return [str(query) for query in queries]


def load_rules(path: Path) -> tuple[list[tuple[Path, SigmaRule]], list[dict[str, str]]]:
    loaded: list[tuple[Path, SigmaRule]] = []
    errors: list[dict[str, str]] = []
    for rule_file in discover_rule_files(path):
        try:
            text = rule_file.read_text(encoding="utf-8")
            collection = SigmaCollection.from_yaml(text, collect_errors=True)
        except Exception as exc:  # noqa: BLE001 - CLI must report parse failures cleanly
            errors.append({"path": str(rule_file), "error": f"{type(exc).__name__}: {exc}"})
            continue
        for err in collection.errors:
            errors.append({"path": str(rule_file), "error": str(err)})
        for rule in collection.rules:
            loaded.append((rule_file, rule))
        if not collection.rules and not collection.errors:
            errors.append({"path": str(rule_file), "error": "no Sigma rules found in file"})
    return loaded, errors


def convert_path(
    path: Path,
    *,
    target: str = "all",
    validate_only: bool = False,
) -> dict[str, Any]:
    loaded, load_errors = load_rules(path)
    validator = _validator()
    results: list[dict[str, Any]] = []
    targets: tuple[str, ...] = ("kql", "spl") if target == "all" else (target,)

    for rule_file, rule in loaded:
        issues = [_issue_payload(issue) for issue in validator.validate_rule(rule)]
        item: dict[str, Any] = {
            "path": str(rule_file),
            "title": rule.title,
            "id": str(rule.id) if rule.id else None,
            "valid": True,
            "issues": issues,
            "errors": [],
        }
        if any(issue["severity"].lower() in {"high", "critical", "error"} for issue in issues):
            item["valid"] = False
        if not validate_only:
            for current in targets:
                try:
                    item[current] = _convert_rule(rule, current)
                except Exception as exc:  # noqa: BLE001 - backend errors become CLI diagnostics
                    item["valid"] = False
                    item[current] = []
                    item["errors"].append(f"{current}: {type(exc).__name__}: {exc}")
        results.append(item)

    ok = not load_errors and all(item["valid"] and not item["errors"] for item in results)
    if not results and not load_errors:
        ok = False
        load_errors.append({"path": str(path), "error": "no Sigma rules found"})
    return {
        "ok": ok,
        "target": target,
        "validate_only": validate_only,
        "rule_count": len(results),
        "errors": load_errors,
        "results": results,
    }


def _indent_queries(queries: list[str]) -> list[str]:
    if not queries:
        return ["  (none)"]
    indented: list[str] = []
    for query in queries:
        query_lines = query.splitlines() or [""]
        indented.extend(f"  {line}" if line else "" for line in query_lines)
    return indented


def format_text(payload: dict[str, Any]) -> str:
    lines = [
        f"ok: {str(payload['ok']).lower()}",
        f"rule_count: {payload['rule_count']}",
        f"target: {payload['target']}",
    ]
    for error in payload["errors"]:
        lines.append(f"error: {error['path']}: {error['error']}")
    for item in payload["results"]:
        lines.append("")
        lines.append(f"rule: {item['title'] or '(untitled)'}")
        lines.append(f"path: {item['path']}")
        if item["id"]:
            lines.append(f"id: {item['id']}")
        if item["issues"]:
            lines.append("issues:")
            for issue in item["issues"]:
                lines.append(f"  [{issue['severity']}] {issue['message']}")
        for error in item["errors"]:
            lines.append(f"error: {error}")
        if payload["validate_only"]:
            lines.append(f"valid: {str(item['valid']).lower()}")
            continue
        if "kql" in item:
            lines.append("kql:")
            lines.extend(_indent_queries(item["kql"]))
        if "spl" in item:
            lines.append("spl:")
            lines.extend(_indent_queries(item["spl"]))
    return "\n".join(lines) + "\n"


def run_sigma_convert(args: argparse.Namespace) -> int:
    try:
        payload = convert_path(
            Path(args.path),
            target=args.target,
            validate_only=args.validate_only,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.output_format == "json":
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        sys.stdout.write(format_text(payload))
    return 0 if payload["ok"] else 1
