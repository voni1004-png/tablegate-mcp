"""FastMCP stdio server for tablegate-mcp."""

from __future__ import annotations

import json
import logging
import sys

from mcp.server.fastmcp import FastMCP

from . import service as svc
from .sanitize import table_sanitize_export as _sanitize

logging.basicConfig(stream=sys.stderr, level=logging.WARNING)

mcp = FastMCP("tablegate-mcp")


def _dump(res: dict) -> str:
    return json.dumps(res, ensure_ascii=False, indent=2)


def _call(tool: str, fn, **kw) -> str:
    return _dump(svc.run_guarded(tool, fn, **kw))


@mcp.tool()
def table_profile_safe(path: str, format: str = "auto", encoding: str = "auto", delimiter: str = "auto", has_header: bool = True, max_sample_rows: int | None = None, include_shape_patterns: bool = True, verbose: bool = False, max_issues: int | None = None) -> str:
    """Profile a CSV/TSV/JSONL file WITHOUT returning raw cell values: row/column counts, encoding/BOM, delimiter, null rates, inferred types, shape patterns (e.g. dddd-dd-dd) and outlier summaries. Columns suspected to contain PII never expose min/max/sample values. Use this instead of opening the data file directly."""
    return _call("table_profile_safe", svc.table_profile_safe, path=path, format=format, encoding=encoding, delimiter=delimiter, has_header=has_header, max_sample_rows=max_sample_rows, include_shape_patterns=include_shape_patterns, verbose=verbose, max_issues=max_issues)


@mcp.tool()
def table_audit_structure(path: str, format: str = "auto", encoding: str = "auto", delimiter: str = "auto", has_header: bool = True, check_mojibake: bool = True, check_formula_injection: bool = True, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Audit table structure: CP949/EUC-KR vs UTF-8 encoding, BOM, mojibake, broken quotes, ragged rows, duplicate/empty headers, NUL bytes, mixed line endings, blank lines, JSONL parse errors/non-object records/duplicate keys, and spreadsheet formula-injection cells."""
    return _call("table_audit_structure", svc.table_audit_structure, path=path, format=format, encoding=encoding, delimiter=delimiter, has_header=has_header, check_mojibake=check_mojibake, check_formula_injection=check_formula_injection, strict=strict, verbose=verbose, max_issues=max_issues)


@mcp.tool()
def table_validate_schema(path: str, schema: dict | None = None, schema_path: str | None = None, format: str = "auto", encoding: str = "auto", delimiter: str = "auto", has_header: bool = True, strict_columns: bool | None = None, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Validate rows against a column contract (inline `schema` object or `schema_path` JSON file): required columns/values, type, minimum/maximum, pattern, unique, enum, date_format. Violating values are always masked in the report."""
    return _call("table_validate_schema", svc.table_validate_schema, path=path, schema=schema, schema_path=schema_path, format=format, encoding=encoding, delimiter=delimiter, has_header=has_header, strict_columns=strict_columns, strict=strict, verbose=verbose, max_issues=max_issues)


@mcp.tool()
def table_scan_pii(path: str, format: str = "auto", encoding: str = "auto", delimiter: str = "auto", has_header: bool = True, detectors: list[str] | None = None, min_confidence: str = "medium", use_column_hints: bool = True, include_private_ip: bool = False, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Detect PII locally (Korean RRN/FRN with checksum, business registration number checksum, mobile/landline, bank account by context; email, credit card with Luhn, IPv4/IPv6). Zero-Leak: returns only masked previews, row/column locations and counts, never raw values. detectors: kr_rrn, kr_frn, kr_brn, kr_mobile, kr_landline, kr_bank_account, email, credit_card, ipv4, ipv6."""
    return _call("table_scan_pii", svc.table_scan_pii, path=path, format=format, encoding=encoding, delimiter=delimiter, has_header=has_header, detectors=detectors, min_confidence=min_confidence, use_column_hints=use_column_hints, include_private_ip=include_private_ip, strict=strict, verbose=verbose, max_issues=max_issues)


@mcp.tool()
def table_sanitize_export(path: str, output_path: str, format: str = "auto", encoding: str = "auto", delimiter: str = "auto", has_header: bool = True, mode: str = "tokenize", auto_detect_pii: bool = True, detectors: list[str] | None = None, min_confidence: str = "medium", column_actions: dict[str, str] | None = None, hmac_key_env: str | None = None, token_prefix: str = "TOK_", token_hex_len: int = 20, output_encoding: str = "utf-8", formula_injection: str = "smart", dry_run: bool = True, allow_overwrite: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Write a safe working copy: normalise encoding to UTF-8 and replace detected PII (or columns named in column_actions: mask/tokenize/redact/drop/keep) with deterministic HMAC tokens, masks or redaction labels; neutralise spreadsheet formula injection. dry_run=true by default (no write); overwriting an existing output requires allow_overwrite=true; writes are atomic."""
    return _call("table_sanitize_export", _sanitize, path=path, output_path=output_path, format=format, encoding=encoding, delimiter=delimiter, has_header=has_header, mode=mode, auto_detect_pii=auto_detect_pii, detectors=detectors, min_confidence=min_confidence, column_actions=column_actions, hmac_key_env=hmac_key_env, token_prefix=token_prefix, token_hex_len=token_hex_len, output_encoding=output_encoding, formula_injection=formula_injection, dry_run=dry_run, allow_overwrite=allow_overwrite, verbose=verbose, max_issues=max_issues)


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
