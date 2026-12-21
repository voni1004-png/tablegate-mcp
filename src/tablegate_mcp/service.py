"""Tool implementations shared by the MCP server and the CLI."""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import math
import os
import re
import secrets
from collections import Counter

from . import pii
from .schema import SchemaError, load_schema, validate_table
from .security import SecurityError, atomic_write_bytes, relative_display, resolve_input_file, resolve_output_file
from .tableio import Record, Table, load_table

SCHEMA_VERSION = "1.0.0"
DEFAULT_LIMIT = 20
COLUMN_LIST_LIMIT = 200
_COLUMN_LIST_KEYS = {"columns", "affected_columns", "header", "extra_columns", "missing_required_columns", "columns_dropped", "duplicate_headers", "high_null_columns", "constant_columns", "pii_suspected_columns"}


def _strings(obj, out: list) -> None:
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                out.append(k)
            _strings(v, out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _strings(v, out)
    elif isinstance(obj, float):
        if obj.is_integer() and abs(obj) < 1e18:
            out.append(str(int(obj)))
        out.append(repr(obj))
    elif isinstance(obj, int) and not isinstance(obj, bool):
        out.append(str(obj))


def leaks(res: dict, leak: "LeakContext") -> bool:
    """True if any tracked raw sensitive value appears anywhere in the dynamic content of res."""
    parts: list = []
    _strings(res, parts)
    blob = "\n".join(parts)
    return any(v in blob for v in leak.values)
VERBOSE_LIMIT = 200

_EPHEMERAL_KEY = secrets.token_bytes(32)

_INT_RE = re.compile(r"^[+-]?\d+$")
_FLOAT_RE = re.compile(r"^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$")
_DATE_RES = [
    re.compile(r"^\d{4}-\d{2}-\d{2}$"),
    re.compile(r"^\d{4}/\d{2}/\d{2}$"),
    re.compile(r"^\d{4}\.\d{2}\.\d{2}$"),
    re.compile(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2})?"),
]
_FORMULA_NUM_RE = re.compile(r"^[+-]?\d+(?:,\d{3})*(?:\.\d+)?%?$")


_ENVELOPE_WORDS = frozenset(
    "required location severity message schema version status summary counts issues truncated warning warnings error errors column columns header string integer number boolean nullable unique pattern minimum maximum length format detected findings masked preview sample samples profile audit validate sanitize output input missing extra duplicate encoding delimiter rows value values passed failed total file files line lines field fields record records".split()
)


class LeakContext:
    """Collects raw sensitive strings seen during a call for the output leak guard."""

    def __init__(self) -> None:
        self.values: set[str] = set()

    def add(self, v: str, kind: str | None = None) -> None:
        v = v.strip()
        # Very short generic words ("false", "mask", "true") collide with envelope vocabulary
        # and carry no identifying information, so only values of 4+ chars are tracked,
        # and alphabetic-only values must be reasonably long.
        if len(v) < 4:
            return
        if v.isalpha() and len(v) < 8:
            return
        # Plain words/short numbers that are also envelope vocabulary or counters
        # ("required", "location", "1000") would suppress harmless responses.
        if v.lower() in _ENVELOPE_WORDS or (v.isdigit() and len(v) < 7):
            return
        self.values.add(v)
        d = "".join(c for c in v if c.isdigit())
        if len(d) >= 7 and d != v:
            self.values.add(d)


def issue(code: str, severity: str, file: str | None, row: int | None, line: int | None, column: str | None, message: str, hint: str) -> dict:
    return {
        "code": code,
        "severity": severity,
        "location": {"file": file, "row": row, "line": line, "column": column},
        "message": message,
        "fix_hint": hint,
    }


def _cap(verbose: bool, max_issues: int | None) -> int:
    lim = VERBOSE_LIMIT if verbose else DEFAULT_LIMIT
    if isinstance(max_issues, int) and max_issues > 0:
        lim = min(lim, max_issues)
    return lim


def envelope(tool: str, issues: list[dict], summary: dict, data: dict, next_action: str, strict: bool, verbose: bool, max_issues: int | None = None, leak: LeakContext | None = None) -> dict:
    has_err = any(i["severity"] == "error" for i in issues)
    has_warn = any(i["severity"] == "warning" for i in issues)
    if has_err or (strict and has_warn):
        status = "FAIL"
    elif has_warn:
        status = "WARN"
    else:
        status = "PASS"
    lim = _cap(verbose, max_issues)
    truncated = False
    out_issues = issues
    if len(issues) > lim:
        out_issues = issues[:lim]
        truncated = True
    data = dict(data)
    for k, v in list(data.items()):
        cap_k = max(lim, COLUMN_LIST_LIMIT) if k in _COLUMN_LIST_KEYS else lim
        if isinstance(v, list) and len(v) > cap_k:
            data[k] = v[:cap_k]
            truncated = True
    counts = summary.setdefault("counts", {})
    counts.setdefault("error_count", sum(1 for i in issues if i["severity"] == "error"))
    counts.setdefault("warning_count", sum(1 for i in issues if i["severity"] == "warning"))
    counts.setdefault("issue_count_total", len(issues))
    res = {
        "schema_version": SCHEMA_VERSION,
        "ok": status != "FAIL",
        "tool": tool,
        "status": status,
        "summary": summary,
        "issues": out_issues,
        "data": data,
        "next_action": next_action,
        "truncated": truncated,
    }
    if leak is not None and leak.values and leaks(res, leak):
        return {
                    "schema_version": SCHEMA_VERSION,
                    "ok": False,
                    "tool": tool,
                    "status": "FAIL",
                    "summary": {"headline": "Output suppressed by the Zero-Leak guard.", "counts": {}},
                    "issues": [issue("TBL_S010", "error", None, None, None, None, "The response was discarded because it could expose a raw sensitive value.", "Report this as a bug without sharing file contents.")],
                    "data": {},
                    "next_action": "Do not retry with verbose output; inspect the file locally without pasting values into chat.",
                    "truncated": False,
                }
    return res


def error_envelope(tool: str, code: str, message: str, hint: str = "") -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": False,
        "tool": tool,
        "status": "FAIL",
        "summary": {"headline": message, "counts": {"error_count": 1, "warning_count": 0}},
        "issues": [issue(code, "error", None, None, None, None, message, hint or "Check the path, allowed directories and input options.")],
        "data": {},
        "next_action": hint or "Fix the reported input problem and call the tool again.",
        "truncated": False,
    }


def run_guarded(tool: str, fn, **kw) -> dict:
    try:
        return fn(**kw)
    except SecurityError as e:
        return error_envelope(tool, e.code, e.message, e.hint)
    except SchemaError as e:
        return error_envelope(tool, "TBL_E210", e.message, e.hint)
    except Exception:
        return error_envelope(tool, "TBL_E999", "Internal error while processing the request.")


def protect_headers(t: Table, leak: "LeakContext | None" = None) -> list[dict]:
    """Mask PII that appears in header names / JSONL keys (in place) and return warning issues.

    A header row that is really a data row (has_header=true on a headerless file) or a JSONL
    key that is itself an identifier would otherwise be echoed verbatim in every response.
    """
    issues: list[dict] = []
    hits = 0
    new_header: list[str] = []
    used: set[str] = set()
    for h in t.header:
        fs = pii.scan_cell(h, None, "", None, True, False)
        fs = [f for f in fs if pii.CONF_RANK[f.confidence] >= 1]
        if fs:
            hits += 1
            if leak is not None:
                for f in fs:
                    leak.add(h[f.start : f.end])
                leak.add(h)
            masked = h
            for f in sorted(fs, key=lambda f: -f.start):
                masked = masked[: f.start] + pii.mask_value(h[f.start : f.end], f.type) + masked[f.end :]
            base = masked
            k = 2
            while masked in used:
                masked = f"{base}__{k}"
                k += 1
            new_header.append(masked)
        else:
            new_header.append(h)
        used.add(new_header[-1])
    if hits:
        t.header = new_header
        t.duplicate_headers = []
        issues.append(issue("TBL_W112", "warning", t.display_name, None, 1 if t.fmt != "jsonl" else None, None, f"{hits} column name(s)/key(s) look like they contain PII and are shown masked.", "If the first row is data rather than a header, rerun with has_header=false."))
    return issues


def _struct_issues(t: Table) -> list[dict]:
    out = []
    for s in t.issues:
        out.append(issue(s.code, s.severity, t.display_name, s.row, s.line, s.column, s.message, s.hint))
    return out


def _file_info(t: Table, size: int | None = None) -> dict:
    return {
        "file": t.display_name,
        "format": t.fmt,
        "encoding": t.encoding.encoding,
        "encoding_confidence": t.encoding.confidence,
        "has_bom": t.encoding.has_bom,
        "line_ending": t.line_ending,
        "delimiter": ("\\t" if t.delimiter == "\t" else t.delimiter),
    }


def _columns(t: Table) -> list[tuple[int, str]]:
    return list(enumerate(t.header))


def _cell(rec: Record, i: int) -> str:
    return rec.cells[i] if i < len(rec.cells) else ""


def _row_context(t: Table, rec: Record, skip: int) -> str:
    cached = getattr(rec, "_ctx", None)
    if cached is None:
        cached = " ".join(rec.cells)[:4000]
        try:
            object.__setattr__(rec, "_ctx", cached)
        except Exception:
            pass
    if skip < 0:
        return cached
    own = rec.cells[skip] if skip < len(rec.cells) else ""
    return cached.replace(own, " ", 1) if own else cached


def _scan_table(t: Table, detectors=None, min_conf: str = "low", include_private_ip: bool = False, use_column_hints: bool = True, leak: LeakContext | None = None):
    """Yield (record, column_index, column_name, cell, finding)."""
    dset = None
    if detectors:
        if isinstance(detectors, str):
            detectors = [d.strip() for d in detectors.split(",") if d.strip()]
        bad = [d for d in detectors if d not in pii.PII_TYPES]
        if bad:
            raise SecurityError("TBL_E002", "Unknown detector name.", f"Allowed detectors: {list(pii.PII_TYPES)}")
        dset = set(detectors)
    if min_conf not in pii.CONF_RANK:
        raise SecurityError("TBL_E002", "min_confidence must be high, medium or low.")
    results = []
    for rec in t.records:
        for i, col in _columns(t):
            cell = _cell(rec, i)
            if not cell:
                continue
            fs = pii.scan_cell(cell, col, _row_context(t, rec, i), dset, include_private_ip, use_column_hints)
            for f in fs:
                if pii.CONF_RANK[f.confidence] < pii.CONF_RANK[min_conf]:
                    continue
                if leak is not None:
                    leak.add(cell[f.start : f.end])
                results.append((rec, i, col, cell, f))
        # header names themselves are not scanned
    return results


def _infer_type(values: list[str], jsonl_types: list | None = None) -> str:
    if jsonl_types is not None:
        kinds = set()
        for v in jsonl_types:
            if v is None:
                continue
            if isinstance(v, bool):
                kinds.add("boolean")
            elif isinstance(v, int):
                kinds.add("integer")
            elif isinstance(v, float):
                kinds.add("number")
            elif isinstance(v, str):
                kinds.add("string")
            elif isinstance(v, list):
                kinds.add("array")
            elif isinstance(v, dict):
                kinds.add("object")
        if not kinds:
            return "empty"
        if len(kinds) == 1:
            return kinds.pop()
        if kinds <= {"integer", "number"}:
            return "number"
        return "mixed"
    vals = [v.strip() for v in values if v.strip() != ""]
    if not vals:
        return "empty"
    if all(_INT_RE.match(v) for v in vals):
        return "integer"
    if all(_FLOAT_RE.match(v) for v in vals):
        return "number"
    if all(v.lower() in ("true", "false") for v in vals):
        return "boolean"
    if all(any(r.match(v) for r in _DATE_RES) for v in vals):
        return "date"
    return "string"


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * p
    f = math.floor(k)
    c = min(f + 1, len(sorted_vals) - 1)
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


# ------------------------------------------------------------------ profile
def table_profile_safe(path: str, format: str = "auto", encoding: str = "auto", delimiter: str = "auto", has_header: bool = True, max_sample_rows: int | None = None, include_shape_patterns: bool = True, verbose: bool = False, max_issues: int | None = None) -> dict:
    tool = "table_profile_safe"
    t = load_table(path, format, encoding, delimiter, has_header)
    leak = LeakContext()
    recs = t.records
    if isinstance(max_sample_rows, int) and max_sample_rows > 0:
        recs = recs[:max_sample_rows]
    header_issues = protect_headers(t, leak)
    pii_hits = _scan_table(t, None, "low", False, True, leak)
    pii_cols: dict[int, set[str]] = {}
    for rec, i, col, cell, f in pii_hits:
        pii_cols.setdefault(i, set()).add(f.type)
    columns = []
    high_null, constant, outliers_total = [], [], 0
    n = len(recs)
    for i, name in _columns(t):
        vals = [_cell(r, i) for r in recs]
        typed = [r.typed[i] if r.typed is not None and i < len(r.typed) else None for r in recs] if t.fmt == "jsonl" else None
        if t.fmt == "jsonl":
            nulls = sum(1 for r in recs if (r.present is not None and not r.present[i]) or (r.typed is not None and r.typed[i] is None))
        else:
            nulls = sum(1 for v in vals if v.strip() == "")
        non_null = [v for v in vals if v.strip() != ""]
        inferred = _infer_type(vals, typed)
        distinct = len(set(non_null))
        col_info = {
            "name": name,
            "index": i,
            "inferred_type": inferred,
            "null_count": nulls,
            "null_rate": round(nulls / n, 4) if n else 0.0,
            "distinct_count": distinct if distinct <= 100_000 else "100000+",
            "min_length": min((len(v) for v in non_null), default=0),
            "max_length": max((len(v) for v in non_null), default=0),
            "pii_suspected": i in pii_cols,
        }
        if i in pii_cols:
            col_info["pii_types"] = sorted(pii_cols[i])
        if include_shape_patterns and non_null:
            shapes = Counter(pii.shape_pattern(v) for v in non_null)
            col_info["shape_patterns"] = [{"pattern": s, "ratio": round(c / len(non_null), 3)} for s, c in shapes.most_common(3)]
        long_digits = inferred in ("integer", "number") and non_null and all(len(v.strip().lstrip("+-")) >= 9 for v in non_null)
        if long_digits and i not in pii_cols:
            col_info["numeric_summary"] = None
            col_info["numeric_summary_suppressed"] = "long digit identifiers are not summarised"
        elif inferred in ("integer", "number") and i not in pii_cols:
            nums = []
            for v in non_null:
                try:
                    fv = float(v.replace(",", ""))
                except (ValueError, OverflowError):
                    continue
                if math.isfinite(fv):
                    nums.append(fv)
            if nums:
                nums.sort()
                q1, q3 = _percentile(nums, 0.25), _percentile(nums, 0.75)
                iqr = q3 - q1
                lo, hi = q1 - 1.5 * iqr, q3 + 1.5 * iqr
                oc = sum(1 for x in nums if x < lo or x > hi)
                outliers_total += oc
                col_info["numeric_summary"] = {
                    "min": nums[0],
                    "max": nums[-1],
                    "mean": round(sum(nums) / len(nums), 4),
                    "p50": _percentile(nums, 0.5),
                    "p95": _percentile(nums, 0.95),
                    "iqr_outlier_count": oc,
                }
        elif i in pii_cols:
            col_info["numeric_summary"] = None
        if n and nulls / n >= 0.5:
            high_null.append(name)
        if n > 1 and distinct == 1 and nulls == 0:
            constant.append(name)
        columns.append(col_info)
    issues = header_issues + _struct_issues(t)
    pii_names = [t.header[i] for i in sorted(pii_cols)]
    data = {
        "file_info": _file_info(t),
        "shape": {"rows": len(t.records), "rows_profiled": n, "columns": len(t.header), "blank_lines": t.blank_lines},
        "columns": columns,
        "anomaly_summary": {
            "high_null_columns": high_null,
            "constant_columns": constant,
            "pii_suspected_columns": pii_names,
            "iqr_outlier_total": outliers_total,
        },
    }
    summary = {
        "headline": f"{len(t.records)} row(s) x {len(t.header)} column(s), format={t.fmt}, encoding={t.encoding.encoding}; {len(pii_names)} column(s) suspected to contain PII.",
        "counts": {"rows": len(t.records), "columns": len(t.header), "pii_suspected_columns": len(pii_names)},
    }
    if pii_names:
        nxt = "PII suspected: call table_scan_pii for locations, then table_sanitize_export before sharing or pasting data into a model context."
    elif any(x["severity"] == "error" for x in issues):
        nxt = "Structural problems found: call table_audit_structure for details."
    else:
        nxt = "Call table_audit_structure, then table_validate_schema if a column contract exists."
    # column names are file content; they are metadata, not values. Do not add them to leak.
    return envelope(tool, issues, summary, data, nxt, False, verbose, max_issues, leak)


# ------------------------------------------------------------------ audit
def table_audit_structure(path: str, format: str = "auto", encoding: str = "auto", delimiter: str = "auto", has_header: bool = True, check_mojibake: bool = True, check_formula_injection: bool = True, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    from .encoding import mojibake_kind

    tool = "table_audit_structure"
    t = load_table(path, format, encoding, delimiter, has_header)
    leak = LeakContext()
    issues = protect_headers(t, leak) + _struct_issues(t)
    moji = 0
    moji_kinds: Counter = Counter()
    if check_mojibake:
        targets = [(None, 1 if t.has_header and t.fmt != "jsonl" else None, h, None) for h in t.header]
        for rec in t.records:
            for i, c in enumerate(rec.cells):
                targets.append((rec, rec.line, c, t.header[i] if i < len(t.header) else None))
        reported = 0
        seen_header = len(t.header)
        for idx, (rec, line, c, colname) in enumerate(targets):
            if not c:
                continue
            k = mojibake_kind(c)
            if k:
                moji += 1
                moji_kinds[k] += 1
                if reported < VERBOSE_LIMIT:
                    reported += 1
                    issues.append(issue("TBL_W102", "warning", t.display_name, rec.row if rec else None, line, colname, f"Possible mojibake ({k}).", "Re-decode with the original encoding and save as UTF-8; table_sanitize_export normalises declared encodings but cannot repair double-encoded text."))
    formula = 0
    if check_formula_injection and t.fmt != "jsonl" and t.has_header:
        for i, h in enumerate(t.header):
            if is_formula_risk(h, "smart"):
                formula += 1
                issues.append(issue("TBL_W401", "warning", t.display_name, None, 1, h, "Header cell starts with a spreadsheet formula character (possible CSV formula injection).", "Rename the header."))
    if check_formula_injection and t.fmt != "jsonl":
        for rec in t.records:
            for i, c in enumerate(rec.cells):
                if is_formula_risk(c, "smart"):
                    formula += 1
                    leak.add(c)
                    if formula <= VERBOSE_LIMIT:
                        issues.append(issue("TBL_W401", "warning", t.display_name, rec.row, rec.line, t.header[i] if i < len(t.header) else None, "Cell starts with a spreadsheet formula character (possible CSV formula injection).", "Neutralise with table_sanitize_export (formula_injection='smart')."))
    data = {
        "format": t.fmt,
        "encoding_detection": {
            "detected": t.encoding.encoding,
            "confidence": t.encoding.confidence,
            "has_bom": t.encoding.has_bom,
            "mixed_or_undecodable": t.encoding.mixed,
            "mojibake_suspect_count": moji,
            "mojibake_kinds": dict(moji_kinds),
        },
        "structure_metrics": {
            "total_lines": t.total_lines,
            "total_rows": len(t.records),
            "columns": len(t.header),
            "header": t.header[:VERBOSE_LIMIT],
            "ragged_row_count": t.ragged_rows,
            "broken_quote_count": t.broken_quotes,
            "nul_byte_count": t.nul_bytes,
            "duplicate_headers": t.duplicate_headers,
            "empty_header_indices": t.empty_headers,
            "blank_lines": t.blank_lines,
            "line_ending": t.line_ending,
            "delimiter": ("\\t" if t.delimiter == "\t" else t.delimiter),
            "jsonl_parse_errors": t.jsonl_parse_errors,
            "jsonl_non_object_rows": t.jsonl_non_object,
            "jsonl_duplicate_key_rows": t.jsonl_dup_key_rows,
            "formula_injection_cells": formula,
        },
        "issue_counts_by_code": dict(Counter(x["code"] for x in issues)),
    }
    errs = sum(1 for x in issues if x["severity"] == "error")
    warns = sum(1 for x in issues if x["severity"] == "warning")
    summary = {
        "headline": f"Structure audit: {len(t.records)} row(s), {errs} error(s), {warns} warning(s); encoding={t.encoding.encoding}.",
        "counts": {"rows": len(t.records), "ragged_rows": t.ragged_rows, "mojibake": moji},
    }
    if errs:
        nxt = "Fix structural errors (quotes, ragged rows, JSONL syntax) before schema validation or analysis."
    elif t.encoding.encoding in ("cp949", "euc-kr") or moji or formula:
        nxt = "Call table_sanitize_export to normalise encoding to UTF-8 and neutralise risky cells, then table_scan_pii."
    else:
        nxt = "Structure looks sound: call table_scan_pii and, if a contract exists, table_validate_schema."
    return envelope(tool, issues, summary, data, nxt, strict, verbose, max_issues, leak)


def is_formula_risk(cell: str, mode: str) -> bool:
    if not cell or mode == "off":
        return False
    c0 = cell[0]
    if c0 in "=@\t\r":
        return True
    if c0 in "+-" or (c0 == "\n"):
        if mode == "strict":
            return True
        return not _FORMULA_NUM_RE.match(cell.strip())
    return False


# ------------------------------------------------------------------ schema
def _mask_generic_or_pii(value: str) -> str:
    fs = pii.scan_cell(value, None, "", None, True, False)
    if fs and fs[0].start == 0 and fs[0].end == len(value):
        return pii.mask_value(value, fs[0].type)
    return pii.generic_mask(value)


def table_validate_schema(path: str, schema: dict | str | None = None, schema_path: str | None = None, format: str = "auto", encoding: str = "auto", delimiter: str = "auto", has_header: bool = True, strict_columns: bool | None = None, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    tool = "table_validate_schema"
    contract = load_schema(schema, schema_path)
    t = load_table(path, format, encoding, delimiter, has_header)
    leak = LeakContext()
    header_issues = protect_headers(t, leak)
    res = validate_table(t, contract, strict_columns)
    issues = header_issues + [x for x in _struct_issues(t) if x["severity"] == "error"]
    for v in res.violations:
        sev = "warning" if v.code.startswith("TBL_W") else "error"
        msg = v.message
        if v.masked is not None:
            leak.add(v.masked)
            msg = f"{msg} (value {_mask_generic_or_pii(v.masked)})"
        issues.append(issue(v.code, sev, t.display_name, v.row, v.line, v.column, msg, v.hint))
    data = {
        "rows_validated": res.rows_validated,
        "rows_passed": res.rows_validated - res.rows_failed,
        "rows_failed": res.rows_failed,
        "missing_required_columns": res.missing_required_columns,
        "extra_columns": res.extra_columns,
        "violations_by_column": res.by_column,
        "violations_by_code": res.by_code,
        "masked_value_policy": "always_masked",
    }
    summary = {
        "headline": f"Schema validation: {res.rows_validated - res.rows_failed}/{res.rows_validated} row(s) passed, {len(res.violations)} violation(s).",
        "counts": {"rows_validated": res.rows_validated, "rows_failed": res.rows_failed, "violations": len(res.violations)},
    }
    nxt = "All rows satisfy the contract." if not res.violations else "Fix the listed rows/columns (values are masked) and validate again."
    return envelope(tool, issues, summary, data, nxt, strict, verbose, max_issues, leak)


# ------------------------------------------------------------------ pii scan
def table_scan_pii(path: str, format: str = "auto", encoding: str = "auto", delimiter: str = "auto", has_header: bool = True, detectors: list[str] | None = None, min_confidence: str = "medium", use_column_hints: bool = True, include_private_ip: bool = False, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    tool = "table_scan_pii"
    t = load_table(path, format, encoding, delimiter, has_header)
    leak = LeakContext()
    header_issues = protect_headers(t, leak)
    hits = _scan_table(t, detectors, min_confidence, include_private_ip, use_column_hints, leak)
    by_type: dict[str, dict[str, int]] = {}
    cols: dict[str, dict] = {}
    issues = header_issues + [x for x in _struct_issues(t) if x["severity"] == "error"]
    for rec, i, col, cell, f in hits:
        by_type.setdefault(f.type, {"high": 0, "medium": 0, "low": 0})[f.confidence] += 1
        c = cols.setdefault(col, {"column": col, "types": set(), "finding_count": 0, "sample_masked": []})
        c["types"].add(f.type)
        c["finding_count"] += 1
        m = pii.mask_value(cell[f.start : f.end], f.type)
        if len(c["sample_masked"]) < 3 and m not in c["sample_masked"]:
            c["sample_masked"].append(m)
        issues.append(issue(pii.TYPE_CODE[f.type], "warning", t.display_name, rec.row, rec.line, col, f"{f.type} detected ({f.confidence} confidence); masked preview {m}.", "Mask or tokenise this column with table_sanitize_export before sharing."))
    affected = []
    for c in cols.values():
        c = dict(c)
        c["types"] = sorted(c["types"])
        affected.append(c)
    data = {
        "rows_scanned": len(t.records),
        "total_findings": len(hits),
        "min_confidence": min_confidence,
        "findings_by_type": by_type,
        "affected_columns": affected,
        "zero_leak_policy": "raw values are never returned; only masked previews, locations and counts",
    }
    summary = {
        "headline": f"PII scan: {len(hits)} finding(s) in {len(affected)} column(s) across {len(t.records)} row(s).",
        "counts": {"findings": len(hits), "affected_columns": len(affected)},
    }
    nxt = "Call table_sanitize_export (dry_run=true first) to create a masked or tokenised working copy." if hits else "No PII detected at this confidence level; still review free-text columns manually before sharing."
    return envelope(tool, issues, summary, data, nxt, strict, verbose, max_issues, leak)
