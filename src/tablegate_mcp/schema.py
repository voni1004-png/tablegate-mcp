"""Column contract (JSON Schema subset) loading and row validation."""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import math
import re
from dataclasses import dataclass, field

from .security import SCHEMA_FILE_MAX_BYTES, SecurityError, resolve_input_file, safe_read_bytes
from .tableio import Table

TYPES = ("string", "integer", "number", "boolean", "date", "datetime")
ALLOWED_KEYS = {
    "type", "required", "nullable", "unique", "enum", "pattern", "minimum", "maximum",
    "exclusive_minimum", "exclusive_maximum", "min_length", "max_length", "date_format",
    "description",
}
MAX_PATTERN_LEN = 256
MAX_MATCH_LEN = 4096
_INT_RE = re.compile(r"^[+-]?\d+$")
_NUM_RE = re.compile(r"^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$")


class SchemaError(ValueError):
    def __init__(self, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


try:
    from re import _parser as _sre_parser  # Python 3.11+
except ImportError:  # pragma: no cover
    import sre_parse as _sre_parser  # type: ignore


def _op_name(op) -> str:
    return getattr(op, "name", str(op))


def _contains_repeat_or_branch(seq) -> bool:
    for op, av in seq:
        n = _op_name(op)
        if n in ("MAX_REPEAT", "MIN_REPEAT", "BRANCH"):
            return True
        if n == "SUBPATTERN":
            if _contains_repeat_or_branch(av[-1]):
                return True
        elif n in ("ATOMIC_GROUP",):
            if _contains_repeat_or_branch(av):
                return True
    return False


def _walk(seq, state) -> bool:
    """Return True if unsafe. state counts unbounded repeats at this level."""
    unbounded_here = 0
    for op, av in seq:
        n = _op_name(op)
        if n in ("GROUPREF", "GROUPREF_EXISTS", "ASSERT", "ASSERT_NOT"):
            return True
        if n in ("MAX_REPEAT", "MIN_REPEAT"):
            mn, mx, sub = av
            if mx > 1 and _contains_repeat_or_branch(sub):
                return True
            if mx > 1000 or mx == _sre_parser.MAXREPEAT:
                unbounded_here += 1
            if _walk(sub, state):
                return True
        elif n == "SUBPATTERN":
            if _walk(av[-1], state):
                return True
        elif n == "BRANCH":
            for br in av[1]:
                if _walk(br, state):
                    return True
        elif n == "ATOMIC_GROUP":
            if _walk(av, state):
                return True
    if unbounded_here > 3:
        return True
    return False


def pattern_is_unsafe(p: str) -> bool:
    """Static ReDoS screen: reject nested/ambiguous repeats, alternation inside repeats,
    backreferences, lookaround and many unbounded repeats at one level."""
    if len(p) > MAX_PATTERN_LEN:
        return True
    try:
        parsed = _sre_parser.parse(p)
    except Exception:
        return False  # invalid syntax is reported separately
    try:
        return _walk(parsed, {})
    except RecursionError:
        return True


def _normalise(schema: object) -> dict:
    if not isinstance(schema, dict):
        raise SchemaError("Schema must be a JSON object.")
    cols_in = schema.get("columns", schema.get("properties"))
    if not isinstance(cols_in, dict) or not cols_in:
        raise SchemaError("Schema must contain a non-empty 'columns' (or 'properties') object.")
    required_list = schema.get("required") if isinstance(schema.get("required"), list) else []
    if "properties" in schema and "columns" not in schema:
        extra = schema.get("additionalProperties", True) is not False
    else:
        extra = bool(schema.get("allow_extra_columns", True))
    cols: dict[str, dict] = {}
    for name, spec in cols_in.items():
        if isinstance(spec, str):
            spec = {"type": spec}
        if not isinstance(spec, dict):
            raise SchemaError("Each column specification must be an object.")
        unknown = set(spec) - ALLOWED_KEYS
        if unknown:
            raise SchemaError(f"Unsupported column rule key(s): {sorted(map(str, unknown))[:5]}.", f"Allowed keys: {sorted(ALLOWED_KEYS)}")
        t = spec.get("type", "string")
        if isinstance(t, list):
            nullable = "null" in t
            t = next((x for x in t if x != "null"), "string")
            spec = dict(spec, nullable=spec.get("nullable", nullable))
        if t not in TYPES:
            raise SchemaError(f"Unsupported column type. Allowed: {list(TYPES)}.")
        rule = dict(spec)
        rule["type"] = t
        if name in required_list:
            rule["required"] = True
        if "pattern" in rule:
            if not isinstance(rule["pattern"], str):
                raise SchemaError("'pattern' must be a string.")
            if pattern_is_unsafe(rule["pattern"]):
                raise SecurityError("TBL_S008", "Schema pattern is too long or may cause catastrophic backtracking.", "Use a simple pattern without nested quantifiers, lookaround or backreferences.")
            try:
                rule["_re"] = re.compile(rule["pattern"])
            except re.error:
                raise SchemaError("A column 'pattern' is not a valid regular expression.") from None
        if "enum" in rule and not isinstance(rule["enum"], list):
            raise SchemaError("'enum' must be a list.")
        if t in ("date", "datetime") and "date_format" in rule and not isinstance(rule["date_format"], str):
            raise SchemaError("'date_format' must be a strptime format string.")
        cols[str(name)] = rule
    return {"columns": cols, "allow_extra_columns": extra}


def load_schema(schema: object | None, schema_path: object | None) -> dict:
    if schema is None and schema_path is None:
        raise SchemaError("Provide either 'schema' (inline object) or 'schema_path'.")
    if schema is not None and schema_path is not None:
        raise SchemaError("Provide only one of 'schema' or 'schema_path'.")
    if schema_path is not None:
        p = resolve_input_file(schema_path, max_bytes=SCHEMA_FILE_MAX_BYTES)
        raw = safe_read_bytes(p, SCHEMA_FILE_MAX_BYTES)
        try:
            schema = json.loads(raw.decode("utf-8-sig"))
        except (ValueError, UnicodeDecodeError):
            raise SchemaError("Schema file is not valid UTF-8 JSON.") from None
    elif isinstance(schema, str):
        try:
            schema = json.loads(schema)
        except ValueError:
            raise SchemaError("Inline schema string is not valid JSON.") from None
    return _normalise(schema)


def _parse_bool(v: str) -> bool | None:
    s = v.strip().lower()
    if s in ("true", "1", "yes", "y", "t"):
        return True
    if s in ("false", "0", "no", "n", "f"):
        return False
    return None


def check_cell(rule: dict, text: str, typed=None, is_jsonl: bool = False) -> list[tuple[str, str, str]]:
    """Return list of (code, message, hint) violations for a non-empty cell."""
    out: list[tuple[str, str, str]] = []
    t = rule["type"]
    num = None
    if is_jsonl and typed is not None and not isinstance(typed, str):
        if t == "integer":
            if isinstance(typed, bool) or not isinstance(typed, int):
                out.append(("TBL_E203", "Value is not an integer.", "Use an integer value."))
            else:
                num = float(typed)
        elif t == "number":
            if isinstance(typed, bool) or not isinstance(typed, (int, float)) or not math.isfinite(typed):
                out.append(("TBL_E203", "Value is not a finite number.", "Use a numeric value."))
            else:
                num = float(typed)
        elif t == "boolean":
            if not isinstance(typed, bool):
                out.append(("TBL_E203", "Value is not a boolean.", "Use true or false."))
        elif t in ("string", "date", "datetime"):
            if not isinstance(typed, str):
                out.append(("TBL_E203", "Value is not a string.", "Use a JSON string value."))
    else:
        s = text.strip()
        if t == "integer":
            if not _INT_RE.match(s):
                out.append(("TBL_E203", "Value is not an integer.", "Use digits only, optionally with a sign."))
            elif len(s.lstrip("+-")) > 40:
                out.append(("TBL_E203", "Integer value has too many digits.", "Use an integer with at most 40 digits."))
            else:
                num = int(s)
        elif t == "number":
            if not _NUM_RE.match(s) or len(s) > 40:
                out.append(("TBL_E203", "Value is not a finite number.", "Use a plain decimal number."))
            else:
                num = float(s)
                if not math.isfinite(num):
                    num = None
                    out.append(("TBL_E203", "Value is not a finite number.", "Use a finite number."))
        elif t == "boolean":
            if _parse_bool(s) is None:
                out.append(("TBL_E203", "Value is not a boolean.", "Use true/false (or 1/0)."))
    if t in ("date", "datetime") and not any(c == "TBL_E203" for c, _, _ in out):
        fmt = rule.get("date_format") or ("%Y-%m-%d" if t == "date" else "%Y-%m-%dT%H:%M:%S")
        try:
            _dt.datetime.strptime(text.strip(), fmt)
        except (ValueError, TypeError):
            out.append(("TBL_E208", f"Value does not match date format '{fmt}' or is not a valid calendar date.", "Fix the date or the expected format."))
    if num is not None:
        if "minimum" in rule and num < rule["minimum"]:
            out.append(("TBL_E204", "Value is below the minimum.", "Correct the value or the contract."))
        if "maximum" in rule and num > rule["maximum"]:
            out.append(("TBL_E204", "Value is above the maximum.", "Correct the value or the contract."))
        if "exclusive_minimum" in rule and num <= rule["exclusive_minimum"]:
            out.append(("TBL_E204", "Value is not above the exclusive minimum.", "Correct the value or the contract."))
        if "exclusive_maximum" in rule and num >= rule["exclusive_maximum"]:
            out.append(("TBL_E204", "Value is not below the exclusive maximum.", "Correct the value or the contract."))
    if "min_length" in rule and len(text) < rule["min_length"]:
        out.append(("TBL_E205", "Value is shorter than min_length.", "Correct the value."))
    if "max_length" in rule and len(text) > rule["max_length"]:
        out.append(("TBL_E205", "Value is longer than max_length.", "Correct the value."))
    if "_re" in rule:
        if len(text) > MAX_MATCH_LEN:
            out.append(("TBL_E205", "Value is too long to check against the pattern safely.", "Shorten the value."))
        elif rule["_re"].search(text) is None:
            out.append(("TBL_E205", "Value does not match the required pattern.", "Correct the value to match the pattern."))
    if "enum" in rule:
        allowed = rule["enum"]
        if is_jsonl and typed is not None and not isinstance(typed, (dict, list)):
            def _same(a, b) -> bool:
                if isinstance(a, bool) != isinstance(b, bool):
                    return False
                return a == b
            ok = any(_same(typed, a) for a in allowed) or (isinstance(typed, str) and typed in [a for a in allowed if isinstance(a, str)])
        else:
            ok = text in [a if isinstance(a, str) else json.dumps(a) if isinstance(a, (dict, list)) else ("true" if a is True else "false" if a is False else str(a)) for a in allowed]
        if not ok:
            out.append(("TBL_E207", "Value is not in the allowed enum list.", "Use one of the allowed values."))
    return out


@dataclass
class Violation:
    code: str
    row: int | None
    line: int | None
    column: str | None
    message: str
    hint: str
    masked: str | None = None


@dataclass
class SchemaResult:
    rows_validated: int = 0
    rows_failed: int = 0
    missing_required_columns: list[str] = field(default_factory=list)
    extra_columns: list[str] = field(default_factory=list)
    violations: list[Violation] = field(default_factory=list)
    by_column: dict = field(default_factory=dict)
    by_code: dict = field(default_factory=dict)


def validate_table(t: Table, contract: dict, strict_columns: bool | None = None) -> SchemaResult:
    res = SchemaResult()
    cols: dict[str, dict] = contract["columns"]
    allow_extra = contract["allow_extra_columns"] if strict_columns is None else not strict_columns
    idx = {h: i for i, h in enumerate(t.header)}
    is_jsonl = t.fmt == "jsonl"
    for name, rule in cols.items():
        if name not in idx and rule.get("required"):
            res.missing_required_columns.append(name)
            res.violations.append(Violation("TBL_E201", None, 1 if t.has_header else None, name, "Required column is missing from the table.", "Add the column or update the contract."))
    res.extra_columns = [h for h in t.header if h not in cols]
    if res.extra_columns:
        code = "TBL_W201" if allow_extra else "TBL_E209"
        res.violations.append(Violation(code, None, 1 if t.has_header else None, None, f"{len(res.extra_columns)} column(s) are not defined in the contract.", "Remove the columns or set allow_extra_columns=true."))
    present_cols = [(n, r, idx[n]) for n, r in cols.items() if n in idx]
    seen_unique: dict[str, dict[bytes, int]] = {n: {} for n, r, _i in present_cols if r.get("unique")}
    for rec in t.records:
        res.rows_validated += 1
        failed = False
        for name, rule, i in present_cols:
            text = rec.cells[i] if i < len(rec.cells) else ""
            typed = rec.typed[i] if rec.typed is not None and i < len(rec.typed) else None
            missing_key = is_jsonl and rec.present is not None and not rec.present[i]
            empty = missing_key or text.strip() == "" or (is_jsonl and typed is None and rec.present is not None and rec.present[i])
            if empty:
                is_null_json = is_jsonl and typed is None and rec.present is not None and rec.present[i]
                if rule.get("required"):
                    if rule.get("nullable") and (is_null_json or not is_jsonl):
                        continue
                    res.violations.append(Violation("TBL_E202", rec.row, rec.line, name, "Required value is missing.", "Fill the required value."))
                    failed = True
                continue
            viols = check_cell(rule, text, typed, is_jsonl)
            for code, msg, hint in viols:
                res.violations.append(Violation(code, rec.row, rec.line, name, msg, hint, text))
                failed = True
            if name in seen_unique:
                h = hashlib.blake2b(text.strip().encode("utf-8"), digest_size=16).digest()
                if h in seen_unique[name]:
                    res.violations.append(Violation("TBL_E206", rec.row, rec.line, name, f"Duplicate value; first seen at row {seen_unique[name][h]}.", "Deduplicate the column."))
                    failed = True
                else:
                    seen_unique[name][h] = rec.row
        if failed:
            res.rows_failed += 1
    for v in res.violations:
        res.by_code[v.code] = res.by_code.get(v.code, 0) + 1
        if v.column:
            d = res.by_column.setdefault(v.column, {})
            d[v.code] = d.get(v.code, 0) + 1
    return res
