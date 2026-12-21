"""Format detection, decoding and parsing of CSV / TSV / JSONL tables.

Every table is normalised into a list of records whose cells are strings
(JSONL cells keep their native JSON type in ``typed``). Nothing here returns
absolute paths.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .encoding import DecodeError, EncodingInfo, decode_bytes
from .security import SecurityError, resolve_input_file, safe_read_bytes

MAX_FIELD_CHARS = 2_097_152
MAX_COLUMNS = 500
MAX_RECORD_LINES = 200
MAX_ROWS = 1_000_000
DELIMS = [",", "\t", ";", "|"]
BINARY_EXT = {".xlsx", ".xls", ".xlsm", ".xlsb", ".parquet", ".hwp", ".hwpx", ".docx", ".pdf", ".zip", ".ods"}


@dataclass
class Record:
    row: int  # logical record number, 1-based, header excluded
    line: int  # physical start line, 1-based
    cells: list[str]
    typed: list | None = None  # JSONL native values aligned with header
    present: list[bool] | None = None  # JSONL: key present in this record


@dataclass
class StructIssue:
    code: str
    severity: str
    line: int | None
    row: int | None
    column: str | None
    message: str
    hint: str


@dataclass
class Table:
    fmt: str
    encoding: EncodingInfo
    delimiter: str | None
    header: list[str]
    records: list[Record]
    issues: list[StructIssue] = field(default_factory=list)
    line_ending: str = "lf"
    total_lines: int = 0
    blank_lines: int = 0
    has_header: bool = True
    jsonl_objects: list[dict] = field(default_factory=list)
    jsonl_lines: list[int] = field(default_factory=list)
    nul_bytes: int = 0
    ragged_rows: int = 0
    broken_quotes: int = 0
    duplicate_headers: list[str] = field(default_factory=list)
    empty_headers: list[int] = field(default_factory=list)
    jsonl_parse_errors: int = 0
    jsonl_non_object: int = 0
    jsonl_dup_key_rows: int = 0
    truncated_rows: bool = False
    display_name: str = ""


def detect_format(path: Path, text: str, fmt: str) -> str:
    f = (fmt or "auto").lower()
    if f not in ("auto", "csv", "tsv", "jsonl"):
        raise SecurityError("TBL_E002", "Unsupported format option.", "Use auto, csv, tsv or jsonl.")
    if f != "auto":
        return f
    ext = path.suffix.lower()
    if ext in (".jsonl", ".ndjson", ".jl"):
        return "jsonl"
    if ext in (".tsv", ".tab"):
        return "tsv"
    if ext == ".csv":
        return "csv"
    lines = [ln for ln in text.lstrip("\ufeff").splitlines() if ln.strip()][:5]
    if lines and all(ln.lstrip()[:1] in ("{", "[") for ln in lines):
        try:
            json.loads(lines[0])
            return "jsonl"
        except ValueError:
            pass
    return "csv"


def _count_outside_quotes(line: str, d: str) -> int:
    n = 0
    q = False
    for ch in line:
        if ch == '"':
            q = not q
        elif ch == d and not q:
            n += 1
    return n


def detect_delimiter(text: str, fmt: str) -> str:
    if fmt == "tsv":
        return "\t"
    lines = [ln for ln in text.splitlines()[:50] if ln.strip()]
    best, best_score = ",", -1.0
    for d in DELIMS:
        counts = [_count_outside_quotes(ln, d) for ln in lines]
        if not counts:
            continue
        nonzero = [c for c in counts if c > 0]
        if not nonzero:
            continue
        mode = max(set(nonzero), key=nonzero.count)
        consistency = nonzero.count(mode) / len(counts)
        score = consistency * 10 + min(mode, 20) / 100.0
        if score > best_score:
            best, best_score = d, score
    return best


def _line_ending(text: str) -> tuple[str, bool]:
    crlf = text.count("\r\n")
    lf = text.count("\n") - crlf
    cr = text.count("\r") - crlf
    kinds = sum(1 for x in (crlf, lf, cr) if x)
    if kinds > 1:
        return "mixed", True
    if crlf:
        return "crlf", False
    if cr:
        return "cr", False
    return "lf", False


def scan_csv(text: str, delim: str) -> tuple[list[tuple[int, list[str], bool]], list[StructIssue]]:
    """Character state machine. Returns (start_line, fields, broken, quoted) per record."""
    issues: list[StructIssue] = []
    records: list[tuple[int, list[str], bool]] = []
    fields: list[str] = []
    cur: list[str] = []
    state = "start"  # start | unquoted | quoted | after_quote
    line = 1
    rec_line = 1
    rec_lines = 0
    broken = False
    quoted_any = False
    i = 0
    n = len(text)

    def end_record() -> None:
        nonlocal fields, cur, broken, rec_lines, quoted_any
        fields.append("".join(cur))
        records.append((rec_line, fields, broken, quoted_any))
        fields, cur, broken, rec_lines, quoted_any = [], [], False, 0, False

    while i < n:
        ch = text[i]
        if state == "quoted":
            if ch == '"':
                if i + 1 < n and text[i + 1] == '"':
                    cur.append('"')
                    i += 2
                    continue
                state = "after_quote"
                i += 1
                continue
            if ch == "\r" and i + 1 < n and text[i + 1] == "\n":
                cur.append("\n")
                line += 1
                rec_lines += 1
                i += 2
                if len(cur) > MAX_FIELD_CHARS:
                    raise SecurityError("TBL_E106", "A field exceeds the maximum field size.", "Split the field or check for an unclosed quote.")
                continue
            if ch == "\n" or ch == "\r":
                line += 1
                rec_lines += 1
                if rec_lines > MAX_RECORD_LINES:
                    issues.append(StructIssue("TBL_E103", "error", rec_line, None, None, "A quoted field spans too many lines; the opening quote is probably not closed.", 'Close the quoted field or escape inner quotes as "".'))
                    broken = True
                    state = "start"
                    end_record()
                    i += 1
                    rec_line = line
                    continue
            cur.append(ch)
            if len(cur) > MAX_FIELD_CHARS:
                raise SecurityError("TBL_E106", "A field exceeds the maximum field size.", "Split the field or check for an unclosed quote.")
            i += 1
            continue
        if state == "after_quote":
            if ch == delim:
                fields.append("".join(cur))
                cur = []
                state = "start"
                i += 1
                continue
            if ch in "\r\n":
                if ch == "\r" and i + 1 < n and text[i + 1] == "\n":
                    i += 1
                end_record()
                line += 1
                rec_line = line
                state = "start"
                i += 1
                continue
            if ch in " \t" and delim != "\t":
                i += 1
                continue
            if not broken:
                issues.append(StructIssue("TBL_E103", "error", line, None, None, "Unexpected characters after a closing quote.", 'Quote the whole field and escape inner quotes as "".'))
                broken = True
            cur.append(ch)
            state = "unquoted"
            i += 1
            continue
        # start / unquoted
        if ch == '"' and state == "start":
            state = "quoted"
            quoted_any = True
            i += 1
            continue
        if ch == '"':
            if not broken:
                issues.append(StructIssue("TBL_E103", "error", line, None, None, "A quote appears inside an unquoted field.", 'Wrap the field in quotes and escape inner quotes as "".'))
                broken = True
            cur.append(ch)
            i += 1
            continue
        if ch == delim:
            fields.append("".join(cur))
            cur = []
            state = "start"
            i += 1
            continue
        if ch in "\r\n":
            if ch == "\r" and i + 1 < n and text[i + 1] == "\n":
                i += 1
            end_record()
            line += 1
            rec_line = line
            state = "start"
            i += 1
            continue
        state = "unquoted"
        cur.append(ch)
        if len(cur) > MAX_FIELD_CHARS:
            raise SecurityError("TBL_E106", "A field exceeds the maximum field size.", "Split the field or check for an unclosed quote.")
        i += 1
    if state == "quoted":
        issues.append(StructIssue("TBL_E103", "error", rec_line, None, None, "A quoted field is not closed before the end of the file.", "Close the quoted field."))
        broken = True
    if cur or fields or state != "start":
        end_record()
    return records, issues


def _flatten(obj: dict, prefix: str = "", depth: int = 0, out: dict | None = None, collisions: list | None = None) -> dict:
    if out is None:
        out = {}
    for k, v in obj.items():
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict) and depth < 5 and v:
            _flatten(v, key, depth + 1, out, collisions)
        else:
            if key in out:
                if collisions is not None:
                    collisions.append(key)
                n = 2
                while f"{key}#{n}" in out:
                    n += 1
                key = f"{key}#{n}"
            out[key] = v
    return out


def cell_str(v) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False)
    return str(v)


def load_table(raw_path: object, fmt: str = "auto", encoding: str = "auto", delimiter: str = "auto", has_header: bool = True) -> Table:
    path = resolve_input_file(raw_path)
    if path.suffix.lower() in BINARY_EXT:
        raise SecurityError("TBL_E002", "Only CSV, TSV and JSONL files are supported.", "Convert the file to CSV/TSV/JSONL first.")
    data = safe_read_bytes(path)
    try:
        text, info = decode_bytes(data, encoding)
    except DecodeError:
        raise SecurityError("TBL_E002", "Unsupported encoding option.", "Use auto, utf-8, utf-8-sig, cp949, euc-kr or utf-16.") from None
    fmt = detect_format(path, text, fmt)
    le, mixed = _line_ending(text)
    from .security import relative_display

    t = Table(fmt=fmt, encoding=info, delimiter=None, header=[], records=[], line_ending=le, has_header=bool(has_header), display_name=relative_display(path))
    t.nul_bytes = data.count(0) if not info.encoding.startswith(("utf-16", "utf-32")) else 0
    t.total_lines = len(text.replace("\r\n", "\n").replace("\r", "\n").splitlines())
    if mixed:
        t.issues.append(StructIssue("TBL_W105", "warning", None, None, None, "Line endings are mixed (CRLF/LF/CR).", "Normalise line endings with table_sanitize_export."))
    if data.startswith(b"\xef\xbb\xbf"):
        t.issues.append(StructIssue("TBL_W101", "warning", 1, None, None, "UTF-8 BOM present.", "Save as UTF-8 without BOM if downstream tools choke on it."))
    if info.encoding in ("cp949", "euc-kr"):
        t.issues.append(StructIssue("TBL_W110", "warning", None, None, None, f"File is encoded as {info.encoding.upper()}, not UTF-8.", "Normalise to UTF-8 with table_sanitize_export."))
    if info.encoding.startswith(("utf-16", "utf-32")):
        t.issues.append(StructIssue("TBL_W111", "warning", None, None, None, f"File is encoded as {info.encoding.upper()}.", "Normalise to UTF-8 with table_sanitize_export."))
    if info.mixed:
        t.issues.append(StructIssue("TBL_E101", "error", None, None, None, "The file could not be decoded cleanly (mixed or unsupported encoding).", "Re-save the file as UTF-8."))
    if t.nul_bytes:
        t.issues.append(StructIssue("TBL_E105", "error", None, None, None, f"The file contains {t.nul_bytes} NUL byte(s).", "Remove NUL bytes; they usually indicate UTF-16 read as 8-bit or binary content."))
        text = text.replace("\x00", "")

    if fmt == "jsonl":
        _load_jsonl(text, t)
    else:
        _load_delimited(text, t, fmt, delimiter)
    return t


def _load_delimited(text: str, t: Table, fmt: str, delimiter: str) -> None:
    if delimiter in (None, "", "auto"):
        delim = detect_delimiter(text, fmt)
    elif delimiter == "\\t":
        delim = "\t"
    elif delimiter in DELIMS:
        delim = delimiter
    else:
        raise SecurityError("TBL_E002", "Unsupported delimiter option.", "Use auto, ',', '\\\\t', ';' or '|'.")
    t.delimiter = delim
    recs, issues = scan_csv(text, delim)
    t.issues.extend(issues)
    t.broken_quotes = sum(1 for x in issues if x.code == "TBL_E103")
    kept = []
    for start, fields, broken, quoted in recs:
        if len(fields) == 1 and fields[0].strip() == "" and not broken and not quoted:
            t.blank_lines += 1
            continue
        kept.append((start, fields, broken, quoted))
    if t.blank_lines:
        t.issues.append(StructIssue("TBL_W106", "warning", None, None, None, f"{t.blank_lines} blank line(s) found.", "Remove blank lines."))
    if not kept:
        t.issues.append(StructIssue("TBL_E109", "error", None, None, None, "The file contains no data rows.", "Provide a file with a header and rows."))
        return
    if t.has_header:
        start, hdr, _, _q = kept[0]
        if hdr and hdr[0].startswith("\ufeff"):
            hdr = [hdr[0].lstrip("\ufeff")] + hdr[1:]
            t.issues.append(StructIssue("TBL_W101", "warning", start, None, None, "The first header starts with a BOM character.", "Remove the BOM."))
        header = [h.strip() for h in hdr]
        body = kept[1:]
    else:
        width = max(len(f) for _, f, _, _ in kept)
        header = [f"col_{i + 1}" for i in range(width)]
        body = kept
    counts: dict[str, int] = {}
    for h in header:
        counts[h] = counts.get(h, 0) + 1
    t.duplicate_headers = [h for h, c in counts.items() if c > 1 and h != ""]
    if t.duplicate_headers:
        t.issues.append(StructIssue("TBL_W103", "warning", None, None, None, f"{len(t.duplicate_headers)} duplicate header name(s).", "Rename duplicate columns so each header is unique."))
    t.empty_headers = [i for i, h in enumerate(header) if h == ""]
    if t.empty_headers and t.has_header:
        t.issues.append(StructIssue("TBL_W104", "warning", None, None, None, f"{len(t.empty_headers)} empty header name(s) at column index {t.empty_headers[:10]}.", "Give every column a name."))
    fixed: list[str] = []
    cnt: dict[str, int] = {}
    for i, h in enumerate(header):
        name = h if h else f"col_{i + 1}"
        if name in cnt:
            cnt[name] += 1
            name = f"{name}__{cnt[name]}"
        else:
            cnt[name] = 1
        while name in fixed:
            name += "_"
        fixed.append(name)
    t.header = fixed
    width = len(fixed)
    header_width = width
    widest = max((len(f) for _, f, _, _ in body), default=width)
    if widest > width:
        for k in range(width, min(widest, MAX_COLUMNS + width)):
            fixed.append(f"__extra_{k - width + 1}")
        width = len(fixed)
    row = 0
    header_line = kept[0][0] if t.has_header else None
    # map broken-quote issue lines to rows later; assign row numbers to quote issues
    for start, fields, broken, _q in body:
        row += 1
        if row > MAX_ROWS:
            raise SecurityError("TBL_S006", f"The file has more than {MAX_ROWS} data rows.", "Split the file into smaller parts.")
        if len(fields) != header_width:
            t.ragged_rows += 1
            t.issues.append(StructIssue("TBL_E104", "error", start, row, None, f"Row has {len(fields)} field(s) but the header has {header_width}.", "Fix missing/extra delimiters or quote fields containing delimiters."))
        t.records.append(Record(row=row, line=start, cells=fields))
    _ = header_line


def _dup_hook_factory(found: list):
    def hook(pairs):
        seen = set()
        for k, _ in pairs:
            if k in seen:
                found.append(k)
            seen.add(k)
        return dict(pairs)

    return hook


def _load_jsonl(text: str, t: Table) -> None:
    t.delimiter = None
    cols: list[str] = []
    colset: set[str] = set()
    rows_raw: list[tuple[int, int, dict]] = []
    row = 0
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    for lineno, line in enumerate(lines, start=1):
        s = line[:-1] if line.endswith("\r") else line
        if not s.strip():
            t.blank_lines += 1
            continue
        dups: list = []
        try:
            obj = json.loads(s, object_pairs_hook=_dup_hook_factory(dups))
        except (ValueError, RecursionError):
            row += 1
            t.jsonl_parse_errors += 1
            t.issues.append(StructIssue("TBL_E107", "error", lineno, row, None, "JSONL line is not valid JSON.", "Fix the JSON syntax on this line."))
            continue
        row += 1
        if not isinstance(obj, dict):
            t.jsonl_non_object += 1
            t.issues.append(StructIssue("TBL_E108", "error", lineno, row, None, "JSONL record is not a JSON object.", "Each line must be a JSON object."))
            continue
        if dups:
            t.jsonl_dup_key_rows += 1
            t.issues.append(StructIssue("TBL_W107", "warning", lineno, row, None, f"Record contains {len(dups)} duplicate key(s); the last value wins.", "Remove duplicate keys."))
        collisions: list = []
        flat = _flatten(obj, out={}, collisions=collisions)
        if collisions:
            t.issues.append(StructIssue("TBL_W108", "warning", lineno, row, None, "Flattened nested key collides with a literal dotted key.", "Rename keys so dotted paths are unique."))
        for k in flat:
            if k not in colset:
                if len(cols) < MAX_COLUMNS:
                    colset.add(k)
                    cols.append(k)
                elif not t.truncated_rows:
                    t.truncated_rows = True
                    t.issues.append(StructIssue("TBL_W109", "warning", lineno, row, None, f"More than {MAX_COLUMNS} distinct keys; extra keys are not profiled or scanned.", "Reduce the number of distinct keys or split the dataset."))
        rows_raw.append((lineno, row, flat))
        t.jsonl_objects.append(obj)
        t.jsonl_lines.append(lineno)
        if row > MAX_ROWS:
            raise SecurityError("TBL_S006", f"The file has more than {MAX_ROWS} records.", "Split the file into smaller parts.")
    if t.blank_lines:
        t.issues.append(StructIssue("TBL_W106", "warning", None, None, None, f"{t.blank_lines} blank line(s) found.", "Remove blank lines."))
    t.header = cols
    for lineno, r, flat in rows_raw:
        cells = [cell_str(flat[c]) if c in flat else "" for c in cols]
        typed = [flat.get(c) for c in cols]
        present = [c in flat for c in cols]
        t.records.append(Record(row=r, line=lineno, cells=cells, typed=typed, present=present))
    if not t.records and t.jsonl_parse_errors == 0 and t.jsonl_non_object == 0:
        t.issues.append(StructIssue("TBL_E109", "error", None, None, None, "The file contains no object records.", "Provide JSONL object records."))
