"""table_sanitize_export: UTF-8 normalisation plus masking / tokenisation / redaction."""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import os
import re

from . import pii
from .security import SecurityError, atomic_write_bytes, relative_display, resolve_input_file, resolve_output_file
from .service import LeakContext, _scan_table, envelope, is_formula_risk, issue
from .tableio import load_table

MODES = ("mask", "tokenize", "redact")
ACTIONS = MODES + ("drop", "keep")
_TAG = {
    "kr_rrn": "RRN", "kr_frn": "FRN", "kr_brn": "BRN", "kr_mobile": "PHONE", "kr_landline": "TEL",
    "kr_bank_account": "ACCT", "email": "EMAIL", "credit_card": "CARD", "ipv4": "IP", "ipv6": "IP6", "column": "VAL",
}
_ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
_ALLOWED_KEY_ENVS = ("TABLEGATE_HMAC_KEY",)


def _canonical(value: str, kind: str) -> str:
    if kind in ("kr_rrn", "kr_frn", "kr_brn", "kr_mobile", "kr_landline", "kr_bank_account", "credit_card"):
        return "".join(c for c in value if c.isdigit())
    if kind == "email":
        return value.strip().lower()
    return value.strip()


class Tokenizer:
    def __init__(self, hmac_key_env: str | None, prefix: str, hex_len: int) -> None:
        self.ephemeral = True
        if hmac_key_env is not None:
            if not isinstance(hmac_key_env, str) or not _ENV_NAME_RE.match(hmac_key_env) or hmac_key_env not in _ALLOWED_KEY_ENVS:
                raise SecurityError("TBL_S009", "hmac_key_env must be the name of an allowed environment variable (TABLEGATE_HMAC_KEY), never the key itself.", "Set TABLEGATE_HMAC_KEY in the server environment and pass 'TABLEGATE_HMAC_KEY'.")
            key = os.environ.get(hmac_key_env, "").encode("utf-8")
            if len(key) < 16:
                raise SecurityError("TBL_E402", "The HMAC key environment variable is missing or shorter than 16 bytes.")
            self.key = key
            self.ephemeral = False
        else:
            from .service import _EPHEMERAL_KEY

            self.key = _EPHEMERAL_KEY
        if not isinstance(prefix, str) or not re.fullmatch(r"[A-Za-z0-9_]{0,16}", prefix):
            raise SecurityError("TBL_E002", "token_prefix must be 0-16 alphanumeric or underscore characters.")
        if not isinstance(hex_len, int) or not (16 <= hex_len <= 32):
            raise SecurityError("TBL_E002", "token_hex_len must be an integer between 16 and 32.")
        self.prefix = prefix
        self.hex_len = hex_len

    def token(self, value: str, kind: str) -> str:
        msg = f"tablegate:v1:{kind}\x00{_canonical(value, kind)}".encode("utf-8")
        h = hmac.new(self.key, msg, hashlib.sha256).hexdigest()[: self.hex_len]
        return f"{self.prefix}{_TAG.get(kind, 'VAL')}_{h}"


def _transform(value: str, kind: str, mode: str, tk: Tokenizer) -> str:
    if mode == "mask":
        return pii.mask_value(value, kind) if kind != "column" else _mask_generic(value)
    if mode == "redact":
        return f"<REDACTED:{_TAG.get(kind, 'VAL')}>"
    return tk.token(value, kind)


def _whole_kind(value: str, column: str | None) -> str:
    """If the whole cell is exactly one detected PII value, reuse that PII type for token domain separation."""
    v = value.strip()
    fs = pii.scan_cell(v, column, "", None, True, True)
    if len(fs) == 1 and fs[0].start == 0 and fs[0].end == len(v):
        return fs[0].type
    return "column"


def _mask_generic(value: str) -> str:
    fs = pii.scan_cell(value, None, "", None, True, False)
    if fs and fs[0].start == 0 and fs[0].end == len(value):
        return pii.mask_value(value, fs[0].type)
    return pii.generic_mask(value)


def _apply_spans(cell: str, spans: list[tuple[int, int, str]], mode: str, tk: Tokenizer) -> tuple[str, list[str]]:
    if not spans:
        return cell, []
    spans = sorted(spans)
    out = []
    pos = 0
    kinds = []
    for s, e, k in spans:
        if s < pos:
            continue
        out.append(cell[pos:s])
        out.append(_transform(cell[s:e], k, mode, tk))
        kinds.append(k)
        pos = e
    out.append(cell[pos:])
    return "".join(out), kinds


def table_sanitize_export(
    path: str,
    output_path: str,
    format: str = "auto",
    encoding: str = "auto",
    delimiter: str = "auto",
    has_header: bool = True,
    mode: str = "tokenize",
    auto_detect_pii: bool = True,
    detectors: list[str] | None = None,
    min_confidence: str = "medium",
    column_actions: dict[str, str] | None = None,
    hmac_key_env: str | None = None,
    token_prefix: str = "TOK_",
    token_hex_len: int = 20,
    output_encoding: str = "utf-8",
    formula_injection: str = "smart",
    dry_run: bool = True,
    allow_overwrite: bool = False,
    verbose: bool = False,
    max_issues: int | None = None,
) -> dict:
    tool = "table_sanitize_export"
    if mode not in MODES:
        raise SecurityError("TBL_E002", "mode must be mask, tokenize or redact.")
    if formula_injection not in ("smart", "strict", "warn_only", "off"):
        raise SecurityError("TBL_E002", "formula_injection must be smart, strict, warn_only or off.")
    if output_encoding not in ("utf-8", "utf-8-sig"):
        raise SecurityError("TBL_E002", "output_encoding must be utf-8 or utf-8-sig.")
    if column_actions is not None and not isinstance(column_actions, dict):
        raise SecurityError("TBL_E002", "column_actions must be an object mapping column names to actions.")
    column_actions = dict(column_actions or {})
    for k, v in column_actions.items():
        if v not in ACTIONS:
            raise SecurityError("TBL_E002", f"Unknown column action. Allowed: {list(ACTIONS)}.")

    src = resolve_input_file(path)
    dst = resolve_output_file(output_path, bool(allow_overwrite) or bool(dry_run))
    if os.path.normcase(str(src)) == os.path.normcase(str(dst)):
        raise SecurityError("TBL_S007", "Output path must differ from the input path.", "Write the sanitised copy to a new file.")
    t = load_table(path, format, encoding, delimiter, has_header)
    if dst.suffix.lower() not in ("", ".csv", ".tsv", ".tab", ".txt", ".jsonl", ".ndjson"):
        raise SecurityError("TBL_E002", "Output extension must be one of .csv, .tsv, .tab, .txt, .jsonl, .ndjson.", "Choose a tabular text output path.")
    orig_header = list(t.header)
    tk = Tokenizer(hmac_key_env, token_prefix, token_hex_len)
    leak = LeakContext()
    issues: list[dict] = [issue(s.code, s.severity, t.display_name, s.row, s.line, s.column, s.message, s.hint) for s in t.issues if s.code in ("TBL_E101", "TBL_E103", "TBL_E105", "TBL_E107", "TBL_E108")]
    fatal_structure = any(x["severity"] == "error" for x in issues)
    # Header names / JSONL keys that contain PII are masked in the output as well.
    header_pii: dict[int, list] = {}
    for hi, h in enumerate(orig_header):
        fs = [f for f in pii.scan_cell(h, None, "", None, True, False) if pii.CONF_RANK[f.confidence] >= 1]
        if fs:
            header_pii[hi] = fs
            for f in fs:
                leak.add(h[f.start : f.end])
    if header_pii:
        issues.append(issue("TBL_W112", "warning", t.display_name, None, 1 if t.fmt != "jsonl" else None, None, f"{len(header_pii)} column name(s)/key(s) look like they contain PII; they are masked in the output.", "If the first row is data rather than a header, rerun with has_header=false."))

    missing_cols = [c for c in column_actions if c not in orig_header and not any(h == c or h.startswith(c + ".") for h in orig_header)]
    if missing_cols:
        issues.append(issue("TBL_W403", "warning", t.display_name, None, None, None, f"{len(missing_cols)} column(s) named in column_actions do not exist.", "Check column names with table_profile_safe."))
    drop_cols = {c for c, a in column_actions.items() if a == "drop"}

    # spans per (row index, column index)
    spans: dict[tuple[int, int], list[tuple[int, int, str]]] = {}
    counts: dict[str, dict] = {}

    def bump(kind: str, action: str) -> None:
        d = counts.setdefault(kind, {"action": action, "count": 0})
        d["count"] += 1

    if auto_detect_pii:
        scan_leak = None if any(a == "keep" for a in column_actions.values()) else leak
        hits = _scan_table(t, detectors, min_confidence, False, True, scan_leak)
        rec_index = {id(r): n for n, r in enumerate(t.records)}
        for rec, i, col, cell, f in hits:
            act = column_actions.get(col)
            if act in ("drop", "keep"):
                continue
            spans.setdefault((rec_index[id(rec)], i), []).append((f.start, f.end, f.type))

    # whole-column actions
    col_action_idx = {i: column_actions[c] for i, c in enumerate(t.header) if c in column_actions and column_actions[c] in MODES}

    transformed = 0
    formula_hits = 0
    formula_fixed = 0
    def header_out(i: int) -> str:
        h = orig_header[i]
        fs = header_pii.get(i)
        if fs:
            h, _ = _apply_spans(h, [(f.start, f.end, f.type) for f in fs], "mask", tk)
        if formula_injection in ("smart", "strict") and is_formula_risk(h, formula_injection):
            h = "'" + h
            nonlocal_formula[0] += 1
        return h

    nonlocal_formula = [0]
    keep_idx = [i for i, h in enumerate(orig_header) if h not in drop_cols]
    out_header = [header_out(i) for i in keep_idx]
    formula_fixed += nonlocal_formula[0]

    def process_cell(n: int, i: int, cell: str, rec) -> str:
        nonlocal transformed, formula_hits, formula_fixed
        col = t.header[i] if i < len(t.header) else None
        new = cell
        if i in col_action_idx and cell.strip() != "":
            act = col_action_idx[i]
            leak.add(cell)
            new = _transform(cell.strip(), _whole_kind(cell, col), act, tk)
            bump(f"column:{col}", act)
            transformed += 1
        else:
            sp = spans.get((n, i))
            if sp and cell:
                act = column_actions.get(col, mode) if column_actions.get(col) in MODES else mode
                new, kinds = _apply_spans(cell, sp, act, tk)
                for k in kinds:
                    bump(k, act)
                if kinds:
                    transformed += 1
        if t.fmt != "jsonl" and formula_injection != "off" and is_formula_risk(new, formula_injection if formula_injection in ("smart", "strict") else "smart"):
            formula_hits += 1
            if formula_injection in ("smart", "strict"):
                new = "'" + new
                formula_fixed += 1
        return new

    if t.fmt == "jsonl":
        lines_out = _sanitize_jsonl(t, spans, col_action_idx, column_actions, drop_cols, mode, tk, leak, bump, auto_detect_pii, detectors, min_confidence)
        transformed = lines_out[1]
        for k, v in lines_out[2].items():
            counts[k] = v
        payload = "".join(lines_out[0]).encode(output_encoding)
        rows_written = len(lines_out[0])
    else:
        buf = io.StringIO()
        delim = t.delimiter or ","
        w = csv.writer(buf, delimiter=delim, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
        if t.has_header:
            w.writerow(out_header)
        rows_written = 0
        for n, rec in enumerate(t.records):
            row_out = []
            for i in keep_idx:
                cell = rec.cells[i] if i < len(rec.cells) else ""
                row_out.append(process_cell(n, i, cell, rec))
            w.writerow(row_out)
            rows_written += 1
        payload = buf.getvalue().encode(output_encoding)

    if formula_hits or formula_fixed:
        if formula_injection in ("smart", "strict"):
            issues.append(issue("TBL_W401", "warning", t.display_name, None, None, None, f"{formula_fixed} cell(s) starting with a formula character were neutralised with a leading apostrophe.", "Inform spreadsheet users about the apostrophe prefix."))
        elif formula_injection == "warn_only":
            issues.append(issue("TBL_W401", "warning", t.display_name, None, None, None, f"{formula_hits} cell(s) start with a spreadsheet formula character and were NOT neutralised.", "Use formula_injection='smart' to neutralise them."))
        counts["formula_injection"] = {"action": "prefix_apostrophe" if formula_injection in ("smart", "strict") else "reported_only", "count": formula_fixed or formula_hits}

    if dry_run and dst.exists() and not allow_overwrite:
        issues.append(issue("TBL_W405", "warning", None, None, None, None, "The output file already exists; writing it requires allow_overwrite=true.", "Choose a new output path or set allow_overwrite=true."))
    uses_tokens = mode == "tokenize" or any(a == "tokenize" for a in column_actions.values())
    if uses_tokens and tk.ephemeral and transformed:
        issues.append(issue("TBL_W402", "warning", None, None, None, None, "Tokens use a per-process random key: consistent within this server process, not joinable across restarts or other files processed elsewhere.", "For stable tokens across runs set TABLEGATE_HMAC_KEY and pass hmac_key_env='TABLEGATE_HMAC_KEY'."))

    from .security import get_max_table_bytes

    if len(payload) > get_max_table_bytes():
        raise SecurityError("TBL_S007", "The sanitised output exceeds the size limit.")
    # verify the output payload itself before writing anything
    payload_text = payload.decode(output_encoding, errors="replace")
    explicit_keep = any(a == "keep" for a in column_actions.values())
    if not explicit_keep and any(v in payload_text for v in leak.values):
        raise SecurityError("TBL_S010", "Sanitised output still contained a raw sensitive value; nothing was written.", "Report this as a bug without sharing file contents.")
    written = False
    if not dry_run and fatal_structure:
        issues.append(issue("TBL_E403", "error", t.display_name, None, None, None, "Input has structural errors; no output file was written.", "Fix the structural errors (see issues) or repair the file first."))
    elif not dry_run:
        atomic_write_bytes(dst, payload, bool(allow_overwrite))
        written = True
    else:
        issues.append(issue("TBL_W404", "warning", None, None, None, None, "dry_run is true: no file was written.", "Review the planned changes, then call again with dry_run=false."))

    data = {
        "dry_run": bool(dry_run),
        "written": written,
        "output_file": relative_display(dst),
        "output_encoding": output_encoding,
        "input_encoding": t.encoding.encoding,
        "format": t.fmt,
        "mode": mode,
        "rows_written": rows_written,
        "cells_transformed": transformed,
        "columns_dropped": sorted(drop_cols),
        "transformations_by_type": counts,
        "tokenization": {
            "algorithm": "HMAC-SHA256",
            "key_source": "ephemeral_process_random" if tk.ephemeral else "environment",
            "token_hex_len": token_hex_len,
        } if mode == "tokenize" or any(a == "tokenize" for a in column_actions.values()) else None,
        "sha256_output": hashlib.sha256(payload).hexdigest(),
        "output_bytes": len(payload),
    }
    summary = {
        "headline": ("Dry run: " if dry_run else "Wrote ") + f"sanitised {t.fmt.upper()} with {transformed} transformed cell(s), {len(drop_cols)} dropped column(s); input encoding {t.encoding.encoding} -> {output_encoding}.",
        "counts": {"cells_transformed": transformed, "rows": rows_written},
    }
    nxt = "Review the planned output, then call again with dry_run=false to write it." if dry_run else "Run table_scan_pii on the output to confirm no PII remains."
    if explicit_keep:
        issues.append(issue("TBL_W406", "warning", None, None, None, None, "column_actions contains 'keep': those columns are written unchanged and may still contain PII.", "Run table_scan_pii on the output before sharing."))
        nxt = "Columns marked 'keep' are unchanged; run table_scan_pii on the output before sharing."
    # dry-run warning alone should not make status WARN? It is informational; downgrade to info
    for x in issues:
        if x["code"] == "TBL_W404":
            x["severity"] = "info"
    res = envelope(tool, issues, summary, data, nxt, False, verbose, max_issues, leak)
    return res


def _dset(detectors):
    if not detectors:
        return None
    if isinstance(detectors, str):
        detectors = [d.strip() for d in detectors.split(",") if d.strip()]
    bad = [d for d in detectors if d not in pii.PII_TYPES]
    if bad:
        raise SecurityError("TBL_E002", "Unknown detector name.", f"Allowed detectors: {list(pii.PII_TYPES)}")
    return set(detectors)


def _sanitize_jsonl(t, spans, col_action_idx, column_actions, drop_cols, mode, tk, leak, bump, auto_detect_pii=True, detectors=None, min_confidence="medium"):
    """Rewrite JSONL objects preserving structure; returns (lines, transformed, counts)."""
    lines: list[str] = []
    transformed = 0
    counts: dict[str, dict] = {}

    def bump2(kind: str, action: str) -> None:
        d = counts.setdefault(kind, {"action": action, "count": 0})
        d["count"] += 1

    col_index = {h: i for i, h in enumerate(t.header)}

    dset = _dset(detectors)
    min_rank = pii.CONF_RANK.get(min_confidence, 1)

    def leaves(o, acc):
        if isinstance(o, dict):
            for v in o.values():
                leaves(v, acc)
        elif isinstance(o, list):
            for v in o:
                leaves(v, acc)
        elif o is not None and not isinstance(o, bool):
            acc.append(str(o))
        return acc

    def kept_ancestor(path: str) -> bool:
        parts = path.replace("[", ".").replace("]", "").split(".")
        for j in range(1, len(parts) + 1):
            cand = ".".join(parts[:j])
            if column_actions.get(cand) == "keep":
                return True
        for c, a in column_actions.items():
            if a == "keep" and (path == c or path.startswith(c + ".") or path.startswith(c + "[")):
                return True
        return False

    def mask_key(k: str) -> str:
        fs = [f for f in pii.scan_cell(str(k), None, "", None, True, False) if pii.CONF_RANK[f.confidence] >= 1]
        if not fs:
            return k
        for f in fs:
            leak.add(str(k)[f.start : f.end])
        new, _ = _apply_spans(str(k), [(f.start, f.end, f.type) for f in fs], "mask", tk)
        return new

    def walk(obj, path: str, n: int, rec_ctx: str, ctr: list):
        nonlocal transformed
        if kept_ancestor(path) and path:
            return obj
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                p = f"{path}.{k}" if path else str(k)
                if p in drop_cols or (not path and k in drop_cols):
                    continue
                if column_actions.get(p) == "keep" or kept_ancestor(p):
                    out[k] = v
                    continue
                out[mask_key(k)] = walk(v, p, n, rec_ctx, ctr)
            return out
        if isinstance(obj, list):
            return [walk(v, f"{path}[{j}]", n, rec_ctx, ctr) for j, v in enumerate(obj)]
        if obj is None or isinstance(obj, bool):
            return obj
        text = obj if isinstance(obj, str) else json.dumps(obj) if not isinstance(obj, (int, float)) else (str(obj))
        base = path.split("[")[0]
        act_col = column_actions.get(path) or column_actions.get(base)
        if act_col in MODES and text.strip() != "":
            leak.add(text)
            new = _transform(text.strip(), _whole_kind(text, base), act_col, tk)
            bump2(f"column:{path}", act_col)
            ctr[0] += 1
            return new
        if act_col == "keep":
            return obj
        # detected spans: only for top-level flattened string cells; re-scan recursively for nested values
        if isinstance(obj, str):
            fs = pii.scan_cell(obj, base, rec_ctx.replace(obj, " ", 1), dset, False, True) if auto_detect_pii else []
            fs = [f for f in fs if pii.CONF_RANK[f.confidence] >= min_rank]
            if fs:
                for f in fs:
                    leak.add(obj[f.start:f.end])
                new, kinds = _apply_spans(obj, [(f.start, f.end, f.type) for f in fs], mode, tk)
                for k in kinds:
                    bump2(k, mode)
                ctr[0] += 1
                return new
            return obj
        # numbers: detect PII-like digit strings (phones, ids) and replace with string token if matched
        if isinstance(obj, (int, float)) and not isinstance(obj, bool):
            s = str(obj)
            fs = [f for f in (pii.scan_cell(s, base, rec_ctx, dset, False, True) if auto_detect_pii else []) if pii.CONF_RANK[f.confidence] >= min_rank]
            if fs and fs[0].start == 0 and fs[0].end == len(s):
                leak.add(s)
                bump2(fs[0].type, mode)
                ctr[0] += 1
                return _transform(s, fs[0].type, mode, tk)
        return obj

    for n, obj in enumerate(t.jsonl_objects):
        ctr = [0]
        ctx = " ".join(leaves(obj, []))[:4000]
        new = walk(obj, "", n, ctx, ctr)
        transformed += ctr[0]
        lines.append(json.dumps(new, ensure_ascii=False) + "\n")
    return lines, transformed, counts
