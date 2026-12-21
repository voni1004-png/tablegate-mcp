"""CLI for tablegate-mcp."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from . import service as svc
from .sanitize import table_sanitize_export


def _split(v: str | None) -> list[str] | None:
    if v is None:
        return None
    return [x.strip() for x in v.split(",") if x.strip()]


def _common(p: argparse.ArgumentParser, strict: bool = True) -> None:
    p.add_argument("--format", default="auto", choices=["auto", "csv", "tsv", "jsonl"])
    p.add_argument("--encoding", default="auto")
    p.add_argument("--delimiter", default="auto")
    p.add_argument("--no-header", dest="has_header", action="store_false", default=True)
    p.add_argument("--json", action="store_true", help="print the machine-readable JSON envelope")
    p.add_argument("--verbose", action="store_true", help="return more issues (still never raw values)")
    if strict:
        p.add_argument("--strict", action="store_true", help="treat warnings as failures")
    p.add_argument("--allowed-dir", action="append", default=None, help="allowed directory (repeatable)")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="tablegate", description="Zero-leak CSV/TSV/JSONL integrity and PII gate.")
    ap.add_argument("--version", action="version", version=f"tablegate {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("profile", help="profile a table without revealing raw values")
    p.add_argument("path")
    _common(p, strict=False)

    p = sub.add_parser("audit", help="audit structure, encoding and mojibake")
    p.add_argument("path")
    _common(p)

    p = sub.add_parser("validate", help="validate rows against a JSON column contract")
    p.add_argument("path")
    p.add_argument("schema_path")
    _common(p)

    p = sub.add_parser("scan-pii", help="detect PII locally and report masked previews only")
    p.add_argument("path")
    p.add_argument("--detectors", default=None, help="comma-separated detector names")
    p.add_argument("--min-confidence", default="medium", choices=["high", "medium", "low"])
    p.add_argument("--include-private-ip", action="store_true")
    _common(p)

    p = sub.add_parser("sanitize", help="write a UTF-8 normalised, masked/tokenised working copy")
    p.add_argument("path")
    p.add_argument("output_path")
    p.add_argument("--mode", default="tokenize", choices=["mask", "tokenize", "redact"])
    p.add_argument("--column-action", action="append", default=None, metavar="COL=ACTION", help="e.g. email=mask (repeatable)")
    p.add_argument("--hmac-key-env", default=None)
    p.add_argument("--formula-injection", default="smart", choices=["smart", "strict", "warn_only", "off"])
    p.add_argument("--write", action="store_true", help="actually write the output (default is dry run)")
    p.add_argument("--allow-overwrite", action="store_true")
    _common(p, strict=False)

    sub.add_parser("serve", help="run the MCP stdio server")
    return ap


def _print_human(res: dict) -> None:
    print(f"[{res['status']}] {res['tool']}: {res['summary'].get('headline', '')}")
    for i in res.get("issues", []):
        loc = i.get("location", {})
        where = " ".join(f"{k}={v}" for k, v in loc.items() if v is not None and k != "file")
        print(f"  - {i['severity'].upper():7} {i['code']} {where} {i['message']}")
    if res.get("truncated"):
        print("  (output truncated; use --verbose or --json)")
    if res.get("next_action"):
        print(f"next: {res['next_action']}")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass
    ap = build_parser()
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 0 if e.code == 0 else 2
    if a.cmd == "serve":
        from .server import main as serve

        serve()
        return 0
    if a.allowed_dir:
        os.environ["TABLEGATE_ALLOWED_DIRS"] = os.pathsep.join(a.allowed_dir)
    common = dict(format=a.format, encoding=a.encoding, delimiter=a.delimiter, has_header=a.has_header, verbose=a.verbose)
    if a.cmd == "profile":
        res = svc.run_guarded("table_profile_safe", svc.table_profile_safe, path=a.path, **common)
    elif a.cmd == "audit":
        res = svc.run_guarded("table_audit_structure", svc.table_audit_structure, path=a.path, strict=a.strict, **common)
    elif a.cmd == "validate":
        res = svc.run_guarded("table_validate_schema", svc.table_validate_schema, path=a.path, schema_path=a.schema_path, strict=a.strict, **common)
    elif a.cmd == "scan-pii":
        res = svc.run_guarded("table_scan_pii", svc.table_scan_pii, path=a.path, detectors=_split(a.detectors), min_confidence=a.min_confidence, include_private_ip=a.include_private_ip, strict=a.strict, **common)
    else:
        actions = None
        if a.column_action:
            actions = {}
            for item in a.column_action:
                if "=" not in item:
                    res = svc.error_envelope("table_sanitize_export", "TBL_E002", "--column-action must be COL=ACTION.")
                    break
                k, v = item.split("=", 1)
                actions[k] = v
            else:
                res = None
            if res is not None and actions == {}:
                pass
        else:
            res = None
        if not (a.column_action and res is not None):
            res = svc.run_guarded("table_sanitize_export", table_sanitize_export, path=a.path, output_path=a.output_path, mode=a.mode, column_actions=actions, hmac_key_env=a.hmac_key_env, formula_injection=a.formula_injection, dry_run=not a.write, allow_overwrite=a.allow_overwrite, **common)
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        _print_human(res)
    codes = [i["code"] for i in res.get("issues", [])]
    if any(c.startswith("TBL_S") for c in codes):
        return 3
    if res["status"] == "FAIL":
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
