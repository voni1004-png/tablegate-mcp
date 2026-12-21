"""Regression tests for issues found in the Gemini R2 review (all data synthetic)."""

from __future__ import annotations

import json
import os

import pytest

from conftest import CANARY
from tablegate_mcp import pii
from tablegate_mcp import service as svc
from tablegate_mcp.encoding import mojibake_kind
from tablegate_mcp.sanitize import table_sanitize_export as sanitize
from tablegate_mcp.schema import pattern_is_unsafe
from tablegate_mcp.tableio import load_table


def run(tool, fn, **kw):
    return svc.run_guarded(tool, fn, **kw)


def codes(res):
    return [i["code"] for i in res["issues"]]


def blob(res) -> str:
    return json.dumps(res, ensure_ascii=False)


HEADERLESS = f"1,합성가,{CANARY['email']},{CANARY['mobile']}\n2,합성나,other.person@example.com,010-1111-2222\n"


def test_header_row_pii_is_masked_in_all_read_tools(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "h.csv").write_text(HEADERLESS, encoding="utf-8")
    for tool, fn, kw in (
        ("table_profile_safe", svc.table_profile_safe, {}),
        ("table_audit_structure", svc.table_audit_structure, {}),
        ("table_scan_pii", svc.table_scan_pii, {}),
        ("table_validate_schema", svc.table_validate_schema, {"schema": {"columns": {"x": {}}}}),
    ):
        res = run(tool, fn, path="h.csv", verbose=True, **kw)
        assert "TBL_W112" in codes(res), tool
        assert CANARY["email"] not in blob(res) and "9876" not in blob(res), tool


def test_jsonl_key_pii_masked(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "k.jsonl").write_text(json.dumps({CANARY["email"]: {"score": 10}}) + "\n", encoding="utf-8")
    res = run("table_profile_safe", svc.table_profile_safe, path="k.jsonl")
    assert CANARY["email"] not in blob(res)
    assert "TBL_W112" in codes(res)
    run("s", sanitize, path="k.jsonl", output_path="k2.jsonl", dry_run=False)
    assert CANARY["email"] not in (tmp_path / "k2.jsonl").read_text(encoding="utf-8")


def test_sanitize_masks_header_pii(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "h.csv").write_text(HEADERLESS, encoding="utf-8")
    run("s", sanitize, path="h.csv", output_path="h2.csv", dry_run=False, mode="mask")
    out = (tmp_path / "h2.csv").read_text(encoding="utf-8")
    assert CANARY["email"] not in out and "9876" not in out


def test_ragged_extra_fields_scanned_and_sanitized(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "r.csv").write_text(f"id,memo\n1,hello,{CANARY['mobile']},{CANARY['email']}\n", encoding="utf-8")
    res = run("table_scan_pii", svc.table_scan_pii, path="r.csv")
    assert res["data"]["total_findings"] == 2
    run("s", sanitize, path="r.csv", output_path="r2.csv", dry_run=False, mode="mask")
    out = (tmp_path / "r2.csv").read_text(encoding="utf-8")
    assert CANARY["mobile"] not in out and CANARY["email"] not in out


def test_jsonl_bank_context_sanitized(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "b.jsonl").write_text(json.dumps({"bank": "국민은행", "misc": CANARY["acct"]}, ensure_ascii=False) + "\n", encoding="utf-8")
    assert run("table_scan_pii", svc.table_scan_pii, path="b.jsonl")["data"]["total_findings"] == 1
    run("s", sanitize, path="b.jsonl", output_path="b2.jsonl", dry_run=False, mode="mask")
    assert CANARY["acct"] not in (tmp_path / "b2.jsonl").read_text(encoding="utf-8")


def test_leak_guard_does_not_fire_on_generic_words(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "v.csv").write_text("id,age\n1,false\n2,error\n3,value\n", encoding="utf-8")
    res = run("table_validate_schema", svc.table_validate_schema, path="v.csv", schema={"columns": {"age": {"type": "integer"}}})
    assert "TBL_S010" not in codes(res)
    assert res["data"]["violations_by_code"].get("TBL_E203") == 3
    (tmp_path / "m.csv").write_text("id,flag\n1,mask\n", encoding="utf-8")
    res = run("s", sanitize, path="m.csv", output_path="m2.csv", dry_run=False, column_actions={"flag": "mask"})
    assert "TBL_S010" not in codes(res) and res["data"]["written"] is True


def test_profile_suppresses_low_confidence_numeric_pii(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "o.csv").write_text("order_id\n4111111111111111\n", encoding="utf-8")
    res = run("table_profile_safe", svc.table_profile_safe, path="o.csv")
    assert "4111111111111111" not in blob(res)
    assert res["data"]["columns"][0]["numeric_summary"] is None


def test_quoted_crlf_not_doubled(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "c.csv").write_bytes(b'id,note\r\n1,"line1\r\nline2"\r\n')
    t = load_table("c.csv")
    assert t.records[0].cells == ["1", "line1\nline2"]


def test_single_column_quoted_empty_kept(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "q.csv").write_text('a\n""\n"b"\n\nc\n', encoding="utf-8")
    t = load_table("q.csv")
    assert t.blank_lines == 1 and len(t.records) == 3


def test_dry_run_existing_output_is_preview_not_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    (tmp_path / "exists.csv").write_text("x\n", encoding="utf-8")
    res = run("s", sanitize, path="a.csv", output_path="exists.csv", dry_run=True)
    assert res["ok"] is True and "TBL_W405" in codes(res)
    assert (tmp_path / "exists.csv").read_text() == "x\n"


def test_redos_patterns_rejected():
    for p in ("(a+)+", "(a|aa)+$", "((a+))+$", ".*.*.*.*.*!", r"(a)\1", "(?=a)"):
        assert pattern_is_unsafe(p), p
    for p in ("^ORD-[0-9]{6}$", "^[a-z]+$", "[a-z]+@[a-z]+"):
        assert not pattern_is_unsafe(p), p


def test_jsonl_string_type_rejects_non_strings(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "t.jsonl").write_text('{"name": 12345, "tag": true, "meta": [1]}\n', encoding="utf-8")
    res = run("table_validate_schema", svc.table_validate_schema, path="t.jsonl", schema={"columns": {"name": {"type": "string"}, "tag": {"type": "string"}, "meta": {"type": "string"}}})
    assert res["data"]["violations_by_code"].get("TBL_E203") == 3


def test_pii_detection_improvements():
    for v in ("+82 10-9876-5432", "+82 (0)10-9876-5432", "TEL-010-9876-5432"):
        assert any(f.type == "kr_mobile" for f in pii.scan_cell(v, "")), v
    for v in ("(02) 777-8888", "(02)777-8888"):
        assert any(f.type == "kr_landline" for f in pii.scan_cell(v, "")), v
    assert any(f.type == "credit_card" for f in pii.scan_cell("CARD-4111-1111-1111-1111", ""))
    assert not any(f.type == "kr_mobile" for f in pii.scan_cell("010-123-4567", ""))
    assert not any(f.type == "kr_rrn" and f.confidence != "low" for f in pii.scan_cell("550101-3123456", ""))
    assert not pii.scan_cell("2026-0102-3456", "serial", "부산광역시")
    assert not pii.scan_cell("2026-0102-3456", "serial", "100KB enhance")


def test_mojibake_utf8_as_latin1_and_cp1252():
    assert mojibake_kind("café résumé".encode("utf-8").decode("latin-1")) == "utf8_as_latin1"
    assert mojibake_kind("서울특별시 강남구".encode("utf-8").decode("cp1252")) == "utf8_as_latin1"
    assert mojibake_kind("서울특별시 강남구 테스트".encode("cp949").decode("latin-1")) == "cp949_as_latin1"
    for ok in ("café München Español façade naïve", "서울특별시 강남구", "뷁 쬬 똠", "Straße Größe", "Crème brûlée à la carte"):
        assert mojibake_kind(ok) is None, ok


def test_non_finite_and_huge_numbers(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "inf.csv").write_text("id,val\n1,1e400\n2,10\n3," + "9" * 400 + "\n", encoding="utf-8")
    res = run("table_profile_safe", svc.table_profile_safe, path="inf.csv")
    assert "Infinity" not in blob(res) and "NaN" not in blob(res)
    res = run("table_validate_schema", svc.table_validate_schema, path="inf.csv", schema={"columns": {"val": {"type": "integer"}}})
    assert "TBL_E999" not in codes(res)


def test_sanitize_refuses_to_write_structurally_broken_input(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "bad.jsonl").write_text('{"a":1}\n{bad\n', encoding="utf-8")
    res = run("s", sanitize, path="bad.jsonl", output_path="bad2.jsonl", dry_run=False)
    assert res["ok"] is False and "TBL_E403" in codes(res)
    assert not (tmp_path / "bad2.jsonl").exists()


def test_sanitize_output_extension_whitelist_and_formula_off(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "f.csv").write_text("a,b\n=1+1,x\n", encoding="utf-8")
    assert "TBL_E002" in codes(run("s", sanitize, path="f.csv", output_path="x.py", dry_run=False))
    run("s", sanitize, path="f.csv", output_path="f2.csv", dry_run=False, formula_injection="off")
    assert "'=1+1" not in (tmp_path / "f2.csv").read_text()


def test_profile_wide_table_not_truncated_to_20_columns(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "w.csv").write_text(",".join(f"c{i}" for i in range(30)) + "\n" + ",".join(str(i) for i in range(30)) + "\n", encoding="utf-8")
    res = run("table_profile_safe", svc.table_profile_safe, path="w.csv")
    assert len(res["data"]["columns"]) == 30


def test_explicit_utf8_reports_bom(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "b.csv").write_bytes(b"\xef\xbb\xbfa,b\n1,2\n")
    res = run("table_audit_structure", svc.table_audit_structure, path="b.csv", encoding="utf-8")
    assert "TBL_W101" in codes(res)


def test_no_header_mode_does_not_crash(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "nh.csv").write_text("1,alpha\n2,beta,gamma\n", encoding="utf-8")
    for tool, fn in (("p", svc.table_profile_safe), ("a", svc.table_audit_structure), ("s", svc.table_scan_pii)):
        res = run(tool, fn, path="nh.csv", has_header=False)
        assert "TBL_E999" not in codes(res), tool
        assert res["data"], tool


def test_ragged_rows_flag_only_the_offending_row(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    rows = "a,b,c\n" + "".join(f"{i},{i},{i}\n" for i in range(100)) + "6,7,8,9\n"
    (tmp_path / "rg.csv").write_text(rows, encoding="utf-8")
    res = run("a", svc.table_audit_structure, path="rg.csv", verbose=True)
    flagged = [i["location"]["row"] for i in res["issues"] if i["code"] == "TBL_E104"]
    assert flagged == [101], flagged
    msg = [i["message"] for i in res["issues"] if i["code"] == "TBL_E104"][0]
    assert "header has 3" in msg
