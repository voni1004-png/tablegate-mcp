from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from conftest import (
    CANARY,
    CLEAN_EURO,
    CLEAN_JSONL,
    CLEAN_KO_CP949,
    CLEAN_TSV,
    assert_zero_leak,
    clean_csv_text,
    make_rrn,
    pii_csv_text,
)
from tablegate_mcp import pii
from tablegate_mcp import service as svc
from tablegate_mcp.sanitize import table_sanitize_export as sanitize


def run(tool, fn, **kw):
    return svc.run_guarded(tool, fn, **kw)


def codes(res):
    return [i["code"] for i in res["issues"]]


ENVELOPE = ("schema_version", "ok", "tool", "status", "summary", "issues", "data", "next_action", "truncated")


def check_envelope(res, tool):
    for k in ENVELOPE:
        assert k in res, k
    assert res["tool"] == tool
    assert res["status"] in ("PASS", "WARN", "FAIL")


# ------------------------------------------------------------------ clean samples: 0 false positives
@pytest.mark.parametrize("name,content", [("clean.csv", clean_csv_text()), ("clean.jsonl", CLEAN_JSONL), ("clean.tsv", CLEAN_TSV), ("euro.csv", CLEAN_EURO)])
def test_clean_samples_no_false_positives(tmp_path, monkeypatch, name, content):
    monkeypatch.chdir(tmp_path)
    (tmp_path / name).write_text(content, encoding="utf-8")
    for tool, fn in (("table_profile_safe", svc.table_profile_safe), ("table_audit_structure", svc.table_audit_structure), ("table_scan_pii", svc.table_scan_pii)):
        res = run(tool, fn, path=name)
        check_envelope(res, tool)
        assert res["status"] == "PASS", (name, tool, res["issues"])


def test_clean_cp949_korean_audit_only_encoding_warning(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "ko.csv").write_bytes(CLEAN_KO_CP949.encode("cp949"))
    res = run("table_audit_structure", svc.table_audit_structure, path="ko.csv")
    assert res["data"]["encoding_detection"]["detected"] in ("cp949", "euc-kr")
    assert res["data"]["encoding_detection"]["mojibake_suspect_count"] == 0
    assert set(codes(res)) <= {"TBL_W110"}
    assert res["data"]["structure_metrics"]["header"] == ["코드", "이름", "수량"]
    p = run("table_profile_safe", svc.table_profile_safe, path="ko.csv")
    assert p["data"]["shape"]["rows"] == 3


def test_utf8_bom_detected(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "bom.csv").write_bytes(b"\xef\xbb\xbf" + clean_csv_text().encode())
    res = run("table_audit_structure", svc.table_audit_structure, path="bom.csv")
    assert "TBL_W101" in codes(res)
    assert res["data"]["structure_metrics"]["header"][0] == "order_id"


def test_utf16_detected(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "u16.csv").write_bytes(clean_csv_text().encode("utf-16"))
    res = run("table_profile_safe", svc.table_profile_safe, path="u16.csv")
    assert res["data"]["file_info"]["encoding"].startswith("utf-16")
    assert res["data"]["shape"]["rows"] == 4


# ------------------------------------------------------------------ structural defects: 0 misses
def test_structure_defects_detected(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "ragged.csv").write_text("a,b,c\n1,2,3\n4,5\n6,7,8,9\n", encoding="utf-8")
    res = run("table_audit_structure", svc.table_audit_structure, path="ragged.csv")
    assert codes(res).count("TBL_E104") == 2 and res["status"] == "FAIL"

    (tmp_path / "quote.csv").write_text('a,b\n1,"unclosed\n2,x\n', encoding="utf-8")
    res = run("table_audit_structure", svc.table_audit_structure, path="quote.csv")
    assert "TBL_E103" in codes(res)

    (tmp_path / "stray.csv").write_text('a,b\n1,ab"cd\n', encoding="utf-8")
    assert "TBL_E103" in codes(run("table_audit_structure", svc.table_audit_structure, path="stray.csv"))

    (tmp_path / "dup.csv").write_text("a,b,a,\n1,2,3,4\n", encoding="utf-8")
    c = codes(run("table_audit_structure", svc.table_audit_structure, path="dup.csv"))
    assert "TBL_W103" in c and "TBL_W104" in c

    (tmp_path / "hasnul.csv").write_bytes(b"a,b\n1,x\x00y\n")
    assert "TBL_E105" in codes(run("table_audit_structure", svc.table_audit_structure, path="hasnul.csv"))

    (tmp_path / "mixed.csv").write_bytes(b"a,b\r\n1,2\n3,4\r\n")
    assert "TBL_W105" in codes(run("table_audit_structure", svc.table_audit_structure, path="mixed.csv"))

    (tmp_path / "blank.csv").write_text("a,b\n1,2\n\n3,4\n", encoding="utf-8")
    assert "TBL_W106" in codes(run("table_audit_structure", svc.table_audit_structure, path="blank.csv"))


def test_mojibake_detected(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    broken = "서울특별시 강남구 테스트".encode("cp949").decode("latin-1")
    (tmp_path / "moji.csv").write_text(f"id,addr\n1,{broken}\n", encoding="utf-8")
    res = run("table_audit_structure", svc.table_audit_structure, path="moji.csv")
    assert "TBL_W102" in codes(res)
    assert broken not in json.dumps(res, ensure_ascii=False)
    broken2 = "홍길동 고객 목록".encode("utf-8").decode("latin-1")
    (tmp_path / "moji2.csv").write_text(f"id,name\n1,{broken2}\n", encoding="utf-8")
    assert "TBL_W102" in codes(run("table_audit_structure", svc.table_audit_structure, path="moji2.csv"))


def test_jsonl_defects_detected(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "bad.jsonl").write_text('{"a":1}\n{"a":2,"a":3}\n[1,2]\n{bad json}\n\n{"b":4}\n', encoding="utf-8")
    c = codes(run("table_audit_structure", svc.table_audit_structure, path="bad.jsonl"))
    for code in ("TBL_W107", "TBL_E108", "TBL_E107", "TBL_W106"):
        assert code in c, code


def test_formula_injection_reported_and_numbers_not_flagged(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "f.csv").write_text("a,b\n=CMD|calc,@SUM(A1)\n-5,+42\n", encoding="utf-8")
    res = run("table_audit_structure", svc.table_audit_structure, path="f.csv")
    assert codes(res).count("TBL_W401") == 2
    assert "CMD" not in json.dumps(res)


# ------------------------------------------------------------------ profile
def test_profile_zero_leak_and_numeric_suppression(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "p.csv").write_text(pii_csv_text(), encoding="utf-8")
    res = run("table_profile_safe", svc.table_profile_safe, path="p.csv", verbose=True)
    check_envelope(res, "table_profile_safe")
    assert_zero_leak(json.dumps(res, ensure_ascii=False))
    cols = {c["name"]: c for c in res["data"]["columns"]}
    for n in ("email", "phone", "rrn", "card", "account_no"):
        assert cols[n]["pii_suspected"], n
        assert cols[n].get("numeric_summary") is None
    assert cols["amount"]["numeric_summary"]["max"] == 3500.0
    assert res["data"]["shape"] == {"rows": 3, "rows_profiled": 3, "columns": 12, "blank_lines": 0}


def test_profile_numeric_plain_pii_digits_suppressed(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "n.csv").write_text(f"id,phone\n1,{CANARY['mobile_plain']}\n2,01077778888\n", encoding="utf-8")
    res = run("table_profile_safe", svc.table_profile_safe, path="n.csv")
    blob = json.dumps(res)
    assert CANARY["mobile_plain"] not in blob and "01077778888" not in blob
    cols = {c["name"]: c for c in res["data"]["columns"]}
    assert cols["phone"]["pii_suspected"]


# ------------------------------------------------------------------ PII
def test_pii_scan_detects_all_types_zero_leak(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "p.csv").write_text(pii_csv_text(), encoding="utf-8")
    res = run("table_scan_pii", svc.table_scan_pii, path="p.csv", verbose=True)
    check_envelope(res, "table_scan_pii")
    assert res["status"] == "WARN"
    found = set(res["data"]["findings_by_type"])
    for t in ("email", "kr_mobile", "kr_rrn", "kr_frn", "kr_brn", "credit_card", "ipv4", "kr_bank_account"):
        assert t in found, t
    assert_zero_leak(json.dumps(res, ensure_ascii=False))
    locs = {(i["location"]["row"], i["location"]["column"]) for i in res["issues"]}
    assert (1, "rrn") in locs and (2, "phone") in locs


def test_pii_checksums_and_confidence():
    rrn = CANARY["rrn"]
    f = pii.scan_cell(rrn, "rrn")
    assert f and f[0].type == "kr_rrn" and f[0].confidence == "high"
    # wrong checksum with hyphen, old birth date, no hint -> low (suppressed at default medium)
    bad = rrn[:-1] + str((int(rrn[-1]) + 1) % 10)
    f = pii.scan_cell(bad, "misc")
    assert f and f[0].confidence == "low"
    # post-2020-10 randomised -> medium
    post = "210101-3" + "123456"
    d = [int(c) for c in post.replace("-", "")]
    if pii.rrn_check_digit(d) == d[12]:
        post = post[:-1] + str((int(post[-1]) + 1) % 10)
    f = pii.scan_cell(post, "misc")
    assert f and f[0].type == "kr_rrn" and f[0].confidence == "medium"
    # invalid date rejected
    assert not [x for x in pii.scan_cell("901301-1234568", "rrn") if x.type == "kr_rrn"]
    # FRN
    f = pii.scan_cell(CANARY["frn"], "x")
    assert f and f[0].type == "kr_frn" and f[0].confidence == "high"
    # BRN
    f = pii.scan_cell(CANARY["brn"], "x")
    assert f and f[0].type == "kr_brn"
    assert not pii.scan_cell("000-00-00000", "biz")
    bad_brn = CANARY["brn"][:-1] + str((int(CANARY["brn"][-1]) + 1) % 10)
    assert not [x for x in pii.scan_cell(bad_brn, "biz_no") if x.type == "kr_brn"]
    # plain 10-digit BRN only with column hint
    plain = CANARY["brn"].replace("-", "")
    assert [x for x in pii.scan_cell(plain, "biz_no") if x.type == "kr_brn"]
    assert not [x for x in pii.scan_cell(plain, "amount") if x.type == "kr_brn"]


def test_pii_card_luhn_and_false_positive_controls():
    assert pii.luhn_ok("4111111111111111")
    assert not pii.luhn_ok("4111111111111112")
    assert pii.scan_cell("4111-1111-1111-1111", "")[0].type == "credit_card"
    assert not [x for x in pii.scan_cell("4111 1111 1111 1112", "") if x.type == "credit_card"]
    assert not [x for x in pii.scan_cell("1234 5678 9012 3456", "") if x.type == "credit_card"]
    f = pii.scan_cell("4111111111111111", "order_id")
    assert f and f[0].confidence == "low"
    # bank account needs context
    assert not pii.scan_cell("110-456-789012", "misc")
    assert pii.scan_cell("110-456-789012", "account_no")[0].type == "kr_bank_account"
    assert pii.scan_cell("110-456-789012", "misc", "국민은행")[0].type == "kr_bank_account"
    # dates and versions are not phones/IPs
    assert not pii.scan_cell("2026-03-11", "date")
    assert not pii.scan_cell("v1.2.3.4", "")
    assert not pii.scan_cell("1.2.3.4", "version")
    assert not pii.scan_cell("12:34:56", "time")
    assert not pii.scan_cell("192.168.1.10", "host")


def test_pii_min_confidence_and_detector_filter(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "p.csv").write_text(pii_csv_text(), encoding="utf-8")
    res = run("table_scan_pii", svc.table_scan_pii, path="p.csv", detectors=["email"])
    assert set(res["data"]["findings_by_type"]) == {"email"}
    bad = run("table_scan_pii", svc.table_scan_pii, path="p.csv", detectors=["nope"])
    assert bad["ok"] is False and "TBL_E002" in codes(bad)


def test_pii_in_jsonl_nested(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "p.jsonl").write_text(json.dumps({"id": 1, "user": {"email": CANARY["email"], "phone": CANARY["mobile"]}}, ensure_ascii=False) + "\n", encoding="utf-8")
    res = run("table_scan_pii", svc.table_scan_pii, path="p.jsonl")
    cols = {c["column"] for c in res["data"]["affected_columns"]}
    assert cols == {"user.email", "user.phone"}
    assert_zero_leak(json.dumps(res, ensure_ascii=False))


def test_cp949_pii_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    text = f"이름,연락처,이메일\n합성가,{CANARY['mobile']},{CANARY['email']}\n"
    (tmp_path / "ko_pii.csv").write_bytes(text.encode("cp949"))
    res = run("table_scan_pii", svc.table_scan_pii, path="ko_pii.csv")
    assert set(res["data"]["findings_by_type"]) == {"kr_mobile", "email"}
    assert_zero_leak(json.dumps(res, ensure_ascii=False))


# ------------------------------------------------------------------ schema
SCHEMA = {
    "allow_extra_columns": False,
    "columns": {
        "record_id": {"type": "string", "required": True, "unique": True, "pattern": "^ORD-[0-9]{6}$"},
        "signup_date": {"type": "date", "required": True, "date_format": "%Y-%m-%d"},
        "tier": {"type": "string", "required": True, "enum": ["bronze", "silver", "gold"]},
        "age": {"type": "integer", "minimum": 0, "maximum": 120},
        "amount": {"type": "number", "required": True, "minimum": 0},
        "active": {"type": "boolean", "required": True},
    },
}


def test_schema_valid_file_passes(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "ok.csv").write_text("record_id,signup_date,tier,age,amount,active\nORD-000001,2026-01-05,gold,30,1500,true\nORD-000002,2024-02-29,silver,,0,false\n", encoding="utf-8")
    res = run("table_validate_schema", svc.table_validate_schema, path="ok.csv", schema=SCHEMA)
    assert res["status"] == "PASS", res["issues"]


def test_schema_violations_all_detected_and_masked(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    secret_tier = "VIPSECRET"
    (tmp_path / "bad.csv").write_text(
        "record_id,signup_date,tier,age,amount,active,extra\n"
        f"ORD-000001,2025-02-29,{secret_tier},abc,-3,maybe,x\n"
        "ORD-000001,2026-13-01,silver,200,5,true,y\n"
        "BADID,2026-01-01,gold,10,5,true,z\n"
        ",2026-01-01,gold,10,5,true,z\n",
        encoding="utf-8",
    )
    res = run("table_validate_schema", svc.table_validate_schema, path="bad.csv", schema=SCHEMA, verbose=True)
    c = res["data"]["violations_by_code"]
    for code in ("TBL_E208", "TBL_E207", "TBL_E203", "TBL_E204", "TBL_E206", "TBL_E205", "TBL_E202", "TBL_E209"):
        assert code in c, (code, c)
    assert c["TBL_E208"] == 2  # leap day 2025 and month 13
    assert secret_tier not in json.dumps(res)
    assert res["status"] == "FAIL"


def test_schema_missing_required_column_and_json_schema_style(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "m.csv").write_text("record_id,tier\nORD-000001,gold\n", encoding="utf-8")
    res = run("table_validate_schema", svc.table_validate_schema, path="m.csv", schema=SCHEMA)
    assert "signup_date" in res["data"]["missing_required_columns"]
    js = {"type": "object", "properties": {"a": {"type": "integer"}}, "required": ["a"], "additionalProperties": False}
    (tmp_path / "j.jsonl").write_text('{"a": 1}\n{"a": "x"}\n{"b": 2}\n', encoding="utf-8")
    res = run("table_validate_schema", svc.table_validate_schema, path="j.jsonl", schema=js, verbose=True)
    c = res["data"]["violations_by_code"]
    assert c.get("TBL_E203") == 1 and c.get("TBL_E202") == 1 and c.get("TBL_E209") == 1


def test_schema_unsafe_pattern_blocked(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "m.csv").write_text("a\nxxx\n", encoding="utf-8")
    res = run("table_validate_schema", svc.table_validate_schema, path="m.csv", schema={"columns": {"a": {"pattern": "(a+)+$"}}})
    assert "TBL_S008" in codes(res)
    res = run("table_validate_schema", svc.table_validate_schema, path="m.csv")
    assert "TBL_E210" in codes(res)


# ------------------------------------------------------------------ sanitize
def test_sanitize_dry_run_default_and_write(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "p.csv").write_text(pii_csv_text(), encoding="utf-8")
    res = run("s", sanitize, path="p.csv", output_path="safe.csv")
    assert res["data"]["dry_run"] is True and not (tmp_path / "safe.csv").exists()
    assert_zero_leak(json.dumps(res, ensure_ascii=False))
    res = run("s", sanitize, path="p.csv", output_path="safe.csv", dry_run=False)
    assert res["data"]["written"] is True
    out = (tmp_path / "safe.csv").read_text(encoding="utf-8")
    assert_zero_leak(out)
    assert "TOK_RRN_" in out and "TOK_EMAIL_" in out
    assert_zero_leak(json.dumps(res, ensure_ascii=False))
    # overwrite blocked by default
    res = run("s", sanitize, path="p.csv", output_path="safe.csv", dry_run=False)
    assert "TBL_S008" in codes(res) and res["ok"] is False
    res = run("s", sanitize, path="p.csv", output_path="safe.csv", dry_run=False, allow_overwrite=True)
    assert res["data"]["written"] is True
    assert not list(tmp_path.glob(".tablegate_tmp_*"))


def test_sanitize_modes_and_determinism(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "p.csv").write_text(pii_csv_text(), encoding="utf-8")
    for mode, marker in (("mask", "******-1******"), ("redact", "<REDACTED:RRN>")):
        res = run("s", sanitize, path="p.csv", output_path=f"{mode}.csv", dry_run=False, mode=mode)
        out = (tmp_path / f"{mode}.csv").read_text(encoding="utf-8")
        assert marker in out, (mode, out)
        assert_zero_leak(out)
    monkeypatch.setenv("TABLEGATE_HMAC_KEY", "k" * 32)
    a = run("s", sanitize, path="p.csv", output_path="t1.csv", dry_run=False, hmac_key_env="TABLEGATE_HMAC_KEY")
    b = run("s", sanitize, path="p.csv", output_path="t2.csv", dry_run=False, hmac_key_env="TABLEGATE_HMAC_KEY")
    assert (tmp_path / "t1.csv").read_text() == (tmp_path / "t2.csv").read_text()
    assert a["data"]["tokenization"]["key_source"] == "environment"
    assert "TBL_W402" not in codes(a)
    bad = run("s", sanitize, path="p.csv", output_path="t3.csv", hmac_key_env="PATH")
    assert "TBL_S009" in codes(bad)


def test_sanitize_same_value_same_token_across_formats(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.csv").write_text(f"phone\n{CANARY['mobile']}\n", encoding="utf-8")
    (tmp_path / "b.csv").write_text(f"phone\n{CANARY['mobile'].replace('-', '')}\n", encoding="utf-8")
    run("s", sanitize, path="a.csv", output_path="a2.csv", dry_run=False)
    run("s", sanitize, path="b.csv", output_path="b2.csv", dry_run=False)
    assert (tmp_path / "a2.csv").read_text().splitlines()[1] == (tmp_path / "b2.csv").read_text().splitlines()[1]


def test_sanitize_column_actions_drop_and_formula(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "c.csv").write_text("id,memo,note\n1,secret-note,=1+1\n2,other,-7\n", encoding="utf-8")
    res = run("s", sanitize, path="c.csv", output_path="c2.csv", dry_run=False, column_actions={"memo": "drop", "id": "keep"})
    out = (tmp_path / "c2.csv").read_text()
    assert "memo" not in out.splitlines()[0] and "secret-note" not in out
    assert "'=1+1" in out and "2,-7" in out
    res = run("s", sanitize, path="c.csv", output_path="c3.csv", dry_run=False, column_actions={"memo": "mask"})
    out = (tmp_path / "c3.csv").read_text()
    assert "secret-note" not in out and "s***(len=11)" in out


def test_sanitize_cp949_to_utf8_and_jsonl(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    text = f"이름,연락처\n합성가,{CANARY['mobile']}\n"
    (tmp_path / "ko.csv").write_bytes(text.encode("cp949"))
    res = run("s", sanitize, path="ko.csv", output_path="ko_utf8.csv", dry_run=False, mode="mask")
    raw = (tmp_path / "ko_utf8.csv").read_bytes()
    assert "합성가" in raw.decode("utf-8") and res["data"]["input_encoding"] in ("cp949", "euc-kr")
    assert CANARY["mobile"] not in raw.decode("utf-8")
    (tmp_path / "p.jsonl").write_text(json.dumps({"id": 1, "user": {"email": CANARY["email"]}, "phone": CANARY["mobile"], "n": 3}, ensure_ascii=False) + "\n", encoding="utf-8")
    res = run("s", sanitize, path="p.jsonl", output_path="p_safe.jsonl", dry_run=False, mode="mask")
    obj = json.loads((tmp_path / "p_safe.jsonl").read_text(encoding="utf-8"))
    assert obj["id"] == 1 and obj["n"] == 3 and obj["user"]["email"] == "c***@e***.com"
    assert_zero_leak((tmp_path / "p_safe.jsonl").read_text(encoding="utf-8"))
    # output rescan finds nothing
    again = run("table_scan_pii", svc.table_scan_pii, path="p_safe.jsonl")
    assert again["data"]["total_findings"] == 0


def test_sanitized_csv_rescan_clean(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "p.csv").write_text(pii_csv_text(), encoding="utf-8")
    run("s", sanitize, path="p.csv", output_path="safe.csv", dry_run=False, mode="mask")
    res = run("table_scan_pii", svc.table_scan_pii, path="safe.csv")
    assert res["data"]["total_findings"] == 0, res["data"]


def test_sanitize_output_cannot_equal_input(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "p.csv").write_text(pii_csv_text(), encoding="utf-8")
    res = run("s", sanitize, path="p.csv", output_path="./p.csv", dry_run=False, allow_overwrite=True)
    assert res["ok"] is False
    assert (tmp_path / "p.csv").read_text(encoding="utf-8") == pii_csv_text()
