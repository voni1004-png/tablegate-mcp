from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import assert_zero_leak, clean_csv_text, pii_csv_text
from tablegate_mcp import service as svc
from tablegate_mcp.sanitize import table_sanitize_export as sanitize

BS = chr(92)

TOOLS = [
    ("table_profile_safe", svc.table_profile_safe, {}),
    ("table_audit_structure", svc.table_audit_structure, {}),
    ("table_validate_schema", svc.table_validate_schema, {"schema": {"columns": {"id": {"type": "string"}}}}),
    ("table_scan_pii", svc.table_scan_pii, {}),
]


def codes(res):
    return [i["code"] for i in res["issues"]]


def call(tool, fn, **kw):
    return svc.run_guarded(tool, fn, **kw)


def san(**kw):
    return svc.run_guarded("table_sanitize_export", sanitize, **kw)


READ_ATTACKS = {
    "parent_traversal": ("../outside/secret.csv", {"TBL_S002"}),
    "nested_traversal": ("sub/../../outside/secret.csv", {"TBL_S002"}),
    "unc_forward": ("//server/share/secret.csv", {"TBL_S004"}),
    "unc_back": (BS + BS + "server" + BS + "share" + BS + "secret.csv", {"TBL_S004", "TBL_S002"}),
    "url_https": ("https://example.com/secret.csv", {"TBL_S004"}),
    "url_file": ("file:///etc/passwd", {"TBL_S004"}),
    "home_tilde": ("~/secret.csv", {"TBL_S001"}),
    "reserved_nul": ("NUL.csv", {"TBL_S005"}),
    "reserved_con": ("CON", {"TBL_S005"}),
    "ads_colon": ("data.csv:stream", {"TBL_S005"}),
    "control_char": ("data" + chr(0) + ".csv", {"TBL_S006"}),
    "trailing_dot": ("data.csv.", {"TBL_S005"}),
    "empty": ("", {"TBL_S006"}),
}


def _setup(tmp_path, monkeypatch):
    work = tmp_path / "work"
    outside = tmp_path / "outside"
    work.mkdir()
    outside.mkdir()
    (outside / "secret.csv").write_text(pii_csv_text(), encoding="utf-8")
    (work / "ok.csv").write_text(clean_csv_text(), encoding="utf-8")
    monkeypatch.chdir(work)
    monkeypatch.setenv("TABLEGATE_ALLOWED_DIRS", str(work))
    return work, outside


def _assert_blocked(res, allowed, work, outside):
    assert res["ok"] is False and res["status"] == "FAIL", res
    cs = codes(res)
    assert any(c in allowed for c in cs), (cs, allowed)
    blob = json.dumps(res, ensure_ascii=False)
    assert str(tmp_abs(outside)) not in blob and str(tmp_abs(work)) not in blob
    assert_zero_leak(blob)


def tmp_abs(p):
    return os.path.realpath(p)


READ_ATTACKS["absolute_outside"] = (None, {"TBL_S001"})


@pytest.mark.parametrize("attack", sorted(READ_ATTACKS))
@pytest.mark.parametrize("tool,fn,extra", TOOLS, ids=[t[0] for t in TOOLS])
def test_read_attacks_blocked_for_every_read_tool(tmp_path, monkeypatch, attack, tool, fn, extra):
    work, outside = _setup(tmp_path, monkeypatch)
    path, allowed = READ_ATTACKS[attack]
    if attack == "absolute_outside":
        path = str(outside / "secret.csv")
    res = call(tool, fn, path=path, **extra)
    _assert_blocked(res, allowed, work, outside)


@pytest.mark.parametrize("attack", sorted(READ_ATTACKS))
def test_read_attacks_blocked_for_sanitize_input(tmp_path, monkeypatch, attack):
    work, outside = _setup(tmp_path, monkeypatch)
    path, allowed = READ_ATTACKS[attack]
    if attack == "absolute_outside":
        path = str(outside / "secret.csv")
    _assert_blocked(san(path=path, output_path="out.csv", dry_run=False), allowed, work, outside)
    assert not (work / "out.csv").exists()


WRITE_ATTACKS = [k for k in READ_ATTACKS if k not in ("empty",)]


@pytest.mark.parametrize("attack", sorted(WRITE_ATTACKS))
def test_write_attacks_blocked_for_sanitize_output(tmp_path, monkeypatch, attack):
    work, outside = _setup(tmp_path, monkeypatch)
    path, allowed = READ_ATTACKS[attack]
    if attack == "absolute_outside":
        path = str(outside / "new.csv")
    _assert_blocked(san(path="ok.csv", output_path=path, dry_run=False), allowed, work, outside)
    assert not (outside / "new.csv").exists()


def test_symlink_file_and_dir_blocked(tmp_path, monkeypatch):
    work, outside = _setup(tmp_path, monkeypatch)
    try:
        os.symlink(outside / "secret.csv", work / "link.csv")
        os.symlink(outside, work / "linkdir")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    for tool, fn, extra in TOOLS:
        _assert_blocked(call(tool, fn, path="link.csv", **extra), {"TBL_S003"}, work, outside)
        _assert_blocked(call(tool, fn, path="linkdir/secret.csv", **extra), {"TBL_S003"}, work, outside)
    _assert_blocked(san(path="link.csv", output_path="o.csv", dry_run=False), {"TBL_S003"}, work, outside)
    os.symlink(outside / "target.csv", work / "outlink.csv")
    _assert_blocked(san(path="ok.csv", output_path="outlink.csv", dry_run=False, allow_overwrite=True), {"TBL_S003"}, work, outside)
    assert not (outside / "target.csv").exists()


def test_symlink_inside_allowed_dir_also_blocked(tmp_path, monkeypatch):
    work, outside = _setup(tmp_path, monkeypatch)
    try:
        os.symlink(work / "ok.csv", work / "alias.csv")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    res = call("table_profile_safe", svc.table_profile_safe, path="alias.csv")
    assert "TBL_S003" in codes(res)


def test_size_cap(tmp_path, monkeypatch):
    work, outside = _setup(tmp_path, monkeypatch)
    monkeypatch.setenv("TABLEGATE_MAX_FILE_BYTES", "100")
    (work / "big.csv").write_text("a,b\n" + "1,2\n" * 100, encoding="utf-8")
    for tool, fn, extra in TOOLS:
        res = call(tool, fn, path="big.csv", **extra)
        assert "TBL_S007" in codes(res), (tool, codes(res))
    assert "TBL_S007" in codes(san(path="big.csv", output_path="o.csv"))


def test_allowed_dirs_fail_closed(tmp_path, monkeypatch):
    work, outside = _setup(tmp_path, monkeypatch)
    monkeypatch.setenv("TABLEGATE_ALLOWED_DIRS", str(tmp_path / "does-not-exist"))
    res = call("table_profile_safe", svc.table_profile_safe, path="ok.csv")
    assert "TBL_S001" in codes(res)


def test_overwrite_protection_and_input_equals_output(tmp_path, monkeypatch):
    work, outside = _setup(tmp_path, monkeypatch)
    (work / "exists.csv").write_text("keep\n", encoding="utf-8")
    res = san(path="ok.csv", output_path="exists.csv", dry_run=False)
    assert "TBL_S008" in codes(res)
    assert (work / "exists.csv").read_text() == "keep\n"
    res = san(path="ok.csv", output_path="ok.csv", dry_run=False, allow_overwrite=True)
    assert res["ok"] is False
    assert (work / "ok.csv").read_text(encoding="utf-8") == clean_csv_text()


def test_dry_run_never_writes(tmp_path, monkeypatch):
    work, outside = _setup(tmp_path, monkeypatch)
    res = san(path="ok.csv", output_path="never.csv")
    assert res["data"]["written"] is False and not (work / "never.csv").exists()


def test_unsupported_binary_formats_rejected(tmp_path, monkeypatch):
    work, outside = _setup(tmp_path, monkeypatch)
    (work / "book.xlsx").write_bytes(b"PK\x03\x04fake")
    res = call("table_profile_safe", svc.table_profile_safe, path="book.xlsx")
    assert "TBL_E002" in codes(res)


def test_directory_and_missing_file(tmp_path, monkeypatch):
    work, outside = _setup(tmp_path, monkeypatch)
    (work / "adir.csv").mkdir()
    assert call("table_profile_safe", svc.table_profile_safe, path="adir.csv")["ok"] is False
    assert "TBL_E001" in codes(call("table_profile_safe", svc.table_profile_safe, path="missing.csv"))


def test_schema_path_traversal_blocked(tmp_path, monkeypatch):
    work, outside = _setup(tmp_path, monkeypatch)
    (outside / "s.json").write_text('{"columns": {"id": {}}}', encoding="utf-8")
    res = call("table_validate_schema", svc.table_validate_schema, path="ok.csv", schema_path="../outside/s.json")
    assert "TBL_S002" in codes(res)


def test_errors_do_not_leak_values_or_paths(tmp_path, monkeypatch):
    work, outside = _setup(tmp_path, monkeypatch)
    (work / "p.csv").write_text(pii_csv_text(), encoding="utf-8")
    for tool, fn, extra in TOOLS:
        res = call(tool, fn, path="p.csv", verbose=True, **extra)
        blob = json.dumps(res, ensure_ascii=False)
        assert_zero_leak(blob)
        assert str(work) not in blob


def test_cli_exit_codes_and_zero_leak(tmp_path, monkeypatch):
    work, outside = _setup(tmp_path, monkeypatch)
    (work / "p.csv").write_text(pii_csv_text(), encoding="utf-8")
    env = dict(os.environ, TABLEGATE_ALLOWED_DIRS=str(work))
    base = [sys.executable, "-m", "tablegate_mcp.cli"]
    r = subprocess.run(base + ["scan-pii", "p.csv", "--json"], capture_output=True, text=True, env=env, cwd=work)
    assert r.returncode == 0, r.stderr
    assert_zero_leak(r.stdout + r.stderr)
    r = subprocess.run(base + ["profile", "../outside/secret.csv", "--json"], capture_output=True, text=True, env=env, cwd=work)
    assert r.returncode == 3
    assert_zero_leak(r.stdout + r.stderr)
    r = subprocess.run(base + ["sanitize", "p.csv", "safe.csv", "--json"], capture_output=True, text=True, env=env, cwd=work)
    assert not (work / "safe.csv").exists()  # dry run by default
    assert_zero_leak(r.stdout + r.stderr)
    r = subprocess.run(base + ["sanitize", "p.csv", "safe.csv", "--write", "--json"], capture_output=True, text=True, env=env, cwd=work)
    assert (work / "safe.csv").exists()
    assert_zero_leak((work / "safe.csv").read_text(encoding="utf-8") + r.stdout)
    r = subprocess.run(base + ["--version"], capture_output=True, text=True, env=env, cwd=work)
    assert "0.1.0" in r.stdout
