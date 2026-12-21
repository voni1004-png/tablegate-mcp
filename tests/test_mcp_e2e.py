"""Real MCP stdio client-server end-to-end tests for tablegate-mcp."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from conftest import assert_zero_leak, pii_csv_text

TOOLS = ["table_audit_structure", "table_profile_safe", "table_sanitize_export", "table_scan_pii", "table_validate_schema"]


def _payload(result) -> dict:
    if getattr(result, "structuredContent", None):
        sc = result.structuredContent
        if isinstance(sc, dict) and "result" in sc and isinstance(sc["result"], str):
            return json.loads(sc["result"])
    return json.loads(result.content[0].text)


def test_mcp_stdio_all_5_tools_e2e(tmp_path: Path) -> None:
    (tmp_path / "p.csv").write_text(pii_csv_text(), encoding="utf-8")
    (tmp_path / "schema.json").write_text(json.dumps({"columns": {"id": {"type": "integer", "required": True}, "amount": {"type": "number", "minimum": 0}}}), encoding="utf-8")

    async def _run() -> None:
        env = dict(os.environ)
        env["TABLEGATE_ALLOWED_DIRS"] = str(tmp_path)
        params = StdioServerParameters(command=sys.executable, args=["-m", "tablegate_mcp"], env=env, cwd=str(tmp_path))
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert sorted(t.name for t in tools.tools) == TOOLS
                for t in tools.tools:
                    assert t.description and t.inputSchema

                calls = [
                    ("table_profile_safe", {"path": "p.csv", "verbose": True}),
                    ("table_audit_structure", {"path": "p.csv"}),
                    ("table_validate_schema", {"path": "p.csv", "schema_path": "schema.json"}),
                    ("table_scan_pii", {"path": "p.csv", "verbose": True}),
                    ("table_sanitize_export", {"path": "p.csv", "output_path": "safe.csv"}),
                ]
                results = {}
                for name, args in calls:
                    res = _payload(await session.call_tool(name, args))
                    for key in ("schema_version", "ok", "status", "summary", "issues", "next_action", "truncated"):
                        assert key in res, (name, key)
                    assert_zero_leak(json.dumps(res, ensure_ascii=False))
                    assert str(tmp_path) not in json.dumps(res)
                    results[name] = res
                assert results["table_profile_safe"]["status"] == "PASS"
                assert results["table_audit_structure"]["status"] == "PASS"
                assert results["table_validate_schema"]["status"] in ("PASS", "WARN") and results["table_validate_schema"]["data"]["rows_failed"] == 0
                assert results["table_scan_pii"]["data"]["total_findings"] >= 9
                assert results["table_sanitize_export"]["data"]["dry_run"] is True
                assert not (tmp_path / "safe.csv").exists()

                # write, then verify the output no longer contains PII
                res = _payload(await session.call_tool("table_sanitize_export", {"path": "p.csv", "output_path": "safe.csv", "dry_run": False, "mode": "mask"}))
                assert res["data"]["written"] is True
                assert_zero_leak((tmp_path / "safe.csv").read_text(encoding="utf-8"))
                res = _payload(await session.call_tool("table_scan_pii", {"path": "safe.csv"}))
                assert res["data"]["total_findings"] == 0

                # security blocks travel through MCP as structured envelopes
                for bad in ("../p.csv", "https://example.com/x.csv", "//server/share/x.csv", "NUL.csv"):
                    res = _payload(await session.call_tool("table_scan_pii", {"path": bad}))
                    assert res["ok"] is False and res["issues"][0]["code"].startswith("TBL_S"), bad
                # bad argument types do not crash the server
                raw = await session.call_tool("table_profile_safe", {"path": 123})
                # the SDK rejects a non-string path before the tool runs, or the tool returns a FAIL envelope
                if getattr(raw, "isError", False):
                    assert raw.content
                else:
                    assert _payload(raw)["ok"] is False
                # server still alive afterwards
                res = _payload(await session.call_tool("table_profile_safe", {"path": "p.csv"}))
                assert res["ok"] is True

    import asyncio

    asyncio.run(_run())


def test_mcp_stdio_jsonl_and_cp949_e2e(tmp_path: Path) -> None:
    (tmp_path / "d.jsonl").write_text('{"id": 1, "email": "canary.person@example.com"}\n{"id": 2}\n', encoding="utf-8")
    (tmp_path / "k.csv").write_bytes("이름,연락처\n합성가,010-9876-5432\n".encode("cp949"))

    async def _run() -> None:
        env = dict(os.environ)
        env["TABLEGATE_ALLOWED_DIRS"] = str(tmp_path)
        params = StdioServerParameters(command=sys.executable, args=["-m", "tablegate_mcp"], env=env, cwd=str(tmp_path))
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                res = _payload(await session.call_tool("table_scan_pii", {"path": "d.jsonl"}))
                assert "email" in res["data"]["findings_by_type"]
                assert_zero_leak(json.dumps(res, ensure_ascii=False))
                res = _payload(await session.call_tool("table_audit_structure", {"path": "k.csv"}))
                assert res["data"]["encoding_detection"]["detected"] in ("cp949", "euc-kr")
                res = _payload(await session.call_tool("table_sanitize_export", {"path": "k.csv", "output_path": "k_utf8.csv", "dry_run": False}))
                assert res["data"]["written"] is True
                text = (tmp_path / "k_utf8.csv").read_bytes().decode("utf-8")
                assert "합성가" in text
                assert_zero_leak(text)

    import asyncio

    asyncio.run(_run())
