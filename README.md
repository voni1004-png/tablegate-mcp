<!-- mcp-name: io.github.voni1004-png/tablegate-mcp -->
# tablegate-mcp

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-tablegate-mcp-083bf8d9/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-tablegate-mcp-083bf8d9)

[![tablegate-mcp on Glama](https://glama.ai/mcp/servers/voni1004-png/tablegate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/voni1004-png/tablegate-mcp)

**Zero-leak CSV / TSV / JSONL integrity and PII gate for AI agents.** Audit encoding, structure and schemas, detect Korean and global PII, and export a safe working copy, **without ever returning raw personal data**.

When an AI agent opens a data export "just to look at the columns", every email, phone number, national ID and card number in it lands in the model context. `tablegate-mcp` reads tables locally and returns only counts, inferred types, shape patterns (`dddd-dd-dd`), masked previews (`010-****-**32`), row/column locations and structured PASS/WARN/FAIL findings.

## For AI Agents (Instant Run via GitHub)

```bash
# Works before PyPI publication. No clone, no build step.
uvx --from git+https://github.com/voni1004-png/tablegate-mcp.git tablegate-mcp     # MCP server (stdio)
uvx --from git+https://github.com/voni1004-png/tablegate-mcp.git tablegate audit data.csv --json
```

Agent metadata: [`llms.txt`](llms.txt), [`skills/tablegate/SKILL.md`](skills/tablegate/SKILL.md), [`server.json`](server.json) (`io.github.voni1004-png/tablegate-mcp`), [`smithery.yaml`](smithery.yaml), [`mcp.json`](mcp.json), [`.mcp.json`](.mcp.json).

```json
{
  "mcpServers": {
    "tablegate": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/voni1004-png/tablegate-mcp.git", "tablegate-mcp"],
      "env": { "TABLEGATE_ALLOWED_DIRS": "/absolute/path/to/data" }
    }
  }
}
```

## Features

- **Zero-Leak by design.** Raw PII is never returned. Header names and JSONL keys that themselves contain PII are masked. An output leak guard discards any response that would contain a detected raw value.
- **Structure and encoding audit:** CP949 / EUC-KR / UTF-8 / UTF-8-BOM / UTF-16 detection, mojibake (UTF-8 read as Latin-1/CP1252, CP949 read as Latin-1), broken or unclosed quotes, ragged rows, duplicate/empty headers, NUL bytes, mixed line endings, JSONL parse errors, non-object records and duplicate keys.
- **Schema validation:** column contract (JSON) or JSON Schema style: required, nullable, type, minimum/maximum, length, ReDoS-screened regex, unique, enum, date_format. Row-level violations with masked values.
- **PII detection:** Korean RRN / foreigner registration number (checksum), business registration number (checksum), mobile / landline, bank account by context; email, credit card (Luhn + brand/length), IPv4 / IPv6.
- **Safe export:** UTF-8 normalisation, deterministic HMAC-SHA256 tokens (`tokenize`), masking or redaction, per-column actions (`mask`, `tokenize`, `redact`, `drop`, `keep`), spreadsheet formula-injection neutralisation, `dry_run=true` by default, no overwrite unless `allow_overwrite=true`, atomic writes.
- **Pure Python:** only the `mcp` SDK is required; no external binaries. XLSX is out of scope (CSV/TSV/JSONL only).

## MCP Tools (5)

| Tool | Purpose |
| :--- | :--- |
| `table_profile_safe` | Row/column counts, encoding/BOM, delimiter, null rates, inferred types, shape patterns and outlier summaries, without raw values. |
| `table_audit_structure` | Encoding, mojibake, quotes, ragged rows, headers, line endings, JSONL errors, formula-injection cells. |
| `table_validate_schema` | Validate rows against an inline `schema` object or `schema_path` JSON contract. |
| `table_scan_pii` | Local PII detection; masked previews, locations and counts only. |
| `table_sanitize_export` | Write a UTF-8, masked/tokenised working copy. Dry-run by default. |

## CLI

```bash
tablegate profile data.csv --json
tablegate audit data.csv --strict --json
tablegate validate data.csv contract.json --json
tablegate scan-pii data.jsonl --min-confidence medium --json
tablegate sanitize data.csv safe.csv --mode tokenize              # dry-run preview
tablegate sanitize data.csv safe.csv --mode mask --write          # write (fails if safe.csv exists)
tablegate sanitize data.csv safe.csv --write --allow-overwrite
tablegate sanitize data.csv safe.csv --column-action phone=drop --write
```

Exit codes: `0` PASS/WARN, `2` FAIL or usage error, `3` security block.

## Response format

Every tool returns JSON with `schema_version`, `ok`, `status` (`PASS`/`WARN`/`FAIL`), `summary` (`headline`, `counts`), `issues[]` (`code`, `severity`, `location{file,row,line,column}`, `message`, `fix_hint`), `data`, `next_action`, `truncated`. By default lists are capped at 20 items; `verbose=true` raises the cap to 200.

Code families: `TBL_S###` security blocks, `TBL_E###` errors, `TBL_W###` warnings.

## Contract file example

```json
{
  "columns": {
    "order_id": { "type": "string", "required": true, "unique": true, "pattern": "^ORD-[0-9]{6}$" },
    "quantity": { "type": "integer", "minimum": 1, "maximum": 1000 },
    "status": { "type": "string", "enum": ["new", "paid", "shipped"] },
    "ordered_at": { "type": "date", "date_format": "%Y-%m-%d", "nullable": true }
  },
  "allow_extra_columns": true
}
```

## Security defaults

- Paths are confined to `TABLEGATE_ALLOWED_DIRS` (default: current working directory). `..`, symlinks/junctions, UNC paths, URLs, Windows reserved names, trailing dots/spaces and control characters are rejected.
- Size caps: table files 32 MiB (`TABLEGATE_MAX_FILE_BYTES`), contract files 1 MiB, field size, row and column limits. Exceeding the row limit is an error, not silent truncation.
- Contract regexes are screened for catastrophic backtracking (nested repeats, branches inside repeats, backreferences, lookarounds).
- Output files are limited to table extensions (`.csv`, `.tsv`, `.tab`, `.txt`, `.jsonl`, `.ndjson`). Structurally broken inputs are not exported.
- Cells starting with `=`, `+`, `-`, `@`, tab or CR are reported and neutralised on export (CSV formula injection).
- File contents are treated as data; nothing is executed.

## License

MIT. Korean documentation: [README.ko.md](README.ko.md).
