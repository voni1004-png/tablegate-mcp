# tablegate-mcp

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-tablegate-mcp-083bf8d9/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-tablegate-mcp-083bf8d9)

**AI 에이전트를 위한 무유출(Zero-Leak) CSV/TSV/JSONL 정합성·개인정보 게이트입니다.** 인코딩·구조·스키마를 점검하고 한국·글로벌 개인정보를 탐지해 안전한 작업본을 만들되, **원본 개인정보를 절대 반환하지 않습니다**.

AI 에이전트가 "컬럼만 보려고" 데이터 파일을 열면 그 안의 이메일·전화번호·주민등록 형식 번호·카드번호가 모두 모델 컨텍스트로 들어갑니다. `tablegate-mcp`는 파일을 로컬에서만 읽고 건수, 추론 타입, 형태 패턴(`dddd-dd-dd`), 마스킹 미리보기(`010-****-**32`), 행/열 위치, 구조화된 PASS/WARN/FAIL 결과만 돌려줍니다.

## AI 에이전트용 즉시 실행 (GitHub)

```bash
# PyPI 등록 전에도 동작
uvx --from git+https://github.com/voni1004-png/tablegate-mcp.git tablegate-mcp
uvx --from git+https://github.com/voni1004-png/tablegate-mcp.git tablegate audit data.csv --json
```

MCP 설정:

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

## MCP 툴 5종

| 툴 | 기능 |
| :--- | :--- |
| `table_profile_safe` | 원본 값 없이 행·열 수, 인코딩/BOM, 구분자, 결측률, 추론 타입, 형태 패턴, 이상치 요약 |
| `table_audit_structure` | CP949/EUC-KR/UTF-8-BOM, 모지바케, 깨진 따옴표, 열 개수 불일치, 중복·빈 헤더, JSONL 파싱 오류, 수식 주입 셀 |
| `table_validate_schema` | 컬럼 계약(필수, 타입, 범위, 정규식, 유일성, 날짜 형식) 기준 행 단위 위반 리포트(값은 마스킹) |
| `table_scan_pii` | 주민·외국인등록번호 체크섬, 사업자등록번호 체크섬, 휴대전화·유선전화, 계좌(문맥), 이메일, 카드 Luhn, IP 탐지. 마스킹 미리보기·위치·건수만 반환 |
| `table_sanitize_export` | UTF-8 정규화 + 결정론적 HMAC 토큰·마스킹·삭제 치환, 수식 주입 무력화. 기본 dry-run, 덮어쓰기는 `allow_overwrite=true` 필요, 원자적 쓰기 |

## 보안 기본값

- `TABLEGATE_ALLOWED_DIRS`(기본: 현재 작업 폴더) 밖 접근 차단, `..`·심볼릭 링크/Junction·UNC·URL·Windows 예약어·제어문자 차단
- 용량 상한: 데이터 파일 32 MiB(`TABLEGATE_MAX_FILE_BYTES`), 계약 파일 1 MiB, 행·열·필드 상한
- 계약 정규식의 ReDoS 위험 패턴 차단, 출력 확장자 화이트리스트, 구조 오류가 있는 입력은 내보내지 않음
- 응답 누출 가드: 탐지된 원본 값이 응답에 포함되면 응답을 폐기

## 라이선스

MIT
