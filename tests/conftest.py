from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tablegate_mcp import pii  # noqa: E402


def make_rrn(front: str, g: str, tail5: str) -> str:
    d = [int(c) for c in front + g + tail5]
    return f"{front}-{g}{tail5}{pii.rrn_check_digit(d + [0])}"


def make_frn(front: str, g: str, tail5: str) -> str:
    d = [int(c) for c in front + g + tail5]
    return f"{front}-{g}{tail5}{pii.frn_check_digit(d + [0])}"


def make_brn(nine: str) -> str:
    for c in range(10):
        d = [int(x) for x in nine + str(c)]
        if pii.brn_checksum_ok(d):
            return f"{nine[:3]}-{nine[3:5]}-{nine[5:]}{c}"
    raise AssertionError


# 100% synthetic canaries (not real people / organisations)
CANARY = {
    "rrn": make_rrn("900101", "1", "23456"),
    "frn": make_frn("850315", "5", "12345"),
    "brn": make_brn("123456789"),
    "mobile": "010-9876-5432",
    "mobile_plain": "01055556666",
    "landline": "02-777-8888",
    "email": "canary.person@example.com",
    "card": "4111 1111 1111 1111",
    "ip": "203.0.113.77",
    "acct": "110-456-789012",
}


def forbidden_fragments() -> list[str]:
    c = CANARY
    frags = [
        c["rrn"], c["rrn"].replace("-", ""), c["rrn"][:6], c["rrn"][-6:],
        c["frn"], c["frn"].replace("-", ""),
        c["brn"], c["brn"].replace("-", ""),
        c["mobile"], c["mobile"].replace("-", ""), "9876",
        c["mobile_plain"], "5555",
        c["landline"], "777-8888",
        c["email"], "canary.person",
        c["card"], c["card"].replace(" ", ""), "1111 1111",
        c["ip"],
        c["acct"], "789012",
    ]
    return sorted(set(f for f in frags if len(f) >= 3))


def assert_zero_leak(blob: str) -> None:
    for f in forbidden_fragments():
        assert f not in blob, f"leak of fragment {f!r}"


HEADER = "id,name,email,phone,rrn,frn,biz_no,card,ip,account_no,amount,memo"


def pii_csv_text() -> str:
    c = CANARY
    rows = [
        HEADER,
        f"1,합성가,{c['email']},{c['mobile']},{c['rrn']},{c['frn']},{c['brn']},{c['card']},{c['ip']},{c['acct']},1500,ok",
        f"2,합성나,,{c['mobile_plain']},,,,,,,2500,plain",
        "3,합성다,,,,,,,,,3500,none",
    ]
    return "\n".join(rows) + "\n"


def clean_csv_text() -> str:
    return (
        "order_id,product,qty,price,ordered_on,active\n"
        "A-1001,Bolt M8,10,1250,2026-01-05,true\n"
        "A-1002,Nut M8,25,300,2026-01-06,false\n"
        "A-1003,Washer,7,90,2026-01-07,true\n"
        "A-1004,Bracket,3,-50,2026-01-08,true\n"
    )


CLEAN_JSONL = (
    '{"order_id": "A-1001", "qty": 10, "price": 1250.5, "active": true}\n'
    '{"order_id": "A-1002", "qty": 25, "price": 300, "active": false, "note": "ok"}\n'
)


CLEAN_TSV = "code\tlabel\tvalue\nX1\talpha\t10\nX2\tbeta\t20\n"


CLEAN_KO_CP949 = "코드,이름,수량\nK1,볼트,10\nK2,너트,20\nK3,와셔,30\n"


CLEAN_EURO = "city,country\ncafé,France\nMünchen,Deutschland\nEspañol,España\n"


