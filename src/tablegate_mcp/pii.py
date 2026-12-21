"""Local PII detection with checksums and masked previews (Zero-Leak).

Detectors return spans inside a cell. Callers must only ever expose
``mask_value`` output, never the raw matched text.
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import re
from dataclasses import dataclass

PII_TYPES = (
    "kr_rrn",
    "kr_frn",
    "kr_brn",
    "kr_mobile",
    "kr_landline",
    "kr_bank_account",
    "email",
    "credit_card",
    "ipv4",
    "ipv6",
)
TYPE_CODE = {
    "kr_rrn": "TBL_W301",
    "kr_frn": "TBL_W302",
    "kr_brn": "TBL_W303",
    "kr_mobile": "TBL_W304",
    "kr_landline": "TBL_W305",
    "kr_bank_account": "TBL_W306",
    "email": "TBL_W307",
    "credit_card": "TBL_W308",
    "ipv4": "TBL_W309",
    "ipv6": "TBL_W310",
}
CONF_RANK = {"low": 0, "medium": 1, "high": 2}


@dataclass
class Finding:
    start: int
    end: int
    type: str
    confidence: str

    @property
    def text(self) -> str:  # pragma: no cover - convenience only
        return ""


# ---------------------------------------------------------------- checksums
def rrn_check_digit(d: list[int]) -> int:
    w = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5]
    s = sum(a * b for a, b in zip(d[:12], w))
    return (11 - s % 11) % 10


def frn_check_digit(d: list[int]) -> int:
    w = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5]
    s = sum(a * b for a, b in zip(d[:12], w))
    return (13 - s % 11) % 10


def brn_checksum_ok(d: list[int]) -> bool:
    w = [1, 3, 7, 1, 3, 7, 1, 3, 5]
    s = sum(a * b for a, b in zip(d[:9], w)) + (d[8] * 5) // 10
    return (10 - s % 10) % 10 == d[9]


def luhn_ok(num: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(num)):
        x = int(ch)
        if i % 2 == 1:
            x *= 2
            if x > 9:
                x -= 9
        total += x
    return total % 10 == 0


def _valid_birth(yy: int, mm: int, dd: int, century: int) -> _dt.date | None:
    try:
        return _dt.date(century + yy, mm, dd)
    except ValueError:
        return None


# ---------------------------------------------------------------- patterns
_RRN_RE = re.compile(r"(?<![0-9A-Za-z])(\d{6})([\- ]?)(\d{7})(?![0-9A-Za-z])")
_BRN_H_RE = re.compile(r"(?<!\d)(\d{3})-(\d{2})-(\d{5})(?!\d)")
_BRN_P_RE = re.compile(r"(?<![\d-])(\d{10})(?![\d-])")
_NB = r"(?<!\d)(?<!\d[\-])"  # not preceded by a digit or digit+hyphen (letter+hyphen like TEL- is allowed)
_MOBILE_RE = re.compile(
    _NB + r"(?:(?:\+?82)[\- .]?\(?0?\)?[\- .]?|0)1[016789](?:[\- .]?)\d{3,4}(?:[\- .]?)\d{4}(?!\d)"
)
_LANDLINE_RE = re.compile(
    _NB + r"(?:\(0(?:2|3[1-3]|4[1-4]|5[1-5]|6[1-4]|70|50\d)\)[\- .]?|0(?:2|3[1-3]|4[1-4]|5[1-5]|6[1-4]|70|50\d)([\- .]))\d{3,4}(?:[\- .])\d{4}(?!\d)"
)
_ACCOUNT_H_RE = re.compile(_NB + r"\d{2,6}(?:-\d{2,8}){1,4}(?!\d)(?!-\d)")
_ACCOUNT_P_RE = re.compile(r"(?<!\d)\d{10,16}(?!\d)")
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}(?![A-Za-z0-9\-])"
)
_CARD_RE = re.compile(_NB + r"\d(?:[ \-]?\d){12,18}(?!\d)(?!-\d)")
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)")
_IPV6_RE = re.compile(r"(?<![0-9A-Za-z:.])[0-9A-Fa-f:.]{2,45}(?![0-9A-Za-z:])")

_FILE_EXT_TLDS = {"png", "jpg", "jpeg", "gif", "csv", "txt", "json", "pdf", "zip", "svg", "md"}

HINTS = {
    "kr_rrn": ("rrn", "jumin", "resident", "ssn", "national_id", "id_no", "주민", "식별번호"),
    "kr_frn": ("frn", "foreigner", "alien", "외국인"),
    "kr_brn": ("brn", "biz", "business", "company_reg", "사업자"),
    "kr_mobile": ("phone", "mobile", "tel", "hp", "cell", "contact", "전화", "연락처", "휴대폰", "핸드폰", "휴대"),
    "kr_landline": ("phone", "tel", "fax", "contact", "전화", "연락처", "팩스"),
    "kr_bank_account": ("account", "acct", "bank", "계좌", "입금", "출금", "은행"),
    "credit_card": ("card", "카드"),
}
NEG_CARD_HINTS = ("order", "invoice", "tracking", "sku", "barcode", "tx_id", "주문", "송장", "운송장", "거래")
NEG_IP_HINTS = ("version", "ver", "build", "release", "semver")
BANK_NAMES_KO = ("국민은행", "신한은행", "우리은행", "하나은행", "농협은행", "농협", "기업은행", "카카오뱅크", "토스뱅크", "케이뱅크", "우체국", "새마을금고", "신협", "수협은행", "수협", "대구은행", "부산은행", "경남은행", "광주은행", "전북은행", "제주은행", "산업은행", "씨티은행", "sc제일은행", "kb국민", "nh농협")
BANK_NAMES_EN = re.compile(r"\b(?:kb|nh|ibk|kookmin|shinhan|woori|hana)\b(?:\s*bank)?|\b(?:kookmin|shinhan|woori|hana)\b")


def _hint(column: str | None, kind: str) -> bool:
    if not column:
        return False
    c = column.lower()
    return any(h in c for h in HINTS.get(kind, ()))


def _neg_hint(column: str | None, words: tuple[str, ...]) -> bool:
    if not column:
        return False
    c = column.lower()
    return any(h in c for h in words)


def _overlaps(a: Finding, b: Finding) -> bool:
    return a.start < b.end and b.start < a.end


def _digits(s: str) -> list[int]:
    return [int(c) for c in s if c.isdigit()]


def scan_cell(
    value: str,
    column: str | None = None,
    row_context: str = "",
    detectors: set[str] | None = None,
    include_private_ip: bool = False,
    use_column_hints: bool = True,
) -> list[Finding]:
    if not value or len(value) > 100_000:
        return []
    want = set(detectors) if detectors else set(PII_TYPES)
    col = column if use_column_hints else None
    found: list[Finding] = []

    def add(s: int, e: int, t: str, c: str) -> None:
        if t in want:
            found.append(Finding(s, e, t, c))

    # emails first (may contain digits)
    if "email" in want:
        for m in _EMAIL_RE.finditer(value):
            local = m.group(0).split("@", 1)[0]
            tld = m.group(0).rsplit(".", 1)[-1].lower()
            if local.startswith(".") or local.endswith(".") or ".." in local or tld in _FILE_EXT_TLDS:
                continue
            add(m.start(), m.end(), "email", "high")

    # RRN / FRN
    if want & {"kr_rrn", "kr_frn"}:
        for m in _RRN_RE.finditer(value):
            front, sep, back = m.group(1), m.group(2), m.group(3)
            d = _digits(front + back)
            g = d[6]
            mm, dd = d[2] * 10 + d[3], d[4] * 10 + d[5]
            if g in (1, 2, 5, 6):
                century = 1900
            elif g in (3, 4, 7, 8):
                century = 2000
            elif g in (9, 0):
                century = 1800
            else:
                continue
            birth = _valid_birth(d[0] * 10 + d[1], mm, dd, century)
            if birth is None or birth > _dt.date.today():
                continue
            hyphen = sep == "-"
            is_frn = g in (5, 6, 7, 8)
            kind = "kr_frn" if is_frn else "kr_rrn"
            ok = (frn_check_digit(d) if is_frn else rrn_check_digit(d)) == d[12]
            hint = _hint(col, kind) or _hint(col, "kr_rrn")
            if ok:
                if hyphen:
                    conf = "high"
                else:
                    # 13-digit epoch-ms timestamps start with 1 and decode to impossible months mostly; still require hint or non-timestamp shape
                    conf = "high" if hint else "medium"
                    if not hint and front[0] == "1" and 1_000_000_000_000 <= int(front + back) <= 2_200_000_000_000 and not _hint(col, kind):
                        # could be a millisecond timestamp; keep medium only if birth month plausible -> already checked
                        conf = "low"
            elif g in (9, 0):
                conf = "low"
            else:
                if not hyphen:
                    continue
                post_random = birth >= _dt.date(2020, 10, 1) and g in (3, 4, 7, 8)
                if post_random or hint:
                    conf = "medium"
                else:
                    conf = "low"
            add(m.start(), m.end(), kind, conf)

    # BRN
    if "kr_brn" in want:
        for m in _BRN_H_RE.finditer(value):
            d = _digits(m.group(0))
            if d[0] == 0 or (d[3] == 0 and d[4] == 0):
                continue
            if brn_checksum_ok(d):
                add(m.start(), m.end(), "kr_brn", "high")
        if _hint(col, "kr_brn"):
            for m in _BRN_P_RE.finditer(value):
                d = _digits(m.group(0))
                if d[0] == 0 or (d[3] == 0 and d[4] == 0):
                    continue
                if brn_checksum_ok(d):
                    add(m.start(), m.end(), "kr_brn", "medium")

    # phones
    if "kr_mobile" in want:
        for m in _MOBILE_RE.finditer(value):
            txt = m.group(0)
            digits = "".join(c for c in txt if c.isdigit())
            body = txt
            intl = False
            mm = re.match(r"^\+?82[\- .]?", body)
            if mm and (body.startswith("+") or body.startswith("82")):
                body = body[mm.end():]
                intl = True
                body = re.sub(r"^\(?0?\)?[\- .]?", "", body) if body.startswith("(") else body
            seps = {c for c in body if c in "-. "}
            if len(seps) > 1:
                continue
            national = digits[2:] if intl and digits.startswith("82") else digits
            if not national.startswith("0"):
                national = "0" + national
            if national.startswith("010") and len(national) != 11:
                continue
            if not (10 <= len(national) <= 11):
                continue
            if txt.startswith("+") or txt.startswith("82"):
                pass
            if not seps:
                if national.startswith("010") and len(national) == 11:
                    conf = "high"
                elif _hint(col, "kr_mobile"):
                    conf = "high"
                else:
                    conf = "medium"
            else:
                conf = "high"
            add(m.start(), m.end(), "kr_mobile", conf)
    if "kr_landline" in want:
        for m in _LANDLINE_RE.finditer(value):
            add(m.start(), m.end(), "kr_landline", "high")

    # credit cards
    if "credit_card" in want:
        for m in _CARD_RE.finditer(value):
            txt = m.group(0)
            num = re.sub(r"[ \-]", "", txt)
            if not (13 <= len(num) <= 19) or len(set(num)) == 1:
                continue
            if not luhn_ok(num) or not _card_brand_ok(num):
                continue
            separated = bool(re.search(r"[ \-]", txt))
            hint = _hint(col, "credit_card")
            if _neg_hint(col, NEG_CARD_HINTS) and not separated:
                conf = "low"
            elif separated or hint:
                conf = "high"
            else:
                conf = "medium"
            add(m.start(), m.end(), "credit_card", conf)

    # IPs
    if "ipv4" in want:
        for m in _IPV4_RE.finditer(value):
            txt = m.group(0)
            if any(len(p) > 1 and p[0] == "0" for p in txt.split(".")):
                continue
            try:
                ip = ipaddress.IPv4Address(txt)
            except ValueError:
                continue
            before = value[max(0, m.start() - 1) : m.start()]
            if before.lower() == "v":
                continue
            if _neg_hint(col, NEG_IP_HINTS):
                continue
            if not include_private_ip and not _is_doc_v4(ip) and (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_unspecified or ip.is_link_local):
                continue
            add(m.start(), m.end(), "ipv4", "medium")
    if "ipv6" in want:
        for m in _IPV6_RE.finditer(value):
            txt = m.group(0).rstrip(".")
            if txt.count(":") < 2:
                continue
            try:
                ip6 = ipaddress.IPv6Address(txt)
            except ValueError:
                continue
            if not include_private_ip and ip6 not in _DOC_V6 and (ip6.is_loopback or ip6.is_unspecified or ip6.is_private or ip6.is_link_local or ip6.is_multicast):
                continue
            add(m.start(), m.start() + len(txt), "ipv6", "medium")

    # bank accounts (context gated)
    if "kr_bank_account" in want:
        col_hint = _hint(col, "kr_bank_account")
        ctx = (row_context or "").lower()
        bank_ctx = any(b in ctx for b in BANK_NAMES_KO) or bool(BANK_NAMES_EN.search(ctx))
        if col_hint or bank_ctx:
            taken = [f for f in found]
            for rx, plain in ((_ACCOUNT_H_RE, False), (_ACCOUNT_P_RE, True)):
                for m in rx.finditer(value):
                    txt = m.group(0)
                    nd = sum(c.isdigit() for c in txt)
                    if not (10 <= nd <= 16):
                        continue
                    if plain and not col_hint:
                        continue
                    if not plain and not col_hint and txt.count("-") < 2:
                        continue
                    f = Finding(m.start(), m.end(), "kr_bank_account", "high" if col_hint else "medium")
                    if any(_overlaps(f, x) for x in taken):
                        continue
                    if "-" in txt and re.fullmatch(r"\d{4}-\d{2}-\d{2}", txt):
                        continue
                    found.append(f)

    # resolve overlaps: prefer higher confidence, then longer span, then priority order
    prio = {t: i for i, t in enumerate(PII_TYPES)}
    found.sort(key=lambda f: (-CONF_RANK[f.confidence], -(f.end - f.start), prio[f.type], f.start))
    kept: list[Finding] = []
    for f in found:
        if any(_overlaps(f, k) for k in kept):
            continue
        kept.append(f)
    kept.sort(key=lambda f: f.start)
    return kept


_DOC_V4 = [ipaddress.IPv4Network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
_DOC_V6 = ipaddress.IPv6Network("2001:db8::/32")


def _is_doc_v4(ip) -> bool:
    return any(ip in n for n in _DOC_V4)


def _card_brand_ok(num: str) -> bool:
    n = len(num)
    if num[0] == "4":
        return n in (13, 16, 19)
    p2 = int(num[:2])
    p4 = int(num[:4])
    if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
        return n == 16
    if p2 in (34, 37):
        return n == 15
    if 3528 <= p4 <= 3589:
        return 16 <= n <= 19
    if num.startswith("6011") or 644 <= int(num[:3]) <= 649 or p2 == 65:
        return 16 <= n <= 19
    if p2 == 62:
        return 16 <= n <= 19
    if 300 <= int(num[:3]) <= 305 or p2 == 36 or 38 <= p2 <= 39:
        return 14 <= n <= 19
    if num[0] == "9":
        return n == 16
    return False


# ---------------------------------------------------------------- masking
def mask_value(text: str, kind: str) -> str:
    d = "".join(c for c in text if c.isdigit())
    if kind in ("kr_rrn", "kr_frn"):
        g = d[6] if len(d) >= 7 else "*"
        return f"******-{g}******" if "-" in text else f"******{g}******"
    if kind == "kr_brn":
        return f"***-**-***{d[-2:]}" if "-" in text else f"********{d[-2:]}"
    if kind in ("kr_mobile", "kr_landline"):
        if kind == "kr_mobile":
            m = re.search(r"0?1[016789]", d)
            prefix = m.group(0) if m else "01*"
        else:
            prefix = "02" if d.startswith("02") else d[:3]
        return f"{prefix}-****-**{d[-2:]}"
    if kind == "kr_bank_account":
        if len(d) < 8:
            return "*" * max(len(text), 4)
        if "-" in text:
            parts = text.split("-")
            masked = ["*" * len(p) for p in parts]
            last = parts[-1]
            masked[-1] = "*" * max(0, len(last) - 2) + last[-2:]
            return "-".join(masked)
        return "*" * (len(d) - 2) + d[-2:]
    if kind == "email":
        local, _, domain = text.partition("@")
        labels = domain.split(".")
        tld = labels[-1] if len(labels) > 1 else ""
        first = labels[0][:1] if labels and labels[0] else ""
        lp = local[:1] if len(local) > 2 else ""
        return f"{lp}***@{first}***{('.' + tld) if tld else ''}"
    if kind == "credit_card":
        return f"****-****-****-{d[-4:]}"
    if kind == "ipv4":
        p = text.split(".")
        return f"{p[0]}.{p[1]}.***.***"
    if kind == "ipv6":
        g = text.split(":")
        return f"{g[0]}:{g[1]}::****:****"
    return generic_mask(text)


def generic_mask(text: str) -> str:
    if len(text) <= 3:
        return f"***(len={len(text)})"
    return f"{text[0]}***(len={len(text)})"


def shape_pattern(text: str) -> str:
    out = []
    for ch in text[:40]:
        if ch.isdigit():
            out.append("d")
        elif "a" <= ch.lower() <= "z":
            out.append("A" if ch.isupper() else "a")
        elif "\uac00" <= ch <= "\ud7a3":
            out.append("가")
        elif ch.isspace():
            out.append("_")
        else:
            out.append(ch if ch in "-.,:/@+_()[]#*" else "?")
    s = "".join(out)
    return s + ("…" if len(text) > 40 else "")
