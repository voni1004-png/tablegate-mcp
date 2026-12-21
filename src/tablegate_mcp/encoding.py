"""Deterministic encoding detection and mojibake heuristics for tablegate-mcp."""

from __future__ import annotations

import re
from dataclasses import dataclass

SUPPORTED_ENCODINGS = ("auto", "utf-8", "utf-8-sig", "cp949", "euc-kr", "utf-16", "utf-16-le", "utf-16-be", "utf-32", "latin-1")


class DecodeError(ValueError):
    pass


@dataclass
class EncodingInfo:
    encoding: str
    has_bom: bool
    confidence: float
    mixed: bool = False


def _nul_ratio(data: bytes) -> tuple[float, float, float]:
    if not data:
        return 0.0, 0.0, 0.0
    even = data[0::2]
    odd = data[1::2]
    total = data.count(0)
    return total / len(data), (even.count(0) / len(even) if even else 0.0), (odd.count(0) / len(odd) if odd else 0.0)


def _ctrl_ratio(text: str) -> float:
    if not text:
        return 0.0
    bad = sum(1 for ch in text if ord(ch) < 32 and ch not in "\t\r\n")
    return bad / len(text)


def detect_encoding(data: bytes) -> EncodingInfo:
    if data.startswith(b"\xef\xbb\xbf"):
        return EncodingInfo("utf-8-sig", True, 1.0)
    if data.startswith(b"\xff\xfe\x00\x00") or data.startswith(b"\x00\x00\xfe\xff"):
        return EncodingInfo("utf-32", True, 1.0)
    if data.startswith(b"\xff\xfe"):
        return EncodingInfo("utf-16-le", True, 1.0)
    if data.startswith(b"\xfe\xff"):
        return EncodingInfo("utf-16-be", True, 1.0)
    if not data:
        return EncodingInfo("utf-8", False, 1.0)
    ratio, even_nul, odd_nul = _nul_ratio(data)
    if ratio >= 0.15:
        for enc, mine, other in (("utf-16-le", odd_nul, even_nul), ("utf-16-be", even_nul, odd_nul)):
            if (mine + other) > 0 and mine / (mine + other) >= 0.9:
                try:
                    t = data.decode(enc, errors="strict")
                except UnicodeDecodeError:
                    continue
                if _ctrl_ratio(t) < 0.05:
                    return EncodingInfo(enc, False, 0.9)
    if all(b < 0x80 for b in data) and 0 not in data:
        return EncodingInfo("utf-8", False, 1.0)
    # UTF-8 strict on whole data, tolerating a truncated tail (sample cut at the end is not used: full file).
    try:
        data.decode("utf-8", errors="strict")
        return EncodingInfo("utf-8", False, 1.0)
    except UnicodeDecodeError:
        pass
    for enc in ("euc-kr", "cp949"):
        try:
            t = data.decode(enc, errors="strict")
        except UnicodeDecodeError:
            continue
        if _ctrl_ratio(t) < 0.02:
            return EncodingInfo(enc, False, 0.95)
    # Mixed or unknown: pick the decoder that yields fewer replacement chars.
    best = None
    for enc in ("utf-8", "cp949"):
        t = data.decode(enc, errors="replace")
        bad = t.count("\ufffd")
        if best is None or bad < best[1]:
            best = (enc, bad)
    assert best is not None
    return EncodingInfo(best[0], False, 0.4, mixed=True)


def decode_bytes(data: bytes, encoding: str = "auto") -> tuple[str, EncodingInfo]:
    enc = (encoding or "auto").lower().replace("_", "-")
    if enc not in SUPPORTED_ENCODINGS:
        raise DecodeError("Unsupported encoding option.")
    if enc == "auto":
        info = detect_encoding(data)
    else:
        info = EncodingInfo("utf-16" if enc == "utf-16" else enc, data[:2] in (b"\xff\xfe", b"\xfe\xff") or data.startswith(b"\xef\xbb\xbf"), 1.0)
    use = info.encoding
    if use == "utf-16":
        use = "utf-16"
    try:
        text = data.decode(use, errors="strict" if not info.mixed else "replace")
    except (UnicodeDecodeError, LookupError):
        # explicit encoding failed: fall back to replacement so structural audit can continue
        try:
            text = data.decode(use, errors="replace")
        except LookupError:
            raise DecodeError("Unsupported encoding.") from None
        info = EncodingInfo(info.encoding, info.has_bom, 0.3, mixed=True)
    if text.startswith("\ufeff"):
        text = text[1:]
    return text, info


_HANGUL_RE = re.compile(r"[\uac00-\ud7a3]")
_LATIN1_RUN_RE = re.compile(r"[\u0080-\u00ff\u0152\u0153\u0160\u0161\u0178\u017d\u017e\u0192\u02c6\u02dc\u2013-\u201e\u2020-\u2022\u2026\u2030\u2039\u203a\u20ac\u2122](?:[\u0080-\u00ff\u0152\u0153\u0160\u0161\u0178\u017d\u017e\u0192\u02c6\u02dc\u2013-\u201e\u2020-\u2022\u2026\u2030\u2039\u203a\u20ac\u2122 \t]*[\u0080-\u00ff\u0152\u0153\u0160\u0161\u0178\u017d\u017e\u0192\u02c6\u02dc\u2013-\u201e\u2020-\u2022\u2026\u2030\u2039\u203a\u20ac\u2122]){1,}")
_CTRL_RE = re.compile(r"[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]")


def _hangul_ratio(s: str) -> float:
    letters = [c for c in s if not c.isspace()]
    if not letters:
        return 0.0
    return sum(1 for c in letters if _HANGUL_RE.match(c)) / len(letters)


def mojibake_kind(text: str) -> str | None:
    """Return a mojibake kind label or None. Conservative to keep false positives at zero."""
    if not text:
        return None
    if "\ufffd" in text:
        return "replacement_char"
    # CP949/EUC-KR bytes decoded as Latin-1/Windows-1252: runs of Latin-1 supplement chars.
    for m in _LATIN1_RUN_RE.finditer(text):
        run = m.group(0)
        non_ascii = sum(1 for c in run if ord(c) >= 0x80)
        if non_ascii < 2:
            continue
        try:
            raw = run.encode("cp1252")
        except UnicodeEncodeError:
            continue
        try:
            restored = raw.decode("cp949", errors="strict")
        except UnicodeDecodeError:
            restored = ""
        try:
            u = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            u = None
        if u is not None:
            # UTF-8 bytes displayed as Latin-1/Windows-1252 (e.g. "cafÃ©", "ì...")
            if len(u) < len(run) and any(ord(c) > 0x7F for c in u):
                return "utf8_as_latin1"
            continue
        if non_ascii >= 4 and _hangul_ratio(restored) >= 0.7 and len(_HANGUL_RE.findall(restored)) >= 2:
            return "cp949_as_latin1"
    # UTF-8 bytes decoded as CP949: re-encode to cp949 and decode as utf-8.
    if _HANGUL_RE.search(text) or any(ord(c) > 0x7F for c in text):
        for tok in re.split(r"\s+", text):
            if len(tok) < 3 or all(ord(c) < 0x80 for c in tok):
                continue
            try:
                restored = tok.encode("cp949").decode("utf-8", errors="strict")
            except (UnicodeEncodeError, UnicodeDecodeError):
                continue
            if restored != tok and _hangul_ratio(restored) >= 0.6 and len(_HANGUL_RE.findall(restored)) >= 1:
                # Require the restored text to be shorter (3 utf-8 bytes -> fewer cp949 chars) and meaningful.
                if len(restored) < len(tok):
                    return "utf8_as_cp949"
    if _CTRL_RE.search(text):
        return "control_chars"
    return None
