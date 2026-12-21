"""Path confinement and safe I/O for tablegate-mcp.

Blocks traversal, symlinks/junctions, UNC paths, URLs, Windows reserved names,
control characters and oversized files. Error messages never include absolute
host paths or file contents.
"""

from __future__ import annotations

import os
import re
import stat
import tempfile
from pathlib import Path

_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_DATA_URI_RE = re.compile(r"^data:", re.IGNORECASE)
_WIN_DRIVE_PREFIX_RE = re.compile(r"^[a-zA-Z]:[/\\]")
_WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
)
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")

TABLE_FILE_MAX_BYTES = 32 * 1024 * 1024
TABLE_MAX_ROWS = 1_000_000
SCHEMA_FILE_MAX_BYTES = 1024 * 1024


class SecurityError(ValueError):
    def __init__(self, code: str, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint


def get_max_table_bytes() -> int:
    raw = os.environ.get("TABLEGATE_MAX_FILE_BYTES", "").strip()
    try:
        val = int(raw) if raw else TABLE_FILE_MAX_BYTES
    except ValueError:
        return TABLE_FILE_MAX_BYTES
    return max(256, min(val, 256 * 1024 * 1024))


def _dedupe(items: list[Path]) -> list[Path]:
    out: list[Path] = []
    for x in items:
        if x not in out:
            out.append(x)
    return out


def get_allowed_dirs() -> list[Path]:
    raw = os.environ.get("TABLEGATE_ALLOWED_DIRS")
    if raw is None or raw.strip() == "":
        cwd = Path(os.path.abspath(os.getcwd()))
        return _dedupe([cwd, Path(os.path.realpath(cwd))])
    dirs: list[Path] = []
    for part in raw.split(os.pathsep):
        p = part.strip()
        if p:
            ap = Path(os.path.abspath(os.path.expanduser(p)))
            rp = Path(os.path.realpath(ap))
            if rp.is_dir():
                dirs.extend([ap, rp])
    dirs = _dedupe(dirs)
    if not dirs:
        raise SecurityError(
            "TBL_S001",
            "TABLEGATE_ALLOWED_DIRS is set but contains no valid existing directories (fail-closed).",
            "Provide existing directories separated by the OS path separator.",
        )
    return dirs


def _is_within(child: Path, parent: Path) -> bool:
    try:
        c = os.path.normcase(str(child))
        p = os.path.normcase(str(parent))
        return os.path.commonpath([c, p]) == p
    except ValueError:
        return False


def _is_link_or_junction(p: Path) -> bool:
    try:
        if p.is_symlink():
            return True
    except OSError:
        return True
    is_junc = getattr(os.path, "isjunction", None)
    if callable(is_junc):
        try:
            if is_junc(p):
                return True
        except FileNotFoundError:
            pass
        except OSError:
            return True
    if os.name == "nt":
        try:
            st = os.lstat(p)
            if getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
                # Cloud placeholder files (OneDrive, Google Drive) also carry the reparse attribute;
                # only symlinks and junctions/mount points are links. Unknown tags stay blocked.
                tag = getattr(st, "st_reparse_tag", None)
                if tag is None or tag in (0xA000000C, 0xA0000003) or not (tag & 0x80000000):
                    return True
        except FileNotFoundError:
            pass
        except OSError:
            return True
    return False


def check_raw_path(raw_path: object) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise SecurityError("TBL_S006", "Path must be a non-empty string.")
    if _CTRL_RE.search(raw_path):
        raise SecurityError("TBL_S006", "Path contains illegal control characters.")
    if raw_path != raw_path.strip():
        raise SecurityError("TBL_S005", "Path must not have leading or trailing whitespace.")
    if _URL_SCHEME_RE.match(raw_path) or _DATA_URI_RE.match(raw_path):
        raise SecurityError("TBL_S004", "Remote URLs and URI schemes are not permitted.", "Pass a local path inside TABLEGATE_ALLOWED_DIRS.")
    if raw_path.startswith("\\\\") or raw_path.startswith("//"):
        raise SecurityError("TBL_S004", "UNC/network and device namespace paths are not permitted.")
    if raw_path.startswith("~"):
        raise SecurityError("TBL_S001", "Home-directory expansion ('~') is not permitted.", "Use a path relative to the allowed directory.")
    check_colon = raw_path[2:] if _WIN_DRIVE_PREFIX_RE.match(raw_path) else raw_path
    if ":" in check_colon:
        raise SecurityError("TBL_S005", "Colons (NTFS alternate data streams or drive-relative paths) are not permitted.")
    if os.name != "nt" and "\\" in raw_path:
        raise SecurityError("TBL_S002", "Backslashes are not permitted in paths on this platform.")
    parts = [seg for seg in raw_path.replace("\\", "/").split("/") if seg]
    for i, seg in enumerate(parts):
        if i == 0 and re.match(r"^[a-zA-Z]:$", seg):
            continue
        if seg == "..":
            raise SecurityError("TBL_S002", "Parent directory segments ('..') are not permitted.")
        if seg == "." and not (i == 0 and not raw_path.replace("\\", "/").startswith("/")):
            raise SecurityError("TBL_S002", "Relative '.' segments inside a path are not permitted.")
        if seg.endswith((" ", ".")) and seg not in (".",):
            raise SecurityError("TBL_S005", "Path segments must not end with a space or dot.")
        stem = seg.split(".", 1)[0].rstrip(" ").upper()
        if stem in _WINDOWS_RESERVED:
            raise SecurityError("TBL_S005", f"Reserved device name '{stem}' is not permitted in paths.")
    return raw_path


def _candidate(raw_path: str, roots: list[Path]) -> Path:
    p = Path(raw_path)
    if not p.is_absolute():
        p = roots[0] / p
    return p


_check_marker = None


def _prefix_parts(candidate: Path, root: Path) -> tuple[str, ...] | None:
    c = Path(os.path.normpath(str(candidate)))
    r = Path(os.path.normpath(str(root)))
    cp = c.parts
    rp = r.parts
    if len(cp) < len(rp):
        return None
    for a, b in zip(cp, rp):
        if os.path.normcase(a) != os.path.normcase(b):
            return None
    return cp[len(rp):]


def _check_links_below_root(candidate: Path, roots: list[Path]) -> None:
    """Reject symlinks/junctions on any component strictly below the matched allowed root (fail-closed)."""
    if _is_link_or_junction(candidate):
        raise SecurityError("TBL_S003", "Symbolic links and directory junctions are not permitted.")
    match: tuple[Path, tuple[str, ...]] | None = None
    for r in roots:
        rel = _prefix_parts(candidate, r)
        if rel is not None and (match is None or len(rel) < len(match[1])):
            match = (r, rel)
    if match is None:
        # Lexically outside every root: only acceptable if it resolves inside one.
        real = Path(os.path.realpath(candidate))
        if any(_is_within(real, Path(os.path.realpath(r))) for r in roots):
            raise SecurityError("TBL_S003", "Path reaches the allowed directory through a link; use the direct path.")
        raise SecurityError("TBL_S001", "Access denied: path is outside the allowed directories.")
    root, rel = match
    cur = root
    for part in rel:
        cur = cur / part
        if _is_link_or_junction(cur):
            raise SecurityError("TBL_S003", "Symbolic links and directory junctions are not permitted.")


def _resolve(raw_path: object) -> tuple[Path, list[Path]]:
    clean = check_raw_path(raw_path)
    roots = get_allowed_dirs()
    cand = _candidate(clean, roots)
    _check_links_below_root(cand, roots)
    real = Path(os.path.realpath(cand))
    real_roots = [Path(os.path.realpath(r)) for r in roots]
    if not any(_is_within(real, r) for r in real_roots):
        raise SecurityError("TBL_S001", "Access denied: path is outside the allowed directories.", "Set TABLEGATE_ALLOWED_DIRS or use a path inside the current working directory.")
    return real, roots


def relative_display(p: Path) -> str:
    roots = get_allowed_dirs()
    rp = Path(os.path.realpath(p))
    for r in roots:
        if _is_within(rp, r):
            try:
                rel = rp.relative_to(r).as_posix()
                return rel if rel != "." else "."
            except ValueError:
                continue
    return rp.name


def resolve_input_file(raw_path: object, max_bytes: int | None = None) -> Path:
    real, _ = _resolve(raw_path)
    if not real.exists() or not real.is_file():
        raise SecurityError("TBL_E001", f"File '{relative_display(real)}' does not exist or is not a regular file.")
    limit = max_bytes if max_bytes is not None else get_max_table_bytes()
    if real.stat().st_size > limit:
        raise SecurityError("TBL_S007", f"File '{relative_display(real)}' exceeds the size limit ({limit} bytes).")
    return real


def resolve_optional_file(raw_path: object) -> Path | None:
    """Like resolve_input_file but returns None when the (safe) path does not exist."""
    real, _ = _resolve(raw_path)
    if not real.exists():
        return None
    if not real.is_file():
        raise SecurityError("TBL_E001", f"Path '{relative_display(real)}' is not a regular file.")
    if real.stat().st_size > get_max_table_bytes():
        raise SecurityError("TBL_S007", f"File '{relative_display(real)}' exceeds the size limit.")
    return real


def resolve_dir(raw_path: object) -> Path:
    real, _ = _resolve(raw_path)
    if not real.exists() or not real.is_dir():
        raise SecurityError("TBL_E001", f"Directory '{relative_display(real)}' does not exist or is not a directory.")
    return real


def resolve_output_file(raw_path: object, allow_overwrite: bool) -> Path:
    real, _ = _resolve(raw_path)
    if not real.parent.is_dir():
        raise SecurityError("TBL_E001", "Output parent directory does not exist.")
    if _is_link_or_junction(real):
        raise SecurityError("TBL_S003", "Output target is a symbolic link.")
    if real.exists():
        if not real.is_file():
            raise SecurityError("TBL_E001", "Output target exists and is not a regular file.")
        if not allow_overwrite:
            raise SecurityError(
                "TBL_S008",
                f"Output file '{relative_display(real)}' already exists and allow_overwrite is false.",
                "Use dry_run to preview, choose a new path, or set allow_overwrite=true explicitly.",
            )
    return real


def safe_read_bytes(path: Path, max_bytes: int | None = None) -> bytes:
    limit = max_bytes if max_bytes is not None else get_max_table_bytes()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        raise SecurityError("TBL_E001", f"Could not safely open '{relative_display(path)}'.") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecurityError("TBL_E001", "Target is not a regular file.")
        if st.st_size > limit:
            raise SecurityError("TBL_S007", f"File exceeds the size limit ({limit} bytes).")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(limit + 1)
            if len(data) > limit:
                raise SecurityError("TBL_S007", "File exceeded the read cap.")
            return data
    finally:
        if fd >= 0:
            os.close(fd)


def atomic_write_bytes(target: Path, data: bytes, allow_overwrite: bool) -> None:
    if len(data) > get_max_table_bytes():
        raise SecurityError("TBL_S007", "Output exceeds the size limit.")
    if _is_link_or_junction(target) or _is_link_or_junction(target.parent):
        raise SecurityError("TBL_S003", "Output target or parent is a symbolic link.")
    if not allow_overwrite and target.exists():
        raise SecurityError("TBL_S008", "Output file already exists and allow_overwrite is false.")
    fd, tmp_name = tempfile.mkstemp(prefix=".tablegate_tmp_", suffix=".tmp", dir=str(target.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if not allow_overwrite:
            # Create exclusively so a concurrent file is never clobbered.
            try:
                os.link(tmp, target)
            except FileExistsError:
                raise SecurityError("TBL_S008", "Output file appeared concurrently and allow_overwrite is false.") from None
            except (OSError, NotImplementedError, AttributeError):
                if target.exists():
                    raise SecurityError("TBL_S008", "Output file appeared concurrently and allow_overwrite is false.") from None
                os.replace(tmp, target)
            else:
                tmp.unlink(missing_ok=True)
        else:
            os.replace(tmp, target)
    except SecurityError:
        tmp.unlink(missing_ok=True)
        raise
    except Exception:
        tmp.unlink(missing_ok=True)
        raise SecurityError("TBL_E401", "Atomic write failed.") from None
    finally:
        tmp.unlink(missing_ok=True)
