"""Map POSIX include paths from a config onto the host filesystem, inside a root.

Paths written in nginx configs are always POSIX. The root they are mapped under is a
host path (Windows or POSIX). Containment is checked twice: lexically on pure paths
(catches `..`), and again on disk after resolving symlinks.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePath, PurePosixPath

GLOB_CHARS = re.compile(r"[*?\[]")
DRIVE = re.compile(r"^[A-Za-z]:")


class PathEscapeError(ValueError):
    """An include path points outside the configured root."""


def normalize(p: PurePath) -> PurePath:
    """Collapse `.` and `..` lexically. Raises PathEscapeError if `..` climbs above the anchor."""
    parts: list[str] = []
    for part in p.parts[1:] if p.anchor else p.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                raise PathEscapeError(f"path climbs above its anchor: {p}")
            parts.pop()
        else:
            parts.append(part)
    return type(p)(p.anchor, *parts) if p.anchor else type(p)(*parts)


def is_within(root: PurePath, target: PurePath) -> bool:
    """True when `target` is `root` or below it, after lexical normalization.

    Comparison follows the path flavour, so PureWindowsPath is case-insensitive.
    """
    try:
        r, t = normalize(root), normalize(target)
    except PathEscapeError:
        return False
    return t == r or r in t.parents


def check_config_path(arg: str) -> PurePosixPath:
    """Validate an in-config path: POSIX only, no backslashes, no drive letters."""
    if "\\" in arg:
        raise PathEscapeError(f"backslash in include path {arg!r}; config paths are POSIX")
    if DRIVE.match(arg):
        raise PathEscapeError(f"drive letter in include path {arg!r}; config paths are POSIX")
    if "\x00" in arg:
        raise PathEscapeError("NUL byte in include path")
    return PurePosixPath(arg)


def map_include(arg: str, root: PurePath, base: PurePath) -> PurePath:
    """Map an include argument to a host path of the same flavour as `root`.

    Absolute config paths are re-rooted under `root`; relative ones are joined to `base`
    (the directory of the entry config). The result must stay inside `root`.
    """
    posix = check_config_path(arg)
    flavour = type(root)
    target = flavour(root, *posix.parts[1:]) if posix.is_absolute() else flavour(base, *posix.parts)
    if not is_within(root, target):
        raise PathEscapeError(f"include {arg!r} escapes root {root}")
    return normalize(target)


def expand_on_disk(arg: str, root: Path, base: Path) -> list[Path]:
    """Expand an include (with optional glob) to real files, all inside `root` after resolve()."""
    target = map_include(arg, root, base)
    real_root = root.resolve()
    if GLOB_CHARS.search(arg):
        parts = Path(target).parts
        cut = next(i for i, part in enumerate(parts) if GLOB_CHARS.search(part))
        anchor_dir = Path(*parts[:cut])
        pattern = "/".join(parts[cut:])
        matches = sorted(p for p in anchor_dir.glob(pattern) if p.is_file()) if anchor_dir.is_dir() else []
    else:
        matches = [Path(target)]
    out = []
    for m in matches:
        real = m.resolve()
        if not (real == real_root or real_root in real.parents):
            raise PathEscapeError(f"include {arg!r} resolves to {real}, outside root {real_root}")
        out.append(m)
    return out
