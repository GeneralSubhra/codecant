"""Deterministic scanners. Each takes a repository root and returns {"findings", "skipped", "errors"}."""

import os
import stat
from collections.abc import Callable, Iterator

MEGABYTE = 1024 * 1024


def tracked_texts(root: str, wanted: Callable[[str], bool], max_bytes: int = MEGABYTE) -> Iterator[tuple[str, str | None, str]]:
    """Each file git tracks whose name is `wanted`, in order: its name, the reason to skip it if there is one, and its text."""
    # Imported here: this file runs before __main__.py can take the working directory off the module path.
    from ..gitdiff import git, real_path

    real_root = real_path(root)
    for name in sorted(set(git(real_root, "ls-files", "-z").split("\0"))):
        if name and wanted(name):
            yield name, *_read(real_root, name, max_bytes)


def _read(real_root: str, name: str, max_bytes: int) -> tuple[str | None, str]:
    from ..gitdiff import in_place, long_path, read_text
    from ..tools import _relative, _relative_only

    file = os.path.normpath(os.path.join(real_root, name))
    try:
        # Before anything touches the file system: an index edited by hand can list `../x`, or a path on another computer.
        _relative_only(name)
        _relative(real_root, file)
    except ValueError as err:
        return str(err), ""
    if not in_place(real_root, name):
        return "missing or reached through a link", ""
    file = long_path(file)
    try:
        info = os.lstat(file)
        if not stat.S_ISREG(info.st_mode):
            return "not a regular file", ""
        if info.st_size > max_bytes:
            return f"over {max_bytes // MEGABYTE} MB", ""
        text = read_text(file)
    except (OSError, ValueError):
        return "unreadable", ""
    return ("binary" if "\0" in text else None), text.removeprefix("\ufeff")
