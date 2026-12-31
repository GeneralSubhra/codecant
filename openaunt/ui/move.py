"""Brings the data directory that has the earlier name of this tool over to the new one."""

import contextlib
import json
import os
import re
import secrets
import shutil
import sys

from ..gitdiff import long_path
from .clone import BRANCHES, EXPORTS, _remove
from .store import data_dir, data_dir_in_use, patiently


def _rewrite_paths(directory: str, old: str, new: str) -> None:
    """In the data files under `directory`, make each text that is a path in `old` one in `new`. The rest of a file stays byte for byte."""

    def inside(path: str) -> str:
        # As it is in the files, which have characters other than ASCII as they are.
        return json.dumps(path, ensure_ascii=False)[1:-1]

    # Both forms are stored: with the prefix for long paths and without.
    pairs = {inside(form(old)): inside(form(new)) for form in (str, os.path.abspath, long_path)}
    # From the quote at the start of a text to a separator or the end of it. A quote after a backslash is in the middle of a text.
    patterns = [(re.compile(rf'(?<!\\)"{re.escape(path)}(?=["/\\])', re.IGNORECASE if os.name == "nt" else 0), f'"{to}') for path, to in pairs.items()]
    for place, names, files in os.walk(long_path(directory)):
        if place == long_path(directory):
            # Those have the files of repositories, which are not ours to change.
            names[:] = [name for name in names if name not in ("clones", BRANCHES)]
        for name in files:
            if ".json" not in name:
                continue
            file = os.path.join(place, name)
            # Bytes that are not UTF-8 are in a damaged file, which stays as damaged as it is.
            with open(file, encoding="utf-8", errors="surrogateescape", newline="") as f:
                text = f.read()
            changed = text
            for pattern, to in patterns:
                changed = pattern.sub(lambda _, to=to: to, changed)
            if changed != text:
                with open(file, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
                    f.write(changed)


def _say(text: str) -> None:
    print(f"openaunt: {text}", file=sys.stderr, flush=True)


def settle_data_dir() -> str:
    """The data directory to use from now on. When there is only the one with the old name, that is copied, and stays as it is as a backup."""
    old, new = data_dir_in_use(), data_dir()
    if old == new:
        return new
    # Under another name until it is complete, so that a stop in the middle never leaves a part of it where the next start looks.
    unfinished = f"{new}.{secrets.token_hex(4)}.tmp"
    try:
        # The exports of a job that was stopped are left out: they are deleted at every start.
        shutil.copytree(long_path(old), long_path(unfinished), symlinks=True, ignore=lambda place, names: [EXPORTS] if place == long_path(old) else [])
        _rewrite_paths(unfinished, old, new)
        patiently(lambda: os.rename(long_path(unfinished), long_path(new)))
    except BaseException as err:
        with contextlib.suppress(OSError):
            _remove(unfinished)
        if not isinstance(err, OSError):
            raise
        if os.path.isdir(new):
            # Another start was faster.
            return new
        _say(f"the data in {old} could not be copied to {new} ({type(err).__name__}), so {old} is still used. The next start tries again")
        return old
    _say(f"copied the data in {old} to {new}, which is used from now on. {old} stays as it is, as a backup")
    return new
