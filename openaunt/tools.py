import math
import os
import re
import sys
from collections.abc import Callable, Sequence
from typing import Any

from . import legacy
from .secretscan import mask_key_blocks, redact_for_model
from .gitdiff import JS_SPACE, GitError, _excluded_files, git, in_place, long_path, read_text, real_path, require_exact_names

# ponytail: output past this is cut off, not paged. Narrow the search or use offset and limit to see more.
MAX_OUTPUT = 60_000
# Node cannot hold a longer file in a string, and refuses it.
MAX_FILE_BYTES = 0x1FFFFFE8 - 1

NUMBER = re.compile(r"[+-]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][+-]?[0-9]+)?")


def _size(s: str) -> int:
    """The length of `s` in UTF-16 units, which is what JavaScript counts."""
    return len(s.encode("utf-16-le", "surrogatepass")) // 2


def _clip(s: str) -> str:
    if _size(s) <= MAX_OUTPUT:
        return s
    return s.encode("utf-16-le", "surrogatepass")[: 2 * MAX_OUTPUT].decode("utf-16-le", "replace") + "\n[output truncated]"


def _attempt(message: str, fn: Callable[[], Any]) -> Any:
    """Run `fn`; on failure raise only `message`, because the original can name local paths and goes to the model."""
    try:
        return fn()
    except Exception:
        raise ValueError(message) from None


# The model's arguments need not have the types in the schema. Below, they become what JavaScript makes of them.


def _js_string(value: Any) -> str:
    # ponytail: null, booleans and ordinary numbers. JavaScript writes very small and very large ones differently.
    if value is None or isinstance(value, bool):
        return {None: "null", True: "true", False: "false"}[value]
    if isinstance(value, float) and value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    return str(value)


def _js_number(value: Any) -> int | float:
    if isinstance(value, (int, float)):
        return value
    if not isinstance(value, str):
        return math.nan
    text = value.strip(JS_SPACE)
    if NUMBER.fullmatch(text):
        number = float(text)
        return int(number) if number.is_integer() else number
    if re.fullmatch("0([xX][0-9a-fA-F]+|[oO][0-7]+|[bB][01]+)", text):
        return int(text, 0)
    return {"": 0, "Infinity": math.inf, "+Infinity": math.inf, "-Infinity": -math.inf}.get(text, math.nan)


def _js_index(number: int | float) -> int:
    """`number` as Array.slice takes it."""
    if math.isnan(number):
        return 0
    return int(max(-sys.maxsize, min(sys.maxsize, number)))


def _relative_only(p: str) -> str:
    r"""Refuse an absolute path.

    This must come before anything looks the path up: on Windows, opening
    `\\host\share` connects to that host and can send it the user's credentials.
    """
    # On Windows `D:x` is relative, but to another drive.
    if re.match(r"[\\/]|[A-Za-z]:[\\/]", p) or (os.name == "nt" and re.match("[A-Za-z]:", p)):
        raise ValueError("path is outside the repository")
    return p


def _ls_files(tracked_only: bool) -> list[str]:
    return ["ls-files", "--cached", *([] if tracked_only else ["--others", "--exclude-standard"])]


def _relative(real_root: str, to: str) -> str:
    """`to` relative to `real_root`, both already normalized. os.path.relpath would drop trailing dots on Windows."""
    prefix = real_root.rstrip(os.sep) + os.sep
    start = to[: len(prefix)]
    inside = start.lower() == prefix.lower() if os.name == "nt" else start == prefix
    if not inside or start == to:
        raise ValueError("path is outside the repository")
    return to[len(prefix) :]


def resolve_readable(root: str, p: Any, tracked_only: bool = False) -> str:
    """Resolve a model-supplied path to a file the review may read.

    Tool arguments come from the model, and the model reads untrusted diffs, so
    this is a trust boundary: the path must stay inside the repository (after
    following symlinks and Windows short names) and must be a file git tracks or
    would track. Ignored files such as .env and everything under .git are refused.
    With `tracked_only`, so are files git would track but does not yet.
    """
    p = _js_string(p)
    _relative_only(p)
    real_root = real_path(root)
    named = os.path.normpath(os.path.join(real_root, p))
    _relative(real_root, named)
    real = _attempt("no such file in the repository", lambda: real_path(named))
    rel = _relative(real_root, real)
    _attempt("no such file in the repository", lambda: require_exact_names(real_root, rel))
    rel_posix = rel.replace(os.sep, "/")
    known = _attempt(
        "git could not check this path",
        lambda: git(real_root, "--literal-pathspecs", *_ls_files(tracked_only), "-z", "--", rel_posix),
    )
    # Exact match: a path that replaced a tracked directory still lists the files that were under it.
    if rel_posix not in known.split("\0"):
        raise ValueError("path is ignored by git or not a file in the repository")
    return real


def _is_excluded(root: str, real: str, exclude: Sequence[str]) -> bool:
    return bool(exclude) and _relative(real_path(root), real).replace(os.sep, "/") in _excluded_files(root, exclude)


def read_file(root: str, args: dict, tracked_only: bool = False, exclude: Sequence[str] = ()) -> str:
    real = resolve_readable(root, args.get("path", "undefined"), tracked_only)
    if _attempt("git could not check this path", lambda: _is_excluded(root, real, exclude)):
        raise ValueError("the file is excluded")
    file = long_path(real)
    if _attempt("the file could not be read", lambda: os.path.getsize(file)) > MAX_FILE_BYTES:
        raise ValueError("the file could not be read")
    # Mask key blocks before selecting a window that may omit their header.
    raw = _attempt("the file could not be read", lambda: read_text(file))
    lines = mask_key_blocks(raw).split("\n")
    offset, limit = args.get("offset"), args.get("limit")
    start = 1 if offset is None else _js_number(offset)
    if math.isnan(start):
        return ""
    start = max(1, start)
    if limit is None:
        limit = 2000
    # JavaScript's + joins a string to the number before it.
    end = _js_number(_js_string(start - 1) + limit) if isinstance(limit, str) else start - 1 + _js_number(limit)
    selected = lines[_js_index(start - 1) : _js_index(end)]
    return _clip(redact_for_model("\n".join(f"{_js_string(start + i)}\t{line}" for i, line in enumerate(selected))))


MAX_GUIDANCE_BYTES = 32 * 1024
GUIDANCE_DIR = ".openaunt"
GUIDANCE_KINDS = ("rules", "learnings")


def guidance_dir(root: str, commit: str | None = None) -> str:
    """The folder with the guidance files, in `commit` if given: the one with the old name only when there is no new one. They are never mixed."""

    def is_there(name: str) -> bool:
        return bool(git(root, "ls-tree", "-z", commit, "--", name)) if commit else os.path.lexists(long_path(os.path.join(root, name)))

    try:
        return legacy.GUIDANCE_DIR if not is_there(GUIDANCE_DIR) and is_there(legacy.GUIDANCE_DIR) else GUIDANCE_DIR
    except Exception:
        # Reading the files fails in the same way, and says so.
        return GUIDANCE_DIR


def read_guidance_file(root: str, name: str, commit: str | None = None) -> str | None:
    """Read one guidance file, from `commit` if given; None when there is none. Raises the reason when it cannot be used."""
    if commit:
        entry = _attempt("unreadable", lambda: git(root, "ls-tree", "-lz", commit, "--", name))
        if not entry:
            return None
        mode, _, blob, size = entry.split()[:4]
        if not mode.startswith("100"):
            raise ValueError("not a regular file")
        size = int(size)
        read = lambda: git(root, "cat-file", "blob", blob)
    else:
        try:
            info = os.lstat(long_path(os.path.join(root, name)))
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError:
            raise ValueError("unreadable") from None
        if not in_place(real_path(root), name):
            raise ValueError("reached through a link")
        file = resolve_readable(root, name)
        size = info.st_size
        read = lambda: read_text(long_path(file))
    if size > MAX_GUIDANCE_BYTES:
        raise ValueError(f"over {MAX_GUIDANCE_BYTES // 1024} KB")
    text = _attempt("unreadable", read)
    # UTF-16, which Windows PowerShell 5.1 writes: its byte order mark is not valid UTF-8, or there are NUL bytes.
    if text.startswith("\ufffd\ufffd") or "\0" in text:
        raise ValueError("UTF-16 or binary")
    return text


def read_guidance(root: str, *, base: str | None = None, committed: bool = False, exclude: Sequence[str] = ()) -> dict:
    """Read the maintainers' rules and learnings from the working tree, or with `committed` from the tip of `base`.

    They steer the review, so a pull request must not supply them: not from its head, not from the
    working tree, and not from the merge-base, which its author picks by choosing where to branch.
    """
    if committed and not base:
        raise ValueError("no base branch to read the rules from")
    commit = git(root, "rev-parse", "--verify", f"{base}^{{commit}}").strip(JS_SPACE) if committed else None
    guidance = {}
    skipped = []
    directory = guidance_dir(root, commit)
    # Include base-only paths even if the pull request removed a guidance file.
    command = ("ls-files", "--cached", f"--with-tree={commit}") if commit else ("ls-files", "--cached", "--others", "--exclude-standard")
    excluded = _excluded_files(root, exclude, command)
    for kind in GUIDANCE_KINDS:
        name = f"{directory}/{kind}.md"
        if name in excluded:
            continue
        try:
            text = read_guidance_file(root, name, commit)
            if text and text.strip(JS_SPACE):
                guidance[kind] = text
        except Exception as err:
            skipped.append({"path": name, "reason": f"{err}, not applied"})
    return {"guidance": guidance, "skipped": skipped}


def _pathspec(p: Any) -> str:
    if not isinstance(p, str):
        kinds = {type(None): "null", bool: f"type boolean ({_js_string(p)})", list: "an instance of Array", dict: "an instance of Object"}
        raise ValueError(f'The "path" argument must be of type string. Received {kinds.get(type(p), f"type number ({_js_string(p)})")}')
    # Given a plain path, git opens that directory directly, and on Windows aliases
    # such as GIT~1 then get past the ignore rules. An icase pathspec makes it walk
    # down from the root instead.
    return f":(icase){_relative_only(p)}"


# A grep hit can be a single base64 line without the PEM header or footer.
KEY_FRAGMENT = re.compile(r"[ \t]*[A-Za-z0-9+/]{40,128}={0,2}[ \t\r]*")


def _git_entries(root: str, separator: str, args: list[str]) -> str:
    """Run a git command that prints NUL-separated paths and keep the entries that are really in the repository."""
    try:
        raw = git(root, *args)
    except Exception as err:
        if isinstance(err, GitError) and err.status == 1:
            return "no matches"
        # Not git's own message: it can name local paths.
        raise ValueError("git could not run this; check that the pattern is valid and the path is inside the repository") from None
    real_root = real_path(root)
    seen = {}
    out = []
    size = 0
    for entry in raw.split(separator):
        name = entry.split("\0", 1)[0]
        if not name:
            continue
        if name not in seen:
            seen[name] = in_place(real_root, name)
        if seen[name]:
            if separator == "\n":
                prefix, _, content = entry.rpartition("\0")
                if KEY_FRAGMENT.fullmatch(content):
                    entry = prefix + "\0[potential key material redacted]"
            out.append(redact_for_model(entry.replace("\0", ":")) + "\n")
            size += _size(out[-1])
        if size > MAX_OUTPUT:
            break
    return _clip("".join(out).strip(JS_SPACE)) or "no matches"


def _without(exclude: Sequence[str]) -> list[str]:
    return [f":(exclude,glob){pattern}" for pattern in exclude]


def _note(exclude: Sequence[str]) -> str:
    # Always the same: a note only when an excluded file has a match would tell what is in it.
    return "\n[excluded files are left out]" if exclude else ""


def grep(root: str, args: dict, tracked_only: bool = False, exclude: Sequence[str] = ()) -> str:
    # With -z, grep prints path NUL line NUL text.
    untracked = [] if tracked_only else ["--untracked"]
    spec = _pathspec(args.get("path", "."))
    return _git_entries(root, "\n", ["grep", "-nIz", "--no-color", *untracked, "--no-recurse-submodules", "-E", "-e", _js_string(args.get("pattern", "undefined")), "--", spec, *_without(exclude)]) + _note(exclude)


def list_files(root: str, args: dict, tracked_only: bool = False, exclude: Sequence[str] = ()) -> str:
    return _git_entries(root, "\0", [*_ls_files(tracked_only), "-z", "--", _pathspec(args.get("pattern", ".")), *_without(exclude)]) + _note(exclude)


def _str(description: str) -> dict:
    return {"type": "string", "description": description}


def make_tools(root: str, *, tracked_only: bool = False, exclude: Sequence[str] = ()) -> list[dict]:
    """The tools the model may call: each one's definition, and `run`, which takes the model's input.

    Files matching a git glob pattern in `exclude` are neither read, searched nor listed.
    """
    return [
        {
            "name": "read_file",
            "description": "Read a file from the repository. Returns lines prefixed with their line number.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "path": _str("Path relative to the repository root"),
                    "offset": {"type": "integer", "description": "First line to return, starting at 1"},
                    "limit": {"type": "integer", "description": "Maximum number of lines to return"},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
            "run": lambda args: read_file(root, args, tracked_only, exclude),
        },
        {
            "name": "grep",
            "description": "Search file contents with an extended regular expression. Returns path:line:text matches.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "pattern": _str("Extended regular expression"),
                    "path": _str("File or directory to search, relative to the repository root"),
                },
                "required": ["pattern"],
                "additionalProperties": False,
            },
            "run": lambda args: grep(root, args, tracked_only, exclude),
        },
        {
            "name": "list_files",
            "description": 'List repository files, optionally limited to a directory or a git pathspec such as "src/*.js".',
            "input_schema": {
                "type": "object",
                "properties": {"pattern": _str("Directory or git pathspec, relative to the repository root")},
                "additionalProperties": False,
            },
            "run": lambda args: list_files(root, args, tracked_only, exclude),
        },
    ]
