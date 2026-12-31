import contextlib
import errno
import functools
import math
import os
import queue
import re
import signal
import stat
import subprocess
import sys
import threading
import time
import unicodedata
from collections import Counter
from collections.abc import Iterable, Sequence

from .legacy import variable_names
from .llm import KEY_VARIABLES

MAX_BYTES = 200 * 1024
MAX_FILES = 50
OVER_LIMIT = f"over the {MAX_FILES}-file limit"
# The most a full review takes: number of files, and bytes of file content in total.
FULL_LIMITS = {"files": 200, "bytes": 1536 * 1024}
SOURCE = re.compile(
    r"\.(js|mjs|cjs|jsx|ts|mts|cts|tsx|vue|svelte|astro|py|pyi|rb|php|java|kt|kts|scala|groovy|clj|cljs|go|rs|zig|nim|c|h|cc|cpp|cxx|hh|hpp|hxx|m|mm|cs|fs|vb|swift|dart|lua|pl|pm|r|jl|ex|exs|erl|hs|ml|mli|sol|asm|sh|bash|zsh|ps1|psm1|bat|cmd|sql)\Z",
    re.ASCII | re.IGNORECASE,
)
GENERATED = re.compile(
    r"(^|/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|composer\.lock|Gemfile\.lock|Cargo\.lock|poetry\.lock|Pipfile\.lock|uv\.lock|pdm\.lock|flake\.lock|mix\.lock|Podfile\.lock|pubspec\.lock|packages\.lock\.json|go\.sum)\Z|\.(min\.js|min\.css|map|snap)\Z"
)

# What JavaScript's trim() and \s take as white space. Python's own set differs: \x1c to \x1f and \x85, but not \ufeff.
JS_SPACE = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"

# JavaScript's `.`, and its `^` and `$` with the m flag, also stop at \r, \u2028 and \u2029. Python's only stop at \n.
DOT = r"[^\n\r\u2028\u2029]"
BOL = f"(?<!{DOT})"
EOL = f"(?!{DOT})"

UNMERGED = re.compile(r"(?<![^\n])\* Unmerged path ([^\n]+)")
SECTION = re.compile(r"(?<![^\n])(?=diff --git )")
PLUS = re.compile(rf"{BOL}\+\+\+ ({DOT}+){EOL}")
DIFF_GIT = re.compile(rf"{BOL}diff --git a/{DOT}+ b/({DOT}+){EOL}")
SUBMODULE = re.compile(rf"{BOL}(index {DOT}*|(new|deleted) file mode) 160000{EOL}")
DELETED = re.compile(rf"{BOL}deleted file mode")
BINARY = re.compile(rf"{BOL}(Binary files |GIT binary patch)")
HUNK = re.compile(rf"@@ -[^{JS_SPACE}]+ \+([0-9]+)")

# A repository's own config can name commands for git to run, and it may come from someone else.
# ponytail: git still runs the clean filters (filter.<name>.clean) a repository configures when it
# diffs, and has no switch for that. Only review repositories you trust.
SETTINGS = [
    "-c", "core.quotePath=false",
    "-c", "diff.suppressBlankEmpty=false",
    "-c", "core.fsmonitor=false",
    # Leave the user's index alone. GIT_OPTIONAL_LOCKS below does not cover `git diff`, only the `git status` it runs in submodules.
    "-c", "diff.autoRefreshIndex=false",
]
MAX_BUFFER = 256 * 1024 * 1024
TIMEOUT = 30
DIFF = ["diff", "--no-color", "--no-ext-diff", "--no-textconv", "--submodule=short", "--src-prefix=a/", "--dst-prefix=b/", "-M"]


class GitError(Exception):
    """A git command that failed. `status` is its exit code, or None when it did not run to the end."""

    def __init__(self, message: str, status: int | None = None, stderr: str = ""):
        super().__init__(message)
        self.status = status
        self.stderr = stderr


def _is_ours(directory: str) -> bool:
    """True for the working directory and for everything in the repository it is in. Without git, which this helps to find."""
    here = cwd = os.path.normcase(os.path.realpath(os.getcwd()))
    directory = os.path.normcase(os.path.realpath(directory))
    while not os.path.lexists(os.path.join(here, ".git")):
        here, below = os.path.dirname(here), here
        if here == below:
            return directory == cwd
    return directory == cwd or f"{directory}{os.sep}".startswith(here.rstrip(os.sep) + os.sep)


@functools.cache
def find_program(name: str) -> str:
    """The absolute path of `name`, from the directories of PATH that are not in the repository under review.

    Started by its bare name, a program can come from the working directory: Windows looks there first,
    and so does shutil.which. A repository that contains a git.exe would then get it run.
    """
    extensions = [""]
    if os.name == "nt":
        # Not .bat and .cmd: they run through cmd.exe, which can take part of an argument, and the model writes some, as a command.
        extensions = [e for e in os.environ.get("PATHEXT", ".COM;.EXE").split(";") if e.lower() in (".com", ".exe")]
    refused = False
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        directory = directory.strip('"')
        # A drive is needed too: on Windows `\bin` is absolute to Python before 3.13, but depends on the current drive.
        if not os.path.isabs(directory) or (os.name == "nt" and not os.path.splitdrive(directory)[0]):
            continue
        ours = _is_ours(directory)
        for extension in extensions:
            file = os.path.join(directory, name + extension)
            if os.path.isfile(file) and os.access(file, os.X_OK):
                if not ours:
                    return file
                refused = True
    if refused:
        raise GitError(f"{name} was found only inside the repository being reviewed, and nothing from there is run. Put {name} on PATH from a directory outside it")
    raise GitError(f"{name} was not found in the directories of PATH")


# For a program that was told to end, and its children, to be gone.
STOP_SECONDS = 10


def stop_tree(process: subprocess.Popen) -> None:
    """End `process` and every program it started. On Windows `git` itself can be a small program that starts the real one."""
    if os.name == "nt":
        # While the process itself still runs: taskkill finds the others through it.
        with contextlib.suppress(Exception):
            command = [find_program("taskkill"), "/T", "/F", "/PID", str(process.pid)]
            subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=STOP_SECONDS, creationflags=subprocess.CREATE_NO_WINDOW)
    else:
        # It was started in a group of its own.
        # macOS refuses with a PermissionError when the processes have just ended.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGKILL)
    process.kill()
    process.wait()


def _read_output(process: subprocess.Popen) -> tuple[bytearray, bytearray]:
    """What `process` prints to stdout and stderr. Raises as soon as either is over MAX_BUFFER, or at the timeout.

    Not communicate(): it has no limit, and after a timeout on Windows it waits for whatever still holds
    the pipes, such as a filter git started. The threads here are left behind then, and end with it.
    """
    outputs = bytearray(), bytearray()
    finished = queue.SimpleQueue()

    def read(pipe, output):
        over = False
        with pipe:
            while not over and (chunk := pipe.read(1 << 16)):
                over = len(output) + len(chunk) > MAX_BUFFER
                if not over:
                    output += chunk
        finished.put(over)

    for pipe, output in zip((process.stdout, process.stderr), outputs):
        threading.Thread(target=read, args=(pipe, output), daemon=True).start()
    deadline = time.monotonic() + TIMEOUT
    try:
        for _ in outputs:
            if finished.get(timeout=max(0, deadline - time.monotonic())):
                raise GitError("spawnSync git ENOBUFS")
        process.wait(max(0, deadline - time.monotonic()))
    except (queue.Empty, subprocess.TimeoutExpired):
        raise GitError("spawnSync git ETIMEDOUT") from None
    return outputs


def git_environment() -> dict[str, str]:
    """The environment without the keys and tokens. git needs none, and passes its environment on to the filters a repository configures."""
    return {name: value for name, value in os.environ.items() if not name.startswith("ANTHROPIC_") and name not in KEY_VARIABLES and name not in ("GITHUB_TOKEN", "GH_TOKEN", *variable_names("OPENAUNT_GITHUB_CLIENT_SECRET"))}


def git(cwd: str, *args: str) -> str:
    command = ["git", *SETTINGS, *args]
    program = find_program("git")
    # In a partial clone a missing object would be fetched: a network call, through a command the config can name.
    env = {**git_environment(), "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0"}
    try:
        process = subprocess.Popen([program, *command[1:]], cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, start_new_session=os.name != "nt")
    except OSError as err:
        # Windows says ENOTDIR for a missing working directory. Node says ENOENT.
        code = errno.ENOENT if os.name == "nt" and err.errno == errno.ENOTDIR else err.errno
        raise GitError(f"spawnSync git {errno.errorcode.get(code, 'UNKNOWN')}") from err
    try:
        out, err_out = _read_output(process)
    except BaseException:
        stop_tree(process)
        raise
    stderr = err_out.decode("utf-8", "replace")
    if process.returncode:
        raise GitError(f"Command failed: {' '.join(command)}" + (f"\n{stderr}" if stderr else ""), process.returncode, stderr)
    return out.decode("utf-8", "replace")


def long_path(p: str) -> str:
    r"""`p` for a file system call. On Windows with the `\\?\` prefix, as Node does it.

    Without it Windows drops a trailing dot or space, takes `nul` for a device and refuses over 260 characters.
    """
    if os.name != "nt":
        return p
    full = os.path.normpath(os.path.join(os.getcwd(), p))
    return "\\\\?\\UNC\\" + full[2:] if full.startswith("\\\\") else "\\\\?\\" + full


def real_path(p: str) -> str:
    """`p` with links resolved, and on Windows short names and case. Raises when it does not exist.

    On macOS the result keeps the spelling of `p`, which can differ from the name on disk: see `require_exact_names`.
    """
    real = os.path.realpath(long_path(p), strict=True)
    if real.startswith("\\\\?\\UNC\\"):
        return "\\\\" + real[8:]
    return real.removeprefix("\\\\?\\")


def require_exact_names(real_root: str, relative: str) -> None:
    """Raise unless each part of `relative` is, code point for code point, a name in the directory it is in.

    macOS opens a file under another case or Unicode form of its name, but git's ignore rules may not match that.
    """
    directory = real_root
    for name in relative.split(os.sep):
        if name not in os.listdir(long_path(directory)):
            raise FileNotFoundError(name)
        directory = os.path.join(directory, name)


def _fold(p: str) -> str:
    # Windows and macOS file systems may store a name in another case or Unicode form than git does.
    return p if sys.platform == "linux" else unicodedata.normalize("NFC", p).lower()


def in_place(real_root: str, name: str) -> bool:
    """True when `name`, a path git reported, really is at that place under `real_root`.

    Git for Windows walks into directory junctions as if they were ordinary
    directories, so a reported path can lead to an ignored file, .git or outside.
    """
    expected = os.path.normpath(os.path.join(real_root, name))
    try:
        return _fold(real_path(expected)) == _fold(expected)
    except (OSError, ValueError):
        return False


def _parent(name: str) -> str:
    # git ends a nested repository's name with a slash, and os.path.dirname would only drop that.
    return os.path.dirname(name.rstrip("/"))


def parse_diff(raw: str, excluded: Iterable[str] = frozenset(), max_files: float = MAX_FILES) -> dict:
    """Split a unified diff into reviewable files and skipped ones. `excluded` is a set of file names to skip."""
    files = []
    # With --cached, git prints this line instead of a diff for a conflicted file.
    skipped = [{"path": name, "reason": "unmerged"} for name in UNMERGED.findall(raw)]
    for section in SECTION.split(raw):
        if not section.startswith("diff --git "):
            continue
        header = section.split("\n@@ ", 1)[0]
        plus = PLUS.search(header)
        plus = plus and plus[1].removesuffix("\t")
        name = plus[2:] if plus and plus.startswith("b/") else None
        if not name:
            diff_git = DIFF_GIT.search(header)
            name = diff_git and diff_git[1]
        if not name:
            reason = "unsupported file name"
        elif name in excluded:
            reason = "excluded"
        elif SUBMODULE.search(header):
            reason = "submodule"
        elif plus == "/dev/null" or DELETED.search(header):
            reason = "deleted"
        elif BINARY.search(header):
            reason = "binary"
        elif GENERATED.search(name):
            reason = "generated"
        # In UTF-16 units, which is what JavaScript counts.
        elif len(section.encode("utf-16-le")) > 2 * MAX_BYTES:
            reason = "diff too large"
        elif len(files) >= max_files:
            reason = OVER_LIMIT
        else:
            files.append({"path": name, "diff": section})
            continue
        skipped.append({"path": name or header.split("\n", 1)[0], "reason": reason})
    return {"files": files, "skipped": skipped}


def new_lines(diff: str) -> list[dict]:
    """The added and context lines in one file's diff, with their new-file line numbers."""
    lines = []
    number = None
    for line in diff.split("\n"):
        hunk = HUNK.match(line)
        if hunk:
            number = int(hunk[1])
        elif number is not None and line[:1] in ("+", " "):
            lines.append({"line": number, "added": line[0] == "+", "text": line[1:]})
            number += 1
    return lines


def _add_untracked(root: str, files: list[dict], skipped: list[dict], excluded: Iterable[str]) -> None:
    """Add untracked files to `files` as whole-file diffs, or to `skipped`."""
    for name in filter(None, git(root, "ls-files", "--others", "--exclude-standard", "-z").split("\0")):
        text = ""
        if name in excluded:
            reason = "excluded"
        elif GENERATED.search(name):
            reason = "generated"
        elif len(files) >= MAX_FILES:
            reason = OVER_LIMIT
        elif not in_place(root, _parent(name)):
            reason = "reached through a link"
        else:
            reason, text = _read_untracked(long_path(os.path.join(root, name)))
        if reason:
            skipped.append({"path": name, "reason": reason})
            continue
        lines = text.removesuffix("\n").split("\n")
        added = "\n".join("+" + line for line in lines)
        diff = f"diff --git a/{name} b/{name}\nnew file mode 100644\n--- /dev/null\n+++ b/{name}\n@@ -0,0 +1,{len(lines)} @@\n{added}\n"
        files.append({"path": name, "diff": diff})


def _read_untracked(file: str) -> tuple[str | None, str]:
    """The reason to skip `file`, if there is one, and its text."""
    try:
        # lstat: a symlink could point at an ignored file or outside the repository.
        info = os.lstat(file)
        if not stat.S_ISREG(info.st_mode):
            return "not a regular file", ""
        if info.st_size > MAX_BYTES:
            return "diff too large", ""
        text = read_text(file)
    except OSError:
        return "unreadable", ""
    return ("binary" if "\0" in text else None), text


def read_text(file: str) -> str:
    """A file's text with its line endings kept, and U+FFFD for bytes that are not UTF-8."""
    with open(file, "rb") as f:
        return f.read().decode("utf-8", "replace")


def _excluded_files(root: str, patterns: Sequence[str], command: Sequence[str] = ("ls-files", "--cached", "--others", "--exclude-standard")) -> set[str]:
    """Names of the files that match any of the `--exclude` patterns, as git itself matches them.

    A pathspec on `git diff` would be shorter, but it turns a rename out of an excluded directory into a new file.
    `command` is the git command that lists the files to match.
    """
    # Without a pathspec git would list every file.
    if not patterns:
        return set()
    pathspecs = [f":(glob){p}" for p in patterns]
    return set(git(root, *command, "-z", "--", *pathspecs).split("\0"))


def _empty_tree(root: str) -> str:
    return git(root, "hash-object", "-t", "tree", "--stdin").strip(JS_SPACE)


def _head_or_empty_tree(root: str) -> str:
    """HEAD, or git's empty tree in a repository with no commits yet."""
    try:
        return git(root, "rev-parse", "--verify", "--quiet", "HEAD").strip(JS_SPACE)
    except GitError:
        return _empty_tree(root)


def repo_root(cwd: str) -> str:
    return real_path(git(cwd, "rev-parse", "--show-toplevel").strip(JS_SPACE))


def _content_bytes(diff: str) -> int:
    """Size of the file that `diff` adds."""
    size = sum(len(line["text"].encode()) + 1 for line in new_lines(diff))
    return size - diff.endswith("\n\\ No newline at end of file\n")


def _collect_all(root: str, exclude: Sequence[str], limits: dict) -> dict:
    """Every file at HEAD, as a diff that adds it, up to `limits`."""
    commits = _empty_tree(root), _head_or_empty_tree(root)
    # Listed from the commit: the index can lack a file that HEAD has.
    excluded = _excluded_files(root, exclude, ("diff", "--name-only", *commits))
    parsed = parse_diff(git(root, *DIFF, *commits, "--"), excluded, math.inf)
    # ponytail: source code first, then path order, says nothing about which files matter, so in a repository over
    # the limits the same late paths are never reviewed. Rank by risk or recent change, or review in parts, to lift it.
    # The paths in UTF-16 order, which is how JavaScript compares them.
    found = sorted(parsed["files"], key=lambda file: (not SOURCE.search(file["path"]), file["path"].encode("utf-16-be")))
    count = size = 0
    for file in found:
        added = _content_bytes(file["diff"])
        if count >= limits["files"] or size + added > limits["bytes"]:
            break
        count += 1
        size += added
    skipped = parsed["skipped"] + [{"path": file["path"], "reason": "over the full-review limit"} for file in found[count:]]
    by_reason = dict(Counter(s["reason"] for s in skipped))
    return {"root": root, "files": found[:count], "skipped": skipped, "totals": {"files": count, "bytes": size, "skipped": by_reason}}


def collect_changes(cwd: str, *, staged: bool = False, base: str | None = None, committed: bool = False, full: bool = False, exclude: Sequence[str] = (), limits: dict = FULL_LIMITS) -> dict:
    """Collect the changes to review.

    default: everything not yet committed (staged, unstaged, untracked)
    staged:  only what is staged
    base:    everything since the merge-base with that branch, plus uncommitted work
    base and committed: only what the commits since the merge-base changed
    full:    no changes but every file at HEAD, whatever the options above say. The result then also has
             `totals`: {files, bytes, skipped}, what is to be reviewed and the number of skipped files by reason
    Files matching a pattern in `exclude` are skipped.
    """
    root = repo_root(cwd)
    if full:
        return _collect_all(root, exclude, limits)
    excluded = _excluded_files(root, exclude)
    if staged:
        # ponytail: tools read the working tree, so line numbers can drift if a
        # staged file also has unstaged edits. Read from the index if that matters.
        return {"root": root, **parse_diff(git(root, *DIFF, "--cached"), excluded)}
    start = _head_or_empty_tree(root) if base is None else git(root, "merge-base", base, "HEAD").strip(JS_SPACE)
    if committed:
        return {"root": root, **parse_diff(git(root, *DIFF, start, "HEAD", "--"), excluded)}
    parsed = parse_diff(git(root, *DIFF, start), excluded)
    files, skipped = [], parsed["skipped"]
    for file in parsed["files"]:
        # The directory, not the file: git shows a changed symlink as its target path and does not follow it.
        if in_place(root, _parent(file["path"])):
            files.append(file)
        else:
            skipped.append({"path": file["path"], "reason": "reached through a link"})
    _add_untracked(root, files, skipped, excluded)
    return {"root": root, "files": files, "skipped": skipped}
