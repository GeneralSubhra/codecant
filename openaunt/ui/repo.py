import contextlib
import hashlib
import os
import re
import stat
import sys
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from datetime import date, datetime, time, timedelta, timezone
from typing import Any

from .. import legacy
from ..coverage import MAX_PATH
from ..gitdiff import JS_SPACE, GitError, _empty_tree, _excluded_files, git, in_place, long_path, read_text, real_path
# The order of localeCompare, as in the sort key for findings.
from ..review import _collation_key as collation_key
from ..review import well_formed
from ..scanners.complexity import UNSAFE, clean
from ..secretscan import SECRET_RULES, is_allowed, redact_secrets
from ..tools import GUIDANCE_DIR, GUIDANCE_KINDS, MAX_GUIDANCE_BYTES, guidance_dir, read_guidance_file, resolve_readable
from .store import EPOCH, iso_date, patiently, write_atomic

# Of a person, an account or a repository, and of a branch.
MAX_NAME = 100
MAX_REF = 255
TOP_FILES = 10
# In .git of the dashboard's copy of a GitHub repository, written by clone.py: when it was last fetched.
FETCHED = "openaunt-fetched"
# The sparse checkout of such a copy. On Windows a program that looks for `git` can find one in the working directory first, so a program of that name in a repository must not be written there.
CHECKED_OUT = "/*\n!/[gG][iI][tT].[eE][xX][eE]\n!/[gG][iI][tT].[cC][oO][mM]\n"


class HttpError(Exception):
    """An error whose message may be shown to the browser."""

    def __init__(self, status: int, message: str, code: str | None = None):
        super().__init__(message)
        self.status = status
        self.code = code


def _optional(fn: Callable[[], Any]) -> Any:
    """Run `fn`; None when it fails. For git commands that fail when there is nothing to report."""
    try:
        return fn()
    except Exception:
        return None


def is_network_path(p: str) -> bool:
    """Network and device paths. Opening one can send the user's Windows credentials to that server."""
    return bool(re.match(r"[\\/]{2}", p))


def root_of(directory: str) -> str | None:
    """The root of the work tree `directory` is in, or None. A network root, which git's config can name, is returned unopened."""

    def read() -> str:
        root = git(directory, "rev-parse", "--show-toplevel").strip(JS_SPACE)
        return root if is_network_path(root) else real_path(root)

    return _optional(read)


def _exists(*parts: str) -> bool:
    return os.path.exists(long_path(os.path.join(*parts)))


def is_missing(repo: dict) -> bool:
    """True when a local repository is no longer at its registered path."""
    return repo.get("source") != "github" and bool(repo.get("missing") or not _exists(repo["path"], ".git"))


def has_copy(root: str) -> bool:
    """True after the first complete download of a GitHub repository: a new one has a branch in HEAD, and check_out() puts a commit there."""
    head = _optional(lambda: read_text(long_path(os.path.join(root, ".git", "HEAD"))))
    return bool(re.fullmatch(f"[0-9a-f]{{40,64}}[{JS_SPACE}]*", head or ""))


def open_repo(repo: dict) -> str:
    """The root of a registered local repository. Checked each time: without its .git, git would use a repository around it."""
    if is_missing(repo) or root_of(repo["path"]) != repo["path"]:
        raise HttpError(409, "the repository is no longer at its registered path")
    return repo["path"]


def commit_of(root: str, name: str) -> str | None:
    """The full id of the commit that `name` stands for, or None."""
    if name.startswith("-"):
        return None
    # `^main` also passes --verify, but names what to leave out.
    found = _optional(lambda: git(root, "rev-parse", "--verify", "--quiet", f"{name}^{{commit}}"))
    return found.strip() if found and re.fullmatch("[0-9a-f]{40,64}\n", found) else None


HEADS = "refs/heads/"
# What git-check-ref-format refuses in the name of a branch, which is after refs/heads/ here.
BAD_BRANCH = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]|\.\.|@\{|//|\A/|/\Z|\.\Z|(?:\A|/)\.|\.lock(?:/|\Z)")


def is_branch_name(name: Any) -> bool:
    """Whether git allows a branch of this name. It can still look like an option or have any character that is not ASCII."""
    return isinstance(name, str) and 0 < len(name) <= MAX_REF and not BAD_BRANCH.search(name) and well_formed(name) == name


def local_branches(root: str) -> dict[str, str]:
    """The commit of each branch of a local repository, by its name. This only reads."""
    found = {}
    for line in git(root, "for-each-ref", "--format=%(objectname) %(refname)", HEADS).split("\n"):
        commit, _, ref = line.partition(" ")
        if ref.startswith(HEADS):
            found[ref.removeprefix(HEADS)] = commit
    return found


def is_clean(root: str) -> bool:
    """Whether the working tree has nothing that is not in its newest commit, neither changed nor new. This only reads."""
    return not git(root, "status", "--porcelain", "-z", "--untracked-files=normal", "--ignore-submodules=dirty")


def selected_files(root: str, include: Sequence[str], exclude: Sequence[str], commit: str | None = None) -> tuple[set[str], int]:
    """The tracked files that patterns select, as git matches those of the exclusions, and how many tracked files there are. No contents are read.

    They are those of `commit`, or without one those in the index. All count when `include` is empty, and `exclude` wins.
    """
    # No renames: for these git would compare contents.
    command = ("diff", "--name-only", "--no-renames", "--no-ext-diff", _empty_tree(root), commit) if commit else ("ls-files", "--cached")
    everything = set(git(root, *command, "-z", "--").split("\0")) - {""}
    wanted = _excluded_files(root, include, command) if include else everything
    return (wanted - _excluded_files(root, exclude, command)) & everything, len(everything)


LANGUAGES = {
    f".{extension}": language
    for language, extensions in {
        "JavaScript": "js mjs cjs jsx",
        "TypeScript": "ts mts cts tsx",
        "Python": "py",
        "Java": "java",
        "Kotlin": "kt",
        "Go": "go",
        "Rust": "rs",
        "C": "c h",
        "C++": "cpp cc hpp",
        "C#": "cs",
        "Ruby": "rb",
        "PHP": "php",
        "Swift": "swift",
        "Dart": "dart",
        "Scala": "scala",
        "Shell": "sh",
        "PowerShell": "ps1",
        "Vue": "vue",
        "HTML": "html",
        "CSS": "css scss",
    }.items()
    for extension in extensions.split()
}


def _language(name: str) -> str | None:
    base = name.rpartition("/")[2]
    # A dot at the start does not begin an extension.
    return LANGUAGES.get(base[base.rfind(".") :].lower()) if "." in base[1:] else None


def _seconds(text: str) -> int | None:
    """A date git wrote as a number of seconds. Empty counts as 0, as in JavaScript."""
    text = text.strip(JS_SPACE)
    return int(text or 0) if re.fullmatch("-?[0-9]{0,20}", text) and text != "-" else None


def _iso(seconds: str) -> str | None:
    """A git date in ISO 8601; None when it is none, or one that cannot be held."""
    # ponytail: from the year 10000 on this is None, where JavaScript goes on to 275760. No real repository has such dates.
    return _optional(lambda: iso_date(_seconds(seconds) * 1000))


def git_info(root: str) -> dict:
    """The registry fields that come from git."""
    languages = Counter(filter(None, map(_language, git(root, "ls-files", "-z").split("\0"))))
    # The object store, loose and packed: what the history takes on disk, without the working tree.
    objects = dict(line.split(": ", 1) for line in git(root, "count-objects", "-v").splitlines() if ": " in line)
    # Fails before the first commit.
    committed = _optional(lambda: git(root, *LOG, "-1", "--format=%ct"))
    return {
        # The first one on a tie.
        "language": max(languages, key=languages.get, default=None),
        "sizeKb": int(objects["size"]) + int(objects["size-pack"]),
        # Empty when HEAD is detached.
        "branch": clean(git(root, "branch", "--show-current").strip(JS_SPACE), MAX_REF) or None,
        "updatedAt": _iso(committed) if committed else None,
    }


def _week_start(day: date) -> date:
    return day - timedelta(days=day.weekday())


# Before every walk of a history. The mailmap and the attributes that the configuration names are not read: that can be any file, also on another computer.
LOG = ["-c", "mailmap.file=", "-c", "mailmap.blob=", "-c", "core.attributesFile=", "log", "--no-show-signature", "--encoding=UTF-8"]
COMMIT = re.compile("\x01([^\x01]*)\x01([^\n]*)\n(.*)", re.S)
STAT = re.compile(r"\n?([0-9]+|-)\t([0-9]+|-)\t(.*)", re.S)


# Which commits every page counts, for the page to show.
HISTORY_RULES = [
    "current branch, by committer date in UTC",
    "without merge commits",
    "commits dated later count at the end of the period",
    "one contributor for each email address, after .mailmap",
    "bots are not contributors, and only Insights counts their commits",
]


@contextlib.contextmanager
def reading_history() -> Iterator[None]:
    """A failure of git in here becomes an error that can be shown, so that it is not taken for an empty history. The details go to the terminal."""
    try:
        yield
    except GitError as err:
        print(f"openaunt: {UNSAFE.sub(' ', str(err))}", file=sys.stderr, flush=True)
        if "ETIMEDOUT" in str(err):
            raise HttpError(504, "git took too long to read the history of this repository and was stopped", "history_failed") from None
        raise HttpError(409, "git could not read the history of this repository, for example because of its .gitmodules file or damage; the terminal has the details", "history_failed") from None


def has_commits(root: str) -> bool:
    """False before the first commit on the current branch only. Whatever else keeps git from reading HEAD is raised."""
    try:
        git(root, "rev-parse", "--verify", "--quiet", "HEAD")
        return True
    except GitError as err:
        if err.status != 1:
            raise
        # git says the same about a branch whose file is damaged, but then there is a file.
        branch = git(root, "symbolic-ref", "--quiet", "HEAD").strip()
        if os.path.lexists(long_path(os.path.join(root, git(root, "rev-parse", "--git-path", branch).strip()))):
            raise
        return False


def _moment(seconds: str) -> datetime | None:
    """A git date in UTC; None when it is none, or one that cannot be held."""
    return _optional(lambda: (EPOCH + timedelta(seconds=_seconds(seconds))).replace(tzinfo=timezone.utc))


def history_of(root: str) -> dict:
    """{complete: True}, or {complete: False, reason, commits} for a shallow repository, with the number of commits that are here.

    What is missing there can have any date, so nothing can be said about any period.
    ponytail: only said. Offering to fetch the whole history is the upgrade.
    """
    if git(root, "rev-parse", "--is-shallow-repository").strip() != "true":
        return {"complete": True}
    return {"complete": False, "reason": "shallow", "commits": int(git(root, "rev-list", "--count", "HEAD", "--")) if has_commits(root) else 0}


def fetched_file(root: str) -> str:
    """The file that notes it, for a file system call. The one with the old name when there is no new one, which the next fetch writes."""
    new, old = (long_path(os.path.join(root, ".git", name)) for name in (FETCHED, legacy.FETCHED))
    return old if not os.path.lexists(new) and os.path.lexists(old) else new


def fetched_at(root: str) -> datetime | None:
    """When the dashboard's copy of a GitHub repository was last fetched. None for any other repository."""

    def read(*name: str) -> str | None:
        return _optional(lambda: read_text(long_path(os.path.join(root, ".git", *name))))

    noted = _optional(lambda: datetime.fromisoformat(read_text(fetched_file(root)).strip()).astimezone(timezone.utc))
    if noted or read("info", "sparse-checkout") != CHECKED_OUT:
        return noted
    # A copy from before this was noted. git empties this file at the start of a fetch, and writes it once it has everything.
    record = _optional(lambda: os.stat(long_path(os.path.join(root, ".git", "FETCH_HEAD"))))
    if not record or not record.st_size:
        raise HttpError(409, "it is not known when this copy was last fetched from GitHub; its next review or secrets scan fetches it again")
    return datetime.fromtimestamp(record.st_mtime, timezone.utc)


def in_iso(moment: datetime | None) -> str | None:
    return moment and moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def contributor(name: str, email: str) -> tuple[str, str, bool]:
    """What tells one person from another, the name to show, which is never a whole address, and whether it is a bot."""
    key = hashlib.sha256((email or name).casefold().encode()).hexdigest()[:10]
    address = re.fullmatch("([^@]+)@[^@]+", name)
    shown = (address[1] if address else name).strip(JS_SPACE)
    return key, clean(shown, MAX_NAME).strip() or "Unknown", shown.casefold().endswith("[bot]")


def bot_counts(bots: Counter) -> dict:
    """`bots` has the number of commits of each."""
    return {"accounts": len(bots), "commits": bots.total()}


def _read_history(root: str, buckets: dict[date, dict], end: datetime) -> tuple[list[dict], Counter, int]:
    """Add the history of HEAD to `buckets`, by the start of the week. Returns the counts of each file, the commits of each bot, and how many commits are dated after `end`."""
    files, bots, future = {}, Counter(), 0
    since = min(buckets).isoformat()
    try:
        # -O as well, because the configuration can name such a file.
        log = git(root, *LOG, "-z", "--numstat", "-M", "-O/dev/null", "--no-merges", "--no-ext-diff", "--no-textconv", f"--since-as-filter={since}T00:00:00Z", "--format=%x01%ct%x01%aN%n%aE", "HEAD", "--")
    except GitError as err:
        if err.status is None:
            raise
        # Missing contents are not fetched, see git().
        if _optional(lambda: git(root, "config", "--get-regexp", r"^remote\..*\.promisor$|^extensions\.partialclone$")):
            raise HttpError(409, "this repository is a partial clone: its history lacks the file contents that metrics are counted from") from None
        raise
    tokens = iter(log.split("\0"))
    week = None
    for token in tokens:
        commit = COMMIT.fullmatch(token)
        if commit:
            moment = _moment(commit[1])
            # None for a commit dated before the window, or with no usable date.
            week = moment and buckets.get(_week_start(min(moment, end).date()))
            if week:
                key, _, is_bot = contributor(commit[2], commit[3])
                week["commits"] += 1
                future += moment > end
                if is_bot:
                    bots[key] += 1
                else:
                    week["authors"].add(key)
            continue
        numbers = STAT.fullmatch(token)
        if not numbers:
            continue
        name = numbers[3]
        if not name:
            # A rename: the old and the new name follow.
            next(tokens)
            name = next(tokens)
        if not week:
            continue
        # Binary files have "-" for both.
        added, removed = (0 if n == "-" else int(n) for n in numbers.group(1, 2))
        file = files.setdefault(name, {"path": name, "commits": 0, "added": 0, "removed": 0})
        file["commits"] += 1
        for counts in (week, file):
            counts["added"] += added
            counts["removed"] += removed
    return list(files.values()), bots, future


@reading_history()
def metrics(root: str, weeks: int, today: date | None = None) -> dict:
    """Counts from the history of HEAD for the last `weeks` ISO weeks. Authors are counted, never named.

    They end with the last fetch for a copy of a GitHub repository. All are None when a part of the history is missing.
    """
    fetched = fetched_at(root)
    end = datetime.combine(today, time.max, timezone.utc) if today else fetched or datetime.now(timezone.utc)
    today = today or end.date()
    this_week = _week_start(today)
    buckets = {this_week - timedelta(weeks=i): {"commits": 0, "authors": set(), "added": 0, "removed": 0} for i in reversed(range(weeks))}
    files, bots, future = [], Counter(), 0
    history = history_of(root)
    whole = history["complete"]
    if whole and has_commits(root):
        files, bots, future = _read_history(root, buckets, end)

    # Months counted from the year 0.
    this_month = today.year * 12 + today.month - 1
    months = {f"{month // 12}-{month % 12 + 1:02}": 0 for month in range(this_month - 11, this_month + 1)}
    for seconds in filter(None, git(root, "for-each-ref", "--format=%(creatordate:unix)", "refs/tags").split("\n")):
        month = (_iso(seconds) or "")[:7]
        if month in months:
            months[month] += 1

    return {
        "start": str(min(buckets)),
        "end": str(today),
        "weeks": [
            {
                # The ISO week, whose Thursday decides the year.
                "week": f"{start.isocalendar()[0]}-W{start.isocalendar()[1]:02}",
                "start": start.isoformat(),
                **({**week, "authors": len(week["authors"])} if whole else dict.fromkeys(week)),
            }
            for start, week in buckets.items()
        ],
        "tags": [{"month": month, "count": count if whole else None} for month, count in months.items()],
        "topFiles": [{**f, "path": clean(f["path"], MAX_PATH)} for f in sorted(files, key=lambda f: (-f["commits"], -f["added"] - f["removed"], collation_key(f["path"])))[:TOP_FILES]] if whole else None,
        "fileCount": len(files) if whole else None,
        "bots": bot_counts(bots) if whole else None,
        "future_dated": future if whole else None,
        "history": history,
        "as_of": in_iso(fetched),
        "rules": HISTORY_RULES,
    }


CONTEXT = 8
MAX_FILE_BYTES = 5 * 1024 * 1024
KEY_HEADER = next(rule["pattern"] for rule in SECRET_RULES if rule["id"] == "private-key")
KEY_FOOTER = re.compile("-----END [A-Z ]*PRIVATE KEY")


def _resolve_file(root: str, name: str) -> str:
    """Resolve a path from the browser with the checks the model's tools use."""
    try:
        return resolve_readable(root, name)
    except ValueError as err:
        message = str(err)
        # git does not list what is in a submodule or a nested repository.
        if "git" in message:
            directory = os.path.dirname(os.path.normpath(os.path.join(root, name)))
            while len(directory) > len(root):
                if _exists(directory, ".git"):
                    raise HttpError(404, "the file is in another repository, such as a submodule") from None
                directory = os.path.dirname(directory)
        raise HttpError(404 if "no such file" in message else 403, message) from None


def excerpt(root: str, name: str, line: int) -> dict:
    """The lines around `line`, with secrets redacted."""
    file = _resolve_file(root, name)
    info = os.stat(long_path(file))
    # A submodule is a directory git lists.
    if not stat.S_ISREG(info.st_mode):
        raise HttpError(404, "not a file")
    if info.st_size > MAX_FILE_BYTES:
        raise HttpError(413, "the file is too large to show")
    shown = _lines_around(read_text(long_path(file)), line)
    return {"path": file[len(root.rstrip(os.sep)) + 1 :].replace(os.sep, "/"), **shown, "line": line}


def committed_excerpt(root: str, commit: str, name: str, line: int) -> dict:
    """The same from a commit, for a file that is not in the working tree as the scan read it. It has the commit as `commit`. This only reads."""
    entry = _optional(lambda: git(root, "--literal-pathspecs", "ls-tree", "-l", "-z", commit, "--", name)) if re.fullmatch("[0-9a-f]{40,64}", commit) else None
    found = re.fullmatch(r"100(?:644|755) blob ([0-9a-f]{40,64}) +([0-9]+)\t([^\0]*)\0", entry or "")
    if not found or found[3] != name:
        raise HttpError(404, "no such file in the commit that was scanned")
    if int(found[2]) > MAX_FILE_BYTES:
        raise HttpError(413, "the file is too large to show")
    text = _optional(lambda: git(root, "cat-file", "blob", found[1]))
    if text is None:
        raise HttpError(404, "git could not read this file")
    return {"path": name, **_lines_around(text, line), "line": line, "commit": commit}


def _lines_around(text: str, line: int) -> dict:
    """{start, lines} of a file."""
    if "\0" in text:
        raise HttpError(415, "the file is binary")
    start = max(1, line - CONTEXT)
    lines = []
    # From the top of the file: a private key can start above the excerpt.
    in_key = False
    for number, raw in enumerate(text.removesuffix("\n").split("\n")[: line + CONTEXT], 1):
        allowed = is_allowed(raw)
        shown = "[redacted]" if in_key else raw if allowed else redact_secrets(raw)
        if not in_key and not allowed:
            in_key = bool(KEY_HEADER.search(raw))
        if in_key and KEY_FOOTER.search(raw):
            in_key = False
        if number >= start:
            lines.append(shown.removesuffix("\r"))
    return {"start": start, "lines": lines}


def guidance_files(directory: str) -> dict[str, str]:
    return {kind: f"{directory}/{kind}.md" for kind in GUIDANCE_KINDS}


# Where they are written.
GUIDANCE = guidance_files(GUIDANCE_DIR)


def _is_text(file: str) -> bool:
    """False for UTF-16 without a byte order mark too: that is valid UTF-8, but full of NUL bytes."""
    with open(long_path(file), "rb") as f:
        content = f.read()
    try:
        content.decode()
    except UnicodeDecodeError:
        return False
    return b"\0" not in content


def get_guidance(root: str) -> dict:
    """Both guidance files. One that a review would not apply has `error` with the reason, and no text."""

    def read(name: str) -> dict:
        # As text such a file would lose bytes, and saving it from the page would destroy them.
        if _optional(lambda: in_place(root, name) and not _is_text(resolve_readable(root, name))):
            return {"text": None, "exists": True, "notUtf8": True}
        try:
            text = read_guidance_file(root, name)
        except ValueError as err:
            return {"text": "", "exists": True, "error": str(err)}
        return {"text": text or "", "exists": text is not None}

    return {kind: read(name) for kind, name in guidance_files(guidance_dir(root)).items()}


def _lstat(root: str, name: str) -> os.stat_result | None:
    try:
        return os.lstat(long_path(os.path.join(root, name)))
    except (FileNotFoundError, NotADirectoryError):
        return None


def _check_guidance_target(root: str, name: str) -> None:
    """Refuse to write through a link, over something that is not a file, or to a file git ignores."""
    directory = _lstat(root, GUIDANCE_DIR)
    if directory and not (stat.S_ISDIR(directory.st_mode) and in_place(root, GUIDANCE_DIR)):
        raise HttpError(403, f"{GUIDANCE_DIR} is not a regular directory")
    file = _lstat(root, name)
    if file:
        if not stat.S_ISREG(file.st_mode) or not in_place(root, name):
            raise HttpError(403, f"{name} is not a regular file")
        if not _is_text(_resolve_file(root, name)):
            raise HttpError(409, f"{name} is not UTF-8 text and was left untouched")
        return
    try:
        git(root, "check-ignore", "-q", "--", name)
    except GitError as err:
        # 1 means not ignored.
        if err.status == 1:
            return
        raise HttpError(403, f"git could not check {name}") from None
    raise HttpError(403, f"{name} is ignored by git")


def _write_guidance(file: str, text: str, keep: bool) -> None:
    if text or keep:
        os.makedirs(os.path.dirname(file), exist_ok=True)
        write_atomic(file, text)
    elif os.path.lexists(file):
        os.remove(file)


def put_guidance(root: str, body: dict) -> None:
    """Write the given guidance files; an empty text removes the file. Nothing is written unless all of it can be.

    The new folder hides the one with the old name, which is left alone. So the first time also what is not given is written, from there.
    """
    if not body:
        raise HttpError(400, "give rules, learnings or both")
    if guidance_dir(root) == legacy.GUIDANCE_DIR:
        for kind, old in get_guidance(root).items():
            if kind not in body and old["exists"]:
                if old["text"] is None or "error" in old:
                    raise HttpError(409, f"{legacy.GUIDANCE_DIR}/{kind}.md cannot be used, so it was not taken over to {GUIDANCE_DIR}. Correct or delete it first")
                body = {**body, kind: old["text"]}
    for kind, text in body.items():
        if kind not in GUIDANCE:
            raise HttpError(400, f'unknown field "{kind}"')
        if not isinstance(text, str) or "\0" in text:
            raise HttpError(400, f"{kind} must be text")
        if len(well_formed(text).encode()) > MAX_GUIDANCE_BYTES:
            raise HttpError(413, f"{kind} is over {MAX_GUIDANCE_BYTES // 1024} KB")
        _check_guidance_target(root, GUIDANCE[kind])
    for kind, text in body.items():
        file = long_path(os.path.join(root, GUIDANCE[kind]))
        # An empty file instead of none where there is an old one: that would come back once git, which keeps no empty folder, has the change.
        keep = _lstat(root, f"{legacy.GUIDANCE_DIR}/{kind}.md") is not None
        patiently(lambda: _write_guidance(file, text, keep))
