import contextlib
import hashlib
import os
import re
import shutil
import stat
import sys
from collections.abc import Callable, Container, Iterable, Iterator
from typing import Any

from .. import legacy
from ..gitdiff import GitError, git, in_place, long_path, real_path
from ..scanners.complexity import clean
from ..tools import GUIDANCE_DIR, guidance_dir, read_guidance_file
from .github import Github
from .repo import CHECKED_OUT, FETCHED, HEADS, MAX_REF, HttpError, fetched_file, guidance_files, has_copy, root_of
from .store import iso_date, make_private, now_ms, patiently, write_atomic

# ponytail: 1 GB as GitHub counts it, checked before the download and not during it. Make it a setting if people need larger ones.
MAX_SIZE_KB = 1024 * 1024
ORIGIN = "refs/remotes/origin/"
# After the name of a copy that is to replace it.
FRESH = ".new"
# In the data directory: the copies of branches other than the default one, by repository and a hash of the name, and the files that a job reads and nothing else does.
BRANCHES = "branches"
EXPORTS = "exports"
# In the copy of a branch, whatever its name is.
BRANCH_REF = "refs/openaunt/branch"
MAX_BRANCH_COPIES = 5
# Of the files that are exported for one job.
MAX_EXPORT_FILES = 50_000
MAX_EXPORT_BYTES = 1024 * 1024 * 1024
GONE = "copy_gone"


def in_units(n: float, unit: int) -> str:
    """`n / unit` with one decimal, rounded half up as JavaScript's toFixed does."""
    tenths = int((n * 20 + unit) // (2 * unit))
    return f"{tenths // 10}.{tenths % 10}"


def copy_path(directory: str, repo: dict) -> str:
    """Where the copy of a GitHub repository is, under the data directory.

    Raises unless that is the place that its registry entry names and no link leads elsewhere: what is there gets overwritten and deleted.
    """
    name = os.path.join("clones", repo["id"])
    root = os.path.join(directory, name)
    same = os.path.normcase(os.path.abspath(repo["path"])) == os.path.normcase(os.path.abspath(root))
    if len(repo["id"]) != 16 or not same or (os.path.lexists(long_path(root)) and not in_place(real_path(directory), name)):
        raise HttpError(409, "the registered path is not the dashboard's own copy of this repository, so it was left alone")
    return root


def _is_whole(root: str) -> bool:
    """Also asks git, which would use a repository around the copy if the copy itself is damaged."""
    return has_copy(root) and root_of(root) == real_path(root)


def open_copy(directory: str, repo: dict) -> str:
    """The root of the copy, to read from."""
    root = copy_path(directory, repo)
    if not has_copy(root):
        raise HttpError(409, "this repository has not been downloaded yet; its first review or secrets scan downloads it")
    if not _is_whole(root):
        raise HttpError(409, "the copy of this repository is damaged; its next review or secrets scan downloads it again")
    return root


def _remove(root: str) -> None:
    def retry(function: Callable, path: str, _: Any) -> None:
        # git makes its objects read-only, and Windows does not delete such files.
        with contextlib.suppress(FileNotFoundError):
            os.chmod(path, stat.S_IWRITE)
            function(path)

    # Python 3.12 renamed it, and warns about the old name.
    on_error = {("onexc" if sys.version_info >= (3, 12) else "onerror"): retry} if os.name == "nt" else {}
    root = long_path(root)
    patiently(lambda: shutil.rmtree(root, **on_error) if os.path.lexists(root) else None)


def _write(place: str, name: str, text: str) -> None:
    """Write a file in the .git directory of one of the copies here."""
    file = os.path.join(place, ".git", *name.split("/"))
    os.makedirs(long_path(os.path.dirname(file)), exist_ok=True)
    with open(long_path(file), "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def check_out(github: Github, root: str, ref: str) -> None:
    """Check out `ref` detached and discard everything else in the working tree."""
    # Left behind when git was stopped. Only one run at a time uses the copy.
    with contextlib.suppress(FileNotFoundError):
        os.remove(os.path.join(root, ".git", "index.lock"))
    github.git(root, ["checkout", "--quiet", "--force", "--detach", ref, "--"])
    github.git(root, ["clean", "--quiet", "-ffdx"])


def remote_branch(name: str) -> str:
    return ORIGIN + name


def pull_ref(number: int) -> str:
    return f"refs/openaunt/pull-{number}"


def update_copy(github: Github, root: str, info: dict, base: str | None, number: int | None, on_progress: Callable[[str], None], branch: str | None = None) -> None:
    """Download the copy, or bring it up to date, and check out the default branch.

    With a `base` branch and the `number` of a pull request, their commits are fetched as well. With `branch`, `root` is the
    copy of that branch only, and gets nothing but its newest commit.
    """
    if info["sizeKb"] > MAX_SIZE_KB:
        raise HttpError(413, f"{info['fullName']} is {in_units(info['sizeKb'], MAX_SIZE_KB)} GB on GitHub, and the dashboard downloads at most 1 GB")
    first = not _is_whole(root)
    on_progress(f"{'Downloading' if first else 'Updating'} {info['fullName']}…")
    branches = dict.fromkeys([info["defaultBranch"], base or info["defaultBranch"]])
    refspecs = ["+refs/tags/*:refs/tags/*", *(f"+refs/heads/{name}:{remote_branch(name)}" for name in branches)]
    if number:
        refspecs.append(f"+refs/pull/{number}/head:{pull_ref(number)}")
    shown, options = remote_branch(info["defaultBranch"]), []
    if branch is not None:
        shown, options, refspecs = BRANCH_REF, ["--no-tags", "--depth=1"], [f"+{HEADS}{branch}:{BRANCH_REF}"]

    def refresh(place: str) -> None:
        # From before the request: what is pushed while it runs may not be in it.
        fetched = iso_date(now_ms())
        github.fetch_into(place, info["fullName"], refspecs, options)
        check_out(github, place, shown)
        patiently(lambda: write_atomic(long_path(os.path.join(place, ".git", FETCHED)), fetched))

    def download(place: str) -> None:
        try:
            _remove(place)
            make_private(place)
            # Not `git clone`: it would store the address and need other options than a refresh.
            github.git(place, ["init", "--quiet", "--template="])
            _write(place, "info/sparse-checkout", CHECKED_OUT)
            refresh(place)
        except BaseException:
            # When this fails, the next attempt removes it.
            with contextlib.suppress(OSError):
                _remove(place)
            raise

    if first:
        return download(root)
    try:
        return refresh(root)
    except (HttpError, OSError) as err:
        # A new download would not help when it took too long, or when GitHub does not have what is asked for.
        if getattr(err, "status", 502) != 502:
            raise
    # Something in the copy is in the way, such as a leftover lock, a damaged index, or a branch `a` where there is an `a/b` now.
    # ponytail: that is not told apart from a network that is down, so then a second attempt fails as well, and the copy stays.
    on_progress("The copy could not be updated, so it is downloaded again…")
    # Beside the old one, which is deleted only once there is a new one.
    download(root + FRESH)
    _remove(root)
    patiently(lambda: os.replace(long_path(root + FRESH), long_path(root)))


def remove_copy(directory: str, repo: dict) -> None:
    """Delete the copy and those of other branches. Nothing happens when there is none."""
    root, others = copy_path(directory, repo), _own_path(directory, BRANCHES, repo["id"])
    _remove(others)
    _remove(root)
    # Left behind when the server was stopped during a second download.
    _remove(root + FRESH)


# Copies of other branches


def _own_path(directory: str, *names: str) -> str:
    """A path in the data directory. Raises when a link leads elsewhere, as what is there gets overwritten and deleted."""
    name = os.path.join(*names)
    root = os.path.join(directory, name)
    if os.path.lexists(long_path(root)) and not in_place(real_path(directory), name):
        raise HttpError(409, "a link in the data directory leads elsewhere, so what is behind it was left alone")
    return root


def branch_copy_path(directory: str, repo: dict, branch: str) -> str:
    """Where the copy of a branch of a GitHub repository is. The name of a branch is never part of a path."""
    return _own_path(directory, BRANCHES, repo["id"], hashlib.sha256(branch.encode()).hexdigest()[:16])


def open_branch_copy(directory: str, repo: dict, branch: str) -> str:
    """The root of the copy of a branch, to read from."""
    root = branch_copy_path(directory, repo, branch)
    if not has_copy(root) or not _is_whole(root):
        raise HttpError(409, f"the copy of the branch {clean(branch, MAX_REF)} is not on this computer any more; a new scan of this branch downloads it again", GONE)
    return root


def _used_at(root: str) -> float:
    with contextlib.suppress(OSError):
        return os.stat(fetched_file(root)).st_mtime
    return 0


def note_use(root: str) -> None:
    """The copies of branches that were used last are kept."""
    with contextlib.suppress(OSError):
        os.utime(fetched_file(root))


def make_room(directory: str, repo: dict, in_use: str) -> None:
    """Delete the copies of branches of a repository that were not used for the longest time, so that there are at most MAX_BRANCH_COPIES with the one at `in_use`.

    Only one job runs at a time, so no other copy is in use.
    """
    place = _own_path(directory, BRANCHES, repo["id"])
    names = os.listdir(long_path(place)) if os.path.isdir(long_path(place)) else []
    others = [os.path.join(place, name) for name in names if re.fullmatch("[0-9a-f]{16}", name) and name != os.path.basename(in_use)]
    for old in sorted(others, key=_used_at, reverse=True)[MAX_BRANCH_COPIES - 1 :]:
        _remove(old)
        _remove(old + FRESH)


def update_branch_copy(github: Github, directory: str, repo: dict, info: dict, branch: str, on_progress: Callable[[str], None]) -> str:
    """Bring the copy of one branch up to date, and return its root."""
    root = branch_copy_path(directory, repo, branch)
    make_room(directory, repo, root)
    update_copy(github, root, info, None, None, on_progress, branch)
    return root


# Exports: the files for one job, in a repository of their own


def remove_exports(directory: str) -> None:
    """Delete what a stopped server left behind."""
    _remove(_own_path(directory, EXPORTS))


def assert_exportable(files: int, size: int) -> None:
    if files > MAX_EXPORT_FILES or size > MAX_EXPORT_BYTES:
        raise HttpError(413, f"this is {files:,} files with {in_units(size, 1024 * 1024)} MB, and the dashboard exports at most {MAX_EXPORT_FILES:,} files and {in_units(MAX_EXPORT_BYTES, 1024 * 1024)} MB for a scan")


def commit_size(root: str, commit: str, names: Container[str] | None = None) -> dict:
    """{files, bytes} of a commit, or of the files in it that `names` has. This only reads."""
    try:
        listed = git(root, "ls-tree", "-r", "-l", "-z", commit).split("\0")
    except GitError:
        raise HttpError(409, "git could not list the files of this commit, for example because this repository is a partial clone") from None
    sizes = [about.split()[3] for about, _, name in (entry.partition("\t") for entry in listed if entry) if names is None or name in names]
    # A submodule has none.
    return {"files": len(sizes), "bytes": sum(int(size) for size in sizes if size.isdigit())}


@contextlib.contextmanager
def exported(github: Github, directory: str, id: str, source: str, commit: str | None, names: set[str] | None = None, current: set[str] | None = None) -> Iterator[str]:
    """A directory with the files of a commit of the repository at `source`, which is only read, as a repository of its own. It is deleted at the end.

    With `names` it has only these files of the commit, and nothing else is read. With `current`, those of the working tree are there as they
    are now, on top of that commit. The commit in it is then not that of the repository, as that has all files.
    """
    place = _own_path(directory, EXPORTS, id)
    try:
        _remove(place)
        make_private(place)
        github.git(place, ["init", "--quiet", "--template=", f"--object-format={'sha256' if len(commit or '') == 64 else 'sha1'}"])
        _write(place, "info/sparse-checkout", CHECKED_OUT)
        if commit:
            # The objects of the repository are read where they are. A checkout writes none.
            _write(place, "objects/info/alternates", git(source, "rev-parse", "--path-format=absolute", "--git-path", "objects"))
        if names is None:
            check_out(github, place, commit)
        else:
            _select(github, place, source, commit, names, current)
        yield place
    finally:
        try:
            _remove(place)
        except OSError as err:
            # The results are more important. The next start of the server deletes it.
            print(f"openaunt: an export could not be deleted: {type(err).__name__}", file=sys.stderr, flush=True)


# So that what is written is what git has, whatever the settings of the user are.
AS_IT_IS = ["-c", "core.autocrlf=false", "-c", "core.safecrlf=false"]
SELECTED = "openaunt-selected"


def _select(github: Github, place: str, source: str, commit: str | None, names: set[str], current: set[str] | None) -> None:
    if commit and names:
        assert_exportable(*commit_size(source, commit, names).values())
        # A name that is not UTF-8 cannot be given to git, nor read by a scanner.
        _write(place, SELECTED, "\0".join(sorted(name for name in names if "\ufffd" not in name)))
        github.git(place, ["checkout", "--quiet", commit, f"--pathspec-from-file=.git/{SELECTED}", "--pathspec-file-nul"], [*AS_IT_IS, "--literal-pathspecs"])
        os.remove(long_path(os.path.join(place, ".git", "index")))
    if commit:
        # From here on it stands alone. git touches an object that is written again, also one of the repository.
        os.remove(long_path(os.path.join(place, ".git", "objects", "info", "alternates")))
    add = ["add", "--force", "--all", "--", "."]
    github.git(place, add, AS_IT_IS)
    author = ["-c", "user.name=OpenAunt", "-c", "user.email=openaunt@localhost"]
    github.git(place, ["commit", "--quiet", "--no-verify", "--no-gpg-sign", "--allow-empty", "--message", "The selected files"], [*AS_IT_IS, *author])
    if current is not None:
        for name in os.listdir(long_path(place)):
            if name != ".git":
                path = long_path(os.path.join(place, name))
                _remove(path) if os.path.isdir(path) else os.remove(path)
        _copy_current(source, place, current)
        github.git(place, add, AS_IT_IS)
    _add_guidance(source, place, None if current is not None else commit)


def _copy_current(source: str, place: str, names: Iterable[str]) -> None:
    """Copy files of the working tree, as a scan would read them: none that is a link or behind one."""
    real_source = real_path(source)
    count = size = 0
    for name in sorted(names):
        file = long_path(os.path.join(source, name))
        with contextlib.suppress(FileNotFoundError, NotADirectoryError):
            info = os.lstat(file)
            if not stat.S_ISREG(info.st_mode) or not in_place(real_source, name) or os.path.basename(name).lower() in ("git.exe", "git.com"):
                continue
            count, size = count + 1, size + info.st_size
            assert_exportable(count, size)
            to = long_path(os.path.join(place, name))
            os.makedirs(os.path.dirname(to), exist_ok=True)
            shutil.copyfile(file, to)


def _add_guidance(source: str, place: str, commit: str | None) -> None:
    """The rules and learnings steer the review also when they are not among the selected files. They are not tracked there, so no scanner reads them."""
    directory = guidance_dir(source, commit)
    if directory == GUIDANCE_DIR and os.path.lexists(long_path(os.path.join(place, legacy.GUIDANCE_DIR))):
        # The old one can be among the selected files, and does not count in the repository.
        os.makedirs(long_path(os.path.join(place, GUIDANCE_DIR)), exist_ok=True)
    for name in guidance_files(directory).values():
        file = long_path(os.path.join(place, name))
        if os.path.lexists(file):
            continue
        # One that a review would refuse is left out.
        with contextlib.suppress(ValueError, OSError, GitError):
            if text := read_guidance_file(source, name, commit):
                os.makedirs(os.path.dirname(file), exist_ok=True)
                write_atomic(file, text)
