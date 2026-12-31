import contextlib
import os
import shutil
import stat
import sys
from collections.abc import Callable
from typing import Any

from ..gitdiff import in_place, long_path, real_path
from .github import Github
from .repo import CHECKED_OUT, FETCHED, HttpError, has_copy, root_of
from .store import iso_date, make_private, now_ms, patiently, write_atomic

# ponytail: 1 GB as GitHub counts it, checked before the download and not during it. Make it a setting if people need larger ones.
MAX_SIZE_KB = 1024 * 1024
ORIGIN = "refs/remotes/origin/"
# After the name of a copy that is to replace it.
FRESH = ".new"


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
    return f"refs/opencant/pull-{number}"


def update_copy(github: Github, root: str, info: dict, base: str | None, number: int | None, on_progress: Callable[[str], None]) -> None:
    """Download the copy, or bring it up to date, and check out the default branch.

    With a `base` branch and the `number` of a pull request, their commits are fetched as well.
    """
    if info["sizeKb"] > MAX_SIZE_KB:
        raise HttpError(413, f"{info['fullName']} is {in_units(info['sizeKb'], MAX_SIZE_KB)} GB on GitHub, and the dashboard downloads at most 1 GB")
    first = not _is_whole(root)
    on_progress(f"{'Downloading' if first else 'Updating'} {info['fullName']}…")
    branches = dict.fromkeys([info["defaultBranch"], base or info["defaultBranch"]])
    refspecs = ["+refs/tags/*:refs/tags/*", *(f"+refs/heads/{name}:{remote_branch(name)}" for name in branches)]
    if number:
        refspecs.append(f"+refs/pull/{number}/head:{pull_ref(number)}")

    def refresh(place: str) -> None:
        # From before the request: what is pushed while it runs may not be in it.
        fetched = iso_date(now_ms())
        github.fetch_into(place, info["fullName"], refspecs)
        check_out(github, place, remote_branch(info["defaultBranch"]))
        patiently(lambda: write_atomic(long_path(os.path.join(place, ".git", FETCHED)), fetched))

    def download(place: str) -> None:
        try:
            _remove(place)
            make_private(place)
            # Not `git clone`: it would store the address and need other options than a refresh.
            github.git(place, ["init", "--quiet", "--template="])
            os.makedirs(os.path.join(place, ".git", "info"), exist_ok=True)
            with open(os.path.join(place, ".git", "info", "sparse-checkout"), "w", encoding="utf-8", newline="\n") as f:
                f.write(CHECKED_OUT)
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
    """Delete the copy. Nothing happens when there is none."""
    root = copy_path(directory, repo)
    _remove(root)
    # Left behind when the server was stopped during a second download.
    _remove(root + FRESH)
