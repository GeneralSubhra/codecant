"""Coverage uploads: taking a report in, for the server and the command, and what the pages show about them."""

import re
from typing import Any

from ..coverage import MAX_REPORT_BYTES, parse_report
from ..gitdiff import git
from .github import _is_branch
from .repo import HttpError, commit_of
from .store import Store, iso_date, new_run_id, now_ms, patiently

MAX_BRANCH = 255
# In percentage points, either way.
NOTABLE_CHANGE = 1


def rows(uploads: list[dict]) -> list[dict]:
    """The uploads of a repository, which are given oldest first, newest first and each compared with the one before it."""
    shown = []
    for i, upload in enumerate(uploads):
        # Both have one decimal, but not their difference in binary.
        change = round(upload["percent"] - uploads[i - 1]["percent"], 1) if i else None
        shown.append({**upload, "uncovered": upload["lines"] - upload["covered"], "change": change, "notable": change is not None and abs(change) >= NOTABLE_CHANGE})
    return shown[::-1]


def take_report(store: Store, repo: dict, root: str, data: bytes, commit: Any, branch: Any, source: str) -> tuple[dict, str | None]:
    """Store a report about `commit` of a registered repository. Returns its row, and a warning if there is one."""
    if not isinstance(commit, str) or not re.fullmatch("[0-9a-fA-F]{4,64}", commit):
        raise HttpError(400, "commit must be the id of a commit, in full or its first 4 or more digits")
    full = commit_of(root, commit)
    # A branch or a tag can have a name that looks like an id.
    if not full or not full.startswith(commit.lower()):
        raise HttpError(400, "commit is not in this repository, or its short form is ambiguous")
    if branch is not None and (not isinstance(branch, str) or len(branch) > MAX_BRANCH or not _is_branch(branch)):
        raise HttpError(400, "branch is not a valid branch name")
    if len(data) > MAX_REPORT_BYTES:
        raise HttpError(413, f"the report is over {MAX_REPORT_BYTES // 1024 // 1024} MB")
    tracked = set(git(root, "ls-files", "-z").split("\0"))
    parsed = parse_report(data, root, tracked)
    if "error" in parsed:
        raise HttpError(400, parsed["error"])
    files = parsed["files"]
    upload = {"id": new_run_id(), "at": iso_date(now_ms()), "commit": full, "branch": branch, "source": source, "format": parsed["format"], **parsed["totals"], "files": len(files), "leftOut": parsed["leftOut"]}
    # Held for both, so that a removal in between does not leave the upload behind.
    with store.lock:
        if not any(r["id"] == repo["id"] for r in store.list_repos()):
            raise HttpError(404, "no such repository")
        patiently(lambda: store.add_coverage(repo["id"], upload, files))
        row = next(row for row in rows(store.coverages(repo["id"])) if row["id"] == upload["id"])
    unknown = not any(file["path"] in tracked for file in files)
    return row, "None of the files in this report is tracked in the repository. Is it the report of another project, or are its paths relative to another directory?" if unknown else None


def summary(uploads: list[dict], files: list[dict], target: float, first: str, last: str) -> dict:
    """`files` are those of the newest upload; `first` and `last` the days that the series is about."""
    return {
        "target": target,
        "latest": next(iter(rows(uploads)), None),
        "filesBelowTarget": sum(file["percent"] < target for file in files) if uploads else None,
        "from": first,
        "to": last,
        # No more than MAX_UPLOADS, because no more are kept.
        "series": [{key: upload[key] for key in ("at", "commit", "branch", "percent")} for upload in uploads if first <= upload["at"][:10] <= last],
    }
