"""Local, bounded scans of added lines on the first-parent history of HEAD."""

from time import monotonic

from ..gitdiff import DIFF, GitError, _empty_tree, git, parse_diff
from ..review import by_severity, secret_findings
from ..secretscan import redact_secrets
from .run import MAX_FINDINGS, MAX_SKIPPED, identified

MAX_COMMITS = 100
MAX_HISTORY_BYTES = 32 * 1024 * 1024
HISTORY_SECONDS = 60


def add_history(root: str, report: dict, limit: int) -> None:
    """Merge historical evidence without reclassifying it using today's test fixtures."""
    if not 1 <= limit <= MAX_COMMITS:
        raise ValueError("invalid history depth")
    summary = report["history"] = {"requested": limit, "scanned": 0, "skipped": 0}
    seen = {(f["file"], f["fingerprint"]) for f in report["findings"] if f["kind"] == "secrets"}
    extra, skipped = [], []
    deadline = monotonic() + HISTORY_SECONDS
    remaining = MAX_HISTORY_BYTES
    try:
        commits = git(root, "rev-list", "--first-parent", "--parents", f"--max-count={limit}", "HEAD", "--")
        for row in commits.splitlines():
            commit, *parents = row.split()
            if monotonic() >= deadline:
                raise TimeoutError
            parent = parents[0] if parents else _empty_tree(root)
            raw = git(root, *DIFF, "--no-renames", "--unified=0", "--diff-filter=AMT", parent, commit, "--")
            remaining -= len(raw.encode())
            if remaining < 0:
                raise OverflowError
            patch = parse_diff(raw, max_files=float("inf"))
            summary["skipped"] += len(patch["skipped"])
            for item in patch["skipped"][:MAX_SKIPPED - len(skipped)]:
                skipped.append({**item, "path": redact_secrets(item["path"]), "commit": commit})
            for file in patch["files"]:
                if monotonic() >= deadline:
                    raise TimeoutError
                for finding in secret_findings([file]):
                    identity = finding["file"], finding["fingerprint"]
                    if identity in seen:
                        continue
                    if len(extra) >= MAX_FINDINGS:
                        raise OverflowError
                    seen.add(identity)
                    extra.append({**finding, "file": redact_secrets(finding["file"]), "kind": "secrets", "commit": commit,
                                  "title": f"{finding['title']} in commit {commit[:12]}",
                                  "body": f"Found in Git commit {commit}. Revoke and rotate the credential even if it was removed."})
            summary["scanned"] += 1
    except (GitError, TimeoutError, OverflowError) as err:
        reason = "Git could not read the local history" if isinstance(err, GitError) else "History scan reached its time, size or finding limit"
        report["errorsByKind"]["history"] = [reason]
    if skipped:
        report["skippedByKind"]["history"] = skipped
    report["findings"] = sorted(report["findings"] + identified(extra), key=by_severity)
