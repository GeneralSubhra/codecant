import hashlib
import json
import os
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from urllib.parse import urlsplit

from . import legacy
from .gitdiff import new_lines, read_text
from .review import SECURITY_ONLY_NOTICE, SEVERITIES, to_json

SUMMARY_MARKER = "<!-- openaunt-summary -->"
FINDING_MARKER = "<!-- openaunt:"

# `fetch(method, url, headers, body)` returns the status and the body of the answer.
Fetch = Callable[[str, str, dict, "bytes | None"], "tuple[int, bytes]"]


def _capital(s: str) -> str:
    return s[0].upper() + s[1:]


def _plural(n: int) -> str:
    return f"{n} finding{'' if n == 1 else 's'}"


def _at_least(finding: dict, severity: str) -> bool:
    return SEVERITIES.index(finding["severity"]) <= SEVERITIES.index(severity)


def _disarm(s: str) -> str:
    """Text the bot did not write must not notify anyone, or forge the hidden markers that later runs look for."""
    return s.replace("@", "@\u200b").replace("<!--", "<\u200b!--")


def _code(s: str) -> str:
    """A file name as inline code. It may contain a backtick, which would end the code early."""
    return "`" + _disarm(s).replace("`", "'") + "`"


def commentable_lines(diff: str) -> set[int]:
    """New-file line numbers of the added and context lines in one file's diff."""
    return {line["line"] for line in new_lines(diff)}


def finding_marker(finding: dict) -> str:
    """Identifies a finding across runs. The title is left out because the model words it differently each time.

    A secret has a fingerprint, so that another finding on its line does not pass for it.
    """
    key = [finding["file"], str(finding["line"]), finding["category"]]
    if finding.get("fingerprint"):
        key.append(finding["fingerprint"])
    return f"{FINDING_MARKER}{hashlib.sha256(chr(10).join(key).encode()).hexdigest()[:16]} -->"


def _is_posted(finding: dict, comments: list[dict]) -> bool:
    marker = finding_marker(finding)
    markers = (marker, marker.replace(FINDING_MARKER, legacy.FINDING_MARKER))
    return any(known in comment["body"] for comment in comments for known in markers)


def split_findings(findings: list[dict], files: list[dict], comment_on: str) -> tuple[list[dict], list[dict]]:
    """The findings to post inline, and the others.

    GitHub rejects a whole review if one comment is on a line outside the diff, so those go to the summary.
    """
    lines = {f["path"]: commentable_lines(f["diff"]) for f in files}
    inline, summary_only = [], []
    for f in findings:
        (inline if _at_least(f, comment_on) and f["line"] in lines.get(f["file"], ()) else summary_only).append(f)
    return inline, summary_only


def risk_level(findings: list[dict]) -> str:
    severities = {f["severity"] for f in findings}
    return "High" if "critical" in severities else "Medium" if "major" in severities else "Low"


def inline_body(f: dict) -> str:
    return f"**{_capital(f['severity'])} · {f['category']}** {_disarm(f['title'])}\n\n{_disarm(f['body'])}\n\n{finding_marker(f)}"


def _place(f: dict) -> str:
    return _code(f"{f['file']}:{f['line']}")


def _full_text(f: dict) -> str:
    return f"**{_capital(f['severity'])} · {f['category']}** {_place(f)} {_disarm(f['title'])}\n\n{_disarm(f['body'])}"


def summary_body(
    *,
    files: list[dict],
    findings: list[dict],
    inline: list[dict],
    skipped: list[dict],
    errors: list[str],
    sha: str,
    comment_on: str,
    security_only: bool = False,
) -> str:
    posted = {finding_marker(f) for f in inline}
    # Findings below the threshold are never inline, but can share a marker with one that is.
    full = [f for f in findings if _at_least(f, comment_on) and finding_marker(f) not in posted]
    collapsed = [f for f in findings if not _at_least(f, comment_on)]
    commit = f"commit `{sha[:7]}`"

    parts = [SUMMARY_MARKER, "## OpenAunt review"]
    if security_only:
        parts.append(SECURITY_ONLY_NOTICE)
    if not files:
        parts.append(f"Nothing was reviewed. · {commit}")
    elif not findings and errors:
        parts.append(f"The review is incomplete. · {commit}")
    else:
        parts.append(f"**Risk: {risk_level(findings)}** · {_plural(len(inline))} posted inline · {commit}")
    if files and not findings and not errors:
        parts.append("No problems found.")
    if errors:
        parts.append("Errors:\n" + "\n".join(f"- {_disarm(e)}" for e in errors))
    if full:
        parts += ["Could not be posted inline:", *map(_full_text, full)]
    if skipped:
        parts.append("Skipped:\n" + "\n".join(f"- {_code(s['path'])} ({s['reason']})" for s in skipped))
    if collapsed:
        items = "\n".join(f"- {_place(f)} {_disarm(f['title'])} ({f['severity']})" for f in collapsed)
        parts.append(f"<details><summary>{_plural(len(collapsed))} not posted inline</summary>\n\n{items}\n\n</details>")
    # ponytail: GitHub refuses comments over 65,536 characters, so a very long summary loses its end.
    # Cut in UTF-16 units, which is what JavaScript counts.
    return "\n\n".join(parts).encode("utf-16-le", "surrogatepass")[: 2 * 65_000].decode("utf-16-le", "surrogatepass")


def read_context(env: Mapping[str, str] = os.environ) -> dict | None:
    """The pull request this workflow run is about, or None when the event is not a pull request."""
    if not env.get("GITHUB_EVENT_PATH"):
        return None
    pull = json.loads(read_text(env["GITHUB_EVENT_PATH"])).get("pull_request")
    if not pull:
        return None
    repo = env.get("GITHUB_REPOSITORY")
    return {
        "repo": repo,
        "pr": pull["number"],
        "sha": pull["head"]["sha"],
        # fetch ignores these around a header value, and http.client refuses them.
        "token": env.get("GITHUB_TOKEN") and env["GITHUB_TOKEN"].strip("\t\n\r "),
        "api_url": env.get("GITHUB_API_URL") or "https://api.github.com",
        # `repo` is null when the fork has been deleted.
        "is_fork": (pull["head"].get("repo") or {}).get("full_name") != repo,
        "is_dependabot": (pull.get("user") or {}).get("login") == "dependabot[bot]",
    }


def _own_comments(comments: list[dict]) -> list[dict]:
    # Anyone can write a comment containing our markers, so only the bot's own comments count.
    # ponytail: this is the login of the default token. With a custom `github-token` the login
    # differs, so nothing is recognised and every run posts again. Look the login up if that matters.
    return [c for c in comments if (c.get("user") or {}).get("login") == "github-actions[bot]"]


def _origin(url: str) -> tuple:
    parts = urlsplit(url)
    return parts.scheme, parts.hostname, parts.port or {"http": 80, "https": 443}.get(parts.scheme)


class _Redirects(urllib.request.HTTPRedirectHandler):
    """Redirects as JavaScript's fetch follows them. urllib would send the token on to any host."""

    # Python 3.10 does not know 308.
    http_error_308 = urllib.request.HTTPRedirectHandler.http_error_302

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        method, data = req.get_method(), req.data
        if method == "POST" and code in (301, 302, 303) or code == 303:
            method, data = "GET", None
        new = urllib.request.Request(newurl, data=data, headers=dict(req.headers), method=method)
        if _origin(newurl) != _origin(req.full_url):
            new.remove_header("Authorization")
        return new


def http_fetch(method: str, url: str, headers: dict, body: bytes | None) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.build_opener(_Redirects).open(request, timeout=300) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as err:
        with err:
            return err.code, b""


def post_review(
    *,
    ctx: dict,
    files: list[dict],
    findings: list[dict],
    skipped: list[dict],
    errors: list[str],
    comment_on: str,
    security_only: bool = False,
    fetch: Fetch = http_fetch,
) -> dict:
    """Post new findings as one review, then create or update the summary comment."""

    def api(method: str, path: str, body: dict | None = None):
        headers = {
            "Authorization": f"Bearer {ctx['token']}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "openaunt",
        }
        if body is not None:
            # What fetch sends for a string. urllib would call it a form.
            headers["Content-Type"] = "text/plain;charset=UTF-8"
        try:
            status, answer = fetch(method, ctx["api_url"] + path, headers, None if body is None else to_json(body).encode())
        except Exception:
            # The original message can quote the Authorization header.
            raise RuntimeError(f"GitHub API request failed on {method} {path}") from None
        if not 200 <= status < 300:
            raise RuntimeError(f"GitHub API {status} on {method} {path}")
        return json.loads(answer)

    # ponytail: both lookups read the first 100 comments only. On a longer pull
    # request findings can repeat and a second summary can appear; add paging then.
    repo, pr = ctx["repo"], ctx["pr"]
    inline, _ = split_findings(findings, files, comment_on)
    fresh = inline
    failure = None
    if inline:
        try:
            existing = _own_comments(api("GET", f"/repos/{repo}/pulls/{pr}/comments?per_page=100"))
            fresh = [f for f in inline if not _is_posted(f, existing)]
            if fresh:
                comments = [{"path": f["file"], "line": f["line"], "side": "RIGHT", "body": inline_body(f)} for f in fresh]
                api("POST", f"/repos/{repo}/pulls/{pr}/reviews", {"commit_id": ctx["sha"], "event": "COMMENT", "comments": comments})
        except Exception as err:
            failure = err

    # If the review was not accepted, the summary carries its findings instead.
    body = summary_body(
        files=files,
        findings=findings,
        inline=[f for f in inline if f not in fresh] if failure else inline,
        skipped=skipped,
        errors=[*errors, str(failure)] if failure else errors,
        sha=ctx["sha"],
        comment_on=comment_on,
        security_only=security_only,
    )
    try:
        comments = _own_comments(api("GET", f"/repos/{repo}/issues/{pr}/comments?per_page=100"))
        summary = next((c for c in comments if c["body"].startswith((SUMMARY_MARKER, legacy.SUMMARY_MARKER))), None)
        if summary:
            api("PATCH", f"/repos/{repo}/issues/comments/{summary['id']}", {"body": body})
        else:
            api("POST", f"/repos/{repo}/issues/{pr}/comments", {"body": body})
    except Exception as err:
        raise failure or err
    if failure:
        raise failure
    return {"posted": len(fresh), "alreadyPosted": len(inline) - len(fresh)}
