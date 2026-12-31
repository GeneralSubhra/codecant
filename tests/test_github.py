import json
import os
import re
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from opencant.github import (
    SUMMARY_MARKER,
    commentable_lines,
    finding_marker,
    http_fetch,
    inline_body,
    post_review,
    read_context,
    risk_level,
    split_findings,
    summary_body,
)
from opencant.review import secret_findings
from test_gitdiff import temp_dir, write

DIFF = """diff --git a/a.js b/a.js
--- a/a.js
+++ b/a.js
@@ -1,3 +1,4 @@
 one
-two
+TWO
+two and a half
 three
@@ -10,2 +11,2 @@
 ten
-eleven
+ELEVEN
"""


def f(**over):
    return {"file": "a.js", "line": 2, "severity": "major", "category": "bug", "title": "T", "body": "B", **over}


CTX = {"repo": "o/r", "pr": 7, "sha": "abc", "is_fork": False, "api_url": "https://api.github.com", "token": "sekret-token"}
INPUT = {"ctx": CTX, "files": [{"path": "a.js", "diff": DIFF}], "findings": [f()], "skipped": [], "errors": [], "comment_on": "major"}
SUMMARY = {"files": INPUT["files"], "findings": [], "inline": [], "skipped": [], "errors": [], "sha": "a1b2c3d4e5", "comment_on": "major"}
BOT = {"login": "github-actions[bot]"}
COMMENTS = "/repos/o/r/pulls/7/comments?per_page=100"
REVIEWS = "/repos/o/r/pulls/7/reviews"
ISSUE_COMMENTS = "/repos/o/r/issues/7/comments"
# Joined at runtime so that no secret-shaped string sits in this file.
SECRET, OTHER_SECRET = ["gh" + "p_" + c * 36 for c in "ab"]


def fake_fetch(answers={}):
    """Records each call and answers from `answers`, keyed by "METHOD path". Anything not listed gets an empty list."""
    calls = []

    def fetch(method, url, headers, body):
        path = url[len(CTX["api_url"]) :]
        assert headers["Authorization"] == f"Bearer {CTX['token']}"
        assert headers["X-GitHub-Api-Version"] == "2022-11-28"
        assert headers.get("Content-Type") == (body and "text/plain;charset=UTF-8")
        calls.append({"method": method, "path": path, "body": body and json.loads(body)})
        status, answer = answers.get(f"{method} {path}", (200, []))
        return status, json.dumps(answer).encode()

    return fetch, calls


class BodiesTest(unittest.TestCase):
    def test_commentable_lines_covers_added_and_context_lines_of_the_new_file(self):
        self.assertEqual(sorted(commentable_lines(DIFF)), [1, 2, 3, 4, 11, 12])

    def test_split_findings_keeps_only_anchored_findings_at_or_above_the_threshold_inline(self):
        findings = [f(line=2), f(line=4, severity="critical"), f(line=7), f(line=3, severity="minor"), f(file="gone.js")]
        inline, summary_only = split_findings(findings, INPUT["files"], "major")
        self.assertEqual([x["line"] for x in inline], [2, 4])
        self.assertEqual(len(summary_only), 3)

    def test_risk_level_follows_the_worst_severity(self):
        self.assertEqual(risk_level([f(severity="minor"), f(severity="critical")]), "High")
        self.assertEqual(risk_level([f()]), "Medium")
        self.assertEqual(risk_level([f(severity="minor")]), "Low")
        self.assertEqual(risk_level([]), "Low")

    def test_finding_marker_is_stable_across_rewording_and_changes_with_the_line(self):
        self.assertEqual(finding_marker(f(title="x")), finding_marker(f(title="y")))
        self.assertNotEqual(finding_marker(f(line=2)), finding_marker(f(line=3)))
        self.assertRegex(finding_marker(f()), r"\A<!-- opencant:[0-9a-f]{16} -->\Z")

    def test_finding_marker_of_a_finding_without_a_fingerprint_never_changes_so_comments_already_posted_are_recognised(self):
        self.assertEqual(finding_marker(f(file="config.js", line=10, category="security")), "<!-- opencant:c1e1c77765f1bd20 -->")

    def test_comment_text_cannot_mention_anyone(self):
        finding = f(title="ask @alice", body="cc @org/team")
        self.assertNotRegex(inline_body(finding), "@alice|@org/team")
        self.assertTrue(inline_body(finding).endswith(finding_marker(finding)))

    def test_summary_body_starts_with_the_marker_and_lists_what_was_not_posted_inline(self):
        # `inline` holds an equal but distinct object, and the second finding differs from it only in severity and title.
        body = summary_body(**{
            **SUMMARY,
            "inline": [f(title="Big")],
            "findings": [f(title="Big"), f(severity="minor", title="Same line"), f(line=7, severity="minor", title="Small")],
            "skipped": [{"path": "package-lock.json", "reason": "generated"}],
            "errors": ["review failed for b.js: boom"],
        })
        self.assertTrue(body.startswith(SUMMARY_MARKER))
        for part in ["Risk: Medium", "1 finding posted inline", "a1b2c3d", "a.js:7", "Small", "Same line", "package-lock.json", "boom"]:
            self.assertIn(part, body)
        self.assertNotIn("Big", body)

    def test_summary_body_disarms_file_names_titles_bodies_and_errors(self):
        body = summary_body(**{
            **SUMMARY,
            "findings": [f(file="a`@victim`.js", line=99, title="@victim", body="@victim <!-- x"), f(file="b`@victim.js", severity="minor", title="@victim")],
            "skipped": [{"path": "c`@victim`.map", "reason": "generated"}],
            "errors": ["review failed for @victim/x.js: boom"],
        })
        self.assertNotIn("@victim", body)
        self.assertNotIn("<!--", body.replace(SUMMARY_MARKER, ""))
        self.assertIn("- `c'@\u200bvictim'.map` (generated)", body)

    def test_summary_body_does_not_claim_a_clean_result_when_nothing_was_checked(self):
        nothing = summary_body(**{**SUMMARY, "files": [], "skipped": [{"path": "x.map", "reason": "generated"}]})
        self.assertRegex(nothing, r"Nothing was reviewed\.")
        self.assertRegex(nothing, r"x\.map")
        failed = summary_body(**{**SUMMARY, "errors": ["boom"]})
        self.assertRegex(failed, "incomplete")
        for body in [nothing, failed]:
            self.assertNotRegex(body, "Risk|No problems")
        self.assertRegex(summary_body(**SUMMARY), r"Risk: Low[\s\S]*No problems found\.")

    def test_summary_body_shows_an_unattached_finding_in_full_outside_the_collapsed_list(self):
        body = summary_body(**{**SUMMARY, "findings": [f(line=99, severity="critical", title="Lost", body="Why it breaks"), f(severity="minor")]})
        shown, collapsed = body.split("<details>")
        for part in ["a.js:99", "Lost", "Why it breaks"]:
            self.assertIn(part, shown)
        self.assertNotIn("Lost", collapsed)

    def test_summary_body_keeps_errors_and_skipped_files_when_a_long_list_is_cut(self):
        findings = [f(line=i, severity="minor", title="long " * 20) for i in range(900)]
        body = summary_body(**{**SUMMARY, "findings": findings, "skipped": [{"path": "x.map", "reason": "generated"}], "errors": ["boom"]})
        self.assertEqual(len(body), 65_000)
        self.assertIn("x.map", body)
        self.assertIn("boom", body)


class ReadContextTest(unittest.TestCase):
    def test_reads_a_pull_request_event_and_detects_forks(self):
        directory = temp_dir(self, "opencant-event-")

        def read(event):
            write(directory, {"event.json": json.dumps(event)})
            return read_context({"GITHUB_EVENT_PATH": os.path.join(directory, "event.json"), "GITHUB_REPOSITORY": "o/r", "GITHUB_TOKEN": "t"})

        def pull(full_name, **rest):
            return {"pull_request": {"number": 7, "head": {"sha": "abc", "repo": {"full_name": full_name}}, **rest}}

        expected = {"repo": "o/r", "pr": 7, "sha": "abc", "is_fork": False, "is_dependabot": False, "api_url": "https://api.github.com", "token": "t"}
        self.assertEqual(read(pull("o/r")), expected)
        self.assertEqual(read(pull("someone/r")), {**expected, "is_fork": True})
        self.assertEqual(read(pull("o/r", user={"login": "dependabot[bot]"})), {**expected, "is_dependabot": True})
        self.assertIsNone(read({"ref": "refs/heads/main"}))
        event = {"GITHUB_EVENT_PATH": os.path.join(directory, "event.json")}
        write(directory, {"event.json": json.dumps(pull("o/r"))})
        self.assertEqual(read_context({**event, "GITHUB_TOKEN": "\t t\r\n"})["token"], "t")
        self.assertIsNone(read_context(event)["token"])
        self.assertIsNone(read_context({}))


class PostReviewTest(unittest.TestCase):
    def post_secrets(self, line, existing, answers={}):
        """Post the secrets on config.js:10, where the bot already commented `existing`."""
        files = [{"path": "config.js", "diff": f"@@ -9,0 +10 @@\n+{line}\n"}]
        comments = [{"id": i, "user": BOT, "body": body} for i, body in enumerate(existing)]
        fetch, calls = fake_fetch({f"GET {COMMENTS}": (200, comments), **answers})
        try:
            result = post_review(**{**INPUT, "files": files, "findings": secret_findings(files)}, fetch=fetch)
        except RuntimeError as err:
            result = str(err)
        posted = [c["body"] for call in calls if call["path"] == REVIEWS for c in call["body"]["comments"]]
        for secret in [SECRET, OTHER_SECRET]:
            self.assertNotIn(secret, json.dumps(calls))
        return result, posted, calls[-1]["body"]["body"]

    def test_posts_one_review_and_creates_the_summary(self):
        fetch, calls = fake_fetch()
        self.assertEqual(post_review(**INPUT, fetch=fetch), {"posted": 1, "alreadyPosted": 0})
        self.assertEqual(calls, [
            {"method": "GET", "path": COMMENTS, "body": None},
            {"method": "POST", "path": REVIEWS, "body": {"commit_id": "abc", "event": "COMMENT", "comments": [{"path": "a.js", "line": 2, "side": "RIGHT", "body": inline_body(f())}]}},
            {"method": "GET", "path": f"{ISSUE_COMMENTS}?per_page=100", "body": None},
            {"method": "POST", "path": ISSUE_COMMENTS, "body": {"body": summary_body(**{**SUMMARY, "findings": [f()], "inline": [f()], "sha": "abc"})}},
        ])

    def test_does_not_repeat_a_finding_that_is_already_posted(self):
        fetch, calls = fake_fetch({f"GET {COMMENTS}": (200, [{"id": 1, "user": BOT, "body": f"old words\n\n{finding_marker(f())}"}])})
        self.assertEqual(post_review(**INPUT, fetch=fetch), {"posted": 0, "alreadyPosted": 1})
        self.assertNotIn(REVIEWS, [c["path"] for c in calls])

    def test_posts_a_new_secret_on_a_line_that_has_a_model_security_comment(self):
        result, comments, summary = self.post_secrets(SECRET, [inline_body(f(file="config.js", line=10, category="security"))])
        self.assertEqual(result, {"posted": 1, "alreadyPosted": 0})
        self.assertEqual(len(comments), 1)
        self.assertRegex(summary, "1 finding posted inline")

    def test_does_not_repeat_a_secret_but_posts_a_different_one_on_the_same_line(self):
        _, comments, _ = self.post_secrets(SECRET, [])
        result, posted, summary = self.post_secrets(SECRET, comments)
        self.assertEqual((result, posted), ({"posted": 0, "alreadyPosted": 1}, []))
        self.assertRegex(summary, "1 finding posted inline")
        result, posted, summary = self.post_secrets(OTHER_SECRET, comments)
        self.assertEqual((result, len(posted)), ({"posted": 1, "alreadyPosted": 0}, 1))
        self.assertRegex(summary, "1 finding posted inline")

    def test_gives_two_secrets_on_one_line_their_own_comments(self):
        both = f"{SECRET} {OTHER_SECRET}"
        result, comments, summary = self.post_secrets(both, [])
        self.assertEqual(result, {"posted": 2, "alreadyPosted": 0})
        self.assertEqual(len({body.split("\n")[-1] for body in comments}), 2)
        self.assertRegex(summary, "2 findings posted inline")
        # One is already posted and GitHub rejects the other, so the summary carries that one.
        result, _, summary = self.post_secrets(both, [comments[0]], {f"POST {REVIEWS}": (422, [])})
        self.assertRegex(result, "422")
        self.assertRegex(summary, r"1 finding posted inline[\s\S]*Could not be posted inline:")

    def test_edits_the_existing_summary(self):
        comments = [{"id": 98, "user": BOT, "body": "hi"}, {"id": 99, "user": BOT, "body": f"{SUMMARY_MARKER}\nold"}]
        fetch, calls = fake_fetch({f"GET {ISSUE_COMMENTS}?per_page=100": (200, comments)})
        post_review(**INPUT, fetch=fetch)
        self.assertEqual((calls[-1]["method"], calls[-1]["path"]), ("PATCH", "/repos/o/r/issues/comments/99"))
        self.assertNotIn(("POST", ISSUE_COMMENTS), [(c["method"], c["path"]) for c in calls])

    def test_with_no_inline_findings_posts_only_the_summary(self):
        fetch, calls = fake_fetch()
        self.assertEqual(post_review(**{**INPUT, "findings": [f(line=7)]}, fetch=fetch), {"posted": 0, "alreadyPosted": 0})
        self.assertEqual([c["path"] for c in calls if c["method"] != "GET"], [ISSUE_COMMENTS])
        self.assertRegex(calls[-1]["body"]["body"], r"a\.js:7")

    def test_a_github_error_names_the_status_and_endpoint_and_never_the_token(self):
        fetch, _ = fake_fetch({f"POST {REVIEWS}": (422, {"message": CTX["token"]})})
        with self.assertRaises(RuntimeError) as raised:
            post_review(**INPUT, fetch=fetch)
        self.assertEqual(str(raised.exception), f"GitHub API 422 on POST {REVIEWS}")

        # http.client itself quotes a header value it refuses, such as a token with a newline in it.
        def refuse(method, url, headers, body):
            raise ValueError(f"Invalid header value {headers['Authorization']!r}")

        with self.assertRaises(RuntimeError) as raised:
            post_review(**INPUT, fetch=refuse)
        self.assertEqual(str(raised.exception), f"GitHub API request failed on GET {COMMENTS}")

    def test_ignores_markers_written_by_anyone_else(self):
        mallory = {"login": "mallory"}
        fetch, calls = fake_fetch({
            f"GET {COMMENTS}": (200, [{"id": 1, "user": mallory, "body": finding_marker(f())}, {"id": 2, "user": None, "body": finding_marker(f())}]),
            f"GET {ISSUE_COMMENTS}?per_page=100": (200, [{"id": 99, "user": mallory, "body": f"{SUMMARY_MARKER}\nNo problems found."}]),
        })
        self.assertEqual(post_review(**INPUT, fetch=fetch), {"posted": 1, "alreadyPosted": 0})
        self.assertEqual([f"{c['method']} {c['path']}" for c in calls if c["method"] != "GET"], [f"POST {REVIEWS}", f"POST {ISSUE_COMMENTS}"])

    def test_still_posts_the_summary_when_github_rejects_the_review(self):
        fetch, calls = fake_fetch({f"POST {REVIEWS}": (422, [])})
        with self.assertRaisesRegex(RuntimeError, "422"):
            post_review(**{**INPUT, "findings": [f(body="Whole explanation")]}, fetch=fetch)
        self.assertEqual(calls[-1]["path"], ISSUE_COMMENTS)
        body = calls[-1]["body"]["body"]
        for part in ["0 findings posted inline", "Whole explanation", "GitHub API 422"]:
            self.assertIn(part, body)
        self.assertNotIn("<details>", body)

    def test_the_posted_summary_says_when_the_review_was_security_only(self):
        def post(**options):
            fetch, calls = fake_fetch()
            post_review(**{**INPUT, "findings": []}, **options, fetch=fetch)
            return calls[-1]["body"]["body"]

        self.assertRegex(post(security_only=True), re.compile(r"^Security-only review: other problems are not reported\.$", re.M))
        self.assertNotRegex(post(), "Security-only")


class HttpFetchTest(unittest.TestCase):
    def server(self, answer):
        """A local server. `answer(path)` gives the status and a Location; the requests go to the returned list."""
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def handle_any(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                seen.append((self.command, self.path, self.headers.get("Authorization"), body))
                status, location = answer(self.path)
                self.send_response(status)
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"[]")

            do_GET = do_POST = do_PATCH = handle_any

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{server.server_port}", seen

    def test_a_redirect_carries_the_token_only_to_the_same_host(self):
        other, stolen = self.server(lambda path: (200, None))
        url, seen = self.server(lambda path: {"/away": (302, f"{other}/x"), "/moved": (307, "/new"), "/found": (301, "/new"), "/other": (303, "/new")}.get(path, (200, None)))
        headers = {"Authorization": "Bearer t"}
        self.assertEqual(http_fetch("GET", f"{url}/away", headers, None), (200, b"[]"))
        self.assertEqual(stolen, [("GET", "/x", None, b"")])
        http_fetch("POST", f"{url}/moved", headers, b"{}")
        self.assertEqual(seen[-1], ("POST", "/new", "Bearer t", b"{}"))
        http_fetch("POST", f"{url}/found", headers, b"{}")
        self.assertEqual(seen[-1], ("GET", "/new", "Bearer t", b""))
        http_fetch("PATCH", f"{url}/other", headers, b"{}")
        self.assertEqual(seen[-1], ("GET", "/new", "Bearer t", b""))

    def test_a_request_has_a_time_limit(self):
        with mock.patch.object(urllib.request.OpenerDirector, "open") as opened:
            http_fetch("GET", "http://127.0.0.1/", {}, None)
        self.assertEqual(opened.call_args.kwargs, {"timeout": 300})

    def test_an_error_status_is_returned(self):
        url, _ = self.server(lambda path: (403, None))
        self.assertEqual(http_fetch("PATCH", url, {}, b"{}"), (403, b""))


if __name__ == "__main__":
    unittest.main()
