import json
import os
import re
import threading
import time
import unittest
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import anthropic
import httpx2

from openaunt.gitdiff import git
from openaunt.ui import server as ui_server
from test_gitdiff import write
from test_ui_server import CSP, SECRET, UiTestCase, fake_model, finding, stored_run

HOSTILE = finding(
    title="<img src=x onerror=alert(1)> [click](javascript:alert(1)) `code`\n# heading",
    body="first <script>alert(1)</script>\n    indented **bold**\n- item\n![x](http://e.example/)",
    file='a"<b>.js',
)


class RunTest(UiTestCase):
    def test_a_secrets_run_stores_and_returns_no_full_secret(self):
        d = self.dashboard()
        root = self.temp_repo()
        repo = d.add(root)
        write(root, {"a.js": f'one\nkey = "{SECRET}"\n', "gen/b.js": f'key = "{SECRET}"\n'})
        done = d.run(repo, {"kind": "secrets", "exclude": ["gen/**"]})
        self.assertEqual(done["status"], "done")
        self.assertEqual(done["options"], {"mode": "working", "exclude": ["gen/**"]})
        self.assertEqual([(f["file"], f["line"], f["title"]) for f in done["findings"]], [("a.js", 2, "GitHub token")])
        self.assertRegex(done["findings"][0]["fingerprint"], "^github-token:")
        self.assertEqual(done["skipped"], [{"path": "gen/b.js", "reason": "excluded"}])
        self.assertEqual((done["counts"], done["risk"]), ({"critical": 1, "major": 0, "minor": 0}, "High"))

        with open(os.path.join(d.home, "runs", repo["id"], f"{done['id']}.json"), encoding="utf-8") as f:
            stored = f.read()
        self.assertEqual(json.loads(stored), done)
        self.assertNotIn(SECRET[4:], stored)
        self.assertEqual(d.get("/repos")["repos"][0]["lastScanAt"], done["finishedAt"])

        summary = {key: value for key, value in done.items() if key not in ("findings", "skipped", "errors", "progress")}
        self.assertEqual(d.get(f"/runs?repo={repo['id']}&kind=secrets&limit=1")["runs"], [{**summary, "repoName": repo["name"], "errorCount": 0}])
        self.assertEqual(d.get("/runs?kind=review")["runs"], [])
        for query in ["limit=0", "limit=1001", "limit=x", "kind=x"]:
            self.assertEqual(d.api("GET", f"/runs?{query}")[0], 400)
        self.assertEqual(d.api("GET", f"/runs/{repo['id']}/20260101T000000000Z-00000000")[0], 404)

    def test_a_review_run_goes_through_the_model_stages_and_blocks_other_jobs_while_active(self):
        gate = threading.Event()
        self.addCleanup(gate.set)
        d = self.dashboard(make_stage=fake_model([finding(), finding(category="security", title="hole")], gate))
        root = self.temp_repo()
        repo = d.add(root)
        write(root, {"a.js": "two\n"})
        status, answer = d.api("POST", f"/repos/{repo['id']}/runs", {"kind": "review", "securityOnly": True, "effort": "low"})
        self.assertEqual(status, 202)
        target = f"/runs/{repo['id']}/{answer['runId']}"
        while not (active := d.get(target)["run"])["progress"]:
            time.sleep(0.01)
        self.assertEqual((active["status"], active["finishedAt"], active["findings"]), ("running", None, []))
        job = d.get("/state")["job"]
        self.assertEqual({**job, "startedAt": None}, {"type": "run", "startedAt": None, "repoId": repo["id"], "runId": answer["runId"], "done": 0, "total": 1})
        self.assertEqual(d.api("POST", f"/repos/{repo['id']}/runs", {"kind": "secrets"})[0], 409)
        self.assertEqual(d.api("POST", "/scan")[0], 409)
        self.assertEqual(d.api("DELETE", f"/repos/{repo['id']}")[0], 409)
        gate.set()
        d.idle()
        run = d.get(target)["run"]
        self.assertEqual(run["status"], "done")
        self.assertEqual(run["options"], {"mode": "working", "exclude": [], "securityOnly": True, "model": "claude-sonnet-5-6", "effort": "low"})
        self.assertEqual([f["title"] for f in run["findings"]], ["hole"])
        self.assertTrue(any(line.startswith("Reviewing a.js") for line in run["progress"]))

    def test_a_second_start_waits_for_the_first_and_is_refused(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        gate, reached = threading.Event(), threading.Event()
        self.addCleanup(gate.set)
        created = []
        original = d.server.dashboard._create_run

        def create(*args):
            created.append(args)
            reached.set()
            gate.wait(20)
            return original(*args)

        with mock.patch.object(d.server.dashboard, "_create_run", create), ThreadPoolExecutor(3) as executor:
            first = executor.submit(d.api, "POST", f"/repos/{repo['id']}/runs", {"kind": "secrets"})
            self.assertTrue(reached.wait(10))
            others = [executor.submit(d.api, "POST", *request) for request in [(f"/repos/{repo['id']}/runs", {"kind": "secrets"}), ("/scan",)]]
            time.sleep(0.3)
            # Nothing that only reads waits.
            self.assertIsNone(d.get("/state")["job"])
            self.assertFalse(any(other.done() for other in others))
            with mock.patch("openaunt.ui.server.secret_findings", side_effect=lambda files: time.sleep(0.5) or []):
                gate.set()
                self.assertEqual((first.result()[0], [other.result()[0] for other in others]), (202, [409, 409]))
                d.idle()
        self.assertEqual(len(created), 1)

    def test_a_removal_and_a_start_in_the_same_repository_exclude_each_other(self):
        d = self.dashboard()
        dashboard = d.server.dashboard
        run = {"kind": "secrets"}
        repo = d.add(self.temp_repo())
        # Removed after the start has read it, but before it takes the lock.
        options = mock.Mock(side_effect=lambda *args: (d.api("DELETE", f"/repos/{repo['id']}"), {"mode": "working", "exclude": []})[1])
        with mock.patch("openaunt.ui.server._run_options", options):
            self.assertEqual(d.api("POST", f"/repos/{repo['id']}/runs", run)[0], 404)
        self.assertEqual((d.get("/repos")["repos"], d.get("/state")["job"]), ([], None))
        self.assertFalse(os.path.exists(os.path.join(d.home, "runs")))

        # A removal while the run is being created waits, and is then refused.
        repo = d.add(self.temp_repo())
        gate, reached = threading.Event(), threading.Event()
        self.addCleanup(gate.set)
        original = dashboard._create_run

        def create(*args):
            reached.set()
            gate.wait(20)
            return original(*args)

        with mock.patch.object(dashboard, "_create_run", create), mock.patch("openaunt.ui.server.secret_findings", side_effect=lambda files: time.sleep(0.5) or []), ThreadPoolExecutor(2) as executor:
            start = executor.submit(d.api, "POST", f"/repos/{repo['id']}/runs", run)
            self.assertTrue(reached.wait(10))
            removal = executor.submit(d.api, "DELETE", f"/repos/{repo['id']}")
            time.sleep(0.3)
            self.assertFalse(removal.done())
            gate.set()
            self.assertEqual((start.result()[0], removal.result()[0]), (202, 409))
            d.idle()

    def test_a_repository_removed_during_a_scan_of_all_is_left_out(self):
        d = self.dashboard()
        first, second = [d.add(self.temp_repo()) for _ in range(2)]
        gate, reached = threading.Event(), threading.Event()
        self.addCleanup(gate.set)
        with mock.patch("openaunt.ui.server.secret_findings", side_effect=lambda files: reached.set() or gate.wait(20) and []):
            self.assertEqual(d.api("POST", "/scan")[0], 202)
            self.assertTrue(reached.wait(10))
            self.assertEqual(d.api("DELETE", f"/repos/{first['id']}")[0], 409)
            self.assertEqual(d.api("DELETE", f"/repos/{second['id']}")[0], 200)
            gate.set()
            d.idle()
        self.assertEqual([(r["repoId"], r["status"]) for r in d.get("/runs")["runs"]], [(first["id"], "done")])
        self.assertEqual(os.listdir(os.path.join(d.home, "runs")), [first["id"]])

    def test_a_run_is_shown_as_finished_only_once_it_is_saved(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        gate, reached = threading.Event(), threading.Event()
        self.addCleanup(gate.set)
        save = d.store.save_run

        def slow(run):
            if run["status"] != "running":
                reached.set()
                gate.wait(20)
            save(run)

        with mock.patch.object(d.store, "save_run", slow):
            id = d.api("POST", f"/repos/{repo['id']}/runs", {"kind": "secrets"})[1]["runId"]
            self.assertTrue(reached.wait(10))
            target = f"/runs/{repo['id']}/{id}"
            self.assertEqual((d.get(target)["run"]["status"], d.get("/state")["job"]["runId"]), ("running", id))
            gate.set()
            d.idle()
        self.assertEqual(d.get(target)["run"]["status"], "done")

    def test_the_state_does_not_wait_for_work_on_the_disk_or_in_git(self):
        d = self.dashboard()
        repos = [d.add(self.temp_repo()) for _ in range(2)]
        dashboard = d.server.dashboard
        # While the repositories of a scan are looked up, a run is created or does its work, and while a repository is removed.
        for owner, name, method, target in [(ui_server, "is_missing", "POST", "/scan"), (dashboard, "_create_run", "POST", "/scan"), (ui_server, "collect_changes", "POST", "/scan"), (dashboard, "_find_repo", "DELETE", f"/repos/{repos[1]['id']}")]:
            original, entered, gate = getattr(owner, name), threading.Event(), threading.Event()

            def slow(*args, **options):
                entered.set()
                gate.wait(20)
                return original(*args, **options)

            with mock.patch.object(owner, name, slow), ThreadPoolExecutor(1) as executor:
                request = executor.submit(d.api, method, target)
                self.assertTrue(entered.wait(10))
                started = time.monotonic()
                d.get("/state")
                d.get("/runs")
                self.assertLess(time.monotonic() - started, 5, name)
                gate.set()
                self.assertLess(request.result()[0], 300, name)
                d.idle()

    def test_of_two_runs_started_together_one_is_refused(self):
        gate = threading.Event()
        self.addCleanup(gate.set)
        d = self.dashboard(make_stage=fake_model([], gate))
        root = self.temp_repo()
        repo = d.add(root)
        write(root, {"a.js": "two\n"})
        with ThreadPoolExecutor(8) as executor:
            for requests, statuses in [(2, {202: 1, 409: 1}), (8, {202: 1, 409: 7})]:
                gate.clear()
                start = threading.Barrier(requests)

                def post(i):
                    start.wait(10)
                    return d.api("POST", "/scan" if i % 4 == 3 else f"/repos/{repo['id']}/runs", {} if i % 4 == 3 else {"kind": "review"})[0]

                before = len(d.get("/runs")["runs"])
                # A scan that wins ends by itself, and another job could then start: hold it back.
                with mock.patch("openaunt.ui.server.secret_findings", side_effect=lambda files: gate.wait(20) and []):
                    self.assertEqual(Counter(executor.map(post, range(requests))), statuses)
                    self.assertEqual(len(d.get("/runs")["runs"]), before + 1)
                    gate.set()
                    d.idle()

    def test_a_review_that_could_not_reach_the_model_fails_and_keeps_the_current_findings(self):
        error = None
        model = fake_model([finding()])

        def make_stage(**options):
            def stage(prompt, schema):
                if error:
                    raise error
                return model()(prompt, schema)

            return stage

        d = self.dashboard(make_stage=make_stage)
        root = self.temp_repo()
        repo = d.add(root)
        write(root, {"a.js": f'key = "{SECRET}"\n'})
        self.assertEqual(d.run(repo, {"kind": "review"})["status"], "done")
        before = d.get("/findings")["findings"]
        self.assertEqual(len(before), 2)
        rejected = httpx2.Response(401, request=httpx2.Request("POST", "http://127.0.0.1"))
        for error in [RuntimeError("offline"), anthropic.AuthenticationError("bad key", response=rejected, body={})]:
            failed = d.run(repo, {"kind": "review"})
            self.assertEqual((failed["status"], len(failed["errors"]), len(failed["findings"])), ("failed", 1, 1))
            self.assertEqual(d.get("/findings")["findings"], before)

    def test_run_options_are_checked_and_none_can_reach_git_as_an_option(self):
        d = self.dashboard()
        root = self.temp_repo()
        git(root, "branch", "side")
        repo = d.add(root)
        for bad in [
            {},
            {"kind": "other"},
            {"kind": "secrets", "mode": "all"},
            {"kind": "secrets", "mode": None},
            {"kind": "secrets", "mode": "base"},
            {"kind": "secrets", "mode": "base", "base": ""},
            {"kind": "secrets", "mode": "base", "base": "none"},
            {"kind": "secrets", "mode": "base", "base": "--all"},
            {"kind": "secrets", "mode": "base", "base": "^side"},
            {"kind": "secrets", "mode": "base", "base": "\ud800"},
            {"kind": "secrets", "mode": "staged", "base": "side"},
            {"kind": "secrets", "base": None},
            {"kind": "secrets", "exclude": "gen"},
            {"kind": "secrets", "exclude": [" "]},
            {"kind": "secrets", "exclude": ["a\0b"]},
            {"kind": "secrets", "model": "x"},
            {"kind": "review", "effort": "huge"},
            {"kind": "review", "model": ""},
            {"kind": "review", "securityOnly": "yes"},
            {"kind": "review", "securityOnly": 1},
            {"kind": "review", "github": True},
        ]:
            self.assertEqual(d.api("POST", f"/repos/{repo['id']}/runs", bad)[0], 400, bad)
        self.assertEqual(d.api("POST", "/repos/0123456789abcdef/runs", {"kind": "secrets"})[0], 404)
        self.assertEqual(d.run(repo, {"kind": "secrets", "mode": "base", "base": "side"})["status"], "done")

    def test_exclude_patterns_that_cannot_match_anything_in_the_repository_are_refused(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        for pattern in ["/etc/**", "C:/x", "c:\\x", "\\\\host\\x", "../x", "a/../../x", "a\\..\\x", "..", ""]:
            status, answer = d.api("POST", f"/repos/{repo['id']}/runs", {"kind": "secrets", "exclude": ["ok/**", pattern]})
            self.assertEqual(status, 400, pattern)
            self.assertIn("exclude", answer["error"])
        self.assertEqual(d.run(repo, {"kind": "secrets", "exclude": ["..a/**", "b..c", "**/*.js"]})["status"], "done")

    def test_the_options_of_a_review_reach_the_change_collection_and_the_model(self):
        seen = []

        def make_stage(**options):
            def stage(prompt, schema):
                seen.append((prompt, options["model"], options["effort"]))
                return fake_model()()(prompt, schema)

            return stage

        d = self.dashboard(make_stage=make_stage)
        root = self.temp_repo({"a.js": "one\n", "b.js": "one\n"})
        git(root, "branch", "start")
        write(root, {"committed.js": "x\n"})
        git(root, "add", ".")
        git(root, "commit", "-m", "more")
        write(root, {"a.js": "staged\n"})
        git(root, "add", ".")
        write(root, {"b.js": "unstaged\n"})
        repo = d.add(root)
        for options, names in [
            ({}, ["a.js", "b.js"]),
            ({"mode": "staged", "model": "other-model", "effort": "max"}, ["a.js"]),
            ({"mode": "base", "base": "start"}, ["a.js", "b.js", "committed.js"]),
        ]:
            seen.clear()
            d.run(repo, {"kind": "review", **options})
            [(prompt, model, effort)] = seen
            self.assertEqual(sorted(re.findall(r"(?m)^diff --git a/(\S+)", prompt)), names)
            self.assertEqual((model, effort), (options.get("model", "claude-sonnet-5-6"), options.get("effort", "medium")))

    def test_scan_all_runs_the_secrets_scan_in_every_repository_that_is_not_missing(self):
        d = self.dashboard()
        roots = [self.temp_repo() for _ in range(3)]
        for root in roots:
            d.add(root)
        write(roots[0], {"a.js": SECRET})
        os.rename(roots[2], f"{roots[2]}-gone")
        self.addCleanup(os.rename, f"{roots[2]}-gone", roots[2])
        self.assertEqual(d.api("POST", "/scan"), (202, {"total": 2}))
        d.idle()
        self.assertEqual([(r["kind"], r["status"], r["counts"]["critical"]) for r in d.get("/runs")["runs"]], [("secrets", "done", 0), ("secrets", "done", 1)])

    def test_a_run_whose_result_cannot_be_saved_at_first_is_saved_later_or_kept_in_memory(self):
        d = self.dashboard(make_stage=fake_model([finding()]))
        root = self.temp_repo()
        repo = d.add(root)
        write(root, {"a.js": "two\n"})
        replace = os.replace
        failures = 0

        def failing(source, target):
            nonlocal failures
            # The first save, when the run starts, works.
            if os.path.dirname(target).endswith(repo["id"]) and failures > 0:
                with open(source, encoding="utf-8") as f:
                    if '"running"' not in f.read():
                        failures -= 1
                        raise PermissionError(1, "Operation not permitted", source, None, target)
            replace(source, target)

        def stored(id):
            with open(os.path.join(d.home, "runs", repo["id"], f"{id}.json"), encoding="utf-8") as f:
                return json.load(f)

        with mock.patch("openaunt.ui.store.SAVE_DELAY", 0.01), mock.patch("os.replace", failing):
            failures = 2
            saved = d.run(repo, {"kind": "review"})
            self.assertEqual((saved["status"], len(saved["findings"]), saved["errors"]), ("done", 1, []))
            self.assertEqual(stored(saved["id"]), saved)

            failures = 1000
            kept = d.run(repo, {"kind": "review"})
        self.assertEqual(stored(kept["id"])["status"], "running")
        self.assertEqual((kept["status"], len(kept["findings"]), len(kept["errors"])), ("done", 1, 1))
        self.assertRegex(kept["errors"][0], "could not be saved.*EPERM")
        self.assertNotIn(d.home, kept["errors"][0])
        self.assertEqual([(r["id"], r["status"]) for r in d.get("/runs")["runs"]], [(kept["id"], "done"), (saved["id"], "done")])
        self.assertEqual(len(d.get("/findings")["findings"]), 1)
        self.assertEqual([name for name in os.listdir(os.path.join(d.home, "runs", repo["id"])) if name.endswith(".tmp")], [])


class FindingsTest(UiTestCase):
    def test_current_findings_are_the_newest_review_plus_a_newer_secrets_run_without_duplicates(self):
        d = self.dashboard()
        repo, other = d.add(self.temp_repo()), d.add(self.temp_repo())
        count = 0

        def save(**over):
            nonlocal count
            d.store.save_run(stored_run(repo, **{"id": f"20260101T00000000{count}Z-00000000", **over}))
            count += 1

        def secret(**over):
            return finding(**{"severity": "critical", "category": "security", "title": "GitHub token", "fingerprint": "github-token:1", **over})

        def current(query=""):
            return [f"{f['file']}:{f['line']} {f['title']}" for f in d.get(f"/findings{query}")["findings"]]

        save(findings=[secret(file="old.js")])
        self.assertEqual(current(), ["old.js:1 GitHub token"])
        save(kind="review", findings=[secret(line=3), finding()])
        self.assertEqual(current(), ["a.js:3 GitHub token", "a.js:1 model bug"])
        # The secret moved to line 5, is also in b.js, and a new one is on line 9.
        save(findings=[secret(line=5), secret(line=9, fingerprint="github-token:2"), secret(file="b.js")])
        save(status="failed")
        save(kind="review", status="failed")
        self.assertEqual(current(), ["a.js:5 GitHub token", "a.js:9 GitHub token", "b.js:1 GitHub token", "a.js:1 model bug"])

        d.store.save_run(stored_run(other, findings=[finding(severity="minor", title="small")]))
        self.assertEqual(current("?secrets=false"), ["a.js:1 model bug", "a.js:1 small"])
        self.assertEqual(len(current("?secrets=true")), 3)
        self.assertEqual(current(f"?repo={other['id']}"), ["a.js:1 small"])
        self.assertEqual(current("?severity=major&category=bug"), ["a.js:1 model bug"])
        for bad in ["severity=x", "category=x", "secrets=1"]:
            self.assertEqual(d.api("GET", f"/findings?{bad}")[0], 400)
        self.assertEqual(d.api("GET", "/findings?repo=none")[0], 404)

        overview = d.get("/overview")
        recent = overview.pop("recentRuns")
        self.assertEqual(
            overview,
            {
                "repositories": 2,
                "findings": {"critical": 3, "major": 1, "minor": 1},
                "secrets": 3,
                "topRepositories": [{"id": repo["id"], "name": repo["name"], "findings": 4}, {"id": other["id"], "name": other["name"], "findings": 1}],
            },
        )
        self.assertEqual(len(recent), 6)
        self.assertEqual(recent[0]["repoId"], other["id"])

    def test_at_most_1000_findings_are_listed_the_most_severe_first(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        d.store.save_run(stored_run(repo, kind="review", findings=[finding(line=i, title=f"t{i}", severity="critical" if i == 1100 else "minor") for i in range(1, 1101)]))
        given = d.get("/findings")
        self.assertEqual((given["total"], len(given["findings"]), given["findings"][0]["line"]), (1100, 1000, 1100))
        self.assertEqual(d.get("/overview")["findings"], {"critical": 1, "major": 0, "minor": 1099})

    def test_the_same_file_line_and_title_is_listed_once(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        d.store.save_run(stored_run(repo, id="20260101T000000000Z-00000000", kind="review", findings=[finding(title="GitHub token")]))
        d.store.save_run(stored_run(repo, id="20260101T000000001Z-00000000", findings=[finding(title="GitHub token", fingerprint="github-token:1")]))
        self.assertEqual(len(d.get("/findings")["findings"]), 1)

    def test_the_cap_keeps_the_newest_completed_run_of_each_kind(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())

        def id(i, hour=0):
            return f"20260101T{hour:02}00000{i:02}Z-00000000"

        def ids():
            return [run["id"] for run in d.store.runs(repo["id"])]

        d.store.save_run(stored_run(repo, id=id(0), kind="review", findings=[finding(title="old")]))
        d.store.save_run(stored_run(repo, id=id(1), kind="review", findings=[finding()]))
        for i in range(2, 57):
            d.store.save_run(stored_run(repo, id=id(i)))
        self.assertEqual(ids(), [*(id(56 - i) for i in range(50)), id(1)])
        self.assertEqual([f["title"] for f in d.get("/findings")["findings"]], ["model bug"])
        # Failed runs do not push the newest completed secrets run out.
        for i in range(57, 99):
            d.store.save_run(stored_run(repo, id=id(i), status="failed"))
        for i in range(10, 30):
            d.store.save_run(stored_run(repo, id=id(i, hour=1), status="failed"))
        self.assertEqual(ids()[50:], [id(56), id(1)])

    def test_the_report_endpoint_sends_a_download(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        d.store.save_run(stored_run(repo, findings=[HOSTILE, finding(title="half \ud83d")]))

        def get(query):
            return d.raw("GET", f"/api/report{query}", {"X-OpenAunt-Token": d.token})

        html = get(f"?repo={repo['id']}&format=html")
        self.assertEqual((html.status, html.headers["Content-Type"]), (200, "text/html; charset=utf-8"))
        self.assertRegex(html.headers["Content-Disposition"], r'\Aattachment; filename="openaunt-report-[A-Za-z0-9_.-]+\.html"\Z')
        self.assertEqual(html.headers["Content-Security-Policy"], CSP)
        self.assert_safe(html)
        self.assertNotIn("<img", html.text)
        markdown = get("?repo=all&format=md")
        self.assertRegex(markdown.headers["Content-Disposition"], r'\Aattachment; .*\.md"\Z')
        self.assertTrue(markdown.text.startswith("# OpenAunt report"))
        self.assertEqual(get("?format=pdf").status, 400)
        self.assertEqual(get("?repo=none").status, 404)
        self.assertEqual(d.raw("GET", "/api/report").status, 401)

    def test_the_report_file_name_is_safe_whatever_the_repository_is_called(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        d.store.update_repo(repo["id"], {"name": 'a"; x="b/../c\\d\r\nX-Evil: 1é\U0001f600'})
        response = d.raw("GET", f"/api/report?repo={repo['id']}", {"X-OpenAunt-Token": d.token})
        self.assertEqual(response.status, 200)
        self.assertRegex(response.headers["Content-Disposition"], r'\Aattachment; filename="openaunt-report-a___x__b_.._c_d__X-Evil__1___-[0-9-]{10}\.html"\Z')
        self.assertIsNone(response.headers["X-Evil"])


class SettingsTest(UiTestCase):
    FIRST = {"securityOnly": False, "exclude": [], "model": "", "effort": "", "scanAiReview": True, "scanOsvLookup": True, "scanLocalAdvisories": False, "scanResolveUnpinned": False, "coverageTarget": 80}

    def test_review_settings_have_defaults_are_checked_like_run_options_and_are_replaced_as_a_whole(self):
        d = self.dashboard()
        root = self.temp_repo()
        repo = d.add(root)
        url = f"/repos/{repo['id']}/config"
        self.assertEqual(d.get(url), self.FIRST)
        full = {"securityOnly": True, "exclude": ["gen/**"], "model": "other-model", "effort": "low", "scanAiReview": False, "scanOsvLookup": False, "scanLocalAdvisories": True, "scanResolveUnpinned": True, "coverageTarget": 62.5}
        self.assertEqual(d.api("PUT", url, full), (200, full))
        self.assertEqual(d.get(url), full)
        # Kept with the registry, not sent with the list, and not in the repository.
        with open(os.path.join(d.home, "repos.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)[0]["config"], full)
        self.assertEqual(d.get("/repos")["repos"], [repo])
        self.assertEqual(git(root, "status", "--porcelain"), "")

        for bad in [
            {"securityOnly": "yes"}, {"securityOnly": None}, {"securityOnly": ""}, {"exclude": "gen"}, {"exclude": [" "]}, {"exclude": ["../x"]}, {"exclude": ["C:/x"]}, {"exclude": ["a\0b"]},
            {"model": " "}, {"model": "a\nb"}, {"model": None}, {"model": 0}, {"effort": "huge"}, {"effort": None}, {"effort": False}, {**full, "kind": "review"}, {"other": 1},
            {"scanAiReview": "no"}, {"scanAiReview": None}, {"scanOsvLookup": 0}, {"scanLocalAdvisories": 1}, {"scanOsvLookup": ""},
            {"coverageTarget": -1}, {"coverageTarget": 100.1}, {"coverageTarget": 79.95}, {"coverageTarget": "80"}, {"coverageTarget": True}, {"coverageTarget": None}, {"gates": []},
        ]:
            self.assertEqual(d.api("PUT", url, bad)[0], 400, bad)
        self.assertEqual(d.get(url), full)

        self.assertEqual(d.api("PUT", url, {"effort": "max"}), (200, {**self.FIRST, "effort": "max"}))
        self.assertEqual(d.api("POST", "/repos/sync")[1]["failed"], [])
        self.assertEqual(d.get(url)["effort"], "max")
        d.api("DELETE", f"/repos/{repo['id']}")
        self.assertEqual(d.api("GET", url)[0], 404)
        d.add(root)
        self.assertEqual(d.get(url), self.FIRST)

    def test_a_review_takes_from_the_settings_what_the_request_leaves_out_and_a_secrets_scan_the_exclusions(self):
        d = self.dashboard(make_stage=fake_model())
        root = self.temp_repo()
        repo = d.add(root)
        write(root, {"a.js": "two\n", "gen/b.js": "x\n"})
        config = {"securityOnly": True, "exclude": ["gen/**"], "model": "other-model", "effort": "low"}
        d.api("PUT", f"/repos/{repo['id']}/config", config)
        stored = d.run(repo, {"kind": "review"})
        self.assertEqual((stored["status"], stored["options"], stored["skipped"]), ("done", {"mode": "working", **config}, [{"path": "gen/b.js", "reason": "excluded"}]))
        own = {"securityOnly": False, "exclude": [], "model": "mine", "effort": "high"}

        def options(body):
            return d.run(repo, body)["options"]

        self.assertEqual(options({"kind": "review", **own}), {"mode": "working", **own})
        self.assertEqual(options({"kind": "review", "effort": "max"}), {"mode": "working", **config, "effort": "max"})
        self.assertEqual(options({"kind": "secrets"}), {"mode": "working", "exclude": ["gen/**"]})
        self.assertEqual(options({"kind": "secrets", "exclude": []}), {"mode": "working", "exclude": []})
        self.assertEqual(d.api("POST", "/scan")[0], 202)
        d.idle()
        self.assertEqual(d.get("/runs?limit=1")["runs"][0]["options"], {"mode": "working", "exclude": ["gen/**"]})
        d.api("PUT", f"/repos/{repo['id']}/config", {})
        self.assertEqual(options({"kind": "review"}), {"mode": "working", "securityOnly": False, "exclude": [], "model": "claude-sonnet-5-6", "effort": "medium"})

    def test_the_board_timeline_and_settings_endpoints_need_the_token(self):
        d = self.dashboard()
        repo = "/repos/0123456789abcdef"
        for method, target, status in [("GET", "/pulls", 200), ("GET", f"{repo}/pulls/1/timeline", 404), ("GET", f"{repo}/config", 404), ("PUT", f"{repo}/config", 404)]:
            self.assertEqual(d.api(method, target, headers={})[0], 401, target)
            self.assertEqual(d.api(method, target)[0], status, target)


class FullScanTest(UiTestCase):
    def test_a_full_scan_sends_every_file_of_the_last_commit_and_records_what_it_looked_at(self):
        seen = []

        def make_stage(**options):
            """Records the files and options it is given, and reports a security and a quality finding in old.js."""

            def stage(prompt, schema):
                if "verdicts" in schema["properties"]:
                    return {"verdicts": [{"index": i, "keep": True, "reason": ""} for i in range(2)]}
                seen.append((sorted(re.findall(r"(?m)^diff --git a/(\S+)", prompt)), prompt, options["model"]))
                return {"findings": [finding(file="old.js", category="security", severity="minor", title="hole"), finding(file="old.js", category="quality")]}

            return stage

        d = self.dashboard(make_stage=make_stage)
        root = self.temp_repo({"old.js": "one\ntwo\n", "src/b.js": "three\n", "gen/c.js": "four\n", "package-lock.json": "{}\n"})
        for _ in range(3):
            git(root, "commit", "--allow-empty", "-m", "later")
        repo = d.add(root)
        write(root, {"old.js": "uncommitted\n", "new.js": "x\n"})
        url = f"/repos/{repo['id']}"
        commit, branch = git(root, "rev-parse", "HEAD").strip(), git(root, "branch", "--show-current").strip()
        self.assertEqual(d.get(f"{url}/scans"), {"scans": [], "latest": None, "trackedBranch": branch, "branches": []})
        limits = {"files": 200, "bytes": 1536 * 1024}
        totals = {"files": 3, "bytes": 19, "lines": 4, "skipped": {"generated": 1}}
        settings = {"aiReview": True, "osvLookup": True, "localAdvisories": False, "resolveUnpinned": False, "osvPackages": 0, "indexLookups": {"unpinned": 0, "pinned": 0, "overLimit": 0, "osvMore": 0}}
        self.assertEqual(d.get(f"{url}/full-preview"), {"downloaded": True, "branch": branch, "commit": commit, "totals": totals, "limits": limits, **settings})
        self.assertEqual(d.get("/state")["scanLimits"], limits)
        self.assertEqual(seen, [])

        full = {"kind": "review", "mode": "full"}
        first = d.run(repo, full)
        self.assertEqual((first["status"], first["errors"], first["commit"], first["branch"], first["totals"]), ("done", [], commit, branch, totals))
        on = {"scanAiReview": True, "scanOsvLookup": True, "scanLocalAdvisories": False, "scanResolveUnpinned": False}
        self.assertEqual(first["options"], {"mode": "full", "exclude": [], "securityOnly": False, "model": "claude-sonnet-5-6", "effort": "medium", **on})
        self.assertEqual(first["progress"][0], "Full review: 3 file(s), 0.0 KB, to send to Claude (Anthropic) at api.anthropic.com, model claude-sonnet-5-6; 1 file(s) skipped")
        self.assertEqual(first["skipped"], [{"path": "package-lock.json", "reason": "generated"}])
        [(files, prompt, _)] = seen
        self.assertEqual(files, ["gen/c.js", "old.js", "src/b.js"])
        self.assertRegex(prompt, r"(?m)^\+two$")
        self.assertNotIn("uncommitted", prompt)
        self.assertEqual([f["title"] for f in d.get(f"/findings?repo={repo['id']}")["findings"]], ["model bug", "hole"])

        d.api("PUT", f"{url}/config", {"securityOnly": True, "exclude": ["gen/**"], "model": "other-model", "effort": "low"})
        self.assertEqual(d.get(f"{url}/full-preview")["totals"], {"files": 2, "bytes": 14, "lines": 3, "skipped": {"generated": 1, "excluded": 1}})
        second = d.run(repo, full)
        self.assertEqual(second["options"], {"mode": "full", "exclude": ["gen/**"], "securityOnly": True, "model": "other-model", "effort": "low", **on})
        self.assertEqual((second["totals"]["files"], [f["title"] for f in second["findings"]], seen[1][2]), (2, ["hole"], "other-model"))
        third = d.run(repo, {**full, "exclude": [], "securityOnly": False})
        self.assertEqual((third["options"]["model"], third["totals"]["files"], len(third["findings"])), ("other-model", 3, 2))

        # Other runs are not full scans.
        d.run(repo, {"kind": "secrets"})
        d.run(repo, {"kind": "review"})
        given = d.get(f"{url}/scans")
        self.assertEqual([scan["runId"] for scan in given["scans"]], [third["id"], second["id"], first["id"]])
        self.assertEqual(given["latest"], given["scans"][0])
        self.assertEqual(given["scans"][1], {
            "runId": second["id"], "startedAt": second["startedAt"], "finishedAt": second["finishedAt"], "status": "done", "branch": branch, "commit": commit, "files": 3, "lines": 3, "reviewed": {"files": 2, "lines": 3, "skipped": 2}, "skippedCount": 2,
            "model": "other-model", "provider": second["provider"],
            "exclude": ["gen/**"], "counts": {"critical": 0, "major": 0, "minor": 1}, "securityCount": 1,
            "tally": {"packages": dict.fromkeys(["malicious", "critical", "high", "medium", "low", "none"], 0), "others": {"critical": 0, "major": 0, "minor": 1}}, "qualityCount": 0, "aiSecurity": 1, "aiQuality": 0, "risk": second["risk"], "errorCount": 0, "gateStatus": "passed", "workingTree": True,
            # The model's one minor finding.
            "security": {"score": 98, "grade": "B", "items": [{"reason": "Grade B, because only a few Medium or Low findings are open", "points": 1}, {"reason": "1 open Low finding", "points": 1}, {"reason": "not checked: the files that `exclude` names: gen/**", "points": 0}, {"reason": "not checked: 1 generated or minified file: package-lock.json", "points": 0}, {"reason": "not checked: package-lock.json: lockfile version 1 records no licences", "points": 0}], "missing": []},
        })
        self.assertEqual((given["latest"]["securityCount"], given["latest"]["qualityCount"]), (1, 1))
        for bad in [{"kind": "secrets", "mode": "full"}, {**full, "base": "x"}, {"kind": "review", "target": "full"}]:
            self.assertEqual(d.api("POST", f"{url}/runs", bad)[0], 400)

    def test_the_list_of_full_scans_has_running_and_failed_ones_and_the_latest_completed_one(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())

        def full(n, facts=True, **over):
            looked_at = {"commit": "a" * 40, "branch": None, "totals": {"files": 1, "bytes": 4, "lines": 1, "skipped": {}}} if facts else {}
            run = stored_run(repo, id=f"20260101T00000000{n}Z-00000000", kind="review", options={"mode": "full", "exclude": []}, **looked_at, **over)
            d.store.save_run(run)
            return run

        done = full(1, errors=["part"])
        full(2, facts=False, status="failed", errors=["no"])
        full(3, facts=False, status="running", finishedAt=None)
        given = d.get(f"/repos/{repo['id']}/scans")
        shown = [[scan["status"], scan["commit"], *((scan["reviewed"] or {}).get(key) for key in ("files", "lines")), scan["skippedCount"]] for scan in given["scans"]]
        self.assertEqual(shown, [["running", None, None, None, None], ["failed", None, None, None, None], ["done", "a" * 40, 1, 1, 0]])
        self.assertEqual([given["latest"][key] for key in ("runId", "branch", "errorCount")], [done["id"], None, 1])
        for name in ["scans", "full-preview"]:
            self.assertEqual(d.api("GET", f"/repos/{repo['id']}/{name}", headers={})[0], 401)
            self.assertEqual(d.api("GET", f"/repos/0123456789abcdef/{name}")[0], 404)

    def test_a_full_scan_whose_review_fails_has_what_the_others_found_and_one_over_the_limits_says_so(self):
        def make_stage(**options):
            def stage(prompt, schema):
                raise RuntimeError("offline")

            return stage

        d = self.dashboard(make_stage=make_stage)
        repo = d.add(self.temp_repo({f"f{i:03}.js": "x\n" for i in range(720)}))
        totals = {"files": 200, "bytes": 400, "lines": 200, "skipped": {"over the full-review limit": 520}}
        self.assertEqual(d.get(f"/repos/{repo['id']}/full-preview")["totals"], totals)
        failed = d.run(repo, {"kind": "review", "mode": "full"})
        self.assertEqual((failed["status"], failed["totals"], len(failed["skipped"]), failed["skippedMore"]), ("done", totals, 500, 20))
        self.assertEqual((len(failed["errors"]), failed["errorsByKind"], "ai" in failed["kinds"]), (41, {"ai": failed["errors"]}, False))
        given = d.get(f"/repos/{repo['id']}/scans")
        self.assertEqual((given["scans"][0]["files"], given["scans"][0]["reviewed"], given["scans"][0]["skippedCount"], given["latest"]), (720, None, 520, given["scans"][0]))

        # Also when the work after it fails altogether.
        with mock.patch("openaunt.ui.server.review_changes", side_effect=OSError("x")):
            broken = d.run(repo, {"kind": "review", "mode": "full"})
        self.assertEqual((broken["status"], broken["totals"], len(broken["commit"])), ("done", totals, 40))
        self.assertEqual(broken["errorsByKind"], {"ai": ["This scanner failed; the terminal has the details."]})
        self.assertTrue(broken["progress"][0].startswith("Full review: 200 file(s), 0.4 KB"))

    def test_a_repository_without_a_commit_has_a_preview(self):
        d = self.dashboard()
        root = self.temp_dir()
        git(root, "init", "--initial-branch=main")
        shown = d.get(f"/repos/{d.add(root)['id']}/full-preview")
        self.assertEqual((shown["branch"], shown["commit"], shown["totals"]), ("main", None, {"files": 0, "bytes": 0, "lines": 0, "skipped": {}}))


if __name__ == "__main__":
    unittest.main()
