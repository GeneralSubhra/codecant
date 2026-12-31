"""The triage of a scan by the model in the dashboard. The model is a transport in memory: nothing here reaches the network."""

import json
import os
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

import httpx2

from openaunt.gitdiff import git
from openaunt.scanners.run import identified
from openaunt.triage import BUDGET, FAILED, SECRET as NEVER_SENT
from openaunt.ui import server as ui_server
from openaunt.ui.store import Store
from test_gitdiff import write
from test_review import reply, text
from test_triage import asked, overloaded, prompt_of, verdict
from test_ui_server import SECRET, Dashboard, UiTestCase, stored_run

LINES = "".join(f"line_{i}()\n" for i in range(1, 101))
KINDS = ["sast", "iac", "deadcode", "secrets", "complexity"]


def found(line, kind="sast", severity="major", file="app.py", **rest):
    return {"file": file, "line": line, "severity": severity, "category": "security", "title": f"{kind} at {line}", "body": "b", "kind": kind, "rule": f"{kind}-rule", "snippet": f"line_{line}()", **rest}


FINDINGS = [
    found(1, severity="critical"),
    found(2),
    found(3),
    found(4, "iac"),
    found(5, "deadcode", "minor", category="quality"),
    found(6, "secrets", "critical", title="GitHub token", fingerprint="github-token:1a2b3c4d"),
    found(7, "complexity", "minor", category="quality"),
]


class Model:
    """In place of the API: answers each request with `answer(body)`, and keeps the bodies."""

    def __init__(self, answer=None):
        self.answer = answer or self.by_line
        self.bodies = []
        self.transport = httpx2.MockTransport(self)

    def __call__(self, request):
        self.bodies.append(json.loads(request.content))
        return self.answer(self.bodies[-1])

    @staticmethod
    def by_line(body):
        """Line 2 is a false positive, line 3 is uncertain, and the others are real."""
        kinds = {2: "false_positive", 3: "uncertain"}
        return reply([text({"verdicts": [verdict(item["index"], kinds.get(item["line"], "real"), reason=f"Line {item['line']} decides it.") for item in asked(body)]})])

    def lines(self):
        return sorted(item["line"] for body in self.bodies for item in asked(body))


class TriageTestCase(UiTestCase):
    def setUp(self):
        super().setUp()
        for patch in [mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "x"}), mock.patch("openaunt.audit.RETRY_SECONDS", 0)]:
            patch.start()
            self.addCleanup(patch.stop)

    def scanned(self, model=None, findings=FINDINGS):
        """A dashboard with a repository that has one finished scan with these findings, and the scan."""
        d = self.dashboard()
        self.model = model or Model()
        d.server.dashboard._triage_transport = self.model.transport
        repo = d.add(self.temp_repo({"app.py": LINES}))
        return d, repo, self.scan(d, repo, findings)

    def scan(self, d, repo, findings=FINDINGS, **over):
        options = {"mode": "full", "exclude": [], "scanAiReview": False, "scanOsvLookup": False, "securityOnly": False, "model": "claude-opus-5-6", "effort": "medium"}
        commit = git(repo["path"], "rev-parse", "HEAD").strip()
        run = stored_run(repo, kind="review", options=options, findings=identified(findings), kinds=KINDS, errorsByKind={}, skippedByKind={}, facts={}, commit=commit, branch="main", **over)
        d.store.save_run(run)
        return run

    def url(self, repo, run):
        return f"/repos/{repo['id']}/scans/{run['id']}"

    def triaged(self, d, repo, run, **body):
        """Triage the scan and return the job when it has ended."""
        status, answer = d.api("POST", f"{self.url(repo, run)}/triage", body)
        self.assertEqual(status, 202, answer)
        d.idle()
        return d.get(f"{self.url(repo, run)}/triage/{answer['jobId']}")["job"]

    def stored(self, d, repo, run):
        with open(os.path.join(d.home, "runs", repo["id"], f"{run['id']}.json"), encoding="utf-8") as f:
            return json.load(f)


class PreviewTest(TriageTestCase):
    def test_the_preview_says_what_would_be_sent_and_calls_no_model(self):
        d, repo, run = self.scanned()
        with mock.patch("anthropic.Anthropic", side_effect=AssertionError):
            preview = d.get(f"{self.url(repo, run)}/triage/preview")
        self.assertEqual({key: preview[key] for key in ("eligible", "untriaged", "requests", "maxRequests", "decided", "isNewest", "commit", "model")}, {"eligible": 5, "untriaged": [], "requests": 1, "maxRequests": 20, "decided": 0, "isNewest": True, "commit": run["commit"], "model": "claude-sonnet-5-6"})
        self.assertEqual([(item["kind"], item["count"]) for item in preview["notEligible"]], [("complexity", 1), ("secrets", 1)])
        self.assertEqual(preview["notEligible"][1]["why"], NEVER_SENT)
        self.assertEqual(preview["limits"], {"maxRequests": {"minimum": 1, "maximum": 60, "default": 20}})
        self.assertGreater(preview["inputCharacters"], 1000)
        self.assertEqual((self.model.bodies, self.stored(d, repo, run)), ([], run))

    def test_the_budget_and_the_decisions_of_the_user_count(self):
        d, repo, run = self.scanned(findings=[found(i) for i in range(1, 31)])
        d.api("PUT", f"/repos/{repo['id']}/findings/state", {"keys": [f["key"] for f in run["findings"][:2]], "state": "dismissed"})
        preview = d.get(f"{self.url(repo, run)}/triage/preview?maxRequests=1")
        self.assertEqual((preview["eligible"], preview["requests"], preview["decided"], len(preview["untriaged"]), {u["why"] for u in preview["untriaged"]}), (28, 1, 2, 16, {BUDGET}))
        for bad in ["0", "61", "x", "", "1.5", "-1"]:
            self.assertEqual(d.api("GET", f"{self.url(repo, run)}/triage/preview?maxRequests={bad}")[0], 400, bad)
        self.scan(d, repo)
        self.assertFalse(d.get(f"{self.url(repo, run)}/triage/preview")["isNewest"])


class TriageRunTest(TriageTestCase):
    def test_a_triage_runs_in_the_background_and_its_verdicts_are_stored_with_the_scan(self):
        gate, reached = threading.Event(), threading.Event()
        self.addCleanup(gate.set)

        def answer(body):
            if len(self.model.bodies) == 2:
                reached.set()
                gate.wait(20)
            return Model.by_line(body)

        d, repo, run = self.scanned(Model(answer), [found(i) for i in range(1, 31)])
        status, started = d.api("POST", f"{self.url(repo, run)}/triage", {"maxRequests": 5})
        self.assertEqual((status, list(started)), (202, ["jobId"]))
        self.assertTrue(reached.wait(20))
        job = d.get(f"{self.url(repo, run)}/triage/{started['jobId']}")["job"]
        self.assertEqual(job, {"id": started["jobId"], "state": "running", "batches": {"done": 1, "total": 3}, "requests": 2, "maxRequests": 5, "triage": None})
        self.assertEqual(d.get(f"{self.url(repo, run)}/report")["scan"]["triage"]["status"], "running")
        active = d.get("/state")["job"]
        self.assertEqual((active["type"], active["repoId"], active["runId"]), ("triage", repo["id"], run["id"]))
        gate.set()
        d.idle()
        job = d.get(f"{self.url(repo, run)}/triage/{started['jobId']}")["job"]
        self.assertEqual((job["state"], job["batches"], job["requests"]), ("done", {"done": 3, "total": 3}, 3))
        triage = job["triage"]
        self.assertEqual((triage["status"], triage["counts"], triage["untriaged"], triage["errors"]), ("complete", {"real": 28, "false_positive": 1, "uncertain": 1}, {"count": 0, "reasons": []}, []))
        self.assertEqual(triage["usage"], {"requests": 3, "maxRequests": 5, "inputTokens": 3, "outputTokens": 3})
        self.assertRegex(triage["finishedAt"], r"\A\d{4}-.+Z\Z")
        stored = self.stored(d, repo, run)
        self.assertEqual((stored["triage"], stored["findings"][1]["triage"]), (triage, {"verdict": "false_positive", "reason": "Line 2 decides it.", "confidence": "high"}))
        self.assertEqual(d.get(f"{self.url(repo, run)}/report")["scan"]["triage"], triage)
        self.assertEqual(self.log, [])

    def test_a_request_that_is_sent_again_counts(self):
        failures = [overloaded]
        d, repo, run = self.scanned(Model(lambda body: failures.pop()() if failures else Model.by_line(body)))
        job = self.triaged(d, repo, run)
        self.assertEqual((job["state"], job["requests"], len(self.model.bodies)), ("done", 2, 2))

    def test_secrets_and_what_the_user_has_decided_about_are_never_sent(self):
        d, repo, run = self.scanned()
        write(repo["path"], {"app.py": LINES.replace("line_8()", f'key = "{SECRET}"')})
        for state, at in [("dismissed", 1), ("false_positive", 2)]:
            d.api("PUT", f"/repos/{repo['id']}/findings/state", {"keys": [run["findings"][at]["key"]], "state": state})
        self.triaged(d, repo, run)
        self.assertEqual(self.model.lines(), [1, 4, 5])
        sent = "".join(prompt_of(body) for body in self.model.bodies)
        for hidden in [SECRET, "GitHub token", "github-token", "sast at 2", "sast at 3", "complexity at 7"]:
            self.assertNotIn(hidden, sent)
        self.assertEqual([f["line"] for f in self.stored(d, repo, run)["findings"] if "triage" in f], [1, 4, 5])

    def test_verdicts_change_nothing_else(self):
        d, repo, run = self.scanned()
        d.api("PUT", f"/repos/{repo['id']}/findings/state", {"keys": [run["findings"][3]["key"]], "state": "dismissed"})
        gate = {"runId": run["id"]}

        def everything():
            report = d.get(f"{self.url(repo, run)}/report")
            del report["scan"]["triage"], report["scan"]["gateStatus"]
            findings = [{key: value for key, value in f.items() if key != "triage"} for state in ui_server.STATES for f in d.get(f"{self.url(repo, run)}/findings?state={state}")["findings"]]
            status, evaluated = d.api("POST", f"/repos/{repo['id']}/gates/evaluate", gate)
            self.assertEqual(status, 201)
            result = {key: value for key, value in evaluated["result"].items() if key not in ("id", "at")}
            overview = d.get("/overview")
            return report, findings, result, d.get(f"/repos/{repo['id']}/scans")["scans"], overview, d.get("/cloud/summary"), d.store.states(repo["id"]), d.get("/repos")

        before = everything()
        self.assertEqual(before[2]["status"], "failed")
        self.assertEqual(self.triaged(d, repo, run)["triage"]["counts"]["false_positive"], 1)
        self.assertEqual(everything(), before)

    def test_a_later_triage_replaces_only_the_verdicts_it_gives_and_a_new_scan_has_none(self):
        d, repo, run = self.scanned(findings=[found(i, severity="critical" if i > 12 else "major") for i in range(1, 25)])
        first = self.triaged(d, repo, run)
        self.model.answer = lambda body: reply([text({"verdicts": [verdict(item["index"], "uncertain", reason="Later.") for item in asked(body)]})])
        second = self.triaged(d, repo, run, maxRequests=1)
        self.assertEqual((second["state"], second["triage"]["status"], second["triage"]["untriaged"]), ("done", "partial", {"count": 12, "reasons": [{"why": BUDGET, "count": 12}]}))
        stored = self.stored(d, repo, run)["findings"]
        self.assertEqual([f["triage"]["reason"] for f in stored], [*(f"Line {i} decides it." for i in range(1, 13)), *["Later."] * 12])
        self.assertEqual(d.api("GET", f"{self.url(repo, run)}/triage/{first['id']}")[0], 404)
        again = self.scan(d, repo)
        self.assertIsNone(d.get(f"{self.url(repo, again)}/report")["scan"]["triage"])
        self.assertFalse(any("triage" in f for f in d.get(f"{self.url(repo, again)}/findings")["findings"]))


class FailureTest(TriageTestCase):
    def test_a_failing_model_fails_the_job_and_leaves_the_findings_as_they_were(self):
        d, repo, run = self.scanned(Model(overloaded))
        job = self.triaged(d, repo, run)
        self.assertEqual((job["state"], job["triage"]["status"], job["triage"]["untriaged"]), ("failed", "failed", {"count": 5, "reasons": [{"why": FAILED, "count": 5}]}))
        self.assertNotIn(SECRET[:6], json.dumps(job))
        stored = self.stored(d, repo, run)
        self.assertEqual({**stored, "triage": None}, {**run, "triage": None})

    def test_an_unexpected_error_fails_the_job_and_tells_no_detail(self):
        d, repo, run = self.scanned()
        with mock.patch.object(ui_server, "triage_findings", side_effect=OSError(13, "x", "C:/private")):
            job = self.triaged(d, repo, run)
        self.assertEqual((job["state"], job["triage"]["errors"]), ("failed", ["The triage failed; the terminal has the details."]))
        self.assertEqual((self.stored(d, repo, run)["findings"], len(self.log)), (run["findings"], 1))
        # The next one can start.
        self.assertEqual(self.triaged(d, repo, run)["state"], "done")

    def test_a_result_that_cannot_be_saved_is_kept_until_the_next_one_is(self):
        d, repo, run = self.scanned()
        save = d.store.save_run

        def refuse(value):
            if value["triage"]["status"] != "running":
                raise PermissionError(13, "x", "C:/private")
            save(value)

        with mock.patch.object(d.store, "save_run", refuse), mock.patch("openaunt.ui.store.SAVE_DELAY", 0):
            job = self.triaged(d, repo, run)
        self.assertEqual(job["state"], "done")
        self.assertRegex(job["triage"]["errors"][0], r"could not be saved \(EACCES\)")
        self.assertEqual(self.stored(d, repo, run)["triage"]["status"], "running")
        job = self.triaged(d, repo, run)
        self.assertEqual((job["triage"]["errors"], self.stored(d, repo, run)["triage"]), ([], job["triage"]))

    def test_a_triage_that_was_running_when_the_server_stopped_is_failed(self):
        gate, reached = threading.Event(), threading.Event()
        self.addCleanup(gate.set)
        d, repo, run = self.scanned(Model(lambda body: reached.set() or gate.wait(20) and Model.by_line(body)))
        id = d.api("POST", f"{self.url(repo, run)}/triage", {})[1]["jobId"]
        self.assertTrue(reached.wait(20))
        d.stop()
        # Its thread must not write any more, as if the program had ended.
        with mock.patch.object(d.store, "save_run"), mock.patch.object(d.store, "keep_run"):
            again = Dashboard(self, home=d.home)
            gate.set()
            deadline = time.monotonic() + 20
            while d.server.dashboard._job and time.monotonic() < deadline:
                time.sleep(0.01)
        job = again.get(f"{self.url(repo, run)}/triage/{id}")["job"]
        self.assertEqual((job["state"], job["triage"]["status"], job["triage"]["errors"]), ("failed", "failed", ["The server stopped during this triage."]))
        self.assertIsNone(again.get("/state")["job"])
        stored = Store(d.home).read_run(repo["id"], run["id"])
        self.assertEqual((stored["status"], stored["errors"], stored["findings"]), ("done", [], run["findings"]))


class AttemptTest(TriageTestCase):
    """A triage after one that gave verdicts."""

    def shown(self, d, repo, run):
        return d.get(f"{self.url(repo, run)}/report")["scan"]["triage"]

    def test_one_that_fails_leaves_what_the_earlier_one_said_and_is_shown_beside_it(self):
        d, repo, run = self.scanned()
        first = self.triaged(d, repo, run)["triage"]
        findings = self.stored(d, repo, run)["findings"]
        self.assertEqual(self.shown(d, repo, run), first)
        self.model.answer = lambda body: overloaded()
        for _ in range(2):
            job = self.triaged(d, repo, run)
            self.assertEqual((job["state"], "earlier" in job["triage"]), ("failed", False))
            shown = self.shown(d, repo, run)
            attempt = shown.pop("lastAttempt")
            self.assertEqual(shown, first)
            self.assertEqual((attempt["id"], attempt["status"], attempt["startedAt"], attempt["finishedAt"], attempt["reason"]), (job["id"], "failed", job["triage"]["startedAt"], job["triage"]["finishedAt"], job["triage"]["errors"][0]))
            self.assertEqual(self.stored(d, repo, run)["findings"], findings)
        # Nor does one that gives no verdict without an error, and one with a verdict takes its place.
        self.model.answer = lambda body: reply([text({"verdicts": []})])
        self.triaged(d, repo, run)
        self.assertEqual(self.shown(d, repo, run)["counts"], first["counts"])
        self.model.answer = Model.by_line
        last = self.triaged(d, repo, run)["triage"]
        self.assertEqual((self.shown(d, repo, run), "earlier" in self.stored(d, repo, run)["triage"]), (last, False))

    def test_one_that_runs_or_is_interrupted_leaves_it_too(self):
        d, repo, run = self.scanned()
        first = self.triaged(d, repo, run)["triage"]
        gate, reached = threading.Event(), threading.Event()
        self.addCleanup(gate.set)
        self.model.answer = lambda body: reached.set() or gate.wait(20) and Model.by_line(body)
        id = d.api("POST", f"{self.url(repo, run)}/triage", {})[1]["jobId"]
        self.assertTrue(reached.wait(20))
        shown = self.shown(d, repo, run)
        attempt = shown.pop("lastAttempt")
        self.assertEqual((shown, attempt["id"], attempt["status"], attempt["reason"]), (first, id, "running", None))
        d.stop()
        with mock.patch.object(d.store, "save_run"), mock.patch.object(d.store, "keep_run"):
            again = Dashboard(self, home=d.home)
            gate.set()
            deadline = time.monotonic() + 20
            while d.server.dashboard._job and time.monotonic() < deadline:
                time.sleep(0.01)
        shown = self.shown(again, repo, run)
        attempt = shown.pop("lastAttempt")
        self.assertEqual((shown, attempt["status"], attempt["reason"]), (first, "failed", "The server stopped during this triage."))

    def test_one_whose_thread_cannot_start_is_failed(self):
        d, repo, run = self.scanned()
        with mock.patch.object(ui_server, "threading", SimpleNamespace(Thread=mock.Mock(side_effect=RuntimeError("no thread")))):
            self.assertEqual(d.api("POST", f"{self.url(repo, run)}/triage", {})[0], 500)
        triage = self.stored(d, repo, run)["triage"]
        self.assertEqual((triage["status"], bool(triage["finishedAt"]), triage["errors"]), ("failed", True, ["The triage could not be started; the terminal has the details."]))
        self.assertIsNone(d.get("/state")["job"])
        self.assertEqual(self.triaged(d, repo, run)["state"], "done")


class MeanwhileTest(TriageTestCase):
    """What the user changes between the scan and a batch."""

    def test_a_finding_whose_line_is_another_one_now_is_not_sent(self):
        d, repo, run = self.scanned()
        # Those that stay on their line, and one at a line that only got more space before it.
        write(repo["path"], {"app.py": LINES.replace("line_2()\n", "# new\nline_2()\n").replace("line_1()\n", "    line_1()\n", 1)})
        preview = d.get(f"{self.url(repo, run)}/triage/preview")
        changed = {f["key"] for f in run["findings"] if f["line"] in (2, 3, 4, 5) and f["kind"] in KINDS[:3]}
        self.assertEqual((preview["eligible"], {u["key"] for u in preview["untriaged"]}, {u["why"] for u in preview["untriaged"]}), (5, changed, {ui_server.CODE_CHANGED}))
        job = self.triaged(d, repo, run)
        self.assertEqual((self.model.lines(), job["triage"]["status"], job["triage"]["untriaged"]), ([1], "partial", {"count": 4, "reasons": [{"why": ui_server.CODE_CHANGED, "count": 4}]}))
        self.assertEqual([f["line"] for f in self.stored(d, repo, run)["findings"] if "triage" in f], [1])

    def test_a_line_with_a_credential_is_compared_without_it(self):
        lines = ['password = "Winter2026!x9"', 'secret_key = "Autumn2026!x9"']
        findings = [found(i, rule="OC-PY-015", snippet=f"{line.partition(' = ')[0]} = [redacted]") for i, line in enumerate(lines, 1)]
        d = self.dashboard()
        self.model = Model()
        d.server.dashboard._triage_transport = self.model.transport
        repo = d.add(self.temp_repo({"app.py": "\n".join([*lines, ""])}))
        run = self.scan(d, repo, findings)
        write(repo["path"], {"app.py": f"{lines[0]}\nother = 5\n"})
        self.triaged(d, repo, run)
        self.assertEqual(self.model.lines(), [1])
        self.assertNotIn("Winter", json.dumps(self.model.bodies))

    def test_without_a_stored_line_any_later_change_of_the_file_counts(self):
        findings = [{key: value for key, value in found(i, "deadcode", "minor", category="quality", file=file).items() if key != "snippet"} for i, file in ((1, "app.py"), (1, "b.py"))]
        d = self.dashboard()
        self.model = Model()
        d.server.dashboard._triage_transport = self.model.transport
        repo = d.add(self.temp_repo({"app.py": LINES, "b.py": LINES}))
        run = self.scan(d, repo, findings)
        later = time.time() + 60
        os.utime(os.path.join(repo["path"], "b.py"), (later, later))
        before = time.time() - 60
        os.utime(os.path.join(repo["path"], "app.py"), (before, before))
        self.assertEqual(self.triaged(d, repo, run)["triage"]["untriaged"], {"count": 1, "reasons": [{"why": ui_server.CODE_CHANGED, "count": 1}]})
        self.assertNotIn("b.py", prompt_of(self.model.bodies[0]))

    def test_what_is_set_aside_or_changed_during_a_batch_is_not_in_the_next_ones_and_the_cap_is_for_all(self):
        def answer(body):
            if len(self.model.bodies) == 1:
                d.api("PUT", f"/repos/{repo['id']}/findings/state", {"keys": [run["findings"][12]["key"]], "state": "dismissed"})
                write(repo["path"], {"app.py": LINES.replace("line_14()", "changed()")})
            return Model.by_line(body)

        d, repo, run = self.scanned(Model(answer), [found(i) for i in range(1, 41)])
        job = self.triaged(d, repo, run, maxRequests=3)
        self.assertEqual((self.model.lines(), len(self.model.bodies), job["batches"]), ([*range(1, 13), *range(15, 37)], 3, {"done": 3, "total": 3}))
        self.assertEqual({r["why"]: r["count"] for r in job["triage"]["untriaged"]["reasons"]}, {BUDGET: 4, ui_server.CODE_CHANGED: 1})
        self.assertEqual(job["triage"]["usage"], {"requests": 3, "maxRequests": 3, "inputTokens": 3, "outputTokens": 3})

    def test_requests_sent_again_count_for_all_batches_together(self):
        failures = [overloaded, overloaded]
        d, repo, run = self.scanned(Model(lambda body: failures.pop()() if failures else Model.by_line(body)), [found(i) for i in range(1, 41)])
        job = self.triaged(d, repo, run, maxRequests=3)
        # The first batch fails twice, so that the budget has one request left for the second.
        self.assertEqual((len(self.model.bodies), job["triage"]["usage"]["requests"]), (3, 3))
        self.assertEqual({r["why"]: r["count"] for r in job["triage"]["untriaged"]["reasons"]}, {BUDGET: 16, FAILED: 12})


class RefusalTest(TriageTestCase):
    def refused(self, d, repo, run, body, status, message):
        code, answer = d.api("POST", f"{self.url(repo, run)}/triage", body)
        self.assertEqual(code, status, answer)
        self.assertRegex(answer["error"], message)

    def test_without_credentials(self):
        d, repo, run = self.scanned()
        with mock.patch.object(ui_server, "_has_credentials", return_value=False):
            self.refused(d, repo, run, {}, 409, "ANTHROPIC_API_KEY")
        self.assertEqual((self.model.bodies, self.stored(d, repo, run)), ([], run))

    def test_a_bad_budget_or_field(self):
        d, repo, run = self.scanned()
        for bad in [0, 61, -1, 1.5, "5", True, None, []]:
            self.refused(d, repo, run, {"maxRequests": bad}, 400, "from 1 to 60")
        self.refused(d, repo, run, {"model": "x"}, 400, "model")
        self.assertEqual(self.triaged(d, repo, run, maxRequests=5.0)["maxRequests"], 5)

    def test_not_the_newest_scan(self):
        d, repo, old = self.scanned()
        new = self.scan(d, repo)
        self.scan(d, repo, [], status="failed")
        self.refused(d, repo, old, {}, 409, "the code has moved")
        self.assertEqual(self.triaged(d, repo, new)["state"], "done")
        self.assertEqual(d.api("POST", f"/repos/{repo['id']}/scans/20260101T000000000Z-00000000/triage", {})[0], 404)

    def test_while_a_triage_or_a_scan_runs(self):
        gate, reached = threading.Event(), threading.Event()
        self.addCleanup(gate.set)
        d, repo, run = self.scanned(Model(lambda body: reached.set() or gate.wait(20) and Model.by_line(body)))
        self.assertEqual(d.api("POST", f"{self.url(repo, run)}/triage", {})[0], 202)
        self.assertTrue(reached.wait(20))
        self.refused(d, repo, run, {}, 409, "already active")
        self.assertEqual(d.api("POST", f"/repos/{repo['id']}/runs", {"kind": "secrets"})[0], 409)
        self.assertEqual(d.api("DELETE", f"/repos/{repo['id']}")[0], 409)
        gate.set()
        d.idle()
        scanning, proceed = threading.Event(), threading.Event()
        self.addCleanup(proceed.set)
        with mock.patch.object(ui_server, "scan_everything", side_effect=lambda *args, **rest: scanning.set() or proceed.wait(20) and 1 / 0):
            self.assertEqual(d.api("POST", f"/repos/{repo['id']}/runs", {"kind": "review", "mode": "full", "scanAiReview": False, "scanOsvLookup": False})[0], 202)
            self.assertTrue(scanning.wait(20))
            self.refused(d, repo, run, {}, 409, "already active")
            proceed.set()
            d.idle()


class FilterTest(TriageTestCase):
    def test_the_lists_have_the_verdicts_and_a_filter_for_them(self):
        d, repo, run = self.scanned()
        self.triaged(d, repo, run)
        url = f"{self.url(repo, run)}/findings"

        def lines(target):
            return sorted(f["line"] for f in d.get(target)["findings"])

        expected = {"real": [1, 4, 5], "false_positive": [2], "uncertain": [3], "none": [6, 7]}
        for value, wanted in expected.items():
            self.assertEqual((lines(f"{url}?triage={value}"), lines(f"/findings?triage={value}")), (wanted, wanted), value)
        self.assertEqual(d.get("/findings?triage=uncertain")["total"], 1)
        self.assertEqual([lines(f"/cloud/findings?triage={value}") for value in ("real", "none")], [[4], []])
        for target in [url, "/findings", "/cloud/findings"]:
            self.assertEqual(d.api("GET", f"{target}?triage=x")[0], 400, target)
        self.assertEqual({f["triage"]["verdict"] for f in d.get(f"{url}?kind=sast")["findings"]}, {"real", "false_positive", "uncertain"})
        [group] = d.get(f"{url}?kind=sast&group=rule&triage=false_positive")["groups"]
        self.assertEqual((group["count"], group["findings"][0]["line"]), (1, 2))

    def test_the_likely_false_positives_are_hidden_only_when_asked_and_counted(self):
        d, repo, run = self.scanned()
        self.triaged(d, repo, run)
        url = f"{self.url(repo, run)}/findings?kind=sast"
        self.assertEqual((d.get(url)["total"], "hidden" in d.get(url)), (3, False))
        for more, total, hidden in [("", 2, 1), ("&search=at%202", 0, 1), ("&search=at%203", 1, 0), ("&triage=real", 1, 0)]:
            answer = d.get(f"{url}&hideFalsePositives=true{more}")
            self.assertEqual((answer["total"], answer["hidden"]), (total, hidden), more)
        [group] = d.get(f"{url}&group=rule&hideFalsePositives=true")["groups"]
        self.assertEqual(group["count"], 2)
        self.assertEqual(d.api("GET", f"{url}&hideFalsePositives=1")[0], 400)


class EndpointTest(TriageTestCase):
    def test_the_endpoints_need_the_token_and_json_and_reading_changes_nothing(self):
        d, repo, run = self.scanned()
        id = self.triaged(d, repo, run)["id"]
        url = f"/api{self.url(repo, run)}/triage"
        self.assertEqual(sum("/triage" in pattern for _, pattern, _ in ui_server.ROUTES), 3)

        def files():
            return {path: os.stat(path).st_mtime_ns for top in (d.home, repo["path"]) for folder, _, names in os.walk(top) for path in (os.path.join(folder, name) for name in names)}

        before = files()
        for target in [f"{url}/preview", f"{url}/{id}"]:
            self.assertEqual(d.raw("GET", target).status, 401)
            response = d.raw("GET", target, {"X-OpenAunt-Token": d.token})
            self.assertEqual(response.status, 200)
            self.assert_safe(response)
        self.assertEqual(d.raw("POST", url, {"Content-Type": "application/json"}, "{}").status, 401)
        self.assertEqual(d.raw("POST", url, {"X-OpenAunt-Token": d.token, "Content-Type": "text/plain"}, "{}").status, 415)
        self.assertEqual(d.raw("POST", url, {"X-OpenAunt-Token": d.token}, "{}").status, 415)
        self.assertEqual((files(), len(self.model.bodies)), (before, 1))
        self.assertNotIn("triage", d.get("/runs?kind=review")["runs"][0])


if __name__ == "__main__":
    unittest.main()
