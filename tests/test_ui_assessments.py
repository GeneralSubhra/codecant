"""The assessment reports of the dashboard: what goes into one, how it is stored and what can be downloaded."""

import hashlib
import io
import json
import os
import re
from unittest import main, mock
from xml.etree import ElementTree
from zipfile import ZipFile

from openaunt.ui import scans
from openaunt.ui import server as ui_server
from openaunt.ui.store import MAX_ASSESSMENTS, Store
from openaunt.ui.workbook import MIME, SHEET
from test_assessment import DAY_1, DAY_2, DAY_3, FOUND_AT, WEAK, audit, code_finding, covered, own_discovery, scan, scan_finding, web
from test_gitdiff import write
from test_ui_security import Dns, auditor, stored_check, stored_target
from test_ui_server import UiTestCase, stored_run

OPTIONS = {"maxCalls": 100, "focus": [], "model": "m", "effort": "low", "exclude": []}
BODY = {"name": "Report", "scope": "All of it"}


def text_of(cell):
    return "".join(cell.itertext())


class AssessmentCase(UiTestCase):
    def opened(self, *paths, **options):
        d = self.dashboard(txt=Dns(), **options)
        return d, *(d.add(path) for path in paths or [self.temp_repo()])

    def audited(self, d, repo, *findings, day=DAY_1, status="done", **more):
        """Store an audit as the dashboard does. Its id sorts by its time."""
        given = audit(*findings, **more)["result"]
        run = {**given, "auditStatus": given["status"], "status": status, "findings": scans.audit_findings(repo["id"], given["findings"])}
        id = f"{re.sub('[-:Z]', '', day)}000Z-00000000"
        d.store.save_run(stored_run(repo, id=id, kind="audit", options=OPTIONS, startedAt=day, finishedAt=day, branch="main", commit="c", **run))
        return run

    def checked(self, d, day, status="done", **more):
        result = web(**more)["result"]
        not_checked = result["target"].pop("not_checked")
        fields = {**result, "notChecked": not_checked} if status == "done" else {"target": {"origin": "https://www.example.com:443"}, "errors": ["The check failed."]}
        d.store.save_web_check(stored_check(f"{re.sub('[-:Z]', '', day)}000Z-00000000", startedAt=day, finishedAt=day, status=status, **fields))

    def make(self, d, **body):
        status, answer = d.api("POST", "/assessments", {**BODY, **body})
        self.assertEqual(status, 201, answer)
        self.assertEqual(set(answer), {"id", "name", "generated", "summary"})
        return d.get(f"/assessments/{answer['id']}?format=json")

    def statuses(self, report):
        return {(entry.get("assetId"), entry["title"]): entry["status"] for entry in report["register"]}


class CreateTest(AssessmentCase):
    def test_b1_a_focused_audit_leaves_the_others_unverified_and_the_grade_as_it_was(self):
        d, repo = self.opened()
        self.audited(d, repo, code_finding())
        self.assertEqual(self.make(d)["summary"]["grade"], "E")
        self.audited(d, repo, day=DAY_2, coverage=covered(["src/api/a.py"], focus=["src/api"]))
        report = self.make(d)
        self.assertEqual((self.statuses(report), report["summary"]["grade"]), ({(repo["id"], "SQL injection"): "unverified"}, "E"))
        # It cannot be examined again when its file is gone, but the user can set it aside.
        state = {"keys": [report["register"][0]["key"]], "state": "dismissed", "reason": "other"}
        self.assertEqual(d.api("PUT", f"/repos/{repo['id']}/findings/state", state)[0], 200)
        report = self.make(d)
        self.assertEqual((report["register"], report["summary"]["grade"], report["summary"]["setAside"]), ([], "A", 1))
        d.api("PUT", f"/repos/{repo['id']}/findings/state", {"keys": state["keys"], "state": "open"})
        # Nor does one of everything show that it is fixed.
        self.audited(d, repo, day=DAY_3)
        report = self.make(d)
        self.assertEqual((self.statuses(report), report["summary"]["grade"]), ({(repo["id"], "SQL injection"): "unverified"}, "E"))

    def test_r5_a_partial_audit_adds_to_the_current_findings_and_a_complete_one_replaces_them(self):
        d, repo = self.opened()

        def current():
            self.assertEqual(sum(d.get("/overview")["findings"].values()), d.get("/findings")["total"])
            return {(f["title"], f["line"]) for f in d.get("/findings")["findings"]}

        path = {"file": "x.py", "cwe": "CWE-22"}
        self.audited(d, repo, code_finding(), code_finding("Path", **path))
        self.assertEqual(current(), {("SQL injection", 12), ("Path", 12)})
        self.audited(d, repo, code_finding("Path, again", line=30, **path), code_finding("Redirect", file="y.py", cwe="CWE-601"), day=DAY_2, errors=["x"])
        merged = {("SQL injection", 12), ("Path, again", 30), ("Redirect", 12)}
        self.assertEqual(current(), merged)
        self.assertIn("SQL injection", d.raw("GET", "/api/report", {"X-OpenAunt-Token": d.token}).text)
        # Without an earlier report too, what only the older one has counts.
        report = self.make(d)
        self.assertEqual({title: status for (_, title), status in self.statuses(report).items()}, {"SQL injection": "unverified", "Path, again": "open", "Redirect": "open"})
        self.assertEqual(report["summary"]["grade"], "F")
        self.audited(d, repo, code_finding("Lost", file="z.py"), day="2026-02-02T10:00:00Z", status="failed")
        self.assertEqual(current(), merged)
        # The older one is kept as long as its findings count.
        for i in range(60):
            d.store.save_run(stored_run(repo, id=f"20260202T110000{i:03}Z-00000000"))
        self.assertEqual(current(), merged)
        self.audited(d, repo, code_finding("Redirect", file="y.py", cwe="CWE-601"), day=DAY_3)
        self.assertEqual(current(), {("Redirect", 12)})

    def test_r2_a_dismissal_does_not_hide_another_weakness_at_the_same_place(self):
        d, repo = self.opened()
        [first] = self.audited(d, repo, code_finding("Sort column is concatenated, but only admins"))["findings"]
        url = f"/repos/{repo['id']}/findings/state"
        self.assertEqual(d.api("PUT", url, {"keys": [first["key"]], "state": "false_positive", "reason": "inaccurate"})[0], 200)
        self.assertEqual(d.get("/findings")["total"], 0)
        # The same title in other letters is the same finding.
        self.audited(d, repo, code_finding("sort column  is concatenated, but only Admins", line=14), day=DAY_2)
        self.assertEqual((d.get("/findings")["total"], self.make(d)["summary"]["grade"]), (0, "A"))
        [other] = self.audited(d, repo, code_finding("User name reaches a raw DELETE query", line=25), day=DAY_3)["findings"]
        self.assertEqual(other["key"], first["key"])
        [shown] = d.get("/findings")["findings"]
        note = "A finding with the same location was set aside earlier under another title."
        self.assertEqual((shown["title"], shown["note"]), (other["title"], note))
        [row] = d.get("/audits")["audits"][:1]
        self.assertEqual(row["counts"]["critical"], 1)
        [stored] = d.get(f"/repos/{repo['id']}/audits/{row['runId']}")["audit"]["findings"]
        self.assertEqual((stored["state"], stored["note"]), ("open", note))
        report = self.make(d, name="New")
        self.assertEqual((report["summary"]["grade"], report["setAside"], report["details"][0]["notes"]), ("E", [], [note]))
        # The user can say it about this one too.
        d.api("PUT", url, {"keys": [other["key"]], "state": "dismissed", "reason": "other"})
        self.assertEqual(d.get("/findings")["total"], 0)

    def test_a_state_is_about_the_title_that_the_user_saw(self):
        old, new = "User name reaches a raw DELETE query", "Sort column is concatenated"

        def states(**more):
            """The states in the older and in the newer audit after the finding of the older one was dismissed."""
            d, repo = self.opened()
            [first] = self.audited(d, repo, code_finding(old))["findings"]
            [second] = self.audited(d, repo, code_finding(new), day=DAY_2)["findings"]
            self.assertEqual(first["key"], second["key"])
            answer = d.api("PUT", f"/repos/{repo['id']}/findings/state", {"keys": [first["key"]], "state": "dismissed", **{name: value(first) for name, value in more.items()}})
            self.assertEqual(answer, (200, {"updated": 1}))
            rows = d.get("/audits")["audits"][::-1]
            return [d.get(f"/repos/{repo['id']}/audits/{row['runId']}")["audit"]["findings"][0] for row in rows], d.store.states(repo["id"])[first["key"]]["title"]

        (first, second), stored = states(titles=lambda f: {f["key"]: f["title"]})
        self.assertEqual((first["state"], second["state"], second["note"], stored), ("dismissed", "open", scans.OTHER_TITLE, old))
        for more in [{}, {"titles": lambda f: {}}]:
            (first, second), stored = states(**more)
            self.assertEqual((first["state"], first["note"], second["state"], stored), ("open", scans.OTHER_TITLE, "dismissed", new))
        # One that no audit has is cleaned and cut like those that they have.
        _, stored = states(titles=lambda f: {f["key"]: "a\nb\u202e\x1b " + "gh" + "p_" + "a1" * 18 + "x " * 200})
        self.assertTrue(stored.startswith("a b "), stored)
        self.assertNotIn("a1a1", stored)
        self.assertEqual(len(stored), 200)

    def test_titles_that_do_not_fit_are_refused(self):
        d, repo = self.opened()
        url, key, other = f"/repos/{repo['id']}/findings/state", "ab" * 8, "cd" * 8
        for bad in [{other: "x"}, {key: "x", other: "x"}, {key: None}, {key: 1}, {key: ["x"]}, [], "x", None]:
            self.assertEqual(d.api("PUT", url, {"keys": [key], "state": "dismissed", "titles": bad})[0], 400, bad)
        self.assertEqual(d.api("PUT", url, {"keys": [key], "state": "open", "titles": {key: "x"}})[0], 400)
        self.assertEqual(d.store.states(repo["id"]), {})
        self.assertEqual(d.api("PUT", url, {"keys": [key, other], "state": "dismissed", "titles": {key: "x"}})[0], 200)

    def test_b2_the_outcome_of_an_audit_is_stored_as_reported(self):
        d, repo = self.opened(self.temp_repo({"src/a.py": "x\n" * 9, "b.py": "x\n" * 9}), audit_stage=auditor())
        url = f"/repos/{repo['id']}/audits"

        def run(**changed):
            real = ui_server.run_audit

            def reported(*args):
                return {**{key: value for key, value in real(*args).items() if key not in ("status", "coverage")}, **changed}

            with mock.patch.object(ui_server, "run_audit", reported):
                id = d.api("POST", url, {})[1]["runId"]
                d.idle()
            return d.get(f"{url}/{id}")["audit"]

        full = covered(["src/a.py"])
        first = run(status="complete", coverage=full)
        self.assertEqual((first["status"], first["auditStatus"], first["coverage"]), ("done", "complete", full))
        partial = run(status="partial", coverage=full)
        self.assertEqual((partial["status"], partial["auditStatus"]), ("done", "partial"))
        # Every trace failed.
        failed = run(status="failed", findings=[], coverage=covered([], groups_examined=0, groups_failed=1))
        self.assertEqual((failed["status"], failed["auditStatus"]), ("failed", "failed"))
        self.assertEqual(d.get("/findings")["total"], 2)
        old = run()
        self.assertEqual((old["status"], old["auditStatus"], old["coverage"]), ("done", "partial", None))
        self.assertNotIn("coverage", d.get("/runs?kind=audit")["runs"][0])

    def test_b2_only_failed_audits_make_a_report_without_a_grade(self):
        d, repo = self.opened()
        self.assertEqual(d.api("POST", "/assessments", BODY)[0], 400)
        self.audited(d, repo, status="failed", errors=["tracing failed"])
        report = self.make(d)
        self.assertEqual((report["summary"]["grade"], report["summary"]["checked"][0]["result"]), (None, "Not examined"))

    def test_b4_a_discovery_of_the_caller_is_refused(self):
        d, repo = self.opened()
        self.audited(d, repo)
        for given in ({"domain": "bank.example", "hosts": []}, {}, [], "x", False):
            status, answer = d.api("POST", "/assessments", {**BODY, "discovery": given})
            self.assertEqual(status, 400)
            self.assertIn("a discovery run stored by the dashboard, which does not exist yet", answer["error"])
        self.assertEqual(d.get("/assessments"), {"assessments": []})
        # What the page sends when no file is attached.
        self.assertIsNone(self.make(d, discovery=None)["discovery"])
        self.assertEqual(d.raw("POST", "/api/assessments", {"X-OpenAunt-Token": d.token, "Content-Type": "application/json", "Content-Length": str(ui_server.MAX_BODY + 1)}, " " * (ui_server.MAX_BODY + 1)).status, 413)

    def test_a_stored_discovery_is_the_work_of_the_tool(self):
        d, _ = self.opened()
        d.store.save_web_target(stored_target())
        for day, more in [(DAY_1, WEAK), (DAY_2, {}), (DAY_3, WEAK)]:
            self.checked(d, day, **more)
        id, result = "20260301T100000000Z-00000000", own_discovery()
        del result["time"]
        d.store.save_discovery({"id": id, "domain": "example.com", "targetId": stored_target()["id"], "startedAt": FOUND_AT, "finishedAt": FOUND_AT, "status": "done", "progress": [], "errors": result["errors"], "result": result, "summary": {}, "checks": {}})
        report = self.make(d, discoveryId=id)
        done = {row["what"]: row["answer"] for row in report["meta"]["done"]}
        self.assertEqual((done["Passive requests to the hosts of the organisation"], len(report["evidence"]["requests"])), ("9", 9))
        self.assertEqual([entry["rule"] for entry in report["register"]], ["OC-EMAIL-DMARC", "OC-WEB-CSP-MISSING", "OC-WEB-SECURITY-TXT", "OC-EMAIL-DKIM"])
        self.assertIn("the certificate log failed", report["summary"]["basis"])
        # The checks that no report rests on are in the history.
        self.assertEqual([(item["time"], item["status"]) for item in report["details"][1]["history"]], [(DAY_1, "seen"), (DAY_2, "not seen"), (DAY_3, "seen"), (FOUND_AT, "open")])
        answer = d.server.dashboard.assessment_download((d.get("/assessments")["assessments"][0]["id"],), {"format": "xlsx"}, {})
        with ZipFile(io.BytesIO(answer.content)) as archive:
            text = "".join(archive.read(name).decode() for name in archive.namelist() if name.startswith("xl/worksheets/"))
        for shown in (report["summary"]["basis"], "v=spf1 include:spf.mailer.example ~all", "6 of 22", "not evaluated"):
            self.assertIn(shown, text)

    def test_b5_two_folders_with_one_name(self):
        above = [os.path.join(self.temp_repo({"api/a.js": "one\n"}), "api") for _ in range(2)]
        for path in above:
            ui_server.git(path, "init")
        d, one, two = self.opened(*above)
        self.assertEqual((one["name"], two["name"]), ("api", "api"))
        self.audited(d, one, code_finding())
        self.audited(d, two)
        self.make(d)
        self.audited(d, one, day=DAY_2, status="failed")
        self.audited(d, two, day=DAY_2)
        self.assertEqual(self.statuses(self.make(d)), {(one["id"], "SQL injection"): "open"})
        self.assertEqual(d.api("DELETE", f"/repos/{one['id']}")[0], 200)
        self.assertEqual(self.statuses(self.make(d)), {(one["id"], "SQL injection"): "unverified"})

    def test_b6_deleting_the_newest_check_does_not_fix_what_it_found(self):
        d, _ = self.opened()
        d.store.save_web_target(stored_target())
        self.checked(d, DAY_1)
        self.checked(d, DAY_2, without=["Referrer-Policy"])
        [entry] = self.make(d)["register"]
        self.assertEqual(entry["status"], "open")
        self.assertEqual(d.api("DELETE", f"/web-checks/{d.store.web_checks()[0]['id']}")[0], 200)
        report = self.make(d)
        self.assertEqual((report["register"][0]["status"], report["summary"]["grade"]), ("unverified", "B"))

    def test_w8_dismissed_findings_and_false_positives_are_not_open(self):
        d, repo = self.opened()
        [finding] = self.audited(d, repo, code_finding())["findings"]
        d.store.save_run(stored_run(repo, id="20260201T080000000Z-00000000", kind="review", finishedAt=DAY_1, **{**scan(scan_finding("sca", "a" * 16))["result"], "options": {"mode": "full", "exclude": []}}))
        self.assertEqual(self.make(d)["summary"]["grade"], "F")
        for key, state, reason in [(finding["key"], "false_positive", "inaccurate"), ("a" * 16, "dismissed", "accepted_risk")]:
            self.assertEqual(d.api("PUT", f"/repos/{repo['id']}/findings/state", {"keys": [key], "state": state, "reason": reason, "note": "seen"})[0], 200)
        report = self.make(d)
        self.assertEqual((report["register"], report["summary"]["grade"], report["summary"].get("setAside")), ([], "A", 2))
        self.assertEqual({(row["state"], row["reason"], row["note"]) for row in report["setAside"]}, {("false positive", "inaccurate", "seen"), ("dismissed", "accepted risk", "seen")})

    def test_w11_a_newer_failure_is_named(self):
        d, repo = self.opened()
        d.store.save_web_target(stored_target())
        self.audited(d, repo, code_finding())
        self.audited(d, repo, day=DAY_2, status="failed", errors=["mapping failed"])
        self.checked(d, DAY_1, without=["Referrer-Policy"])
        self.checked(d, DAY_2, status="failed")
        report = self.make(d)
        self.assertEqual(sorted(entry["status"] for entry in report["register"]), ["open", "open"])
        for detail in report["details"]:
            self.assertTrue(any(DAY_2 in note and "failed" in note for note in detail.get("notes", [])))


class KeyTest(AssessmentCase):
    def test_w2_the_key_does_not_have_the_words_of_the_model(self):
        def keys(*findings, repo="aa"):
            return [f["key"] for f in scans.audit_findings(repo, list(findings))]

        key = keys(code_finding())
        self.assertEqual(key, keys(code_finding("The name reaches a query", line=30)))
        entry = {**code_finding()["entry"], "name": "GET /orders"}
        for other in (keys(code_finding(), repo="bb"), keys(code_finding(file="x.py")), keys(code_finding(cwe="CWE-22")), keys(code_finding(entry=entry))):
            self.assertNotEqual(key, other)
        # Two at one place are told apart, so that a dismissal of one does not hide the other, now or when the first is repaired.
        two = keys(code_finding("One"), code_finding("Two"))
        self.assertEqual(len({*two, *key}), 3)

    def test_w2_a_state_under_the_key_of_an_earlier_version_is_taken_over_once(self):
        found = [code_finding("SQL Injection", file="src/a.py", line=2, entry={"kind": "http", "name": "GET /src/a.py/1", "file": "src/a.py", "line": 1})]
        d, repo = self.opened(self.temp_repo({"src/a.py": "x\n" * 9}))
        old = {**found[0], "title": "SQL injection"}
        old["key"] = hashlib.sha256(json.dumps(["pentest", old["file"], old["cwe"], old["title"]]).encode()).hexdigest()[:16]
        d.store.save_run(stored_run(repo, id="20260201T090000000Z-00000000", kind="audit", options=OPTIONS, findings=[old]))
        put = f"/repos/{repo['id']}/findings/state"
        # As the earlier version stored it.
        d.store.set_states(repo["id"], [old["key"]], {"state": "dismissed", "reason": "accepted_risk", "note": None, "at": DAY_1})
        self.assertEqual(d.get("/findings")["total"], 0)
        result = {**audit(*found)["result"], "status": "complete"}

        def run():
            with mock.patch.object(ui_server, "run_audit", lambda *_: result):
                id = d.api("POST", f"/repos/{repo['id']}/audits", {})[1]["runId"]
                d.idle()
            return d.get(f"/repos/{repo['id']}/audits/{id}")["audit"]["findings"]

        same, found[0]["title"] = found[0]["title"], "Another weakness"
        [finding] = run()
        self.assertEqual((finding["state"], "note" in finding), ("open", True))
        found[0]["title"] = same
        [finding] = run()
        self.assertNotEqual(finding["key"], old["key"])
        self.assertEqual((finding["state"], finding["reason"]), ("dismissed", "accepted_risk"))
        d.api("PUT", put, {"keys": [finding["key"]], "state": "open"})
        self.assertEqual(run()[0]["state"], "open")


class StorageTest(AssessmentCase):
    def test_w21_the_list_the_downloads_and_the_filters(self):
        d, repo, other = self.opened(self.temp_repo(), self.temp_repo())
        self.audited(d, repo, code_finding())
        self.audited(d, other, code_finding("Another", cwe="CWE-22"))
        self.make(d)
        only = self.make(d, repoId=repo["id"], targetId=None)
        self.assertEqual([entry["title"] for entry in only["register"]], ["SQL injection"])
        rows = d.get("/assessments")["assessments"]
        self.assertEqual([set(row) for row in rows], [{"id", "name", "generated", "scope", "sources", "summary"}] * 2)
        self.assertGreater(rows[0]["generated"], rows[1]["generated"])
        # A report has the history of those with its name, scope and filters only.
        self.assertEqual([len(detail["history"]) for detail in self.make(d, repoId=repo["id"], targetId=None)["details"]], [2])
        self.assertEqual([len(detail["history"]) for detail in self.make(d, name="Another")["details"]], [1, 1])
        for format, type, start in [("html", "text/html", "<!doctype html>"), ("json", "application/json", "{")]:
            answer = d.raw("GET", f"/api/assessments/{rows[0]['id']}?format={format}", {"X-OpenAunt-Token": d.token})
            self.assertEqual((answer.status, answer.text[: len(start)]), (200, start))
            self.assertTrue(answer.headers["Content-Type"].startswith(type))
            self.assertRegex(answer.headers["Content-Disposition"], rf'\Aattachment; filename="openaunt-assessment-Report-[0-9-]+\.{format}"\Z')
            self.assert_safe(answer)
        self.assertEqual(d.raw("GET", f"/api/assessments/{rows[0]['id']}").status, 401)
        self.assertEqual(d.api("GET", f"/assessments/{rows[0]['id']}?format=pdf")[0], 400)
        self.assertEqual(d.api("GET", "/assessments/20260101T000000000Z-00000000")[0], 404)
        for bad in [{"name": ""}, {"name": "x" * 201}, {"scope": None}, {"scope": "x" * 2001}, {"repoId": "0"}, {"targetId": "0"}, {"grade": "A"}]:
            self.assertEqual(d.api("POST", "/assessments", {**BODY, **bad})[0], 400, bad)

    def test_w21_the_newest_reports_are_kept_and_a_damaged_one_is_left_out(self):
        store = Store(self.temp_dir())
        report = {"meta": {}, "register": [], "summary": {}}
        ids = [f"20260101T000000{i:03}Z-00000000" for i in range(MAX_ASSESSMENTS + 3)]
        for id in ids:
            store.save_assessment({"id": id, "report": report})
        self.assertEqual([item["id"] for item in store.assessments()], ids[:2:-1])
        self.assertEqual([store.read_assessment(id) for id in ("../repos", ids[0])], [None, None])
        write(os.path.join(store._directory, "assessments"), {f"{ids[-1]}.json": "{", f"{ids[-2]}.json": json.dumps({"id": ids[-2], "report": {}})})
        self.assertEqual(store.assessments()[0]["id"], ids[-3])

    def test_w21_a_cell_that_looks_like_a_formula_is_text(self):
        d, repo = self.opened()
        texts = ['=HYPERLINK("http://x","y")', "+1+1", "-2+3", "@SUM(A1)", "<f>1</f>"]
        self.audited(d, repo, *(code_finding(text, file=f"{i}.py", body=text) for i, text in enumerate(texts)))
        self.make(d, name="=1+1", scope="@x")
        id = d.get("/assessments")["assessments"][0]["id"]
        # Not over the connection, whose test client reads text only.
        answer = d.server.dashboard.assessment_download((id,), {"format": "xlsx"}, {})
        self.assertEqual((answer.status, answer.type), (200, MIME))
        with ZipFile(io.BytesIO(answer.content)) as archive:
            sheets = [ElementTree.fromstring(archive.read(name)) for name in archive.namelist() if name.startswith("xl/worksheets/")]
        cells = [cell for sheet in sheets for cell in sheet.iter(f"{{{SHEET}}}c")]
        self.assertFalse([sheet for sheet in sheets if list(sheet.iter(f"{{{SHEET}}}f"))])
        for text in [*texts, "=1+1", "@x"]:
            found = [cell for cell in cells if text_of(cell) == text]
            self.assertTrue(found, text)
            self.assertEqual({cell.get("t") for cell in found}, {"inlineStr"}, text)


if __name__ == "__main__":
    main()
