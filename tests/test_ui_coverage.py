"""Coverage uploads and quality gates in the dashboard, and the coverage command."""

import json
import os
import re
import threading
import unittest
from unittest import mock

from openaunt import cli
from openaunt.gitdiff import git
from openaunt.scanners.run import KINDS
from openaunt.ui import gates
from openaunt.ui import server as ui_server
from openaunt.ui.repo import HttpError
from openaunt.ui.store import MAX_RESULTS, Store, iso_date, new_run_id, now_ms
from test_gitdiff import commit_all, write
from test_ui_server import finding, stored_run
from test_ui_scans import FULL, OFF, ScanTestCase

DAY = 24 * 60 * 60 * 1000


def lcov(**files):
    """A report in which each file has 1,000 lines, of which so many ran."""
    return "".join(f"SF:{name}.js\n" + "".join(f"DA:{i + 1},{int(i < ran)}\n" for i in range(1000)) + "end_of_record\n" for name, ran in files.items())


def head(root):
    return git(root, "rev-parse", "HEAD").strip()


def upload_id(i):
    return f"20260101T000{i // 100:03}{i % 100:03}Z-00000000"


def upload(i, percent=50.0, **over):
    return {"id": upload_id(i), "at": iso_date(now_ms() - (500 - i) * 1000), "commit": "a" * 40, "branch": "main", "source": "api", "format": "lcov", "lines": 1000, "covered": int(percent * 10), "percent": percent, "files": 1, "leftOut": {"files": 0, "lines": 0}, **over}


class CoverageTestCase(ScanTestCase):
    def opened(self, files=None):
        d = self.dashboard()
        repo = d.add(self.temp_repo(files or {"a.js": "one\n", "b.js": "two\n"}))
        return d, repo, f"/repos/{repo['id']}/coverage"

    def upload(self, d, repo, report, **body):
        status, answer = d.api("POST", f"/repos/{repo['id']}/coverage", {"commit": head(repo["path"]), "report": report, **body})
        self.assertEqual(status, 201, answer)
        return answer["upload"]


class UploadTest(CoverageTestCase):
    def test_an_upload_is_stored_and_summarised(self):
        d, repo, url = self.opened()
        self.assertEqual({key: value for key, value in d.get(url).items() if key not in ("from", "to")}, {"target": 80, "latest": None, "filesBelowTarget": None, "series": []})
        self.assertEqual(d.get(f"{url}/uploads"), {"uploads": [], "page": 1, "pages": 1, "total": 0})
        commit = head(repo["path"])
        status, answer = d.api("POST", url, {"commit": commit[:7].upper(), "branch": "feat/x", "report": lcov(a=900, b=703)})
        self.assertEqual((status, answer["warning"]), (201, None))
        first = answer["upload"]
        self.assertRegex(first["at"], r"\A\d{4}-\d\d-\d\dT.*Z\Z")
        self.assertEqual({key: value for key, value in first.items() if key not in ("id", "at")}, {
            "commit": commit, "branch": "feat/x", "source": "api", "format": "lcov", "files": 2, "lines": 2000, "covered": 1603, "uncovered": 397, "percent": 80.1, "change": None, "notable": False, "leftOut": {"files": 0, "lines": 0},
        })
        second = self.upload(d, repo, lcov(a=900, b=685))
        self.assertEqual((second["percent"], second["change"], second["notable"], second["branch"], second["commit"]), (79.2, -0.9, False, None, commit))
        third = self.upload(d, repo, lcov(a=900, b=705))
        self.assertEqual((third["percent"], third["change"], third["notable"]), (80.2, 1.0, True))

        shown = d.get(url)
        self.assertEqual((shown["target"], shown["latest"], shown["filesBelowTarget"]), (80, third, 1))
        self.assertEqual(shown["series"], [{key: u[key] for key in ("at", "commit", "branch", "percent")} for u in (first, second, third)])
        self.assertEqual(d.get(f"{url}/uploads"), {"uploads": [third, second, first], "page": 1, "pages": 1, "total": 3})
        self.assertEqual(d.api("PUT", f"/repos/{repo['id']}/config", {"coverageTarget": 70.6})[0], 200)
        self.assertEqual([d.get(url)[key] for key in ("target", "filesBelowTarget")], [70.6, 1])
        d.api("PUT", f"/repos/{repo['id']}/config", {"coverageTarget": 70.5})
        self.assertEqual(d.get(url)["filesBelowTarget"], 0)

        # The change is that from the upload that is before it now.
        self.assertEqual(d.api("DELETE", f"{url}/uploads/{second['id']}"), (200, {}))
        self.assertEqual([(u["id"], u["change"]) for u in d.get(f"{url}/uploads")["uploads"]], [(third["id"], 0.1), (first["id"], None)])
        for id in [second["id"], "20260101T000000000Z-00000000", "0"]:
            self.assertEqual(d.api("DELETE", f"{url}/uploads/{id}")[0], 404)
            self.assertEqual(d.api("GET", f"{url}/uploads/{id}/files")[0], 404)
        self.assertEqual(git(repo["path"], "status", "--porcelain"), "")

    def test_the_files_of_an_upload(self):
        d, repo, url = self.opened()
        report = lcov(a=799, b=800) + "".join(f"SF:gen/f{i:03}.js\nDA:1,{i % 2}\nDA:2,1\nDA:4,0\nDA:5,0\n" for i in range(210))
        id = self.upload(d, repo, report)["id"]

        def ask(query=""):
            return d.get(f"{url}/uploads/{id}/files?{query}")

        first = ask()
        self.assertEqual((first["page"], first["pages"], first["total"], len(first["files"]), first["upload"]["id"]), (1, 2, 212, 200, id))
        self.assertEqual(first["files"][0], {"path": "a.js", "lines": 1000, "covered": 799, "percent": 79.9, "uncovered": [[800, 1000]], "tracked": True})
        self.assertEqual(first["files"][2], {"path": "gen/f000.js", "lines": 4, "covered": 1, "percent": 25.0, "uncovered": [[1, 1], [4, 5]], "tracked": False})
        self.assertEqual(len(ask("page=2")["files"]), 12)
        self.assertEqual([ask(f"below={n}")["total"] for n in ("0", "25", "25.1", "50", "79.9", "80", "80.1", "100")], [0, 0, 105, 105, 210, 211, 212, 212])
        self.assertEqual([f["path"] for f in ask("search=F20&below=30")["files"]], ["gen/f200.js", "gen/f202.js", "gen/f204.js", "gen/f206.js", "gen/f208.js"])
        for sort, path in {"percent": "gen/f000.js", "-percent": "b.js", "-uncovered": "a.js", "lines": "gen/f000.js", "-covered": "b.js", "-path": "gen/f209.js"}.items():
            self.assertEqual(ask(f"sort={sort}")["files"][0]["path"], path, sort)
        self.assert_refused(d, f"{url}/uploads/{id}/files", "below=x", "below=-1", "below=100.1", "below=50.55", "below=1e1", "below=", "sort=x", "page=0")
        # Also without the repository.
        os.rename(repo["path"], f"{repo['path']}.gone")
        self.addCleanup(os.rename, f"{repo['path']}.gone", repo["path"])
        self.assertEqual((ask()["total"], ask()["files"][0]["tracked"]), (212, False))

    def test_what_is_wrong_is_refused_and_not_stored(self):
        d, repo, url = self.opened()
        root = repo["path"]
        commit = head(root)
        tree = git(root, "rev-parse", "HEAD^{tree}").strip()
        # A branch whose name looks like the id of another commit.
        git(root, "branch", "abcd")
        good = {"commit": commit, "report": lcov(a=1)}
        for bad in [
            {}, {"commit": commit}, {"report": "x"}, {**good, "report": None}, {**good, "report": ["x"]}, {**good, "more": 1}, {**good, "report": "hello"}, {**good, "report": "<!DOCTYPE x><coverage/>"},
            *({**good, "commit": c} for c in ("HEAD", "0" * 40, "f" * 39, commit[:3], f"{commit}0", f"{commit}^", "abcd", tree, "", None, 5, "--all", f"{commit}\n")),
            *({**good, "branch": b} for b in ("", " ", "a b", "-x", "a..b", "a\nb", "a\0b", "x" * 256, "a.lock", 5, ["a"])),
        ]:
            status, answer = d.api("POST", url, bad)
            self.assertEqual((status, list(answer)), (400, ["error"]), str(bad)[:200])
        self.assertEqual(d.api("POST", "/repos/0123456789abcdef/coverage", good)[0], 404)
        self.assertEqual(d.get(f"{url}/uploads")["total"], 0)
        self.assertFalse(os.path.exists(os.path.join(d.home, "coverage")))
        self.assertEqual(self.log, [])

    def test_a_report_about_other_files_is_stored_with_a_warning(self):
        d, repo, url = self.opened()
        status, answer = d.api("POST", url, {"commit": head(repo["path"]), "report": "SF:<b>\u202e.js\nDA:1,1\n\ud83d"})
        self.assertEqual(status, 201)
        self.assertIn("None of the files", answer["warning"])
        self.assertEqual(d.get(f"{url}/uploads/{answer['upload']['id']}/files")["files"][0]["path"], "<b> .js")
        # Paths of this computer lead to the files of the repository.
        status, answer = d.api("POST", url, {"commit": head(repo["path"]), "report": f"SF:{os.path.join(repo['path'], 'a.js')}\nDA:1,1\n"})
        self.assertEqual((answer["warning"], d.get(f"{url}/uploads/{answer['upload']['id']}/files")["files"][0]["path"]), (None, "a.js"))

    def test_only_this_endpoint_takes_a_large_body_and_not_more_than_28_mb(self):
        d, repo, url = self.opened()
        headers = {"X-OpenAunt-Token": d.token, "Content-Type": "application/json"}

        def post(target, size, method="POST"):
            return d.raw(method, f"/api{target}", {**headers, "Content-Length": str(size)}, " " * min(size, 1024 * 1024 + 1))

        # From the length alone, before the body is there.
        response = post(url, 28 * 1024 * 1024 + 1)
        self.assertEqual((response.status, json.loads(response.text)["error"]), (413, "the request body is over 28 MB"))
        for method, pattern, endpoint in ui_server.ROUTES:
            if method != "GET" and endpoint is not ui_server.Dashboard.add_coverage:
                target = re.sub(r"\(.*?\)", "0", pattern).removeprefix("/api")
                self.assertEqual(post(target, 1024 * 1024 + 1, method).status, 413, target)
        body = {"commit": head(repo["path"]), "report": lcov(a=1) + "\n" * (13 * 1024 * 1024)}
        self.assertGreater(len(json.dumps(body)), 26 * 1024 * 1024)
        self.assertEqual(d.api("POST", url, body)[0], 201)
        self.assertEqual(d.api("POST", url, {**body, "report": lcov(a=1) + "x" * 20 * 1024 * 1024})[0], 413)

    def test_the_series_has_the_days_that_were_asked_for(self):
        d, repo, url = self.opened()
        ages = [120, 90, 89, 10, 0]
        for i, age in enumerate(ages):
            d.store.add_coverage(repo["id"], upload(i, 50.0 + i, at=iso_date(now_ms() - age * DAY)), [])

        def ask(query=""):
            return [point["percent"] for point in d.get(f"{url}?{query}")["series"]]

        def day(age):
            return iso_date(now_ms() - age * DAY)[:10]

        self.assertEqual(ask(), [52.0, 53.0, 54.0])
        self.assertEqual(ask(f"from={day(120)}"), [50.0, 51.0, 52.0, 53.0, 54.0])
        self.assertEqual(ask(f"from={day(90)}&to={day(10)}"), [51.0, 52.0, 53.0])
        self.assertEqual(ask(f"to={day(100)}"), [50.0])
        shown = d.get(f"{url}?to={day(100)}")
        self.assertEqual((shown["to"], shown["from"], shown["latest"]["percent"]), (day(100), day(189), 54.0))
        self.assertEqual(ask("from=0001-01-01&to=0001-01-02"), [])
        self.assertEqual(ask("to=0001-01-02"), [])
        self.assert_refused(d, url, "from=x", "to=2026-13-01", "to=20260101", f"from={day(1)}&to={day(2)}")

    def test_the_newest_200_uploads_are_kept_and_paged(self):
        d, repo, url = self.opened()
        for i in range(203):
            d.store.add_coverage(repo["id"], upload(i, i / 10), [])
        self.assertEqual(len(os.listdir(os.path.join(d.home, "coverage", repo["id"]))), 201)
        page = d.get(f"{url}/uploads?page=4")
        self.assertEqual((page["page"], page["pages"], page["total"], len(page["uploads"]), page["uploads"][-1]["percent"], page["uploads"][-1]["change"]), (4, 4, 200, 50, 0.3, None))
        self.assertEqual(len(d.get(url)["series"]), 200)
        self.assert_refused(d, f"{url}/uploads", "page=0")

    def test_uploads_go_with_the_repository(self):
        d, repo, url = self.opened()
        other = d.add(self.temp_repo({"a.js": "x\n"}))
        self.upload(d, repo, lcov(a=1))
        self.upload(d, other, lcov(a=2))
        d.api("PUT", f"/repos/{repo['id']}/gates", {"gates": []})
        self.assertEqual(d.api("DELETE", f"/repos/{repo['id']}")[0], 200)
        self.assertEqual(os.listdir(os.path.join(d.home, "coverage")), [other["id"]])
        self.assertEqual(d.api("GET", url)[0], 404)
        d.add(repo["path"])
        self.assertEqual((d.get(url)["latest"], d.get(f"/repos/{repo['id']}/gates")["defaults"]), (None, True))

        # One that is removed while the report is read.
        original = ui_server.coverage.parse_report

        def parse(*args):
            d.api("DELETE", f"/repos/{repo['id']}")
            return original(*args)

        with mock.patch("openaunt.ui.coverage.parse_report", parse):
            self.assertEqual(d.api("POST", url, {"commit": head(repo["path"]), "report": lcov(a=1)})[0], 404)
        self.assertEqual(os.listdir(os.path.join(d.home, "coverage")), [other["id"]])

    def test_an_upload_that_the_index_lacks_is_found_and_a_damaged_one_is_not_shown(self):
        d, repo, url = self.opened()
        for i in range(3):
            d.store.add_coverage(repo["id"], upload(i, 50.0 + i), [])
        place = os.path.join(d.home, "coverage", repo["id"])
        # As when another process wrote the index at the same time.
        write(place, {"index.json": json.dumps([upload(0), {"id": 5}, upload(9)])})
        self.assertEqual([u["percent"] for u in d.get(f"{url}/uploads")["uploads"]], [52.0, 51.0, 50.0])
        write(place, {"index.json": "{", f"{upload_id(1)}.json": "[]"})
        self.assertEqual([(u["percent"], u["change"]) for u in d.get(f"{url}/uploads")["uploads"]], [(52.0, 2.0), (50.0, None)])

    def test_uploads_that_come_together_are_all_kept(self):
        d, repo, url = self.opened()
        body = {"commit": head(repo["path"]), "report": lcov(a=1)}
        threads = [threading.Thread(target=d.api, args=("POST", url, body)) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(d.get(f"{url}/uploads")["total"], 8)


class GateRulesTest(unittest.TestCase):
    """The rules alone."""

    def said(self, gate, *, counts=(0, 0, 0), status="done", errors=None, uploads=(), commit="a" * 40, **over):
        [default] = [g for g in gates.default_gates(80) if g["gate"] == gate]
        entries = [{"kind": kind, "status": status if kind == gate else "done", "bySeverity": dict(zip(("critical", "major", "minor"), counts if kind == gate else (9, 9, 9)))} for kind in KINDS]
        report = {"kinds": entries, "scan": {"commit": commit, "errors": errors or {}}}
        found = gates.evaluate([{**default, "enabled": True, **over}], report, list(uploads))
        [line] = found["gates"]
        self.assertEqual(found["status"], "not_judged" if line["status"] == "not_applicable" else line["status"])
        self.assertEqual((line["id"], line["gate"]), (gate, gate))
        return line["status"], line["value"], line["message"]

    def test_a_kind_fails_above_its_limit_and_from_its_severity_on(self):
        for kind in KINDS:
            counts = (1, 2, 4)
            for severity, count, words in [("critical", 1, "1 open critical finding"), ("major", 3, "3 open critical or major findings"), ("minor", 7, "7 open findings")]:
                self.assertEqual(self.said(kind, counts=counts, severity=severity, threshold=count), ("passed", count, f"{words}; the limit is {count}."))
                self.assertEqual(self.said(kind, counts=counts, severity=severity, threshold=count - 1), ("failed", count, f"{words}; the limit is {count - 1}."))
            self.assertEqual(self.said(kind, counts=(0, 5, 5), severity="critical", threshold=0), ("passed", 0, "0 open critical findings; the limit is 0."))

    def test_a_scanner_that_failed_fails_its_gate_and_one_that_was_off_does_not(self):
        for kind in KINDS:
            self.assertEqual(self.said(kind, errors={kind: ["It \x1b[31mbroke.", "more"]}), ("failed", None, "The scanner reported an error: It  [31mbroke."))
            self.assertEqual(self.said(kind, status="failed"), ("failed", None, "The scan has no answer from this scanner."))
            self.assertEqual(self.said(kind, status="off"), ("not_applicable", None, "This check was not part of the scan yet." if kind == "supplychain" else "This was turned off for the scan."))
        # The licences come from the scanner of the packages. Without an answer from OSV.dev they are known.
        self.assertEqual(self.said("licence", errors={"sca": ["x"]}, status="failed")[0::2], ("failed", "The scanner reported an error: x"))
        self.assertEqual(self.said("licence", errors={"sca": ["offline"]})[0], "passed")

    def test_coverage_fails_below_its_limit(self):
        uploads = [upload(0, 81.2), upload(1, 80.0), upload(2, 10.0, commit="b" * 40)]
        self.assertEqual(self.said("coverage", uploads=uploads, threshold=80), ("passed", 80.0, "Coverage is 80%; the minimum is 80%."))
        self.assertEqual(self.said("coverage", uploads=uploads, threshold=80.1), ("failed", 80.0, "Coverage is 80%; the minimum is 80.1%."))
        # The newest one for the commit, compared with the one before it.
        self.assertEqual(self.said("coverage_change", uploads=uploads, threshold=1.2), ("passed", -1.2, "Coverage fell by 1.2 points; the most it may fall is 1.2."))
        self.assertEqual(self.said("coverage_change", uploads=uploads, threshold=1.1)[:2], ("failed", -1.2))
        self.assertEqual(self.said("coverage_change", uploads=[upload(0, 1.0), upload(1, 2.5)], threshold=0), ("passed", 1.5, "Coverage rose by 1.5 points; the most it may fall is 0."))
        self.assertEqual(self.said("coverage_change", uploads=[upload(0), upload(1)], threshold=0), ("passed", 0.0, "Coverage did not change; the most it may fall is 0."))
        self.assertEqual(self.said("coverage_change", uploads=[upload(0)])[0::2], ("not_applicable", "There is no earlier coverage upload to compare with."))
        for gate in ["coverage", "coverage_change"]:
            for more in [{"commit": "c" * 40}, {"commit": None}]:
                self.assertEqual(self.said(gate, uploads=uploads, **more), ("not_applicable", None, "There is no coverage upload for the commit of this scan."))

    def test_without_an_enabled_gate_there_is_no_result(self):
        self.assertIsNone(gates.evaluate([{**gate, "enabled": False} for gate in gates.default_gates(80)], {"scan": {"commit": None}}, []))

    def test_the_first_gates_pass_their_own_check(self):
        first = gates.default_gates(62.5)
        self.assertEqual(gates.check_gates(first), first)
        self.assertEqual([gate["gate"] for gate in first], [*KINDS, "coverage", "coverage_change"])
        self.assertEqual({gate["gate"]: (gate["threshold"], gate["severity"]) for gate in first if gate["enabled"]}, {"secrets": (0, "minor"), "sast": (0, "critical"), "iac": (0, "critical"), "sca": (0, "critical"), "supplychain": (0, "critical"), "ai": (0, "critical")})
        self.assertEqual([(gate["enabled"], gate["threshold"], gate["severity"]) for gate in first[-2:]], [(False, 62.5, None), (False, 1, None)])

    def test_gates_are_checked(self):
        sast, cover = {"id": "x", "gate": "sast", "threshold": 0}, {"id": "x", "gate": "coverage", "threshold": 80}
        self.assertEqual(gates.check_gates([sast]), [{"id": "x", "gate": "sast", "enabled": True, "operator": "more_than", "threshold": 0, "severity": "minor", "testCode": False}])
        self.assertEqual(gates.check_gates([{**sast, "threshold": 5.0}])[0]["threshold"], 5)
        self.assertEqual(len(gates.check_gates([{**sast, "id": str(i)} for i in range(30)])), 30)
        for bad in [
            None, {}, "x", [None], [[]], [{}], [{**sast, "more": 1}], [sast, sast], [{**sast, "id": str(i)} for i in range(31)],
            *([{**sast, "id": id}] for id in (None, 5, "", "a b", "é", "x" * 65, "x\n")), *([{**sast, "gate": g}] for g in (None, "x", [], "Coverage")), *([{**sast, "enabled": e}] for e in (None, 1, "true")),
            *([{**sast, "operator": o}] for o in (None, "below", ">")), *([{**sast, "threshold": t}] for t in (None, True, "1", -1, 0.5, 5000, 1e999, 10**400)), *([{**sast, "severity": s}] for s in ("high", 1, ["minor"])),
            *([{**cover, "threshold": t}] for t in (None, False, "80", -0.1, 100.1, 80.05, 1e999)), [{**cover, "severity": "minor"}], [{**cover, "operator": "more_than"}], [{**cover, "gate": "coverage_change", "operator": "below"}],
        ]:
            with self.assertRaises(HttpError, msg=str(bad)[:200]) as caught:
                gates.check_gates(bad)
            self.assertEqual(caught.exception.status, 400)


def sast(*severities):
    found = [finding(file="a.js", line=i + 1, severity=severity, category="security", title=f"t{i}", rule=f"R{i}", cwe=None, snippet=f"s{i}") for i, severity in enumerate(severities)]
    return mock.patch("openaunt.scanners.run.scan_sast", return_value={"findings": found, "skipped": [], "errors": []})


class GateTest(CoverageTestCase):
    def setUp(self):
        super().setUp()
        self.d, self.repo, self.coverage_url = self.opened()
        self.url = f"/repos/{self.repo['id']}"

    def results(self, query=""):
        return self.d.get(f"/gates/results?{query}")["results"]

    def put(self, *listed):
        full = [{"id": f"g{i}", "threshold": 0, **gate} for i, gate in enumerate(listed)]
        self.assertEqual(self.d.api("PUT", f"{self.url}/gates", {"gates": full})[0], 200)

    def evaluate(self, run):
        return self.d.api("POST", f"{self.url}/gates/evaluate", {"runId": run["id"]})

    def test_gates_are_stored_beside_the_settings(self):
        d, url = self.d, self.url
        d.api("PUT", f"{url}/config", {"coverageTarget": 90})
        shown = d.get(f"{url}/gates")
        self.assertEqual((shown["defaults"], shown["gates"]), (True, gates.default_gates(90)))
        gate = {"id": "mine", "gate": "ai", "enabled": False, "operator": "more_than", "threshold": 3, "severity": "major"}
        self.assertEqual(d.api("PUT", f"{url}/gates", {"gates": [gate]}), (200, {"gates": [gate], "defaults": False}))
        # Neither replaces the other.
        self.assertEqual(d.api("PUT", f"{url}/config", {"effort": "low"})[0], 200)
        self.assertEqual(d.get(f"{url}/gates"), {"gates": [gate], "defaults": False})
        self.assertNotIn("gates", d.get(f"{url}/config"))
        self.assertEqual(d.api("PUT", f"{url}/gates", {"gates": []}), (200, {"gates": [], "defaults": False}))
        self.assertEqual((d.get(f"{url}/config")["effort"], d.get(f"{url}/gates")), ("low", {"gates": [], "defaults": False}))
        for bad in [{}, {"gates": None}, {"gates": [{**gate, "x": 1}]}, {"gates": [], "defaults": True}]:
            self.assertEqual(d.api("PUT", f"{url}/gates", bad)[0], 400, bad)
        # A run in a repository with gates still starts, with none of this in its options.
        self.assertEqual(d.run(self.repo, {"kind": "secrets"})["options"], {"mode": "working", "exclude": []})
        self.assertFalse({"gates", "coverageTarget"} & d.run(self.repo, OFF)["options"].keys())

    def test_every_completed_scan_gets_a_result_that_later_changes_leave_alone(self):
        d, repo, url = self.d, self.repo, self.url
        with sast("critical", "major"):
            run = d.run(repo, OFF)
        [result] = self.results()
        self.assertEqual({key: value for key, value in result.items() if key not in ("id", "at", "gates")}, {
            "runId": run["id"], "commit": head(repo["path"]), "branch": run["branch"], "status": "failed", "repoId": repo["id"], "repoName": repo["name"], "counts": {"passed": 3, "failed": 1, "notApplicable": 2},
        })
        self.assertEqual([(line["gate"], line["status"], line["value"]) for line in result["gates"]], [("secrets", "passed", 0), ("sast", "failed", 1), ("iac", "passed", 0), ("sca", "not_applicable", None), ("supplychain", "passed", 0), ("ai", "not_applicable", None)])
        self.assertEqual(result["gates"][1], {"id": "sast", "gate": "sast", "status": "failed", "value": 1, "threshold": 0, "message": "1 open critical finding; the limit is 0."})
        self.assertEqual([d.get(f"{url}/scans")[key] for key in ("scans", "latest")][0][0]["gateStatus"], "failed")
        self.assertEqual(d.get(f"{url}/scans/{run['id']}/report")["scan"]["gateStatus"], "failed")

        # A dismissed finding does not count, once somebody asks again.
        [critical] = [f for f in run["findings"] if f["severity"] == "critical"]
        self.set_state(d, repo, [critical], "dismissed")
        self.assertEqual(self.results(), [result])
        status, answer = self.evaluate(run)
        self.assertEqual((status, answer["result"]["status"], answer["result"]["runId"], answer["result"]["gates"][1]["value"]), (201, "passed", run["id"], 0))
        self.assertEqual([r["id"] for r in self.results()], [answer["result"]["id"], result["id"]])
        self.assertEqual(d.get(f"{url}/scans/{run['id']}/report")["scan"]["gateStatus"], "passed")
        # And the next scan starts without it.
        self.set_state(d, repo, [critical], "false_positive")
        with sast("critical", "major"):
            d.run(repo, OFF)
        self.assertEqual(self.results()[0]["status"], "passed")

    def test_a_scanner_that_breaks_fails_its_gate(self):
        with mock.patch("openaunt.scanners.run.scan_iac", side_effect=OSError(13, "x", "C:/private")):
            run = self.d.run(self.repo, OFF)
        self.assertEqual(run["status"], "done")
        [result] = self.results()
        self.assertEqual((result["status"], [(line["gate"], line["message"]) for line in result["gates"] if line["status"] == "failed"]), ("failed", [("iac", "The scanner reported an error: This scanner failed; the terminal has the details.")]))

    def test_coverage_gates_need_an_upload_for_the_commit_of_the_scan(self):
        d, repo = self.d, self.repo
        self.put({"gate": "coverage", "threshold": 80}, {"gate": "coverage_change", "threshold": 5})
        self.upload(d, repo, lcov(a=900))
        commit_all(repo["path"], {"a.js": "two\n"})
        run = d.run(repo, OFF)
        [result] = self.results()
        self.assertEqual((result["status"], result["counts"]), ("not_judged", {"passed": 0, "failed": 0, "notApplicable": 2}))
        self.upload(d, repo, lcov(a=799))
        result = self.evaluate(run)[1]["result"]
        self.assertEqual([(line["status"], line["value"]) for line in result["gates"]], [("failed", 79.9), ("failed", -10.1)])
        # The newest one for the commit counts.
        self.upload(d, repo, lcov(a=800))
        d.run(repo, OFF)
        self.assertEqual([(line["status"], line["value"]) for line in self.results()[0]["gates"]], [("passed", 80.0), ("passed", 0.1)])

    def test_without_an_enabled_gate_a_scan_has_no_result(self):
        d, repo, url = self.d, self.repo, self.url
        self.put({"gate": "sast", "enabled": False})
        run = d.run(repo, OFF)
        self.assertEqual((self.results(), d.get(f"{url}/scans")["latest"]["gateStatus"], d.get(f"{url}/scans/{run['id']}/report")["scan"]["gateStatus"]), ([], None, None))
        self.assertEqual(self.evaluate(run)[0], 409)

    def test_what_can_be_evaluated_again(self):
        d, repo, url = self.d, self.repo, self.url
        secrets = d.run(repo, {"kind": "secrets"})
        self.assertEqual(self.results(), [])
        self.assertEqual(self.evaluate(secrets)[0], 404)
        with mock.patch("openaunt.ui.server.scan_everything", side_effect=OSError("x")):
            failed = d.run(repo, FULL)
        self.assertEqual((failed["status"], self.evaluate(failed)[0], self.results()), ("failed", 409, []))
        for bad in [{}, {"runId": 5}, {"runId": ""}, {"runId": secrets["id"], "more": 1}]:
            self.assertEqual(d.api("POST", f"{url}/gates/evaluate", bad)[0], 400, bad)
        self.assertEqual(d.api("POST", f"{url}/gates/evaluate", {"runId": "../x"})[0], 404)
        run = d.run(repo, OFF)
        for _ in range(MAX_RESULTS + 2):
            self.assertEqual(self.evaluate(run)[0], 201)
        self.assertEqual(len(self.results()), MAX_RESULTS)

    def test_a_result_that_cannot_be_stored_is_an_error_of_the_scan(self):
        with mock.patch.object(self.d.store, "add_gate_result", side_effect=PermissionError(13, "x")), mock.patch("openaunt.ui.store.SAVE_DELAY", 0):
            run = self.d.run(self.repo, OFF)
        self.assertEqual((run["status"], run["errors"]), ("done", ["The quality gates could not be evaluated; the terminal has the details."]))

    def test_results_are_filtered_and_paged(self):
        d, repo = self.d, self.repo
        other = d.add(self.temp_repo())

        def store(repo, i, status, gate, commit, age=0):
            run = stored_run(repo, id=upload_id(i), kind="review", options={"mode": "full", "exclude": []}, kinds=["sast"])
            d.store.save_run(run)
            line = {"id": gate, "gate": gate, "status": status, "value": 1, "threshold": 0, "message": "m"}
            d.store.add_gate_result(repo["id"], run["id"], {"id": upload_id(i), "runId": run["id"], "at": iso_date(now_ms() - age * DAY), "commit": commit, "branch": None, "status": "failed" if status == "failed" else "passed", "gates": [line]})

        for i in range(30):
            store(repo, i, "failed" if i % 3 == 0 else "passed", "sast", "ab" * 20, age=i)
            store(other, 100 + i, "not_applicable", "coverage", "cd" * 20 if i else None)
        page = d.get("/gates/results")
        self.assertEqual((page["page"], page["pages"], page["total"], len(page["results"])), (1, 2, 60, 50))
        self.assertEqual([page["results"][0]["id"], page["results"][-1]["id"]], [upload_id(129), upload_id(10)])
        self.assertEqual(len(self.results("page=2")), 10)
        today, before = iso_date(now_ms())[:10], iso_date(now_ms() - 9 * DAY)[:10]
        for query, total in {
            f"repo={repo['id']}": 30, "status=failed": 10, "status=passed": 50, "gate=coverage": 30, "gate=sast&status=failed": 10, "gate=ai": 0, "search=AB": 30, "search=%20cdcd": 29, "search=b": 0, "search=": 60,
            f"from={before}": 40, f"to={before}": 21, f"from={before}&to={before}": 1, f"from={today}&repo={repo['id']}": 1,
        }.items():
            self.assertEqual(d.get(f"/gates/results?{query}")["total"], total, query)
        self.assert_refused(d, "/gates/results", "status=x", "gate=x", "from=x", "to=1", "page=0", f"from={today}&to={before}")
        self.assertEqual(d.api("GET", "/gates/results?repo=0123456789abcdef")[0], 404)

    def test_results_go_with_their_run(self):
        store = Store(self.temp_dir())
        scan = {"kind": "review", "options": {"mode": "full"}, "kinds": ["sca"]}
        for i in range(52):
            run = stored_run({"id": "aa"}, id=upload_id(i), **scan)
            store.add_gate_result("aa", run["id"], {"id": new_run_id(), "at": "x", "status": "passed", "gates": [], "of": i})
            store.save_run(run)
        self.assertEqual([r["of"] for r in store.all_gate_results("aa")], list(range(51, 1, -1)))
        self.assertEqual(len(os.listdir(os.path.join(store._directory, "runs", "aa"))), 100)

    def test_the_endpoints_need_the_token_and_reading_changes_nothing(self):
        d, id = self.d, self.repo["id"]
        uploaded = self.upload(d, self.repo, lcov(a=1))["id"]
        d.run(self.repo, OFF)
        targets = [f"repos/{id}/coverage", f"repos/{id}/coverage/uploads", f"repos/{id}/coverage/uploads/{uploaded}/files", f"repos/{id}/gates", "gates/results"]
        routes = [(method, pattern) for method, pattern, _ in ui_server.ROUTES if re.search("/coverage|/gates", pattern)]
        self.assertEqual(len(targets), sum(method == "GET" for method, _ in routes))

        def files():
            return {path: os.stat(path).st_mtime_ns for folder, _, names in os.walk(d.home) for path in (os.path.join(folder, name) for name in names)}

        before = files()
        for target in targets:
            self.assertEqual(d.raw("GET", f"/api/{target}").status, 401, target)
            self.assertEqual(d.raw("GET", f"/api/{target}", {"X-OpenAunt-Token": d.token}).status, 200, target)
        for method, pattern in routes:
            self.assertEqual(d.api(method, re.sub(r"\(.*?\)", "0", pattern).removeprefix("/api"), {}, headers={})[0], 401, pattern)
        self.assertEqual(files(), before)


class CommandTest(CoverageTestCase):
    """In this process. test_cli.py starts it as a program."""

    def test_an_upload_of_the_command_is_seen_by_the_server(self):
        d, repo, url = self.opened()
        root = repo["path"]
        file = os.path.join(self.temp_dir(), "lcov.info")
        write(os.path.dirname(file), {"lcov.info": lcov(a=900)})
        said = []
        with mock.patch.dict(os.environ, {"OPENAUNT_HOME": d.home}), mock.patch.object(cli, "_out", said.append), mock.patch.object(cli, "_err", said.append):
            self.assertEqual(cli._coverage([file, "--repo", root]), 0)
            write(os.path.dirname(file), {"lcov.info": lcov(a=880)})
            self.assertEqual(cli._coverage([file, "--repo", root, "--commit", head(root)[:8], "--branch", "x/y"]), 0)
        self.assertEqual(said, [f"Coverage 90.0% (the first upload): 900 of 1000 lines, commit {head(root)[:12]}", f"Coverage 88.0% (-2 points since the last upload): 880 of 1000 lines, commit {head(root)[:12]}"])
        self.assertEqual([(u["source"], u["branch"], u["change"]) for u in d.get(f"{url}/uploads")["uploads"]], [("command", "x/y", -2.0), ("command", git(root, "branch", "--show-current").strip(), None)])


if __name__ == "__main__":
    unittest.main()
