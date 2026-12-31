"""Full scans in the dashboard: every scanner, the states of findings, the report of a scan and the inventories."""

import json
import os
import re
import threading
import unittest
from unittest import mock
from urllib.parse import quote

from openaunt.gitdiff import git
from openaunt.scanners.dependencies import QUERY_URL
from openaunt.scanners.run import KINDS
from openaunt.ui import server as ui_server
from openaunt.ui.store import Store
from test_gitdiff import write
from test_scanner_run import LODASH, MALWARE, PLANTED, Osv, advisory, npm_lock
from test_ui_server import SECRET, UiTestCase, fake_model, finding, no_model, stored_run

FULL = {"kind": "review", "mode": "full"}
OFF = {**FULL, "scanAiReview": False, "scanOsvLookup": False}
MODEL = [finding(file="app.py", line=4, title="No limit"), finding(file="app.py", line=4, category="security", title="Open door")]


class ScanTestCase(UiTestCase):
    def scanned(self, files=PLANTED, osv=None, **options):
        """A dashboard with a repository that was scanned, and the scan."""
        d = self.dashboard(make_stage=fake_model(MODEL), osv=osv or Osv(), **options)
        repo = d.add(self.temp_repo(files))
        return d, repo, d.run(repo, FULL)

    def set_state(self, d, repo, findings, state, **more):
        answer = d.api("PUT", f"/repos/{repo['id']}/findings/state", {"keys": [f["key"] for f in findings], "state": state, **more})
        self.assertEqual(answer, (200, {"updated": len({f["key"] for f in findings})}))

    def assert_refused(self, d, target, *queries, status=400):
        for query in queries:
            self.assertEqual(d.api("GET", f"{target}?{query}")[0], status, query)


def files_of(d, repo):
    return sorted(os.listdir(os.path.join(d.home, "runs", repo["id"])))


class FullScanTest(ScanTestCase):
    def test_a_scan_runs_every_scanner_and_stores_what_they_find_by_kind(self):
        d, repo, run = self.scanned()
        self.assertEqual((run["status"], run["errors"], run["errorsByKind"], sorted(run["kinds"])), ("done", [], {}, sorted(KINDS)))
        self.assertEqual({f["kind"] for f in run["findings"]}, set(KINDS))
        self.assertTrue(all(re.fullmatch("[0-9a-f]{16}", f["key"]) for f in run["findings"]))
        self.assertEqual(run["risk"], "High")
        for part in ["Scanning every file", "Analysing", "Checking infra", "Reading the dep", "Listing", "Measuring", "documentation", "dead code", "duplicated", "Reviewing app.py"]:
            self.assertTrue(any(part in line for line in run["progress"]), part)
        self.assertEqual(files_of(d, repo), [f"{run['id']}.assets.json", f"{run['id']}.components.json", f"{run['id']}.gates.json", f"{run['id']}.json"])
        # What is large is not in the run.
        self.assertFalse({"components", "assets"} & run.keys())

    def test_without_the_review_no_model_is_called_and_no_key_needed_and_without_the_lookup_nothing_is_sent(self):
        d = self.dashboard(make_stage=no_model)
        repo = d.add(self.temp_repo(PLANTED))
        url = f"/repos/{repo['id']}"
        preview = d.get(f"{url}/full-preview")
        self.assertEqual([preview[key] for key in ("aiReview", "osvLookup", "osvPackages")], [True, True, 4])
        with mock.patch.dict(os.environ):
            os.environ.pop("ANTHROPIC_API_KEY", None)
            run = d.run(repo, OFF)
        self.assertEqual((run["status"], run["errors"]), ("done", []))
        self.assertEqual({f["kind"] for f in run["findings"]}, set(KINDS) - {"ai", "sca"})
        self.assertFalse([line for line in run["progress"] if "model" in line or "Claude" in line or "Sending" in line])
        self.assertEqual((run["options"]["scanAiReview"], run["options"]["scanOsvLookup"]), (False, False))
        # From the settings, and a request that says otherwise.
        d.api("PUT", f"{url}/config", {"scanAiReview": False, "scanOsvLookup": False, "exclude": ["package-lock.json"]})
        preview = d.get(f"{url}/full-preview")
        self.assertEqual([preview[key] for key in ("aiReview", "osvLookup", "osvPackages")], [False, False, 0])
        self.assertEqual(d.run(repo, FULL)["errors"], [])
        run = d.run(repo, {**FULL, "scanAiReview": True})
        self.assertEqual((run["status"], list(run["errorsByKind"])), ("done", ["ai"]))
        for bad in [{**FULL, "scanAiReview": "no"}, {**FULL, "scanOsvLookup": None}, {"kind": "review", "scanAiReview": True}, {"kind": "secrets", "scanOsvLookup": True}]:
            self.assertEqual(d.api("POST", f"{url}/runs", bad)[0], 400, bad)
        # Other runs do not get the two settings.
        self.assertNotIn("scanAiReview", d.run(repo, {"kind": "review"})["options"])

    def test_a_scanner_that_fails_is_an_error_of_its_kind_and_the_others_go_on(self):
        with mock.patch("openaunt.scanners.run.scan_sast", side_effect=OSError(13, "x", "C:/private")):
            d, repo, run = self.scanned()
        self.assertEqual((run["status"], run["errorsByKind"]), ("done", {"sast": ["This scanner failed; the terminal has the details."]}))
        self.assertEqual(run["errors"], ["sast: This scanner failed; the terminal has the details."])
        self.assertEqual({f["kind"] for f in run["findings"]}, set(KINDS) - {"sast"})
        report = d.get(f"/repos/{repo['id']}/scans/{run['id']}/report")
        self.assertEqual({entry["kind"] for entry in report["kinds"] if entry["status"] == "failed"}, {"sast"})
        with mock.patch("openaunt.ui.server.scan_everything", side_effect=OSError("x")):
            self.assertEqual(d.run(repo, FULL)["status"], "failed")

    def test_current_findings_are_of_the_newest_scan_with_an_answer_and_runs_on_changes_add_to_them(self):
        d, repo, _ = self.scanned()

        def kinds():
            return {f["kind"] for f in d.get("/findings")["findings"]}

        self.assertEqual(kinds(), set(KINDS))
        with mock.patch("openaunt.scanners.run.scan_sast", side_effect=OSError("x")):
            d.run(repo, FULL)
        self.assertEqual(kinds(), set(KINDS))
        # A review of changes and a secrets run on them: first there are none, then one that repeats a line.
        before = d.get("/findings")["findings"]
        for kind in ["review", "secrets"]:
            d.run(repo, {"kind": kind})
            self.assertEqual(d.get("/findings")["findings"], before)
        write(repo["path"], {"new.js": f'key = "{SECRET}"\n', "app.py": PLANTED["app.py"] + "# more\n"})
        d.run(repo, {"kind": "review"})
        d.run(repo, {"kind": "secrets"})
        after = d.get("/findings")["findings"]
        self.assertEqual(([(f["kind"], f["file"]) for f in after if f["key"] not in {f["key"] for f in before}], len(after)), ([("secrets", "new.js")], len(before) + 1))
        # One of every file, and a newer scan, take their place.
        d.store.save_run(stored_run(repo, options={"mode": "full", "exclude": []}))
        self.assertEqual(kinds(), set(KINDS) - {"secrets"})

        def of_kind(kind):
            return [f for f in d.get("/findings")["findings"] if f["kind"] == kind]

        # One without the review and the lookup has no answer about these two kinds, so what an earlier one said stays. For the others it has one.
        earlier = {kind: of_kind(kind) for kind in ("ai", "sca")}
        write(repo["path"], {"Dockerfile": "FROM python:3.12\nUSER nobody\nCMD python app.py\n"})
        newest = d.run(repo, OFF)
        self.assertEqual(kinds(), {f["kind"] for f in newest["findings"]} | {"ai", "sca"})
        self.assertLess({"ai", "sca"}, kinds())
        self.assertEqual({kind: of_kind(kind) for kind in earlier}, earlier)
        self.assertEqual(sorted(f["key"] for f in of_kind("iac")), sorted(f["key"] for f in newest["findings"] if f["kind"] == "iac"))
        # The next one with an answer takes their place, also when it is that there is nothing.
        d.store.save_run(stored_run(repo, kind="review", options=newest["options"] | {"scanAiReview": True, "scanOsvLookup": True}, kinds=list(KINDS), errorsByKind={}, skippedByKind={}, facts={}, usedModel=True))
        self.assertEqual(kinds(), set())

    def test_runs_from_before_kinds_can_be_read(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        old = finding(category="security", title="hole")
        review = stored_run(repo, id="20260101T000000000Z-00000000", kind="review", options={"mode": "full", "exclude": []}, findings=[old, finding(category="quality")], errors=["part"], commit="a" * 40, totals={"files": 1, "bytes": 4, "lines": 2, "skipped": {"binary": 1}})
        secrets = stored_run(repo, id="20260101T000000001Z-00000000", findings=[finding(severity="critical", fingerprint="f:1", title="token")])
        for run in (review, secrets):
            write(d.home, {f"runs/{repo['id']}/{run['id']}.json": json.dumps(run)})
        self.assertEqual([[f["kind"] for f in d.get(f"/runs/{repo['id']}/{run['id']}")["run"]["findings"]] for run in (review, secrets)], [["ai", "ai"], ["secrets"]])
        current = d.get("/findings")["findings"]
        self.assertEqual([f["kind"] for f in current], ["secrets", "ai", "ai"])
        # They can have a state too.
        self.set_state(d, repo, [f for f in current if f["title"] == "hole"], "dismissed")
        self.assertEqual(d.get("/findings")["total"], 2)
        [scan] = d.get(f"/repos/{repo['id']}/scans")["scans"]
        self.assertEqual((scan["securityCount"], scan["qualityCount"]), (0, 1))
        report = d.get(f"/repos/{repo['id']}/scans/{review['id']}/report")
        self.assertEqual((report["totals"], report["scan"]["errors"], report["scan"]["files"], report["scan"]["reviewed"]), ({"security": 0, "quality": 1}, {"ai": ["part"]}, None, {"files": 1, "lines": 2, "skipped": 1}))
        self.assertEqual({entry["status"] for entry in report["kinds"] if entry["kind"] != "ai"}, {"off"})
        self.assertEqual(d.api("GET", f"/repos/{repo['id']}/scans/{review['id']}/packages")[0], 404)
        # Nor is it a scan for the inventories.
        self.assertEqual(d.get("/sbom/summary")["repositories"], {"scanned": 0, "registered": 1, "oldestScanAt": None, "newestScanAt": None})

    def test_the_cap_keeps_the_newest_completed_scan_with_its_lists_and_deletes_those_of_older_ones(self):
        store = Store(self.temp_dir())
        repo = {"id": "aa"}

        def save(i, **over):
            run = stored_run(repo, id=f"20260101T000000{i:03}Z-00000000", **over)
            if over.get("kinds"):
                store.save_part(run, "components", [{"i": i}])
                store.save_part(run, "assets", [])
            store.save_run(run)
            return run["id"]

        scan = {"kind": "review", "options": {"mode": "full"}, "kinds": ["sca"]}
        old, newest = save(0, **scan), save(1, **scan)
        failed = save(2, **scan, status="failed")
        for i in range(3, 60):
            save(i, kind="review" if i % 2 else "secrets")
        self.assertEqual(store.newest_scan("aa")["id"], newest)
        self.assertEqual([run["id"] for run in store.runs("aa")][50:], [newest])
        self.assertEqual((store.read_part("aa", newest, "components"), store.read_part("aa", newest, "assets")), ([{"i": 1}], []))
        for id in (old, failed):
            self.assertIsNone(store.read_part("aa", id, "components"))
        names = os.listdir(os.path.join(store._directory, "runs", "aa"))
        self.assertEqual(len(names), 53)

    def test_the_lists_are_there_when_the_scan_is_shown_as_done_and_a_failure_to_save_them_fails_the_run(self):
        d, repo, _ = self.scanned()
        with mock.patch.object(d.store, "save_part", side_effect=PermissionError(13, "x")), mock.patch("openaunt.ui.store.SAVE_DELAY", 0):
            run = d.run(repo, OFF)
        self.assertEqual((run["status"], run["errors"]), ("failed", ["The run failed; the terminal has the details."]))
        self.assertEqual(d.get("/sbom/summary")["components"], 4)


class StateTest(ScanTestCase):
    def test_a_state_is_set_remembered_by_the_next_scan_and_cleared(self):
        d, repo, run = self.scanned()
        url = f"/repos/{repo['id']}"
        [sast] = [f for f in run["findings"] if f["kind"] == "sast"]
        [secret] = [f for f in run["findings"] if f["kind"] == "secrets"]
        self.set_state(d, repo, [sast], "dismissed", reason="accepted_risk", note="<b>later</b>\n\u202e")
        self.set_state(d, repo, [secret], "false_positive")

        def listed(id, state):
            return d.get(f"{url}/scans/{id}/findings?state={state}")["findings"]

        [shown] = listed(run["id"], "dismissed")
        self.assertRegex(shown.pop("stateAt"), r"\A\d{4}-.*Z\Z")
        self.assertEqual(shown, {**sast, "state": "dismissed", "reason": "accepted_risk", "note": "<b>later</b>\n\u202e"})
        self.assertEqual([(f["key"], f["state"], f["reason"], f["note"]) for f in listed(run["id"], "false_positive")], [(secret["key"], "false_positive", None, None)])
        self.assertFalse({sast["key"], secret["key"]} & {f["key"] for f in listed(run["id"], "open")})

        # Another scan, of files with lines above.
        root = repo["path"]
        write(root, {"app.py": "# more\n\n" + PLANTED["app.py"]})
        git(root, "commit", "-am", "more")
        again = d.run(repo, FULL)
        self.assertEqual([(f["key"], f["line"]) for f in listed(again["id"], "dismissed")], [(sast["key"], sast["line"] + 2)])
        # In a file of its own.
        with open(os.path.join(d.home, "states", f"{repo['id']}.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f).keys(), {sast["key"], secret["key"]})

        self.set_state(d, repo, [sast, secret, sast], "open")
        self.assertEqual((listed(again["id"], "dismissed"), len(listed(again["id"], "open"))), ([], len(again["findings"])))

    def test_only_open_findings_count_wherever_current_ones_are_shown(self):
        d, repo, run = self.scanned()
        url = f"/repos/{repo['id']}"
        everything = len(run["findings"])
        security = everything - 6
        [scan] = d.get(f"{url}/scans")["scans"]
        self.assertEqual((scan["securityCount"], scan["qualityCount"], sum(scan["counts"].values()), scan["risk"]), (security, 6, everything, "High"))

        gone = [f for f in run["findings"] if f["severity"] == "critical" or f["kind"] == "complexity"]
        self.assertGreater(len(gone), 2)
        self.set_state(d, repo, gone, "false_positive")
        left = everything - len(gone)
        latest = d.get(f"{url}/scans")["latest"]
        self.assertEqual((latest["securityCount"] + latest["qualityCount"], latest["qualityCount"], latest["counts"]["critical"], latest["risk"]), (left, 5, 0, "Medium"))
        current = d.get("/findings")
        self.assertEqual((current["total"], len(current["findings"])), (left, left))
        self.assertFalse({f["key"] for f in gone} & {f["key"] for f in current["findings"]})
        overview = d.get("/overview")
        self.assertEqual((sum(overview["findings"].values()), overview["secrets"], overview["topRepositories"][0]["findings"]), (left, 0, left))
        for format in ["md", "html"]:
            text = d.raw("GET", f"/api/report?format={format}", {"X-OpenAunt-Token": d.token}).text
            self.assertIn(f"Open findings: {left}.", text)
        report = d.get(f"{url}/scans/{run['id']}/report")
        self.assertEqual((sum(report["totals"].values()), sum(entry["open"] for entry in report["kinds"]), sum(entry["falsePositives"] for entry in report["kinds"])), (left, left, len(gone)))
        # What the run itself found does not change.
        self.assertEqual(d.get(f"/runs/{repo['id']}/{run['id']}")["run"], run)

    def test_states_are_checked(self):
        d = self.dashboard()
        repo, other = d.add(self.temp_repo()), d.add(self.temp_repo())
        url, key = f"/repos/{repo['id']}/findings/state", "0" * 16
        for bad in [
            {}, {"keys": [key]}, {"state": "dismissed"}, {"keys": [], "state": "dismissed"}, {"keys": key, "state": "dismissed"}, {"keys": ["x"], "state": "dismissed"}, {"keys": [5], "state": "dismissed"}, {"keys": ["../" + key], "state": "open"},
            {"keys": [key], "state": "closed"}, {"keys": [key], "state": None}, {"keys": [key], "state": ["open"]}, {"keys": [key], "state": "dismissed", "reason": "because"}, {"keys": [key], "state": "dismissed", "reason": {}},
            {"keys": [key], "state": "dismissed", "note": "x" * 501}, {"keys": [key], "state": "dismissed", "note": 5}, {"keys": [key], "state": "open", "reason": "other"}, {"keys": [key], "state": "open", "note": ""}, {"keys": [key], "state": "dismissed", "more": 1},
            {"keys": [f"{i:016x}" for i in range(501)], "state": "dismissed"},
        ]:
            self.assertEqual(d.api("PUT", url, bad)[0], 400, bad)
        self.assertEqual(d.store.states(repo["id"]), {})
        many = [f"{i:016x}" for i in range(500)]
        self.assertEqual(d.api("PUT", url, {"keys": many, "state": "dismissed", "note": "\ud83d" + "é" * 499}), (200, {"updated": 500}))
        self.assertEqual((len(d.store.states(repo["id"])), d.store.states(other["id"])), (500, {}))
        self.assertEqual(d.api("PUT", "/repos/0123456789abcdef/findings/state", {"keys": [key], "state": "open"})[0], 404)
        self.assertEqual(d.api("PUT", url, {"keys": [key], "state": "open"}, headers={})[0], 401)
        self.assertEqual(d.api("GET", url)[0], 405)

    def test_states_and_lists_go_with_the_repository(self):
        d, repo, run = self.scanned()
        self.set_state(d, repo, run["findings"], "dismissed")
        self.assertEqual(d.api("DELETE", f"/repos/{repo['id']}")[0], 200)
        self.assertEqual((files_of(d, repo), os.listdir(os.path.join(d.home, "states"))), ([f"{run['id']}.gates.json", f"{run['id']}.json"], []))
        d.add(repo["path"])
        self.assertEqual(d.get("/findings")["total"], len(run["findings"]))
        # Without its lists, until the next scan.
        self.assertEqual((d.get("/sbom/components")["total"], d.get("/sbom/repos")["repositories"][0]["packageVersions"]), (0, None))
        self.assertEqual(d.api("GET", f"/repos/{repo['id']}/scans/{run['id']}/packages")[0], 404)
        d.run(repo, OFF)
        self.assertEqual(d.get("/sbom/components")["total"], 4)

    def test_changes_that_come_together_are_all_kept(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        threads = [threading.Thread(target=d.api, args=("PUT", f"/repos/{repo['id']}/findings/state", {"keys": [f"{i:016x}"], "state": "dismissed"})) for i in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(d.store.states(repo["id"])), 16)


class ReportTest(ScanTestCase):
    def test_the_report_has_one_entry_for_each_kind(self):
        d, repo, run = self.scanned()
        [licence] = [f for f in run["findings"] if f["kind"] == "licence"]
        self.set_state(d, repo, [licence], "dismissed")
        report = d.get(f"/repos/{repo['id']}/scans/{run['id']}/report")
        entries = {entry["kind"]: entry for entry in report["kinds"]}
        self.assertEqual(list(entries), list(KINDS))
        self.assertEqual(entries["sca"], {"kind": "sca", "status": "done", "open": 2, "bySeverity": {"critical": 1, "major": 1, "minor": 0}, "falsePositives": 0, "dismissed": 0, "extra": {"healthyPackages": 2}})
        self.assertEqual((entries["licence"]["open"], entries["licence"]["dismissed"], entries["licence"]["extra"]), (0, 1, {"packages": 4}))
        self.assertEqual(entries["crypto"]["extra"], {"byRating": {"fix-now": 1, "plan-migration": 0, "not-assessed": 0, "no-issue": 0}, "callSites": 1})
        self.assertEqual([entries[kind]["extra"] for kind in ("secrets", "sast", "iac", "ai")], [{}] * 4)
        # Secrets, static analysis, infrastructure, two packages, the supply chain, cryptography and one of the model; four of quality and the other one.
        self.assertEqual(report["totals"], {"security": 8, "quality": 6})
        scan = report["scan"]
        self.assertEqual([scan[key] for key in ("runId", "status", "commit", "startedAt", "finishedAt", "files", "errors")], [run["id"], "done", run["commit"], run["startedAt"], run["finishedAt"], 6, {}])
        self.assertEqual((scan["reviewed"]["files"], scan["lines"] > 90, scan["options"]), (5, True, run["options"]))

        off = d.run(repo, OFF)
        entries = {entry["kind"]: entry for entry in d.get(f"/repos/{repo['id']}/scans/{off['id']}/report")["kinds"]}
        self.assertEqual((entries["ai"]["status"], entries["sca"]["status"], entries["sca"]["extra"]), ("off", "off", {"healthyPackages": None}))
        secrets = d.run(repo, {"kind": "secrets"})
        for name in ["report", "findings", "packages", "licences"]:
            for id in [secrets["id"], "20260101T000000000Z-00000000", "0"]:
                self.assertEqual(d.api("GET", f"/repos/{repo['id']}/scans/{id}/{name}")[0], 404, name)

    def test_findings_are_filtered_grouped_searched_sorted_and_paged(self):
        many = [finding(file=f"f{i:03}.py", line=i, severity="minor", category="quality", title=f"Undocumented function f{i:03}", rule="OC-DOC-001") for i in range(230)]
        rules = [finding(file="z.py", severity="minor", category="security", title=f"Rule {i:02}", rule=f"R{i:02}", cwe="CWE-1", snippet="x") for i in range(60)]
        with mock.patch("openaunt.scanners.run.scan_docstrings", return_value={"findings": many, "skipped": [], "errors": []}), mock.patch("openaunt.scanners.run.scan_iac", return_value={"findings": rules, "skipped": [], "errors": []}):
            d, repo, run = self.scanned()
        url = f"/repos/{repo['id']}/scans/{run['id']}/findings"

        def ask(query):
            return d.get(f"{url}?{query}")

        first = ask("kind=docstrings")
        self.assertEqual((first["page"], first["pages"], first["total"], len(first["findings"])), (1, 3, 230, 100))
        self.assertEqual((first["findings"][0]["file"], first["findings"][0]["state"], len(first["findings"][0]["key"])), ("f000.py", "open", 16))
        self.assertEqual((len(ask("kind=docstrings&page=3")["findings"]), ask("kind=docstrings&page=99")["page"]), (30, 3))
        self.assertEqual(ask("kind=docstrings&sort=-file")["findings"][0]["file"], "f229.py")
        self.assertEqual(ask("kind=docstrings&search=F01")["total"], 10)
        self.assertEqual(ask("search=oc-doc-001")["total"], 230)
        self.assertEqual({f["kind"] for f in ask("search=dockerfile")["findings"]}, set())
        self.assertEqual(ask("")["total"], len(run["findings"]))
        self.assertEqual(ask("")["findings"][0]["severity"], "critical")

        groups = ask("group=rule&kind=docstrings")
        [group] = groups["groups"]
        self.assertEqual((groups["total"], group["rule"], group["title"], group["cwe"], group["severity"], group["count"], len(group["findings"])), (1, "OC-DOC-001", "Undocumented function", None, "minor", 230, 100))
        self.assertEqual(ask("rule=OC-DOC-001")["total"], 230)
        iac = ask("group=rule&kind=iac")
        self.assertEqual((iac["total"], iac["pages"], len(iac["groups"]), iac["groups"][0]["cwe"]), (60, 2, 50, "CWE-1"))
        self.assertEqual(ask("group=rule&kind=iac&sort=-title")["groups"][0]["title"], "Rule 59")
        self.assertEqual(ask("group=rule&kind=iac&search=R0")["total"], 10)
        self.assertEqual(ask("group=rule&search=f01&kind=docstrings")["groups"][0]["count"], 10)
        order = [(g["severity"], g["count"]) for g in ask("group=rule")["groups"]]
        self.assertEqual(order, sorted(order, key=lambda g: (["critical", "major", "minor"].index(g[0]), -g[1])))
        self.assertEqual(ask("group=rule&sort=-count")["groups"][0]["count"], 230)
        # Those whose scanner gives no rule.
        names = {g["kind"]: (g["rule"], g["title"]) for g in ask("group=rule")["groups"]}
        self.assertEqual({kind: names[kind] for kind in ("secrets", "licence", "crypto", "complexity")}, {"secrets": ("github-token", "GitHub token"), "licence": ("GPL-3.0-only", "Licence to check: GPL-3.0-only"), "crypto": ("OC-CRYPTO-001", "Broken hash function"), "complexity": ("complexity", "Complex function")})
        self.assertEqual({(g["rule"], g["title"]) for g in ask("group=rule&kind=sca")["groups"]}, {(LODASH, "About lodash"), (MALWARE, "Steals tokens")})
        self.assertEqual({(g["rule"], g["title"]) for g in ask("group=rule&kind=ai")["groups"]}, {("bug", "Bug"), ("security", "Security problem")})
        self.assert_refused(d, url, "kind=x", "state=x", "group=file", "sort=x", "sort=count", "page=0", "page=x")


class PackageTest(ScanTestCase):
    def test_packages_are_listed_by_version_with_their_advisories(self):
        osv = Osv({"lodash": [LODASH, "GHSA-2222"], "evil": [MALWARE]}, {**Osv().records, "GHSA-2222": advisory("GHSA-2222", "lodash", database_specific={"severity": "CRITICAL"})})
        second = npm_lock(("lodash", "4.17.20", "MIT", {}), ("lodash-es", "1.0.0", "MIT", {}))
        d, repo, run = self.scanned({**PLANTED, "web/package-lock.json": second}, osv)
        url = f"/repos/{repo['id']}/scans/{run['id']}/packages"
        shown = d.get(url)
        self.assertEqual([(p["name"], p["severity"], p["vulnerabilities"]) for p in shown["packages"]], [("lodash", "critical", 2), ("evil", "critical", 1)])
        lodash = shown["packages"][0]
        advisories = lodash.pop("advisories")
        self.assertEqual(lodash, {
            "ecosystem": "npm", "name": "lodash", "version": "4.17.20", "file": "package-lock.json", "line": lodash["line"], "files": ["package-lock.json", "web/package-lock.json"], "fileCount": 2, "dev": False, "direct": True,
            "source": "registry", "licence": "MIT", "licenceClass": "permissive", "severity": "critical", "vulnerabilities": 2, "malicious": False, "fixedVersion": "4.17.21",
        })
        self.assertEqual([(a["id"], a["severity"], a["state"], a["fixed"]) for a in advisories], [("GHSA-2222", "critical", "open", ["4.17.21"]), (LODASH, "major", "open", ["4.17.21"])])
        # The key is that of the finding.
        self.assertLessEqual({a["key"] for a in advisories}, {f["key"] for f in run["findings"]})
        self.assertEqual((shown["page"], shown["pages"], shown["total"], shown["lookedUp"]), (1, 1, 2, True))

        def names(query):
            return [p["name"] for p in d.get(f"{url}?{query}")["packages"]]

        self.assertEqual(names("tab=healthy"), ["copied", "fine", "lodash-es"])
        self.assertEqual(names("tab=healthy&sort=-name"), ["lodash-es", "fine", "copied"])
        self.assertEqual((names("search=cve-2021-23337"), names("search=WEB/"), names("sort=vulnerabilities")), (["lodash"], ["lodash"], ["evil", "lodash"]))
        self.set_state(d, repo, [a for a in advisories if a["id"] == "GHSA-2222"], "dismissed")
        [lodash] = d.get(f"{url}?search=lodash")["packages"]
        self.assertEqual((lodash["severity"], lodash["vulnerabilities"], [a["state"] for a in lodash["advisories"]]), ("major", 1, ["open", "dismissed"]))
        self.set_state(d, repo, advisories, "false_positive")
        self.assertEqual((names(""), names("tab=dismissed")), (["evil"], ["lodash"]))
        self.assert_refused(d, url, "tab=x", "sort=x", "page=0")
        off = d.run(repo, OFF)
        self.assertFalse(d.get(f"/repos/{repo['id']}/scans/{off['id']}/packages")["lookedUp"])

    def test_pages_have_100_packages(self):
        lock = npm_lock(*[(f"p{i:03}", "1.0.0", "GPL-3.0-only", {}) for i in range(150)])
        d, repo, run = self.scanned({"package-lock.json": lock}, Osv({"x": []}, {}))
        for target, name in [("packages?tab=healthy", "packages"), ("licences?tab=attention", "licences")]:
            page = d.get(f"/repos/{repo['id']}/scans/{run['id']}/{target}&page=2")
            self.assertEqual((page["page"], page["pages"], page["total"], [p["name"] for p in page[name]][::49]), (2, 2, 150, ["p100", "p149"]))
        self.assertEqual(len(d.get("/sbom/components?page=2")["components"]), 50)
        self.assertEqual(len(d.get(f"/sbom/repos/{repo['id']}")["packages"]), 100)
        self.assertEqual(len(d.get("/sbom/search?package=p")["matches"]), 100)

    def test_licences_are_listed_with_their_state(self):
        text = "See the file " + "x" * 150
        lock = npm_lock(("odd", "1.0.0", text, {}), ("gpl", "1.0.0", "GPL-3.0-only", {}), ("mit", "1.0.0", "MIT", {"dev": True}))
        d, repo, run = self.scanned({"package-lock.json": lock, "requirements.txt": "flask==3.0.0\n"}, Osv({"x": []}, {}))
        url = f"/repos/{repo['id']}/scans/{run['id']}/licences"
        shown = d.get(url)
        self.assertEqual([p["name"] for p in shown["licences"]], ["gpl", "odd"])
        gpl, odd = shown["licences"]
        self.assertEqual((odd["licence"], odd["licenceTruncated"], odd["licenceClass"]), (text[:119] + "…", True, "unknown"))
        self.assertEqual([gpl[key] for key in ("version", "licence", "licenceTruncated", "licenceClass", "state", "dev", "file")], ["1.0.0", "GPL-3.0-only", False, "copyleft", "open", False, "package-lock.json"])
        self.assertIn("copyleft", gpl["why"])
        healthy = d.get(f"{url}?tab=healthy")["licences"]
        self.assertEqual([(p["name"], p["licence"], p["state"], p["key"]) for p in healthy], [("flask", None, None, None), ("mit", "MIT", None, None)])
        self.set_state(d, repo, [gpl], "dismissed", reason="accepted_risk")
        self.assertEqual([p["name"] for p in d.get(url)["licences"]], ["odd"])
        [gone] = d.get(f"{url}?tab=dismissed")["licences"]
        self.assertEqual((gone["name"], gone["state"], gone["reason"]), ("gpl", "dismissed", "accepted_risk"))
        self.assertEqual([p["name"] for p in d.get(f"{url}?search=GPL-3&tab=dismissed&sort=-licence")["licences"]], ["gpl"])
        self.assert_refused(d, url, "tab=vulnerable", "sort=severity")


class InventoryTest(ScanTestCase):
    """Two scanned repositories that share a package and an algorithm, and one that was never scanned."""

    def setUp(self):
        super().setUp()
        records = {**Osv().records, "GHSA-3333": advisory("GHSA-3333", "@scope/pkg", published="2026-12-01T23:59:59.5Z", aliases=[])}
        self.osv = Osv({"lodash": [LODASH], "evil": [MALWARE], "@scope/pkg": ["GHSA-3333"]}, records)
        self.d, self.one, self.first = self.scanned(PLANTED, self.osv)
        rsa = "from cryptography.hazmat.primitives.asymmetric import rsa\nimport hashlib\nkey = rsa.generate_private_key(65537, 4096)\nhashlib.md5(b'x')\nhashlib.sha256(b'x')\n"
        lock = npm_lock(("lodash", "4.17.21", "MIT", {}), ("@scope/pkg", "1.0.0", "Apache-2.0", {}))
        self.osv.found["lodash"] = []
        self.two = self.d.add(self.temp_repo({"keys.py": rsa, "tests/test_keys.py": "import hashlib\nhashlib.md5(b'x')\n", "package-lock.json": lock, "requirements.txt": "lodash==1.0\n"}))
        self.second = self.d.run(self.two, {**FULL, "scanAiReview": False})
        self.three = self.d.add(self.temp_repo())

    def names(self, answer, list, key="name"):
        return [row[key] for row in answer[list]]

    def test_the_components_of_all_repositories(self):
        d, (one, two, three) = self.d, (self.one, self.two, self.three)
        self.assertEqual(d.get("/sbom/summary"), {
            "components": 6, "versions": 7, "vulnerable": 3, "advisories": 3, "notLookedUp": None, "lookedUp": 2, "ecosystems": [{"ecosystem": "PyPI", "components": 1}, {"ecosystem": "npm", "components": 5}],
            "repositories": {"scanned": 2, "registered": 3, "oldestScanAt": self.first["finishedAt"], "newestScanAt": self.second["finishedAt"]},
        })
        shown = d.get("/sbom/components")
        self.assertEqual((self.names(shown, "components"), shown["total"]), (["@scope/pkg", "copied", "evil", "fine", "lodash", "lodash"], 6))
        [lodash] = d.get("/sbom/components?search=lodash&sort=-ecosystem")["components"][:1]
        self.assertEqual(lodash, {"ecosystem": "npm", "name": "lodash", "versions": ["4.17.20", "4.17.21"], "versionCount": 2, "licences": ["MIT"], "licenceCount": 1, "licenceClasses": ["permissive"], "severity": "major", "level": "high", "vulnerabilities": 1, "malicious": False, "repositories": 2, "relations": ["direct"], "standings": ["permissive"], "resolvedVersions": 0})
        self.assertEqual(self.names(d.get("/sbom/components?sort=severity"), "components")[:3], ["evil", "@scope/pkg", "lodash"])
        self.assertEqual(self.names(d.get("/sbom/components?sort=-repositories"), "components")[0], "lodash")
        self.assert_refused(d, "/sbom/components", "sort=x", "page=0")

        detail = d.get("/sbom/components/npm/lodash")
        self.assertEqual((detail["licences"], detail["licenceClasses"], detail["versions"][0]["licenceClasses"]), (["MIT"], ["permissive"], ["permissive"]))
        self.assertEqual([(c["licences"], c["licenceClasses"]) for name in ("copied", "PyPI") for c in d.get(f"/sbom/components?search={name}")["components"]], [(["GPL-3.0-only"], ["copyleft"]), ([], [])])
        self.assertEqual([(v["version"], v["repositories"], [a["id"] for a in v["vulnerabilities"]]) for v in detail["versions"]], [("4.17.20", 1, [LODASH]), ("4.17.21", 1, [])])
        self.assertEqual([(r["repoId"], r["runId"], [(m["file"], m["version"], m["direct"]) for m in r["manifests"]]) for r in detail["repositories"]], [(one["id"], self.first["id"], [("package-lock.json", "4.17.20", True)]), (two["id"], self.second["id"], [("package-lock.json", "4.17.21", True)])])
        for name in ["@scope/pkg", quote("@scope/pkg", safe="")]:
            self.assertEqual(d.get(f"/sbom/components/npm/{name}")["name"], "@scope/pkg")
        for name in ["npm/none", "PyPI/copied", "npm/..%2f..%2fx"]:
            self.assertEqual(d.api("GET", f"/sbom/components/{name}")[0], 404)

        rows = d.get("/sbom/repos")["repositories"]
        self.assertEqual([(r["repoId"], r["packageVersions"], r["components"], r["ecosystems"], r["vulnerable"], r["scannedAt"]) for r in rows], [
            (one["id"], 4, 4, ["npm"], 2, self.first["finishedAt"]), (two["id"], 3, 3, ["PyPI", "npm"], 1, self.second["finishedAt"]), (three["id"], None, None, [], None, None),
        ])
        self.assertEqual([r["versionsByEcosystem"] for r in rows], [{"npm": 4}, {"PyPI": 1, "npm": 2}, {}])
        self.assertEqual(self.names(d.get("/sbom/repos?sort=packageVersions"), "repositories", "repoId"), [three["id"], two["id"], one["id"]])
        own = d.get(f"/sbom/repos/{two['id']}?sort=severity")
        self.assertEqual((own["repository"], [(p["ecosystem"], p["name"], p["severity"]) for p in own["packages"]]), (rows[1], [("npm", "@scope/pkg", "major"), ("PyPI", "lodash", None), ("npm", "lodash", None)]))
        self.assertEqual(d.get(f"/sbom/repos/{three['id']}")["packages"], [])
        self.assertEqual(d.api("GET", "/sbom/repos/0123456789abcdef")[0], 404)

        # A dismissed advisory is not open in that repository.
        [found] = [f for f in self.first["findings"] if f.get("package") == "lodash"]
        self.set_state(d, one, [found], "dismissed")
        self.assertEqual((d.get("/sbom/summary")["vulnerable"], d.get("/sbom/components?search=lodash&sort=-ecosystem")["components"][0]["severity"]), (2, None))

    def test_searching_for_a_package_or_an_advisory(self):
        d, one, two = self.d, self.one, self.two
        asked = len(self.osv.asked)

        def search(query):
            answer = d.get(f"/sbom/search?{query}")
            self.assertEqual(answer["repositories"], len({m["repoId"] for m in answer["matches"]}))
            return [(m["repoId"], m["ecosystem"], m["name"], m["version"], m["advisories"]) for m in answer["matches"]]

        self.assertEqual(search("package=LODA&sort=ecosystem&version=4.17.20"), [(one["id"], "npm", "lodash", "4.17.20", [LODASH])])
        self.assertEqual((len(search("package=loda")), len(search("package=loda&match=exact")), len(search("package=lodash&match=exact"))), (3, 0, 3))
        for id in [LODASH, "cve-2021-23337"]:
            self.assertEqual(search(f"advisory={id}"), [(one["id"], "npm", "lodash", "4.17.20", [LODASH])])
        self.assertEqual(search("advisory=CVE-2021"), [])
        self.assertEqual({(m["name"], m["ecosystem"], m["licence"], m["licenceClass"]) for text in ("copied", "lodash") for m in d.get(f"/sbom/search?package={text}")["matches"]}, {("copied", "npm", "GPL-3.0-only", "copyleft"), ("lodash", "npm", "MIT", "permissive"), ("lodash", "PyPI", None, "unknown")})
        self.assertEqual(search("package=scope")[0][0], two["id"])
        self.assert_refused(d, "/sbom/search", "", "package=", "advisory=", "package=x&advisory=y", "package=x&match=like", "advisory=x&version=1", "package=x&version=", "package=%00")
        self.assertEqual(len(self.osv.asked), asked)

    def test_malware_and_the_advisories_of_a_day(self):
        d, one, two = self.d, self.one, self.two
        malware = d.get("/sbom/malware")
        [row] = malware["advisories"]
        self.assertEqual((malware["total"], row["id"], row["severity"], row["summary"], row["malicious"]), (1, MALWARE, "critical", "Steals tokens", True))
        self.assertEqual([(r["repoId"], r["components"]) for r in row["repositories"]], [(one["id"], [{"ecosystem": "npm", "name": "evil", "version": "2.0.0", "file": "package-lock.json"}])])
        day = d.get("/sbom/advisories?date=2026-12-01")
        self.assertEqual([(a["id"], a["published"], [r["repoId"] for r in a["repositories"]]) for a in day["advisories"]], [("GHSA-3333", "2026-12-01T23:59:59.5Z", [two["id"]]), (LODASH, "2026-12-01T10:00:00Z", [one["id"]])])
        self.assertEqual(self.names(d.get("/sbom/advisories?date=2026-12-01&search=lodash"), "advisories", "id"), [LODASH])
        self.assertEqual(self.names(d.get("/sbom/advisories?date=2026-12-02"), "advisories", "id"), [MALWARE])
        self.assertEqual(d.get("/sbom/advisories?date=2026-12-03")["total"], 0)
        self.assert_refused(d, "/sbom/advisories", "", "date=", "date=today", "date=2026-13-01", "date=20261201", "date=2026-W49-2", "date=2026-12-01T00:00:00Z")
        [found] = [f for f in self.first["findings"] if f.get("malicious")]
        self.set_state(d, one, [found], "false_positive")
        self.assertEqual(d.get("/sbom/malware")["total"], 0)

    def test_the_cryptography_of_all_repositories(self):
        d, (one, two, three) = self.d, (self.one, self.two, self.three)
        summary = d.get("/cbom/summary")
        self.assertEqual({key: value for key, value in summary.items() if key != "repositories"}, {
            "callSites": 4, "algorithms": 3, "quantumVulnerableAlgorithms": 1, "shortKeyAlgorithms": 0, "outdatedAlgorithms": 1,
            "byRating": [{"rating": "fix-now", "callSites": 2, "share": 0.5}, {"rating": "plan-migration", "callSites": 1, "share": 0.25}, {"rating": "not-assessed", "callSites": 0, "share": 0}, {"rating": "no-issue", "callSites": 1, "share": 0.25}],
        })
        self.assertEqual((summary["repositories"]["scanned"], summary["repositories"]["registered"]), (2, 3))
        self.assertEqual(d.get("/cbom/summary?production=false")["callSites"], 5)

        assets = d.get("/cbom/assets")
        self.assertEqual([(a["algorithm"], a["rating"], a["callSites"], a["repositories"]) for a in assets["assets"]], [("MD5", "fix-now", 2, 2), ("RSA", "plan-migration", 1, 1), ("SHA-256", "no-issue", 1, 1)])
        self.assertEqual((assets["assets"][0]["kind"], assets["assets"][0]["byRating"]["fix-now"]), ("hash", 2))
        self.assertIn("broken", assets["assets"][0]["reason"])
        self.assertEqual(d.get("/cbom/assets?production=false")["assets"][0]["callSites"], 3)
        for query, expected in {"rating=no-issue": ["SHA-256"], "kind=hash": ["MD5", "SHA-256"], f"repo={one['id']}": ["MD5"], f"repo={three['id']}": [], "search=quantum": ["RSA"], "sort=-algorithm": ["SHA-256", "RSA", "MD5"], "sort=-callSites": ["MD5", "RSA", "SHA-256"]}.items():
            self.assertEqual(self.names(d.get(f"/cbom/assets?{query}"), "assets", "algorithm"), expected, query)
        self.assert_refused(d, "/cbom/assets", "rating=bad", "kind=x", "production=1", "sort=x")
        self.assertEqual(d.api("GET", "/cbom/assets?repo=0123456789abcdef")[0], 404)

        detail = d.get("/cbom/assets/MD5?production=false")
        self.assertEqual((detail["algorithm"], detail["callSites"], detail["shown"]), ("MD5", 3, 3))
        self.assertEqual([(r["repoId"], [(f["file"], [(c["line"], c["snippet"], c["test"]) for c in f["callSites"]]) for f in r["files"]]) for r in detail["repositories"]], [
            (one["id"], [("app.py", [(5, 'digest = hashlib.md5(b"[redacted]")', False)])]),
            (two["id"], [("keys.py", [(4, "hashlib.md5(b'[redacted]')", False)]), ("tests/test_keys.py", [(2, "hashlib.md5(b'[redacted]')", True)])]),
        ])
        for snippet in [c["snippet"] for r in detail["repositories"] for f in r["files"] for c in f["callSites"]]:
            # The algorithm is there, and the literal in the code is not.
            self.assertIn("md5", snippet)
            self.assertNotRegex(snippet, "b[\"']x[\"']")
        with mock.patch("openaunt.ui.inventory.MAX_CALL_SITES", 1):
            detail = d.get("/cbom/assets/MD5")
            self.assertEqual((detail["callSites"], detail["shown"], len(detail["repositories"])), (2, 1, 1))
        for name in ["none", "SHA-512%2F224"]:
            self.assertEqual(d.api("GET", f"/cbom/assets/{name}")[0], 404)
        self.assertEqual([(r["repoId"], r["fixNow"], r["planMigration"], r["callSites"]) for r in d.get("/cbom/repos")["repositories"]], [(one["id"], 1, 0, 1), (two["id"], 1, 1, 3), (three["id"], None, None, None)])
        self.assertEqual(d.get("/cbom/repos?production=false")["repositories"][1]["fixNow"], 2)

    def test_exports_are_downloads_in_cyclonedx(self):
        d, two = self.d, self.two
        d.store.update_repo(two["id"], {"name": 'a"/é\r\nX: 1'})
        for name, version, type in [("sbom", "1.5", "library"), ("cbom", "1.6", "cryptographic-asset")]:
            response = d.raw("GET", f"/api/{name}/export?repo={two['id']}", {"X-OpenAunt-Token": d.token})
            self.assertEqual((response.status, response.headers["Content-Type"]), (200, "application/json; charset=utf-8"))
            self.assertRegex(response.headers["Content-Disposition"], rf'\Aattachment; filename="openaunt-{name}-a_____X__1-[0-9-]{{10}}\.cdx\.json"\Z')
            self.assert_safe(response)
            document = json.loads(response.text)
            self.assertEqual((document["bomFormat"], document["specVersion"], document["components"][0]["type"]), ("CycloneDX", version, type))
            self.assertEqual((document["metadata"]["timestamp"], document["metadata"]["component"]["version"]), (self.second["finishedAt"], self.second["commit"]))
            self.assertEqual("vulnerabilities" in document, name == "sbom")
            for query, status in [("", 404), ("?repo=all", 404), (f"?repo={self.three['id']}", 404)]:
                self.assertEqual(d.api("GET", f"/{name}/export{query}")[0], status)

    def test_a_removed_repository_is_in_no_inventory(self):
        self.assertEqual(self.d.api("DELETE", f"/repos/{self.two['id']}")[0], 200)
        self.assertEqual((self.d.get("/sbom/summary")["components"], self.d.get("/cbom/summary")["callSites"]), (4, 1))

    def test_the_endpoints_need_the_token_and_change_nothing(self):
        d, one = self.d, self.one
        scan = f"repos/{one['id']}/scans/{self.first['id']}"
        targets = [*(f"{scan}/{name}" for name in ("report", "findings", "packages", "licences", "graph", "export?format=json")), "sbom/summary", "sbom/components", "sbom/components/npm/lodash", "sbom/repos", f"sbom/repos/{one['id']}", "sbom/search?package=x", "sbom/malware", "sbom/advisories?date=2026-12-01", f"sbom/export?repo={one['id']}", "cbom/summary", "cbom/assets", "cbom/assets/MD5", "cbom/repos", f"cbom/export?repo={one['id']}"]
        # Those about a triage are in test_ui_triage.py.
        self.assertEqual(len(targets), sum(bool(re.search("/scans/(?!.*/triage)|/api/[sc]bom/", pattern)) for _, pattern, _ in ui_server.ROUTES))

        def files():
            return {path: os.stat(path).st_mtime_ns for folder, _, names in os.walk(d.home) for path in (os.path.join(folder, name) for name in names)}

        before = files()
        for target in targets:
            self.assertEqual(d.raw("GET", f"/api/{target}").status, 401, target)
            self.assertEqual(d.raw("GET", f"/api/{target}", {"X-OpenAunt-Token": d.token}).status, 200, target)
            self.assertEqual(d.api("POST", f"/{target}", {})[0], 405, target)
        self.assertEqual((files(), self.osv.asked.count(QUERY_URL)), (before, 2))


if __name__ == "__main__":
    unittest.main()
