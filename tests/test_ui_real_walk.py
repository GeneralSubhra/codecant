"""What a run was, and numbers that have to be the same on every page: vulnerable packages, fixes, cryptography, files and relations."""

import os
import subprocess
import time
import unittest
from unittest import mock

from openaunt.scanners.crypto import scan_crypto
from openaunt.scanners.run import KINDS, identified
from openaunt.ui import scans
from openaunt.ui.inventory import algorithm_rows, cbom_summary, is_quantum_vulnerable, priority, sbom_summary
from openaunt.ui.report import html_report, markdown_report
from test_gitdiff import write
from test_scanner_run import Osv, advisory, npm_lock
from openaunt.ui.store import new_run_id
from test_ui_hotlist import found, package, scored
from test_ui_inventory import asset, component, stock
from test_ui_scans import FULL, MODEL, OFF, ScanTestCase
from test_ui_server import fake_model, no_model, stored_run

ONLY_AI_OFF = {**FULL, "scanAiReview": False}
BY_MODEL = {"securityOnly": False, "model": "m", "effort": "low", "exclude": []}


def fixed_in(id, name, *versions, label="HIGH"):
    ranges = [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": version}]} for version in versions]
    return advisory(id, name, affected=[{"package": {"name": name, "ecosystem": "npm"}, "ranges": ranges}] if versions else [], database_specific={"severity": label})


class RunKindTest(unittest.TestCase):
    def was(self, kind="review", options=None, **over):
        run = stored_run({"id": "aa"}, kind=kind, options={**BY_MODEL, **(options or {})}, **over)
        found = scans.what_it_was(run)
        self.assertIn(found["did"], scans.RUN_NAMES)
        return found["did"], found["usedModel"]

    def test_a_run_that_says_whether_the_model_answered(self):
        for full in ({"mode": "full"}, {"target": "full"}):
            self.assertEqual(self.was(options={**full, "scanAiReview": True}, usedModel=True, kinds=["sast", "ai"]), ("full_ai", True))
            # Asked for, but without a key, or with nothing to review.
            self.assertEqual(self.was(options={**full, "scanAiReview": True}, usedModel=False, kinds=["sast"]), ("full", False))
            self.assertEqual(self.was(options={**full, "scanAiReview": False}, usedModel=False, kinds=["sast", "ai"]), ("full", False))
        self.assertEqual(self.was(options={"mode": "working"}, usedModel=False), ("review_changes", False))

    def test_runs_of_earlier_versions(self):
        for options, did in [({"mode": "working"}, "review_changes"), ({"mode": "staged"}, "review_changes"), ({"mode": "base", "base": "main"}, "review_changes"), ({"target": "pull", "number": 1, "base": "main"}, "review_pull"), ({"target": "commits", "count": 5}, "review_commits")]:
            self.assertEqual(self.was(options=options), (did, True))
            # Those failed when no part had an answer.
            self.assertEqual(self.was(options=options, status="failed"), (did, False))
        # One that was turned off is among the kinds.
        self.assertEqual(self.was(options={"mode": "full", "scanAiReview": False, "scanOsvLookup": True}, kinds=["sast", "ai"]), ("full", False))
        self.assertEqual(self.was(options={"mode": "full", "scanAiReview": True, "scanOsvLookup": True}, kinds=["sast", "ai"]), ("full_ai", True))
        self.assertEqual(self.was(options={"mode": "full", "scanAiReview": True}, kinds=["sast"], errorsByKind={"ai": ["Not signed in"]}), ("full", False))
        # The full reviews from before there were scanners have neither kinds nor settings.
        self.assertEqual(self.was(options={"mode": "full"}), ("full_ai", True))
        self.assertEqual(self.was(options={"mode": "full"}, status="failed"), ("full", False))
        for mode in ("working", "full"):
            self.assertEqual(self.was("secrets", {"mode": mode}), ("secrets", False))
        self.assertEqual(self.was("audit"), ("audit", True))
        self.assertEqual(self.was("audit", status="failed", usage={"requests": 0}), ("audit", False))
        self.assertEqual(self.was("audit", status="failed", usage={"requests": 3}), ("audit", True))
        self.assertEqual(self.was("audit", status="failed", usage=None), ("audit", False))

    def test_a_run_that_is_still_running_is_what_was_asked_for(self):
        self.assertEqual(self.was(options={"mode": "full", "scanAiReview": True}, status="running"), ("full_ai", True))
        self.assertEqual(self.was(options={"mode": "full", "scanAiReview": False}, status="running"), ("full", False))
        self.assertEqual(self.was(options={"mode": "working"}, status="running"), ("review_changes", True))


class RunListTest(ScanTestCase):
    def test_lists_about_the_model_have_only_runs_in_which_it_answered(self):
        d = self.dashboard(make_stage=fake_model(MODEL), osv=Osv())
        repo = d.add(self.temp_repo({"app.py": "one\ntwo\nthree\nfour\n"}))
        plain, reviewed, secrets = d.run(repo, ONLY_AI_OFF), d.run(repo, FULL), d.run(repo, {"kind": "secrets"})
        nothing = d.run(repo, {"kind": "review"})
        write(repo["path"], {"app.py": "one\ntwo\nthree\nfour\nfive\n"})
        changes = d.run(repo, {"kind": "review"})
        self.assertEqual([(r["did"], r["usedModel"]) for r in (plain, reviewed, secrets, nothing, changes)], [("full", False), ("full_ai", True), ("secrets", False), ("review_changes", False), ("review_changes", True)])

        def ids(query):
            return [r["id"] for r in d.get(f"/runs?{query}")["runs"]]

        self.assertEqual(ids("kind=review&usedModel=true"), [changes["id"], reviewed["id"]])
        self.assertEqual(ids("kind=review&usedModel=false"), [nothing["id"], plain["id"]])
        self.assertEqual((ids("did=full_ai"), ids("did=full"), ids("did=secrets")), ([reviewed["id"]], [plain["id"]], [secrets["id"]]))
        self.assert_refused(d, "/runs", "did=x", "did=review", "usedModel=1", "usedModel=")
        # The lists, the page of the run and the Overview say the same.
        said = {r["id"]: (r["did"], r["usedModel"]) for r in d.get("/runs")["runs"]}
        self.assertEqual({r["id"]: (r["did"], r["usedModel"]) for r in d.get("/overview")["recentRuns"]}, said)
        for id, what in said.items():
            run = d.get(f"/runs/{repo['id']}/{id}")["run"]
            self.assertEqual((run["did"], run["usedModel"]), what)

    def test_a_scan_whose_review_got_no_answer_is_a_full_scan(self):
        d = self.dashboard(make_stage=no_model, osv=Osv())
        repo = d.add(self.temp_repo())
        run = d.run(repo, FULL)
        self.assertEqual((run["status"], list(run["errorsByKind"]), run["did"], run["usedModel"]), ("done", ["ai"], "full", False))
        self.assertIsNone(d.get(f"/repos/{repo['id']}/scans/{run['id']}/report")["scan"]["reviewed"])


class DependencyTest(ScanTestCase):
    """lodash 4.17.20 is in two lock files and has one advisory. tool 1.0.0 is in one and has two."""

    def setUp(self):
        super().setUp()
        records = {
            "GHSA-1111": fixed_in("GHSA-1111", "lodash", "4.17.21"),
            "GHSA-2222": fixed_in("GHSA-2222", "tool", "1.0.1", label="MODERATE"),
            "GHSA-3333": fixed_in("GHSA-3333", "tool", "1.10.0", label="LOW"),
        }
        self.osv = Osv({"lodash": ["GHSA-1111"], "tool": ["GHSA-2222", "GHSA-3333"]}, records)
        first = npm_lock(("app", "1.0.0", "MIT", {"dependencies": {"middle": "*"}}), ("middle", "2.0.0", "MIT", {"dependencies": {"lodash": "*"}}), ("lodash", "4.17.20", "MIT", {}), ("lonely", "1.0.0", "MIT", {}))
        second = npm_lock(("tool", "1.0.0", "MIT", {}), ("lodash", "4.17.20", "MIT", {}))
        self.d = self.dashboard(osv=self.osv)
        self.repo = self.d.add(self.temp_repo({"package-lock.json": first, "web/package-lock.json": second}))
        self.scan = self.d.run(self.repo, ONLY_AI_OFF)
        self.url = f"/repos/{self.repo['id']}/scans/{self.scan['id']}"

    def numbers(self):
        """The vulnerable packages and the advisories, as every answer that has them says it."""
        d, details = self.d, self.d.get("/overview?details=true")["details"]
        report, packages = d.get(f"{self.url}/report"), d.get(f"{self.url}/packages?details=true")
        summary, listed = d.get("/sbom/summary"), d.get("/sbom/repos")["repositories"][0]
        said = {
            "report": (report["vulnerable"]["packages"], report["vulnerable"]["advisories"]),
            "levels of the report": (sum(report["vulnerable"]["byLevel"].values()), next(k for k in report["kinds"] if k["kind"] == "sca")["open"]),
            "page": (packages["total"], sum(row["advisoryFindings"] for row in packages["packages"])),
            "findings": (len({(f["package"], f["version"]) for f in d.get(f"{self.url}/findings?kind=sca")["findings"]}), d.get(f"{self.url}/findings?kind=sca")["total"]),
            "SBOM": (summary["vulnerable"], summary["advisories"]),
            "SBOM of the repository": (listed["vulnerable"], listed["advisories"]),
            "Overview": (sum(details["packages"].values()), next(k for k in details["security"]["kinds"] if k["kind"] == "sca")["open"]),
            "Hotlist": (len({i["finding"]["package"] for i in d.get("/hotlist?kind=sca")["items"]}), d.get("/hotlist?kind=sca")["total"]),
        }
        self.assertEqual(len(set(said.values())), 1, said)
        return said["report"]

    def test_packages_and_advisories_are_counted_in_one_way(self):
        self.assertEqual(self.numbers(), (2, 4))
        rows = {row["name"]: row for row in self.d.get(f"{self.url}/packages?details=true&sort=-advisories")["packages"]}
        self.assertEqual((rows["lodash"]["files"], rows["lodash"]["vulnerabilities"], rows["lodash"]["advisoryFindings"]), (["package-lock.json", "web/package-lock.json"], 1, 2))
        self.assertEqual((rows["tool"]["files"], rows["tool"]["vulnerabilities"], rows["tool"]["advisoryFindings"]), (["web/package-lock.json"], 2, 2))
        # One advisory less, and then no vulnerable package less, but one that is set aside for all lock files at once.
        self.set_state(self.d, self.repo, [f for f in self.scan["findings"] if f.get("advisory") == "GHSA-3333"], "dismissed")
        self.assertEqual(self.numbers(), (2, 3))
        self.set_state(self.d, self.repo, [f for f in self.scan["findings"] if f.get("package") == "lodash"], "dismissed")
        self.assertEqual(self.numbers(), (1, 1))

    def test_a_package_of_two_repositories_is_one(self):
        lock = npm_lock(("lodash", "4.17.20", "MIT", {}))
        self.d.run(self.d.add(self.temp_repo({"package-lock.json": lock})), ONLY_AI_OFF)
        summary, details = self.d.get("/sbom/summary"), self.d.get("/overview?details=true")["details"]
        self.assertEqual((summary["vulnerable"], summary["advisories"]), (2, 5))
        self.assertEqual(sum(details["packages"].values()), 2)
        # Two versions of one package are two.
        two = stock("a", [])
        two.run.update(findings=identified([package(), package(version="2.0.0")]), status="done", options={}, kinds=["sca"])
        self.assertEqual(sbom_summary([two], 1)["vulnerable"], 2)

    def test_the_inventory_has_the_level_of_the_advisory(self):
        d = self.d
        rows = d.get("/sbom/components?sort=severity")["components"]
        self.assertEqual([(r["name"], r["level"], r["severity"]) for r in rows[:2]], [("lodash", "high", "major"), ("tool", "medium", "minor")])
        self.assertEqual({r["vulnerabilities"] for r in rows[2:]}, {0})
        self.assertEqual([(v["id"], v["level"]) for v in d.get("/sbom/components/npm/tool")["versions"][0]["vulnerabilities"]], [("GHSA-3333", "low"), ("GHSA-2222", "medium")])
        self.assertEqual([(a["id"], a["level"]) for a in d.get("/sbom/advisories?date=2026-12-01")["advisories"]], [("GHSA-1111", "high"), ("GHSA-2222", "medium"), ("GHSA-3333", "low")])
        self.assertEqual({p["name"]: p["level"] for p in d.get(f"/sbom/repos/{self.repo['id']}")["packages"] if p["vulnerabilities"]}, {"lodash": "high", "tool": "medium"})

    def test_a_report_file_names_the_same_severity(self):
        section = [{"repo": {"name": "r"}, "findings": [scored(5.3, "medium", severity="minor"), package("evil", malicious=True), package("old")]}]
        for text in (html_report(section, "now"), markdown_report(section, "now")):
            self.assertEqual([word in text for word in ("medium", "malicious", "no severity data", "minor", "major")], [True, True, True, False, False])

    def test_the_hotlist_and_the_scan_name_the_same_fix(self):
        rows = {row["name"]: row["fixedVersion"] for row in self.d.get(f"{self.url}/packages?details=true")["packages"]}
        self.assertEqual(rows, {"lodash": "4.17.21", "tool": "1.10.0"})
        for item in self.d.get("/hotlist?kind=sca")["items"]:
            finding = item["finding"]
            self.assertEqual(finding["fixesAll"], {"version": rows[finding["package"]], "advisories": 2 if finding["package"] == "tool" else 1})

    def test_how_the_project_depends_on_a_package(self):
        d = self.d
        rows = {row["name"]: row for row in d.get(f"{self.url}/packages?details=true")["packages"]}
        self.assertEqual((rows["tool"]["relation"], "path" in rows["tool"]), ("direct", False))
        lodash = rows["lodash"]
        self.assertEqual((lodash["relation"], lodash["introducedBy"], lodash["introducedByMore"], lodash["pathMore"]), ("transitive", [{"name": "app", "version": "1.0.0"}], 0, 0))
        self.assertEqual([at["name"] for at in lodash["path"]], ["app", "middle", "lodash"])
        for relation, packages, findings in [("direct", ["tool"], 2), ("transitive", ["lodash"], 1), ("unknown", [], 1)]:
            self.assertEqual([p["name"] for p in d.get(f"{self.url}/packages?details=true&relation={relation}")["packages"]], packages)
            found = d.get(f"{self.url}/findings?kind=sca&relation={relation}")["findings"]
            self.assertEqual((len(found), {f["relation"] for f in found} <= {relation}), (findings, True))
        self.assertEqual({c["value"]: c["count"] for c in d.get(f"{self.url}/findings?kind=sca&details=true")["choices"]["relation"]}, {"direct": 2, "transitive": 1, "unknown": 1})
        self.assertEqual(d.get(f"{self.url}/packages?details=true")["choices"]["relation"], [{"value": "direct", "count": 1}, {"value": "transitive", "count": 1}])
        self.assert_refused(d, f"{self.url}/findings", "relation=x")
        self.assert_refused(d, f"{self.url}/packages", "details=true&relation=x", "relation=direct")
        self.assertEqual({i["finding"]["relation"] for i in d.get("/hotlist?kind=sca")["items"]}, {"direct", "transitive", "unknown"})

    def test_a_scan_from_before_the_relations_says_nothing_about_them(self):
        old = {**self.scan, "id": "20260101T000000000Z-00000000", "findings": [{key: value for key, value in f.items() if key not in scans.RELATION_FIELDS} for f in self.scan["findings"]]}
        self.d.store.save_run(old)
        stored = self.d.store.read_part(self.repo["id"], self.scan["id"], "components")
        self.d.store.save_part(old, "components", [{key: value for key, value in c.items() if key not in scans.RELATION_FIELDS} for c in stored])
        url = f"/repos/{self.repo['id']}/scans/{old['id']}"
        answer = self.d.get(f"{url}/packages?details=true")
        self.assertEqual((len(answer["packages"]), any("relation" in p for p in answer["packages"]), answer["choices"]["relation"]), (2, False, []))
        self.assertNotIn("relation", self.d.get(f"{url}/findings?kind=sca&details=true")["choices"])
        self.assertEqual(self.d.get(f"{url}/findings?kind=sca&relation=unknown")["total"], 0)

    def test_the_inventory_has_the_relations_and_filters_by_them(self):
        d, own = self.d, f"/sbom/repos/{self.repo['id']}"
        rows = {p["name"]: p for p in d.get(own)["packages"]}
        self.assertEqual({name: p["relation"] for name, p in rows.items()}, {"app": "direct", "tool": "direct", "middle": "transitive", "lodash": "transitive", "lonely": "unknown"})
        self.assertEqual(([at["name"] for at in rows["middle"]["path"]], rows["middle"]["introducedBy"], "path" in rows["lonely"]), (["app", "middle"], [{"name": "app", "version": "1.0.0"}], False))
        # Those without a finding have it on the page of the scan too.
        self.assertEqual({p["name"]: p["relation"] for p in d.get(f"{self.url}/packages?details=true&tab=healthy")["packages"]}, {"app": "direct", "middle": "transitive", "lonely": "unknown"})
        # A component is listed for each relation that it has in some lock file.
        for relation, names, components in [("direct", ["app", "tool"], ["app", "tool"]), ("transitive", ["lodash", "middle"], ["lodash", "middle"]), ("unknown", ["lonely"], ["lodash", "lonely"])]:
            self.assertEqual([p["name"] for p in d.get(f"{own}?relation={relation}")["packages"]], names)
            listed = d.get(f"/sbom/components?relation={relation}")
            self.assertEqual(([c["name"] for c in listed["components"]], listed["total"]), (components, len(components)))
        [place] = d.get("/sbom/components/npm/lodash")["repositories"]
        self.assertEqual([(m["file"], m["relation"], "path" in m) for m in place["manifests"]], [("package-lock.json", "transitive", True), ("web/package-lock.json", "unknown", False)])
        self.assertEqual(d.get("/sbom/search?package=tool")["matches"][0]["relation"], "direct")
        self.assert_refused(d, "/sbom/components", "relation=x")
        self.assert_refused(d, own, "relation=x")

    def test_the_inventory_of_an_older_scan_uses_what_it_has(self):
        old = [{**component(i), "source": "registry", "direct": direct} for i, direct in enumerate((True, False, None))]
        run = stored_run(self.repo, kind="review", options={"mode": "full", "exclude": [], "scanAiReview": False, "scanOsvLookup": True}, kinds=["sca", "licence"], errorsByKind={}, skippedByKind={}, facts={})
        self.d.store.save_run(run)
        self.d.store.save_part(run, "components", old)
        own = f"/sbom/repos/{self.repo['id']}"
        self.assertEqual([p.get("relation") for p in self.d.get(own)["packages"]], ["direct", "transitive", None])
        self.assertEqual([c["relations"] for c in self.d.get("/sbom/components")["components"]], [["direct"], ["transitive"], []])
        self.assertEqual([self.d.get(f"{own}?relation={r}")["total"] for r in ("direct", "transitive", "unknown")], [1, 1, 0])
        # A lock file that says it comes before one that does not.
        both = [{"relation": "unknown"}, {"relation": "transitive"}, {"relation": "transitive", "path": [1], "pathMore": 0}]
        self.assertEqual((scans.relation_of(both), scans.relation_of([])), ({"relation": "transitive", "path": [1], "pathMore": 0}, {}))


class SecondWalkTest(ScanTestCase):
    """The case of the user: setuptools with three advisories and pillow in two lock files in one repository, minimatch with one advisory in another."""

    def setUp(self):
        super().setUp()
        self.d = self.dashboard()
        self.one, self.two = (self.d.add(self.temp_repo()) for _ in range(2))
        pillow = {"ecosystem": "PyPI", "advisory": "GHSA-p", "version": "13.0.0", "title": "Vulnerable dependency pillow"}
        self.first = self.save(self.one, [
            *(scored(score, level, "setuptools", advisory=f"GHSA-{i}", title=f"Vulnerable dependency setuptools {i}", severity=severity, file="requirements.txt") for i, (score, level, severity) in enumerate([(8.8, "high", "major"), (5.3, "medium", "minor"), (3.1, "low", "minor")])),
            scored(5.3, "medium", "pillow", severity="minor", file="requirements.txt", **pillow), scored(5.3, "medium", "pillow", severity="minor", file="space/requirements.txt", **pillow),
            {"kind": "crypto", "file": "a.py", "line": 3, "severity": "minor", "category": "security", "title": "Broken hash function: SHA-1", "body": "b", "rule": "OC-CRYPTO-001", "cwe": "CWE-328", "snippet": "sha1("},
        ])
        self.save(self.two, [scored(5.3, "medium", "minimatch", severity="minor")])

    def save(self, repo, findings, listed=None):
        # The ids of one millisecond are in any order.
        time.sleep(0.002)
        run = stored_run(repo, kind="review", options={"mode": "full", "exclude": [], "scanAiReview": False, "scanOsvLookup": True}, kinds=["sca", "licence", "crypto"], findings=identified(findings), errorsByKind={}, skippedByKind={}, facts={})
        self.d.store.save_run(run)
        packages = [f for f in findings if f["kind"] == "sca"] if listed is None else listed
        places = {(f["package"], f["file"]): [g for g in packages if (g["package"], g["file"]) == (f["package"], f["file"])] for f in packages}
        self.d.store.save_part(run, "components", [
            {"ecosystem": found[0]["ecosystem"], "name": name, "version": found[0]["version"], "file": file, "line": 1, "dev": False, "direct": None, "relation": "unknown", "source": "registry", "licence": None, "licenceClass": "unknown",
             "vulnerabilities": [{"id": f["advisory"], "aliases": [], "severity": f["severity"], "summary": "s", "fixed": [], "malicious": False, "published": None} for f in found]}
            for (name, file), found in places.items()
        ])
        return run

    def of_repository(self, repo):
        d = self.d
        run = d.get(f"/repos/{repo['id']}/scans")["latest"]
        url = f"/repos/{repo['id']}/scans/{run['runId']}"
        report, rows = d.get(f"{url}/report")["vulnerable"], d.get(f"{url}/packages?details=true")["packages"]
        sbom = next(r for r in d.get("/sbom/repos")["repositories"] if r["repoId"] == repo["id"])
        overview = next(r for r in d.get("/overview?details=true")["details"]["vulnerable"]["repositories"] if r["repoId"] == repo["id"])
        hot = d.get(f"/hotlist?kind=sca&repo={repo['id']}")
        return {
            "card and page": (report["packages"], report["advisories"]),
            "rows of the page": (len(rows), sum(r["advisoryFindings"] for r in rows)),
            "SBOM": (sbom["vulnerable"], sbom["advisories"]),
            "Overview": (overview["packages"], overview["advisories"]),
            "Hotlist": (len({i["finding"]["package"] for i in hot["items"]}), hot["matching"]),
            "run list": (report["packages"], sum(run["tally"]["packages"].values())),
        }

    def of_all(self):
        details, sbom, hot = self.d.get("/overview?details=true")["details"]["vulnerable"], self.d.get("/sbom/summary"), self.d.get("/hotlist?kind=sca")
        return {"Overview": (details["packages"], details["advisories"]), "SBOM": (sbom["vulnerable"], sbom["advisories"]), "Hotlist": (len({i["finding"]["package"] for i in hot["items"]}), hot["matching"])}

    def test_one_repository_has_one_pair_of_numbers_and_all_have_the_sum(self):
        self.assertEqual(set(self.of_repository(self.one).values()), {(2, 5)}, self.of_repository(self.one))
        self.assertEqual(set(self.of_repository(self.two).values()), {(1, 1)}, self.of_repository(self.two))
        self.assertEqual(set(self.of_all().values()), {(3, 6)}, self.of_all())

    def test_an_advisory_whose_package_is_not_in_the_list_of_packages_counts_everywhere(self):
        known = scored(5.3, "medium", "minimatch", severity="minor")
        self.save(self.two, [known, scored(9.8, "critical", "vendored", severity="critical")], [known])
        found = self.of_repository(self.two)
        self.assertEqual((found.pop("rows of the page"), set(found.values())), ((1, 1), {(2, 2)}), found)
        self.assertEqual(set(self.of_all().values()), {(4, 7)}, self.of_all())

    def test_each_kind_has_one_scale(self):
        d = self.d
        hot = d.get("/hotlist")
        self.assertEqual([(i["kind"], i["severity"]) for i in hot["items"]], [("sca", "high"), *[("sca", "medium")] * 4, ("sca", "low"), ("crypto", "minor")])
        self.assertEqual([i["factors"][0]["name"] for i in hot["items"][-2:]], ["Low severity", "Minor severity"])
        self.assertNotIn("counts as", hot["items"][-1]["factors"][0]["reason"])
        self.assertEqual({c["value"]: c["count"] for c in hot["choices"]["severity"]}, {"high": 1, "medium": 4, "low": 1, "minor": 1})
        for word, kinds in {"minor": ["crypto"], "low": ["sca"], "medium": ["sca"] * 4, "major": [], "critical": []}.items():
            self.assertEqual([i["kind"] for i in d.get(f"/hotlist?severity={word}")["items"]], kinds, word)
        self.assert_refused(d, "/hotlist", "severity=x")
        self.assertEqual(d.get("/overview?details=true")["details"]["security"]["bySeverity"], {"malicious": 0, "critical": 0, "high": 1, "major": 0, "medium": 4, "low": 1, "minor": 1, "none": 0})
        tally = {"packages": {"malicious": 0, "critical": 0, "high": 1, "medium": 3, "low": 1, "none": 0}, "others": {"critical": 0, "major": 0, "minor": 1}}
        self.assertEqual(next(r for r in d.get("/runs")["runs"] if r["id"] == self.first["id"])["tally"], tally)
        self.assertEqual(d.get(f"/runs/{self.one['id']}/{self.first['id']}")["run"]["tally"], tally)
        self.assertEqual(d.get(f"/repos/{self.one['id']}/scans")["latest"]["tally"], tally)

    def test_what_is_malicious_or_has_no_severity_says_so(self):
        self.assertEqual([scans.shown_severity(f) for f in (package(malicious=True, securitySeverity="low"), package(severity="major"), {"kind": "iac", "severity": "major"})], ["malicious", "none", "major"])


class ReviewTest(ScanTestCase):
    def test_a_package_is_one_whatever_kind_of_folder_its_lock_files_are_in(self):
        ids = ["GHSA-1", "GHSA-2", "GHSA-3"]
        lock = npm_lock(("lodash", "4.17.20", "MIT", {}))
        d = self.dashboard(osv=Osv({"lodash": ids}, {id: fixed_in(id, "lodash", "4.17.21") for id in ids}))
        repo = d.add(self.temp_repo({"package-lock.json": lock, "dist/app/package-lock.json": lock, "vendor/x/package-lock.json": lock}))
        run = d.run(repo, ONLY_AI_OFF)
        url = f"/repos/{repo['id']}/scans/{run['id']}"

        def numbers():
            report, sbom, one = d.get(f"{url}/report")["vulnerable"], d.get("/sbom/summary"), d.get("/sbom/repos")["repositories"][0]
            details, rows = d.get("/overview?details=true")["details"], d.get(f"{url}/packages?details=true")["packages"]
            return {
                "report": (report["packages"], report["advisories"]), "SBOM": (sbom["vulnerable"], sbom["advisories"]), "its repository": (one["vulnerable"], one["advisories"]),
                "Overview": (sum(details["packages"].values()), details["vulnerable"]["advisories"]), "packages page": (len(rows), sum(r["advisoryFindings"] for r in rows)),
                "Hotlist": (len({(i["finding"]["package"], i["finding"]["version"]) for i in d.get("/hotlist?kind=sca")["items"]}), d.get("/hotlist?kind=sca")["total"]),
            }

        self.assertEqual(set(numbers().values()), {(1, 9)}, numbers())
        [row] = d.get(f"{url}/packages?details=true")["packages"]
        self.assertEqual((row["files"], row["fileCount"]), (["dist/app/package-lock.json", "package-lock.json", "vendor/x/package-lock.json"], 3))
        self.assertEqual([(i["finding"]["advisory"], i["finding"]["fixesAll"]) for i in d.get("/hotlist?kind=sca")["items"][:3]], [(id, {"version": "4.17.21", "advisories": 3}) for id in ("GHSA-1", "GHSA-2", "GHSA-3")])
        # What the page sets aside for the package goes in every one of its files, and until then the package stays in the list.
        [one] = [a for a in row["advisories"] if a["id"] == "GHSA-1"]
        self.set_state(d, repo, [one], "dismissed")
        self.assertEqual(d.get(f"{url}/packages?details=true")["packages"][0]["vulnerabilities"], 3)
        self.set_state(d, repo, one["others"], "dismissed")
        self.assertEqual(set(numbers().values()), {(1, 6)}, numbers())
        for advisory in row["advisories"]:
            self.set_state(d, repo, [advisory, *advisory["others"]], "dismissed")
        self.assertEqual({v for k, v in numbers().items()}, {(0, 0)}, numbers())
        self.assertEqual(d.get(f"{url}/packages?details=true&tab=dismissed")["total"], 1)

    def test_findings_of_an_earlier_scan_stay_until_a_scan_has_an_answer(self):
        answer = [{**MODEL[1], "file": "app.py", "line": 1}]
        d = self.dashboard(make_stage=fake_model(answer), osv=Osv())
        repo = d.add(self.temp_repo({"app.py": "one\n", "package-lock.json": npm_lock(("lodash", "4.17.20", "MIT", {}))}))
        first = d.run(repo, FULL)

        def rows():
            return {i["kind"]: (i["source"]["runId"], i["source"].get("older", False)) for i in d.get("/hotlist")["items"] if i["kind"] in ("ai", "sca")}

        self.assertEqual(rows(), {"ai": (first["id"], False), "sca": (first["id"], False)})
        second = d.run(repo, OFF)
        self.assertEqual(rows(), {"ai": (first["id"], True), "sca": (first["id"], True)})
        details = d.get("/overview?details=true")["details"]
        kinds = {k["kind"]: k for k in details["security"]["kinds"]}
        # The numbers lead to the scan that they are from.
        for kind in ("ai", "sca"):
            [place] = kinds[kind]["repositories"]
            self.assertEqual((kinds[kind]["open"], place["runId"], place["from"]), (1, first["id"], first["finishedAt"]), kind)
        [place] = details["vulnerable"]["repositories"]
        self.assertEqual((place["packages"], place["runId"], place["from"]), (1, first["id"], first["finishedAt"]))
        # A scan with an answer takes their place, also when it is none.
        d.run(repo, ONLY_AI_OFF)
        self.assertEqual(rows()["ai"], (first["id"], True))
        self.assertFalse(rows()["sca"][1])
        self.assertNotEqual(first["id"], second["id"])

    def test_a_review_that_answers_with_nothing_replaces_the_earlier_one(self):
        findings = [{**MODEL[1], "file": "app.py", "line": 1}]
        d = self.dashboard(make_stage=fake_model(findings), osv=Osv())
        repo = d.add(self.temp_repo({"app.py": "one\n"}))
        run = d.run(repo, FULL)
        empty = stored_run(repo, kind="review", options={**run["options"]}, kinds=run["kinds"], findings=[], errorsByKind={}, skippedByKind={}, facts={}, usedModel=True)
        d.store.save_run(empty)
        self.assertEqual(d.get("/hotlist?kind=ai")["total"], 0)

    def test_a_fix_is_available_only_above_the_version_in_use(self):
        def has_fix(version, fixed):
            return "Fix available" in {f["name"] for f in priority(package(version=version, fixedVersions=fixed), "none")[1]}

        self.assertEqual([has_fix("4.17.20", fixed) for fixed in ([], ["3.9.0"], ["4.17.20"], ["4.17.21"], ["3.9.0", "4.17.21"])], [False, False, False, True, True])
        d = self.dashboard(osv=Osv({"lodash": ["GHSA-1"]}, {"GHSA-1": fixed_in("GHSA-1", "lodash", "3.9.0")}))
        repo = d.add(self.temp_repo({"package-lock.json": npm_lock(("lodash", "4.17.20", "MIT", {}))}))
        run = d.run(repo, ONLY_AI_OFF)
        [row] = d.get(f"/repos/{repo['id']}/scans/{run['id']}/packages?details=true")["packages"]
        self.assertEqual((row["fixAvailable"], row["fixedVersion"]), (False, None))

    def test_the_inventory_has_no_number_of_vulnerable_packages_that_nobody_looked_up(self):
        d = self.dashboard(osv=Osv())
        self.assertEqual([d.get("/sbom/summary")[key] for key in ("vulnerable", "advisories", "lookedUp", "notLookedUp")], [None, None, 0, "no repository has a completed scan"])
        lock = {"package-lock.json": npm_lock(("lodash", "4.17.20", "MIT", {}))}
        one, two = (d.add(self.temp_repo(lock)) for _ in range(2))

        def said(row):
            return row["vulnerable"], row["advisories"], row["notLookedUp"]

        def rows():
            return {r["repoId"]: said(r) for r in d.get("/sbom/repos")["repositories"]}

        d.run(one, OFF)
        off = (None, None, "advisories were not looked up in this scan")
        self.assertEqual((said(d.get("/sbom/summary")), rows()), (off, {one["id"]: off, two["id"]: (None, None, None)}))
        self.assertEqual(said(d.get(f"/sbom/repos/{one['id']}")["repository"]), off)
        # One that failed has no answer either.
        with mock.patch.object(d.server.dashboard, "_osv", side_effect=OSError("x")):
            d.run(two, ONLY_AI_OFF)
        self.assertEqual(rows()[two["id"]], (None, None, "the lookup of advisories failed in this scan"))
        self.assertEqual(said(d.get("/sbom/summary")), (None, None, "advisories were not looked up in any of the newest scans"))
        d.run(two, ONLY_AI_OFF)
        summary = d.get("/sbom/summary")
        self.assertEqual((said(summary), summary["lookedUp"], rows()[two["id"]]), ((1, 1, None), 1, (1, 1, None)))

    def test_every_public_key_algorithm_is_breakable_by_a_quantum_computer(self):
        source = "".join(f'crypto.generateKeyPairSync("{name}", {{}});\n' for name in ("SM2", "PSS", "gost2001", "gost2012_256", "x25519-hkdf-sha256", "SM3", "sm4-cbc", "GOST3411-2012-256", "gost89", "md_gost94", "md_gost12_256", "dilithium3"))
        found = {a["algorithm"] for a in scan_crypto(self.temp_repo({"a.js": f'const crypto = require("crypto");\n{source}'}))["assets"]}
        self.assertLessEqual({"SM2", "PSS", "gost2001", "gost2012_256", "SM3", "sm4-cbc", "GOST3411-2012-256", "gost89", "md_gost94"}, found)
        names = {*found, "sm2-with-sm3", "RSA-OAEP", "OAEP", "x25519-hkdf-sha256", "X25519-ML-KEM-768", "ECIES", "GOST R 34.10-2012", "GOST R 34.11-94"}
        self.assertEqual({name for name in names if is_quantum_vulnerable(name)}, {"SM2", "PSS", "gost2001", "gost2012_256", "sm2-with-sm3", "RSA-OAEP", "OAEP", "x25519-hkdf-sha256", "ECIES", "GOST R 34.10-2012"})
        self.assertEqual(cbom_summary([stock("a", [asset("SM2", "not-assessed", "key"), asset("SM3", "not-assessed")])], True, 1)["quantumVulnerableAlgorithms"], 1)

    def test_what_is_said_about_ignore_comments_is_so(self):
        code = "result = eval(input())\nmissing = result == None\n"
        d = self.dashboard()
        repo = d.add(self.temp_repo({"app.py": code, "page.js": "document.title = 'x';\nconsole.log(1);\n", "program.js": "const a = 1;\nconsole.log(a);\n"}))
        first = d.run(repo, OFF)
        self.assertEqual([f["file"] for f in first["findings"] if f.get("rule") == "OC-AP-JS-005"], ["page.js"])
        write(repo["path"], {"app.py": "result = eval(input())  # openaunt:ignore\nmissing = result == None  # openaunt: ignore\n"})
        second = d.run(repo, OFF)
        self.assertFalse([f for f in second["findings"] if f["file"] == "app.py" and f["kind"] in ("sast", "antipattern")])
        fixed = {f["kind"] for f in d.get("/reports/fixed")["fixed"]["findings"]}
        self.assertFalse({"sast", "antipattern"} & fixed)
        # The other finding of the file is gone and counts, although the comment is still there.
        write(repo["path"], {"app.py": "result = eval(input())  # openaunt:ignore\nother = exec(input())\n"})
        d.run(repo, OFF)
        write(repo["path"], {"app.py": "result = eval(input())  # openaunt:ignore\nother = 1\n"})
        d.run(repo, OFF)
        self.assertIn("sast", {f["kind"] for f in d.get("/reports/fixed")["fixed"]["findings"]})
        # One id that is known and is not the rule of the line, and one that is not known.
        for named in ("OC-AP-PY-001", "OC-AP-PY-999"):
            write(repo["path"], {"app.py": f"{code.rstrip()}  # openaunt: ignore {named}\n"})
            run = d.run(repo, OFF)
            self.assertTrue([f for f in run["findings"] if f["file"] == "app.py" and f["kind"] == "antipattern"], named)
        self.assertIn("OC-AP-PY-999", str(run["skippedByKind"]["antipattern"]))
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for name, text in {"openaunt/ui/public/app.js": "One that an ignore comment in the code now leaves out stays open", "README.md": "an unknown id silences nothing and is listed among the skipped items"}.items():
            with open(os.path.join(root, name), encoding="utf-8") as f:
                self.assertIn(text, f.read())

    def test_a_stored_scan_without_a_file_to_review_did_not_use_the_model(self):
        run = stored_run({"id": "aa"}, kind="review", options={"mode": "full", "scanAiReview": True}, kinds=["ai"], totals={"files": 0, "bytes": 0, "lines": 0, "skipped": {}})
        self.assertEqual(scans.what_it_was(run), {"did": "full", "usedModel": False})


class ThirdWalkTest(ScanTestCase):
    def store(self, repo, findings=(), **over):
        time.sleep(0.002)
        run = stored_run(repo, **{"kind": "review", "options": {"mode": "full", "exclude": [], "scanAiReview": True, "scanOsvLookup": True}, "kinds": list(KINDS), "findings": identified(list(findings)), "errorsByKind": {}, "skippedByKind": {}, "facts": {}, **over})
        self.d.store.save_run(run)
        return run

    def setUp(self):
        super().setUp()
        self.d = self.dashboard()
        self.repo = self.d.add(self.temp_repo())
        self.findings = [found("ai", title="Door"), found("ai", title="Slow", category="performance"), found("ai", title="Bug", category="bug"), found("complexity", category="quality", title="Complex function a"), package(), package(file="web/package-lock.json")]

    def test_the_findings_of_each_kind_can_be_asked_for(self):
        d = self.d
        self.store(self.repo, self.findings)
        answer = d.get("/findings")
        self.assertEqual((answer["total"], {k["value"]: k["count"] for k in answer["kinds"]}), (6, {"ai-security": 1, "ai-quality": 2, "complexity": 1, "sca": 2}))
        for kind, titles in {"ai-security": ["Door"], "ai-quality": ["Bug", "Slow"], "complexity": ["Complex function a"], "iac": []}.items():
            answer = d.get(f"/findings?repo={self.repo['id']}&kind={kind}")
            self.assertEqual((sorted(f["title"] for f in answer["findings"]), answer["total"]), (titles, len(titles)), kind)
            self.assertEqual(len(answer["kinds"]), 4)
        self.assert_refused(d, "/findings", "kind=x", "kind=ai")
        # What the Overview counts is what these lists have.
        details = d.get("/overview?details=true")["details"]
        for k in details["quality"]["kinds"]:
            value = "ai-quality" if k["kind"] == "ai" else k["kind"]
            self.assertEqual(k["open"], d.get(f"/findings?kind={value}")["total"], value)

    def test_the_findings_of_the_model_are_counted_apart(self):
        d = self.d
        for _ in range(3):
            self.store(self.repo, self.findings)
        details = d.get("/overview?details=true")["details"]
        self.assertEqual([(s["securityCount"], s["qualityCount"], s["aiSecurity"], s["aiQuality"]) for s in details["trend"][0]["scans"]], [(3, 3, 1, 2)] * 3)
        report = d.get("/reports/fixed")
        # Each finding once here, and once for each place there.
        self.assertEqual((report["overall"]["totals"]["open"], report["current"]), (5, {"scanners": 3, "ai": 3}))
        only = d.get(f"/reports/fixed?repo={self.repo['id']}")["current"]
        self.assertEqual(only, {"scanners": 3, "ai": 3})

    def test_the_time_of_a_run_is_when_it_finished(self):
        run = self.store(self.repo, self.findings, startedAt="2026-12-01T10:00:00.000Z", finishedAt="2026-12-01T10:06:00.000Z")
        self.store(self.repo, self.findings, startedAt="2026-12-02T10:00:00.000Z", finishedAt="2026-12-02T10:06:00.000Z")
        first = self.d.get("/reports/fixed?from=2026-12-01&to=2026-12-02")["overall"]["series"][0]
        self.assertEqual((first["runId"], first["at"]), (run["id"], run["finishedAt"]))
        self.assertEqual(self.d.get("/hotlist?kind=ai")["items"][0]["source"]["at"], "2026-12-02T10:06:00.000Z")

    def test_the_lists_can_show_what_the_overview_counts(self):
        d = self.d
        old, new = self.store(self.repo), self.store(self.repo)

        def result(run, status, at):
            time.sleep(0.002)
            d.store.add_gate_result(self.repo["id"], run["id"], {"id": new_run_id(), "runId": run["id"], "at": at, "commit": None, "branch": None, "status": status, "gates": []})

        result(old, "failed", "2026-12-01T00:00:00.000Z")
        result(new, "failed", "2026-12-02T00:00:00.000Z")
        self.assertEqual((d.get("/gates/results?status=failed")["total"], d.get("/gates/results?status=failed&newest=true")["total"]), (2, 1))
        result(new, "passed", "2026-12-03T00:00:00.000Z")
        self.assertEqual((d.get("/gates/results?status=failed&newest=true")["total"], d.get("/overview?details=true")["details"]["gates"]["failed"]), (0, 0))
        self.d.store.save_part(new, "components", [component(1), component(2, vulnerabilities=[{"id": "GHSA-1", "aliases": [], "severity": "major", "summary": "", "published": None, "malicious": False, "fixed": []}])])
        self.assertEqual([[c["name"] for c in d.get(f"/sbom/components?vulnerable={value}")["components"]] for value in ("true", "false")], [["p02"], ["p01"]])

    def test_licences_are_listed_by_how_much_they_matter(self):
        rows = [("a", "unknown", "Mine"), ("b", "copyleft", "GPL-3.0"), ("c", "unknown", None)]
        findings = [found("licence", title=name, package=name, version="1", ecosystem="npm", licence=licence, licenceClass=kind) for name, kind, licence in rows]
        run = self.store(self.repo, findings)
        self.d.store.save_part(run, "components", [{**component(1), "source": "registry", "name": name, "licence": licence, "licenceClass": kind} for name, kind, licence in rows])
        url = f"/repos/{self.repo['id']}/scans/{run['id']}/licences"
        self.assertEqual([r["name"] for r in self.d.get(url)["licences"]], ["b", "a", "c"])
        self.assertEqual([r["name"] for r in self.d.get(f"{url}?sort=-class")["licences"]][-1], "b")
        self.assertEqual(scans.STANDINGS, ("copyleft", "unknown", "none", "permissive"))


class FixTest(unittest.TestCase):
    def test_one_version_is_named_only_when_it_is_at_or_above_every_fix(self):
        cases = [
            ("one advisory", "1.0.0", [["1.0.1"]], "1.0.1"),
            ("the highest covers all", "78.1.0", [["78.1.1"], ["83.0.0"], ["84.1.0"]], "84.1.0"),
            ("as numbers", "1.0.0", [["1.9.0"], ["1.10.0"]], "1.10.0"),
            ("one without a fix", "1.0.0", [["1.0.1"], []], None),
            ("the nearest of several release lines", "2.0.0", [["2.3.1", "3.0.2"]], "2.3.1"),
            ("the nearest that covers all", "2.0.0", [["2.3.1", "3.0.2"], ["2.4.0"]], "2.4.0"),
            ("one that another line fixes only later", "2.0.0", [["2.3.1", "3.0.2"], ["3.0.1"]], None),
            ("the same between minor lines", "4.1.0", [["4.1.13", "4.2.7"], ["4.2.3"]], None),
            ("above all lines", "2.0.0", [["2.3.1", "3.0.2"], ["3.0.4"]], "3.0.4"),
            ("cannot be compared", "1.0.0", [["1.0.1"], ["2.0.0-canary.3"]], None),
            ("the only one cannot be compared", "1.0.0", [["2.0.0-canary.3"]], None),
            ("the version in use cannot be compared", "2.0.0-beta.1", [["1.9.0"], ["1.8.0"]], None),
            ("nor one with an epoch", "1!1.0", [["0.9"], ["0.8"]], None),
            ("no fix for this line", "4.17.20", [["3.9.0"]], None),
            ("one of them has no fix for this line", "4.17.20", [["3.9.0"], ["4.17.21"]], None),
            ("the version in use", "2.0.0", [["2.0"]], None),
            ("all below the version in use", "5.0.0", [["1.0.1"], ["4.0.0"]], None),
            ("a list that was cut", "1.0.0", [[f"1.{i}.0" for i in range(1, 51)], ["1.2.0"]], None),
            ("no advisory", "1.0.0", [], None),
        ]
        for name, version, fixes, expected in cases:
            self.assertEqual(scans.shared_fix(version, fixes), expected, name)

    def test_the_answer_is_about_the_package_and_not_about_the_finding(self):
        rows = [package("a", advisory="X", fixedVersions=["1.0.1"]), package("a", advisory="Y", fixedVersions=[]), package("a", advisory="X", fixedVersions=["1.0.1"], file="b"), package("b", fixedVersions=["3"])]
        self.assertEqual([f["fixesAll"] for f in scans.with_fixes(rows)], [{"version": None, "advisories": 2}] * 3 + [{"version": "3", "advisories": 1}])


class CountTest(ScanTestCase):
    def test_the_two_numbers_about_cryptography_come_from_one_classification(self):
        sites = [asset("SHA-1", "fix-now"), asset("SHA-1", "no-issue", "mac"), asset("AES", "plan-migration", "cipher"), asset("RSA", "plan-migration", "key"), asset("SHA-256", "no-issue"), asset("HMAC", "not-assessed", "mac")]
        summary, rows = cbom_summary([stock("a", sites)], True, 1), algorithm_rows([(stock("a", []), a) for a in sites])
        self.assertEqual((summary["algorithms"], summary["outdatedAlgorithms"], summary["quantumVulnerableAlgorithms"]), (5, 2, 1))
        self.assertEqual({row["algorithm"] for row in rows if row["outdated"]}, {"SHA-1", "AES"})
        # Whatever has to be replaced is in one of the two.
        for row in rows:
            self.assertEqual(row["rating"] in ("fix-now", "plan-migration"), row["outdated"] or row["quantumVulnerable"], row)

    def test_the_files_of_a_scan_are_those_that_were_read(self):
        d = self.dashboard(make_stage=fake_model(MODEL), osv=Osv())
        # The model does not get lock files, and the scanners read them.
        repo = d.add(self.temp_repo({"app.py": "one\ntwo\nthree\nfour\n", "b.js": "x\n", "package-lock.json": npm_lock(("fine", "3.0.0", "ISC", {}))}))
        for options, reviewed in [(OFF, None), (FULL, 2)]:
            run = d.run(repo, options)
            scan, report = d.get(f"/repos/{repo['id']}/scans")["latest"], d.get(f"/repos/{repo['id']}/scans/{run['id']}/report")["scan"]
            self.assertEqual((scan["files"], scan["lines"], scan["reviewed"]), (report["files"], report["lines"], report["reviewed"]))
            self.assertEqual((scan["files"], scan["reviewed"] and scan["reviewed"]["files"]), (3, reviewed))
        # A full review of an earlier version knows only what the model got.
        d.store.save_run(stored_run(repo, kind="review", options={"mode": "full", "exclude": []}, totals={"files": 7, "bytes": 1, "lines": 9, "skipped": {}}))
        latest = d.get(f"/repos/{repo['id']}/scans")["latest"]
        self.assertEqual((latest["files"], latest["reviewed"]), (None, {"files": 7, "lines": 9, "skipped": 0}))

    def test_what_was_not_checked_is_on_the_page_that_it_is_about(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        licences, other = {"path": "Python dependencies", "reason": "their lock files record no licences, so these were not checked"}, {"path": "a.lock", "reason": "too large"}
        run = stored_run(repo, kind="review", options={"mode": "full", "exclude": [], "scanAiReview": False, "scanOsvLookup": True}, kinds=["sca", "licence"], findings=identified([package()]), errorsByKind={}, skippedByKind={"sca": [licences, other]}, facts={})
        d.store.save_run(run)
        self.assertEqual(d.get(f"/repos/{repo['id']}/scans/{run['id']}/report")["scan"]["skipped"], {"sca": [other], "licence": [licences]})

    def test_the_metrics_say_when_the_history_starts(self):
        d = self.dashboard()
        root = self.temp_repo()
        repo = d.add(root)
        first = subprocess.run(["git", "-C", root, "log", "-1", "--format=%cd", "--date=format-local:%Y-%m-%d"], capture_output=True, text=True, check=True, env={**__import__("os").environ, "TZ": "UTC"}).stdout.strip()
        self.assertEqual(d.get(f"/repos/{repo['id']}/metrics")["firstCommit"], first)


if __name__ == "__main__":
    unittest.main()
