"""The switch for unpinned Python requirements, the filters and details of the SBOM and CBOM pages, and what the page shows for an unknown address."""

import json
import os
import re
import unittest
from functools import partial
from unittest import mock

from openaunt.scanners.dependencies import _IndexNetwork
from openaunt.scanners.run import scan_everything
from openaunt.ui import server as ui_server
from openaunt.ui.scans import resolution
from test_scanner_dependencies import Index, pinned
from test_scanner_run import LODASH, Osv, npm_lock
from test_ui_scans import FULL, ScanTestCase
from test_ui_server import UiTestCase, no_model

ONLY_LOCAL = {**FULL, "scanAiReview": False, "scanOsvLookup": False}
NAME = "scanResolveUnpinned"
FILES = {
    "requirements.txt": "lodash>=1  # why\nmissing\npinned==2\n-e .\n",
    "package-lock.json": npm_lock(("left", "1.0.0", "MIT", {}), ("right", "1.0.0", "GPL-3.0-only", {}), ("odd", "1.0.0", "Whatever", {})),
}
# Two of the three packages of the index, with a licence for each. The third is not there.
RELEASE = json.dumps({"info": {"name": "lodash", "version": "1.5", "license_expression": "GPL-3.0-only"}, "releases": {"1.5": [{"yanked": False}]}}).encode()
CRYPTO = """import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

digest = hashlib.md5(b"x")
key = rsa.generate_private_key(65537, 4096)
box = AESGCM.generate_key(256)
"""


def index():
    return Index({"lodash": RELEASE, "pinned/2": pinned("pinned", "2")})


class SwitchTest(ScanTestCase):
    def setUp(self):
        super().setUp()
        # Nothing here may ask the package index itself.
        patch = mock.patch.object(_IndexNetwork, "__call__", side_effect=AssertionError("the package index was asked"))
        patch.start()
        self.addCleanup(patch.stop)

    def test_the_setting_is_off_at_first_and_is_stored(self):
        d = self.dashboard()
        url = f"/repos/{d.add(self.temp_repo())['id']}"
        self.assertIs(d.get(f"{url}/config")[NAME], False)
        self.assertIs(d.get(f"{url}/full-preview")["resolveUnpinned"], False)
        self.assertEqual(d.api("PUT", f"{url}/config", {NAME: True})[0], 200)
        self.assertIs(d.get(f"{url}/config")[NAME], True)
        self.assertIs(d.get(f"{url}/full-preview")["resolveUnpinned"], True)
        for bad in ("yes", None, 1):
            self.assertEqual(d.api("PUT", f"{url}/config", {NAME: bad})[0], 400, bad)

    def test_the_choice_reaches_the_scanner_from_the_request_or_else_from_the_setting(self):
        d = self.dashboard(make_stage=no_model)
        repo = d.add(self.temp_repo())
        seen = []

        def scan(root, **options):
            seen.append((options["resolve_unpinned"], options["lookup"]))
            return scan_everything(root, exclude=options["exclude"], lookup=False)

        with mock.patch.object(ui_server, "scan_everything", scan):
            for body in ({}, {NAME: True}, {NAME: False, "scanOsvLookup": True}):
                self.assertIs(d.run(repo, {**ONLY_LOCAL, **body})["options"][NAME], body.get(NAME, False))
            d.api("PUT", f"/repos/{repo['id']}/config", {NAME: True})
            d.run(repo, ONLY_LOCAL)
            d.run(repo, {**ONLY_LOCAL, NAME: False})
        self.assertEqual(seen, [(False, False), (True, False), (False, True), (True, False), (False, False)])
        for bad in ({**FULL, NAME: "no"}, {"kind": "review", NAME: True}, {"kind": "secrets", NAME: True}):
            self.assertEqual(d.api("POST", f"/repos/{repo['id']}/runs", bad)[0], 400, bad)

    def test_the_preview_counts_the_requests_and_sends_nothing(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo({**FILES, "pyproject.toml": '[project]\nname = "x"\ndependencies = ["exact==1", "loose>1"]\n', "old/requirements.txt": "hidden\n"}))
        d.api("PUT", f"/repos/{repo['id']}/config", {"exclude": ["old/**"]})
        preview = d.get(f"/repos/{repo['id']}/full-preview")
        # lodash, missing and loose have no version. Of the pinned ones, exact is only read with the option.
        self.assertEqual(preview["indexLookups"], {"unpinned": 3, "pinned": 2, "overLimit": 0, "osvMore": 4})
        self.assertEqual(preview["osvPackages"], 4)
        with mock.patch("openaunt.scanners.dependencies.MAX_INDEX_PACKAGES", 2):
            limited = d.get(f"/repos/{repo['id']}/full-preview")["indexLookups"]
        self.assertEqual((limited["unpinned"] + limited["pinned"], limited["overLimit"]), (2, 3))

    def resolved_scan(self, web=None):
        d = self.dashboard(make_stage=no_model, osv=Osv())
        repo = d.add(self.temp_repo(FILES))
        with mock.patch.object(ui_server, "scan_everything", partial(scan_everything, index_transport=web or index())):
            run = d.run(repo, {**ONLY_LOCAL, "scanOsvLookup": True, NAME: True})
        return d, repo, run

    def test_the_report_counts_what_was_resolved_and_names_what_was_not(self):
        web = index()
        d, repo, run = self.resolved_scan(web)
        self.assertEqual(web.asked, ["lodash", "missing", "pinned/2"])
        # As many as the preview says.
        lookups = d.get(f"/repos/{repo['id']}/full-preview")["indexLookups"]
        self.assertEqual((lookups["unpinned"], lookups["pinned"]), (2, 1))
        report = d.get(f"/repos/{repo['id']}/scans/{run['id']}/report")
        found = report["summaries"]["resolution"]
        self.assertEqual((found["packages"], len(found["on"]), found["isCut"]), (1, 1, False))
        self.assertEqual(
            sorted(found["unresolved"], key=lambda left: left["reason"]),
            [
                {"reason": "it is an editable install", "count": 1, "places": [{"file": "requirements.txt", "names": None}]},
                {"reason": "the package index does not have it", "count": 1, "places": [{"file": "requirements.txt", "names": "missing"}]},
            ],
        )
        other = d.run(repo, ONLY_LOCAL)
        self.assertIsNone(d.get(f"/repos/{repo['id']}/scans/{other['id']}/report")["summaries"]["resolution"])

    def test_unresolved_requirements_are_grouped_by_whatever_reason_the_scanner_gives(self):
        def note(path, reason):
            return {"path": path, "reason": reason}

        skipped = [
            note("a.txt", "2 requirement(s) were not resolved, because something new: x, y"),
            note("b.txt", "1 requirement(s) were not resolved, because something new: z"),
            note("c.txt", "7 more requirement(s) were not read, because the limit is 5000 in one file"),
            note("poetry.lock", "not parsed, because the limit for all lock files and manifests is 60 seconds"),
        ]
        self.assertEqual(
            resolution({"skippedByKind": {"sca": skipped}}, [])["unresolved"],
            [
                {"reason": "the limit is 5000 in one file", "count": 7, "places": [{"file": "c.txt", "names": None}]},
                {"reason": "something new", "count": 3, "places": [{"file": "a.txt", "names": "x, y"}, {"file": "b.txt", "names": "z"}]},
            ],
        )

    def test_nothing_is_asked_when_a_file_names_another_index(self):
        d = self.dashboard(make_stage=no_model)
        repo = d.add(self.temp_repo({**FILES, "sub/requirements.txt": "--index-url https://packages.example/simple\nprivate\n"}))
        lookups = d.get(f"/repos/{repo['id']}/full-preview")["indexLookups"]
        self.assertEqual((lookups["unpinned"], lookups["pinned"]), (0, 0))

    def test_the_lists_say_which_versions_were_resolved_and_where_licences_are_from(self):
        d, repo, run = self.resolved_scan()
        scan = f"/repos/{repo['id']}/scans/{run['id']}"
        [package] = d.get(f"{scan}/packages?search=lodash")["packages"]
        self.assertEqual((package["version"], package["resolved"]["from"], package["licenceSource"]), ("1.5", "lodash>=1", "expression"))
        self.assertRegex(package["resolved"]["on"], r"\A\d{4}-\d\d-\d\d\Z")
        [licence] = d.get(f"{scan}/licences?search=lodash")["licences"]
        self.assertEqual((licence["licence"], licence["licenceSource"], licence["resolved"]["from"]), ("GPL-3.0-only", "expression", "lodash>=1"))
        for name in ("pinned", "right"):
            [other] = [p for tab in ("healthy", "vulnerable") for p in d.get(f"{scan}/packages?tab={tab}&search={name}")["packages"]]
            self.assertNotIn("resolved", other)
        [match] = d.get("/sbom/search?package=lodash")["matches"]
        [row] = d.get("/sbom/components?search=lodash")["components"]
        [place] = d.get("/sbom/components/PyPI/lodash")["repositories"]
        [hot] = [item for item in d.get("/hotlist")["items"] if item["finding"].get("advisory") == LODASH]
        for item in (match, place["manifests"][0], d.get(f"/sbom/repos/{repo['id']}?search=lodash")["packages"][0], hot["finding"]):
            self.assertEqual(item["resolved"]["from"], "lodash>=1")
        self.assertEqual((row["resolvedVersions"], d.get("/sbom/components?search=pinned")["components"][0]["resolvedVersions"]), (1, 0))

    def test_a_version_that_one_file_pins_is_not_shown_as_resolved(self):
        d, repo, run = self.resolved_scan()
        components = d.store.read_part(repo["id"], run["id"], "components")
        [found] = [c for c in components if c["name"] == "lodash"]
        pin = {key: value for key, value in found.items() if key != "resolved"}
        d.store.save_part(d.store.read_run(repo["id"], run["id"]), "components", [*components, {**pin, "file": "dev/requirements.txt"}])
        [package] = d.get(f"/repos/{repo['id']}/scans/{run['id']}/packages?search=lodash")["packages"]
        self.assertEqual((package["version"], package["fileCount"], "resolved" in package), ("1.5", 2, False))
        self.assertEqual(d.get("/sbom/components?search=lodash")["components"][0]["resolvedVersions"], 0)


def needing(name, *texts):
    return json.dumps({"info": {"name": name, "version": "1.5", "license_expression": "MIT", "requires_dist": texts}, "releases": {"1.5": [{"yanked": False}]}}).encode()


class IndirectPackagesTest(ScanTestCase):
    """What the pages need about the packages that others need."""

    def scan(self, osv=True):
        d = self.dashboard(make_stage=no_model, osv=Osv())
        repo = d.add(self.temp_repo({"requirements.txt": "top>=1\nother\nheld==1\n"}))
        answers = {"top": needing("top", "lodash<2", "torn>1", "held>1", "gone"), "other": needing("other", "torn<1"), "lodash": needing("lodash"), "torn": needing("torn"), "held/1": pinned("held", "1")}
        with mock.patch.object(_IndexNetwork, "__call__", side_effect=AssertionError), mock.patch.object(ui_server, "scan_everything", partial(scan_everything, index_transport=Index(answers))):
            run = d.run(repo, {**ONLY_LOCAL, "scanOsvLookup": osv, NAME: True})
        return d, f"/repos/{repo['id']}/scans/{run['id']}"

    def test_the_summary_has_what_was_followed(self):
        for osv in (True, False):
            d, scan = self.scan(osv)
            followed = d.get(f"{scan}/report")["summaries"]["resolution"]["followed"]
            self.assertEqual({name: followed[name] for name in ("named", "indirect", "conflicts", "isComplete", "targets")}, {
                "named": 3, "indirect": 2, "conflicts": 2, "isComplete": False,
                "targets": [{"environment": "CPython 3.13 on Linux, 64-bit (x86_64)", "basis": "default: no version declared in the project's dependency files"}],
            })  # fmt: skip
            self.assertEqual(followed["notFollowed"], {"the package index does not have it (required by another package)": 1})
        # Of a scan that followed nothing.
        self.assertIsNone(resolution({"summaries": {}}, [])["followed"])

    def test_packages_with_a_conflict_are_not_among_the_healthy_ones(self):
        d, scan = self.scan()
        names = lambda tab: [(p["name"], p["version"]) for p in d.get(f"{scan}/packages?tab={tab}&details=true")["packages"]]
        self.assertEqual({tab: names(tab) for tab in ("vulnerable", "conflicts", "healthy", "dismissed")}, {"vulnerable": [("lodash", "1.5")], "conflicts": [("held", "1"), ("torn", "")], "healthy": [("other", "1.5"), ("top", "1.5")], "dismissed": []})
        held, torn = d.get(f"{scan}/packages?tab=conflicts&details=true")["packages"]
        self.assertEqual(held["conflicts"], [{"file": "requirements.txt", "why": "requirements conflict: some exclude the version", "requirements": [{"requirement": "held>1", "by": "top 1.5"}], "more": 0}])
        self.assertEqual([r["by"] for r in torn["conflicts"][0]["requirements"]], ["top 1.5", "other 1.5"])
        [entry] = [k for k in d.get(f"{scan}/report")["kinds"] if k["kind"] == "sca"]
        self.assertEqual(entry["extra"], {"healthyPackages": 2})
        # Nothing is known about the licence of one without a version.
        self.assertNotIn("torn", [p["name"] for p in d.get(f"{scan}/licences?tab=healthy")["licences"]])
        [place] = d.get("/sbom/components/PyPI/torn")["repositories"]
        self.assertEqual(len(place["manifests"][0]["conflicts"][0]["requirements"]), 2)
        [package] = d.get(f"{scan}/packages?tab=vulnerable&details=true")["packages"]
        self.assertEqual((package["resolved"]["target"], [n["name"] for n in package["path"]], "conflicts" in package), ("CPython 3.13 on Linux, 64-bit (x86_64)", ["top", "lodash"], False))


class InventoryPagesTest(ScanTestCase):
    def scanned_locally(self, files):
        d = self.dashboard(make_stage=no_model)
        repo = d.add(self.temp_repo(files))
        return d, repo, d.run(repo, ONLY_LOCAL)

    def test_packages_can_be_filtered_by_how_the_rules_see_their_licence(self):
        d, repo, _ = self.scanned_locally(FILES)
        for path, name in (("/sbom/components", "components"), (f"/sbom/repos/{repo['id']}", "packages")):
            everything = d.get(path)
            self.assertEqual((everything["of"], everything["total"]), (4, 4))
            self.assertEqual(everything["choices"]["licenceClass"], [{"value": value, "count": 1} for value in ("copyleft", "unknown", "none", "permissive")])
            for value, expected in {"permissive": "left", "copyleft": "right", "unknown": "odd", "none": "pinned"}.items():
                found = d.get(f"{path}?licenceClass={value}")
                self.assertEqual(([row["name"] for row in found[name]], found["total"], found["of"]), ([expected], 1, 4))
            self.assertEqual(d.get(f"{path}?licenceClass=copyleft&relation=direct")["total"], 0)
            self.assert_refused(d, path, "licenceClass=x")
        self.assertEqual(d.get(f"/sbom/repos/{repo['id']}")["repository"]["versionsByEcosystem"], {"PyPI": 1, "npm": 3})

    def test_cryptography_can_be_filtered_by_what_a_quantum_computer_breaks(self):
        d, repo, _ = self.scanned_locally({"app.py": CRYPTO})

        def names(query):
            return sorted({row["algorithm"] for row in d.get(f"/cbom/assets?{query}")["assets"]})

        self.assertEqual((names("quantum=true"), names("quantum=false")), (["RSA"], ["AES", "MD5"]))
        self.assertEqual((names("quantum=true&rating=fix-now"), names(f"quantum=true&repo={repo['id']}")), ([], ["RSA"]))
        self.assert_refused(d, "/cbom/assets", "quantum=yes")

    def test_a_use_of_cryptography_has_its_details_and_the_finding_about_it(self):
        d, repo, run = self.scanned_locally({"app.py": CRYPTO})

        def site(name):
            return d.get(f"/cbom/assets/{name}")["repositories"][0]["files"][0]["callSites"][0]

        self.assertEqual([(site(name)["mode"], site(name)["keyBits"]) for name in ("AES", "RSA", "MD5")], [("GCM", 256), (None, 4096), (None, None)])
        [finding] = [f for f in run["findings"] if f["kind"] == "crypto"]
        self.assertEqual([site(name)["finding"] for name in ("MD5", "RSA")], [finding["key"], None])


class PageTest(UiTestCase):
    def test_the_page_names_the_option_as_the_readme_does_and_has_no_forbidden_construct(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        texts = {}
        for name in ("README.md", "openaunt/ui/public/app.js", "openaunt/ui/public/index.html"):
            with open(os.path.join(root, name), encoding="utf-8") as f:
                texts[name] = f.read()
        page = texts["openaunt/ui/public/app.js"]
        [label] = re.findall(r"const RESOLVE_LABEL = '(.+)';", page)
        self.assertEqual(texts["README.md"].count(f'"{label}"'), 3)
        # The command of the IDE page is that of the README.
        [command] = re.findall(r"const HOOK_COMMAND = '(.+)';", page)
        self.assertIn(f"#!/bin/sh\n{command}\n", texts["README.md"])
        for name in ("openaunt/ui/public/app.js", "openaunt/ui/public/index.html"):
            self.assertIsNone(re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|\son\w+=\"", texts[name]), name)
        self.assertIn('href="#/ide"', texts["openaunt/ui/public/index.html"])


if __name__ == "__main__":
    unittest.main()
