import hashlib
import json
import os
import subprocess
import sys
import unittest
from collections import Counter
from dataclasses import replace
from pathlib import Path
from unittest import mock

from openaunt import advisories
from openaunt.gitdiff import git
from openaunt.scanners import run as scanner_run
from openaunt.scanners.dependencies import ADVISORY_URL, QUERY_URL
from openaunt.scanners.run import KINDS, finding_key, identified, packages_to_look_up, scan_everything, with_digests, without_repeats
from test_advisories import Web, record
from test_gitdiff import temp_dir, temp_repo, write
from test_scanner_dependencies import Index, pinned

# Joined at runtime so that no secret-shaped string sits in this file.
SECRET = "gh" + "p_" + "a1" * 18
LODASH = "GHSA-35jh-r3h4-6jhm"
MALWARE = "MAL-2025-1"


def npm_lock(*packages):
    """A package-lock.json with these packages, each a name, a version, a licence and more fields."""
    entries = {f"node_modules/{name}": {"version": version, "license": licence, **more} for name, version, licence, more in packages}
    return json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": {name: "*" for name, *_ in packages[:1]}}, **entries}}, indent=2)


LOCK = npm_lock(("lodash", "4.17.20", "MIT", {}), ("copied", "1.0.0", "GPL-3.0-only", {}), ("evil", "2.0.0", "MIT", {"dev": True}), ("fine", "3.0.0", "ISC", {}))
BRANCHES = "".join(f"    if value == {i}:\n        value += {i}\n" for i in range(17))
BLOCK = "".join(f"value_{i} = compute({i}, offset_{i})\n" for i in range(32))
PLANTED = {
    "app.py": f'import hashlib\n\nAPI_TOKEN = "{SECRET}"\nresult = eval(input())\ndigest = hashlib.md5(b"x")\nmissing = result == None\n',
    "maze.py": f"import os\n\n\ndef maze(value):\n{BRANCHES}    return value\n",
    "Dockerfile": "FROM python:3.12\nCMD python app.py\n",
    "package-lock.json": LOCK,
    "one.py": BLOCK,
    "two.py": BLOCK,
}


def advisory(id, name, **over):
    ranges = [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]
    return {"id": id, "summary": f"About {name}", "published": "2026-12-01T10:00:00Z", "affected": [{"package": {"name": name, "ecosystem": "npm"}, "ranges": ranges}], "database_specific": {"severity": "HIGH"}, **over}


class Osv:
    """In place of OSV.dev. `found` has the ids of advisories by package name."""

    def __init__(self, found=None, records=None):
        self.found = found or {"lodash": [LODASH], "evil": [MALWARE]}
        self.records = records or {LODASH: advisory(LODASH, "lodash", aliases=["CVE-2021-23337"]), MALWARE: advisory(MALWARE, "evil", summary="Steals tokens", published="2026-12-02T00:00:00Z")}
        self.asked, self.sent = [], []

    def __call__(self, url, body=None):
        self.asked.append(url)
        if url != QUERY_URL:
            return json.dumps(self.records[url.removeprefix(ADVISORY_URL)]).encode()
        names = [query["package"]["name"] for query in json.loads(body)["queries"]]
        self.sent += names
        return json.dumps({"results": [{"vulns": [{"id": id} for id in self.found.get(name, [])]} for name in names]}).encode()


def ai_review():
    return {"findings": [{"file": "app.py", "line": 5, "severity": "major", "category": "bug", "title": "No limit", "body": "b"}], "errors": []}


def refuse(url, body=None):
    raise AssertionError("OSV.dev was asked")


class ScanTest(unittest.TestCase):
    def test_a_scan_finds_something_of_every_kind(self):
        root = temp_repo(self, PLANTED)
        osv, said = Osv(), []
        result = scan_everything(root, transport=osv, review=ai_review, on_progress=said.append)
        by_kind = {kind: [f for f in result["findings"] if f["kind"] == kind] for kind in KINDS}
        self.assertEqual((result["errorsByKind"], sorted(result["kinds"])), ({}, sorted(KINDS)))
        self.assertEqual({kind: len(found) for kind, found in by_kind.items()}, {**dict.fromkeys(KINDS, 1), "sca": 2})
        self.assertTrue(all(len(f["key"]) == 16 for f in result["findings"]))
        self.assertEqual(len({f["key"] for f in result["findings"]}), len(result["findings"]))
        severities = [f["severity"] for f in result["findings"]]
        self.assertEqual(severities, sorted(severities, key=["critical", "major", "minor"].index))

        [secret], [sast], [iac], [licence], [crypto] = (by_kind[kind] for kind in ("secrets", "sast", "iac", "licence", "crypto"))
        self.assertEqual((secret["line"], secret["fingerprint"].partition(":")[0]), (3, "github-token"))
        self.assertEqual((sast["rule"], sast["cwe"], sast["snippet"]), ("OC-PY-001", "CWE-95", "result = eval(input())"))
        self.assertEqual((iac["file"], crypto["rule"], crypto["cwe"]), ("Dockerfile", "OC-CRYPTO-001", "CWE-328"))
        self.assertEqual({key: licence[key] for key in ("package", "version", "ecosystem", "licence", "licenceClass", "dev", "direct")}, {"package": "copied", "version": "1.0.0", "ecosystem": "npm", "licence": "GPL-3.0-only", "licenceClass": "copyleft", "dev": False, "direct": None})
        malware, lodash = by_kind["sca"]
        self.assertEqual({key: lodash[key] for key in ("package", "version", "ecosystem", "advisory", "aliases", "fixedVersions", "dev", "direct", "malicious", "published")}, {
            "package": "lodash", "version": "4.17.20", "ecosystem": "npm", "advisory": LODASH, "aliases": ["CVE-2021-23337"], "fixedVersions": ["4.17.21"], "dev": False, "direct": True, "malicious": False, "published": "2026-12-01T10:00:00Z",
        })
        self.assertEqual((malware["package"], malware["severity"], malware["malicious"], malware["dev"]), ("evil", "critical", True, True))

        self.assertEqual(result["facts"], {"size": {"files": 6, "lines": sum(text.count("\n") + (not text.endswith("\n")) for text in PLANTED.values()), "codeLines": 108}, "packages": 4, "healthyPackages": 2, "uncheckedPackages": 0, "cryptoByRating": {"fix-now": 1, "plan-migration": 0, "not-assessed": 0, "no-issue": 0}, "callSites": 1, "testCallSites": 0})
        self.assertEqual([c["name"] for c in result["components"]], ["lodash", "copied", "evil", "fine"])
        self.assertEqual([(a["algorithm"], a["test"]) for a in result["assets"]], [("MD5", False)])
        # Two scanners need them, but each question is asked once.
        self.assertEqual(Counter(osv.asked), {QUERY_URL: 1, ADVISORY_URL + LODASH: 1, ADVISORY_URL + MALWARE: 1})
        self.assertEqual([line.split()[0] for line in said], ["Scanning", "Analysing", "Checking", "Reading", "Sending", "Checking", "Listing", "Measuring", "Looking", "Looking", "Looking", "Looking", "Reviewing"])
        self.assertIn("4 package(s) to OSV.dev", said[4])

    def test_a_scanner_that_fails_does_not_stop_the_others(self):
        root = temp_repo(self, PLANTED)
        failure, seen = OSError(13, "x", "C:/private"), []

        def fail(*args, **options):
            raise failure

        with mock.patch.object(scanner_run, "scan_sast", fail), mock.patch.object(scanner_run, "scan_crypto", fail), mock.patch.object(scanner_run, "scan_iac", lambda root: {"findings": [], "skipped": [], "errors": ["part"]}):
            result = scan_everything(root, transport=fail, review=fail, on_error=seen.append)
        message = ["This scanner failed; the terminal has the details."]
        self.assertEqual({kind: result["errorsByKind"][kind] for kind in ("sast", "crypto", "ai", "iac")}, {"sast": message, "crypto": message, "ai": message, "iac": ["part"]})
        self.assertIn("OSV.dev did not say", result["errorsByKind"]["sca"][0])
        self.assertNotIn("private", json.dumps(message))
        self.assertEqual(seen, [failure] * 3)
        self.assertEqual(set(result["kinds"]), set(KINDS) - {"sast", "crypto", "ai", "iac", "sca"})
        self.assertEqual({f["kind"] for f in result["findings"]}, set(result["kinds"]))
        # The packages are known, but not whether they are vulnerable.
        self.assertEqual((len(result["components"]), result["assets"], result["facts"]["healthyPackages"]), (4, None, None))

    def test_without_a_lookup_and_a_review_nothing_is_sent(self):
        root = temp_repo(self, PLANTED)
        with mock.patch.object(scanner_run, "_fetch", refuse):
            result = scan_everything(root, lookup=False, transport=refuse)
        self.assertEqual(result["errorsByKind"], {})
        self.assertFalse({"sca", "ai"} & {f["kind"] for f in result["findings"]})
        self.assertEqual((sorted(result["kinds"]), result["facts"]["healthyPackages"]), (sorted(KINDS), None))
        self.assertIn({"path": "OSV.dev", "reason": "offline, so known vulnerabilities were not looked up"}, result["skippedByKind"]["sca"])

    def test_unpinned_requirements_are_resolved_when_asked_for(self):
        root = temp_repo(self, {"requirements.txt": "lodash>=1\npinned==2\n", "old/requirements.txt": "hidden\n"})
        info = {"name": "lodash", "version": "1.5", "license_expression": "GPL-3.0-only"}
        web = Index({"lodash": json.dumps({"info": info, "releases": {"1.5": [{"yanked": False}]}}).encode(), "pinned/2": pinned("pinned", "2")})
        off = scan_everything(root, exclude=["old/**"], transport=Osv(), index_transport=web)
        self.assertEqual((web.requests, [c["name"] for c in off["components"]]), ([], ["pinned"]))

        osv, said = Osv(), []
        result = scan_everything(root, exclude=["old/**"], transport=osv, resolve_unpinned=True, index_transport=web, on_progress=said.append)
        # Three steps need the answers, but each question is asked once, and only the package index is asked.
        self.assertEqual((web.asked, sorted(osv.sent)), (["lodash", "pinned/2"], ["lodash", "pinned"]))
        self.assertEqual({(scheme, host, port) for scheme, host, port, *_ in web.requests}, {("https", "pypi.org", 443)})
        self.assertTrue(any("pypi.org" in line for line in said))
        found = {f["kind"]: f for f in result["findings"]}
        component = result["components"][0]
        for item in (found["sca"], found["licence"], component):
            self.assertEqual((item["resolved"]["from"], item["relation"], item["direct"]), ("lodash>=1", "direct", True))
        self.assertEqual((found["sca"]["package"], found["sca"]["version"], found["sca"]["advisory"]), ("lodash", "1.5", LODASH))
        self.assertEqual((found["licence"]["licence"], found["licence"]["licenceSource"], found["licence"]["licenceClass"]), ("GPL-3.0-only", "expression", "copyleft"))
        self.assertEqual((result["facts"]["packages"], result["errorsByKind"], result["skippedByKind"]), (2, {}, {}))

        # Without the look-up of vulnerabilities as well.
        offline = scan_everything(root, exclude=["old/**"], lookup=False, transport=refuse, resolve_unpinned=True, index_transport=web)
        self.assertEqual([c["version"] for c in offline["components"]], ["1.5", "2"])

    def test_what_python_packages_need_is_followed_when_asked_for(self):
        root = temp_repo(self, {"requirements.txt": "top>=1\nother\n"})
        needs = {"top": ["lodash<2", "torn>1"], "other": ["torn<1"], "lodash": None, "torn": None}
        web = Index({name: json.dumps({"info": {"name": name, "version": "1.5", "license_expression": "MIT", "requires_dist": texts}, "releases": {"1.5": [{"yanked": False}]}}).encode() for name, texts in needs.items()})
        osv = Osv()
        result = scan_everything(root, transport=osv, resolve_unpinned=True, index_transport=web)
        # Each is asked for once. The one without a version is listed, but not looked up nor counted as healthy.
        self.assertEqual((web.asked, sorted(osv.sent)), (["lodash", "other", "top", "torn"], ["lodash", "other", "top"]))
        self.assertEqual((result["facts"]["packages"], result["facts"]["healthyPackages"]), (3, 2))
        components = {c["name"]: c for c in result["components"]}
        self.assertEqual((components["torn"]["version"], components["torn"]["conflict"]["requirements"][0]["by"]), ("", "top 1.5"))
        [finding] = [f for f in result["findings"] if f["kind"] == "sca"]
        for item in (finding, components["lodash"]):
            self.assertEqual((item["relation"], item["direct"], [n["name"] for n in item["path"]], item["resolved"]["from"]), ("transitive", False, ["top", "lodash"], "lodash<2"))
        self.assertIn("No file of the project pins this version.", finding["body"])
        self.assertEqual({name: result["summaries"]["sca"]["pythonResolution"][name] for name in ("named", "indirect", "conflicts", "isComplete")}, {"named": 2, "indirect": 2, "conflicts": 1, "isComplete": False})
        self.assertEqual(sum("not what is deployed" in s["reason"] for s in result["skippedByKind"]["sca"]), 1)

    def test_excluded_files_are_left_out_also_of_what_is_sent(self):
        lock = npm_lock(("hidden", "1.0.0", "GPL-3.0-only", {}), ("lodash", "4.17.20", "MIT", {}))
        root = temp_repo(self, {**PLANTED, "old/package-lock.json": lock, "old/x.py": "eval(a)\nhashlib.md5()\n"})
        osv = Osv({"lodash": [LODASH]}, {LODASH: advisory(LODASH, "lodash")})
        excluded = {"old/package-lock.json", "old/x.py"}
        self.assertEqual(len(packages_to_look_up(root, set())), 5)
        self.assertEqual({name for _, name, _ in packages_to_look_up(root, excluded)}, {"lodash", "copied", "evil", "fine"})
        result = scan_everything(root, exclude=["old/**"], transport=osv)
        self.assertEqual(sorted(osv.sent), ["copied", "evil", "fine", "lodash"])
        for items in [result["findings"], result["components"], result["assets"]]:
            self.assertEqual([item["file"] for item in items if item["file"].startswith("old/")], [])
        self.assertEqual([f["file"] for f in result["findings"] if f["kind"] == "sca"], ["package-lock.json"])
        osv.sent.clear()
        scan_everything(root, exclude=["**/package-lock.json"], transport=osv)
        self.assertEqual(osv.sent, [])

    def test_the_summary_leaves_out_excluded_files(self):
        root = temp_repo(self, {"package-lock.json": LOCK, "old/package-lock.json": npm_lock(("evil", "2.0.0", "MIT", {}), ("hidden", "1.0.0", "MIT", {}))})
        # Only in the excluded file is evil direct.
        for exclude, packages, vulnerable in [((), (2, 0, 3), (2, 0, 0)), (["old/**"], (1, 0, 3), (1, 0, 1))]:
            summary = scan_everything(root, exclude=exclude, transport=Osv())["summaries"]["sca"]
            self.assertEqual((tuple(summary["packagesByRelation"].values()), tuple(summary["vulnerablePackagesByRelation"].values())), (packages, vulnerable), exclude)

    def test_a_finding_and_its_component_say_the_same_about_the_relation(self):
        packages = {"lodash": {"version": "4.17.20", "license": "GPL-3.0", "dependencies": {"evil": "2"}}, "evil": {"version": "2.0.0", "license": "GPL-3.0"}}
        lock = json.dumps({"packages": {"": {"dependencies": {"lodash": "4"}}, **{f"node_modules/{name}": entry for name, entry in packages.items()}}}, indent=1)
        result = scan_everything(temp_repo(self, {"package-lock.json": lock, "requirements.txt": "lodash==1\n"}), transport=Osv())
        names = ("relation", "introducedBy", "introducedByMore", "path", "pathMore", "direct")
        said = {(c["file"], c["name"]): {name: c.get(name) for name in names} for c in result["components"]}
        findings = [f for f in result["findings"] if f["kind"] in ("sca", "licence")]
        self.assertEqual(len(findings), 5)
        for finding in findings:
            self.assertEqual({name: finding.get(name) for name in names}, said[finding["file"], finding["package"]], finding["title"])
        self.assertEqual([(said[key]["relation"], said[key]["direct"]) for key in sorted(said)], [("transitive", False), ("direct", True), ("unknown", None)])

    def test_a_kind_with_very_many_findings_keeps_the_most_severe(self):
        found = [{"file": f"f{i}.py", "line": 1, "severity": "major" if i == 7 else "minor", "category": "quality", "title": "t", "body": "b", "rule": "X"} for i in range(9)]
        with mock.patch.object(scanner_run, "scan_deadcode", lambda root: {"findings": found, "skipped": [], "errors": []}), mock.patch.object(scanner_run, "MAX_FINDINGS", 3):
            result = scan_everything(temp_repo(self, {"a.txt": "x\n"}), lookup=False)
        self.assertEqual([f["file"] for f in result["findings"]], ["f7.py", "f0.py", "f1.py"])
        self.assertIn("6 more", result["skippedByKind"]["deadcode"][0]["reason"])

    def test_secrets_of_the_review_that_the_files_do_not_have_are_kept_as_secrets(self):
        root = temp_repo(self, {"a.py": f'x = "{SECRET}"\n'})
        in_files = scan_everything(root, lookup=False)["findings"][0]
        other = {**in_files, "fingerprint": "github-token:0"}
        del other["kind"], other["key"]
        result = scan_everything(root, lookup=False, review=lambda: {"findings": [{k: v for k, v in in_files.items() if k not in ("kind", "key")}, other], "errors": []})
        self.assertEqual([(f["kind"], f["fingerprint"]) for f in result["findings"]], [("secrets", in_files["fingerprint"]), ("secrets", "github-token:0")])

    def test_the_local_database_answers_in_place_of_osv(self):
        cargo = "".join(f'[[package]]\nname = "{name}"\nversion = "{version}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' for name, version in [("smallvec", "1.6.0"), ("odd", "1.0.0"), ("fine", "1.0.0")])
        root = temp_repo(self, {"Cargo.lock": cargo, "go.mod": "module example.com/a\n\nrequire golang.org/x/net v0.1.0\n"})
        found = record(aliases=["CVE-2021-25900"])
        with mock.patch.dict(os.environ, {"OPENAUNT_HOME": temp_dir(self)}), mock.patch.object(scanner_run, "_fetch", refuse):
            advisories.update(["crates.io"], open_url=Web(records=[found, record("GHSA-odd", "odd", events=())]))
            said = []
            local = scan_everything(root, transport=advisories.Local(), lookup_unverified=True, on_progress=said.append)
            advisories.update(["Go"], open_url=Web(ecosystem="Go", records=[record("GO-1", "golang.org/x/net", "Go")]))
            both = scan_everything(root, transport=advisories.Local(), lookup_unverified=True)
            online = scan_everything(root, transport=Osv({"smallvec": [found["id"]]}, {found["id"]: found}))
            with mock.patch.object(scanner_run, "with_exploits", side_effect=OSError):
                self.assertIn("could not be read", scan_everything(root, transport=advisories.Local(), lookup_unverified=True)["skippedByKind"]["sca"][-1]["reason"])
        self.assertFalse(any("OSV.dev" in line for line in said))
        # A module that was not checked is an error, and a package that was not judged is no healthy one.
        self.assertIn("no data for Go", local["errorsByKind"]["sca"][0])
        self.assertIn("odd 1.0.0 could not be judged for GHSA-odd", local["skippedByKind"]["sca"][-1]["reason"])
        self.assertEqual((both["errorsByKind"], both["facts"]["packages"], both["facts"]["healthyPackages"], both["facts"]["uncheckedPackages"]), ({}, 4, 1, 1))
        self.assertEqual([f["advisory"] for f in both["findings"] if f["kind"] == "sca"], [found["id"], "GO-1"])
        # The same finding as after a look-up, which gets the data about exploitation too.
        [mine], [theirs] = ([f for f in result["findings"] if f.get("package") == "smallvec"] for result in (local, online))
        self.assertEqual(mine, theirs)
        self.assertEqual((mine["exploit"]["epss"], mine["fixedVersions"], mine["published"]), (0.5, ["1.6.1"], "2026-11-01T00:00:00Z"))

    def test_a_local_scan_has_the_details_of_more_advisories_than_a_look_up(self):
        count = 201
        cargo = "".join(f'[[package]]\nname = "p{i}"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' for i in range(count))
        root = temp_repo(self, {"Cargo.lock": cargo})
        records = [record(f"GHSA-{i}", f"p{i}", database_specific={"severity": "CRITICAL"}) for i in range(count)]
        with mock.patch.dict(os.environ, {"OPENAUNT_HOME": temp_dir(self)}):
            advisories.update(["crates.io"], open_url=Web(records=records))
            result = scan_everything(root, transport=advisories.Local())
            with mock.patch.object(advisories, "SCAN_SECONDS", -1):
                late = scan_everything(root, transport=advisories.Local())
            with mock.patch.object(advisories.Local, "source", replace(advisories.Local.source, lookups=200)):
                limited = scan_everything(root, transport=advisories.Local())
        found = [f for f in result["findings"] if f["kind"] == "sca"]
        self.assertEqual((len(found), {(f["severity"], f["securitySeverity"], f["securitySeverityBasis"]) for f in found}), (count, {("critical", "critical", "advisory-label")}))
        self.assertEqual((result["errorsByKind"], result["skippedByKind"].get("sca")), ({}, None))
        self.assertEqual(late["errorsByKind"]["sca"], ["201 package version(s) were not checked, because the limit for the local advisory database is -1 seconds"])
        self.assertEqual(limited["skippedByKind"]["sca"], [{"path": "advisories", "reason": "1 of 201 advisories were not looked up, because the limit is 200"}])

    def test_an_empty_repository_can_be_scanned(self):
        root = temp_dir(self, "openaunt-")
        git(root, "init")
        result = scan_everything(root, transport=refuse)
        self.assertEqual((result["findings"], result["errorsByKind"], result["components"], result["facts"]["size"]), ([], {}, [], {"files": 0, "lines": 0, "codeLines": 0}))


class KeyTest(unittest.TestCase):
    def test_keys_stay_when_lines_are_inserted_above(self):
        root = temp_repo(self, PLANTED)

        def keys():
            return {f["kind"]: (f["key"], f["line"]) for f in scan_everything(root, transport=Osv(), review=ai_review)["findings"]}

        before = keys()
        write(root, {name: ("\n\n" if name.endswith("lock.json") else "# one\n# two\n") + text for name, text in PLANTED.items()})
        after = keys()
        self.assertEqual({kind: key for kind, (key, _) in before.items()}, {kind: key for kind, (key, _) in after.items()})
        self.assertEqual({kind for kind in before if before[kind][1] == after[kind][1]}, {"ai"})

    def test_what_a_key_is_made_of(self):
        base = {"kind": "sast", "file": "a.py", "line": 1, "rule": "R", "snippet": " eval(a) ", "title": "t", "category": "security"}
        first, second, third, other = (f["key"] for f in identified([{**base, "line": 9}, {**base, "line": 3, "snippet": "eval(a)"}, {**base, "line": 20}, {**base, "file": "b.py"}]))
        self.assertEqual(len({first, second, third, other}), 4)
        # Counted from the top.
        self.assertEqual([second, first, third], [finding_key(base, n) for n in range(3)])
        for change in [{"rule": "S"}, {"file": "b.py"}, {"snippet": "x"}, {"kind": "iac"}]:
            self.assertNotEqual(finding_key({**base, **change}), finding_key(base))
        without = {key: value for key, value in base.items() if key != "snippet"}
        self.assertNotEqual(finding_key({**without, "title": "u"}), finding_key(without))

        for finding, same, different in [
            ({"kind": "secrets", "fingerprint": "f:1", "file": "a"}, {"line": 5, "title": "x"}, [{"fingerprint": "f:2"}, {"file": "b"}]),
            ({"kind": "sca", "ecosystem": "npm", "package": "p", "version": "1", "advisory": "A"}, {"file": "other/package-lock.json", "aliases": ["B"]}, [{"version": "2"}, {"advisory": "B"}, {"ecosystem": "PyPI"}]),
            ({"kind": "licence", "ecosystem": "npm", "package": "p", "version": "1"}, {"file": "x", "licence": "MIT"}, [{"package": "q"}]),
            ({"kind": "ai", "file": "a", "category": "bug", "title": "t"}, {"line": 4, "body": "new words"}, [{"title": "u"}, {"category": "security"}]),
        ]:
            self.assertEqual(finding_key({**finding, **same}), finding_key(finding))
            for change in different:
                self.assertNotEqual(finding_key({**finding, **change}), finding_key(finding), change)

    def test_a_text_that_can_have_a_password_gets_a_slow_digest(self):
        lines = ["eval(a)", "eval(a); password = 'Summer2024'", "pw = 'Summer2024'; eval(a)", "eval(a, *b, " + "c, " * 1000 + ")", "login(\n    'root', password=\n    'Summer2024', x=eval(a))"]
        findings = [{"kind": "sast", "file": f"{i}.py", "line": 1, "rule": "R", "title": "t", "snippet": "pw = [redacted]" if line.startswith("pw") else "x", "key": f"k{i}"} for i, line in enumerate(lines)]
        root = temp_repo(self, {f"{i}.py": f"{line}\n" for i, line in enumerate(lines)})
        found = with_digests(root, findings, {})
        fast = [hashlib.sha256("\n".join(map(str.strip, line.split("\n"))).encode()).hexdigest()[:16] for line in lines]
        self.assertEqual([f["digest"] == other for f, other in zip(found, fast, strict=True)], [True, False, False, False, False])
        self.assertEqual(found, with_digests(root, findings, {}))
        # The key is the salt.
        self.assertNotEqual(found[1]["digest"], with_digests(root, [{**findings[1], "key": "other"}], {})[0]["digest"])
        with mock.patch.object(scanner_run, "MAX_SLOW_DIGESTS", 2):
            self.assertEqual(["digest" in f for f in with_digests(root, findings, {})], [True, True, True, False, False])
            result = scan_everything(root, security_only=True, lookup=False)
            self.assertRegex(next(s["reason"] for s in result["skippedByKind"]["sast"] if s["path"] == "digests"), "^[0-9]+ findings have no digest")

    def test_findings_without_a_kind_get_one(self):
        found = [{"file": "a", "line": 1, "category": "bug", "title": "t"}, {"file": "a", "line": 1, "category": "security", "title": "t", "fingerprint": "f:1"}]
        self.assertEqual([f["kind"] for f in identified(found)], ["ai", "secrets"])
        self.assertEqual([f["kind"] for f in identified(found, "ai")], ["ai", "ai"])
        self.assertEqual(identified(identified(found)), identified(found))


class RepeatTest(unittest.TestCase):
    def test_one_scanner_keeps_what_several_see_on_a_line(self):
        def finding(kind, cwe=None, line=1, **more):
            return {"kind": kind, "file": "a.py", "line": line, **({"cwe": cwe} if cwe else {}), **more}

        secret = finding("secrets", fingerprint="f:1")
        for others, kept in [
            ([finding("sast", "CWE-798")], []),
            ([finding("iac", "CWE-798"), finding("crypto", "CWE-321")], []),
            # Another weakness, another line, or no word about the weakness.
            ([finding("sast", "CWE-95"), finding("sast", "CWE-798", 2), finding("ai"), finding("deadcode")], None),
            ([finding("secrets", fingerprint="f:2")], None),
        ]:
            self.assertEqual(without_repeats([*others, secret]), [*(others if kept is None else kept), secret])
        crypto = [finding("crypto", "CWE-338", title="one"), finding("crypto", "CWE-338", title="two")]
        self.assertEqual(without_repeats([finding("sast", "CWE-338"), *crypto]), crypto)

    def test_a_credential_in_the_code_is_reported_as_the_secret(self):
        root = temp_repo(self, {"a.py": f'API_TOKEN = "{SECRET}"\nPASSWORD = "hunter2-xyz"\n'})
        found = scan_everything(root, lookup=False)["findings"]
        self.assertEqual([(f["kind"], f["line"]) for f in found], [("secrets", 1), ("sast", 2)])
        alone = scanner_run.scan_sast(root)["findings"]
        self.assertEqual([f["line"] for f in alone], [1, 2])


class CommandTest(unittest.TestCase):
    def test_the_command_has_every_scanner_and_prints_findings_without_a_cwe_and_a_snippet(self):
        root = temp_repo(self, PLANTED)

        def run(*args):
            result = subprocess.run([sys.executable, "-m", "openaunt.scanners", root, "--offline", *args], env={**os.environ, "PYTHONPATH": str(Path(__file__).parent.parent)}, capture_output=True, encoding="utf-8")
            self.assertEqual(result.returncode, 0, result.stderr)
            return result

        everything = "complexity,dependencies,sast,iac,crypto,docstrings,deadcode,duplicates,sbom"
        shown = run("--only", everything)
        self.assertIn("maze.py:1  MINOR  quality  Unused import os\n  OC-DEAD-001\n", shown.stdout)
        self.assertIn("  OC-CRYPTO-001  CWE-328  ", shown.stdout)
        self.assertIn("4 package(s) in lock files", shown.stderr)
        found = json.loads(run("--json", "--only", everything).stdout)
        self.assertEqual((list(found), len(found["components"]), len(found["assets"])), (["findings", "skipped", "errors", "assets", "components"], 4, 1))
        self.assertEqual(list(json.loads(run("--json", "--only", "deadcode").stdout)), ["findings", "skipped", "errors"])

    def test_the_command_runs_antipatterns(self):
        root = temp_repo(self, {"a.py": "try:\n    f()\nexcept:\n    g()\n"})
        result = subprocess.run([sys.executable, "-m", "openaunt.scanners", root, "--json", "--only", "antipattern"], env={**os.environ, "PYTHONPATH": str(Path(__file__).parent.parent)}, capture_output=True, encoding="utf-8")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([(f["file"], f["line"], f["rule"].startswith("OC-")) for f in json.loads(result.stdout)["findings"]], [("a.py", 3, True)])


if __name__ == "__main__":
    unittest.main()
