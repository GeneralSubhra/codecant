"""The security score of a repository, and the security policies among the quality gates."""

import json
import unittest

from openaunt.assessment import GRADES, build_assessment
from openaunt.scanners import dependencies as scanners
from openaunt.scanners import sast
from openaunt.scanners.run import KINDS, identified
from openaunt.scanners.supplychain import NOT_CHECKED
from openaunt.ui import gates, scans
from openaunt.ui.repo import HttpError
from openaunt.ui.score import RANGES, security_score, unknown_by_exclude
from openaunt.ui.server import _as_input
from openaunt.ui.store import iso_date, now_ms
from test_ui_hotlist import FULL, HotlistTestCase, exploit, found, package, scored
from test_ui_scans import FULL as WITH_MODEL
from test_ui_scans import Osv, ScanTestCase, fake_model
from test_ui_server import stored_run

# A vector with the score 9.8, and one with 5.3.
CRITICAL_VECTOR, MEDIUM_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
WHOLE = {"kind": "review", "options": FULL, "kinds": list(KINDS), "errorsByKind": {}, "skippedByKind": {}}


def many(count, **more):
    return [found(line=i + 1, title=f"t{i}", **more) for i in range(count)]


def medium(count):
    return [package(f"p{i}", severity="minor", cvss={"version": "3.1", "vector": MEDIUM_VECTOR, "score": 5.3}, securitySeverity="medium") for i in range(count)]


class ScoreTest(unittest.TestCase):
    def of(self, findings, **over):
        said = security_score(stored_run({"id": "r"}, **{**WHOLE, **over}), findings)
        if said["score"] is not None:
            self.assertEqual(said["score"], 100 - sum(item["points"] for item in said["items"]))
            self.assertTrue(RANGES[said["grade"]][0] <= said["score"] <= RANGES[said["grade"]][1])
        return said

    def test_the_grade_is_that_of_an_assessment_with_the_same_findings(self):
        cases = [[], many(1, severity="minor"), many(10, severity="minor"), medium(2), medium(3), many(1), many(5), many(1, severity="critical"), many(2, severity="critical"), many(300), many(300, severity="critical"),
                 [package(severity="minor", cvss={"version": "3.1", "vector": CRITICAL_VECTOR, "score": 9.8}, securitySeverity="critical")]]
        grades = []
        for findings in cases:
            run = stored_run({"id": "r"}, **{**WHOLE, "findings": identified(findings)})
            summary = build_assessment("n", "s", scans=[_as_input({"id": "r", "name": "r"}, run, {})], generated=iso_date(now_ms()))["summary"]
            grades.append(self.of(findings)["grade"])
            self.assertEqual(grades[-1], summary["grade"], len(findings))
        self.assertEqual(grades, ["A", "B", "C", "B", "C", "D", "E", "E", "F", "E", "F", "E"])
        self.assertEqual({row[0] for row in GRADES}, set(RANGES))

    def test_every_point_has_its_reason(self):
        self.assertEqual(self.of([]), {"score": 100, "grade": "A", "items": [], "missing": []})
        said = self.of([*many(1, severity="critical"), *many(2), package(exploit=exploit(0.9, kev=True))])
        self.assertEqual([(item["reason"], item["points"]) for item in said["items"]], [("Grade E, because one Critical finding is open", 61), ("1 open Critical finding", 5), ("3 open High findings", 9), ("1 finding known to be exploited", 5)])
        self.assertEqual((said["score"], said["grade"]), (20, "E"))
        # Never out of the range of its grade, and the item says so.
        said = self.of(many(20, severity="critical"))
        self.assertEqual((said["score"], said["items"][-1]), (0, {"reason": "20 open Critical findings, which would be 100 points, but 0 is the lowest score with the grade F", "points": 19}))

    def test_only_security_counts(self):
        self.assertEqual(self.of([found("complexity", category="quality", severity="critical"), found("ai", category="bug", severity="critical")])["score"], 100)
        self.assertEqual(self.of([found("ai", severity="critical")])["grade"], "E")

    def test_a_scan_from_before_the_supply_chain_checks_keeps_its_score(self):
        kinds = [k for k in KINDS if k != "supplychain"]
        note = {"reason": "Supply-chain checks were not part of this scan, so nothing is known about them", "points": 0}
        old = self.of([], kinds=kinds)
        self.assertEqual((old["score"], old["items"], old["missing"]), (100, [note], []))
        failed = self.of([], kinds=kinds, errorsByKind={"supplychain": ["It broke."]})
        self.assertEqual((failed["score"], failed["items"], failed["missing"]), (None, [], [{"kind": "supplychain", "why": "The scanner reported an error: It broke."}]))
        run = stored_run({"id": "r"}, **{**WHOLE, "kinds": kinds})
        [entry] = [e for e in scans.report(run, {})["kinds"] if e["kind"] == "supplychain"]
        self.assertEqual(entry["status"], "off")

    def test_a_scan_without_the_ai_review_has_a_score_that_says_so(self):
        said = self.of([], options={**FULL, "scanAiReview": False})
        self.assertEqual((said["score"], said["items"], said["missing"]), (100, [{"reason": "The AI review was not part of this scan", "points": 0}], []))

    def test_without_the_whole_answer_there_is_no_score(self):
        cases = [
            ({"kinds": [k for k in KINDS if k != "ai"], "errorsByKind": {"ai": ["No key."]}}, [("ai", "The scanner reported an error: No key.")]),
            ({"kinds": [k for k in KINDS if k != "ai"]}, [("ai", "The scan has no answer from this scanner.")]),
            # A lock file of which nothing was read, whatever the reason.
            ({"skippedByKind": {"sca": [{"path": "a/package-lock.json", "reason": "malformed"}]}}, [("sca", "A lock file could not be read: a/package-lock.json: malformed")]),
            ({"skippedByKind": {"sca": [{"path": "poetry.lock", "reason": "over 20 MB"}]}}, [("sca", "A lock file could not be read: poetry.lock: over 20 MB")]),
            # An unread lock file can be among the rest.
            ({"skippedByKind": {"sca": [{"path": "…", "reason": "12 more"}]}}, [("sca", "Too many notes about dependency files to keep: 12 more, and a lock file that could not be read can be among them.")]),
            # Its text decides, and not a name in it.
            ({"skippedByKind": {"sca": [{"path": "advisories", "reason": "3 advisories of exploitation-kit were not looked up"}]}}, [("sca", "The lookup is not complete: 3 advisories of exploitation-kit were not looked up")]),
            ({"skippedByKind": {"sca": [{"path": "advisories", "reason": "the local data about exploitation could not be read"}]}}, []),
            ({"options": {**FULL, "scanOsvLookup": False}}, [("sca", "This was off in the scan.")]),
            ({"kinds": [k for k in KINDS if k != "sast"]}, [("sast", "The scan has no answer from this scanner.")]),
            ({"errorsByKind": {"iac": ["It \x1b[31mbroke."]}}, [("iac", "The scanner reported an error: It  [31mbroke.")]),
            ({"skippedByKind": {"sca": [{"path": "OSV.dev", "reason": "3 advisories were not looked up"}, {"path": "a", "reason": "x"}]}}, [("sca", "The lookup is not complete: 3 advisories were not looked up")]),
            ({"options": {**FULL, "scope": {"include": ["a"], "exclude": []}}}, [(None, "The scan read only a part of the files.")]),
            ({"status": "running"}, [(None, "The scan did not finish.")]),
            # A check of quality that failed says nothing about security.
            ({"kinds": [k for k in KINDS if k != "docstrings"]}, []),
        ]
        for over, missing in cases:
            said = self.of(many(1, severity="critical"), **over)
            self.assertEqual([(m["kind"], m["why"]) for m in said["missing"]], missing)
            self.assertEqual((said["score"] is None, said["grade"] is None), (bool(missing), bool(missing)))
            self.assertTrue(said["items"])

    def test_what_was_only_partly_checked_costs_the_best_grade(self):
        notes = [
            ("sca", "requirements.txt", "2 requirement(s) not pinned with == were not checked"),
            ("sast", "big.py", "over 1 MB"),
            ("secrets", "data.txt", "diff too large"),
            ("sca", "advisories", "npm package a 1 could not be judged for GHSA-1: the affected versions cannot be compared with it"),
            ("sca", "requirements.txt", scanners.NOT_JUDGED),
        ]
        for kind, path, reason in notes:
            said = self.of([], skippedByKind={kind: [{"path": path, "reason": reason}]})
            self.assertEqual((said["score"], said["grade"], said["missing"], said["items"]), (99, "B", [], [{"reason": f"not checked: {path}: {reason}", "points": 1}]))
        more = {"path": "findings", "reason": "900 more, none of them more severe, are not listed"}
        self.assertEqual(self.of([], skippedByKind={"sast": [more]})["items"], [{"reason": f"not checked: findings of Static analysis: {more['reason']}", "points": 1}])
        said = self.of([], options={**FULL, "exclude": ["**"]})
        self.assertEqual((said["score"], said["items"]), (99, [{"reason": "not checked: the files that `exclude` names: **", "points": 1}]))
        # It takes only the first place, and nothing from a grade that is lower anyway.
        said = self.of(many(1), skippedByKind={"sast": [{"path": f"{i}.py", "reason": "over 1 MB"} for i in range(5)]})
        self.assertEqual((said["score"], said["items"][-1]), (self.of(many(1))["score"], {"reason": "not checked: 0.py, 1.py, 2.py and 2 more: over 1 MB", "points": 0}))

    def test_every_note_is_a_gap_but_for_two(self):
        gaps = [
            ("secrets", "a.cs", "binary"), ("secrets", "s.env", "binary"), ("sast", "a.js", "binary"), ("secrets", "a.png.txt", "binary"), ("sast", "a.py", "not generated"), ("crypto", "vendor/a.py", "vendored"),
            ("sca", "advisories", "the local data about exploitation could not be read"), ("sca", "pom.xml", scanners.NO_LOCK), ("sca", "node_modules/a/package-lock.json", "vendored"), ("crypto", "x", "a new kind of note"),
        ]
        for kind, path, reason in gaps:
            said = self.of([], skippedByKind={kind: [{"path": path, "reason": reason}]})
            self.assertEqual((said["score"], said["grade"], said["missing"], said["items"]), (99, "B", [], [{"reason": f"not checked: {path}: {reason}", "points": 1}]))
        files = [{"path": f"{i}.js", "reason": "generated"} for i in range(4)]
        said = self.of([], skippedByKind={"sast": files, "secrets": [*files, {"path": "logo.PNG", "reason": "binary"}], "docstrings": [{"path": "a.py", "reason": "over 1 MB"}]})
        self.assertEqual(said, {"score": 100, "grade": "A", "items": [{"reason": "not checked: 4 generated or minified files: 0.js, 1.js, 2.js and 1 more", "points": 0}], "missing": []})

    def test_what_is_only_named(self):
        for kind, path, reason in (("sca", "package-lock.json", "lockfile version 1 records no licences"), ("sca", "Python dependencies", scanners.NO_LICENCES), ("supplychain", "composer.lock", NOT_CHECKED["composer.lock"]), ("supplychain", "uv.lock", NOT_CHECKED["uv.lock"])):
            said = self.of([], skippedByKind={kind: [{"path": path, "reason": reason}]})
            self.assertEqual((said["score"], said["items"]), (100, [{"reason": f"not checked: {path}: {reason}", "points": 0}]))
        ignored = {"sast": [{"path": "a.py", "reason": "2 finding(s) suppressed by an ignore comment"}, {"path": "b.py", "reason": "1 finding(s) suppressed by an ignore comment"}], "crypto": [{"path": "a.py", "reason": "1 finding(s) suppressed by an ignore comment"}]}
        said = self.of([], skippedByKind=ignored)
        self.assertEqual((said["score"], said["items"]), (100, [{"reason": "4 findings left out by an openaunt:ignore comment: a.py, b.py", "points": 0}]))
        # A format that nobody can read as text, whatever the reason.
        self.assertEqual(self.of([], skippedByKind={"secrets": [{"path": "a.png", "reason": "diff too large"}], "sast": [{"path": "b.gif", "reason": "over 1 MB"}]})["items"], [])

    def test_what_the_review_by_the_model_left_out(self):
        left_out = [{"path": f"{i}.py", "reason": "over the full-review limit"} for i in range(42)]
        self.assertEqual(self.of([], skipped=left_out)["items"], [{"reason": "not checked: 0.py, 1.py, 2.py and 39 more: over the full-review limit", "points": 1}])
        self.assertEqual(self.of([], skipped=left_out[:1], skippedMore=7)["items"][1]["reason"], "not checked: more notes of AI review findings: 7 more")
        self.assertEqual(self.of([], skipped=[{"path": "a.png", "reason": "binary"}, {"path": "package-lock.json", "reason": "generated"}])["score"], 100)
        self.assertEqual(self.of([], skipped=left_out, options={**FULL, "scanAiReview": False})["score"], 100)
        # The item about the patterns says it already.
        self.assertEqual(len(self.of([], skipped=[{"path": "a.py", "reason": "excluded"}], options={**FULL, "exclude": ["a.py"]})["items"]), 1)


class PolicyTest(unittest.TestCase):
    def said(self, gate, findings, threshold=0, history=None, over=None, states=None, components=(), **more):
        run = stored_run({"id": "r"}, **{**WHOLE, "findings": identified(findings), **(over or {})})
        [checked] = gates.check_gates([{"id": "x", "gate": gate, "threshold": threshold, **more}])
        # As it is stored.
        self.assertEqual(gates.check_gates([json.loads(json.dumps(checked))]), [checked])
        states = {f["key"]: states for f in run["findings"]} if states else {}
        [line] = gates.evaluate([checked], scans.report(run, states), [], scans.with_states(run["findings"], states), history, components)["gates"]
        return line["status"], line["value"], line["message"]

    def test_known_exploited(self):
        listed, other, unknown = package("a", exploit=exploit(kev=True)), package("b", exploit=exploit()), package("c")
        self.assertEqual(self.said("known_exploited", [listed, other]), ("failed", 1, "1 open vulnerability known to be exploited; the limit is 0."))
        self.assertEqual(self.said("known_exploited", [listed, other], 1)[:2], ("passed", 1))
        self.assertEqual(self.said("known_exploited", [other]), ("passed", 0, "0 open vulnerabilities known to be exploited; the limit is 0."))
        # What is not known can break it, unless it is broken already or cannot be any more.
        self.assertEqual(self.said("known_exploited", [other, unknown]), ("not_applicable", None, "This cannot be judged: 1 open vulnerability has no data about exploitation. Run openaunt advisories update, then scan again."))
        self.assertEqual(self.said("known_exploited", [listed, unknown])[0], "failed")
        self.assertEqual(self.said("known_exploited", [other, unknown], 1)[0], "passed")
        self.assertEqual(self.said("known_exploited", [])[0], "passed")
        self.assertEqual(self.said("known_exploited", [listed], states={"state": "dismissed"})[0], "passed")
        self.assertEqual(self.said("known_exploited", [], over={"options": {**FULL, "scanOsvLookup": False}})[0::2], ("not_applicable", "This was turned off for the scan."))
        self.assertEqual(self.said("known_exploited", [], over={"errorsByKind": {"sca": ["x"]}})[0::2], ("failed", "The scanner reported an error: x"))

    def test_the_probability_of_exploitation(self):
        found = [package("a", exploit=exploit(0.0999)), package("b", exploit=exploit())]
        self.assertEqual(self.said("epss", found[:1], 10), ("passed", 9.9, "The highest probability of exploitation of an open vulnerability is 9.9%; it must be below 10%."))
        # Without a value nobody knows, also when the local data was there. That is so for every advisory without a CVE id.
        self.assertEqual(self.said("epss", found, 10), ("not_applicable", None, "This cannot be judged: EPSS has no value for 1 open vulnerability."))
        self.assertEqual(self.said("epss", found, 9.9)[:2], ("failed", 9.9))
        self.assertEqual(self.said("epss", [package(exploit=exploit(0.29))], 29)[:2], ("failed", 29.0))
        self.assertEqual(self.said("epss", [package(exploit=exploit(0.5)), package("c")], 10)[0], "failed")
        self.assertEqual(self.said("epss", [package(exploit=exploit(0.05)), package("c")], 10)[:2], ("not_applicable", None))
        self.assertEqual(self.said("epss", found[1:], 0)[0], "not_applicable")
        self.assertEqual(self.said("epss", [], 10), ("passed", None, "No open vulnerability has a probability of exploitation of 10% or more."))

    def test_a_fix_is_available(self):
        found = [package("a", severity="critical", fixedVersions=["2.0.0"]), package("b", severity="critical"), package("c", severity="critical", fixedVersions=["0.9.0"]), package("d", fixedVersions=["2.0.0"])]
        self.assertEqual(self.said("fix_available", found, severity="critical"), ("failed", 1, "1 open critical vulnerability with a fix available; the limit is 0."))
        self.assertEqual(self.said("fix_available", found, 2, severity="major")[:2], ("passed", 2))
        self.assertEqual(self.said("fix_available", found[1:3], severity="critical")[0], "passed")
        # There is a fix, but nobody can say whether it is above the version in use.
        odd = package("e", version="1.0.0.Final", severity="critical", fixedVersions=["1.1.0.Final"])
        self.assertEqual(self.said("fix_available", [odd], severity="critical"), ("not_applicable", None, "This cannot be judged: the fixed versions of 1 open vulnerability cannot be compared with the one in use."))
        self.assertEqual(self.said("fix_available", [odd, found[0]], severity="critical")[:2], ("failed", 1))

    def test_each_policy_needs_only_its_own_data(self):
        lookup, licence = ("known_exploited", "epss", "fix_available", "sca"), ("licence_class",)
        more = {"epss": {"threshold": 10}, "licence_class": {"licenceClass": "copyleft"}, "open_days": {"history": {"now": "2026-02-01T00:00:00.000Z", "cut": None, "since": {}}}}
        cases = [
            ("OSV.dev", "3 advisories were not looked up", lookup), ("advisories", "npm package a 1 could not be judged for X: the affected versions cannot be compared with it", lookup), ("findings", "900 more, none of them more severe, are not listed", lookup),
            ("package-lock.json", "malformed", lookup + licence), ("poetry.lock", "over 20 MB", lookup + licence), ("requirements.txt", "2 requirement(s) not pinned with == were not checked", lookup + licence), ("pom.xml", scanners.NO_LOCK, lookup + licence),
            ("package-lock.json", "a new kind of note", lookup + licence), ("package-lock.json", "2 entries are not from the public registry, so their vulnerabilities were not looked up", lookup),
            ("advisories", "the local data about exploitation could not be read", ()), ("package-lock.json", "lockfile version 1 records no licences", ()), ("package-lock.json", "the dependency graph could not be read, so it is not listed which packages bring in the others", ()),
        ]
        for path, reason, unknown in cases:
            over = {"skippedByKind": {"sca": [{"path": path, "reason": reason}]}}
            for gate in (*lookup, *licence, "open_days"):
                self.assertEqual(self.said(gate, [], over=over, **more.get(gate, {}))[0], "not_applicable" if gate in unknown else "passed", (gate, reason))
            # What is known is enough to fail.
            self.assertEqual(self.said("known_exploited", [package(exploit=exploit(kev=True))], over=over)[:2], ("failed", 1))
            self.assertEqual(self.said("sca", [package()], over=over)[:2], ("failed", 1))

    def test_a_scan_without_a_look_up_has_licences_and_ages(self):
        over = {"options": {**FULL, "scanOsvLookup": False}, "skippedByKind": {"sca": [{"path": "OSV.dev", "reason": "offline, so known vulnerabilities were not looked up"}]}}
        self.assertEqual(self.said("licence_class", [], over=over, licenceClass="copyleft")[0], "passed")
        self.assertEqual(self.said("open_days", [], history={"now": "2026-02-01T00:00:00.000Z", "cut": None, "since": {}}, over=over)[0], "passed")
        self.assertEqual([self.said(gate, [], over=over)[2] for gate in ("sca", "fix_available")], ["This was turned off for the scan."] * 2)

    def test_the_badge_does_not_say_passed_without_an_answer_about_the_packages(self):
        listed = gates.check_gates([{"id": "x", "gate": "sca", "threshold": 0}, {"id": "z", "gate": "secrets", "threshold": 0}])
        for notes, options, status in (([], FULL, "passed"), ([{"path": "pom.xml", "reason": scanners.NO_LOCK}], FULL, "not_judged"), ([], {**FULL, "scanOsvLookup": False}, "passed")):
            run = stored_run({"id": "r"}, **{**WHOLE, "options": options, "skippedByKind": {"sca": notes}})
            self.assertEqual(gates.evaluate(listed, scans.report(run, {}), [])["status"], status)

    def test_a_dependency_file_that_exclude_leaves_out(self):
        def sentence(paths, **over):
            return unknown_by_exclude(stored_run({"id": "r"}, totals={"files": 1}, options={**FULL, "exclude": ["x"]}, skipped=[{"path": path, "reason": "excluded"} for path in paths], **over))

        self.assertIsNone(sentence(["a.py", "tests/setup.py"]))
        self.assertEqual(sentence(["web/package-lock.json", "a.py", "pom.xml"]), "`exclude` leaves out web/package-lock.json, pom.xml.")
        self.assertIn("not known", sentence(["a.py"], skippedMore=3))
        run = stored_run({"id": "r"}, **WHOLE)
        listed = gates.check_gates([{"id": gate, "gate": gate, "threshold": 1, **more} for gate, more in (("sca", {}), ("epss", {}), ("licence_class", {"licenceClass": "copyleft"}))])
        said = gates.evaluate(listed, scans.report(run, {}), [], excluded="`exclude` leaves out pom.xml.")
        self.assertEqual({line["message"] for line in said["gates"]}, {"This cannot be judged: `exclude` leaves out pom.xml."})

    def test_when_no_gate_could_be_judged_nothing_passed(self):
        run = stored_run({"id": "r"}, **{**WHOLE, "findings": identified([package()])})
        found = scans.with_states(run["findings"], {})
        listed = gates.check_gates([{"id": "x", "gate": "epss", "threshold": 10}, {"id": "y", "gate": "coverage", "threshold": 80}, {"id": "z", "gate": "secrets", "threshold": 0}])
        self.assertEqual([gates.evaluate(some, scans.report(run, {}), [], found)["status"] for some in (listed[:2], listed)], ["not_judged", "passed"])

    def test_a_denied_licence(self):
        def licence(name, licence_class, text="X"):
            return found("licence", title=name, package=name, version="1", ecosystem="npm", licence=text, licenceClass=licence_class)

        listed = [licence("a", "copyleft"), licence("b", "unknown"), licence("c", "unknown", None)]
        for denied in gates.DENIABLE:
            self.assertEqual(self.said("licence_class", listed, licenceClass=denied)[:2], ("failed", 1), denied)
        self.assertEqual(self.said("licence_class", listed[1:], licenceClass="copyleft"), ("passed", 0, "0 open findings about packages with a copyleft licence; the limit is 0."))
        odd = found("licence", title="odd", package="odd", version=None, ecosystem=None)
        self.assertEqual(self.said("licence_class", [odd], licenceClass="copyleft")[0], "not_applicable")
        for reason in ("their lock files record no licences, so these were not checked", "the licences of 2 package version(s) were not read, because it was too late: a, b"):
            over = {"skippedByKind": {"sca": [{"path": "Python dependencies", "reason": reason}]}}
            self.assertEqual(self.said("licence_class", [], over=over, licenceClass="copyleft"), ("not_applicable", None, f"This cannot be judged: {reason}"))
            self.assertEqual(self.said("licence_class", listed, over=over, licenceClass="copyleft")[0], "failed")
        # As in a yarn.lock, about which the scanner says nothing. One with a finding is in a file that records them, and is known to have none.
        silent = {"ecosystem": "npm", "name": "c", "version": "1", "licence": None, "dev": False}
        self.assertEqual(self.said("licence_class", [], components=[silent], licenceClass="copyleft"), ("not_applicable", None, "This cannot be judged: the lock files record no licence for 1 package."))
        self.assertEqual(self.said("licence_class", listed[1:], components=[silent, {**silent, "name": "d", "licence": "MIT"}], licenceClass="copyleft")[0], "passed")

    def test_only_findings_of_some_confidence_count(self):
        listed = [found(title=c, snippet=c, line=i, confidence=c) for i, c in enumerate(("high", "medium", "low"), 1)]
        self.assertEqual([self.said("sast", listed, confidence=c)[1] for c in gates.CONFIDENCES], [1, 2, 3])
        self.assertEqual(self.said("sast", listed, confidence="high"), ("failed", 1, "1 open finding with the evidence \"Input traced\"; the limit is 0."))
        self.assertEqual(self.said("sast", listed[1:], confidence="high", severity="critical"), ("passed", 0, "0 open critical findings with the evidence \"Input traced\"; the limit is 0."))
        self.assertEqual(self.said("sast", [found()], confidence="high")[0], "not_applicable")
        self.assertEqual(self.said("sast", [{**listed[0], "context": "test"}], confidence="high")[0], "passed")
        self.assertEqual(self.said("sast", [{**listed[0], "context": "test"}], confidence="high", testCode=True)[0], "failed")

    def test_what_a_policy_can_have(self):
        good = {"id": "x", "gate": "known_exploited", "threshold": 0}
        self.assertEqual(gates.check_gates([good]), [{**good, "enabled": True, "operator": "more_than", "severity": None}])
        self.assertEqual(gates.check_gates([{**good, "gate": "open_days", "threshold": 3650.0}])[0], {**good, "gate": "open_days", "threshold": 3650, "enabled": True, "operator": "open_longer_than", "severity": "minor"})
        for bad in (
            {"severity": "critical"}, {"threshold": 0.5}, {"threshold": 5000}, {"confidence": "high"}, {"testCode": True}, {"licenceClass": "copyleft"}, {"operator": "below"},
            {"gate": "epss", "threshold": 100.1}, {"gate": "epss", "threshold": 0.05}, {"gate": "epss", "severity": "minor"}, {"gate": "open_days", "threshold": 3651}, {"gate": "open_days", "severity": "high"},
            {"gate": "licence_class"}, {"gate": "licence_class", "licenceClass": "permissive"}, {"gate": "licence_class", "licenceClass": ["none"]}, {"gate": "sast", "confidence": None}, {"gate": "sast", "confidence": "certain"},
        ):
            with self.assertRaises(HttpError, msg=str(bad)):
                gates.check_gates([{**good, **bad}])


def ago(days):
    return iso_date(now_ms() - days * 24 * 60 * 60 * 1000)


class StoredTest(HotlistTestCase):
    def evaluated(self, d, repo, run, *listed):
        full = [{"id": f"g{i}", "threshold": 0, **gate} for i, gate in enumerate(listed)]
        self.assertEqual(d.api("PUT", f"/repos/{repo['id']}/gates", {"gates": full})[0], 200)
        status, answer = d.api("POST", f"/repos/{repo['id']}/gates/evaluate", {"runId": run["id"]})
        self.assertEqual(status, 201, answer)
        return [(line["status"], line["value"]) for line in answer["result"]["gates"]]

    def test_the_age_of_a_finding_is_from_the_first_scan_without_a_break(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        old, back, new = (found(title=name, snippet=name, file=f"{name}.py", severity="critical") for name in ("old", "back", "new"))
        for days, findings in ((60, [old, back]), (40, [old]), (20, [old, back])):
            self.scan(d, repo, findings, startedAt=ago(days), finishedAt=ago(days), branch="main")
        # Of another branch, which says nothing about this one.
        self.scan(d, repo, [new], startedAt=ago(90), finishedAt=ago(90), branch="other")
        last = self.scan(d, repo, [old, back, new], startedAt=ago(1), finishedAt=ago(1), branch="main")
        gate = {"gate": "open_days", "severity": "critical"}
        self.assertEqual(self.evaluated(d, repo, last, {**gate, "threshold": 60}, {**gate, "threshold": 59}), [("passed", 60), ("failed", 60)])
        self.set_state(d, repo, last["findings"][:1], "dismissed")
        self.assertEqual(self.evaluated(d, repo, last, {**gate, "threshold": 30}, {**gate, "threshold": 19}), [("passed", 20), ("failed", 20)])
        [result] = d.get("/gates/results?gate=open_days&newest=true")["results"]
        self.assertEqual(result["gates"][1]["message"], "1 open critical security finding for more than 19 days, by the stored scans; the oldest has been open for 20.")

    def test_an_age_that_deleted_scans_would_tell_cannot_be_judged(self):
        history = {"now": "2026-02-01T00:00:00.000Z", "cut": "2026-01-01T00:00:00.000Z"}
        [finding] = identified([found()])
        history["since"] = {finding["key"]: history["cut"]}
        self.assertEqual([PolicyTest().said("open_days", [found()], days, history)[:2] for days in (30, 31)], [("failed", 31), ("not_applicable", None)])
        self.assertEqual(PolicyTest().said("open_days", [found()], 31, {**history, "cut": None})[:2], ("passed", 31))

    def test_the_score_is_on_every_scan_and_changes_with_the_states(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        first = self.scan(d, repo, [found(severity="critical")])
        self.scan(d, repo, [found(severity="critical")], options={**FULL, "scanAiReview": False})
        listed = d.get(f"/repos/{repo['id']}/scans")
        self.assertEqual([(s["security"]["score"], s["security"]["grade"]) for s in listed["scans"]], [(34, "E"), (34, "E")])
        [row] = d.get("/repos?details=true")["repos"]
        self.assertEqual(row["latestScan"]["security"], listed["latest"]["security"])
        self.assertEqual(row["latestScan"]["security"]["items"][-1], {"reason": "The AI review was not part of this scan", "points": 0})
        self.set_state(d, repo, first["findings"], "false_positive")
        self.assertEqual(d.get(f"/repos/{repo['id']}/scans")["scans"][1]["security"], {"score": 100, "grade": "A", "items": [], "missing": []})

    def test_the_reason_for_a_low_confidence_is_not_part_of_the_fix(self):
        rule = sast.PYTHON_RULES["OC-PY-004"]
        in_tests = " This is in test or example code, so it is rated minor."
        shown = scans.with_details(found(rule="OC-PY-004", body=rule.body + sast.PROVEN + in_tests, confidence="low"))
        plain = scans.with_details(found(rule="OC-PY-004", body=rule.body + in_tests, confidence="medium"))
        self.assertEqual((shown["confidenceWhy"], shown["place"]), (sast.PROVEN.strip(), in_tests.strip()))
        self.assertEqual([shown[name] for name in ("why", "fix", "place")], [plain[name] for name in ("why", "fix", "place")])
        self.assertNotIn("confidenceWhy", plain)

    def test_the_fields_reach_the_panels(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        trace = [{"file": "a.py", "line": 1, "what": "<b>request.args</b>"}, {"file": "b.py", "line": 2, "what": "execute()"}]
        self.scan(d, repo, [found(confidence="high", trace=trace), scored(7.5, "high", relation="direct", exploit=exploit(0.3, kev=True, ransomware=True))])
        package_row, code = self.hot(d)["items"]
        self.assertEqual((code["finding"]["trace"], code["score"]), (trace, 305))
        self.assertEqual((package_row["finding"]["exploit"], package_row["score"]), (exploit(0.3, kev=True, ransomware=True), 300 + 200 + 10 + 12 + 8 + 3))


class RealScanTest(ScanTestCase):
    """What a whole scan says, with nobody's findings but its own."""

    def scored(self, files, **more):
        d = self.dashboard(make_stage=fake_model([]), osv=Osv())
        repo = d.add(self.temp_repo({"README.md": "x", **files}))
        run = d.run(repo, {**WITH_MODEL, **more})
        self.assertEqual((run["status"], run["errorsByKind"]), ("done", {}))
        scan = d.get(f"/repos/{repo['id']}/scans")["scans"][0]
        return scan["security"], scan["gateStatus"]

    def test_ordinary_projects_have_the_best_grade(self):
        npm = {"package.json": '{"dependencies": {"a": "1"}}', "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "1"}}, "node_modules/a": {"version": "1.0.0", "license": "MIT", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": f"sha512-{'A' * 86}=="}}})}
        hashes = f" \\\n    --hash=sha256:{'a' * 64}"
        projects = {
            "npm": npm,
            "pip-compile": {"setup.py": "setup(install_requires=['a'])", "requirements.txt": f"#\n# This file is autogenerated by pip-compile with Python 3.12\n#\na==1.0{hashes}\n    # via -r requirements.in\n", "requirements.in": "a\n"},
            "uv": {"pyproject.toml": '[project]\nname = "x"\nversion = "1"\ndependencies = ["a"]\n', "uv.lock": f'version = 1\n[[package]]\nname = "x"\nversion = "1"\nsource = {{ virtual = "." }}\ndependencies = [{{ name = "a" }}]\n\n[[package]]\nname = "a"\nversion = "1.0"\nsource = {{ registry = "https://pypi.org/simple" }}\nsdist = {{ url = "https://files.pythonhosted.org/a.tar.gz", hash = "sha256:{"a" * 64}" }}\n'},
            "none": {"app.py": "print(1)\n"},
            "pictures": {"logo.png": "\x89PNG\0\0", "font.woff2": "wOF2\0", "static/a.min.js": "var a=1;" * 400 + "\n", "app.py": "print(1)\n"},
        }
        for name, files in projects.items():
            with self.subTest(name):
                said, gate = self.scored(files)
                self.assertEqual((said["score"], said["grade"], said["missing"], sum(item["points"] for item in said["items"])), (100, "A", [], 0), said)
                self.assertEqual(gate, "passed")

    def test_the_inputs_of_the_review(self):
        cases = {
            "a comment": ({"a.py": "# @generated\nimport os\nos.system(input())\n"}, (100, "A"), "1 generated or minified file: a.py", "passed"),
            "ignored": ({"a.py": "import os\nos.system(input())  # openaunt:ignore\n", "Dockerfile": "FROM a@sha256:" + "a" * 64 + "\nUSER b\nRUN chmod 777 a # openaunt:ignore\n"}, (100, "A"), "2 findings left out by an openaunt:ignore comment: a.py, Dockerfile", "passed"),
            "a picture by content only": ({"a.cs": "\0A\0B", "s.env": "\0A"}, (99, "B"), "a.cs, s.env: binary", "passed"),
            "unpinned": ({"requirements.txt": "flask\nrequests>=2\n"}, (99, "B"), "2 requirement(s) not pinned with == were not checked", "not_judged"),
            "no lock file": ({"pom.xml": "<dependency>"}, (99, "B"), f"pom.xml: {scanners.NO_LOCK}", "not_judged"),
        }
        for name, (files, score, words, gate) in cases.items():
            with self.subTest(name):
                said, status = self.scored(files)
                self.assertEqual(((said["score"], said["grade"]), status), (score, gate), said)
                self.assertIn(words, " ".join(item["reason"] for item in said["items"]))
        lock = json.dumps({"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0", "license": "MIT"}}})
        said, status = self.scored({"package-lock.json": lock}, exclude=["package-lock.json"])
        self.assertEqual((said["score"], status), (99, "not_judged"))


if __name__ == "__main__":
    unittest.main()
