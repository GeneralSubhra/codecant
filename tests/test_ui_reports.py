"""The reports: what was fixed over time, the numbers of the quality checks, and the pages to print."""

import hashlib
import re
from pathlib import Path
from unittest import TestCase, main, mock

from openaunt.scanners.dependencies import UNPINNED
from openaunt.scanners.run import KINDS, identified
from openaunt.ui import server as ui_server
from openaunt.ui import trends
from openaunt.ui.store import MAX_RUNS, iso_date, now_ms
from test_gitdiff import write
from test_ui_hotlist import FULL, found, scored
from test_ui_scans import OFF, ScanTestCase
from test_ui_server import stored_run

DAY = 86_400_000
NAMES = ("starting", "new", "reappeared", "fixed", "noLongerReported", "setAside", "open")


def ago(days):
    return iso_date(now_ms() - days * DAY)


def quality(kind, **more):
    return found(kind, category="quality", severity="minor", **more)


def hole(name, **more):
    return found(title=name, rule="OC-X", snippet=name, **more)


def run_of(findings, at="2026-01-01T00:00:00.000Z", **over):
    """A finished full scan that has an answer for every kind."""
    return {
        "id": re.sub("[-:.]", "", at) + "-00000000", "status": "done", "kind": "review", "options": FULL, "startedAt": at, "finishedAt": at, "branch": "main",
        "findings": identified(findings), "kinds": list(KINDS), "errors": [], "errorsByKind": {}, "skippedByKind": {}, **over,
    }  # fmt: skip


def key_of(finding):
    return identified([finding])[0]["key"]


class HistoryTest(TestCase):
    def steps(self, *scans, states=None):
        """One tuple of NAMES for each scan, given as its findings or as (findings, what else it has)."""
        runs = []
        for i, item in enumerate(scans):
            findings, over = item if isinstance(item, tuple) else (item, {})
            runs.append(run_of(findings, f"2026-01-{i + 1:02}T00:00:00.000Z", **over))
        steps, self.fixed = trends.history(runs, states or {})
        before, rows = 0, []
        for step in steps:
            numbers = trends._numbers(step["changes"], step["after"])
            step["unconfirmed"] = numbers["unconfirmed"]
            self.assertEqual(numbers["open"], before + numbers["starting"] + numbers["switchedOn"] + numbers["net"])
            before = numbers["open"]
            rows.append(tuple(numbers[name] for name in NAMES))
        self.raw = steps
        return rows

    def test_fixed_new_and_reappeared(self):
        a, b, c = hole("a"), hole("b"), hole("c")
        self.assertEqual(
            self.steps([a, b], [a, c], [a, b, c], [c]),
            [(2, 0, 0, 0, 0, 0, 2), (0, 1, 0, 1, 0, 0, 2), (0, 0, 1, 0, 0, 0, 3), (0, 0, 0, 2, 0, 0, 1)],
        )
        gone = [(f["title"], f["last"]["at"][8:10], f["gone"]["at"][8:10], f["returned"]) for f in self.fixed]
        self.assertEqual(sorted(gone), [("a", "03", "04", False), ("b", "01", "02", True), ("b", "03", "04", False)])

    def test_what_an_option_shows_for_the_first_time_is_not_new(self):
        def options(**on):
            return {"options": {**FULL, "scanAiReview": False, "scanOsvLookup": False, "scanResolveUnpinned": False, **on}}

        python = {"category": "quality", "severity": "minor", "file": "requirements.txt", "version": "1", "ecosystem": "PyPI", "licence": "x", "licenceClass": "unknown"}
        licence, npm = found("licence", title="numpy", package="numpy", **python), found("licence", title="gpl", package="gpl", **{**python, "ecosystem": "npm", "file": "package-lock.json"})
        known, resolved = scored(5.0, "medium", "lodash"), scored(5.0, "medium", "pandas", ecosystem="PyPI", file="requirements.txt", resolved={"from": "pandas", "how": "h", "on": "2026-01-01"})
        model = found("ai", title="Open door")
        unread = {"skippedByKind": {"sca": [{"path": "Python dependencies", "reason": "their lock files record no licences, so these were not checked"}, {"path": "requirements.txt", "reason": f"1 {UNPINNED}"}]}}
        self.steps(([], options() | unread), ([npm], options() | unread), ([npm, known], options(scanOsvLookup=True) | unread), ([npm, known, licence, resolved], options(scanOsvLookup=True, scanResolveUnpinned=True)), ([npm, known, licence, resolved, model], options(scanOsvLookup=True, scanResolveUnpinned=True, scanAiReview=True)))
        counted = [trends._numbers(step["changes"], step["after"]) for step in self.raw]
        self.assertEqual([(n["starting"], n["new"], n["switchedOn"], n["net"]) for n in counted], [(0, 0, 0, 0), (0, 1, 0, 1), (0, 0, 1, 0), (0, 0, 2, 0), (0, 0, 1, 0)])
        self.assertEqual([n["byOption"] for n in counted[2:]], [{"scanOsvLookup": 1, "scanResolveUnpinned": 0, "scanAiReview": 0}, {"scanOsvLookup": 0, "scanResolveUnpinned": 2, "scanAiReview": 0}, {"scanOsvLookup": 0, "scanResolveUnpinned": 0, "scanAiReview": 1}])
        # A package that did not change is new when its advisory is, and with the option on before, a licence too.
        on = options(scanOsvLookup=True, scanResolveUnpinned=True)
        self.assertEqual([row[1] for row in self.steps(([], on), ([known, licence], on))], [0, 2])
        # Without the option nobody read the licence again, so it is not fixed.
        self.assertEqual(self.steps(([licence], on), ([], options(scanOsvLookup=True) | unread))[1], (0, 0, 0, 0, 0, 0, 1))
        self.assertEqual(self.raw[1]["unconfirmed"], 1)
        # From the first scan on nothing was switched on.
        self.assertEqual(self.steps(([licence], on), ([licence], on))[0][0], 1)

    def test_nothing_of_a_kind_without_an_answer_is_fixed(self):
        a, b = hole("a"), found("iac", title="b", rule="r")
        without = [kind for kind in KINDS if kind != "sast"]
        for over in [
            {"kinds": without, "errorsByKind": {"sast": ["x"]}},
            # Older than this kind.
            {"kinds": without},
            {"errorsByKind": {"sast": ["Part of it failed."]}},
            {"skippedByKind": {"sast": [{"path": "findings", "reason": "3 more, none of them more severe, are not listed"}]}},
            {"skippedByKind": {"sast": [{"path": "z.py", "reason": "2 more OC-X finding(s) not listed, because the limit is 5,000 for the repository"}]}},
            {"skippedByKind": {"sast": [{"path": "a.py", "reason": "over 1 MB"}]}},
            {"options": {**FULL, "exclude": ["a.py", "none"]}},
        ]:
            with self.subTest(over):
                iac_too = "options" not in over
                self.assertEqual(self.steps([a, b], ([], over), [a, b])[1], (0, 0, 0, int(iac_too), 0, 0, 2 - iac_too))
                self.assertEqual(self.raw[1]["unconfirmed"], 2 - iac_too)
                # The next one that answers decides.
                self.assertEqual(self.steps([a], ([], over), [])[2], (0, 0, 0, 1, 0, 0, 0))
                self.assertEqual(self.fixed[0]["last"]["at"][8:10], "01")
        self.assertEqual(self.steps([a], ([], {"skippedByKind": {"sast": [{"path": "other.py", "reason": "over 1 MB"}]}}))[1][3], 1)

    def test_a_lookup_that_was_off_fixes_no_package_and_licences_go_on(self):
        lodash, licence = scored(9.8, "critical"), found("licence", package="gpl", version="1", ecosystem="npm", file="package-lock.json")
        off = {"options": {**FULL, "scanOsvLookup": False}, "skippedByKind": {"sca": [{"path": "OSV.dev", "reason": "offline"}]}}
        self.assertEqual(self.steps([lodash, licence], ([], off))[1], (0, 0, 0, 1, 0, 0, 1))
        self.assertEqual(self.raw[1]["notAnswered"], ["sca"])
        # That the graph is not known says nothing about the packages, that the file could not be read does.
        for reason, count in [("the dependency graph could not be read, so x", 2), ("malformed", 0)]:
            self.assertEqual(self.steps([lodash, licence], ([], {"skippedByKind": {"sca": [{"path": "package-lock.json", "reason": reason}]}}))[1][3], count)

    def test_a_weakness_that_another_scanner_reports_now_is_not_fixed(self):
        code = found(title="Credential", rule="r", cwe="CWE-321", snippet="s")
        secret = found("secrets", title="Key", fingerprint="k:1", line=9)
        self.assertEqual(self.steps([code], [secret])[1], (0, 1, 0, 0, 0, 0, 2))
        self.assertEqual(self.steps([code], [{**secret, "file": "b.py"}])[1], (0, 1, 0, 1, 0, 0, 1))

    def test_findings_of_the_model_are_never_fixed(self):
        a, b = found("ai", title="a"), found("ai", title="b")
        # One that returns is not new, because an earlier scan reported it.
        self.assertEqual(self.steps([a], [b], [a]), [(1, 0, 0, 0, 0, 0, 1), (0, 1, 0, 0, 1, 0, 1), (0, 0, 1, 0, 1, 0, 1)])
        self.assertEqual(self.fixed, [])
        # A scan without the review says nothing about them.
        self.assertEqual(self.steps([a], ([], {"options": {**FULL, "scanAiReview": False}}))[1], (0, 0, 0, 0, 0, 0, 1))

    def test_what_was_set_aside_counts_once_and_not_as_fixed(self):
        a, b = hole("a"), hole("b")
        states = {key_of(a): {"state": "dismissed", "at": "2026-01-02T12:00:00.000Z"}}
        after = (0, 0, 0, 0, 0, 1, 1)
        nothing = (0, 0, 0, 0, 0, 0, 1)
        # Whether the scans after it still report it or not.
        self.assertEqual(self.steps([a, b], [a, b], [a, b], [b], [a, b], states=states), [(2, 0, 0, 0, 0, 0, 2), (0, 0, 0, 0, 0, 0, 2), after, nothing, nothing])
        self.assertEqual(self.steps([a, b], [a, b], [b], [b], states=states)[2:], [after, nothing])
        self.assertEqual(self.fixed, [])
        # Fixed before the decision, and decided before the first scan that is left.
        self.assertEqual(self.steps([a, b], [b], [b], states=states)[1:], [(0, 0, 0, 1, 0, 0, 1), nothing])
        self.assertEqual(self.steps([a, b], states={key_of(a): {"state": "dismissed"}}), [(1, 0, 0, 0, 0, 0, 1)])

    def test_the_first_answer_of_a_kind_is_where_it_starts(self):
        a, b = hole("a"), found("antipattern", title="b", rule="r")
        self.assertEqual(self.steps(([a], {"kinds": ["sast"]}), [a, b], [a, b, {**b, "file": "c.py"}]), [(1, 0, 0, 0, 0, 0, 1), (1, 0, 0, 0, 0, 0, 2), (0, 1, 0, 0, 0, 0, 3)])

    def test_one_thing_at_several_places_counts_once(self):
        two = [found("secrets", title="Key", fingerprint="k:1", line=line) for line in (3, 9)]
        self.assertEqual(self.steps(two, two[1:], [])[1:], [(0, 0, 0, 0, 0, 0, 1), (0, 0, 0, 1, 0, 0, 0)])
        locks = [scored(9.8, "critical", file=name) for name in ("a/package-lock.json", "b/package-lock.json")]
        self.assertEqual(self.steps(locks, [])[1][3], 1)
        # One of its files is left out of the scan.
        self.assertEqual(self.steps(locks, ([], {"options": {**FULL, "exclude": ["b"]}}))[1][3], 0)

    def skipping(self, kind, path, reason):
        return {"skippedByKind": {kind: [{"path": path, "reason": reason}]}}

    def test_a_block_is_fixed_only_when_every_file_with_a_copy_was_read(self):
        def block(where):
            return quality("duplicates", rule="OC-DUP-001", title="Duplicated block of 12 lines", file="a.js", body=f"Lines 1-12 are repeated at {where}. Blank lines, comments, imports and lines of only brackets are not counted or compared.")

        two = block("b.js:1-12")
        many = block("b.js:1-12, c.js:1-12, d.js:1-12, e.js:1-12, f.js:1-12 and 2 more")
        for blocks, over, fixed in [
            (two, self.skipping("duplicates", "b.js", "syntax error"), 0),
            (two, self.skipping("duplicates", "a.js", "over 1 MB"), 0),
            (two, {"options": {**FULL, "exclude": ["b.js"]}}, 0),
            (two, self.skipping("duplicates", "z.js", "syntax error"), 1),
            (two, self.skipping("sast", "b.js", "syntax error"), 1),
            (two, {}, 1),
            # The scan does not say which the other two files are.
            (many, self.skipping("duplicates", "z.js", "syntax error"), 0),
            (many, {"options": {**FULL, "exclude": ["z.js"]}}, 0),
            (many, {}, 1),
        ]:
            with self.subTest(over=over, body=blocks["body"]):
                self.assertEqual(self.steps([blocks], ([], over))[1], (0, 0, 0, fixed, 0, 0, 1 - fixed))
                self.assertEqual(self.raw[1]["unconfirmed"], 1 - fixed)
                # Nor is it new when the scan before could not see it.
                self.assertEqual(self.steps(([], over), [blocks])[1][:2], (1 - fixed, fixed))

    def test_a_package_is_fixed_when_only_other_lines_of_its_file_were_not_checked(self):
        package = scored(9.8, "critical", "requests", file="requirements.txt", ecosystem="PyPI")
        for note, fixed in [
            (f"1 {UNPINNED}", 1),
            ("2 entries without a valid name and exact version were not checked", 1),
            ("2 entries are not from the public registry, so their vulnerabilities were not looked up", 1),
            ("malformed", 0),
            ("over 20 MB", 0),
            # Not one of those that are known to be about something else.
            ("a reason of a later version", 0),
        ]:
            over = self.skipping("sca", "requirements.txt", note)
            with self.subTest(note):
                self.assertEqual(self.steps(([package], over), ([], over), ([], over))[1:], [(0, 0, 0, fixed, 0, 0, 1 - fixed), (0, 0, 0, 0, 0, 0, 1 - fixed)])
        # A version that was looked up in the package index is not known without that.
        resolved = {**package, "resolved": {"on": "2026-01-01"}}
        on = {"options": {**FULL, "scanResolveUnpinned": True}}
        self.assertEqual(self.steps(([resolved], on), ([], self.skipping("sca", "requirements.txt", f"1 {UNPINNED}") | on))[1][3], 0)
        self.assertEqual(self.steps(([resolved], on), [])[1][3], 0)
        self.assertEqual(self.steps(([resolved], on), ([], on))[1][3], 1)
        # Nor is a licence that the package index did not give.
        licence = found("licence", title="numpy", package="numpy", version="1", ecosystem="PyPI", licence="x", licenceClass="unknown", file="requirements.txt")
        unread = self.skipping("sca", "Python dependencies", "the licences of 1 package version(s) were not read, because the package index gave no answer: numpy 1")
        self.assertEqual([self.steps(([licence], on), ([], on | more))[1][3] for more in ({}, unread)], [1, 0])

    def test_what_a_scan_says_about_a_part_of_a_file_is_about_that_part(self):
        a, b = quality("antipattern", title="a", rule="OC-AP-1"), quality("antipattern", title="b", rule="OC-AP-2")
        limit = self.skipping("antipattern", "a.py", "3 more OC-AP-1 finding(s) not listed, because the limit is 50 for each rule in a file")
        self.assertEqual(self.steps([a, b], ([], limit))[1], (0, 0, 0, 1, 0, 0, 1))
        self.assertEqual(self.fixed[0]["title"], "b")
        one, two = (self.skipping("antipattern", "a.py", f"{n} finding(s) suppressed by an ignore comment") for n in (1, 2))
        self.assertEqual(self.steps(([a], one), ([], one))[1][3], 1)
        # This one can be what the new comment is about.
        self.assertEqual(self.steps(([a], one), ([], two))[1][3], 0)

    def test_a_package_that_changed_its_version_and_kept_its_advisory_is_the_same_finding(self):
        old, new = (scored(9.8, "critical", "requests", advisory="GHSA-1", version=version) for version in ("2.0.0", "2.1.0"))
        still = (0, 0, 0, 0, 0, 0, 1)
        self.assertEqual(self.steps([old], [new], [old], []), [(1, 0, 0, 0, 0, 0, 1), still, still, (0, 0, 0, 1, 0, 0, 0)])
        self.assertEqual(self.steps([old], [{**new, "advisory": "GHSA-2"}])[1], (0, 1, 0, 1, 0, 0, 1))
        self.assertEqual(self.steps([old], [{**new, "file": "other/package-lock.json"}])[1], (0, 1, 0, 1, 0, 0, 1))
        self.assertEqual(self.steps([old], [old, new])[1], (0, 1, 0, 0, 0, 0, 2))

    def test_a_secret_of_the_last_commit_is_not_fixed_when_only_the_files_were_read(self):
        secret = found("secrets", title="GitHub token", fingerprint="k:1", body="This line adds a secret: gh…(40). Remove it from the code.")
        without = {"options": {**FULL, "scanAiReview": False}}
        self.assertEqual(self.steps([secret], ([], without), [])[1:], [(0, 0, 0, 0, 0, 0, 1), (0, 0, 0, 1, 0, 0, 0)])
        self.assertEqual(self.steps([{**secret, "body": "This line holds a secret: gh…(40)."}], ([], without))[1][3], 1)

    def test_what_an_earlier_scan_could_not_look_at_is_not_new(self):
        over = self.skipping("sast", "a.py", "over 1 MB")
        self.assertEqual(self.steps(([], over), [hole("a"), hole("b", file="b.py")])[1][:2], (1, 1))
        self.assertEqual(self.steps([], ([], over), [hole("a")])[2][:2], (0, 1))

    def test_a_severity_that_changed_moves_the_finding(self):
        runs = [run_of([scored(5.0, "medium")]), run_of([scored(9.8, "critical")], "2026-01-02T00:00:00.000Z"), run_of([], "2026-01-03T00:00:00.000Z")]
        for days, open_before in [(("2026-01-01", "2026-01-31"), {}), (("2026-01-02", "2026-01-31"), {"medium": 1}), (("2026-01-01", "2026-01-02"), {})]:
            answer = trends.over_time([{"repoId": "r", "repoName": "r", "runs": runs, "stored": 3, "states": {}}], *days, 50)
            for part in (answer["overall"], answer["repositories"][0]):
                for row in part["bySeverity"]:
                    self.assertEqual(row["open"], open_before.get(row["severity"], 0) + row["starting"] + row["net"] + row["rerated"], (days, row))
                self.assertEqual((part["totals"]["rerated"], sum(row["rerated"] for row in part["bySeverity"])), (0, 0))


class ReportsTest(ScanTestCase):
    def opened(self, *names):
        d = self.dashboard()
        return d, [d.add(self.temp_repo()) for _ in names or "a"]

    def save(self, d, repo, days, findings, **over):
        at = ago(days)
        run = {**stored_run(repo), **run_of(findings, at), "repoId": repo["id"], **over}
        d.store.save_run(run)
        return run

    def fixed(self, d, query=""):
        return d.get(f"/reports/fixed?{query}")

    def assert_adds_up(self, answer):
        for part in [answer["overall"], *(r for r in answer["repositories"] if r["status"] == "ok")]:
            for name in NAMES[:-1]:
                total = part["totals"][name]
                self.assertEqual(total, sum(step[name] for step in part["series"]), name)
                for split in ("byKind", "bySeverity"):
                    self.assertEqual(total, sum(row[name] for row in part[split]), (split, name))
            for name in ("open", "unconfirmed"):
                for split in ("byKind", "bySeverity"):
                    self.assertEqual(part["totals"][name], sum(row[name] for row in part[split]))
                if part["series"]:
                    self.assertEqual(part["totals"][name], part["series"][-1][name])
        known = [r for r in answer["repositories"] if r["status"] == "ok"]
        for name in (*NAMES, "unconfirmed"):
            self.assertEqual(answer["overall"]["totals"][name], sum(r["totals"][name] for r in known), name)
        if "kind" not in answer:
            self.assertEqual(answer["fixed"]["total"], answer["overall"]["totals"]["fixed"])

    def test_the_series_the_totals_and_the_list_say_the_same(self):
        d, [one, two, new] = self.opened(1, 2, 3)
        a, b, c, model = hole("a"), hole("b", severity="critical"), quality("deadcode", title="c", rule="r"), found("ai", title="m")
        self.save(d, one, 5, [a, b, model])
        self.save(d, two, 4, [a, c])
        last = self.save(d, one, 3, [a, b])
        gone = self.save(d, one, 2, [a, c])
        self.save(d, two, 1, [a])
        self.save(d, new, 1, [a])
        # Neither of these is a finished full scan.
        self.save(d, new, 0, [], status="failed", kinds=[])
        d.store.save_run(stored_run(new))
        answer = self.fixed(d)
        self.assert_adds_up(answer)
        first, second, third = answer["repositories"]
        self.assertEqual([s["open"] for s in answer["overall"]["series"]], [3, 5, 4, 4, 3])
        self.assertEqual({key: first["totals"][key] for key in ("new", "fixed", "noLongerReported", "net", "open")}, {"new": 1, "fixed": 1, "noLongerReported": 1, "net": -1, "open": 2})
        self.assertEqual((second["totals"]["fixed"], second["scans"], second["limited"], second["branches"]), (1, 2, False, 1))
        # All open ones are in the newest scans.
        self.assertEqual((first["totals"]["unconfirmed"], answer["overall"]["totals"]["unconfirmed"]), (0, 0))
        self.assertEqual((third["status"], third["scans"], third["totals"], third["series"]), ("not_enough_history", 1, None, None))
        self.assertEqual([(f["title"], f["repoId"]) for f in answer["fixed"]["findings"]], [("c", two["id"]), ("b", one["id"])])
        row = answer["fixed"]["findings"][1]
        self.assertEqual((row["last"]["runId"], row["gone"]["runId"], row["severity"], row["kind"], row["file"]), (last["id"], gone["id"], "critical", "sast", "a.py"))
        # One repository, and one without enough scans.
        alone = self.fixed(d, f"repo={one['id']}")
        self.assertEqual(alone["repositories"], [first])
        self.assert_adds_up(alone)
        none = self.fixed(d, f"repo={new['id']}")
        self.assertEqual((none["overall"], none["fixed"]["total"]), ({"series": [], "totals": None, "byKind": None, "bySeverity": None}, 0))

    def test_only_the_scans_of_the_days_count_and_all_are_compared(self):
        d, [repo] = self.opened()
        self.save(d, repo, 120, [hole("a"), hole("b")])
        self.save(d, repo, 100, [hole("b"), hole("c")])
        self.save(d, repo, 10, [hole("c")])
        answer = self.fixed(d)
        self.assert_adds_up(answer)
        self.assertEqual([answer["overall"]["totals"][name] for name in NAMES], [0, 0, 0, 1, 0, 0, 1])
        self.assertEqual((answer["from"], answer["to"], answer["repositories"][0]["scans"], answer["repositories"][0]["since"][:10]), (ago(89)[:10], ago(0)[:10], 3, ago(120)[:10]))
        old = self.fixed(d, f"from={ago(110)[:10]}&to={ago(90)[:10]}")
        self.assert_adds_up(old)
        self.assertEqual([old["overall"]["totals"][name] for name in NAMES], [0, 1, 0, 1, 0, 0, 2])
        between = self.fixed(d, f"from={ago(90)[:10]}&to={ago(50)[:10]}")
        self.assertEqual((between["overall"]["series"], between["overall"]["totals"]["open"]), ([], 2))
        before = self.fixed(d, f"from={ago(200)[:10]}&to={ago(150)[:10]}")
        self.assertEqual((before["overall"]["totals"]["open"], before["overall"]["totals"]["fixed"]), (None, 0))

    def test_history_that_was_deleted_is_said_and_not_counted_as_new(self):
        d, [repo] = self.opened()
        for i in range(MAX_RUNS + 5):
            self.save(d, repo, 80 - i, [hole("a")] + [hole("b")] * (i < 3))
        answer = self.fixed(d)
        self.assert_adds_up(answer)
        [row] = answer["repositories"]
        self.assertEqual((row["scans"], row["since"][:10], row["limited"], answer["kept"]), (MAX_RUNS, ago(75)[:10], True, MAX_RUNS))
        self.assertEqual([row["totals"][name] for name in NAMES], [1, 0, 0, 0, 0, 0, 1])

    def test_a_decision_through_the_api(self):
        d, [repo] = self.opened()
        run = self.save(d, repo, 2, [hole("a"), hole("b")])
        self.save(d, repo, 1, [hole("a"), hole("b")])
        self.set_state(d, repo, run["findings"][:1], "dismissed", reason="accepted_risk")
        # It counts on the scan after it.
        self.assertEqual(self.fixed(d)["overall"]["totals"]["setAside"], 0)
        self.save(d, repo, -0.001, [])
        answer = self.fixed(d, f"to={ago(-1)[:10]}")
        self.assert_adds_up(answer)
        self.assertEqual([answer["overall"]["totals"][name] for name in NAMES], [2, 0, 0, 1, 0, 1, 0])

    def test_the_list_of_fixed_findings_in_pages(self):
        d, [repo] = self.opened()
        many = [hole(f"n{i:03}", severity="critical" if i < 5 else "minor", line=i) for i in range(120)]
        self.save(d, repo, 3, [*many, scored(5.3, "medium")])
        self.save(d, repo, 1, [])
        pages = [self.fixed(d, f"page={page}&sort=title")["fixed"] for page in (1, 2, 3)]
        self.assertEqual([(p["total"], p["pages"], len(p["findings"])) for p in pages], [(121, 3, 50), (121, 3, 50), (121, 3, 21)])
        self.assertEqual(len({f["key"] for p in pages for f in p["findings"]}), 121)
        self.assertEqual({c["value"]: c["count"] for c in pages[0]["choices"]["severity"]}, {"critical": 5, "minor": 115, "medium": 1})
        for query, total in [("severity=critical", 5), ("kind=sca", 1), ("kind=sca&severity=medium", 1), ("kind=iac", 0), ("search=N11", 10)]:
            answer = self.fixed(d, query)
            # The filters of the list leave the numbers above it alone.
            self.assertEqual((answer["fixed"]["total"], answer["overall"]["totals"]["fixed"]), (total, 121), query)
        self.assertEqual(self.fixed(d, "sort=severity")["fixed"]["findings"][0]["severity"], "critical")
        self.assert_refused(d, "/reports/fixed", "kind=x", "severity=x", "sort=x", "page=0", "from=x", "to=2026-1-1", "from=2026-02-01&to=2026-01-01")
        self.assert_refused(d, "/reports/fixed", "repo=ffff", status=404)

    def test_the_quality_numbers(self):
        d, [one, two, new] = self.opened(1, 2, 3)
        block = quality("duplicates", rule="OC-DUP-001", title="Duplicated block of 10 lines", file="x.py", body="Lines 1-10 are repeated at y.py:5-14, z.py:1-10. Blank lines, comments, imports")
        complex_ones = [quality("complexity", title=f"Complex function f{i}", file=f"f{i % 7}.py", line=i) for i in range(20)]
        rules = [quality("antipattern", title="Bare except", rule="OC-AP-PY-001", line=i, snippet=str(i)) for i in range(6)]
        self.save(d, one, 9, [quality("deadcode", rule="OC-DEAD-001", title="Unused import old")])
        run = self.save(d, one, 1, [block, *complex_ones, *rules, hole("a")])
        self.set_state(d, one, [f for f in run["findings"] if f["kind"] == "antipattern"][:1], "dismissed")
        without = [kind for kind in KINDS if kind != "complexity"]
        other = self.save(d, two, 1, rules[:2], kinds=without, errorsByKind={"complexity": ["x"], "antipattern": ["y"]})
        answer = d.get("/reports/quality")
        kinds = {entry["kind"]: entry for entry in answer["kinds"]}
        self.assertEqual({kind: (k["open"], k["answered"], k["notAnswered"], k["partial"]) for kind, k in kinds.items()},
                         {"complexity": (20, 1, 1, 0), "duplicates": (1, 2, 0, 0), "deadcode": (0, 2, 0, 0), "docstrings": (0, 2, 0, 0), "antipattern": (7, 2, 0, 1)})  # fmt: skip
        # The copies after the first one.
        self.assertEqual((kinds["duplicates"]["lines"], kinds["complexity"]["lines"]), (20, None))
        top = kinds["complexity"]["top"]
        self.assertEqual(([(p["name"], p["count"]) for p in top], kinds["complexity"]["places"], kinds["complexity"]["by"]), ([(f"f{i}.py", 3) for i in range(5)], 7, "file"))
        self.assertEqual([(p["name"], p["title"], p["count"], p["runId"]) for p in kinds["antipattern"]["top"]], [("OC-AP-PY-001", "Bare except", 5, run["id"]), ("OC-AP-PY-001", "Bare except", 2, other["id"])])
        rows = {row["repoId"]: row for row in answer["repositories"]}
        self.assertEqual((rows[one["id"]]["open"], rows[two["id"]]["open"], rows[new["id"]]["open"], rows[new["id"]]["kinds"]), (26, 2, None, None))
        self.assertEqual(rows[two["id"]]["kinds"]["complexity"], {"answered": False, "partial": False, "open": None, "lines": None})
        self.assertEqual(answer["repositories"][-1]["repoId"], new["id"])
        self.assertEqual((answer["repositoryCount"], answer["scanned"]), (3, 2))
        # As on the page of the kind.
        listed = d.get(f"/repos/{one['id']}/scans/{run['id']}/findings?kind=complexity&include=f0.py")
        self.assertEqual(listed["total"], 3)
        with mock.patch.object(trends, "MAX_REPOSITORIES", 1):
            capped = d.get("/reports/quality")
        self.assertEqual((len(capped["repositories"]), capped["repositoryCount"], capped["kinds"]), (1, 3, answer["kinds"]))

    def test_a_copy_that_the_real_scanner_could_not_read(self):
        d = self.dashboard()
        block = "".join(f"value_{i} = compute({i}, offset_{i})\n" for i in range(32))
        repo = d.add(self.temp_repo({"one.py": block, "two.py": block}))
        d.run(repo, OFF)
        write(repo["path"], {"two.py": block + "def (\n"})
        run = d.run(repo, OFF)
        self.assertEqual([item["path"] for item in run["skippedByKind"]["duplicates"]], ["two.py"])
        answer = self.fixed(d)
        self.assert_adds_up(answer)
        [row] = [row for row in answer["overall"]["byKind"] if row["kind"] == "duplicates"]
        self.assertEqual((row["fixed"], row["open"], row["unconfirmed"]), (0, 1, 1))
        write(repo["path"], {"two.py": "x = 1\n"})
        d.run(repo, OFF)
        self.assertEqual([f["kind"] for f in self.fixed(d, "kind=duplicates")["fixed"]["findings"]], ["duplicates"])

    def test_a_repository_without_any_answer_about_quality(self):
        d, [old, one, new] = self.opened(1, 2, 3)
        self.save(d, old, 1, [], kinds=["secrets", "sast", "ai"])
        self.save(d, one, 1, [quality("complexity", title="Complex function f")], kinds=["complexity", "deadcode"])
        answer = d.get("/reports/quality")
        rows = {row["repoId"]: row for row in answer["repositories"]}
        self.assertEqual((rows[old["id"]]["open"], {entry["open"] for entry in rows[old["id"]]["kinds"].values()}), (None, {None}))
        self.assertEqual((rows[one["id"]]["open"], rows[new["id"]]["open"]), (1, None))
        self.assertEqual(answer["repositories"][0]["repoId"], one["id"])
        self.assertEqual((answer["covered"], answer["scanned"], answer["repositoryCount"]), (1, 2, 3))
        self.assertEqual({k["kind"]: (k["open"], k["answered"], k["notAnswered"]) for k in answer["kinds"]},
                         {"complexity": (1, 1, 1), "deadcode": (0, 1, 1), **{kind: (None, 0, 2) for kind in ("duplicates", "docstrings", "antipattern")}})  # fmt: skip

    def test_the_quality_numbers_without_a_scan(self):
        d, _ = self.opened()
        answer = d.get("/reports/quality")
        self.assertEqual([(k["open"], k["answered"], k["top"]) for k in answer["kinds"]], [(None, 0, [])] * 5)

    def test_the_pages_to_print(self):
        d, [repo] = self.opened()
        self.save(d, repo, 1, [hole("<script>alert(1)</script>")])

        def make(**body):
            return d.api("POST", "/print-views", body)

        _, made = d.api("POST", "/assessments", {"name": "Report <h3>Compliance mapping", "scope": "<caption>Findings by OWASP Top 10 category"})
        status, answer = make(report="assessment", id=made["id"])
        self.assertEqual(status, 201)
        page = d.raw("GET", answer["address"])
        self.assertEqual(page.status, 200)
        self.assert_safe(page)
        self.assertRegex(page.headers["Content-Security-Policy"], "default-src 'none'.*; sandbox$")
        for part in ("owasp", "compliance"):
            self.assertEqual(page.text.count(f'id="{part}"'), 1)
        self.assertRegex(page.text, '<h3 id="compliance">Compliance mapping</h3>\n?<p>This mapping is indicative')
        for id in (repo["id"], "all"):
            text = d.raw("GET", make(report="findings", id=id)[1]["address"]).text
            self.assertIn("&#60;script&#62;", text)
            self.assertNotIn("<script", text)
        for body, wanted in [({"report": "x", "id": "all"}, 400), ({"report": "findings"}, 400), ({"report": "findings", "id": "ffff"}, 404), ({"report": "assessment", "id": "../x"}, 404), ({"report": "findings", "id": "all", "x": 1}, 400)]:
            self.assertEqual(make(**body)[0], wanted, body)
        # Only the newest ones, for a time, and only to read.
        self.assertEqual(d.raw("POST", answer["address"]).status, 404)
        with mock.patch.object(ui_server.time, "monotonic", return_value=ui_server.time.monotonic() + ui_server.PRINT_SECONDS + 1):
            self.assertEqual(d.server.dashboard._prints[answer["address"].rpartition("/")[2]][0] > ui_server.time.monotonic(), False)
            with self.assertRaises(ui_server.HttpError):
                d.server.dashboard.print_view(answer["address"].rpartition("/")[2])
        for _ in range(ui_server.MAX_PRINT_VIEWS):
            make(report="findings", id="all")
        self.assertEqual((d.raw("GET", answer["address"]).status, d.raw("GET", "/print/").status, d.raw("GET", "/print/x").status, len(d.server.dashboard._prints)), (404, 404, 404, ui_server.MAX_PRINT_VIEWS))

    def test_the_token_and_what_is_written(self):
        d, [repo] = self.opened()
        self.save(d, repo, 2, [hole("a")])
        self.save(d, repo, 1, [])

        def files():
            return {str(p): (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest()) for p in Path(d.home).rglob("*") if p.is_file()}

        before = files()
        routes = [("GET", "/reports/fixed"), ("GET", "/reports/quality"), ("POST", "/print-views")]
        self.assertEqual({(m, p) for m, p, _ in ui_server.ROUTES if re.search("/reports/|/print-views", p)}, {(m, f"/api{p}") for m, p in routes})
        for method, target in routes:
            for headers in ({}, {"X-OpenAunt-Token": "x"}):
                self.assertEqual(d.api(method, target, {}, headers=headers)[0], 401, target)
            self.assertRegex(ui_server.__doc__, rf"(?m)^{method} +/api{target} ")
        self.assertEqual((self.fixed(d)["fixed"]["total"], len(d.get("/reports/quality")["kinds"])), (1, 5))
        self.assertEqual(d.api("POST", "/print-views", {"report": "findings", "id": "all"})[0], 201)
        self.assertEqual(files(), before)

    def test_a_damaged_scan_is_left_out(self):
        d, [repo] = self.opened()
        self.save(d, repo, 3, [hole("a")])
        broken = self.save(d, repo, 2, [])
        self.save(d, repo, 1, [hole("a")])
        Path(d.home, "runs", repo["id"], f"{broken['id']}.json").write_text("{", encoding="utf-8")
        self.assertEqual([step["open"] for step in self.fixed(d)["overall"]["series"]], [1, 1])


if __name__ == "__main__":
    main()
