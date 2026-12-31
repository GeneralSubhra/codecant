"""The lists behind the pages of one scan: groups, filters, the parts of a finding, the numbers above a list, and decisions about a whole group."""

import os
import re
import subprocess
import unittest
from unittest import mock
from urllib.parse import urlencode

from openaunt.gitdiff import _excluded_files, git
from openaunt.scanners import antipatterns, crypto, iac, sast, supplychain
from openaunt.scanners.run import KINDS, identified
from openaunt.ui.scans import path_filter, texts_of
from test_scanner_run import LODASH, MALWARE, Osv, advisory, npm_lock
from test_ui_scans import FULL, OFF, ScanTestCase
from test_ui_server import stored_run

EVAL = sast.PYTHON_RULES["OC-PY-001"]
SHELL = sast.PYTHON_RULES["OC-PY-004"]
TEMPORARY = sast.PYTHON_RULES["OC-PY-006"]
BRANCHES = "".join(f"    if value == {i}:\n        value += {i}\n" for i in range(17))
BLOCK = "".join(f"value_{i} = compute({i}, offset_{i})\n" for i in range(32))


def static(file, line, rule_id, rule, **more):
    return {"kind": "sast", "file": file, "line": line, "severity": rule.severity, "category": "security", "title": rule.title, "body": rule.body, "rule": rule_id, "cwe": rule.cwe, "snippet": f"line {line}", **more}


STATIC = [
    *(static(f"src/a{i}.py", i, "OC-PY-001", EVAL) for i in range(1, 4)),
    static("src/deep/run.py", 4, "OC-PY-004", SHELL),
    static("tests/x.py", 5, "OC-PY-006", TEMPORARY, body=f"{TEMPORARY.body} This is in test or example code, so it is rated minor."),
    static("tests/y.py", 6, "OC-PY-006", TEMPORARY),
]


def verdict(name):
    return {"triage": {"verdict": name, "reason": "r", "confidence": "high"}}


class ViewTestCase(ScanTestCase):
    def stored(self, findings=STATIC, **over):
        """A dashboard with a repository that has one stored scan with these findings, and the address of the scan."""
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        options = {"mode": "full", "exclude": [], "scanAiReview": False, "scanOsvLookup": True}
        run = stored_run(repo, **{"kind": "review", "options": options, "findings": identified(findings), "kinds": list(KINDS), "errorsByKind": {}, "skippedByKind": {}, "facts": {}, **over})
        d.store.save_run(run)
        return d, repo, run, f"/repos/{repo['id']}/scans/{run['id']}"

    def ask(self, d, url, kind="sast", **query):
        return d.get(f"{url}/findings?{urlencode({'kind': kind, 'details': 'true', **query})}")


class GroupTest(ViewTestCase):
    def test_findings_by_rule_have_the_explanation_once_and_their_category(self):
        d, _, _, url = self.stored()
        answer = self.ask(d, url, group="rule")
        self.assertEqual([(g["rule"], g["title"], g["severity"], g["count"], g["cwe"], g["owasp"]) for g in answer["groups"]], [
            ("OC-PY-001", EVAL.title, "critical", 3, "CWE-95", "A03:2021 Injection"),
            ("OC-PY-004", SHELL.title, "critical", 1, "CWE-78", "A03:2021 Injection"),
            ("OC-PY-006", TEMPORARY.title, "minor", 2, "CWE-377", "A01:2021 Broken Access Control"),
        ])
        for group, rule in zip(answer["groups"], (EVAL, SHELL, TEMPORARY)):
            self.assertEqual(f"{group['why']} {group['fix']}", rule.body)
        self.assertEqual([f["place"] for f in answer["groups"][2]["findings"]], ["This is in test or example code, so it is rated minor.", None])
        self.assertEqual((answer["matching"], answer["of"], answer["total"]), (6, 6, 3))
        # That of one finding does not stand for another.
        d, _, _, url = self.stored([static("a.py", line, "OC-CRYPTO-001", EVAL, kind="crypto", body=f"{name} is broken. Use SHA-256.") for line, name in enumerate(("MD5", "SHA-1"), 1)])
        [group] = self.ask(d, url, "crypto", group="rule")["groups"]
        self.assertEqual((group["why"], group["fix"], [f["why"] for f in group["findings"]]), (None, "Use SHA-256.", ["MD5 is broken.", "SHA-1 is broken."]))

    def test_functions_are_grouped_by_file_with_what_was_measured(self):
        source = "".join(f"def maze{i}(value):\n{BRANCHES * (i + 1)}    return value\n\n\n" for i in range(2))
        documented = "".join(f"class Thing{i}:\n" + "".join(f"    value{j} = {j}\n" for j in range(30)) + "\n\n" for i in range(2))
        d = self.dashboard()
        repo = d.add(self.temp_repo({"b.py": source, "a.py": source.partition("def maze1")[0], "c.py": documented}))
        url = f"/repos/{repo['id']}/scans/{d.run(repo, OFF)['id']}"
        groups = self.ask(d, url, "complexity", group="file")["groups"]
        self.assertEqual([(g["title"], g["rule"], g["severity"], g["count"]) for g in groups], [("b.py", None, "major", 2), ("a.py", None, "minor", 1)])
        self.assertEqual({f["measures"]["name"]: (f["measures"]["complexity"], f["measures"]["lines"], f["line"]) for f in groups[0]["findings"]}, {"maze0": (18, 36, 1), "maze1": (35, 70, 39)})
        self.assertEqual({f["fix"] for f in groups[0]["findings"]}, {None})
        undocumented = self.ask(d, url, "docstrings", group="file")["groups"]
        self.assertEqual({g["title"]: [f["measures"]["name"] for f in g["findings"]] for g in undocumented if g["title"] == "c.py"}, {"c.py": ["Thing0", "Thing1"]})
        self.assertEqual([f["file"] for f in self.ask(d, url, "complexity", file="b.py")["findings"]], ["b.py", "b.py"])

    def test_a_duplicated_block_has_all_its_places(self):
        longer = "".join(f"other_{i} = compute({i}, offset_{i})\n" for i in range(40))
        # A comma and a colon in a name must not look like the next place.
        files = {f"m{i}.py": BLOCK for i in range(8)} | {"x, y.py": longer, "z.py": f"start = 1\n{longer}"}
        d = self.dashboard()
        repo = d.add(self.temp_repo(files))
        url = f"/repos/{repo['id']}/scans/{d.run(repo, OFF)['id']}"
        long, short = self.ask(d, url, "duplicates", sort="-lines")["findings"]
        self.assertEqual(long["measures"], {"lines": 40, "copies": 2, "places": [{"file": "x, y.py", "line": 1, "end": 40}, {"file": "z.py", "line": 2, "end": 41}]})
        self.assertEqual((short["measures"]["lines"], short["measures"]["copies"], [p["file"] for p in short["measures"]["places"]]), (32, 8, [f"m{i}.py" for i in range(6)]))
        self.assertEqual([f["measures"]["copies"] for f in self.ask(d, url, "duplicates", sort="-copies")["findings"]], [8, 2])
        self.assertEqual(d.get(f"{url}/report")["summaries"]["duplicates"], {"blocks": 2, "lines": 32 * 7 + 40, "linesAllCopies": 32 * 8 + 40 * 2, "linesOneCopy": 32 + 40})
        self.set_state(d, repo, [short], "dismissed")
        self.assertEqual(d.get(f"{url}/report")["summaries"]["duplicates"], {"blocks": 1, "lines": 40, "linesAllCopies": 80, "linesOneCopy": 40})

    def test_dead_code_antipatterns_and_problems_of_the_model_have_groups(self):
        d, repo, run = self.scanned({"app.py": "import os\nimport re\n\n\ndef f(a=[]):\n    a.append(1)\n    return a\n", "b.py": "import sys\n\n\ndef g(x):\n    return x == None\n"})
        url = f"/repos/{repo['id']}/scans/{run['id']}"
        [dead] = self.ask(d, url, "deadcode", group="rule")["groups"]
        self.assertEqual((dead["title"], dead["count"], dead["fix"], sorted(f["title"] for f in dead["findings"])), ("Unused import", 3, None, ["Unused import os", "Unused import re", "Unused import sys"]))
        self.assertIn("imported but not used", dead["why"])
        practices = self.ask(d, url, "antipattern", group="rule")["groups"]
        rules = antipatterns.RULES
        self.assertEqual({(g["title"], g["why"], g["fix"]) for g in practices}, {(rules[r].title, rules[r].why, rules[r].fix) for r in (antipatterns.MUTABLE_DEFAULT, antipatterns.EQUALS_NONE)})
        # The model names no rule, so its groups have the category in that place.
        problems = self.ask(d, url, "ai", group="title")["groups"]
        self.assertEqual({(g["rule"], g["title"], g["count"], g["fix"]) for g in problems}, {("bug", "No limit", 1, None), ("security", "Open door", 1, None)})
        self.assertEqual(self.ask(d, url, "ai", rule="bug", title="No limit")["total"], 1)
        self.assertEqual(self.ask(d, url, "ai", rule="security", title="No limit")["total"], 0)

    def test_pages_are_of_groups_and_the_rest_of_a_group_is_there_on_demand(self):
        many = [static("big.py", line, "OC-PY-001", EVAL) for line in range(1, 251)]
        files = [static(f"f{i:02}.py", 1, "OC-PY-006", TEMPORARY) for i in range(60)]
        d, _, _, url = self.stored([*many, *files])
        first = self.ask(d, url, group="file")
        self.assertEqual((first["total"], first["pages"], len(first["groups"]), first["matching"]), (61, 2, 50, 310))
        big = first["groups"][0]
        self.assertEqual((big["title"], big["count"], len(big["findings"])), ("big.py", 250, 100))
        second = self.ask(d, url, group="file", page=2)["groups"]
        self.assertEqual((len(second), second[-1]["title"]), (11, "f59.py"))
        rest = [f["line"] for page in (1, 2, 3) for f in self.ask(d, url, file="big.py", page=page)["findings"]]
        self.assertEqual(sorted(rest), list(range(1, 251)))
        self.assertEqual(self.ask(d, url, group="file", sort="-title")["groups"][0]["title"], "f59.py")
        self.assert_refused(d, f"{url}/findings", "group=file", "group=title", "kind=sast&group=x", "details=x", "kind=sast&severity=x", "state=asides")


class TextTest(ViewTestCase):
    def test_every_rule_with_advice_is_split_into_its_reason_and_its_fix(self):
        for kind, rules in {"sast": {**sast.PYTHON_RULES, **sast.JS_RULES}, "iac": iac.RULES, "supplychain": supplychain.RULES}.items():
            for id, rule in rules.items():
                parts = texts_of({"kind": kind, "rule": id, "body": rule.body})
                self.assertEqual((f"{parts['why']} {parts['fix']}", parts["place"]), (rule.body, None), id)
                self.assertGreater(len(parts["why"]), 20, id)
        for id, rule in crypto.RULES.items():
            self.assertEqual(texts_of({"kind": "crypto", "rule": id, "body": f"MD5 is broken. {rule.body}"}), {"why": "MD5 is broken.", "place": None, "fix": rule.body}, id)
        for id, rule in antipatterns.RULES.items():
            self.assertEqual(texts_of({"kind": "antipattern", "rule": id, "body": f"{rule.why} {rule.fix} It has 9."}), {"why": rule.why, "place": "It has 9.", "fix": rule.fix}, id)

    def test_a_text_without_advice_has_no_fix(self):
        for kind, body in [("complexity", "Its cyclomatic complexity is 5."), ("ai", "Use a limit."), ("sast", "Nothing to do here."), ("antipattern", "Of another version."), ("secrets", "")]:
            self.assertEqual(texts_of({"kind": kind, "rule": "x", "body": body}), {"why": body, "place": None, "fix": None})
        uses = "Refer to a full commit hash. Used here: a/b@v1 (line 3), c/d@Use v2 (line 4)."
        named = texts_of({"kind": "supplychain", "body": f"{supplychain.RULES['OC-SC-LOCK-001'].body} 2 here: a 1.0, Use b 2.0."})
        self.assertEqual((named["fix"][:20], named["place"]), ("Remove these entries", "2 here: a 1.0, Use b 2.0."))
        self.assertEqual(texts_of({"kind": "iac", "body": uses}), {"why": "", "place": "Used here: a/b@v1 (line 3), c/d@Use v2 (line 4).", "fix": "Refer to a full commit hash."})


class FilterTest(ViewTestCase):
    def test_each_filter_and_all_of_them_together(self):
        findings = [{**f, **(verdict("false_positive") if f["line"] == 1 else verdict("real") if f["line"] == 2 else {})} for f in STATIC]
        d, repo, run, url = self.stored(findings)

        def lines(**query):
            return sorted(f["line"] for f in self.ask(d, url, **query)["findings"])

        for query, wanted in [
            ({"severity": "critical"}, [1, 2, 3, 4]),
            ({"severity": "minor"}, [5, 6]),
            ({"rule": "OC-PY-004"}, [4]),
            ({"owasp": "A03:2021 Injection"}, [1, 2, 3, 4]),
            ({"triage": "real"}, [2]),
            ({"triage": "none"}, [3, 4, 5, 6]),
            ({"hideFalsePositives": "true"}, [2, 3, 4, 5, 6]),
            ({"include": "src/**"}, [1, 2, 3, 4]),
            ({"include": "src/*"}, [1, 2, 3]),
            ({"include": "src"}, [1, 2, 3, 4]),
            ({"exclude": "src/deep\n**/x.py"}, [1, 2, 3, 6]),
            ({"include": "src\ntests/y.py", "exclude": "src/a[13].py"}, [2, 4, 6]),
            ({"search": "DEEP"}, [4]),
            ({"severity": "critical", "owasp": "A03:2021 Injection", "include": "src/**", "exclude": "src/deep", "triage": "none", "rule": "OC-PY-001", "search": "a3"}, [3]),
        ]:
            answer = self.ask(d, url, **query)
            self.assertEqual((lines(**query), answer["matching"], answer["of"]), (wanted, len(wanted), 6), query)
            self.assertEqual(sum(g["count"] for g in self.ask(d, url, group="rule", **query)["groups"]), len(wanted), query)

        # What there is to choose does not depend on what was chosen.
        choices = self.ask(d, url, severity="minor")["choices"]
        self.assertEqual({c["value"]: c["count"] for c in choices["severity"]}, {"critical": 4, "minor": 2})
        self.assertEqual({c["value"]: (c["title"], c["count"]) for c in choices["rule"]}, {"OC-PY-001": (EVAL.title, 3), "OC-PY-004": (SHELL.title, 1), "OC-PY-006": (TEMPORARY.title, 2)})
        self.assertEqual({c["value"]: c["count"] for c in choices["triage"]}, {"false_positive": 1, "real": 1, "none": 4})

        self.set_state(d, repo, run["findings"][:1], "dismissed", reason="accepted_risk", note="later")
        self.set_state(d, repo, run["findings"][1:2], "false_positive")
        self.assertEqual((lines(), lines(state="aside"), lines(state="dismissed")), ([3, 4, 5, 6], [1, 2], [1]))
        [gone] = self.ask(d, url, state="aside", rule="OC-PY-001", triage="false_positive")["findings"]
        self.assertEqual((gone["reason"], gone["note"], bool(gone["stateAt"])), ("accepted_risk", "later", True))
        one = self.ask(d, url, state="aside", decision="dismissed")
        self.assertEqual(([f["line"] for f in one["findings"]], one["matching"], one["of"]), ([1], 1, 2))
        self.assertEqual({c["value"]: c["count"] for c in one["choices"]["state"]}, {"dismissed": 1, "false_positive": 1})
        self.assert_refused(d, f"{url}/findings", "state=aside&decision=open")

    def test_patterns_that_a_scan_would_refuse_are_refused(self):
        d, _, _, url = self.stored()
        for name in ("include", "exclude"):
            for bad in ["/etc", "C:/x", "../x", "a/../b", "a\x07b", "x" * 501, "\n".join(f"p{i}" for i in range(51))]:
                query = urlencode({"kind": "sast", name: bad})
                self.assertEqual(d.api("GET", f"{url}/findings?{query}")[0], 400, (name, bad))
        self.assertIn("include patterns must be relative", d.api("GET", f"{url}/findings?include=/x")[1]["error"])
        # Blank lines are none.
        self.assertEqual(self.ask(d, url, include="\n  \n")["matching"], 6)

    def test_patterns_mean_what_they_mean_for_git(self):
        root = self.temp_repo()
        names = ["a.py", "src/a.py", "src/b/a.py", "src/b/c/d.py", "docs/x y.md", "docs/[x].md", "docs/x.md", "é/ü.py", "é.py", "-dash", "src-old/a.py", "a]b", "x/src/a.py", ".hidden/a.py", "**/odd", "sr!c/a^b", "a+b(c).py", "a.pyc"]
        blob = subprocess.run(["git", "-C", root, "hash-object", "-w", "--stdin"], input=b"x", capture_output=True, check=True).stdout.decode().strip()
        entries = "".join(f"100644 {blob}\t{name}\0" for name in names).encode()
        # Windows has no files with some of these names, but the index can have them.
        subprocess.run(["git", "-C", root, "-c", "core.protectNTFS=false", "update-index", "--add", "-z", "--index-info"], input=entries, check=True)
        patterns = [
            "*.py", "**/*.py", "src", "src/", "src/**", "src/*", "**/src/**", "src/**/a.py", "src/**/*.py", "**", "*", "**/a.py", "?.py", "??.py", "docs/[x].md", "docs/[!x]*", "docs/x*", "docs/[]x[]*", "[a-c].py", "a]b", "-dash", "[-a]*", "é/*",
            "src**", "src**/a.py", "***/a.py", "a+b(c).py", ".", "./src", "src//b", "src/./b", "[", "[a", "a[b-a]c", "**/odd", "src/b/**/d.py", "a.py/", "sr[!]c/*", "**/", "a.p*c", "[^a]*", "docs/\\[x].md", "x/**/**/a.py", "*/*", "SRC/**",
        ]
        listed = set(git(root, "ls-files", "-z").split("\0")) - {""}
        self.assertLessEqual(set(names), listed)
        for pattern in patterns:
            wanted = _excluded_files(root, [pattern], ("ls-files",)) - {""}
            self.assertEqual({name for name in listed if path_filter([pattern], [])(name)}, wanted, pattern)
            self.assertEqual({name for name in listed if path_filter([], [pattern])(name)}, listed - wanted, pattern)

    def test_no_pattern_takes_long(self):
        is_wanted = path_filter(["*a" * 200, "**/a" * 100, "[a-z]*" * 80], [])
        self.assertFalse(is_wanted("/".join(["a" * 200] * 20) + "/B!"))


class FunnelTest(ViewTestCase):
    def test_the_steps_with_and_without_a_triage_and_with_findings_that_were_set_aside(self):
        d, repo, run, url = self.stored()
        self.assertEqual(self.ask(d, url)["funnel"], {"found": 6, "testCode": 0, "open": 6, "judged": 0, "notFalsePositive": None, "severe": 4})
        self.set_state(d, repo, run["findings"][:1], "dismissed")
        self.set_state(d, repo, run["findings"][4:5], "false_positive")
        self.assertEqual(self.ask(d, url, severity="minor", page=9)["funnel"], {"found": 6, "testCode": 0, "open": 4, "judged": 0, "notFalsePositive": None, "severe": 3})

        verdicts = {1: "false_positive", 2: "false_positive", 3: "real", 5: "real"}
        d, repo, run, url = self.stored([{**f, **(verdict(verdicts[f["line"]]) if f["line"] in verdicts else {})} for f in STATIC])
        self.assertEqual(self.ask(d, url)["funnel"], {"found": 6, "testCode": 0, "open": 6, "judged": 4, "notFalsePositive": 4, "severe": 2})
        judged = [f for f in run["findings"] if f["line"] in verdicts]
        self.set_state(d, repo, judged, "dismissed")
        # A triage was run, although none of the open ones has a verdict.
        self.assertEqual(self.ask(d, url, state="aside")["funnel"], {"found": 6, "testCode": 0, "open": 2, "judged": 0, "notFalsePositive": 2, "severe": 1})
        self.assertEqual(self.ask(d, url, "iac")["funnel"], {"found": 0, "testCode": 0, "open": 0, "judged": 0, "notFalsePositive": None, "severe": 0})


class GroupStateTest(ViewTestCase):
    def test_a_whole_group_is_set_aside_only_when_the_server_has_the_same_one(self):
        d, repo, run, url = self.stored()
        target = f"/repos/{repo['id']}/findings/state"
        [group] = [g for g in self.ask(d, url, group="rule")["groups"] if g["rule"] == "OC-PY-001"]
        keys = [f["key"] for f in group["findings"]]
        of = {"runId": run["id"], "kind": "sast", "rule": "OC-PY-001"}
        other = next(f["key"] for f in run["findings"] if f["rule"] == "OC-PY-004")
        body = {"keys": keys, "state": "dismissed", "reason": "accepted_risk", "group": of, "count": 3}
        for bad in [
            {"count": None}, {"count": 0}, {"count": "3"}, {"count": True}, {"count": 3.5},
            {"keys": [*keys, "0" * 16]}, {"keys": [*keys, other]}, {"group": {**of, "rule": "OC-PY-004"}}, {"group": {**of, "kind": "iac"}}, {"group": {**of, "file": "src/a1.py"}},
            {"group": {**of, "rule": 5}}, {"group": {**of, "kind": "x"}}, {"group": {**of, "more": 1}}, {"group": "OC-PY-001"}, {"group": {"kind": "sast", "rule": "OC-PY-001"}}, {"group": None},
        ]:
            self.assertEqual(d.api("PUT", target, {**body, **bad})[0], 400, bad)
        self.assertEqual(d.api("PUT", target, {**body, "group": {**of, "runId": "../x"}})[0], 404)
        self.assertEqual(d.api("PUT", target, {**body, "keys": [*keys, "0" * 16]})[1]["error"], "4 findings were named, but only 3 of them are in this group, which has 3")
        self.assertEqual(d.api("PUT", target, {"keys": keys, "state": "dismissed", "count": 3})[0], 400)
        for count in (2, 4):
            status, answer = d.api("PUT", target, {**body, "count": count})
            self.assertEqual((status, answer["error"]), (409, f"you confirmed {count} finding(s), but 3 would change now, so nothing was changed; look at the list again"))
        self.assertEqual(d.store.states(repo["id"]), {})
        self.assertEqual(d.api("PUT", target, body, headers={})[0], 401)

        self.assertEqual(d.api("PUT", target, body), (200, {"updated": 3}))
        self.assertEqual({(f["key"], f["reason"]) for f in self.ask(d, url, state="aside")["findings"]}, {(key, "accepted_risk") for key in keys})
        # Someone else did it meanwhile.
        self.assertEqual(d.api("PUT", target, body)[0], 409)
        self.assertEqual(d.api("PUT", target, {"keys": keys, "state": "open", "group": of, "count": 3}), (200, {"updated": 3}))
        self.assertEqual(d.api("PUT", target, {"keys": keys[:1], "state": "false_positive", "group": {"runId": run["id"], "kind": "sast", "file": group["findings"][0]["file"]}, "count": 1}), (200, {"updated": 1}))
        self.assertEqual(d.api("PUT", target, {**body, "count": 3})[0], 409)
        self.assertEqual(d.api("PUT", target, {**body, "keys": keys[1:], "group": {"runId": run["id"], "kind": "sast"}, "count": 2}), (200, {"updated": 2}))

    def test_findings_with_one_key_are_counted_and_named_together(self):
        def problem(line, title="Missing check", file="app.py"):
            return {"kind": "ai", "file": file, "line": line, "severity": "major", "category": "bug", "title": title, "body": f"At {line}."}

        d, repo, run, url = self.stored([problem(3), problem(40), problem(80), problem(5, file="b.py"), problem(9, "Other")])
        target = f"/repos/{repo['id']}/findings/state"
        [checks] = [g for g in self.ask(d, url, "ai", group="title")["groups"] if g["title"] == "Missing check"]
        self.assertEqual((checks["count"], checks["affects"], len({f["key"] for f in checks["findings"]})), (4, 4, 2))
        # Also when a filter shows only one of them.
        [one] = self.ask(d, url, "ai", file="b.py")["findings"]
        self.assertEqual(one["affects"], {"findings": 1, "places": [{"file": "b.py", "line": 5}]})
        [first, *_] = [f for f in checks["findings"] if f["file"] == "app.py"]
        self.assertEqual(first["affects"], {"findings": 3, "places": [{"file": "app.py", "line": line} for line in (3, 40, 80)]})
        body = {"keys": [first["key"]], "state": "dismissed", "group": {"runId": run["id"], "kind": "ai"}}
        self.assertEqual(d.api("PUT", target, {**body, "count": 1})[0], 409)
        self.assertEqual(d.api("PUT", target, {**body, "count": 3})[0], 200)
        self.assertEqual(self.ask(d, url, "ai", state="aside")["total"], 3)
        self.assertNotIn("affects", d.get(f"{url}/findings?kind=ai")["findings"][0])


def scored(id, name, vector=None, label=None, **more):
    return advisory(id, name, database_specific={"severity": label} if label else {}, severity=[{"type": "CVSS_V3", "score": vector}] if vector else [], **more)


HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


class PackageViewTest(ViewTestCase):
    def packages(self, **options):
        lock = npm_lock(("lodash", "4.17.20", "MIT", {}), ("evil", "2.0.0", "MIT", {"dev": True}), ("tool", "1.0.0", "MIT", {"dev": True}), ("plain", "1.0.0", "MIT", {}), ("labelled", "1.0.0", "GPL-3.0-only", {}), ("fine", "3.0.0", "ISC", {}))
        second = npm_lock(("lodash", "4.17.20", "MIT", {}), ("far", "1.0.0", "GPL-3.0-only", {}))
        records = {
            LODASH: scored(LODASH, "lodash", HIGH, "LOW"),
            MALWARE: scored(MALWARE, "evil"),
            "GHSA-tool": scored("GHSA-tool", "tool", CRITICAL),
            "GHSA-plain": scored("GHSA-plain", "plain", affected=[]),
            "GHSA-label": scored("GHSA-label", "labelled", label="MODERATE"),
        }
        osv = Osv({"lodash": [LODASH], "evil": [MALWARE], "tool": ["GHSA-tool"], "plain": ["GHSA-plain"], "labelled": ["GHSA-label"]}, records)
        d, repo, run = self.scanned({"package-lock.json": lock, "web/package-lock.json": second}, osv, **options)
        return d, repo, run, f"/repos/{repo['id']}/scans/{run['id']}"

    def test_packages_have_the_four_level_severity_and_malicious_ones_come_first(self):
        d, repo, run, url = self.packages()
        answer = d.get(f"{url}/packages?details=true&sort=level")
        self.assertEqual([(p["name"], p["level"], p["dev"], p["fixAvailable"]) for p in answer["packages"]], [("evil", "malicious", True, True), ("tool", "critical", True, True), ("lodash", "high", False, True), ("labelled", "medium", False, True), ("plain", None, False, False)])
        shown = {p["name"]: p["advisories"][0] for p in answer["packages"]}
        self.assertEqual({name: (a["securitySeverity"], a["securitySeverityBasis"], a["cvss"] and a["cvss"]["score"]) for name, a in shown.items()}, {
            "evil": (None, "none", None), "tool": ("critical", "cvss", 9.8), "lodash": ("high", "cvss", 7.5), "labelled": ("medium", "advisory-label", None), "plain": (None, "none", None),
        })
        self.assertEqual((shown["tool"]["cvss"]["vector"], shown["tool"]["severity"]), (CRITICAL, "minor"))
        # The number of the scanner, in which the malicious one has no severity.
        quality = {"complexity": {"complex": 0, "long": 0}, "docstrings": {"function": 0, "class": 0, "method": 0}, "duplicates": {"blocks": 0, "linesOneCopy": 0, "linesAllCopies": 0}}
        self.assertEqual(run["summaries"], {"sca": {"vulnerablePackages": {"critical": 1, "high": 1, "medium": 1, "low": 0, "null": 2}, "packagesByRelation": {"direct": 1, "transitive": 0, "unknown": 6}, "vulnerablePackagesByRelation": {"direct": 1, "transitive": 0, "unknown": 4}}, **quality})
        self.assertEqual(d.get(f"{url}/report")["summaries"]["sca"], {"malicious": 1, "critical": 1, "high": 1, "medium": 1, "low": 0, "none": 1})
        # Not in the lists of runs, and nothing without a lookup.
        self.assertNotIn("summaries", d.get("/runs")["runs"][0])
        off = d.run(repo, OFF)
        self.assertEqual((off["summaries"], d.get(f"/repos/{repo['id']}/scans/{off['id']}/report")["summaries"]["sca"]), (quality, None))

    def test_a_malicious_package_with_a_score_counts_once(self):
        lock = npm_lock(("evil", "2.0.0", "MIT", {}))
        osv = Osv({"evil": [MALWARE, "GHSA-more"]}, {MALWARE: scored(MALWARE, "evil"), "GHSA-more": scored("GHSA-more", "evil", HIGH)})
        d, repo, run = self.scanned({"package-lock.json": lock}, osv)
        url = f"/repos/{repo['id']}/scans/{run['id']}"
        self.assertEqual(d.get(f"{url}/report")["summaries"]["sca"], {"malicious": 1, "critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0})
        [evil] = d.get(f"{url}/packages?details=true")["packages"]
        self.assertEqual((evil["level"], [(a["malicious"], a["securitySeverity"]) for a in evil["advisories"]]), ("malicious", [(True, None), (False, "high")]))

    def test_a_scan_with_exclusions_counts_only_what_it_looked_up(self):
        d, repo, _, _ = self.packages()
        d.api("PUT", f"/repos/{repo['id']}/config", {"exclude": ["package-lock.json"], "scanAiReview": False})
        run = d.run(repo, FULL)
        self.assertEqual(run["summaries"]["sca"]["vulnerablePackages"], {"critical": 0, "high": 1, "medium": 0, "low": 0, "null": 0})
        self.assertEqual({f["package"] for f in run["findings"] if f["kind"] == "sca"}, {"lodash"})

    def test_packages_and_licences_are_filtered(self):
        d, repo, _, url = self.packages()

        def names(**query):
            answer = d.get(f"{url}/packages?{urlencode({'details': 'true', 'sort': 'name', **query})}")
            self.assertEqual(answer["matching"], answer["total"])
            return [p["name"] for p in answer["packages"]], answer["of"]

        for query, wanted in [
            ({"level": "malicious"}, ["evil"]), ({"level": "high"}, ["lodash"]), ({"level": "none"}, ["plain"]), ({"level": "low"}, []), ({"dev": "true"}, ["evil", "tool"]), ({"dev": "false", "fix": "true"}, ["labelled", "lodash"]),
            ({"fix": "false"}, ["plain"]), ({"direct": "true"}, ["lodash"]), ({"include": "web/**"}, ["lodash"]), ({"exclude": "web"}, ["evil", "labelled", "lodash", "plain", "tool"]), ({"exclude": "package-lock.json"}, ["lodash"]), ({"dev": "false", "search": "l", "level": "medium"}, ["labelled"]),
        ]:
            self.assertEqual(names(**query), (wanted, 5), query)
        choices = d.get(f"{url}/packages?details=true&level=low")["choices"]
        self.assertEqual({c["value"]: c["count"] for c in choices["level"]}, {"malicious": 1, "critical": 1, "high": 1, "medium": 1, "none": 1})
        self.assertEqual(names(tab="healthy")[0], ["far", "fine"])
        licences = d.get(f"{url}/licences?details=true&include=web/**")
        self.assertEqual(([p["name"] for p in licences["licences"]], licences["matching"], licences["of"], set(licences["choices"])), (["far"], 1, 2, {"dev", "direct", "relation"}))
        [lodash] = d.get(f"{url}/packages?details=true&level=high")["packages"]
        self.assertEqual([(p["file"]) for p in lodash["advisories"][0]["affects"]["places"]], ["package-lock.json", "web/package-lock.json"])
        self.assertEqual(licences["licences"][0]["affects"]["findings"], 1)
        # The rows without the parameter are as before.
        self.assertFalse({"level", "fixAvailable"} & d.get(f"{url}/packages")["packages"][0].keys())
        self.assert_refused(d, f"{url}/packages", "level=high", "sort=level", "details=true&level=x", "details=true&dev=x", "fix=true", "details=true&direct=x", "include=/x")
        self.assert_refused(d, f"{url}/licences", "details=true&level=high", "dev=x")

        # After all of a package is set aside.
        [lodash] = d.get(f"{url}/packages?details=true&level=high")["packages"]
        self.set_state(d, repo, lodash["advisories"], "dismissed", reason="accepted_risk")
        self.assertEqual(names(tab="dismissed"), (["lodash"], 1))

    def test_a_scan_of_an_earlier_version_has_no_levels(self):
        findings = [{"kind": "sca", "file": "package-lock.json", "line": 3, "severity": "major", "category": "security", "title": "t", "body": "b", "package": "lodash", "version": "1.0.0", "ecosystem": "npm", "advisory": LODASH}]
        d, _, run, url = self.stored(findings)
        d.store.save_part(run, "components", [{
            "ecosystem": "npm", "name": "lodash", "version": "1.0.0", "file": "package-lock.json", "line": 3, "dev": False, "direct": None, "source": "registry", "licence": "MIT", "licenceClass": "permissive",
            "vulnerabilities": [{"id": LODASH, "aliases": [], "severity": "major", "summary": "s", "fixed": [], "malicious": False, "published": None}],
        }])
        self.assertIsNone(d.get(f"{url}/report")["summaries"]["sca"])
        [lodash] = d.get(f"{url}/packages?details=true")["packages"]
        self.assertEqual((lodash["level"], lodash["advisories"][0]["securitySeverityBasis"]), (None, None))


class CardTest(ViewTestCase):
    def test_what_the_cards_say_without_a_number(self):
        with mock.patch("openaunt.scanners.run.scan_sast", side_effect=OSError("x")):
            d, repo, _ = self.scanned()
            run = d.run(repo, OFF)
        report = d.get(f"/repos/{repo['id']}/scans/{run['id']}/report")
        status = {entry["kind"]: entry["status"] for entry in report["kinds"]}
        self.assertEqual((status["ai"], status["sca"], status["sast"], status["antipattern"]), ("off", "off", "failed", "done"))
        self.assertEqual(report["scan"]["errors"], {"sast": ["This scanner failed; the terminal has the details."]})

        # A scan that failed as a whole found nothing, which is not the same as no problem.
        with mock.patch("openaunt.ui.server.scan_everything", side_effect=OSError("x")):
            failed = d.run(repo, FULL)
        report = d.get(f"/repos/{repo['id']}/scans/{failed['id']}/report")
        self.assertEqual({entry["status"] for entry in report["kinds"]}, {"failed"})
        self.assertTrue(report["scan"]["errors"])

    def test_antipatterns_and_cryptography_have_their_numbers(self):
        d, repo, run = self.scanned({"app.py": "import hashlib\n\nhashlib.sha1(b'')\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(public_exponent=65537, key_size=3072)\n\n\ndef f(a=[]):\n    try:\n        return a == None\n    except:\n        pass\n"})
        entries = {entry["kind"]: entry for entry in d.get(f"/repos/{repo['id']}/scans/{run['id']}/report")["kinds"]}
        found = [f["severity"] for f in run["findings"] if f["kind"] == "antipattern"]
        self.assertEqual((entries["antipattern"]["open"], entries["antipattern"]["bySeverity"]), (len(found), {name: found.count(name) for name in ("critical", "major", "minor")}))
        self.assertGreater(found.count("major"), 0)
        self.assertEqual(entries["crypto"]["extra"]["byRating"]["plan-migration"], 1)


class AccessTest(ViewTestCase):
    def test_the_token_is_needed_and_a_get_changes_nothing(self):
        d, repo, run = self.scanned()
        url = f"/repos/{repo['id']}/scans/{run['id']}"
        targets = [f"{url}/report", f"{url}/findings?kind=sast&details=true&group=rule&include=src/**&severity=minor", f"{url}/findings?kind=complexity&group=file&details=true", f"{url}/findings?state=aside", f"{url}/packages?details=true&level=high&sort=level", f"{url}/licences?details=true&dev=true"]

        def files():
            found = {}
            for folder, _, names in os.walk(d.home):
                for name in names:
                    path = os.path.join(folder, name)
                    with open(path, "rb") as f:
                        found[path] = f.read(), os.stat(path).st_mtime_ns
            return found

        before = files()
        for target in targets:
            self.assertEqual(d.api("GET", target, headers={})[0], 401, target)
            self.assertEqual(d.api("GET", target)[0], 200, target)
        self.assertEqual(files(), before)

    def test_the_page_names_every_kind_and_uses_no_forbidden_construct(self):
        public = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "openaunt", "ui", "public")
        with open(os.path.join(public, "app.js"), encoding="utf-8") as f:
            page = f.read()
        [names] = re.findall(r"const FINDING_KINDS = \{(.*?)\n\};", page, re.DOTALL)
        self.assertEqual(set(re.findall(r"^  (\w+):", names, re.MULTILINE)), set(KINDS))
        self.assertIsNone(re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function", page))


if __name__ == "__main__":
    unittest.main()
