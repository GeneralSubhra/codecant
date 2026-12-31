import re
import unittest
from pathlib import Path

from openaunt import __version__
from openaunt.sarif import to_sarif


def finding(name, severity="major", title="bug", **rest):
    return {"file": name, "line": 1, "severity": severity, "category": "bug", "title": title, "body": "b", **rest}


def result(rule, level, text, uri, line):
    return {
        "ruleId": rule,
        "level": level,
        "message": {"text": text},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}],
    }


class SarifTest(unittest.TestCase):
    def test_to_sarif_maps_findings_to_rules_levels_and_locations(self):
        pyproject = (Path(__file__).parent.parent / "pyproject.toml").read_text("utf-8")
        version = re.search(r'^version = "(.+)"$', pyproject, re.M)[1]
        self.assertEqual(__version__, version)
        log = to_sarif([
            finding("a.js", "critical", "Leak", category="security", line=4),
            finding("src/my dir/c#.js", line=2),
            finding("b.js", "minor", line=0),
        ])
        self.assertEqual(log["version"], "2.1.0")
        self.assertRegex(log["$schema"], r"sarif.*2\.1\.0")
        self.assertEqual(len(log["runs"]), 1)
        driver = log["runs"][0]["tool"]["driver"]
        self.assertEqual([driver["name"], driver["version"]], ["OpenAunt", version])
        self.assertEqual([r["id"] for r in driver["rules"]], ["openaunt/security", "openaunt/bug"])
        self.assertEqual(log["runs"][0]["results"], [
            result("openaunt/security", "error", "Leak\n\nb", "a.js", 4),
            result("openaunt/bug", "warning", "bug\n\nb", "src/my%20dir/c%23.js", 2),
            # SARIF does not allow a line below 1.
            result("openaunt/bug", "note", "bug\n\nb", "b.js", 1),
        ])

    def test_the_findings_of_a_scan(self):
        cvss = {"version": "3.1", "vector": "", "score": 7.2}
        shared = {"kind": "sca", "category": "security", "advisory": "GHSA-x", "package": "lodash"}
        trace = [{"file": "a b.py", "line": 1, "what": "read"}, {"file": "a.py", "line": 0, "what": "used"}]
        log = to_sarif([
            finding("a.py", title="Weak: MD5", kind="crypto", category="security", rule="OC-1", cwe="CWE-328", key="k1", trace=trace, baseline="new"),
            finding("p.json", **shared, key="k2", cvss=None, baseline="existing"),
            finding("q.json", **shared, key="k2", cvss=cvss, baseline="existing"),
            finding("a.py", kind="secrets", category="security", key="k3", baseline="existing"),
        ])["runs"][0]
        rules = {rule["id"]: rule for rule in log["tool"]["driver"]["rules"]}
        self.assertEqual(list(rules), ["openaunt/OC-1", "openaunt/GHSA-x", "openaunt/secrets"])
        self.assertEqual((rules["openaunt/OC-1"]["shortDescription"]["text"], rules["openaunt/OC-1"]["properties"]), ("Weak", {"tags": ["security", "external/cwe/cwe-328"]}))
        self.assertEqual(rules["openaunt/GHSA-x"]["properties"]["security-severity"], "7.2")
        self.assertEqual([r["partialFingerprints"]["openauntKey/v1"] for r in log["results"]], ["k1", "k2", "k2", "k3"])
        self.assertEqual([r["baselineState"] for r in log["results"]], ["new", "unchanged", "unchanged", "unchanged"])
        [flow] = log["results"][0]["codeFlows"]
        steps = [step["location"] for step in flow["threadFlows"][0]["locations"]]
        self.assertEqual([(s["physicalLocation"]["artifactLocation"]["uri"], s["physicalLocation"]["region"]["startLine"], s["message"]["text"]) for s in steps], [("a%20b.py", 1, "read"), ("a.py", 1, "used")])

    def test_a_state_is_on_all_results_or_on_none(self):
        results = to_sarif([finding("a", baseline="new"), finding("b", baseline="notCompared")])["runs"][0]["results"]
        self.assertTrue(all("baselineState" not in r for r in results))

    def test_a_kind_that_nothing_knows_yet(self):
        log = to_sarif([finding("a", kind="later", key="k"), finding("a", kind="later", key="l", rule="OC-L-1", title="T")])["runs"][0]
        self.assertEqual([r["ruleId"] for r in log["results"]], ["openaunt/later", "openaunt/OC-L-1"])

    def test_a_scan_that_failed_in_part_says_so(self):
        self.assertNotIn("invocations", to_sarif([], [])["runs"][0])
        [invocation] = to_sarif([], ["sca: OSV.dev did not say"])["runs"][0]["invocations"]
        self.assertEqual(invocation, {"executionSuccessful": False, "toolExecutionNotifications": [{"level": "error", "message": {"text": "sca: OSV.dev did not say"}}]})

    def test_secrets_are_redacted(self):
        token = "hf_" + "ab12" * 8 + "cd"
        self.assertNotIn(token, str(to_sarif([finding(f"{token}/a", title=token, trace=[{"file": token, "line": 1, "what": token}], rule=None)])))


if __name__ == "__main__":
    unittest.main()
