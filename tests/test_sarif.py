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


if __name__ == "__main__":
    unittest.main()
