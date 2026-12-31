import json
import os
import re
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml
from test_gitdiff import temp_dir

from openaunt.gitlab import gitlab_reports, write_reports

START = datetime(2026, 1, 1, 12, tzinfo=timezone(timedelta(hours=2)))
QUALITY, SAST, PACKAGES = "gl-code-quality-report.json", "gl-sast-report.json", "gl-dependency-scanning-report.json"


def finding(kind, **more):
    return {"kind": kind, "key": "0" * 16, "file": "a.py", "line": 3, "severity": "major", "category": "security", "title": "t", "body": "b", **more}


def scan(findings=(), errors=None, looked_up=True, skipped=None):
    return {"findings": list(findings), "errorsByKind": errors or {}, "skippedByKind": skipped or {}, "facts": {"healthyPackages": 1 if looked_up else None}}


SCA = {"package": "p", "version": "1", "direct": True, "advisory": "GHSA-x", "aliases": ["CVE-1"], "fixedVersions": ["2", "3"], "securitySeverity": "low", "malicious": False}


class ReportsTest(unittest.TestCase):
    def reports(self, *args, **options):
        return gitlab_reports(scan(*args, **options), START, START + timedelta(seconds=5))

    def test_each_report_has_its_findings(self):
        found = [finding("sast", rule="OC-1", cwe="CWE-95", line=0, trace=[{"file": "b.py", "line": 1, "what": "read"}]), finding("sca", **SCA), finding("licence"), finding("deadcode", rule="dead", category="quality", severity="minor")]
        reports = self.reports(found)
        self.assertEqual([(e["check_name"], e["severity"]) for e in reports[QUALITY]], [("openaunt/OC-1", "major"), ("openaunt/GHSA-x", "major"), ("openaunt/licence", "major"), ("openaunt/dead", "minor")])
        self.assertEqual(reports[QUALITY][0]["location"], {"path": "a.py", "lines": {"begin": 1}})
        [code], [package] = reports[SAST]["vulnerabilities"], reports[PACKAGES]["vulnerabilities"]
        self.assertEqual((code["severity"], code["description"], [i["value"] for i in code["identifiers"]]), ("High", "b\nb.py:1: read", ["openaunt/OC-1", "95"]))
        self.assertEqual((package["severity"], package["solution"], [i["type"] for i in package["identifiers"]]), ("Low", "Upgrade p to 2 or 3.", ["ghsa", "cve"]))
        self.assertEqual(package["location"], {"file": "a.py", "dependency": {"package": {"name": "p"}, "version": "1", "direct": True}})
        self.assertEqual((reports[SAST]["scan"]["start_time"], reports[SAST]["scan"]["end_time"], reports[SAST]["scan"]["status"]), ("2026-01-01T10:00:00", "2026-01-01T10:00:05", "success"))

    def test_fingerprints_are_unique_and_do_not_depend_on_the_line(self):
        same = [finding("sca", **SCA), finding("sca", **SCA, file="b.py"), finding("sca", **SCA)]
        first, second = (self.reports([{**f, "line": line} for f in same])[QUALITY] for line in (1, 9))
        self.assertEqual([e["fingerprint"] for e in first], [e["fingerprint"] for e in second])
        self.assertEqual(len({e["fingerprint"] for e in first}), 3)
        before, after = (self.reports([finding("sast", digest=digest)])[QUALITY][0]["fingerprint"] for digest in "ab")
        self.assertNotEqual(before, after)

    def test_nothing_looks_fixed_after_an_incomplete_scan(self):
        self.assertNotIn(PACKAGES, self.reports(looked_up=False))
        reports = self.reports(errors={"sca": ["OSV.dev did not say"]}, looked_up=False)
        self.assertEqual([reports[name]["scan"]["status"] for name in (PACKAGES, SAST)], ["failure", "success"])
        self.assertEqual(self.reports(errors={"sast": ["x"]})[SAST]["scan"]["messages"], [{"level": "fatal", "value": "sast: x"}])

    def test_packages_that_could_not_be_judged_are_warnings(self):
        reports = self.reports(skipped={"sca": [{"path": "advisories", "reason": "x could not be judged"}, {"path": "package.json", "reason": "other"}]})
        self.assertEqual((reports[PACKAGES]["scan"]["status"], reports[PACKAGES]["scan"]["messages"]), ("success", [{"level": "warn", "value": "x could not be judged"}]))
        self.assertNotIn("messages", reports[SAST]["scan"])

    def test_a_kind_that_nothing_knows_yet(self):
        reports = self.reports([finding("later")], errors={"later": ["x"]})
        self.assertEqual((reports[QUALITY][0]["check_name"], reports[SAST]["vulnerabilities"][0]["identifiers"][0]["value"], reports[SAST]["scan"]["status"]), ("openaunt/later", "openaunt/later", "failure"))

    def test_secrets_are_redacted(self):
        token = "hf_" + "ab12" * 8 + "cd"
        self.assertNotIn(token, json.dumps(self.reports([finding("sast", title=token, body=token, file=f"{token}.py", trace=[{"file": token, "line": 1, "what": token}])])))

    def test_they_go_only_into_a_new_directory(self):
        directory = os.path.join(temp_dir(self), "reports")
        write_reports(directory, self.reports())
        self.assertEqual(json.loads(Path(directory, QUALITY).read_bytes()), [])
        with self.assertRaisesRegex(ValueError, "already exists"):
            write_reports(directory, self.reports())


class TemplateTest(unittest.TestCase):
    def test_the_template(self):
        text = (Path(__file__).parent.parent / "ci" / "gitlab.yml").read_text("utf-8")
        job = yaml.safe_load(text)["openaunt"]
        self.assertEqual((job["variables"]["OPENAUNT_REF"], job["variables"]["OPENAUNT_OPTIONS"]), ("", ""))
        self.assertEqual(sorted(os.path.basename(path) for path in job["artifacts"]["reports"].values()), sorted([QUALITY, SAST, PACKAGES]))
        [script] = job["script"]
        # Nothing in it needs a secret, and Python never takes code from the project.
        self.assertNotRegex(script, r"TOKEN|API_KEY|PASSWORD")
        for command in re.findall(r"(?:python3|bin/python\") .*", script):
            self.assertRegex(command, r"^\S+ -I ")
        self.assertIn("--require-hashes", script)
        # Names of files in the project must not become options.
        self.assertLess(script.index("set -f"), script.index("set -- $OPENAUNT_OPTIONS"))


if __name__ == "__main__":
    unittest.main()
