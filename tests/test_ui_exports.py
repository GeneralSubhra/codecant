"""One scan as JSON, SARIF, HTML, CycloneDX with VEX and OpenVEX."""

import json
import os
import unittest

from openaunt.baseline import _problem
from openaunt.ui import scans
from openaunt.ui.exports import FROM_DASHBOARD, FROM_FILE, NO_NOTE, as_vex
from test_gitdiff import git
from test_ui_scans import OFF, ScanTestCase


class ExportTest(ScanTestCase):
    def setUp(self):
        super().setUp()
        self.d, self.repo, self.scan = self.scanned()
        self.url = f"/api/repos/{self.repo['id']}/scans/{self.scan['id']}/export?format="
        self.listed = {kind: [f for f in self.scan["findings"] if f["kind"] == kind] for kind in ("sca", "secrets")}

    def download(self, format):
        answer = self.d.raw("GET", self.url + format, {"X-OpenAunt-Token": self.d.token})
        self.assertEqual(answer.status, 200, answer.text[:300])
        return answer

    def states(self):
        document = json.loads(self.download("cyclonedx").text)
        return {v["id"]: v["analysis"] for v in document["vulnerabilities"]}, document

    def test_the_findings(self):
        aside = self.listed["sca"][0]
        self.set_state(self.d, self.repo, [aside], "dismissed", reason="accepted_risk")
        report = json.loads(self.download("json").text)
        self.assertIsNone(_problem(report))
        self.assertEqual([f["key"] for f in report["findings"]], [f["key"] for f in self.scan["findings"]])
        self.assertEqual([f["key"] for f in report["findings"] if f["state"] != "open"], [aside["key"]])
        self.assertTrue(report["components"])
        sarif = self.download("sarif")
        self.assertIn(".sarif", sarif.headers["Content-Disposition"])
        keys = {r["partialFingerprints"]["openauntKey/v1"] for r in json.loads(sarif.text)["runs"][0]["results"]}
        self.assertNotIn(aside["key"], keys)
        self.assertLessEqual({f["key"] for f in self.listed["secrets"]}, keys)
        page = self.download("html")
        self.assertIn("1 finding is not listed, because somebody dismissed them", page.text)
        self.assertNotIn("<script", page.text)

    def test_only_a_false_positive_is_a_decision(self):
        one, other = self.listed["sca"][:2]
        self.set_state(self.d, self.repo, [one], "dismissed", reason="not_a_problem", note="fine")
        self.set_state(self.d, self.repo, [other], "false_positive")
        states, _ = self.states()
        self.assertEqual((states[one["advisory"]], states[other["advisory"]]), ({"state": "in_triage"}, {"state": "false_positive", "detail": NO_NOTE}))
        made = {s["vulnerability"]["name"]: s for s in json.loads(self.download("openvex").text)["statements"]}
        self.assertEqual((made[one["advisory"]]["status"], made[other["advisory"]]["status"]), ("under_investigation", "not_affected"))

    def test_the_decisions_of_the_repository(self):
        one = self.listed["sca"][0]
        file = os.path.join(self.repo["path"], ".openaunt-vex.json")
        statement = {"id": one["advisory"], "package": one["package"], "status": "not_affected", "justification": "code_not_reachable", "note": "never called"}
        with open(file, "w") as f:
            json.dump({"statements": [statement]}, f)
        # git does not track it.
        self.assertEqual(self.d.api("GET", self.url.removeprefix("/api") + "openvex")[0], 409)
        git(self.repo["path"], "add", ".")
        other = self.listed["sca"][1]
        self.set_state(self.d, self.repo, [other], "false_positive")
        states, document = self.states()
        self.assertEqual(states[one["advisory"]]["state"], "not_affected")
        said = {v["id"]: [p["value"] for p in v.get("properties", []) if p["name"] == "openaunt:decision-source"] for v in document["vulnerabilities"]}
        self.assertEqual((said[one["advisory"]], said[other["advisory"]]), ([FROM_FILE], [FROM_DASHBOARD]))
        made = {s["vulnerability"]["name"]: s.get("status_notes") for s in json.loads(self.download("openvex").text)["statements"]}
        self.assertEqual((made[one["advisory"]], made[other["advisory"]]), (FROM_FILE, FROM_DASHBOARD))
        os.rename(self.repo["path"], self.repo["path"] + "-gone")
        self.addCleanup(os.rename, self.repo["path"] + "-gone", self.repo["path"])
        states, document = self.states()
        self.assertEqual(states[one["advisory"]], {"state": "in_triage"})
        self.assertIn("not included", document["metadata"]["properties"][-1]["value"])
        self.assertIn("not included", json.loads(self.download("openvex").text)["tooling"])

    def test_a_decision_is_only_about_its_ecosystem(self):
        advisory = {"id": "GHSA-x", "aliases": [], "severity": "major", "summary": "s", "fixed": [], "malicious": False}
        usual = {"name": "bad", "version": "1.0.0", "licence": None, "licenceClass": "unknown", "dev": False, "direct": True, "source": "registry", "vulnerabilities": [advisory]}
        npm, python = {**usual, "ecosystem": "npm", "purl": "pkg:npm/bad@1.0.0", "file": "package-lock.json"}, {**usual, "ecosystem": "PyPI", "purl": "pkg:pypi/bad@1.0.0", "file": "requirements.txt"}
        # One from another registry has no purl.
        private = {**npm, "name": "own", "purl": None, "source": "other"}
        states = {scans.advisories(c, {})[0]["key"]: {"state": "false_positive"} for c in (npm, private)}
        document = as_vex({}, states, [npm, python, private], "x", "2026-01-01T00:00:00Z", [], None, openvex=False)
        said = {v["affects"][0]["ref"]: v["analysis"]["state"] for v in document["vulnerabilities"]}
        self.assertEqual(said, {"pkg:npm/bad@1.0.0": "false_positive", "pkg:pypi/bad@1.0.0": "in_triage", "npm:own@1.0.0:other": "false_positive"})

    def test_a_secret_in_a_package_is_in_no_file(self):
        token = "ghp_" + "aB3dE6gH9k" * 3 + "mN2pQ4"
        lock = {"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0", "license": token}, "node_modules/b": {"version": "1.0.0", "license": "MIT"}}}
        with open(os.path.join(self.repo["path"], "package-lock.json"), "w") as f:
            json.dump(lock, f)
        git(self.repo["path"], "add", ".")
        run = self.d.run(self.repo, {**OFF, "scanOsvLookup": True})
        self.url = f"/api/repos/{self.repo['id']}/scans/{run['id']}/export?format="
        for name in ("json", "cyclonedx"):
            text = self.download(name).text
            self.assertNotIn(token, text, name)
            self.assertIn("pkg:npm/b@1.0.0", text)
        listed = json.loads(self.download("json").text)["components"]
        self.assertEqual([c["purl"] for c in listed if c["name"] in "ab"], ["pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"])

    def test_refusals(self):
        self.assertEqual(self.d.raw("GET", self.url + "json").status, 401)
        self.assertEqual(self.d.api("GET", self.url.removeprefix("/api") + "pdf")[0], 400)
        run = self.d.run(self.repo, OFF)
        url = f"/repos/{self.repo['id']}/scans/{run['id']}/export?format="
        self.assertEqual([self.d.api("GET", url + name)[0] for name in ("cyclonedx", "openvex", "json")], [409, 409, 200])


if __name__ == "__main__":
    unittest.main()
