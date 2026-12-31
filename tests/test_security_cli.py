import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

from openaunt import advisories
from openaunt.cli import _advisories, _scan
from openaunt.advisories import update as advisories_update
from openaunt.scanners.run import SECURITY_KINDS
from test_advisories import Web, record
from test_gitdiff import commit_all, git, temp_dir, temp_repo, write
from test_scanner_image import DEBIAN, OPENSSL, docker, dpkg, tarred


class SecurityCliTest(unittest.TestCase):
    def invoke(self, root, *args):
        return subprocess.run([sys.executable, "-m", "openaunt", "scan", root, *args],
                              capture_output=True, encoding="utf-8", timeout=60)

    def test_offline_scan_checks_working_tree_and_redacts(self):
        root = temp_repo(self, {"app.py": "pass\n", "requirements.txt": "demo==1.0\n"})
        token = "hf_" + "ab12" * 8 + "cd"
        write(root, {"app.py": f'TOKEN = "{token}"\n'})
        run = self.invoke(root, "--json")
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertNotIn(token, run.stdout + run.stderr)
        report = json.loads(run.stdout)
        self.assertFalse(report["lookupRequested"])
        self.assertEqual(report["kinds"], list(SECURITY_KINDS))
        self.assertEqual(report["findings"][0]["kind"], "secrets")
        self.assertEqual(report["components"][0]["name"], "demo")
        self.assertIn("Offline scan", run.stderr)

    def test_history_finds_removed_secret_once_and_preserves_commit(self):
        old = "gh" + "p_" + "a1" * 18
        current = "hf_" + "ab12" * 8 + "cd"
        root = temp_repo(self, {"config.txt": "one\n" + old + "\n", "keep.txt": current})
        first = git(root, "rev-parse", "HEAD").strip()
        commit_all(root, {"config.txt": "removed\n"})
        run = self.invoke(root, "--json", "--history", "2")
        self.assertEqual(run.returncode, 1, run.stderr)
        report = json.loads(run.stdout)
        self.assertEqual(report["history"]["scanned"], 2)
        self.assertEqual(len(report["findings"]), 2)
        historical = [f for f in report["findings"] if "commit" in f]
        self.assertEqual([(f["commit"], f["line"]) for f in historical], [(first, 2)])
        self.assertNotIn(old, run.stdout + run.stderr)
        self.assertNotIn(current, run.stdout + run.stderr)
        recent = self.invoke(root, "--json", "--history", "1")
        self.assertEqual(len(json.loads(recent.stdout)["findings"]), 1)

    def test_history_limit_is_a_partial_scan_error(self):
        root = temp_repo(self, {"a": "content"})
        with patch("openaunt.scanners.history.MAX_HISTORY_BYTES", 1), patch("openaunt.cli._out") as out, patch("openaunt.cli._err"):
            self.assertEqual(_scan([root, "--json", "--history", "1"]), 2)
            self.assertIn("history", json.loads(out.call_args.args[0])["errorsByKind"])

    def test_fixture_option_keeps_evidence_and_still_gates_other_test_secrets(self):
        header = "-----BEGIN " + "PRIVATE KEY-----"
        root = temp_repo(self, {"tests/test_keys.py": f'HEADER = "{header}"\n'})
        run = self.invoke(root, "--json", "--ignore-fixtures")
        self.assertEqual(run.returncode, 0, run.stderr)
        report = json.loads(run.stdout)
        self.assertEqual(report["findings"][0]["fixture"], "no-key-body")
        self.assertEqual(report["gate"]["ignoredFixtures"], 1)
        write(root, {"tests/test_keys.py": 'TOKEN = "hf_' + "abcdefghijklmnopqrstuvwxyz01234567" + '"\n'})
        run = self.invoke(root, "--json", "--ignore-fixtures")
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertEqual(json.loads(run.stdout)["gate"]["ignoredFixtures"], 0)

    def test_threshold_and_sarif(self):
        root = temp_repo(self, {".github/workflows/a.yml": "permissions: write-all\n"})
        self.assertEqual(self.invoke(root).returncode, 0)
        run = self.invoke(root, "--sarif", "--fail-on", "major")
        self.assertEqual(run.returncode, 1, run.stderr)
        finding = json.loads(run.stdout)["runs"][0]["results"][0]
        self.assertEqual(finding["level"], "warning")

    def test_inventories_and_invalid_flags(self):
        root = temp_repo(self, {"requirements.txt": "demo==1.0\n"})
        for flag, version in [("--sbom", "1.5"), ("--cbom", "1.6")]:
            run = self.invoke(root, flag)
            self.assertEqual(run.returncode, 0, run.stderr)
            doc = json.loads(run.stdout)
            self.assertEqual((doc["bomFormat"], doc["specVersion"]), ("CycloneDX", version))
            if flag == "--sbom":
                self.assertEqual(doc["components"][0]["name"], "demo")
        for args in [("--sbom", "--json"), ("--look",), ("--lookup-unverified",), ("--history", "0"), ("--history", "101"), ("--local", "--lookup"), ("--local", "--lookup-unverified")]:
            self.assertEqual(self.invoke(root, *args).returncode, 2)

    def test_a_baseline_lets_only_its_own_findings_pass(self):
        root, folder = temp_repo(self, {"a.py": "eval(input())\n"}), temp_dir(self)
        file = os.path.join(folder, "base.json")
        report = json.loads(self.invoke(root, "--json").stdout)

        def compare(baseline):
            with open(file, "w", encoding="utf-8") as f:
                json.dump(baseline, f)
            return self.invoke(root, "--baseline", file, "--fail-on", "minor")

        run = compare(report)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("  EXISTING\n", run.stdout)
        run = compare({**report, "findings": []})
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertIn("  NEW\n", run.stdout)
        # The kind did not exist when the baseline was made, and then it failed there.
        without = {**report, "findings": [], "kinds": [kind for kind in report["kinds"] if kind != "sast"]}
        for baseline in (without, {**without, "errorsByKind": {"sast": ["failed"]}}):
            run = compare(baseline)
            self.assertEqual(run.returncode, 1, run.stderr)
            self.assertIn("  NOT IN THE BASELINE\n", run.stdout)
            self.assertNotIn("  NEW\n", run.stdout)
            self.assertIn("Make the baseline again", run.stderr)
        run = compare({"runs": []})
        self.assertEqual((run.returncode, run.stdout), (2, ""))
        self.assertIn("the baseline is not the output of", run.stderr)

    def test_a_kind_that_fails_now_exits_with_2_despite_a_baseline(self):
        root = temp_repo(self, {"a.txt": "hello"})
        file = os.path.join(temp_dir(self), "base.json")
        write(os.path.dirname(file), {"base.json": self.invoke(root, "--json").stdout})
        with patch("openaunt.scanners.run.scan_sast", side_effect=OSError), patch("openaunt.cli._out"), patch("openaunt.cli._err"):
            self.assertEqual(_scan([root, "--baseline", file]), 2)

    def test_what_failed_or_could_not_be_judged_is_said(self):
        root = temp_repo(self, {"a.txt": "hello"})
        skipped = {"sca": [{"path": "advisories", "reason": f"package {n} could not be judged"} for n in range(7)]}
        with patch("openaunt.scanners.run.scan_everything") as scan, patch("openaunt.cli._out") as out, patch("openaunt.cli._err") as err:
            scan.return_value = {"findings": [], "errorsByKind": {"sast": ["failed"]}, "skippedByKind": skipped}
            self.assertEqual(_scan([root, "--sarif"]), 2)
        lines = [call.args[0] for call in err.call_args_list]
        self.assertEqual([line for line in lines if "judged" in line], [f"sca: package {n} could not be judged" for n in range(5)])
        self.assertIn("sca: and 2 more like these", lines)
        [invocation] = json.loads(out.call_args.args[0])["runs"][0]["invocations"]
        self.assertEqual((invocation["executionSuccessful"], invocation["toolExecutionNotifications"][0]["message"]["text"]), (False, "sast: failed"))

    def test_reports_go_next_to_the_output(self):
        root, folder = temp_repo(self, {"a.py": "eval(input())\n"}), os.path.join(temp_dir(self), "reports")
        page = os.path.join(folder, "report.html")
        run = self.invoke(root, "--json", "--gitlab", folder, "--html", page)
        self.assertEqual(json.loads(run.stdout)["findings"][0]["kind"], "sast", run.stderr)
        self.assertEqual(sorted(os.listdir(folder)), ["gl-code-quality-report.json", "gl-sast-report.json", "report.html"])
        with open(page, encoding="utf-8") as f:
            self.assertIn("Static analysis (1)", f.read())
        self.assertEqual(self.invoke(root, "--gitlab", folder).returncode, 2)

    def test_what_a_comment_suppresses_is_in_the_reports(self):
        root, folder = temp_repo(self, {f"{name}.py": "eval(input())  # openaunt:ignore\n" for name in "abc"}), os.path.join(temp_dir(self), "reports")
        page = os.path.join(folder, "report.html")
        run = self.invoke(root, "--json", "--gitlab", folder, "--html", page)
        self.assertEqual((run.returncode, json.loads(run.stdout)["findings"]), (0, []), run.stderr)
        # One line for all files.
        self.assertEqual([line for line in run.stderr.splitlines() if line.startswith("sast:") or "suppressed" in line], ["sast: 3 skip notices (see --json for details)"])
        with open(page, encoding="utf-8") as f:
            self.assertIn("Static analysis: a.py: 1 finding(s) suppressed by an ignore comment", f.read())
        with open(os.path.join(folder, "gl-sast-report.json"), encoding="utf-8") as f:
            report = json.load(f)
        self.assertEqual((report["vulnerabilities"], report["scan"]["status"]), ([], "success"))
        [sarif] = json.loads(self.invoke(root, "--sarif").stdout)["runs"]
        self.assertEqual((sarif["results"], "invocations" in sarif), ([], False))

    def test_vex(self):
        statements = {"statements": [{"id": "GO-1", "package": "golang.org/x/net", "status": "exploitable"}, {"id": "GO-2", "package": "x", "status": "resolved"}]}
        root = temp_repo(self, {"go.mod": "module example.com/a\n\nrequire golang.org/x/net v0.1.0\n", ".openaunt-vex.json": json.dumps(statements)})
        web = Web(ecosystem="Go", records=[record("GO-1", "golang.org/x/net", "Go")])
        self.assertEqual(self.invoke(root, "--vex").returncode, 2)
        with patch.dict(os.environ, {"OPENAUNT_HOME": temp_dir(self)}):
            advisories_update(["Go"], lambda line: None, web)
            run = self.invoke(root, "--local", "--vex")
            self.assertEqual([v["analysis"] for v in json.loads(run.stdout)["vulnerabilities"]], [{"state": "exploitable"}], run.stderr)
            self.assertIn("did not find GO-2 in x", run.stderr)
            run = self.invoke(root, "--local", "--openvex")
            self.assertEqual([s["status"] for s in json.loads(run.stdout)["statements"]], ["affected"], run.stderr)

    def test_lookup_is_explicit_and_failure_takes_priority(self):
        root = temp_repo(self, {"a.txt": "hello"})
        with patch("openaunt.scanners.run.scan_everything") as scan, patch("openaunt.cli._out") as out, patch("openaunt.cli._err"):
            scan.return_value = {"findings": [{"severity": "critical"}], "errorsByKind": {"sca": ["failed"]}, "skippedByKind": {}, "components": None}
            self.assertEqual(_scan([root, "--lookup", "--sbom"]), 2)
            self.assertTrue(scan.call_args.kwargs["lookup"])
            out.assert_not_called()
            self.assertEqual(_scan([root, "--json"]), 2)
            self.assertFalse(scan.call_args.kwargs["lookup"])
            self.assertTrue(json.loads(out.call_args.args[0])["errorsByKind"])

    def test_local_scan_needs_an_update_and_then_no_network(self):
        root = temp_repo(self, {"go.mod": "module example.com/a\n\nrequire golang.org/x/net v0.1.0\n"})
        web = Web(ecosystem="Go", records=[record("GO-1", "golang.org/x/net", "Go")])
        with patch.dict(os.environ, {"OPENAUNT_HOME": temp_dir(self)}):
            run = self.invoke(root, "--local")
            self.assertEqual(run.returncode, 2, run.stderr)
            self.assertIn("openaunt advisories update --ecosystem Go", run.stderr)
            with patch("openaunt.cli._err"), patch("openaunt.advisories.update", lambda names, say: advisories_update(names, say, web)), patch("os.getcwd", lambda: root):
                self.assertEqual(_advisories(["update"]), 0)
            self.assertTrue(any("/Go/all.zip" in url for url in web.asked))
            self.assertFalse(any("/npm/" in url for url in web.asked))
            run = self.invoke(root, "--local", "--json", "--fail-on", "major")
            self.assertEqual(run.returncode, 1, run.stderr)
            self.assertNotIn("is old", run.stderr)
            report = json.loads(run.stdout)
            self.assertEqual((report["lookupRequested"], report["lookupLocal"], [f["advisory"] for f in report["findings"]]), (False, True, ["GO-1"]))
            with patch("openaunt.cli._out") as out:
                self.assertEqual(_advisories(["status", "--json"]), 0)
            self.assertEqual({row["name"]: (row["records"], row["ageDays"]) for row in json.loads(out.call_args.args[0])["sources"]}, {"Go": (1, 0), "kev": (1, 0), "epss": (2, 0)})
            with patch.object(advisories, "OLD_DAYS", 0), patch("openaunt.cli._out"), patch("openaunt.cli._err") as err:
                _scan([root, "--local"])
            self.assertTrue(any("the local data is old: Go (0 days)" in call.args[0] for call in err.call_args_list))

    def test_image(self):
        layer = {"etc/os-release": DEBIAN, "var/lib/dpkg/status": dpkg(OPENSSL)}
        file = os.path.join(temp_dir(self), "image.tar")
        with open(file, "wb") as f:
            f.write(tarred(docker(layer)))
        found = record("DEBIAN-CVE-2023-5363", "openssl", "Debian:12", [{"introduced": "0"}, {"fixed": "3.0.11-1"}], "ECOSYSTEM", severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}])

        def invoke(*args):
            return subprocess.run([sys.executable, "-m", "openaunt", "image", file, *args], capture_output=True, encoding="utf-8", timeout=60)

        with patch.dict(os.environ, {"OPENAUNT_HOME": temp_dir(self)}):
            run = invoke()
            self.assertEqual((run.returncode, run.stdout), (0, "libssl3 3.0.9-1  Debian:12  var/lib/dpkg/status\napp:1 (linux/amd64), Debian GNU/Linux 12 (bookworm): 1 package(s). Vulnerabilities were not looked up.\n"), run.stderr)
            self.assertIn("Inventory only", run.stderr)
            run = invoke("--local")
            self.assertEqual(run.returncode, 2)
            self.assertIn("advisories update --ecosystem Debian", run.stderr)
            self.assertIn("0 checked, 1 not checked", run.stdout)
            advisories_update(["Debian"], lambda line: None, Web(ecosystem="Debian", records=[found]))
            self.assertEqual(invoke("--local").returncode, 0)
            run = invoke("--local", "--json", "--fail-on", "major")
            self.assertEqual(run.returncode, 1, run.stderr)
            report = json.loads(run.stdout)
            self.assertEqual([(f["advisory"], f["exploit"]["epss"]) for f in report["findings"]], [("CVE-2023-5363", None)])
            self.assertEqual(report["gate"], {"failOn": "major", "thresholdReached": True})
            self.assertEqual(json.loads(invoke("--local", "--sarif").stdout)["runs"][0]["results"][0]["ruleId"], "openaunt/CVE-2023-5363")
            bom = json.loads(invoke("--local", "--sbom").stdout)
            self.assertEqual((bom["metadata"]["component"]["type"], bom["components"][0]["purl"], bom["vulnerabilities"][0]["id"]), ("container", "pkg:deb/debian/libssl3@3.0.9-1?arch=amd64&distro=debian-12", "CVE-2023-5363"))
            self.assertFalse(any("assemblies" in composition for composition in bom["compositions"]))
            # A layer that is not the one of the config. The documents say too that something is missing.
            with open(file, "wb") as f:
                f.write(tarred({**docker(layer), "app1-0/layer.tar": tarred({**layer, "x": "1"})}))
            run = invoke("--local", "--sbom")
            self.assertEqual((run.returncode, json.loads(run.stdout)["compositions"][-1]), (2, {"aggregate": "incomplete", "assemblies": ["openaunt:repository"]}))
            run = invoke("--local", "--sarif")
            self.assertEqual((run.returncode, json.loads(run.stdout)["runs"][0]["invocations"][0]["executionSuccessful"]), (2, False))
        for args in (["--local", "--lookup"], ["--lookup-unverified"], ["--platform", "linux/arm64"]):
            self.assertEqual((invoke(*args).returncode, invoke(*args).stdout), (2, ""), args)
