import json
import unittest

from test_gitdiff import temp_repo, write

from openaunt.scanners.sbom import to_cyclonedx
from openaunt.vex import FILE, checked, read_statements, to_openvex, with_analysis

TIME = "2026-01-01T00:00:00Z"


def statement(**more):
    return {"id": "CVE-1", "package": "Lod.Ash", "status": "not_affected", "justification": "code_not_reachable", "note": "never called", **more}


def document(version="1.0", ids=("GHSA-a", "GHSA-b")):
    vulnerabilities = [{"id": id, "aliases": ["CVE-1"] if id == "GHSA-a" else [], "severity": "major", "summary": "s", "fixed": ["2.0"], "malicious": False} for id in ids]
    component = {"name": "lod-ash", "version": version, "ecosystem": "npm", "purl": f"pkg:npm/lod-ash@{version}", "licence": None, "dev": False, "direct": True, "source": "registry", "vulnerabilities": vulnerabilities}
    return to_cyclonedx([component], "my app")


class VexTest(unittest.TestCase):
    def analyses(self, statements, **options):
        result, unused = with_analysis(document(**options), statements)
        return {v["id"]: v["analysis"] for v in result["vulnerabilities"]}, unused

    def test_without_a_decision_it_is_in_triage(self):
        self.assertEqual(self.analyses([]), ({"GHSA-a": {"state": "in_triage"}, "GHSA-b": {"state": "in_triage"}}, []))

    def test_a_decision_by_alias_is_only_about_its_vulnerability(self):
        found, unused = self.analyses([statement()])
        self.assertEqual(found, {"GHSA-a": {"state": "not_affected", "justification": "code_not_reachable", "detail": "never called"}, "GHSA-b": {"state": "in_triage"}})
        self.assertEqual(unused, [])

    def test_unknown_ids_packages_and_versions_are_given_back(self):
        others = [statement(id="CVE-2"), statement(package="other"), statement(version="0.9")]
        found, unused = self.analyses(others)
        self.assertEqual((found["GHSA-a"]["state"], unused), ("in_triage", others))

    def test_the_one_for_the_version_counts_and_then_the_first(self):
        every, this = statement(), {"id": "ghsa-A", "package": "lod-ash", "version": "1.0", "status": "exploitable"}
        self.assertEqual(self.analyses([every, this])[0]["GHSA-a"]["state"], "exploitable")
        self.assertEqual(self.analyses([every, this], version="1.1")[0]["GHSA-a"]["state"], "not_affected")
        self.assertEqual(self.analyses([{"id": "CVE-1", "package": "lod-ash", "status": "in_triage"}, every])[0]["GHSA-a"]["state"], "in_triage")

    def test_a_package_url_is_only_about_its_ecosystem(self):
        for package, state in (("pkg:npm/lod-ash", "not_affected"), ("PKG:npm/lod-ash@1.0", "not_affected"), ("pkg:npm/lod-ash@1.0?a=b", "not_affected"), ("pkg:pypi/lod-ash", "in_triage"), ("pkg:npm/lod_ash", "in_triage"), ("pkg:npm/lod-ash@2.0", "in_triage")):
            found, unused = self.analyses([statement(package=package)])
            self.assertEqual((found["GHSA-a"]["state"], len(unused)), (state, state == "in_triage"), package)
        scoped = to_cyclonedx([{"name": "@a/b", "version": "1", "ecosystem": "npm", "purl": "pkg:npm/%40a/b@1", "licence": None, "dev": False, "direct": True, "source": "registry", "vulnerabilities": [{"id": "CVE-1", "aliases": [], "severity": "major", "summary": "s", "fixed": [], "malicious": False}]}], "x")
        for package in ("pkg:npm/@a/b", "pkg:npm/%40a/b", "pkg:npm/%40a/b@1", "@a/b"):
            self.assertEqual(with_analysis(scoped, [statement(package=package)])[1], [], package)

    def test_a_secret_in_a_note_is_redacted(self):
        token = "hf_" + "ab12" * 8 + "cd"
        self.assertNotIn(token, str(self.analyses([statement(note=f"see {token}")])))

    def test_openvex(self):
        decisions = [statement(), {"id": "GHSA-b", "package": "lod-ash", "status": "exploitable"}]
        first, second = to_openvex(with_analysis(document(), decisions)[0], "me", TIME)["statements"]
        self.assertEqual((first["status"], first["justification"], first["impact_statement"]), ("not_affected", "vulnerable_code_not_in_execute_path", "code_not_reachable: never called"))
        # The project is not affected. The package is.
        self.assertEqual(first["products"], [{"@id": "pkg:generic/my%20app", "subcomponents": [{"@id": "pkg:npm/lod-ash@1.0", "identifiers": {"purl": "pkg:npm/lod-ash@1.0"}}]}])
        self.assertEqual((second["status"], second["action_statement"]), ("affected", "Fixed in 2.0."))
        # OpenVEX has no word for it, so it is only in the text.
        [other, _] = to_openvex(with_analysis(document(), [statement(justification="requires_environment")])[0], "me", TIME)["statements"]
        self.assertEqual((other.get("justification"), other["impact_statement"]), (None, "requires_environment: never called"))
        with self.assertRaisesRegex(ValueError, "no known vulnerability"):
            to_openvex(with_analysis(document(ids=()), [])[0], "me", TIME)


class FileTest(unittest.TestCase):
    def read(self, content):
        return read_statements(temp_repo(self, {FILE: content, "a": ""}))

    def test_the_file(self):
        self.assertEqual(self.read(json.dumps({"statements": [statement()]})), [statement()])
        self.assertEqual(read_statements(temp_repo(self, {"a": ""})), [])

    def test_wrong_statements(self):
        without = {key: value for key, value in statement().items() if key != "justification"}
        cases = {
            "not_affected needs": without, "no other status": statement(status="exploitable"), "status must be": statement(status="fixed"), "justification must be": statement(justification="x"),
            "needs a note": {key: value for key, value in statement().items() if key != "note"}, "it has no package": {"id": "a", "status": "in_triage"}, "justifcation is not one of": statement(justifcation="x"),
            "version twice": statement(package="pkg:npm/a@1", version="1"),
            "every value is text": statement(version=1), "must be an object": [], "longer than": statement(note="x" * 2001), "false_positive needs": {"id": "a", "package": "a", "status": "false_positive"},
        }  # fmt: skip
        for message, wrong in cases.items():
            with self.subTest(message), self.assertRaisesRegex(ValueError, f"^statement 2: .*{message}"):
                checked([statement(id="x"), wrong])
        with self.assertRaisesRegex(ValueError, "another one"):
            checked([statement(), statement(id="cve-1", package="lod_ash", note="b")])

    def test_a_file_that_cannot_be_used_is_an_error(self):
        for content in ("{", "[" * 100_000, "[]", '{"statements": 1}', '{"statements": [], "x": 1}', "\0"):
            with self.subTest(content[:20]), self.assertRaisesRegex(ValueError, "^" + FILE.replace(".", r"\.")):
                self.read(content)
        root = temp_repo(self, {"a": ""})
        write(root, {FILE: '{"statements": []}'})
        with self.assertRaisesRegex(ValueError, "does not track"):
            read_statements(root)


if __name__ == "__main__":
    unittest.main()
