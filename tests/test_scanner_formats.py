import json
import unittest

from openaunt.scanners.run import scan_everything
from openaunt.scanners.sbom import build_sbom, to_cyclonedx
from test_gitdiff import temp_repo
from test_scanner_dependencies import Osv


FILES = {
    "Cargo.lock": '''version = 4
[[package]]
name = "project"
version = "1.0.0"
[[package]]
name = "serde"
version = "1.0.100"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "internal"
version = "1.0.0"
source = "git+ssh://private.invalid/repo"
''',
    "go.mod": """module local.invalid/example
require (
    example.org/lib v1.0.0
    example.org/other v2.0.0 // indirect
    example.org/skip v1.2.3
)
replace example.org/skip => ../private
""",
    "gradle.lockfile": "# generated\norg.demo:core:1.0.0=runtimeClasspath\nempty=test\n",
    "composer.lock": json.dumps({"packages-dev": [
        {"name": "demo/tool", "version": "v1.2.3", "license": ["MIT"], "dist": {"type": "zip", "url": "https://api.github.com/repos/demo/tool/zipball/ref"}},
        {"name": "internal/tool", "version": "1.0", "dist": {"type": "path", "url": "../internal"}},
    ]}),
    "web/yarn.lock": """__metadata:
  version: 8
"lodash@npm:^4":
  version: 4.17.20
  resolution: "lodash@npm:4.17.20"
"app@workspace:.":
  resolution: "app@workspace:."
""",
    "app/pnpm-lock.yaml": """lockfileVersion: '9.0'
packages:
  '@scope/demo@1.1.0':
    resolution: {integrity: sha512-test}
  internal@1.2.0:
    resolution: {tarball: 'https://private.invalid/internal.tgz', integrity: sha512-test}
  minimatch@11.0.22:
    resolution: {tarball: 'https://registry.npmjs.org/minimatch/-/minimatch.tgz'}
snapshots:
  minimatch@11.0.22: {}
""",
}


class FormatTest(unittest.TestCase):
    def test_advisory_mapping_across_ecosystems(self):
        targets = [("crates.io", "serde", "1.0.100"), ("Go", "example.org/lib", "1.0.0"),
                   ("Maven", "org.demo:core", "1.0.0"), ("Packagist", "demo/tool", "1.2.3"),
                   ("npm", "@scope/demo", "1.1.0"), ("npm", "lodash", "4.17.20")]
        batch, records = {}, {}
        for index, key in enumerate(targets):
            advisory = f"TEST-{index}"
            batch[key] = {"vulns": [{"id": advisory}]}
            records[advisory] = {"id": advisory, "database_specific": {"severity": "HIGH"},
                                 "affected": [{"package": {"ecosystem": key[0], "name": key[1]},
                                               "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "9.0.0"}]}]}]}
        report = scan_everything(temp_repo(self, FILES), security_only=True, transport=Osv(batch, records), lookup_unverified=True)
        findings = [f for f in report["findings"] if f["kind"] == "sca"]
        self.assertEqual({(f["ecosystem"], f["package"], f["version"]) for f in findings}, set(targets))
        for f in findings:
            self.assertEqual(f["fixedVersions"], ["9.0.0"])
            self.assertEqual(f["severity"], "minor" if f["package"] == "demo/tool" else "major")
        bom = to_cyclonedx(report["components"], "demo")
        self.assertEqual({v["id"] for v in bom["vulnerabilities"]}, set(records))
        refs = {c["bom-ref"] for c in bom["components"]}
        self.assertTrue(all(v["affects"][0]["ref"] in refs for v in bom["vulnerabilities"]))

    def test_inventory_and_sources(self):
        result = build_sbom(temp_repo(self, FILES))
        components = {c["name"]: c for c in result["components"]}
        self.assertEqual(len(result["components"]), 11, result["skipped"])
        self.assertEqual(components["serde"]["purl"], "pkg:cargo/serde@1.0.100")
        self.assertEqual(components["example.org/lib"]["relation"], "direct")
        self.assertEqual(components["example.org/other"]["relation"], "transitive")
        self.assertNotIn("example.org/skip", components)
        self.assertEqual(components["org.demo:core"]["purl"], "pkg:maven/org.demo/core@1.0.0")
        self.assertTrue(components["demo/tool"]["dev"])
        self.assertEqual(components["demo/tool"]["licence"], "MIT")
        self.assertEqual(components["demo/tool"]["purl"], "pkg:composer/demo/tool@1.2.3")
        self.assertEqual(components["@scope/demo"]["line"], 3)
        self.assertEqual(components["lodash"]["line"], 3)
        self.assertNotIn("private.invalid", json.dumps(to_cyclonedx(result["components"], "test")))

    def test_osv_queries_are_opt_in_for_unknown_origins(self):
        root = temp_repo(self, FILES)
        for include in (False, True):
            osv = Osv()
            report = scan_everything(root, security_only=True, transport=osv, lookup_unverified=include)
            self.assertFalse(report["errorsByKind"])
            names = {q["package"]["name"] for batch in osv.queries for q in batch}
            expected = {"serde", "minimatch"}
            if include:
                expected.update({"lodash", "@scope/demo", "demo/tool", "org.demo:core", "example.org/lib", "example.org/other"})
            self.assertEqual(names, expected)
            self.assertEqual({f["package"] for f in report["findings"] if f["kind"] == "sca"}, {"minimatch", "lodash"} if include else {"minimatch"})

    def test_invalid_yaml_is_isolated_and_legacy_pnpm_is_read(self):
        files = {"bad/yarn.lock": "__metadata: &anchor {}\nother: *anchor\n",
                 "bad/pnpm-lock.yaml": "lockfileVersion: 9\npackages: {}\npackages: {}\n",
                 "pnpm-lock.yaml": "lockfileVersion: '6.0'\npackages:\n  /demo@1.2.3(peer@1):\n    resolution: {integrity: sha512-test}\n    dev: true\n"}
        report = build_sbom(temp_repo(self, files))
        self.assertEqual([(c["name"], c["version"], c["dev"]) for c in report["components"]], [("demo", "1.2.3", True)])
        self.assertEqual({s["path"] for s in report["skipped"] if "malformed" in s["reason"]}, {"bad/yarn.lock", "bad/pnpm-lock.yaml"})
