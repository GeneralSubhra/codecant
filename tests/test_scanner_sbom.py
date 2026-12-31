import ast
import json
import os
import random
import time
import unittest
from unittest import mock

from test_gitdiff import git, junction, temp_repo, write
from test_scanner_dependencies import Index, Osv, project

from openaunt import __version__
from openaunt.scanners import dependencies, docstrings, sbom
from openaunt.scanners.dependencies import NO_LOCK, NOT_JUDGED, PackageIndex, scan_dependencies
from openaunt.scanners.sbom import build_sbom, summarise_sbom, to_cyclonedx

FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFLINE = {"path": "OSV.dev", "reason": "offline, so known vulnerabilities were not looked up"}
SERIAL = "urn:uuid:00000000-0000-4000-8000-000000000000"


def npm_lock(packages, root=None):
    return json.dumps({"lockfileVersion": 3, "packages": {"": root or {}, **packages}}, indent=2)


class SbomTest(unittest.TestCase):
    def build(self, files, **options):
        return build_sbom(temp_repo(self, files), **options)

    def fields(self, files, *names):
        """Name, version and the given fields of each component."""
        return sorted((c["name"], c["version"], *(c[name] for name in names)) for c in self.build(files)["components"])


class LockFileTest(SbomTest):
    def test_a_component(self):
        lock = npm_lock({"node_modules/@s/a": {"version": "1.0.0-rc.1+b", "license": "MIT", "dev": True, "resolved": "https://registry.npmjs.org/a.tgz"}}, {"devDependencies": {"@s/a": "1"}})
        result = self.build({"web/package-lock.json": lock})
        component = {
            "name": "@s/a", "version": "1.0.0-rc.1+b", "ecosystem": "npm", "purl": "pkg:npm/%40s/a@1.0.0-rc.1%2Bb", "licence": "MIT", "licenceClass": "permissive", "dev": True, "relation": "direct", "direct": True,
            "source": "registry", "file": "web/package-lock.json", "line": 9, "vulnerabilities": [],
        }  # fmt: skip
        self.assertEqual(result, {"components": [component], "skipped": [OFFLINE], "errors": []})

    def test_package_lock_direct_dependencies(self):
        packages = {
            "node_modules/a": {"version": "1.0.0"},
            "node_modules/b": {"version": "1.0.0"},
            "node_modules/a/node_modules/b": {"version": "2.0.0"},
            "node_modules/alias": {"name": "real", "version": "3.0.0"},
            "node_modules/c": {"version": "1.0.0", "peer": True},
            "node_modules/d": {"version": "1.0.0", "optional": True},
            "node_modules/w": {"resolved": "packages/w", "link": True},
            "packages/w": {"version": "1.0.0", "dependencies": {"e": "2", "f": "1"}},
            "packages/w/node_modules/e": {"version": "2.0.0"},
            "node_modules/e": {"version": "1.0.0"},
            "node_modules/f": {"version": "1.0.0"},
        }
        root = {"dependencies": {"b": "1", "alias": "npm:real@3"}, "peerDependencies": {"c": "1"}, "optionalDependencies": {"d": "1", "missing": "1"}}
        expected = [("a", "1.0.0", None), ("b", "1.0.0", True), ("b", "2.0.0", None), ("c", "1.0.0", True), ("d", "1.0.0", True), ("e", "1.0.0", None), ("e", "2.0.0", True), ("f", "1.0.0", True), ("real", "3.0.0", True)]
        self.assertEqual(self.fields({"package-lock.json": npm_lock(packages, root)}, "direct"), expected)

    def test_package_lock_version_1_uses_the_manifest(self):
        tree = {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0", "dev": True}}}, "b": {"version": "3.0.0"}, "c": {"version": "1.0.0"}}
        lock = json.dumps({"lockfileVersion": 1, "dependencies": tree})
        self.assertEqual(self.fields({"x/package-lock.json": lock}, "direct"), [("a", "1.0.0", None), ("b", "2.0.0", None), ("b", "3.0.0", None), ("c", "1.0.0", None)])
        files = {"x/package-lock.json": lock, "x/package.json": '{"dependencies": {"a": "1"}, "devDependencies": {"b": "3"}}', "package.json": '{"dependencies": {"c": "1"}}'}
        self.assertEqual(self.fields(files, "direct", "dev"), [("a", "1.0.0", True, False), ("b", "2.0.0", None, True), ("b", "3.0.0", True, False), ("c", "1.0.0", None, False)])
        self.assertEqual({c[2] for c in self.fields({**files, "x/package.json": "{"}, "direct")}, {None})

    def test_requirements(self):
        files = {"requirements.txt": "A_b.C==1.0\n# x==1\nd>=1\n", "private/requirements.txt": "-i https://pypi.example.com/simple\ne==1.0+local\n"}
        self.assertEqual(self.fields(files, "purl", "direct", "source"), [("a-b-c", "1.0", "pkg:pypi/a-b-c@1.0", True, "registry"), ("e", "1.0+local", "pkg:pypi/e@1.0%2Blocal?repository_url=https://pypi.example.com/simple", None, "other")])

    def test_poetry_lock(self):
        def package(name, rest=""):
            return f'[[package]]\nname = "{name}"\nversion = "1!2.0"\n{rest}\n'

        lock = package("A.b", 'groups = ["main"]') + package("c", 'groups = ["dev"]') + package("d", 'category = "dev"')
        lock += "".join(package(kind, f'[package.source]\ntype = "{kind}"\nurl = "x"') for kind in ("git", "directory", "file", "url", "legacy"))
        sources = [("a-b", "registry", False), ("c", "registry", True), ("d", "registry", True), ("directory", "file", False), ("file", "file", False), ("git", "git", False), ("legacy", "other", False), ("url", "other", False)]
        self.assertEqual(self.fields({"poetry.lock": lock}, "source", "dev", "direct"), [(name, "1!2.0", source, dev, None) for name, source, dev in sources])
        poetry = "[tool.poetry.dependencies]\npython = '^3.11'\na_B = '1'\n[tool.poetry.group.dev.dependencies]\nc = '1'\n"
        self.assertEqual({c[0] for c in self.fields({"poetry.lock": lock, "pyproject.toml": poetry}, "direct") if c[2]}, {"a-b", "c"})
        project = "[project]\ndependencies = ['git[x]>=1 ; python_version > \"3\"', 7]\noptional-dependencies = {a = ['D']}\n[dependency-groups]\ndev = ['url @ https://x', {include-group = 'b'}]\n"
        self.assertEqual({c[0] for c in self.fields({"poetry.lock": lock, "pyproject.toml": project}, "direct") if c[2]}, {"git", "d", "url"})

    def test_uv_lock(self):
        lock = """version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "a" }, { name = "b", version = "2.0" }]
[package.optional-dependencies]
x = [{ name = "git" }]
[package.dev-dependencies]
dev = [{ name = "path" }]
"""
        entries = [("a", "1.0", 'registry = "https://pypi.org/simple"'), ("b", "1.0", 'registry = "https://pypi.org/simple"'), ("b", "2.0", 'registry = "https://x.y/simple"'), ("git", "1.0", 'git = "https://x"'), ("path", "1.0", 'path = "../p"'), ("url", "1.0", 'url = "https://x"')]
        lock += "".join(f'[[package]]\nname = "{name}"\nversion = "{version}"\nsource = {{ {source} }}\n' for name, version, source in entries)
        expected = [("a", "1.0", "registry", True), ("b", "1.0", "registry", None), ("b", "2.0", "other", True), ("git", "1.0", "git", True), ("path", "1.0", "file", True), ("url", "1.0", "other", None)]
        self.assertEqual(self.fields({"uv.lock": lock}, "source", "direct"), expected)
        self.assertEqual(self.fields({"uv.lock": '[[package]]\nname = "a"\nversion = "1.0"\n'}, "direct"), [("a", "1.0", None)])

    def test_pipfile_lock(self):
        lock = json.dumps({"default": {"a": {"version": "==1.0"}, "b": {"version": "==1.0"}}, "develop": {"b": {"version": "==1.0"}, "c": {"version": "==2.0"}}})
        self.assertEqual(self.fields({"Pipfile.lock": lock}, "dev", "direct"), [("a", "1.0", False, None), ("b", "1.0", False, None), ("c", "2.0", True, None)])
        self.assertEqual(self.fields({"Pipfile.lock": lock, "Pipfile": "[packages]\na = '*'\n[dev-packages]\nC = '*'\n"}, "direct"), [("a", "1.0", True), ("b", "1.0", False), ("c", "2.0", True)])

    def test_npm_sources(self):
        urls = {"a": "https://registry.npmjs.org/a/-/a.tgz", "b": "git+ssh://git@github.com/x/y.git#1", "c": "file:../c.tgz", "d": "https://npm.example.com/d/-/d.tgz", "e": None, "f": 7}
        lock = npm_lock({f"node_modules/{name}": {"version": "1.0.0", **({"resolved": url} if url else {})} for name, url in urls.items()})
        self.assertEqual([c[2] for c in self.fields({"package-lock.json": lock}, "source")], ["registry", "git", "file", "other", "registry", "other"])

    def test_licences(self):
        licences = {"a": "MIT", "b": "(MIT OR GPL-3.0)", "c": "GPL-3.0-only", "d": "MIT AND LGPL-2.1", "e": "SEE LICENSE IN x", "f": None, "g": "Foo-1.0", "h": {"type": "ISC"}, "i": "GPL\u202e3 \x1b" + "x" * 300, "j": " "}
        lock = npm_lock({f"node_modules/{name}": {"version": "1.0.0", "license": licence} for name, licence in licences.items()})
        found = {name: (licence, kind) for name, _, licence, kind in self.fields({"package-lock.json": lock}, "licence", "licenceClass")}
        long = found.pop("i")
        self.assertEqual((long[0][:20], len(long[0]), long[1]), ("GPL<U+202E>3 <U+001B", 200, "unknown"))
        classes = {"a": "permissive", "b": "permissive", "c": "copyleft", "d": "copyleft", "h": "permissive"}
        text = {**licences, "h": "ISC", "j": None}
        self.assertEqual(found, {name: (text[name], classes.get(name, "unknown")) for name in licences if name != "i"})

    def test_one_component_per_version_and_file(self):
        lock = npm_lock({"node_modules/a": {"version": "1.0.0", "dev": True}, "node_modules/b/node_modules/a": {"version": "1.0.0"}})
        self.assertEqual(self.fields({"package-lock.json": lock, "x/package-lock.json": lock}, "file", "dev"), [("a", "1.0.0", "package-lock.json", False), ("a", "1.0.0", "x/package-lock.json", False)])


class RelationTest(SbomTest):
    def test_components_say_how_the_project_depends_on_them(self):
        lock = npm_lock({"node_modules/a": {"version": "1.0.0", "dependencies": {"b": "1"}}, "node_modules/b": {"version": "1.0.0"}, "node_modules/left-over": {"version": "1.0.0"}}, {"dependencies": {"a": "1"}})
        components = {c["name"]: c for c in self.build({"package-lock.json": lock})["components"]}
        names = ("relation", "introducedBy", "introducedByMore", "path", "pathMore", "direct")
        a, b = ({"name": name, "version": "1.0.0"} for name in "ab")
        self.assertEqual({name: components["b"][name] for name in names}, {"relation": "transitive", "introducedBy": [a], "introducedByMore": 0, "path": [a, b], "pathMore": 0, "direct": False})
        self.assertEqual([{name: components[package][name] for name in names if name in components[package]} for package in ("a", "left-over")], [{"relation": "direct", "direct": True}, {"relation": "unknown", "direct": None}])

    def test_a_flat_requirements_file_does_not_tell_what_is_direct(self):
        self.assertEqual(self.fields({"requirements.txt": "a==1\nb==1\n"}, "relation", "direct"), [("a", "1", "unknown", None), ("b", "1", "unknown", None)])
        compiled = "# This file is autogenerated by pip-compile\na==1  # via -r requirements.in\nb==1  # via a\n"
        self.assertEqual(self.fields({"requirements.txt": compiled, "requirements.in": "a\n"}, "relation", "direct"), [("a", "1", "direct", True), ("b", "1", "transitive", False)])

    def test_the_manifest_of_a_lock_file_counts(self):
        lock = '[[package]]\nname = "a"\nversion = "1"\n[package.dependencies]\nb = "*"\n[[package]]\nname = "b"\nversion = "1"\n'
        self.assertEqual(self.fields({"x/poetry.lock": lock, "x/pyproject.toml": "[project]\ndependencies = ['a']\n"}, "relation", "direct"), [("a", "1", "direct", True), ("b", "1", "transitive", False)])

    def test_a_truncated_graph_is_a_note(self):
        lock = npm_lock({"node_modules/a": {"version": "1.0.0", "dependencies": {"b": "1"}}, "node_modules/b": {"version": "1.0.0", "dependencies": {"a": "1"}}}, {"dependencies": {"a": "1"}})
        with mock.patch.object(dependencies, "MAX_GRAPH_EDGES", 1):
            result = self.build({"package-lock.json": lock})
        self.assertEqual([(c["relation"], c["direct"], "path" in c) for c in result["components"]], [("direct", True, False), ("unknown", None, False)])
        self.assertIn("graph was truncated", result["skipped"][0]["reason"])


class VulnerabilityTest(SbomTest):
    def test_yarn_classic_registry_boundaries(self):
        lock = """# yarn lockfile v1

lodash@^4.17.0, lodash@~4.17.20:
  version "4.17.20"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz#hash"
  dependencies:
    child "^1"

"@org/private@^2":
  version "2.0.0"
  resolved "https://user:hidden@registry.npmjs.org.invalid/private.tgz"

local@file:../local:
  version "1.0.0"

"alias@npm:@scope/real@^1":
  version "1.2.0"
  resolved "https://registry.npmjs.org/@scope/real/-/real-1.2.0.tgz"
"""
        root = temp_repo(self, {"web/yarn.lock": lock, "web/package.json": '{"dependencies":{"lodash":"^4.17.0"}}'})
        osv = Osv()
        result = build_sbom(root, offline=False, transport=osv)
        packages = {c["name"]: c for c in result["components"]}
        self.assertEqual(set(packages), {"lodash", "@org/private", "local", "@scope/real"})
        self.assertEqual(packages["lodash"]["relation"], "direct")
        self.assertEqual(packages["lodash"]["line"], 3)
        self.assertEqual(packages["lodash"]["vulnerabilities"][0]["fixed"], ["4.17.21"])
        self.assertEqual(packages["@scope/real"]["purl"], "pkg:npm/%40scope/real@1.2.0")
        scan = dependencies.scan_dependencies(root, offline=False, fetch=osv)
        self.assertTrue(any(f["file"] == "web/yarn.lock" and "lodash" in f["title"] for f in scan["findings"]))
        for name in ("@org/private", "local"):
            self.assertIsNone(packages[name]["purl"])
            self.assertNotIn(name, json.dumps(osv.queries))
        self.assertNotIn("hidden", json.dumps([scan, result]))

    def test_yarn_metadata_without_entries_is_reported(self):
        result = self.build({"yarn.lock": "__metadata:\n  version: 8\n"})
        self.assertEqual(result["components"], [])
        self.assertIn("unsupported", result["skipped"][0]["reason"])

    def test_shrinkwrap_advisories_and_private_sources(self):
        file = "web/npm-shrinkwrap.json"
        lock = npm_lock({"node_modules/lodash": {"version": "4.17.20", "license": "MIT"},
                         "node_modules/internal": {"version": "1.0.0", "resolved": "git+ssh://x"}},
                        {"dependencies": {"lodash": "4.17.20"}})
        osv = Osv()
        root = temp_repo(self, {file: lock})
        result = build_sbom(root, offline=False, transport=osv)
        packages = {c["name"]: c for c in result["components"]}
        public = packages["lodash"]
        self.assertEqual((public["relation"], public["licence"], public["file"]), ("direct", "MIT", file))
        self.assertEqual(public["vulnerabilities"][0]["fixed"], ["4.17.21"])
        self.assertEqual(packages["internal"]["source"], "git")
        scan = dependencies.scan_dependencies(root, offline=False, fetch=osv)
        self.assertTrue(any(f["file"] == file and "GHSA-35jh-r3h4-6jhm" in f["title"] for f in scan["findings"]))
        self.assertNotIn("internal", json.dumps(osv.queries))

    def test_shrinkwrap_v1_uses_adjacent_manifest(self):
        lock = json.dumps({"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0"}}})
        files = {"web/npm-shrinkwrap.json": lock, "web/package.json": '{"dependencies":{"a":"1"}}'}
        self.assertEqual(self.fields(files, "relation"), [("a", "1.0.0", "direct")])

    def test_vulnerabilities_are_attached(self):
        osv = Osv()
        lock = npm_lock({"node_modules/lodash": {"version": "4.17.20"}, "node_modules/minimatch": {"version": "11.0.22", "resolved": "git+ssh://x"}, "node_modules/a": {"version": "1.0.0"}})
        result = self.build({"package-lock.json": lock, "requirements.txt": "ecdsa==0.19.2\n"}, offline=False, transport=osv)
        found = {c["name"]: c["vulnerabilities"] for c in result["components"]}
        self.assertEqual(found["lodash"], [{"id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"], "severity": "major", "summary": "Command Injection in lodash", "fixed": ["4.17.21"], "malicious": False}])
        self.assertEqual([(v["id"], v["aliases"], v["fixed"]) for v in found["ecdsa"]], [("GHSA-wj6h-64fc-37mp", ["CVE-2024-23342", "PYSEC-2026-1325"], [])])
        # That one comes from git, so its name is not sent.
        self.assertEqual((found["minimatch"], found["a"], result["errors"]), ([], [], []))
        self.assertIn("1 entries are not from the public registry", result["skipped"][0]["reason"])
        self.assertNotIn("minimatch", json.dumps(osv.queries))

    def test_malicious_packages_and_hostile_advisories(self):
        record = {"id": "MAL-1", "summary": "a\u202eb\x1b" + "c" * 5000, "affected": [{"package": {"name": "a", "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [{"fixed": f"\n{i}"} for i in range(99)]}]}], "aliases": [f"CVE-{i}" for i in range(99)]}
        osv = Osv({("npm", "a", "1.0.0"): {"vulns": [{"id": "MAL-1"}]}}, {"MAL-1": record})
        [component] = self.build({"package-lock.json": npm_lock({"node_modules/a": {"version": "1.0.0", "dev": True}})}, offline=False, transport=osv)["components"]
        [found] = component["vulnerabilities"]
        self.assertEqual((found["severity"], found["malicious"], len(found["aliases"]), len(found["fixed"]), len(found["summary"])), ("critical", True, 50, 50, 1000))
        self.assertEqual((found["summary"][:20], found["fixed"][1]), ("a<U+202E>b<U+001B>cc", "<U+000A>1"))
        self.assertEqual(summarise_sbom([component])["malicious"], 1)

    def test_a_failed_lookup_is_an_error(self):
        def fail(url, body=None):
            raise OSError("no network")

        result = self.build({"requirements.txt": "a==1\n"}, offline=False, transport=fail)
        self.assertEqual((len(result["components"]), len(result["errors"])), (1, 1))
        self.assertIn("no network", result["errors"][0])

    def test_offline_does_not_use_the_transport(self):
        result = self.build({"requirements.txt": "a==1\n"}, transport=lambda *_: self.fail("used"))
        self.assertEqual(result["skipped"], [{"path": "requirements.txt", "reason": NOT_JUDGED}, OFFLINE])


class SourceTest(SbomTest):
    """Packages that are not from the public registry, which can have the name of one that is."""

    def purls(self, files):
        return {name: purl and purl.partition("@1.0")[2] for name, _, purl in self.fields(files, "purl")}

    def test_npm(self):
        commit = "0123456789abcdef0123456789abcdef01234567"
        urls = {
            "a": ("https://user:PASS@npm.example.com:8443/x/a/-/a-1.0.0.tgz?token=PASS#PASS", "?repository_url=https://npm.example.com:8443/x"),
            "@s/b": ("https://npm.example.com/@s/b/-/b-1.0.0.tgz", "?repository_url=https://npm.example.com"),
            "c": ("https://example.com/c.tgz", "?download_url=https://example.com/c.tgz"),
            "d": (f"git+ssh://git@github.com/x/d.git#{commit}", f"?vcs_url=git%2Bssh://github.com/x/d.git%40{commit}"),
            "e": ("git+https://TOKEN@github.com/x/e.git#semver:PASS", "?vcs_url=git%2Bhttps://github.com/x/e.git"),
            "f": ("file:../f.tgz", None),
            "g": ("https://npm.example.com/basic/aB3dE5fG7hJ9kL1m/g/-/g-1.0.0.tgz", None),
            "h": ("https://user:12/PASS@npm.example.com/h/-/h-1.0.0.tgz", None),
            "i": ("https://[", None),
            "j": (7, None),
            "k": (None, ""),
        }
        entries = {f"node_modules/{name}": {"version": "1.0.0", **({"resolved": url} if url else {})} for name, (url, _) in urls.items()}
        expected = {name: end if end is None else f".0{end}" for name, (_, end) in urls.items()}
        self.assertEqual(self.purls({"package-lock.json": npm_lock(entries)}), expected)
        # Version 1 has other names for the same.
        tree = {name.removeprefix("node_modules/"): entry for name, entry in entries.items()}
        lock = json.dumps({"dependencies": {"x": {"version": "1.0.0", "dependencies": tree}}})
        self.assertEqual(self.purls({"package-lock.json": lock}), {**expected, "x": ".0"})
        document = json.dumps(to_cyclonedx(self.build({"package-lock.json": npm_lock(entries)})["components"], "a"))
        for unwanted in ("PASS", "TOKEN", "aB3dE5fG7hJ9kL1m"):
            self.assertNotIn(unwanted, document)

    def test_python(self):
        def package(name, source):
            return f'[[package]]\nname = "{name}"\nversion = "1.0"\nsource = {{ {source} }}\n'

        uv = package("a", 'registry = "https://u:PASS@corp.example/simple"') + package("b", 'git = "https://github.com/x/b?rev=main#0123456789abcdef"') + package("c", 'url = "https://example.com/c.whl"') + package("d", 'path = "../d"')
        self.assertEqual(self.purls({"uv.lock": uv}), {"a": "?repository_url=https://corp.example/simple", "b": "?vcs_url=git%2Bhttps://github.com/x/b%400123456789abcdef", "c": "?download_url=https://example.com/c.whl", "d": None})
        poetry = package("a", 'type = "legacy", url = "https://corp.example/simple"') + package("b", 'type = "git", url = "https://github.com/x/b.git", resolved_reference = "0123456789abcdef"') + package("c", 'type = "directory", url = "../c"')
        self.assertEqual(self.purls({"poetry.lock": poetry}), {"a": "?repository_url=https://corp.example/simple", "b": "?vcs_url=git%2Bhttps://github.com/x/b.git%400123456789abcdef", "c": None})
        sources = [{"name": "pypi", "url": "https://pypi.org/simple"}, {"name": "corp", "url": "https://u:PASS@corp.example/simple"}]
        default = {"a": {"version": "==1.0", "index": "corp"}, "b": {"version": "==1.0", "git": "https://github.com/x/b.git", "ref": "0123456789abcdef"}, "c": {"version": "==1.0", "path": "."}, "d": {"version": "==1.0"}}
        files = {"Pipfile.lock": json.dumps({"_meta": {"sources": sources}, "default": default})}
        self.assertEqual(self.purls(files), {"a": "?repository_url=https://corp.example/simple", "b": "?vcs_url=git%2Bhttps://github.com/x/b.git%400123456789abcdef", "c": None, "d": ""})
        self.assertEqual([c[2] for c in self.fields(files, "source")], ["other", "git", "file", "registry"])

    def test_the_same_version_from_two_registries_in_one_file(self):
        packages = {"node_modules/b/node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"}, "node_modules/a": {"version": "1.0.0", "resolved": "https://corp.example/a/-/a-1.0.0.tgz"}}
        expected = [("a", "1.0.0", "pkg:npm/a@1.0.0", "registry"), ("a", "1.0.0", "pkg:npm/a@1.0.0?repository_url=https://corp.example", "other")]
        self.assertEqual(self.fields({"package-lock.json": npm_lock(packages)}, "purl", "source"), expected)

    def test_a_private_package_does_not_hide_the_vulnerabilities_of_the_public_one(self):
        for index in ("https://corp.example/simple", "../local"):
            files = {"a/requirements.txt": f"--index-url {index}\necdsa==0.19.2\n", "b/requirements.txt": "ecdsa==0.19.2\n"}
            components = self.build(files, offline=False, transport=Osv())["components"]
            private, public = components
            # It has the name and version of a vulnerable package, but it is not that one.
            self.assertEqual((private["source"], private["vulnerabilities"], len(public["vulnerabilities"])), ("other", [], 1))
            for order in (components, components[::-1]):
                document = to_cyclonedx(order, "a")
                self.assertEqual([v["affects"] for v in document["vulnerabilities"]], [[{"ref": "pkg:pypi/ecdsa@0.19.2"}]])
                self.assertEqual(len({c["bom-ref"] for c in document["components"]}), 2)
        [without] = [c for c in document["components"] if "purl" not in c]
        self.assertEqual(without["bom-ref"], "PyPI:ecdsa@0.19.2:other")

    def test_components_with_the_same_reference_are_merged(self):
        def vulnerability(name, severity):
            return {"id": name, "aliases": [], "severity": severity, "summary": "", "fixed": [], "malicious": False}

        [component] = self.build({"requirements.txt": "a==1\n"})["components"]
        first = {**component, "licence": "MIT", "vulnerabilities": [vulnerability("A", "minor"), vulnerability("B", "major")]}
        second = {**component, "licence": "ISC", "dev": True, "vulnerabilities": [vulnerability("C", "minor"), vulnerability("A", "critical")]}
        for order in ([component, first, second], [second, component, first]):
            document = to_cyclonedx(order, "a")
            [merged] = document["components"]
            self.assertEqual((merged["scope"], merged["licenses"]), ("required", [{"license": {"name": "ISC"}}, {"license": {"name": "MIT"}}]))
            self.assertEqual(sorted((v["id"], v["ratings"][0]["severity"]) for v in document["vulnerabilities"]), [("A", "critical"), ("B", "high"), ("C", "medium")])


class SummaryTest(SbomTest):
    def test_the_summary(self):
        packages = {"node_modules/lodash": {"version": "4.17.20", "license": "MIT"}, "node_modules/b": {"version": "1.0.0", "license": "GPL-3.0", "dev": True}}
        packages["node_modules/lodash"]["dependencies"] = {"b": "1"}
        lock = npm_lock(packages, {"dependencies": {"lodash": "4"}})
        result = self.build({"package-lock.json": lock, "requirements.txt": "c==1\n", "uv.lock": '[[package]]\nname = "d"\nversion = "1"\n'}, offline=False, transport=Osv())
        expected = {
            "total": 4, "direct": 1, "transitive": 1, "directUnknown": 2, "byEcosystem": {"PyPI": 2, "npm": 2}, "byLicenceClass": {"permissive": 1, "copyleft": 1, "unknown": 2},
            "dev": 1, "vulnerable": 1, "malicious": 0,
        }  # fmt: skip
        self.assertEqual(summarise_sbom(result["components"]), expected)
        self.assertEqual(summarise_sbom([])["total"], 0)


class CycloneDxTest(SbomTest):
    def test_the_document(self):
        lock = npm_lock({"node_modules/@s/a": {"version": "1.0.0", "license": "MIT", "dev": True}, "node_modules/b": {"version": "1.0.0", "license": "SEE x"}, "node_modules/lodash": {"version": "4.17.20", "license": "UNLICENSED"}, "node_modules/c": {"version": "1.0.0"}})
        # Not a development dependency there.
        other = npm_lock({"node_modules/@s/a": {"version": "1.0.0", "license": "MIT"}})
        components = self.build({"package-lock.json": lock, "x/package-lock.json": other}, offline=False, transport=Osv())["components"]
        document = to_cyclonedx(components, "app\x1b", "1.2", serial_number=SERIAL, timestamp="2026-01-01T00:00:00Z")
        self.assertEqual((document["bomFormat"], document["specVersion"], document["serialNumber"], document["version"]), ("CycloneDX", "1.5", SERIAL, 1))
        self.assertEqual(document["metadata"], {"timestamp": "2026-01-01T00:00:00Z", "tools": {"components": [{"type": "application", "name": "OpenAunt", "version": __version__}]}, "component": {"type": "application", "name": "app<U+001B>", "version": "1.2", "bom-ref": "openaunt:repository"}})
        first = {"type": "library", "bom-ref": "pkg:npm/%40s/a@1.0.0", "name": "@s/a", "version": "1.0.0", "purl": "pkg:npm/%40s/a@1.0.0", "scope": "required", "licenses": [{"expression": "MIT"}]}
        self.assertEqual(document["components"][0], first)
        self.assertEqual([c.get("licenses") for c in document["components"][1:]], [[{"license": {"name": "SEE x"}}], None, [{"license": {"name": "UNLICENSED"}}]])
        [vulnerability] = document["vulnerabilities"]
        self.assertEqual((vulnerability["id"], vulnerability["affects"], vulnerability["ratings"][0]["severity"]), ("GHSA-35jh-r3h4-6jhm", [{"ref": "pkg:npm/lodash@4.17.20"}], "high"))
        self.assertEqual(vulnerability["references"][0]["id"], "CVE-2021-23337")
        refs = [c["bom-ref"] for c in document["components"]]
        self.assertEqual(len(refs), len(set(refs)))
        self.assertEqual(json.dumps(document), json.dumps(to_cyclonedx(components, "app\x1b", "1.2", serial_number=SERIAL, timestamp="2026-01-01T00:00:00Z")))

    def test_a_version_from_the_package_index_says_so(self):
        answer = project("a", "1.0", info={"license_expression": None, "classifiers": ["License :: OSI Approved :: MIT License"]})
        files = {"requirements.txt": "a>=1\n", "x/requirements.txt": "a\n"}
        [first, second] = self.build(files, index=PackageIndex(Index({"a": answer})))["components"]
        self.assertEqual((first["resolved"]["from"], second["resolved"]["from"], first["direct"], first["licence"], first["licenceSource"]), ("a>=1", "a", True, "MIT", "classifiers"))
        [component] = to_cyclonedx([first, second], "app")["components"]
        self.assertEqual(component["licenses"], [{"expression": "MIT"}])
        self.assertEqual(component["properties"], [{"name": f"openaunt:resolved:{key}", "value": first["resolved"][key]} for key in ("from", "how", "on", "target")])
        # A lock file that has the same version is where it is from.
        locked = {key: value for key, value in second.items() if key != "resolved"}
        self.assertNotIn("properties", to_cyclonedx([first, locked], "app")["components"][0])

    def test_a_development_dependency_is_optional(self):
        components = self.build({"package-lock.json": npm_lock({"node_modules/a": {"version": "1.0.0", "dev": True}})})["components"]
        document = to_cyclonedx(components, "app")
        self.assertEqual(document["components"][0]["scope"], "optional")
        self.assertRegex(document["serialNumber"], r"\Aurn:uuid:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
        self.assertNotEqual(document["serialNumber"], to_cyclonedx(components, "app")["serialNumber"])
        self.assertTrue({"timestamp"}.isdisjoint(document["metadata"]) and "vulnerabilities" not in document and "version" not in document["metadata"]["component"])


class DependencyGraphTest(SbomTest):
    ROOT = "openaunt:repository"

    def graph(self, files):
        """What each package needs by name, with None for a composition that is incomplete, and the packages that are in no entry."""
        document = to_cyclonedx(self.build(files)["components"], "app")
        names = {self.ROOT: "app"} | {c["bom-ref"]: c["name"] for c in document["components"]}
        needs = {names[d["ref"]]: [names[ref] for ref in d["dependsOn"]] for d in document["dependencies"]}
        compositions = {c["aggregate"]: sorted(names[ref] for ref in c["dependencies"]) for c in document["compositions"]}
        self.assertNotIn("complete", compositions)
        # Everything is said to be incomplete or not known.
        self.assertEqual(sorted(name for listed in compositions.values() for name in listed), sorted(names.values()))
        return needs, compositions.get("incomplete", []), sorted(names.values() - needs.keys())

    def test_npm(self):
        packages = {
            "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "1", "gone": "1"}},
            "node_modules/b": {"version": "1.0.0"},
            "node_modules/a/node_modules/b": {"version": "2.0.0", "dependencies": {"c": "1"}},
            "node_modules/c": {"version": "1.0.0"},
        }
        components = self.build({"package-lock.json": npm_lock(packages, {"dependencies": {"a": "1"}})})["components"]
        self.assertEqual({(c["name"], c["version"]): c["dependsOn"] for c in components}, {("a", "1.0.0"): ["pkg:npm/b@2.0.0"], ("b", "1.0.0"): [], ("b", "2.0.0"): ["pkg:npm/c@1.0.0"], ("c", "1.0.0"): []})
        document = to_cyclonedx(components, "app")
        self.assertEqual(document["dependencies"][0], {"ref": self.ROOT, "dependsOn": ["pkg:npm/a@1.0.0"]})

    def test_uv_with_an_extra(self):
        lock = """[[package]]
name = "app"
version = "1"
source = { virtual = "." }
dependencies = [{ name = "a", extra = ["fast"] }, { name = "d" }]

[[package]]
name = "a"
version = "1"
dependencies = [{ name = "b" }]
[package.optional-dependencies]
fast = [{ name = "c" }]

[[package]]
name = "b"
version = "1"

[[package]]
name = "c"
version = "1"

[[package]]
name = "d"
version = "1"
[package.optional-dependencies]
unused = [{ name = "b" }]
"""
        self.assertEqual(self.graph({"uv.lock": lock}), ({"app": ["a", "d"], "a": ["b", "c"], "b": [], "c": [], "d": []}, [], []))

    def test_a_file_that_does_not_tell_leaves_its_packages_out(self):
        lock = npm_lock({"node_modules/a": {"version": "1.0.0", "dependencies": {"b": "1"}}, "node_modules/b": {"version": "1.0.0"}}, {"dependencies": {"a": "1"}})
        yarn = '# yarn lockfile v1\n\n"y@1":\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/y/-/y-1.0.0.tgz#0"\n\n"b@1":\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/b/-/b-1.0.0.tgz#0"\n'
        # The other one can say more about b, and also what else the project needs.
        self.assertEqual(self.graph({"package-lock.json": lock, "x/yarn.lock": yarn}), ({"app": ["a"], "a": ["b"], "b": []}, ["app", "b"], ["y"]))
        # Nothing says what is direct, which is not the same as nothing being direct.
        self.assertEqual(self.graph({"yarn.lock": yarn}), ({}, [], ["app", "b", "y"]))

    def test_a_package_that_is_not_listed_makes_the_graph_incomplete(self):
        lock = npm_lock({"node_modules/a": {"version": "1.0.0", "dependencies": {"b": "1"}}, "node_modules/b": {"version": "file:../b"}}, {"dependencies": {"a": "1"}})
        self.assertEqual(self.graph({"package-lock.json": lock}), ({"app": ["a"], "a": []}, ["a"], []))


class HostileInputTest(SbomTest):
    def test_names_no_registry_has_are_left_out(self):
        names = ["a\nb", "\u202eb", "../x", "a?b=c", "a b", "x" * 215]
        result = self.build({"package-lock.json": npm_lock({f"node_modules/{name}": {"version": "1.0.0"} for name in names} | {"node_modules/ok": {"version": "1\u202e"}})})
        self.assertEqual(result["components"], [])
        self.assertIn("7 entries", result["skipped"][0]["reason"])

    def test_only_tracked_files_inside_the_repository_are_read(self):
        root = temp_repo(self, {".gitignore": "ignored/\n", "in/requirements.txt": "a==1\n"})
        write(root, {"ignored/requirements.txt": "b==1", "untracked/requirements.txt": "c==1"})
        blob = git(root, "rev-parse", "HEAD:in/requirements.txt").strip()
        git(root, "update-index", "--add", "--cacheinfo", f"120000,{blob},link/requirements.txt")
        if os.name == "nt":
            git(root, "update-index", "--add", "--cacheinfo", f"100644,{blob},linked/requirements.txt")
            junction(os.path.join(root, "linked"), os.path.join(root, "untracked"))
        result = build_sbom(root)
        self.assertEqual([c["name"] for c in result["components"]], ["a"])
        self.assertEqual([s["path"] for s in result["skipped"]], ["link/requirements.txt", *(["linked/requirements.txt"] if os.name == "nt" else []), "in/requirements.txt", "OSV.dev"])

    def test_malformed_files_are_skipped(self):
        files = {"a/package-lock.json": "{", "b/package-lock.json": "[]", "c/poetry.lock": "[[package]", "d/Pipfile.lock": "[" * 100_000, "e/uv.lock": "a" + ".a" * 100_000 + " = 1"}
        result = self.build(files)
        self.assertEqual((result["components"], [s["path"] for s in result["skipped"]]), ([], [*files, "OSV.dev"]))
        # Only the part that tells which are direct is of no use.
        for root in ('7', '{"dependencies": 7}', '{"dependencies": [["a"]]}'):
            lock = f'{{"packages": {{"": {root}, "node_modules/a": {{"version": "1.0.0"}}}}}}'
            self.assertEqual([c["name"] for c in self.build({"package-lock.json": lock})["components"]], ["a"], root)

    def test_random_locks_never_raise(self):
        chance = random.Random(1)
        values = [None, 1, "1.0", "", [], {}, True, "git+x", {"a": 1}, ["a"], "\ud800", {"name": "a"}]
        keys = ["", "packages", "dependencies", "node_modules/a", "node_modules/@a/b", "x", "version", "resolved", "license", "name", "link", "dev", "default", "develop", "devDependencies"]

        def value(depth):
            if depth == 0 or chance.random() < 0.3:
                return chance.choice(values)
            return {chance.choice(keys): value(depth - 1) for _ in range(chance.randrange(6))}

        files = {}
        for i in range(150):
            files[f"{i}/package-lock.json"] = json.dumps({"packages": value(4), "dependencies": value(3)} if i % 2 else {"dependencies": value(4)})
            files[f"{i}/package.json"] = json.dumps(value(2))
            files[f"{i}/Pipfile.lock"] = json.dumps(value(4))
            files[f"{i}/requirements.txt"] = "".join(chance.choices("ab=1.\n#\\-i @[];", k=80))
            files[f"{i}/poetry.lock"] = "".join(chance.choices(["[[package]]\n", 'name = "a"\n', 'version = "1"\n', "source = 1\n", "[package.source]\n", 'type = "git"\n', "groups = [1]\n"], k=6))
            files[f"{i}/pyproject.toml"] = chance.choice(["project = 1", "[project]\ndependencies = 1", "[tool.poetry]\ngroup = [1]", "["])
        root = temp_repo(self, files)
        start = time.monotonic()
        result = build_sbom(root)
        self.assertLess(time.monotonic() - start, 90)
        self.assertEqual(build_sbom(root), result)
        json.dumps(to_cyclonedx(result["components"], "a"))
        summarise_sbom(result["components"])

    def test_large_input_takes_a_limited_time(self):
        entry = {"version": "1.0.0", "resolved": "https://registry.npmjs.org/" + "x" * 60, "integrity": "sha512-" + "y" * 90, "license": "MIT"}
        packages = {f"node_modules/package-{i}": entry for i in range(56_000)}
        # As many workspaces as fit, that all depend on the same packages.
        workspaces = {f"packages/{i}": {"dependencies": {f"package-{j}": "1" for j in range(300)}} for i in range(1500)}
        files = {"a/package-lock.json": npm_lock(packages, {"dependencies": dict.fromkeys((f"package-{i}" for i in range(20_000)), "1")}), "b/package-lock.json": npm_lock(workspaces | {"node_modules/package-1": entry})}
        files["requirements.txt"] = "".join(f"p{i}==1\n" for i in range(200_000))
        start = time.monotonic()
        with mock.patch.object(sbom, "MAX_COMPONENTS", 300_000):
            components = self.build(files)["components"]
        self.assertEqual(len(components), 256_001)
        self.assertLess(time.monotonic() - start, 90)
        start = time.monotonic()
        to_cyclonedx(components, "a")
        self.assertLess(time.monotonic() - start, 60)

    def test_a_long_workspace_path_takes_linear_time(self):
        dependencies = ",".join(f'"a{i}":""' for i in range(20_000))
        path = "x" * 10_000_000
        lock = f'{{"packages": {{"": {{}}, "{path}": {{"dependencies": {{{dependencies}}}}}, "{path}/node_modules/a1": {{"version": "2.0.0"}}, "node_modules/a1": {{"version": "1.0.0"}}, "node_modules/a2": {{"version": "1.0.0"}}}}}}'
        root = temp_repo(self, {"package-lock.json": lock})
        start = time.process_time()
        result = build_sbom(root)
        self.assertLess(time.process_time() - start, 10)
        # No real path is that long, so the scanner does not say which are direct.
        self.assertEqual([(c["name"], c["version"], c["direct"]) for c in result["components"]], [("a1", "1.0.0", None), ("a1", "2.0.0", None), ("a2", "1.0.0", None)])
        self.assertIn("graph was truncated", result["skipped"][0]["reason"])

    def test_the_limit_on_the_number_of_components(self):
        files = {"a/requirements.txt": "a==1\nb==1\n", "b/requirements.txt": "c==1\nd==1\n", "c/requirements.txt": "e==1\n"}
        with mock.patch.object(sbom, "MAX_COMPONENTS", 3):
            result = self.build(files)
        self.assertEqual([c["name"] for c in result["components"]], ["a", "b", "c"])
        reason = "1 more packages are not listed, because the limit is 3"
        self.assertEqual(result["skipped"], [{"path": "b/requirements.txt", "reason": reason}, {"path": "c/requirements.txt", "reason": reason}, *({"path": f"{folder}/requirements.txt", "reason": NOT_JUDGED} for folder in "ab"), OFFLINE])

    def test_vendored_lock_files_are_skipped(self):
        # That a lock file is generated or on one line is no reason to skip it.
        files = {"node_modules/x/package-lock.json": npm_lock({"node_modules/a": {"version": "1.0.0"}}), "vendor/requirements.txt": "b==1\n", "poetry.lock": '# This file is @generated by Poetry. DO NOT EDIT\n[[package]]\nname = "c"\nversion = "1"\n'}
        result = self.build(files)
        self.assertEqual([c["name"] for c in result["components"]], ["c"])
        self.assertEqual(result["skipped"], [{"path": "node_modules/x/package-lock.json", "reason": "vendored"}, {"path": "vendor/requirements.txt", "reason": "vendored"}, OFFLINE])

    def test_a_file_that_is_too_much_work_is_skipped(self):
        files = {"a/package-lock.json": npm_lock({f"node_modules/a{i}": {"version": "1.0.0"} for i in range(200)}), "b/package-lock.json": npm_lock({"node_modules/b": {"version": "1.0.0"}})}
        with mock.patch.object(docstrings, "MAX_STEPS", 100):
            result = self.build(files)
            self.assertEqual(sbom._toml_sources('[[package]]\nname = "a"\n' * 200)[0], "too much work to scan")
        self.assertEqual(([c["name"] for c in result["components"]], result["skipped"]), (["b"], [{"path": "a/package-lock.json", "reason": "too much work to scan"}, OFFLINE]))

    def test_the_module_is_valid_in_python_3_11(self):
        check_syntax(self, "sbom")


def check_syntax(test, name):
    with open(os.path.join(FOLDER, "openaunt", "scanners", f"{name}.py"), encoding="utf-8") as f:
        tree = ast.parse(f.read(), feature_version=(3, 11))
    # ast.parse accepts the f-strings of 3.12 whatever the version.
    for node in ast.walk(tree):
        if isinstance(node, ast.FormattedValue):
            test.assertNotIn("\\", ast.unparse(node.value), name)


class UnlockedTest(unittest.TestCase):
    """Manifests with dependencies that nothing was read from."""

    def notes(self, files):
        root = temp_repo(self, files)
        found = [sorted(s["path"] for s in result["skipped"] if s["reason"] == NO_LOCK) for result in (build_sbom(root), scan_dependencies(root, offline=True))]
        self.assertEqual(*found)
        return found[0]

    def test_a_manifest_without_a_lock_file_leaves_one_note(self):
        named = {
            "setup.py": "setup(install_requires=['flask'])", "setup.cfg": "[options]\ninstall_requires =\n  flask\n", "pyproject.toml": '[project]\ndependencies = ["flask"]', "Pipfile": '[packages]\nflask = "*"',
            "pom.xml": "<project><dependencies><dependency><groupId>g</groupId></dependency></dependencies></project>", "build.gradle": "dependencies {\n  implementation 'a:b:1'\n}", "build.gradle.kts": 'dependencies {\n  api("a:b:1")\n}',
            "Gemfile": "source 'https://rubygems.org'\ngem 'rails'", "composer.json": '{"require": {"php": "^8", "a/b": "^1"}}', "Cargo.toml": '[dependencies]\nserde = "1"', "App.csproj": '<Project><ItemGroup><PackageReference Include="A" Version="1" /></ItemGroup></Project>',
            "package.json": '{"dependencies": {"a": "1"}}', "dev-requirements.txt": "flask==1.0", "base-requirements.in": "flask",
        }  # fmt: skip
        for name, text in named.items():
            for folder in ("", "app/"):
                self.assertEqual(self.notes({folder + name: text}), [folder + name])
            self.assertEqual(self.notes({f"tests/{name}": text, f"node_modules/x/{name}": text}), [], name)
        self.assertEqual(self.notes({f"{i}/{name}": text for i, (name, text) in enumerate(named.items())}), sorted(f"{i}/{name}" for i, name in enumerate(named)))

    def test_one_without_dependencies_leaves_none(self):
        self.assertEqual(self.notes({
            "setup.py": "setup(name='a')", "pyproject.toml": '[project]\nname = "a"\n[build-system]\nrequires = ["hatchling"]', "pom.xml": "<project/>", "build.gradle": "plugins { id 'java' }", "Gemfile": "source 'x'",
            "composer.json": '{"require": {"php": "^8", "ext-json": "*"}}', "Cargo.toml": '[package]\nname = "a"', "a.csproj": "<Project/>", "package.json": '{"scripts": {"dependencies": "x"}}', "requirements.in": "# none",
        }), [])  # fmt: skip

    def test_a_lock_file_that_answers_for_it(self):
        npm, lock = '{"dependencies": {"a": "1"}}', json.dumps({"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0"}}})
        cargo, cargo_lock = '[dependencies]\na = "1"', '[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
        python = '[project]\ndependencies = ["a"]'
        cases = [
            ({"package.json": npm, "package-lock.json": lock}, []),
            # It is noted already.
            ({"package.json": npm, "package-lock.json": "{ not json"}, []),
            # It names nothing.
            ({"package.json": npm, "package-lock.json": "{}"}, ["package.json"]),
            ({"package.json": '{"workspaces": ["web"]}', "package-lock.json": lock, "web/package.json": npm}, []),
            ({"package.json": "{}", "pnpm-workspace.yaml": "packages: [web]", "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\n", "web/package.json": npm}, []),
            # Another project, for which the lock file above says nothing.
            ({"package.json": npm, "package-lock.json": lock, "web/package.json": npm}, ["web/package.json"]),
            ({"Cargo.toml": '[workspace]\nmembers = ["x"]', "Cargo.lock": cargo_lock, "x/Cargo.toml": cargo}, []),
            ({"pyproject.toml": python, "requirements.txt": "a==1.0"}, []),
            ({"setup.py": "install_requires=['a']", "requirements/base.txt": "a==1.0", "requirements/base.in": "a"}, []),
            ({"requirements.txt": "a==1.0", "app/package.json": npm}, ["app/package.json"]),
            ({"pom.xml": "<dependency>", "gradle.lockfile": "a:b:1.0=x"}, ["pom.xml"]),
        ]
        for files, expected in cases:
            self.assertEqual(self.notes(files), expected, files)

    def test_the_files_in_a_folder_of_requirements_are_read(self):
        root = temp_repo(self, {"requirements/base.txt": "flask==1.0\n", "requirements/constraints.txt": "a==1.0\n", "app/requirements/dev.txt": "-r base.txt\nblack\n"})
        result = build_sbom(root)
        self.assertEqual([(c["file"], c["name"], c["version"]) for c in result["components"]], [("requirements/base.txt", "flask", "1.0")])
        self.assertIn({"path": "app/requirements/dev.txt", "reason": "1 requirement(s) not pinned with == were not checked"}, result["skipped"])


if __name__ == "__main__":
    unittest.main()
