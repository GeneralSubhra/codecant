import contextlib
import http.server
import json
import random
import threading
import time
import tomllib
import unittest
import urllib.error
from datetime import datetime, timezone
from unittest import mock

from test_gitdiff import temp_repo, write

from openaunt import gitdiff
from openaunt.dast import Response
from openaunt.gitdiff import read_text
from openaunt.scanners import MEGABYTE, complexity, dependencies, sbom
from openaunt.scanners import run as scanner_run
from openaunt.scanners.dependencies import ADVISORY_URL, QUERY_URL, PackageIndex, scan_dependencies

# Recorded from api.osv.dev on 2026-12-30 and trimmed. An empty result stands for a package without advisories.
BATCH = {
    ("npm", "lodash", "4.17.20"): {"vulns": [{"id": "GHSA-35jh-r3h4-6jhm", "modified": "2026-10-17T02:55:38.085813Z"}]},
    ("npm", "minimatch", "11.0.22"): {"vulns": [{"id": "GHSA-p9q2-3w37-w9wr", "modified": "2026-12-30T00:45:46.662424Z"}]},
    ("PyPI", "ecdsa", "0.19.2"): {"vulns": [{"id": "GHSA-wj6h-64fc-37mp", "modified": "2026-09-10T03:50:09.447249Z"}, {"id": "PYSEC-2026-1325", "modified": "2026-07-07T17:46:44.612835Z"}]},
}
RECORDS = {
    "GHSA-35jh-r3h4-6jhm": {
        "id": "GHSA-35jh-r3h4-6jhm",
        "summary": "Command Injection in lodash",
        "details": "`lodash` versions prior to 4.17.21 are vulnerable to Command Injection via the template function.",
        "aliases": ["CVE-2021-23337"],
        "database_specific": {"cwe_ids": ["CWE-77", "CWE-94"], "severity": "HIGH", "github_reviewed": True},
        "affected": [
            {"package": {"name": "lodash", "ecosystem": "npm", "purl": "pkg:npm/lodash"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]},
            {"package": {"name": "lodash.template", "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "4.5.0"}]}]},
        ],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
    },
    "GHSA-p9q2-3w37-w9wr": {
        "id": "GHSA-p9q2-3w37-w9wr",
        "summary": "minimatch: Superlinear Compile-Time CPU DoS in mergeRows via Repeated #mergeKeys Recomputation",
        "aliases": ["CVE-2026-162207"],
        "database_specific": {"cwe_ids": ["CWE-407"], "severity": "MODERATE", "github_reviewed": True},
        "affected": [
            {"package": {"name": "minimatch", "ecosystem": "npm", "purl": "pkg:npm/minimatch"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "11.0.0"}, {"fixed": "11.0.25"}]}]}
        ],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
    },
    "GHSA-wj6h-64fc-37mp": {
        "id": "GHSA-wj6h-64fc-37mp",
        "summary": "Minerva timing attack on P-256 in python-ecdsa",
        "aliases": ["CVE-2024-23342", "PYSEC-2026-1325"],
        "database_specific": {"cwe_ids": ["CWE-203", "CWE-208", "CWE-385"], "severity": "HIGH", "github_reviewed": True},
        "affected": [{"package": {"name": "ecdsa", "ecosystem": "PyPI", "purl": "pkg:pypi/ecdsa"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"}],
    },
    "PYSEC-2026-1325": {
        "id": "PYSEC-2026-1325",
        "summary": "Minerva timing attack on P-256 in python-ecdsa",
        "aliases": ["CVE-2024-23342", "GHSA-wj6h-64fc-37mp"],
        "affected": [{"package": {"name": "ecdsa", "ecosystem": "PyPI", "purl": "pkg:pypi/ecdsa"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"}],
    },
    "MAL-2025-20690": {
        "id": "MAL-2025-20690",
        "summary": "Malicious code in flatmap-stream (npm)",
        "affected": [{"package": {"name": "flatmap-stream", "ecosystem": "npm", "purl": "pkg:npm/flatmap-stream"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}],
        "database_specific": {"malicious-packages-origins": []},
    },
}

# Newer patch releases of Python limit the parts of a key. Before that, a long one took minutes.
NEW_TOMLLIB = hasattr(tomllib._parser, "MAX_KEY_PARTS")


class Osv:
    """A stand-in for the network that answers as OSV did."""

    def __init__(self, batch=BATCH, records=RECORDS):
        self.batch, self.records = batch, records
        self.queries, self.lookups = [], []

    def __call__(self, url, body=None):
        if url == QUERY_URL:
            queries = json.loads(body)["queries"]
            self.queries.append(queries)
            return json.dumps({"results": [self.batch.get((q["package"]["ecosystem"], q["package"]["name"], q["version"]), {}) for q in queries]}).encode()
        assert url.startswith(ADVISORY_URL) and body is None
        self.lookups.append(url.removeprefix(ADVISORY_URL))
        return json.dumps(self.records[self.lookups[-1]]).encode()


UNREAD = "Its details and rating could not be retrieved, so the severity is a guess."


def npm_lock(packages, version=3):
    return json.dumps({"name": "app", "lockfileVersion": version, "packages": {"": {"name": "app", "version": "1.0.0"}, **packages}}, indent=2) + "\n"


NOT_PUBLIC = "{} entries are not from the public registry, so their vulnerabilities were not looked up"


def queried(osv):
    return [(q["package"]["ecosystem"], q["package"]["name"], q["version"]) for queries in osv.queries for q in queries]


class DependenciesTest(unittest.TestCase):
    def scan(self, files, fetch=None, **options):
        return scan_dependencies(temp_repo(self, files), fetch=fetch or Osv({}), **options)

    def packages(self, file, text):
        """What the parser of `file` makes of `text`: name, version, line and dev of each package, and the notes."""
        packages, notes = dependencies._parser(file)(text)
        return [(p.name, p.version, p.line, p.dev) for p in packages], notes


class LockFileTest(DependenciesTest):
    def test_package_lock(self):
        lock = npm_lock(
            {
                "node_modules/a": {"version": "1.0.0", "dependencies": {"node_modules/c": "1"}},
                "node_modules/@s/b": {"version": "2.0.0-rc.1", "dev": True},
                "node_modules/a/node_modules/@s/b": {"version": "3.0.0", "devOptional": True},
                "node_modules/alias": {"name": "real", "version": "4.0.0"},
                "node_modules/git": {"version": "git+ssh://x"},
                "node_modules/ws": {"resolved": "packages/ws", "link": True},
                "packages/ws": {"version": "1.0.0"},
            }
        )
        packages, notes = self.packages("x/package-lock.json", lock)
        self.assertEqual([p[:2] + p[3:] for p in packages], [("a", "1.0.0", False), ("@s/b", "2.0.0-rc.1", True), ("@s/b", "3.0.0", False), ("real", "4.0.0", False)])
        keys = ['"node_modules/a"', '"node_modules/@s/b"', '"node_modules/a/node_modules/@s/b"', '"node_modules/alias"']
        self.assertEqual([lock.split("\n")[p[2] - 1].strip() for p in packages], [f"{key}: {{" for key in keys])
        self.assertEqual(notes, ["1 entries without a valid name and exact version were not checked", "1 entries are not from the public registry, so their vulnerabilities were not looked up"])
        # Version 2 also has the tree of version 1.
        both = json.dumps({**json.loads(lock), "lockfileVersion": 2, "dependencies": {"a": {"version": "1.0.0"}}}, indent=2)
        self.assertEqual(self.packages("package-lock.json", both)[0], packages)
        # Without line breaks every entry is on line 1.
        self.assertEqual({p[2] for p in self.packages("package-lock.json", json.dumps(json.loads(lock)))[0]}, {1})

    def test_package_lock_version_1(self):
        tree = {"a": {"version": "1.0.0", "requires": {"b": "2"}, "dependencies": {"b": {"version": "2.0.0", "dev": True}}}, "b": {"version": "3.0.0"}}
        lock = json.dumps({"lockfileVersion": 1, "requires": True, "dependencies": tree}, indent=2)
        packages, notes = self.packages("package-lock.json", lock)
        self.assertEqual(packages, [("a", "1.0.0", 5, False), ("b", "2.0.0", 11, True), ("b", "3.0.0", 17, False)])
        self.assertEqual(notes, ["lockfile version 1 records no licences"])
        self.assertEqual(self.scan({"package-lock.json": lock})["findings"], [])

    def test_requirements(self):
        text = "# x==1\n\nA_b.c==1.0\nd[e,f] == 2.0.post1 ; python_version < '3' # g\nh==3 --hash=sha256:1\ni==4 \\\n  --hash=sha256:2 \\\n  --hash=sha256:3\r\n"
        text += "-r other.txt\n--pre\nj\nk>=1\nl==1.*\nm==1,<2\nn @ https://x/n==1\no==5"
        packages, notes = self.packages("requirements-dev.txt", text)
        self.assertEqual(packages, [("a-b-c", "1.0", 3, False), ("d", "2.0.post1", 4, False), ("h", "3", 5, False), ("i", "4", 6, False), ("o", "5", 16, False)])
        self.assertEqual(notes, ["5 requirement(s) not pinned with == were not checked"])

    def test_comments_and_continued_lines_of_requirements(self):
        """As pip's own preprocess function reads them."""
        for text, expected in {
            "# C:\\deps\\\na==1": [("a", 2)],
            "  # x \\\na==1": [("a", 2)],
            "a==\\\n1": [("a", 1)],
            "a==1 \\\n# x \\\nb==2": [("a", 1), ("b", 3)],
            "a==1 # x \\\nb==2": [("a", 1)],
            "a==1 # x\rb==2\fc==3": [("a", 1), ("b", 2), ("c", 3)],
            "a==1#x": [],
            "a==1 \\": [("a", 1)],
        }.items():
            packages, _ = self.packages("requirements.txt", text)
            self.assertEqual([(p[0], p[2]) for p in packages], expected, text)

    def test_packages_from_elsewhere_are_not_sent(self):
        npm = {"license": "MIT", "version": "1.0.0"}
        public = "https://registry.npmjs.org/a/-/a-1.0.0.tgz"
        lock = {
            "node_modules/public": {**npm, "resolved": public},
            "node_modules/plain": npm,
            "node_modules/git": {**npm, "resolved": "git+ssh://git@github.com/acme/x.git"},
            "node_modules/file": {**npm, "resolved": "file:../x.tgz"},
            "node_modules/@acme/x": {**npm, "resolved": "https://npm.acme.example/x.tgz"},
            "node_modules/like": {**npm, "resolved": "https://registry.npmjs.org.acme.example/x.tgz"},
            "node_modules/bad": {**npm, "resolved": "https://[x"},
            "node_modules/ws": {"resolved": "packages/ws", "link": True},
            "packages/ws": {"version": "1.0.0"},
        }
        tree = {"v1": {"version": "1.0.0", "resolved": public}, "v1-private": {"version": "1.0.0", "resolved": "https://npm.acme.example/x.tgz"}}
        poetry = '[[package]]\nname = "p{}"\nversion = "1"\n[package.source]\ntype = "{}"\nurl = "{}"\n'
        uv = '[[package]]\nname = "u{}"\nversion = "1"\nsource = {{ {} = "{}" }}\n'
        pipfile = {
            "_meta": {"sources": [{"name": "pypi", "url": "https://pypi.org/simple"}, {"name": "acme", "url": "https://pypi.acme.example"}]},
            "default": {"f0": {"version": "==1"}, "f1": {"version": "==1", "index": "pypi"}, "f2": {"version": "==1", "index": "acme"}, "f3": {"version": "==1", "git": "x"}, "f4": {"version": "==1", "index": "?"}},
        }
        poetry_sources = [("legacy", "https://pypi.org/simple"), ("legacy", "https://pypi.acme.example"), ("git", "https://pypi.org/x"), ("file", "x.whl"), ("url", "https://pypi.org/x.whl"), ("directory", "x")]
        uv_sources = [("registry", "https://pypi.org/simple"), ("registry", "https://pypi.acme.example"), ("registry", "../x"), ("git", "x"), ("url", "x"), ("path", "x"), ("editable", "x"), ("virtual", ".")]
        files = {
            "a/package-lock.json": npm_lock(lock),
            "b/package-lock.json": json.dumps({"dependencies": tree}),
            "poetry.lock": "".join(poetry.format(i, *source) for i, source in enumerate(poetry_sources)),
            "uv.lock": "".join(uv.format(i, *source) for i, source in enumerate(uv_sources)),
            "Pipfile.lock": json.dumps(pipfile),
            "requirements.txt": "r==1\n--extra-index-url https://pypi.acme.example\n",
            "requirements-acme.txt": "private==1\n--index-url https://pypi.acme.example\n",
        }
        osv = Osv({})
        result = self.scan(files, osv)
        self.assertEqual([name for _, name, _ in queried(osv)], ["f0", "f1", "p0", "r", "u0", "plain", "public", "v1"])
        counts = {"Pipfile.lock": 3, "a/package-lock.json": 6, "b/package-lock.json": 1, "poetry.lock": 5, "requirements-acme.txt": 1, "uv.lock": 6}
        self.assertEqual([(s["path"], s["reason"]) for s in result["skipped"] if "public" in s["reason"]], [(file, NOT_PUBLIC.format(count)) for file, count in counts.items()])

    def test_a_private_package_does_not_get_the_advisories_of_a_public_one(self):
        entry = {"version": "11.0.22", "license": "MIT"}
        files = {"a/package-lock.json": npm_lock({"node_modules/minimatch": entry}), "b/package-lock.json": npm_lock({"node_modules/minimatch": {**entry, "resolved": "file:x"}})}
        self.assertEqual([f["file"] for f in self.scan(files, Osv())["findings"]], ["a/package-lock.json"])

    def test_invalid_names_are_not_sent(self):
        names = ["a b", "a\nb", "a?b", "\u202ea", "../a", "https://x/y", "_a", ".a", "@a", "@a/b/c", "n" * 215, "é", ""]
        lock = npm_lock({**{f"node_modules/{i}": {"name": name, "version": "1.0.0"} for i, name in enumerate(names[:-1])}, "node_modules/": {"version": "1.0.0"}, "node_modules/long": {"version": "1" * 257}, "node_modules/x": 5, "node_modules/ok": {"version": "1.0.0", "license": "MIT"}})
        osv = Osv({})
        result = self.scan({"package-lock.json": lock, "requirements.txt": "n" * 215 + "==1\na-==1\nb==1"}, osv)
        self.assertEqual(queried(osv), [("PyPI", "b", "1"), ("npm", "ok", "1.0.0")])
        self.assertEqual(result["findings"], [])
        invalid = "{} entries without a valid name and exact version were not checked"
        self.assertEqual([s["reason"] for s in result["skipped"][:2]], [invalid.format(len(names) + 2), invalid.format(2)])

    @unittest.skipIf(NEW_TOMLLIB, "this Python refuses such a key at once")
    def test_a_toml_file_that_takes_minutes_is_skipped(self):
        slow = ".".join("a" * 100_000) + " = 1\n"
        start = time.monotonic()
        with mock.patch.object(complexity, "PARSE_SECONDS", 3):
            result = self.scan({"a/poetry.lock": slow, "b/uv.lock": '[[package]]\nname = "a"\nversion = "1"\n', "c/poetry.lock": "x"}, osv := Osv({}))
        self.assertLess(time.monotonic() - start, 3 + 15)
        self.assertEqual([s["reason"] for s in result["skipped"][:2]], ["not parsed within 3 seconds", "malformed"])
        self.assertEqual(queried(osv), [("PyPI", "a", "1")])

    def test_poetry_lock(self):
        lock = """[[package]]
name = "A.b"
version = "1.0"
groups = ["main", "dev"]

[[package]]
name = "c"
version = "2.0"
groups = ["dev"]

[[package]]
name = "d"
version = "3.0"
category = "dev"

[[package]]
name = "local"
version = "1.0"
source = {type = "directory", url = "../local"}
"""
        expected = ([("a-b", "1.0", 1, False), ("c", "2.0", 6, True), ("d", "3.0", 11, True), ("local", "1.0", 16, False)], [NOT_PUBLIC.format(1)])
        self.assertEqual(self.packages("poetry.lock", lock), expected)
        self.assertEqual(self.packages("poetry.lock", lock.replace("\n", "\r\n")), expected)

    def test_uv_lock(self):
        lock = 'version = 1\n\n[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { virtual = "." }\n\n[[package]]\nname = "a"\nversion = "1.0"\nsource = { registry = "https://pypi.org/simple" }\n'
        self.assertEqual(self.packages("uv.lock", lock), ([("a", "1.0", 8, False)], []))

    def test_pipfile_lock(self):
        lock = {"_meta": {"hash": {"sha256": "1"}}, "default": {"a": {"version": "==1.0"}, "b": {"git": "x"}}, "develop": {"a": {"version": "==1.0"}, "c": {"version": "==2.0"}}}
        packages, notes = self.packages("Pipfile.lock", json.dumps(lock, indent=4))
        self.assertEqual(packages, [("a", "1.0", 8, False), ("a", "1.0", 16, True), ("c", "2.0", 19, True)])
        self.assertEqual(notes, ["1 entries without a valid name and exact version were not checked"])

    def test_a_large_lock_file_takes_linear_time(self):
        entry = {"version": "1.0.0", "resolved": "https://registry.npmjs.org/" + "x" * 60, "integrity": "sha512-" + "y" * 90, "license": "MIT"}
        lock = npm_lock({f"node_modules/package-{i}": entry for i in range(56_000)})
        self.assertGreater(len(lock), 15_000_000)
        packages = "".join(f'[[package]]\nname = "p{i}"\nversion = "1.0"\ndescription = "{"x" * 90}"\n\n' for i in range(20_000))
        for file, text, last in [("package-lock.json", lock, lock.count("\n") - 7), ("poetry.lock", packages, 99_996)]:
            start = time.monotonic()
            found, _ = self.packages(file, text)
            self.assertLess(time.monotonic() - start, 30, file)
            self.assertEqual(found[-1][2], last)
        result = self.scan({"package-lock.json": lock}, offline=True)
        self.assertEqual([s["path"] for s in result["skipped"]], ["OSV.dev"])

    def test_a_long_requirement_takes_linear_time(self):
        start = time.monotonic()
        for text in ["a" * 1_000_000 + "!", "a" + " " * 1_000_000 + "!", "a[" + " " * 1_000_000, "a==" + "1" * 1_000_000 + "/", "a==1" + " " * 1_000_000 + "/"]:
            self.assertEqual(self.packages("requirements.txt", text)[0], [])
        self.assertLess(time.monotonic() - start, 10)

    def test_a_lock_file_over_20_mb_is_skipped(self):
        root = temp_repo(self, {"requirements.txt": "a==1\n#" + "x" * 20 * 1024 * 1024})
        self.assertEqual(scan_dependencies(root, offline=True)["skipped"][0], {"path": "requirements.txt", "reason": "over 20 MB"})

    def test_the_size_limit_is_checked_before_reading(self):
        root = temp_repo(self, {"a/requirements.txt": "a==1\n#".ljust(MEGABYTE, "x"), "b/requirements.txt": "b==1\n#".ljust(MEGABYTE + 1, "x")})
        osv, read = Osv({}), []

        def reading(file):
            read.append(file)
            return read_text(file)

        with mock.patch.object(dependencies, "MAX_LOCK_BYTES", MEGABYTE), mock.patch.object(gitdiff, "read_text", reading):
            result = scan_dependencies(root, fetch=osv)
        self.assertEqual((queried(osv), result["skipped"][0]), ([("PyPI", "a", "1")], {"path": "b/requirements.txt", "reason": "over 1 MB"}))
        self.assertEqual(len(read), 1)

    def test_malformed_files_are_skipped(self):
        files = {
            "a/package-lock.json": "{",
            "b/package-lock.json": "[]",
            "c/package-lock.json": '{"packages": 1}',
            "d/package-lock.json": '{"dependencies":' + '{"a":{"dependencies":' * 20_000,
            "e/poetry.lock": "[[package]",
            "f/uv.lock": "package = 1",
            "g/Pipfile.lock": '{"default": []}',
        }
        result = self.scan(files)
        self.assertEqual(result, {"findings": [], "skipped": [{"path": file, "reason": "malformed"} for file in files], "errors": []})

    def test_only_tracked_files_are_read(self):
        root = temp_repo(self, {".gitignore": "ignored/\n"})
        write(root, {"ignored/requirements.txt": "a==1", "untracked/package-lock.json": "{"})
        osv = Osv({})
        self.assertEqual(scan_dependencies(root, fetch=osv), {"findings": [], "skipped": [], "errors": []})
        self.assertEqual(osv.queries, [])


class VulnerabilityTest(DependenciesTest):
    def test_findings(self):
        lock = npm_lock({"node_modules/lodash": {"version": "4.17.20", "dev": True, "license": "MIT"}, "node_modules/minimatch": {"version": "11.0.22", "license": "MIT"}})
        osv = Osv()
        result = self.scan({"web/package-lock.json": lock, "requirements.txt": "ecdsa==0.19.2\nflask==3.0.0\n"}, osv)
        shared = {"category": "security", "securitySeverityBasis": "cvss"}
        self.assertEqual(
            result["findings"],
            [
                {
                    **shared,
                    "file": "requirements.txt",
                    "line": 1,
                    "severity": "major",
                    "title": "Vulnerable dependency ecdsa 0.19.2: GHSA-wj6h-64fc-37mp",
                    "body": "Minerva timing attack on P-256 in python-ecdsa\nThe advisory names no fixed version.\nAlso known as CVE-2024-23342, PYSEC-2026-1325.",
                    "cvss": {"version": "3.1", "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", "score": 7.4},
                    "securitySeverity": "high",
                    "devOnly": False,
                    "relation": "unknown",
                },
                {
                    **shared,
                    "file": "web/package-lock.json",
                    "line": 9,
                    "severity": "minor",
                    "title": "Vulnerable dependency lodash 4.17.20: GHSA-35jh-r3h4-6jhm",
                    "body": "Command Injection in lodash\nFixed in 4.17.21.\nAlso known as CVE-2021-23337.\nThis is a development dependency.",
                    "cvss": {"version": "3.1", "vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", "score": 7.2},
                    "securitySeverity": "high",
                    "devOnly": True,
                    "relation": "unknown",
                },
                {
                    **shared,
                    "file": "web/package-lock.json",
                    "line": 14,
                    "severity": "minor",
                    "title": "Vulnerable dependency minimatch 11.0.22: GHSA-p9q2-3w37-w9wr",
                    "body": "minimatch: Superlinear Compile-Time CPU DoS in mergeRows via Repeated #mergeKeys Recomputation\nFixed in 11.0.25.\nAlso known as CVE-2026-162207.",
                    "cvss": {"version": "3.1", "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H", "score": 5.9},
                    "securitySeverity": "medium",
                    "devOnly": False,
                    "relation": "unknown",
                },
            ],
        )
        self.assertEqual((result["errors"], result["skipped"]), ([], [{"path": "requirements.txt", "reason": dependencies.NOT_JUDGED}, {"path": "Python dependencies", "reason": "their lock files record no licences, so these were not checked"}]))
        # Nothing but names and versions is sent.
        self.assertEqual(osv.queries[0][0], {"package": {"name": "ecdsa", "ecosystem": "PyPI"}, "version": "0.19.2"})
        self.assertEqual(len(osv.lookups), 4)

    def test_severity(self):
        for rating, severity, dev_severity in [("CRITICAL", "critical", "major"), ("HIGH", "major", "minor"), ("MODERATE", "minor", "minor"), ("LOW", "minor", "minor"), (None, "minor", "minor")]:
            record = {**RECORDS["GHSA-p9q2-3w37-w9wr"], "database_specific": {"severity": rating}}
            if not rating:
                del record["database_specific"]
            osv = Osv(records={"GHSA-p9q2-3w37-w9wr": record})
            for dev, expected in [(False, severity), (True, dev_severity)]:
                lock = npm_lock({"node_modules/minimatch": {"version": "11.0.22", "dev": dev, "license": "MIT"}})
                self.assertEqual([f["severity"] for f in self.scan({"package-lock.json": lock}, osv)["findings"]], [expected], rating)

    def test_a_package_version_is_reported_once_per_file(self):
        entry = {"version": "11.0.22", "license": "MIT"}
        lock = npm_lock({"node_modules/a/node_modules/minimatch": {**entry, "dev": True}, "node_modules/minimatch": entry, "node_modules/z/node_modules/minimatch": entry})
        osv = Osv()
        findings = self.scan({"a/package-lock.json": lock, "b/package-lock.json": lock}, osv)["findings"]
        # Not a development dependency, because one of the entries is not.
        self.assertEqual([(f["file"], f["line"]) for f in findings], [("a/package-lock.json", 14), ("b/package-lock.json", 14)])
        self.assertNotIn("development", findings[0]["body"])
        self.assertEqual((len(queried(osv)), osv.lookups), (1, ["GHSA-p9q2-3w37-w9wr"]))

    def test_records_without_a_summary_and_withdrawn_ones(self):
        osv = Osv({("PyPI", "a", "1"): {"vulns": [{"id": "PYSEC-1"}, {"id": "PYSEC-2"}]}}, {"PYSEC-1": {"details": "First line.\nSecond."}, "PYSEC-2": {"withdrawn": "2026-01-01T00:00:00Z"}})
        findings = self.scan({"requirements.txt": "a==1"}, osv)["findings"]
        self.assertEqual([f["body"] for f in findings], ["First line.\nThe advisory names no fixed version.\nThe advisory gives no severity rating."])

    def test_only_versions_of_the_package_are_given_as_fixed(self):
        ranges = [{"type": "GIT", "events": [{"fixed": "abc"}]}, *({"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": v}]} for v in ("1.5", "2.5"))]
        record = {"summary": "S", "affected": [{"package": {"ecosystem": "PyPI", "name": "A_b"}, "ranges": ranges}, {"package": {"ecosystem": "npm", "name": "a-b"}, "ranges": [{"events": [{"fixed": "9"}]}]}]}
        findings = self.scan({"requirements.txt": "a.b==1"}, Osv({("PyPI", "a-b", "1"): {"vulns": [{"id": "X-1"}]}}, {"X-1": record}))["findings"]
        self.assertEqual(findings[0]["body"], "S\nFixed in 1.5, 2.5.\nThe advisory gives no severity rating.")

    def test_at_most_200_advisories_are_looked_up(self):
        ids = [f"GHSA-{i:03}" for i in range(201)]
        osv = Osv({("PyPI", "a", "1"): {"vulns": [{"id": i} for i in ids]}}, {i: {"summary": "S"} for i in ids})
        result = self.scan({"requirements.txt": "a==1"}, osv)
        self.assertEqual(osv.lookups, ids[:200])
        self.assertIn({"path": "OSV.dev", "reason": "1 of 201 advisories were not looked up, because the limit is 200"}, result["skipped"])
        # The last one is still known to affect the package.
        self.assertEqual(len(result["findings"]), 201)
        self.assertEqual(result["findings"][200]["body"], UNREAD)
        self.assertEqual(result["findings"][200]["severity"], "major")

    def test_any_other_transport_counts_as_osv(self):
        online = dependencies.Source("OSV.dev", 10, 200)
        for fetch in (lambda url, body=None: b"", mock.Mock(), mock.Mock(source="a text")):
            self.assertEqual(dependencies.source_of(fetch), online)

    def test_a_source_of_its_own_has_its_own_limits_and_name(self):
        keys = [("npm", f"p{i}", "1.0.0") for i in range(5)]

        class Fetch:
            source = dependencies.Source("the shelf", batches=2, lookups=3)

            def __call__(self, url, body=None):
                if url != QUERY_URL:
                    raise KeyError("torn")
                return json.dumps({"results": [{"vulns": [{"id": q["package"]["name"]}]} for q in json.loads(body)["queries"]]}).encode()

        with mock.patch.object(dependencies, "MAX_QUERIES", 2):
            _, _, left_out, errors = dependencies._look_up(keys, Fetch())
        self.assertEqual(left_out, ["1 package versions were not fully looked up, because the limit is 2 requests of 2", "1 of 4 advisories were not looked up, because the limit is 3"])
        self.assertEqual(errors, ["The details of 3 of 4 advisories could not be read from the shelf: KeyError: 'torn'"])
        Fetch.__call__ = lambda self, url, body=None: b"{}"
        _, _, _, errors = dependencies._look_up(keys[:1], Fetch())
        self.assertEqual(errors, ["The shelf did not say which of 1 package versions are vulnerable: KeyError: 'results'"])

    def test_records_of_the_same_problem_are_one_finding(self):
        ghsa, pysec = RECORDS["GHSA-wj6h-64fc-37mp"], RECORDS["PYSEC-2026-1325"]
        # Made up: it shares only the CVE id, and is the one with the highest rating and a fix.
        third = {
            "id": "ECDSA-1",
            "aliases": ["CVE-2024-23342"],
            "database_specific": {"severity": "CRITICAL"},
            "affected": [{**ghsa["affected"][0], "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0.20"}]}]}],
        }
        records = {"GHSA-wj6h-64fc-37mp": ghsa, "PYSEC-2026-1325": pysec, "ECDSA-1": third}
        for ids in (list(records), list(records)[::-1]):
            osv = Osv({("PyPI", "ecdsa", "0.19.2"): {"vulns": [{"id": i} for i in ids]}}, records)
            [finding] = self.scan({"requirements.txt": "ecdsa==0.19.2"}, osv)["findings"]
            self.assertEqual((finding["severity"], finding["title"]), ("critical", "Vulnerable dependency ecdsa 0.19.2: GHSA-wj6h-64fc-37mp"))
            self.assertEqual(finding["body"], "Minerva timing attack on P-256 in python-ecdsa\nFixed in 0.20.\nAlso known as CVE-2024-23342, ECDSA-1, PYSEC-2026-1325.")
            # The known alias is looked up last.
            self.assertEqual(osv.lookups, ["GHSA-wj6h-64fc-37mp", "ECDSA-1", "PYSEC-2026-1325"])

        # Without a GHSA id, the first id is in the title. The aliases can also link records that do not name each other.
        records = {"B-1": {"summary": "B"}, "C-1": {"summary": "C"}, "D-1": {"aliases": ["C-1", "B-1"]}}
        osv = Osv({("PyPI", "a", "1"): {"vulns": [{"id": i} for i in records]}}, records)
        [finding] = self.scan({"requirements.txt": "a==1"}, osv)["findings"]
        self.assertEqual((finding["title"], finding["body"]), ("Vulnerable dependency a 1: B-1", "B\nThe advisory names no fixed version.\nThe advisory gives no severity rating.\nAlso known as C-1, D-1."))

    def test_unrelated_advisories_of_a_package_are_separate_findings(self):
        lodash = RECORDS["GHSA-35jh-r3h4-6jhm"]
        records = {"GHSA-35jh-r3h4-6jhm": lodash, "GHSA-29mw-wpgm-hmr9": {**lodash, "id": "GHSA-29mw-wpgm-hmr9", "aliases": ["CVE-2020-28500"], "database_specific": {"severity": "MODERATE"}}}
        osv = Osv({("npm", "lodash", "4.17.20"): {"vulns": [{"id": i} for i in records]}}, records)
        findings = self.scan({"package-lock.json": npm_lock({"node_modules/lodash": {"version": "4.17.20", "license": "MIT"}})}, osv)["findings"]
        self.assertEqual([(f["title"][-19:], f["severity"]) for f in findings], [("GHSA-29mw-wpgm-hmr9", "minor"), ("GHSA-35jh-r3h4-6jhm", "major")])

    def test_the_limit_goes_to_different_problems_first(self):
        records = {f"GHSA-{i:03}": {"summary": "S", "aliases": [f"PYSEC-{i:03}"], "database_specific": {"severity": "LOW"}} for i in range(150)} | {f"PYSEC-{i:03}": {} for i in range(150)} | {"Z-1": {"summary": "Z"}}
        osv = Osv({("PyPI", "a", "1"): {"vulns": [{"id": i} for i in records]}}, records)
        result = self.scan({"requirements.txt": "a==1"}, osv)
        self.assertEqual((len(osv.lookups), len(result["findings"])), (200, 151))
        self.assertEqual([f["body"] for f in result["findings"] if UNREAD in f["body"]], [])
        self.assertIn("101 of 301 advisories were not looked up, because the limit is 200", [s["reason"] for s in result["skipped"]])

    def test_malicious_packages_are_critical(self):
        batch = {("npm", "flatmap-stream", "0.1.1"): {"vulns": [{"id": "MAL-2025-20690"}]}, ("PyPI", "a", "1"): {"vulns": [{"id": "GHSA-1"}]}}
        records = {"MAL-2025-20690": RECORDS["MAL-2025-20690"], "GHSA-1": {"summary": "S", "aliases": ["MAL-1"], "database_specific": {"severity": "LOW"}}}
        for dev in (False, True):
            files = {"package-lock.json": npm_lock({"node_modules/flatmap-stream": {"version": "0.1.1", "dev": dev, "license": "MIT"}}), "requirements.txt": "a==1"}
            findings = self.scan(files, Osv(batch, records))["findings"]
            self.assertEqual([(f["severity"], f["title"]) for f in findings], [("critical", "Malicious package flatmap-stream 0.1.1: MAL-2025-20690"), ("critical", "Malicious package a 1: GHSA-1")])
            self.assertIn("Malicious code in flatmap-stream (npm)", findings[0]["body"])
        # The id is enough when the details cannot be read.
        result = self.scan(files, Osv(batch, {}))
        self.assertEqual([f["severity"] for f in result["findings"]], ["critical", "major"])

    def test_batches_and_pages(self):
        osv = Osv({})
        self.scan({"requirements.txt": "".join(f"a{i}==1\n" for i in range(1001))}, osv)
        self.assertEqual([len(queries) for queries in osv.queries], [1000, 1])

        def paged(url, body=None):
            if body is None:
                return b'{"summary": "S"}'
            token = json.loads(body)["queries"][0].get("page_token")
            return json.dumps({"results": [{"vulns": [{"id": f"X-{token}"}], **({} if token else {"next_page_token": "2"})}]}).encode()

        findings = self.scan({"requirements.txt": "a==1"}, paged)["findings"]
        self.assertEqual([f["title"][-6:] for f in findings], ["1: X-2", "X-None"])

    def test_a_network_failure_keeps_what_is_known(self):
        lock = npm_lock({"node_modules/lodash": {"version": "4.17.20", "license": "GPL-3.0"}, "node_modules/minimatch": {"version": "11.0.22", "license": "MIT"}})

        def down(url, body=None):
            raise urllib.error.URLError("no route")

        result = self.scan({"package-lock.json": lock}, down)
        self.assertEqual([f["title"] for f in result["findings"]], ["Dependency licence to check: lodash 4.17.20 (GPL-3.0)"])
        self.assertEqual(result["errors"], ["OSV.dev did not say which of 1 package versions are vulnerable: URLError: <urlopen error no route>"] * 2)

        osv = Osv(records={"GHSA-35jh-r3h4-6jhm": RECORDS["GHSA-35jh-r3h4-6jhm"]})
        result = self.scan({"package-lock.json": lock}, osv)
        self.assertEqual([f["severity"] for f in result["findings"]], ["minor", "major", "major"])
        self.assertEqual(result["errors"], ["The details of 1 of 2 advisories could not be read from OSV.dev: KeyError: 'GHSA-p9q2-3w37-w9wr'"])

    def test_one_package_that_osv_refuses_does_not_hide_the_others(self):
        def fetch(url, body=None):
            if body is None:
                return b'{"database_specific": {"severity": "HIGH"}}'
            queries = json.loads(body)["queries"]
            asked.append(len(queries))
            if any(q["package"]["name"] == "p0000" for q in queries):
                raise urllib.error.HTTPError(url, 500, "string property too long to index", {}, None)
            return json.dumps({"results": [{"vulns": [{"id": "GHSA-1"}]} if q["package"]["name"] in ("p0700", "p1400") else {} for q in queries]}).encode()

        asked = []
        result = self.scan({"requirements.txt": "".join(f"p{i:04}==1\n" for i in range(1500))}, fetch)
        self.assertEqual(asked, [1000, 500, 500, 500])
        self.assertEqual([f["line"] for f in result["findings"]], [701, 1401])
        self.assertEqual(len(result["errors"]), 1)
        self.assertIn("which of 500 package versions", result["errors"][0])

    def test_a_failed_lookup_does_not_stop_the_others(self):
        ids = [f"GHSA-{i:02}" for i in range(20)]
        batch = {("PyPI", "a", "1"): {"vulns": [{"id": i} for i in ids]}}
        critical = {"summary": "S", "database_specific": {"severity": "CRITICAL"}}
        osv = Osv(batch, {i: critical for i in ids if i != "GHSA-01"})
        result = self.scan({"requirements.txt": "a==1"}, osv)
        self.assertEqual([f["severity"] for f in result["findings"]], ["critical", "major", *["critical"] * 18])
        self.assertEqual((result["findings"][1]["body"], len(osv.lookups)), (UNREAD, 20))
        # When OSV is down, not every one has to run into the timeout.
        osv = Osv(batch, {})
        result = self.scan({"requirements.txt": "a==1"}, osv)
        self.assertEqual((len(osv.lookups), [f["severity"] for f in result["findings"]]), (5, ["major"] * 20))
        self.assertIn("The details of 5 of 20 advisories could not be read from OSV.dev, and 15 more were not tried: ", result["errors"][0])

    def test_an_unread_advisory_is_major_also_for_development(self):
        lock = npm_lock({"node_modules/minimatch": {"version": "11.0.22", "dev": True, "license": "MIT"}})
        [finding] = self.scan({"package-lock.json": lock}, Osv(records={}))["findings"]
        self.assertEqual((finding["severity"], finding["body"]), ("major", UNREAD + "\nThis is a development dependency."))

    def test_the_number_of_requests_has_a_limit(self):
        osv = Osv({})
        counts = []
        with mock.patch.object(dependencies, "MAX_QUERIES", 10):
            result = self.scan({"requirements.txt": "".join(f"a{i}==1\n" for i in range(105))}, osv, on_lookup=counts.append)
        self.assertEqual((len(osv.queries), len(queried(osv)), counts), (10, 100, [100]))
        self.assertIn({"path": "OSV.dev", "reason": "5 package versions were not fully looked up, because the limit is 10 requests of 10"}, result["skipped"])

        def endless(url, body=None):
            asked.append(url)
            return json.dumps({"results": [{"next_page_token": str(len(asked) % 2 + 1)}]}).encode()

        asked = []
        self.scan({"requirements.txt": "a==1"}, endless)
        self.assertEqual(len(asked), 10)

    def test_a_malformed_answer_is_an_error(self):
        good = json.dumps({"results": [{"vulns": [{"id": "X-1"}]}]}).encode()
        for answer in [b"", b"<html>", b"[]", b"{}", b'{"results": []}', b'{"results": [1]}', b'{"results": [{"vulns": [{"id": "../x"}]}]}', b'{"results": [{"vulns": [{"id": 5}]}]}', b"[" * 100_000]:
            result = self.scan({"requirements.txt": "a==1"}, lambda url, body=None: answer)
            self.assertEqual((result["findings"], len(result["errors"])), ([], 1), answer[:60])
        for answer in [b"", b"[]", b'{"affected": 1}', b'{"summary": 5}', b'{"database_specific": {"severity": 1}}', b'{"aliases": [1]}']:
            result = self.scan({"requirements.txt": "a==1"}, lambda url, body=None: good if body else answer)
            self.assertEqual((len(result["findings"]), len(result["errors"])), (1, 1), answer)

    def test_text_from_osv_is_cleaned_and_cut(self):
        record = {
            "summary": "a\x1b\u202e\r\nb" + "s" * 3_000_000,
            "aliases": [f"CVE-{i}" for i in range(5000)] + ["bad\nalias", "x" * 101],
            "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "npm", "name": "n" * 214}, "ranges": [{"type": "SEMVER", "events": [{"fixed": "1\n# x" + "9" * 5000}]}]}],
        }
        lock = npm_lock({"node_modules/" + "n" * 214: {"version": "1.0.0", "license": "\ud800\x1b" + "l" * 300}})
        findings = self.scan({"package-lock.json": lock}, Osv({("npm", "n" * 214, "1.0.0"): {"vulns": [{"id": "GHSA-1"}]}}, {"GHSA-1": record}))["findings"]
        self.assertEqual(len(findings), 2)
        for finding in findings:
            self.assertEqual(len(finding["title"]), 200)
            self.assertLessEqual(len(finding["body"]), 2000)
            self.assertNotRegex(finding["title"] + finding["body"].replace("\n", ""), "[\x00-\x1f\u202e\ud800]")
        self.assertTrue(findings[1]["title"].endswith("…: GHSA-1"))
        lines = findings[1]["body"].split("\n")
        self.assertEqual([line[:14] for line in lines], ["a    bssssssss", "Fixed in 1 # x", "Also known as "])
        self.assertTrue(all("…" in line for line in lines))

    def test_offline(self):
        def refuse(url, body=None):
            raise AssertionError("asked the network")

        result = self.scan({"requirements.txt": "ecdsa==0.19.2"}, refuse, offline=True)
        self.assertEqual((result["findings"], result["errors"]), ([], []))
        self.assertIn({"path": "OSV.dev", "reason": "offline, so known vulnerabilities were not looked up"}, result["skipped"])


class SecuritySeverityTest(DependenciesTest):
    BASE = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8

    def finding(self, *vectors, label=None, dev=False):
        """The finding for one advisory with these vectors and this label."""
        record = {"summary": "S", "severity": [{"type": "CVSS_V3", "score": vector} for vector in vectors], "database_specific": {"severity": label}}
        return self.scan_records({"GHSA-1": record}, dev)["findings"][0]

    def scan_records(self, records, dev=False):
        lock = npm_lock({"node_modules/a": {"version": "1.0.0", "dev": dev, "license": "MIT"}})
        result = self.scan({"package-lock.json": lock}, Osv({("npm", "a", "1.0.0"): {"vulns": [{"id": i} for i in records]}}, records))
        self.assertEqual(result["errors"], [])
        return result

    def security(self, finding):
        return finding["cvss"] and finding["cvss"]["score"], finding["securitySeverity"], finding["securitySeverityBasis"]

    def test_the_bands_of_the_score(self):
        for metrics, score, severity in [
            # The lowest score above 0.0 that any vector has: 0.1 cannot be reached.
            ("AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6, "low"),
            ("AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L", 3.9, "low"),
            ("AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:N/A:N", 4.0, "medium"),
            ("AV:N/AC:L/PR:H/UI:R/S:C/C:H/I:L/A:N", 6.9, "medium"),
            ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:L", 7.0, "high"),
            ("AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:L", 8.9, "high"),
            ("AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H", 9.0, "critical"),
            ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),
        ]:
            vector = f"CVSS:3.1/{metrics}"
            # The label does not matter then.
            finding = self.finding(vector, label="LOW")
            self.assertEqual(finding["cvss"], {"version": "3.1", "vector": vector, "score": score})
            self.assertEqual((finding["securitySeverity"], finding["securitySeverityBasis"], finding["severity"]), (severity, "cvss", "minor"), metrics)

    def test_a_score_of_zero_is_in_no_band(self):
        self.assertEqual(self.security(self.finding("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", label="LOW")), (0.0, None, "cvss"))

    def test_version_3_0_and_optional_metrics(self):
        for version, more in [("3.0", ""), ("3.1", "/E:P/RL:O/RC:C"), ("3.0", "/MAV:L/CR:H")]:
            vector = f"CVSS:{version}/{self.BASE}{more}"
            self.assertEqual(self.finding(vector)["cvss"], {"version": version, "vector": vector, "score": 9.8})

    def test_without_a_vector_that_can_be_scored_the_label_counts(self):
        version_4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        malformed = [f"CVSS:3.1/{self.BASE}/X:Y", f"CVSS:3.1/{self.BASE[:-1]}Z", f"CVSS:3.2/{self.BASE}", self.BASE, "CVSS:3.1/", "9.8", "", 9.8, None, [], f"CVSS:3.1/{self.BASE}" + "/E:P" * 100]
        for vectors in [(), (version_4,), *((vector,) for vector in malformed)]:
            self.assertEqual(self.security(self.finding(*vectors, label="MODERATE")), (None, "medium", "advisory-label"), vectors)
            self.assertEqual(self.security(self.finding(*vectors)), (None, None, "none"), vectors)
        self.assertEqual(self.security(self.finding(version_4, f"CVSS:3.1/{self.BASE}", "CVSS:3.0/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L")), (9.8, "critical", "cvss"))

    def test_labels(self):
        for label, severity in {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "moderate": "medium", "LOW": "low"}.items():
            self.assertEqual(self.security(self.finding(label=label)), (None, severity, "advisory-label"))
        self.assertEqual(self.security(self.finding(label="UNKNOWN")), (None, None, "none"))

    def test_no_or_malformed_severity_data(self):
        for record in [{}, {"severity": None}, {"severity": "CVSS:3.1"}, {"severity": [1, {}]}, {"severity": {"score": "x"}}]:
            [finding] = self.scan_records({"GHSA-1": {"summary": "S", **record}})["findings"]
            self.assertEqual((self.security(finding), finding["severity"]), ((None, None, "none"), "minor"))

    def test_only_the_three_levels_are_lowered_for_development(self):
        for label, expected in {"CRITICAL": ("critical", "major"), "HIGH": ("major", "minor")}.items():
            for vectors in [(f"CVSS:3.1/{self.BASE}",), ()]:
                used, dev = self.finding(*vectors, label=label), self.finding(*vectors, label=label, dev=True)
                self.assertEqual((used["severity"], dev["severity"], used["devOnly"], dev["devOnly"]), (*expected, False, True))
                self.assertEqual(self.security(used), self.security(dev))

    def test_an_unread_advisory_has_none(self):
        lock = npm_lock({"node_modules/minimatch": {"version": "11.0.22", "license": "MIT"}})
        [finding] = self.scan({"package-lock.json": lock}, Osv(records={}))["findings"]
        self.assertEqual((self.security(finding), finding["severity"]), ((None, None, "none"), "major"))

    def test_the_severity_is_that_of_the_advisory_in_the_title(self):
        # As the reviewer had it: one problem that two databases score differently.
        def record(metrics, label, alias):
            return {"summary": "S", "aliases": [alias], "severity": [{"type": "CVSS_V3", "score": f"CVSS:3.1/{metrics}"}], "database_specific": {"severity": label}}

        [finding] = self.scan_records({"GHSA-1": record("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "MODERATE", "CVE-1"), "PYSEC-1": record(self.BASE, None, "CVE-1")})["findings"]
        self.assertTrue(finding["title"].endswith(": GHSA-1"))
        self.assertEqual((self.security(finding), finding["severity"]), ((5.3, "medium", "cvss"), "minor"))
        # Another one counts when that one has neither a score nor a label.
        [finding] = self.scan_records({"GHSA-1": {"summary": "S", "aliases": ["CVE-1"]}, "PYSEC-1": record(self.BASE, None, "CVE-1")})["findings"]
        self.assertEqual(self.security(finding), (9.8, "critical", "cvss"))

    def test_a_vector_of_the_affected_package_counts(self):
        def affected(name, metrics):
            return {"package": {"name": name, "ecosystem": "npm"}, "severity": [{"type": "CVSS_V3", "score": f"CVSS:3.1/{metrics}"}]}

        low = "AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L"
        for entries, expected in [([affected("a", self.BASE)], (9.8, "critical", "cvss")), ([affected("b", self.BASE), affected("a", low)], (3.9, "low", "cvss")), ([affected("b", self.BASE)], (None, "low", "advisory-label"))]:
            [finding] = self.scan_records({"GHSA-1": {"summary": "S", "affected": entries, "database_specific": {"severity": "LOW"}}})["findings"]
            self.assertEqual(self.security(finding), expected)

    def test_merged_advisories_have_the_score_of_the_first_one_and_others_their_own(self):
        def record(metrics, *aliases, label=None):
            return {"summary": "S", "aliases": aliases, "severity": [{"type": "CVSS_V3", "score": f"CVSS:3.1/{metrics}"}] if metrics else [], "database_specific": {"severity": label}}

        low = "AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L"
        records = {"GHSA-1": record(low, "CVE-1"), "GHSA-2": record(low), "GHSA-3": record(None, "CVE-3", label="LOW"), "PYSEC-1": record(self.BASE, "CVE-1"), "PYSEC-3": record(None, "CVE-3", label="HIGH")}
        first, second, third = self.scan_records(records)["findings"]
        self.assertEqual([self.security(f) for f in (first, second, third)], [(3.9, "low", "cvss"), (3.9, "low", "cvss"), (None, "low", "advisory-label")])
        self.assertIn("Also known as CVE-1, PYSEC-1.", first["body"])

    def test_the_summary_counts_each_package_version_once_by_its_highest_severity(self):
        names = {"a": ["GHSA-L", "GHSA-C"], "b": ["GHSA-M"], "c": ["GHSA-N"], "d": ["GHSA-N", "GHSA-L"], "e": [], "f": ["GHSA-H"]}
        records = {f"GHSA-{label[:1]}": {"summary": "S", "database_specific": {"severity": label}} for label in ("LOW", "CRITICAL", "MODERATE", "HIGH")} | {"GHSA-N": {"summary": "S"}}
        osv = Osv({("PyPI", name, "1"): {"vulns": [{"id": i} for i in ids]} for name, ids in names.items()}, records)
        pins = "".join(f"{name}==1\n" for name in names)
        files = {"requirements.txt": pins, "x/requirements.txt": pins}
        relations = {"packagesByRelation": {"direct": 0, "transitive": 0, "unknown": 6}, "vulnerablePackagesByRelation": {"direct": 0, "transitive": 0, "unknown": 5}}
        self.assertEqual(self.scan(files, osv)["summary"], {"vulnerablePackages": {"critical": 1, "high": 1, "medium": 1, "low": 1, "null": 1}, **relations})
        # Nobody knows without a lookup.
        self.assertNotIn("summary", self.scan(files, osv, offline=True))


def toml_package(name, version, rest=""):
    return f'[[package]]\nname = "{name}"\nversion = "{version}"\n{rest}\n'


PYPI = 'source = { registry = "https://pypi.org/simple" }\n'
TRUNCATED = "the dependency graph was truncated, because it is too large, so it is not listed which packages bring in the others"
UNREADABLE = "the dependency graph could not be read, so it is not listed which packages bring in the others"


class RelationTest(DependenciesTest):
    """The projects of the first tests need a, b and, for development, tool. Both a and b need shared, each needs a version of twice of its own, and tool needs helper."""

    EXPECTED = {
        ("a", "1.0.0"): ("direct",),
        ("b", "1.0.0"): ("direct",),
        ("tool", "1.0.0"): ("direct",),
        ("shared", "1.0.0"): ("transitive", ["a@1.0.0", "b@1.0.0"], 0, ["a@1.0.0", "shared@1.0.0"], 0),
        ("deep", "1.0.0"): ("transitive", ["a@1.0.0", "b@1.0.0"], 0, ["a@1.0.0", "shared@1.0.0", "deep@1.0.0"], 0),
        ("twice", "1.0.0"): ("transitive", ["a@1.0.0"], 0, ["a@1.0.0", "twice@1.0.0"], 0),
        ("twice", "2.0.0"): ("transitive", ["b@1.0.0"], 0, ["b@1.0.0", "twice@2.0.0"], 0),
        ("helper", "1.0.0"): ("transitive", ["tool@1.0.0"], 0, ["tool@1.0.0", "helper@1.0.0"], 0),
    }

    def relations(self, files, problems=()):
        """The relation, introducedBy, introducedByMore, path and pathMore of each package, as far as it has them."""
        found = {}

        def related(packages, graph):
            result = real(packages, graph)
            for package in result:
                fields = dependencies._relation_fields(package)
                found[package.name, package.version] = tuple([f"{p['name']}@{p['version']}" for p in value] if isinstance(value, list) else value for value in fields.values())
            return result

        real = dependencies._related
        with mock.patch.object(dependencies, "_related", related):
            result = self.scan(files, offline=True)
        self.assertEqual([s["reason"] for s in result["skipped"] if "graph" in s["reason"] and s["reason"] != dependencies.NOT_JUDGED], list(problems))
        return found

    def unknown(self, packages=EXPECTED):
        return dict.fromkeys(packages, ("unknown",))

    def test_package_lock(self):
        def entry(version="1.0.0", **more):
            return {"version": version, "resolved": "https://registry.npmjs.org/x.tgz", "license": "MIT", **more}

        packages = {
            "node_modules/a": entry(dependencies={"shared": "^1.0.0", "twice": "^1.0.0"}),
            "node_modules/b": entry(dependencies={"twice": "^2.0.0"}, peerDependencies={"shared": "1", "tool": "1"}, peerDependenciesMeta={"tool": {"optional": True}}),
            "node_modules/b/node_modules/twice": entry("2.0.0"),
            "node_modules/deep": entry(optionalDependencies={"not-installed": "1"}),
            "node_modules/helper": entry(dev=True),
            "node_modules/shared": entry(dependencies={"deep": "1"}),
            "node_modules/tool": entry(dev=True, dependencies={"helper": "1"}),
            "node_modules/twice": entry(),
        }
        lock = {"lockfileVersion": 3, "packages": {"": {"name": "app", "dependencies": {"a": "1", "b": "1"}, "devDependencies": {"tool": "1"}}, **packages}}
        self.assertEqual(self.relations({"package-lock.json": json.dumps(lock)}), self.EXPECTED)

    def test_package_lock_version_1(self):
        tree = {
            "a": {"version": "1.0.0", "requires": {"shared": "1", "twice": "1"}},
            "b": {"version": "1.0.0", "requires": {"shared": "1", "twice": "2"}, "dependencies": {"twice": {"version": "2.0.0"}}},
            "deep": {"version": "1.0.0"},
            "helper": {"version": "1.0.0", "dev": True},
            "shared": {"version": "1.0.0", "requires": {"deep": "1"}},
            "tool": {"version": "1.0.0", "dev": True, "requires": {"helper": "1"}},
            "twice": {"version": "1.0.0"},
        }
        lock = json.dumps({"lockfileVersion": 1, "requires": True, "dependencies": tree})
        manifest = json.dumps({"dependencies": {"a": "1", "b": "1"}, "devDependencies": {"tool": "1"}})
        self.assertEqual(self.relations({"x/package-lock.json": lock, "x/package.json": manifest}), self.EXPECTED)
        # The manifest of another folder, or a malformed one, tells nothing.
        for other in ({"package.json": manifest}, {"x/package.json": "{"}):
            self.assertEqual(self.relations({"x/package-lock.json": lock, **other}), self.unknown())

    def test_npm_folders_workspaces_and_aliases(self):
        packages = {
            "": {"dependencies": {"alias": "npm:real@1", "ws": "*"}},
            "packages/ws": {"dependencies": {"x": "2", "y": "1"}},
            "packages/ws/node_modules/x": {"version": "2.0.0", "dependencies": {"z": "2"}},
            "packages/ws/node_modules/z": {"version": "2.0.0"},
            "node_modules/ws": {"resolved": "packages/ws", "link": True},
            "node_modules/alias": {"name": "real", "version": "1.0.0", "dependencies": {"x": "1"}},
            "node_modules/x": {"version": "1.0.0", "dependencies": {"z": "1"}},
            "node_modules/y": {"version": "1.0.0"},
            "node_modules/z": {"version": "1.0.0"},
            "node_modules/unneeded": {"version": "1.0.0"},
        }
        expected = {
            ("real", "1.0.0"): ("direct",),
            ("x", "2.0.0"): ("direct",),
            ("y", "1.0.0"): ("direct",),
            ("x", "1.0.0"): ("transitive", ["real@1.0.0"], 0, ["real@1.0.0", "x@1.0.0"], 0),
            ("z", "1.0.0"): ("transitive", ["real@1.0.0"], 0, ["real@1.0.0", "x@1.0.0", "z@1.0.0"], 0),
            ("z", "2.0.0"): ("transitive", ["x@2.0.0"], 0, ["x@2.0.0", "z@2.0.0"], 0),
            ("unneeded", "1.0.0"): ("unknown",),
        }
        self.assertEqual(self.relations({"package-lock.json": json.dumps({"packages": packages})}), expected)

    def test_a_link_ends_the_search_for_a_package(self):
        packages = {
            "": {"dependencies": {"other": "1"}, "workspaces": ["packages/*"]},
            "node_modules/other": {"version": "1.0.0", "dependencies": {"foo": "1"}},
            "node_modules/foo": {"version": "1.0.0"},
            "node_modules/a": {"resolved": "packages/a", "link": True},
            "packages/a": {"version": "1.0.0", "dependencies": {"foo": "2"}},
            "packages/a/node_modules/foo": {"resolved": "packages/foo", "link": True},
            "packages/foo": {"version": "2.0.0"},
        }
        found = self.relations({"package-lock.json": json.dumps({"packages": packages})})
        self.assertEqual(found, {("other", "1.0.0"): ("direct",), ("foo", "1.0.0"): ("transitive", ["other@1.0.0"], 0, ["other@1.0.0", "foo@1.0.0"], 0)})

    def test_packages_that_nothing_needs_are_unknown(self):
        packages = {"node_modules/a": {"version": "1.0.0"}, "node_modules/b": {"version": "1.0.0", "extraneous": True}}
        self.assertEqual({r for r in self.relations({"package-lock.json": json.dumps({"packages": {"": {"name": "x"}, **packages}})}).values()}, {("unknown",)})
        packages["node_modules/a"]["dependencies"] = {"b": "1"}
        found = self.relations({"package-lock.json": json.dumps({"packages": {"": {"dependencies": {"a": "1"}}, **packages}})})
        self.assertEqual(found, {("a", "1.0.0"): ("direct",), ("b", "1.0.0"): ("unknown",)})

    def test_a_manifest_that_does_not_name_all_proves_only_what_it_names(self):
        poetry = toml_package("a", "1.0.0", '[package.dependencies]\nb = "*"') + toml_package("b", "1.0.0")
        for project, a, b in [
            ("dynamic = ['dependencies']\n", "unknown", "unknown"),
            ("dynamic = ['optional-dependencies']\ndependencies = ['a']\n", "direct", "unknown"),
            ("dynamic = ['version']\ndependencies = ['a']\n", "direct", "transitive"),
            ("dynamic = ['dependencies']\n[tool.poetry.dependencies]\na = '*'\n", "direct", "transitive"),
        ]:
            found = self.relations({"poetry.lock": poetry, "pyproject.toml": f"[project]\nname = 'x'\n{project}"})
            self.assertEqual((found["a", "1.0.0"][0], found["b", "1.0.0"][0]), (a, b), project)
        # An old lock file, of which no version fits.
        lock = toml_package("a", "1.0.0") + toml_package("a", "2.0.0") + toml_package("c", "1.0.0")
        found = self.relations({"poetry.lock": lock, "pyproject.toml": "[project]\ndependencies = ['a>=3', 'c']\n"})
        self.assertEqual(found, {("a", "1.0.0"): ("unknown",), ("a", "2.0.0"): ("unknown",), ("c", "1.0.0"): ("direct",)})
        pipenv = json.dumps({"default": {"a": {"version": "==1.0.0"}, "b": {"version": "==1.0.0"}}})
        for more, b in [("", "transitive"), ("app = {path = '.', editable = true}\n", "unknown"), ("app = {file = 'x.whl'}\n", "unknown"), ("gone = '*'\n", "unknown")]:
            self.assertEqual(self.relations({"Pipfile.lock": pipenv, "Pipfile": f"[packages]\na = '*'\n{more}"}), {("a", "1.0.0"): ("direct",), ("b", "1.0.0"): (b,)}, more)

    def test_layered_compiled_requirements(self):
        header = "# This file is autogenerated by pip-compile\n"
        base = header + "asgiref==3.7\n    # via django\ndjango==4.2\n    # via -r requirements.in\n"
        dev = header + "asgiref==3.7\n    # via\n    #   -r requirements.txt\n    #   django\ndjango==4.2\n    # via -r requirements.txt\npytest==8.0\n    # via -r dev.in\n"
        files = {"requirements.in": "django\n", "requirements.txt": base, "dev.in": "-r requirements.txt\npytest\n", "requirements-dev.txt": dev}
        components = sbom.build_sbom(temp_repo(self, files))["components"]
        self.assertEqual({(c["file"], c["name"]): c["relation"] for c in components}, {
            ("requirements.txt", "asgiref"): "transitive", ("requirements.txt", "django"): "direct",
            ("requirements-dev.txt", "asgiref"): "unknown", ("requirements-dev.txt", "django"): "unknown", ("requirements-dev.txt", "pytest"): "direct",
        })  # fmt: skip
        # The source can be written as seen from the root, or not be there.
        nested = {"deps/requirements.txt": header + "a==1  # via -r deps/base.in\nb==1  # via -r gone.in\nc==1  # via app (setup.py)\n", "deps/base.in": "A>=1  # x\n"}
        self.assertEqual([r[0] for r in self.relations(nested).values()], ["direct", "unknown", "unknown"])
        # pyproject.toml next to it is proof too.
        self.assertEqual([r[0] for r in self.relations({**nested, "deps/pyproject.toml": "[project]\ndependencies = ['c']\n"}).values()], ["direct", "unknown", "direct"])

    def test_a_private_package_is_told_from_the_public_one_with_its_version(self):
        packages = {"": {"dependencies": {"a": "1", "b": "1"}}, "node_modules/a": {"version": "1.0.0"}, "node_modules/b": {"version": "1.0.0", "dependencies": {"a": "1"}}, "node_modules/b/node_modules/a": {"version": "1.0.0", "resolved": "https://npm.example.com/a.tgz"}}
        findings = self.scan({"package-lock.json": json.dumps({"packages": packages}, indent=1)}, offline=True)["findings"]
        self.assertEqual([(f["title"].split()[4], f["relation"]) for f in findings], [("a", "direct"), ("b", "direct"), ("a", "transitive")])

    def test_poetry_lock(self):
        def needs(**names):
            return "[package.dependencies]\n" + "".join(f"{name} = {value}\n" for name, value in names.items())

        lock = "".join(
            [
                toml_package("a", "1.0.0", needs(Shared='">=1,<2"', twice='">=1.0,<2.0"')),
                toml_package("b", "1.0.0", needs(shared='{version = "*", markers = "x"}', twice='[{version = "^2.0", markers = "x"}, {version = ">=2,<3 || >4", markers = "y"}]', tool='{version = "*", optional = true}') + '[package.extras]\nall = ["tool (>=1)"]\n'),
                toml_package("deep", "1.0.0"),
                toml_package("helper", "1.0.0", 'groups = ["dev"]'),
                toml_package("shared", "1.0.0", needs(deep='"*"')),
                toml_package("tool", "1.0.0", 'groups = ["dev"]\n' + needs(helper='"*"')),
                toml_package("twice", "1.0.0"),
                toml_package("twice", "2.0.0"),
            ]
        )
        manifest = "[tool.poetry.dependencies]\npython = '^3.11'\nA = '^1'\nb = {version = '1'}\n[tool.poetry.group.dev.dependencies]\ntool = '*'\n"
        self.assertEqual(self.relations({"poetry.lock": lock, "pyproject.toml": manifest}), self.EXPECTED)
        project = "[project]\ndependencies = ['a>=1', 'B (>=1) ; python_version > \"3\"']\n[dependency-groups]\ndev = ['tool', {include-group = 'x'}]\n"
        self.assertEqual(self.relations({"poetry.lock": lock, "pyproject.toml": project}), self.EXPECTED)
        self.assertEqual(self.relations({"poetry.lock": lock}), self.unknown())
        # The extra makes b need tool, and so helper.
        found = self.relations({"poetry.lock": lock, "pyproject.toml": "[project]\ndependencies = ['b[all]==1.0']\n"})
        self.assertEqual(found["helper", "1.0.0"], ("transitive", ["b@1.0.0"], 0, ["b@1.0.0", "tool@1.0.0", "helper@1.0.0"], 0))
        self.assertEqual(found["a", "1.0.0"], ("unknown",))
        # Of several versions, the constraint tells which one is direct, if it can be understood.
        for constraint, expected in {">=2": ("unknown", "direct"), "*": ("direct", "direct"), "@ https://x": ("unknown", "unknown")}.items():
            found = self.relations({"poetry.lock": lock, "pyproject.toml": f"[project]\ndependencies = ['twice {constraint}']\n"})
            self.assertEqual((found["twice", "1.0.0"][0], found["twice", "2.0.0"][0]), expected, constraint)

    def test_uv_lock(self):
        def needs(*names):
            return PYPI + "dependencies = [" + ", ".join(f"{{ {name} }}" for name in names) + "]\n"

        project = toml_package("app", "0.1.0", 'source = { virtual = "." }\ndependencies = [{ name = "a" }]\n[package.optional-dependencies]\nx = [{ name = "b" }]\n[package.dev-dependencies]\ndev = [{ name = "tool" }]')
        packages = [
            toml_package("a", "1.0.0", needs('name = "shared"', 'name = "twice", version = "1.0.0", source = { registry = "https://pypi.org/simple" }')),
            toml_package("b", "1.0.0", needs('name = "shared"', 'name = "twice", version = "2.0.0"') + '[package.optional-dependencies]\nall = [{ name = "tool" }]\n'),
            toml_package("deep", "1.0.0", PYPI),
            toml_package("helper", "1.0.0", PYPI),
            toml_package("shared", "1.0.0", needs('name = "deep"')),
            toml_package("tool", "1.0.0", needs('name = "helper"')),
            toml_package("twice", "1.0.0", PYPI),
            toml_package("twice", "2.0.0", PYPI),
        ]
        self.assertEqual(self.relations({"uv.lock": project + "".join(packages)}), self.EXPECTED)
        self.assertEqual(self.relations({"uv.lock": "".join(packages)}), self.unknown())
        # A member of the workspace that no other one names is not a dependency.
        members = '[manifest]\nmembers = ["app", "lib"]\n' + project + toml_package("lib", "0.1.0", 'source = { editable = "lib" }\ndependencies = [{ name = "deep" }, { name = "b", extra = ["all"] }]')
        found = self.relations({"uv.lock": members + "".join(packages)})
        self.assertEqual((found["lib", "0.1.0"], found["deep", "1.0.0"]), (("unknown",), ("direct",)))
        self.assertEqual(found["helper", "1.0.0"], ("transitive", ["tool@1.0.0", "b@1.0.0"], 0, ["tool@1.0.0", "helper@1.0.0"], 0))

    def test_pipfile_lock(self):
        lock = json.dumps({"default": {name: {"version": "==1.0.0"} for name in ("a", "shared")}, "develop": {name: {"version": "==1.0.0"} for name in ("helper", "tool")}})
        expected = {("a", "1.0.0"): ("direct",), ("shared", "1.0.0"): ("transitive",), ("helper", "1.0.0"): ("transitive",), ("tool", "1.0.0"): ("direct",)}
        self.assertEqual(self.relations({"Pipfile.lock": lock, "Pipfile": "[packages]\nA = '*'\n[dev-packages]\ntool = {version = '*'}\n"}), expected)
        self.assertEqual(self.relations({"Pipfile.lock": lock}), self.unknown(expected))

    def test_requirements(self):
        pins = {"a": ["-r requirements.in"], "b": ["app (pyproject.toml)", "-c limits.txt"], "deep": ["shared"], "helper": ["tool"], "shared": ["a", "b"], "tool": ["-r dev.in"], "odd": ["not-listed"], "plain": []}
        header = "#\n# This file is autogenerated by pip-compile with Python 3.11\n# by the following command:\n#\n"
        below = "".join(f"{name}==1.0.0 \\\n    --hash=sha256:1\n" + ("    # via\n" + "".join(f"    #   {reason}\n" for reason in reasons) if reasons else "") for name, reasons in pins.items())
        beside = "".join(f"{name}==1.0.0" + (f"  # via {', '.join(reasons)}" if reasons else "") + "\n" for name, reasons in pins.items())
        expected = {key: value for key, value in self.EXPECTED.items() if key[0] != "twice"} | {("odd", "1.0.0"): ("unknown",), ("plain", "1.0.0"): ("unknown",)}
        sources = {"requirements.in": "a\n", "dev.in": "tool>1\n", "pyproject.toml": "[project]\ndependencies = ['b']\n"}
        for text in (header + below + "\n# The following packages are considered to be unsafe:\n# pip\n", header + beside, "# This file was autogenerated by uv via the following command:\n" + below):
            self.assertEqual(self.relations({"requirements.txt": text, **sources}), expected)
        # Written by hand, or by pip freeze, or without these comments.
        for text in (below, header + "a==1.0.0\nb==1.0.0\n"):
            self.assertEqual({value for value in self.relations({"requirements.txt": text}).values()}, {("unknown",)})

    def test_a_hand_written_requirements_file_names_what_is_direct(self):
        by_hand = ("direct", dependencies.BY_HAND)
        header = "# This file is autogenerated by pip-compile\n"
        for text, expected in [
            ("a==1.0.0\nb>=2\n", by_hand),
            ("a==1.0.0  # why\nb\n", by_hand),
            ("a==1.0.0\nb[x]~=2.0 ; python_version > '3'\n", by_hand),
            ("a==1.0.0\nb==2.*\n", by_hand),
            # All are pinned, as pip freeze writes it, also with what it has from a folder or a repository.
            ("a==1.0.0\nb==2.0\n", ("unknown",)),
            ("a==1.0.0\nb @ file:///tmp/b\n-e git+https://x/y#egg=y\n", ("unknown",)),
            # What a tool wrote, whatever is in it.
            (header + "a==1.0.0\nb>=2\n", ("unknown",)),
            ("a==1.0.0 \\\n    --hash=sha256:1\nb>=2\n", ("unknown",)),
            ("# generated by pip freeze\na==1.0.0\nb>=2\n", ("unknown",)),
        ]:
            self.assertEqual(self.relations({"requirements.txt": text})["a", "1.0.0"], expected, text)
        self.assertEqual(self.relations({"requirements-constraints.txt": "a==1.0.0\nb>=2\n"})["a", "1.0.0"], ("unknown",))
        [component] = sbom.build_sbom(temp_repo(self, {"requirements.txt": "a==1.0.0\nb>=2\n"}))["components"]
        self.assertEqual((component["relation"], component["relationBasis"], component["direct"]), ("direct", "named in a hand-written requirements file", True))

    def test_constraints(self):
        for constraint, inside, outside in [
            (">=1.2,<2.0", "1.2 1.9.post1 1.2.0", "1.1 2.0 2.0rc1 1.2rc1"),
            ("^1.2.3", "1.2.3 1.9", "1.2.2 2.0"),
            ("^0.2.3", "0.2.9", "0.3 1.0"),
            ("^0.0", "0.0.5", "0.1"),
            ("~1.2", "1.2.9", "1.3 1.1"),
            ("~1", "1.9", "2.0"),
            ("~=1.4.2", "1.4.9", "1.5 1.4.1"),
            ("1.*", "1.0 1.9", "2.0"),
            ("!=1.2.*", "1.3", "1.2 1.2.5"),
            ("1.2 || >=3 <4", "1.2.0 3.5", "1.3 4"),
            (">1.0a1", "1.0a2 1.0b1 1.0rc1 1.0", "1.0.dev1 1.0a1 0.9"),
            ("==1.0", "1.0+local", "1.0.1"),
            ("", "1 9", ""),
        ]:
            for versions, expected in ((inside, True), (outside, False)):
                for version in versions.split():
                    self.assertIs(dependencies._satisfies(version, constraint), expected, (version, constraint))
        for constraint in ("x", "<", ">=1,", "1 ||", "~=1", ">=1.*", "1!2", None, 5, ">=1" + " " * 500):
            self.assertIn(dependencies._satisfies("1.0", constraint), (None, True) if constraint == ">=1," else (None,), constraint)

    def test_limits_of_the_lists(self):
        def lock(entries, direct):
            return json.dumps({"packages": {"": {"dependencies": dict.fromkeys(direct, "1")}} | {f"node_modules/{name}": {"version": "1.0.0", "dependencies": dict.fromkeys(needs, "1")} for name, needs in entries.items()}})

        many = {**{f"d{i}": ["x"] for i in range(8)}, "x": []}
        found = self.relations({"package-lock.json": lock(many, [f"d{i}" for i in range(8)])})["x", "1.0.0"]
        self.assertEqual(found, ("transitive", [f"d{i}@1.0.0" for i in range(5)], 3, ["d0@1.0.0", "x@1.0.0"], 0))
        # The one of the path is in the list even if it comes last.
        found = self.relations({"package-lock.json": lock({**{f"d{i}": ["y"] for i in range(8)}, "y": ["x"], "z": ["x"], "x": []}, [*(f"d{i}" for i in range(8)), "z"])})["x", "1.0.0"]
        self.assertEqual(found, ("transitive", ["z@1.0.0", *(f"d{i}@1.0.0" for i in range(4))], 4, ["z@1.0.0", "x@1.0.0"], 0))
        for length, more in ((12, 0), (15, 3)):
            chain = {f"c{i}": [f"c{i + 1}"] for i in range(length)}
            path = self.relations({"package-lock.json": lock(chain, ["c0"])})[f"c{length - 1}", "1.0.0"][3:]
            self.assertEqual(path, ([*(f"c{i}@1.0.0" for i in range(11)), f"c{length - 1}@1.0.0"], more))

    def test_findings_and_the_summary(self):
        packages = {
            "node_modules/a": {"version": "1.0.0", "license": "GPL-3.0", "dependencies": {"lodash": "4"}},
            "node_modules/lodash": {"version": "4.17.20", "license": "GPL-3.0", "dependencies": {"minimatch": "11"}},
            "node_modules/git": {"version": "git+https://user:PASS@x/y", "dependencies": {"minimatch": "11"}},
            "node_modules/minimatch": {"version": "11.0.22", "license": "MIT"},
        }
        lock = json.dumps({"packages": {"": {"dependencies": {"a": "1", "git": "x"}}, **packages}}, indent=1)
        # There lodash is direct, and it counts as that.
        other = json.dumps({"packages": {"": {"dependencies": {"lodash": "4"}}, "node_modules/lodash": {"version": "4.17.20", "license": "MIT"}}})
        result = self.scan({"package-lock.json": lock, "x/package-lock.json": other, "requirements.txt": "ecdsa==0.19.2\nb==1\n"}, Osv())
        by_title = {f["title"]: f for f in result["findings"] if f["file"] == "package-lock.json"}
        first, licence = (by_title[f"Dependency licence to check: {name} (GPL-3.0)"] for name in ("a 1.0.0", "lodash 4.17.20"))
        lodash, minimatch = by_title["Vulnerable dependency lodash 4.17.20: GHSA-35jh-r3h4-6jhm"], by_title["Vulnerable dependency minimatch 11.0.22: GHSA-p9q2-3w37-w9wr"]
        a,lodash_name, git = ({"name": "a", "version": "1.0.0"}, {"name": "lodash", "version": "4.17.20"}, {"name": "git", "version": None})
        fields = {"relation": "transitive", "introducedBy": [a], "introducedByMore": 0, "path": [a, lodash_name], "pathMore": 0}
        for finding in (lodash, licence):
            self.assertEqual({key: finding[key] for key in fields}, fields)
        # Nothing of a URL is shown.
        self.assertEqual((minimatch["introducedBy"], minimatch["path"]), ([git, a], [git, {"name": "minimatch", "version": "11.0.22"}]))
        self.assertEqual(first["relation"], "direct")
        self.assertNotIn("path", first)
        self.assertEqual(result["summary"]["packagesByRelation"], {"direct": 2, "transitive": 1, "unknown": 2})
        self.assertEqual(result["summary"]["vulnerablePackagesByRelation"], {"direct": 1, "transitive": 1, "unknown": 1})


    def test_the_summary_leaves_out_excluded_files(self):
        def lock(direct, **versions):
            return json.dumps({"packages": {"": {"dependencies": dict.fromkeys(direct, "1")}, **{f"node_modules/{name}": {"version": version, "license": "MIT"} for name, version in versions.items()}}})

        # Excluded: lodash is direct only there, and extra is nowhere else.
        files = {"package-lock.json": lock(["a"], a="1.0.0", lodash="4.17.20"), "old/package-lock.json": lock(["lodash", "extra"], lodash="4.17.20", extra="1.0.0")}
        for excluded, packages, vulnerable in [((), (3, 0, 0), (1, 0, 0)), ({"old/package-lock.json"}, (1, 0, 1), (0, 0, 1))]:
            summary = self.scan(files, Osv(), excluded=excluded)["summary"]
            found = tuple(tuple(summary[name].values()) for name in ("packagesByRelation", "vulnerablePackagesByRelation"))
            self.assertEqual(found, (packages, vulnerable), excluded)


class HostileGraphTest(DependenciesTest):
    SECONDS = 30

    def graph(self, files):
        """The findings of the licences, by name, and the notes about the graph. Not in more than SECONDS."""
        root = temp_repo(self, files)
        start = time.monotonic()
        result = scan_dependencies(root, offline=True)
        self.assertLess(time.monotonic() - start, self.SECONDS)
        return {f["title"].split()[4]: f for f in result["findings"]}, [s["reason"] for s in result["skipped"] if "graph" in s["reason"]]

    def lock(self, needs, direct):
        packages = {f"node_modules/{name}": {"version": "1.0.0", "dependencies": dict.fromkeys(names, "1")} for name, names in needs.items()}
        return json.dumps({"packages": {"": {"dependencies": dict.fromkeys(direct, "1")}, **packages}})

    def test_cycles_and_names_that_do_not_exist(self):
        found, notes = self.graph({"package-lock.json": self.lock({"a": ["a", "b", "missing"], "b": ["c"], "c": ["a", "b"], "island": ["reef"], "reef": ["island"]}, ["a", "absent"])})
        self.assertEqual(([p["name"] for p in found["c"]["path"]], [p["name"] for p in found["c"]["introducedBy"]], notes), (["a", "b", "c"], ["a"], []))
        self.assertEqual((found["island"]["relation"], "path" in found["island"]), ("unknown", False))

    def test_a_chain_of_50_000_packages(self):
        count = 50_000
        found, notes = self.graph({"package-lock.json": self.lock({f"p{i}": [f"p{i + 1}"] for i in range(count)}, ["p0"])})
        last = found[f"p{count - 1}"]
        self.assertEqual((notes, last["pathMore"], len(last["path"]), last["path"][-1]["name"], last["introducedBy"][0]["name"]), ([], count - 12, 12, f"p{count - 1}", "p0"))
        # The same in the parser process, from the last to the first, in a ring.
        lock = "".join(toml_package(f"p{i}", "1", f'[package.dependencies]\np{(i + 1) % 20_000} = "*"') for i in reversed(range(20_000)))
        self.assertEqual(self.graph({"poetry.lock": lock, "pyproject.toml": "[project]\ndependencies = ['p0']\n"}), ({}, []))

    def test_dense_graphs_are_truncated(self):
        names = [f"p{i}" for i in range(1200)]
        found, notes = self.graph({"package-lock.json": self.lock(dict.fromkeys(names, names), ["p0"])})
        self.assertEqual((notes, found["p0"]["relation"], found["p9"]["relation"], "path" in found["p9"]), ([TRUNCATED], "direct", "unknown", False))
        # Almost as many edges as the limit.
        names = names[:700]
        found, notes = self.graph({"package-lock.json": self.lock({**dict.fromkeys(names, names), "x": []} | {"p0": ["x"]}, names)})
        self.assertEqual((notes, [p["name"] for p in found["x"]["path"]], len(found["x"]["introducedBy"]), found["x"]["introducedByMore"]), ([], ["p0", "x"], 5, 695))

    def test_each_limit(self):
        lock = self.lock({"a": ["b"], "b": ["c"], "c": []}, ["a"])
        for name, value, relations in [("MAX_GRAPH_PACKAGES", 2, ["unknown"] * 3), ("MAX_GRAPH_EDGES", 1, ["direct", "unknown", "unknown"]), ("MAX_GRAPH_STEPS", 5, ["direct", "unknown", "unknown"]), ("MAX_GRAPH_STEPS", 1, ["unknown"] * 3), ("MAX_GRAPH_BITS", 2, ["direct", "unknown", "unknown"])]:
            with mock.patch.object(dependencies, name, value):
                found, notes = self.graph({"package-lock.json": lock})
            self.assertEqual(([found[n]["relation"] for n in "abc"], [n for n in found if "path" in found[n]], notes), (relations, [], [TRUNCATED]), (name, value))

    def test_many_versions_of_one_name(self):
        lock = "".join(toml_package("a", f"1.{i}", '[package.dependencies]\na = ">=1.0,<2.0"') for i in range(5000))
        for text in (lock, lock.replace(">=1.0,<2.0", ">=1.0," * 80 + "<2.0")):
            self.assertEqual(self.graph({"poetry.lock": text, "pyproject.toml": "[project]\ndependencies = ['a']\n"})[1], [TRUNCATED])
        # Extras that all list the same long list.
        rows = ", ".join(['{version = "1", optional = true}'] * 3000)
        lock = toml_package("a", "1", f"[package.dependencies]\nb = [{rows}]\n[package.extras]\n" + "".join(f'e{i} = ["b"]\n' for i in range(3000)))
        self.assertEqual(self.graph({"poetry.lock": lock})[1], [TRUNCATED])

    def test_long_paths_and_deep_trees(self):
        long = "x/" * 1_000_000
        lock = json.dumps({"packages": {"": {}, f"{long}node_modules/a": {"version": "1.0.0", "dependencies": {"b": "1"}}}})
        found, notes = self.graph({"package-lock.json": lock})
        self.assertEqual((found["a"]["relation"], notes), ("unknown", [TRUNCATED]))
        # Many that are just short enough, of which each part is a folder to look in.
        packages = {f"{'x/' * 500}{i}/node_modules/a{i}": {"version": "1.0.0", "dependencies": {"b": "1"}} for i in range(18_000)}
        self.assertEqual(self.graph({"package-lock.json": json.dumps({"packages": {"": {}, **packages}})})[1], [TRUNCATED])

    def test_malformed_needs_leave_the_packages(self):
        for file, text in {
            "package-lock.json": json.dumps({"packages": {"": {}, "node_modules/a": {"version": "1.0.0", "dependencies": 7}}}),
            "x/package-lock.json": json.dumps({"packages": {"": {"dependencies": [["a"]]}, "node_modules/a": {"version": "1.0.0"}}}),
            "y/package-lock.json": json.dumps({"packages": {"": {}, "node_modules/a": {"version": "1.0.0"}, "node_modules/b": {"name": 5}}}),
            "poetry.lock": toml_package("a", "1", "dependencies = 7"),
            "uv.lock": toml_package("a", "1", "dependencies = [{ name = 7 }]"),
        }.items():
            osv = Osv({})
            result = self.scan({file: text}, osv)
            self.assertEqual((queried(osv)[0][1], [s["reason"] for s in result["skipped"] if "graph" in s["reason"]]), ("a", [UNREADABLE]), file)

    def test_random_files_never_raise(self):
        chance = random.Random(3)
        values = [None, 1, "1.0", "", [], {}, True, {"a": 1}, ["a"], "\ud800", {"optional": True}, {"a": {"optional": True}}]
        keys = ["", "node_modules/a", "node_modules/@a/b", "node_modules/a/node_modules/b", "a", "b", "version", "dependencies", "requires", "peerDependencies", "peerDependenciesMeta", "name", "link"]
        entry = {"version": "1.0.0"}

        def value(depth):
            if depth == 0 or chance.random() < 0.3:
                return chance.choice(values)
            return {**entry, **{chance.choice(keys): value(depth - 1) for _ in range(chance.randrange(6))}}

        lines = ['dependencies = [{ name = "a" }]\n', "[package.dependencies]\n", 'a = "*"\n', "b = [1]\n", "[package.extras]\n", 'a = ["b"]\n', 'source = { virtual = "." }\n', "[package.optional-dependencies]\n"]
        files = {}
        for i in range(150):
            files[f"{i}/package-lock.json"] = json.dumps({"packages": value(4)} if i % 2 else {"dependencies": value(4)})
            files[f"{i}/package.json"] = json.dumps(value(2))
            files[f"{i}/poetry.lock"] = "".join(toml_package(name, "1.0", "".join(chance.choices(lines, k=3))) for name in "ab")
            files[f"{i}/pyproject.toml"] = chance.choice(["project = 1", "[project]\ndependencies = ['a']", "[tool.poetry]\ngroup = [1]", "[tool.poetry.dependencies]\na = [1]", "["])
            files[f"{i}/requirements.txt"] = "# autogenerated by uv\n" + "".join(chance.choices(["a==1", "b==2", "\n", "# via", " # via a", "#  b", "-r x", ",", "(x)", "\\\n"], k=30))
        json.dumps(self.scan(files, Osv({})))




class FetchTest(unittest.TestCase):
    def test_only_the_two_osv_addresses_are_requested(self):
        with mock.patch("urllib.request.build_opener", side_effect=AssertionError("asked the network")):
            for url in ["http://api.osv.dev/v1/querybatch", "https://example.com/", QUERY_URL + "?x", "https://api.osv.dev/v1/query", ADVISORY_URL, ADVISORY_URL + "../query", ADVISORY_URL + "a/b", "file:///etc/passwd"]:
                with self.assertRaisesRegex(ValueError, "not an OSV address"):
                    dependencies._fetch(url)

    def test_the_request(self):
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b"{}"
        with mock.patch("urllib.request.OpenerDirector.open", return_value=response) as opened:
            self.assertEqual(dependencies._fetch(ADVISORY_URL + "GHSA-1"), b"{}")
            dependencies._fetch(QUERY_URL, b"{}")
        requests = [call.args[0] for call in opened.call_args_list]
        self.assertEqual([(r.get_method(), r.full_url) for r in requests], [("GET", ADVISORY_URL + "GHSA-1"), ("POST", QUERY_URL)])
        self.assertEqual(requests[1].headers, {"User-agent": "openaunt", "Content-type": "application/json"})
        self.assertEqual(opened.call_args.kwargs, {"timeout": 20})

    @contextlib.contextmanager
    def server(self, status, headers, body=b""):
        """A local server in the place of OSV. Gives the paths it was asked for."""
        asked = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append(self.path)
                self.send_response(status)
                for header in headers.items():
                    self.send_header(*header)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            address = f"http://127.0.0.1:{server.server_port}/"
            with mock.patch.object(dependencies, "ADVISORY_URL", address), mock.patch.dict("os.environ", {"no_proxy": "127.0.0.1"}):
                yield address, asked
            server.shutdown()

    def test_redirects_are_refused(self):
        for status in (301, 302, 303, 307, 308):
            with self.server(status, {"Location": "/elsewhere"}) as (address, asked):
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    dependencies._fetch(address + "X-1")
                caught.exception.close()
                self.assertEqual(asked, ["/X-1"])

    def test_a_large_answer_is_refused(self):
        with mock.patch.object(dependencies, "MAX_RESPONSE_BYTES", 10):
            with self.server(200, {}, b"x" * 10) as (address, _):
                self.assertEqual(dependencies._fetch(address + "X-1"), b"x" * 10)
            with self.server(200, {}, b"x" * 11) as (address, _), self.assertRaisesRegex(ValueError, "too large"):
                dependencies._fetch(address + "X-1")


class LicenceTest(DependenciesTest):
    def licence(self, licence, dev=False):
        entry = {"version": "1.0.0", "dev": dev, **({} if licence is None else {"license": licence})}
        findings = self.scan({"package-lock.json": npm_lock({"node_modules/a": entry})})["findings"]
        for f in findings:
            self.assertEqual((f["file"], f["line"], f["severity"], f["category"]), ("package-lock.json", 9, "minor", "quality"))
        return [(f["title"].removeprefix("Dependency licence to check: a 1.0.0 "), f["body"].split(",")[0]) for f in findings]

    def test_permissive_licences_are_not_reported(self):
        for licence in ["MIT", "ISC", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "0BSD", "Unlicense", "CC0-1.0", "BlueOak-1.0.0", "Python-2.0", "Zlib", "mit", "MIT-0", "BSL-1.0", "NCSA", "PostgreSQL", "Artistic-2.0", "WTFPL", "Unicode-3.0", "BSD-3-Clause-Clear", "CC-BY-3.0", "CC-BY-4.0"]:
            self.assertEqual(self.licence(licence), [], licence)
        for licence in ["(MIT AND Zlib)", "(MIT OR GPL-3.0-only)", "GPL-2.0 OR (LGPL-2.1 OR (MIT AND ISC))", "Apache-2.0 WITH LLVM-exception", "MIT OR GPL-2.0 AND MPL-2.0", {"type": "MIT"}]:
            self.assertEqual(self.licence(licence), [], licence)

    def test_other_licences_are_reported(self):
        copyleft = "This is a copyleft licence"
        for licence in ["LGPL-3.0-or-later", "MPL-2.0", "EPL-2.0", "CDDL-1.0", "GPL-2.0-only", "AGPL-3.0", "SSPL-1.0", "MIT AND GPL-3.0", "MIT AND (GPL-3.0 OR MPL-2.0)", "GPL-2.0 WITH Classpath-exception-2.0"]:
            self.assertEqual(self.licence(licence), [(f"({licence})", copyleft)])
        unknown = "This is not an SPDX licence expression"
        for licence in ["SEE LICENSE IN LICENSE.md", "MIT/X11", "MIT AND", "(MIT", "MIT MIT", "x" * 200 + " y"]:
            self.assertEqual(self.licence(licence), [(f"({licence if len(licence) <= 100 else licence[:99] + '…'})", unknown)])
        self.assertEqual(self.licence("UNLICENSED"), [("(UNLICENSED)", "The package says that it is not licensed for use by others.")])
        self.assertEqual(self.licence("CC-BY-NC-4.0"), [("(CC-BY-NC-4.0)", "This licence is not on OpenAunt's list of permissive licences.")])

    def test_a_missing_licence_is_reported_unless_for_development(self):
        self.assertEqual(self.licence(None), [("(missing)", "The lock file records no licence for this package")])
        self.assertEqual(self.licence(None, dev=True), [])
        self.assertEqual(len(self.licence("GPL-3.0", dev=True)), 1)


def project(name, *versions, yanked=(), info=None, **over):
    """An answer of the package index about all versions of a project. Its info is about the last one."""
    releases = {version: [{"filename": f"{name}-{version}.whl", "yanked": version in yanked}] for version in versions}
    described = {"name": name, "version": versions[-1] if versions else "1", "license": None, "license_expression": "MIT", "classifiers": [], **(info or {})}
    return json.dumps({"info": described, "releases": releases, **over}).encode()


def pinned(name, version, **info):
    return json.dumps({"info": {"name": name, "version": version, "license_expression": "MIT", **info}, "urls": []}).encode()


class Index:
    """In place of the network to the package index. `answers` has bodies, responses and exceptions by the path between /pypi/ and /json."""

    def __init__(self, answers=()):
        self.answers = dict(answers)
        self.requests = []

    def __call__(self, scheme, host, port, path, timeout):
        self.requests.append((scheme, host, port, path, timeout))
        answer = self.answers.get(path.removeprefix("/pypi/").removesuffix("/json"), Response(404))
        if isinstance(answer, Exception):
            raise answer
        return Response(200, body=answer) if isinstance(answer, bytes) else answer

    @property
    def asked(self):
        return sorted(path.removeprefix("/pypi/").removesuffix("/json") for *_, path, _ in self.requests)


TARGET = "CPython 3.13 on Linux, 64-bit (x86_64)"


class ResolutionTest(DependenciesTest):
    def resolve(self, files, answers=(), osv=None, **options):
        """The result of a scan, the fake index, and the components of the SBOM with the same index."""
        web = Index(answers)
        index = PackageIndex(web, **options)
        root = temp_repo(self, files)
        result = scan_dependencies(root, fetch=osv or Osv({}), index=index)
        sent = len(web.requests)
        components = sbom.build_sbom(root, index=index)["components"]
        # Both need the same answers.
        self.assertEqual(len(web.requests), sent)
        for scheme, host, port, path, timeout in web.requests:
            self.assertEqual((scheme, host, port), ("https", "pypi.org", 443))
            self.assertRegex(path, r"\A/pypi/[a-z0-9-]+(/[\w.%-]+)?/json\Z")
            self.assertTrue(0 < timeout <= 10)
        return result, web, components

    def choose(self, specifier, *versions, yanked=()):
        """The version that a requirement gets, or None."""
        index = PackageIndex(Index({"a": project("a", *versions, yanked=yanked)}))
        index.ask([("a", None)])
        self.assertIsNotNone(dependencies._terms(specifier), specifier)
        return index.choose("a", specifier)[0]

    def reasons(self, files, answers=(), **options):
        return [(s["path"], s["reason"]) for s in self.resolve(files, answers, **options)[0]["skipped"]]

    def test_each_operator(self):
        versions = ["0.9", "1.0", "1.4", "1.4.2", "1.4.5", "1.5", "1.10", "2.0", "2.0.1", "3.0"]
        for specifier, expected in {
            "": "3.0", "==1.4": "1.4", "==1.4.0": "1.4", "==1.4.*": "1.4.5", "==1.*": "1.10", "!=3.0": "2.0.1", "!=3.*": "2.0.1", "!=3.0,!=2.0.*": "1.10", ">=2": "3.0", ">=4": None,
            "<=1.5": "1.5", "<=1.4.4": "1.4.2", ">2.0": "3.0", ">3": None, ">2,<3": "2.0.1", "<2": "1.10", "<0.9": None, "~=1.4": "1.10", "~=1.4.2": "1.4.5", "~=1.4.0": "1.4.5", "~=2.0": "2.0.1",
            " >= 1.0 , < 2.0 , != 1.10 ,": "1.5", ">=1.5,<1.5": None, "==1.4.*,!=1.4.5": "1.4.2",
        }.items():  # fmt: skip
            self.assertEqual(self.choose(specifier, *versions), expected, specifier)
        # Whatever their order in the answer.
        self.assertEqual(self.choose("", "2.0", "10.0", "9.0"), "10.0")

    def test_versions_that_are_not_chosen(self):
        versions = ["2.0a1", "2.0b2", "2.0rc1", "2.0.dev3", "4.0+local", "2004b", "5.0-beta", "7_0", "", "9" * 300, "1.0"]
        self.assertEqual(self.choose("", *versions), "1.0")
        # Other spellings of final releases count, in their usual form.
        for version, expected in {"v2": "2", "2.0-1": "2.0.post1", "2.0post1": "2.0.post1", "2.0.r3": "2.0.post3", "2.0_REV": "2.0.post0"}.items():
            self.assertEqual(self.choose("", "1.5", version, "1.0"), expected)
        # A later epoch would be the newest one.
        index = PackageIndex(Index({"a": project("a", "2020.1", "1!1.0")}))
        index.ask([("a", None)])
        self.assertEqual(index.choose("a", ""), (None, dependencies.HAS_EPOCH))
        self.assertEqual(self.choose("", "1.0", "2.0", "3.0", yanked=["3.0", "2.0"]), "1.0")
        self.assertIsNone(self.choose("", "2.0rc1"))
        # A release without files cannot be installed.
        index = PackageIndex(Index({"a": project("a", "1.0", releases={"1.0": [{"yanked": False}], "2.0": []})}))
        index.ask([("a", None)])
        self.assertEqual(index.choose("a", ""), ("1.0", None))

    def test_post_releases(self):
        versions = ["1.7", "1.7.post1", "1.7.post3"]
        for specifier, expected in {"": "1.7.post3", ">1.7": None, ">1.7.0": None, ">1.7.post1": "1.7.post3", ">=1.7": "1.7.post3", "<=1.7": "1.7", "==1.7": "1.7", "==1.7.*": "1.7.post3", "<1.7.post3": "1.7.post1", "~=1.7": "1.7.post3", ">1.7rc1": "1.7", ">1.6": "1.7.post3"}.items():
            self.assertEqual(self.choose(specifier, *versions), expected, specifier)

    def test_specifiers_that_are_not_compared(self):
        for specifier in ["===1.0", "=1", "^1.0", "~1", "1.0", "~=1", ">=1.*", "==*", "==1!2.0,<9", ">=1.0+x", ">=x", ">=1 <2", "==1.0*", ">=1||<2", ">=" + "1" * 600, ",".join([">1"] * 21)]:
            self.assertIsNone(dependencies._terms(specifier), specifier)
        reason = "2 requirement(s) were not resolved, because its version specifier has a form that is not compared: a, b"
        result, web, _ = self.resolve({"requirements.txt": "a===1.0\nb~1\n"})
        self.assertEqual((web.requests, result["skipped"]), ([], [{"path": "requirements.txt", "reason": reason}]))

    def test_resolved_packages_in_findings_and_components(self):
        files = {"requirements.txt": "# x\nEcdsa[gmpy2] >=0.10,<1  # why\nflask==3.0.0\n"}
        answers = {"ecdsa": project("ecdsa", "0.18", "0.19.2", info={"license_expression": "GPL-3.0-only"}), "flask/3.0.0": pinned("Flask", "3.0.0")}
        osv = Osv()
        result, web, components = self.resolve(files, answers, osv)
        self.assertEqual(web.asked, ["ecdsa", "flask/3.0.0"])
        self.assertEqual(queried(osv), [("PyPI", "ecdsa", "0.19.2"), ("PyPI", "flask", "3.0.0")])
        resolved = {"from": "Ecdsa[gmpy2] >=0.10,<1", "how": "newest matching release on the package index", "on": datetime.now(timezone.utc).date().isoformat(), "target": TARGET}
        self.assertEqual([f["title"] for f in result["findings"]], ["Dependency licence to check: ecdsa 0.19.2 (GPL-3.0-only)", "Vulnerable dependency ecdsa 0.19.2: GHSA-wj6h-64fc-37mp"])
        for item in [*result["findings"], components[0]]:
            self.assertEqual((item["resolved"], item["relation"], item["line"], item["file"]), (resolved, "direct", 2, "requirements.txt"))
        self.assertEqual((components[0]["licence"], components[0]["licenceClass"], components[0]["licenceSource"], components[0]["source"]), ("GPL-3.0-only", "copyleft", "expression", "registry"))
        self.assertEqual((components[1]["name"], components[1]["licence"], components[1]["relation"], "resolved" in components[1]), ("flask", "MIT", "direct", False))
        self.assertEqual(result["skipped"], [])
        self.assertEqual(result["summary"]["vulnerablePackagesByRelation"], {"direct": 1, "transitive": 0, "unknown": 0})

    def test_requirements_that_point_elsewhere(self):
        text = "a @ https://user:hunter2@x.example/a.zip\ngit+https://x.example/b\n./c\nd/e\nf.whl\n-e ./g\n--editable git+ssh://x/h#egg=h\n-r other.txt\n!?\n"
        result, web, components = self.resolve({"requirements.txt": text})
        self.assertEqual((web.requests, components), ([], []))
        self.assertNotIn("hunter2", json.dumps(result))
        reasons = ["5 requirement(s) were not resolved, because it points at an address, a path or a version control system", "2 requirement(s) were not resolved, because it is an editable install", "1 requirement(s) were not resolved, because it cannot be read as a requirement"]
        self.assertEqual([s["reason"] for s in result["skipped"]], reasons)

    def test_requirements_from_another_index_are_not_sent(self):
        def refused(files, place):
            result, web, components = self.resolve({"requirements.txt": "internal-lib\n", **files}, {"internal-lib": project("internal-lib", "9.9")})
            self.assertEqual((web.requests, [c["name"] for c in components if c["name"] == "internal-lib"]), ([], []), files)
            reason = f"the project uses another package index, or has settings for one, in {place}, so no package name is sent to the public index"
            self.assertIn(f"1 requirement(s) were not resolved, because {reason}: internal-lib", [s["reason"] for s in result["skipped"]], files)

        corp = "https://pkgs.corp.example/simple"
        for options in [f"--extra-index-url {corp}", "--no-index\n--find-links ./wheels", f"--extra-index-url X --index-url {corp}", f"--pypi-url {corp}", f"--index-url={corp}", f"-i {corp}", f"-i{corp}", "-f wheels", "--trusted-host x", f"--extra-index {corp}", "--index-url $INDEX", f"--pre --index-url {corp}"]:
            refused({"requirements.txt": f"{options}\ninternal-lib\n"}, "requirements.txt")
        refused({"more/requirements-x.txt": f"-i {corp}\nb==1\n"}, "more/requirements-x.txt")
        refused({"a.txt": f"-i {corp}\n", "requirements.txt": "-r sub/b.list\ninternal-lib\n", "sub/b.list": "-r ../a.txt\n"}, "a.txt")
        refused({"vendor/requirements.txt": f"-i {corp}\n"}, "vendor/requirements.txt")
        for file in ("pip.conf", "deploy/pip.ini", ".pypirc", "uv.toml"):
            refused({file: "x"}, file)
        for text in [
            f"[[tool.uv.index]]\nurl = '{corp}'\n", f"[tool.uv]\nextra-index-url = ['{corp}']\n", f"[tool.uv]\nindex-url = '{corp}'\n", "[tool.uv]\nno-index = true\n", f"[tool.uv.pip]\nindex-url = '{corp}'\n", "[tool.uv]\nfind-links = ['x']\n",
            f"[[tool.poetry.source]]\nname = 'corp'\nurl = '{corp}'\npriority = 'primary'\n", f"[[tool.pdm.source]]\nname = 'pypi'\nurl = '{corp}'\n", f"[tool.hatch.envs.default.env-vars]\nPIP_INDEX_URL = '{corp}'\n", f"[tool.hatch.publish.index.repos.main]\nurl = '{corp}'\n",
        ]:  # fmt: skip
            refused({"pyproject.toml": text}, "pyproject.toml")
        refused({"Pipfile": f"[[source]]\nurl = '{corp}'\n"}, "Pipfile")
        refused({"x/uv.lock": f'[[package]]\nname = "b"\nversion = "1"\nsource = {{ registry = "{corp}" }}\n'}, "x/uv.lock")
        refused({"x/poetry.lock": f'[[package]]\nname = "b"\nversion = "1"\n[package.source]\ntype = "legacy"\nurl = "{corp}"\n'}, "x/poetry.lock")
        refused({"x/Pipfile.lock": json.dumps({"_meta": {"sources": [{"name": "c", "url": corp}]}, "default": {}})}, "x/Pipfile.lock")
        refused({"x/pylock.toml": f'[[packages]]\nname = "b"\nversion = "1"\nindex = "{corp}"\n'}, "x/pylock.toml")

    def test_the_public_index_by_name_is_no_other_index(self):
        public = "https://pypi.org/simple"
        files = {
            "requirements.txt": f"-i {public}\n--pre --no-binary :all:\na\n",
            "x/pyproject.toml": f"[[tool.uv.index]]\nurl = '{public}'\n[[tool.poetry.source]]\nname = 'PyPI'\npriority = 'primary'\n[tool.uv]\nno-index = false\n".replace("[[tool.uv.index]]", "[[tool.pdm.source]]"),
            "x/uv.lock": f'[[package]]\nname = "b"\nversion = "1"\nsource = {{ registry = "{public}" }}\n',
            "y/Pipfile": f"[[source]]\nurl = '{public}'\n[packages]\n",
        }
        self.assertEqual(self.resolve(files, {"a": project("a", "1.0")})[1].asked, ["a", "b/1"])

    def test_packages_with_a_source_of_their_own_are_not_sent(self):
        project_file = "[project]\nname = 'My.App'\ndependencies = ['a>=1', 'b', 'c==1', 'my-app[dev]', 'd @ https://x.example/d.zip']\n[tool.uv.sources]\nb = {git = 'https://x.example/b'}\n[tool.poetry.dependencies]\nc = {path = '../c'}\n"
        # Neither are they where another file has only the name.
        files = {"a/pyproject.toml": project_file, "requirements.txt": "my.app\nb>=1\nd\nf\n-e git+https://x.example/f#egg=f\nc==1\n"}
        result, web, components = self.resolve(files, {"a": project("a", "1.0")})
        self.assertEqual((web.asked, [(c["name"], c["licence"]) for c in components]), (["a"], [("a", "MIT"), ("c", None)]))
        said = [(s["path"], s["reason"]) for s in result["skipped"]]
        reason = "{} requirement(s) were not resolved, because the project takes it from another source than the package index: {}"
        self.assertIn(("a/pyproject.toml", reason.format(2, "c, b")), said)
        self.assertIn(("requirements.txt", reason.format(3, "b, d, f")), said)
        self.assertIn(("requirements.txt", "1 requirement(s) were not resolved, because it is the project itself: my-app"), said)

    def test_an_exact_version_in_any_file_is_the_answer(self):
        answers = {"django": project("django", "4.2.1", "5.2")} | {f"django/{version}": pinned("django", version) for version in ("4.2.1", "3.2.1")}
        manifest = {"pyproject.toml": "[project]\ndependencies = ['Django>=4']\n"}
        lock = '[[{}]]\nname = "django"\nversion = "4.2.1"\n'
        for files, note in [
            ({**manifest, "requirements.txt": "# autogenerated by pip-compile\ndjango==4.2.1\n    # via app (pyproject.toml)\n"}, True),
            ({**manifest, "Pipfile.lock": json.dumps({"default": {"django": {"version": "==4.2.1"}}})}, True),
            ({**manifest, "other/uv.lock": lock.format("package")}, True),
            ({"requirements.txt": "django\n", "requirements/prod.txt": "django==4.2.1\n"}, True),
            # The scanners do not list what is in these, so the requirement is listed with that version.
            ({**manifest, "pdm.lock": lock.format("package")}, False),
            ({**manifest, "pylock.toml": lock.format("packages")}, False),
            ({"requirements.txt": "-c constraints.txt\ndjango\n", "constraints.txt": "django==4.2.1\n"}, False),
            ({"requirements.txt": "-c limits/x\ndjango\n", "limits/x": "django==4.2.1\n"}, False),
        ]:
            result, web, components = self.resolve(files, answers)
            self.assertEqual((web.asked, [(c["name"], c["version"], c["relation"], "resolved" in c) for c in components]), (["django/4.2.1"], [("django", "4.2.1", "direct" if not {"other/uv.lock", "Pipfile.lock", "requirements/prod.txt"} & files.keys() else "unknown", False)]), files)
            self.assertEqual("1 requirement(s) were not resolved, because another file in the project has its exact version: django" in [s["reason"] for s in result["skipped"]], note)
        result, web, components = self.resolve({"requirements.txt": "django\n", "constraints-a.txt": "django==4.2.1\n", "constraints-b.txt": "django==3.2.1\n"}, answers)
        self.assertEqual((web.requests, components, result["skipped"][0]["reason"]), ([], [], "1 requirement(s) were not resolved, because files in the project have different exact versions of it: django"))

    def test_a_broken_lock_file_means_that_the_version_cannot_be_told(self):
        conflict = '<<<<<<< HEAD\n[[package]]\nname = "django"\n'
        answers = {"django": project("django", "5.2")}
        for file in ("uv.lock", "poetry.lock", "pdm.lock", "pylock.toml", "Pipfile.lock"):
            for folder in ("", "app/"):
                files = {file: conflict, f"{folder}pyproject.toml": "[project]\ndependencies = ['django>=4']\n"}
                result, web, components = self.resolve(files, answers)
                self.assertEqual((web.requests, components), ([], []), file)
                self.assertIn({"path": f"{folder}pyproject.toml", "reason": "1 requirement(s) were not resolved, because a file that can have its version could not be read, so its version cannot be told: django"}, result["skipped"])
        # So does a file with constraints that is not there. One in another folder does not matter.
        for line in ("-c gone.txt", "-r https://x.example/r.txt", "--constraint=../../x.txt"):
            self.assertEqual(self.resolve({"requirements.txt": f"{line}\ndjango\n"}, answers)[1].requests, [])
        self.assertEqual(self.resolve({"requirements.txt": "django\n", "x/uv.lock": conflict}, answers)[1].asked, ["django"])

    def test_requirements_for_the_same_package_hold_together(self):
        answers = {"a": project("a", "1.0", "1.9", "3.0")}
        for files, versions in [
            ({"requirements.txt": "a>=1\na<2\n"}, ["1.9", "1.9"]),
            ({"requirements.txt": "-c constraints.txt\na\n", "constraints.txt": "a<2\n"}, ["1.9"]),
            ({"requirements.txt": "a<2\n", "requirements-dev.txt": "-r requirements.txt\na\n"}, ["1.9", "1.9"]),
            # The files of another project do not count.
            ({"x/requirements.txt": "a<2\n", "y/requirements.txt": "a\n"}, ["1.9", "3.0"]),
            ({"requirements.txt": "a<1\na>1\n"}, []),
            ({"requirements.txt": "a===1.0\na>1\n"}, []),
        ]:
            components = self.resolve(files, answers)[2]
            self.assertEqual([c["version"] for c in components], versions[:1] if files.keys() == {"requirements.txt"} or "constraints.txt" in files else versions, files)
        marked = self.resolve({"requirements.txt": "a<2; python_version < '3.9'\na>2; python_version >= '3.9'\na\n"}, answers)[2]
        self.assertEqual({(c["version"], c["resolved"]["markerIgnored"]) for c in marked}, {("1.9", True), ("3.0", True)})

    def test_the_version_of_python_counts(self):
        def release(python, yanked=False):
            return [{"yanked": yanked, "requires_python": python}]

        releases = {"1.0": release(None), "2.0": release(">=3.8"), "3.0": release(">=3.12"), "4.0": release(">=3.12", yanked=True)}
        answers = {"a": project("a", "3.0", releases=releases)}
        for python, version in {">=3.8,<3.12": "2.0", ">=3.8": "3.0", "==2.7.*": "1.0", "nonsense": "3.0"}.items():
            _, _, [component] = self.resolve({"pyproject.toml": f"[project]\nrequires-python = '{python}'\ndependencies = ['a']\n"}, answers)
            self.assertEqual(component["version"], version, python)
        files = {"pyproject.toml": "[project]\nrequires-python = '==3.7.*'\ndependencies = ['a>=2']\n"}
        self.assertIn("no matching release supports the Python version of the target environment", self.reasons(files, answers)[0][1])

    def test_pyproject(self):
        text = """[project]
name = "app"
requires-python = ">=3.11"
dependencies = [
  "a>=1",
  "b==1.0; python_version < '3.99'",
]
[project.optional-dependencies]
x = ["c (<2)"]
[dependency-groups]
dev = ["d", {include-group = "x"}]
[tool.poetry.dependencies]
python = "^3.11"
a = "^1"
e = "^2"
"""
        answers = {name: project(name, "1.0", "2.0") for name in "acd"} | {"b/1.0": pinned("b", "1.0"), "c/1.0": pinned("c", "1.0")}
        result, web, components = self.resolve({"pyproject.toml": text}, answers)
        self.assertEqual(web.asked, ["a", "b/1.0", "c", "c/1.0", "d"])
        self.assertEqual([(c["name"], c["version"], c["line"], c["dev"], c["relation"], "resolved" in c) for c in components], [("a", "2.0", 5, False, "direct", True), ("b", "1.0", 6, False, "direct", False), ("c", "1.0", 9, False, "direct", True), ("d", "2.0", 11, True, "direct", True)])
        self.assertIn("1 requirement(s) in the tables of Poetry were not resolved", result["skipped"][0]["reason"])
        # The versions of a project with a lock file are in that, also of a member of a workspace.
        lock = 'version = 1\n[manifest]\nmembers = ["app", "root"]\n[[package]]\nname = "root"\nversion = "1"\nsource = { virtual = "." }\n[[package]]\nname = "app"\nversion = "1"\nsource = { editable = "packages/app" }\n'
        for files in [{"poetry.lock": "", "pyproject.toml": text}, {"uv.lock": lock, "packages/app/pyproject.toml": text}]:
            self.assertEqual(self.resolve(files)[1].requests, [])
        self.assertEqual(self.resolve({"uv.lock": lock, "other/pyproject.toml": text.replace("app", "other")}, answers)[1].asked, web.asked)
        self.assertEqual(self.reasons({"a/pyproject.toml": "[", "b/pyproject.toml": "[project]\ndependencies = 'a'", "c/pyproject.toml": "[tool.poetry]\ngroup = 1"}), [(f"{folder}/pyproject.toml", "malformed") for folder in "abc"])

    def test_markers(self):
        for marker, python, expected in [
            ("python_version < '3.11'", ">=3.11", False), ('python_version >= "3.8"', ">=3.11", True), ("python_version < '3.12'", ">=3.11", None), ("python_version == '3.12'", "==3.12.*", True), ("python_version<'3'", ">=3.9,<4", False),
            ("python_version > '3.9'", ">=3.9.5", None), ("python_version < '3.11'", None, None), ("python_version < '3.11'", "^3.11", None), ("sys_platform == 'win32'", ">=3.11", None), ("python_version < '3.9' and os_name == 'nt'", ">=3.11", None),
        ]:  # fmt: skip
            self.assertIs(dependencies._applies(marker, python), expected, (marker, python))
        files = {"pyproject.toml": "[project]\nrequires-python = '>=3.11'\n", "requirements.txt": "a>=1; python_version < '3.8'\nb; python_version >= '3.8'\nc>=1 ; sys_platform == 'win32' --hash=sha256:0\n"}
        result, web, components = self.resolve(files, {name: project(name, "1.0") for name in "abc"})
        self.assertEqual(web.asked, ["b", "c"])
        self.assertEqual([(c["name"], c["resolved"].get("markerIgnored"), c["resolved"]["from"]) for c in components], [("b", None, "b; python_version >= '3.8'"), ("c", True, "c>=1 ; sys_platform == 'win32'")])
        self.assertEqual(result["skipped"][0]["reason"], "1 requirement(s) were not resolved, because its marker excludes the Python versions that the project declares: a")

    def test_without_an_index_nothing_changes(self):
        """Recorded before there was one."""
        root = temp_repo(self, {"requirements.txt": "ecdsa==0.19.2\nflask>=3\n-e .\n", "pyproject.toml": "[project]\nname = 'app'\ndependencies = ['django']\n"})
        unpinned = {"path": "requirements.txt", "reason": "1 requirement(s) not pinned with == were not checked"}
        finding = {
            "file": "requirements.txt", "line": 1, "severity": "major", "category": "security", "title": "Vulnerable dependency ecdsa 0.19.2: GHSA-wj6h-64fc-37mp",
            "body": "Minerva timing attack on P-256 in python-ecdsa\nThe advisory names no fixed version.\nAlso known as CVE-2024-23342, PYSEC-2026-1325.",
            "cvss": {"version": "3.1", "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", "score": 7.4}, "securitySeverity": "high", "securitySeverityBasis": "cvss", "devOnly": False, "relation": "direct", "relationBasis": dependencies.BY_HAND,
        }  # fmt: skip
        summary = {"vulnerablePackages": {"critical": 0, "high": 1, "medium": 0, "low": 0, "null": 0}, "packagesByRelation": {"direct": 1, "transitive": 0, "unknown": 0}, "vulnerablePackagesByRelation": {"direct": 1, "transitive": 0, "unknown": 0}}
        component = {
            "name": "ecdsa", "version": "0.19.2", "ecosystem": "PyPI", "purl": "pkg:pypi/ecdsa@0.19.2", "licence": None, "licenceClass": "unknown", "dev": False, "relation": "direct", "relationBasis": dependencies.BY_HAND, "direct": True,
            "source": "registry", "file": "requirements.txt", "line": 1, "vulnerabilities": [],
        }  # fmt: skip
        with mock.patch.object(PackageIndex, "_get", side_effect=AssertionError), mock.patch.object(dependencies._IndexNetwork, "__call__", side_effect=AssertionError):
            result, bom = scan_dependencies(root, fetch=Osv()), sbom.build_sbom(root)
        # As text, so that the order of the fields counts too.
        self.assertEqual(json.dumps(result), json.dumps({"findings": [finding], "skipped": [unpinned, {"path": "Python dependencies", "reason": "their lock files record no licences, so these were not checked"}], "errors": [], "summary": summary}))
        self.assertEqual(json.dumps(bom), json.dumps({"components": [component], "skipped": [unpinned, {"path": "OSV.dev", "reason": "offline, so known vulnerabilities were not looked up"}], "errors": []}))

    def test_a_resolved_package_is_related_as_the_pinned_ones_of_its_file(self):
        answers = {"a": project("a", "1.0", "2.0"), "a/2.0": pinned("a", "2.0"), "b/1.0": pinned("b", "1.0")}
        for start, relation in [("", "direct"), ("# This file is autogenerated by pip-compile\n", "unknown")]:
            _, _, components = self.resolve({"requirements.txt": f"{start}a>=1\nb==1.0\n"}, answers)
            self.assertEqual({(c["name"], c["relation"], c.get("relationBasis")) for c in components}, {(name, relation, dependencies.BY_HAND if relation == "direct" else None) for name in "ab"})

    def test_licences_from_each_source(self):
        osi = "License :: OSI Approved"
        for info, expected in [
            ({"license_expression": "Apache-2.0", "classifiers": [f"{osi} :: MIT License"], "license": "x"}, ("Apache-2.0", "expression")),
            ({"classifiers": ["Topic :: X", osi, f"{osi} :: MIT License"], "license": "x"}, ("MIT", "classifiers")),
            ({"classifiers": [f"{osi} :: GNU General Public License v3 (GPLv3)"]}, ("GPL-3.0-only", "classifiers")),
            ({"classifiers": [f"{osi} :: MIT License", f"{osi} :: ISC License (ISCL)"]}, ("MIT AND ISC", "classifiers")),
            ({"classifiers": [f"{osi} :: MIT License", f"{osi} :: Mozilla Public License 2.0 (MPL 2.0)"]}, ("MIT, MPL-2.0", "classifiers")),
            ({"classifiers": [f"{osi} :: BSD License"], "license": "whatever"}, ("BSD (variant not stated)", "classifiers")),
            ({"classifiers": [f"{osi} :: BSD License"], "license": "BSD-3-Clause"}, ("BSD-3-Clause", "classifiers+text")),
            ({"classifiers": [f"{osi} :: Apache Software License"], "license": "Apache License 2.0"}, ("Apache-2.0", "classifiers+text")),
            ({"classifiers": [f"{osi} :: BSD License"], "license": "MIT"}, ("BSD (variant not stated)", "classifiers")),
            ({"license": "MIT"}, ("MIT", "text")),
            ({"license": "Mine\n\n  own"}, ("Mine own", "text")),
            ({"license": "UNKNOWN"}, (None, None)),
            ({"license": 7, "license_expression": ["MIT"], "classifiers": {"a": 1}}, (None, None)),
            ({"classifiers": [None, 7, "License", "License :: "]}, (None, None)),
        ]:
            self.assertEqual(dependencies._index_licence(info), expected, info)

    def test_the_classifiers_of_licences_have_an_identifier_and_a_class(self):
        def of(*names, text=None):
            licence, _ = dependencies._index_licence({"classifiers": [f"License :: OSI Approved :: {name}" for name in names], "license": text})
            return licence, sbom._licence_class(licence)

        for name, licence, kind in [
            ("Apache Software License", "Apache (version not stated)", "permissive"), ("BSD License", "BSD (variant not stated)", "permissive"), ("Python Software Foundation License", "PSF (version not stated)", "permissive"),
            ("GNU General Public License (GPL)", "GPL (version not stated)", "copyleft"), ("GNU Library or Lesser General Public License (LGPL)", "LGPL (version not stated)", "copyleft"),
            ("GNU Affero General Public License v3 or later (AGPLv3+)", "AGPL-3.0-or-later", "copyleft"), ("CMU License (MIT-CMU)", "MIT-CMU", "permissive"), ("Universal Permissive License (UPL)", "UPL-1.0", "permissive"),
            ("Common Development and Distribution License 1.0 (CDDL-1.0)", "CDDL-1.0", "copyleft"), ("SIL Open Font License 1.1 (OFL-1.1)", "OFL-1.1", "copyleft"), ("Zope Public License", "ZPL (version not stated)", "permissive"),
            # Not in the table.
            ("Jabber Open Source License", "Jabber Open Source License", "unknown"), ("BSD Licence of mine", "BSD Licence of mine", "unknown"),
        ]:
            self.assertEqual(of(name), (licence, kind), name)
        # Each entry of the table is a licence that the rules know.
        for name in dependencies.CLASSIFIERS:
            licence, kind = of(name)
            self.assertIn(kind, ("permissive", "copyleft"), name)
            problem = dependencies._licence_problem(dependencies.Package("PyPI", "a", "1", 1, licence=licence))
            self.assertEqual(problem is None, kind == "permissive", name)
            self.assertEqual("copyleft" in (problem or ""), kind == "copyleft", name)
        self.assertEqual(of("BSD License", "MIT License"), ("BSD (variant not stated) AND MIT", "permissive"))
        self.assertEqual(of("BSD License", "GNU General Public License (GPL)"), ("BSD (variant not stated), GPL (version not stated)", "unknown"))
        # The text can still say which one of the family it is.
        self.assertEqual(of("BSD License", text="BSD-3-Clause"), ("BSD-3-Clause", "permissive"))
        self.assertEqual(of("Python Software Foundation License", text="PSF-2.0"), ("PSF-2.0", "permissive"))

    def test_licence_findings_of_python_packages(self):
        infos = {"a": {"license_expression": "MIT"}, "b": {"license_expression": "MPL-2.0"}, "c": {"license_expression": None, "classifiers": ["License :: Other/Proprietary License"]}, "d": {"license_expression": None}, "e": {"license_expression": None, "license": "<b>x</b>\x1b[31m\u202e" + "y" * 5000}}
        files = {"poetry.lock": "".join(f'[[package]]\nname = "{name}"\nversion = "1.0"\n' for name in infos)}
        result, web, components = self.resolve(files, {f"{name}/1.0": pinned(name, "1.0", **info) for name, info in infos.items()})
        self.assertEqual(web.asked, [f"{name}/1.0" for name in infos])
        self.assertEqual([(f["title"].removeprefix("Dependency licence to check: ")[:14], f["body"].split(",")[0], f.get("licenceSource")) for f in result["findings"]], [
            ("b 1.0 (MPL-2.0", "This is a copyleft licence", "expression"),
            ("c 1.0 (Other/P", "This is not an SPDX licence expression", "classifiers"),
            ("d 1.0 (missing", "The package index records no licence for this package", None),
            ("e 1.0 (<b>x</b", "This is not an SPDX licence expression", "text"),
        ])  # fmt: skip
        licence = components[-1]["licence"]
        self.assertEqual(len(licence), 200)
        self.assertNotRegex(licence, "[\x00-\x1f\u202e]")
        self.assertEqual(result["skipped"], [])

    def test_a_licence_of_another_version_is_not_taken(self):
        result, web, components = self.resolve({"requirements.txt": "a<2\n"}, {"a": project("a", "1.0", "2.0")})
        self.assertEqual((web.asked, components[0]["version"], components[0]["licence"]), (["a", "a/1.0"], "1.0", None))
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["skipped"][-1], {"path": "Python dependencies", "reason": "the licences of 1 package version(s) were not read, because the package index does not have it: a 1.0"})
        # Without following what it needs, there is no request for that version.
        result, web, _ = self.resolve({"requirements.txt": "# generated by x\na<2\n"}, {"a": project("a", "1.0", "2.0")})
        self.assertEqual((web.asked, result["skipped"]), (["a"], [{"path": "Python dependencies", "reason": "the licences of 1 package version(s) were not read, because the answer of the package index has the licence of another version: a 1.0"}]))
        # The index writes 1.0 for 1.0.0.
        self.assertEqual(self.resolve({"requirements.txt": "a==1.0.0\n"}, {"a/1.0.0": pinned("a", "1.0")})[2][0]["licence"], "MIT")

    def test_answers_that_cannot_be_used(self):
        good = project("a", "1.0")
        for answer, reason in [
            (Response(404), "the package index does not have it"),
            (Response(503), "the package index answered with status 503"),
            (Response(302, [("Location", "https://evil.example/")], good), "the package index redirected the request, which is not followed"),
            (Response(200, body=good, truncated=True), "the answer of the package index is over 5 MB"),
            (Response(200, body=good + b" " * dependencies.MAX_INDEX_BYTES), "the answer of the package index is over 5 MB"),
            (Response(error="no\x1b answer"), "the package index did not answer: no  answer"),
            (TimeoutError(), "the package index did not answer: it took too long"),
            (project("b", "1.0"), "the package index answered about another package"),
            (project("a", "1.0", info={"name": "a" * 10_000}), "the package index answered about another package"),
            (project("a", "1.0", info={"name": 7}), "the package index answered about another package"),
            (project("a", "\u202e1"), dependencies.MALFORMED_ANSWER),
            (project("a", "1.0", releases=[]), dependencies.MALFORMED_ANSWER),
            (project("a", "1.0", releases={str(i): [] for i in range(20_001)}), dependencies.MALFORMED_ANSWER),
            (b"", dependencies.MALFORMED_ANSWER), (b"[]", dependencies.MALFORMED_ANSWER), (b"\xff\xfe", dependencies.MALFORMED_ANSWER), (b"[" * 1_000_000, dependencies.MALFORMED_ANSWER), (b'{"info": ' + b"9" * 10_000 + b"}", dependencies.MALFORMED_ANSWER),
            (project("a", "1.0", releases={"1.0": [{"yanked": None}, 7], "2.0": 7, "3.0": [{"yanked": True}]}), "the package index has no final release of it that is not yanked"),
            (project("a", "0.5"), "no final release that is not yanked satisfies its version specifier"),
        ]:  # fmt: skip
            result, web, components = self.resolve({"requirements.txt": "a>=1\n"}, {"a": answer})
            self.assertEqual((len(web.requests), components, result["findings"]), (1, [], []))
            self.assertEqual(result["skipped"], [{"path": "requirements.txt", "reason": f"1 requirement(s) were not resolved, because {reason}: a"}])
        self.assertIn("answered about another version", self.reasons({"requirements.txt": "a==1.0\n"}, {"a/1.0": pinned("a", "2.0")})[0][1])

    def test_crafted_names_do_not_change_the_request(self):
        lines = ["../../x", "a/../b", "a?b", "a#b", "a%2fb", "a b", "a\\b", "a\tb", "é", "_a", "a_", "a:80", "a" * 215, "..", "a\u202e"]
        self.assertEqual(self.resolve({"requirements.txt": "\n".join(lines)})[1].requests, [])
        self.assertEqual(self.resolve({"requirements.txt": "A_b..c>=1\n"})[1].asked, ["a-b-c"])
        self.assertEqual(self.resolve({"requirements.txt": "a==1.0+x!y\n"})[1].asked, ["a/1.0%2Bx%21y"])
        index = PackageIndex(web := Index())
        index.ask([("../x", None), ("a/b", None), ("A", None), ("a", "1/../2"), ("a", ""), ("a\n", None)])
        self.assertEqual((web.requests, set(index.answers.values())), ([], {dependencies.IS_UNREADABLE}))

    def test_the_limit_on_packages(self):
        with mock.patch.object(dependencies, "MAX_INDEX_PACKAGES", 3):
            result, web, _ = self.resolve({"requirements.txt": "p==1\nq==1\na\nb\na>1\n"}, {name: project(name, "1", "2") for name in "ab"} | {"p/1": pinned("p", "1")})
        # Those without a version first.
        self.assertEqual(web.asked, ["a", "b", "p/1"])
        self.assertEqual((result["skipped"][0], result["skipped"][-1]), (
            {"path": "requirements.txt", "reason": "1 requirement(s) were not resolved, because what it needs is not known, as the limit is 600 packages in one scan: q 1"},
            {"path": "Python dependencies", "reason": "the licences of 1 package version(s) were not read, because the limit is 600 packages in one scan: q 1"},
        ))  # fmt: skip
        result, web, _ = self.resolve({"requirements.txt": "".join(f"p{i}\n" for i in range(610))})
        self.assertEqual(len(web.requests), 600)
        self.assertIn("10 requirement(s) were not resolved, because the limit is 600 packages in one scan: p600, p601, p602, p603, p604 and 5 more", [s["reason"] for s in result["skipped"]])

    def test_the_limit_on_requirements(self):
        with mock.patch.object(dependencies, "MAX_REQUIREMENTS", 2), mock.patch.object(dependencies, "MAX_ENTRIES", 2):
            result, web, _ = self.resolve({"a/requirements.txt": "# generated by x\na\nb\nc\n-e x\nd==1\n", "b/requirements.txt": "e\n"}, {name: project(name, "1") for name in "abce"})
        self.assertEqual(web.asked, ["a", "b", "d/1"])
        reason = "{} requirement(s) were not resolved, because the limit is 5000 requirements in one file and in one scan{}"
        self.assertEqual([s for s in result["skipped"] if s["path"] != "Python dependencies"], [{"path": "a/requirements.txt", "reason": reason.format(2, "")}, {"path": "b/requirements.txt", "reason": reason.format(1, ": e")}])

    def test_many_and_long_requirements_take_a_limited_time(self):
        texts = ["a\n" * 1_000_000, "a" + " " * 1_000_000 + "!", "a[" * 500_000, "a>=1" + ",>=1" * 100_000, "a;" + "x" * 1_000_000, "a" + "1.*" * 300_000]
        start = time.monotonic()
        for text in texts:
            dependencies._requirement_lines(text, ">=3.11")
        self.assertLess(time.monotonic() - start, 60)

    def test_a_manifest_with_very_many_requirements(self):
        """The file of the review took 40 seconds for each of three readings, in run.py."""
        python = ",".join([">=3.0", *(f"!=3.0.{i}" for i in range(1, 20))])
        rows = "".join("""'a;python_version<"3"',\n""" for _ in range(30_000))
        root = temp_repo(self, {"pyproject.toml": f"[project]\nrequires-python = '{python}'\ndependencies = [\n{rows}]\n"})
        start = time.monotonic()
        found = scanner_run._dependencies(root, scanner_run._Scan((), True, Osv({}), None, lambda line: None, resolve_unpinned=True, index_transport=(web := Index())))
        self.assertLess(time.monotonic() - start, 10)
        self.assertEqual(web.requests, [])
        self.assertEqual([s["reason"] for s in found["skipped"]], ["25000 more requirement(s) were not read, because the limit is 5000 in one file", "5000 requirement(s) were not resolved, because its marker excludes the Python versions that the project declares: a"])
        # Different ones, which no cache helps with.
        rows = "".join(f"""'p{i}>=1,<{i};python_version<"3.{i}"',\n""" for i in range(30_000))
        root = temp_repo(self, {"pyproject.toml": f"[project]\nrequires-python = '{python}'\ndependencies = [\n{rows}]\n"})
        start = time.monotonic()
        scan_dependencies(root, offline=True, index=PackageIndex(Index()))
        self.assertLess(time.monotonic() - start, 15)

    @unittest.skipIf(NEW_TOMLLIB, "this Python refuses such a key at once")
    def test_all_parsing_has_one_limit(self):
        slow = ".".join("a" * 45_000) + "=1\n"
        files = {f"{i}/{name}": text for i in range(8) for name, text in {"poetry.lock": toml_package("a", "1"), "pyproject.toml": slow}.items()}
        for index in (None, PackageIndex(Index())):
            start = time.monotonic()
            with mock.patch.object(complexity, "PARSE_SECONDS", 1), mock.patch.object(dependencies, "LOCK_SECONDS", 3):
                result = self.scan(files, index=index, offline=True)
            self.assertLess(time.monotonic() - start, 12)
            self.assertIn({"path": "7/pyproject.toml", "reason": "not parsed, because the limit for all lock files and manifests is 60 seconds"}, result["skipped"])

    def test_each_file_is_parsed_once_in_a_scan(self):
        parsed = []
        run = complexity.ParserProcess.run

        def counted(parser, function, text):
            parsed.append((function.__name__, text))
            return run(parser, function, text)

        files = {"poetry.lock": toml_package("a", "1"), "pyproject.toml": "[project]\ndependencies = ['a']\n", "x/pyproject.toml": "[project]\ndependencies = ['b']\n", "x/pdm.lock": ""}
        with mock.patch.object(complexity.ParserProcess, "run", counted):
            scanner_run._dependencies(temp_repo(self, files), scanner_run._Scan((), True, Osv({}), None, lambda line: None, resolve_unpinned=True, index_transport=Index()))
        self.assertEqual(len(parsed), len(set(parsed)))
        self.assertEqual(sum(name == "_manifest" for name, _ in parsed), 2)

    def test_the_releases_that_are_kept_have_a_limit(self):
        # One such answer took 43 MB.
        releases = {".".join(["300"] * 60 + [str(i)]): [{"yanked": False}] for i in range(18_000)}
        self.assertEqual(dependencies._releases(releases), [])
        with mock.patch.object(dependencies, "MAX_KEPT_RELEASES", 3):
            result, _, components = self.resolve({"requirements.txt": "a\nb\n"}, {name: project(name, "1", "2") for name in "ab"})
        self.assertEqual([c["name"] for c in components], ["a"])
        self.assertIn("the limit is 500000 releases in one scan: b", result["skipped"][0]["reason"])

    def test_requests_run_in_parallel_up_to_the_limit(self):
        lock, running, most = threading.Lock(), 0, 0

        def slow(scheme, host, port, path, timeout):
            nonlocal running, most
            with lock:
                running += 1
                most = max(most, running)
            time.sleep(0.05)
            with lock:
                running -= 1
            return Response(404)

        PackageIndex(slow).ask([(f"p{i}", None) for i in range(40)])
        self.assertTrue(1 < most <= 8, most)

    def test_the_deadline(self):
        seconds = 0.0
        timeouts = []

        def slow(scheme, host, port, path, timeout):
            nonlocal seconds
            timeouts.append(timeout)
            seconds += timeout
            return Response(404)

        index = PackageIndex(slow)
        with mock.patch.object(dependencies.time, "monotonic", lambda: seconds), mock.patch.object(dependencies, "MAX_IN_FLIGHT", 1), mock.patch.object(dependencies, "INDEX_DEADLINE", 25):
            index.ask([(f"p{i}", None) for i in range(5)])
        self.assertEqual(timeouts, [10, 10, 5])
        self.assertEqual(list(index.answers.values())[3:], ["the limit for all requests to the package index is 300 seconds"] * 2)

    def test_excluded_and_vendored_files_are_not_sent(self):
        files = {"old/requirements.txt": "a\nb==1\n", "vendor/x/requirements.txt": "c\nd==1\n", "vendor/pyproject.toml": "[project]\ndependencies = ['e']\n"}
        result, web, _ = self.resolve(files, excluded={"old/requirements.txt"})
        self.assertEqual(web.requests, [])
        self.assertIn({"path": "vendor/x/requirements.txt", "reason": "1 requirement(s) not pinned with == were not checked"}, result["skipped"])

    def test_the_network(self):
        """The real transport against a server on this computer."""
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.command, self.path, self.headers["User-Agent"], self.headers["Host"].partition(":")[0]))
                self.send_response(302 if "moved" in self.path else 200)
                self.send_header("Location", "https://evil.example/")
                self.end_headers()
                with contextlib.suppress(OSError):
                    self.wfile.write(b"x" * 1000)

            def log_message(self, *args):
                pass

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                network = dependencies._IndexNetwork()
                ask = lambda path: network("http", "127.0.0.1", server.server_port, path, 5)
                self.assertEqual(ask("/pypi/a/json"), Response(200, body=b"x" * 1000))
                self.assertEqual(ask("/pypi/moved/json").status, 302)
                with mock.patch.object(dependencies, "MAX_INDEX_BYTES", 100):
                    large = ask("/pypi/a/json")
                self.assertEqual((large.truncated, len(large.body)), (True, 101))
            finally:
                server.shutdown()
        self.assertEqual(seen, [("GET", path, "openaunt", "127.0.0.1") for path in ("/pypi/a/json", "/pypi/moved/json", "/pypi/a/json")])
        # As every other host, the index is only contacted at public addresses.
        with mock.patch("openaunt.dast._look_up", lambda host, timeout: ["10.0.0.1"]):
            index = PackageIndex()
            index.ask([("a", None)])
        self.assertIn("the name resolves to a non-public address", index.answers["a", None])


def declared(packages, yanked=(), **over):
    """Answers of the package index: `packages` has the requirements of each version of each name, the newest one last. `over` has fields of their info."""
    answers = {}
    for name, versions in packages.items():
        final = [version for version in versions if (name, version) not in yanked] or list(versions)
        answers[name] = project(name, *versions, yanked=[version for version in versions if (name, version) in yanked], info={"version": final[-1], "requires_dist": versions[final[-1]], **over})
        answers |= {f"{name}/{version}": pinned(name, version, requires_dist=needs, yanked=(name, version) in yanked, **over) for version, needs in versions.items()}
    return answers


class IndirectTest(DependenciesTest):
    """What the packages that a project names need."""

    resolve = ResolutionTest.resolve

    def follow(self, text, packages, files=(), yanked=(), **options):
        """The components of a requirements file by name, with the result and the fake index in self."""
        self.result, self.web, components = self.resolve({"requirements.txt": text, **dict(files)}, packages if any(isinstance(answer, bytes) for answer in packages.values()) else declared(packages, yanked), **options)
        self.components = components
        self.numbers = self.result.get("summary", {}).get("pythonResolution")
        return {c["name"]: c for c in components}

    def versions(self, *args, **options):
        return {name: c["version"] for name, c in self.follow(*args, **options).items()}

    def reasons(self):
        return [s["reason"] for s in self.result["skipped"] if s["path"] != "Python dependencies"]

    def test_a_chain_of_three_levels(self):
        packages = {"a": {"1.0": ["B_b>=1,<3"]}, "b-b": {"1.0": None, "2.0": ["c (>=1)"], "3.0": ["x"]}, "c": {"1.0": [], "1.5": ["d==1.0"]}, "d": {"1.0": None, "2.0": None}}
        osv = Osv({("PyPI", "c", "1.5"): BATCH["PyPI", "ecdsa", "0.19.2"]})
        found = self.follow("# x\na>=1\n", packages, osv=osv)
        self.assertEqual({name: c["version"] for name, c in found.items()}, {"a": "1.0", "b-b": "2.0", "c": "1.5", "d": "1.0"})
        # Names alone where the newest version is the one, the version as well for others, and only the version where a requirement names it.
        self.assertEqual(self.web.asked, ["a", "b-b", "b-b/2.0", "c", "d/1.0"])
        self.assertEqual(queried(osv), [("PyPI", name, version) for name, version in [("a", "1.0"), ("b-b", "2.0"), ("c", "1.5"), ("d", "1.0")]])
        day = datetime.now(timezone.utc).date().isoformat()
        node = lambda name, version: {"name": name, "version": version}
        [finding] = [f for f in self.result["findings"] if f["category"] == "security"]
        for item in (found["c"], finding):
            self.assertEqual({key: item[key] for key in ("relation", "introducedBy", "introducedByMore", "path", "pathMore", "resolved", "file", "line")}, {
                "relation": "transitive", "introducedBy": [node("a", "1.0")], "introducedByMore": 0, "path": [node("a", "1.0"), node("b-b", "2.0"), node("c", "1.5")], "pathMore": 0,
                "resolved": {"from": "c (>=1)", "how": "newest matching release, following requirements declared on the package index", "on": day, "target": TARGET}, "file": "requirements.txt", "line": 2,
            })  # fmt: skip
            self.assertNotIn("conflict", item)
        self.assertIn(f"No file of the project pins this version. It is the one that a new installation for {TARGET} would most likely get on {day}.", finding["body"])
        self.assertEqual((found["c"]["direct"], found["c"]["licence"], found["a"]["relation"]), (False, "MIT", "direct"))
        self.assertEqual(self.numbers, {"on": day, "targets": [{"environment": TARGET, "basis": "default: no version declared in the project's dependency files"}], "named": 1, "indirect": 3, "conflicts": 0, "notApplicable": 0, "notFollowed": {}, "isComplete": True})
        self.assertEqual(self.result["skipped"], [{"path": "Python dependencies", "reason": f"1 package(s) that the project names need 3 other(s), in the newest matching releases of {day} for {TARGET} (default: no version declared in the project's dependency files). This is what a new installation there would most likely get, not what is deployed. 0 package(s) have requirements that conflict. 0 declared requirement(s) are for other environments or for extras that nothing asks for."}])

    def test_two_dependents_constrain_one_package(self):
        packages = {"a": {"1": ["c>=2"]}, "b": {"1": ["c<4,!=3.5"]}, "c": {"1": [], "2": [], "3": [], "3.5": [], "4": []}}
        found = self.follow("a\nb==1\n", packages)
        self.assertEqual((found["c"]["version"], found["c"]["resolved"]["from"], [n["name"] for n in found["c"]["introducedBy"]]), ("3", "c>=2 and c<4,!=3.5", ["a", "b"]))
        self.assertEqual((self.numbers["conflicts"], self.numbers["isComplete"]), (0, True))
        # So does what the project says about it without naming it as a requirement of its own.
        found = self.follow("-c constraints.txt\na\n", packages, {"constraints.txt": "c<3\n"})
        self.assertEqual((found["c"]["version"], found["c"]["resolved"]["from"]), ("2", "c>=2 and c<3"))

    def test_requirements_that_conflict(self):
        packages = {"a": {"1": ["c>=2", "d"]}, "b": {"1": ["c<2"]}, "c": {"1": ["x"], "2": ["x"]}, "d": {"1": ["b2"]}, "b2": {"1": ["d<1", "a"]}}
        osv = Osv({})
        found = self.follow("a\nb\n", packages, osv=osv)
        self.assertEqual((found["c"]["version"], found["c"]["purl"], "resolved" in found["c"], found["c"]["licence"]), ("", "pkg:pypi/c", False, None))
        self.assertEqual(found["c"]["conflict"], {"why": "requirements conflict: no final release that is not yanked satisfies all of them", "requirements": [{"requirement": "c>=2", "by": "a 1"}, {"requirement": "c<2", "by": "b 1"}], "more": 0})
        self.assertEqual(found["c"]["path"], [{"name": "a", "version": "1"}, {"name": "c", "version": None}])
        self.assertNotIn("c", [name for _, name, _ in queried(osv)])
        self.assertNotIn("x", found)
        # One that is found when the version is decided does not change it.
        self.assertEqual((found["d"]["version"], found["d"]["conflict"]), ("1", {"why": "requirements conflict: some exclude the version", "requirements": [{"requirement": "d<1", "by": "b2 1"}], "more": 0}))
        self.assertEqual((self.numbers["conflicts"], self.numbers["isComplete"]), (2, False))
        self.assertIn("incomplete", self.result["skipped"][-1]["reason"])
        self.assertEqual(self.reasons(), ["1 requirement(s) were not resolved, because requirements conflict: no final release that is not yanked satisfies all of them (required by another package): c"])
        document = sbom.to_cyclonedx(self.components, "x")
        [unknown] = [c for c in document["components"] if c["name"] == "c"]
        self.assertEqual(("version" in unknown, unknown["properties"]), (False, [{"name": "openaunt:conflict", "value": "requirements conflict: no final release that is not yanked satisfies all of them: c>=2 (a 1), c<2 (b 1)"}]))
        # Also on a package that the project itself names.
        found = self.follow("a\nc==1\n", packages)
        self.assertEqual((found["c"]["relation"], found["c"]["version"], found["c"]["conflict"]["requirements"]), ("direct", "1", [{"requirement": "c>=2", "by": "a 1"}]))

    def test_cycles_end(self):
        packages = {"a": {"1": ["b", "a[x]", "a"]}, "b": {"1": ["c"]}, "c": {"1": ["b[y]", "a"]}}
        found = self.follow("a\n", packages)
        self.assertEqual((sorted(found), [n["name"] for n in found["c"]["path"]]), (["a", "b", "c"], ["a", "b", "c"]))

    def test_extras(self):
        packages = {
            "a": {"1": ["base", "one; extra == 'x_1'", "two; extra == 'y'", "a[y]; extra == 'all'", "three; python_version < '3' and extra == 'x-1'"]},
            "b": {"1": ["a[all]"]},
            **{name: {"1": []} for name in ("base", "one", "two", "three")},
        }
        for text, names in {"a": "a base", "a[X.1]": "a base one", "a[x-1,y]==1": "a base one two", "a[all]>=1": "a base two", "a[nope]": "a base", "a\nb": "a b base two", "a[x_1]==1\nloose": "a base one"}.items():
            self.assertEqual(" ".join(sorted(self.follow(f"{text}\nz\n", packages))), names, text)
        self.follow("a[x-1]\n", packages)
        self.assertEqual(self.numbers["notApplicable"], 3)

    def test_each_variable_and_operator_of_markers(self):
        variables = dependencies._Target("3.12", "", "").variables | {"extra": ""}
        for marker, expected in {
            "python_version >= '3.8'": True, "python_version < '3.10'": False, "python_version == '3.12'": True, "python_version != '3.12'": False, "python_version <= '3.9'": False, "python_version > '3.12'": False, "python_version ~= '3.8'": True,
            "python_version === '3.12'": True, "python_version == '3.*'": True, "python_version in '3.11, 3.12'": True, "python_version not in '2.7 3.0'": True, "'3.8' <= python_version": True, "'3.13' > python_version": True,
            "python_full_version < '3.11.3'": False, "python_full_version >= '3.12.4'": True, "python_full_version <= '3.11.0a6'": False, "sys_platform == 'linux'": True, "sys_platform == \"win32\"": False, "sys_platform != 'darwin'": True, "'linux' in sys_platform": True,
            "sys.platform == 'linux'": True, "platform_system == 'Windows'": False, "platform_system in 'Linux Darwin'": True, "os_name == 'nt'": False, "os.name == 'posix'": True, "platform_machine == 'x86_64'": True, "platform_machine not in 'arm64 aarch64'": True,
            "implementation_name == 'cpython'": True, "platform_python_implementation != 'PyPy'": True, "python_implementation == 'CPython'": True, "extra == 'x'": False, "extra != 'x'": True, "extra in 'x y'": False,
            "python_version >= '3.8' and sys_platform == 'win32' or os_name == 'posix'": True, "python_version >= '3.8' and (sys_platform == 'win32' or os_name == 'nt')": False, "(os_name == 'nt' or (python_version > '3' and (sys_platform == 'linux')))": True,
            # A part that is not known counts only where the others do not settle it.
            "platform_release == '5'": None, "platform_release == '5' or os_name == 'posix'": True, "platform_release == '5' and os_name == 'nt'": False, "platform_release == '5' and os_name == 'posix'": None,
            **dict.fromkeys(["", "x", "python_version", "python_version >", "python_version = '3'", "python_version > 3", "(os_name == 'nt'", "os_name == 'nt')", "os_name == 'nt' and", "os_name == 'nt' os_name == 'nt'", "'a' == 'a'", "os_name == sys_platform", "sys_platform < 'x'",
                "python_version >= 'x'", "python_version == '3.²*'", "python_version > '3,<9'", "python_full_version in '3.12.1'", "os_name == 'nt", "not os_name == 'nt'", "os_name not 'nt'", "é == 'x'", "and", "((((", ")", "(" * 400 + "os_name == 'nt'" + ")" * 400]),
        }.items():  # fmt: skip
            self.assertIs(dependencies._holds(dependencies._marker(marker), variables), expected, marker)
        # The patch release of a file counts.
        self.assertIs(dependencies._holds(dependencies._marker("python_full_version < '3.11.3'"), dependencies._Target("3.11", ".2", "").variables), True)

    def test_markers_of_requirements(self):
        packages = {"a": {"1": ["b; sys_platform == 'win32'", "c; python_version >= '3.8'", "d; platform_release > '5'", "e; what is this", "f<1; platform_release > '5'"]}, **{name: {"1": []} for name in "bcdef"}}
        found = self.follow("a\nb==1; sys_platform == 'win32'\ng==1; sys_platform == 'win32'\n", {**packages, "g": {"1": ["h"]}})
        self.assertEqual({name: c.get("resolved", {}).get("markerIgnored") for name, c in found.items()}, {"a": None, "b": None, "c": None, "d": True, "e": True, "f": None, "g": None})
        self.assertEqual((found["b"]["relation"], found["f"]["version"], self.numbers["notApplicable"]), ("direct", "", 1))
        # A version that the project pins for another environment is not taken.
        found = self.follow("a==1\nb<1.5\nc==1; python_version < '3'\n", {"a": {"1": ["c"]}, "b": {"1": []}, "c": {"1": [], "2": []}})
        self.assertEqual([(c["version"], c["relation"]) for c in self.components if c["name"] == "c"], [("2", "transitive"), ("1", "direct")])

    def test_the_target_environment(self):
        packages = {"a": {"1": ["old; python_version < '3.12'", "new; python_version >= '3.12'"]}, "old": {"1": []}, "new": {"1": []}}
        manifest = "[project]\nrequires-python = '{}'\n"
        for files, target, name in [
            ({}, "3.13 on Linux, 64-bit (x86_64)|default: no version declared in the project's dependency files", "new"),
            ({"pyproject.toml": manifest.format(">=3.9")}, "3.13 on Linux, 64-bit (x86_64)|default, which pyproject.toml allows", "new"),
            ({"pyproject.toml": manifest.format(">=3.9,<3.12")}, "3.11 on Linux, 64-bit (x86_64)|the nearest to 3.13 that pyproject.toml allows", "old"),
            ({"pyproject.toml": manifest.format(">=3.14")}, "3.14 on Linux, 64-bit (x86_64)|the nearest to 3.13 that pyproject.toml allows", "new"),
            ({".python-version": "# x\n3.11.4\n3.12\n"}, "3.11.4 on Linux, 64-bit (x86_64)|from .python-version", "old"),
            ({".python-version": "3.10\r\n", "pyproject.toml": manifest.format(">=3.11")}, "3.11 on Linux, 64-bit (x86_64)|the nearest to 3.10 that pyproject.toml allows", "old"),
            ({".python-version": "pypy3.10\n", "pyproject.toml": manifest.format("nonsense")}, "3.13 on Linux, 64-bit (x86_64)|default: no version declared in the project's dependency files", "new"),
        ]:
            found = self.follow("a\n", packages, files)
            environment, _, basis = f"CPython {target}".partition("|")
            self.assertEqual((self.numbers["targets"], sorted(found)), ([{"environment": environment, "basis": basis}], ["a", name]), files)
            self.assertEqual(found[name]["resolved"]["target"], environment)
        # Each folder has its own.
        _, _, components = self.resolve({"x/requirements.txt": "a\n", "x/.python-version": "3.11", "y/requirements.txt": "a\n"}, declared(packages))
        self.assertEqual([(c["file"], c["name"]) for c in components], [("x/requirements.txt", "a"), ("x/requirements.txt", "old"), ("y/requirements.txt", "a"), ("y/requirements.txt", "new")])

    def test_releases_that_are_not_chosen_at_depth(self):
        packages = {"a": {"1": ["b", "c==1.0b2", "d==2", "e==1.0b1"]}, "b": {"1": [], "2": [], "3rc1": [], "4": []}, "c": {"0.9": [], "1.0b2": ["f"], "1.0b3": []}, "d": {"1": [], "2": []}, "e": {"1.0b1": [], "0.1": []}, "f": {"1": []}}
        found = self.follow("a\n", packages, yanked={("b", "4"), ("d", "2"), ("e", "1.0b1")})
        # A pre-release only where a requirement names it as the one version.
        self.assertEqual({name: c["version"] for name, c in found.items()}, {"a": "1", "b": "2", "c": "1.0b2", "d": "", "e": "", "f": "1"})
        packages = {"a": {"1": ["b==1.0b1", "c"]}, "c": {"1": ["b"]}, "d": {"1": ["b<1"]}, "b": {"0.5": [], "1.0b1": []}}
        self.assertEqual(self.versions("a\n", packages)["b"], "1.0b1")
        self.assertEqual(self.versions("a\nd\n", packages)["b"], "")
        self.assertEqual(self.versions("a\n", {"a": {"1": ["b==1", "c"]}, "c": {"1": ["d"]}, "d": {"1": []}, "b": {"1": [], "2": []}}), {"a": "1", "b": "1", "c": "1", "d": "1"})
        self.assertEqual(self.versions("a\n", {"a": {"1": ["b==1", "b==2"]}, "b": {"1": [], "2": []}}), {"a": "1", "b": ""})
        self.assertEqual(self.versions("a\n", declared({"a": {"1": ["b==1"]}}) | {"b/1": pinned("b", "1", requires_python="<3")}), {"a": "1"})
        self.assertIn("no matching release supports", self.reasons()[0])
        # What cannot run on the version of Python is passed over.
        answers = declared({"a": {"1": ["b"]}}) | {"b": project("b", "1", "2", releases={"1": [{"yanked": False}], "2": [{"yanked": False, "requires_python": ">=3.14"}]}), "b/1": pinned("b", "1")}
        self.assertEqual(self.versions("a\n", answers)["b"], "1")

    def test_a_version_that_a_file_pins_is_taken(self):
        packages = {"a": {"1": ["b>=1"]}, "b": {"1": ["c"], "2": ["d"]}, "c": {"1": []}, "d": {"1": []}}
        for files in [{"constraints.txt": "b==1\n"}, {"deploy/requirements-lock.txt": "# generated by x\nb==1\n"}, {"other/pdm.lock": '[[package]]\nname = "b"\nversion = "1"\n'}]:
            found = self.follow("a\n", packages, files)
            self.assertNotIn("d", found)
            self.assertEqual([(c["version"], c["relation"], "resolved" in c) for c in self.components if c["name"] == "b" and c["file"] == "requirements.txt"], [("1", "transitive", False)], files)
            self.assertEqual([n["name"] for n in found["c"]["path"]], ["a", "b", "c"])
            self.assertNotIn("b", self.web.asked)
        self.follow("a\n", packages, {"constraints.txt": "b==1\n", "constraints-x.txt": "b==2\n"})
        self.assertEqual(self.reasons(), ["1 requirement(s) were not resolved, because files in the project have different exact versions of it (required by another package): b"])
        self.assertEqual((self.web.asked, self.numbers["isComplete"]), (["a"], False))

    def test_each_file_that_a_person_wrote_is_an_environment(self):
        packages = {"a": {"1": ["b>=1"]}, "b": {"1": ["c"], "2": ["d"]}, "c": {"1": []}, "d": {"1": []}, "e": {"1": ["b<2"]}}
        files = {"requirements-x.txt": "a\n", "requirements-y.txt": "-r requirements.txt\ne\n", "requirements-z.txt": "a\ne\n"}
        self.follow("a\nb==2\n", packages, files)
        listed = {}
        for c in self.components:
            listed.setdefault(c["file"], []).append(f"{c['name']} {c['version']} {c['relation']}{' conflict' if 'conflict' in c else ''}")
        self.assertEqual(listed, {
            "requirements.txt": ["a 1 direct", "d 1 transitive", "b 2 direct"],
            # It has its own newest version of b, and not the one that only another file pins.
            "requirements-x.txt": ["a 1 direct", "b 2 transitive", "d 1 transitive"],
            # The packages of the file that it includes are listed there.
            "requirements-y.txt": ["e 1 direct", "d 1 transitive"],
            "requirements-z.txt": ["a 1 direct", "b 1 transitive", "c 1 transitive", "e 1 direct"],
        } | {"requirements.txt": listed["requirements.txt"], "requirements-y.txt": listed["requirements-y.txt"]})  # fmt: skip
        self.assertEqual(set(listed["requirements.txt"]), {"a 1 direct", "b 2 direct", "d 1 transitive"})
        self.assertEqual(set(listed["requirements-y.txt"]), {"e 1 direct", "d 1 transitive"})
        self.follow("a\n", packages, {"requirements-x.txt": "a==1\nb\n"})
        self.assertEqual([c["relation"] for c in self.components if c["name"] == "a"], ["direct", "direct"])

    def test_nothing_is_followed_when_a_lock_file_has_the_whole_set(self):
        answers = declared({"a": {"1": ["b"], "2": ["b"]}, "b": {"1": []}})
        manifest = "[project]\nname = 'app'\ndependencies = ['a==1']\n"
        entry = toml_package("a", "1")
        for files, asked in [
            ({"poetry.lock": entry, "pyproject.toml": manifest}, ["a/1"]),
            ({"uv.lock": entry, "requirements.txt": "a\n"}, ["a/1"]),
            ({"pdm.lock": entry, "pyproject.toml": manifest}, ["a/1"]),
            ({"Pipfile.lock": json.dumps({"default": {"a": {"version": "==1"}}}), "pyproject.toml": manifest}, ["a/1"]),
            ({"requirements.txt": "# This file is autogenerated by pip-compile\na==1\n    # via app (pyproject.toml)\n", "pyproject.toml": manifest}, ["a/1"]),
            ({"requirements.txt": "# exported by x\na==1\n"}, ["a/1"]),
        ]:
            result, web, components = self.resolve(files, answers)
            self.assertEqual((web.asked, {c["name"] for c in components}, result["summary"].get("pythonResolution", {}).get("indirect", 0)), (asked, {"a"}, 0), files)
            self.assertNotIn("Python dependencies", [s["path"] for s in result["skipped"]])

    def test_a_file_with_only_exact_versions_is_judged_by_what_its_packages_need(self):
        packages = {"a": {"1": ["b>=1", "w; sys_platform == 'win32'", "x; extra == 'x'"]}, "b": {"1": ["c"], "2": ["d"]}, "c": {"1": [], "2": []}, "x": {"1": ["y"]}, "y": {"1": []}}
        # The one that has all of it stays as it is, also where a package is for another environment.
        for text in ("a==1\nb==1\nc==1\n", "a[x]==1\nb==1\nc==1\nx==1\ny==1\n", "-r base.txt\na==1\n"):
            found = self.follow(text, packages, {"base.txt": "b==1\nc==1\n"})
            self.assertEqual(({c["relation"] for c in found.values()}, len(found), self.numbers, self.result["skipped"]), ({"unknown"}, text.count("==1"), None, []), text)
            self.assertEqual(self.web.asked, sorted(f"{name}/1" for name in found) if "base" not in text else ["a/1"])
        # In the others the missing ones are followed, constrained by the versions of the file.
        found = self.follow("a==1\nb==1\n", packages)
        self.assertEqual([(c["name"], c["version"], c["relation"], "resolved" in c) for c in self.components], [("a", "1", "direct", False), ("b", "1", "direct", False), ("c", "2", "transitive", True)])
        self.assertEqual((found["a"]["relationBasis"], [n["name"] for n in found["c"]["path"]]), ("named in a requirements file that lacks packages which these need", ["b", "c"]))
        self.assertEqual((self.numbers["named"], self.numbers["indirect"]), (2, 1))
        # One that is only missing through an extra, and one that needs more in turn.
        self.assertEqual(sorted(self.follow("a[x]==1\nb==1\nc==1\nx==1\n", packages)), ["a", "b", "c", "x", "y"])
        self.assertEqual(self.versions("a==1\n", packages), {"a": "1", "b": "2"})
        # Its versions are then those of its own environment only.
        self.follow("a==1\nb==1\n", packages, {"requirements-x.txt": "b\nz\n"})
        self.assertEqual([c["version"] for c in self.components if c["name"] == "b"], ["2", "1"])
        # Without the metadata nothing shows which it is.
        found = self.follow("a==1\nz==1\n", {"a": {"1": []}})
        self.assertEqual(([c["relation"] for c in found.values()], self.numbers["isComplete"]), (["unknown"] * 2, False))
        self.assertIn("what it needs is not known", self.reasons()[0])

    def test_with_the_option_off_a_file_with_only_exact_versions_has_a_note(self):
        note = {"path": "requirements.txt", "reason": "the dependency graph is not known: indirect packages were not looked up, and every requirement has an exact version, so nothing shows whether some are missing"}
        for files, is_noted in [
            ({"requirements.txt": "a==1\n"}, True), ({"requirements.txt": "a==1\nb\n"}, False), ({"requirements.txt": "# generated by x\na==1\n"}, False), ({"requirements.txt": "a==1 --hash=sha256:0\n"}, False),
            ({"requirements.txt": ""}, False), ({"requirements.txt": "a==1\n", "uv.lock": toml_package("a", "1")}, False),
        ]:  # fmt: skip
            root = temp_repo(self, files)
            for skipped in (scan_dependencies(root, fetch=Osv({}))["skipped"], sbom.build_sbom(root)["skipped"]):
                self.assertEqual(note in skipped, is_noted, files)
        # The history of a repository knows this note as one about a file that was read.
        from openaunt.ui.trends import READ

        self.assertTrue(READ.fullmatch(note["reason"]))
        # With the option it is there when nothing may be asked.
        result, web, _ = self.resolve({"requirements.txt": "a==1\n", "pip.conf": "x"})
        self.assertEqual((web.requests, note in result["skipped"]), ([], True))

    def test_nothing_is_asked_with_another_index(self):
        for files in ({"pip.conf": "x"}, {"constraints.txt": "-i https://corp.example/simple\n"}):
            self.assertEqual(sorted(self.follow("a\nb==1\n", {"a": {"1": ["b"]}, "b": {"1": ["c"]}}, files)), ["b"])
            self.assertEqual((self.web.requests, self.numbers), ([], None))
        # Nor for a name that is one of the project itself, or that it has from elsewhere.
        files = {"x/pyproject.toml": "[project]\nname = 'mine'\ndependencies = []\n[tool.uv.sources]\nlocal = {path = 'x'}\n"}
        self.assertEqual(self.versions("a\n", {"a": {"1": ["mine", "local>1"]}, "mine": {"1": []}, "local": {"1": []}}, files), {"a": "1"})
        self.assertEqual((self.web.asked, len(self.reasons())), (["a"], 2))

    def test_the_limits(self):
        chain = {f"p{i}": {"1": [f"p{i + 1}"]} for i in range(20)}
        found = self.follow("p0\n", chain)
        self.assertEqual(len(found), 13)
        self.assertEqual((len(found["p12"]["path"]), found["p12"]["pathMore"]), (12, 1))
        self.assertEqual(self.reasons(), ["1 requirement(s) were not resolved, because the limit is 12 packages from one that the project names (required by another package): p13"])

        wide = {"a": {"1": [f"p{i}" for i in range(30)]}, **{f"p{i}": {"1": []} for i in range(30)}}
        several = {"a": {"1": [f"b[x{i}]" for i in range(9)]}, "b": {"1": [f"c{i}; extra == 'x{i}'" for i in range(9)]}, **{f"c{i}": {"1": []} for i in range(9)}}
        for name, value, packages, count, reason in [
            ("MAX_INDEX_PACKAGES", 11, wide, 11, "the limit is 600 packages in one scan (required by another package): p10, p11, p12, p13, p14 and 15 more"),
            ("MAX_DECLARED", 4, wide, 5, "what it needs is not known, as the limit is 1000 requirements of one package, and it has 26 more: a 1"),
            ("MAX_KEPT_DECLARED", 4, wide, 1, "what it needs is not known, as the limit is 100000 declared requirements in one scan: a 1"),
            ("MAX_FOLLOW_STEPS", 5, wide, 5, "what it needs is not known, as the limit is 200000 steps in one scan: a 1"),
            ("MAX_EXTRAS", 5, several, 6, "the limit is 100 extras of one package: b"),
            ("INDEX_DEADLINE", 0, wide, 0, "the limit for all requests to the package index is 300 seconds: a"),
        ]:
            with self.subTest(name), mock.patch.object(dependencies, name, value):
                self.assertEqual(len(self.follow("a\n", packages)), count)
                self.assertTrue(any(said.endswith(f"because {reason}") for said in self.reasons()), self.reasons())
                if count:
                    self.assertFalse(self.numbers["isComplete"])
                    self.assertIn("So the list of packages is incomplete.", [s for s in self.result["skipped"] if s["path"] == "Python dependencies"][0]["reason"])

    def test_the_deadline_keeps_what_was_found(self):
        seconds = 0.0
        web = Index(declared({"a": {"1": ["b"]}, "b": {"1": ["c"]}, "c": {"1": []}}))

        def slow(*args):
            nonlocal seconds
            seconds += 140
            return web(*args)

        with mock.patch.object(dependencies.time, "monotonic", lambda: seconds), mock.patch.object(dependencies, "LOCK_SECONDS", 10_000):
            result = scan_dependencies(temp_repo(self, {"requirements.txt": "a\n"}), fetch=(osv := Osv({})), index=PackageIndex(slow))
        self.assertEqual([name for _, name, _ in queried(osv)], ["a", "b"])
        self.assertIn("300 seconds (required by another package): c", result["skipped"][0]["reason"])

    def test_hostile_metadata(self):
        names = ["../../x", "a/../b", "a?b", "a#b", "a%2fb", "a b", "a\\b", "\u0430", "\u212aelvin", "a\u0301", "_a", "a" * 215, "..", "", "\x00", "a\r\nHost: x", 7, None, ["b"], {"b": 1}, "b" * 1_000_000, "b" + " " * 100_000 + ">=1", "c[" * 100_000, "http://x.example/a", "file:///etc/passwd"]
        urls = ["e @ https://user:hunter2@x.example/e.zip", "f@git+https://x.example/f; extra == 'dev'", "g @ file:///x ; os_name == 'nt'"]
        found = self.follow("z\n", declared({"z": {"1": [*names, *urls, "good"]}, "good": {"1": []}}))
        self.assertEqual((sorted(found), self.web.asked), (["good", "z"], ["good", "z"]))
        self.assertNotIn("hunter2", json.dumps(self.result))
        # Of the three with an address, two do not apply.
        self.assertIn("it points at an address, a path or a version control system (required by another package): e", " ".join(self.reasons()))
        self.assertEqual((self.numbers["notApplicable"], self.numbers["isComplete"]), (2, False))
        for value in (7, "b", {"b": 1}, True):
            self.assertEqual(sorted(self.follow("z\n", {"z": project("z", "1", info={"requires_dist": value})})), ["z"])
            self.assertEqual(self.reasons(), ["1 requirement(s) were not resolved, because what it needs is not known, as the answer of the package index could not be used: z 1"])
        found = self.follow("z\n", declared({"z": {"1": [f"p{i}>=1" for i in range(5000)]}}))
        self.assertEqual(len(self.web.requests), 600)
        self.assertIn("it has 4000 more", self.reasons()[0])
        # An index that reads no metadata without a wheel.
        for kinds, is_known in (["sdist"], False), (["sdist", "bdist_wheel"], True):
            self.follow("z\n", {"z": project("z", "1", urls=[{"packagetype": kind} for kind in kinds])})
            self.assertIs(self.numbers["isComplete"], is_known)

    def test_specifiers_and_markers_take_a_limited_time(self):
        texts = ["a" + ">=1," * 240, "a; " + "(" * 990, "a; " + "os_name == 'nt' or " * 50, "a;" + " " * 990, "a;" + "'" * 990, "a[" + "x," * 490 + "]", "a>=" + "1." * 490]
        start = time.monotonic()
        for text in texts * 200:
            dependencies._need.__wrapped__(text).holds({}, [""])
        for text in ("(" * 1_000_000, "os_name " * 300_000, "'x' == os_name and " * 100_000):
            dependencies._marker(text)
        self.assertLess(time.monotonic() - start, 20)

    def test_a_large_graph_takes_a_limited_time(self):
        count = 500
        packages = {f"p{i}": {str(v): [f"p{(i * 7 + k * 13 + 1) % count}>={v % 3},<90; python_version >= '3.{k % 9}'" for k in range(60)] for v in (1, 2, 3)} for i in range(count)}
        answers = declared(packages)
        start = time.monotonic()
        found = self.follow("p0\n", answers)
        self.assertLess(time.monotonic() - start, 40)
        self.assertEqual((len(found), len(self.web.requests), self.numbers["isComplete"]), (count, count, True))

    def test_development_dependencies(self):
        files = {"pyproject.toml": "[project]\ndependencies = ['a']\n[dependency-groups]\ndev = ['b']\n"}
        packages = {"a": {"1": ["c"]}, "b": {"1": ["c", "d"]}, "c": {"1": []}, "d": {"1": []}}
        _, _, components = self.resolve(files, declared(packages))
        self.assertEqual({c["name"]: (c["dev"], c["line"]) for c in components}, {"a": (False, 2), "b": (True, 4), "c": (False, 2), "d": (True, 4)})

    def test_with_the_option_off_nothing_is_asked(self):
        """Recorded with the scanner of before there was anything to follow."""
        root = temp_repo(self, {"requirements.txt": "a==1\nb\n", "pyproject.toml": "[project]\ndependencies = ['c']\n", ".python-version": "3.11\n"})
        with mock.patch.object(PackageIndex, "_get", side_effect=AssertionError), mock.patch.object(dependencies, "_Walk", side_effect=AssertionError):
            result, bom = scan_dependencies(root, fetch=Osv({})), sbom.build_sbom(root)
        notes = [{"path": "requirements.txt", "reason": "1 requirement(s) not pinned with == were not checked"}, {"path": "Python dependencies", "reason": "their lock files record no licences, so these were not checked"}]
        summary = {"vulnerablePackages": {"critical": 0, "high": 0, "medium": 0, "low": 0, "null": 0}, "packagesByRelation": {"direct": 1, "transitive": 0, "unknown": 0}, "vulnerablePackagesByRelation": {"direct": 0, "transitive": 0, "unknown": 0}}
        self.assertEqual(json.dumps(result), json.dumps({"findings": [], "skipped": notes, "errors": [], "summary": summary}))
        component = {"name": "a", "version": "1", "ecosystem": "PyPI", "purl": "pkg:pypi/a@1", "licence": None, "licenceClass": "unknown", "dev": False, "relation": "direct", "relationBasis": dependencies.BY_HAND, "direct": True, "source": "registry", "file": "requirements.txt", "line": 1, "vulnerabilities": []}
        self.assertEqual(json.dumps(bom), json.dumps({"components": [component], "skipped": [notes[0], {"path": "OSV.dev", "reason": "offline, so known vulnerabilities were not looked up"}], "errors": []}))


if __name__ == "__main__":
    unittest.main()
