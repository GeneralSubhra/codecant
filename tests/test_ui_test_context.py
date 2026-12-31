"""Findings in test code: what a scan says about where they are, and what every page and gate counts. No network."""

import json
import time
import unittest
from unittest import mock

from openaunt.scanners import antipatterns, complexity, crypto, deadcode, docstrings, duplicates, iac, sast, supplychain
from openaunt.scanners.run import CONTEXT_KINDS, KINDS, code_lines, identified, scan_everything, with_context
from openaunt.secretscan import find_secrets, fixture_reason, scanner_modules, scanner_test
from openaunt.ui import gates, scans, trends
from openaunt.ui.store import new_run_id
from test_gitdiff import temp_repo, write
from test_scanner_run import refuse
from test_secretscan import jwt
from test_ui_reports import FULL, run_of
from test_ui_scan_views import ViewTestCase
from test_ui_server import stored_run

# Joined at runtime so that no secret-shaped string sits in this file.
BODY = "q7Zp2LkW9sXv4TnB8hRc3JdF6gMy1QaE5uKo"
REAL = "gh" + "p_" + BODY
AWS = "AK" + "IA" + "Q7ZP2LKW9SXV4TNB"
KEY = "-----BEGIN RSA " + "PRIVATE" + " KEY-----"
MARKER = "openaunt:" + "allow-secret"
CODE = 'import hashlib\nTOKEN = "{}"\nvalue = eval(input())\ndigest = hashlib.md5(b"x")\n'
TEST_FILES = (
    "test/a.py", "tests/deep/a.py", "src/__tests__/a.js", "spec/a.ts", "fixtures/a.py", "x/__fixtures__/a.js", "__snapshots__/a.js", "examples/a.py",
    "test_a.py", "pkg/a_test.py", "src/a.test.js", "src/a.spec.tsx", "pkg/conftest.py",
)  # fmt: skip
SOURCE_FILES = ("a.py", "src/contest.py", "src/latest/a.py", "src/testing.py", "src/attest.js", "src/snapshots/a.js", "protest_a.py")


def secret(file="tests/a.py", name="one", **more):
    return {"kind": "secrets", "file": file, "line": 1, "severity": "critical", "category": "security", "title": "GitHub token", "body": "b", "fingerprint": f"github-token:{name}", "context": "test", **more}


def static(file="tests/a.py", kind="sast", **more):
    return {"kind": kind, "file": file, "line": 2, "severity": "critical", "category": "security", "title": "Eval", "body": "b", "rule": "OC-X", "snippet": file, "context": "test" if file.startswith("tests/") else "source", **more}


FIXTURE = secret(fixture="placeholder")
IN_TEST_FILE = secret(name="real")
MIXED = [
    secret("src/a.py", "source", context="source"), IN_TEST_FILE, FIXTURE,
    static("src/a.py"), static(), static("tests/b.py", severity="minor"),
    static("src/a.py", "crypto"), static(kind="crypto"),
]  # fmt: skip


def reason_of(before, value, after='"', above="", tests_scanner=False):
    """Why the first secret of `before` + `value` + `after` is a fixture, in a file with the line `above` before it."""
    line = before + value + after
    [found] = find_secrets(line)
    return fixture_reason([above, line], 2, found["fingerprint"], tests_scanner)


class ContextTest(unittest.TestCase):
    def test_every_kind_says_where_it_is_in_each_layout(self):
        root = temp_repo(self, {name: CODE.format(REAL) if name.endswith(".py") else f'const token = "{REAL}";\neval(input);\ncrypto.createHash("md5");\n' for name in (*TEST_FILES, *SOURCE_FILES)})
        result = scan_everything(root, lookup=False, transport=refuse)
        for kind in CONTEXT_KINDS:
            found = {f["file"]: f["context"] for f in result["findings"] if f["kind"] == kind}
            expected = {**dict.fromkeys(TEST_FILES, "test"), **dict.fromkeys(SOURCE_FILES, "source")}
            self.assertGreater(len(found), 10, kind)
            self.assertEqual(found, {file: expected[file] for file in found}, kind)
        self.assertEqual({f["file"] for f in result["findings"] if f["kind"] == "secrets"}, {*TEST_FILES, *SOURCE_FILES})
        self.assertEqual({f["kind"] for f in result["findings"] if "context" in f}, set(CONTEXT_KINDS))
        self.assertTrue(all(asset["test"] == (asset["file"] in TEST_FILES) for asset in result["assets"]))
        # None of them looks made up.
        self.assertFalse(any("fixture" in f for f in result["findings"]))

    def test_a_scan_says_which_secrets_of_the_test_code_are_fixtures(self):
        root = temp_repo(self, {
            "app/secret_scanner.py": "def scan(text): ...\n",
            "app/a.py": f'FAKE_TOKEN = "{REAL}"\n',
            "tests/test_app.py": f'fake_token = "{REAL}"\n# {MARKER}\nvalue = "{AWS}"\nother = "{KEY}"\nlast = "{REAL}"\n',
            "tests/test_scanner.py": f'from app.secret_scanner import scan\nvalue = "{REAL}"\n',
        })  # fmt: skip
        result = scan_everything(root, lookup=False, transport=refuse)
        found = {(f["file"], f["line"]): (f["context"], f.get("fixture")) for f in result["findings"] if f["kind"] == "secrets"}
        self.assertEqual(found, {
            ("app/a.py", 1): ("source", None),
            ("tests/test_app.py", 1): ("test", "placeholder"),
            ("tests/test_app.py", 3): ("test", "allow-marker"),
            ("tests/test_app.py", 4): ("test", "no-key-body"),
            ("tests/test_app.py", 5): ("test", None),
            ("tests/test_scanner.py", 2): ("test", "scanner-test"),
        })  # fmt: skip
        self.assertEqual([scans.in_test_code(f) for f in result["findings"] if f["file"] == "tests/test_app.py" and f["line"] == 5], [False])

    def test_a_secret_that_the_file_does_not_have_stays_open(self):
        root = temp_repo(self, {"tests/a.py": "fake = 1\n"})
        [found] = with_context(root, [secret(line=9)])
        self.assertEqual((found["context"], "fixture" in found, scans.in_test_code(found)), ("test", False, False))


class FixtureTest(unittest.TestCase):
    def test_a_real_looking_key_is_no_fixture(self):
        for before, value in [('token = "', REAL), ('AWS_KEY = "', AWS), ("- run: ", REAL)]:
            self.assertIsNone(reason_of(before, value, ""), before)

    def test_the_marker_counts_on_the_line_above_only(self):
        self.assertEqual(reason_of('a = "', REAL, above=f"# {MARKER}"), "allow-marker")
        line = f'a = "{REAL}"'
        fingerprint = find_secrets(line)[0]["fingerprint"]
        self.assertIsNone(fixture_reason([f"# {MARKER}", "", line], 3, fingerprint, False))
        self.assertIsNone(fixture_reason(["", line, f"# {MARKER}"], 2, fingerprint, False))
        # On the line itself nothing is found at all.
        self.assertEqual(find_secrets(f"{line} # {MARKER}"), [])

    def test_a_published_example_is_one_only_as_a_whole(self):
        example = "gh" + "o_" + "16C7e42F292c6912E7710c838347" + "Ae178B4a"
        self.assertEqual(reason_of('a = "', example), "documentation-example")
        self.assertIsNone(reason_of('a = "', example.replace("16C7", "16C8")))

    def test_a_word_counts_by_itself_and_not_inside_of_random_text(self):
        for value in ("sk" + "-proj-test-" + BODY, "sk" + "-ant-dummy_" + BODY, "gl" + "pat-" + BODY[:12] + "-fake-" + BODY[12:20]):
            self.assertEqual(reason_of('a = "', value), "placeholder", value)
        for value in ("gh" + "p_" + BODY[:16] + "test" + BODY[16:], "sk" + "-proj-" + BODY[:9] + "TeSt" + BODY[9:], "sk" + "-proj-contest-" + BODY, "sk" + "-proj-test9" + BODY):
            self.assertIsNone(reason_of('a = "', value), value)

    def test_the_name_that_the_value_is_given_to_counts_by_its_words(self):
        for before in ('TEST_KEY = "', 'fakeToken = "', 'const dummyKey: string = "', '"sample-key": "', "test_token: ", "FAKE_TOKEN=", 'login(token_example="', 'xxxx = "', 'test_header = "Bearer '):
            self.assertEqual(reason_of(before, REAL, ""), "placeholder", before)
        for before in ('latest_token = "', 'contestKey = "', 'attestation = "', 'def test_login(): token = "', 'test_login("a", "', "# test ", 'fake = 1; token = "'):
            self.assertIsNone(reason_of(before, REAL, ""), before)
        # Also for a private key.
        self.assertEqual(reason_of('FAKE_PEM = "', KEY), "placeholder")

    def test_a_key_that_repeats_itself(self):
        for value in ("gh" + "p_" + "a" * 36, "gh" + "p_" + "a1" * 18, "AK" + "IA" + "AB12" * 4, "sk" + "-ant-api03-" + "A1b2C3" * 6, "sk" + "_live_" + "0" * 12 + BODY[:12], "https://hooks." + "slack.com/services/T0AB12CD/B0EF34GH/" + "a1" * 12, "SG" + "." + BODY[:22] + "." + "a" * 43):
            self.assertEqual(reason_of('a = "', value), "placeholder", value)
        for value in ("gh" + "p_" + "a1" * 17 + "a2", "gh" + "p_" + "a" * 17 + BODY[:19], "AK" + "IA" + "AB12" * 3 + "AB13"):
            self.assertIsNone(reason_of('a = "', value), value)

    def test_one_of_two_equal_secrets_on_a_line_has_to_be_real_to_count(self):
        line = f'fake = "{REAL}"; token = "{REAL}"'
        self.assertIsNone(fixture_reason([line], 1, find_secrets(line)[0]["fingerprint"], False))

    def test_a_test_of_a_module_that_finds_secrets(self):
        modules = scanner_modules(["app/secretscan.py", "lib/secret-detector.ts", "secrets_scanner/__init__.py", "app/secrets.py", "app/secretary_scan.py", "docs/secretscan.md", "app/scan.py"])
        self.assertEqual(modules, {"secretscan", "secret-detector", "secrets_scanner"})
        for text in ["import app.secretscan\n", "from app.secretscan import scan\n", "x\n    from app import other, secretscan as s\n", "from secrets_scanner import scan", "import { a } from '../lib/secret-detector';", "const { a } = require('../lib/secret-detector.js');", 'import * as x from "secrets_scanner/index.js"']:
            self.assertTrue(scanner_test(text, modules), text)
            self.assertFalse(scanner_test(text, set()), text)
        for text in ["import secrets\n", "from app.secrets import x\n", "import app.secretscanning\n", "from app import mysecretscan\n", "# the secretscan module\n", "import a from './secret-detector-more';", "secretscan = 1"]:
            self.assertFalse(scanner_test(text, modules), text)
        self.assertEqual(reason_of('a = "', REAL, tests_scanner=True), "scanner-test")


# In the form of real keys: the lines of 64 characters that openssl writes, and the one line of the smallest key that it writes, for Ed25519.
LINE = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj"
SMALL = "MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v2VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g"
FOOTER = KEY.replace("BEGIN", "END")


class PrivateKeyTest(unittest.TestCase):
    def reason(self, text):
        lines = text.split("\n")
        at = next(i for i, line in enumerate(lines, 1) if KEY in line)
        found = find_secrets(lines[at - 1])[0]
        return fixture_reason(lines, at, found["fingerprint"], False)

    def test_a_header_without_a_key_behind_it_is_a_fixture(self):
        for text in [
            KEY, f'a = "{KEY}"\nb = "{LINE}"\n', f'line = f(a, "{KEY}" + "b" * n + ")")', f'"{KEY}\\n{FOOTER}"',
            f'key = "{KEY}\\nMIIEKEYBODY\\nKEYBODY2\\n{FOOTER}"', f'code = f"{KEY}\\n{{body_lines}}\\n{FOOTER}"', f"{KEY}\nabc\n{FOOTER}\n{LINE}\n",
            # Too short by one character, and characters that no key has.
            f"{KEY}\n{SMALL[:39]}\n{FOOTER}", f"{KEY}\n<the key of the *server* goes here, {{see}} the_documentation_of_it>\n{FOOTER}", f"{KEY}\n{'not_a_key!' * 20}\n{FOOTER}",
            # Text of its own after an empty line.
            f"{KEY}\n...\n\n{LINE}\n{LINE}\n",
        ]:  # fmt: skip
            self.assertEqual(self.reason(text), "no-key-body", text)

    def test_a_key_stays_open_however_it_is_laid_out(self):
        body = [LINE] * 25 + ["abc="]
        for text in [
            "\n".join([KEY, *body, FOOTER]), "\r\n".join([KEY, *body, FOOTER]), " ".join([KEY, *body, FOOTER]), KEY + "".join(body) + FOOTER, "\n".join([KEY, *body]),
            'k = "' + "\\n".join([KEY, *body, FOOTER]) + '"', "k = '''" + "\n".join([KEY, *body, FOOTER]) + "'''", "K='" + "\n".join([KEY, *body]) + "'",
            *("\n".join(f"  {q}{line}\\n{q}{join}" for line in [KEY, *body, *end]) for q in "\"'" for join in ("", " +", ",") for end in ([FOOTER], [])),
            "key: |\n" + "\n".join(f"    {line}" for line in [KEY, *body, FOOTER]), "\n".join(f"# {line}" for line in [KEY, *body, FOOTER]),
            "\n".join([KEY, "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,ABCDEF", "", *body, FOOTER]), "\n".join([KEY, "", *body, FOOTER]),
            # The smallest one, and a header and a body in two places, with the footer behind.
            f"{KEY}\n{SMALL}\n{FOOTER}", f"{KEY}\n{SMALL[:40]}\n{FOOTER}", f'a = "{KEY}"\nb = "{SMALL}"\nc = "{FOOTER}"',
        ]:  # fmt: skip
            self.assertIsNone(self.reason(text), text[:200])

    def test_one_real_key_of_two_on_a_line_counts(self):
        self.assertIsNone(self.reason(f'f("{KEY}", "{KEY}\\n{SMALL}\\n{FOOTER}")'))

    def test_only_in_test_code(self):
        root = temp_repo(self, {name: f'key = "{KEY}"\n' for name in ("a.py", "tests/a.py")} | {"tests/b.pem": f"{KEY}\n{SMALL}\n{FOOTER}\n"})
        found = scan_everything(root, lookup=False, transport=refuse)["findings"]
        self.assertEqual({f["file"]: (f["context"], f.get("fixture"), scans.in_test_code(f)) for f in found if f["kind"] == "secrets"}, {"a.py": ("source", None, False), "tests/a.py": ("test", "no-key-body", True), "tests/b.pem": ("test", None, False)})

    def test_many_headers_take_no_time(self):
        text = "\n".join([f'"{KEY}" ' * 300] * 60)
        root = temp_repo(self, {"tests/a.py": text, "tests/b.py": f"{KEY}\n" + "a b" * 300_000})
        start = time.perf_counter()
        with_context(root, [{**secret(name="x"), "file": f, "line": n, "fingerprint": find_secrets(KEY)[0]["fingerprint"]} for f, lines in (("tests/a.py", 60), ("tests/b.py", 1)) for n in range(1, lines + 1) for _ in range(300)])
        self.assertLess(time.perf_counter() - start, 5)


class TokenTest(unittest.TestCase):
    def test_a_token_in_test_code_is_a_fixture_only_when_it_cannot_be_a_real_one(self):
        published = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        for before, token, reason in [
            ('t = "', jwt(), None), ('t = "', jwt(signature="x9" * 60), None), ('fake_token = "', jwt(), "placeholder"), ('t = "', jwt(signature=published), "documentation-example"),
            ('t = "', jwt('{"alg":"none"}'), "unsigned-token"), ('t = "', jwt('{"alg":"None"}'), "unsigned-token"), ('t = "', jwt(signature=""), "unsigned-token"), ('t = "', jwt(signature="c2ln"), "unsigned-token"), ('t = "', jwt(signature=BODY + "abcdef"), "unsigned-token"), ('t = "', jwt(signature=BODY + "abcdefg"), None),
        ]:  # fmt: skip
            self.assertEqual(reason_of(before, token), reason, (before, token))
        self.assertEqual(reason_of('t = "', jwt(), above=f"# {MARKER}"), "allow-marker")
        # Not by the file alone.
        self.assertIsNone(reason_of('t = "', jwt(), tests_scanner=True))

    def test_outside_of_test_code_it_counts_whatever_it_is(self):
        root = temp_repo(self, {"a.py": f't = "{jwt(signature="c2ln")}"\n', "tests/a.py": f't = "{jwt(signature="c2ln")}"\n'})
        found = [f for f in scan_everything(root, lookup=False, transport=refuse)["findings"] if f["kind"] == "secrets"]
        self.assertEqual(sorted((f["file"], f["title"], scans.in_test_code(f)) for f in found), [("a.py", "JSON Web Token", False), ("tests/a.py", "JSON Web Token", True)])
        self.assertNotIn(jwt(signature="c2ln"), json.dumps(found))


class CodeLinesTest(unittest.TestCase):
    def test_each_language(self):
        c_like = "// a\nint a = 1; // b\n\n/* c\n * d\n\n */\nb();\n/* e */ c();\n/* f */\n/* g */ /* h\n */ d();\n"
        for name, text, lines in [
            ("a.py", '#!/usr/bin/env python\n"""A docstring.\n\nIt is code."""\n\n# a\na = 1  # b\n   # c\n', 3),
            *((f"a{extension}", c_like, 4) for extension in (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".c", ".h", ".cc", ".cpp", ".java", ".go", ".rs", ".cs", ".kt", ".swift", ".scss")),
            ("a.css", "/* a */\na { }\n// b\n/*\nc\n*/\n", 2),
            *((name, "# a\na: 1\n\n  # b\nb: 2 # c\n", 2) for name in ("a.yml", "a.yaml", "a.rb", "Dockerfile", "x/Dockerfile.dev", "a.dockerfile")),
            *((name, "# a\n// b\n/* c\nd */\na = 1\n", 1) for name in ("a.tf", "a.tfvars", "a.php")),
            ("a.html", "<!-- a\nb -->\n<p>c</p>\n\n<!-- d --> <p>e</p>\n", 2),
            ("a.json", '{\n\n  "a": "# b"\n}', 3),
            ("a.py", "", 0),
            ("a.py", "a = 1\r\n\r\n# b\r\n", 1),
        ]:  # fmt: skip
            self.assertEqual(code_lines(name, text), lines, name)
        for name in ("README.md", "a.toml", "a.lock", "LICENSE", "a.txt", "a.svg"):
            self.assertIsNone(code_lines(name, "a\n"), name)

    def test_a_scan_leaves_out_tests_and_what_nobody_wrote(self):
        root = temp_repo(self, {"a.py": "a = 1\n# b\n", "b.js": "b();\n", "README.md": "a\n", "tests/a.py": "a = 1\n", "vendor/a.py": "a = 1\n", "package-lock.json": "{}\n", "c.js": "// @generated\nc();\n", "old/a.py": "a = 1\n"})
        self.assertEqual(scan_everything(root, exclude=["old"], lookup=False)["facts"]["size"], {"files": 7, "lines": 9, "codeLines": 2})


class CountTest(ViewTestCase):
    def entries(self, d, url):
        report = d.get(f"{url}/report")
        return report, {entry["kind"]: entry for entry in report["kinds"]}

    def test_the_report_and_the_lists_count_test_code_apart(self):
        d, repo, run, url = self.stored(MIXED)
        report, entries = self.entries(d, url)
        self.assertEqual({kind: (entries[kind]["open"], entries[kind]["testCode"]) for kind in CONTEXT_KINDS}, {
            "secrets": (2, {"critical": 1, "major": 0, "minor": 0}),
            "sast": (1, {"critical": 1, "major": 0, "minor": 1}),
            "crypto": (1, {"critical": 1, "major": 0, "minor": 0}),
        })  # fmt: skip
        self.assertNotIn("testCode", entries["iac"])
        self.assertEqual((report["totals"], entries["sast"]["bySeverity"]), ({"security": 4, "quality": 0}, {"critical": 1, "major": 0, "minor": 0}))
        for kind, state, files in [("secrets", "open", ["src/a.py", "tests/a.py"]), ("secrets", "test_code", ["tests/a.py"]), ("sast", "open", ["src/a.py"]), ("sast", "test_code", ["tests/a.py", "tests/b.py"]), ("crypto", "test_code", ["tests/a.py"]), ("crypto", "aside", [])]:
            answer = self.ask(d, url, kind, state=state)
            self.assertEqual(([f["file"] for f in answer["findings"]], answer["of"]), (files, len(files)), (kind, state))
        self.assertEqual({f["context"] for f in self.ask(d, url, "secrets")["findings"]}, {"source", "test"})
        [row] = self.ask(d, url, "secrets", state="test_code")["findings"]
        self.assertEqual((row["fixture"], row["state"], row["rule"]), ("placeholder", "open", "github-token"))
        self.assertEqual([g["count"] for g in self.ask(d, url, state="test_code", group="rule")["groups"]], [2])
        self.assertEqual(self.ask(d, url)["funnel"], {"found": 3, "testCode": 2, "open": 1, "judged": 0, "notFalsePositive": None, "severe": 1})
        self.assert_refused(d, f"{url}/findings", "state=test", "state=source")

    def test_the_dashboards_and_the_list_of_scans_count_the_open_ones(self):
        d, repo, run, url = self.stored(MIXED)
        [scan] = d.get(f"/repos/{repo['id']}/scans")["scans"]
        self.assertEqual((scan["securityCount"], scan["counts"]["critical"]), (4, 4))
        hot = d.get("/hotlist")
        self.assertEqual((hot["of"], sorted((row["kind"], row["finding"]["file"]) for row in hot["items"])), (4, [("crypto", "src/a.py"), ("sast", "src/a.py"), ("secrets", "src/a.py"), ("secrets", "tests/a.py")]))
        overview = d.get("/overview?details=true")
        self.assertEqual((overview["findings"]["critical"], overview["secrets"], overview["details"]["security"]["open"]), (4, 2, 4))
        self.assertEqual(d.get(f"/findings?repo={repo['id']}")["total"], 4)

    def test_a_finding_that_was_set_aside_stays_so(self):
        d, repo, run, url = self.stored(MIXED)
        self.set_state(d, repo, [f for f in run["findings"] if f["file"] == "tests/b.py"], "dismissed")
        self.set_state(d, repo, [f for f in run["findings"] if f.get("fixture")], "false_positive", reason="inaccurate")
        _, entries = self.entries(d, url)
        self.assertEqual((entries["sast"]["open"], entries["sast"]["dismissed"], entries["sast"]["testCode"]["minor"]), (1, 1, 0))
        self.assertEqual((entries["secrets"]["open"], entries["secrets"]["falsePositives"], sum(entries["secrets"]["testCode"].values())), (2, 1, 0))
        self.assertEqual([f["file"] for f in self.ask(d, url, state="aside")["findings"]], ["tests/b.py"])
        self.assertEqual(self.ask(d, url)["funnel"]["found"], 3)

    def test_a_scan_of_an_earlier_version_shows_what_it_has(self):
        d, _, _, url = self.stored([{key: value for key, value in f.items() if key not in ("context", "fixture")} for f in MIXED], facts={"size": {"files": 1, "lines": 2}, "packages": 3, "healthyPackages": 3})
        report, entries = self.entries(d, url)
        self.assertEqual([(entries[kind]["open"], entries[kind]["testCode"]) for kind in CONTEXT_KINDS], [(3, None), (3, None), (2, None)])
        self.assertEqual((report["scan"]["lines"], report["scan"]["codeLines"], entries["sca"]["extra"]), (2, None, {"healthyPackages": 3}))
        self.assertEqual(set(report["summaries"]) & {"complexity", "docstrings"}, set())
        self.assertEqual(self.ask(d, url, state="test_code")["findings"], [])

    def test_the_numbers_of_the_quality_checks(self):
        base = {"line": 1, "severity": "minor", "category": "quality", "file": "a.py", "body": "b"}
        found = [
            {**base, "kind": "complexity", "title": "Complex function a"}, {**base, "kind": "complexity", "title": "Long function b", "rule": "OC-LONG-001"}, {**base, "kind": "complexity", "title": "Complex function c"},
            *({**base, "kind": "docstrings", "title": f"Undocumented {unit} a", "rule": rule} for unit, rule in (("function", "OC-DOC-001"), ("method", "OC-DOC-003"), ("class", "OC-DOC-002"), ("method", "OC-DOC-003"))),
            {**base, "kind": "duplicates", "rule": "OC-DUP-001", "title": "Duplicated block of 40 lines", "body": "Lines 1-40 are repeated at b.py:1-40, c.py:1-40. Blank lines, comments, imports and lines of only brackets are not counted or compared."},
        ]  # fmt: skip
        d, repo, run, url = self.stored(found, summaries={"complexity": {"complex": 2, "long": 1}, "docstrings": {"function": 1, "method": 2, "class": 1}})
        summaries = d.get(f"{url}/report")["summaries"]
        self.assertEqual((summaries["complexity"], summaries["docstrings"], summaries["duplicates"]), ({"complex": 2, "long": 1}, {"function": 1, "method": 2, "class": 1}, {"blocks": 1, "lines": 80, "linesAllCopies": 120, "linesOneCopy": 40}))
        self.assertEqual({f["measures"]["name"] for f in self.ask(d, url, "docstrings")["findings"]}, {"a"})
        # They follow what is open.
        self.set_state(d, repo, [f for f in run["findings"] if f["title"] == "Complex function a"], "dismissed")
        self.assertEqual(d.get(f"{url}/report")["summaries"]["complexity"], {"complex": 1, "long": 1})

    def test_the_findings_pages_and_the_download_have_the_numbers_of_the_cards(self):
        d, repo, run, url = self.stored(MIXED)
        _, entries = self.entries(d, url)
        for where in ("", f"repo={repo['id']}&"):
            shown, apart = d.get(f"/findings?{where}"), d.get(f"/findings?{where}testCode=true")
            self.assertEqual((shown["total"], shown["testCode"], apart["total"], apart["testCode"]), (4, 4, 4, 4))
            self.assertEqual({(f["kind"], f["file"]) for f in apart["findings"]}, {("secrets", "tests/a.py"), ("sast", "tests/a.py"), ("sast", "tests/b.py"), ("crypto", "tests/a.py")})
            for kind in CONTEXT_KINDS:
                answer = d.get(f"/findings?{where}kind={kind}")
                self.assertEqual((answer["total"], answer["testCode"]), (entries[kind]["open"], sum(entries[kind]["testCode"].values())))
        self.assertEqual((d.get("/findings?secrets=true")["total"], d.get("/findings?secrets=true")["testCode"]), (2, 1))
        self.assert_refused(d, "/findings", "testCode=yes")
        self.assertEqual(d.raw("GET", "/api/findings?testCode=true").status, 401)
        for format, heading in (("html", "<h3>In test code (4)</h3>"), ("md", "### In test code \\(4\\)")):
            text = d.raw("GET", f"/api/report?repo={repo['id']}&format={format}", {"X-OpenAunt-Token": d.token}).text
            for line in ("Open findings: 4. In test code: 4.", "Exposed secrets: 2 open, 1 in test code", "Static analysis: 1 open, 2 in test code", "Weak cryptography: 1 open, 1 in test code"):
                self.assertIn(line, text.replace("\\", ""))
            before, after = text.split(heading)
            self.assertEqual([part.count("Eval") for part in (before, after)], [2, 3])

    def test_a_download_without_any_in_test_code_has_no_such_part(self):
        d, repo, _, _ = self.stored([static("src/a.py")])
        for format in ("html", "md"):
            text = d.raw("GET", f"/api/report?repo={repo['id']}&format={format}", {"X-OpenAunt-Token": d.token}).text
            self.assertIn("Open findings: 1.", text.replace("\\", ""))
            self.assertNotIn("est code", text)

    def test_a_secrets_run_says_it_too(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo({"tests/a.py": "a = 1\n"}))
        write(repo["path"], {"tests/a.py": f'fake_token = "{REAL}"\ntoken = "{AWS}"\n'})
        run = d.run(repo, {"kind": "secrets"})
        self.assertEqual([(f["line"], f["context"], f.get("fixture")) for f in run["findings"]], [(1, "test", "placeholder"), (2, "test", None)])
        self.assertEqual([f["line"] for f in d.get(f"/findings?repo={repo['id']}")["findings"]], [2])

    def test_the_new_parameter_needs_the_token(self):
        d, repo, _, url = self.stored(MIXED)
        self.assertEqual(d.raw("GET", f"/api{url}/findings?kind=sast&state=test_code").status, 401)
        self.assertEqual(d.raw("PUT", f"/api/repos/{repo['id']}/gates", {"Origin": d.origin, "Content-Type": "application/json"}, "{}").status, 401)


class GroupTitleTest(unittest.TestCase):
    def test_every_rule_of_every_scanner_has_a_title_of_its_own(self):
        tables = {
            "sast": {**sast.PYTHON_RULES, **sast.JS_RULES}, "iac": iac.RULES, "supplychain": supplychain.RULES, "crypto": crypto.RULES, "antipattern": antipatterns.RULES,
            "complexity": complexity.GROUP_TITLES, "docstrings": docstrings.GROUP_TITLES, "deadcode": deadcode.GROUP_TITLES, "duplicates": duplicates.GROUP_TITLES,
        }  # fmt: skip
        for kind, rules in tables.items():
            self.assertTrue(rules)
            for rule, about in rules.items():
                finding = {**static(kind=kind), "title": "of one finding: x", "rule": rule}
                [group] = scans.grouped([finding])
                self.assertEqual(group["title"], about if isinstance(about, str) else about.title, rule)
        self.assertEqual({rule for rules in tables.values() for rule in rules}, set(scans.GROUP_TITLES))
        # These have no table: the name of the pattern.
        self.assertEqual(scans.grouped([secret()])[0]["title"], "GitHub token")


class GateTest(ViewTestCase):
    def said(self, findings, gate, **over):
        run = stored_run({"id": "r"}, kind="review", options=FULL, findings=identified(findings), kinds=list(KINDS))
        [line] = gates.evaluate(gates.check_gates([{"id": "x", "gate": gate, "threshold": 0, **over}]), scans.report(run, {}), [])["gates"]
        return line["status"], line["value"], line["message"]

    def test_test_code_counts_only_when_asked_for(self):
        in_tests = [FIXTURE, static(), static("tests/b.py", severity="minor"), static(kind="crypto")]
        self.assertEqual(self.said(in_tests, "secrets"), ("passed", 0, "0 open findings, and 1 in test code, not counted; the limit is 0."))
        self.assertEqual(self.said(in_tests, "secrets", testCode=True), ("failed", 1, "0 open findings, and 1 in test code; the limit is 0."))
        self.assertEqual(self.said(in_tests, "sast"), ("passed", 0, "0 open findings, and 2 in test code, not counted; the limit is 0."))
        self.assertEqual(self.said(in_tests, "sast", testCode=True, severity="critical"), ("failed", 1, "0 open critical findings, and 1 in test code; the limit is 0."))
        self.assertEqual(self.said(in_tests, "crypto", testCode=True, threshold=1)[:2], ("passed", 1))
        # A secret that does not look made up counts, wherever it is.
        self.assertEqual(self.said([IN_TEST_FILE], "secrets"), ("failed", 1, "1 open finding; the limit is 0."))
        self.assertEqual(self.said([], "secrets"), ("passed", 0, "0 open findings; the limit is 0."))

    def test_the_option_is_off_at_first_and_stored_with_the_gate(self):
        self.assertEqual({gate["gate"]: gate.get("testCode") for gate in gates.default_gates(80)}, {**dict.fromkeys(gates.GATES), **dict.fromkeys(CONTEXT_KINDS, False)})
        d, repo, run, url = self.stored([FIXTURE])
        target = f"/repos/{repo['id']}/gates"
        self.assertEqual(d.api("POST", f"{target}/evaluate", {"runId": run["id"]})[1]["result"]["status"], "passed")
        gate = {"id": "a", "gate": "secrets", "threshold": 0, "testCode": True}
        self.assertEqual(d.api("PUT", target, {"gates": [gate]})[0], 200)
        self.assertEqual(d.get(target)["gates"], [{**gate, "enabled": True, "operator": "more_than", "severity": "minor"}])
        self.assertEqual(d.api("POST", f"{target}/evaluate", {"runId": run["id"]})[1]["result"]["status"], "failed")
        for bad in [{**gate, "testCode": "yes"}, {**gate, "testCode": None}, {**gate, "gate": "iac"}, {**gate, "gate": "coverage", "testCode": False}]:
            self.assertEqual(d.api("PUT", target, {"gates": [bad]})[0], 400, bad)


class TrendTest(unittest.TestCase):
    def numbers(self, *scans_of, states=None):
        runs = [run_of(findings, at=f"2026-01-{day:02}T00:00:00.000Z", id=new_run_id()) for day, findings in enumerate(scans_of, 1)]
        steps, self.fixed = trends.history(runs, states or {})
        return [trends._numbers(step["changes"], step["after"]) for step in steps]

    def test_a_finding_that_is_counted_otherwise_now_is_neither_fixed_nor_new(self):
        before = [{key: value for key, value in f.items() if key not in ("context", "fixture")} for f in MIXED]
        first, second, third, last = self.numbers(before, MIXED, MIXED, before)
        self.assertEqual((first["open"], second["open"], third["open"], last["open"]), (8, 4, 4, 8))
        self.assertEqual([n["reclassified"] for n in (first, second, third, last)], [0, -4, 0, 4])
        for numbers in (second, third, last):
            self.assertEqual([numbers[name] for name in ("fixed", "new", "reappeared", "starting", "net")], [0] * 5)
        self.assertEqual(self.fixed, [])

    def test_one_in_test_code_is_in_no_number_when_it_goes_and_comes_back(self):
        source = static("src/a.py")
        steps = self.numbers([source, static()], [source], [source, static()], [])
        self.assertEqual([(n["open"], n["fixed"], n["reclassified"]) for n in steps], [(1, 0, 0), (1, 0, 0), (1, 0, 0), (0, 1, 0)])
        self.assertEqual([f["file"] for f in self.fixed], ["src/a.py"])


class HealthyPackagesTest(unittest.TestCase):
    def test_one_that_was_not_looked_up_is_not_healthy(self):
        entry = {"version": "1.0.0", "license": "MIT"}
        lock = {"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "*", "b": "*"}}, "node_modules/a": entry, "node_modules/b": {**entry, "resolved": "https://npm.example.com/b/-/b-1.0.0.tgz"}}}
        root = temp_repo(self, {"package-lock.json": json.dumps(lock)})
        asked = mock.Mock(return_value=b'{"results": [{}]}')
        facts = scan_everything(root, transport=asked)["facts"]
        self.assertEqual((facts["packages"], facts["healthyPackages"], facts["uncheckedPackages"]), (2, 1, 1))


if __name__ == "__main__":
    unittest.main()
