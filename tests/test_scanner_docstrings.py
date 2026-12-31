import ast
import contextlib
import hashlib
import os
import random
import sys
import time
import unittest
from unittest import mock

from test_gitdiff import junction, temp_dir, temp_repo, write

from openaunt.gitdiff import git
from openaunt.scanners import docstrings
from openaunt.scanners.docstrings import JsCode, scan_docstrings, shown, undocumented_js, undocumented_python


def python(source):
    """The kind, name and line of each item."""
    reason, found = undocumented_python(source)
    assert reason is None, reason
    return sorted((item[:3] for item, _ in found), key=lambda item: item[2])


def js(source, file="a.tsx", public_only=False):
    code = JsCode(file, source)
    assert code.run() is None, source
    return sorted((item[:3] for item in undocumented_js(code, public_only)), key=lambda item: item[2])


def names(found):
    return [name for _, name, _ in found]


def block(head, lines=11, indent=""):
    return f"{indent}{head}\n" + f"{indent}    a\n" * lines


def braces(head, lines=11):
    """`head`, with a body that makes it this many lines long."""
    return head + " {\n" + "  a();\n" * (lines - 2) + "}\n"


class PythonTest(unittest.TestCase):
    def test_functions_methods_and_classes(self):
        source = block("def f():") + block("async def g():") + "class C:\n" + block("def m(self):", indent="    ") + "if a:\n" + block("def h():", indent="    ")
        self.assertEqual(python(source), [("function", "f", 1), ("function", "g", 13), ("class", "C", 25), ("method", "m", 26), ("function", "h", 39)])

    def test_private_and_nested_ones_count_but_are_not_public(self):
        source = block("def _f():") + "class _C:\n" + block("def m(self):", indent="    ") + "class D:\n    'Doc.'\n" + block("def __init__(self):", indent="    ") + "def g():\n    'Doc.'\n" + block("def inner():", indent="    ")
        _, found = undocumented_python(source)
        self.assertEqual(sorted((item[1], is_public) for item, is_public in found), [("_C", False), ("__init__", False), ("_f", False), ("inner", False), ("m", False)])
        self.assertEqual([item for item, _ in found if item[1] == "_C"], [("class", "_C", 13, 13)])

    def test_it_has_at_least_eight_lines(self):
        # From the line with the name to the last one, as in JavaScript.
        self.assertEqual(names(python(block("def f():", 6) + block("@a\ndef g():", 6) + block("def h():", 7) + block("def i(\n    a,\n):", 5))), ["h", "i"])
        self.assertEqual(names(js(braces("function f()", 11) + braces("function g()", 12))), ["g"])
        self.assertEqual(names(js(braces("export function f()", 10) + braces("export function g()", 11), public_only=True)), ["g"])

    def test_what_needs_no_documentation(self):
        for source in [
            block('def f():\n    "What it does."'),
            block('class C:\n    """What it is."""'),
            "class C:\n    'Doc.'\n" + block("@a.setter\n    def a(self, b):", indent="    ") + block("@a.deleter\n    def a(self):", indent="    "),
            block("@overload\ndef f():") + block("@typing.overload\ndef f():") + block("@override\ndef f():"),
        ]:
            self.assertEqual(python(source), [], source)

    def test_other_decorators_do_not_excuse(self):
        self.assertEqual(python(block("@property\n@b.c(1)\ndef f():")), [("function", "f", 3)])


class JavaScriptTest(unittest.TestCase):
    def test_exported_functions_and_classes(self):
        for head, kind, name in [
            ("export function f()", "function", "f"),
            ("export default async function f(a: { b: string }): Promise<{ c: 1 }>", "function", "f"),
            ("export function* f<T>()", "function", "f"),
            ("export default function ()", "function", "default"),
            ("export class C<T> extends B<{ a: 1 }, T> implements I", "class", "C"),
            ("export default class extends B", "class", "default"),
            ("export abstract class C", "class", "C"),
            ("@A({ b: 1 })\n@c.d\nexport class C", "class", "C"),
            ("export const f = async (a, b) =>", "function", "f"),
            ("export const f: Record<string, () => void> = function ()", "function", "f"),
            ("export const f = (a) => (b): string =>", "function", "f"),
            ("export let f = <T,>(a: T) =>", "function", "f"),
        ]:
            with self.subTest(head):
                self.assertEqual([item[:2] for item in js(braces(head, 12))], [(kind, name)])

    def test_functions_that_are_not_exported(self):
        inner = "\n".join(["  a()"] * 10)
        for head, kind, name in [
            ("async function f()", "function", "f"),
            ("const f = async (a): Promise<B> =>", "function", "f"),
            ("a.b.f = function ()", "function", "f"),
            ("b(function f()", "function", "f"),
            ("class C {\n  static async m(a)", "method", "m"),
            ("class C {\n  private f = () =>", "function", "f"),
            ("c = {\n  m()", "method", "m"),
            ("c = {\n  f: (a) =>", "function", "f"),
            ("function g() {\n  const f = () =>", "function", "f"),
        ]:
            tail = "}" * (head.count("{") + 1) + ")" * (head.count("(") - head.count(")"))
            before, _, last = head.rpartition("\n")
            for comment, is_found in {"": True, "/** Doc. */": False, "// Doc.": True}.items():
                # What is around it has documentation of its own.
                source = f"/** Doc. */\n{before}\n{comment}\n{last} {{\n{inner}\n{tail}"
                with self.subTest(source[:70]):
                    self.assertEqual([item for item in js(source) if item[1] == name], [(kind, name, 4)] if is_found else [])
                    self.assertEqual(js(source, public_only=True), [])
        self.assertEqual(js(braces("a(() =>", 12) + ")"), [])

    def test_exports_in_a_list(self):
        source = braces("function f()", 12) + braces("const g = () =>", 12) + braces("class C", 12) + braces("function D()", 12) + braces("function h()", 12)
        self.assertEqual(names(js(source + "export { f, g as x, type C }\nexport default D", public_only=True)), ["f", "g", "D"])
        self.assertEqual(js(source + 'export { h } from "./h"', public_only=True), [])
        # The class is exported under another name, so only functions are left.
        self.assertEqual(names(js(source)), ["f", "g", "D", "h"])

    def test_an_arrow_function_without_a_block(self):
        markup = "<div>\n" + "text\n" * 10 + "</div>"
        self.assertEqual(js(f"export const A = () => (\n{markup}\n)\n"), [("function", "A", 1)])
        self.assertEqual(js(f"export const A = async a => {markup}\nexport const b = 1"), [("function", "A", 1)])
        self.assertEqual(js("export const A = a => a\n" + "\n" * 20 + "b()"), [])

    def test_the_line_above_has_the_documentation(self):
        function = braces("export function f()", 12)
        for source, documented in [
            ("/** Doc. */\n", True),
            ("/**\n * Doc.\n */\n", True),
            ("// Doc.\n// More.\n", True),
            ("/** Doc. */ ", True),
            ("/** Doc. */\n@A()\n", True),
            ("/** Doc. */\n\n", False),
            ("/* Doc. */\n", False),
            ("a() // Not doc.\n", False),
            ("/** Doc. */\na()\n", False),
            ("const a = '/** Doc. */'\n", False),
            ("// eslint-disable-next-line\n", False),
            ("/* eslint-disable a */\n", False),
            ("// @ts-ignore\n", False),
            ("/** @ts-expect-error */\n", False),
            ("// prettier-ignore\n", False),
            ("/** istanbul ignore next */\n", False),
            ("// noqa\n", False),
            ("// type: ignore\n", False),
            ("// pragma: no cover\n", False),
            ("// @ts-ignore\n// eslint-disable-next-line\n", False),
            ("/** Doc. */\n// eslint-disable-next-line\n", True),
            ("/** Doc. */\n\n// eslint-disable-next-line\n", False),
            ("// Turns eslint-disable comments into a list.\n", True),
        ]:
            with self.subTest(source):
                self.assertEqual(js(source + function, public_only=True) == [], documented)
                self.assertEqual(js(source + function) == [], documented and "/**" in source)

    def test_what_needs_no_documentation(self):
        long = "[\n" + "1,\n" * 20 + "]"
        for source in [
            braces("export function f()", 10),
            braces("function f()", 12),
            braces("const f = () =>", 12),
            f"export const a = {long}",
            f"export const a = b({long}, () => 1)",
            f"export const a: B = {long}",
            braces("export const enum E", 12).replace("a();", "a,"),
            braces("export interface I", 12).replace("();", ": 1;"),
            "/** Doc. */\nexport function f(a: 1): void;\nexport function f(a: 2): void;\n" + braces("export function f(a: any)", 12),
        ]:
            with self.subTest(source[:60]):
                self.assertEqual(js(source, public_only=True), [])
                self.assertEqual(names(js(source)), ["f"] if source.startswith(("function", "const")) else [])


class ScanTest(unittest.TestCase):
    def scan(self, files):
        return scan_docstrings(temp_repo(self, files))

    def test_a_finding(self):
        result = self.scan({"src/b.ts": "\n" + braces("export class C", 12), "a.py": block("def f():")})
        self.assertEqual([(f["file"], f["line"], f["rule"]) for f in result["findings"]], [("a.py", 1, "OC-DOC-001"), ("src/b.ts", 2, "OC-DOC-002")])
        self.assertEqual(
            result["findings"][0],
            {
                "file": "a.py",
                "line": 1,
                "severity": "minor",
                "category": "quality",
                "title": "Undocumented function f",
                "body": "This function is 12 lines long and has no docstring that says what it does. One is expected from 8 lines on.",
                "rule": "OC-DOC-001",
                "unit": "function",
                "lines": 12,
            },
        )
        self.assertEqual((result["skipped"], result["errors"], result["summary"]), ([], [], {"function": 1, "class": 1, "method": 0}))

    def test_only_public_ones(self):
        source = block("def _f():") + block("def g():", 8) + "class C:\n    'Doc.'\n" + block("def m(self):", indent="    ")
        root = temp_repo(self, {"a.py": source, "b.js": braces("function f()", 20)})
        self.assertEqual([f["title"] for f in scan_docstrings(root)["findings"]], ["Undocumented function _f", "Undocumented function g", "Undocumented method m", "Undocumented function f"])
        [finding] = scan_docstrings(root, public_only=True)["findings"]
        self.assertEqual((finding["title"], finding["body"]), ("Undocumented method m", "This method is 12 lines long and has no docstring that says what it does. One is expected from 11 lines on, for what is public."))

    def test_the_ignore_marker(self):
        source = block("def f():  # openaunt:ignore") + block("def g():")
        self.assertEqual([f["line"] for f in self.scan({"a.py": source})["findings"]], [13])
        self.assertEqual(self.scan({"a.js": braces("export function f() /* openaunt:ignore */", 12)})["findings"], [])

    def test_test_code_is_not_scanned(self):
        files = ["test/a.py", "b/tests/a.py", "__tests__/a.js", "spec/a.js", "fixtures/a.py", "examples/a.py", "test_a.py", "a_test.py", "a.test.ts", "a.spec.js", "c/conftest.py"]
        sources = {name: block("def f():") if name.endswith(".py") else braces("export function f()", 12) for name in files}
        self.assertEqual(self.scan(sources), {"findings": [], "skipped": [], "errors": [], "summary": {"function": 0, "class": 0, "method": 0}})

    def test_files_that_are_skipped(self):
        long = braces("export function f()", 12)
        vendored = ["node_modules/a.js", "b/vendor/a.js", "third_party/a.js", "dist/a.js", "build/a.js"]
        files = {**dict.fromkeys(vendored, long), "a.min.js": long, "b.js": long + "}", "c.py": "def", "d.js": long + " " * 1024 * 1024, "e.py": "a = (\n" + "-\n" * 100_000 + "1)"}
        result = self.scan(files)
        self.assertEqual(result["findings"], [])
        reasons = {s["path"]: s["reason"] for s in result["skipped"]}
        expected = {"a.min.js": "generated", "b.js": "brackets do not balance", "c.py": "syntax error", "d.js": "over 1 MB", "e.py": "nested too deeply to parse"}
        self.assertEqual(reasons, {**dict.fromkeys(vendored, "vendored"), **expected})

    @unittest.skipUnless(sys.platform == "win32", "junctions are a Windows feature")
    def test_nothing_is_read_through_a_link_or_outside(self):
        root = temp_repo(self, {"a/f.py": block("def f():")})
        outside = temp_dir(self)
        write(outside, {"f.py": block("def f():")})
        os.rename(os.path.join(root, "a"), os.path.join(root, "b"))
        junction(os.path.join(root, "a"), outside)
        self.assertEqual(scan_docstrings(root), {"findings": [], "skipped": [{"path": "a/f.py", "reason": "missing or reached through a link"}], "errors": [], "summary": {"function": 0, "class": 0, "method": 0}})

    def test_a_hostile_index(self):
        # git itself refuses to add such a name, so the index is edited: `aa/` becomes `../`.
        root = temp_repo(self, {"in/aa/f.py": block("def f():")})
        git(root, "rm", "-r", "--cached", ".")
        git(root, "config", "index.version", "2")
        blob = git(root, "hash-object", "-w", "in/aa/f.py").strip()
        git(root, "update-index", "--add", "--cacheinfo", f"100644,{blob},zz/f.py")
        index = os.path.join(root, ".git", "index")
        with open(index, "rb") as f:
            data = f.read()
        data = data[:-20].replace(b"zz/f.py", b"../f.py")
        with open(index, "wb") as f:
            f.write(data + hashlib.sha1(data).digest())
        self.assertEqual(scan_docstrings(root)["skipped"], [{"path": "../f.py", "reason": "path is outside the repository"}])

    def test_names_are_cleaned_and_cut(self):
        self.assertEqual(shown("a\x1b\u202eb\nc", 200), "a<U+001B><U+202E>b<U+000A>c")
        self.assertEqual(shown("\0" * 500, 200), ("<U+0000>" * 25)[:199] + "…")
        [finding] = self.scan({"a.py": block(f"def {'x' * 1000}():")})["findings"]
        self.assertEqual(finding["title"], "Undocumented function " + "x" * 177 + "…")

    def test_line_ends(self):
        source = "\r" + block("def f():").replace("\n", "\r\n") + "\f\n" + block("def g():  # openaunt:ignore") + block("def h():")
        self.assertEqual([(f["line"], f["title"][-1]) for f in self.scan({"a.py": source})["findings"]], [(2, "f"), (27, "h")])

    def test_a_long_line_takes_linear_time(self):
        for unit in ["class ", "class\n", "export const a=b=>", "const a:", "@a.b ", "export default class ", "// a\nexport function f(){}", "export{a};", "export{", "function f();", "/** */", "async "]:
            code = JsCode("a.ts", (unit * (1024 * 1024 // len(unit)))[: 1024 * 1024])
            start = time.monotonic()
            with contextlib.suppress(docstrings.TooManySteps):
                if code.run() is None:
                    undocumented_js(code)
            self.assertLess(time.monotonic() - start, 30, unit)

    def test_many_findings_on_one_line_take_linear_time(self):
        found = [docstrings.quality_finding("a.ts", 1, "OC-DOC-001", str(i), "") for i in range(50_000)]
        start = time.process_time()
        self.assertEqual(len(docstrings.without_ignored(found, ["a" * 1024 * 1024])), 50_000)
        self.assertEqual(docstrings.without_ignored(found, ["a" * 1024 * 1024 + "openaunt:ignore"]), [])
        self.assertLess(time.process_time() - start, 10)

    def test_one_file_does_not_take_the_others_with_it(self):
        long, other = braces("export function f()", 1000), braces("export function g()", 12)
        python = "a = 1\n" * 2000
        with mock.patch.object(docstrings, "MAX_STEPS", 1000):
            result = self.scan({"a.ts": long, "b.ts": other})
            self.assertEqual(undocumented_python(python), ("too much work to scan", None))
        self.assertEqual(([f["file"] for f in result["findings"]], result["skipped"]), (["b.ts"], [{"path": "a.ts", "reason": "too much work to scan"}]))
        for error in (MemoryError, RecursionError):
            with mock.patch.object(docstrings, "undocumented_js", side_effect=[error, [("function", "g", 1, 12)]]):
                result = self.scan({"a.ts": long, "b.ts": other})
            self.assertEqual(([f["file"] for f in result["findings"]], result["skipped"]), (["b.ts"], [{"path": "a.ts", "reason": "needs too much memory to scan"}]))

    def test_the_limits_on_findings(self):
        result = self.scan({"a.py": "".join(block(f"def f{i}():") for i in range(510)), "b.py": block("def g():")})
        self.assertEqual([len([f for f in result["findings"] if f["file"] == name]) for name in ("a.py", "b.py")], [500, 1])
        self.assertEqual(result["skipped"], [{"path": "a.py", "reason": "10 more OC-DOC-001 finding(s) not listed, because the limit is 500 for each rule in a file"}])

    def test_random_input_never_raises(self):
        tokens = """( ) [ ] { } < > => = : ; , . ? // /* /** */ ' " ` ${ @ * function async class extends export default const let abstract declare
            import from as type return a b 1 <a> </a> 'x'""".split() + ["\n", " ", "\0", "é", "\u2028", "\r"]
        with open(__file__, encoding="utf-8") as f:
            whole = f.read()
        chance = random.Random(1)
        for i in range(4000):
            source = " ".join(chance.choices(tokens, k=chance.randrange(50)))
            code = JsCode(chance.choice(["a.ts", "a.tsx"]), source)
            if code.run() is None:
                for _, _, line, _ in undocumented_js(code):
                    self.assertTrue(1 <= line <= source.count("\n") + 1, source)
            if i % 10 == 0:
                at = chance.randrange(len(whole))
                undocumented_python(whole[at : at + chance.randrange(3000)])


class SourceTest(unittest.TestCase):
    def test_the_scanners_compile_on_python_3_11(self):
        folder = os.path.dirname(docstrings.__file__)
        for name in ("docstrings.py", "deadcode.py", "duplicates.py"):
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                tree = ast.parse(f.read(), feature_version=(3, 11))
            # Python 3.12 and later accept these in an f-string whatever feature_version says.
            for node in ast.walk(tree):
                for part in node.values if isinstance(node, ast.JoinedStr) else []:
                    if isinstance(part, ast.FormattedValue):
                        self.assertNotIn("\\", ast.unparse(part.value), name)


if __name__ == "__main__":
    unittest.main()
