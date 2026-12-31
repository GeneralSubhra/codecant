import contextlib
import random
import time
import unittest
from unittest import mock

from test_gitdiff import temp_repo

from openaunt.scanners import docstrings
from openaunt.scanners.deadcode import scan_deadcode, unused_js, unused_python
from openaunt.scanners.docstrings import JsCode

RULES = {"OC-DEAD-001": "import", "OC-DEAD-002": "variable", "OC-DEAD-003": "private", "OC-DEAD-004": "unreachable", "OC-DEAD-005": "part"}


def python(source):
    """The rule, name and line of each hit."""
    reason, result = unused_python(source)
    assert reason is None, reason
    return sorted((RULES[rule], name, line) for rule, name, line in result["hits"])


def js(source, file="a.tsx"):
    code = JsCode(file, source)
    assert code.run() is None, source
    return [(RULES[rule], name, line) for rule, name, line in unused_js(code)]


class PythonTest(unittest.TestCase):
    def test_unused_imports(self):
        source = "import a, b.c\nimport d as e\nfrom f import (\n    g,\n    h as i,\n)\nif TYPE_CHECKING:\n    from j import k\n"
        expected = [("a", 1), ("b.c", 1), ("e", 2), ("g", 4), ("i", 5), ("k", 8)]
        self.assertEqual([hit[1:] for hit in python(source)], expected)

    def test_imports_that_are_used(self):
        for source in [
            "import a\na.b()",
            "import a.b\na.b.c()",
            "from a import b\ndef f():\n    def g():\n        return b\n    return g",
            "from a import b\n@b\ndef f(): pass",
            "from a import b\n__all__ = ['b']",
            "from a import b\n__all__ = []\n__all__ += ['b']",
            "from a import b\n__all__ = []\n__all__.extend(['b'])",
            "from a import b\n__all__ = [n for n in dir()]",
            "from __future__ import annotations",
            "from a import *",
            "from a import b as b",
            "from ._a import b",
            "import a  # noqa: F401",
            "try:\n    import a\nexcept ImportError:\n    a = None",
            "if version > 3:\n    import a",
            "if TYPE_CHECKING:\n    from a import b\ndef f(c: 'list[b]') -> None: pass",
            "from a import b\ndef f() -> 'b': pass",
            "from a import b\nc: 'b' = 1",
            "from a import b\nc = cast('b', d)",
            "from a import b\nc: TypeAlias = 'b | None'",
            "from a import b\nc = List['b']",
            "from a import b\nc = []  # type: list[b]",
            "import a as b\nimport a.c\nb.c()",
            "import a\nexec('a')",
        ]:
            self.assertEqual(python(source), [], source)
        # A string that is no type does not count.
        self.assertEqual(python("import json\na = 'json'"), [("import", "json", 1)])

    def test_unused_variables(self):
        self.assertEqual(python("def f():\n    a = 1\n    b: int = 2\n    c = d = 3\n    return d"), [("variable", "a", 2), ("variable", "b", 3), ("variable", "c", 4)])
        self.assertEqual(python("def f():\n    a = 1\n    a = 2\n    def g():\n        b = 3"), [("variable", "a", 2), ("variable", "b", 5)])

    def test_unused_variables_with_a_plain_value(self):
        for value in ["1", "-1", "'a'", "[]", "[1, (b, {'c': 2})]", "b", "{*b}"]:
            self.assertEqual(python(f"def f():\n    a = {value}"), [] if "*" in value else [("variable", "a", 2)], value)
        # The names in an inner function do not count for the one around it, nor does an import.
        self.assertEqual(python("import a\ndef f():\n    a = b()"), [("import", "a", 1)])

    def test_variables_that_keep_something(self):
        for value in ["b()", "b(1).c", "b.c", "b[0]", "await b", "[b()]", "b + 1", "(yield)", "lambda: 1"]:
            self.assertEqual(python(f"async def f():\n    a = {value}"), [], value)
            self.assertEqual(python(f"async def f():\n    a: int = {value}"), [], value)
        self.assertEqual(python("def f():\n    a = 1\n    a = b()"), [])

    def test_noqa(self):
        source = "import a  # noqa\ndef f():  # NOQA: D1\n    b = 1  # noqa: F841\n    return\n    c()  #noqa\ndef _g(): pass  # noqa\nfrom d import (  # noqa\n    e,\n)\n"
        self.assertEqual(python(source), [])
        self.assertEqual(len(python(source.replace("noqa", "x").replace("NOQA", "x"))), 5)
        self.assertEqual(python("import a; b = 'noqa'"), [("import", "a", 1)])

    def test_variables_that_are_used_or_meant(self):
        for body in [
            "a = 1\n return a",
            "a = 1\n def g():\n  return a",
            "a = 1\n return lambda: a",
            "a = 1\n def g():\n  nonlocal a\n  a = 2",
            "global a\n a = 1",
            "a = 1\n del a",
            "a = 1\n a += 1",
            "a: int",
            "a = None",
            "_a = 1\n dummy = 2\n unused_b = 3",
            "a, b = 1, 2",
            "for a in b: pass",
            "with a as b: pass",
            "try: pass\n except A as b: pass",
            "a = 1\n return locals()",
            "a = 1\n eval('a')",
            "a = 1\n return f'{a}'",
            "a.b = 1\n a[1] = 2",
            "class C:\n  a = 1",
        ]:
            self.assertEqual(python(f"def f():\n {body}\n"), [], body)
        self.assertEqual(python("a = 1\nclass C:\n    b = 1"), [])

    def test_parts_of_an_unpacked_value(self):
        for body, parts in [
            ("a, b = c()\n return a", ["b"]),
            ("[a, (b, *d)] = c()\n return b", ["a", "d"]),
            ("a, b = c()\n a, b = c()\n return a", ["b"]),
            ("x = a, b = c()\n return x, a", ["b"]),
        ]:
            self.assertEqual(python(f"def f():\n {body}\n"), [("part", name, 2) for name in parts], body)
        for body in [
            "a, _, _b, unused = c()\n return a",
            "a, b = c()",
            "a, b = c()\n def g(): return a, b",
            "a, b = c()\n return lambda: a + b",
            "a, b = c()\n del b\n return a",
            "a, b = c()\n b += a",
            "a, b = c()\n def g():\n  nonlocal b\n  b = 1\n return a",
            "global b\n a, b = c()\n return a",
            "a, b = c()\n print(a, locals())",
            "a, d.b, e[0] = c()\n return a",
            "for a, b in c: print(a)",
            "return [a for a, b in c]",
            "class C:\n  a, b = c()\n  d = a",
        ]:
            self.assertEqual(python(f"def f():\n {body}\n"), [], body)
        self.assertEqual(python("a, b = c()\nprint(a)"), [])

    def test_unused_private_functions_and_classes(self):
        self.assertEqual(python("def _a(): pass\nclass _B: pass\nasync def _c(): pass"), [("private", "class _B", 2), ("private", "function _a", 1), ("private", "function _c", 3)])
        for source in ["def a(): pass", "def _a(): pass\n_a()", "@b\ndef _a(): pass", "def _a(): pass\nb = '_a'", "def __getattr__(a): pass", "class B:\n    def _a(self): pass", "def _a(): pass\nglobals()[b]()"]:
            self.assertEqual(python(source), [], source)

    def test_unreachable_code(self):
        for source, line in [
            ("def f():\n    return 1\n    a()\n    b()", 3),
            ("def f():\n    if a:\n        raise b\n        c()", 4),
            ("for a in b:\n    continue\n    c()", 3),
            ("while a:\n    try:\n        c()\n    except d:\n        break\n        e()", 6),
            ("match a:\n    case 1:\n        raise b\n        c()", 4),
        ]:
            self.assertEqual(python(source), [("unreachable", "", line)], source)
        for source in ["def f():\n    if a:\n        return\n    b()", "def f():\n    return\n    yield", "def f():\n    try:\n        return\n    finally:\n        a()", "for a in b:\n    break\nelse:\n    c()"]:
            self.assertEqual(python(source), [], source)


class JavaScriptTest(unittest.TestCase):
    def test_unused_imports(self):
        source = """import A, { b, c as d, type E } from "f"
import * as G from 'g'
import type { H } from "h"
import I, * as J from "j"
import {
  k,
} from "k"
// A b d E G H
x("A")
"""
        expected = [("A", 1), ("b", 1), ("d", 1), ("E", 1), ("G", 2), ("H", 3), ("I", 4), ("J", 4), ("k", 6)]
        self.assertEqual(js(source), [("import", *item) for item in expected])

    def test_imports_that_are_used(self):
        for source in [
            "import a from 'a'\na()",
            "import a from 'a'\nconst b = `${a}`",
            "import A from 'a'\nconst b = <A />",
            "import * as A from 'a'\nconst b = <A.B c={1}></A.B>",
            "import { A } from 'a'\nconst b = <B<C, A> />",
            "import type { A } from 'a'\nlet b: A[]",
            "import { a } from 'a'\nexport { a }",
            "import { a } from 'a'\nconst b = { a }",
            "import React from 'react'\nconst a = <b />",
            "import { A } from 'a'\n/** @param {A.B} c */\nfunction d(c) {}",
            "import 'a.css'\nimport \"b\"",
            "import a from 'a'\nexport * from 'b'",
            "import { a } from 'a'\nexport { b } from 'b'",
            "const a = import('a'), b = import.meta.url",
            "import a = require('a')",
            "/** @jsx createElement */\nimport { createElement } from 'preact'\nconst a = <b />",
            "/* @jsx a.b */ /* @jsxFrag C */\nimport a, { C } from 'a'\nconst b = <></>",
            "/** @jsxImportSource @emotion/react */\nimport emotion from '@emotion/react'",
        ]:
            self.assertEqual(js(source), [], source)
        self.assertEqual(js("import React from 'react'"), [("import", "React", 1)])

    def test_unreachable_code(self):
        for body, line in [
            ("return 1;\na()", 3),
            ("throw new A({ b: 1 });\nconst c = 1", 3),
            ("for (;;) { if (a) { b(); break;\nc() } }", 3),
            ("if (a) { return; }\ncontinue;\nb()", 4),
            ("return a;\nfunction a() {}\nasync function b() {}\nc()", 5),
            ("return (\n  a\n);\nb();\nc()", 5),
        ]:
            self.assertEqual(js(f"function f() {{\n{body}\n}}"), [("unreachable", "", line)], body)

    def test_code_that_can_run(self):
        for body in [
            "return 1;",
            "if (a) return 1;\nb()",
            "if (a) b(); else return 1;\nb()",
            "if (a) { return 1; }\nb()",
            "return a;\nfunction a() {}",
            "return a;\nfunction* a() {}\n;",
            "switch (a) { case 1: b(); break; case 2: b(); return 1; default: c() }",
            "switch (a) { case 1: b(); return c\ncase 2: b(); d() }",
            "return a;\nvar a",
            "return {\n a: 1 }",
            "const a = { return: 1, b: 2 }; c()",
            "const a = { return(b) { c(); d() }, throw() { e(); } }; f()",
            "return\na()",
        ]:
            self.assertEqual(js(f"function f() {{\n{body}\n}}"), [], body)


class ScanTest(unittest.TestCase):
    def scan(self, files):
        return scan_deadcode(temp_repo(self, files))

    def found(self, files):
        return [(f["file"], f["line"], f["title"]) for f in self.scan(files)["findings"]]

    def test_a_finding(self):
        result = self.scan({"b.ts": "import a from 'a'", "a.py": "def f():\n    return\n    a()\n\nimport b\n"})
        self.assertEqual([(f["file"], f["line"], f["rule"], f["title"]) for f in result["findings"]], [("a.py", 3, "OC-DEAD-004", "Unreachable code"), ("a.py", 5, "OC-DEAD-001", "Unused import b"), ("b.ts", 1, "OC-DEAD-001", "Unused import a")])
        self.assertEqual(set(result["findings"][0]), {"file", "line", "severity", "category", "title", "body", "rule", "confidence"})
        self.assertEqual([f["confidence"] for f in result["findings"]], ["certain", "likely", "likely"])
        self.assertTrue(result["findings"][0]["body"].endswith("so it never runs. Confidence: certain."))
        self.assertEqual((result["findings"][0]["severity"], result["findings"][0]["category"]), ("minor", "quality"))
        self.assertEqual((result["skipped"], result["errors"]), ([], []))

    def test_names_that_other_files_use(self):
        source = "import json\ndef _f(): pass\n"
        self.assertEqual(self.found({"m.py": source}), [("m.py", 1, "Unused import json"), ("m.py", 2, "Unused private function _f")])
        for other in ["from p.m import _f, json\n_f(json)", "import p.m as q\nq._f\nq.json", "from m import *", "patch('p.m._f')\npatch('p.m.json.loads')"]:
            for name in ("test_m.py", "other.py"):
                self.assertEqual(self.found({"p/m.py": source, name: other}), [], other)
        # The import of another module. The private name could be meant for this one.
        self.assertEqual(self.found({"p/m.py": source, "test_m.py": "from p.n import _f, json"}), [("p/m.py", 1, "Unused import json")])

    def test_private_names_anywhere_in_the_repository(self):
        source = "def _hook(): pass\nclass _Kept: pass\n"
        for name, text in {
            "pyproject.toml": '[project.scripts]\na = "pkg.m:_hook"\nb = "_Kept"\n',
            "setup.py": "setup(entry_points=['t = pkg.m:_hook', '_Kept'])",
            "a.py": "getattr(m, '_hook')()\ngetattr(m, '_Kept')",
            "a.c": 'PyObject_GetAttrString(m, "_hook"); /* _Kept */',
            "vendor/a.pyx": "m._hook(); m._Kept()",
            "README": "_hook _Kept",
        }.items():
            self.assertEqual(self.found({"pkg/m.py": source, name: text}), [], name)
        for text in ("x_hook _hooks __hook _kept", ""):
            self.assertEqual(len(self.found({"pkg/m.py": source, "a.txt": text})), 2, text)
        # A definition is no use, whichever file it is in.
        self.assertEqual(len(self.found({"m.py": source, "n.py": source})), 4)
        self.assertEqual(self.found({"m.py": source, "n.py": source + "_hook(_Kept)"}), [])

    def test_the_imports_of_a_package_are_not_reported(self):
        self.assertEqual(self.found({"p/__init__.py": "from .a import b\ndef _f(): pass\ndef _g(): pass", "c.py": "from p import _f\n_f()"}), [("p/__init__.py", 3, "Unused private function _g")])

    def test_test_code_is_not_reported(self):
        self.assertEqual(self.scan({"tests/a.py": "import b", "conftest.py": "import b", "a.test.ts": "import b from 'b'"}), {"findings": [], "skipped": [], "errors": []})

    def test_the_ignore_marker(self):
        self.assertEqual(self.found({"a.py": "import b  # openaunt:ignore\nimport c", "a.js": "import b from 'b' // openaunt:ignore"}), [("a.py", 2, "Unused import c")])

    def test_files_that_are_skipped(self):
        result = self.scan({"a.py": "def", "b.js": "}", "c.py": "a = (\n" + "-\n" * 100_000 + "1)", "vendor/d.py": "import a", "e.py": "\0"})
        reasons = [("a.py", "syntax error"), ("b.js", "brackets do not balance"), ("c.py", "nested too deeply to parse"), ("e.py", "binary"), ("vendor/d.py", "vendored")]
        self.assertEqual([(s["path"], s["reason"]) for s in result["skipped"]], reasons)
        self.assertEqual(result["findings"], [])

    def test_large_python_files_take_linear_time(self):
        nested = "".join("    " * i + f"def f{i}():\n" for i in range(95))
        sources = [
            "import a\n" * 110_000,
            nested + "".join("    " * 95 + f"a{i} = 1\n" for i in range(2400)),
            "def f():\n" + "".join(f" a{i}=1\n" for i in range(80_000)),
            "def f():\n" + "".join(f" a,b{i}=c\n" for i in range(60_000)) + " a\n",
            "x = '" + "a" * 1_000_000 + "'",
            "x = '" + "a." * 500_000 + "'",
            "# type:" * 140_000,
            "x = " + "a+" * 900 + "a",
        ]
        for source in sources:
            start = time.monotonic()
            unused_python(source)
            self.assertLess(time.monotonic() - start, 10, source[:40])

    def test_a_long_line_of_javascript_takes_linear_time(self):
        for unit in ["import{", "import a,", "import{a", "return ", ";return {} ", "{return a;", ";return;", "import a from 'a';", "/**{", "<a b={", "throw a\n"]:
            count = 1024 * 1024 // len(unit) // 2
            closing = "}" * count if "{" in unit and "/" not in unit and "}" not in unit else ""
            code = JsCode("a.jsx", unit * count + closing)
            start = time.monotonic()
            with contextlib.suppress(docstrings.TooManySteps):
                if code.run() is None:
                    unused_js(code)
            self.assertLess(time.monotonic() - start, 30, unit)

    def test_many_findings_on_one_line_take_linear_time(self):
        size = 960_000
        names = ",".join(f"a{i}" for i in range(size // 7))
        # Without the blank lines these would count as minified.
        end = "\n" * 4000
        sources = {"a.ts": f"import {{{names}}} from 'b'{end}", "b.ts": "{return a;b}" * (size // 12) + end, "c.ts": "".join(f'import a{i} from "b";' for i in range(size // 23)) + end}
        root = temp_repo(self, sources)
        start = time.process_time()
        result = scan_deadcode(root)
        self.assertLess(time.process_time() - start, 30)
        # Each has more than 50 findings of its rule, or is too much work.
        self.assertEqual({s["path"] for s in result["skipped"]}, set(sources))
        self.assertGreaterEqual(len(result["findings"]), 50)
        start = time.process_time()
        unused_python(f"from a import ({names})")
        self.assertLess(time.process_time() - start, 15)

    def test_one_file_does_not_take_the_others_with_it(self):
        with mock.patch.object(docstrings, "MAX_STEPS", 500):
            result = self.scan({"a.ts": "a;" * 1000, "b.ts": "import b from 'b'", "c.py": "def _f(): pass", "d.txt": "_a " * 1000})
            self.assertEqual(unused_python("a = 1\n" * 1000), ("too much work to scan", None))
        self.assertEqual([f["file"] for f in result["findings"]], ["b.ts", "c.py"])
        self.assertEqual(result["skipped"], [{"path": "a.ts", "reason": "too much work to scan"}, {"path": "d.txt", "reason": "too much work to scan for private names"}])
        with mock.patch("openaunt.scanners.deadcode.unused_js", side_effect=[MemoryError, [("OC-DEAD-001", "b", 1)]]):
            result = self.scan({"a.ts": "a", "b.ts": "b"})
        self.assertEqual(([f["file"] for f in result["findings"]], result["skipped"]), (["b.ts"], [{"path": "a.ts", "reason": "needs too much memory to scan"}]))

    def test_the_limits_on_findings(self):
        text = "".join(f"import a{i}\n" for i in range(60))
        result = self.scan({"a.py": text, "b.ts": "".join(f"import a{i} from 'a'\n" for i in range(60))})
        self.assertEqual([len([f for f in result["findings"] if f["file"] == name]) for name in ("a.py", "b.ts")], [50, 50])
        self.assertEqual([s["path"] for s in result["skipped"]], ["a.py", "b.ts"])
        with mock.patch("openaunt.scanners.sast.MAX_FINDINGS", 70):
            self.assertEqual(len(self.scan({f"{i}.py": text for i in range(3)})["findings"]), 70)

    def test_random_input_never_raises(self):
        tokens = """( ) [ ] { } < > => = : ; , . ? // /** */ ' " ` ${ * function async class export default const import from as type
            return throw break continue case var a b 1 <a> </a> 'x'""".split() + ["\n", " ", "é", "\r"]
        with open(__file__, encoding="utf-8") as f:
            whole = f.read()
        chance = random.Random(1)
        for i in range(4000):
            code = JsCode(chance.choice(["a.ts", "a.tsx"]), " ".join(chance.choices(tokens, k=chance.randrange(50))))
            if code.run() is None:
                unused_js(code)
            if i % 10 == 0:
                at = chance.randrange(len(whole))
                unused_python(whole[at : at + chance.randrange(3000)])


if __name__ == "__main__":
    unittest.main()
