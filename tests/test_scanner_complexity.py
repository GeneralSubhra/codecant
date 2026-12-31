import ast
import contextlib
import hashlib
import io
import json
import os
import random
import subprocess
import sys
import time
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

from test_gitdiff import junction, temp_dir, temp_repo, write

import openaunt.scanners
from openaunt.gitdiff import git
from openaunt.scanners import __main__ as command
from openaunt.scanners import complexity, deadcode, docstrings, duplicates
from openaunt.scanners.complexity import ParserError, ParserProcess, clean, js_functions, python_functions, scan_complexity
from openaunt.scanners.deadcode import scan_deadcode
from openaunt.scanners.docstrings import scan_docstrings
from openaunt.scanners.duplicates import scan_duplicates


def python(source):
    reason, functions = python_functions(source)
    assert reason is None, reason
    return {f.name: f.complexity for f in functions}


def cognitive(source, file="a.py"):
    """The cognitive complexity of each function that is measured by itself."""
    reason, functions = python_functions(source) if file.endswith(".py") else js_functions(source, jsx=not file.endswith(".ts"), typescript=file.endswith((".ts", ".tsx")))
    assert reason is None, reason
    return {f.name: f.cognitive for f in functions if not f.inside}


def js(source, file="a.tsx"):
    """Name, first line, last line and complexity of each function, in order of position."""
    reason, functions = js_functions(source, jsx=not file.endswith(".ts"), typescript=file.endswith((".ts", ".tsx")))
    assert reason is None, reason
    return sorted(((f.name, f.start, f.end, f.complexity) for f in functions), key=lambda f: (f[1], -f[2]))


def js_body(body, file="a.tsx"):
    """The complexity of a function with this body."""
    [(name, _, _, complexity)] = js(f"function f() {{\n{body}\n}}", file)
    assert name == "f"
    return complexity


class PythonTest(unittest.TestCase):
    def test_each_decision_point_adds_one(self):
        for body, decisions in {
            "pass": 0,
            "if a: pass": 1,
            "if a: pass\n elif b: pass\n else: pass": 2,
            "for a in b: pass\n else: pass": 1,
            "while a: pass": 1,
            "try: pass\n except A: pass\n except B: pass\n finally: pass": 2,
            "with a, b: pass": 0,
            "assert a": 0,
            "a and b": 1,
            "a and b and c or d": 3,
            "a if b else c": 1,
            "[a for a in b if c if d for e in f]": 4,
            "{a: a for a in b}, {a for a in b}, (a for a in b)": 3,
            "match a:\n  case 1: pass\n  case 2 if b: pass\n  case _: pass": 3,
            "lambda: a or b": 1,
        }.items():
            with self.subTest(body):
                self.assertEqual(python(f"def f():\n {body}\n"), {"f": 1 + decisions})
        self.assertEqual(python("async def f():\n async for a in b: pass\n async with c: pass\n"), {"f": 2})

    def test_nested_functions_are_measured_separately(self):
        source = "def outer():\n if a: pass\n @(b or c)\n def inner(x=d if e else f):\n  while g: pass\n class C:\n  def method(self):\n   if h and i: pass\n"
        # The decorator and the default run in the outer function.
        self.assertEqual(python(source), {"outer": 4, "inner": 2, "method": 3})

    def test_a_file_that_does_not_parse_has_a_reason(self):
        for source in ["def f(:\n", "\tdef f(): pass\n  x", "'''", "0" + "7" * 9]:
            self.assertEqual(python_functions(source), ("syntax error", []), source)
        for source in ["-" * 100_000 + "1", "a" + ".b" * 100_000, "a" + "()" * 100_000]:
            self.assertEqual(python_functions(source), ("nested too deeply to parse", []))


class JavaScriptTest(unittest.TestCase):
    def test_each_counted_token_adds_one(self):
        for body, decisions in {
            "a": 0,
            "if (a) {} else if (b) {} else {}": 2,
            "for (;;) {}\nfor (const a of b) {}": 2,
            "while (a) {}": 1,
            "do {} while (a)": 2,
            "switch (a) { case 1: case 'b': default: }": 2,
            "try {} catch {} finally {}\ntry {} catch (e) {}": 2,
            "a && b || c ?? d": 3,
            "a ? b : c ? d : e": 2,
            "a ?.5 : 1": 1,
            "a?.b?.[c]?.(d)": 0,
            "p.catch(a).for.if; ({ if: 1, case: 2 })": 0,
        }.items():
            for file in ("a.js", "a.ts", "a.tsx"):
                with self.subTest(body, file=file):
                    self.assertEqual(js_body(body, file), 1 + decisions)

    def test_a_question_mark_of_a_type_is_not_counted(self):
        for body in ["let a: { b?: string; c?(): void }", "type A = [string?, number?]", "type A = B extends C ? D : B extends E ? F : G", "const g = (a?, b?) => a"]:
            self.assertEqual(js_body(body), 1, body)
        self.assertEqual(js_body("a?(b):c", "a.js"), 2)

    def test_comments_strings_templates_and_regular_expressions_are_not_code(self):
        for body in [
            "// if (a) { &&",
            "/* if (a) { \n && ' */",
            "'if { && \\' ('",
            '"if { && \\" ("',
            "`if { && \\` ${1} ( \\${ }`",
            "a = /[/{]if\\/ && ({'\"`/gi",
            "return /{/.test(a)",
            "if1(a); /}/",
        ]:
            with self.subTest(body):
                self.assertEqual(js_body(body), 1)
        self.assertEqual(js_body("`a ${b ? `c ${d && {e: 1}}` : ''} {`"), 3)

    def test_a_slash_after_a_value_divides(self):
        for body in ["a / b; c && d / e", "(a) / b && c / 1", "a[0] / b && c / 1", "i++ / 2 && c / 1", "1. / 2 && c / 1", "a! / 2 && c / 1"]:
            self.assertEqual(js_body(body), 2, body)
        self.assertEqual(js_body("if (a) /{/.test(b)"), 2)

    def test_functions_are_found_and_named(self):
        source = """async function a(b, { c }) { return 1 }
const d = async (e) => { return 1 }
const f = function* () { return 1 }
const g: Array<(h: string) => void> = <T,>(i: T): Map<string, { j: T }> => { return 1 }
k.l = m => { return 1 }
const n = { o: () => { return 1 }, 'p q': function () {}, r() {}, async *s() {}, get t() { return 1 } }
class U extends V(W) {
  constructor(private x?: string) { super(x) }
  static async y<T extends { z: 1 }>(a: T): Promise<{ b: T }> { return 1 }
  #c(): { d: string } | null { return 1 }
  [Symbol.iterator]() {}
  e: React.FC<{ f: 1 }> = () => { return 1 }
}
export default function () { return 1 }
g(() => { return 1 }, function () {})
(function h() {})()
"""
        expected = [("a", 1), ("d", 2), ("f", 3), ("g", 4), ("l", 5), ("o", 6), ("p q", 6), ("r", 6), ("s", 6), ("t", 6)]
        expected += [("constructor", 8), ("y", 9), ("#c", 10), ("[Symbol.iterator]", 11), ("e", 12), ("anonymous", 14), ("anonymous", 15), ("anonymous", 15), ("h", 16)]
        self.assertEqual(sorted(js(source), key=lambda f: f[1]), [(name, line, line, 1) for name, line in expected])

    def test_blocks_calls_and_objects_are_not_functions(self):
        source = "if (a) {}\nfor await (const a of b) {}\nwhile (a) {}\nswitch (a) {}\nclass A extends b.c(d) {}\nx = c ? f(a) : { b: 1 }\n{ }\ninterface I { m(): void; n(a: string): { b: 1 } }\nconst g = (a) => a ? 1 : 2"
        self.assertEqual(js(source), [])

    def test_nested_functions_are_measured_separately(self):
        source = "function a() {\n  if (b) {}\n  c(() => {\n    d && e || f\n  })\n  const g = (h) => h ? 1 : 2\n}"
        # An arrow function without a block body counts for the function around it.
        self.assertEqual(js(source), [("a", 1, 7, 3), ("anonymous", 3, 5, 3)])

    def test_elements(self):
        source = """const A = () => {
  if (a < b && c<d) return <></>
  return (
    <B.C a="}'" b='{' c={{ d: "}" }} e={() => { f && g }} {...h}>
      Don't { i ? <j-k /> : `}${l}` } // { /* comment */ && if ? }
      <M<N> o /* } */ />{/* } */}
    </B.C>
  )
}
function p() { return x << 1 < 2 }
"""
        source = source.replace("// { /* comment */ && if ? }", "// && if ? http://x /*")
        for file in ("a.tsx", "a.jsx"):
            self.assertEqual(js(source, file), [("A", 1, 9, 4), ("anonymous", 4, 4, 2), ("p", 10, 10, 1)])

    def test_a_file_whose_brackets_do_not_balance_has_a_reason(self):
        for source in ["function f() {", "}", "(]", "f(`${a`)", "`", "/*", "<a>", "<a b={1>", "<a>}</a>", "function f() { ( }"]:
            self.assertEqual(js_functions(source, jsx=True, typescript=False), ("brackets do not balance", []), source)

    def test_a_long_line_takes_linear_time(self):
        minified = "function a(b){if(b&&b.c){return b/2}var d=/[/]}/g,e='}';return e?d:`${b}`}"
        units = [minified, "'\\'", "/[", "<a ", "a>", "x=>{}", "():a{", "<T>("]
        for unit in units:
            source = (unit * (1024 * 1024 // len(unit)))[: 1024 * 1024]
            start = time.monotonic()
            reason, functions = js_functions(source, jsx=True, typescript=True)
            self.assertLess(time.monotonic() - start, 30, unit)
            if unit == minified:
                self.assertIsNone(reason)
                self.assertEqual({f.complexity for f in functions}, {4})

    def test_type_parameters_with_a_default(self):
        source = "const f = <T = {}>(a: T) => {\n return 1 }\ninterface I { <A = {}, B = 1>(a: A): B }\nconst g = <const T, U>(a) => { return <b>{a}</b> }"
        self.assertEqual(js(source), [("f", 1, 2, 1), ("g", 4, 4, 1)])

    def test_nested_computed_names_take_linear_memory(self):
        # Each name holds everything inside it.
        source = "x=" + "{[" * 20_000 + "a" + "](){}}" * 20_000
        tracemalloc.start()
        reason, functions = js_functions(source, jsx=False, typescript=False)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertEqual((reason, len(functions)), (None, 20_000))
        self.assertLess(peak, 100_000_000)
        self.assertLess(max(len(f.name) for f in functions), 100)

    def test_the_search_for_a_name_takes_linear_time(self):
        for unit in (">" * 200 + "=()=>{};", "a>" * 100 + "=()=>{};", "a<" * 100 + "=()=>{};"):
            source = (unit * 10_000)[: 1024 * 1024]
            start = time.monotonic()
            js_functions(source, jsx=False, typescript=True)
            self.assertLess(time.monotonic() - start, 10, unit)

    def test_random_input_never_raises(self):
        tokens = """( ) [ ] { } < > </ /> => = : ; , . ?. ? ?? && || ! ++ / // /* */ ' " ` ${ \\ # @ * | function async class extends return
            if for while do case catch await new const a b 1 1. <a> </a> <T,> 'x' /x/""".split() + ["\n", " ", "\0", "é", "\u2028", "\ud800"]
        with open(__file__, encoding="utf-8") as f:
            whole = f.read()
        chance = random.Random(1)
        start = time.monotonic()
        for i in range(4000):
            source = chance.choice(["", " "]).join(chance.choices(tokens, k=chance.randrange(60)))
            if i % 4 == 0:
                at = chance.randrange(len(whole))
                source = whole[at : at + chance.randrange(2000)]
            reason, functions = js_functions(source, jsx=i % 2 == 0, typescript=i % 3 == 0)
            for f in functions:
                self.assertTrue(1 <= f.start <= f.end <= source.count("\n") + 1 and f.complexity >= 1, source)
            if i % 4 == 0:
                python_functions(source)
        self.assertLess(time.monotonic() - start, 60)


class CognitiveTest(unittest.TestCase):
    def test_python(self):
        for body, expected in {
            "pass": 0,
            "if a: pass": 1,
            "if a: pass\n elif b: pass\n elif c: pass\n else: pass": 4,
            # An `if` in an `else` is one more level, unlike an `elif`.
            "if a: pass\n else:\n  if b: pass": 4,
            "if a:\n  for b in c:\n   while d: pass": 6,
            "for a in b: pass\n else: pass": 2,
            "try: a\n except A:\n  if b: pass\n else: pass\n finally: pass": 3,
            "with a:\n  if b: pass": 1,
            "match a:\n  case 1: pass\n  case 2 if b: pass\n  case _:\n   if c: pass": 3,
            "a if b else (c if d else e)": 3,
            "a and b and c": 1,
            "a and b or c and not (d or e)": 4,
            "[a for a in b if c for d in e]": 0,
            "assert a, b": 0,
            "return lambda: a if b else c": 2,
            "f(f())": 1,
            "a.f()": 0,
            "return\n def g():\n  if a: pass\n  g()": 3,
        }.items():
            with self.subTest(body):
                self.assertEqual(cognitive(f"def f():\n {body}\n"), {"f": expected})

    def test_python_functions_in_others(self):
        self.assertEqual(cognitive("def f(a):\n 'Doc.'\n def g():\n  if b: pass\n return g\n"), {"f": 1})
        self.assertEqual(cognitive("def f():\n if a:\n  class C:\n   def m(self):\n    if b: self.m()\n"), {"f": 1 + 3 + 1})
        self.assertEqual(cognitive("if a:\n class C:\n  def m(self):\n   if b: m()\n  def n(cls): cls.n()\n"), {"m": 1, "n": 1})
        self.assertEqual({f.name: (f.cognitive, f.inside) for f in python_functions("def f():\n if a: pass\n def g():\n  if b: pass\n")[1]}, {"f": (3, False), "g": (1, True)})

    def test_javascript(self):
        for body, expected in {
            "a": 0,
            "if (a) {} else if (b) {} else {}": 3,
            "if (a) b; else if (c) d; else e": 3,
            "if (a) b\nelse c\nif (d) e": 3,
            "if (a) if (b) c; else d; if (e) f": 5,
            "if (a) { if (b) { if (c) {} } }": 6,
            "if (a)\n  b(function () { if (c) d })\nelse e": 2,
            "for (;;) { a ? b : c }": 3,
            "for await (const a of b) if (c) d": 3,
            "while (a)\n  b()\nwhile (c)\n  d()": 2,
            "do { if (a) {} } while (b)\nif (c) d": 4,
            "if (x) do a(); while (b); else c": 4,
            "switch (a) { case 1: if (b) c; default: }": 3,
            "try { if (a) b } catch { if (c) d } finally { if (e) f }": 5,
            "if (a) try { b } catch (e) { c } else d": 4,
            "a && b && c": 1,
            "a && b || c && d": 3,
            "a || b && c || d": 2,
            "a && (b || c) && d": 2,
            "a = b && c, d && e": 2,
            "a ||= b; a ??= c": 0,
            "a ? b : c ? d : e": 3,
            "a.map((x) => x ? 1 : 2); if (b) c": 3,
            "const g = (a: () => void) => a && b\nif (a) b": 2,
            "x: for (;;) { continue x }": 2,
            "for (;;) { continue\nx }": 1,
            "f(f())": 1,
            "a.f()": 0,
            "p.catch(a).if; ({ if: 1, else: 2 })": 0,
            "const y = <A b={c && d}>{e ? <B/> : null}</A>": 2,
        }.items():
            with self.subTest(body):
                self.assertEqual(cognitive(f"function f() {{\n{body}\n}}", "a.tsx")["f"], expected)

    def test_javascript_functions_are_measured_by_themselves(self):
        source = "function page() {\n  const render = () => { if (a) { render() } }\n  if (b) { on(function () { if (c) {} }) }\n}\nclass C { m() { this.m(); m() } }\nif (d) {}"
        self.assertEqual(cognitive(source, "a.js"), {"page": 1, "render": 2, "anonymous": 1, "m": 1})

    def test_deep_and_long_input_takes_linear_time(self):
        chain = "def f():\n if a: pass\n" + " elif a: pass\n" * 500
        nested = "".join(" " * i + f"def f{i}():\n" for i in range(95)) + (" " * 95 + "if a: pass\n") * 8000
        for source in [chain * 100, nested, "def f():\n a = " + "b and c or " * 80_000 + "d"]:
            start = time.monotonic()
            self.assertIsNone(python_functions(source)[0])
            self.assertLess(time.monotonic() - start, 20, source[:40])
        for unit in ["if(a)", "if(a){}else ", "a?", "x=>", "do ", "a&&b||", "if(a)b\n", "else ", "=>a=", "for(;;)if(a);"]:
            source = "function f(){" + unit * (1024 * 1024 // len(unit)) + "}"
            start = time.monotonic()
            self.assertIsNone(js_functions(source, jsx=False, typescript=False)[0])
            self.assertLess(time.monotonic() - start, 30, unit)


class ScanTest(unittest.TestCase):
    def scan(self, files):
        return scan_complexity(temp_repo(self, files))

    def test_thresholds(self):
        def branches(complexity):
            return "function f() {" + "a&&b;" * complexity + "}"

        def lines(count):
            return "def f():\n" + " a\n" * (count - 1)

        for source, file, severity in [
            (branches(15), "a.js", None),
            (branches(16), "a.js", "minor"),
            (branches(30), "a.js", "minor"),
            (branches(31), "a.js", "major"),
            (lines(150), "a.py", None),
            (lines(151), "a.py", "minor"),
            (lines(400), "a.py", "minor"),
            (lines(401), "a.py", "major"),
        ]:
            findings = self.scan({file: source})["findings"]
            self.assertEqual([f["severity"] for f in findings], [severity] if severity else [])

    def test_complex_and_long_functions_are_told_apart(self):
        source = "def outer():\n" + " a and b\n" * 16 + "\ndef both():\n" + " a and b\n" * 160 + "\ndef flat():\n" + " a\n" * 160 + "\ndef around():\n def inner():\n" + "  a and b\n" * 160
        result = self.scan({"a.py": source})
        found = [(f["title"], f.get("rule"), f["severity"], f["cognitive"], f["cyclomatic"], f["lines"]) for f in result["findings"]]
        self.assertEqual(found, [
            ("Complex function outer", None, "minor", 16, 17, 17),
            ("Complex function both", None, "major", 160, 161, 161),
            ("Long function flat", "OC-LONG-001", "minor", 0, 1, 161),
            ("Complex function around", None, "major", 160, 1, 162),
            ("Long function inner", "OC-LONG-001", "minor", 160, 161, 161),
        ])
        self.assertEqual(result["summary"], {"complex": 3, "long": 2})
        self.assertIn("counts for the function around it", result["findings"][-1]["body"])
        self.assertEqual(result["findings"][0]["body"], "Its cyclomatic complexity is 17 and it is 17 lines long. It is reported for its cognitive complexity of 16, which grows with every break in the flow and faster with nested ones. Over 15 is reported, and over 30 as major.")

    def test_a_finding(self):
        result = self.scan({"src/a.ts": "\n\nconst load = () => {\n" + "a\n" * 400 + "}\n"})
        self.assertEqual(
            result,
            {
                "findings": [
                    {
                        "file": "src/a.ts",
                        "line": 3,
                        "severity": "major",
                        "category": "quality",
                        "title": "Long function load",
                        "rule": "OC-LONG-001",
                        "body": "Its cyclomatic complexity is 1 and it is 402 lines long. It is reported for its length only: more than 150 lines is reported, and more than 400 as major. Its cognitive complexity is 0.",
                        "cognitive": 0,
                        "cyclomatic": 1,
                        "lines": 402,
                    }
                ],
                "skipped": [],
                "errors": [],
                "summary": {"complex": 0, "long": 1},
            },
        )

    def test_findings_are_in_order_and_long_names_are_cut(self):
        long = "def f():\n" + " a\n" * 160
        result = self.scan({"b.py": long + long.replace("f()", "x" * 100 + "()"), "a.py": long})
        self.assertEqual([(f["file"], f["line"]) for f in result["findings"]], [("a.py", 1), ("b.py", 1), ("b.py", 162)])
        self.assertEqual(result["findings"][2]["title"], "Long function " + "x" * 79 + "…")

    def test_files_that_cannot_be_measured_are_skipped(self):
        long = "function f() {" + "\n" * 160 + "}"
        files = {"a.min.js": long, "b.js": long + "}", "c.py": "def", "d.js": long + " " * 1024 * 1024, "e.js": long + "\0", "f.txt": long, "g.js": "\ufeff" + long}
        result = self.scan(files)
        self.assertEqual([f["file"] for f in result["findings"]], ["g.js"])
        reasons = [("a.min.js", "generated"), ("b.js", "brackets do not balance"), ("c.py", "syntax error"), ("d.js", "over 1 MB"), ("e.js", "binary")]
        self.assertEqual([(s["path"], s["reason"]) for s in result["skipped"]], reasons)

    def test_only_tracked_files_are_read(self):
        root = temp_repo(self, {".gitignore": "ignored.py\n", "deleted.py": ""})
        write(root, {"ignored.py": "def", "untracked.py": "def"})
        os.remove(os.path.join(root, "deleted.py"))
        self.assertEqual(scan_complexity(root), {"findings": [], "skipped": [{"path": "deleted.py", "reason": "missing or reached through a link"}], "errors": [], "summary": {"complex": 0, "long": 0}})


    def test_generated_and_minified_files_are_skipped(self):
        long = "function f() {" + "\n" * 160 + "}"
        minified = "function a(){" + "b&&c;" * 2000 + "}"
        files = {"a.js": minified, "b.min.mjs": long, "node_modules/c/d.js": long, "e_pb2.py": "# Generated by protoc.  DO NOT EDIT!\n", "f.js": "/** @generated */\n" + long, "g.js": long}
        result = self.scan(files)
        self.assertEqual([(s["path"], s["reason"]) for s in result["skipped"]], [(file, "vendored" if "/" in file else "generated") for file in sorted(files) if file != "g.js"])
        self.assertEqual([f["file"] for f in result["findings"]], ["g.js"])

    def test_the_files_are_those_of_the_other_quality_scanners(self):
        python, script = "def f():\n" + " a and b\n" * 160, "function f() {\n" + "a && b;\n" * 160 + "}"
        tests = {"tests/a.py": python, "test_a.py": python, "conftest.py": python, "b/__tests__/a.js": script, "a.test.ts": script}
        large = "function f() {\n" + "a && b;\n" * 60_000 + "}"
        root = temp_repo(self, {**tests, "vendor/a.py": python, "a.py": python, "public/app.js": large})
        result = scan_complexity(root)
        self.assertEqual(([f["file"] for f in result["findings"]], result["skipped"]), (["a.py", "public/app.js"], [{"path": "vendor/a.py", "reason": "vendored"}]))
        for scan in (scan_docstrings, scan_deadcode, scan_duplicates):
            self.assertEqual(scan(root)["skipped"], result["skipped"])

    def test_every_rule_has_a_title_for_its_group(self):
        self.assertEqual(complexity.GROUP_TITLES, {"complexity": "Complex function", complexity.LONG: "Long function"})
        self.assertEqual(set(docstrings.GROUP_TITLES), set(docstrings.RULES.values()))
        self.assertEqual(set(deadcode.GROUP_TITLES), set(deadcode.RULES))
        self.assertEqual(set(duplicates.GROUP_TITLES), {duplicates.RULE})

    def test_names_are_cleaned(self):
        [finding] = self.scan({"a.js": "x = { 'a\\\n\u202eb\x1b' () {" + "\n" * 160 + "} }"})["findings"]
        self.assertEqual(finding["title"], "Long function a\\  b ")
        self.assertEqual(clean("a\r\n\ud800\u2066b", 6), "a    b")
        self.assertEqual(clean("abcdef", 5), "abcd…")

    def test_links_are_not_followed(self):
        root = temp_repo(self, {"src/a.py": "def", "b.py": ""})
        outside = temp_dir(self)
        write(outside, {"a.py": "def"})
        os.remove(os.path.join(root, "src", "a.py"))
        os.rmdir(os.path.join(root, "src"))
        (junction if os.name == "nt" else lambda link, target: os.symlink(target, link))(os.path.join(root, "src"), outside)
        self.assertEqual(scan_complexity(root)["skipped"], [{"path": "src/a.py", "reason": "missing or reached through a link"}])

    def test_only_regular_files_are_read(self):
        root = temp_repo(self, {"a.py": ""})
        os.mkdir(os.path.join(root, "sub.py"))
        git(root, "update-index", "--add", "--cacheinfo", f"160000,{git(root, 'rev-parse', 'HEAD').strip()},sub.py")
        self.assertEqual(scan_complexity(root)["skipped"], [{"path": "sub.py", "reason": "not a regular file"}])

    def test_an_index_that_lists_a_file_outside_the_repository(self):
        folder = temp_dir(self)
        write(folder, {"outside.py": "def"})
        root = os.path.join(folder, "repo")
        os.mkdir(root)
        git(root, "init")
        write(root, {"xx/outside.py": "def"})
        git(root, "add", ".")
        # Git refuses to add such a name, but not to list it.
        index = Path(root, ".git", "index")
        entries = index.read_bytes()[:-20].replace(b"xx/outside.py", b"../outside.py")
        index.write_bytes(entries + hashlib.sha1(entries).digest())
        self.assertEqual(git(root, "ls-files", "-z"), "../outside.py\0")
        self.assertEqual(scan_complexity(root)["skipped"], [{"path": "../outside.py", "reason": "path is outside the repository"}])

    def test_names_outside_the_repository_do_not_reach_the_file_system(self):
        root = temp_repo(self, {"a.py": ""})
        names = ["//host/share/a.py", "/a.py", "../a.py", "b/../../a.py", *(["C:/a.py", "C:a.py", "\\\\host\\share\\a.py", "..\\a.py"] if os.name == "nt" else [])]
        # The root itself is looked up, which uses os.lstat on some systems.
        with mock.patch("openaunt.gitdiff.real_path", return_value=root) as real_path, mock.patch("openaunt.gitdiff.git", return_value="\0".join(names)), mock.patch("os.lstat", side_effect=AssertionError) as lstat, mock.patch("openaunt.gitdiff.in_place", side_effect=AssertionError) as in_place:
            result = list(openaunt.scanners.tracked_texts(root, lambda name: True))
        self.assertEqual(result, [(name, "path is outside the repository", "") for name in sorted(names)])
        self.assertEqual((lstat.called, in_place.called), (False, False))
        real_path.assert_called_once_with(root)


class ParserProcessTest(unittest.TestCase):
    def test_a_python_file_that_takes_minutes_is_skipped(self):
        long = "def f():\n" + " a\n" * 160
        root = temp_repo(self, {"a.py": 'x = f"' + "{a}" * 330_000 + '"' + "\n" * 4000, "b.py": long})
        start = time.monotonic()
        with mock.patch.object(complexity, "PARSE_SECONDS", 3):
            result = scan_complexity(root)
        self.assertLess(time.monotonic() - start, 3 + 15)
        self.assertEqual([f["file"] for f in result["findings"]], ["b.py"])
        # Python 3.11 parses it at once.
        if sys.version_info >= (3, 12):
            self.assertEqual(result["skipped"], [{"path": "a.py", "reason": "not parsed within 3 seconds"}])

    def test_one_process_serves_all_files_and_ends_with_the_scan(self):
        with self.assertRaises(ZeroDivisionError), ParserProcess() as parser:
            self.assertEqual(parser.run(python_functions, "def f(): a and b\n"), [None, [["f", 1, 1, 2, 1, False]]])
            process = parser.process
            self.assertEqual(parser.run(python_functions, "def"), ["syntax error", []])
            self.assertIs(parser.process, process)
            raise ZeroDivisionError
        self.assertIsNotNone(process.poll())

    def test_a_process_that_fails_is_replaced(self):
        with ParserProcess() as parser:
            with mock.patch.object(complexity, "MAX_ANSWER_BYTES", 100):
                with self.assertRaisesRegex(ParserError, "too large"):
                    parser.run(python_functions, "def f(): pass\n" * 100)
            self.assertEqual(parser.run(python_functions, ""), [None, []])
            parser.process.kill()
            parser.process.wait()
            with self.assertRaisesRegex(ParserError, "stopped"):
                parser.run(python_functions, "")
            self.assertEqual(parser.run(python_functions, ""), [None, []])
            with self.assertRaisesRegex(ParserError, "malformed"):
                parser.run(complexity._finding, "")
            with mock.patch.object(sys, "executable", os.path.join(temp_dir(self), "missing")):
                parser._stop()
                with self.assertRaisesRegex(ParserError, "stopped"):
                    parser.run(python_functions, "")


class SyntaxTest(unittest.TestCase):
    def test_the_scanners_are_valid_python_3_11(self):
        for file in Path(openaunt.scanners.__file__).parent.glob("*.py"):
            with self.subTest(file.name):
                source = file.read_text(encoding="utf-8")
                tree = ast.parse(source, feature_version=(3, 11))
                if sys.version_info < (3, 12):
                    continue
                # feature_version does not notice these: before 3.12 an f-string field could hold no backslash and
                # no quote of the kind around it.
                for string in (node for node in ast.walk(tree) if isinstance(node, ast.JoinedStr)):
                    quote = ast.get_source_segment(source, string).lstrip("rRfF")[0]
                    for field in (value for value in string.values if isinstance(value, ast.FormattedValue)):
                        text = ast.get_source_segment(source, field.value)
                        self.assertFalse("\\" in text or quote in text, f"line {field.lineno}: {text}")


class CommandTest(unittest.TestCase):
    def run_command(self, *args, cwd=None):
        env = {**os.environ, "PYTHONPATH": os.path.dirname(os.path.dirname(os.path.abspath(__file__)))}
        return subprocess.run([sys.executable, "-m", "openaunt.scanners", *args], cwd=cwd, env=env, capture_output=True, encoding="utf-8")

    def test_the_command(self):
        # The modules of the working directory must not be imported.
        marker = "open('marker', 'w')\n"
        root = temp_repo(self, {"a.py": "def f():\n" + " a\n" * 160, "json.py": marker, "queue.py": marker, "dataclasses.py": marker, "requirements.txt": "a\n"})
        run = self.run_command(".", "--offline", cwd=root)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(run.stdout.startswith("a.py:1  MINOR  quality  Long function f\n  OC-LONG-001\n  Its cyclomatic complexity is 1 and it is 161 lines long."), run.stdout)
        self.assertTrue(run.stdout.endswith("\n1 finding(s).\n"))
        self.assertNotIn("Sending", run.stderr)
        self.assertIn("skipped OSV.dev: offline", run.stderr)
        self.assertEqual(git(root, "ls-files", "--others"), "")

        run = self.run_command(root, "--json", "--offline")
        result = json.loads(run.stdout)
        self.assertEqual((list(result), len(result["findings"])), (["findings", "skipped", "errors"], 1))

    def test_what_is_printed(self):
        """In this process, to stay off the network."""
        finding = {"file": "a\x1b.py", "line": 1, "severity": "minor", "category": "quality", "title": "T\x9b\u202e", "body": "B\x07\nC"}
        root = temp_repo(self, {"requirements.txt": "a==1\nb==2\n"})

        before_request = []

        def fetch(url, body=None):
            before_request.append(err.buffer.getvalue().decode())
            raise OSError("no\x1b network")

        scan = {"findings": [finding], "skipped": [{"path": "s\x1b", "reason": "r\u202e"}], "errors": []}
        out, err = (io.TextIOWrapper(io.BytesIO(), encoding="utf-8") for _ in range(2))
        real = command.scan_dependencies
        with (
            mock.patch.object(command, "scan_complexity", return_value=scan),
            mock.patch.object(command, "scan_dependencies", lambda *args, **options: real(*args, fetch=fetch, **options)),
            mock.patch.object(sys, "argv", ["scanners", root]),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            self.assertEqual(command.main(), 0)
        out.flush()
        err.flush()
        printed, notes = out.buffer.getvalue().decode(), err.buffer.getvalue().decode()
        self.assertTrue(printed.replace("\r\n", "\n").startswith("a.py:1  MINOR  quality  T\n  B\n  C\n"), printed)
        self.assertIn("names and versions of 2 packages to OSV.dev to look up known vulnerabilities. Use --offline to skip this.", before_request[0])
        self.assertIn("skipped s: r", notes)
        self.assertIn("error: OSV.dev did not say", notes)
        self.assertNotRegex(printed + notes, "[\x1b\x9b\x07\u202e]")

    def test_not_a_repository(self):
        folder = temp_dir(self)
        for path in (folder, os.path.join(folder, "missing")):
            run = self.run_command(path, "--offline")
            self.assertEqual((run.returncode, run.stdout), (2, ""))
            self.assertIn("not a git repository", run.stderr)

    def test_help_says_it_is_temporary(self):
        self.assertIn("temporary", self.run_command("--help").stdout)


if __name__ == "__main__":
    unittest.main()
