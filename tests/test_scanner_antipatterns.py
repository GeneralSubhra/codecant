import ast
import contextlib
import random
import time
import unittest
from unittest import mock

from test_gitdiff import temp_repo

from openaunt.scanners import antipatterns, docstrings
from openaunt.scanners.antipatterns import RULES, js_antipatterns, python_antipatterns, scan_antipatterns
from openaunt.scanners.docstrings import JsCode
from openaunt.scanners.run import scan_everything


def python(source):
    """The number of the rule and the line of each hit."""
    reason, result = python_antipatterns(source)
    assert reason is None, reason
    return sorted((int(rule[-3:]), line) for rule, line, _ in result["hits"])


def js(source, file="a.tsx"):
    code = JsCode(file, source)
    assert code.run() is None, source
    return sorted((int(rule[-3:]), line) for rule, line, _ in js_antipatterns(code))


def nested(levels, inner="pass"):
    return "def f():\n" + "".join(f"{' ' * (i + 1)}if a:\n" for i in range(levels)) + f"{' ' * (levels + 1)}{inner}\n"


# 11 groups with a repeat each, which counts 2 when it is in a group.
COMPLEX = "(a+)" * 11

# For each rule: sources with one finding, on the line given, and sources that only look like it.
PYTHON = {
    1: ([("try:\n    a()\nexcept:\n    b()", 3), ("try:\n    a()\nexcept:\n    sys.exit(0)", 3), ("for a in b:\n    try:\n        a()\n    except:\n        pass", 4)],
        ["try:\n    a()\nexcept:\n    b()\n    raise", "try:\n    a()\nexcept OSError:\n    pass", "try:\n    a()\nexcept:\n    raise A() from None", "try:\n    a()\nexcept:\n    traceback.print_exc()\n    sys.exit(1)", "def __del__(self):\n    try:\n        a()\n    except:\n        pass"]),
    2: ([("try:\n    a()\nexcept Exception:\n    pass", 3), ("for a in b:\n    try:\n        a()\n    except (OSError, BaseException):\n        continue", 4), ("try:\n    a()\nexcept builtins.Exception as e:\n    ...", 3),
         ("try:\n    a()\nexcept Exception:  # noqa: BLE001  # pragma: no cover\n    pass  # pylint: disable=broad-except,bare-except", 3), ("# a reason\ntry:\n    a()  # another\nexcept Exception:\n    pass\n# and one", 4), ("try:\n    a()\nexcept Exception:\n    # openaunt: ignore OC-AP-PY-001\n    pass", 3)],
        ["try:\n    a()\nexcept Exception:\n    log()", "try:\n    a()\nexcept ValueError:\n    pass", "try:\n    a()\nexcept (OSError, ValueError):\n    pass", "try:\n    a()\nexcept Exception as e:\n    b = e",
         "try:\n    a()\nexcept Exception:\n    # The cache is only a help.\n    pass", "try:\n    a()\nexcept Exception:  # noqa: BLE001 - only a help\n    pass", "try:\n    a()\nexcept Exception:\n    pass  # only a help", "class A:\n    def __del__(self):\n        try:\n            a()\n        except Exception:\n            pass"]),
    3: ([("def f(a, b=[]): pass", 1), ("def f(\n    a,\n    *, b=dict(),\n): pass", 3), ("a = lambda b={}: b", 1), ("async def f(a={1}): pass", 1),
         ("def f(b=[]):\n    b.append(1)", 1), ("def f(b=[]):\n    b += [1]", 1), ("def f(b={}):\n    b[1] = len(b)", 1), ("def f(b={}):\n    self.b = b", 1), ("def f(b=[]):\n    g(b)", 1), ("def f(b=[]):\n    return lambda: len(b)", 1), ("def f(a, b=[], *, c=[]):\n    return a + b, c", 1), ("def f(b=[]):\n    b.append(1)\n    b = list(b)", 1), ("def f(b=[]):\n    if a:\n        b = list(b)\n    b.append(1)", 1), ("def f(b={}):\n    b = a(b)", 1)],
        ["def f(a=()): pass", "def f(a=None, *, b): pass", "def f(a=frozenset()): pass", "f(a=[])", "def f(a: list = LIST): pass",
         "def f(headers={}): return dict(headers)", "def f(headers={}): return {**headers, 'a': 1}", "def f(b=[]):\n    for c in b: a(c)", "def f(b={}):\n    if b and 1 in b:\n        return b.get(1), b[1]", "def f(*, b=[]): return [c for c in b] + b", "def f(b=[]): return a(*b, **c)", "def f(b=[]):\n    c = b or a\n    c.update(b)",
         "def f(b={}):\n    b = {**b, 'a': 1}\n    b['c'] = 2\n    b |= a\n    return b", "@app.command()\ndef f(b: list = []):\n    a(b)", "@overload\ndef f(b={}): ..."]),
    4: ([("from a import *\nb()", 1), ("try:\n    from .b import *\nexcept ImportError:\n    c = 1\ndef d(): pass", 2), ("from a.b import *\nclass C(D): pass", 1)],
        ["'''The old place.'''\nimport warnings\nfrom a import *  # noqa\nfrom a import b\nc = b\nwarnings.warn('Use a.')", "from a import *\nfrom a import __all__ as names\nb()", "from _a import *\nb()","from ._a import *\nb()","from a import b", "import a", "a = b * c"]),
    5: ([("a == None", 1), ("if None != a:\n    b()", 1), ("b(a.c == None)", 1), ("c = a == None", 1), ("if a.b == None:\n    c = 1", 1), ("c = [b for b in a if b.c == None]", 1)],
        ["c = users.c.deleted == None", "return_ = a['b'] == None", "def f(self):\n    return self.deleted == None", "found.append(users.c.deleted == None)", "a = (b == None) | (c == None)", "a &= b.c == None", "a = [b, b.c == None]", "a is None", "a == 'None'", "q.filter(User.name == None)", "a = User.name == None", "session.query(a).where(b == None)", "frame[a == None]"]),
    6: ([("a == True", 1), ("while b.c != False:\n    d()", 1), ("a = b < c == True", 1)],
        ['mask = df["active"] == True', "crit = u.active == True", "mask = a.b.isin(c) == False", "(a == True).sum()", "a = ~(b == True)", "a is True", "a == 1", "a == 0", "q.where(b == True)", "frame[frame.a == False]", "f(a=True)"]),
    7: ([("type(a) == B", 1), ("if c.B != type(a):\n    d()", 1)],
        ["type(a) is B", "isinstance(a, B)", "type(a) == type(b)", "type(a).__name__ == b", "type(a, b, c) == d", "a.type(b) == c"]),
    8: ([("def f(a, list): pass", 1), ("def f():\n    list = a()\n    list = b(list)", 2), ("for input in a:\n    b()", 1), ("def f(*, dict=1):\n    dict = 2", 1), ("with a as hash:\n    b()", 1), ("class A:\n    def f(self, str): pass", 2), ("def f():\n    type = a()", 2)],
        ["class A:\n    hash = 1\n    type: str", "def f(types, type_): pass", "a.type = 1", "f(type=1)", "[type for type in a]", "def __exit__(self, type, value, traceback): pass", "input = raw_input", "lambda list: list", "@override\ndef f(self, list): pass", "def f(file): pass",
         "def get(id: int): pass", "def f():\n    id = a()", "def f(a, type):\n    type = type or 1", "class A:\n    def forward(self, input): pass", "def f(a, min=None, max=None): pass", "@app.route('/a/<list>')\ndef f(list): pass", "@click.option('--list')\ndef f(list): pass", "@server.tool\ndef f(list): pass"]),
    9: ([("def f():\n    global a\n    a = 1", 2), ("def f():\n    global a, b\n    b += 1", 2), ("def f():\n    global a\n    if b is None:\n        a = 1", 2)],
        ["def f():\n    global a\n    from b import a", "def f():\n    global _pool\n    if _pool is None:\n        _pool = a()\n    return _pool", "def f():\n    global a\n    if a:\n        return a\n    a = b()", "def f():\n    global a\n    if b and not a:\n        a = b()","def f():\n    global a\n    b(a)", "def f():\n    global a\n    a.b = 1", "global a\na = 1", "def f():\n    a = 1\n    def g():\n        nonlocal a\n        a = 2"]),
    10: ([("def f():\n    try:\n        a()\n    finally:\n        return 1", 5), ("def f():\n    try:\n        a()\n    finally:\n        if b:\n            return", 6)],
         ["def f():\n    try:\n        return 1\n    finally:\n        a()", "def f():\n    try:\n        a()\n    finally:\n        def g():\n            return 1\n        g()", "def f():\n    try:\n        a()\n    finally:\n        b()\n    return 1"]),
    11: ([("assert (a, 'b')", 1), ("def f():\n    assert (a == b, c)", 2)],
         ["assert a, 'b'", "assert (a), 'b'", "assert ()", "assert (a, b) == c"]),
    12: ([("a = f'b'", 1), ("a(f'b' 'c')", 1), ("a = f'{b}' + f'{{c}}'", 1)],
         ["a = f'{b}'", "a = f'{b:>10}'", "a = f'b' f'{c}'", "a = 'b'", "a = f'{b:{c}}'", "a = rb'b'"]),
    13: ([("def f(a, b, c, d, e, f, g, h): pass", 1), ("class A:\n    def f(self, a, b, c, d, e, f, g, h, *, i): pass", 2), ("@cache(1)\ndef f(a, b, c, d, e, f, g, h): pass", 2)],
         ["def f(*, a, b, c, d, e, f, g, h): pass", "@click.command()\ndef f(a, b, c, d, e, f, g, h): pass", "@app.post('/a')\n@login\nasync def f(a, b, c, d, e, f, g, h): pass","def f(a, b, c, d, e, f, g): pass", "def f(self, a, b, c, d, e, f, g): pass", "def f(cls, a, b, c, d, e, f, g, *args, **options): pass", "@overload\ndef f(a, b, c, d, e, f, g, h): pass", "f(a, b, c, d, e, f, g, h)"]),
    14: ([(nested(6), 7), (nested(5, "for a in b: c()"), 7), (nested(5, "try: a()\n      except A: b()"), 7), (nested(7), 7)],
         [nested(5), "def f():\n    if a: b()\n" + "".join(f"    elif a{i}: b()\n" for i in range(9)), nested(3, "def g():\n" + "".join(f"{' ' * (i + 5)}if a:\n" for i in range(4)) + f"{' ' * 9}pass"), nested(6).replace("def f():", "if a:")]),
    15: ([("def f():\n    a = open(b)\n    c = a.read()\n    a.close()\n    return c", 2), ("def f():\n    a = open(b)\n    for line in a:\n        c(line)", 2), ("def f():\n    a: IO = open(b, 'w')\n    a.write(c)", 2), ("def f():\n    a = open(b)\n    return [c for c in a]", 2)],
         ["def f():\n    with open(b) as a:\n        a.read()", "def f():\n    a = open(b)\n    with a:\n        a.read()", "def f():\n    a = open(b)\n    return a", "def f():\n    a = open(b)\n    try:\n        a.read()\n    finally:\n        a.close()", "def f():\n    a = open(b)\n    c(a)",
          "def f():\n    a = open(b)\n    def g():\n        a.read()\n    return g", "def f():\n    a = open(b)\n    return (c for c in a)", "def f(self):\n    self.a = open(b)", "def f():\n    a = codecs.open(b)\n    a.read()", "from c import open\ndef f():\n    a = open(b)\n    a.read()",
          "def f():\n    a = stdin\n    if b:\n        a = open(b)\n    a.read()", "a = open(b)\na.read()"]),
    16: ([("a = 1 if b else 2 if c else 3", 1), ("a = [\n    b if c else\n    d(e if f else g)]", 3), ("a = (1 if b else 2) if c else 3", 1)],
         ["a = 1 if b else 2", "a = [1 if b else 2, 3 if c else 4]", "a = (lambda: 1 if b else 2) if c else d", "if a:\n    b = 1 if c else 2"]),
    17: ([(f"a = re.compile(r'{COMPLEX}')", 1), (f"re.search(\n    r'{COMPLEX}', a)", 2), (f"re.sub(rf'{COMPLEX}{{b}}', c, d)", 1), (f"re.compile(b'{COMPLEX}')", 1)],
         ["a = re.compile(r'^[a-z]+(?:-[a-z]+)*$')", f"a = r'{COMPLEX}'", f"a.compile(r'{COMPLEX}')", f"re.compile(r'\\d # {COMPLEX}', re.VERBOSE)", "re.compile('" + "abc" * 50 + "')", f"re.compile(a, '{COMPLEX}')", f"re.compile(r'[' + '{COMPLEX}')"]),
    18: ([("a('b c d')\na('b c d')\na('b c d')", 1), ("'''b c d'''\na = {'b.c.d': 1}\na['b.c.d'] = 'b.c.d'", 2), ("def f():\n    return ['a/b/c', 'a/b/c'] + g('a/b/c')", 2)],
         ["a('b c d')\na('b c d')", "a('bcdefg', 'bcdefg', 'bcdefg')", "a('b c', 'b c', 'b c')", "'b c d'\n'b c d'\n'b c d'", "a(f'b c d{e}', f'b c d{e}', f'b c d{e}')", "a('one-two_3', 'one-two_3', 'one-two_3')"]),
    19: ([("a[:3] == 'abc'", 1), ("if a.b[-2:] != '//':\n    c()", 1), ("'a' == a[:1]", 1), ("a[:2] == b'ab'", 1)],
         ["a[:3] == b", "a[:3] == 'ab'", "a[1:3] == 'ab'", "a[:2] in ('ab', 'cd')", "a[:4:2] == 'abcd'", "a[0] == 'a'", "a[:0] == ''", "a[2:] == 'ab'", "a[b.c[:3] == 'abc']", "a = (b[:1] == 'c') | d", "a[-3:] == 'ab'"]),
    20: ([("if a:\n    pass\nelse:\n    b()", 1), ("if a:\n    b()\nelif c:\n    pass", 3), ("if a:\n    b()\nelse:\n    pass", 3), ("# why\nif a:\n    pass  # noqa", 2)],
         ["if a:\n    # b does this\n    pass", "if a:\n    pass  # b does this", "class A(B):\n    pass", "while a():\n    pass", "with a:\n    pass", "try:\n    a()\nexcept OSError:\n    pass", "if a:\n    pass\n    b()", "def f(): pass"]),
    21: ([("def f(a):\n    if a:\n        return 0\n    b()\n    return 0", 1), ("async def f(a):\n    try:\n        return True\n    except A:\n        return True\n    return True", 1)],
         ["def f(a):\n    if a:\n        return 0\n    return 1", "def f(): return 0", "def f(a):\n    if a:\n        return 0\n    b()", "def f(a):\n    if a:\n        return True\n    return 1", "def f(a):\n    if a:\n        return b\n    return b", "class A:\n    def f(self, a):\n        if a:\n            return 0\n        return 0", "def f(a):\n    if a:\n        return None\n    return None", "def f(a):\n    if a:\n        return 0\n    elif b:\n        return 0\n    c()", "def f(a):\n    def g():\n        return 0\n    return 0"]),
    22: ([("re.compile(r'(?:abc)d')", 1), ("re.match('a(?:b{2,3})', c)", 1), ("re.compile('(?:[)])')", 1)],
         ["re.compile(r'(?:abc)+d')", "re.compile(r'(?:a|b)c')", "re.compile(r'(abc)d')", "re.compile(r'(?:abc){2}')", "re.compile(rf'(?:{a})b')", "re.compile(r'\\(?:abc)')", "re.compile(r'[(?:abc)]')", "re.compile(r'(?:abc')", "re.compile(r'\\1(?:)2')", "re.compile(r'(?:abc) *', re.X)"]),
}
JS = {
    1: ([("var a = 1", 1), ("for (var i = 0; i < 1; i++) {}", 1), ("b()\nvar {a} = b", 2), ("export var a = 1", 1)],
        ["let a = 1", "a.var = 1", "b = {var: 1}", "declare var a: B", "declare global { var a: B }", "'var a'", "// var a", "<p>var a</p>", "b = {var(a) {}}"]),
    2: ([("a == b", 1), ("if (a.b != 'c') {}", 1), ("a = b!==c\nd = e==1", 2), ("a[typeof b] == c", 1)],
        ["x == undefined", "undefined != a.b", "a == void 0", "a === b", "a !== b", "a == null", "null != a", "typeof a == 'b'", "'b' == typeof a.c", "typeof a.b[c](d) != 'e'", "a <= b", "a >= b", "a => b", "a! === b", "'a == b'", "<A b={c}>a == b</A>"]),
    3: ([("try { a() } catch (e) {}", 1), ("try {\n  a()\n} catch {\n}", 3), ("try { a() } catch {\n  // openaunt: ignore OC-AP-JS-001\n}", 1)],
        ["try { a() } catch {\n  // openaunt: ignore\n}", "try { a() } catch {\n  // openaunt: ignore OC-AP-JS-003\n}", "try { a() } catch {\n  // b\n  // openaunt: ignore OC-AP-JS-001\n}","try { a() } catch (e) { b(e) }", "try { a() } catch { /* not there yet */ }", "try { a() } catch {\n  // b\n}", "a.catch(() => {})", "class A { b() {} catch(e) {} }", "try { a() } finally {}"]),
    4: ([("debugger;", 1), ("if (a) {\n  debugger\n}", 2), ("if (a) debugger;", 1)],
        ["a.debugger", "a = {debugger: 1}", "'debugger'", "// debugger", "debuggers()"]),
    5: ([("console.log(a)", 1), ("function a() {\n  console.log('b')\n}", 2), ("a(() => console?.log(b))", 1), ("a.listen(b)\nconsole.log(c)", 2), ("if (debug) { a() }\nconsole.log(c)", 2), ("if (a) console.log(c)", 1), ("a && console.log(c)", 1), ("log(a)\nconsole.log(c)", 2), ("// eslint-disable-next-line no-console\nconsole.log(a)\nconsole.log(b)", 3), ("a() // eslint-disable-line no-console\nconsole.log(b)", 2), ("// eslint-disable-next-line no-var\nconsole.log(a)", 2)],
        ["if (a.DEBUG) {\n  b()\n  console.log(c)\n}", "if (process.env.NODE_ENV !== 'production') console.log(c)", "if (__DEV__) console.log(c)", "verbose && console.log(c)", "function log(a) {\n  console.log(a)\n}", "class A { debug(a) { console.log(a) } }", "const warn = (a) => {\n  console.log(a)\n}", "log = a => console.log(a)",
         "// eslint-disable-next-line no-console\nconsole.log(a)", "console.log(a) // eslint-disable-line no-console", "/* eslint-disable no-alert, no-console */\na()\nconsole.log(a)","app.listen(port, () => {\n  console.log(`on ${port}`)\n})","console.error(a)", "a.then(console.log)", "logger.log(a)", "my.console.log(a)", "#!/usr/bin/env node\nconsole.log(a)", "a(process.argv)\nconsole.log(a)", "// console.log(a)"]),
    6: ([("a = new Array()", 1), ("b(\n  new Object())", 2)],
        ["new Array(5)", "new Array<string>()", "new Map()", "new a.Array()", "a = []", "Array()"]),
    7: ([("delete a[a.length - 1]", 1), ("delete a.b[a.b.length - 1]", 1), ("delete this.a[this.a.length - 1];", 1)],
        ["delete cache[1]", "delete this.a[3];","delete a[b]", "delete a['b']", "delete a.b", "delete a[0].b", "delete a[b.length - 1]", "a.delete(b[0])", "delete a[0][b]"]),
    8: ([("for (const a in [1, 2]) {}", 1), ("for (a in ['b']) c()", 1)],
        ["for (const a of [1, 2]) {}", "for (const a in b) {}", "for (const a in [b, c][0]) {}", "for (const a in {b: 1}) {}", "if (a in [1]) {}"]),
    9: ([("parseInt(a)", 1), ("a = b ? Number.parseInt(c(d, e)) : f", 1), ("window.parseInt(a,)", 1)],
        ["parseInt(a, 10)", "a.map(parseInt)", "parseInt(...a)", "a.parseInt(b)", "function parseInt(a) {}", "class A { parseInt(a) {} }", "parseFloat(a)", "interface A { parseInt(a: string): number }"]),
    10: ([("new Promise(async (a, b) => { a() })", 1), ("new Promise<void>(async function (a) {})", 1), ("new Promise(async a => a())", 1)],
         ["new Promise((a) => { a() })", "new Promise(((a) => { a() }))", "new Promise(async(a))", "Promise.all(async () => {})", "new Foo(async () => {})", "new Promise(a, async () => {})"]),
    11: ([("a === NaN", 1), ("if (NaN != a) {}", 1), ("a == Number.NaN", 1), ("Number.NaN !== a", 1)],
         ["isNaN(a)", "a === b.NaN", "b.NaN === a", "a = NaN", "a === NaN.b", "Number.isNaN(a) === true", "a === 'NaN'"]),
    12: ([("if (a = b) {}", 1), ("if (c) {} else if (a.b = c()) d()", 1), ("if (a, b = c) {}", 1)],
         ["if (a === b) {}", "if ((a = b)) {}", "if ((a = b()) !== null) {}", "if (a <= b) {}", "if (a >= b) {}", "while (a = b()) {}", "if (a.some((b) => { c = b })) {}", "if (a = 1, b) {}", "a.if(b = c)", "if (a !== b) {}"]),
    13: ([("function f(a, b, c, d, e, f, g, h) {}", 1), ("export async function f<T, U>(a: Map<T, U>, b, c, d, e, f, g, {h}) {}", 1), ("export default function* (a, b, c, d, e, f, g = [1, 2], h,) {}", 1)],
         ["function f(a, b, c, d, e, f, g) {}", "function f({a, b, c, d, e, f, g, h}) {}", "function f(this: A, a, b, c, d, e, f, g,) {}", "function f(a: Map<string, number>, b, c, d, e, f, g) {}", "declare function f(a, b, c, d, e, f, g, h): void", "function f(a, b, c, d, e, f, g, h): void\nfunction f(...a) {}", "f(a, b, c, d, e, f, g, h)", "a.replace(b, function (a, b, c, d, e, f, g, h) {})"]),
    14: ([("// @ts-ignore\na()", 1), ("a()\n/* @ts-ignore because of b */", 2), ("<p>{/* @ts-ignore */}</p>", 1)],
         ["// @ts-expect-error\na()", "// there was a @ts-ignore here", "'// @ts-ignore'", "// @ts-ignored"]),
    15: ([("/* eslint-disable */", 1), ("a()\n// eslint-disable-next-line\nb()", 2), ("a() // eslint-disable-line -- because", 1)],
         ["/* eslint-disable no-console */", "// eslint-disable-next-line no-var -- because", "/* eslint-enable */", "// eslint-disable", "// a eslint-disable-line", "'/* eslint-disable */'"]),
    16: ([("for (const a of b) {\n  await c(a)\n}", 2), ("while (await a()) b()", 1), ("do {\n  await a()\n} while (b)", 2), ("for (const a of b)\n  await c(a)", 2), ("for (;;) if (a) { await b() }", 1), ("a(async () => {\n  for (const b of c) {\n    const d = await b\n  }\n})", 3)],
         ["for await (const a of b) c(a)", "for (const a of await b()) c(a)", "for (const a of b) c.push(async () => { await a })", "for (const a of b) c.push(async () => await a)", "for (const a of b) { d(a) }\nawait c", "for (const a of b) d(a)\nawait c", "do { a() } while (b)\nawait c", "for (const a of b) { c.await(a) }", "a.for(b)\nawait c"]),
    17: ([("a = b ? c : d ? e : f", 1), ("a = b\n  ? c(d ? e : f)\n  : g", 2), ("a = b ? (c ? d : e) : f", 1), ("a = b ? `${c ? d : e}` : f", 1), ("a = b ? [c, d ? e : f] : g", 1)],
         ["a = b ? c : d", "a = [b ? c : d, e ? f : g]", "a = b ? c : d\ne = f ? g : h", "a = b ? c : d; e = f ? g : h", "a = b ? () => { return c ? d : e } : f", "a = b ? function () { return c ? d : e } : f", "class A { b?: C = d ? e : f }", "a = b ? c?.d : e ?? f", "function f(a?: B, c?: D) { return a ? b : c }", "type A<T> = T extends B ? C : T extends D ? E : F"]),
    18: ([("a = `b ${c ? `d ${e}` : ''}`", 1), ("a = `b ${\n  c.map((d) => `<${d}>`).join(e)}`", 1)],
         ["a = `b ${c} ${d}`", "a = `b ${c('d')}`", "a = `b` + `c ${d}`", "a = `b ${/c`/.test(d)}`", "a = { b: `c` }"]),
    19: ([("a = (b(), c)", 1), ("a((b) => (c(b), d))", 1), ("return_ = [(a, b)]", 1)],
         ["(0, a.b)(c)", "a.delete(b, c)", "new a.default(b, c)", "a(b, c)", "a = (b, c) => d", "function f(a, b) {}", "for (a = 1, b = 2; a < b; a++) {}", "a?.(b, c)", "a = { f(b, c) {} }", "a = ([b, c])", "a = async (b, c) => d", "a<B>(c, d)", "a = function* (b, c) {}", "a[0](b, c)", "a = { get: (b: C, d: E): F => b }"]),
    20: ([("new Promise((a) => setTimeout(a, 1))", 1), ("new Promise<void>(a => b(a))", 1)],
         ["new Promise((a) => { setTimeout(a, 1) })", "new Promise((a) => void b(a))", "new Foo((a) => b(a))", "new Promise(function (a) { b(a) })", "new Promise(a)"]),
    21: ([("a(() => {\n b(() => {\n  c(() => {\n   d(() => {\n    e(() => {})\n   })\n  })\n })\n})", 5), ("a(() => b(() => c(() => d(() =>\n e(function () { f(() => g) })))))", 2)],
         ["a(() => { b(() => { c(() => { d(() => {}) }) }) })", "a(() => b); a(() => b); a(() => b); a(() => b); a(() => b)", "a(() => { b(() => { c(() => { d(() => { if (e) { for (;;) { f() } } }) }) }) })"]),
    22: ([("a = b++", 1), ("a[i++] = b", 1), ("a({ b: --c.d })", 1), ("return_(i++)", 1), ("function f() { return ++a.b[c] }", 1), ("while (i--) a()", 1)],
         ["i++", "a.b[c]++\nd()", "for (let i = 0; i < a; i++) b()", "for (i++; i < a; --i) b()", "if (a) i++", "a.map((b) => { c++ })", "switch (a) { case 1: b++ }", "a = b + +c"]),
    23: ([("a = (b) => b ? c : d", 1), ("a(b => b > 1 ? c : d)", 1)],
         ["a = (b) => (b ? c : d)", "a = (b) => { return b ? c : d }", "a = b ? (c) => c : d", "a = b ? (c) => c : d ?? e", "a = b ? (c) => c : d ? e : f", "a = (b) => c\nd = b ? c : d", "a = (b?: C) => b", "a((b) => c, d ? e : f)"]),
    24: ([("function f() { return void a() }", 1), ("if (a) return void b.c('d')", 1)],
         ["void a()", "function f() { return void 0 }", "function f() { return void undefined }", "function f(): void { return a() }", "a.return\nvoid b()"]),
    25: ([("a = (b = c)", 1), ("a = b[(c += 2)]", 1), ("a = (b ??= c()).d", 1)],
         ["a = b", "a((b) => (c = b))", "({ a } = b)", "a = ((b = c), d)", "a = b || (b = c)", "a && (b += c)", "a = (b === c)", "a = (b <= c)", "a = (b >= c)", "a = (b = 1) => b", "a = (b(() => { c = d }))", "function f(a = 1) {}", "while ((a = b())) {}".replace("(a = b())", "a = b()")]),
    26: ([("alert('a')", 1), ("if (!window.confirm('a')) b()", 1), ("a = prompt(b)", 1)],
         ["import { confirm } from 'a'\nconfirm('b')", "function alert(a) {}\nalert('b')", "a.confirm('b')", "class A { prompt(a) {} }", "a = (prompt) => prompt('b')", "const alert = a\nalert(b)", "alert: a"]),
    27: ([("for (let i = 0; i < a; i++) {\n  if (b) i++\n}", 1), ("for (let i = 0; i < a; i++) b = c[(i += 2)]", 1), ("for (let i = 0; i < a; i++) { i = b }", 1)],
         ["for (let i = 0; i < a; i++) { b[i] = c }", "for (let i = 0; i < a; i++) { b.i = c }", "for (let i = 0; i < a; i++) { if (i == b || i <= c) d() }", "for (let i = 0; i < a;) { i++ }".replace("i < a;", "i < a; j++").replace("i++ }", "j }"), "for (var a = [], i = 0; i < b; i++) a = a.concat(b[i])", "for (const i of a) { b = i }", "for (let i = 0; i < a; i++) b()\ni = 2"]),
    28: ([("const a = b.sort()", 1), ("a = this.b.reverse()\nc()", 1), ("return_ = { a: b.sort((c, d) => c - d) }", 1)],
         ["a.sort()", "a = a.sort()", "a.b = a.b.sort()", "const a = [...b].sort()", "const a = b.slice().sort()", "const a = b.sort().map(c)", "const a = b.sort", "const a = c(b).reverse()", "const a = b.toSorted()", "const a = b.sort(c, d)"]),
    29: ([(r"a = /[\x00-\x1f]/", 1), (r"a.test(/\u0001b/)", 1), ("a = /\x01/", 1)],
         [r"a = /\\x01/", r"a = /[\t\n\x0a\u000d]/", r"a = /\x20\u0100/", r"a = '\x01'", r"a = /[^\x00-\x7F]/", r"a = /[\u0000-\u00ff]/", r"a = /\p{Cc}/u"]),
    30: ([(f"a = /{COMPLEX}/g", 1), (f"b()\na.replace(/{COMPLEX}/, c)", 2)],
         ["a = /^[a-z]+(?:-[a-z]+)*$/", f"a = '/{COMPLEX}/'", f"// /{COMPLEX}/", f"a = /[{COMPLEX}]/"]),
    31: ([("a = /(?:bc)d/", 1), ("a = /b(?:[]c)/i", 1)],
         ["a = /(?:bc)*d/", "a = /(?:b|c)d/", "a = /(bc)d/", "a = /(?=bc)d/", "a = /(?<b>c)d/"]),
}


class RuleTest(unittest.TestCase):
    def check(self, cases, hits):
        for rule, (wrong, right) in cases.items():
            self.assertGreaterEqual(min(len(wrong), len(right)), 2)
            for source, line in wrong:
                self.assertEqual([hit for hit in hits(source) if hit[0] == rule], [(rule, line)], source)
            for source in right:
                self.assertEqual([hit for hit in hits(source) if hit[0] == rule], [], source)

    def test_python(self):
        self.check(PYTHON, python)

    def test_javascript(self):
        self.check(JS, js)

    def test_one_problem_is_reported_by_one_rule(self):
        self.assertEqual(python("try:\n    a()\nexcept:\n    pass"), [(1, 3)])
        self.assertEqual(js("a == NaN"), [(11, 1)])
        self.assertEqual(python("def f(list):\n    list = a(list)\n    list += 1"), [(8, 1)])

    def test_typescript_without_elements(self):
        self.assertEqual(js("const a = <B>c; if (a == b) {}", "a.ts"), [(2, 1)])

    def test_the_complexity_of_a_regular_expression(self):
        def complexity(pattern, **options):
            with mock.patch.object(antipatterns, "MAX_PATTERN_COMPLEXITY", -1):
                return int(antipatterns._pattern_problems(pattern, **options)["complex"].split()[3].rstrip(":"))

        for pattern, expected in [("abc", 0), ("a+", 1), ("[a-z]", 1), ("a|b|c", 2), ("(a|b|c)", 3), ("((a+))", 3), ("(?=a)", 1), (r"(a)\1", 1), ("(?P<b>a)(?P=b)", 1), (r"\(a\+", 0), ("(?i)a{2,3}?", 1), ("(a)(?(1)b|c)", 2), ("a{b}", 0), (r"(?:(?!a)\w)*+", 3), ("[]a+]", 1)]:
            self.assertEqual(complexity(pattern), expected, pattern)
        self.assertEqual(complexity("a + # b+c*", verbose=True), 1)
        self.assertEqual(complexity("(?x) a+ # b+"), 1)
        self.assertEqual(complexity("[]a+", is_js=True), 2)
        for broken in ["(a", "a)", "[a", "[]"]:
            self.assertEqual(antipatterns._pattern_problems(broken), {})

    def test_no_finding_shows_a_text_that_is_repeated(self):
        password = "correct horse" + " battery"
        _, result = python_antipatterns(f"a = ['{password}', '{password}', '{password}']")
        self.assertEqual([hit[0] for hit in result["hits"]], ["OC-AP-PY-018"])
        self.assertNotIn(password, str(result))

    def test_no_rule_reports_the_name_id_or_format(self):
        for name in ("id", "format"):
            for source in (f"def f():\n    {name} = a()\n    return {name}", f"def f():\n    b, {name} = a()", f"def f({name}):\n    for {name} in a: b({name})", f"{name} = 1"):
                self.assertEqual(python(source), [], source)

    def test_the_table_of_rules(self):
        self.assertEqual(sorted(RULES), sorted([*(f"OC-AP-PY-{n:03}" for n in PYTHON), *(f"OC-AP-JS-{n:03}" for n in JS)]))
        for rule in RULES.values():
            self.assertIn(rule.severity, ("major", "minor"))
            self.assertTrue(rule.title and rule.why.endswith(".") and rule.fix.endswith("."), rule)


class ScanTest(unittest.TestCase):
    def scan(self, files):
        return scan_antipatterns(temp_repo(self, files))

    def found(self, files):
        return [(f["file"], f["line"], f["rule"]) for f in self.scan(files)["findings"]]

    def test_a_finding(self):
        [finding] = self.scan({"a.py": "def f(a, b, c, d, e, f, g, h):\n    pass\n"})["findings"]
        rule = RULES["OC-AP-PY-013"]
        self.assertEqual(finding, {"file": "a.py", "line": 1, "severity": "minor", "category": "quality", "title": rule.title, "rule": "OC-AP-PY-013", "snippet": "def f(a, b, c, d, e, f, g, h):", "body": f"{rule.why} {rule.fix} It has 8 that can be given by position; more than 7 are reported."})
        self.assertEqual([f["severity"] for f in self.scan({"a.js": "try {} catch {}"})["findings"]], ["major"])

    def test_a_scan_of_a_repository_has_them_with_stable_keys(self):
        root = temp_repo(self, {"a.py": "a == None\nb()\na == None\n", "b.js": "var a = 1;\nvar b = 1;\n"})
        scans = [[f for f in scan_everything(root, lookup=False)["findings"] if f["kind"] == "antipattern"] for _ in range(2)]
        self.assertEqual([(f["file"], f["line"]) for f in scans[0]], [("a.py", 1), ("a.py", 3), ("b.js", 1), ("b.js", 2)])
        self.assertEqual(scans[0], scans[1])
        self.assertEqual(len({f["key"] for f in scans[0]}), 4)

    def test_files_in_which_a_rule_does_not_hold(self):
        self.assertEqual(self.found({"a/__init__.py": "from .b import *\nd()", "a/b.py": "from .c import *\nd()", "a/settings/production.py": "from .base import *\nd()", "a/local_settings.py": "from .settings import *\nd()"}), [("a/b.py", 1, "OC-AP-PY-004")])
        self.assertEqual(self.found({"a.d.ts": "var a: B", "b.ts": "var a: B"}), [("b.ts", 1, "OC-AP-JS-001")])
        # Outside a browser it can be the only place for output.
        self.assertEqual(self.found({"a.js": "console.log(a)", "b.ts": "console.log(a)", "c.jsx": "console.log(a)", "d.js": "a = <p />\nconsole.log(a)"}), [("c.jsx", 1, "OC-AP-JS-005"), ("d.js", 2, "OC-AP-JS-005")])
        log = "console.log(window.a)"
        self.assertEqual(self.found({"scripts/a.js": log, "bin/a.js": log, "src/cli.js": log, "src/server.js": log, "a.config.mjs": log, "browser-test/a.js": log, "test.js": log, "test-one.js": log, "example-one.js": log, "src/my-logger.js": log, "src/logging-utils.ts": log, ".history/a.js": log, "src/description/a.js": log, "src/login.js": log}), [("src/description/a.js", 1, "OC-AP-JS-005"), ("src/login.js", 1, "OC-AP-JS-005")])

    def test_dialogs_are_those_of_a_browser(self):
        self.assertEqual(self.found({"a.js": "prompt('a')", "b.js": "window.a = 1\nprompt('a')"}), [("b.js", 2, "OC-AP-JS-026")])

    def test_files_that_are_skipped(self):
        bad = {"py": "a == None", "js": "var a"}
        result = self.scan({
            "node_modules/a.js": bad["js"], "dist/a.js": bad["js"], "build/a.py": bad["py"], "vendor/a.py": bad["py"], "app/migrations/0001.py": bad["py"], "a.min.js": bad["js"],
            "b.py": "# @generated\na == None", "c.js": "var a=1;" * 1000, "d.py": "def", "e.js": "}", "f.py": "a = (\n" + "-\n" * 100_000 + "1)", "g.py": "\0", "package-lock.json": "var a",
        })
        self.assertEqual(result["findings"], [])
        self.assertEqual(sorted((s["path"], s["reason"]) for s in result["skipped"]), [
            ("a.min.js", "generated"), ("app/migrations/0001.py", "migration"), ("b.py", "generated"), ("build/a.py", "vendored"), ("c.js", "generated"), ("d.py", "syntax error"), ("dist/a.js", "vendored"),
            ("e.js", "brackets do not balance"), ("f.py", "nested too deeply to parse"), ("g.py", "binary"), ("node_modules/a.js", "vendored"), ("vendor/a.py", "vendored"),
        ])

    def test_test_code_is_not_reported(self):
        self.assertEqual(self.scan({"tests/a.py": "a == None", "conftest.py": "a == None", "a.test.ts": "var a", "__tests__/a.js": "var a"}), {"findings": [], "skipped": [], "errors": []})

    def test_snippets_have_no_passwords(self):
        password = "hunter2" + "-correct-horse"
        found = self.scan({"a.py": f"if a == None: password = '{password}'\n", "b.js": f"var password = '{password}'\n"})["findings"]
        self.assertEqual(len(found), 2)
        for finding in found:
            self.assertNotIn(password, str(finding))
            self.assertIn("[redacted]", finding["snippet"])


class IgnoreTest(unittest.TestCase):
    def scan(self, name, source):
        result = scan_antipatterns(temp_repo(self, {name: source}))
        return [(f["rule"][-6:], f["line"]) for f in result["findings"]], [s["reason"] for s in result["skipped"]]

    def test_python(self):
        one = ["1 finding(s) suppressed by an ignore comment"]
        for source, expected in [
            ("a == None  # openaunt: ignore", ([], one)),
            ("a == None  # openaunt:ignore OC-AP-PY-005, OC-AP-PY-006 because", ([], one)),
            ("# openaunt: ignore\na == None", ([], one)),
            ("def f():\n    # openaunt: ignore OC-AP-PY-005\n    a == None", ([], one)),
            ("a == None  # openaunt: ignore OC-AP-PY-001", ([("PY-005", 1)], [])),
            # The comment of the line before is about that line.
            ("b()  # openaunt: ignore\na == None", ([("PY-005", 2)], [])),
            ("# openaunt: ignore\n\na == None", ([("PY-005", 3)], [])),
            ("a == None or '# openaunt: ignore'", ([("PY-005", 1)], [])),
            ("a == None  # openaunt: ignored", ([("PY-005", 1)], [])),
            ("a == None or b == True  # openaunt: ignore OC-AP-PY-005", ([("PY-006", 1)], one)),
            ("# openaunt: ignore\r\na == None\r\nb == None", ([("PY-005", 3)], one)),
            ("a == None  # openaunt: ignore oc-ap-py-005", ([], one)),
            ("a == None  # openaunt: ignore oc-ap-py-013", ([("PY-005", 1)], [])),
            ("a == None  # openaunt: ignore, it is a column", ([], one)),
            ("a == None  # openaunt: ignore because of ABC-123", ([], one)),
            ("a == None  # noqa: E711  # openaunt: ignore", ([], one)),
            ("a == None  # openaunt: ignore-me", ([("PY-005", 1)], [])),
            ("# We never write openaunt: ignore in this file\na == None", ([("PY-005", 2)], [])),
            ("a == None or '''\n# openaunt: ignore\n'''", ([("PY-005", 1)], [])),
            ("a == None or f'{b} # openaunt: ignore'", ([("PY-005", 1)], [])),
        ]:
            self.assertEqual(self.scan("a.py", source), expected, source)

    def test_an_unknown_id_silences_nothing_and_is_reported(self):
        def unknown(*ids):
            return f"{len(ids)} unknown id(s) in a suppression comment, which silence nothing: {', '.join(ids)}"

        one = "1 finding(s) suppressed by an ignore comment"
        for source, expected in [
            ("a == None  # openaunt: ignore AP-PY-013", ([("PY-005", 1)], [unknown("AP-PY-013 (line 1)")])),
            ("b()\n# openaunt: ignore OC-AP-PY-5\na == None", ([("PY-005", 3)], [unknown("OC-AP-PY-5 (line 2)")])),
            ("a == None  # openaunt: ignore rule oc-ap-py-05", ([("PY-005", 1)], [unknown("oc-ap-py-05 (line 1)")])),
            ("a == None  # openaunt: ignore 005", ([("PY-005", 1)], [unknown("005 (line 1)")])),
            ("a == None  # openaunt: ignore bare-except, OC_AP_PY_005", ([("PY-005", 1)], [unknown("bare-except (line 1)", "OC_AP_PY_005 (line 1)")])),
            ("a == None  # openaunt: ignore OC-AP-PY-005, OC-AP-PY-999", ([], [one, unknown("OC-AP-PY-999 (line 1)")])),
            ("b()  # openaunt: ignore OC-AP-XY-001", ([], [unknown("OC-AP-XY-001 (line 1)")])),
        ]:
            self.assertEqual(self.scan("a.py", source), expected, source)
        self.assertEqual(self.scan("a.js", "b()\nvar a // openaunt: ignore AP-JS-001"), ([("JS-001", 2)], [unknown("AP-JS-001 (line 2)")]))
        [reason] = self.scan("a.py", "b()  # openaunt: ignore OC-X\n" * 1000)[1]
        self.assertTrue(reason.startswith("1000 unknown") and reason.endswith("OC-X (line 5), …"), reason)

    def test_javascript(self):
        one = ["1 finding(s) suppressed by an ignore comment"]
        for source, expected in [
            ("var a // openaunt: ignore", ([], one)),
            ("/* openaunt:ignore OC-AP-JS-001 */ var a", ([], one)),
            ("b()\n  // openaunt: ignore\nvar a", ([], one)),
            ("/*\n openaunt: ignore\n*/\nvar a", ([], one)),
            ("b = <p>\n{/* openaunt: ignore */}\n{c == d}</p>", ([], one)),
            ("var a // openaunt: ignore OC-AP-JS-002", ([("JS-001", 1)], [])),
            ("b() // openaunt: ignore\nvar a", ([("JS-001", 2)], [])),
            ("var a = '// openaunt: ignore'", ([("JS-001", 1)], [])),
            ("// openaunt: ignore\n// @ts-ignore\nvar a", ([("JS-001", 3)], one)),
            ("var a // openaunt: ignore oc-ap-js-001", ([], one)),
            ("var a // openaunt: ignore-me", ([("JS-001", 1)], [])),
            ("var a = `// openaunt: ignore`", ([("JS-001", 1)], [])),
            ("var a = `/* openaunt: ignore */ ${b} // openaunt: ignore`", ([("JS-001", 1)], [])),
            ("var a = `${b /* openaunt: ignore */}`", ([], one)),
            ("var a = /[/*] openaunt: ignore [*/]/", ([("JS-001", 1)], [])),
            ("var a = <p>// openaunt: ignore</p>", ([("JS-001", 1)], [])),
            ("var a = <p title='// openaunt: ignore' />", ([("JS-001", 1)], [])),
        ]:
            self.assertEqual(self.scan("a.jsx", source), expected, source)


class LimitTest(unittest.TestCase):
    def test_the_limits_on_findings(self):
        files = {"a.py": "a == None\n" * 60, "b.js": "var a;\n" * 60}
        result = scan_antipatterns(temp_repo(self, files))
        self.assertEqual([len([f for f in result["findings"] if f["file"] == name]) for name in files], [50, 50])
        self.assertEqual([s["path"] for s in result["skipped"]], ["a.py", "b.js"])
        self.assertIn("10 more OC-AP-PY-005", result["skipped"][0]["reason"])
        with mock.patch("openaunt.scanners.sast.MAX_FINDINGS", 70):
            result = scan_antipatterns(temp_repo(self, files))
        self.assertEqual(len(result["findings"]), 70)
        self.assertIn("for the repository", result["skipped"][-1]["reason"])

    def test_the_limit_on_steps_and_memory(self):
        with mock.patch.object(docstrings, "MAX_STEPS", 500):
            result = scan_antipatterns(temp_repo(self, {"a.js": "a;" * 1000, "b.js": "var a"}))
            self.assertEqual(python_antipatterns("a = 1\n" * 1000), ("too much work to scan", None))
        self.assertEqual(([f["file"] for f in result["findings"]], result["skipped"]), (["b.js"], [{"path": "a.js", "reason": "too much work to scan"}]))
        with mock.patch.object(antipatterns, "js_antipatterns", side_effect=MemoryError):
            result = scan_antipatterns(temp_repo(self, {"a.js": "a"}))
        self.assertEqual(result["skipped"], [{"path": "a.js", "reason": "needs too much memory to scan"}])

    def test_the_limit_on_size(self):
        result = scan_antipatterns(temp_repo(self, {"a.py": "a == None\n" * 120_000}))
        self.assertEqual(result, {"findings": [], "skipped": [{"path": "a.py", "reason": "over 1 MB"}], "errors": []})

    def test_the_limit_on_time(self):
        late = ("not parsed within 10 seconds", None)
        with mock.patch.object(antipatterns, "in_parser", return_value=late) as parse, mock.patch.object(antipatterns, "MAX_TIMEOUTS", 2):
            result = scan_antipatterns(temp_repo(self, {f"{i}.py": "a" for i in range(4)}))
        self.assertEqual(parse.call_count, 2)
        self.assertEqual([s["reason"][:10] for s in result["skipped"]], ["not parsed", "not parsed", "not scanne", "not scanne"])

    def test_other_encodings(self):
        result = scan_antipatterns(temp_repo(self, {"a.py": b"\xef\xbb\xbfa == None", "b.py": "# \xe9\na == None".encode("latin-1"), "c.js": "var \xe9".encode("utf-16"), "d.js": b"var a // \xff\xfe", "e.py": b"a == None\rb == None"}))
        self.assertEqual([(f["file"], f["line"]) for f in result["findings"]], [("a.py", 1), ("b.py", 2), ("d.js", 1), ("e.py", 1), ("e.py", 2)])

    def test_large_python_files_take_linear_time(self):
        deep = "".join("    " * i + f"def f{i}():\n" for i in range(95))
        sources = [
            "a==None\n" * 120_000,
            "a==None;" * 120_000,
            "def f():\n" + "".join(f" a{i}=1\n" for i in range(80_000)),
            deep + "".join("    " * 95 + f"a{i} = 1\n" for i in range(2400)),
            "def f():\n global a\n" + " a=open(b)\n" * 80_000,
            "try: a\nexcept: b\n" * 50_000,
            "# openaunt: ignore\n" * 50_000,
            "x = '" + "a" * 1_000_000 + "'",
            "x = " + "a+" * 900 + "a",
            "f(" * 90 + "a==None" + ")" * 90,
            "def f(p):\n" + "".join(f" a{i} = open(p)\n def g{i}(): b{i}\n" for i in range(20_000)),
            "try: a\nexcept Exception: pass # noqa\n" * 25_000,
            "if a:pass\n" * 90_000,
            "a if b else " * 300 + "c",
            "a('b c d')\n" * 90_000,
            *(f"re.compile(r'''{unit * (900_000 // len(unit))}''')" for unit in ("[", "(?:", "(?#", "a|", "(a+)", "{1,", "\\\\p{", "(?P<a", "[a", "(?P=")),
        ]
        for source in sources:
            start = time.process_time()
            python_antipatterns(source)
            self.assertLess(time.process_time() - start, 10, source[:40])

    def test_a_long_line_of_javascript_takes_linear_time(self):
        for unit in ["var a;", "a==b;", "a==", "typeof a.", "delete a[", "delete a.b", "delete a[0]", "if(a=", "parseInt(", "new Promise(async(", "for(a in[", "function f(a,", "declare global ", "try{}catch{}", "// openaunt: ignore ", "/*openaunt: ignore*/", "/*openaunt: ignore OC-A*/", "// openaunt: ignore a-1,", "try{}catch{/*openaunt: ignore OC-A*/}", "listen(", "if(debug,", "log=(a)=>{", "log=a=>", "/* eslint-disable no-console */console.log(a);", "/* @ts-ignore", "[a]==", "a<b,", "=", "!", "for(;;)", "for(let i=0;;)i=>", "while(await a)", "do{await a}while(b);", "a=>", "a=>{", "a?b:", "a?(", "`${", "(a,", "(a=", "a++.b", "a.b[c++", "return void a;", "alert(a);", "b=a.sort();", "b=a.b.c.sort(", "/[/;", "/(?:/;", "/\\p{/;", "new Promise(a=>"]:
            count = 1024 * 1024 // len(unit) // 2
            closing = "".join({"(": ")", "[": "]", "{": "}", "`": "`"}.get(c, "") for c in reversed(unit)) if "/" not in unit and sum(map(unit.count, "([{")) > sum(map(unit.count, ")]}")) else ""
            code = JsCode("a.jsx", unit * count + closing * count)
            start = time.process_time()
            with contextlib.suppress(docstrings.TooManySteps):
                if code.run() is None:
                    js_antipatterns(code)
                    antipatterns._js_comments(code)
            self.assertLess(time.process_time() - start, 30, unit)

    def test_random_input_never_raises(self):
        tokens = """( ) [ ] { } < > => = == != === ! : ; , . ?. ? // /** */ ' " ` ${ * + - function async class export default const var for if in of new
            delete try catch debugger console log parseInt Promise Array NaN Number null typeof declare global a b 0 length <a> </a> 'x'
            openaunt:ignore @ts-ignore eslint-disable while do await return void ++ -- | alert confirm sort reverse i ' += /(?:a|b)+/ /[/ extends""".split() + ["\n", " ", "é", "\r"]
        with open(__file__, encoding="utf-8") as f:
            whole = f.read()
        chance = random.Random(1)
        for i in range(6000):
            file, source = chance.choice(["a.ts", "a.tsx"]), " ".join(chance.choices(tokens, k=chance.randrange(40)))
            reason, result = antipatterns._js_result(file, source)
            if not reason:
                antipatterns._findings(file, source, result, [])
            if i % 10 == 0:
                at = chance.randrange(len(whole))
                source = whole[at : at + chance.randrange(3000)]
                reason, result = python_antipatterns(source)
                if not reason:
                    antipatterns._findings("a.py", source, result, [])


class SourceTest(unittest.TestCase):
    def test_the_scanner_compiles_on_python_3_11(self):
        with open(antipatterns.__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read(), feature_version=(3, 11))
        # Python 3.12 and later accept these in an f-string whatever feature_version says.
        for node in ast.walk(tree):
            for part in node.values if isinstance(node, ast.JoinedStr) else []:
                if isinstance(part, ast.FormattedValue):
                    self.assertNotIn("\\", ast.unparse(part.value))


if __name__ == "__main__":
    unittest.main()
