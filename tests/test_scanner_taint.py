import random
import time
import unittest
import unittest.mock

from test_gitdiff import temp_repo
from test_scanner_sast import run_limited, time_limit, worst_cases

from openaunt.scanners import sast, taint
from openaunt.scanners.run import identified
from openaunt.scanners.sast import scan_sast

WEB = "import os\nfrom flask import request\n"


def read(files):
    flows = {}
    for name, text in files.items():
        reason, _, flows[name] = sast.check_python(text)
        assert reason is None, (name, reason)
    return flows


def solve(files):
    """What is known about each dangerous line: its confidence, by file and line."""
    verdicts, skipped = taint.solve(read(files))
    assert not skipped, skipped
    return {(file, line): verdict["confidence"] for file, found in verdicts.items() for (line, _), verdict in found.items()}


def last(source):
    """The confidence for the last line of a file, None when nothing is known."""
    return solve({"a.py": source}).get(("a.py", source.count("\n") + 1))


class FlowTest(unittest.TestCase):
    def check(self, expected, *bodies, before=WEB):
        for body in bodies:
            with self.subTest(body):
                self.assertEqual(last(f"{before}def f(p):\n  x = request.args['x']\n  {body}"), expected)

    def test_what_passes_data_on(self):
        self.check(
            "high",
            "os.system(x)", "os.system(f'ls {x!r:>{9}}')", "os.system('ls %s' % x)", "os.system('ls {}'.format(x))", "os.system(' '.join(['ls', x]))", "os.system(x.strip()[1:])", "y = z = x\n  os.system(z)",
            "y, z = 1, x\n  os.system(z)", "(y, *z) = x\n  os.system(z)", "y = 'ls '\n  y += x\n  os.system(y)", "os.system(x if p else 'a')", "os.system(p and x)", "os.system((y := x) and y)",
            "if y := x:\n    pass\n  os.system(y)", "y = {}\n  y['a'] = x\n  os.system(y['b'])", "y = []\n  y.append(x)\n  os.system(y[0])", "for y in x:\n    pass\n  os.system(y)",
            "y = z = ''\n  for _ in p:\n    z = y\n    y = x\n  os.system(z)", "y = ''\n  while p:\n    if p():\n      y = x\n      break\n  os.system(y)", "try:\n    y = x\n  except E:\n    y = ''\n  os.system(y)",
            "with open(x) as y, x as z:\n    pass\n  os.system(z)", "y = lambda: x\n  os.system(y)", "os.system([a for a in x if a][0])", "match x:\n    case [y]:\n      pass\n  os.system(y)",
        )  # fmt: skip

    def test_what_makes_it_less_certain(self):
        self.check(
            "medium",
            # What an unknown function gives may have little to do with what it gets.
            "os.system(unheard_of(x))", "y = p.find(id=x)\n  os.system(y.name)", "os.system(p.a(x).strip())",
            # What others made can have more in it than what is put into it here.
            "p.a = x\n  os.system(p.b)", "p['a'].append(x)\n  os.system(p['b'])",
            "y = p.find(x)\n  if not y:\n    return\n  os.system(x)", "y = await p(x)\n  if y.a:\n    pass\n  else:\n    raise E\n  os.system(x)",
            # A check that is not known.
            "if x in p:\n    os.system(x)", "if x in ('a', p):\n    os.system(x)", "if not p.is_allowed(x):\n    return\n  os.system(x)", "if is_unsafe_name(x):\n    return\n  os.system(x)", "validateName(x)\n  os.system(x)", "if x == p.a:\n    os.system(x)",
        )  # fmt: skip
        self.check("high", "os.system(x.name(p))", "import base64\n  os.system(base64.b64decode(x))", "if p.is_allowed(p):\n    os.system(x)", "if check_login(x):\n    os.system(x)", "if x in request.args['y']:\n    os.system(x)", "y = p.find(x)\n  if not y:\n    pass\n  os.system(x)", "y = x.strip()\n  if not y:\n    return\n  os.system(x)", "y = login(x)\n  if not y:\n    return\n  os.system(x)")

    def test_one_of_several_values_of_a_call(self):
        for target, sink, expected in (("y, z", "z", "medium"), ("y", "y", "high")):
            self.assertEqual(last(f"{WEB}def g(a):\n  return 'a', a\ndef f():\n  {target} = g(request.args['x'])\n  os.system({sink})"), expected)

    def test_a_session_is_not_data(self):
        alias = "from fastapi import APIRouter, Depends\nDb = Annotated[Session, Depends(get)]\nName = Annotated[str, Query()]\n"
        source = "import os\nfrom fastapi import APIRouter\nfrom b import Db, Name\n@app.get('/')\ndef f(a: {}):\n  os.system(a)"
        self.assertEqual([solve({"a.py": source.format(name), "b.py": alias}) for name in ("Db", "Name")], [{}, {("a.py", 6): "high"}])

    def test_an_address_with_a_start(self):
        for address, expected in {
            "settings.BASE + x": "medium", "f'{settings.BASE}/{x}'": "none", "f'{settings.SCHEME}://{p}/{x}'": "none", "f'{settings.SCHEME}://{x}'": "high", "x + settings.END": "high", "f'http://{x}/a'": "high",
            "'?'.join([p, request.args.urlencode()])": "none", "p + '?' + urlencode({'a': x})": "none",
        }.items():  # fmt: skip
            with self.subTest(address):
                self.assertEqual(last(f"import requests\nfrom urllib.parse import urlencode\nfrom flask import request\ndef f(p):\n  x = request.args['x']\n  requests.get({address})") or "none", expected)

    def test_a_check_of_an_attribute(self):
        before = "import os\nfrom fastapi import FastAPI\n@app.post('/')\ndef f(a: A, p):\n  "
        for body, expected in {
            "if not a.b.isidentifier():\n    raise E\n  os.system(a.b)": "low", "if not a.b.isidentifier():\n    raise E\n  a.b = a.b.lower()\n  os.system(a.b)": "low",
            "if not a.c.isidentifier():\n    raise E\n  os.system(a.b)": "high", "if not a.b.isidentifier():\n    raise E\n  a = p\n  os.system(a.b)": "high", "if not a.b.isidentifier():\n    pass\n  os.system(a.b)": "high",
            "if not a.b.isidentifier():\n    raise E\n  g(a)\n  os.system(a.b)": "medium", "if not a.b.isidentifier():\n    raise E\n  for c in p:\n    os.system(a.b)": "high",
            # The attribute is forgotten between the two sides of one test.
            "os.system(a.b if a.b in ('x',) and g(a := p) else a.b)": "high",
        }.items():
            with self.subTest(body):
                self.assertEqual(last(before + body), expected)

    def test_what_is_empty(self):
        self.check("low", "if x:\n    x = 'a'\n  os.system(x)", "if not x:\n    os.system(x)", "if x is None:\n    os.system(x)")
        self.check("high", "if x:\n    os.system(x)", "if x is not None:\n    os.system(x)", "if x or p:\n    os.system(x)")

    def test_paths_and_addresses_from_another_function(self):
        source = "import os, requests\nfrom flask import request\ndef g(a):\n  {}(a)\ndef f():\n  g(request.args['x'])"
        for call, expected in {"os.system": "high", "requests.get": "medium", "open": "medium"}.items():
            with self.subTest(call):
                self.assertEqual(solve({"a.py": source.format(call)}), {("a.py", 4): expected})

    def test_statements_of_sqlalchemy(self):
        before = "import sqlalchemy as sa\nfrom fastapi import FastAPI\n@app.post('/')\ndef f(a: A):\n  "
        for statement, expected in {"sa.update(T).values(**a.dump())": ("none", "low"), "db.insert(T).values(b=a.b).returning(T)": ("none", "low"), "sa.text(a.b)": ("high",), "'SELECT ' + a.b": ("high",)}.items():
            with self.subTest(statement):
                self.assertIn(last(f"{before}session.execute({statement})") or "none", expected)

    def test_parameters_that_a_decorator_replaces(self):
        for decorator, address, expected in (("@dev_required\n", "/<a>", "medium"), ("", "/<a>", "high"), ("@dev_required\n", "/<b>", "high")):
            with self.subTest(decorator, address=address):
                self.assertEqual(last(f"import os\nfrom flask import Flask\n@app.route('{address}')\n{decorator}def f(b):\n  os.system(b)"), expected)

    def test_a_model_that_checks_itself(self):
        for check, expected in {"": "high", "  @field_validator('b')\n  def c(cls, v): ...\n": "medium"}.items():
            with self.subTest(check):
                self.assertEqual(last(f"import os\nfrom fastapi import FastAPI\nfrom pydantic import BaseModel, field_validator\nclass Base(BaseModel):\n  b: str\n{check}class A(Base):\n  a: str\n@app.post('/')\ndef f(a: A):\n  os.system(a.b)"), expected)

    def test_a_check_of_data_that_is_read_in_place(self):
        sink = "os.system(request.args.get('a'))"
        self.check("low", f"if request.args.get('a') in ('b', 'c'):\n    {sink}", f"if request.args.get('a') not in ('b', 'c'):\n    return\n  {sink}")
        self.check("high", f"if request.args.get('b') in ('b', 'c'):\n    {sink}", f"if p:\n    if request.args.get('a') not in ('b', 'c'):\n      return\n  {sink}", f"if p and request.args.get('a') in ('b', 'c'):\n    pass\n  {sink}")

    def test_what_does_not(self):
        self.check("low", "x = 'a'\n  os.system(x)", "os.system(str(int(x)))", "os.system(str(x == 'a'))", "os.system(str(len(x)))", "os.system({'a': 'b'}[x])", "y = {'a': 'b'}\n  os.system(y.get(x, 'c'))", "os.system(str(x.isdigit()))", "os.system('%d' % x)")
        # The origin is unknown.
        self.check(None, "os.system(p)", "os.system(open(input()).read())", "y = []\n  p(y)\n  os.system(y[0])", "y = []\n  z = y\n  z.append(p)\n  os.system(y[0])", "y = 'a'\n  y = y.replace('a', p)\n  os.system(y)", "with p as y:\n    os.system(y)", "os.system(self.x)", "os.system(undefined)")

    def test_a_check_against_a_fixed_list(self):
        self.check(
            "low",
            "if x in ('a', 'b'):\n    os.system(x)", "if x not in ALLOWED:\n    return\n  os.system(x)", "if x not in {'a': 1}.keys():\n    raise E\n  os.system(x)", "if x == 'a' or x == 'b':\n    os.system(x)",
            "if not (x == 'a' and p):\n    return\n  os.system(x)", "os.system(x if x in ['a'] else 'b')", "x in ('a',) and os.system(x)", "while x not in ('a', 'b'):\n    x = input()\n  os.system(x)", "ok = ('a', 'b')\n  if x in ok:\n    os.system(x)",
            "os.system([y for y in x if y in ('a', 'b')][0])", "match x:\n    case 'a' | 'b':\n      os.system(x)",
        )  # fmt: skip
        self.check(
            "high",
            "if x not in ('a',):\n    os.system(x)", "if x in ('a',) or p:\n    os.system(x)", "if x not in ('a',):\n    print(x)\n  os.system(x)", "assert x in ('a',)\n  os.system(x)",
            "if x in ('a',):\n    pass\n  os.system(x)", "if x in ('a',):\n    x = request.args['y']\n    os.system(x)", "while x not in ('a',):\n    if p:\n      break\n  os.system(x)", "match x:\n    case 'a' | y:\n      os.system(x)",
        )  # fmt: skip

    def test_a_sanitiser_counts_for_its_own_kind(self):
        before = WEB + "import shlex, html, sqlite3, requests\nfrom os.path import basename\nfrom markupsafe import Markup\n"
        self.check("low", "os.system(shlex.quote(x))", before=before)
        self.check("high", "os.system(html.escape(x))", "os.system(basename(x))", "Markup(shlex.quote(x))", "open(shlex.quote(x))", "cursor.execute(shlex.quote(x))", "requests.get(basename(x))", before=before)
        for body in ("Markup(html.escape(x))", "open(basename(x))", "cursor.execute('select ?', (x,))", "requests.get('https://a.b/' + x)", "open(int(x))"):
            self.check("low", body, before=before)
        # Safe for two uses on two ways is safe for neither.
        self.check("high", "y = shlex.quote(x) if p else basename(x)\n  os.system(y)", before=before)

    def test_checks_that_guard_a_value(self):
        """Each check with ways to use it that work, and with the same check used so that it does not help."""
        before = WEB + "import re, uuid, requests\nfrom pathlib import Path\nfrom os.path import realpath, commonpath, join\nfrom django.shortcuts import redirect\nfrom django.utils.http import url_has_allowed_host_and_scheme as fine, is_safe_url\nWORD = re.compile('[a-z]+')\nBASE = '/srv/'\n"
        for name, sink, good, broken in [
            ("fullmatch", "db.execute('select ' + x)",
             ["if not re.fullmatch('[a-z_]+', x):\n    abort(4)\n  SINK", "if re.fullmatch(r'\\w{1,9}(?:\\.\\w+)?', x) is None:\n    return\n  SINK", "if WORD.fullmatch(x):\n    SINK", "if re.match(r'^[A-Z\\d]+$', x):\n    SINK", "ok = re.fullmatch('a|b[^\\\\W_]', x)\n  if not ok:\n    raise E\n  SINK", "if m := re.fullmatch('[a-z]+', x, re.I):\n    SINK"],
             ["re.fullmatch('[a-z]+', x)\n  SINK", "if not re.fullmatch('[a-z]+', y):\n    abort(4)\n  SINK", "SINK\n  if not re.fullmatch('[a-z]+', x):\n    abort(4)", "if not re.fullmatch('[a-z]+', x):\n    SINK", "if not re.fullmatch('[a-z]+', x):\n    log(x)\n  SINK", "if not re.fullmatch('[a-z]+', x):\n    return\n  x = request.args['z']\n  SINK",
              "if re.match('[a-z]+', x):\n    SINK", "if re.search('^[a-z]+$', x):\n    SINK", "ok = True\n  if y:\n    ok = re.fullmatch('[a-z]+', x)\n  if ok:\n    SINK", "ok = re.fullmatch('[a-z]+', x)\n  x = request.args['z']\n  if ok:\n    SINK", "if re.fullmatch('[a-z]+', x) or y:\n    SINK"]),
            ("conversion", "db.execute('select ' + x)",
             ["try:\n    int(x)\n  except ValueError:\n    abort(4)\n  SINK", "try:\n    n = uuid.UUID(x)\n  except ValueError:\n    return\n  SINK", "float(x)\n  SINK"],
             ["try:\n    int(x)\n  except ValueError:\n    pass\n  SINK", "try:\n    int(y)\n  except ValueError:\n    abort(4)\n  SINK", "SINK\n  int(x)", "if y:\n    int(x)\n  SINK", "try:\n    int(x)\n  except ValueError:\n    SINK", "y and int(x)\n  SINK"]),
            ("path", "open(p)",
             ["p = (Path(BASE) / x).resolve()\n  if not p.is_relative_to(BASE):\n    abort(4)\n  SINK", "p = realpath(join(BASE, x))\n  if not p.startswith(BASE):\n    return\n  SINK", "p = realpath(join(BASE, x))\n  if commonpath([BASE, p]) != BASE:\n    raise E\n  SINK", "p = join(BASE, x)\n  if realpath(p).startswith(BASE):\n    SINK", "p = Path(x).resolve()\n  if str(p).startswith('/srv/'):\n    SINK", "p = realpath(x)\n  if p.startswith(base + os.sep):\n    SINK"],
             ["p = Path(BASE) / x\n  if not p.is_relative_to(BASE):\n    abort(4)\n  SINK", "p = join(BASE, x)\n  if not p.startswith(BASE):\n    return\n  SINK", "p = join(BASE, x)\n  if commonpath([BASE, p]) != BASE:\n    raise E\n  SINK", "p = realpath(x)\n  if not p.startswith(y):\n    return\n  SINK", "p = realpath(x)\n  if p.startswith(BASE):\n    return\n  SINK", "p = realpath(x)\n  p.startswith(BASE)\n  SINK", "p = realpath(x)\n  if p.startswith(BASE):\n    p = p + x\n    SINK",
              "p = realpath(x)\n  if commonpath([BASE, BASE]) == BASE:\n    SINK", "p = realpath(x)\n  if commonpath([p, p]) == p:\n    SINK", "p, q = x, realpath(BASE)\n  if q.startswith(BASE):\n    SINK"]),
            ("redirect", "redirect(x)",
             ["if not fine(x, allowed_hosts={'a.b'}):\n    x = '/'\n  SINK", "if x and is_safe_url(url=x, allowed_hosts=None):\n    SINK", "ok = fine(url=x, allowed_hosts={request.get_host()})\n  if ok:\n    SINK"],
             ["fine(x, {'a.b'})\n  SINK", "if not fine(y, {'a.b'}):\n    x = '/'\n  SINK", "if fine(x, {'a.b'}):\n    x = '/'\n  SINK", "if x or fine(x, {'a.b'}):\n    SINK", "if not fine(x, {'a.b'}):\n    log(x)\n  SINK"]),
        ]:  # fmt: skip
            for bodies, expected in ((good, {"low"}), (broken, {"high"})):
                for body in bodies:
                    with self.subTest(name, body=body):
                        source = f"{before}def f(base):\n  x, y = request.args['x'], request.args['y']\n  {body.replace('SINK', sink)}\n"
                        line = source[: source.index(sink)].count("\n") + 1
                        self.assertEqual({solve({"a.py": source}).get(("a.py", line))}, expected)

    def test_a_check_counts_for_its_own_kind(self):
        before = WEB + "import re, requests\nfrom flask import redirect, Markup, render_template_string\nfrom django.utils.http import is_safe_url\nfrom os.path import realpath\n"
        for check, safe, unsure in [
            ("re.fullmatch(r'[\\w.-]+', x)", {"os", "markup", "template"}, {"db", "open", "requests", "redirect"}), ("re.fullmatch(r'\\w+', x)", {"os", "db", "open", "requests", "redirect", "markup", "template"}, set()),
            ("re.fullmatch(r'[^<>&\"`]+[^\\']', x)", set(), {"os", "db", "open", "requests", "redirect", "markup", "template"}), ("re.fullmatch(r'https://a\\.b/.*', x)", {"requests", "redirect"}, {"os", "db", "open", "markup", "template"}),
            ("re.fullmatch(r'\\w+[.]\\w+', x)", {"os", "db", "open", "markup", "template"}, {"requests", "redirect"}), ("re.fullmatch(p, x)", set(), {"os", "db", "open", "requests", "redirect", "markup", "template"}), ("re.fullmatch('[a-z]+', x, re.M)", set(), {"os", "db", "open", "requests", "redirect", "markup", "template"}), ("re.fullmatch('(', x)", set(), {"os"}),
            ("is_safe_url(x)", {"redirect"}, set()), ("realpath(x).startswith('/srv')", set(), {"open"}), ("realpath(x).startswith('/srv/')", {"open"}, set()),
        ]:  # fmt: skip
            for sink, call in {"os": "os.system(x)", "db": "db.execute(x)", "open": "open(x)", "requests": "requests.get(x)", "redirect": "redirect(x)", "markup": "Markup(x)", "template": "render_template_string(x)"}.items():
                with self.subTest(check, sink=sink):
                    expected = "low" if sink in safe else "medium" if sink in unsure else None if check.endswith("'(', x)") else "high"
                    found = last(f"{before}def f(p):\n  x = request.args['x']\n  if {check}:\n    {call}")
                    if expected:
                        self.assertEqual(found, expected)

    def test_a_doubt_goes_with_the_value_into_a_function(self):
        source = WEB + "import re\ndef run(a):\n  os.system(a)\ndef f(p):\n  x = request.args['x']\n  if re.fullmatch(p, x):\n    run(x)\n"
        self.assertEqual(solve({"a.py": source}), {("a.py", 5): "medium"})
        self.assertEqual(solve({"a.py": source + "  run(x)\n"}), {("a.py", 5): "high"})

    def test_the_host_of_an_address(self):
        before = WEB + "import requests\nBASE = 'https://a.b/c'\n"
        self.check("low", "requests.get(BASE + x)", "requests.get(f'http://a.b:80/{x}/d')", "requests.get('https://a.b/%s' % x)", "requests.get('https://a.b?{}'.format(x))", before=before)
        self.check("high", "requests.get('https://' + x + '/a')", "requests.get(f'https://a.b{x}')", "requests.get('/' + x)", "requests.get('%s/a' % x)", "requests.request('GET', x)", "requests.post(url=x)", before=before)

    def test_sources(self):
        for source, expected in {
            "import os, sys\nos.system(sys.argv[1])": "medium", "import os\nos.system(input('a'))": "medium", "import os\nos.system(os.environ['A'])": "medium", "from os import getenv, system\nsystem(getenv('A'))": "medium",
            "import os\ndef f(request):\n  os.system(request.GET['a'])": "high", "import os\ndef f(request):\n  os.system(request.args['a'])": None, "import os, aiohttp\ndef f(request):\n  os.system(request.query['a'])": "high",
            "import os, django\ndef f(r: HttpRequest):\n  os.system(r.body)": "high", "import os\nclass A:\n  def f(self):\n    os.system(self.request.POST['a'])": "high", "import os\ndef handler(event, context):\n  os.system(event)": "high",
            "import os\n@app.get('/a')\nasync def f(a, b=1):\n  os.system(b)": "high", "import os\n@mock.patch('a')\ndef f(a):\n  os.system(a)": None, "import os, fastapi\n@app.get('/')\ndef f(a: int | None):\n  os.system(a)": "low",
            "import os\n@app.route('/<int:a>/<b>')\ndef f(a, b):\n  os.system(a)": "low", "import os\n@app.route('/<int:a>/<b>')\ndef f(a, b):\n  os.system(b)": "high", "import os\ndef f(a):\n  os.system(a)\napp.add_url_rule('/a', view_func=f)": None,
            "import sys\nopen(sys.argv[1])": None, "import os, socket\nos.system(s.recv(1))": "high",
        }.items():  # fmt: skip
            with self.subTest(source):
                self.assertEqual(last(source), expected)

    def test_parameters_of_an_address(self):
        for address, call, expected in {
            ("/<a>", "open(a)", "medium"), ("/<a>", "os.system(a)", "high"), ("/<path:a>", "open(a)", "high"), ("/<slug:a>", "open(a)", None), ("/<slug:a>", "import requests; requests.get(a)", None), ("/<string(length=2):a>", "open(a)", "medium"), ("/{a:path}", "open(a)", "high"), ("/{a}", "open(a)", "medium"), ("/", "open(a)", "high"),
        }:  # fmt: skip
            with self.subTest(address, call=call):
                self.assertEqual(last(f"import os\n@app.get('{address}')\ndef f(a):\n  {call}"), expected)

    def test_the_best_known_origin_counts(self):
        self.assertEqual(last("import os, bottle\nos.system(os.environ['A'] + bottle.request.query[1])"), "high")
        # One value of unknown origin is enough for doubt, and none is needed for a flow.
        self.assertEqual(last("import os, bottle\ndef f(a):\n  os.system(a + bottle.request.query[1])"), "high")


class CallTest(unittest.TestCase):
    def test_imports(self):
        sink = "import os\ndef run(a):\n  os.system(a)\n"
        for name, statement, call in [
            ("b.py", "import b", "b.run"), ("b.py", "import b as c", "c.run"), ("b.py", "from b import run as go", "go"), ("p/b.py", "import p.b", "p.b.run"), ("p/b.py", "from p import b", "b.run"), ("src/p/b.py", "from p.b import run", "run"),
        ]:  # fmt: skip
            with self.subTest(statement, name=name):
                self.assertEqual(solve({"a.py": f"{statement}\nimport bottle\n{call}(bottle.request.query[1])", name: sink}), {(name, 3): "high"})
        for name, statement, call in [
            ("p/q/b.py", "from .b import run", "run"), ("p/q/b.py", "from . import b", "b.run"), ("p/b.py", "from ..b import run", "run"), ("p/b.py", "from .. import b", "b.run"), ("p/q/__init__.py", "from . import run", "run"), ("p/q/b.py", "import b", "b.run"),
        ]:  # fmt: skip
            with self.subTest(statement, name=name):
                self.assertEqual(solve({"p/q/a.py": f"{statement}\nimport bottle\n{call}(bottle.request.query[1])", name: sink}), {(name, 3): "high"})
        # Through the names of a package, and never through one that cannot be imported from there.
        self.assertEqual(solve({"a.py": "import bottle\nfrom p import go\ngo(bottle.request.query[1])", "p/__init__.py": "from .b import run as go", "p/b.py": sink}), {("p/b.py", 3): "high"})
        self.assertEqual(solve({"x/a.py": "import bottle\nfrom b import run\nrun(bottle.request.query[1])", "y/b.py": sink}), {})
        self.assertEqual(solve({"a.py": "from .....b import c\nfrom a import d\nfrom . import a\nc(d(a))"}), {})

    def test_arguments(self):
        for parameters, arguments, expected in [
            ("a, b", "'x', T", "high"), ("a, b", "T, 'x'", "low"), ("a, b", "b=T, a='x'", "high"), ("a, *b", "'x', 'y', T", "high"), ("a, *b", "T, 'x'", "low"), ("a, **b", "a='x', c=T", "medium"), ("a, **b", "a=T, c='x'", "low"),
            ("a, b", "*T", "high"), ("a, b", "**T", "high"), ("a, b='x'", "T", "low"), ("a, b=T", "'x'", None), ("a, /, *, b", "'x', b=T", "high"),
        ]:  # fmt: skip
            with self.subTest(parameters, arguments=arguments):
                source = f"import os, bottle\nT = bottle.request.query\ndef _f({parameters}):\n  os.system(b)\n_f({arguments})"
                self.assertEqual(solve({"a.py": source}).get(("a.py", 4)), expected)

    def test_results(self):
        before = "import os, bottle\ndef same(a, b=''):\n  return a\ndef fixed(a):\n  return 'x'\ndef own():\n  return bottle.request.query\ndef number(a):\n  return int(a)\ndef each(a):\n  yield from a\n"
        for call, expected in {"same(own())": "high", "same('x', own())": "low", "fixed(own())": "low", "number(own())": "low", "each(own())": "high", "same(same(b=1, a=own()))": "high"}.items():
            with self.subTest(call):
                self.assertEqual(last(f"{before}os.system({call})"), expected)

    def test_classes(self):
        source = "import os, bottle\nclass A:\n  def go(self):\n    os.system(self.z)\nclass B(A):\n  def __init__(self, a, b):\n    self.a, self.b = a, b\n  @property\n  def c(self):\n    return self.b\n  @staticmethod\n  def d(a):\n    os.system(a)\n  @classmethod\n  def e(cls, a):\n    cls.d(a)\n  def f(self):\n    os.system(self.c)\n  def h(self):\n    os.system(self.a)\n"
        self.assertEqual(solve({"a.py": source + "B(bottle.request.query, '')"}), {("a.py", 20): "high"})
        self.assertEqual(solve({"a.py": source + "A.z = bottle.request.query"}), {("a.py", 4): "high"})
        self.assertEqual(solve({"a.py": source + "B('', bottle.request.query)"}), {("a.py", 18): "high"})
        self.assertEqual(solve({"a.py": source + "B.e(bottle.request.query)"}), {("a.py", 13): "high"})
        self.assertEqual(solve({"a.py": source + "b = B('', '')\ndef g():\n  b.d(bottle.request.query)"}), {("a.py", 13): "high"})

    def test_variables_of_modules_and_functions_around(self):
        self.assertEqual(solve({"a.py": "import bottle\nline = bottle.request.query[1]", "b.py": "import os\nfrom a import line\ndef f():\n  os.system(line)"}), {("b.py", 4): "high"})
        self.assertEqual(solve({"a.py": "import bottle, b\nb.line = bottle.request.query[1]", "b.py": "import os\nline = ''\ndef f():\n  os.system(line)"}), {("b.py", 4): "high"})
        self.assertEqual(last("import os, bottle\nline = ''\ndef f():\n  global line\n  line = bottle.request.query\ndef g():\n  os.system(line)"), "high")
        self.assertEqual(last("import os, bottle\ndef f():\n  a = ''\n  def g():\n    nonlocal a\n    a = bottle.request.query\n  g()\n  os.system(a)"), "high")
        self.assertEqual(last("import os\nline = 'ls'\ndef f():\n  os.system(line)"), "low")
        self.assertEqual(last("import os\nlines = []\ndef g(a):\n  lines.append(a)\ndef f():\n  os.system(lines[0])"), None)

    def test_a_private_function_with_fixed_arguments(self):
        source = "import os\ndef _f(a):\n  os.system(a)\ndef _g(a):\n  _f(a)\n_g('ls')\n"
        self.assertEqual(solve({"a.py": source}), {("a.py", 3): "low"})
        # Others can call it, or give it something else.
        for more in ("x(_f)", "_f(x)", "_g(x)", "x._f(1)", "getattr(x, '_f')", "def h(a): _g(a)", "class A:\n  def _f(self): pass"):
            with self.subTest(more):
                self.assertEqual(solve({"a.py": source + more}), {})
        self.assertEqual(solve({"a.py": source.replace("_f", "f")}), {})
        self.assertEqual(solve({"a.py": source, "b.py": "from a import _f\n_f(x)"}), {})

    def test_a_method_that_a_subclass_replaces(self):
        source = "import os\nclass A:\n  def line(self):\n    raise NotImplementedError\n  def f(self):\n    os.system(self.line())\n"
        self.assertEqual(solve({"a.py": source, "b.py": "from a import A\nclass B(A):\n  def line(self):\n    return self.x"}), {})

    def test_recursion_ends(self):
        self.assertEqual(last("import os, bottle\ndef f(a, b):\n  return f(b, a + g(b)) if b else a\ndef g(a):\n  return f(a, a)\nos.system(g(bottle.request.query))"), "high")
        self.assertEqual(solve({"a.py": "from b import x\nclass A(A, x.B): pass\nA().y(x)", "b.py": "from a import x\nclass B(x.B): pass"}), {})


class FindingTest(unittest.TestCase):
    def test_a_flow_through_two_files(self):
        root = temp_repo(self, {"web/a.py": WEB + "from .b import run\ndef f():\n    x = request.args['x']\n    run(x)\n", "web/b.py": "import os\ndef run(line):\n    os.system('ls ' + line)\n\ndef fetch(name):\n    os.system(name)\n"})
        result = scan_sast(root)
        flow, other = result["findings"]
        rule = sast.PYTHON_RULES["OC-PY-005"]
        trace = [("web/a.py", 5, "request data from `request.args`"), ("web/a.py", 5, "assigned to `x`"), ("web/a.py", 6, "passed to `run()` as `line`"), ("web/b.py", 3, "reaches `os.system()`")]
        self.assertEqual(flow, {
            "file": "web/b.py", "line": 3, "severity": "critical", "category": "security", "title": rule.title, "body": rule.body, "rule": "OC-PY-005", "cwe": "CWE-78", "snippet": "os.system('ls ' + line)",
            "confidence": "high", "trace": [{"file": file, "line": line, "what": what} for file, line, what in trace],
        })  # fmt: skip
        self.assertEqual((other["line"], other["confidence"], "trace" in other, result["skipped"]), (6, "medium", False, []))
        self.assertEqual(scan_sast(root), result)
        # The state of a finding is kept by its key, which does not depend on what is known about the origin.
        self.assertEqual(identified([flow], "sast")[0]["key"], identified([{k: v for k, v in flow.items() if k not in ("confidence", "trace")}], "sast")[0]["key"])

    def test_rules_that_only_a_flow_breaks(self):
        bodies = {"022": ("open(x)", "major"), "023": ("requests.get(x)", "major"), "024": ("redirect(x)", "minor"), "025": ("Markup(x)", "major")}
        files = {f"a{rule}.py": f"import requests\nfrom flask import redirect, Markup, request\ndef f(y):\n  {body.replace('x', 'y')}\n  x = request.args['x']\n  {body}\n" for rule, (body, _) in bodies.items()}
        found = scan_sast(temp_repo(self, files))["findings"]
        self.assertEqual([(f["file"], f["line"], f["rule"], f["severity"]) for f in found], [(f"a{rule}.py", 6, f"OC-PY-{rule}", severity) for rule, (_, severity) in bodies.items()])

    def test_test_code_and_the_ignore_marker(self):
        found = scan_sast(temp_repo(self, {"tests/a.py": "import os\nos.system(input())\n", "b.py": "import os\nos.system(input())  # openaunt:ignore\n"}))
        self.assertEqual(found["skipped"], [{"path": "b.py", "reason": "1 finding(s) suppressed by an ignore comment"}])
        self.assertEqual([(f["file"], f["severity"], f["confidence"]) for f in found["findings"]], [("tests/a.py", "minor", "medium")])

    def test_long_patterns(self):
        for pattern in ("(" * 400, "(a" * 90 + ")" * 90, "a{9999999999999}", "[a" * 300, "(?m)^a$", "(a)(?(1)b|c)", "(" * 90 + ".*" + ")*" * 90 + "x", "a" * 5000):
            self.assertIn(taint._matched_kinds(pattern, True, True) & taint.EVERY, (0, taint._matched_kinds("a", True, True) & taint.EVERY), pattern[:20])

    def test_a_long_trace_keeps_its_ends(self):
        steps = "".join(f"  x{i + 1} = x{i}\n" for i in range(30))
        [trace] = [f["trace"] for f in scan_sast(temp_repo(self, {"a.py": f"import os\ndef f():\n  x0 = input()\n{steps}  os.system(x30)\n"}))["findings"]]
        self.assertEqual((len(trace), trace[0]["what"], trace[-1]["what"]), (taint.MAX_TRACE, "`input()`", "reaches `os.system()`"))

    def test_a_trace_quotes_no_values(self):
        source = "import os\ndef f(a='hunter2'):\n  password = 'hunter2' + input('hunter2')\n  os.system(password)\n"
        self.assertNotIn("hunter2", str(taint.solve(read({"a.py": source}))))


def scan_random_input():
    words = """( ) [ ] { } = : ; , . + % ' " ` f' f" def class return yield lambda if else elif for in not while break continue try except finally with as match case global nonlocal import from self
        a b c _a x os.system( eval( request .args input() bottle.request.query * ** @app.get('/a') async await and or == := del raise assert 1 None .append( .get(""".split() + ["\n", "\n ", "\n  ", " "]
    lines = ["def f(a, *b, c=1, **d):", "class A(B):", "if a in (1, 2):", "for a, b in c:", "while a:", "try:", "except E as a:", "finally:", "else:", "with a as b:", "a = b", "a.b = c", "self.a = a", "a[b] += c", "return a", "break", "continue",
             "f(a, *b, **c)", "global a", "nonlocal a", "import a.b", "from . import a", "from .a import b as c", "eval(a)", "a = [b for b in c if b in (1,)]", "match a:", "case [b, *c]:", "case {'a': b, **c}:", "a = lambda b: b(a)", "yield a", "f = f(f)", "@a.get('/<int:a>')", "del a", "raise a", "a = input()"]  # fmt: skip
    chance = random.Random(2)
    parsed = 0
    for i in range(20_000):
        if i % 4:
            depth, text = 0, []
            for _ in range(chance.randrange(1, 25)):
                line = chance.choice(lines)
                text.append("  " * depth + line)
                depth = depth + 1 if line.endswith(":") else max(0, depth - chance.randrange(3))
            source = "\n".join([*text, "  " * depth + "pass"])
        else:
            source = " ".join(chance.choices(words, k=chance.randrange(40)))
        reason, _, flow = sast.check_python(source)
        if not reason:
            parsed += 1
            taint.solve({"a.py": flow, "p/__init__.py": flow})
    assert parsed > 1000, parsed


def scan_large_input():
    count = 30_000
    sources = {
        "calls": "eval(a)\n" * count, "assignments": "".join(f"a{i} = a{i - 1}\n" for i in range(count)) + "eval(a1)", "functions": "".join(f"def f{i}(a):\n  return f{i + 1}(a)\n" for i in range(count // 3)) + "eval(f0(input()))",
        "backwards": "".join(f"def f{i}(a):\n  return f{i - 1}(a)\n" for i in range(count // 3)) + f"eval(f{count // 3 - 1}(input()))", "branches": "".join(f"if b:\n  a{i} = input()\n" for i in range(count // 3)), "loops": "a = b = c = input()\n" + "for a in b:\n  b = c\n  c = a\n" * (count // 3),
        "nested loops": "".join(" " * i + f"for a{i} in a{i - 1}:\n" for i in range(90)) + " " * 90 + "eval(a0)", "one name": "def f(a):\n  eval(a)\n" * (count // 3) + "f(input())", "sources": "a = [" + "input()," * count + "]\neval(a)",
        "everyone calls everyone": "".join(f"def f{i}(a):\n" + "".join(f"  a = f{j}(a)\n" for j in range(100)) + "  eval(a)\n  return a\n" for i in range(100)) + "f0(input())", "long sum": "eval(" + "a+" * 900 + "a)", "elif": "if a: pass\n" + "elif a: eval(a)\n" * 2000,
        "parameters": "def f(" + ",".join(f"a{i}" for i in range(3000)) + "):\n  eval(" + "+".join(f"a{i}" for i in range(900)) + ")\nf(*input())\n" * 3, "classes": "".join(f"class A{i}(A{i + 1}, A{i + 2}): pass\n" for i in range(3000)) + "A0().f(input())",
        "imports": "".join(f"from a{i} import b{i}\nb{i}(b{i - 1})\n" for i in range(count // 3)), "attributes": "a" + ".b" * 5000, "closures": "".join(" " * i + f"def f(a{i}):\n" for i in range(90)) + " " * 90 + "eval(a0)",
    }  # fmt: skip
    for name, source in sources.items():
        with time_limit(name):
            reason, _, flow = sast.check_python(source)
            if not reason:
                taint.solve({"a.py": flow})
    with time_limit("many files"):
        flow = sast.check_python("from .a import f\nfrom utils import g\ndef f(a):\n  eval(g(a))\nf(input())")[2]
        taint.solve({f"p{i}/{name}.py": flow for i in range(2000) for name in ("a", "utils")})


def match_long_text():
    worst_cases(taint)


class LimitTest(unittest.TestCase):
    source = "import os, bottle\ndef _f(a):\n  os.system(a)\n_f('ls')\ndef g():\n  os.system(bottle.request.query)\n"

    def test_random_input_never_raises(self):
        run_limited("test_scanner_taint", "scan_random_input")

    def test_large_input_takes_a_limited_time(self):
        run_limited("test_scanner_taint", "scan_large_input")

    def test_every_regular_expression_is_linear(self):
        run_limited("test_scanner_taint", "match_long_text")

    def test_a_file_with_too_many_values_keeps_its_findings(self):
        root = temp_repo(self, {"a.py": self.source, "b.py": "import os\na = 'ls'\nb = a\nos.system(b)\n"})
        run = sast.ParserProcess.run

        def partly(parser, function, text):
            reason, hits, flow = run(parser, function, text)
            return reason, hits, {"cut": ["x"]} if "query" in text else flow

        with unittest.mock.patch.object(sast.ParserProcess, "run", partly):
            result = scan_sast(root)
        self.assertEqual(result["skipped"], [{"path": "a.py", "reason": "x"}])
        # And nothing is called proven when a part is missing.
        self.assertEqual([(f["file"], f["line"], f["confidence"]) for f in result["findings"]], [("a.py", 3, "medium"), ("a.py", 6, "medium"), ("b.py", 4, "medium")])

    def test_a_repository_with_too_many_values_keeps_its_findings(self):
        root = temp_repo(self, {"a.py": self.source, "b.py": self.source})
        for module, limit, value in ((taint, "MAX_ALL_NODES", sast.check_python(self.source)[2]["count"]), (sast, "MAX_KEPT_BYTES", 5)):
            with self.subTest(limit), unittest.mock.patch.object(module, limit, value):
                result = scan_sast(root)
                self.assertEqual([(f["file"], f["line"], f["confidence"]) for f in result["findings"]], [("a.py", 3, "medium"), ("a.py", 6, "high"), ("b.py", 3, "medium"), ("b.py", 6, "medium")])
                self.assertEqual(result["skipped"], [{"path": "b.py", "reason": "the data flow was not followed, because the repository is too large for it"}])

    def test_each_limit_is_reported(self):
        self.assertEqual(taint.solve(read({"a.py": self.source}))[0]["a.py"].keys(), {(3, "OC-PY-005"), (6, "OC-PY-005")})
        with unittest.mock.patch.object(taint, "MAX_NODES", 5):
            flow = read({"a.py": self.source})
        self.assertEqual(taint.solve(flow), ({}, [{"path": "a.py", "reason": "the data flow was not followed, because the file has too many values"}]))
        chain = "import os\ndef f(a, b):\n  while c:\n    a, b = b, a + input() + input()\n  f(b, a)\n  os.system(a)\n"
        for limit, value, path, reason in [
            ("MAX_WORK", 3, "Python files", "the repository is too large"), ("MAX_SECONDS", -1, "Python files", "the repository is too large"), ("MAX_ROUNDS", 1, "a.py", "depend on each other"), ("MAX_PASSES", 1, "a.py", "in a loop"),
            ("MAX_ORIGINS", 2, "a.py", "too many origins"), ("MAX_REACHED", 1, "a.py", "too many origins or uses"),
        ]:  # fmt: skip
            with self.subTest(limit), unittest.mock.patch.object(taint, limit, value):
                verdicts, skipped = taint.solve(read({"a.py": chain}))
                self.assertIn(path, [s["path"] for s in skipped])
                self.assertIn(reason, " ".join(s["reason"] for s in skipped))
                self.assertNotIn("low", [v["confidence"] for found in verdicts.values() for v in found.values()])

    def test_a_deep_file(self):
        flow = read({"a.py": "import os\ndef f(a):\n  return " + "g(" * 90 + "a" + ")" * 90 + "\ndef h():\n  os.system(input())\n"})
        self.assertEqual(flow["a.py"]["cut"], [])
        start = time.monotonic()
        flow = read({"a.py": "import os, bottle\nos.system(bottle.request.query)\ndef f(a):\n  if a: pass\n" + "  elif a: pass\n" * 900})
        self.assertLess(time.monotonic() - start, 10)
        verdicts, skipped = taint.solve(flow)
        self.assertEqual(verdicts["a.py"][2, "OC-PY-005"]["confidence"], "high")
        self.assertIn("nested too deeply", skipped[0]["reason"])


if __name__ == "__main__":
    unittest.main()
