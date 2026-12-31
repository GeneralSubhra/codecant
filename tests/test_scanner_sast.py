import ast
import contextlib
import hashlib
import io
import json
import os
import random
import re
import subprocess
import sys
import time
import tokenize
import unittest
import unittest.mock

from test_gitdiff import git, temp_repo, write

from openaunt.scanners import sast
from openaunt.scanners.sast import scan_sast, visible

MEGABYTE = 1024 * 1024
FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Put together here, so that a scan of this repository does not find it.
TOKEN = "ghp" + "_" + "a1B2" * 9


def python(source):
    """The line, rule and severity of each finding in a Python file."""
    reason, hits, _ = sast.check_python(source)
    assert reason is None, reason
    return rated(sast.build_findings("a.py", sast.NEWLINE.split(source), hits, sast.PYTHON_RULES))


def js(source, file="a.tsx"):
    reason, findings = sast._scan_js(file, source)
    assert reason is None, reason
    return rated(findings)


def rated(findings):
    return [(f["line"], f["rule"], f["severity"]) for f in findings]


# By rule: its severity, code that breaks it and code that does not.
PYTHON = {
    "001": (
        "critical",
        ["eval(x)", "exec(f'a = {b}')", "compile(source, 'a', 'exec')", "import builtins\nbuiltins.eval(a.b)", "def f(eval): pass\neval(b)", "class A:\n  def eval(self, a):\n    return eval(a)"],
        ["eval('1 + 1')", "eval('1' + '2')", "exec(CODE)", "model.eval()", "from re import compile\ncompile(a)", "import re\nre.compile(a)", "def eval(a): pass\neval(b)", "'eval(x)'", "# eval(x)", "import ast\ncompile(a, 'b', 'exec', ast.PyCF_ONLY_AST)", "import ast\ncompile(ast.parse(a), 'b', 'exec')", "import ast\ndef f(a):\n  t = ast.parse(a)\n  t = g(t)\n  compile(t, 'b', 'exec')", "def f(a, eval):\n  eval(a)", "from ast import literal_eval\nliteral_eval(a)"],
    ),
    "002": (
        "major",
        ["import pickle\npickle.loads(a)", "import marshal as m\nm.load(f)", "from pickle import load as l\nl(f)", "import joblib\njoblib.load(p)", "import dill\ndill.load(f)", "import shelve\nshelve.open(p)"],
        ["import json\njson.loads(a)", "import joblib\njoblib.load('model')", "pickle = json\npickle.loads(a)", "from .pickle import load\nload(a)", "import pickle\npickle.dumps(a)"],
    ),
    "003": (
        "major",
        ["import yaml\nyaml.load(f)", "import yaml as y\ny.load(f, Loader=y.FullLoader)", "from yaml import load, Loader\nload(f, Loader)"],
        ["import yaml\nyaml.safe_load(f)", "import yaml\nyaml.load(f, Loader=yaml.SafeLoader)", "from yaml import CSafeLoader as L, load\nload(f, L)", "import yaml\nyaml.load('a: 1')", "yaml = YAML()\nyaml.load(f)"],
    ),
    "004": (
        "critical",
        ["import subprocess as sp\nsp.run(cmd, shell=True)", "from subprocess import Popen as P\nP(f'ls {a}', shell=True)", "import subprocess\nsubprocess.check_output(shell=True, args='ls ' + a)"],
        ["import subprocess\nsubprocess.run('ls | wc', shell=True)", "import subprocess\nsubprocess.run(cmd)", "import subprocess\ncmd = 'ls -l'\nsubprocess.run(cmd, shell=True)", "import subprocess\nsubprocess.run(cmd, shell=False)", "import subprocess, shlex\nsubprocess.run(f'ls {shlex.quote(a)}', shell=True)", "run(cmd, shell=True)"],
    ),
    "005": ("critical", ["import os\nos.system('ls ' + a)", "import os\na = 'ls'\nb = a\nos.system(b)", "from os import popen\npopen(a)", "import subprocess as s\ns.getoutput(a)", "import subprocess\nsubprocess.getstatusoutput(f'ls {a}')", "import asyncio\nasyncio.create_subprocess_shell(a)"], ["import os\nos.system('clear')", "import os\nos.system('cls' if os.name == 'nt' else 'clear')", "import os, sys\nos.system(f'{sys.executable} a.py')", "self.os.system(a)"]),
    "006": ("minor", ["import tempfile\ntempfile.mktemp()", "from tempfile import mktemp as m\nm()"], ["import tempfile\ntempfile.mkstemp()", "'tempfile.mktemp()'"]),
    "007": (
        "critical",
        ["c.execute('SELECT * FROM a WHERE b = ' + b)", "c.execute(f'select {a} from b')", "c.executemany('INSERT INTO a VALUES (%s)' % a, b)", "raw('DELETE FROM a WHERE b = {}'.format(b))", "import sqlalchemy as sa\ns.execute(sa.text(f'UPDATE {a} SET b = 1'))", "def f(a):\n  q = f'select {a}'\n  c.execute(q)", "from sqlalchemy import text as t\ns.scalar(t('select ' + a))", "c.execute('SELECT 1 ' '%s' % a)"],
        ["c.execute('SELECT * FROM a WHERE b = %s', (b,))", "c.execute('SELECT 1' + ' FROM a')", "c.execute(f'SELECT * FROM {TABLE} LIMIT {int(a)}')", "c.execute(f'SELECT * FROM a WHERE b IN ({\",\".join(\"?\" for _ in a)})', a)", "pool.execute(f'job {a}')", "c.execute(sql.SQL('SELECT * FROM {}').format(a))", "print(f'SELECT {a} FROM b')", "label.text(f'Hello {a}')", "ax.text(f'where {a}')",
         "def f(a):\n  p = ','.join('?' * len(a))\n  c.execute(f'SELECT * FROM a WHERE b IN ({p})', a)", "def f(a):\n  p = ', '.join(['%s'] * n)\n  q = f'SELECT * FROM a WHERE b IN ({p})'\n  c.execute(q, a)",
         "def f(a, q):\n  c.execute(q)", "def f(a):\n  q = f'select {a}'\n  q = 'select 1'\n  c.execute(q)", "def f(a):\n  q = 'select 1'\n  q = f'select {a}'\n  c.execute(q)", "q = f'select {a}'\ndef f():\n  c.execute(q)"],
    ),
    "008": ("major", ["from flask import render_template_string\nrender_template_string(a)", "from jinja2 import Template as T\nT('a' + b)", "from jinja2 import Environment\nEnvironment().from_string(a)"], ["from flask import render_template_string\nrender_template_string('{{ a }}', a=a)", "from string import Template\nTemplate(a)", "import jinja2\nenv.from_string('a')", "Decimal.from_string(a)", "import jinja2\njinja2.Template('a')", "from mako.template import Template\nTemplate(filename=a)"]),
    "009": (
        "minor",
        ["import xml.etree.ElementTree as ET\nET.parse(f)", "from xml.dom import minidom\nminidom.parseString(a)", "import xml.sax\nxml.sax.parse(a, b)", "from xml.etree.ElementTree import fromstring\nfromstring(a)"],
        ["import defusedxml.ElementTree as ET\nET.parse(f)", "import xml.etree.ElementTree as ET\nET.parse('a.xml')", "import defusedxml, xml.sax\ndefusedxml.defuse_stdlib()\nxml.sax.parse(a, b)", "import xml.etree.ElementTree as ET\nET.tostring(a)"],
    ),
    "010": ("major", ["import requests as r\nr.get(a, verify=False)", "from httpx import Client\nClient(verify=False)", "import requests\nself.session.post(a, verify=False)"], ["import requests\nrequests.get(a)", "import requests\nrequests.get(a, verify='ca.pem')", "get(a, verify=False)", "import requests\ncheck(a, verify=False)"]),
    "011": (
        "major",
        ["import ssl\nssl._create_default_https_context = ssl._create_unverified_context", "c.check_hostname = False", "from ssl import CERT_NONE as N\nc.verify_mode = N", "PoolManager(cert_reqs='CERT_NONE')"],
        ["import ssl\nssl.create_default_context()", "c.check_hostname = True", "import ssl\nif c.verify_mode == ssl.CERT_NONE: pass", "import ssl\nc.verify_mode = ssl.CERT_REQUIRED", "CERT_NONE = 0\na = CERT_NONE"],
    ),
    "013": (
        "minor",
        ["import random\ntoken = random.random()", "import random as r\nself.reset_token = ''.join(r.choice(a) for _ in b)", "from random import getrandbits\nd['apiKey'] = str(getrandbits(9))", "import random\nsalt: str = random.randbytes(8)"],
        ["import random\ntokens = random.randint(1, 2)", "import random\nkey = random.choice(keys)", "import secrets\ntoken = secrets.token_hex()", "import random\nmonkey = random.random()", "import random\nrng_token = random.SystemRandom().random()", "from jax import random\nkey = random.PRNGKey(0)", "import random\ncache_key = random.random()"],
    ),
    "015": (
        "major",
        ["SECRET_KEY = 'k3y-9f8a7b'", "app.config['SECRET_KEY'] = 'k3y-9f8a7b'", "db_password: str = 'hunter2'", "self.apiKey = 'a1b2c3'", "connect(password='hunter2')", "a = {'db_password': 'hunter2'}", "import os\nos.getenv('SECRET_KEY', 'a1b2c3')", "from os import environ\nenviron.get('SECRET_KEY', 'a1b2c3')"],
        ["SECRET_KEY = ''", "SECRET_KEY = os.environ['SECRET_KEY']", "PASSWORD = 'your-password-here'", "PASSWORD = 'changeme'", "password_field = 'pw1'", "PASSWORD = 'user_password'", "secret_key = '/run/secrets/a'", "token = 'abc1'", "password = '<password>'", "SECRET_KEY = '****'", "connect(password=a)", "a = {'password': 'changeme'}", "import os\nos.getenv('SECRET_KEY')", "import os\nos.getenv('SECRET_KEY', '')", "a.get('SECRET_KEY', 'a1b2c3')", "AUTH_TOKEN = 'Bearer'", "oid_password = '1.2.840.113549'", "# PASSWORD = 'hunter2'"],
    ),
    "016": ("minor", ["app.run(debug=True)", "import uvicorn\nuvicorn.run(app, debug=True)"], ["app.run(debug=False)", "app.run(debug=DEBUG)", "import asyncio\nasyncio.run(a(), debug=True)", "log(debug=True)"]),
    "017": ("minor", ["app.run(host='0.0.0.0')", "s.bind(('0.0.0.0', 80))", "HTTPServer(('0.0.0.0', 80), H)"], ["app.run(host='127.0.0.1')", "if host == '0.0.0.0': pass", "s.connect(('0.0.0.0', 80))", "'0.0.0.0'"]),
    "018": (
        "minor",
        ["app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)", "CORS(app, origins='*', supports_credentials=True)", "CORS(app, resources={'/a': {'origins': '*'}}, supports_credentials=True)"],
        ["app.add_middleware(CORSMiddleware, allow_origins=['*'])", "app.add_middleware(CORSMiddleware, allow_origins=['https://a.b'], allow_credentials=True, allow_methods=['*'])", "CORS(app, resources={'*': {'origins': 'https://a.b'}}, supports_credentials=True)"],
    ),
    "019": ("minor", ["import jwt\njwt.decode(a, verify=False)", "import jwt\njwt.decode(a, options={'verify_signature': False})", "from jose import jwt\njwt.decode(a, k, algorithms=['none'])"], ["import jwt\njwt.decode(a, k, algorithms=['HS256'])", "import jwt\njwt.decode(a, k, options={'verify_exp': False})", "decode(a, verify=False)"]),
    "020": (
        "major",
        ["import tarfile\ntarfile.open(a).extractall()", "import tarfile as t\nwith t.open(a) as f:\n  f.extractall(b)", "import tarfile\ndef f(tar):\n  tar.extractall(filter='fully_trusted')"],
        ["import tarfile\ntarfile.open(a).extractall(b, filter='data')", "import tarfile\ntarfile.open(a).extractall(b, members=m)", "import tarfile\nwith tarfile.open(a) as f:\n  for m in f.getmembers(): check(m)\n  f.extractall()", "import pandas\ndf.a.str.extractall(b)"],
    ),
    "021": ("major", ["import zipfile\nzipfile.ZipFile(a).extractall()", "import tarfile\nfrom zipfile import ZipFile as Z\nwith Z(a) as z:\n  z.extractall(b)"], ["import zipfile\nz = zipfile.ZipFile(a)\ncheck(z.infolist())\nz.extractall()", "import zipfile\nzipfile.ZipFile(a).extract('b')"]),
}
CP = "import { exec, execSync as run, spawn } from 'child_process'\n"
JAVASCRIPT = {
    "001": ("critical", ["eval(a)", "window.eval('a' + b)", "new Function('a', b)"], ["eval('1')", "new Function('return this')", "model.eval(a)", "// eval(a)\n'eval(a)'; `eval(a)`; /eval(a)/", "class A { eval(a) { } }", "evaluate(a)"]),
    "002": ("minor", ["setTimeout('a()', 1)", "window.setInterval(`a()`, 1)"], ["setTimeout(() => a(), 1)", "setTimeout(a, 1)", "socket.setTimeout('5')"]),
    "003": (
        "critical",
        [CP + "exec(`ls ${a}`)", CP + "run('ls ' + a)", "const cp = require('node:child_process'); cp.exec(`ls ${a}`)", "const { exec: e } = require('child_process'); e('ls ' + a)", "require('child_process').execSync(`ls ${a}`)", CP + "const go = util.promisify(exec); go(`ls ${a}`)", CP + "promisify(exec)('ls ' + a)", "const cp = require('child_process'); const go = promisify(cp.exec); go(`ls ${a}`)", "import cp, { spawn } from 'child_process'\ncp.exec('a' + b)", "const go = require('child_process').exec; go(`${a}`)"],
        [CP + "exec('ls')", "const go = promisify(readFile); go(`${a}`)", CP + "const go = promisify(exec); go('ls')", CP + "exec(`ls ${DIR}`)", CP + "exec('a' + 'b')", CP + "/a/.exec(`${b}`)", "exec(`ls ${a}`)", CP + "// exec(`ls ${a}`)"],
    ),
    "004": ("critical", [CP + "spawn(a, b, { shell: true })", CP + "spawn(`${a}`, { stdio: 'pipe', shell: true })"], [CP + "spawn(a, b)", CP + "spawn(a, b, { shell: false })", CP + "spawn('npm', ['i'], { shell: true })", "spawn(a, { shell: true })"]),
    "005": (
        "major",
        ["a.outerHTML += `<b>${c}</b>`", "document.write('<b>' + c)", "a.innerHTML = b ? '<b>' + c : ''", "a.innerHTML = unescape(b)", "a.innerHTML = '<b title=\"escape\">' + c", "a.innerHTML = f(b)", "a.innerHTML = sanitize(b) + c"],
        ["a.innerHTML = ''", "a.innerHTML = '<b>'\nfoo()", "a.innerHTML = b.innerHTML = ''", "if (a.innerHTML === b) {}", "if (a.innerHTML != b) {}", "b = a.innerHTML", "a.innerHTML = DOMPurify.sanitize(b)", "a.innerHTML = `<b>${_.escape(b)}</b>`", "a.innerHTML = '<b>' + String(b.length)", "a.innerHTML = b ? '<i>' : '<u>'", "a.insertAdjacentHTML(b, '<b>')", "stream.write(a)", "'a.innerHTML = b'"],
    ),
    "006": (
        "major",
        ["x = <a dangerouslySetInnerHTML={{ __html: f(b) }} />", "x = <a dangerouslySetInnerHTML={f(b)}></a>", "h('a', { dangerouslySetInnerHTML: { __html: '<b>' + b } })"],
        ["x = <a dangerouslySetInnerHTML={{ __html: '<b>' }} />", "x = <a dangerouslySetInnerHTML={{ __html: sanitizeHtml(b) }} />", "x = <a title={b} />", "// dangerouslySetInnerHTML={b}", "interface P { dangerouslySetInnerHTML?: { __html: string } }"],
    ),
    "007": ("major", ["f({ rejectUnauthorized: false })", "a.rejectUnauthorized = false", "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'", "process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = 0"], ["f({ rejectUnauthorized: true })", "if (a.rejectUnauthorized != false) {}", "a = b ? c.rejectUnauthorized : false", "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1'", "// rejectUnauthorized: false"]),
    "008": (
        "minor",
        ["const token = Math.random().toString(36)", "let sessionId: string = `s${Math.random()}`", "a = { apiKey: f(Math.random()) }", "function makeToken() { return Math.random() }", "this.secret = b.map(() => Math.random())"],
        ["const x = Math.random()", "const token = f()\nconst b = Math.random()", "a = { token, id: Math.random() }", "x = <a key={Math.random()} />", "a = { key: Math.random() }", "const token = crypto.randomUUID()", "function createKey() { return Math.random() }", "var randomKey = Math.random()", "function TokenList() { a.map(() => { return Math.random() }) }"],
    ),
    "011": ("minor", ["jwt.verify(a, k, { algorithms: ['HS256', 'none'] })", "decode(a, k, { algorithms: 'none' })"], ["jwt.verify(a, k, { algorithms: ['HS256'] })", "jwt.verify(a, 'none')"]),
    "012": (
        "critical",
        ["db.query(`SELECT * FROM a WHERE b = ${b}`)", "db.query<A>('select * from a where b = ' + b, [])", "knex.raw(`${a} WHERE b = 1`)", "db.execute(`DELETE FROM a WHERE b = '${b}'`)"],
        ["db.query('SELECT * FROM a WHERE b = $1', [b])", "db.query(sql`SELECT * FROM a WHERE b = ${b}`)", "db.query(`SELECT * FROM ${TABLE}`)", "db.query(`SELECT * FROM a WHERE b = $${a.length}`)", "db.query(`SELECT * FROM a WHERE b IN (${a.map(() => '?').join(',')})`, a)", "client.query(`user:${a}`)", "log(`SELECT ${a} FROM b`)"],
    ),
    "013": ("minor", ["a.postMessage(b, '*')", "a.postMessage(b, { targetOrigin: '*' })"], ["a.postMessage(b, 'https://a.b')", "worker.postMessage(b)", "a.postMessage('*', b)"]),
    "014": ("minor", ["cors({ origin: '*', credentials: true })", "f({ 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Credentials': 'true' })"], ["cors({ origin: '*' })", "cors({ origin: 'https://a.b', credentials: true })", "f({ origin: '*' }, { credentials: true })"]),
}


class RulesTest(unittest.TestCase):
    def check(self, prefix, cases, scan, rules):
        self.assertEqual([f"{prefix}-{number}" for number in cases], list(rules))
        for number, (severity, bad, good) in cases.items():
            for source in bad:
                with self.subTest(number, bad=source):
                    self.assertEqual([finding[1:] for finding in scan(source)], [(f"{prefix}-{number}", severity)])
            for source in good:
                with self.subTest(number, good=source):
                    self.assertEqual(scan(source), [])

    def test_python(self):
        # The others are only for data from outside: see test_scanner_taint.py.
        self.check("OC-PY", PYTHON, python, [rule for rule in sast.PYTHON_RULES if rule < "OC-PY-022"])

    def test_javascript(self):
        self.check("OC-JS", JAVASCRIPT, js, sast.JS_RULES)

    def test_a_timer_with_a_variable_part_is_critical(self):
        self.assertEqual(js("setTimeout('a(' + b + ')', 1)"), [(1, "OC-JS-002", "critical")])

    def test_html_from_a_name_alone_is_minor(self):
        for source in ["a.innerHTML = b", "a.innerHTML = b.c || ''", "a.insertAdjacentHTML('beforeend', b)"]:
            self.assertEqual(js(source), [(1, "OC-JS-005", "minor")], source)
        for source in ["x = <a dangerouslySetInnerHTML={{ __html: b }} />", "x = <a dangerouslySetInnerHTML={b} />", "x = <a dangerouslySetInnerHTML={{ __html: JSON.stringify(b) }} />"]:
            self.assertEqual(js(source), [(1, "OC-JS-006", "minor")], source)

    def test_the_worst_severity_of_a_line_counts(self):
        self.assertEqual(js("setTimeout('a()', 1); setTimeout('a(' + b + ')', 1); setTimeout('a()', 1)"), [(1, "OC-JS-002", "critical")])

    def test_only_a_quoted_name_imports_child_process(self):
        self.assertEqual(js("import { exec } from child_process\nexec(`${a}`)"), [])

    def test_a_call_in_a_condition_is_no_definition(self):
        self.assertEqual(js("a ? eval(x) : y"), [(1, "OC-JS-001", "critical")])

    def test_a_lone_carriage_return_ends_a_line_in_python(self):
        [finding] = scan_sast(temp_repo(self, {"a.py": "a = 1\reval(b)\r"}))["findings"]
        self.assertEqual((finding["line"], finding["snippet"]), (2, "eval(b)"))

    def test_the_line_is_that_of_the_call(self):
        self.assertEqual(python("(\n db\n .cursor()\n .execute(f'select {a}')\n)"), [(4, "OC-PY-007", "critical")])
        self.assertEqual(js("db\n  .query<A>(\n`select ${a}`)"), [(2, "OC-JS-012", "critical")])

    def test_texts_are_complete(self):
        for rule in [*sast.PYTHON_RULES.values(), *sast.JS_RULES.values()]:
            self.assertRegex(rule.cwe, r"\ACWE-[0-9]+\Z")
            self.assertLessEqual(len(rule.title), 200)
            self.assertTrue(2 <= rule.body.count(". ") + 1 <= 4 and rule.body.endswith("."), rule.body)


class ScanTest(unittest.TestCase):
    def scan(self, files):
        return scan_sast(temp_repo(self, files))

    def test_a_finding(self):
        result = self.scan({"src/a.py": "import os\n\n  \nif a:\n    os.system(b)  # c\n"})
        rule = sast.PYTHON_RULES["OC-PY-005"]
        finding = {"file": "src/a.py", "line": 5, "severity": "critical", "category": "security", "title": rule.title, "body": rule.body, "rule": "OC-PY-005", "cwe": "CWE-78", "snippet": "os.system(b)  # c", "confidence": "medium"}
        self.assertEqual(result, {"findings": [finding], "skipped": [], "errors": []})

    def test_the_confidence_says_what_is_known_about_the_origin(self):
        source = "import os, requests, bottle\n\ndef f():\n    a = 'ls'\n    b = a\n    os.system(b)\n    os.system(bottle.request.query)\n    os.system(c)\n    requests.get(a, verify=False)\n"
        result = self.scan({"a.py": source, "a.js": "eval(a)\n"})
        self.assertEqual([(f["file"], f["line"], f["severity"], f["confidence"], "trace" in f) for f in result["findings"]], [("a.js", 1, "critical", "medium", False), ("a.py", 6, "minor", "low", False), ("a.py", 7, "critical", "high", True), ("a.py", 8, "critical", "medium", False), ("a.py", 9, "major", "medium", False)])
        self.assertEqual([f["body"].endswith(sast.PROVEN) for f in result["findings"]], [False, True, False, False, False])
        self.assertEqual(result["findings"][2]["trace"], [{"file": "a.py", "line": 7, "what": "request data from `request.query`"}, {"file": "a.py", "line": 7, "what": "reaches `os.system()`"}])

    def test_findings_are_in_order_and_repeatable(self):
        files = {"b.py": "eval(a); import tempfile; tempfile.mktemp()\neval(a)\n", "a.js": "eval(a)\n", "c.ts": "eval(a)\n"}
        root = temp_repo(self, files)
        result = scan_sast(root)
        order = [("a.js", 1, "OC-JS-001"), ("b.py", 1, "OC-PY-001"), ("b.py", 1, "OC-PY-006"), ("b.py", 2, "OC-PY-001"), ("c.ts", 1, "OC-JS-001")]
        self.assertEqual([(f["file"], f["line"], f["rule"]) for f in result["findings"]], order)
        self.assertEqual(scan_sast(root), result)

    def test_test_code_is_minor(self):
        source = "eval(a)\nPASSWORD = 'hunter2'\n"
        tests = ["tests/a.py", "x/__tests__/a.py", "spec/a.py", "fixtures/a.py", "examples/a.py", "test/a.py", "test_a.py", "a_test.py"]
        findings = self.scan({name: source for name in tests} | {"a.test.ts": "eval(a)", "a.spec.js": "eval(a)", "latest/a.py": source, "contest.py": source})["findings"]
        normal = [f for f in findings if f["severity"] != "minor"]
        self.assertEqual([(f["file"], f["severity"]) for f in normal], [("contest.py", "critical"), ("contest.py", "major"), ("latest/a.py", "critical"), ("latest/a.py", "major")])
        reduced = [f for f in findings if f["severity"] == "minor"]
        self.assertEqual(sorted(f["file"] for f in reduced), sorted([*tests, "a.test.ts", "a.spec.js"]))
        self.assertTrue(all("test or example code" in f["body"] for f in reduced))

    def test_the_ignore_marker(self):
        result = self.scan({"a.py": "eval(a)  # openaunt:ignore\neval(a)\n", "a.js": "eval(a) // openaunt:ignore\neval(a)\n"})
        self.assertEqual([(f["file"], f["line"]) for f in result["findings"]], [("a.js", 2), ("a.py", 2)])
        self.assertEqual(result["skipped"], [{"path": "a.js", "reason": "1 finding(s) suppressed by an ignore comment"}, {"path": "a.py", "reason": "1 finding(s) suppressed by an ignore comment"}])
        # One for each line and rule, as findings are.
        self.assertEqual(self.scan({"a.py": "eval(a); eval(b); exec(c)  # openaunt:ignore\neval(a)  # openaunt:ignore\nx = 1  # openaunt:ignore\n"})["skipped"], [{"path": "a.py", "reason": "2 finding(s) suppressed by an ignore comment"}])

    def test_snippets_have_no_secrets(self):
        source = f"eval(a, '{TOKEN}')\nSECRET_KEY = 'k3y-9f8a7b'; eval(b)\nx = 1; self.password, y = z = 'hunter2'\n"
        findings = self.scan({"a.py": source, "a.js": f"eval(a, '{TOKEN}')\n"})["findings"]
        self.assertEqual([f["snippet"] for f in findings], ["eval(a, 'ghp_…(40)')", "eval(a, 'ghp_…(40)')", "SECRET_KEY = '[redacted]'; eval(b)", "SECRET_KEY = '[redacted]'; eval(b)", "x = 1; self.password [redacted]"])
        text = json.dumps(findings, ensure_ascii=False)
        for secret in (TOKEN, "k3y", "hunter2"):
            self.assertNotIn(secret, text)

    def test_snippets_are_cut_and_clean(self):
        long = "eval(a, '" + "é" * 300 + "')"
        findings = self.scan({"a.py": f"{long}\neval(a) # \u202egnp.exe\x1b[31m\tx\n"})["findings"]
        self.assertEqual((len(findings[0]["snippet"]), findings[0]["snippet"][-1]), (200, "…"))
        self.assertLessEqual(len(sast._snippet("a " * MEGABYTE)), 200)
        self.assertEqual(findings[1]["snippet"], "eval(a) # <U+202E>gnp.exe<U+001B>[31m x")
        self.assertEqual(visible("a\0b"), "a<U+0000>b")

    def test_files_that_cannot_be_scanned_are_skipped(self):
        long = "eval(a); " * 1000
        files = {
            "a.min.js": "eval(a)", "b.js": "eval(a)}", "c.py": "eval(a", "d.py": "eval(a)\n" + " " * MEGABYTE, "e.js": "eval(a)\0", "f.js": long, "g.py": "# DO NOT EDIT\neval(a)",
            "node_modules/a.js": "eval(a)", "h.py": b"eval(a) # \xff", "i.py": "\ufeffimport os\r\n\r\nif a:\r\n\teval(b)\r\n", "j.py": "eval(" + "(" * 300 + "a" + ")" * 300 + ")",
        }  # fmt: skip
        result = self.scan(files)
        self.assertEqual([(f["file"], f["line"]) for f in result["findings"]], [("h.py", 1), ("i.py", 4)])
        reasons = {s["path"]: s["reason"] for s in result["skipped"]}
        generated = dict.fromkeys(["a.min.js", "f.js", "g.py", "node_modules/a.js"], "generated")
        self.assertEqual(reasons, generated | {"b.js": "brackets do not balance", "c.py": "syntax error", "d.py": "over 1 MB", "e.js": "binary", "j.py": "syntax error"})

    def test_only_tracked_files_inside_the_repository_are_read(self):
        root = temp_repo(self, {".gitignore": "ignored.py\n", "in/a.py": "eval(a)"})
        write(root, {"ignored.py": "eval(a)", "untracked.py": "eval(a)", "outside.py": "eval(a)"})
        blob = git(root, "rev-parse", "HEAD:in/a.py").strip()
        git(root, "update-index", "--add", "--cacheinfo", f"120000,{blob},link.py")
        inner = os.path.join(root, "in")
        # An index that git itself would refuse to write.
        git(inner, "init")
        git(inner, "update-index", "--add", "--cacheinfo", f"100644,{git(inner, 'hash-object', '-w', 'a.py').strip()},xx/outside.py")
        index = os.path.join(inner, ".git", "index")
        with open(index, "rb") as f:
            data = f.read()[:-20].replace(b"xx/outside.py", b"../outside.py")
        with open(index, "wb") as f:
            f.write(data + hashlib.sha1(data).digest())
        result = scan_sast(inner)
        self.assertEqual((result["findings"], [s["path"] for s in result["skipped"]]), ([], ["../outside.py"]))
        result = scan_sast(root)
        self.assertEqual([f["file"] for f in result["findings"]], ["in/a.py"])
        self.assertEqual([s["path"] for s in result["skipped"]], ["link.py"])


# How long the tests with hostile input may take in all. About ten times what they need on an idle computer.
HARD_STOP = 300
# For one input of 1 MB.
MAX_SECONDS = 30


def run_limited(module, function):
    """Run a function of a test module in another process, which is stopped after a while: a slow rule must not block the suite."""
    folder = os.path.dirname(os.path.abspath(__file__))
    command = [sys.executable, "-c", f"import {module}; {module}.{function}()"]
    run = subprocess.run(command, cwd=folder, env={**os.environ, "PYTHONPATH": FOLDER}, capture_output=True, encoding="utf-8", errors="replace", timeout=HARD_STOP)
    assert run.returncode == 0, run.stderr[-3000:]


@contextlib.contextmanager
def time_limit(name):
    start = time.monotonic()
    yield
    seconds = time.monotonic() - start
    assert seconds < MAX_SECONDS, (name, seconds)


def scan_random_input():
    words = """( ) [ ] { } < > => = : ; , . ?. ? || + - ' " ` ${ # // /* */ eval exec import from as pickle subprocess run shell=True innerHTML dangerouslySetInnerHTML ={
        Math . random token query `select 'child_process' require const return function new Function def class with yaml load f' f" % format tarfile extractall password algorithms none
        credentials : true origin '*' cors a b 1 </a> <a""".split() + ["\n", "\n ", " ", "\t", "\r", "\0", "é", "\u2028", "\ud800"]
    chance = random.Random(1)
    with open(__file__, encoding="utf-8") as f:
        whole = f.read()
    for i in range(6000):
        source = chance.choice(["", " "]).join(chance.choices(words, k=chance.randrange(60)))
        if i % 4 == 0:
            at = chance.randrange(len(whole))
            source = whole[at : at + chance.randrange(2000)]
        sast._scan_js(chance.choice(["a.js", "a.ts", "a.tsx"]), source)
        reason, hits, _ = sast.check_python(source)
        sast.build_findings("a.py", sast.NEWLINE.split(source), hits, sast.PYTHON_RULES)


def scan_large_javascript():
    units = [
        "'", '"', "`", "{", "/", "\\", "''", "``", "{}", "()", "//", "eval(", "query('a'+", "query(`select ${", "a.innerHTML=", "x={credentials:true,", "token=", "Math.random(),",
        "eval(a);", "{credentials:true},", "function token(){return Math.random()}\n", "return Math.random();", "a?b:", "b.innerHTML=b?", "'child_process',", "a<b>(", "exec('a'+", "password='a';", "keykey",
        "}from'child_process'",
    ]  # fmt: skip
    for unit in units:
        closing = "".join({"(": ")", "{": "}", "`": "`"}.get(c, "") for c in reversed(unit) if unit.count("`") != 2)
        count = MEGABYTE // (len(unit) + len(closing) + 1)
        for source in (unit * (MEGABYTE // len(unit)), unit * count + "a" + closing * count, "{" * count + unit * count):
            with time_limit(unit):
                sast._scan_js("a.tsx", source)


def scan_large_python():
    sources = {
        "quotes.py": "'" * MEGABYTE, "backticks.py": "`" * MEGABYTE, "minus.py": "-" * 100_000 + "1",
        "sum.py": "eval(" + "a+" * 100_000 + "a)", "dots.py": "a" + ".b" * 100_000, "nested.py": "".join(" " * i + "if a:\n" for i in range(1400)), "calls.py": "eval(a);" * 100_000,
        "chain.py": "a.b.c.d.e.f.g.h.i.j.k.CERT_NONE;" * 30_000, "execute.py": "execute('select'+" * 90 + "a" + ")" * 90, "secret.py": f"password = '{'key' * 300_000}!'\n", "slash.py": "/" * MEGABYTE,
    }  # fmt: skip
    for name, source in sources.items():
        # This process has a hard stop, so the parser needs no process of its own.
        with time_limit(name):
            reason, hits, _ = sast.check_python(source[:MEGABYTE])
            sast.build_findings(name, sast.NEWLINE.split(source), hits, sast.PYTHON_RULES)


def worst_cases(module):
    """Run each regular expression of a module over long repeated text, in the ways the module uses it."""
    with open(module.__file__, encoding="utf-8") as f:
        source = f.read()
    units = ["a", "A", "_", "-", " ", "0", "'", '"', "`", "\\", "/", ":", "a:", "://a", "a@", "-u a", "-p", "key", "PASSWORD_", "A_", "a.", "\\'", "'a", "$", "${", "{", "(", ", ", "\n", "select ", "with a ", "IDENTIFIED BY ", "<<a ", "$((", "curl ", "curl -k", "| sudo -a "]
    for name, pattern in patterns_of(module):
        # Those in tables are all searched for.
        is_searched = "[" in name or re.search(rf"\b{name}\.(?:search|finditer|findall|sub|split)\(", source)
        for unit in units:
            text = unit * (MEGABYTE // len(unit))
            with time_limit((name, unit)):
                for _ in pattern.finditer(text) if is_searched else ():
                    pass
                pattern.match(text)
                pattern.fullmatch(text)


def patterns_of(module):
    found = [(name, value) for name, value in vars(module).items() if isinstance(value, re.Pattern)]
    return found + [(f"{name}[{i}]", part) for name, value in vars(module).items() if isinstance(value, list) for i, item in enumerate(value) if isinstance(item, tuple) for part in item if isinstance(part, re.Pattern)]


def match_long_text():
    worst_cases(sast)


def redact_long_lines():
    for unit in ['a0_password="q9w8e7";', "password=", "password: a ", "-p", "://a:b", "'password", '"', "'a' ", "key(", "ENV KEY ", "token='", "a\\", "decode("]:
        line = unit * (MEGABYTE // len(unit))
        with time_limit(unit):
            hits = [sast.Hit(1, "OC-PY-015", credential=f"a{i}_password") for i in range(50_000)]
            sast.build_findings("a.py", [line], hits, sast.PYTHON_RULES)
        for literals in (False, True):
            with time_limit(unit):
                sast.redact_line(line[:20_000], literals=literals)
        with time_limit(unit):
            sast._without_literals(line)


SECRETS = ["Winter2024!kd", "aHVudGVyMnN1cGVyc2VjcmV0", "correct-horse", "p@ss/w0rd", "9f8e7d6c5b4a39281706"]
# By form. S stands for the secret.
LEAKS = {
    "name": [
        "new Pool({ user, password: \"S\", ssl: { rejectUnauthorized: false } })", "new Pool({ user, password: 'S', a })", "connect(password=\"S\", ssl={'cert_reqs': ssl.CERT_NONE})", "app.run(debug=True, ssl_password='S')",
        "requests.post(url, auth=('admin', 'S'), verify=False)", "db.query(`select * from u where pass='S' and id=${id}`)", "password = random.choice(['S', a]) + str(random.random())", "const token = 'S' + Math.random()",
        "if pw == 'S': password = 'S'", "x['api_key'] = 'S'", "os.system(f'PGPASSWORD=S psql {a}')", "ENV A=1 SECRET_KEY=S B=2", "ENV DB_PASSWORD S", "DB_PASSWORD: S", "db_password: S # why", "- DB_PASSWORD=S", "{a: b, DB_PASSWORD: S}",
        'connection = "Server=x;Pwd=S"', 'passwd = "S", publicly_accessible = true', "args: [\"--requirepass S\"]", "x-api-key: S", "f('password=x', 'S')", "Authorization: 'S'", "private_key => 'S'", "client.set_password('S')", "password: str = 'S'", "spring.datasource.password=S", 'user_data = "S", storage_encrypted = false',
    ],
    "address": ["DATABASE_URL = 'postgres://app:S@db/x'; eval(a)", "ADD https://bob:S@x/y /y", "RUN curl https://bob:S@x/i.sh | sh", "ENV DATABASE_URL=postgres://app:S@db/x", "connectionString: \"postgres://app:S@db/x\", a"],
    "option": ["os.system(f'mysqldump -u root -pS {db}')", "exec(`mysqldump -pS ${db}`)", "RUN curl -k -u admin:S https://x", "curl --user admin:S x", "wget --no-check-certificate --password=S x", "wget --password S x", "['mysql', '--password', 'S']", "['curl', '-u', 'admin:S']", "sshpass -p S ssh", "cur.execute(f\"CREATE USER b IDENTIFIED BY 'S' {x}\")"],
    "signing": ["jwt.decode(a, 'S', verify=False)", "jwt.verify(a, 'S', { algorithms: ['none'] })", "decode(a, 'S', algorithms=['none'])", "hmac.new('S', a, 'sha256')", "createHmac('sha256', 'S')"],
}  # fmt: skip


class RedactionTest(unittest.TestCase):
    def test_each_form(self):
        for form, lines in LEAKS.items():
            for line in lines:
                for secret in SECRETS:
                    # These end or split the form itself.
                    if form == "address" and "/" in secret:
                        continue
                    with self.subTest(form, line=line, secret=secret):
                        shown = sast._snippet(line.replace("S'", secret + "'") if "'S'" in line else re.sub(r"(?<![A-Za-z])S(?![A-Za-z_])|(?<=-p)S", secret, line), ())
                        self.assertNotIn(secret, shown)
                        self.assertIn("[redacted]", shown)

    def test_a_password_with_spaces_after_an_option(self):
        self.assertEqual(sast._snippet("RUN curl -k -u 'admin:hunter 2' https://a.b"), "RUN curl -k -u 'admin:[redacted]' https://a.b")

    def test_known_tokens_and_long_strings(self):
        self.assertEqual(sast._snippet(f"f({TOKEN})", ()), "f(ghp_…(40))")
        self.assertEqual(sast._snippet("f('aHVudGVyMnN1cGVyc2VjcmV0', \"9f8e7d6c5b4a3928\")", ()), "f('[redacted]', \"[redacted]\")")

    def test_the_rest_stays_readable(self):
        for line, shown in {
            "new Pool({ user, password: 'hunter2', ssl: { rejectUnauthorized: false } })": "new Pool({ user, password: '[redacted]', ssl: { rejectUnauthorized: false } })",
            "requests.post(url, auth=(user, 'hunter2'), verify=False)": "requests.post(url, auth=(user, '[redacted]'), verify=False)",
            "ENV A=1 API_KEY=hunter2 B=2": "ENV A=1 API_KEY=[redacted] B=2",
            "RUN curl -k -u admin:hunter2 https://a.b/c": "RUN curl -k -u admin:[redacted] https://a.b/c",
            "jwt.decode(a, 'hunter2', algorithms=['none'])": "jwt.decode(a, '[redacted]', algorithms=['none'])",
            "a = 'postgres://app:hunter2@db/x'": "a = 'postgres://[redacted]@db/x'",
            "os.system('ls ' + a)": "os.system('ls ' + a)",
            "password = getpass(a)": "password = getpass(a)",
            "if token: eval(a)": "if token: eval(a)",
            "password: ${DB_PASSWORD}": "password: ${DB_PASSWORD}",
        }.items():
            self.assertEqual(sast._snippet(line, ()), shown)

    def test_a_secret_never_survives(self):
        chance = random.Random(3)
        before = ["", "a = 1; ", "f(b, ", "x: 'y', ", "// don't ", "{a: \"b\", ", "if a == 'b': ", "ENV A=b ", "RUN ls && "]
        after = ["", ", verify=False)", "; eval(a)", " + b", ", ssl: { a: false } })", " # why", "  ", ", 'b')"]
        names = ["password", "DB_PASSWORD", "apiKey", "api_key", "secret", "clientSecret", "auth_token", "ACCESS_KEY", "privateKey", "passwd", "pwd", "db.pass", "x-api-key", "key"]
        quoted = ["{n}='{s}'", '{n} = "{s}"', "{n}: '{s}'", "'{n}': \"{s}\"", "{n} => `{s}`", "['{n}'] = '{s}'", "{n}: str = '{s}'", "{n} == '{s}'", "'--{n}', '{s}'", "{n}(a, '{s}')", "a -u bob:{s}", "'https://bob:{s}@a.b'", "mysql -p{s}", "jwt.sign(a, '{s}'"]
        bare = ["{n}={s}", "'{n}={s}'", "--{n} {s}", "--{n}={s}"]
        for _ in range(20_000):
            is_quoted = chance.random() < 0.7
            secret = "".join(chance.choices("abcXYZ0123456789!#%*+-_.=~?^" + (" <>|&;,()[]" if is_quoted else ""), k=chance.randrange(6, 40))).strip() + "zQ7"
            form = chance.choice(quoted[:10] if is_quoted else quoted[10:] + bare)
            if not is_quoted:
                secret = "Zq" + secret
            line = chance.choice(before) + form.replace("{n}", chance.choice(names)).replace("{s}", secret) + chance.choice(after)
            self.assertNotIn(secret, sast._snippet(line, ()), line)

    def test_every_literal_of_a_line_of_cryptography(self):
        for line, shown in {
            "createCipher('des', 'S')": "createCipher('des', '[redacted]')",
            'crypto.pbkdf2("S", salt, 1, 32, "sha512")': 'crypto.pbkdf2("[redacted]", salt, 1, 32, "sha512")',
            'hashlib.md5(b"S")': 'hashlib.md5(b"[redacted]")',
            'hmac.new(b"S", msg, "sha256")': 'hmac.new(b"[redacted]", msg, "sha256")',
            "key = createCipheriv('aes-256-gcm', `S`, 'P-256', 'TLSv1.2', '')": "key = createCipheriv('aes-256-gcm', `[redacted]`, 'P-256', 'TLSv1.2', '')",
            "md5('S').digest('hex') // don't": "md5('[redacted]').digest('hex') // don't",
            "/* 'a */ createCipher('des', 'S')": "/* '[redacted]",
            'hashlib.md5("""S': "hashlib.md5(\"[redacted]",
            'hashlib.md5("S\\"': 'hashlib.md5("[redacted]',
        }.items():
            for secret in ("hunter2", "k3y", "des1", "a b"):
                self.assertEqual(sast._snippet(line.replace("S'", secret + "'").replace("S", secret) if "TLS" not in line else line.replace("`S`", f"`{secret}`"), literals=True), shown, line)
        # Off unless it is asked for.
        self.assertEqual(sast._snippet("createCipher('des', 'hunter2')"), "createCipher('des', 'hunter2')")

    def test_a_cut_line_shows_no_part_of_a_secret(self):
        for padding in range(1900, 2010):
            line = "eval(a, '-----BEGIN PRIVATE KEY-----' " + "b" * padding + " " + TOKEN + ")"
            self.assertNotIn("ghp_a1", sast._snippet(line, ()))
            self.assertNotIn("ghp_a1", sast._snippet(f"eval('{'b' * padding}', {TOKEN})", ()))


JS_STEPS = {
    "eval(" + "a," * 50 + "a)": 206, "eval(" + "A+" * 50 + "b)": 306, "a.innerHTML=" + "b.c+" * 10 + "b": 89, "a.innerHTML=sanitize(b)+c.d.length+'a'": 35, "token = " + "(" * 9 + "Math.random()" + ")" * 9: 35,
    "import {" + "a," * 50 + "} from 'child_process'; a": 208, "a;" * 50: 100, "db.query(" + "'a'+" * 50 + "b)": 460, "jwt.verify(a, b, {algorithms: [" + "'a'," * 50 + "]})": 225,
}  # fmt: skip


class HostileInputTest(unittest.TestCase):
    def test_every_regular_expression_is_linear(self):
        run_limited("test_scanner_sast", "match_long_text")

    def test_long_lines_are_redacted_in_a_limited_time(self):
        run_limited("test_scanner_sast", "redact_long_lines")

    def test_the_steps_of_each_loop_count(self):
        # The exact number, so that a loop that no longer counts is noticed.
        for source, steps in JS_STEPS.items():
            js_file = self.scanned(source)
            list(sast.js_hits(js_file))
            with self.subTest(source[:30]):
                self.assertEqual(js_file.steps, steps)
                again = self.scanned(source)
                again.max_steps = steps - 1
                with self.assertRaises(sast.TooManySteps):
                    list(sast.js_hits(again))

    def test_a_scope_keeps_few_bindings(self):
        scope = sast._Scope(None)
        for _ in range(100):
            scope.bind("a")
        self.assertEqual(scope.bound, {"a": [None] * sast.MAX_BINDINGS})

    @staticmethod
    def scanned(source):
        scanner = sast._JsScanner(source, jsx=True, typescript=True)
        assert scanner.run() is None
        return sast._Js(scanner)

    def test_random_input_never_raises(self):
        run_limited("test_scanner_sast", "scan_random_input")

    def test_large_javascript_takes_a_limited_time(self):
        run_limited("test_scanner_sast", "scan_large_javascript")

    def test_large_python_takes_a_limited_time(self):
        run_limited("test_scanner_sast", "scan_large_python")

    def test_a_javascript_file_that_takes_too_many_steps_is_skipped(self):
        root = temp_repo(self, {"a.js": "\n" * 400 + "a.innerHTML=" * 9000 + "b", "b.js": "eval(a)"})
        with unittest.mock.patch.object(sast, "MAX_STEPS", 100_000):
            result = scan_sast(root)
        self.assertEqual(result["skipped"], [{"path": "a.js", "reason": "too much work to scan"}])
        self.assertEqual([f["file"] for f in result["findings"]], ["b.js"])

    def test_a_file_that_ast_parse_needs_minutes_for_is_skipped(self):
        # Python 3.12 does, other versions may not.
        root = temp_repo(self, {"a.py": "\n" * 4000 + "f'{a!r:{b}}' " * 80_000, "b.py": "eval(a)"})
        start = time.monotonic()
        result = scan_sast(root)
        self.assertLess(time.monotonic() - start, 60)
        self.assertEqual([f["file"] for f in result["findings"]], ["b.py"])
        self.assertLessEqual([s["path"] for s in result["skipped"]], ["a.py"])

    def test_a_python_file_that_is_not_parsed_in_time_is_skipped(self):
        root = temp_repo(self, {"a.py": "eval(a)", "b.py": "eval(a)"})
        run = sast.ParserProcess.run

        def slow(parser, function, text):
            if text == "eval(a)" and not slow.called:
                slow.called = True
                raise sast.ParserError("not parsed within 10 seconds")
            return run(parser, function, text)

        slow.called = False
        with unittest.mock.patch.object(sast.ParserProcess, "run", slow):
            result = scan_sast(root)
        self.assertEqual(result["skipped"], [{"path": "a.py", "reason": "not parsed within 10 seconds"}])
        self.assertEqual([f["file"] for f in result["findings"]], ["b.py"])


class LimitTest(unittest.TestCase):
    def test_findings_per_rule_and_file(self):
        result = scan_sast(temp_repo(self, {"a.py": "eval(a)\n" * 53 + "import os\nos.system(b)\n", "b.py": "eval(a)\n" * 50}))
        self.assertEqual([(f["file"], f["rule"]) for f in result["findings"]], [("a.py", "OC-PY-001")] * 50 + [("a.py", "OC-PY-005")] + [("b.py", "OC-PY-001")] * 50)
        self.assertEqual(result["skipped"], [{"path": "a.py", "reason": "3 more OC-PY-001 finding(s) not listed, because the limit is 50 for each rule in a file"}])

    def test_findings_per_repository(self):
        with unittest.mock.patch.object(sast, "MAX_FINDINGS", 3):
            result = scan_sast(temp_repo(self, {"a.py": "eval(a)\n" * 2, "b.js": "eval(a)\n" * 2, "c.js": "eval(a)"}))
        self.assertEqual([f["file"] for f in result["findings"]], ["a.py", "a.py", "b.js"])
        self.assertEqual(result["skipped"], [{"path": name, "reason": "1 more OC-JS-001 finding(s) not listed, because the limit is 3 for the repository"} for name in ("b.js", "c.js")])

    def test_files_that_are_not_parsed_in_time(self):
        root = temp_repo(self, {f"{i:02}.py": "a" for i in range(12)} | {"z.js": "eval(a)"})
        calls = []

        def slow(parser, function, text):
            calls.append(text)
            raise sast.ParserError("not parsed within 10 seconds")

        with unittest.mock.patch.object(sast.ParserProcess, "run", slow):
            result = scan_sast(root)
        self.assertEqual((len(calls), len(result["findings"])), (10, 1))
        reasons = ["not parsed within 10 seconds"] * 10 + ["not scanned, because 10 other Python files were not parsed in time"] * 2
        self.assertEqual([s["reason"] for s in result["skipped"]], reasons)

    def test_a_file_that_needs_too_much_memory_does_not_lose_the_others(self):
        root = temp_repo(self, {"a.js": "eval(a)", "b.js": "eval(b)"})
        for error in (MemoryError, RecursionError):
            hits = sast.js_hits

            def failing(js_file, hits=hits, error=error):
                if "a" in js_file.tokens:
                    raise error
                return hits(js_file)

            with unittest.mock.patch.object(sast, "js_hits", failing):
                result = scan_sast(root)
            self.assertEqual([f["file"] for f in result["findings"]], ["b.js"])
            self.assertEqual(result["skipped"], [{"path": "a.js", "reason": "needs too much memory to scan"}])


class SyntaxTest(unittest.TestCase):
    def test_the_modules_are_valid_in_python_3_11(self):
        for name in ("openaunt/scanners/sast.py", "openaunt/scanners/taint.py", "openaunt/scanners/iac.py", "tests/test_scanner_sast.py", "tests/test_scanner_taint.py", "tests/test_sast_benchmark.py", "tests/test_scanner_iac.py"):
            with open(os.path.join(FOLDER, name), encoding="utf-8") as f:
                source = f.read()
            ast.parse(source, feature_version=(3, 11))
            # ast.parse accepts the f-strings of 3.12 whatever the version. Before 3.12 these tokens do not exist.
            quotes = []
            for token in tokenize.generate_tokens(io.StringIO(source).readline):
                kind = tokenize.tok_name[token.type]
                if kind == "FSTRING_START":
                    quotes.append(token.string.lstrip("rRfF"))
                elif kind == "FSTRING_END":
                    quotes.pop()
                elif quotes and kind != "FSTRING_MIDDLE":
                    self.assertNotIn("\\", token.string, token.line)
                    self.assertNotIn(quotes[-1], token.string, token.line)


class CommandTest(unittest.TestCase):
    def run_command(self, *args):
        return subprocess.run([sys.executable, "-m", "openaunt.scanners", *args], env={**os.environ, "PYTHONPATH": FOLDER}, capture_output=True, encoding="utf-8")

    def test_the_command_runs_the_chosen_scanners(self):
        root = temp_repo(self, {"a.py": "eval(a)\n", "Dockerfile": "FROM a:1\n", "b.py": "def", "requirements.txt": "a\n"})
        rules = {"sast": ["OC-PY-001"], "iac": ["OC-IAC-DOCKER-001"], "iac,sast": ["OC-IAC-DOCKER-001", "OC-PY-001"], "complexity": []}
        for only, expected in rules.items():
            run = self.run_command(root, "--json", "--only", only)
            result = json.loads(run.stdout)
            self.assertEqual((list(result), [f["rule"] for f in result["findings"]]), (["findings", "skipped", "errors"], expected))
            self.assertNotIn("OSV", run.stderr)
        run = self.run_command(root, "--offline")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("a.py:1  CRITICAL  security  Code built at run time is executed\n  OC-PY-001  CWE-95  eval(a)\n", run.stdout)
        self.assertEqual(run.stderr.count("b.py: syntax error"), 1)

    def test_an_unknown_scanner_is_refused(self):
        run = self.run_command(".", "--only", "sast,x")
        self.assertEqual(run.returncode, 2)
        self.assertIn("no such scanner: x", run.stderr)


if __name__ == "__main__":
    unittest.main()
