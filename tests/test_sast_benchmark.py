"""Benchmark of the data flow analysis for Python: made-up snippets with a known answer. No real code, repositories or network calls.

A bad case has `# BAD` on each line that has to be reported by its rule. In a good case nothing may be. A finding counts as
reported when its confidence is not low. As a script this prints the numbers and the cases that go wrong.
"""

import json
import time
import unittest

from openaunt.scanners import sast, taint

FLASK = "from flask import Flask, request, redirect, abort, url_for, send_file, render_template_string\napp = Flask(__name__)\n"
FASTAPI = "from fastapi import FastAPI, Depends, Request\napp = FastAPI()\n"

# By name: the rule, and the text of the one file or the files.
BAD = {
    # Command execution
    "flask argument in a shell command": ("005", FLASK + "import os\n@app.route('/ping')\ndef ping():\n    host = request.args.get('host')\n    os.system('ping ' + host)  # BAD\n    return ''\n"),
    "through a helper in another module": ("004", {
        "views.py": FLASK + "from tools import archive\n@app.post('/a')\ndef a():\n    return archive(request.form['name'])\n",
        "tools.py": "import subprocess\n\ndef archive(name):\n    command = f'tar cf /tmp/a.tar {name}'\n    return subprocess.check_output(command, shell=True)  # BAD\n"}),
    "through three modules of a package": ("005", {
        "shop/__init__.py": "", "shop/web/__init__.py": "",
        "shop/web/views.py": "from django.http import JsonResponse\nfrom ..core import jobs\n\ndef start(request):\n    jobs.start(request.POST['id'])\n    return JsonResponse({})\n",
        "shop/core/__init__.py": "", "shop/core/jobs.py": "from .shell import run as execute\n\ndef start(job, *, verbose=False):\n    execute('job --id=%s' % job)\n",
        "shop/core/shell.py": "import os\n\ndef run(line):\n    return os.popen(line).read()  # BAD\n"}),
    "command line argument": ("004", "import subprocess\nimport sys\n\ndef main():\n    target = sys.argv[1]\n    subprocess.run(f'du -sh {target}', shell=True)  # BAD\n\nmain()\n"),
    "argparse": ("005", "import argparse, os\nparser = argparse.ArgumentParser()\nparser.add_argument('dir')\nargs = parser.parse_args()\nos.system('ls ' + args.dir)  # BAD\n"),
    "input in a loop": ("005", "import os\nwhile True:\n    line = input('> ')\n    if not line:\n        break\n    os.system(line)  # BAD\n"),
    "a list that is joined": ("004", FLASK + "import subprocess\n@app.get('/x')\ndef x():\n    parts = ['convert']\n    parts.append(request.args['size'])\n    subprocess.call(' '.join(parts), shell=True)  # BAD\n    return ''\n"),
    "a shell started by hand": ("004", FLASK + "import subprocess\n@app.get('/x')\ndef x():\n    subprocess.run(['sh', '-c', request.args['c']])  # BAD\n    return ''\n"),
    "a method of the same class": ("005", FLASK + "import os\nfrom flask.views import MethodView\n\nclass Job(MethodView):\n    def post(self):\n        self.start(request.json['cmd'])\n        return ''\n\n    def start(self, cmd):\n        os.system(cmd)  # BAD\n"),
    "an attribute set in the constructor": ("005", {
        "job.py": "import os\n\nclass Job:\n    def __init__(self, name):\n        self.name = name\n\n    def run(self):\n        os.system('job ' + self.name)  # BAD\n",
        "views.py": FLASK + "from job import Job\n@app.get('/x')\ndef x():\n    job = Job(request.args['n'])\n    job.run()\n    return ''\n"}),
    "a sanitiser on one branch only": ("005", FLASK + "import os, shlex\n@app.get('/x')\ndef x():\n    name = request.args['n']\n    if request.args.get('quote'):\n        name = shlex.quote(name)\n    os.system('ls ' + name)  # BAD\n    return ''\n"),
    "the sanitiser of another kind": ("005", FLASK + "import html, os\n@app.get('/x')\ndef x():\n    os.system('ls ' + html.escape(request.args['n']))  # BAD\n    return ''\n"),
    "a function that is passed to a thread": ("005", FLASK + "import os, threading\n\ndef work(name):\n    line = name\n    os.system(line)  # BAD\n\n@app.get('/x')\ndef x():\n    threading.Thread(target=work, args=(request.args['n'],)).start()\n    return ''\n"),
    "an argument through a decorator": ("005", FLASK + "import functools, os\n\ndef logged(f):\n    @functools.wraps(f)\n    def wrapper(*args, **kwargs):\n        return f(*args, **kwargs)\n    return wrapper\n\n@logged\ndef go(name):\n    os.system('go ' + name)  # BAD\n\n@app.get('/x')\ndef x():\n    go(request.args['n'])\n    return ''\n"),
    "a remote shell": ("005", FLASK + "import paramiko\n@app.get('/x')\ndef x():\n    client = paramiko.SSHClient()\n    client.exec_command('ls ' + request.args['n'])  # BAD\n    return ''\n"),
    "a list of arguments with the program from outside": ("004", FLASK + "import subprocess\n@app.get('/x')\ndef x():\n    subprocess.run([request.args['program'], '-v'])  # BAD\n    return ''\n"),
    "the standard library server": ("005", "import os\nfrom http.server import BaseHTTPRequestHandler\n\nclass Handler(BaseHTTPRequestHandler):\n    def do_GET(self):\n        name = self.path\n        os.system(name)  # BAD\n"),
    # SQL
    "sql from a django view": ("007", "from django.db import connection\n\ndef find(request):\n    name = request.GET.get('name', '')\n    with connection.cursor() as cursor:\n        cursor.execute(\"SELECT * FROM users WHERE name = '%s'\" % name)  # BAD\n"),
    "sql built elsewhere": ("007", {
        "queries.py": "def by_name(name):\n    query = 'SELECT * FROM users'\n    if name:\n        query += \" WHERE name = '\" + name + \"'\"\n    return query\n",
        "views.py": FLASK + "import sqlite3\nfrom queries import by_name\n@app.get('/u')\ndef users():\n    db = sqlite3.connect('a.db')\n    return str(db.execute(by_name(request.args['name'])).fetchall())  # BAD\n"}),
    "sql in a data layer that gets only text": ("007", {
        "store/__init__.py": "from .base import fetch\n", "store/base.py": "def fetch(statement):\n    cur = pool().cursor()\n    cur.execute(statement)  # BAD\n    return cur.fetchall()\n",
        "main.py": FASTAPI + "import store\n@app.get('/items')\ndef items(order: str = 'id'):\n    return store.fetch('SELECT * FROM items ORDER BY ' + order)\n"}),
    "sqlalchemy text": ("007", FASTAPI + "from sqlalchemy import text\n@app.get('/a/{name}')\nasync def a(name: str, session=Depends(get_session)):\n    statement = text(f\"SELECT * FROM a WHERE name = '{name}'\")  # BAD\n    return await session.execute(statement)\n"),
    "a dependency of fastapi": ("007", FASTAPI + "def sorting(sort: str = 'id'):\n    return sort\n\n@app.get('/a')\ndef a(sort: str = Depends(sorting)):\n    cursor.execute('SELECT * FROM a ORDER BY ' + sort)  # BAD\n"),
    "a django url parameter": ("007", {
        "urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('t/<str:table>/', views.show)]\n", "__init__.py": "",
        "views.py": "from .db import count\n\ndef show(request, table):\n    return count(table)\n", "db.py": "from django.db import connection\n\ndef count(table):\n    c = connection.cursor()\n    c.execute(f'SELECT COUNT(*) FROM {table}')  # BAD\n"}),
    "a check of the wrong variable": ("007", FLASK + "@app.get('/a')\ndef a():\n    column, order = request.args['c'], request.args['o']\n    if order not in ('asc', 'desc'):\n        abort(400)\n    db.execute(f'SELECT * FROM a ORDER BY {column} {order}')  # BAD\n"),
    "a check that only logs": ("007", FLASK + "@app.get('/a')\ndef a():\n    column = request.args['c']\n    if column not in ('id', 'name'):\n        app.logger.warning('strange column')\n    db.execute('SELECT * FROM a ORDER BY ' + column)  # BAD\n"),
    "an annotation that flask does not check": ("007", FLASK + "@app.get('/a/<id>')\ndef a(id: int):\n    db.execute(f'SELECT * FROM a WHERE id = {id}')  # BAD\n"),
    "a pattern that is not anchored": ("007", FLASK + "import re\n@app.get('/a')\ndef a():\n    column = request.args['c']\n    if not re.match('[a-z]+', column):\n        abort(400)\n    db.execute('SELECT * FROM a ORDER BY ' + column)  # BAD\n"),
    "an error that is caught and forgotten": ("007", FLASK + "@app.get('/a')\ndef a():\n    id = request.args['id']\n    try:\n        int(id)\n    except ValueError:\n        app.logger.info('no number')\n    db.execute('SELECT * FROM a WHERE id = ' + id)  # BAD\n"),
    "sql fragments of the orm": ("007", "from django.db.models.expressions import RawSQL\n\ndef find(request):\n    return Item.objects.annotate(v=RawSQL('SELECT ' + request.GET['f'], ()))  # BAD\n"),
    # Code
    "eval of a json body": ("001", FASTAPI + "@app.post('/calc')\nasync def calc(request: Request):\n    body = await request.json()\n    return eval(body['expression'])  # BAD\n"),
    "eval through a table of a comprehension": ("001", FLASK + "@app.post('/calc')\ndef calc():\n    values = [eval(v) for v in request.form.getlist('v')]  # BAD\n    return str(values)\n"),
    "exec in a nested function": ("001", FLASK + "@app.post('/run')\ndef run():\n    code = request.get_data(as_text=True)\n    def work():\n        exec(code)  # BAD\n    work()\n    return ''\n"),
    "eval of a match subject": ("001", "import sys\nmatch sys.argv[1:]:\n    case ['calc', expression]:\n        print(eval(expression))  # BAD\n"),
    # Deserialisation
    "pickle of a cookie": ("002", FLASK + "import base64, pickle\n@app.get('/')\ndef index():\n    session = pickle.loads(base64.b64decode(request.cookies['s']))  # BAD\n    return session['name']\n"),
    "pickle from a socket": ("002", "import pickle, socket\n\ndef serve(connection):\n    data = b''\n    while chunk := connection.recv(1024):\n        data += chunk\n    return pickle.loads(data)  # BAD\n"),
    "yaml of an upload": ("003", FLASK + "import yaml\n@app.post('/c')\ndef config():\n    document = request.files['f'].read()\n    return yaml.load(document, Loader=yaml.Loader)  # BAD\n"),
    "yaml of a lambda event": ("003", "import yaml\n\ndef lambda_handler(event, context):\n    return yaml.load(event['body'], Loader=yaml.UnsafeLoader)  # BAD\n"),
    "message of a queue": ("002", "import pickle\n\ndef on_message(ch, method, properties, body):\n    job = pickle.loads(body)  # BAD\n    job.run()\n"),
    # Paths
    "download by name": ("022", FLASK + "import os\n@app.get('/d/<path:name>')\ndef download(name):\n    return send_file(os.path.join('/srv/files', name))  # BAD\n"),
    "pathlib": ("022", FASTAPI + "from pathlib import Path\nBASE = Path('/srv/files')\n@app.get('/f')\ndef f(name: str):\n    return (BASE / name).read_text()  # BAD\n"),
    "a path that is checked before it is resolved": ("022", FLASK + "import os\n@app.get('/x')\ndef x():\n    path = os.path.join('/srv/files', request.args['n'])\n    if not path.startswith('/srv/files/'):\n        abort(404)\n    return open(os.path.realpath(path)).read()  # BAD\n"),
    "upload under its own name": ("022", FLASK + "import os\n@app.post('/u')\ndef upload():\n    file = request.files['file']\n    file.save(os.path.join('/srv/uploads', file.filename))  # BAD\n    return ''\n"),
    "open in a helper with a default": ("022", {
        "a.py": FLASK + "from b import read\n@app.get('/x')\ndef x():\n    return read(name=request.args['n'])\n", "b.py": "def read(folder='/srv', name='index', mode='r'):\n    path = folder + '/' + name\n    with open(path, mode) as f:  # BAD\n        return f.read()\n"}),
    "a class based view of django": ("022", "from django.views import View\n\nclass Show(View):\n    def get(self, request):\n        name = self.kwargs['name']\n        try:\n            return open('/srv/' + name).read()  # BAD\n        except OSError:\n            return None\n"),
    "a pattern of the glob module": ("022", FLASK + "import glob\n@app.get('/g')\ndef g():\n    return str(glob.glob('/srv/' + request.args['p']))  # BAD\n"),
    # Requests to other servers
    "proxy": ("023", FLASK + "import requests\n@app.get('/p')\ndef proxy():\n    return requests.get(request.args['url'], timeout=5).text  # BAD\n"),
    "a host in the address": ("023", FASTAPI + "import httpx\n@app.get('/s/{region}')\nasync def s(region: str):\n    async with httpx.AsyncClient() as client:\n        return (await client.get(f'https://{region}.example.com/status')).json()  # BAD\n"),
    "urllib": ("023", "from urllib.request import urlopen\n\ndef preview(request):\n    address = request.GET['u']\n    if not address.startswith('http'):\n        address = 'http://' + address\n    return urlopen(address).read()  # BAD\n"),
    "a session kept in an object": ("023", {"client.py": "import requests\n\nclass Client:\n    def __init__(self):\n        self.session = requests.Session()\n\n    def fetch(self, url):\n        return self.session.get(url)  # BAD\n", "app.py": FLASK + "from client import Client\n@app.get('/x')\ndef x():\n    return Client().fetch(request.args['u']).text\n"}),
    # Templates, redirects and markup
    "template": ("008", FLASK + "@app.get('/hello')\ndef hello():\n    return render_template_string('<p>Hello ' + request.args['name'])  # BAD\n"),
    "template through jinja": ("008", "import jinja2\n\ndef lambda_handler(event, context):\n    return jinja2.Environment().from_string(event['template']).render()  # BAD\n"),
    "redirect": ("024", FLASK + "@app.get('/login')\ndef login():\n    target = request.args.get('next') or url_for('index')\n    return redirect(target)  # BAD\n"),
    "a check with the branches swapped": ("024", "from django.shortcuts import redirect\nfrom django.utils.http import url_has_allowed_host_and_scheme\n\ndef a(request):\n    target = request.GET['next']\n    if url_has_allowed_host_and_scheme(target, {'example.com'}):\n        target = '/'\n    return redirect(target)  # BAD\n"),
    "markup": ("025", "from django.utils.safestring import mark_safe\n\ndef title(request):\n    return mark_safe('<h1>' + request.GET['t'] + '</h1>')  # BAD\n"),
    "a page returned as text": ("025", FLASK + "@app.get('/hello')\ndef hello():\n    return '<p>Hello ' + request.args['name']  # BAD\n"),
}

GOOD = {
    "number in sql": ("007", FLASK + "@app.get('/a')\ndef a():\n    limit = int(request.args.get('limit', 10))\n    db.execute(f'SELECT * FROM a LIMIT {limit}')\n"),
    "parameters": ("007", "import sqlite3\nfrom flask import request\n\ndef find():\n    con = sqlite3.connect('a')\n    con.execute('SELECT * FROM a WHERE n = ?', (request.args['n'],))\n"),
    "allow-list with abort": ("007", FLASK + "@app.get('/a')\ndef a():\n    column = request.args['c']\n    if column not in ('id', 'name'):\n        abort(400)\n    db.execute('SELECT * FROM a ORDER BY ' + column)\n"),
    "allow-list with a default": ("007", FLASK + "COLUMNS = {'id', 'name'}\n@app.get('/a')\ndef a():\n    column = request.args['c']\n    column = column if column in COLUMNS else 'id'\n    db.execute('SELECT * FROM a ORDER BY ' + column)\n"),
    "fixed table": ("007", FLASK + "ORDERS = {'new': 'created DESC', 'old': 'created ASC'}\n@app.get('/a')\ndef a():\n    order = ORDERS.get(request.args['o'], 'id')\n    query = 'SELECT * FROM a ORDER BY ' + order\n    db.execute(query)\n"),
    "fixed fragments": ("007", FLASK + "@app.get('/a')\ndef a():\n    query, values = 'SELECT * FROM a', []\n    if 'name' in request.args:\n        query += ' WHERE name = ?'\n        values.append(request.args['name'])\n    db.execute(query + ' LIMIT 10', values)\n"),
    "placeholders for a list": ("007", FLASK + "@app.get('/a')\ndef a():\n    ids = request.args.getlist('id')\n    marks = ','.join('?' for _ in ids)\n    db.execute(f'SELECT * FROM a WHERE id IN ({marks})', ids)\n"),
    "query of the orm": ("007", FASTAPI + "from sqlalchemy import select\n@app.get('/a')\ndef a(name: str, session=Depends(get_session)):\n    return session.execute(select(User).where(User.name.like(name))).all()\n"),
    "table name from the caller, always fixed": ("007", {"db.py": "def _count(cursor, table):\n    cursor.execute(f'SELECT COUNT(*) FROM {table}')\n\ndef users(cursor):\n    _count(cursor, 'users')\n\ndef orders(cursor):\n    _count(cursor, 'orders')\n"}),
    "fixed table in the module": ("007", "tables = 'users'\n\ndef clear(cursor):\n    cursor.execute('DELETE FROM ' + tables)\n"),
    "fixed loop": ("007", "def clear(cursor):\n    for table in ('users', 'orders'):\n        cursor.execute(f'DELETE FROM {table}')\n"),
    "composed by psycopg": ("007", FLASK + "from psycopg2 import sql\n@app.get('/a')\ndef a():\n    cur.execute(sql.SQL('SELECT * FROM {}').format(sql.Identifier(request.args['t'])))\n"),
    "typed parameter": ("007", FASTAPI + "@app.get('/a/{id}')\ndef a(id: int):\n    cursor.execute(f'SELECT * FROM a WHERE id = {id}')\n"),
    "converted by the route": ("007", FLASK + "@app.get('/a/<int:id>')\ndef a(id):\n    cursor.execute('SELECT * FROM a WHERE id = %s' % id)\n"),
    "a table of the settings": ("007", "class Store:\n    def __init__(self, table):\n        self.table = table\n\n    def all(self, cursor):\n        cursor.execute(f'SELECT * FROM {self.table}')\n\nStore('users')\n"),
    "a pattern that allows only letters": ("007", FLASK + "import re\n@app.get('/a')\ndef a():\n    column = request.args['c']\n    if not re.fullmatch('[a-z]+', column):\n        abort(400)\n    db.execute('SELECT * FROM a ORDER BY ' + column)\n"),
    "number checked by its error": ("007", FLASK + "@app.get('/a')\ndef a():\n    id = request.args['id']\n    try:\n        int(id)\n    except ValueError:\n        abort(400)\n    db.execute('SELECT * FROM a WHERE id = ' + id)\n"),
    "executor": ("007", FLASK + "@app.get('/a')\ndef a():\n    return pipeline.execute(request.args['step'])\n"),
    "quoted": ("004", FLASK + "import shlex, subprocess\n@app.get('/a')\ndef a():\n    subprocess.run('ls ' + shlex.quote(request.args['d']), shell=True)\n"),
    "quoted by a helper": ("004", {"q.py": "from shlex import quote\n\ndef line(*words):\n    return ' '.join(quote(w) for w in words)\n", "a.py": FLASK + "import subprocess\nfrom q import line\n@app.get('/a')\ndef a():\n    subprocess.run(line('ls', request.args['d']), shell=True)\n"}),
    "list of arguments": ("004", FLASK + "import subprocess\n@app.get('/a')\ndef a():\n    subprocess.run(['ls', '--', request.args['d']])\n"),
    "fixed command by platform": ("005", "import os, sys\ncommand = 'cls' if sys.platform == 'win32' else 'clear'\n\ndef clear():\n    os.system(command)\n"),
    "fixed command in steps": ("005", "import os\n\ndef build():\n    command = 'make'\n    target = 'all'\n    command = command + ' ' + target\n    os.system(command)\n"),
    "menu": ("005", "import os\nchoice = input('1 or 2? ')\nif choice == '1':\n    command = 'ls'\nelse:\n    command = 'pwd'\nos.system(command)\n"),
    "a private helper with fixed commands": ("005", "import os\n\nclass Tool:\n    def _sh(self, line):\n        os.system(line)\n\n    def install(self):\n        self._sh('pip install x')\n        self._sh('pip check')\n"),
    "the wrong function of that name": ("005", {"a.py": FLASK + "from log import run\n@app.get('/a')\ndef a():\n    run(request.args['n'])\n    return ''\n", "log.py": "def run(text):\n    print(text)\n", "sh.py": "import os\n\ndef run(text='ls'):\n    text = 'ls'\n    os.system(text)\n"}),
    "a variable that is replaced": ("005", FLASK + "import os\n@app.get('/a')\ndef a():\n    name = request.args['n']\n    print(name)\n    name = 'fixed'\n    os.system(name)\n    return ''\n"),
    "a result that is used by nobody": ("005", FLASK + "import os\n\ndef same(value):\n    return value\n\n@app.get('/a')\ndef a():\n    same(request.args['n'])\n    line = same('ls')\n    os.system(line)\n    return ''\n"),
    "an operation from a table": ("001", FLASK + "import operator\n@app.get('/a')\ndef a():\n    return {'add': operator.add}[request.args['o']](1, 2)\n"),
    "literal_eval": ("001", FLASK + "import ast\n@app.get('/a')\ndef a():\n    return str(ast.literal_eval(request.args['v']))\n"),
    "eval of a fixed list": ("001", "values = [eval(e) for e in ('1 + 1', '2 * 2')]\n"),
    "eval after a match": ("001", "import sys\n\ndef f():\n    name = sys.argv[1]\n    match name:\n        case 'one' | 'two':\n            return eval(name)\n    return None\n"),
    "json": ("002", FLASK + "import json\n@app.post('/a')\ndef a():\n    return json.loads(request.data)['a']\n"),
    "pickle of a fixed value": ("002", "import pickle\n\ndef copy_of():\n    data = b'N.'\n    return pickle.loads(data)\n"),
    "a record that is found by its number": ("024", FLASK + "@app.get('/a')\ndef a():\n    user = User.query.filter_by(name=request.args['n']).first()\n    return redirect(user.get_absolute_url())\n"),
    "a page without data": ("025", FLASK + "@app.get('/a')\ndef a():\n    names = {'x': 'Ann'}\n    return '<p>Hello ' + names.get(request.args['n'], '')\n"),
    "a page with escaped data": ("025", FLASK + "import html\n@app.get('/a')\ndef a():\n    return f\"<p>Hello {html.escape(request.args['n'])}\"\n"),
    "a safe loader": ("003", FLASK + "import yaml\n@app.post('/a')\ndef a():\n    return yaml.load(request.data, Loader=yaml.SafeLoader)\n"),
    "only the last part of a name": ("022", FLASK + "import os\n@app.get('/a')\ndef a():\n    return open(os.path.join('/srv', os.path.basename(request.args['n']))).read()\n"),
    "secure_filename": ("022", FLASK + "import os\nfrom werkzeug.utils import secure_filename\n@app.post('/a')\ndef a():\n    f = request.files['f']\n    name = secure_filename(f.filename)\n    f.save(os.path.join('/srv', name))\n"),
    "a file that the user of a tool names": ("022", "import sys\n\nwith open(sys.argv[1]) as f:\n    print(f.read())\n"),
    "a path that is checked": ("022", FLASK + "from pathlib import Path\nBASE = Path('/srv')\n@app.get('/a')\ndef a():\n    path = (BASE / request.args['n']).resolve()\n    if not path.is_relative_to(BASE):\n        abort(404)\n    return path.read_text()\n"),
    "a fixed host": ("023", FLASK + "import requests\n@app.get('/a')\ndef a():\n    return requests.get(f\"https://api.example.com/users/{request.args['id']}\").text\n"),
    "a host from the settings": ("023", FLASK + "import requests\nfrom settings import API\n@app.get('/a')\ndef a():\n    return requests.get(API + '/users/' + request.args['id'], params={'q': request.args['q']}).text\n"),
    "posted data": ("023", FASTAPI + "import httpx\n@app.post('/a')\ndef a(body: dict):\n    return httpx.post('https://api.example.com/a', json=body).text\n"),
    "redirect to a view": ("024", FLASK + "@app.get('/a')\ndef a():\n    return redirect(url_for('user', name=request.args['n']))\n"),
    "redirect to a path of this site": ("024", FLASK + "@app.get('/a')\ndef a():\n    return redirect('/users/' + request.args['n'])\n"),
    "a target that django checks": ("024", "from django.shortcuts import redirect\nfrom django.utils.http import url_has_allowed_host_and_scheme\n\ndef a(request):\n    target = request.GET['next']\n    if not url_has_allowed_host_and_scheme(target, {'example.com'}):\n        target = '/'\n    return redirect(target)\n"),
    "a value for a template": ("008", FLASK + "@app.get('/a')\ndef a():\n    return render_template_string('<p>{{ name }}', name=request.args['name'])\n"),
    "escaped": ("025", FLASK + "from markupsafe import Markup, escape\n@app.get('/a')\ndef a():\n    return Markup('<p>') + Markup('<b>%s</b>' % escape(request.args['name']))\n"),
    "plain text": ("025", "from django.http import HttpResponse\n\ndef a(request):\n    return HttpResponse(request.GET['a'], content_type='text/plain')\n"),
}

# What goes wrong now, and why. A case that is right by now has to leave this list.
MISSED = {
    "a list of arguments with the program from outside": "a list without a shell counts as safe, and its first element is not told from the others",
}
FALSE_ALARMS = {
    "a table of the settings": "an attribute of an object can be set from anywhere, so the origin is unknown",
}


def reported(files, rule):
    """The places that a rule is reported for by the patterns alone, those with the data flow, and those of them where the flow is complete."""
    read = {}
    for name, text in files.items():
        reason, hits, flow = sast.check_python(text)
        assert reason is None, (name, reason)
        read[name] = hits, flow
    verdicts, skipped = taint.solve({name: flow for name, (_, flow) in read.items()})
    assert not skipped, skipped
    patterns = {(name, hit.line) for name, (hits, _) in read.items() for hit in hits if hit.rule == rule}
    found = [f for name, (hits, _) in read.items() for f in sast._python_findings(name, files[name], hits, verdicts.get(name, {}), []) if f["rule"] == rule]
    return patterns, {(f["file"], f["line"]) for f in found if f["confidence"] != "low"}, {(f["file"], f["line"]) for f in found if f["confidence"] == "high"}


def measure():
    wrong = {"missed": [], "falseAlarms": []}
    # Right and wrong reports, by how much of the analysis is used.
    count = {name: {"right": 0, "wrong": 0} for name in ("patternsOnly", "reported", "highConfidence")}
    start = time.perf_counter()
    for cases, is_bad in ((BAD, True), (GOOD, False)):
        for case, (rule, files) in cases.items():
            files = files if isinstance(files, dict) else {"a.py": files}
            wanted = {(name, i) for name, text in files.items() for i, line in enumerate(text.split("\n"), 1) if "# BAD" in line}
            assert bool(wanted) == is_bad, case
            answers = reported(files, f"OC-PY-{rule}")
            for name, found in zip(count, answers):
                # One case counts once, whatever the number of its lines.
                count[name]["right"] += is_bad and wanted <= found
                count[name]["wrong"] += bool(found - wanted)
            if is_bad and not wanted <= answers[1]:
                wrong["missed"].append(case)
            if answers[1] - wanted:
                wrong["falseAlarms"].append(case)
    seconds = round(time.perf_counter() - start, 3)
    result = {"positive": len(BAD), "negative": len(GOOD)}
    for name, c in count.items():
        result[name] = {"recall": round(c["right"] / len(BAD), 3), "precision": round(c["right"] / (c["right"] + c["wrong"]), 3), "falsePositiveRate": round(c["wrong"] / len(GOOD), 3)}
    return {**result, **wrong, "seconds": seconds}


class SastBenchmark(unittest.TestCase):
    def test_the_numbers_are_no_worse_than_they_were(self):
        result = measure()
        self.assertGreaterEqual(min(len(BAD), len(GOOD)), 30)
        # Both ways: a list that is out of date hides the next mistake.
        self.assertEqual((sorted(result["missed"]), sorted(result["falseAlarms"])), (sorted(MISSED), sorted(FALSE_ALARMS)), result)
        for name, recall, precision in (("reported", 0.95, 0.95), ("highConfidence", 0.83, 0.95)):
            self.assertGreaterEqual(result[name]["recall"], recall, result)
            self.assertGreaterEqual(result[name]["precision"], precision, result)


if __name__ == "__main__":
    print(json.dumps(measure(), indent=2))
