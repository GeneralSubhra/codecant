"""Where untrusted data goes in the Python files of a repository: from a source to a dangerous call, through functions and files.

extract() turns one file into plain data, for each function a graph of values and what is done with them. It runs in the
parser process. solve() then gives each function a summary: which parameters reach which sink, which reach its result, and
whether that is untrusted itself. It repeats that until nothing changes. Nothing of the repository is imported or run.
"""

import ast
import builtins
import functools
import re
import time
from collections import Counter, deque
from collections.abc import Iterable, Iterator
from typing import Any

from .sast import (
    CONSTANT_ONLY, HTTP_CALLS, MAX_DOTS, SHELL_FUNCTIONS, SQL_CALLS, UPPER_NAME, _constant_only, _first_argument, _is_constant, _jinja, _keyword, _last_name, _Names, _sql, _text_of, _yaml, snake,
)  # fmt: skip

# ponytail: Python only, because the standard library has no parser for JavaScript. An attribute of an object is one value for
# all objects of its class, and a list or dictionary is one value for all that is in it. Not followed: functions that are passed
# as values, inheritance through super(), data kept in files or a database, and `from x import *`. The upgrade path is a type inference.

# The values in one file, and how many steps the variables of its branches may take. Ordinary files of 1 MB need fewer.
MAX_NODES = 150_000
MAX_COPIES = 5_000_000
# For all files together: the values worked out, those that there are, and the seconds, which are only a second line of defence as they
# differ between computers.
MAX_WORK = 30_000_000
MAX_ALL_NODES = 2_000_000
MAX_SECONDS = 180
# How often one function is looked at again.
MAX_ROUNDS = 60
MAX_PASSES = 12
# Origins of one value, and entries in the summary of one function.
MAX_ORIGINS = 100
MAX_REACHED = 2000
MAX_LOOKUPS = 10
MAX_BASES = 20
MAX_TRACE = 10
MAX_LABEL = 80
# Of a regular expression that is looked at.
MAX_PATTERN = 1000

# Kinds of sinks, as bits. A sanitiser is good for some of them.
CODE, DATA, SHELL, SQL, TEMPLATE, XML, PATH, SSRF, REDIRECT, MARKUP = (1 << i for i in range(10))
EVERY = (1 << 10) - 1
# The same bits, moved by this much, stand for a check of which it is not known whether it is enough. A sure one has both.
DOUBT = 10
SURE = EVERY | EVERY << DOUBT
UNSURE = EVERY << DOUBT
# Of a value that went into a function which is not in the repository and not known here. What comes out may have little to do with it,
# as with the record that a database has for a number.
OPAQUE = 1 << 2 * DOUBT
# Of a value that went from one function to another.
CROSSED = OPAQUE << 1
# Whoever starts a program may choose its files and addresses, so for these only data from the network counts.
FROM_NETWORK = PATH | SSRF | REDIRECT | MARKUP | XML
# These have no pattern rule.
FLOW_RULES = {"OC-PY-022", "OC-PY-023", "OC-PY-024", "OC-PY-025"}
KIND_OF_RULE = {"OC-PY-001": CODE, "OC-PY-002": DATA, "OC-PY-005": SHELL, "OC-PY-008": TEMPLATE, "OC-PY-009": XML}

# Sources by who controls them: anyone who can reach the program, who starts it, and who configures it.
WEB, LOCAL, CONFIGURED = "web", "local", "environment"
REQUESTS = {"flask.request", "quart.request", "bottle.request"}
REQUEST_NAMES = {"request", "req", "websocket", "ws"}
REQUEST_TYPES = {"Request", "HttpRequest", "WebSocket", "HTTPConnection"}
REQUEST_DATA = set(
    "args form values json data files cookies headers query_string stream get_json get_data view_args GET POST body COOKIES META FILES query_params path_params query forms params post match_info receive_text receive_json receive_bytes".split()
)
# Of Django and Flask, whatever the file imports.
CLEAR_REQUEST_DATA = {"GET", "POST", "COOKIES", "META", "FILES", "get_json"}
FRAMEWORKS = {"django", "rest_framework", "flask", "quart", "bottle", "fastapi", "starlette", "sanic", "aiohttp", "litestar"}
# Those that turn a parameter into the type that it is annotated with, or refuse the request. Flask and Django do not.
CONVERTING = {"fastapi", "litestar"}
ROUTE_DECORATORS = {"route", "get", "post", "put", "delete", "patch", "head", "options", "websocket", "api_route", "websocket_route"}
ROUTE_CALLS = {"path", "re_path", "url", "add_url_rule", "add_api_route", "add_route", "Route", "WebSocketRoute"}
HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}
# Decorators of a method that checks the fields of its pydantic model.
VALIDATORS = {"validator", "field_validator", "root_validator", "model_validator"}
VIEW_CLASS = re.compile(r"(?:View|ViewSet|Resource|HTTPEndpoint)\Z")
# `<int:id>` of Flask and Django, and `{id:int}` of Starlette.
ADDRESS_PARAMETER = re.compile(r"<(?:(\w+)(?:\([^()<>]*\))?:)?(\w+)>|\{(\w+)(?::(\w+))?\}")
SAFE_TYPES = {"int", "float", "bool", "complex", "UUID", "UUID4", "date", "datetime", "time", "timedelta", "Decimal", "Literal", "Response", "BackgroundTasks", "HTTPResponse"}
HANDLERS = {("event", "context"): "event"}
MESSAGE = re.compile(r"(?:ch|channel),(?:method|deliver|method_frame),(?:properties|props|header|header_frame),body")

HARMLESS = {f"builtins.{name}" for name in "int float bool complex len hash id ord abs round range isinstance issubclass callable hasattr any all type".split()}
HARMLESS |= {"uuid.uuid4", "uuid.uuid1", "secrets.token_hex", "secrets.token_urlsafe", "os.getpid", "time.time"}
# Tells that a text has only letters, digits and _. One that starts with `is` in front of a variable.
WORD_METHODS = {"isalnum", "isalpha", "isdigit", "isdecimal", "isnumeric", "isidentifier"}
HARMLESS_METHODS = {name for name in dir(str) if name.startswith("is")} | {"startswith", "endswith", "count", "hexdigest"}
FIXED = {"sys.executable", "sys.platform", "os.sep", "os.linesep", "os.name", "os.curdir", "os.pardir", "os.pathsep", "os.devnull"}
SANITISERS = {
    **dict.fromkeys(["shlex.quote", "shlex.join", "pipes.quote"], SHELL),
    **dict.fromkeys(["os.path.basename", "ntpath.basename", "posixpath.basename", "werkzeug.utils.secure_filename", "werkzeug.secure_filename"], PATH),
    **dict.fromkeys(["html.escape", "markupsafe.escape", "flask.escape", "django.utils.html.escape", "django.utils.html.conditional_escape"], MARKUP),
    # Loading what the program wrote itself runs nothing new.
    **{f"{module}.dumps": DATA for module in ("pickle", "cPickle", "_pickle", "marshal", "dill")},
    **dict.fromkeys(["werkzeug.utils.safe_join", "werkzeug.security.safe_join", "flask.safe_join", "django.utils._os.safe_join"], PATH),
    # What makes an address of this site from the name of a view.
    **dict.fromkeys(["flask.url_for", "quart.url_for", "django.urls.reverse"], SSRF | REDIRECT | MARKUP),
    # It escapes `/` and `:`.
    "urllib.parse.urlencode": SSRF | REDIRECT,
    **{f"{module}.sql.{name}": SQL for module in ("psycopg", "psycopg2") for name in ("Identifier", "Literal", "Placeholder")},
    # These leave out what is dangerous, or escape it.
    **dict.fromkeys(["bleach.clean", "nh3.clean", "flask.render_template", "quart.render_template", "django.template.loader.render_to_string", "django.shortcuts.render", "django.utils.html.format_html", "django.utils.html.strip_tags"], MARKUP),
    # The finding is where the text goes in.
    "sqlalchemy.text": SQL, "sqlalchemy.sql.text": SQL,
}  # fmt: skip
# Calls that give what they get in another form, and nothing else.
PURE = {f"builtins.{name}" for name in "str repr ascii list tuple set frozenset dict sorted reversed enumerate zip map filter bytes bytearray format min max sum next iter".split()}
PURE |= {f"os.path.{name}" for name in "join abspath normpath realpath expanduser dirname split splitext relpath".split()} | {f"os.{name}" for name in ("fspath", "fsencode", "fsdecode")}
PURE |= {"pathlib.Path", "pathlib.PurePath", "json.dumps", "json.loads", "shlex.split", "textwrap.dedent", "copy.copy", "copy.deepcopy", "typing.cast", "django.shortcuts.resolve_url", "base64.b64decode", "base64.b64encode", "urllib.parse.unquote", "urllib.parse.quote"}
# Modules whose functions only change the form of what they get.
PURE_MODULES = ("base64.", "binascii.", "codecs.", "copy.", "io.", "itertools.", "json.", "textwrap.", "unicodedata.", "urllib.parse.", "zlib.", "gzip.decompress", "bz2.decompress", "re.sub", "re.split", "string.")
# Without find() and index(), which other objects have for something else, such as a search in a database.
TEXT_METHODS = {name for name in (*dir(str), *dir(bytes)) if name[0] != "_"} - {"find", "rfind", "index", "rindex"} | {"items", "keys", "values", "copy"}
LOOKUPS = {"get", "pop", "setdefault"}
MUTATORS = {"append", "extend", "insert", "add", "update", "appendleft", "write", "writelines"}
EXITS = {"sys.exit", "os._exit", "builtins.exit", "builtins.quit", "flask.abort", "quart.abort"}
FIXED_NAMES = {"__file__", "__name__", "__doc__", "__package__"}

DATABASE = re.compile(r"(?:^|_)(?:c|cu|cur|con|cnx|conn|tx|db|sql)\d?\Z|(?:cursor|connection|connect|database|session|engine|transaction|objects)\d?\Z", re.IGNORECASE)
SHELLS = {"sh", "bash", "zsh", "dash", "/bin/sh", "/bin/bash", "cmd", "cmd.exe", "powershell", "pwsh"}
# How many of the first arguments are paths.
PATH_CALLS = {
    **dict.fromkeys(["builtins.open", "io.open", "codecs.open", "aiofiles.open", "shutil.rmtree", "flask.send_file", "quart.send_file", "glob.glob", "glob.iglob"], 1),
    **{f"os.{name}": 1 for name in ("open", "remove", "unlink", "rmdir", "removedirs", "listdir", "scandir", "mkdir", "makedirs")},
    **{f"{module}.responses.FileResponse": 1 for module in ("fastapi", "starlette")},
    **dict.fromkeys(["os.rename", "os.replace", "shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree", "shutil.move"], 2),
}
PATH_METHODS = {"read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmdir", "open", "iterdir", "touch", "mkdir"}
CLIENTS = {f"0:{name}" for name in ("requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession")}
REDIRECTS = {
    *(f"{module}.redirect" for module in ("flask", "quart", "werkzeug.utils", "django.shortcuts")),
    *(f"django.http.{name}" for name in ("HttpResponseRedirect", "HttpResponsePermanentRedirect")),
    *(f"{module}.responses.RedirectResponse" for module in ("fastapi", "starlette")),
}
MARKUP_CALLS = {"markupsafe.Markup", "flask.Markup", "django.utils.safestring.mark_safe", "django.utils.safestring.SafeString", "django.http.HttpResponse", "fastapi.responses.HTMLResponse", "starlette.responses.HTMLResponse"}
# The start of an address whose host nothing that follows can change. \0 stands for a part that is not constant.
FIXED_HOST = re.compile(r"(?:(?:https?|\0)://[^/?#]+[/?#]|/[^/\\\0]|\0(?!://)[^/?#]*[/?#]|[?#])")
TAG = re.compile(r"<[a-zA-Z!/]")
PLACEHOLDER = re.compile(r"%(?:\(\w*\))?[-#0 +]*[0-9*]*(?:\.[0-9*]+)?([a-zA-Z%])")

# Checks of a value. For each kind the characters that are harmless in it, as a pattern for the others.
HARMFUL = {SHELL: re.compile(r"[^\w@%+=:,./-]"), SQL: re.compile(r"[^\w.@]"), TEMPLATE: re.compile(r"[{%$#<]"), MARKUP: re.compile(r"[<>\"'&`]"), XML: re.compile(r"[<&]"), PATH: re.compile(r"[/\\:\0]"), SSRF | REDIRECT: re.compile(r"[^\w-]")}
# A calculation without names, or a name alone.
HARMLESS_CODE = re.compile(r"[\d+*/%()., <>=-]*|\w*")
CHECKED_REDIRECT = {"django.utils.http.url_has_allowed_host_and_scheme", "django.utils.http.is_safe_url"}
CONVERSIONS = {"builtins.int", "builtins.float", "uuid.UUID"}
# These take out the parts such as `..`. pathlib has resolve() for it.
RESOLVING = {f"os.path.{name}" for name in ("realpath", "abspath", "normpath")}
SIMPLE_FLAGS = {f"re.{name}" for name in ("I", "IGNORECASE", "A", "ASCII")}
ASCII = {chr(i) for i in range(128)}
# The names of functions that look at a value, and of those that raise an exception when it is not right. Not of those about a user.
CHECK_NAME = re.compile(r"(?:^|_)(?:allow|valid|check|safe|unsafe|verif|sanit|permit|trust|secure|legal|forbid|block|ensure|within|inside)")
RAISING_NAME = re.compile(r"(?:^|_)(?:valid|check|verif|sanit|ensure|assert|require)")
ABOUT_USERS = re.compile(r"login|passw|credential|auth|user|csrf")
SAME_PATH = {"builtins.str", "pathlib.Path", "pathlib.PurePath", "os.fspath"}
CATEGORIES = {"DIGIT": str.isdigit, "SPACE": str.isspace, "WORD": lambda c: c.isalnum() or c == "_"}

Node = list
# The names that a test tells something about, with the kinds of sinks that they are then safe for.
Checked = dict[str, int]
Reference = tuple[str, bool]


class TooLarge(Exception):
    """A file has more values than MAX_NODES, or takes more than MAX_COPIES."""


# One file


class _Function:
    """The graph of a function, or of what a module does when it is imported, while it is built.

    A node is [kind, line, inputs, more]. Node 0 is a constant. The inputs come before a node, but for the variables of a loop.
    """

    def __init__(self, qual: str, outers: "tuple[_Function, ...]" = (), owner: str = "", self_name: str = ""):
        self.qual, self.outers, self.owner, self.self_name = qual, outers, owner, self_name
        self.nodes: list[Node] = [["join", 0, [], None]]
        self.env: dict[str, int] = {}
        # Every value that a name ever has, for the functions inside.
        self.assigned: dict[str, list[int]] = {}
        # The functions and classes that are defined here, by name.
        self.defined: dict[str, str] = {}
        # What a value was made by, as a reference. And the lists and the like, which others can change, with the value they started as.
        self.made: dict[int, str] = {}
        self.mutable: dict[int, int] = {}
        # Those that have a name, and those that have more than one.
        self.named: set[int] = set()
        self.aliased: set[int] = set()
        self.requests: set[str] = set()
        # Paths without parts such as `..`. And the results of a check, with what it tells when true and when false, and the values that it was about.
        self.resolved: set[int] = set()
        self.checks: dict[int, tuple[Checked, Checked, dict[str, int]]] = {}
        # The names that belong to a function around this one, or to the module.
        self.foreign: dict[str, str] = {}
        self.captured: set[str] = set()
        self.exits: list[list[dict[str, int]]] = []
        self.returns: list[int] = []
        self.sinks: list[list] = []
        self.stores: list[list] = []
        self.has_loop = False
        # Whether Flask sends the text that it returns as HTML.
        self.is_page = False
        # The keys in env of attributes such as `form.name`, by the name in front.
        self.parts: dict[str, set[str]] = {}


class _Extractor:
    def __init__(self, tree: ast.Module, names: _Names):
        self.names = names
        self.count = self.copies = 0
        self.functions: dict[str, dict] = {}
        self.classes: dict[str, list[str]] = {}
        self.routes: list[list] = []
        self.cut: set[str] = set()
        # Private names that are used as a value, so that not every call of them is known.
        self.mentions: set[str] = set()
        self.imports: dict[str, str] = {}
        # Names that a function changes outside itself.
        self.shared: set[str] = set()
        # What the attributes of a class were made by.
        self.attributes: dict[str, str] = {}
        # Of each list such as ["sh", "-c", ...], the value of the command in it.
        self.scripts: dict[int, int] = {}
        self.owner = ""
        self.waiting: deque[tuple] = deque()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                self._import(node)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                self.shared.update(node.names)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value[:1] == "_" and len(node.value) <= MAX_LABEL:
                # For getattr().
                self.mentions.add(node.value)
        module = self.f = _Function("<module>")
        self._run(module, tree.body)
        module.stores += [[f":{name}", node] for name, nodes in module.assigned.items() for node in nodes]
        self._keep(module)
        while self.waiting:
            self._function(*self.waiting.popleft())

    def result(self) -> dict:
        injected = [name for name, values in self.names.defined.items() if len(values) == 1 and _depends(values[0], None)]
        return {"injected": injected, "functions": self.functions, "classes": self.classes, "imports": self.imports, "routes": self.routes, "mentions": sorted(self.mentions), "count": self.count, "cut": sorted(self.cut)}

    def _import(self, node: ast.Import | ast.ImportFrom) -> None:
        for alias in node.names:
            if isinstance(node, ast.ImportFrom):
                self.imports[alias.asname or alias.name] = f"{node.level}:{node.module + '.' if node.module else ''}{alias.name}"
            else:
                self.imports[alias.asname or alias.name.partition(".")[0]] = f"0:{alias.name if alias.asname else alias.name.partition('.')[0]}"

    def _run(self, function: _Function, body: list[ast.stmt]) -> None:
        self.f = function
        try:
            self.block(body)
        except RecursionError:
            self.cut.add(f"the data flow in {function.qual[:MAX_LABEL]} was not followed, because it is nested too deeply")

    def _keep(self, function: _Function, **more: Any) -> None:
        if function.qual in self.functions:
            # Of several definitions, calls are of the last one.
            self.functions[f"{function.qual}#{len(self.functions)}"] = self.functions[function.qual]
        self.functions[function.qual] = {
            "nodes": function.nodes, "returns": sorted(set(function.returns)), "sinks": function.sinks, "stores": function.stores, "loop": function.has_loop,
            "params": [], "positional": 0, "rest": -1, "options": -1, "loose": [], "web": [], "route": False, "safe": {}, "kind": "", "private": False, "decorated": False, "wrapped": False, "validates": False, **more,
        }  # fmt: skip
        # The stores of a name that a function inside reads are added later, to the same list.

    # Functions and classes

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef, qual: str, owner: str, outers: tuple[_Function, ...], loose: list[int]) -> None:
        a = node.args
        params = [*a.posonlyargs, *a.args, *a.kwonlyargs, *filter(None, [a.vararg, a.kwarg])]
        names = [p.arg for p in params]
        decorators = [_last_name(d.func if isinstance(d, ast.Call) else d) for d in node.decorator_list]
        kind = "" if not owner else "static" if "staticmethod" in decorators else "class" if "classmethod" in decorators or node.name == "__new__" else "method"
        has_self = kind in ("method", "class") and bool(names)
        outer = outers[-1]
        inherited = not owner and outer.self_name not in names
        f = self.f = _Function(qual, outers, owner or (outer.owner if inherited else ""), names[0] if has_self else outer.self_name if inherited else "")
        web, converted = [], []
        defaults = dict(zip(reversed([*a.posonlyargs, *a.args]), reversed(a.defaults))) | {p: d for p, d in zip(a.kwonlyargs, a.kw_defaults) if d}
        for i, param in enumerate(params):
            value = self.node("param", param.lineno, more=i)
            if i == 0 and has_self:
                value = self.unknown()
            elif param.arg in REQUEST_NAMES or _last_name(_annotated(param.annotation)) in REQUEST_TYPES:
                f.requests.add(param.arg)
                value = self.unknown()
            elif depends := _depends(param.annotation, defaults.get(param)):
                reference, bound = self.reference(depends)
                self.routes.append([reference, {}])
                value = self.node("call", param.lineno, [0], [reference, bound, [], [], _last_name(depends)])
            elif self.names.modules & CONVERTING and _is_safe_type(param.annotation):
                converted.append(param.arg)
            else:
                web.append([i, self.reference(_annotated(param.annotation))[0]])
            if param is a.kwarg:
                # Which of the values one entry is, is not known.
                value = self.clean(value, UNSURE)
            f.env[param.arg] = value
            f.assigned[param.arg] = [value]
        body = HANDLERS.get(tuple(names[:2])) if "handler" in node.name else "body" if MESSAGE.fullmatch(",".join(names[has_self:])[:MAX_LABEL]) else None
        if body:
            f.env[body] = self.node("source", node.lineno, more=[f"the message `{body}`", WEB])
        safe, route = dict.fromkeys(converted, SURE), bool(kind == "method" and node.name in HTTP_METHODS and any(VIEW_CLASS.search(base) for base in self.classes.get(owner, [])))
        for decorator in node.decorator_list:
            address = decorator.args[0] if isinstance(decorator, ast.Call) and decorator.args and isinstance(decorator.func, ast.Attribute) else None
            if address and _last_name(decorator.func) in ROUTE_DECORATORS and isinstance(address, ast.Constant) and isinstance(address.value, str) and address.value[:1] in ("/", ""):
                route = True
                safe = _either(safe, _checked_parameters(address.value))
        f.is_page = route and bool(self.names.modules & {"flask", "quart", "bottle"})
        self._run(f, node.body)
        positional = len(a.posonlyargs) + len(a.args)
        self._keep(
            f, params=names, positional=positional, rest=names.index(a.vararg.arg) if a.vararg else -1, options=len(names) - 1 if a.kwarg else -1, web=web, route=route, safe=safe, loose=loose,
            kind="property" if owner and {"property", "cached_property"} & set(decorators) else kind,
            private=node.name[0] == "_" and node.name[-2:] != "__", decorated=bool(set(decorators) - {"staticmethod", "classmethod", "property"}),
            wrapped=bool(set(decorators) - {"staticmethod", "classmethod", *ROUTE_DECORATORS}) and not self.names.modules & CONVERTING,
            validates=bool(owner and VALIDATORS & set(decorators)),
        )  # fmt: skip

    def _define(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for decorator in node.decorator_list:
            self.eval(decorator)
        a = node.args
        params = [*a.posonlyargs, *a.args, *a.kwonlyargs]
        first = len(a.posonlyargs) + len(a.args) - len(a.defaults)
        values = [(first + i, d) for i, d in enumerate(a.defaults)] + [(len(params) - len(a.kwonlyargs) + i, d) for i, d in enumerate(a.kw_defaults) if d]
        loose = [i for i, default in values if self.eval(default)]
        qual = self._qualified(node.name)
        if not self.owner:
            self.f.defined[node.name] = qual
            self.f.env.pop(node.name, None)
        self.waiting.append((node, qual, self.owner, (*self.f.outers, self.f), loose))

    def _qualified(self, name: str) -> str:
        around = self.owner or ("" if self.f.qual == "<module>" else self.f.qual)
        return f"{around}.{name}" if around else name

    def _class(self, node: ast.ClassDef) -> None:
        for part in [*node.decorator_list, *(k.value for k in node.keywords)]:
            self.eval(part)
        qual = self._qualified(node.name)
        if not self.owner:
            self.f.defined[node.name] = qual
            self.f.env.pop(node.name, None)
        # A base that is not in the repository still tells what the class is, by its name.
        self.classes[qual] = [self.reference(base)[0] or _last_name(base) for base in node.bases[:MAX_BASES]]
        around, env = self.owner, self._copy(self.f.env)
        self.owner = qual
        self.block(node.body)
        self.f.stores += [[f":{qual}.{name}", value] for name, value in self.f.env.items() if env.get(name) != value]
        self.owner, self.f.env = around, env

    # Values

    def node(self, kind: str, line: int = 0, inputs: Iterable[int] = (), more: Any = None) -> int:
        self.count += 1
        if self.count > MAX_NODES:
            raise TooLarge
        self.f.nodes.append([kind, line, list(inputs), more])
        return len(self.f.nodes) - 1

    def unknown(self) -> int:
        return self.node("unknown")

    def join(self, *inputs: int) -> int:
        distinct = [i for i in dict.fromkeys(inputs) if i]
        return self.node("join", 0, distinct) if len(distinct) > 1 else distinct[0] if distinct else 0

    def clean(self, value: int, kinds: int) -> int:
        return self.node("clean", 0, [value], kinds) if value else 0

    def _copy(self, env: dict[str, int]) -> dict[str, int]:
        self.copies += len(env)
        if self.copies > MAX_COPIES:
            raise TooLarge
        return dict(env)

    def _merge(self, *envs: dict[str, int]) -> dict[str, int]:
        merged = self._copy(envs[0])
        # What is known about `request.args["a"]` on one way only is not known.
        for name in [name for name in merged if name[0] == "=" and any(name not in env for env in envs)]:
            del merged[name]
        for env in envs[1:]:
            for name, value in self._copy(env).items():
                if name[0] == "=" and name not in merged:
                    continue
                known = merged.get(name, value)
                if known != value:
                    joined = self.join(known, value)
                    if joined in self.f.checks:
                        # On the other way it is something else.
                        joined = self.node("join", 0, [joined])
                    merged[name] = joined
                    self._inherit(joined, known, value)
                    if known in self.f.resolved and value in self.f.resolved:
                        self.f.resolved.add(joined)
                else:
                    merged[name] = value
        return merged

    def _inherit(self, value: int, *earlier: int) -> None:
        """A value under another name is still the same object."""
        for old in earlier:
            if old in self.f.made:
                self.f.made.setdefault(value, self.f.made[old])
            if old in self.f.mutable:
                self.f.mutable.setdefault(value, self.f.mutable[old])

    def reference(self, node: ast.AST | None) -> Reference:
        """What solve() looks a name up by, and whether it is a method of an object.

        `:a.b` is in this file, `0:a.b` in the module or package a, and `1:a.b` is relative to the package of this file. Empty when nothing tells.
        """
        parts: list[str] = []
        while isinstance(node, ast.Attribute) and len(parts) < MAX_DOTS:
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return "", False
        rest = "".join(f".{part}" for part in reversed(parts))
        if parts and node.id == self.f.self_name and self.f.owner:
            if len(parts) == 1:
                return f":{self.f.owner}{rest}", True
            made = self.attributes.get(f"{self.f.owner}.{parts[-1]}", "")
            return (f"{made}{rest[len(parts[-1]) + 1 :]}", True) if _is_class_name(made) else ("", False)
        for f in (self.f, *reversed(self.f.outers)):
            if node.id in f.env or node.id in f.assigned:
                made = f.made.get(f.env.get(node.id, 0), "")
                return (f"{made}{rest}", True) if _is_class_name(made) and parts else ("", False)
            if node.id in f.defined:
                return f":{f.defined[node.id]}{rest}", False
        return (f"{self.imports[node.id]}{rest}", False) if node.id in self.imports else ("", False)

    def eval(self, node: ast.AST | None) -> int:
        if node is None:
            return 0
        if isinstance(node, (ast.Call, ast.Subscript)) and (key := self._request_key(node)) in self.f.env:
            return self.f.env[key]
        method = getattr(self, f"_{type(node).__name__}", None)
        # What is not handled below, such as a tuple, has the origins of all its parts.
        return method(node) if method else self.join(*[self.eval(child) for child in ast.iter_child_nodes(node) if isinstance(child, (ast.expr, ast.keyword))])

    def _Constant(self, node: ast.Constant) -> int:
        return 0

    def _Name(self, node: ast.Name) -> int:
        name = node.id
        if name in self.f.env and name not in self.f.foreign:
            value = self.f.env[name]
            return self.join(value, self.node("global", node.lineno, more=self._key(name))) if name in self.shared else value
        if name[0] == "_":
            self.mentions.add(name)
        for f in (self.f, *reversed(self.f.outers)):
            if name in f.defined:
                return 0
            if name in f.assigned:
                if f.outers and name not in f.captured:
                    f.captured.add(name)
                    f.stores += [[f":{f.qual}.{name}", value] for value in f.assigned[name]]
                return self.node("global", node.lineno, more=f":{f.qual + '.' if f.outers else ''}{name}")
        if name in self.imports:
            return self.node("global", node.lineno, more=self.imports[name])
        return 0 if hasattr(builtins, name) or name in FIXED_NAMES else self.unknown()

    def _key(self, name: str) -> str:
        return self.f.foreign.get(name) or f":{self.f.qual + '.' if self.f.outers else ''}{name}"

    def _is_request(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.f.requests or any(node.id in f.requests for f in self.f.outers) or self.names.dotted(node) in REQUESTS
        return self.names.dotted(node) in REQUESTS or (isinstance(node, ast.Attribute) and node.attr == "request" and _last_name(node.value) == (self.f.self_name or "self"))

    def _Attribute(self, node: ast.Attribute) -> int:
        dotted = self.names.dotted(node)
        if dotted in FIXED:
            return 0
        if dotted in ("sys.argv", "sys.stdin"):
            return self.node("source", node.lineno, more=[f"`{dotted}`", LOCAL])
        if dotted in ("os.environ", "os.environb"):
            return self.node("source", node.lineno, more=["`os.environ`", CONFIGURED])
        if self._is_request(node.value):
            is_known = dotted or self.names.modules & FRAMEWORKS or node.attr in CLEAR_REQUEST_DATA
            return self.node("source", node.lineno, more=[f"request data from `request.{node.attr}`", WEB]) if node.attr in REQUEST_DATA and is_known else self.unknown()
        if node.attr[0] == "_":
            self.mentions.add(node.attr)
        if isinstance(node.value, ast.Name) and node.value.id == self.f.self_name:
            key = f"self.{node.attr}"
            if key in self.f.env:
                return self.f.env[key]
            if node.attr == "kwargs" and any(VIEW_CLASS.search(base) for base in self.classes.get(self.f.owner, [])):
                return self.node("source", node.lineno, more=["the address of the request, `self.kwargs`", WEB])
            # Other code can set it too.
            return self.join(self.node("global", node.lineno, more=f":{self.f.owner}.{node.attr}"), self.unknown())
        if isinstance(node.value, ast.Name) and (key := f"={node.value.id}.{node.attr}") in self.f.env:
            return self.f.env[key]
        reference, bound = self.reference(node)
        if reference and not bound:
            return self.node("global", node.lineno, more=reference)
        return self.eval(node.value)

    def _Subscript(self, node: ast.Subscript) -> int:
        # The key does not become part of what is looked up, so a lookup in a fixed table is safe.
        self.eval(node.slice)
        return self.eval(node.value)

    def _Compare(self, node: ast.Compare) -> int:
        for part in (node.left, *node.comparators):
            self.eval(part)
        return 0

    def _UnaryOp(self, node: ast.UnaryOp) -> int:
        value = self.eval(node.operand)
        return 0 if isinstance(node.op, ast.Not) else value

    def _BoolOp(self, node: ast.BoolOp) -> int:
        values, names = [], {}
        for part in node.values:
            values.append(self._eval_after(part, names))
            names = _either(names, self._guards(part)[isinstance(node.op, ast.Or)])
        return self.join(*values)

    def _IfExp(self, node: ast.IfExp) -> int:
        self.eval(node.test)
        yes, no = self._guards(node.test)
        return self.join(self._eval_after(node.body, yes), self._eval_after(node.orelse, no))

    def _List(self, node: ast.expr) -> int:
        values = [self.eval(child) for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)]
        value = self.node("join", 0, [i for i in dict.fromkeys(values) if i])
        if script := _shell_script(node):
            self.scripts[id(node)] = values[script]
        self.f.mutable[value] = value
        return value

    _Dict = _Set = _List

    def _NamedExpr(self, node: ast.NamedExpr) -> int:
        value = self.eval(node.value)
        self.bind(node.target, value)
        return value

    def _Lambda(self, node: ast.Lambda) -> int:
        env = self.f.env
        self.f.env = self._copy(env)
        a = node.args
        for param in [*a.posonlyargs, *a.args, *a.kwonlyargs, *filter(None, [a.vararg, a.kwarg])]:
            self.f.env[param.arg] = self.unknown()
        value = self.eval(node.body)
        self.f.env = env
        return value

    def _comprehension(self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp) -> int:
        env = self.f.env
        self.f.env = self._copy(env)
        for generator in node.generators:
            self.bind(generator.target, self.eval(generator.iter))
            for test in generator.ifs:
                self.eval(test)
                self.f.env = self._cleaned(self.f.env, self._guards(test)[0])
        value = self.join(*[self.eval(part) for part in ([node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt])])
        self.f.env = env
        return value

    _ListComp = _SetComp = _GeneratorExp = _DictComp = _comprehension

    def _Yield(self, node: ast.Yield | ast.YieldFrom) -> int:
        self.f.returns.append(self.eval(node.value))
        return self.unknown()

    _YieldFrom = _Yield

    # Text that is put together

    def _literal(self, node: ast.AST) -> str | None:
        """The text of a constant, or of a name that is only ever that constant."""
        if isinstance(node, ast.Name):
            node = self.names.only_value(node) or (self._module_value(node) if node.id not in self.f.env else None)
        return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None

    def _module_value(self, node: ast.Name) -> ast.expr | None:
        values = self.names.defined.get(node.id, [])
        return values[0] if len(values) == 1 and node.id not in self.shared else None

    def _text(self, parts: list[ast.expr]) -> int:
        start, before, after = "", [], []
        for part in parts:
            value, text = self.eval(part), self._literal(part)
            if FIXED_HOST.match(start):
                after.append(value)
            elif start[:1] == "\0" and start[-3:] != "://":
                # The start of the address is not known here, but it is there, and mostly has the host.
                before.append(self.clean(value, (SSRF | REDIRECT) << DOUBT))
                start += "\0" if text is None else text
            else:
                before.append(value)
                start += "\0" if text is None else text
        return self.join(*before, self.clean(self.join(*after), SSRF | REDIRECT))

    def _JoinedStr(self, node: ast.JoinedStr) -> int:
        return self._text([part.value if isinstance(part, ast.FormattedValue) else part for part in node.values])

    def _BinOp(self, node: ast.BinOp) -> int:
        if not isinstance(node.op, ast.Add):
            text = self._literal(node.left) if isinstance(node.op, ast.Mod) else None
            value = self.join(self.eval(node.left), self.eval(node.right))
            return value if text is None else self._formatted(value, text, PLACEHOLDER)
        # A long sum is a deep tree.
        parts: list[ast.expr] = []
        left: ast.expr = node
        while isinstance(left, ast.BinOp) and isinstance(left.op, ast.Add):
            parts.append(left.right)
            left = left.left
        return self._text([left, *reversed(parts)])

    def _formatted(self, value: int, text: str, placeholder: re.Pattern) -> int:
        first = placeholder.search(text)
        if placeholder is PLACEHOLDER and first and all(match[1] in "dixXofFeEgG%" for match in placeholder.finditer(text)):
            # These take only a number.
            return 0
        return self.clean(value, SSRF | REDIRECT) if first and FIXED_HOST.match(text[: first.start()]) else value

    # Calls

    def _Call(self, call: ast.Call) -> int:
        func = call.func
        name = self.names.dotted(func)
        method = func.attr if isinstance(func, ast.Attribute) else ""
        # `request.json()` is itself a source.
        receiver = self.eval(func.value if not self._is_request(func.value) else func) if method else 0 if isinstance(func, ast.Name) else self.eval(func)
        args = [[self.eval(arg), isinstance(arg, ast.Starred)] for arg in call.args]
        keywords = [[k.arg, self.eval(k.value)] for k in call.keywords]
        values = [value for value, _ in args] + [value for _, value in keywords]
        made = self.f.made.get(receiver, "")
        if method and not made and isinstance(func.value, ast.Attribute) and _last_name(func.value.value) == self.f.self_name:
            made = self.attributes.get(f"{self.f.owner}.{func.value.attr}", "")
        self._find_sinks(call, name, receiver, made, dict(zip(map(id, [*call.args, *(k.value for k in call.keywords)]), values)))
        self._find_routes(call)
        value = self._result(call, name, method, receiver, args, keywords, values, made)
        if value and (name in RESOLVING or (method == "resolve" and "pathlib" in self.names.modules) or (name in SAME_PATH and call.args and self._path(call.args[0])[1])):
            value = self.node("join", 0, [value])
            self.f.resolved.add(value)
        for argument in [*call.args, *(k.value for k in call.keywords)]:
            # The function can put something into the list that it gets, or change an attribute.
            for key in self.f.parts.get(argument.id, ()) if isinstance(argument, ast.Name) else ():
                if key in self.f.env:
                    self.f.env[key] = self.clean(self.f.env.get(argument.id, 0), UNSURE)
            if isinstance(argument, ast.Name) and self.f.env.get(argument.id) in self.f.mutable and not name.startswith("builtins."):
                self._add(argument, self.unknown())
        return value

    def _result(self, call: ast.Call, name: str, method: str, receiver: int, args: list, keywords: list, values: list[int], made: str) -> int:
        line = call.func.end_lineno
        reference, bound = self.reference(call.func)
        if _is_class_name(made) and method and not reference:
            reference, bound = f"{made}.{method}", True
        if name == "builtins.input":
            return self.node("source", line, more=["`input()`", LOCAL])
        if name == "os.getenv":
            return self.node("source", line, more=["`os.getenv()`", CONFIGURED])
        if method == "parse_args" and "argparse" in self.names.modules:
            return self.node("source", line, more=["the command line, `parse_args()`", LOCAL])
        if method in ("recv", "recvfrom") and "socket" in self.names.modules:
            return self.node("source", line, more=[f"network data from `{method}()`", WEB])
        if name in HARMLESS:
            return 0
        if name in SANITISERS:
            return self.clean(self.join(*values), SANITISERS[name])
        if name in PURE or name.startswith(PURE_MODULES):
            value = self.join(*values)
            if name in ("builtins.list", "builtins.dict", "builtins.set"):
                value = self.node("join", 0, [value] if value else [])
                self.f.mutable[value] = value
            return value
        if name in ("builtins.open", "io.open"):
            # What is in a file does not come from who chose its name.
            return self.unknown()
        is_own = reference.startswith(":") or bound
        if method and not is_own and not (reference and not self._is_request_method(call.func)):
            if method in HARMLESS_METHODS:
                return 0
            if method == "urlencode":
                # Of the query of a request in Django.
                return self.clean(receiver, SSRF | REDIRECT)
            if method in ("values", "where") and values and "sqlalchemy" in self.names.modules:
                # Of its builder, which passes them as parameters. The method of a dictionary takes nothing.
                return self.clean(self.join(receiver, *values), SQL)
            if method in LOOKUPS:
                return self.join(receiver, *values[1:])
            if method == "format" and (text := self._literal(call.func.value)) is not None:
                return self._formatted(self.join(*values), text, re.compile(r"\{"))
            if method in TEXT_METHODS:
                return self.join(receiver, *values)
            if method in MUTATORS:
                self._add(call.func.value, self.join(*values))
        value = self.node("call", line, [receiver, *values], [reference, bound, args, keywords, _last_name(call.func)])
        if name.startswith("sqlalchemy.") or made.startswith("0:sqlalchemy."):
            # A statement of its builder, which passes values as parameters.
            value = self.clean(value, SQL)
            reference = reference or made
        if reference:
            self.f.made[value] = reference
        return value

    def _is_request_method(self, func: ast.Attribute) -> bool:
        """Of an imported object that holds data, such as os.environ.get and request.args.get."""
        return self.names.dotted(func).startswith(("os.environ.", "sys.argv.", "sys.stdin.", *REQUESTS))

    def _find_routes(self, call: ast.Call) -> None:
        if _last_name(call.func) not in ROUTE_CALLS:
            return
        view = _keyword(call, "view", "view_func", "endpoint", "route") or next((a for a in reversed(call.args[1:3]) if not isinstance(a, ast.Constant)), None)
        if isinstance(view, ast.Call) and _last_name(view.func) == "as_view" and isinstance(view.func, ast.Attribute):
            view = view.func.value
        reference = self.reference(view)[0]
        if reference:
            address = call.args[0].value if call.args and isinstance(call.args[0], ast.Constant) else ""
            self.routes.append([reference, _checked_parameters(address if isinstance(address, str) else "")])

    def _find_sinks(self, call: ast.Call, name: str, receiver: int, made: str, values: dict[int, int]) -> None:
        function = _last_name(call.func)
        for rule, kind, value in self._sinks(call, name, function, receiver, made, values):
            self.f.sinks.append([rule, kind, call.func.end_lineno, value, f"{name.removeprefix('builtins.') or function}()"[-MAX_LABEL:]])

    def _sinks(self, call: ast.Call, name: str, function: str, receiver: int, made: str, values: dict[int, int]) -> Iterator[tuple[str, int, int]]:
        """The rule, the kind and the value of each dangerous argument. For the rules of sast.py, in every call that one of these can report."""

        def value(node: ast.AST | None) -> int:
            return values.get(id(node), 0)

        def given(at: int, *keywords: str) -> int:
            return value(call.args[at] if len(call.args) > at else _keyword(call, *keywords))

        first = _first_argument(call)
        rule = CONSTANT_ONLY.get(name)
        if rule and (name != "builtins.compile" or any(_constant_only(call, name, self.names))) and (rule != "OC-PY-009" or "defusedxml" not in self.names.modules):
            yield rule, KIND_OF_RULE[rule], given(0, "source", "text", "string") if rule == "OC-PY-008" else value(first)
        elif any(_jinja(call, name, self.names)):
            # Only an environment that is made here is known to be one without a sandbox.
            yield "OC-PY-008", TEMPLATE, given(0, "source") if made == "0:jinja2.Environment" else self.clean(given(0, "source"), TEMPLATE << DOUBT)
        elif any(_yaml(call, name, self.names)):
            yield "OC-PY-003", DATA, value(first)
        elif function == "exec_command" and "paramiko" in self.names.modules:
            # The other computer gives it to a shell.
            yield "OC-PY-005", SHELL, given(0, "command")
        elif name in ("django.db.models.expressions.RawSQL", "django.db.models.RawSQL"):
            yield "OC-PY-007", SQL, given(0, "sql")
        elif name in SHELL_FUNCTIONS and (_is_constant(_keyword(call, "shell"), True, 1) or id(first) in self.scripts):
            yield "OC-PY-004", SHELL, self.scripts.get(id(first), value(first))
        elif function in SQL_CALLS or (name.startswith("sqlalchemy.") and function == "text"):
            target = call.func.value if isinstance(call.func, ast.Attribute) else None
            owner = _last_name(target.func if isinstance(target, ast.Call) else target) if target else ""
            if DATABASE.search(owner[-MAX_LABEL:]) or name.startswith("sqlalchemy.") or any(_sql(call, name, self.names)):
                yield "OC-PY-007", SQL, value(first)
        if name in PATH_CALLS:
            yield "OC-PY-022", PATH, self.join(*[value(a) for a in call.args[: PATH_CALLS[name]]], value(_keyword(call, "file", "path", "path_or_file", "src", "dst")))
        elif not name and function in PATH_METHODS and "pathlib" in self.names.modules:
            yield "OC-PY-022", PATH, receiver
        elif not name and function in ("glob", "rglob") and "pathlib" in self.names.modules:
            yield "OC-PY-022", PATH, given(0, "pattern")
        elif not name and function == "save" and len(call.args) + len(call.keywords) < 3 and self.names.modules & {"flask", "quart", "werkzeug"}:
            yield "OC-PY-022", PATH, given(0, "dst")
        elif name in ("urllib.request.urlopen", "urllib.request.urlretrieve"):
            yield "OC-PY-023", SSRF, given(0, "url")
        elif function in HTTP_CALLS and (name.rpartition(".")[0] in ("requests", "httpx") or made in CLIENTS):
            yield "OC-PY-023", SSRF, given(function in ("request", "stream"), "url")
        elif name in REDIRECTS:
            yield "OC-PY-024", REDIRECT, given(0, "location", "to", "redirect_to", "url")
        elif name in MARKUP_CALLS and not _keyword(call, "content_type"):
            yield "OC-PY-025", MARKUP, given(0, "content", "object", "s")

    # Statements

    def block(self, statements: list[ast.stmt]) -> bool:
        """True when what follows the block is never reached from its end."""
        return any(self.statement(statement) for statement in statements)

    def statement(self, node: ast.stmt) -> bool:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._define(node)
        elif isinstance(node, ast.ClassDef):
            self._class(node)
        elif isinstance(node, ast.Return):
            value = self.eval(node.value)
            self.f.returns.append(value)
            if self.f.is_page and value and self._is_markup(node.value):
                self.f.sinks.append(["OC-PY-025", MARKUP, node.lineno, value, "the page that is returned"])
            return True
        elif isinstance(node, ast.Raise):
            self.eval(node.exc)
            return True
        elif isinstance(node, (ast.Break, ast.Continue)):
            if self.f.exits:
                self.f.exits[-1].append(self._copy(self.f.env))
            return True
        elif isinstance(node, ast.Assign):
            self._assign(node)
        elif isinstance(node, ast.AnnAssign):
            if node.value:
                self.bind(node.target, self.eval(node.value))
        elif isinstance(node, ast.AugAssign):
            self.bind(node.target, self.join(self.eval(node.target), self.eval(node.value)))
        elif isinstance(node, ast.If):
            return self._if(node)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            self._loop(node)
        elif isinstance(node, (ast.Try, ast.TryStar)):
            return self._try(node)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                value = self.eval(item.context_expr)
                if item.optional_vars:
                    self.bind(item.optional_vars, value)
            return self.block(node.body)
        elif isinstance(node, ast.Match):
            return self._match(node)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for name in node.names:
                around = next((f for f in reversed(self.f.outers[1:]) if name in f.assigned), None) if isinstance(node, ast.Nonlocal) else None
                self.f.foreign[name] = f":{around.qual + '.' if around else ''}{name}"
        elif isinstance(node, ast.Expr):
            self.eval(node.value)
            self._convert(node.value)
            return isinstance(node.value, ast.Call) and (self.names.dotted(node.value.func) in EXITS or _last_name(node.value.func) == "abort")
        elif isinstance(node, ast.Assert):
            # Not a guard: python -O leaves it out.
            self.eval(node.test)
        return False

    def _is_markup(self, node: ast.expr | None) -> bool:
        """Whether a text that is put together has a tag in one of its constant parts."""
        if isinstance(node, ast.Name):
            node = self.names.only_value(node)
        return isinstance(node, (ast.BinOp, ast.JoinedStr, ast.Call)) and bool(TAG.search(_text_of(node)))

    def _assign(self, node: ast.Assign) -> None:
        target = node.targets[0]
        if len(node.targets) == 1 and isinstance(target, (ast.Tuple, ast.List)) and isinstance(node.value, (ast.Tuple, ast.List)) and len(target.elts) == len(node.value.elts) and not any(isinstance(e, ast.Starred) for e in [*target.elts, *node.value.elts]):
            for element, value in zip(target.elts, [self.eval(e) for e in node.value.elts]):
                self.bind(element, value)
            return
        value = self.eval(node.value)
        self._convert(node.value)
        call = node.value.value if isinstance(node.value, ast.Await) else node.value
        if isinstance(target, ast.Tuple) and isinstance(call, ast.Call) and self.names.dotted(call.func) not in PURE and self.reference(call.func)[0]:
            # Which of the values that a function gives has the data is not known.
            value = self.clean(value, UNSURE)
        yes, no = self._guards(node.value) if not isinstance(node.value, (ast.Name, ast.Attribute)) else ({}, {})
        if yes or no:
            # `ok = is_fine(x)`, for a test of `ok` later on.
            value = self.node("join", 0, [value] if value else [])
            self.f.checks[value] = yes, no, {name: self.f.env[name] for name in sorted({*yes, *no} & self.f.env.keys())}
        for target in node.targets:
            self.bind(target, value)

    def bind(self, target: ast.expr, value: int) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self.bind(element, value)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, value)
        elif isinstance(target, ast.Name):
            step = self._step(target, value, target.id)
            if root := self.f.mutable.get(step):
                (self.f.aliased if root in self.f.named else self.f.named).add(root)
            self.f.requests.discard(target.id)
            self._forget(target.id)
            self.f.env[target.id] = step
            if target.id in self.f.foreign:
                self.f.stores.append([self.f.foreign[target.id], step])
            elif not self.owner:
                self.f.assigned.setdefault(target.id, []).append(step)
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == self.f.self_name:
            step = self._step(target, value, f"self.{target.attr}")
            self.f.env[f"self.{target.attr}"] = step
            self.f.stores.append([f":{self.f.owner}.{target.attr}", step])
            if step in self.f.made:
                self.attributes[f"{self.f.owner}.{target.attr}"] = self.f.made[step]
        else:
            self.eval(target.slice if isinstance(target, ast.Subscript) else None)
            self._add(target, value)
            if isinstance(target, ast.Attribute) and (key := self._key_of(target)):
                self.f.env[key] = value

    def _step(self, target: ast.expr, value: int, name: str) -> int:
        step = self.node("step", target.lineno, [value], f"assigned to `{name[:MAX_LABEL]}`") if value else 0
        self._inherit(step, value)
        if value in self.f.resolved:
            self.f.resolved.add(step)
        if value in self.f.checks:
            self.f.checks[step] = self.f.checks[value]
        return step

    def _convert(self, node: ast.expr) -> None:
        """After int(x) went well x is the text of a number. Where an exception is caught, the values from before still count."""
        if isinstance(node, ast.Await):
            node = node.value
        if isinstance(node, ast.Call) and node.args and self.names.dotted(node.func) in CONVERSIONS and (name := self._key_of(node.args[0])) in self.f.env:
            self.f.env[name] = self.clean(self.f.env[name], SURE)
        for name, kinds in self._unknown_check(node, RAISING_NAME).items():
            if name in self.f.env:
                self.f.env[name] = self.clean(self.f.env[name], kinds)

    def _add(self, node: ast.expr, value: int) -> None:
        """Make a value one of those in a list, a dictionary or an object, which keeps what it has."""
        target = node
        while isinstance(node, (ast.Subscript, ast.Attribute)) and not (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == self.f.self_name):
            node = node.value
        key = node.id if isinstance(node, ast.Name) else f"self.{node.attr}" if isinstance(node, ast.Attribute) else ""
        if not key or not value:
            return
        is_module = isinstance(target, ast.Attribute) and target.value is node and key not in self.f.env and not any(key in f.assigned for f in self.f.outers)
        if self.f.env.get(key) not in self.f.mutable and not is_module:
            # What is read later on from an object that others made can be any other part of it.
            value = self.clean(value, OPAQUE)
        if key in self.f.env:
            old = self.f.env[key]
            new = self.f.env[key] = self.join(old, self.node("step", target.lineno, [value], f"put into `{key[:MAX_LABEL]}`"))
            self._inherit(new, old)
            if (root := self.f.mutable.get(old)) in self.f.aliased:
                self.f.env.update({name: new for name, known in self._copy(self.f.env).items() if self.f.mutable.get(known) == root})
            if isinstance(node, ast.Name):
                self.f.assigned.setdefault(key, []).append(new)
        if isinstance(node, ast.Attribute):
            self.f.stores.append([f":{self.f.owner}.{node.attr}", value])
        elif key not in self.f.env:
            for f in reversed(self.f.outers):
                if key in f.assigned:
                    self.f.stores.append([f":{f.qual + '.' if f.outers else ''}{key}", value])
                    return
            if reference := self.reference(target)[0]:
                # A variable of another module.
                self.f.stores.append([reference, value])

    def _if(self, node: ast.If) -> bool:
        self.eval(node.test)
        yes, no = self._guards(node.test)
        before = self.f.env
        self.f.env = self._cleaned(before, yes)
        body_ends, body = self.block(node.body), self.f.env
        self.f.env = self._cleaned(before, no)
        else_ends = self.block(node.orelse)
        if else_ends:
            self.f.env = body
        elif not body_ends:
            self.f.env = self._merge(body, self.f.env)
        if body_ends != else_ends:
            self.f.env = self._cleaned(self.f.env, self._looked_up(node.test))
        return body_ends and else_ends

    def _looked_up(self, test: ast.expr) -> Checked:
        """The names whose value went into a call whose answer is tested, such as `user = find(name)` and `if not user: return`."""
        inputs = [(self.f.env.get(name.id, 0), False) for name in ast.walk(test) if isinstance(name, ast.Name)][:MAX_DOTS]
        seen = set(inputs)
        for at, is_in_call in inputs:
            kind, _, before, more = self.f.nodes[at]
            is_in_call = is_in_call or (kind == "call" and not ABOUT_USERS.search(snake(more[4]).lower()))
            # ponytail: only what is near. The whole graph for each `if` would take too long in a large function.
            new = [i for i in dict.fromkeys((i, is_in_call) for i in before) if i not in seen] if len(inputs) < 200 else []
            seen.update(new)
            inputs += new
        found = {at for at, is_in_call in inputs if is_in_call and at}
        return {name: UNSURE for name, at in self.f.env.items() if at in found}

    def _loop(self, node: ast.For | ast.AsyncFor | ast.While) -> None:
        f = self.f
        f.has_loop = True
        values = self.eval(node.iter) if not isinstance(node, ast.While) else 0
        used = {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}
        self.copies += len(used)
        for name in [name for name in f.parts if name in used]:
            self._forget(name)
        # What a variable is at the start of each round: added to below, when its value at the end of a round is known.
        starts = {name: self.node("join", 0, [value]) for name, value in f.env.items() if name in used or name.startswith("self.")}
        for name, start in starts.items():
            self._inherit(start, f.env[name])
        f.env = self._copy(f.env) | starts
        before = f.env
        f.exits.append([])
        yes: Checked = {}
        no: Checked = {}
        if isinstance(node, ast.While):
            self.eval(node.test)
            yes, no = self._guards(node.test)
            f.env = self._cleaned(before, yes)
        else:
            f.env = self._copy(before)
            self.bind(node.target, values)
        ends = [] if self.block(node.body) else [f.env]
        exits = f.exits.pop()
        for name, start in starts.items():
            f.nodes[start][2] += [i for i in dict.fromkeys(env.get(name, 0) for env in [*ends, *exits]) if i and i not in (start, *f.nodes[start][2])]
        # The names that were there before have their values of all rounds, the others that of the last one.
        f.env = {**(ends[0] if ends else {}), **self._cleaned(before, no)}
        if exits:
            f.env = self._merge(f.env, *exits)
        self.block(node.orelse)

    def _try(self, node: ast.Try) -> bool:
        before = self.f.env
        self.f.env = self._copy(before)
        ends = self.block(node.body)
        # Something can go wrong at any place in it.
        start = self._merge(before, self.f.env)
        ends = ends or self.block(node.orelse)
        envs = [] if ends else [self.f.env]
        for handler in node.handlers:
            self.f.env = self._copy(start)
            if handler.name:
                self.f.env[handler.name] = self.unknown()
            if not self.block(handler.body):
                envs.append(self.f.env)
        self.f.env = self._merge(*envs) if envs else start
        return self.block(node.finalbody) or not envs

    def _match(self, node: ast.Match) -> bool:
        subject = self.eval(node.subject)
        before, envs, is_complete = self.f.env, [], False
        for case in node.cases:
            values = case.pattern.patterns if isinstance(case.pattern, ast.MatchOr) else [case.pattern]
            is_fixed = isinstance(node.subject, ast.Name) and all(isinstance(value, ast.MatchValue) and isinstance(value.value, ast.Constant) for value in values)
            self.f.env = self._cleaned(before, {node.subject.id: SURE} if is_fixed else {})
            for part in ast.walk(case.pattern):
                name = part.rest if isinstance(part, ast.MatchMapping) else getattr(part, "name", None)
                if name:
                    self.bind(ast.copy_location(ast.Name(name, ast.Store()), case.pattern), subject)
            self.eval(case.guard)
            is_complete = is_complete or (isinstance(case.pattern, ast.MatchAs) and not case.pattern.pattern and not case.guard)
            if not self.block(case.body):
                envs.append(self.f.env)
        envs += [] if is_complete else [before]
        self.f.env = self._merge(*envs) if envs else before
        return not envs

    # Guards

    def _eval_after(self, node: ast.expr, names: Checked) -> int:
        """The value of an expression that is only looked at when a check went well."""
        env = self.f.env
        before = {name: env[name] for name in sorted(names & env.keys())}
        after = {name: self.clean(value, names[name]) for name, value in before.items()}
        env.update(after)
        value = self.eval(node)
        env.update({name: before[name] for name in after if env.get(name) == after[name]})
        return value

    def _cleaned(self, env: dict[str, int], names: Checked) -> dict[str, int]:
        env = self._copy(env)
        for name in sorted(names & env.keys()):
            env[name] = self.clean(env[name], names[name])
        return env

    def _request_key(self, node: ast.AST) -> str:
        """A key for an expression such as `request.args.get("next")`, which gives the same each time."""
        inner = node
        for _ in range(3):
            if isinstance(inner, (ast.Call, ast.Subscript)):
                inner = inner.func if isinstance(inner, ast.Call) else inner.value
            if isinstance(inner, ast.Attribute):
                if self._is_request(inner.value):
                    values = [node.slice] if isinstance(node, ast.Subscript) else [*node.args, *(k.value for k in node.keywords)]
                    return f"={ast.dump(node)}" if len(values) < MAX_DOTS and all(isinstance(value, ast.Constant) for value in values) else ""
                inner = inner.value
        return ""

    def _key_of(self, node: ast.AST | None) -> str:
        """The name of a variable or an attribute in the environment, or nothing. Also a key for data that is read from a request in place."""
        if isinstance(node, ast.NamedExpr):
            node = node.target
        if isinstance(node, (ast.Call, ast.Subscript)):
            if (key := self._request_key(node)) and key not in self.f.env:
                self.f.env[key] = self.eval(node)
            return key
        if isinstance(node, ast.Name):
            return node.id
        if not isinstance(node, ast.Attribute) or not isinstance(node.value, ast.Name):
            return ""
        if node.value.id == self.f.self_name:
            return f"self.{node.attr}"
        if node.value.id not in self.f.env:
            return ""
        key = f"={node.value.id}.{node.attr}"
        if key not in self.f.env:
            self.f.env[key] = self.eval(node)
            self.f.parts.setdefault(node.value.id, set()).add(key)
        return key

    def _forget(self, name: str) -> None:
        """What is known of the attributes of a variable no longer counts when it can have changed."""
        for key in self.f.parts.pop(name, ()):
            self.f.env.pop(key, None)

    def _path(self, node: ast.AST | None) -> tuple[str, bool]:
        """The variable that a path is in, and whether the path is without parts such as `..` where it is looked at."""
        is_resolved = False
        for _ in range(MAX_LOOKUPS):
            if not isinstance(node, ast.Call):
                break
            if isinstance(node.func, ast.Attribute) and node.func.attr == "resolve":
                node, is_resolved = node.func.value, True
            elif node.args and (name := self.names.dotted(node.func)) in RESOLVING | SAME_PATH:
                node, is_resolved = node.args[0], is_resolved or name in RESOLVING
            else:
                break
        name = self._key_of(node)
        return name, is_resolved or self.f.env.get(name) in self.f.resolved

    def _is_from_outside(self, *nodes: ast.expr | None) -> bool:
        """Whether a visitor has a say in what a value is compared with, as far as this function tells."""
        waiting = [self.f.env[name.id] for node in nodes if node for name in ast.walk(node) if isinstance(name, ast.Name) and name.id in self.f.env]
        if any(self._is_request(part) for node in nodes if node for part in ast.walk(node)):
            return True
        seen = set()
        while waiting:
            value = waiting.pop()
            if value not in seen:
                seen.add(value)
                if self.f.nodes[value][0] == "source":
                    return True
                waiting += self.f.nodes[value][2]
        self.copies += len(seen)
        return False

    def _pattern(self, node: ast.AST | None, depth: int = 0) -> tuple[str | None, bool]:
        """The text of a regular expression, and whether it is without options that this cannot read."""
        if isinstance(node, ast.Call) and self.names.dotted(node.func) == "re.compile" and node.args:
            flags = [*node.args[1:], *(k.value for k in node.keywords)]
            return self._literal(node.args[0]), all(self.names.dotted(flag) in SIMPLE_FLAGS for flag in flags)
        if isinstance(node, ast.Name) and not depth:
            value = self.names.only_value(node) if node.id in self.f.env else self._module_value(node)
            if isinstance(value, ast.Call):
                return self._pattern(value, 1)
        return self._literal(node) if node else None, True

    def _checking_call(self, call: ast.Call) -> Checked:
        """What a call such as re.fullmatch(...) tells about its argument when it gives something true."""
        name, func = self.names.dotted(call.func), call.func
        if isinstance(func, ast.Attribute) and func.attr in WORD_METHODS and (key := self._key_of(func.value)):
            return {key: _matched_kinds(r"\w+", True, True)}
        if name in CHECKED_REDIRECT:
            key = self._key_of(call.args[0] if call.args else _keyword(call, "url"))
            return {key: REDIRECT | REDIRECT << DOUBT} if key else {}
        if not isinstance(func, ast.Attribute):
            return {}
        if func.attr in ("fullmatch", "match") and call.args:
            pattern, subject, flags = (func.value, call.args[0], call.args[1:]) if name not in ("re.match", "re.fullmatch") else (call.args[0], call.args[1] if len(call.args) > 1 else _keyword(call, "string"), [*call.args[2:], *filter(None, [_keyword(call, "flags")])])
            key, (text, is_simple) = self._key_of(subject), self._pattern(pattern)
            if not key or (text is None and not name):
                return {}
            is_simple = is_simple and all(self.names.dotted(flag) in SIMPLE_FLAGS for flag in flags)
            kinds = _matched_kinds(text, func.attr == "fullmatch", is_simple)
            return {key: kinds} if kinds else {}
        if func.attr in ("startswith", "is_relative_to") and call.args:
            key, is_resolved = self._path(func.value)
            if key and is_resolved and not self._is_from_outside(*call.args):
                text = self._literal(call.args[0])
                # /srv/files is also the start of /srv/files-of-others.
                is_sure = func.attr == "is_relative_to" or text is None or text.endswith(("/", "\\"))
                return {key: PATH * is_sure | PATH << DOUBT}
        return {}

    def _unknown_check(self, call: ast.expr, names: re.Pattern) -> Checked:
        """The arguments of a function that has the name of a check, but cannot be read here. That makes a finding less certain, not wrong."""
        if not isinstance(call, ast.Call) or self.names.dotted(call.func).startswith("re.") or self.names.dotted(call.func) in CHECKED_REDIRECT:
            return {}
        name = snake(_last_name(call.func)).lower()
        if not names.search(name) or ABOUT_USERS.search(name):
            return {}
        return {key: UNSURE for argument in [*call.args, *(k.value for k in call.keywords)] if (key := self._path(argument)[0])}

    def _is_common_path(self, node: ast.expr, other: ast.expr) -> str:
        """The variable x in `os.path.commonpath([x, base]) == base`, when x is resolved."""
        if not isinstance(node, ast.Call) or self.names.dotted(node.func) != "os.path.commonpath" or not node.args or not isinstance(node.args[0], (ast.List, ast.Tuple)):
            return ""
        paths = [self._path(path) for path in node.args[0].elts]
        base = self._path(other)[0]
        return next((name for name, is_resolved in paths if name and is_resolved and name != base and not self._is_from_outside(other)), "")

    def _guards(self, test: ast.expr) -> tuple[Checked, Checked]:
        """What is known about names when the test is true, and what when it is false."""
        if isinstance(test, ast.NamedExpr):
            return self._guards(test.value)
        if isinstance(test, ast.Call):
            # Whether true means good is not known of the others.
            unknown = self._unknown_check(test, CHECK_NAME)
            return _either(self._checking_call(test), unknown), unknown
        if isinstance(test, ast.Name) and (check := self.f.checks.get(self.f.env.get(test.id, 0))):
            yes, no, values = check
            is_same = all(self.f.env.get(name) == value for name, value in values.items())
            return (yes, no) if is_same else ({}, {})
        if isinstance(test, (ast.Name, ast.Attribute)) and (name := self._key_of(test)):
            # Nothing is dangerous that is empty or None.
            return {}, {name: SURE}
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self._guards(test.operand)[::-1]
        if isinstance(test, ast.BoolOp):
            sides = [self._guards(value) for value in test.values]
            yes, no = [side[0] for side in sides], [side[1] for side in sides]
            return (functools.reduce(_either, yes), functools.reduce(_both, no)) if isinstance(test.op, ast.And) else (functools.reduce(_both, yes), functools.reduce(_either, no))
        if not isinstance(test, ast.Compare) or len(test.ops) != 1:
            return {}, {}
        left, op, other = test.left, test.ops[0], test.comparators[0]
        names: Checked = {}
        if isinstance(op, (ast.Is, ast.IsNot)) and _is_constant(other, None):
            # `re.fullmatch(...) is None`
            yes, no = self._guards(left)
            return (yes, no) if isinstance(op, ast.IsNot) else (no, yes)
        if isinstance(op, (ast.Eq, ast.NotEq)):
            if name := self._is_common_path(left, other) or self._is_common_path(other, left):
                names = {name: PATH | PATH << DOUBT}
            elif isinstance(other, ast.Constant) and (name := self._key_of(left)):
                names = {name: SURE}
        elif isinstance(op, (ast.In, ast.NotIn)) and self._is_fixed_list(other) and (name := self._key_of(left)):
            names = {name: SURE}
        if not names and isinstance(op, (ast.Eq, ast.NotEq, ast.In, ast.NotIn)) and (name := self._key_of(left)) and not isinstance(other, ast.Constant) and not self._is_from_outside(other):
            # One of a list that is made at run time, such as the files in a folder.
            names = {name: UNSURE}
        return (names, {}) if isinstance(op, (ast.Eq, ast.In)) else ({}, names)

    def _is_fixed_list(self, node: ast.AST | None, is_named: bool = False) -> bool:
        if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
            return all(isinstance(element, ast.Constant) for element in (node.keys if isinstance(node, ast.Dict) else node.elts))
        if isinstance(node, ast.Call):
            if self.names.dotted(node.func) in ("builtins.set", "builtins.frozenset", "builtins.tuple", "builtins.list"):
                return len(node.args) == 1 and self._is_fixed_list(node.args[0], is_named)
            return isinstance(node.func, ast.Attribute) and node.func.attr == "keys" and self._is_fixed_list(node.func.value, is_named)
        if UPPER_NAME.fullmatch(_last_name(node)):
            return True
        if is_named or not isinstance(node, ast.Name):
            return False
        value = self.names.only_value(node) if node.id in self.f.env else self._module_value(node)
        return self._is_fixed_list(value, True)


def _either(a: Checked, b: Checked) -> Checked:
    """What two checks tell when both went well."""
    return a | {name: a.get(name, 0) | kinds for name, kinds in b.items()}


def _both(a: Checked, b: Checked) -> Checked:
    """What two checks tell when only one of them went well."""
    return {name: a[name] & b[name] for name in a if name in b and a[name] & b[name]}


def _characters(parsed: Iterable) -> set[str]:
    """The ASCII characters that a regular expression can take from a text, from its parsed form."""
    found: set[str] = set()
    for op, value in parsed:
        name = str(op)
        if name in ("LITERAL", "NOT_LITERAL"):
            found |= {chr(value)} if name == "LITERAL" else ASCII - {chr(value)}
        elif name == "ANY":
            found |= ASCII
        elif name == "RANGE":
            found |= {c for c in ASCII if value[0] <= ord(c) <= value[1]}
        elif name == "CATEGORY":
            kind = str(value).removeprefix("CATEGORY_")
            matches = CATEGORIES[kind.removeprefix("NOT_")]
            found |= {c for c in ASCII if matches(c) != kind.startswith("NOT_")}
        elif name == "IN":
            is_negated = str(value[0][0]) == "NEGATE"
            inside = _characters(value[is_negated:])
            found |= ASCII - inside if is_negated else inside
        elif name == "BRANCH":
            found |= set().union(*map(_characters, value[1]))
        elif name in ("SUBPATTERN", "MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            found |= _characters(value[-1])
        elif name == "ATOMIC_GROUP":
            found |= _characters(value)
        elif name not in ("AT", "ASSERT", "ASSERT_NOT", "GROUPREF"):
            raise ValueError(name)
    return found


def _takes_one(op: Any, value: Any) -> bool:
    """Whether a part of a regular expression always takes a character."""
    if str(op) in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
        return value[0] > 0 and len(value[2]) == 1 and str(value[2][0][0]) in ("LITERAL", "IN")
    return str(op) in ("LITERAL", "IN")


def _matched_kinds(text: str | None, is_full: bool, is_simple: bool) -> int:
    """The kinds of sinks that a text is safe for when it matches a pattern, and those where that is not certain."""
    if text is None or not is_simple or len(text) > MAX_PATTERN:
        return EVERY << DOUBT
    try:
        parsed = re._parser.parse(text)
        items = list(parsed)
        # The \n that `$` allows at the end does not add to what an attacker can do.
        if not is_full and not (items and str(items[-1][0]) == "AT" and str(items[-1][1]) in ("AT_END", "AT_END_STRING")):
            return 0
        if parsed.state.flags & ~(re.IGNORECASE | re.ASCII | re.UNICODE | re.VERBOSE):
            return EVERY << DOUBT
        characters = "".join(sorted(_characters(items)))
        # Not tried out: matching can take forever.
        can_go_up = "." in characters and not any("." not in _characters([item]) for item in items if _takes_one(*item))
    except (re.error, ValueError, OverflowError, RecursionError, KeyError):
        return EVERY << DOUBT
    kinds = sum(kind for kind, harmful in HARMFUL.items() if not harmful.search(characters) and not (kind == PATH and can_go_up))
    if HARMLESS_CODE.fullmatch(characters):
        kinds |= CODE
    start = "".join(chr(value) if str(op) == "LITERAL" else "\0" for op, value in items if str(op) != "AT")
    if FIXED_HOST.match(start.partition("\0")[0]):
        kinds |= SSRF | REDIRECT
    return kinds | EVERY << DOUBT


def _is_class_name(reference: str) -> bool:
    """Whether what a value was made by looks like a class, so that methods of the value are those of the class."""
    return reference.rpartition(".")[2].rpartition(":")[2][:1].isupper()


def _shell_script(node: ast.expr) -> int:
    """The index of the command in ["sh", "-c", command, ...], or 0. What follows it are parameters of the command."""
    if not isinstance(node, ast.List) or not node.elts or not _is_constant(node.elts[0], *SHELLS):
        return 0
    return next((i for i in (2, 3) if i < len(node.elts) and _is_constant(node.elts[i - 1], "-c", "/c", "-lc", "-Command")), 0)


def _annotated(node: ast.AST | None) -> ast.AST | None:
    """The type in an annotation, without `| None`, Optional and Annotated."""
    for _ in range(MAX_LOOKUPS):
        if isinstance(node, ast.BinOp):
            node = node.right if _is_constant(node.left, None) else node.left
        elif isinstance(node, ast.Subscript) and _last_name(node.value) in ("Optional", "Annotated"):
            node = node.slice.elts[0] if isinstance(node.slice, ast.Tuple) and node.slice.elts else node.slice
        else:
            break
    return node


def _is_safe_type(annotation: ast.AST | None) -> bool:
    """True for a type whose values cannot hold an attack."""
    node = _annotated(annotation)
    return _last_name(node.value if isinstance(node, ast.Subscript) else node) in SAFE_TYPES


def _depends(annotation: ast.expr | None, default: ast.expr | None) -> ast.expr | None:
    """The function that FastAPI calls for the value of a parameter."""
    metadata = annotation.slice.elts[1:] if isinstance(annotation, ast.Subscript) and _last_name(annotation.value) == "Annotated" and isinstance(annotation.slice, ast.Tuple) else []
    return next((call.args[0] for call in [default, *metadata] if isinstance(call, ast.Call) and _last_name(call.func) in ("Depends", "Security") and call.args), None)


def _checked_parameters(address: str) -> dict[str, int]:
    """The parameters in the address of a route, with the kinds of sinks that they are safe for."""
    found = {}
    for match in ADDRESS_PARAMETER.finditer(address):
        kind = match[1] or match[4]
        # Without a kind it is one part of the address, which has no slash. It can still be `..`.
        found[match[2] or match[3]] = SURE if kind in ("int", "float", "uuid") else _matched_kinds(r"[\w-]+", True, True) if kind == "slug" else PATH << DOUBT if kind in (None, "str", "string") else 0
    return found


def extract(tree: ast.Module, names: _Names) -> dict:
    """What solve() needs of a file, as plain data. Only {"cut": [the reason]} when there is too much of it."""
    try:
        return _Extractor(tree, names).result()
    except TooLarge:
        return {"cut": ["the data flow was not followed, because the file has too many values"]}
    except RecursionError:
        return {"cut": ["the data flow was not followed, because the file is nested too deeply"]}


# All files

Place = tuple[str, str]
# ("source", file, line, label, who controls it), ("param", index) or UNKNOWN.
Origin = tuple
Step = tuple[str, int, str]
# An origin, with the kinds of sinks it was made safe for, and the way it came.
Value = dict[tuple[Origin, int], tuple[Step, ...]]

UNKNOWN: Origin = ("unknown",)
OF_UNKNOWN: Value = {(UNKNOWN, 0): ()}


def _cut_trace(steps: tuple[Step, ...]) -> tuple[Step, ...]:
    """At most MAX_TRACE steps, the first and the last ones, without a repeat."""
    steps = tuple(dict.fromkeys(steps))
    return steps if len(steps) <= MAX_TRACE else steps[:4] + steps[4 - MAX_TRACE :]


class _OutOfWork(Exception):
    """solve() took more than MAX_WORK or MAX_SECONDS."""


class _Solver:
    def __init__(self, files: dict[str, dict]):
        self.files = files
        self.work = 0
        self.deadline = time.monotonic() + MAX_SECONDS
        self.functions = {(file, qual): f for file, ir in files.items() for qual, f in ir["functions"].items()}
        self.returned: dict[Place, Value] = {place: {} for place in self.functions}
        # By (index of the parameter, the kinds it was made safe for, sink).
        self.reached: dict[Place, dict[tuple[int, int, tuple], tuple[Step, ...]]] = {place: {} for place in self.functions}
        self.stored: dict[Place, Value] = {}
        self.known = set()
        # Who has to be looked at again when a function or a variable changes.
        self.users: dict[Place, set[Place]] = {}
        self.found: dict[tuple[str, int, str], tuple[bool, tuple[Step, ...]]] = {}
        self.seen: set[tuple[str, int, str]] = set()
        self.unproven: set[tuple[str, int, str]] = set()
        self.by_parameter: dict[tuple[str, int, str], set[tuple[Place, int]]] = {}
        # For the parameters of private functions: those of the callers that they get, or None for something unknown.
        self.given: dict[tuple[Place, int], set] = {}
        self.called: set[Place] = set()
        # How many functions have a name. A method with that of another one can be replaced by it in a subclass.
        self.names = Counter(qual.partition("#")[0].rpartition(".")[2] for _, qual in self.functions)
        self.escaped = {name for ir in files.values() for name in ir["mentions"]}
        self.cut: dict[str, str] = {}
        # Whether something was left out that can reach other places. Then nothing is proven.
        self.is_partial = any(ir["cut"] for ir in files.values())
        self._modules: dict[str, list[tuple[tuple[str, ...], str]]] = {}
        for file in files:
            parts = tuple(file.removesuffix(".py").split("/"))
            parts = parts[:-1] if parts[-1] == "__init__" else parts
            self._modules.setdefault(parts[-1] if parts else "", []).append((parts, file))
        self._found_modules: dict[tuple, str | None] = {}
        self._looked_up: dict[tuple[str, str], tuple[str, Place] | None] = {}
        self.validating = {(file, qual.rpartition(".")[0]) for (file, qual), f in self.functions.items() if f["validates"]}
        # Parameters whose class has checks of its own, which are not read here.
        self.validated: set[tuple[Place, int]] = set()
        # Of the functions that answer requests: the parameters that are data of the request, and those that are checked before.
        self.sources = {place: self._route_parameters(f, f["safe"], place) for place, f in self.functions.items() if f["route"]}
        self.checked: dict[Place, dict[str, int]] = {place: dict(f["safe"]) for place, f in self.functions.items() if f["route"]}
        for file, ir in files.items():
            for reference, safe in ir["routes"]:
                self._route(file, reference, safe)
        for place, f in self.functions.items():
            for reference, _ in f["stores"]:
                if key := self._variable(place[0], reference):
                    self.known.add(key)

    # Names

    def spend(self, steps: int) -> None:
        self.work += steps
        if self.work > MAX_WORK or time.monotonic() > self.deadline:
            raise _OutOfWork

    def _module(self, file: str, level: int, names: tuple[str, ...]) -> str | None:
        """The file of a module as `file` can import it."""
        folder = tuple(file.split("/")[:-1])
        if (key := (folder, level, names)) not in self._found_modules:
            self._found_modules[key] = self._find_module(folder, level, names)
        return self._found_modules[key]

    def _find_module(self, folder: tuple[str, ...], level: int, names: tuple[str, ...]) -> str | None:
        if level:
            wanted = (*folder[: len(folder) - level + 1], *names)
            candidates = self._modules.get(wanted[-1] if wanted else "", []) if level <= len(folder) + 1 else []
            self.spend(len(candidates))
            return next((name for parts, name in candidates if parts == wanted), None)
        candidates = self._modules.get(names[-1], [])
        self.spend(len(candidates))
        roots = [(parts[: -len(names)], name) for parts, name in candidates if parts[-len(names) :] == names]
        # A module next to the file or in a folder around it. Or else the only one there is, as with a folder `src`.
        around = [(root, name) for root, name in roots if folder[: len(root)] == root]
        if around:
            return max(around, key=lambda item: len(item[0]))[1]
        return roots[0][1] if len(roots) == 1 and (len(names) > 1 or roots[0][0] == ("src",)) else None

    def look_up(self, file: str, reference: str, depth: int = 0) -> tuple[str, Place] | None:
        """What a reference stands for: ("function", "class" or "variable", its place)."""
        if not reference or depth > MAX_LOOKUPS:
            return None
        key = file, reference
        if key not in self._looked_up:
            self.spend(1)
            level, _, path = reference.partition(":")
            names = tuple(filter(None, path.split(".")))
            answer = None
            if not level:
                answer = self._in_module(file, names, depth)
            elif level.isdecimal():
                for i in range(len(names), -1 if int(level) else 0, -1):
                    if module := self._module(file, int(level), names[:i]):
                        answer = self._in_module(module, names[i:], depth)
                        break
            self._looked_up[key] = answer
        return self._looked_up[key]

    def _in_module(self, file: str, names: tuple[str, ...], depth: int) -> tuple[str, Place] | None:
        ir, qual = self.files[file], ".".join(names)
        if not names:
            return None
        for kind, table in (("function", ir["functions"]), ("class", ir["classes"])):
            if qual in table:
                return kind, (file, qual)
        owner = ".".join(names[:-1])
        if owner in ir["classes"]:
            for base_file, base in self._bases(file, owner, depth):
                if f"{base}.{names[-1]}" in self.files[base_file]["functions"]:
                    return "function", (base_file, f"{base}.{names[-1]}")
            return "variable", (file, qual)
        if names[0] in ir["imports"] and (file, f":{names[0]}") != (file, ir["imports"][names[0]]):
            return self.look_up(file, ".".join([ir["imports"][names[0]], *names[1:]]), depth + 1)
        return "variable", (file, qual)

    def _bases(self, file: str, name: str, depth: int = 0) -> list[Place]:
        """The class and those that it inherits from, as far as they are in the repository."""
        found = [(file, name)]
        for base_file, base in found:
            for reference in self.files[base_file]["classes"].get(base, []):
                answer = self.look_up(base_file, reference, depth + 1)
                if answer and answer[0] == "class" and answer[1] not in found and len(found) < MAX_BASES:
                    found.append(answer[1])
        return found

    def _is_enum(self, place: Place) -> bool:
        return any(reference.endswith(("Enum", "Flag")) for file, name in self._bases(*place) for reference in self.files[file]["classes"].get(name, []))

    def _variable(self, file: str, reference: str) -> Place | None:
        answer = self.look_up(file, reference)
        return answer[1] if answer and answer[0] == "variable" else (file, reference[1:]) if reference[:1] == ":" and not answer else None

    def _route_parameters(self, f: dict, safe: dict[str, int], place: Place) -> set[int]:
        found = set()
        for i, reference in f["web"]:
            answer = self.look_up(place[0], reference)
            # `Session = Annotated[..., Depends(...)]` in another place.
            is_injected = answer and answer[0] == "variable" and answer[1][1] in self.files[answer[1][0]]["injected"]
            if safe.get(f["params"][i]) != SURE and not is_injected and not (answer and answer[0] == "class" and self._is_enum(answer[1])):
                found.add(i)
                # Another decorator can give it something else, such as a record of the database for its number.
                is_replaced = f["wrapped"] and f["params"][i] not in safe
                if is_replaced or (answer and answer[0] == "class" and self.validating.intersection(self._bases(*answer[1]))):
                    self.validated.add((place, i))
        return found

    def _route(self, file: str, reference: str, safe: dict[str, int]) -> None:
        answer = self.look_up(file, reference)
        if not answer or answer[0] == "variable":
            return
        kind, place = answer
        for handler in [place] if kind == "function" else [(place[0], f"{place[1]}.{method}") for method in sorted(HTTP_METHODS)]:
            if handler in self.functions:
                f = self.functions[handler]
                self.sources.setdefault(handler, set()).update(self._route_parameters(f, _either(safe, f["safe"]), handler))
                # One function can have several addresses.
                known = self.checked.get(handler)
                self.checked[handler] = _either(safe, f["safe"]) if known is None else _both(_either(safe, f["safe"]), known)

    def _is_replaceable(self, place: Place) -> bool:
        f = self.functions[place]
        return f["decorated"] or (bool(f["kind"]) and self.names[place[1].rpartition(".")[2]] > 1)

    # Values

    def solve(self) -> None:
        waiting = deque(self.functions)
        is_waiting = set(waiting)
        rounds: Counter[Place] = Counter()
        self.changed: list[Place] = []
        while waiting:
            place = waiting.popleft()
            is_waiting.discard(place)
            rounds[place] += 1
            if rounds[place] > MAX_ROUNDS:
                self.cut[place[0]] = "the data flow was not followed to its end, because its functions depend on each other in too many ways"
                self.is_partial = True
                continue
            self._look_at(place)
            for changed in dict.fromkeys(self.changed):
                for user in sorted(self.users.get(changed, ())):
                    if user not in is_waiting:
                        is_waiting.add(user)
                        waiting.append(user)
            self.changed = []

    def _look_at(self, place: Place) -> None:
        f = self.functions[place]
        nodes = f["nodes"]
        values: list[Value] = [{}] * len(nodes)
        for _ in range(MAX_PASSES if f["loop"] else 1):
            self.spend(len(nodes))
            is_changed = False
            for i, node in enumerate(nodes):
                value = self._value(place, f, node, values)
                if len(value) != len(values[i]) or value.keys() != values[i].keys():
                    values[i] = value
                    is_changed = True
            if not is_changed:
                break
        else:
            if f["loop"]:
                self.cut[place[0]] = "the data flow in a loop was not followed to its end"
                self.is_partial = True
        for node in f["returns"]:
            self._add(place, self.returned[place], values[node])
        for reference, node in f["stores"]:
            if key := self._variable(place[0], reference):
                for (origin, safe), trace in values[node].items():
                    self._reach(place, origin, safe, ("store", *key), trace, is_own=True)
        for rule, kind, line, node, what in f["sinks"]:
            self.seen.add((place[0], line, rule))
            for (origin, safe), trace in values[node].items():
                self._reach(place, origin, safe, ("sink", place[0], line, rule, kind), (*trace, (place[0], line, f"reaches `{what}`")), is_own=True)
        for node in nodes:
            if node[0] == "call":
                self._pass(place, node, values)

    def _add(self, place: Place, known: Value, more: Value) -> None:
        for key, trace in more.items():
            if key not in known:
                if len(known) >= MAX_ORIGINS:
                    self._limit(place[0])
                    key, trace = (UNKNOWN, 0), ()
                    if key in known:
                        return
                known[key] = trace
                self.changed.append(place)

    def _limit(self, file: str) -> None:
        self.cut.setdefault(file, "the data flow was not followed to its end, because a value has too many origins or uses")

    def _union(self, file: str, values: list[Value]) -> Value:
        values = [value for value in values if value]
        if len(values) < 2:
            return values[0] if values else {}
        union = dict(values[0])
        for value in values[1:]:
            for key, trace in value.items():
                union.setdefault(key, trace)
        if len(union) > MAX_ORIGINS:
            self._limit(file)
            union = dict(list(union.items())[: MAX_ORIGINS - 1]) | OF_UNKNOWN
        self.spend(len(union))
        return union

    def _value(self, place: Place, f: dict, node: Node, values: list[Value]) -> Value:
        kind, line, inputs, more = node
        file = place[0]
        if kind == "join":
            return self._union(file, [values[i] for i in inputs])
        if kind == "step":
            return {key: _cut_trace((*trace, (file, line, more))) if trace or key[0][0] == "param" else trace for key, trace in values[inputs[0]].items()}
        if kind == "clean":
            return {(origin, safe | more): trace for (origin, safe), trace in reversed(values[inputs[0]].items())}
        if kind == "unknown":
            return OF_UNKNOWN
        if kind == "source":
            return {(("source", file, line, *more), 0): ((file, line, more[0]),)}
        if kind == "param":
            safe = self.checked.get(place, {}).get(f["params"][more], 0)
            if safe == SURE and more not in self.sources[place]:
                return {}
            value: Value = {(("param", more), 0): ()}
            if more in self.sources.get(place, ()):
                label = f"parameter `{f['params'][more][:MAX_LABEL]}` of the request handler `{place[1][-MAX_LABEL:]}()`"
                value[("source", file, line, label, WEB), safe | UNSURE * ((place, more) in self.validated)] = ((file, line, label),)
            return value
        if kind == "global":
            return self._stored(place, line, more)
        return self._called(place, node, values)

    def _stored(self, place: Place, line: int, reference: str) -> Value:
        answer = self.look_up(place[0], reference)
        if answer and answer[0] == "function":
            # A property, or a function as a value.
            self.users.setdefault(answer[1], set()).add(place)
            if self.functions[answer[1]]["kind"] != "property":
                return {}
            return {key: trace for key, trace in self.returned[answer[1]].items() if key[0][0] != "param"} | (OF_UNKNOWN if self._is_replaceable(answer[1]) else {})
        if answer and answer[0] == "class":
            return {}
        key = self._variable(place[0], reference)
        if not key:
            return OF_UNKNOWN
        # An attribute can be one of a class that this one inherits from.
        owner, _, name = key[1].rpartition(".")
        keys = [(file, f"{base}.{name}") for file, base in self._bases(key[0], owner)] if owner in self.files[key[0]]["classes"] else [key]
        if not any(key in self.known for key in keys):
            return OF_UNKNOWN
        for key in keys:
            self.users.setdefault(key, set()).add(place)
        value = self._union(place[0], [self.stored.get(key, {}) for key in keys])
        return {(origin, safe | CROSSED * (origin != UNKNOWN)): _cut_trace((*trace, (place[0], line, f"read from `{name[:MAX_LABEL]}`"))) if trace else trace for (origin, safe), trace in value.items()}

    def _callee(self, place: Place, node: Node) -> tuple[str, Place | None]:
        """What a call is of, "function" or "class", and the function whose summary counts, if there is one."""
        reference, _, _, _, name = node[3]
        answer = self.look_up(place[0], reference)
        if not answer or answer[0] == "variable":
            self.escaped.update((name, reference.rpartition(".")[2]))
            return "", None
        kind, target = answer
        if kind == "class":
            target = next(((file, f"{base}.__init__") for file, base in self._bases(*target) if (file, f"{base}.__init__") in self.functions), None)
        return kind, target

    def _binding(self, node: Node, callee: dict, is_class: bool) -> dict[int, list[int]]:
        """The values that each parameter of the function gets."""
        _, bound, args, keywords, _ = node[3]
        params, rest, options = callee["params"], callee["rest"], callee["options"]
        first = int(is_class or callee["kind"] == "class" or (bound and callee["kind"] in ("method", "property")))
        found: dict[int, list[int]] = {}
        plain = callee["positional"]
        for at, (value, is_starred) in enumerate(args, first):
            # `*values` can be any of those that follow.
            targets = [*range(at, plain), *([rest] if rest >= 0 else [])] if is_starred else [at if at < plain else rest]
            for i in targets:
                if i >= 0:
                    found.setdefault(i, []).append(value)
        for name, value in keywords:
            targets = range(first, len(params)) if name is None else [params.index(name) if name in params else options]
            for i in targets:
                if i >= 0:
                    found.setdefault(i, []).append(value)
        self.spend(len(found))
        return found

    def _called(self, place: Place, node: Node, values: list[Value]) -> Value:
        kind, target = self._callee(place, node)
        file, line, name = place[0], node[1], node[3][4]
        if kind != "function" or not target:
            if kind == "class" and self._is_enum(self.look_up(file, node[3][0])[1]):
                # It takes only the values that it lists.
                return {}
            receiver, *arguments = node[2]
            passed = [{(origin, safe | OPAQUE * (origin[0] != "unknown")): trace for (origin, safe), trace in values[i].items()} for i in arguments]
            return self._union(file, [values[receiver], *passed, OF_UNKNOWN])
        callee = self.functions[target]
        self.users.setdefault(target, set()).add(place)
        binding = self._binding(node, callee, False)
        parts: list[Value] = [OF_UNKNOWN] if self._is_replaceable(target) else []
        for (origin, safe), trace in self.returned[target].items():
            back = (file, line, f"returned by `{name}()`")
            if origin[0] != "param":
                parts.append({(origin, safe | CROSSED * (origin != UNKNOWN)): _cut_trace((*trace, back)) if trace else trace})
                continue
            passed = (file, line, f"passed to `{name}()` as `{callee['params'][origin[1]][:MAX_LABEL]}`")
            for i in binding.get(origin[1], []):
                parts.append({(o, s | safe | CROSSED * (o != UNKNOWN)): _cut_trace((*t, passed, *trace, back)) if t or o[0] == "param" else t for (o, s), t in values[i].items()})
            if origin[1] not in binding and origin[1] in callee["loose"]:
                parts.append(OF_UNKNOWN)
        return self._union(file, parts)

    def _pass(self, place: Place, node: Node, values: list[Value]) -> None:
        """What the arguments of a call reach in the function that is called."""
        kind, target = self._callee(place, node)
        if not target:
            return
        callee = self.functions[target]
        self.users.setdefault(target, set()).add(place)
        binding = self._binding(node, callee, kind == "class")
        if callee["private"]:
            self.called.add(target)
            for i in range(len(callee["params"])):
                origins = {key for value in binding.get(i, []) for key in values[value]}
                given = self.given.setdefault((target, i), set())
                given.update((place, origin[1]) if origin[0] == "param" else None for origin, safe in origins if safe & EVERY != EVERY)
                given.update([None] if i not in binding and i in callee["loose"] else [])
        self.spend(len(self.reached[target]))
        for (i, safe, sink), trace in list(self.reached[target].items()):
            for value in binding.get(i, []):
                passed = (place[0], node[1], f"passed to `{node[3][4]}()` as `{callee['params'][i][:MAX_LABEL]}`")
                for (origin, s), t in values[value].items():
                    if origin != UNKNOWN or sink[0] == "store":
                        self._reach(place, origin, s | safe | CROSSED * (origin != UNKNOWN), sink, (*t, passed, *trace))

    def _reach(self, place: Place, origin: Origin, safe: int, sink: tuple, trace: tuple[Step, ...], is_own: bool = False) -> None:
        self.spend(1)
        if sink[0] == "sink":
            _, file, line, rule, kind = sink
            if safe & kind:
                return
            # Only a doubt about this kind still counts.
            safe &= kind << DOUBT | OPAQUE | CROSSED
            if rule not in FLOW_RULES:
                # Paths and addresses are mostly checked by a function of the project itself, and not all of these are recognised. Commands and SQL are not.
                safe &= ~CROSSED
            # Without a pattern rule for it, a call that only gets something of unknown content is no finding.
            is_followed = not (safe & OPAQUE and rule in FLOW_RULES)
            if origin[0] == "source" and (origin[4] == WEB or not kind & FROM_NETWORK) and is_followed:
                # Who starts the program can mostly do the same without it.
                is_sure = origin[4] == WEB and not safe
                known = self.found.get((file, line, rule))
                # The best known one stays: which one is first does not depend on chance.
                if not known or (is_sure and not known[0]):
                    self.found[file, line, rule] = is_sure, _cut_trace(trace)
                return
            if origin[0] != "param":
                self.unproven.add((file, line, rule))
                return
            if is_own:
                self.by_parameter.setdefault((file, line, rule), set()).add((place, origin[1]))
        elif origin[0] != "param":
            key = sink[1:]
            self._add(key, self.stored.setdefault(key, {}), {(origin, safe): _cut_trace(trace) if origin != UNKNOWN else ()})
            return
        elif is_own:
            # Not every caller has to be in the repository.
            self._add(sink[1:], self.stored.setdefault(sink[1:], {}), OF_UNKNOWN)
        reached = self.reached[place]
        if (key := (origin[1], safe, sink)) not in reached:
            if len(reached) >= MAX_REACHED:
                self._limit(place[0])
                self.is_partial = True
                return
            reached[key] = _cut_trace(trace)
            self.changed.append(place)

    # What is proven

    def _open_parameters(self) -> set[tuple[Place, int]]:
        """The parameters that can get something unknown: of a function that others can call, or from a caller that does not know either."""
        wanted = {parameter for parameters in self.by_parameter.values() for parameter in parameters} | set(self.given)
        wanted |= {parameter for given in self.given.values() for parameter in given if parameter}
        users: dict[tuple[Place, int], list] = {}
        opened = []
        for parameter in wanted:
            place = parameter[0]
            name = place[1].rpartition(".")[2]
            given = self.given.get(parameter, set())
            if place not in self.called or name in self.escaped or self.names[name] > 1 or self.functions[place]["decorated"] or None in given or place in self.sources:
                opened.append(parameter)
            for caller in given - {None}:
                users.setdefault(caller, []).append(parameter)
        found = set(opened)
        while opened:
            for parameter in users.get(opened.pop(), []):
                if parameter not in found:
                    found.add(parameter)
                    opened.append(parameter)
        return found

    def verdicts(self) -> dict[str, dict[tuple[int, str], dict]]:
        found: dict[str, dict[tuple[int, str], dict]] = {}
        for (file, line, rule), (is_sure, trace) in sorted(self.found.items()):
            steps = [{"file": f, "line": number, "what": what} for f, number, what in trace]
            found.setdefault(file, {})[line, rule] = {"confidence": "high" if is_sure else "medium", "trace": steps}
        if self.is_partial:
            return found
        opened = self._open_parameters()
        for file, line, rule in self.seen - self.unproven - self.found.keys():
            if not self.by_parameter.get((file, line, rule), set()) & opened:
                found.setdefault(file, {})[line, rule] = {"confidence": "low"}
        return found


def solve(files: dict[str, dict]) -> tuple[dict[str, dict[tuple[int, str], dict]], list[dict]]:
    """What is known about the dangerous calls in each file, by line and rule, and what was left out.

    `files` has what extract() gives for each. A call with untrusted data has a `confidence` of high, or medium when it is only from the
    environment, and the `trace` of that data. One that gets only constants and what was made safe for it has the confidence low. The others are not in there.
    """
    skipped = [{"path": file, "reason": reason} for file, ir in files.items() for reason in ir["cut"]]
    solver = None
    try:
        solver = _Solver({file: ir for file, ir in files.items() if "functions" in ir})
        solver.solve()
    except (_OutOfWork, MemoryError, RecursionError):
        # What was found until then is right, only not complete.
        skipped.append({"path": "Python files", "reason": "the data flow between functions was not followed to its end, because the repository is too large for it"})
        if not solver:
            return {}, skipped
        solver.is_partial = True
    # A file whose own part is missing altogether counts too.
    solver.is_partial = solver.is_partial or bool(skipped)
    return solver.verdicts(), skipped + [{"path": file, "reason": reason} for file, reason in sorted(solver.cut.items())]
