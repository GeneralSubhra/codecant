"""Functions that are hard to follow, and those that are only long, in Python, JavaScript and TypeScript.

Also what other scanners use: the tokenizer for JavaScript, _JsScanner, and the process that parses Python, ParserProcess.

A function is complex when its cognitive complexity is over MINOR_COMPLEXITY. That number starts at 0 and gets:
- 1, and 1 more for each level of nesting around it, for an `if`, a conditional expression, a loop, an `except` or
  `catch`, and a `switch` or `match` as a whole, however many cases it has.
- 1, whatever the nesting, for an `elif`, an `else if`, an `else` (in Python also that of a loop), and a `break` or
  `continue` with a label.
- 1 for each group of operands that the same logical operator joins: `a and b and c` is one group, `a and b or c` are two.
- 1 when a function calls itself, by its name or through `self`, `cls` or `this`. Longer cycles are not seen.
The bodies of the first group are one level deeper, and so are those of lambdas. `try`, `finally`, `with`, `assert` and
comprehensions add nothing, nor does the shorthand `?.`.

In Python an inner function is one level deeper as well, counts for the outermost function around it and is not reported
as complex itself. It adds no level when the function around it has nothing else but a `return`, as in a decorator. In
JavaScript, where whole pages and modules are often inside one function, each function with a block is measured by itself.

The cyclomatic complexity (1 and 1 for each place where the flow can branch) and the number of lines are shown as well.
A function that has more than MINOR_LINES lines and is not reported as complex is reported as long, under the rule LONG.
"""

import ast
import contextlib
import faulthandler
import importlib
import json
import os
import queue
import re
import subprocess
import sys
import threading
import warnings
from bisect import bisect_right
from collections.abc import Callable, Iterable
from dataclasses import astuple, dataclass, field
from typing import Any

from ..gitdiff import GENERATED

# Of cognitive complexity.
MINOR_COMPLEXITY = 15
MAJOR_COMPLEXITY = 30
MINOR_LINES = 150
MAJOR_LINES = 400
# Complex functions have no rule: so their keys, and the decisions stored under these, stay those of earlier versions.
LONG = "OC-LONG-001"
# What a list calls all findings of one rule. The kind stands for the rule that complex functions do not have.
GROUP_TITLES = {"complexity": "Complex function", LONG: "Long function"}

JS_FILES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
MAX_NAME = 80

# On top of GENERATED, which goes by the names of lock files and .min.js.
GENERATED_NAME = re.compile(r"(?:^|/)node_modules/|\.min\.[cm]?js\Z")
GENERATED_HEADER = re.compile(r"DO NOT EDIT|@generated\b")
# A minified file is at least this long, and so are its lines on average.
MINIFIED_SIZE = 5000
MINIFIED_LINE = 300

# Control characters, halves of a character, line separators, and those that change the direction of text.
UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")

# For one Python or TOML file.
PARSE_SECONDS = 10
START_SECONDS = 60
MAX_ANSWER_BYTES = 64 * 1024 * 1024


@dataclass(slots=True)
class Function:
    name: str
    # Line numbers.
    start: int
    end: int = 0
    # The cyclomatic one.
    complexity: int = 1
    cognitive: int = 0
    # Whether its cognitive complexity is part of that of a function around it.
    inside: bool = False


@dataclass(slots=True)
class _Tally:
    """What adds to the cognitive complexity of a function."""

    function: Function
    # The name that a call of itself has, with "self." in front for a method.
    called: str
    total: int = 0
    # How many of the additions grow with the nesting.
    nested: int = 0
    recursive: bool = False

    def add(self, nesting: int) -> None:
        self.total += 1 + nesting
        self.nested += 1

    def call(self, name: str) -> None:
        if name == self.called and not self.recursive:
            self.recursive = True
            self.total += 1


def clean(text: str, limit: int) -> str:
    """`text` from the repository or the network, made safe to show, in at most `limit` characters."""
    text = UNSAFE.sub(" ", text[: limit + 1])
    return text if len(text) <= limit else text[: limit - 1] + "…"


class ParserError(Exception):
    """The reason a file was not parsed."""


class ParserProcess:
    """Runs a parser of the standard library in another process, which is killed when it takes too long.

    ast.parse and tomllib take minutes for some small files, and a thread cannot stop them. The process is started
    with -I, so that it imports nothing from the working directory, which can be the repository. It is not one of
    multiprocessing's: with the spawn method those look for modules in the working directory first.
    """

    def __enter__(self) -> "ParserProcess":
        self.process: subprocess.Popen | None = None
        return self

    def __exit__(self, *_: Any) -> None:
        self._stop()

    def run(self, function: Callable[[str], Any], text: str) -> Any:
        """What `function`, one at the top level of a module of this package, gives for `text`, after a trip through JSON."""
        try:
            if not self.process:
                self._start()
            self.process.stdin.write(json.dumps([function.__module__, function.__name__, text]).encode() + b"\n")
            self.process.stdin.flush()
            answer = self.answers.get(timeout=PARSE_SECONDS)
        except queue.Empty:
            self._stop()
            raise ParserError(f"not parsed within {PARSE_SECONDS} seconds") from None
        except OSError:
            answer = None
        if answer is None:
            self._stop()
            raise ParserError("the parser stopped or its result was too large")
        result = json.loads(answer)
        if "error" in result:
            raise ParserError("malformed")
        return result["result"]

    def _start(self) -> None:
        package = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        code = "import sys; sys.path.insert(0, sys.argv[1]); import openaunt; del sys.path[0]; from openaunt.scanners.complexity import _serve; _serve()"
        command = [sys.executable, "-I", "-c", code, os.path.dirname(package)]
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.answers: queue.SimpleQueue = queue.SimpleQueue()
        self.reader = threading.Thread(target=self._read, args=(self.process.stdout, self.answers), daemon=True)
        self.reader.start()
        # The empty line that says it is ready.
        if self.answers.get(timeout=START_SECONDS) is None:
            raise OSError("the parser process did not start")

    @staticmethod
    def _read(pipe: Any, answers: queue.SimpleQueue) -> None:
        while (line := pipe.readline(MAX_ANSWER_BYTES)).endswith(b"\n"):
            answers.put(line)
        answers.put(None)

    def _stop(self) -> None:
        if not self.process:
            return
        self.process.kill()
        self.process.wait()
        self.reader.join()
        with contextlib.suppress(OSError):
            self.process.stdin.close()
        self.process.stdout.close()
        self.process = None


def _serve() -> None:
    """The other process: answers each line of input with a line of output."""
    output = sys.stdout.buffer
    output.write(b"\n")
    output.flush()
    for line in sys.stdin.buffer:
        # Ends this process also when the one that started it is gone.
        faulthandler.dump_traceback_later(2 * PARSE_SECONDS, exit=True)
        module, name, text = json.loads(line)
        try:
            answer = {"result": getattr(importlib.import_module(module), name)(text)}
        except Exception:
            answer = {"error": True}
        output.write(json.dumps(answer, default=astuple).encode() + b"\n")
        output.flush()
        faulthandler.cancel_dump_traceback_later()


def scan_complexity(root: str) -> dict:
    """Report the functions in Python, JavaScript and TypeScript files, except test code, that are hard to follow or too long."""
    # Imported here, because that module needs this one.
    from .docstrings import is_test_code, source_texts

    findings, skipped = [], []
    with ParserProcess() as parser:
        for name, text in source_texts(root, lambda name: name.endswith((".py", *JS_FILES)) and not is_test_code(name), skipped):
            reason, functions = _functions(name, text, parser)
            if reason:
                skipped.append({"path": name, "reason": reason})
            found = [_finding(name, f) for f in functions if _is_complex(f) or _lines(f) > MINOR_LINES]
            findings += sorted(found, key=lambda f: (f["line"], f["title"]))
    return {"findings": findings, "skipped": skipped, "errors": [], "summary": summarise_complexity(findings)}


def summarise_complexity(findings: list[dict]) -> dict:
    """How many of the functions are complex, and how many are only long."""
    long = sum(f.get("rule") == LONG for f in findings)
    return {"complex": len(findings) - long, "long": long}


def _is_generated(name: str, text: str) -> bool:
    if GENERATED.search(name) or GENERATED_NAME.search(name) or GENERATED_HEADER.search("\n".join(text[:2000].split("\n")[:5])):
        return True
    return len(text) > MINIFIED_SIZE and len(text) > MINIFIED_LINE * (text.count("\n") + 1)


def _functions(file: str, text: str, parser: ParserProcess) -> tuple[str | None, list[Function]]:
    if not file.endswith(".py"):
        return js_functions(text, jsx=not file.endswith(".ts"), typescript=file.endswith((".ts", ".tsx")))
    try:
        reason, functions = parser.run(python_functions, text)
    except ParserError as err:
        return str(err), []
    return reason, [Function(*f) for f in functions]


def _lines(function: Function) -> int:
    return function.end - function.start + 1


def _is_complex(function: Function) -> bool:
    return function.cognitive > MINOR_COMPLEXITY and not function.inside


def _finding(file: str, function: Function) -> dict:
    lines, name = _lines(function), clean(function.name, MAX_NAME)
    # The dashboard reads the numbers from the first sentence.
    body = f"Its cyclomatic complexity is {function.complexity} and it is {lines} lines long. "
    if _is_complex(function):
        kind = {"title": f"Complex function {name}"}
        major = function.cognitive > MAJOR_COMPLEXITY
        body += f"It is reported for its cognitive complexity of {function.cognitive}, which grows with every break in the flow and faster with nested ones. Over {MINOR_COMPLEXITY} is reported, and over {MAJOR_COMPLEXITY} as major."
    else:
        kind = {"title": f"Long function {name}", "rule": LONG}
        major = lines > MAJOR_LINES
        body += f"It is reported for its length only: more than {MINOR_LINES} lines is reported, and more than {MAJOR_LINES} as major. Its cognitive complexity is {function.cognitive}{', which counts for the function around it' if function.inside else ''}."
    measured = {"cognitive": function.cognitive, "cyclomatic": function.complexity, "lines": lines}
    return {"file": file, "line": function.start, "severity": "major" if major else "minor", "category": "quality", **kind, "body": body, **measured}


# Python

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
DECISIONS = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp, ast.match_case)


def python_functions(source: str) -> tuple[str | None, list[Function]]:
    """The reason the source cannot be measured, if there is one, and its functions."""
    try:
        with warnings.catch_warnings():
            # Such as an invalid escape sequence in a string.
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return "syntax error", []
    except (RecursionError, MemoryError):
        return "nested too deeply to parse", []
    return None, _PythonFlow().functions(tree)


def _decisions(function: ast.AST) -> int:
    count = 0
    nodes = list(function.body)
    while nodes:
        node = nodes.pop()
        if isinstance(node, FUNCTIONS):
            # Its body is measured separately, but these run in the function around it.
            nodes += [*node.decorator_list, node.args]
            continue
        if isinstance(node, DECISIONS):
            count += 1
        elif isinstance(node, ast.BoolOp):
            count += len(node.values) - 1
        elif isinstance(node, ast.comprehension):
            count += 1 + len(node.ifs)
        nodes += ast.iter_child_nodes(node)
    return count


LOOPS = (ast.For, ast.AsyncFor, ast.While)
# What adds a level for all it has, except for the part with this name.
DEEPER = {ast.ExceptHandler: "type", ast.IfExp: "test", ast.Match: "subject", ast.Lambda: "args"}


class _PythonFlow:
    """Goes through a tree once and tallies the cognitive complexity of its functions."""

    def __init__(self) -> None:
        # What is in no function counts for the first one, which nobody reads.
        self.tallies = [_Tally(Function("", 0), "")]
        # For each of these the place in the list of the function around it, and how many levels of nesting it is in there.
        self.around = [(0, 0)]
        # Functions that are there only to return the one in them.
        self.wrappers: set[int] = set()
        # A node, the levels of nesting around it in its function, the place of that function in the list, and whether it is in a class there.
        self.nodes: list[tuple[ast.AST, int, int, bool]] = []

    def functions(self, tree: ast.AST) -> list[Function]:
        self.nodes.append((tree, 0, 0, False))
        while self.nodes:
            node, *place = self.nodes.pop()
            if isinstance(node, FUNCTIONS):
                self._function(node, *place)
            else:
                self._node(self.tallies[place[1]], node, *place)
        # Those around a function come before it in the list.
        for tally, (at, depth) in zip(self.tallies[:0:-1], self.around[:0:-1]):
            if at:
                self.tallies[at].total += tally.total + depth * tally.nested
                self.tallies[at].nested += tally.nested
                tally.function.inside = True
            tally.function.cognitive = tally.total
        return [tally.function for tally in self.tallies[1:]]

    def _add(self, nodes: Iterable[ast.AST | None], *place: Any) -> None:
        self.nodes += [(node, *place) for node in nodes if node]

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef, nesting: int, around: int, in_class: bool) -> None:
        # These run in the function around it.
        self._add([*node.decorator_list, node.args, node.returns], nesting, around, in_class)
        function = Function(node.name, node.lineno, node.end_lineno, 1 + _decisions(node))
        self.tallies.append(_Tally(function, f"self.{node.name}" if in_class else node.name))
        self.around.append((around, nesting + (around not in self.wrappers)))
        place = len(self.tallies) - 1
        if _only_returns_a_function(node):
            self.wrappers.add(place)
        self._add(node.body, 0, place, False)

    def _node(self, tally: _Tally, node: ast.AST, nesting: int, around: int, in_class: bool) -> None:
        if isinstance(node, ast.If):
            tally.add(nesting)
            self._branches(tally, node, nesting, around, in_class)
        elif isinstance(node, LOOPS):
            tally.add(nesting)
            tally.total += bool(node.orelse)
            self._add([node.test] if isinstance(node, ast.While) else [node.target, node.iter], nesting, around, in_class)
            self._add(node.body + node.orelse, nesting + 1, around, in_class)
        elif type(node) in DEEPER:
            if not isinstance(node, ast.Lambda):
                tally.add(nesting)
            before = getattr(node, DEEPER[type(node)])
            self._add([before], nesting, around, in_class)
            self._add([child for child in ast.iter_child_nodes(node) if child is not before], nesting + 1, around, in_class)
        else:
            tally.total += isinstance(node, ast.BoolOp)
            if isinstance(node, ast.Call):
                tally.call(_called_name(node.func))
            self._add(ast.iter_child_nodes(node), nesting, around, in_class or isinstance(node, ast.ClassDef))

    def _branches(self, tally: _Tally, node: ast.If, nesting: int, around: int, in_class: bool) -> None:
        """The parts of an `if` and of every `elif` and `else` after it."""
        while node:
            self._add([node.test], nesting, around, in_class)
            self._add(node.body, nesting + 1, around, in_class)
            tally.total += bool(node.orelse)
            following = node.orelse[0] if len(node.orelse) == 1 else None
            # An `if` in an `else` is further to the right.
            if isinstance(following, ast.If) and following.col_offset == node.col_offset:
                node = following
            else:
                self._add(node.orelse, nesting + 1, around, in_class)
                node = None


def _only_returns_a_function(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    body = node.body[ast.get_docstring(node, clean=False) is not None :]
    return len(body) == 2 and isinstance(body[0], FUNCTIONS) and isinstance(body[1], ast.Return)


def _called_name(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in ("self", "cls"):
        return f"self.{node.attr}"
    return node.id if isinstance(node, ast.Name) else ""


# JavaScript and TypeScript

UNBALANCED = "brackets do not balance"

# Every repeat is possessive or a single class, so no pattern backtracks badly.
JS_TOKEN = re.compile(
    r"""(?P<space>\s++|//[^\n\r\u2028\u2029]*+)
    |(?P<comment>/\*)
    |(?P<string>'(?:[^'\\\n]|\\[\s\S])*+'?|"(?:[^"\\\n]|\\[\s\S])*+"?)
    |(?P<word>[0-9]\w*+(?:\.[0-9]*+\w*+)?|\#?[\w$]++)
    |(?P<op>=>|&&|\|\||\?\?|\?\.(?![0-9])|\+\+|--|<<|[\s\S])""",
    re.VERBOSE,
)
REGEX = re.compile(r"/(?:[^/\\\[\n]|\\[^\n]|\[(?:[^\]\\\n]|\\[^\n])*+\])++/\w*+")
TEMPLATE_TEXT = re.compile(r"(?:[^`\\$]|\\[\s\S]|\$(?!\{))*+")
JSX_OPEN = re.compile(r"<(?:>|(?=[^\W\d]|\$)[\w$.:-]++)")
JSX_CLOSE = re.compile(r"</\s*+([\w$.:-]*+)")
JSX_TEXT = re.compile(r"[^{}<]*+")
TAG_TEXT = re.compile(r"""[^"'{}<>/]*+""")
# In a .tsx file `<T,>(`, `<T extends X>(` and `<T = X>(` start a generic arrow function, not an element.
TYPE_PARAMETERS = re.compile(r"<(?:const\s++)?[\w$]++\s*+(?:[,=]|extends\b)")
TYPE_PARAMETER = re.compile(r"<([\w$]++)>\s*+\(")
COLON = re.compile(r"\s*+:")
# After the `?` of an optional member or type.
NO_OPERAND = re.compile(r"\s*+[:),\];=}]")

DECISION_WORDS = {"if", "for", "while", "do", "case", "catch"}
CONTROL_WORDS = {"if", "for", "while", "switch", "catch", "await"}
STATEMENT_WORDS = {"if", "for", "while", "do", "switch", "try", "return", "throw", "const", "let", "var", "class", "interface", "enum", "function", "import", "export"}
# A `/` after one of these starts a regular expression, and a `<` starts an element.
BEFORE_EXPRESSION = {"return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await", "default"}
# A template literal, a regular expression or an element.
LITERAL = "``"
OPENERS = {")": "(", "]": "[", "}": "{"}
# How many tokens back the search for the name before a type goes, which keeps the scan linear.
LOOK_BACK = 200


@dataclass(slots=True)
class _Frame:
    """An open bracket, or "`" for a template literal, "<" for the tag and "text" for the content of an element."""

    kind: str
    token: int = -1
    function: Function | None = None
    # The parameter list a `:` followed, so that what comes next may be a return type.
    parameters: int | None = None
    # After `extends`, the next `?` belongs to a conditional type.
    extends: bool = False
    # Of type arguments in a tag.
    depth: int = 0
    # The tokens of each `<` that has no `>` yet.
    angles: list[int] = field(default_factory=list)


def _is_word(token: str) -> bool:
    return token[:1].isalnum() or token[:1] in ("_", "$", "#")


# ponytail: a tokenizer with rules of thumb, not a parser, so unusual syntax can be mis-measured or make the
# file be skipped. Replace it with a real parser if results are disputed.
class _JsScanner:
    def __init__(self, source: str, jsx: bool, typescript: bool):
        self.source = source
        self.typescript = typescript
        self.jsx = jsx
        self.closing_tags = set(JSX_CLOSE.findall(source)) if jsx else set()
        self.newlines = [match.start() for match in re.finditer("\n", source)]
        self.pos = 0
        self.tokens: list[str] = []
        self.starts: list[int] = []
        # The token that opened the bracket which this token closes.
        self.opener: dict[int, int] = {}
        self.stack = [_Frame("")]
        self.open: list[Function] = []
        self.done: list[Function] = []
        # The token of the `<` that matches this `>`.
        self.angle: dict[int, int] = {}
        # No regular expression starts before this position.
        self.no_regex_before = 0

    def run(self) -> str | None:
        """Scan the source. The reason it cannot be measured, if there is one."""
        if self.source.startswith("#!"):
            self.pos = self._line_end(0)
        steps = {"`": self._template, "<": self._tag, "text": self._element_text}
        while self.pos < len(self.source):
            if not steps.get(self.stack[-1].kind, self._code)():
                return UNBALANCED
        return UNBALANCED if len(self.stack) > 1 else None

    # Each step moves `pos` on. It returns False when it finds a bracket, literal or comment that cannot be matched.

    def _code(self) -> bool:
        start = self.pos
        match = JS_TOKEN.match(self.source, start)
        self.pos = match.end()
        if match.lastgroup == "comment":
            return self._skip_past("*/")
        if match.lastgroup == "string":
            self._add(match[0], start)
        elif match.lastgroup == "word":
            self._word(match[0], start)
        elif match.lastgroup == "op":
            return self._operator(match[0], start)
        return True

    def _template(self) -> bool:
        self.pos = TEMPLATE_TEXT.match(self.source, self.pos).end()
        if self.source.startswith("${", self.pos):
            self._open("{", self.pos + 1)
            self.pos += 2
            return True
        if not self.source.startswith("`", self.pos):
            return False
        self._end_literal()
        return True

    def _tag(self) -> bool:
        self.pos = TAG_TEXT.match(self.source, self.pos).end()
        rest = self.source[self.pos : self.pos + 2]
        frame = self.stack[-1]
        self.pos += 1
        if rest[:1] in ('"', "'"):
            return self._skip_past(rest[0])
        if rest == "//":
            self.pos = self._line_end(self.pos)
        elif rest == "/*":
            self.pos += 1
            return self._skip_past("*/")
        elif rest == "/>" and not frame.depth:
            self._end_literal()
        elif rest[:1] == "{":
            self._open("{", self.pos - 1)
        elif rest[:1] == "<":
            frame.depth += 1
        elif rest[:1] == ">" and frame.depth:
            frame.depth -= 1
        elif rest[:1] == ">":
            frame.kind = "text"
        return rest[:1] != "}"

    def _element_text(self) -> bool:
        start = self.pos = JSX_TEXT.match(self.source, self.pos).end()
        if self.source.startswith("</", start):
            if not self._skip_past(">"):
                return False
            self.pos -= 1
            self._end_literal()
        elif not self._element(start):
            self.pos += 1
            if self.source.startswith("{", start):
                self._open("{", start)
            return not self.source.startswith("}", start)
        return True

    def _element(self, start: int) -> bool:
        """Enter the element that starts here. False when there is none."""
        match = JSX_OPEN.match(self.source, start)
        if match:
            self.pos = match.end()
            self.stack.append(_Frame("text" if match[0] == "<>" else "<", len(self.tokens)))
        return bool(match)

    def _end_literal(self) -> None:
        self.stack.pop()
        self._add(LITERAL, self.pos)
        self.pos += 1

    def _skip_past(self, end: str) -> bool:
        found = self.source.find(end, self.pos)
        self.pos = found + len(end)
        return found >= 0

    def _line_end(self, pos: int) -> int:
        end = self.source.find("\n", pos)
        return len(self.source) if end < 0 else end

    def _add(self, token: str, start: int) -> None:
        self.tokens.append(token)
        self.starts.append(start)

    def _token(self, index: int) -> str:
        return self.tokens[index] if 0 <= index < len(self.tokens) else ""

    def _count(self) -> None:
        if self.open:
            self.open[-1].complexity += 1

    def _word(self, word: str, start: int) -> None:
        # Not a keyword in `promise.catch` and `{ if: 1 }`.
        if self._token(len(self.tokens) - 1) not in (".", "?.") and not COLON.match(self.source, self.pos):
            if word in DECISION_WORDS:
                self._count()
            if word in STATEMENT_WORDS:
                self.stack[-1].parameters = None
            if word == "extends":
                self.stack[-1].extends = True
        self._add(word, start)

    def _operator(self, op: str, start: int) -> bool:
        frame = self.stack[-1]
        if op in ")]}":
            return self._close(op, start)
        if op in "([{":
            self._open(op, start)
            return True
        if op == "`":
            self.stack.append(_Frame("`"))
            return True
        if op == "/" and self._regex(start):
            return True
        if op == "<" and self.jsx and not self._after_value() and not self._is_type_parameters(start) and self._element(start):
            return True
        if op == "!" and self._after_value():
            # TypeScript's non-null assertion, or part of `!=`.
            return True
        if op in ("&&", "||", "??"):
            self._count()
        elif op == "?":
            self._question_mark(start)
        elif op in (";", "="):
            frame.parameters, frame.extends = None, False
            if op == ";":
                frame.angles.clear()
        elif op == "<":
            frame.angles.append(len(self.tokens))
        elif op == ">" and frame.angles:
            self.angle[len(self.tokens)] = frame.angles.pop()
        elif op == "=>":
            frame.extends = False
        elif op == ":" and self._token(len(self.tokens) - 1) == ")":
            frame.parameters = self.opener[len(self.tokens) - 1]
        self._add(op, start)
        return True

    def _question_mark(self, start: int) -> None:
        # In TypeScript `name?(` is an optional method. A conditional operator has a space there, except in minified code.
        optional_method = self.typescript and self.source[start - 1 : start].isalnum() and self.source.startswith("(", self.pos)
        if self.stack[-1].extends:
            self.stack[-1].extends = False
        elif not optional_method and not NO_OPERAND.match(self.source, self.pos):
            self._count()

    def _after_value(self) -> bool:
        """True when the last token ends a value, so that `/` divides and `<` compares."""
        last = len(self.tokens) - 1
        token = self._token(last)
        if token == ")":
            return self._token(self.opener[last] - 1) not in CONTROL_WORDS or self._token(self.opener[last] - 2) == "."
        if _is_word(token):
            return token not in BEFORE_EXPRESSION or self._token(last - 1) in (".", "?.")
        return token in ("]", "++", "--") or token[:1] in ("'", '"', "`")

    def _regex(self, start: int) -> bool:
        if start < self.no_regex_before or self._after_value():
            return False
        match = REGEX.match(self.source, start)
        if not match:
            self.no_regex_before = self._line_end(start)
            return False
        self._add(LITERAL, start)
        self.pos = match.end()
        return True

    def _is_type_parameters(self, start: int) -> bool:
        if TYPE_PARAMETERS.match(self.source, start):
            return True
        match = TYPE_PARAMETER.match(self.source, start)
        return bool(match) and match[1] not in self.closing_tags

    def _open(self, bracket: str, start: int) -> None:
        function = self._function_at_brace() if bracket == "{" and self.stack[-1].kind in ("", *OPENERS.values()) else None
        if bracket == "{":
            self.stack[-1].extends = False
        if function:
            self.stack[-1].parameters = None
            self.open.append(function)
        self.stack.append(_Frame(bracket, len(self.tokens), function))
        self._add(bracket, start)

    def _close(self, bracket: str, start: int) -> bool:
        frame = self.stack[-1]
        if frame.kind != OPENERS[bracket]:
            return False
        self.stack.pop()
        self.opener[len(self.tokens)] = frame.token
        self._add(bracket, start)
        if frame.function:
            frame.function.end = self._line(start)
            self.done.append(self.open.pop())
        return True

    def _line(self, pos: int) -> int:
        return bisect_right(self.newlines, pos - 1) + 1

    # Below, an index is that of a token.

    def _function_at_brace(self) -> Function | None:
        """The function whose body the `{` after the last token opens, if it opens one."""
        last = len(self.tokens) - 1
        token = self._token(last)
        if token == "=>":
            return self._arrow_function(last)
        function = self._function_with(self.opener[last]) if token == ")" else None
        parameters = self.stack[-1].parameters
        if not function and parameters is not None and (_is_word(token) or token[:1] in (">", "]", "}", ")", "'", '"', "`")):
            # After a return type.
            function = self._function_with(parameters)
        return function

    def _function_with(self, parameters: int) -> Function | None:
        """The function or method whose parameter list starts at `parameters`. None for a call, `if (` and the like."""
        name = self._before_type_parameters(parameters - 1)
        token = self._token(name)
        before = name - 1
        if token == "]":
            opener = self.opener[name]
            # Not all of it: it can hold other functions with such a name, and so on.
            return self._function(self.source[self.starts[opener] : min(self.starts[name] + 1, self.starts[opener] + MAX_NAME + 1)], opener)
        if token[:1] in ("'", '"'):
            return self._function(token[1:-1], name)
        if token == "function" or (token == "*" and self._token(before) == "function"):
            start = self._with_async(name if token == "function" else before)
            return self._function(self._assigned_name(start), start)
        if not _is_word(token) or token in CONTROL_WORDS or token == "super" or self._token(before) in (".", "?.", "?", "@", "new", "extends"):
            return None
        if self._token(before) == "*":
            before -= 1
        return self._function(token, self._with_async(before) if self._token(before) == "function" else name)

    def _arrow_function(self, arrow: int) -> Function:
        last = arrow - 1
        parameters = self.stack[-1].parameters
        if self._token(last) == ")":
            start = self.opener[last]
        elif parameters is None or (_is_word(self._token(last)) and self._token(last - 1) in ("", "(", ",", "=", "=>", "async")):
            start = last
        else:
            # `(a): Type => {`
            start = parameters
        start = self._with_async(self._before_type_parameters(start - 1) + 1)
        return self._function(self._assigned_name(start), start)

    def _function(self, name: str, start: int) -> Function:
        return Function(name, self._line(self.starts[max(start, 0)]) if self.starts else 1)

    def _with_async(self, index: int) -> int:
        return index - 1 if self._token(index - 1) == "async" else index

    def _before_type_parameters(self, index: int) -> int:
        """The token before the `<...>` that ends at `index`, or `index` when none does."""
        return self.angle.get(index, index + 1) - 1

    def _assigned_name(self, start: int) -> str:
        """The name of the variable, field or property that the expression starting at `start` is assigned to."""
        name = start - 2
        if self._token(start - 1) == ":" and self._token(name - 1) in ("{", ","):
            return self._plain_name(name)
        if self._token(start - 1) != "=":
            return "anonymous"
        return self._plain_name(self._before_type(name))

    def _plain_name(self, index: int) -> str:
        token = self._token(index)
        if token[:1] in ("'", '"'):
            return token[1:-1]
        return token if _is_word(token) else "anonymous"

    def _before_type(self, index: int) -> int:
        """The token before the `: Type` that ends at `index`, or `index` when there is no type."""
        at = index
        for _ in range(LOOK_BACK):
            token = self._token(at)
            ends_value = _is_word(token) or token[:1] in (">", "]", "}", ")", "'", '"', "`")
            if token in ("", ";", ",", "(", "[", "{", "=", "const", "let", "var"):
                break
            if token == ":":
                return at - 1 - (self._token(at - 1) == "?")
            if ends_value and _is_word(self._token(at + 1)) and self._line(self.starts[at]) != self._line(self.starts[at + 1]):
                # The end of the statement before, which has no semicolon.
                break
            before = self._before_type_parameters(at)
            at = before if before != at else self.opener.get(at, at) - 1
        return index


class _JsBranches(_JsScanner):
    """Remembers which tokens branch and which open the body of a function."""

    def __init__(self, source: str, jsx: bool, typescript: bool):
        super().__init__(source, jsx, typescript)
        self.decisions: set[int] = set()
        # For each `{` of a function the function, and its first token.
        self.bodies: dict[int, tuple[Function, int]] = {}
        self.function_start = 0

    def _count(self) -> None:
        super()._count()
        # The token is added after this.
        self.decisions.add(len(self.tokens))

    def _function(self, name: str, start: int) -> Function:
        self.function_start = start
        return super()._function(name, start)

    def _open(self, bracket: str, start: int) -> None:
        super()._open(bracket, start)
        if self.stack[-1].function:
            self.bodies[self.stack[-1].token] = self.stack[-1].function, self.function_start


# A word at the start of a line that goes on with the expression before.
CONTINUES = {"in", "of", "instanceof", "as", "satisfies", "extends", "implements"}


@dataclass(slots=True)
class _Level:
    """Something that is open: a bracket, a statement without braces that is the body of another, or a value that ends with the expression."""

    kind: str
    # The levels of nesting it adds.
    nests: int = 0
    # What it is the body of: "if", "else", "do" or another word.
    body: str = ""
    # The logical operators whose operands we are among.
    operators: tuple[str, ...] = ()
    # Whether it is the body of a function.
    is_function: bool = False


# ponytail: works on tokens, without a syntax tree. The end of a body without braces goes by semicolons and line ends. An
# arrow function without a block has no number of its own and counts for the function around it, or for none, and what is in
# no function is not measured. A real parser would see all of it.
class _JsFlow:
    """Tallies the cognitive complexity of the functions of a scanned file."""

    def __init__(self, scanner: _JsBranches):
        self.scanner = scanner
        self.token = scanner._token
        self.closer = {opener: closer for closer, opener in scanner.opener.items()}
        # The functions we are in, each with the nesting at which it starts. The first one is for what is in none.
        self.open = [(_Tally(Function("", 0), ""), 0)]
        self.nesting = 0
        self.levels = [_Level("bracket")]
        # What the body that starts at the next token belongs to.
        self.body = ""
        # By the `)` after a condition or the like, what the body after it belongs to.
        self.headers: dict[int, str] = {}
        # An `else`, or the `while` of a `do`, that goes with a statement that has ended.
        self.expected = -1

    def run(self) -> None:
        for i, token in enumerate(self.scanner.tokens):
            if self.body and token != "{":
                self._push(_Level("statement", 1, self.body))
                self.body = ""
            elif i != self.expected and self._starts_statement(i, token):
                self._end_statement(i)
            if token in ("(", "[", "{"):
                self._open(i)
            elif i in self.scanner.opener:
                self._close(i)
            elif _is_word(token):
                self._word(i, token)
            else:
                self._sign(i, token)

    # Additions

    def _add(self) -> None:
        tally, base = self.open[-1]
        tally.add(self.nesting - base)

    def _word(self, i: int, word: str) -> None:
        tally, _ = self.open[-1]
        is_member = self.token(i - 1) in (".", "?.")
        is_name = is_member or self.token(i + 1) == ":"
        if (i in self.scanner.decisions and word != "case") or (word == "switch" and self.token(i + 1) == "(" and not is_name):
            self._control(i, word)
        elif word == "else" and not is_name:
            tally.total += 1
            self.body = "" if self.token(i + 1) == "if" else "else"
        elif word in ("break", "continue") and not is_name:
            tally.total += _is_word(self.token(i + 1)) and self._line(i) == self._line(i + 1)
        elif self.token(i + 1) == "(" and (not is_member or self.token(i - 2) == "this"):
            tally.call(f"self.{word}" if is_member else word)

    def _control(self, i: int, word: str) -> None:
        header = i + 1 + (self.token(i + 1) == "await")
        if i == self.expected and word == "while":
            word = "end of do"
        elif word != "if" or self.token(i - 1) != "else":
            self._add()
        if self.token(header) == "(" and word != "do":
            self.headers[self.closer[header]] = word
        elif word in ("do", "catch"):
            self.body = word

    def _sign(self, i: int, sign: str) -> None:
        level = self.levels[-1]
        if sign in ("&&", "||", "??"):
            is_assignment = self.token(i + 1) == "=" and self.scanner.starts[i + 1] == self.scanner.starts[i] + 2
            self.open[-1][0].total += sign not in level.operators and not is_assignment
            # `&&` binds more than the others, so one of those ends its operands.
            level.operators = tuple({*level.operators, sign}) if sign == "&&" else (sign,)
        elif sign == "?" and i in self.scanner.decisions:
            level.operators = ()
            self._add()
            self._push(_Level("value", 1))
        elif sign == "=>" and i + 1 not in self.scanner.bodies:
            self._push(_Level("value", 1, "=>"))
        elif sign == ",":
            self._end_values()
        elif sign == ";":
            self._end_statement(i + 1)
        elif sign in ("=", ":"):
            if sign == "=" and level.body == "=>":
                # The arrow was that of a type.
                self._pop()
            self.levels[-1].operators = ()

    # Levels

    def _push(self, level: _Level) -> None:
        self.levels.append(level)
        self.nesting += level.nests

    def _pop(self) -> _Level:
        level = self.levels.pop()
        self.nesting -= level.nests
        return level

    def _end_values(self) -> None:
        while self.levels[-1].kind == "value":
            self._pop()
        self.levels[-1].operators = ()

    def _open(self, i: int) -> None:
        self._push(_Level("bracket", 1 if self.body else 0, self.body, is_function=i in self.scanner.bodies))
        self.body = ""
        if i in self.scanner.bodies:
            function, start = self.scanner.bodies[i]
            is_method = _is_word(self.token(start)) and self.token(start) not in ("function", "async") and self.token(i - 1) != "=>"
            self.open.append((_Tally(function, f"self.{function.name}" if is_method else function.name), self.nesting))

    def _close(self, i: int) -> None:
        while self.levels[-1].kind != "bracket":
            self._pop()
        level = self._pop()
        if level.is_function:
            tally, _ = self.open.pop()
            tally.function.cognitive = tally.total
        header = self.headers.pop(i, "")
        if header == "end of do":
            self._finish("", i + 1)
        elif header:
            self.body = header
        elif level.body:
            self._finish(level.body, i + 1)

    def _starts_statement(self, i: int, token: str) -> bool:
        """True for the first token of a statement after one that has no semicolon, and for an `else` after one."""
        if token == "else" and self.levels[-1].kind != "bracket":
            return self.token(i + 1) != ":"
        before = self.token(i - 1)
        ends_value = before not in BEFORE_EXPRESSION if _is_word(before) else before[:1] in (")", "]", "}", "'", '"', "`")
        return ends_value and _is_word(token) and token not in CONTINUES and self._line(i - 1) != self._line(i)

    def _line(self, i: int) -> int:
        return self.scanner._line(self.scanner.starts[i])

    def _end_statement(self, following: int) -> None:
        self._end_values()
        if self.levels[-1].kind == "statement":
            self._finish(self._pop().body, following)

    def _finish(self, body: str, following: int) -> None:
        """The body of a statement has ended, and so have the statement and those of which it is the body, unless `following` goes on with one."""
        while (body, self.token(following)) not in (("if", "else"), ("do", "while")):
            self._end_values()
            if self.levels[-1].kind != "statement":
                return
            body = self._pop().body
        self.expected = following


def js_functions(source: str, *, jsx: bool, typescript: bool) -> tuple[str | None, list[Function]]:
    """The reason the source cannot be measured, if there is one, and its functions."""
    scanner = _JsBranches(source, jsx, typescript)
    reason = scanner.run()
    if reason:
        return reason, []
    _JsFlow(scanner).run()
    return None, scanner.done
