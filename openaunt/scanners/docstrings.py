"""Functions, methods and classes without documentation. Also what the scanners deadcode.py and duplicates.py share.

In Python these are all from PYTHON_LINES lines on, private and nested ones too. In JavaScript and TypeScript they are the
functions and methods with a name from JS_LINES lines on, and the exported classes, and only a comment like /** this */
right before one documents it. A caller can choose public ones only: of more than SHORT_LINES lines, in Python with
no underscore in front and in JavaScript exported, where a // comment documents them as well.
"""

import ast
import re
import warnings
from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Iterator
from functools import wraps
from typing import Any

from . import tracked_texts
from .complexity import BEFORE_EXPRESSION, FUNCTIONS, JS_FILES, LOOK_BACK, TAG_TEXT, ParserError, ParserProcess, _is_generated, _is_word, _JsScanner
from .sast import IGNORED, MAX_FINDINGS_PER_RULE, MAX_STEPS, OPERATOR_WORDS, OUT_OF_MEMORY, TEST_FILE, TOO_MUCH_WORK, TooManySteps, _left_out, add_findings, visible

# From this many lines on, including the one with the name, documentation is expected.
PYTHON_LINES = 8
JS_LINES = 12
# When only public ones are asked for, one of at most this many lines needs none.
SHORT_LINES = 10
# More than of other rules, because one large file can have hundreds, and their number is what is looked at.
MAX_IN_FILE = 500
MAX_TITLE = 200
MAX_BODY = 2000

VENDORED = re.compile(r"(?:^|/)(?:node_modules|vendor|third_party|dist|build)/")
# The line ends that Python counts.
NEWLINE = re.compile(r"\r\n|\r|\n")
WORD = re.compile(r"[\w$]++")


# Shared


class Budget:
    """Counts the steps that one file takes. A count and not a time, so that the result is always the same."""

    steps = 0

    def spend(self, steps: int = 1) -> None:
        self.steps += steps
        if self.steps > MAX_STEPS:
            raise TooManySteps

    def walk(self, tree: ast.AST) -> Iterator[ast.AST]:
        for node in ast.walk(tree):
            self.spend()
            yield node


def limited(function: Callable[..., tuple]) -> Callable[..., tuple]:
    """For a function that gives the reason why a file cannot be scanned, and a result. A file that is too much for it gets a reason too."""

    @wraps(function)
    def wrapper(*args: Any) -> tuple:
        try:
            return function(*args)
        except TooManySteps:
            return TOO_MUCH_WORK, None
        except (MemoryError, RecursionError):
            return OUT_OF_MEMORY, None

    return wrapper


def is_test_code(name: str) -> bool:
    return bool(TEST_FILE.search(name)) or name.rpartition("/")[2] == "conftest.py"


def source_texts(root: str, wanted: Callable[[str], bool], skipped: list[dict]) -> Iterator[tuple[str, str]]:
    """The name and text of each tracked file that is `wanted` and written by hand. Adds the others that are wanted to `skipped`."""
    for name, reason, text in tracked_texts(root, wanted):
        if VENDORED.search(name):
            reason = "vendored"
        elif _is_generated(name, text):
            reason = "generated"
        if reason:
            skipped.append({"path": name, "reason": reason})
        else:
            yield name, text


def shown(text: str, limit: int) -> str:
    text = visible(text[: limit + 1])
    return text if len(text) <= limit else text[: limit - 1] + "…"


def quality_finding(file: str, line: int, rule: str, title: str, body: str, severity: str = "minor") -> dict:
    return {"file": file, "line": line, "severity": severity, "category": "quality", "title": shown(title, MAX_TITLE), "body": shown(body, MAX_BODY), "rule": rule}


def without_ignored(findings: list[dict], lines: list[str]) -> list[dict]:
    """The findings of one file, in order, except those on a line with the ignore marker."""
    # Each line once: a long one can have many findings.
    ignored = {number for number in {f["line"] for f in findings} if IGNORED.search(lines[number - 1])}
    return sorted((f for f in findings if f["line"] not in ignored), key=lambda f: (f["line"], f["rule"], f["title"]))


def first_of_each_rule(findings: list[dict], skipped: list[dict], limit: int = MAX_FINDINGS_PER_RULE) -> list[dict]:
    """At most `limit` of each rule in each file. Adds how many more there are to `skipped`."""
    counts: Counter = Counter()
    kept = []
    for finding in findings:
        place = finding["file"], finding["rule"]
        counts[place] += 1
        if counts[place] <= limit:
            kept.append(finding)
    skipped += [_left_out(file, rule, count - limit, f"{limit} for each rule in a file") for (file, rule), count in counts.items() if count > limit]
    return kept


def python_tree(source: str) -> tuple[str | None, ast.AST | None]:
    """The reason the source cannot be parsed, or its tree. For functions that run in the parser process, which has a time limit."""
    try:
        with warnings.catch_warnings():
            # Such as an invalid escape sequence in a string.
            warnings.simplefilter("ignore")
            return None, ast.parse(source)
    except (SyntaxError, ValueError):
        return "syntax error", None
    except (RecursionError, MemoryError):
        return "nested too deeply to parse", None


def in_parser(parser: ParserProcess, function: Callable[[str], tuple[str | None, Any]], text: str) -> tuple[str | None, Any]:
    """What `function` gives for `text`: the reason it cannot be read, or a result."""
    try:
        return parser.run(function, text)
    except ParserError as err:
        return str(err), None


class JsCode(Budget, _JsScanner):
    """The tokens of a file, and what the tokenizer leaves out. An index is that of a token."""

    def __init__(self, file: str, source: str):
        super().__init__(source, jsx=not file.endswith(".ts"), typescript=file.endswith((".ts", ".tsx")))
        # The start and end of each comment.
        self.comments: list[tuple[int, int]] = []
        # The names in the tags of elements, which are not among the tokens.
        self.tag_words: set[str] = set()
        self.has_elements = False
        # The `{` of the body of a function, by the first token of the function.
        self.bodies: dict[int, int] = {}
        # The name of the function, by the same token.
        self.names: dict[int, str] = {}
        self.function_start = 0
        self.closer: dict[int, int] = {}

    def run(self) -> str | None:
        reason = super().run()
        self.closer = {opener: closer for closer, opener in self.opener.items()}
        return reason

    def _add_comment(self, start: int) -> None:
        if self.source.startswith(("//", "/*"), start):
            self.comments.append((start, self.pos))

    def _code(self) -> bool:
        self.spend()
        start = self.pos
        balanced = super()._code()
        self._add_comment(start)
        return balanced

    def _tag(self) -> bool:
        text = TAG_TEXT.match(self.source, self.pos)
        self.tag_words.update(WORD.findall(text[0]))
        balanced = super()._tag()
        self._add_comment(text.end())
        return balanced

    def _element(self, start: int) -> bool:
        found = super()._element(start)
        if found:
            self.has_elements = True
            self.tag_words.update(WORD.findall(self.source[start : self.pos]))
        return found

    def _function(self, name: str, start: int) -> Any:
        self.function_start = start
        return super()._function(name, start)

    def _open(self, bracket: str, start: int) -> None:
        super()._open(bracket, start)
        if function := self.stack[-1].function:
            self.bodies[self.function_start] = self.stack[-1].token
            self.names[self.function_start] = function.name

    def token(self, i: int) -> str:
        # Nearly every loop over tokens comes here.
        self.spend()
        return self._token(i)

    def line(self, i: int) -> int:
        return self._line(self.starts[i])

    def after(self, i: int) -> int:
        """The token after `i`, or after the bracket that closes when `i` opens one."""
        return self.closer.get(i, i) + 1

    def outermost(self) -> Iterator[int]:
        """The tokens that are in no bracket."""
        i = 0
        while i < len(self.tokens):
            self.spend()
            yield i
            i = self.after(i)

    def starts_statement(self, i: int) -> bool:
        """True when token `i` starts a statement, also after one without a semicolon."""
        before = self.token(i - 1)
        if before in ("", ";", "{", "}"):
            return True
        ends_value = (_is_word(before) and before not in BEFORE_EXPRESSION) or before[0] in ")]'\"`"
        return ends_value and _is_word(self.token(i)) and self.token(i) not in OPERATOR_WORDS and self.line(i - 1) != self.line(i)

    def entries(self, brace: int) -> list[list[int]]:
        """The tokens of each part of the `{ a, b as c }` that starts at `brace`. None when there are brackets in it."""
        parts: list[list[int]] = [[]]
        for i in range(brace + 1, self.closer[brace]):
            self.spend()
            if i in self.closer:
                return []
            if self.tokens[i] == ",":
                parts.append([])
            else:
                parts[-1].append(i)
        return [part for part in parts if part]


# What it is, its name, its line and how many lines it has.
Item = tuple[str, str, int, int]

# Python


@limited
def undocumented_python(source: str) -> tuple[str | None, list[tuple[Item, bool]]]:
    """Each function, method and class without documentation, and whether it is public. Runs in the parser process."""
    reason, tree = python_tree(source)
    budget = Budget()
    found = []
    nodes = [(tree, False, True)] if tree else []
    while nodes:
        budget.spend()
        node, in_class, is_public = nodes.pop()
        if isinstance(node, (*FUNCTIONS, ast.ClassDef)):
            is_class = isinstance(node, ast.ClassDef)
            is_public = is_public and not node.name.startswith("_")
            lines = node.end_lineno - node.lineno + 1
            if lines >= PYTHON_LINES and ast.get_docstring(node, clean=False) is None and not any(_is_exempt(d) for d in node.decorator_list):
                found.append((("class" if is_class else "method" if in_class else "function", node.name, node.lineno, lines), is_public))
            in_class, is_public = is_class, is_public and is_class
        nodes += [(child, in_class, is_public) for child in ast.iter_child_nodes(node) if isinstance(child, (ast.stmt, ast.ExceptHandler, ast.match_case))]
    return reason, found


def _is_exempt(decorator: ast.expr) -> bool:
    """True when another function has the documentation: that of the property, of the implementation or of the base class."""
    if isinstance(decorator, ast.Attribute):
        return decorator.attr in ("setter", "deleter", "overload", "override")
    return isinstance(decorator, ast.Name) and decorator.id in ("overload", "override")


# JavaScript and TypeScript

MODIFIERS = {"export", "default", "declare", "abstract", "async"}
# The start of a comment that is there for a tool.
DIRECTIVE = re.compile(rf"/[/*]++[\s*]*+(?:eslint-disable|@ts-ignore|@ts-expect-error|prettier-ignore|istanbul\s++ignore|noqa\b|type:\s*+ignore|pragma\b|{IGNORED.pattern})")


# What can be between the start of a statement or member and the name of the function in it.
DECLARING = MODIFIERS | {"const", "let", "var", "static", "public", "private", "protected", "readonly", "override", "accessor", "get", "set", "*"}


def undocumented_js(js: JsCode, public_only: bool = False) -> list[Item]:
    """Each function and method with a name, and each exported class, without documentation, or only the exported functions and classes.

    What a call returns, as in `export const A = memo(() => ...)`, is not taken for a function.
    """
    shortest, marks = (SHORT_LINES + 1, ("//", "/**")) if public_only else (JS_LINES, ("/**",))
    comment_ends = [end for _, end in js.comments]
    found, seen = _undocumented_outside(js, public_only, shortest, marks, comment_ends)
    if public_only:
        return found
    # ponytail: of the functions in brackets, only those with a block, and overloads are not looked for. These are rare there.
    for start, brace in js.bodies.items():
        js.spend()
        name, end = js.names[start], js.closer[brace]
        if end in seen or name == "anonymous":
            continue
        first = _statement_start(js, start)
        lines = js.line(end) - js.line(first) + 1
        if lines >= shortest and not _is_documented(js, _first_decorator(js, first), comment_ends, marks):
            is_method = _is_word(js.token(start)) and js.token(start) not in ("function", "async") and js.token(brace - 1) != "=>"
            found.append(("method" if is_method else "function", name, js.line(first), lines))
    return found


def _statement_start(js: JsCode, start: int) -> int:
    """The first token of the statement or member that gives the function at `start` its name."""
    first = start
    if js.token(first - 1) in ("=", ":"):
        first = js._before_type(first - 2) if js.token(first - 1) == "=" else first - 2
        while js.token(first - 1) == ".":
            first -= 2
    while js.token(first - 1) in DECLARING:
        first -= 1
    return max(first, 0)


def _undocumented_outside(js: JsCode, public_only: bool, shortest: int, marks: tuple[str, ...], comment_ends: list[int]) -> tuple[list[Item], set[int]]:
    """Those that are declared in no bracket, and the last token of each function and class that was looked at."""
    exported = _exported_names(js)
    # Of functions with overloads. The documentation can be at any of them.
    documented_overloads = set()
    found, seen = [], set()
    for i in js.outermost():
        if js.token(i) not in ("function", "class", "const", "let", "var"):
            continue
        first = i
        while js.token(first - 1) in MODIFIERS:
            first -= 1
        name, end = _declared(js, i)
        is_class = js.token(i) == "class"
        is_others = name not in exported and (public_only or is_class)
        if not name or not (js.token(first) == "export" or (js.starts_statement(first) and not is_others)):
            continue
        seen.add(end)
        documented = _is_documented(js, _first_decorator(js, first), comment_ends, marks)
        if end is None:
            if documented:
                documented_overloads.add(name)
        elif js.line(end) - js.line(first) + 1 >= shortest and not documented and name not in documented_overloads:
            found.append(("class" if is_class else "function", name, js.line(first), js.line(end) - js.line(first) + 1))
    return found, seen


def _exported_names(js: JsCode) -> set[str]:
    """The names in `export { a, b as c }` and `export default a`."""
    names = set()
    for i in js.outermost():
        if js.token(i) != "export":
            continue
        if js.token(i + 1) == "{" and js.token(js.after(i + 1)) != "from":
            names.update(js.token(part[0]) for part in js.entries(i + 1))
        elif js.token(i + 1) == "default":
            names.add(js.token(i + 2))
    return names


def _declared(js: JsCode, i: int) -> tuple[str, int | None]:
    """The name of what the declaration at `i` declares, and its last token. No name when it is no function or class, and no token when it has no body."""
    if js.token(i) == "function":
        name = i + 1 + (js.token(i + 1) == "*")
        body = js.bodies.get(i - 1 if js.token(i - 1) == "async" else i)
        return js.token(name) if _is_word(js.token(name)) else "default", js.closer.get(body)
    if js.token(i) == "class":
        name = js.token(i + 1)
        return name if _is_word(name) and name != "extends" else "default", _class_end(js, i)
    end = _function_value_end(js, _value(js, i + 1))
    return (js.token(i + 1), end) if end else ("", None)


def _class_end(js: JsCode, i: int) -> int | None:
    i += 1
    while js.token(i) not in ("", ";", "class"):
        # Not that of a type, as in `extends A<{ b: string }>`.
        if js.token(i) == "{" and js.token(i - 1) not in ("<", ",", ":", "=", "|", "&"):
            return js.closer[i]
        i = js.after(i)
    return None


def _value(js: JsCode, name: int) -> int:
    """The first token of the value that the variable `name` gets, or -1."""
    i = name + 1
    if js.token(i) == ":":
        i = _find(js, "=", i)
    return i + 1 if js.token(i) == "=" else -1


def _find(js: JsCode, token: str, i: int) -> int:
    """The next such token after a type that starts at `i`, or -1."""
    for _ in range(LOOK_BACK):
        if js.token(i) in ("", ";", token):
            break
        i = js.after(i)
    return i if js.token(i) == token else -1


def _function_value_end(js: JsCode, start: int) -> int | None:
    """The last token of the function that the expression at `start` is, if it is one."""
    if start in js.bodies:
        return js.closer[js.bodies[start]]
    i = start + (js.token(start) == "async")
    if js.token(i) == "<":
        i = _find(js, "(", i)
    if js.token(i) != "(" and not _is_word(js.token(i)):
        return None
    i = js.after(i)
    if js.token(i) == ":":
        i = _find(js, "=>", i)
    if js.token(i) != "=>":
        return None
    # An arrow function without a block body.
    i = js.after(i + 1)
    while js.token(i) not in ("", ";", ",", "const", "let", "var") and not js.starts_statement(i):
        i = js.after(i)
    return min(i, len(js.tokens)) - 1


def _first_decorator(js: JsCode, i: int) -> int:
    """The first token of the decorators before `i`, or `i` when there are none."""
    while True:
        name = i - 1
        if js.token(name) == ")":
            name = js.opener[name] - 1
        while js.token(name - 1) == ".":
            name -= 2
        if js.token(name - 1) != "@":
            return i
        i = name - 1


def _is_documented(js: JsCode, first: int, comment_ends: list[int], marks: tuple[str, ...]) -> bool:
    """True when a comment that starts with one of `marks` ends on the line before token `first`, or on the same line. There can be comments for tools between them."""
    line = js.line(first)
    for at in range(bisect_right(comment_ends, js.starts[first]) - 1, -1, -1):
        js.spend()
        start = js.comments[at][0]
        # A comment at the end of the statement before belongs to that one.
        if line - js._line(comment_ends[at] - 1) > 1 or (first and js._line(js.starts[first - 1]) == js._line(start)):
            return False
        if not DIRECTIVE.match(js.source, start):
            return js.source.startswith(marks, start)
        line = js._line(start)
    return False


# The scan

RULES = {"function": "OC-DOC-001", "class": "OC-DOC-002", "method": "OC-DOC-003"}
# What a list calls all findings of one rule.
GROUP_TITLES = {rule: f"Undocumented {kind}" for kind, rule in RULES.items()}


@limited
def _undocumented(name: str, text: str, parser: ParserProcess, public_only: bool) -> tuple[str | None, list]:
    """The findings of one file."""
    is_python = name.endswith(".py")
    if is_python:
        reason, items = in_parser(parser, undocumented_python, text)
        found = [] if reason else [item for item, is_public in items if not public_only or (is_public and item[3] > SHORT_LINES)]
    else:
        js = JsCode(name, text)
        reason = js.run()
        found = [] if reason else undocumented_js(js, public_only)
    if reason:
        return reason, []
    least = SHORT_LINES + 1 if public_only else PYTHON_LINES if is_python else JS_LINES
    lines = NEWLINE.split(text) if is_python else text.split("\n")
    return None, without_ignored([_finding(name, item, least, public_only) for item in found], lines)


def _finding(file: str, item: Item, least: int, public_only: bool) -> dict:
    kind, name, line, lines = item
    comment = "docstring" if file.endswith(".py") else "documentation comment" if public_only else "documentation comment (/** … */) right before it"
    body = f"This {kind} is {lines} lines long and has no {comment} that says what it does. One is expected from {least} lines on{', for what is public' if public_only else ''}."
    return {**quality_finding(file, line, RULES[kind], f"Undocumented {kind} {name}", body), "unit": kind, "lines": lines}


def summarise_docstrings(findings: list[dict]) -> dict:
    """How many functions, methods and classes have no documentation."""
    counts = Counter(f["rule"] for f in findings)
    return {kind: counts[rule] for kind, rule in RULES.items()}


def scan_docstrings(root: str, public_only: bool = False) -> dict:
    """Report the functions, methods and classes in Python, JavaScript and TypeScript files that have no documentation, or only the public ones."""
    findings, skipped = [], []
    with ParserProcess() as parser:
        for name, text in source_texts(root, lambda name: name.endswith((".py", *JS_FILES)) and not is_test_code(name), skipped):
            reason, found = _undocumented(name, text, parser, public_only)
            if reason:
                skipped.append({"path": name, "reason": reason})
            else:
                add_findings(findings, first_of_each_rule(found, skipped, MAX_IN_FILE), skipped)
    return {"findings": findings, "skipped": skipped, "errors": [], "summary": summarise_docstrings(findings)}
