"""Public functions and classes without documentation. Also what the scanners deadcode.py and duplicates.py share."""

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
from .sast import IGNORE, MAX_FINDINGS_PER_RULE, MAX_STEPS, OPERATOR_WORDS, OUT_OF_MEMORY, TEST_FILE, TOO_MUCH_WORK, TooManySteps, _left_out, add_findings, visible

# A function or class of at most this many lines needs no documentation.
SHORT_LINES = 10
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
    ignored = {number for number in {f["line"] for f in findings} if IGNORE in lines[number - 1]}
    return sorted((f for f in findings if f["line"] not in ignored), key=lambda f: (f["line"], f["rule"], f["title"]))


def first_of_each_rule(findings: list[dict], skipped: list[dict]) -> list[dict]:
    """At most MAX_FINDINGS_PER_RULE of each rule in each file. Adds how many more there are to `skipped`."""
    counts: Counter = Counter()
    kept = []
    for finding in findings:
        place = finding["file"], finding["rule"]
        counts[place] += 1
        if counts[place] <= MAX_FINDINGS_PER_RULE:
            kept.append(finding)
    skipped += [_left_out(file, rule, count - MAX_FINDINGS_PER_RULE, f"{MAX_FINDINGS_PER_RULE} for each rule in a file") for (file, rule), count in counts.items() if count > MAX_FINDINGS_PER_RULE]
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
        if self.stack[-1].function:
            self.bodies[self.function_start] = self.stack[-1].token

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


# Python


@limited
def undocumented_python(source: str) -> tuple[str | None, list[tuple[str, str, int]]]:
    """The kind, name and line of each public function and class without documentation. Runs in the parser process."""
    reason, tree = python_tree(source)
    budget = Budget()
    found = []
    nodes = [tree] if tree else []
    while nodes:
        budget.spend()
        node = nodes.pop()
        if isinstance(node, (*FUNCTIONS, ast.ClassDef)):
            if node.name.startswith("_"):
                continue
            is_class = isinstance(node, ast.ClassDef)
            if _needs_documentation(node):
                found.append(("class" if is_class else "function", node.name, node.lineno))
            if not is_class:
                continue
        nodes += [child for child in ast.iter_child_nodes(node) if isinstance(child, (ast.stmt, ast.ExceptHandler, ast.match_case))]
    return reason, found


def _needs_documentation(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> bool:
    lines = node.end_lineno - node.lineno + 1
    return lines > SHORT_LINES and ast.get_docstring(node, clean=False) is None and not any(_is_exempt(d) for d in node.decorator_list)


def _is_exempt(decorator: ast.expr) -> bool:
    """True when another function has the documentation: that of the property, of the implementation or of the base class."""
    if isinstance(decorator, ast.Attribute):
        return decorator.attr in ("setter", "deleter", "overload", "override")
    return isinstance(decorator, ast.Name) and decorator.id in ("overload", "override")


# JavaScript and TypeScript

MODIFIERS = {"export", "default", "declare", "abstract", "async"}
# The start of a comment that is there for a tool.
DIRECTIVE = re.compile(rf"/[/*]++[\s*]*+(?:eslint-disable|@ts-ignore|@ts-expect-error|prettier-ignore|istanbul\s++ignore|noqa\b|type:\s*+ignore|pragma\b|{IGNORE})")


def undocumented_js(js: JsCode) -> list[tuple[str, str, int]]:
    """The kind, name and line of each exported function and class without documentation.

    What a call returns, as in `export const A = memo(() => ...)`, is not taken for a function.
    """
    exported = _exported_names(js)
    comment_ends = [end for _, end in js.comments]
    # Of functions with overloads. The documentation can be at any of them.
    documented_overloads = set()
    found = []
    for i in js.outermost():
        if js.token(i) not in ("function", "class", "const", "let", "var"):
            continue
        first = i
        while js.token(first - 1) in MODIFIERS:
            first -= 1
        name, end = _declared(js, i)
        if not name or not (js.token(first) == "export" or (name in exported and js.starts_statement(first))):
            continue
        documented = _is_documented(js, _first_decorator(js, first), comment_ends)
        if end is None:
            if documented:
                documented_overloads.add(name)
        elif js.line(end) - js.line(first) + 1 > SHORT_LINES and not documented and name not in documented_overloads:
            found.append(("class" if js.token(i) == "class" else "function", name, js.line(first)))
    return found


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


def _is_documented(js: JsCode, first: int, comment_ends: list[int]) -> bool:
    """True when a documentation comment ends on the line before token `first`, or on the same line. There can be comments for tools between them."""
    line = js.line(first)
    for at in range(bisect_right(comment_ends, js.starts[first]) - 1, -1, -1):
        js.spend()
        start = js.comments[at][0]
        # A comment at the end of the statement before belongs to that one.
        if line - js._line(comment_ends[at] - 1) > 1 or (first and js._line(js.starts[first - 1]) == js._line(start)):
            return False
        if not DIRECTIVE.match(js.source, start):
            return js.source.startswith(("//", "/**"), start)
        line = js._line(start)
    return False


# The scan

RULES = {"function": "OC-DOC-001", "class": "OC-DOC-002"}


@limited
def _undocumented(name: str, text: str, parser: ParserProcess) -> tuple[str | None, list]:
    """The findings of one file."""
    if name.endswith(".py"):
        reason, found = in_parser(parser, undocumented_python, text)
    else:
        js = JsCode(name, text)
        reason = js.run()
        found = [] if reason else undocumented_js(js)
    if reason:
        return reason, []
    comment = "docstring" if name.endswith(".py") else "documentation comment"
    body = f"It is public and longer than {SHORT_LINES} lines, but has no {comment} that says what it does."
    lines = NEWLINE.split(text) if name.endswith(".py") else text.split("\n")
    return None, without_ignored([quality_finding(name, line, RULES[kind], f"Undocumented {kind} {item}", body) for kind, item, line in found], lines)


def scan_docstrings(root: str) -> dict:
    """Report the public functions and classes in Python, JavaScript and TypeScript files that have no documentation."""
    findings, skipped = [], []
    with ParserProcess() as parser:
        for name, text in source_texts(root, lambda name: name.endswith((".py", *JS_FILES)) and not is_test_code(name), skipped):
            reason, found = _undocumented(name, text, parser)
            if reason:
                skipped.append({"path": name, "reason": reason})
            else:
                add_findings(findings, first_of_each_rule(found, skipped), skipped)
    return {"findings": findings, "skipped": skipped, "errors": []}
