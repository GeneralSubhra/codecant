"""Imports, variables, private functions and statements that are not used.

A line that contains the marker openaunt:ignore is not reported.
"""

import ast
import re
from collections import Counter
from collections.abc import Iterable, Iterator

from . import MEGABYTE, tracked_texts
from .complexity import FUNCTIONS, JS_FILES, ParserProcess, _is_word
from .docstrings import NEWLINE, WORD, Budget, JsCode, first_of_each_rule, in_parser, is_test_code, limited, python_tree, quality_finding, source_texts, without_ignored
from .sast import add_findings

# ponytail: goes by names within the repository, without types or a call graph. What a framework, reflection or a name
# put together at run time uses is invisible, so only what is very likely unused is reported, and names that are used
# anywhere under the same name hide a finding. The upgrade path is a real resolver.

IMPORT = "OC-DEAD-001"
VARIABLE = "OC-DEAD-002"
PRIVATE = "OC-DEAD-003"
UNREACHABLE = "OC-DEAD-004"
UNPACKED = "OC-DEAD-005"
# "certain" when nothing outside of the function can use it, "likely" when something that is not seen could.
RULES = {
    IMPORT: ("Unused import {}", "This name is imported but not used in this file, going by names alone; an import that is there for its side effects can stay.", "likely"),
    VARIABLE: ("Unused variable {}", "This variable gets a value that the function never reads, going by names alone.", "certain"),
    PRIVATE: ("Unused private {}", "Its name starts with an underscore and appears in no other place in the text files of the repository; a name that is put together at run time is not seen.", "likely"),
    UNREACHABLE: ("Unreachable code", "This directly follows a statement that always leaves the block, so it never runs.", "certain"),
    UNPACKED: ("Unused part {} of an unpacked value", "Other parts of this value are read, but the function never reads this one. An underscore at the start of its name says that this is meant.", "certain"),
}
# What a list calls all findings of one rule.
GROUP_TITLES = {
    IMPORT: "Unused import",
    VARIABLE: "Unused variable",
    PRIVATE: "Unused private function or class",
    UNREACHABLE: "Unreachable code",
    UNPACKED: "Unused part of an unpacked value",
}
# Rule, name and line.
Hit =tuple[str, str, int]


# Python

# With one of these a module or function can use its names without naming them.
MODULE_DYNAMIC = {"globals", "eval", "exec"}
FUNCTION_DYNAMIC = {"locals", "vars", "eval", "exec"}
MEANT_UNUSED = ("_", "dummy", "unused", "ignored")
TYPE_CALLS = {"cast", "TypeVar", "ForwardRef", "NewType", "NamedTuple", "TypedDict"}
TYPE_COMMENT = re.compile(r"#[ \t]*+type:([^\r\n]*+)")
DOTTED = re.compile(r"(?<!\w)\w++(?:\.\w++)++")
PYTHON_WORD = re.compile(r"\w++")
# Tells another tool to leave the line alone.
NOQA = re.compile(r"#[ \t]*+noqa\b", re.IGNORECASE)
PRIVATE_NAME = re.compile(r"(?<!\w)_[^\W_]\w*+")
# Of the files that are searched for private names.
MAX_TEXT_BYTES = 20 * MEGABYTE
# What a value can be made of to have no other use than the variable it goes to.
PLAIN = (ast.Constant, ast.Name, ast.List, ast.Tuple, ast.Set, ast.Dict, ast.UnaryOp, ast.unaryop, ast.expr_context)


class _Scope:
    """A module or function, with the names it assigns and those that it or a function in it reads."""

    def __init__(self, parent: "_Scope | None"):
        self.parent = parent
        self.assigned: dict[str, int] = {}
        # Those of them that keep an object alive or the result of a call.
        self.kept: set[str] = set()
        # Of each assignment to several names at once, these with their lines.
        self.unpacked: list[dict[str, int]] = []
        self.used: set[str] = set()


@limited
def unused_python(source: str) -> tuple[str | None, dict | None]:
    """The `hits` of a file, and the names of other modules it `uses`, as "module.name". Runs in the parser process."""
    reason, tree = python_tree(source)
    if not tree:
        return reason, None
    budget = Budget()
    quiet = {number for number, line in enumerate(NEWLINE.split(source), 1) if NOQA.search(line)}
    module, *functions = _scopes(tree, budget)
    module.used.update(word for text in TYPE_COMMENT.findall(source) for word in PYTHON_WORD.findall(text))
    hits = [*_unreachable_python(tree, budget), *_unused_variables(functions)]
    if not module.used & MODULE_DYNAMIC:
        hits += [*_unused_imports(tree, module.used, quiet), *_unused_private(tree, source)]
    return None, {"hits": [hit for hit in hits if hit[2] not in quiet], "uses": sorted(_uses(tree, budget))}


def _scopes(tree: ast.AST, budget: Budget) -> list[_Scope]:
    """The module, and each function in it."""
    scopes = [_Scope(None)]
    # A node, the scope it is in, and whether an assignment there is to a variable of that scope and not to one of a class.
    nodes = [(tree, scopes[0], True)]
    while nodes:
        budget.spend()
        node, scope, is_local = nodes.pop()
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Store):
            scope.used.add(node.id)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            scope.used.update(node.names)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            scope.used.add(node.target.id)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and is_local and node.value:
            is_plain = all(isinstance(part, PLAIN) for part in budget.walk(node.value))
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, (ast.Tuple, ast.List)):
                    scope.unpacked.append({part.id: part.lineno for part in budget.walk(target) if isinstance(part, ast.Name) and isinstance(part.ctx, ast.Store)})
                elif isinstance(target, ast.Name) and not is_plain:
                    scope.kept.add(target.id)
                # Setting a variable to None is a way to let go of its value.
                elif isinstance(target, ast.Name) and not (isinstance(node.value, ast.Constant) and node.value.value is None):
                    scope.assigned[target.id] = min(target.lineno, scope.assigned.get(target.id, target.lineno))
        elif isinstance(node, ast.ClassDef):
            is_local = False
        elif isinstance(node, (*FUNCTIONS, ast.Lambda)):
            scope, is_local = _Scope(scope), True
            scopes.append(scope)
        scope.used.update(_names_in_types(node, budget))
        nodes += [(child, scope, is_local) for child in ast.iter_child_nodes(node)]
    # Inner functions come after the ones around them.
    for scope in reversed(scopes[1:]):
        budget.spend(len(scope.used))
        scope.parent.used |= scope.used
    return scopes


def _names_in_types(node: ast.AST, budget: Budget) -> Iterator[str]:
    """The names in types that are written as a string."""
    if isinstance(node, ast.arg):
        types = [node.annotation]
    elif isinstance(node, ast.AnnAssign):
        types = [node.annotation, node.value if _last_name(node.annotation) == "TypeAlias" else None]
    elif isinstance(node, ast.Subscript) and _last_name(node.value)[:1].isupper():
        # As in `List["a"]`.
        types = [node.slice]
    elif isinstance(node, FUNCTIONS):
        types = [node.returns]
    elif isinstance(node, ast.Call) and _last_name(node.func) in TYPE_CALLS:
        types = [*node.args, *(k.value for k in node.keywords)]
    else:
        return
    for text in _strings(types, budget):
        yield from PYTHON_WORD.findall(text)


def _last_name(node: ast.AST) -> str:
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def _strings(nodes: Iterable[ast.AST | None], budget: Budget) -> Iterator[str]:
    for top in filter(None, nodes):
        for node in budget.walk(top):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                yield node.value


def _unused_variables(functions: list[_Scope]) -> Iterator[Hit]:
    for scope in functions:
        if not scope.used & FUNCTION_DYNAMIC:
            yield from ((VARIABLE, name, line) for name, line in scope.assigned.items() if name not in scope.used and name not in scope.kept and not name.startswith(MEANT_UNUSED))
            yield from ((UNPACKED, name, line) for name, line in _unread_parts(scope).items())


def _unread_parts(scope: _Scope) -> dict[str, int]:
    """The names that get a part of a value of which another part is read, each with the first line where it does."""
    # ponytail: only of assignments. The targets of a loop or a `with` are left alone, because these often have to be named.
    unread: dict[str, int] = {}
    for names in scope.unpacked:
        if not scope.used.isdisjoint(names):
            for name, line in names.items():
                if name not in scope.used and name not in scope.assigned and not name.startswith(MEANT_UNUSED):
                    unread[name] = min(line, unread.get(name, line))
    return unread


def _module_imports(tree: ast.AST) -> Iterator[ast.Import | ast.ImportFrom]:
    """The imports of the module, also those under `if TYPE_CHECKING`. Under a `try` or another `if` they choose between versions, often for other files."""
    for node in tree.body:
        for statement in node.body if isinstance(node, ast.If) and _last_name(node.test) == "TYPE_CHECKING" else [node]:
            if isinstance(statement, (ast.Import, ast.ImportFrom)):
                yield statement


def _unused_imports(tree: ast.AST, used: set[str], quiet: set[int]) -> Iterator[Hit]:
    exported = _exported(tree)
    if exported is None:
        return
    imports = list(_module_imports(tree))
    renamed = {alias.name for node in imports if isinstance(node, ast.Import) for alias in node.names if alias.asname}
    for node in imports:
        module = (getattr(node, "module", None) or "").rpartition(".")[2]
        # What a private module defines is often made public by importing it elsewhere.
        if module.startswith("_") or node.lineno in quiet:
            continue
        for alias in node.names:
            name = alias.asname or (alias.name.partition(".")[0] if isinstance(node, ast.Import) else alias.name)
            # `import a as a` is how a module says that it passes a name on. `import a.b` can be there for the `b` of `import a as c`.
            if name in used or name in exported or name == "*" or name.startswith("__") or alias.asname == alias.name:
                continue
            if name == alias.name or alias.asname or name not in renamed:
                yield IMPORT, alias.asname or alias.name, alias.lineno


def _exported(tree: ast.AST) -> set[str] | None:
    """The names in __all__, or None when it is computed."""
    names = set()
    for node in tree.body:
        value = None
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            value = node.value if any(_last_name(target) == "__all__" for target in targets) else None
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Attribute):
            # `__all__.extend([...])`
            value = ast.Tuple(node.value.args) if _last_name(node.value.func.value) == "__all__" else None
        if value:
            if any(isinstance(part, (ast.Call, ast.ListComp, ast.GeneratorExp)) for part in ast.walk(value)):
                return None
            names.update(_strings([value], Budget()))
    return names


def _unused_private(tree: ast.AST, source: str) -> Iterator[Hit]:
    words = Counter(PYTHON_WORD.findall(source))
    for node in tree.body:
        if isinstance(node, (*FUNCTIONS, ast.ClassDef)) and re.match(r"_[^\W_]", node.name) and not node.decorator_list and words[node.name] == 1:
            yield PRIVATE, f"{'class' if isinstance(node, ast.ClassDef) else 'function'} {node.name}", node.lineno


def _unreachable_python(tree: ast.AST, budget: Budget) -> Iterator[Hit]:
    for node in budget.walk(tree):
        for block in (getattr(node, field, None) for field in ("body", "orelse", "finalbody")):
            if isinstance(block, list):
                leaves = next((i for i, statement in enumerate(block) if isinstance(statement, (ast.Return, ast.Raise, ast.Continue, ast.Break))), len(block))
                # A `yield` there makes the function a generator.
                if leaves + 1 < len(block) and not (isinstance(block[leaves + 1], ast.Expr) and isinstance(block[leaves + 1].value, (ast.Yield, ast.YieldFrom))):
                    yield UNREACHABLE, "", block[leaves + 1].lineno


def _uses(tree: ast.AST, budget: Budget) -> set[str]:
    """The names that this file may take from other modules, each with the last part of the module's name in front."""
    pairs, renamed = set(), {}
    attributes = []
    for node in budget.walk(tree):
        if isinstance(node, ast.ImportFrom):
            module = (node.module or "").rpartition(".")[2]
            pairs.update(f"{module}.{alias.name}" for alias in node.names)
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            renamed.update({alias.asname: alias.name.rpartition(".")[2] for alias in node.names if alias.asname})
        elif isinstance(node, ast.Attribute):
            attributes.append((_last_name(node.value), node.attr))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            # As in mock.patch("package.module.name").
            for dotted in DOTTED.findall(node.value):
                parts = dotted.split(".")
                pairs.update(map(".".join, zip(parts, parts[1:])))
    pairs.update(f"{renamed.get(module, module)}.{name}" for module, name in attributes if module)
    return pairs


# JavaScript and TypeScript

LEAVING = {"return", "throw", "break", "continue"}
# JSX is compiled to calls of these.
JSX_NAMES = {"React", "h", "jsx", "Fragment"}
BRACES = re.compile(r"\{([^{}]*+)\}")
# The functions that a comment names instead of these.
JSX_PRAGMA = re.compile(r"@jsx(?:Frag|ImportSource)?\s++([\w$.@/-]++)")


def unused_js(js: JsCode) -> list[Hit]:
    return [*_unused_js_imports(js), *_unreachable_js(js)]


def _unused_js_imports(js: JsCode) -> list[Hit]:
    imported, used = [], set(js.tag_words)
    i = 0
    while i < len(js.tokens):
        names, end = js_import(js, i) if js.token(i) == "import" else ([], i)
        if end > i:
            imported += names
            i = end
            continue
        if js.token(i) == "from" and js.token(i + 1)[:1] in ("'", '"'):
            # `export ... from`: this file passes names on.
            return []
        used.add(js.token(i))
        i += 1
    if js.has_elements:
        used |= JSX_NAMES
    for start, end in js.comments:
        js.spend()
        used.update(word for text in JSX_PRAGMA.findall(js.source, start, end) for word in WORD.findall(text))
        if js.source.startswith("/**", start):
            # Types and links in documentation.
            used.update(word for text in BRACES.findall(js.source[start:end]) for word in WORD.findall(text))
    return [(IMPORT, js.token(i), js.line(i)) for i in imported if js.token(i) not in used]


def js_import(js: JsCode, start: int) -> tuple[list[int], int]:
    """The names that the import statement at `start` declares, and the token after it. That token is `start` when it is something else."""
    names = []
    i = start + 1
    if js.token(i)[:1] in ("'", '"'):
        return [], i + 1
    if js.token(i) == "type" and js.token(i + 1) not in ("from", ","):
        i += 1
    while True:
        if js.token(i) == "{":
            names += [part[-1] for part in js.entries(i)]
            i = js.after(i)
        elif js.token(i) == "*" and js.token(i + 1) == "as":
            names.append(i + 2)
            i += 3
        elif _is_word(js.token(i)):
            names.append(i)
            i += 1
        else:
            return [], start
        if js.token(i) != ",":
            break
        i += 1
    if js.token(i) != "from" or js.token(i + 1)[:1] not in ("'", '"'):
        return [], start
    return names, i + 2


def _unreachable_js(js: JsCode) -> Iterator[Hit]:
    # For each open bracket, whether something in it was reported.
    reported = [False]
    for i, token in enumerate(js.tokens):
        js.spend()
        if i in js.closer:
            reported.append(False)
        elif i in js.opener:
            reported.pop()
        elif token in LEAVING and not reported[-1]:
            line = _line_after_leaving(js, i)
            if line:
                reported[-1] = True
                yield UNREACHABLE, "", line


def _line_after_leaving(js: JsCode, i: int) -> int | None:
    """The line of the statement after the `return ...;` or the like at token `i`, if there is one in the same block."""
    if js.token(i - 1) not in ("{", "}", ";") or js.token(i + 1) in (":", ",", "=", "?", "}") or _is_method(js, i):
        return None
    k = i + 1
    while js.token(k) != ";":
        # Without a semicolon it is not certain where the statement ends.
        if js.token(k) == "" or k in js.opener or js.token(k) in LEAVING or js.line(k) != js.line(k - 1) and (k == i + 1 or js.starts_statement(k)):
            return None
        k = js.after(k)
    while js.token(k) == ";" or _function_end(js, k):
        # Functions are hoisted.
        k = _function_end(js, k) or k + 1
    if js.token(k) in ("", "case", "default", "var", "type", "interface", "declare") or k in js.opener:
        return None
    return js.line(k)


def _is_method(js: JsCode, i: int) -> bool:
    return js.token(i + 1) == "(" and js.token(js.after(i + 1)) in ("{", ":")


def _function_end(js: JsCode, i: int) -> int | None:
    """The token after the function declaration at `i`, if there is one."""
    body = js.bodies.get(i) if js.token(i + (js.token(i) == "async")) == "function" else None
    return js.after(body) if body else None


# The scan


def _findings(file: str, hits: list[Hit], lines: list[str]) -> list[dict]:
    found = []
    for rule, name, line in hits:
        title, body, confidence = RULES[rule]
        found.append({**quality_finding(file, line, rule, title.format(name), f"{body} Confidence: {confidence}."), "confidence": confidence})
    return without_ignored(found, lines)


def _private_name(hit: Hit) -> str:
    """Of `function _a` or `class _a`."""
    return hit[1].rpartition(" ")[2]


def _is_used_elsewhere(file: str, hit: Hit, uses: set[str]) -> bool:
    rule, name, _ = hit
    *_, folder, module = ["", "", *file.removesuffix(".py").split("/")]
    # `from . import name` has no name for the package.
    modules = [folder, ""] if module == "__init__" else [module]
    name = name.rpartition(" ")[2].partition(".")[0]
    return rule in (IMPORT, PRIVATE) and any(f"{module}.{used}" in uses for module in modules for used in (name, "*"))


@limited
def _count_names(text: str, counts: Counter, names: set[str]) -> tuple[str | None, None]:
    """Add how often each of `names` is in `text`, whether as an identifier or in a string, to `counts`."""
    budget = Budget()
    for match in PRIVATE_NAME.finditer(text):
        budget.spend()
        if match[0] in names:
            counts[match[0]] += 1
    return None, None


def _names_used(root: str, defined: Counter, skipped: list[dict]) -> set[str]:
    """Those of the private names that are in the text files of the repository more often than they are `defined`."""
    counts: Counter = Counter()
    # Without names there is nothing to read the files for.
    for file, reason, text in tracked_texts(root, lambda name: bool(defined), MAX_TEXT_BYTES):
        if not reason:
            reason, _ = _count_names(text, counts, defined.keys())
            if reason:
                skipped.append({"path": file, "reason": f"{reason} for private names"})
    return {name for name, count in counts.items() if count > defined[name]}


@limited
def _js_findings(file: str, text: str) -> tuple[str | None, list[dict]]:
    js = JsCode(file, text)
    reason = js.run()
    return reason, [] if reason else _findings(file, unused_js(js), text.split("\n"))


def scan_deadcode(root: str) -> dict:
    """Report unused imports, variables and private functions, and unreachable code, in Python, JavaScript and TypeScript files."""
    findings, skipped = [], []
    # Python files wait until the names that every file uses are known.
    waiting: list[tuple[str, list[Hit], list[str]]] = []
    uses: set[str] = set()
    with ParserProcess() as parser:
        for name, text in source_texts(root, lambda name: name.endswith(".py") or (name.endswith(JS_FILES) and not is_test_code(name)), skipped):
            if name.endswith(".py"):
                reason, result = in_parser(parser, unused_python, text)
                if result:
                    uses.update(result["uses"])
                    if result["hits"] and not is_test_code(name):
                        waiting.append((name, [tuple(hit) for hit in result["hits"]], NEWLINE.split(text)))
            else:
                reason, found = _js_findings(name, text)
                if not reason:
                    add_findings(findings, first_of_each_rule(found, skipped), skipped)
            if reason:
                skipped.append({"path": name, "reason": reason})
    used = _names_used(root, Counter(_private_name(hit) for _, hits, _ in waiting for hit in hits if hit[0] == PRIVATE), skipped)
    for name, hits, lines in waiting:
        # What an __init__.py imports is there for others.
        kept = [hit for hit in hits if not _is_used_elsewhere(name, hit, uses) and not (hit[0] == IMPORT and name.endswith("__init__.py")) and not (hit[0] == PRIVATE and _private_name(hit) in used)]
        add_findings(findings, first_of_each_rule(_findings(name, kept, lines), skipped), skipped)
    return {"findings": sorted(findings, key=lambda f: (f["file"], f["line"], f["rule"], f["title"])), "skipped": sorted(skipped, key=lambda s: s["path"]), "errors": []}
