"""Well-known bad practices in Python, JavaScript and TypeScript, found by fixed rules.

A comment with the marker `openaunt: ignore`, on the line itself or alone on the line before, leaves the findings of that
line out. Rule ids after the marker limit it to these rules, and one that is unknown leaves nothing out.
"""

import ast
import io
import math
import re
import tokenize
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable, Iterator
from typing import Any, NamedTuple

from .. import legacy
from .complexity import BEFORE_EXPRESSION, FUNCTIONS, JS_FILES, LITERAL, LOOK_BACK, NO_OPERAND, REGEX, ParserProcess, _is_word
from .docstrings import NEWLINE, Budget, JsCode, _function_value_end, first_of_each_rule, in_parser, is_test_code, limited, python_tree, quality_finding, shown, source_texts
from .sast import GLOBALS, MAX_TIMEOUTS, NOT_IN_TIME, _snippet, add_findings

MAX_PARAMETERS = 7
MAX_NESTING = 5
MAX_FUNCTION_NESTING = 4
MAX_PATTERN_COMPLEXITY = 20
# A string literal is reported from this many times in a file, when it is at least this long.
MIN_REPEATS = 3
MIN_REPEATED_LENGTH = 5


class Rule(NamedTuple):
    severity: str
    title: str
    why: str
    fix: str


BARE_EXCEPT = "OC-AP-PY-001"
SWALLOWED = "OC-AP-PY-002"
MUTABLE_DEFAULT = "OC-AP-PY-003"
STAR_IMPORT = "OC-AP-PY-004"
EQUALS_NONE = "OC-AP-PY-005"
EQUALS_BOOL = "OC-AP-PY-006"
EQUALS_TYPE = "OC-AP-PY-007"
SHADOWED = "OC-AP-PY-008"
GLOBAL = "OC-AP-PY-009"
FINALLY_RETURN = "OC-AP-PY-010"
ASSERT_TUPLE = "OC-AP-PY-011"
PLAIN_FSTRING = "OC-AP-PY-012"
PARAMETERS = "OC-AP-PY-013"
NESTING = "OC-AP-PY-014"
OPEN = "OC-AP-PY-015"
NESTED_CONDITIONAL = "OC-AP-PY-016"
COMPLEX_PATTERN = "OC-AP-PY-017"
REPEATED_STRING = "OC-AP-PY-018"
SLICE_COMPARED = "OC-AP-PY-019"
EMPTY_BRANCH = "OC-AP-PY-020"
SAME_RESULT = "OC-AP-PY-021"
NEEDLESS_GROUP = "OC-AP-PY-022"

VAR = "OC-AP-JS-001"
LOOSE_EQUALITY = "OC-AP-JS-002"
EMPTY_CATCH = "OC-AP-JS-003"
DEBUGGER = "OC-AP-JS-004"
CONSOLE = "OC-AP-JS-005"
CONSTRUCTOR = "OC-AP-JS-006"
DELETE_ELEMENT = "OC-AP-JS-007"
FOR_IN_ARRAY = "OC-AP-JS-008"
RADIX = "OC-AP-JS-009"
ASYNC_EXECUTOR = "OC-AP-JS-010"
NAN = "OC-AP-JS-011"
ASSIGNED_CONDITION = "OC-AP-JS-012"
JS_PARAMETERS = "OC-AP-JS-013"
TS_IGNORE = "OC-AP-JS-014"
ESLINT_DISABLE = "OC-AP-JS-015"
AWAIT_IN_LOOP = "OC-AP-JS-016"
JS_NESTED_CONDITIONAL = "OC-AP-JS-017"
NESTED_TEMPLATE = "OC-AP-JS-018"
COMMA = "OC-AP-JS-019"
EXECUTOR_RESULT = "OC-AP-JS-020"
FUNCTION_NESTING = "OC-AP-JS-021"
COUNTED_INSIDE = "OC-AP-JS-022"
ARROW_CONDITIONAL = "OC-AP-JS-023"
RETURN_VOID = "OC-AP-JS-024"
ASSIGNED_INSIDE = "OC-AP-JS-025"
DIALOG = "OC-AP-JS-026"
LOOP_COUNTER = "OC-AP-JS-027"
SORTED_IN_PLACE = "OC-AP-JS-028"
CONTROL_CHARACTER = "OC-AP-JS-029"
JS_COMPLEX_PATTERN = "OC-AP-JS-030"
JS_NEEDLESS_GROUP = "OC-AP-JS-031"

_CONDITIONAL = Rule("minor", "Conditional expression inside another", "One conditional expression decides within another here. Which value belongs to which condition then depends on the order in which they are read, and a wrong pairing is easily missed.", "Use if statements that return or assign early, a lookup table, or a name for the inner result.")
_COMPLEX_PATTERN = Rule("minor", "Regular expression that is hard to follow", "So many choices, repeats and groups in one pattern can no longer be checked by reading, so a change easily lets through what it should not, or the reverse.", "Split it into named parts or several smaller patterns, or do a part of the work in code.")
_NEEDLESS_GROUP = Rule("minor", "Group without a purpose in a regular expression", "This group is not repeated, holds no alternatives and captures nothing, so the pattern means the same without it.", "Remove the group and keep what is in it.")

RULES = {
    BARE_EXCEPT: Rule("major", "Bare except", "An except without a type catches everything, also the signal to stop the program and mistakes such as a misspelt name. The real problem then goes by unnoticed or turns up somewhere else.", "Name the exceptions that this code can handle."),
    SWALLOWED: Rule("major", "Every exception is silently dropped", "This catches almost any exception and does nothing with it. When something breaks here, nobody is told and the program goes on as if the work was done.", "Catch only the exceptions that are expected, and log the others or let them through."),
    MUTABLE_DEFAULT: Rule("minor", "Mutable default argument", "A default value is made once, when the function is defined, and all calls share it. What one call adds to it is still there in the next.", "Use None as the default and make the new object inside the function."),
    STAR_IMPORT: Rule("minor", "Import of every name of a module", "A star import hides where a name comes from, and a new release of the other module can quietly replace names of this one. Tools can no longer tell which names are undefined.", "Import the names that are used, or import the module."),
    EQUALS_NONE: Rule("minor", "Comparison to None with an equality operator", "A class can define what equality means, so this can be true for an object that is not None, or give something that is no truth value. There is only one None, so identity is the exact question.", "Use `is None` or `is not None`."),
    EQUALS_BOOL: Rule("minor", "Comparison to True or False with an equality operator", "A condition already is a truth value, so the comparison adds nothing for a boolean. For other values it surprises: 1 equals True, but 2 and a non-empty string do not.", "Use the value itself or `not` and the value, or `is` when only the boolean will do."),
    EQUALS_TYPE: Rule("minor", "Type compared with an equality operator", "Comparing the result of type() to a class is false for each of its subclasses, so an object that would work is turned away.", "Use isinstance(), or `is` when subclasses really have to be left out."),
    SHADOWED: Rule("minor", "Name of a builtin is reused", "This gives a new meaning to the name of a builtin function. Code further down in the same scope that expects the builtin gets this value instead, often with a confusing error.", "Choose another name, or add an underscore at the end."),
    GLOBAL: Rule("minor", "Function rebinds a global variable", "The function changes state of the whole module that its signature does not show. Calls then depend on their order, and tests and threads get in each other's way.", "Return the new value, or keep the state in an object that is passed in."),
    FINALLY_RETURN: Rule("major", "Return in a finally block", "A return in finally replaces whatever was going on: an exception that was on its way to the caller disappears, and so does the value of an earlier return.", "Move the return after the try statement."),
    ASSERT_TUPLE: Rule("major", "Assertion that can never fail", "The parentheses make a tuple of the condition and the message, and a tuple with something in it always counts as true. The condition is never checked.", "Remove the parentheses around the condition and the message."),
    PLAIN_FSTRING: Rule("minor", "f-string without a placeholder", "Nothing is filled in here, so either the prefix is left over or the braces around a variable were forgotten.", "Remove the f, and write doubled braces once, or add the missing braces."),
    PARAMETERS: Rule("minor", "Function with too many parameters", "A long list of parameters is hard to call correctly: arguments are easily swapped, and it often means that the function does several things.", "Group the values that belong together in one object, or split the function."),
    NESTING: Rule("minor", "Deeply nested code", "To follow this line a reader has to keep every condition and loop around it in mind, which makes mistakes likely.", "Leave early with return or continue, or move the inner part into a function."),
    OPEN: Rule("minor", "File opened without a with statement", "Nothing closes this file when an exception comes in between, and without a call of close() it is up to the interpreter when that happens. Data that was written can be missing until then.", "Open it in a with statement."),
    NESTED_CONDITIONAL: _CONDITIONAL,
    COMPLEX_PATTERN: _COMPLEX_PATTERN,
    REPEATED_STRING: Rule("minor", "Same text written out several times", "This text is written out in full at several places in the file. When it changes, each of them has to change too, and one that is missed or misspelt gives no error.", "Give it a name at the top of the module and use that."),
    SLICE_COMPARED: Rule("minor", "Slice compared to a fixed text", "The length in this slice has to be kept equal to that of the text by hand. When only one of the two is changed, the comparison is never true again.", "Use startswith() or endswith()."),
    EMPTY_BRANCH: Rule("minor", "Branch that does nothing", "This branch holds only a pass and no word about why. A reader cannot tell whether nothing has to happen here or whether something was forgotten.", "Turn the condition around so that the branch goes away, or say in a comment why there is nothing to do."),
    SAME_RESULT: Rule("minor", "Function that gives the same value on every path", "There are several return statements and all of them give the same constant, so a caller learns nothing from the result. It can also be that one path should have given something else.", "Return nothing, or give each outcome a value of its own."),
    NEEDLESS_GROUP: _NEEDLESS_GROUP,
    VAR: Rule("minor", "Variable declared with var", "A var belongs to the whole function and not to the block that it is in, and it can be used before its declaration and declared twice without an error.", "Use const, or let when the variable changes."),
    LOOSE_EQUALITY: Rule("minor", "Loose equality", "This operator converts its operands before it compares them, by rules that few remember: an empty string equals 0, and so does an empty array.", "Use === or !==, and convert a value explicitly where that is wanted."),
    EMPTY_CATCH: Rule("major", "Empty catch block", "Whatever goes wrong in the try block is dropped without a trace, and the program goes on as if it had worked.", "Handle or log the error, or say in a comment inside the block why it can be ignored."),
    DEBUGGER: Rule("minor", "Debugger statement", "This stops the program for everyone who has the developer tools open. It is there for a debugging session and not for a release.", "Remove it."),
    CONSOLE: Rule("minor", "Output written with console.log", "This writes to the console of whoever runs the code, without a level or a way to turn it off. Often it is a leftover of debugging, and it can show data that was not meant to be seen.", "Remove it, or use the logger of the project."),
    CONSTRUCTOR: Rule("minor", "Array or Object made with its constructor", "The constructor is longer than a literal and less predictable: with a single number, Array makes a list of that length and not a list with that number.", "Write [] or {}."),
    DELETE_ELEMENT: Rule("minor", "Array element removed with delete", "delete leaves a hole: the length stays the same, and reading that index gives undefined.", "Use splice(), or filter() for a new array."),
    FOR_IN_ARRAY: Rule("minor", "for...in over an array", "for...in goes over the keys as strings, and also over anything that was added to the prototype of arrays, instead of over the values.", "Use for...of, or forEach()."),
    RADIX: Rule("minor", "parseInt without a radix", "Without a radix the text decides about the number system: one that starts with 0x is read as hexadecimal.", "Pass 10 as the second argument, or use Number()."),
    ASYNC_EXECUTOR: Rule("major", "Async function as the executor of a Promise", "What an async executor throws rejects its own promise, which nobody looks at, and not the one that is being made. The caller then waits forever.", "Do the awaiting outside of new Promise, or return the async call itself."),
    NAN: Rule("major", "Comparison to NaN", "NaN is not equal to anything, not even to itself, so this gives the same answer for every value and the check does nothing.", "Use Number.isNaN()."),
    ASSIGNED_CONDITION: Rule("minor", "Assignment as the condition of an if", "A single = changes the variable and then tests the new value. It looks like a comparison, and may well have been meant as one.", "Use === to compare, or do the assignment before the if."),
    JS_PARAMETERS: Rule("minor", "Function with too many parameters", "A long list of parameters is hard to call correctly: arguments are easily swapped, and it often means that the function does several things.", "Take one object with named properties, or split the function."),
    TS_IGNORE: Rule("minor", "Type errors turned off with @ts-ignore", "This hides every type error on the next line, also those that are added later, and it stays unnoticed when the reason for it is gone.", "Fix the type, or use @ts-expect-error, which reports when it is no longer needed."),
    ESLINT_DISABLE: Rule("minor", "ESLint turned off for every rule", "Without the name of a rule this turns all of them off, so problems that nobody thought of are hidden too.", "Name the rule that has to be off."),
    AWAIT_IN_LOOP: Rule("minor", "Loop that waits in every round", "This is a place to look at and not a defect. The rounds run one after another, which is right when the order matters, as in polling, reading page by page or keeping to a rate limit, and slow when they do not depend on each other.", "Leave it when a round needs the one before or the load has to stay low. When the rounds are independent, start them together and await Promise.all()."),
    JS_NESTED_CONDITIONAL: _CONDITIONAL,
    NESTED_TEMPLATE: Rule("minor", "Template literal inside another", "A template literal starts within the placeholder of another one, so quotes and braces of two texts are mixed. It is hard to see which part ends where.", "Build the inner text first and give it a name."),
    COMMA: Rule("minor", "Several expressions joined by a comma", "The comma runs both sides and drops the result of the first. That is easily read as a list of arguments, and an effect is hidden within an expression.", "Write separate statements."),
    EXECUTOR_RESULT: Rule("minor", "Promise executor that returns a value", "The arrow function given to new Promise passes on the result of its expression, but nothing looks at it: only resolve and reject count. A reader can take it for the value of the promise.", "Put the body in braces."),
    FUNCTION_NESTING: Rule("minor", "Functions nested too deeply", "This function is within so many others that a reader has to know the variables of all of them, and none of it can be tested alone.", "Move the inner functions out and pass them what they need."),
    COUNTED_INSIDE: Rule("minor", "Counter changed within a larger expression", "The value of ++ or -- depends on the side that it stands on, and the change to the variable is hidden in a line that is about something else.", "Change the counter in a statement of its own."),
    ARROW_CONDITIONAL: Rule("minor", "Arrow function with a bare conditional as its body", "The arrow of the function and the comparison signs of a condition look alike, so it takes a second look to see where the function starts and what is tested.", "Put the conditional expression in parentheses, or use a body with if and return."),
    RETURN_VOID: Rule("minor", "Call hidden behind return void", "This reads as if the function gives back a value, but void throws it away. Two steps, a call and the end of the function, are in one statement.", "Make the call first, and return on the next line."),
    ASSIGNED_INSIDE: Rule("minor", "Assignment inside a larger expression", "A variable gets a new value in the middle of an expression that is about something else. That is easy to overlook, and to confuse with a comparison.", "Do the assignment in a statement of its own."),
    DIALOG: Rule("minor", "Built-in dialog of the browser", "alert, confirm and prompt stop the whole page until they are answered. Their look cannot be changed, and a browser may suppress them, in particular in frames.", "Use a dialog element of the page."),
    LOOP_COUNTER: Rule("minor", "Loop counter changed in the body", "The head of this loop says how the counter moves, but the body changes it as well. How often the loop runs can no longer be read from its head.", "Use a while loop, or go on to the next round with continue."),
    SORTED_IN_PLACE: Rule("minor", "Array changed in place where a new one seems to be made", "sort() and reverse() change the array itself and return it, so both names stand for the same changed array. This line looks as if the first one keeps its order.", "Use toSorted() or toReversed(), or make a copy first."),
    CONTROL_CHARACTER: Rule("minor", "Control character in a regular expression", "This pattern has the number of a character that cannot be seen. Few readers know which one it is, and a mistake in the number shows nowhere.", "Use a named class such as \\p{Cc} with the flag u, or name the pattern after what it finds."),
    JS_COMPLEX_PATTERN: _COMPLEX_PATTERN,
    JS_NEEDLESS_GROUP: _NEEDLESS_GROUP,
}

# Files in which a rule does not hold.
EXEMPT_FILES = {
    # Settings that start from those of another file, as in Django.
    STAR_IMPORT: re.compile(r"(?:^|/)(?:__init__|(?:\w{1,50}_)?settings(?:_\w{1,50})?)\.py\Z|(?:^|/)settings/"),
    # A declaration file describes what exists.
    VAR: re.compile(r"\.d\.ts\Z"),
    # Programs for the command line and servers, whose output this is, loggers, tests, and files of tools, whose names start with a dot.
    CONSOLE: re.compile(r"(?:^|/)(?:scripts?|bin|tools?|cli|commands?|examples?|demos?|bench|benchmarks?|e2e|[\w-]{1,50}-tests?)/|(?:^|/)(?:cli|server|tests?(?:[_-][\w-]*+)?+|bench|benchmark|gulpfile|gruntfile|log|(?:example|demo)[\w-]*+|[\w-]++\.config)\.\w++\Z|(?:^|/)\.|log(?:ger|ging)[\w-]*+\.\w++\Z", re.IGNORECASE),
}
# Kept as they were when they ran.
MIGRATION = re.compile(r"(?:^|/)migrations/")
# Rule, line, and what to add to the body.
Hit = tuple[str, int, str]


# The marker

# At the start of a comment or after another one in it, and not in the middle of a sentence.
MARKER = re.compile(rf"(?:^|[#/*,;.:)\]-])[ \t]*+(?:openaunt|{legacy.MARKER}):[ \t]*+ignore(?![\w-])", re.MULTILINE)
# What is meant as rule ids: the words right after the marker that have a hyphen, underscore or digit in them, or are a number of a rule.
LISTED_IDS = re.compile(r"(?:[ \t,:;/()\[\]-]*+(?=[^\W\d_]++[\d_-]|\d{3}\b)\w[\w-]*+)*+")
WORDS = re.compile(r"\w[\w-]*+")
# And after other words those that start like one.
PREFIXED_ID = re.compile(r"\bOC[-_]\w[\w-]*+", re.IGNORECASE)
MAX_UNKNOWN_IDS = 5
MAX_ID = 40
# Around the comment in `{/* ... */}`.
AROUND = " \t\r\f{}"


class Comment(NamedTuple):
    start: int
    end: int
    # Whether there is no code on its lines.
    alone: bool
    text: str


def _named_rules(text: str) -> list[str]:
    """What a comment with the marker names as rule ids, known or not."""
    after = MARKER.search(text).end()
    listed_end = LISTED_IDS.match(text, after).end()
    return WORDS.findall(text, after, listed_end) + PREFIXED_ID.findall(text, listed_end)


def _is_off(rule: str, named: list[str]) -> bool:
    return not named or rule in map(str.upper, named)


def _ignored_lines(comments: list[Comment]) -> dict[int, list[list[str]]]:
    """For each line the rules that are named, once for each comment. An empty list is for all."""
    ignored: dict[int, list[list[str]]] = {}
    for start, end, alone, text in comments:
        named = _named_rules(text)
        for line in {start, end, end + alone}:
            ignored.setdefault(line, []).append(named)
    return ignored


def _unknown_ids(comments: list[Comment]) -> str:
    """The reason to show when comments name rules that do not exist."""
    unknown = [f"{shown(name, MAX_ID)} (line {comment.start})" for comment in comments for name in _named_rules(comment.text) if name.upper() not in RULES]
    more = ", …" if len(unknown) > MAX_UNKNOWN_IDS else ""
    return f"{len(unknown)} unknown id(s) in a suppression comment, which silence nothing: {', '.join(unknown[:MAX_UNKNOWN_IDS])}{more}" if unknown else ""


def _python_comments(source: str) -> list[Comment]:
    """All comments, also those without the marker."""
    comments = []
    try:
        for token in tokenize.generate_tokens(io.StringIO(NEWLINE.sub("\n", source)).readline):
            if token.type == tokenize.COMMENT:
                line, column = token.start
                comments.append(Comment(line, line, not token.line[:column].strip(), token.string))
    except (tokenize.TokenError, SyntaxError):
        # The parser accepts a little more, such as other characters after a backslash.
        pass
    return comments


def _js_comments(js: JsCode) -> list[Comment]:
    """Those with the marker."""
    comments = []
    for start, end in js.comments:
        js.spend()
        if MARKER.search(js.source, start, end):
            first, last = js._line(start), js._line(end - 1)
            # Not the whole line: a long one can have many comments.
            before, after = js.source[max(0, start - LOOK_BACK) : start], js.source[end : end + LOOK_BACK]
            comments.append(Comment(first, last, not (before.rpartition("\n")[2] + after.partition("\n")[0]).strip(AROUND), js.source[start:end]))
    return comments


# Regular expressions, of both languages

# Every repeat is possessive or a single class, and has a limit where its end can be missing, so no pattern takes more than linear time.
PATTERN_PART = r"""(?P<escape>\\(?:x[0-9a-fA-F]{{2}}|u[0-9a-fA-F]{{4}}|[uNpP]\{{[^}}]{{0,50}}+\}}|k<\w{{1,50}}+>|c[A-Za-z]|[1-9][0-9]?+|[\s\S]))
    |(?P<set>\[{first}(?:[^\]\\]|\\[\s\S])*+\])
    |(?P<open>\((?:\?(?:P?<[^\W\d][\w$]{{0,99}}+>|<?[=!]|[:>]|\#[^)]{{0,999}}+\)|P=\w{{1,99}}+\)|\(\w{{1,99}}+\)|[a-zA-Z-]{{1,9}}+[:)]))?+)
    |(?P<repeat>(?:[*+?]|\{{(?:[0-9]{{1,9}}+(?:,[0-9]{{0,9}}+)?+|,[0-9]{{1,9}}+)\}})[+?]?+)
    |(?P<other>[\s\S])"""
PYTHON_PART = re.compile(PATTERN_PART.format(first=r"\^?+\]?+"), re.VERBOSE)
JS_PART = re.compile(PATTERN_PART.format(first=r"\^?+"), re.VERBOSE)
VERBOSE_SPACE = re.compile(r"\s++|\#[^\n]*+")
PATTERN_RULES = {"complex": (COMPLEX_PATTERN, JS_COMPLEX_PATTERN), "group": (NEEDLESS_GROUP, JS_NEEDLESS_GROUP)}


class _Group:
    """An open group of a pattern, or the whole pattern."""

    def __init__(self, opening: str):
        self.opening = opening
        # The parts of each alternative.
        self.alternatives: list[list[str]] = [[]]


def _pattern_problems(pattern: str, *, is_js: bool = False, verbose: bool = False) -> dict[str, str]:
    """What is wrong with a regular expression, as keys of PATTERN_RULES with a detail. Nothing for one that does not end properly.

    Its complexity: 1 for each set, back reference and further choice, and for each repeat, first choice and look-around 1 and the number of groups around it.
    """
    part, groups, problems, complexity, at = JS_PART if is_js else PYTHON_PART, [_Group("")], {}, 0, 0
    # The needless group that has just ended.
    ended = False
    while at < len(pattern):
        if verbose and (space := VERBOSE_SPACE.match(pattern, at)):
            at = space.end()
            continue
        match = part.match(pattern, at)
        text, kind, at = match[0], match.lastgroup, match.end()
        if ended and kind != "repeat":
            problems["group"] = ""
        ended = False
        if text == "[" or (text == ")" and len(groups) == 1):
            return {}
        if kind == "open" and text.endswith(")") and not text.startswith(("(?P=", "(?(")):
            # Flags for the whole pattern, or a comment.
            verbose = verbose or (text[2] != "#" and "x" in text)
        elif text == "|":
            # A list of choices is read as one, however long it is.
            complexity += 1 if len(groups[-1].alternatives) > 1 else len(groups)
            groups[-1].alternatives.append([])
        elif text == ")":
            group = groups.pop()
            ended = group.opening == "(?:" and len(group.alternatives) == 1 and bool(group.alternatives[0])
            groups[-1].alternatives[-1].append("()")
        elif kind == "open" and not text.startswith("(?P="):
            complexity += len(groups) if text[-1] in "=!" else 0
            groups.append(_Group(text))
        elif kind == "repeat":
            complexity += len(groups)
            groups[-1].alternatives[-1].append(text)
        else:
            complexity += kind == "set" or bool(text[:1] == "\\" and text[1:2] in tuple("123456789k")) or text.startswith("(?P=")
            groups[-1].alternatives[-1].append(text if kind != "set" else "[]")
    if len(groups) > 1:
        return {}
    if ended:
        problems["group"] = ""
    if complexity > MAX_PATTERN_COMPLEXITY:
        problems["complex"] = f" Its complexity is {complexity}: 1 for each set, back reference and further choice, and for each repeat, first choice and look-around 1 and the number of groups around it. More than {MAX_PATTERN_COMPLEXITY} is reported."
    return problems


# Python

BLOCKS = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try, ast.TryStar, ast.Match)
SCOPES = (*FUNCTIONS, ast.Lambda, ast.ClassDef)
BLOCK_FIELDS = {"body", "orelse", "handlers", "finalbody", "cases"}
# Not `file`, which is no builtin since Python 3, nor `id`: an ordinary name in most programs, few of which call the builtin.
BUILTINS = {"list", "dict", "type", "input", "str", "sum", "min", "max", "filter", "map", "open", "next", "hash"}
# Those that are reported as the name of a parameter too. The others are ordinary words, and callers may already use the name.
PARAMETER_BUILTINS = {"list", "dict", "str"}
BROAD = {"Exception", "BaseException"}
MUTABLE = (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)
MUTABLE_CALLS = {"list", "dict", "set"}
# Functions and methods that leave their arguments as they are and keep no reference to them.
READERS = {
    "dict", "list", "set", "tuple", "frozenset", "sorted", "reversed", "len", "str", "repr", "bool", "any", "all", "sum", "min", "max", "enumerate", "zip",
    "isinstance", "print", "copy", "deepcopy", "join", "update", "extend", "dumps",
}
# Methods that leave their own object as it is.
READING_METHODS = {"get", "items", "keys", "values", "copy", "index", "count", "union", "intersection", "difference", "issubset", "issuperset", "isdisjoint"}
# The children of a node that it only reads. In `a or b` a value that counts as false goes no further.
READS: dict[type, Callable[[Any], list]] = {
    ast.Call: lambda node: (node.args if _last_name(node.func) in READERS else []) + ([node.func.value] if _last_name(node.func) in READING_METHODS and isinstance(node.func, ast.Attribute) else []),
    ast.keyword: lambda node: [] if node.arg else [node.value],
    ast.Dict: lambda node: [value for key, value in zip(node.keys, node.values) if key is None],
    ast.Starred: lambda node: [node.value],
    ast.Compare: lambda node: [node.left, *node.comparators],
    ast.Subscript: lambda node: [node.value] if isinstance(node.ctx, ast.Load) else [],
    ast.BinOp: lambda node: [node.left, node.right],
    ast.BoolOp: lambda node: node.values[:-1],
    ast.UnaryOp: lambda node: [node.operand],
    ast.FormattedValue: lambda node: [node.value],
    **dict.fromkeys((ast.If, ast.While, ast.IfExp, ast.Assert), lambda node: [node.test]),
    **dict.fromkeys((ast.For, ast.AsyncFor, ast.comprehension), lambda node: [node.iter]),
}
# Of a query builder, for which `column == None` is a part of the query.
QUERY_CALLS = {"filter", "where", "having", "join", "outerjoin", "on", "and_", "or_", "not_", "case", "when", "select", "exclude"}
# The signature is that of another function, or a framework passes the parameters by name: from the address, the command line or a message.
GIVEN_SIGNATURE = {
    "overload", "override", "get", "post", "put", "patch", "delete", "head", "options", "route", "api_route", "websocket",
    "command", "group", "option", "argument", "callback", "tool", "task", "fixture", "listens_for",
}
# What gets the result of a comparison. Such a result can be a column or a condition of a query instead of a truth value.
STORES = (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Return, ast.List, ast.Tuple)
# With an argument they end the program or the request.
EXITS = {"exit", "_exit", "quit", "abort"}
PATTERN_FUNCTIONS = {"compile", "match", "fullmatch", "search", "sub", "subn", "split", "findall", "finditer"}
NO_WORD_CHARACTER = re.compile(r"[^A-Za-z0-9_-]")
# Comments for tools, which do not say why.
TOOL_COMMENT = re.compile(r"noqa(?::\s*+[A-Z]++\d++(?:[\s,]++[A-Z]++\d++)*+)?|pragma:\s*+no\s?(?:cover|branch)|pylint:\s*+disable=[\w-]++(?:,\s*+[\w-]++)*+|type:\s*+ignore(?:\[[^\]]*+\])?|nosec(?:\s++B\d++)*+", re.IGNORECASE)
WORD_OF_TEXT = re.compile(r"[^\W\d_]{2}")


class _Scope:
    """What a module, class or function does with its names."""

    def __init__(self, parent: "_Scope | None", node: ast.AST | None = None):
        self.parent = parent
        self.is_function = isinstance(node, FUNCTIONS)
        self.is_class = isinstance(node, ast.ClassDef)
        self.name = getattr(node, "name", "")
        self.stores: Counter = Counter()
        self.loads: Counter = Counter()
        # Those of the loads that only call a method or loop over the value.
        self.plain_loads: Counter = Counter()
        # Those that only read the value.
        self.reads: Counter = Counter()
        # The parameters with a mutable default, with the line of it.
        self.mutable: dict[str, int] = {}
        # The last line of the first statement that always gives such a parameter another value.
        self.replaced: dict[str, int] = {}
        self.imported: Counter = Counter()
        # Names that a condition compares to None or takes as a truth value.
        self.checked: set[str] = set()
        # The first and last line of each handler that drops every exception.
        self.swallowed: list[tuple[int, int]] = []
        # And of each branch with only a pass.
        self.empty: list[tuple[int, int]] = []
        # Names that inner scopes read.
        self.captured: set[str] = set()
        self.declared: set[str] = set()
        self.globals: list[ast.Global] = []
        self.opened: dict[str, int] = {}
        # Closed when something goes wrong.
        self.cleaned: set[str] = set()
        # The builtins that got another meaning, with the first line.
        self.shadows: dict[str, int] = {}
        self.meant: set[str] = set()
        self.too_deep: int | None = None
        if isinstance(node, (*FUNCTIONS, ast.Lambda)):
            self._add_parameters(node)

    def _add_parameters(self, node: ast.AST) -> None:
        names = {arg.arg: arg.lineno for arg in _parameters(node.args)}
        self.stores.update(names.keys())
        self.shadows = {name: line for name, line in names.items() if name in BUILTINS}
        is_given = isinstance(node, FUNCTIONS) and _has_given_signature(node)
        # Others decide about the names in `__exit__(self, type, value, traceback)`. A lambda is too short to mislead.
        if isinstance(node, ast.Lambda) or (node.name.startswith("__") and node.name.endswith("__") and node.name != "__init__") or is_given:
            self.meant = set(self.shadows)
        else:
            self.meant = self.shadows.keys() - PARAMETER_BUILTINS
        # A framework makes a copy of the default.
        if not is_given:
            positional = [*node.args.posonlyargs, *node.args.args]
            defaults = [*zip(reversed(positional), reversed(node.args.defaults)), *zip(node.args.kwonlyargs, node.args.kw_defaults)]
            self.mutable = {arg.arg: default.lineno for arg, default in defaults if isinstance(default, MUTABLE) or _calls(default, MUTABLE_CALLS)}
        if self.mutable and isinstance(node, FUNCTIONS):
            for statement in node.body:
                if isinstance(statement, ast.Assign):
                    for name in filter(None, map(_name, statement.targets)):
                        self.replaced.setdefault(name, statement.end_lineno)

    def is_replaced(self, node: ast.Name) -> bool:
        return node.lineno > self.replaced.get(node.id, node.lineno)

    def shadow(self, name: str, line: int) -> None:
        if name in BUILTINS and not self.is_class:
            self.shadows[name] = min(line, self.shadows.get(name, line))


class _Place(NamedTuple):
    scope: _Scope
    # How many blocks of the function are around it.
    depth: int = 0
    in_finally: bool = False
    # In an except or finally block.
    in_cleanup: bool = False
    in_query: bool = False
    # Right under one of STORES, or an argument of a method.
    is_stored: bool = False
    in_format: bool = False
    in_conditional: bool = False


def _parameters(arguments: ast.arguments) -> list[ast.arg]:
    return [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs, *filter(None, (arguments.vararg, arguments.kwarg))]


def _last_name(node: ast.AST | None) -> str:
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def _has_given_signature(function: ast.AST) -> bool:
    return any(_last_name(decorator.func if isinstance(decorator, ast.Call) else decorator) in GIVEN_SIGNATURE for decorator in function.decorator_list)


def _calls(node: ast.AST | None, names: set[str]) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in names


@limited
def python_antipatterns(source: str) -> tuple[str | None, dict | None]:
    """The `hits` of a file and its `comments` with the marker. Runs in the parser process."""
    reason, tree = python_tree(source)
    if not tree:
        return reason, None
    budget = Budget()
    scopes, hits = [_Scope(None)], []
    nodes = [(tree, _Place(scopes[0]))]
    # A module without any only passes the names of others on, for which a star import is meant. So does one that imports `__all__`.
    has_code, imported_names = False, set()
    # The lines of each text.
    texts: dict[str, list[int]] = {}
    while nodes:
        budget.spend()
        node, place = nodes.pop()
        _record(node, place)
        if isinstance(node, ast.ImportFrom):
            imported_names.update(alias.name for alias in node.names)
        has_code = has_code or isinstance(node, (*FUNCTIONS, ast.ClassDef)) or (isinstance(node, ast.Call) and "warn" not in _last_name(node.func))
        if check := PYTHON_CHECKS.get(type(node)):
            hits += check(node, place)
        for child, inner in _children(node, place):
            if inner.scope is not scopes[-1] and inner.scope is not place.scope:
                scopes.append(inner.scope)
            nodes.append((child, inner))
            # A text that is a statement is a docstring, and one in an f-string is only a part.
            if isinstance(child, ast.Constant) and isinstance(child.value, str) and not isinstance(node, (ast.Expr, ast.JoinedStr)):
                texts.setdefault(child.value, []).append(child.lineno)
    hits += [(REPEATED_STRING, min(lines), f" It is here {len(lines)} times; {MIN_REPEATS} or more are reported, for a text of at least {MIN_REPEATED_LENGTH} characters that is not a single word.") for text, lines in texts.items() if len(lines) >= MIN_REPEATS and len(text) >= MIN_REPEATED_LENGTH and NO_WORD_CHARACTER.search(text)]
    if not has_code or "__all__" in imported_names:
        hits = [hit for hit in hits if hit[0] != STAR_IMPORT]
    # Inner scopes come after the ones around them.
    for scope in reversed(scopes[1:]):
        budget.spend(len(scope.loads) + len(scope.captured))
        scope.parent.captured.update(scope.loads, scope.captured)
    own_open = any("open" in scope.stores for scope in scopes if not scope.is_class)
    for scope in scopes:
        hits += _scope_hits(scope, own_open)
    silent = [(rule, *lines) for scope in scopes for rule, found in ((SWALLOWED, scope.swallowed), (EMPTY_BRANCH, scope.empty)) for lines in found]
    comments = _python_comments(source) if silent or MARKER.search(source) else []
    reasons = [comment.start for comment in comments if _says_why(comment.text)]
    hits += [(rule, first, "") for rule, first, last in silent if bisect_left(reasons, first) == bisect_right(reasons, last)]
    return None, {"hits": hits, "comments": [comment for comment in comments if MARKER.search(comment.text)]}


def _says_why(comment: str) -> bool:
    """True for a comment with words for a reader, and not only for a tool."""
    return not MARKER.search(comment) and bool(WORD_OF_TEXT.search(TOOL_COMMENT.sub("", comment)))


def _children(node: ast.AST, place: _Place) -> Iterator[tuple[ast.AST, _Place]]:
    for field, value in ast.iter_fields(node):
        # The variable of a comprehension is gone after it.
        if isinstance(node, ast.comprehension) and field == "target":
            continue
        children = [child for child in (value if isinstance(value, list) else [value]) if isinstance(child, ast.AST)]
        inner = _place_of(node, field, children, place) if children else place
        yield from ((child, inner) for child in children)


def _place_of(node: ast.AST, field: str, children: list[ast.AST], place: _Place) -> _Place:
    """Where the children in a field of `node` are."""
    if place.is_stored:
        place = place._replace(is_stored=False)
    if any(isinstance(child, ast.Compare) for child in children):
        # What `(column == True).sum()`, `~(column == True)` and `(a == True) & (b == True)` do works for a whole column.
        if isinstance(node, ast.Attribute) or (isinstance(node, (ast.UnaryOp, ast.BinOp)) and isinstance(node.op, (ast.Invert, ast.BitAnd, ast.BitOr))):
            return place._replace(in_query=True)
        if isinstance(node, STORES):
            return place._replace(is_stored=True)
    if isinstance(node, ast.IfExp):
        return place._replace(in_conditional=True)
    if isinstance(node, SCOPES) and field == "body":
        return _Place(_Scope(place.scope, node))
    if isinstance(node, BLOCKS) and field in BLOCK_FIELDS:
        # An `elif` is an `if` in the `else` that starts in the same column.
        if field == "orelse" and isinstance(node, ast.If) and isinstance(children[0], ast.If) and children[0].col_offset == node.col_offset:
            return place
        return place._replace(depth=place.depth + 1, in_finally=place.in_finally or field == "finalbody", in_cleanup=place.in_cleanup or field in ("handlers", "finalbody"))
    # In `table[table.column == True]` it can be an operation on a whole column.
    if (isinstance(node, ast.Subscript) and field == "slice") or (isinstance(node, ast.Call) and field != "func" and _last_name(node.func) in QUERY_CALLS):
        return place._replace(in_query=True)
    # As in `conditions.append(table.column == True)`.
    if isinstance(node, ast.Call) and field == "args" and isinstance(node.func, ast.Attribute):
        return place._replace(is_stored=True)
    if isinstance(node, ast.FormattedValue) and field == "format_spec":
        return place._replace(in_format=True)
    return place


def _record(node: ast.AST, place: _Place) -> None:
    """Note what `node` does with names and how deep it is."""
    scope = place.scope
    if reads := READS.get(type(node)):
        scope.reads.update(child.id for child in reads(node) if isinstance(child, ast.Name) and not scope.is_replaced(child))
    if isinstance(node, ast.Name):
        if isinstance(node.ctx, ast.Load):
            scope.loads[node.id] += 1
            scope.reads[node.id] += scope.is_replaced(node)
        else:
            scope.stores[node.id] += 1
            scope.shadow(node.id, node.lineno)
    elif isinstance(node, (*FUNCTIONS, ast.ClassDef)):
        scope.stores[node.name] += 1
    elif isinstance(node, (ast.Import, ast.ImportFrom)):
        names = [alias.asname or alias.name for alias in node.names]
        scope.stores.update(names)
        scope.imported.update(names)
    elif isinstance(node, (ast.Global, ast.Nonlocal)):
        scope.declared.update(node.names)
        if isinstance(node, ast.Global):
            scope.globals.append(node)
    elif isinstance(node, (ast.Assign, ast.AnnAssign)):
        _record_assignment(node, scope)
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        name = _name(node.func.value)
        scope.plain_loads[name] += 1
        if node.func.attr == "close" and place.in_cleanup:
            scope.cleaned.add(name)
    # Not a generator, which reads the file later.
    elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp)):
        scope.plain_loads.update(_name(part.iter) for part in node.generators)
    elif isinstance(node, (ast.For, ast.AsyncFor)):
        scope.plain_loads[_name(node.iter)] += 1
    elif isinstance(node, ast.AugAssign):
        # `a += b` changes the list that `a` is.
        if isinstance(node.target, ast.Name) and not scope.is_replaced(node.target):
            scope.loads[node.target.id] += 1
    elif isinstance(node, ast.If):
        scope.empty += _empty_branches(node)
        scope.checked.update(_checked_names(node.test))
    if isinstance(node, BLOCKS) and place.depth == MAX_NESTING:
        scope.too_deep = min(node.lineno, scope.too_deep or node.lineno)


def _empty_branches(node: ast.If) -> Iterator[tuple[int, int]]:
    """The first and last line of the branches of an `if` that hold only a pass."""
    if isinstance(node.body[0], ast.Pass) and len(node.body) == 1:
        yield node.lineno, node.body[0].end_lineno
    if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.Pass):
        yield node.body[-1].end_lineno + 1, node.orelse[0].end_lineno


def _name(node: ast.AST) -> str:
    return node.id if isinstance(node, ast.Name) else ""


def _checked_names(test: ast.expr) -> Iterator[str]:
    """The `a`, `b` and `c` of `a is None or not b or c`."""
    for part in test.values if isinstance(test, ast.BoolOp) else [test]:
        if isinstance(part, ast.UnaryOp):
            part = part.operand
        elif isinstance(part, ast.Compare) and isinstance(part.ops[0], (ast.Is, ast.IsNot)):
            part = part.left
        yield _name(part)


def _record_assignment(node: ast.Assign | ast.AnnAssign, scope: _Scope) -> None:
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    if not scope.parent and isinstance(node.value, (ast.Name, ast.Attribute)):
        # `input = raw_input` replaces the builtin on purpose.
        scope.meant.update(map(_name, targets))
    if len(targets) == 1 and isinstance(targets[0], ast.Name) and _calls(node.value, {"open"}):
        scope.opened[targets[0].id] = node.lineno


def _scope_hits(scope: _Scope, own_open: bool) -> Iterator[Hit]:
    for name, line in scope.shadows.items():
        if name not in scope.meant:
            yield SHADOWED, line, f" The name is {name}."
    for name, line in scope.mutable.items():
        # One that is only read stays as it is.
        if not scope.loads[name] or scope.loads[name] > scope.reads[name] or name in scope.captured:
            yield MUTABLE_DEFAULT, line, ""
    if not scope.is_function:
        return
    if scope.too_deep:
        yield NESTING, scope.too_deep, f" More than {MAX_NESTING} levels in a function are reported."
    for node in scope.globals:
        # An import at the time that the module is needed changes no state.
        rebound = [name for name in node.names if scope.stores[name] > scope.imported[name]]
        # `if _pool is None: _pool = ...` makes one object the first time that it is needed.
        if rebound and scope.checked.isdisjoint(rebound):
            yield GLOBAL, node.lineno, ""
    # ponytail: only a file that never leaves the function, and whose name stands for nothing else. Data flow is the upgrade.
    for name, line in scope.opened.items():
        is_local = scope.stores[name] == 1 and name not in scope.captured and name not in scope.declared
        if is_local and not own_open and scope.loads[name] == scope.plain_loads[name] and name not in scope.cleaned:
            yield OPEN, line, ""


def _check_handler(node: ast.ExceptHandler, place: _Place) -> Iterator[Hit]:
    # Python itself drops what this method raises.
    if place.scope.name == "__del__":
        return
    if not node.type:
        # Cleaning up and passing the exception on is what it is good for, or a message before the program ends.
        if not any(isinstance(part, ast.Raise) or _ends_program(part) for part in ast.walk(node)):
            yield BARE_EXCEPT, node.lineno, ""
        return
    types = node.type.elts if isinstance(node.type, ast.Tuple) else [node.type]
    if any(_last_name(t) in BROAD for t in types) and all(_does_nothing(statement) for statement in node.body):
        place.scope.swallowed.append((node.lineno, node.end_lineno))


def _ends_program(node: ast.AST) -> bool:
    """True for `sys.exit(1)`, and not for `sys.exit(0)`, which says that all went well."""
    return isinstance(node, ast.Call) and _last_name(node.func) in EXITS and bool(node.args) and not (isinstance(node.args[0], ast.Constant) and not node.args[0].value)


def _does_nothing(statement: ast.stmt) -> bool:
    return isinstance(statement, (ast.Pass, ast.Continue)) or (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant))


def _check_import(node: ast.ImportFrom, place: _Place) -> Iterator[Hit]:
    # A private module, such as `_socket`, is a part of the one that imports it.
    if node.names[0].name == "*" and not (node.module or "").rpartition(".")[2].startswith("_"):
        yield STAR_IMPORT, node.lineno, ""


def _check_conditional(node: ast.IfExp, place: _Place) -> Iterator[Hit]:
    if place.in_conditional:
        yield NESTED_CONDITIONAL, node.lineno, ""


def _is_fixed_end(node: ast.AST, other: ast.AST) -> bool:
    """True for `a[:3]` and `a[-3:]` when `other` is a text of that length."""
    if not (isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice) and isinstance(other, ast.Constant) and isinstance(other.value, (str, bytes)) and other.value):
        return False
    lower, upper, step = node.slice.lower, node.slice.upper, node.slice.step
    if step or bool(lower) == bool(upper):
        return False
    if lower:
        return isinstance(lower, ast.UnaryOp) and isinstance(lower.op, ast.USub) and isinstance(lower.operand, ast.Constant) and lower.operand.value == len(other.value)
    return isinstance(upper, ast.Constant) and upper.value == len(other.value)


def _check_call(node: ast.Call, place: _Place) -> Iterator[Hit]:
    """Regular expressions that are written in a call of the module re."""
    if not (isinstance(node.func, ast.Attribute) and node.func.attr in PATTERN_FUNCTIONS and _name(node.func.value) == "re" and node.args):
        return
    pattern = node.args[0]
    is_verbose = any(_last_name(part) in ("VERBOSE", "X") for argument in (*node.args[1:], *(keyword.value for keyword in node.keywords)) for part in ast.walk(argument))
    if isinstance(pattern, ast.Constant) and isinstance(pattern.value, (str, bytes)):
        text = pattern.value if isinstance(pattern.value, str) else pattern.value.decode("latin-1")
    elif isinstance(pattern, ast.JoinedStr):
        # What is filled in can be anything, so only the size counts.
        text = "".join(part.value if isinstance(part, ast.Constant) else "x" for part in pattern.values)
    else:
        return
    for problem, detail in _pattern_problems(text, verbose=is_verbose).items():
        if problem == "complex" or isinstance(pattern, ast.Constant):
            yield PATTERN_RULES[problem][0], pattern.lineno, detail


def _check_comparison(node: ast.Compare, place: _Place) -> Iterator[Hit]:
    operands = [node.left, *node.comparators]
    for operator, *pair in zip(node.ops, operands, operands[1:]):
        if not isinstance(operator, (ast.Eq, ast.NotEq)):
            continue
        for value, other in (pair, reversed(pair)):
            if isinstance(value, ast.Constant) and (value.value is None or isinstance(value.value, bool)) and not place.in_query and not _is_column(other, place):
                yield EQUALS_NONE if value.value is None else EQUALS_BOOL, value.lineno, ""
                break
            if _calls(value, {"type"}) and len(value.args) == 1 and isinstance(other, (ast.Name, ast.Attribute)):
                yield EQUALS_TYPE, value.lineno, ""
            if _is_fixed_end(value, other) and not place.in_query:
                yield SLICE_COMPARED, value.lineno, ""


def _is_column(node: ast.AST, place: _Place) -> bool:
    """True for `User.name`, which in a query builder is a column, and for what can be one, such as `table["name"]` when no condition needs a truth value."""
    return (isinstance(node, ast.Attribute) and _last_name(node.value)[:1].isupper()) or (place.is_stored and not isinstance(node, ast.Name))


def _check_return(node: ast.Return, place: _Place) -> Iterator[Hit]:
    if place.in_finally:
        yield FINALLY_RETURN, node.lineno, ""


def _check_assert(node: ast.Assert, place: _Place) -> Iterator[Hit]:
    if isinstance(node.test, ast.Tuple) and node.test.elts:
        yield ASSERT_TUPLE, node.lineno, ""


def _check_fstring(node: ast.JoinedStr, place: _Place) -> Iterator[Hit]:
    if not place.in_format and not any(isinstance(part, ast.FormattedValue) for part in node.values):
        yield PLAIN_FSTRING, node.lineno, ""


def _check_function(node: ast.AST, place: _Place) -> Iterator[Hit]:
    # One that needs its name cannot be swapped with another.
    names = [arg.arg for arg in (*node.args.posonlyargs, *node.args.args)]
    count = len(names) - (names[:1] in (["self"], ["cls"]))
    if count > MAX_PARAMETERS and not _has_given_signature(node):
        yield PARAMETERS, node.lineno, f" It has {count} that can be given by position; more than {MAX_PARAMETERS} are reported."
    # A method can have to give a result because the one that it replaces does.
    if names[:1] not in (["self"], ["cls"]) and isinstance(node.body[-1], ast.Return) and _gives_one_constant(node):
        yield SAME_RESULT, node.lineno, ""


def _gives_one_constant(function: ast.AST) -> bool:
    """True when there are several returns, all with the same constant."""
    statements, results = list(function.body), []
    while statements:
        statement = statements.pop()
        if isinstance(statement, ast.Return):
            if not isinstance(statement.value, ast.Constant) or statement.value.value is None:
                return False
            results.append((type(statement.value.value), statement.value.value))
        elif not isinstance(statement, (*FUNCTIONS, ast.ClassDef)):
            statements += [child for child in ast.iter_child_nodes(statement) if isinstance(child, (ast.stmt, ast.ExceptHandler, ast.match_case))]
    return len(results) > 1 and len(set(results)) == 1


PYTHON_CHECKS: dict[type, Callable[[Any, _Place], Iterator[Hit]]] = {
    ast.ExceptHandler: _check_handler,
    ast.ImportFrom: _check_import,
    ast.Compare: _check_comparison,
    ast.IfExp: _check_conditional,
    ast.Call: _check_call,
    ast.Return: _check_return,
    ast.Assert: _check_assert,
    ast.JoinedStr: _check_fstring,
    **dict.fromkeys(FUNCTIONS, _check_function),
}


# JavaScript and TypeScript
# ponytail: patterns of tokens, so only what a few tokens in a row decide is reported. The upgrade path is a real parser.

EQUALS = re.compile(r"=++")
# `a == null` is a short way to ask for both.
NOTHING = ("null", "undefined")
# What goes on with the value before it.
CONTINUES = {".", "?.", "[", "("}
AROUND_COMMENT = "/* \t\r"
ESLINT_DISABLED = re.compile(r"eslint-disable(?P<line>-next-line|-line)?+(?:\s++--[\s\S]*+)?+")
NO_CONSOLE = re.compile(r"/[/*]\s*+eslint-disable(?P<where>-next-line|-line)?+\s[^\n]*?\bno-console\b")
# A condition with one of these is a way to turn output off.
SWITCH = re.compile(r"debug|verbose|NODE_ENV|\b(?:is|__)?dev(?:__)?\b", re.IGNORECASE)
MAX_CONDITION = 20
BROWSER = re.compile(r"\b(?:document|window)\.")
LOGGERS = {"log", "debug", "info", "warn", "print", "dump"}
MEANT_OUTPUT = {"listen", "if", *LOGGERS}
# The number of a control character or the character itself, in a regular expression. Not in `\x00-\x7f`, which is known for all of ASCII.
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]|(?<!\\)(?:\\\\)*+\\(?:x|u00|u\{0{0,4}+)(?:0[0-8bcefBCEF]|1[0-9a-fA-F])(?!\}?-\\(?:x|u00)(?:7[eEfF]|[fF]{2}))")
# What the value of a counter goes to.
TAKES_VALUE = {"=", "[", "(", "return"}
IN_PLACE = {"sort", "reverse"}
DIALOGS = {"alert", "confirm", "prompt"}
TS_IGNORED = re.compile(r"@ts-ignore(?![\w-])")
AMBIENT = {"global", "module", "namespace"}
MAX_AMBIENT_NAME = 20


def js_antipatterns(js: JsCode) -> list[Hit]:
    """The hits of a file that the tokenizer has read."""
    # Type arguments count as brackets here, so that the comma in `Map<string, number>` separates no parameters.
    js.closer |= {opener: closer for closer, opener in js.angle.items()}
    hits = [*_comment_hits(js), *_level_hits(js), *_region_hits(js), *_dialog_hits(js)]
    # A program for the command line, whose output this is.
    is_command = js.source.startswith("#!") or "process.argv" in js.source
    allowed, allowed_from = _allowed_console_lines(js)
    i = meant_end = 0
    while i < len(js.tokens):
        token = js.token(i)
        if token in MEANT_OUTPUT:
            meant_end = max(meant_end, _meant_output_end(js, i))
        if token == "console" and i < meant_end:
            i += 1
            continue
        if token == "declare" and (end := _ambient_end(js, i)):
            i = end
            continue
        if token in JS_CHECKS and (token in ("=", "parseInt", *IN_PLACE) or js.token(i - 1) not in (".", "?.")):
            hits += ((rule, js.line(i), detail) for rule, detail in JS_CHECKS[token](js, i))
        i += 1
    return [hit for hit in hits if hit[0] != CONSOLE or not (is_command or hit[1] in allowed or hit[1] >= allowed_from)]


def _allowed_console_lines(js: JsCode) -> tuple[set[int], float]:
    """The lines for which a comment for ESLint allows output, and the line from which it does for the rest of the file."""
    lines, start_line = set(), math.inf
    for start, end in js.comments:
        js.spend()
        allowed = NO_CONSOLE.match(js.source, start, end)
        if allowed and allowed["where"]:
            lines.add(js._line(start) if allowed["where"] == "-line" else js._line(end - 1) + 1)
        elif allowed and js.source.startswith("/*", start):
            start_line = min(start_line, js._line(start))
    return lines, start_line


def _meant_output_end(js: JsCode, i: int) -> int:
    """The token after a part of the program whose output is meant: what a server says when it has started, what can be turned off, and a logger. 0 when token `i` starts none."""
    if js.token(i) in LOGGERS and js.token(i + 1) in ("=", ":"):
        return (_function_value_end(js, i + 2) or -1) + 1
    if js.token(i + 1) != "(":
        return 0
    body = js.after(i + 1)
    if js.token(i) == "listen":
        return body
    if js.token(i) == "if":
        is_switch = any(SWITCH.search(js.token(k)) for k in range(i + 2, min(body, i + MAX_CONDITION)))
        return js.after(body) if is_switch else 0
    # A type of what it returns, such as `: void`.
    body += 2 * (js.token(body) == ":")
    return js.after(body) if js.token(body) == "{" else 0


def _comment_hits(js: JsCode) -> list[Hit]:
    hits = []
    for start, end in js.comments:
        js.spend()
        text = js.source[start:end].strip("/* \t\r\n")
        disabled = ESLINT_DISABLED.fullmatch(text)
        if TS_IGNORED.match(text):
            hits.append((TS_IGNORE, js._line(start), ""))
        # ESLint takes the one for a whole file only from a block comment.
        elif disabled and (disabled["line"] or js.source.startswith("/*", start)):
            hits.append((ESLINT_DISABLE, js._line(start), ""))
    return hits


def _ambient_end(js: JsCode, i: int) -> int:
    """The token after `declare global {...}` and the like, which only describe what exists. 0 for something else."""
    if js.token(i + 1) in AMBIENT:
        for k in range(i + 2, i + MAX_AMBIENT_NAME):
            if js.token(k) == "{":
                return js.after(k)
    return 0


def _is_optional_mark(js: JsCode, i: int) -> bool:
    """True for a `?` of TypeScript that belongs to a name: `a?: b`, `[a?]` and `a?(b)`."""
    at = js.starts[i]
    return bool(NO_OPERAND.match(js.source, at + 1)) or (js.typescript and js.source[at - 1 : at].isalnum() and js.source.startswith("(", at + 1))


def _level_hits(js: JsCode) -> list[Hit]:
    """What depends on the brackets around a token: conditional expressions and template literals in others of their kind."""
    hits = []
    # For each open bracket: whether it is within a conditional, whether one has started in this expression, whether an arrow with nothing but its body so far has, and the line of the placeholder of a template literal around it.
    levels = [(False, False, False, 0)]
    bodies = set(js.bodies.values())
    for i in range(len(js.tokens)):
        token = js.token(i)
        outer, in_conditional, after_arrow, placeholder = levels[-1]
        if i in js.closer and token in ("(", "[", "{"):
            is_placeholder = token == "{" and js.source[js.starts[i] - 1 : js.starts[i]] == "$" and not js.token(i - 1).endswith("$")
            inherited = in_conditional and i not in bodies
            levels.append((inherited, inherited, False, js.line(i) if is_placeholder else placeholder))
        elif i in js.opener and token in (")", "]", "}"):
            levels.pop()
        elif token == "?" and not _is_optional_mark(js, i):
            if in_conditional:
                hits.append((JS_NESTED_CONDITIONAL, js.line(i), ""))
            elif after_arrow:
                hits.append((ARROW_CONDITIONAL, js.line(i), ""))
            levels[-1] = outer, True, False, placeholder
        elif token == "=>":
            # What is in a function of its own is read on its own.
            levels[-1] = outer, False, True, placeholder
        elif token in (",", ";") or (token == ":" and after_arrow) or (_is_word(token) and (in_conditional or after_arrow) and js.token(i - 1) != "=>" and js.starts_statement(i)):
            levels[-1] = outer, outer, False, placeholder
        # In a type `T extends A ? B : C` is the only way to choose.
        elif token == "extends":
            levels[-1] = outer, False, False, placeholder
        elif token == LITERAL and placeholder and js.source[js.starts[i]] == "`":
            hits.append((NESTED_TEMPLATE, placeholder, ""))
    return hits


def _expression_end(js: JsCode, i: int) -> int:
    """The last token of the expression or statement that starts at `i`."""
    k = js.after(i)
    while js.token(k) not in ("", ",", ";", ")", "]", "}") and not js.starts_statement(k):
        k = js.after(k)
    return k - 1


def _loop_body(js: JsCode, i: int) -> tuple[int, int] | None:
    """The first and last token of what the loop at `i` does in every round."""
    if js.token(i - 1) in (".", "?.") or js.token(i + 1) == ":":
        return None
    if js.token(i) == "do":
        return (i + 1, js.closer[i + 1]) if js.token(i + 1) == "{" else None
    head = i + 1 + (js.token(i + 1) == "await")
    # The end of a `do`, or a name.
    if js.token(head) != "(" or (js.token(i - 1) == "}" and js.token(js.opener[i - 1] - 1) == "do"):
        return None
    body = js.after(head)
    if js.token(body) in ("", ";"):
        return None
    end = js.closer[body] if js.token(body) == "{" else _expression_end(js, body)
    # The condition of a `while` is a part of every round.
    return (head if js.token(i) == "while" else body), end


def _region_hits(js: JsCode) -> list[Hit]:
    """What depends on the functions and loops around a token."""
    # The last token of each loop and function by its first one, with the token that names its line.
    loops, functions = {}, {brace: (js.closer[brace], start) for start, brace in js.bodies.items()}
    for i in range(len(js.tokens)):
        if js.token(i) == "=>" and js.token(i + 1) not in ("{", ""):
            functions[i + 1] = _expression_end(js, i + 1), i
        elif js.tokens[i] in ("for", "while", "do") and (body := _loop_body(js, i)):
            loops[body[0]] = body[1]
    hits, around = [], []
    for i in range(len(js.tokens)):
        token = js.token(i)
        while around and around[-1][0] < i:
            around.pop()
        # The end, whether it is a loop, and how many functions there are.
        depth = around[-1][2] if around else 0
        if i in loops:
            around.append((loops[i], True, depth))
        if i in functions:
            end, start = functions[i]
            around.append((end, False, depth + 1))
            if depth == MAX_FUNCTION_NESTING:
                hits.append((FUNCTION_NESTING, js.line(start), f" It is inside {depth} others; more than {MAX_FUNCTION_NESTING} levels of functions are reported."))
        if token == "await" and around and around[-1][1] and js.token(i - 1) not in ("for", ".") and js.token(i + 1) != ":":
            hits.append((AWAIT_IN_LOOP, js.line(i), ""))
    return hits


def _dialog_hits(js: JsCode) -> list[Hit]:
    found, own = [], set()
    for i in range(len(js.tokens)):
        name = js.token(i)
        if name not in DIALOGS:
            continue
        before = js.token(i - 1)
        if before in (".", "?."):
            if js.token(i - 2) in GLOBALS and js.token(i + 1) == "(":
                found.append((name, js.line(i)))
        # The file has one itself: it is imported, a parameter, a function or a method.
        elif js.token(i + 1) != "(" or before == "function" or js.token(js.after(i + 1)) in ("{", ":"):
            own.add(name)
        else:
            found.append((name, js.line(i)))
    return [(DIALOG, line, "") for name, line in found if name not in own]


Problems = Iterator[tuple[str, str]]


def _is_grouping(js: JsCode, i: int) -> bool:
    """True for a `(` around an expression, and not for one with arguments or parameters."""
    before = js.token(i - 1)
    if before in (")", "]", "?.", LITERAL) or before[:1] in ("'", '"') or i - 1 in js.angle or (_is_word(before) and (before not in BEFORE_EXPRESSION or js.token(i - 2) in (".", "?."))):
        return False
    after = js.token(js.after(i))
    return after not in ("=>", "{") and not (js.typescript and after == ":")


def _is_assignment(js: JsCode, i: int) -> bool:
    """True for the `=` of `a = b` and `a += b`."""
    if js.token(i) != "=" or js.token(i + 1) == "=":
        return False
    before = js.source[js.starts[i] - 1 : js.starts[i]]
    return before not in ("=", "!", "<", ">")


def _js_parenthesis(js: JsCode, i: int) -> Problems:
    if not _is_grouping(js, i):
        return
    before, after = js.token(i - 1), js.token(js.after(i))
    k, end, assigns = i + 1, js.closer[i], False
    # Compilers write `(0, a.b)(c)` to call a function without its object.
    if js.token(k) == "0" and js.token(k + 1) == ",":
        return
    while k < end:
        if js.token(k) == ",":
            yield COMMA, ""
            return
        assigns = assigns or _is_assignment(js, k)
        k = js.after(k)
    # What an arrow function does, a statement of its own, a part of a sequence, which has its own rule, and `a || (a = b)`, which stands for an `if`.
    if assigns and before not in ("=>", "", ";", "{", "}", ",", "else", "||", "&&", "??") and after != ",":
        yield ASSIGNED_INSIDE, ""


def _operand_start(js: JsCode, last: int) -> int:
    """The first token of the `a.b[c]` that ends at `last`."""
    for _ in range(LOOK_BACK):
        if js.token(last) in ("]", ")"):
            last = js.opener[last] - 1
        elif js.token(last - 1) in (".", "?."):
            last -= 2
        else:
            break
    return last


def _js_counter(js: JsCode, i: int) -> Problems:
    before = js.token(i - 1)
    is_after = (_is_word(before) and before not in BEFORE_EXPRESSION) or before in (")", "]")
    start = _operand_start(js, i - 1) if is_after else i
    before = js.token(start - 1)
    # A property of an object, and not a `case` or a label.
    is_property = before == ":" and js.token(start - 3) in ("{", ",")
    if (before in TAKES_VALUE and not (before == "(" and js.token(start - 2) == "for")) or is_property:
        yield COUNTED_INSIDE, ""


def _js_return(js: JsCode, i: int) -> Problems:
    if js.token(i + 1) == "void" and js.token(i + 2) not in ("0", "undefined"):
        yield RETURN_VOID, ""


def _js_for_loop(js: JsCode, i: int) -> Problems:
    """`for (let i = 0; ...; i++)` with another change of i in the body."""
    if js.token(i + 1) != "(" or js.token(i + 2) not in ("let", "var") or js.token(i + 4) != "=" or not (body := _loop_body(js, i)):
        return
    name, k = js.token(i + 3), body[0]
    # The last part of the head has to be about it: `for (let a = [], i = 0; ...; i++)` has two variables.
    update = js.closer[i + 1] - 1
    while js.token(update) not in (";", "("):
        update = js.opener.get(update, update) - 1
    if name not in js.tokens[update : js.closer[i + 1]]:
        return
    while k <= body[1]:
        if k in js.bodies:
            k = js.closer[js.bodies[k]]
        elif js.token(k) == name and js.token(k - 1) not in (".", "?.", "let", "const", "var"):
            following = k + 1 + (js.source[js.starts[k + 1] : js.starts[k + 1] + 2] in ("+=", "-=", "*=")) if k + 1 < len(js.tokens) else k
            if js.token(following) in ("++", "--") or js.token(k - 1) in ("++", "--") or _is_assignment(js, following):
                yield LOOP_COUNTER, ""
                return
        k += 1


def _js_in_place(js: JsCode, i: int) -> Problems:
    if js.token(i - 1) != "." or js.token(i + 1) != "(":
        return
    start = _operand_start(js, i)
    source = js.tokens[start : i - 1]
    # `versions.sort(list, options)` is a function of a module.
    if len(_arguments(js, i + 1)) > 1:
        return
    # Only names: what a call gives can be a new array.
    if not all(part == "." or _is_word(part) for part in source) or js.token(js.after(i + 1)) not in (";", ",", "}", "") and not js.starts_statement(js.after(i + 1)):
        return
    if js.token(start - 1) == ":" or (js.token(start - 1) == "=" and _is_assignment(js, start - 1) and js.tokens[_operand_start(js, start - 2) : start - 1] != source):
        yield SORTED_IN_PLACE, ""


def _js_literal(js: JsCode, i: int) -> Problems:
    if js.source[js.starts[i]] != "/":
        return
    pattern = REGEX.match(js.source, js.starts[i])[0].rpartition("/")[0][1:]
    js.spend(len(pattern))
    if CONTROL.search(pattern):
        yield CONTROL_CHARACTER, ""
    for problem, detail in _pattern_problems(pattern, is_js=True).items():
        yield PATTERN_RULES[problem][1], detail


def _js_operator(js: JsCode, i: int) -> str:
    """The operator that starts at the `=` of token `i`. Empty when it starts before, as in `+=`."""
    start = js.starts[i]
    before = js.source[start - 1 : start] if start else ""
    if before == "=":
        return ""
    text = EQUALS.match(js.source, start)[0]
    if before == "!":
        return "!" + text
    return "" if len(text) == 1 and before and before in "+-*/%&|^?<>" else text


def _is_nan(js: JsCode, first: int, last: int) -> bool:
    """True when the operand that starts at `first`, or the one that ends at `last`, is NaN."""
    if js.token(first) == "Number" and js.token(first + 1) == ".":
        first += 2
    is_first = js.token(first) == "NaN" and js.token(first + 1) not in CONTINUES
    return is_first or (js.token(last) == "NaN" and (js.token(last - 1) != "." or js.token(last - 2) == "Number"))


def _is_typeof(js: JsCode, last: int) -> bool:
    """True when the operand that ends at `last` is a `typeof`."""
    for _ in range(LOOK_BACK):
        last = js.opener.get(last, last) - (last in js.opener)
        if js.token(last - 1) in (".", "?."):
            last -= 2
        elif js.token(last) in (")", "]"):
            continue
        else:
            break
    return "typeof" in (js.token(last), js.token(last - 1))


def _js_equality(js: JsCode, i: int) -> Problems:
    operator = _js_operator(js, i)
    if operator not in ("==", "!=", "===", "!=="):
        return
    right, left = i + operator.count("="), i - 1
    if _is_nan(js, right, left):
        yield NAN, ""
    elif len(operator) == 2 and js.token(right) not in (*NOTHING, "void", "typeof") and not (js.token(left) in NOTHING and js.token(left - 1) != ".") and not _is_typeof(js, left):
        yield LOOSE_EQUALITY, ""


def _js_var(js: JsCode, i: int) -> Problems:
    following = js.token(i + 1)
    if (_is_word(following) or following in ("{", "[")) and js.token(i - 1) != "declare":
        yield VAR, ""


def _js_catch(js: JsCode, i: int) -> Problems:
    # Not a method of that name.
    if js.token(i - 1) != "}" or js.token(js.opener[i - 1] - 1) != "try":
        return
    brace = js.after(i + 1) if js.token(i + 1) == "(" else i + 1
    if js.token(brace) == "{" and js.closer[brace] == brace + 1:
        # A comment can say why nothing has to be done.
        inside = js.source[js.starts[brace] + 1 : js.starts[brace + 1]]
        if not any(line.strip(AROUND_COMMENT) and not _is_for_others(line, EMPTY_CATCH) for line in inside.split("\n")):
            yield EMPTY_CATCH, ""


def _is_for_others(line: str, rule: str) -> bool:
    """True for a marker that names only other rules than `rule`."""
    return bool(MARKER.search(line)) and not _is_off(rule, _named_rules(line))


def _js_debugger(js: JsCode, i: int) -> Problems:
    if (js.starts_statement(i) or js.token(i - 1) == ")") and (js.token(i + 1) in ("", ";", "}") or js.line(i + 1) != js.line(i)):
        yield DEBUGGER, ""


def _js_console(js: JsCode, i: int) -> Problems:
    # As in `DEBUG && console.log(a)`.
    is_switched = js.token(i - 1) == "&&" and SWITCH.search(js.token(i - 2))
    if js.token(i + 1) in (".", "?.") and js.token(i + 2) == "log" and js.token(i + 3) == "(" and not is_switched:
        yield CONSOLE, ""


def _js_new(js: JsCode, i: int) -> Problems:
    name, bracket = js.token(i + 1), i + 2
    if name in ("Array", "Object") and js.token(bracket) == "(" and js.token(bracket + 1) == ")":
        yield CONSTRUCTOR, ""
    if name == "Promise":
        bracket = js.after(bracket) if js.token(bracket) == "<" else bracket
        if js.token(bracket) != "(":
            return
        arrow = js.after(bracket + 1)
        if js.token(arrow) == "=>" and js.token(arrow + 1) not in ("{", "void"):
            yield EXECUTOR_RESULT, ""
        if js.token(bracket + 1) == "async" and _is_function(js, bracket + 2):
            yield ASYNC_EXECUTOR, ""


def _is_function(js: JsCode, i: int) -> bool:
    """True when a function follows the `async` before token `i`, and not the arguments for a function called async."""
    return js.token(i) == "function" or ((js.token(i) == "(" or _is_word(js.token(i))) and js.token(js.after(i)) in ("=>", ":"))


def _js_delete(js: JsCode, i: int) -> Problems:
    k = i + 1
    if not _is_word(js.token(k)):
        return
    k += 1
    while js.token(k) in CONTINUES:
        is_index, start = js.token(k) == "[", k
        k = js.after(k) if k in js.closer else k + 2
        if is_index and js.token(k) not in CONTINUES:
            # ponytail: a variable or a number can be the key of an object, so only `length - 1` of the same array counts. Types are the upgrade.
            name, index = js.tokens[i + 1 : start], js.tokens[start + 1 : k - 1]
            js.spend(k - i)
            if index == [*name, ".", "length", "-", "1"]:
                yield DELETE_ELEMENT, ""


def _js_for(js: JsCode, i: int) -> Problems:
    yield from _js_for_loop(js, i)
    k = i + 2 + (js.token(i + 2) in ("const", "let", "var"))
    if js.token(i + 1) == "(" and js.token(k + 1) == "in" and js.token(k + 2) == "[" and js.after(k + 2) == js.closer[i + 1]:
        yield FOR_IN_ARRAY, ""


def _arguments(js: JsCode, bracket: int) -> list[int]:
    """The first token of each argument or parameter."""
    starts, end = [], js.closer[bracket]
    k = bracket + 1
    while k < end:
        if js.token(k - 1) == "," or k == bracket + 1:
            starts.append(k)
        k = js.after(k)
    return starts


def _js_parse_int(js: JsCode, i: int) -> Problems:
    before = js.token(i - 1)
    if js.token(i + 1) != "(" or before == "function" or (before in (".", "?.") and js.token(i - 2) not in GLOBALS | {"Number"}):
        return
    after = js.token(js.after(i + 1))
    # A method of that name, or the type of one.
    if after == "{" or (after == ":" and before in ("{", "}", ";", ",")):
        return
    arguments = _arguments(js, i + 1)
    # `...values` can hold the radix.
    if len(arguments) == 1 and js.token(arguments[0]) != ".":
        yield RADIX, ""


def _js_if(js: JsCode, i: int) -> Problems:
    if js.token(i + 1) != "(":
        return
    k, end, found = i + 2, js.closer[i + 1], False
    while k < end:
        # One in parentheses of its own says that it is meant. In `a = 1, b` it is b that counts.
        found = js.token(k) != "," and (found or (js.token(k) == "=" and _js_operator(js, k) == "="))
        k = js.after(k)
    if found:
        yield ASSIGNED_CONDITION, ""


def _js_function(js: JsCode, i: int) -> Problems:
    start = i - 1 if js.token(i - 1) == "async" else i
    # Without a body it is an overload. What is no declaration can be a callback, whose parameters others decide about.
    if start not in js.bodies or not (js.starts_statement(start) or js.token(start - 1) in ("export", "default")):
        return
    k = i + 1 + (js.token(i + 1) == "*")
    k += _is_word(js.token(k))
    k = js.after(k) if js.token(k) == "<" else k
    if js.token(k) != "(":
        return
    parameters = _arguments(js, k)
    # In TypeScript `this` only gives a type.
    count = len(parameters) - (js.token(k + 1) == "this")
    if count > MAX_PARAMETERS:
        yield JS_PARAMETERS, f" It has {count}; more than {MAX_PARAMETERS} are reported."


JS_CHECKS: dict[str, Callable[[JsCode, int], Problems]] = {
    "=": _js_equality,
    "var": _js_var,
    "catch": _js_catch,
    "debugger": _js_debugger,
    "console": _js_console,
    "new": _js_new,
    "delete": _js_delete,
    "for": _js_for,
    "parseInt": _js_parse_int,
    "if": _js_if,
    "function": _js_function,
    "(": _js_parenthesis,
    "return": _js_return,
    LITERAL: _js_literal,
    **dict.fromkeys(("++", "--"), _js_counter),
    **dict.fromkeys(IN_PLACE, _js_in_place),
}


# The scan


@limited
def _js_result(file: str, text: str) -> tuple[str | None, dict | None]:
    js = JsCode(file, text)
    reason = js.run()
    if reason:
        return reason, None
    # A program that runs outside a browser can have no other place for its output, and one file does not show whether it is meant. Its `prompt` is a function of its own.
    is_for_browser = file.endswith((".jsx", ".tsx")) or js.has_elements or BROWSER.search(text)
    hits = [hit for hit in js_antipatterns(js) if hit[0] not in (CONSOLE, DIALOG) or is_for_browser]
    return None, {"hits": hits, "comments": _js_comments(js)}


def _findings(file: str, text: str, result: dict, skipped: list[dict]) -> list[dict]:
    """The findings of one file, one for each line and rule, in order."""
    # Python counts a lone \r as a line end.
    lines = NEWLINE.split(text) if file.endswith(".py") else text.split("\n")
    comments = [Comment(*comment) for comment in result["comments"]]
    ignored = _ignored_lines(comments)
    hits = {(line, rule): (rule, line, detail) for rule, line, detail in result["hits"] if rule not in EXEMPT_FILES or not EXEMPT_FILES[rule].search(file)}
    kept = [hit for _, hit in sorted(hits.items()) if not any(_is_off(hit[0], named) for named in ignored.get(hit[1], []))]
    if len(kept) < len(hits):
        skipped.append({"path": file, "reason": f"{len(hits) - len(kept)} finding(s) suppressed by an ignore comment"})
    if unknown := _unknown_ids(comments):
        skipped.append({"path": file, "reason": unknown})
    found = [quality_finding(file, line, rule, RULES[rule].title, f"{RULES[rule].why} {RULES[rule].fix}{detail}", RULES[rule].severity) for rule, line, detail in kept]
    return [{**finding, "snippet": _snippet(lines[finding["line"] - 1])} for finding in first_of_each_rule(found, skipped)]


def scan_antipatterns(root: str) -> dict:
    """Report well-known bad practices in the Python, JavaScript and TypeScript files of a repository, except in its tests."""
    findings, skipped, timeouts = [], [], 0
    with ParserProcess() as parser:
        for name, text in source_texts(root, lambda name: name.endswith((".py", *JS_FILES)) and not is_test_code(name), skipped):
            if MIGRATION.search(name):
                reason, result = "migration", None
            elif not name.endswith(".py"):
                reason, result = _js_result(name, text)
            elif timeouts >= MAX_TIMEOUTS:
                reason, result = f"not scanned, because {MAX_TIMEOUTS} other Python files were not parsed in time", None
            else:
                reason, result = in_parser(parser, python_antipatterns, text)
                timeouts += bool(reason) and reason.startswith(NOT_IN_TIME)
            if reason:
                skipped.append({"path": name, "reason": reason})
            else:
                add_findings(findings, _findings(name, text, result, skipped), skipped)
    return {"findings": findings, "skipped": skipped, "errors": []}
