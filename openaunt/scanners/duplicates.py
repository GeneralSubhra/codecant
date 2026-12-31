"""Blocks of code, markup or configuration that occur more than once in the files of one language.

A block is reported once, as long as all its copies allow and with the places of these. A block whose first line, where it occurs first, contains the marker openaunt:ignore is not reported.
"""

import ast
import re
from array import array
from bisect import bisect_right
from collections.abc import Hashable, Iterable, Iterator
from dataclasses import dataclass, field

from .complexity import JS_FILES, ParserProcess
from .deadcode import js_import
from .docstrings import IGNORED, NEWLINE, Budget, JsCode, first_of_each_rule, in_parser, is_test_code, limited, python_tree, quality_finding, shown, source_texts

RULE = "OC-DUP-001"
# What a list calls all findings of one rule.
GROUP_TITLES = {RULE: "Duplicated block"}
# In lines that count: see _Family.
MIN_LINES = 10
MAJOR_LINES = 100
MAX_FINDINGS = 500
MAX_LOCATIONS = 5
# In a list of locations.
MAX_PATH = 200
# In all files of one language, for the memory it takes.
MAX_TOTAL_LINES = 2_000_000

# Files with the same value are compared with each other.
LANGUAGES = {
    ".py": "Python",
    **dict.fromkeys(JS_FILES, "JavaScript"),
    **dict.fromkeys((".c", ".cc", ".cpp", ".h"), "C"),
    **dict.fromkeys((".css", ".scss"), "CSS"),
    **dict.fromkeys((".html", ".htm"), "HTML"),
    **dict.fromkeys((".yml", ".yaml"), "YAML"),
    **{extension: extension for extension in (".java", ".go", ".rs", ".rb", ".php", ".cs", ".kt", ".swift")},
}
HASH_COMMENTS = (".rb", ".php")

PUNCTUATION = re.compile(r"[{}()\[\],;\s]*+")
HTML_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.DOTALL)
CLOSING_TAGS = re.compile(r"(?:\s*+</[\w:-]++\s*+>)*+\s*+")
# A comment, or what separates documents.
YAML_UNCOUNTED = re.compile(r"\s*+(?:#|(?:---|\.\.\.)\s*+\Z)")
IMPORT_LINE = re.compile(
    r"(?:import|package|use|extern\s++crate|require|require_once|require_relative|include|include_once|\#\s*+include|@import|@use|@forward)(?![\w-])|using\s++[\w.:=<> ]++;"
)


@dataclass(slots=True)
class _Family:
    """The lines that count, stripped, of all files in one language, with a None after each file.

    Blank lines, comments, imports and lines of only punctuation or closing tags do not count.
    """

    files: list[str] = field(default_factory=list)
    # The position of the first line of each file.
    starts: list[int] = field(default_factory=list)
    lines: list[str | None] = field(default_factory=list)
    # The line in its file of each.
    numbers: array = field(default_factory=lambda: array("I"))
    ignored: set[int] = field(default_factory=set)

    def add(self, file: str, lines: Iterable[tuple[int, str]]) -> None:
        self.files.append(file)
        self.starts.append(len(self.lines))
        for number, line in lines:
            if IGNORED.search(line):
                self.ignored.add(len(self.lines))
                line = _without_marker(line)
            self.lines.append(line)
            self.numbers.append(number)
        self.lines.append(None)
        self.numbers.append(0)

    def file_at(self, position: int) -> str:
        return self.files[bisect_right(self.starts, position) - 1]

    def location(self, position: int, length: int) -> str:
        return f"{shown(self.file_at(position), MAX_PATH)}:{self.numbers[position]}-{self.numbers[position + length - 1]}"


@dataclass(slots=True)
class _Clone:
    length: int
    # Where it occurs, in order and without overlap.
    positions: list[int]


def _without_marker(line: str) -> str:
    """The line without the comment that holds the marker, so that it still equals its copies."""
    line = IGNORED.split(line, 1)[0].rstrip()
    for comment in ("//", "#", "/*", "<!--"):
        line = line.removesuffix(comment)
    return line.rstrip()


# The lines that count, with their numbers


def _counted(lines: Iterable[tuple[int, str]]) -> Iterator[tuple[int, str]]:
    budget = Budget()
    for number, line in lines:
        budget.spend()
        line = line.strip()
        if not PUNCTUATION.fullmatch(line):
            yield number, line


@limited
def uncounted_python(source: str) -> tuple[str | None, list[int]]:
    """The numbers of the lines with an import or only a comment. Runs in the parser process."""
    reason, tree = python_tree(source)
    if not tree:
        return reason, []
    lines = NEWLINE.split(source)
    budget = Budget()
    imports, texts = set(), []
    for node in budget.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            budget.spend(node.end_lineno - node.lineno)
            imports.update(range(node.lineno, node.end_lineno + 1))
        elif isinstance(node, (ast.Constant, ast.JoinedStr)) and node.end_lineno > node.lineno:
            texts.append((node.lineno + 1, node.end_lineno))
    # Lines inside a string that start with a # are no comments.
    in_text, reached = set(), 0
    for start, end in sorted(texts):
        in_text.update(range(max(start, reached + 1), end + 1))
        reached = max(reached, end)
    comments = {number for number, line in enumerate(lines, 1) if line.lstrip().startswith("#")}
    return None, sorted(imports | (comments - in_text))


def _python_lines(text: str, parser: ParserProcess) -> tuple[str | None, list[tuple[int, str]]]:
    reason, uncounted = in_parser(parser, uncounted_python, text)
    if reason:
        return reason, []
    left_out = set(uncounted)
    return None, [(number, line) for number, line in enumerate(NEWLINE.split(text), 1) if number not in left_out]


def _js_lines(file: str, text: str) -> tuple[str | None, list[tuple[int, str]]]:
    js = JsCode(file, text)
    reason = js.run()
    if reason:
        return reason, []
    imports = set()
    for i, token in enumerate(js.tokens):
        js.spend()
        end = js_import(js, i)[1] if token == "import" else i
        if end > i:
            js.spend(js.line(end - 1) - js.line(i))
            imports.update(range(js.line(i), js.line(end - 1) + 1))
    parts, at = [], 0
    for start, end in js.comments:
        js.spend()
        parts += [text[at:start], "\n" * text.count("\n", start, end)]
        at = end
    without_comments = "".join([*parts, text[at:]]).split("\n")
    lines = enumerate(zip(text.split("\n"), without_comments), 1)
    return None, [(number, line) for number, (line, code) in lines if number not in imports and not PUNCTUATION.fullmatch(code)]


def _html_lines(text: str) -> Iterator[tuple[int, str]]:
    # ponytail: scripts and styles in a page are read as markup, so comments in them count. Both copies are treated alike.
    without_comments = HTML_COMMENT.sub(lambda comment: "\n" * comment[0].count("\n"), text).split("\n")
    for number, (line, code) in enumerate(zip(text.split("\n"), without_comments), 1):
        if not CLOSING_TAGS.fullmatch(code):
            yield number, line


def _yaml_lines(text: str) -> Iterator[tuple[int, str]]:
    return ((number, line) for number, line in enumerate(text.split("\n"), 1) if not YAML_UNCOUNTED.match(line))


# ponytail: goes by how a line starts, so a comment after code counts, and a line of a long string can be taken for a
# comment or an import. Both copies are treated alike, so blocks still match. A tokenizer per language would be exact.
def _other_lines(text: str, hash_comments: bool) -> Iterator[tuple[int, str]]:
    until = ""
    for number, line in enumerate(text.split("\n"), 1):
        line = line.strip()
        if until:
            if until in line:
                line, until = line.partition(until)[2].strip() if until == "*/" else "", ""
            else:
                continue
        if line.startswith("/*"):
            comment, end, line = line[2:].partition("*/")
            until = "" if end else "*/"
        elif line.replace(" ", "") == "import(":
            # In Go.
            until = ")"
        if not (line.startswith("//") or (hash_comments and line.startswith("#")) or IMPORT_LINE.match(line)):
            yield number, line


@limited
def _lines(file: str, text: str, parser: ParserProcess) -> tuple[str | None, list[tuple[int, str]]]:
    """The lines of one file that count."""
    extension = _extension(file)
    if extension == ".py":
        reason, lines = _python_lines(text, parser)
    elif extension in JS_FILES:
        reason, lines = _js_lines(file, text)
    elif LANGUAGES[extension] in ("HTML", "YAML"):
        reason, lines = None, (_html_lines if LANGUAGES[extension] == "HTML" else _yaml_lines)(text)
    else:
        reason, lines = None, _other_lines(text, extension in HASH_COMMENTS)
    return reason, [] if reason else list(_counted(lines))


# The search


def _ranks(keys: Iterable[Hashable | None], count: int) -> array:
    """For each key, 1 + the first position with an equal key. 0 for None and for a key that occurs once."""
    first: dict[Hashable, int] = {}
    ranks = array("I", bytes(4 * count))
    for i, key in enumerate(keys):
        if key is not None:
            j = first.setdefault(key, i)
            if j != i:
                ranks[i] = ranks[j] = j + 1
    return ranks


def _pairs(ranks: array, distance: int) -> Iterator[int | None]:
    """A number for the two ranks at this distance, for each position."""
    count = len(ranks)
    for i, rank in enumerate(ranks):
        other = ranks[i + distance] if rank and i + distance < count else 0
        yield rank * (count + 1) + other if other else None


def _find_clones(lines: list[str | None]) -> list[_Clone]:
    """The blocks of at least MIN_LINES equal lines that occur more than once, each as long as all its places allow, longest first.

    Blocks of 1, 2, 4, 8... lines get a rank that is equal only for equal blocks: that of the longer ones comes from the
    ranks of their halves. So there are no collisions, unlike with hashes, and it takes n log n steps.
    """
    levels = [_ranks(lines, len(lines))]
    while any(levels[-1]):
        levels.append(_ranks(_pairs(levels[-1], 1 << (len(levels) - 1)), len(lines)))
    level = MIN_LINES.bit_length() - 1
    if len(levels) <= level:
        return []
    windows = _ranks(_pairs(levels[level], MIN_LINES - (1 << level)), len(lines))
    places: dict[int, list[int]] = {}
    for i, rank in enumerate(windows):
        if rank:
            places.setdefault(rank, []).append(i)
    clones = {}
    for positions in places.values():
        if not _continues(windows, places, positions):
            clone = _extended(levels, positions)
            key = clone.positions[0], clone.length
            # In a repetition two windows can give the same block, one of them with fewer places.
            if len(clone.positions) > max(1, len(clones[key].positions) if key in clones else 0):
                clones[key] = clone
    return _without_covered(sorted(clones.values(), key=lambda c: (-c.length, c.positions[0])), len(lines))


def _continues(windows: array, places: dict[int, list[int]], positions: list[int]) -> bool:
    """True when the windows one line up are all equal and there are no more of them, so that they give the same clone."""
    before = windows[positions[0] - 1] if positions[0] else 0
    return before != 0 and len(places[before]) == len(positions) and all(windows[p - 1] == before for p in positions)


def _extended(levels: list[array], positions: list[int]) -> _Clone:
    """The longest block around the windows at `positions` that is equal at all of them."""
    up, length = 0, MIN_LINES
    for k in reversed(range(len(levels))):
        if positions[0] >= up + (1 << k) and _all_equal(levels[k], positions, -up - (1 << k)):
            up += 1 << k
    for k in reversed(range(len(levels))):
        if _all_equal(levels[k], positions, length):
            length += 1 << k
    starts = [p - up for p in positions]
    # A repetition in one place overlaps with itself: take one round of it, or MIN_LINES when that is more.
    distance = min(b - a for a, b in zip(starts, starts[1:]))
    length = min(up + length, max(distance, MIN_LINES))
    apart = starts[:1]
    for start in starts:
        if start >= apart[-1] + length:
            apart.append(start)
    return _Clone(length, apart)


def _all_equal(ranks: array, positions: list[int], offset: int) -> bool:
    rank = ranks[positions[0] + offset]
    return rank != 0 and all(ranks[p + offset] == rank for p in positions)


def _without_covered(clones: list[_Clone], count: int) -> list[_Clone]:
    """Leaves out each clone of which every place is inside those of longer ones."""
    # The next position that is in no clone so far, or a step towards it.
    free = list(range(count + 1))

    def next_free(i: int) -> int:
        while free[i] != i:
            free[i] = free[free[i]]
            i = free[i]
        return i

    kept = []
    for clone in clones:
        if all(next_free(p) >= p + clone.length for p in clone.positions):
            continue
        kept.append(clone)
        for p in clone.positions:
            while (i := next_free(p)) < p + clone.length:
                free[i] = i + 1
    return kept


# The scan


def _finding(family: _Family, clone: _Clone) -> dict:
    first, *others = clone.positions
    more = len(others) - MAX_LOCATIONS
    listed = ", ".join(family.location(p, clone.length) for p in others[:MAX_LOCATIONS]) + (f" and {more} more" if more > 0 else "")
    end = family.numbers[first + clone.length - 1]
    body = f"Lines {family.numbers[first]}-{end} are repeated at {listed}. Blank lines, comments, imports and lines of only brackets or closing tags are not counted or compared."
    severity = "major" if clone.length >= MAJOR_LINES else "minor"
    found = quality_finding(family.file_at(first), family.numbers[first], RULE, f"Duplicated block of {clone.length} lines", body, severity)
    return {**found, "lines": clone.length, "copies": len(clone.positions)}


def summarise_duplicates(findings: list[dict]) -> dict:
    """The number of blocks, their lines when each block is counted once, and when every copy of it is. A line in two blocks counts for both."""
    return {"blocks": len(findings), "linesOneCopy": sum(f["lines"] for f in findings), "linesAllCopies": sum(f["lines"] * f["copies"] for f in findings)}


def _extension(name: str) -> str:
    return "." + name.rpartition(".")[2]


def _read_families(root: str, skipped: list[dict]) -> dict[str, _Family]:
    families: dict[str, _Family] = {}
    with ParserProcess() as parser:
        for name, text in source_texts(root, lambda name: _extension(name) in LANGUAGES and not is_test_code(name), skipped):
            family = families.setdefault(LANGUAGES[_extension(name)], _Family())
            if len(family.lines) + text.count("\n") + text.count("\r") > MAX_TOTAL_LINES:
                reason = f"over the limit of {MAX_TOTAL_LINES} lines to compare"
            else:
                reason, lines = _lines(name, text, parser)
            if reason:
                skipped.append({"path": name, "reason": reason})
            else:
                family.add(name, lines)
    return families


def scan_duplicates(root: str) -> dict:
    """Report the blocks of code that occur more than once in a repository."""
    skipped: list[dict] = []
    found = []
    for language, family in _read_families(root, skipped).items():
        try:
            found += [(clone, family) for clone in _find_clones(family.lines) if clone.positions[0] not in family.ignored]
        except MemoryError:
            skipped.append({"path": "duplicated blocks", "reason": f"there is not enough memory to compare the {language.removeprefix('.')} files"})
    found.sort(key=lambda item: (-item[0].length, item[1].file_at(item[0].positions[0]), item[0].positions[0]))
    findings = first_of_each_rule([_finding(family, clone) for clone, family in found], skipped)
    if len(findings) > MAX_FINDINGS:
        skipped.append({"path": "duplicated blocks", "reason": f"{len(findings) - MAX_FINDINGS} more, all shorter or as long, are not listed"})
    listed = sorted(findings[:MAX_FINDINGS], key=lambda f: (f["file"], f["line"], f["rule"], f["title"]))
    return {"findings": listed, "skipped": skipped, "errors": [], "summary": summarise_duplicates(listed)}
