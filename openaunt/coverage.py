"""Reads the coverage reports that test tools write: Cobertura XML (coverage.xml) and LCOV tracefiles (lcov.info)."""

import codecs
import io
import posixpath
import re
from collections.abc import Collection
from xml.etree import ElementTree

from .scanners.complexity import clean

MAX_REPORT_BYTES = 20 * 1024 * 1024
MAX_FILES = 20_000
MAX_LINES = 2_000_000
# Of one file.
MAX_RANGES = 2_000
MAX_PATH = 400
MAX_SOURCES = 20

NUMBER = re.compile("0*[1-9][0-9]{0,8}")
# The number of times a line ran, when it did. Some tools write it as 1.5e+09.
HIT = re.compile(r"\+?[0-9.]*[1-9]")
DRIVE = re.compile("[A-Za-z]:/")
DECLARATION = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
# The declaration that some tools write: it names an external file, which is never read, and has nothing of its own between brackets.
PLAIN_DOCTYPE = re.compile(r"""<!DOCTYPE\s{1,20}coverage(?:\s{1,20}(?:SYSTEM|PUBLIC\s{1,20}(?:"[^"<>\[]{0,500}"|'[^'<>\[]{0,500}'))\s{1,20}(?:"[^"<>\[]{0,500}"|'[^'<>\[]{0,500}'))?\s{0,20}>""")


def percentage(covered: int, lines: int) -> float:
    """With one decimal, rounded down, so that what is below a limit is never shown as having reached it."""
    return covered * 1000 // lines / 10 if lines else 100.0


class _Report:
    """The lines of each file, as they are read: whether they ran, by number."""

    def __init__(self):
        self.files: dict[str, dict[int, bool]] = {}
        self.sources: list[str] = []
        self.left_out_files: set[str] = set()
        self.left_out_lines = 0
        self._count = 0
        self._is_open = False
        self._lines: dict[int, bool] | None = None

    def open(self, name: str) -> None:
        """The lines that follow are those of this file. It can come again: a line ran when any of its records says so."""
        name = clean(name.strip(), MAX_PATH)
        self._is_open = bool(name)
        self._lines = self.files.get(name)
        if self._lines is None and name:
            if len(self.files) < MAX_FILES:
                self._lines = self.files[name] = {}
            else:
                self.left_out_files.add(name)

    def close(self) -> None:
        self._is_open, self._lines = False, None

    def line(self, number: str, hits: str) -> None:
        number = number.strip()
        if not self._is_open or not NUMBER.fullmatch(number):
            return
        key = int(number)
        if self._lines is None or (key not in self._lines and self._count >= MAX_LINES):
            self.left_out_lines += 1
            return
        self._count += key not in self._lines
        self._lines[key] = self._lines.get(key, False) or bool(HIT.match(hits.strip()))


class _Cobertura:
    """Takes the elements of the document from the parser. No tree is built, so its depth and size do not matter."""

    def __init__(self, report: _Report):
        self._report = report
        self._started = False
        self._source: str | None = None

    def start(self, tag: str, attributes: dict) -> None:
        tag = tag.rpartition("}")[2]
        if not self._started and tag != "coverage":
            raise ValueError("the report is XML, but not Cobertura: its outermost element is not <coverage>")
        self._started = True
        if tag == "line":
            self._report.line(attributes.get("number", ""), attributes.get("hits", ""))
        elif tag == "class":
            self._report.open(attributes.get("filename", ""))
        elif tag == "source":
            self._source = ""

    def data(self, text: str) -> None:
        if self._source is not None and len(self._source) <= MAX_PATH:
            self._source += text[: MAX_PATH + 1]

    def end(self, tag: str) -> None:
        tag = tag.rpartition("}")[2]
        if tag == "class":
            self._report.close()
        elif tag == "source" and self._source is not None:
            source = clean(self._source.strip(), MAX_PATH)
            if source and len(self._report.sources) < MAX_SOURCES:
                self._report.sources.append(source)
            self._source = None


def _read_cobertura(text: str, report: _Report) -> None:
    # Anywhere, and each on its own, so that nothing before the outermost element can hide one. Without entities there is nothing to expand.
    # The external file of a plain declaration is not read: the parser under ElementTree opens no files itself, and only reports
    # an external one to a program that asks for it, which ElementTree does not.
    if any(not PLAIN_DOCTYPE.match(text, found.start()) for found in DECLARATION.finditer(text)):
        raise ValueError("the report has an entity declaration, or a document type declaration that is not a plain one for <coverage>, which is not accepted. Upload an LCOV report (lcov.info) instead")
    # The encoding is given, so that the parser reads what was searched above, whatever the document says about itself.
    parser = ElementTree.XMLParser(target=_Cobertura(report), encoding="utf-8")
    try:
        parser.feed(text.encode())
        parser.close()
    except ElementTree.ParseError as err:
        raise ValueError(f"the report is not well-formed XML: {clean(str(err), 200)}") from None


def _read_lcov(text: str, report: _Report) -> None:
    for line in io.StringIO(text, newline=None):
        kind, _, value = line.strip().partition(":")
        if kind == "SF":
            report.open(value)
        elif kind == "DA":
            number, _, rest = value.partition(",")
            # A checksum can follow.
            report.line(number, rest.partition(",")[0])
        elif kind == "end_of_record":
            report.close()


# Paths


def _plain(path: str) -> str:
    return posixpath.normpath(path.replace("\\", "/"))


def _is_absolute(path: str) -> bool:
    return path.startswith("/") or bool(DRIVE.match(path))


def _below(path: str, base: str) -> str | None:
    """`path` from the directory `base` on, when it is in there. Both are plain and absolute."""
    base = base.rstrip("/")
    start = path[: len(base) + 1]
    same = start.lower() == f"{base}/".lower() if DRIVE.match(base) else start == f"{base}/"
    return path[len(base) + 1 :] or None if base and same else None


def _repository_path(name: str, sources: list[str], root: str, tracked: Collection[str]) -> str:
    """The path in the repository, or `name` when that cannot be told. The first that git tracks, where there are several."""
    name = _plain(name)
    found = []
    if _is_absolute(name):
        found = [_below(name, base) for base in [root, *filter(_is_absolute, sources)]]
    else:
        for source in sources:
            path = _plain(f"{source}/{name}")
            found.append(_below(path, root) if _is_absolute(path) else None if path.startswith("..") else path)
    found = [path for path in found if path]
    # With several roots, only a tracked file says which one it is.
    guess = found[0] if found and (_is_absolute(name) or len(sources) == 1) else name
    return clean(next((path for path in [*found, name] if path in tracked), guess), MAX_PATH)


# The result


def _ranges(lines: dict[int, bool]) -> list[list[int]]:
    ranges: list[list[int]] = []
    for number in sorted(number for number, ran in lines.items() if not ran):
        if ranges and ranges[-1][1] == number - 1:
            ranges[-1][1] = number
        elif len(ranges) == MAX_RANGES:
            break
        else:
            ranges.append([number, number])
    return ranges


def _decoded(data: bytes) -> str:
    # ponytail: any other encoding is read as UTF-8, so in a Latin-1 report the names that are not ASCII are damaged.
    return data.decode("utf-16" if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)) else "utf-8-sig", "replace")


def parse_report(data: bytes, root: str = "", tracked: Collection[str] = frozenset()) -> dict:
    """What a report says, or {"error"} with the reason why it cannot be used. Raises for no input.

    `root` and `tracked`, the directory of the repository and the paths that git tracks, help to find the files again.
    Returns {
        format     "cobertura" or "lcov"
        totals     {lines, covered, percent}
        files      [{path, lines, covered, percent, uncovered: [[start, end], ...]}], by path. Only lines that the report has count
        leftOut    {files, lines}: the number of files and line records past the limits
    }
    """
    if len(data) > MAX_REPORT_BYTES:
        return {"error": f"the report is over {MAX_REPORT_BYTES // 1024 // 1024} MB"}
    text = _decoded(data).strip()
    report = _Report()
    try:
        if text.startswith("<"):
            format = "cobertura"
            _read_cobertura(text, report)
        elif "SF:" in text:
            format = "lcov"
            _read_lcov(text, report)
        else:
            return {"error": "the report is neither Cobertura XML nor an LCOV tracefile"}
    except ValueError as err:
        return {"error": str(err)}

    merged: dict[str, dict[int, bool]] = {}
    root = _plain(root) if root else ""
    for name, lines in report.files.items():
        known = merged.setdefault(_repository_path(name, report.sources, root, tracked), lines)
        if known is not lines:
            for number, ran in lines.items():
                known[number] = known.get(number, False) or ran
    files = []
    for path, lines in sorted(merged.items()):
        covered = sum(lines.values())
        files.append({"path": path, "lines": len(lines), "covered": covered, "percent": percentage(covered, len(lines)), "uncovered": _ranges(lines)})
    lines, covered = (sum(file[key] for file in files) for key in ("lines", "covered"))
    if not lines:
        return {"error": "the report has no lines of code"}
    return {
        "format": format,
        "totals": {"lines": lines, "covered": covered, "percent": percentage(covered, lines)},
        "files": files,
        "leftOut": {"files": len(report.left_out_files), "lines": report.left_out_lines},
    }
