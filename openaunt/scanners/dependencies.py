"""Known vulnerabilities and licences of the packages in lock files.

A vulnerability has two severities:

severity            critical, major or minor, for quality gates. It follows the label of the advisory, and is one level
                    lower for a package that is used only for development (`devOnly`). Not lowered are a malicious
                    package, which is critical, and an advisory that could not be read, which is major.
securitySeverity    critical, high, medium, low or None, about the advisory alone, so never lowered for development.
                    `securitySeverityBasis` says where it is from: "cvss" is the band of the score in `cvss`,
                    "advisory-label" the label of the advisory database, and "none" means that there is neither.

`cvss` is {"version", "vector", "score"}, or None without a vector of CVSS 3.0 or 3.1. It is never lowered either. When a
finding stands for several records, both are of the one in its title, or of the first other one if that has neither.

The `relation` of a package is direct when the files prove that the project itself names it, transitive when they prove that
only other packages need it, and unknown otherwise, as for a package that nothing in the lock file needs. A transitive one that can be reached from direct ones also has `introducedBy`, at
most MAX_INTRODUCERS of these, with the number of others in `introducedByMore`, and `path`, a shortest chain from one of
them to the package. One of more than MAX_PATH entries has its first ones and the package, and `pathMore` is the number
left out between these. What each kind of file tells:

npm-shrinkwrap.json follows the same rules as package-lock.json.

file                            direct dependencies                                  what each package needs
package-lock.json, version 2, 3 the root and the workspaces in it                   yes, and the folders say which version
package-lock.json, version 1    package.json next to it, or else unknown            yes, and the nesting says which version
yarn.lock, Classic v1           package.json next to it, or else unknown            no
poetry.lock                     pyproject.toml next to it, or else unknown          yes, with a constraint on the version
uv.lock                         the project and the workspace members in it         yes, with the version if there are several
Pipfile.lock                    Pipfile next to it, or else unknown                 no
requirements*.txt and           of pip-compile and uv: the source that "# via"      yes, in "# via", by name
requirements/*.txt              names, or pyproject.toml next to it
                                one with a requirement without an exact version     no
                                and no sign of a tool: a person wrote it, so all of
                                it is direct, and `relationBasis` says so
                                the same without packages that others there need,    no
                                which only a PackageIndex shows
                                any other one: unknown, as pip freeze lists all     no

With a PackageIndex, which is off by default, Python requirements without an exact version, in requirements*.txt and in the
lists of a pyproject.toml without a lock file, count as the newest matching release. Such a package is related as the pinned ones of its file and has
`resolved`: {"from": the requirement, "how", "on": the day, "target": the environment}, with "markerIgnored": true when it, or another requirement for the
same package, has an environment marker that was not evaluated. Its version is not from a lock file. When a file of the
repository that has a whole set of packages, or constraints, has an exact version of the package, that one counts instead, and
so does one in the same file or in one that it includes. Each file that a person wrote is an environment of its own. The licences of Python packages are read as well.

What the packages of a pyproject.toml without a lock file, or of a requirements file that a person wrote, need in turn is then
followed too: see _Walk. These are transitive, with a path of requirements that the package index declares, and `resolved` has
the texts of the requirements that selected the version. That is what a new installation in the target environment would most
likely get on that day, not what is deployed. `conflict` is {"why", "requirements": [{"requirement", "by"}], "more"}, about
requirements that the version does not satisfy. When no version satisfies all of them it is "", which is not looked up.

What leaves the machine for that: the names of all these Python packages, and the versions of those that are pinned or were
chosen, one GET request for each name and for each version, to INDEX_HOST and no other host. Nothing at all is sent when a file of the repository names
another package index or has settings for one: see _Repository. Nor are packages that the files say are from elsewhere. Without
a PackageIndex none of this is sent. What a look-up of known vulnerabilities sends is separate, see scan_dependencies().

Each lock file and manifest is parsed once in a scan, by a LockReader, which also limits the time for all of them.
"""

import http.client
import json
import posixpath
import re
import socket
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from bisect import bisect_right
from collections import Counter, deque
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from functools import lru_cache
from itertools import chain, islice
from io import StringIO
from typing import Any

from ..cvss import base_score, parse_vector
from ..cvss import rating as cvss_rating
from ..dast import CHUNK, REDIRECTS, Response, Transport, _FinalResponse, _Network, _TimedSocket
from ..dast import _describe as _network_problem
from . import MEGABYTE, tracked_texts
from .complexity import ParserError, ParserProcess, clean
from .docstrings import VENDORED, is_test_code

QUERY_URL = "https://api.osv.dev/v1/querybatch"
ADVISORY_URL = "https://api.osv.dev/v1/vulns/"
# A lock file of a large project is far larger than any source file.
MAX_LOCK_BYTES = 20 * MEGABYTE
# For parsing all lock files and manifests of one scan. The one at which it runs out can take PARSE_SECONDS more.
LOCK_SECONDS = 60
OUT_OF_TIME = f"not parsed, because the limit for all lock files and manifests is {LOCK_SECONDS} seconds"
# Requirements of one manifest or requirements file.
MAX_ENTRIES = 5000
MAX_QUERIES = 1000
MAX_BATCHES = 10
MAX_LOOKUPS = 200
# Of lookups in a row, after which the others are not tried: each can take TIMEOUT seconds.
MAX_FAILURES = 5
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
TIMEOUT = 20

MAX_NAME = 214
MAX_VERSION = 256
MAX_TITLE = 200
# One with every metric of CVSS 3.1 has less than 150 characters.
MAX_VECTOR = 200

RELATIONS = ("direct", "transitive", "unknown")
MAX_INTRODUCERS = 5
MAX_PATH = 12
# Of the dependency graph of one lock file. The largest real ones have some ten thousand packages.
MAX_GRAPH_PACKAGES = 100_000
MAX_GRAPH_EDGES = 500_000
# Of each stage: finding the direct dependencies, finding what each package needs, and the search.
MAX_GRAPH_STEPS = 5_000_000
# Packages times direct dependencies, for the memory that the search takes: 64 MB.
MAX_GRAPH_BITS = 1 << 29
MAX_NPM_PATH = 1024
MAX_CONSTRAINT = 500

SECURITY_SEVERITIES = ("critical", "high", "medium", "low")
# The labels of the GitHub advisory database.
LABELS = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "LOW": "low"}
# The temporal and environmental metrics, which do not change the base score.
OPTIONAL_METRIC = re.compile(r"/(?:E|RL|RC|[CIA]R|M(?:AV|AC|PR|UI|S|C|I|A)):[A-Z](?=/|$)")

ADVISORY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")
NPM_NAME = re.compile(r"@[\w.~-]+/[\w.~-]+|(?![._])[\w.~-]+", re.ASCII)
PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?", re.ASCII)
# Not a range, a wildcard, a URL or an alias.
VERSION = re.compile(r"[0-9][\w.+!-]*", re.ASCII)
PINNED = re.compile(r"([A-Za-z0-9][\w.-]*+)\s*+(?:\[[^\]]*+\])?+\s*+==\s*+([0-9][\w.+!-]*+)\s*+(?:(?:;|--).*+)?", re.ASCII)
INDEX_OPTION = re.compile(r"(?:-i|--index-url)[ =]\s*+(\S++)")
# pip's COMMENT_RE, but without its search for the start of the white space, which is quadratic.
COMMENT = re.compile(r"(?:^|(?<=\s))#.*", re.DOTALL)
JSON_ENTRY = re.compile(r'^[ \t]*+("(?:[^"\\\n]|\\.)*+")[ \t]*+:[ \t]*+\{', re.MULTILINE)
# Name, extras and constraint, also in the older form `name (>=1)`.
REQUIREMENT = re.compile(r"\s*+([A-Za-z0-9][\w.-]*+)\s*+(?:\[([^\]]*+)\]\s*+)?+\(?+([^;)]*+)", re.ASCII)
# pip-compile and uv say this in the files that they write.
GENERATED = re.compile(r"^#.*\bautogenerated by (?:pip-compile|uv)\b", re.MULTILINE)
TERM = re.compile(r"\s*+(===?|!=|<=|>=|~=|[<>^~=]?)\s*+([\w.+!*-]++)[\s,]*+", re.ASCII)
RELEASE = re.compile(r"([0-9]++(?:\.[0-9]++)*+)(?:(a|b|rc)([0-9]++))?+(?:\.post([0-9]++))?+(?:\.dev([0-9]++))?+(?:\+[\w.]++)?+", re.ASCII)

# The name, the version and whether it is from the public registry, of a package in a dependency graph.
Node = tuple[str, str | None, bool]


@dataclass(frozen=True, slots=True)
class Package:
    ecosystem: str
    name: str
    version: str
    line: int
    dev: bool = False
    # Eligible for OSV. Unverified coordinates become eligible only by explicit opt-in.
    public: bool = True
    # Whether this kind of lock file records licences, and the one it records.
    has_licences: bool = False
    licence: str | None = None
    # How the project depends on it: see the top of this file. The parsers leave this to _related().
    relation: str = "unknown"
    introduced_by: tuple[Node, ...] = ()
    introduced_by_more: int = 0
    path: tuple[Node, ...] = ()
    path_more: int = 0
    # Why it is direct, when no source says so.
    relation_basis: str | None = None
    # Only with a PackageIndex: where the version is from when no file has it, and the field that the licence is from.
    resolved: dict | None = None
    licence_source: str | None = None
    # The requirements that its version does not satisfy.
    conflict: dict | None = None
    # The file gives package coordinates but cannot prove which registry supplied them.
    unverified: bool = False

    @property
    def key(self) -> tuple[str, str, str]:
        return self.ecosystem, self.name, self.version


class LockReader(ParserProcess):
    """Parses each lock file and manifest once, however many functions of a scan need it, all of them within LOCK_SECONDS."""

    def __init__(self, *, lookup_unverified: bool = False) -> None:
        self.lookup_unverified = lookup_unverified
        self.left: float = LOCK_SECONDS
        self.known: dict[tuple[str, str], tuple[Any, Exception | None]] = {}

    def once(self, kind: str, file: str, work: Callable[[], Any]) -> Any:
        """What `work` made of a file the first time, for each `kind` of work. It may raise anything, and does so again."""
        if (kind, file) not in self.known:
            self.known[kind, file] = self._try(work)
        result, err = self.known[kind, file]
        if err:
            raise err.with_traceback(None)
        return result

    def _try(self, work: Callable[[], Any]) -> tuple[Any, Exception | None]:
        if self.left <= 0:
            return None, ParserError(OUT_OF_TIME)
        start = time.monotonic()
        try:
            return work(), None
        except Exception as err:
            return None, err
        finally:
            self.left -= time.monotonic() - start


# The parsers give the packages of one file, and what of it was left out. They may raise anything on a malformed file.


def _package(ecosystem: str, name: Any, version: Any, line: int, **details: Any) -> Package | None:
    """None when no registry can have such a package, because the name or the version is not a valid one."""
    if not isinstance(name, str) or not isinstance(version, str) or len(name) > MAX_NAME or len(version) > MAX_VERSION:
        return None
    pattern = PACKAGE_NAMES[ecosystem]
    if not pattern.fullmatch(name) or not VERSION.fullmatch(version):
        return None
    if ecosystem == "PyPI":
        name = _pypi_name(name)
    return Package(ecosystem, name, version, line, **details)


def _pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _is_at(url: Any, *hosts: str) -> bool:
    """Whether `url` is one of a public registry. Without a URL the package manager uses that registry."""
    if url is None:
        return True
    try:
        parts = urllib.parse.urlsplit(url)
        return parts.scheme in ("https", "http") and parts.hostname in hosts
    except (ValueError, TypeError, AttributeError):
        return False


def _is_npm(url: Any) -> bool:
    return _is_at(url, "registry.npmjs.org")


def _is_pypi(url: Any) -> bool:
    return _is_at(url, "pypi.org", "pypi.python.org")


def _checked(packages: list[Package | None], local: int = 0) -> tuple[list[Package], list[str]]:
    """The valid ones, and notes about the others. `local` is the number of entries for folders."""
    known = [p for p in packages if p]
    invalid = len(packages) - len(known)
    elsewhere = local + sum(not p.public and not p.unverified for p in known)
    notes = [f"{invalid} entries without a valid name and exact version were not checked"] if invalid else []
    if elsewhere:
        notes.append(f"{elsewhere} entries are not from the public registry, so their vulnerabilities were not looked up")
    return known, notes


def _entry_finder(text: str) -> Callable[[str], int]:
    """A function that gives the line where the JSON object under a key starts. Ask for the keys in the order of the file."""
    lines: dict[str, list[int]] = {}
    line, counted, last = 1, 0, 0
    for match in JSON_ENTRY.finditer(text):
        line += text.count("\n", counted, match.start(1))
        counted = match.start(1)
        lines.setdefault(json.loads(match[1]), []).append(line)

    def find(key: str) -> int:
        nonlocal last
        found = lines.get(key, [])
        index = bisect_right(found, last)
        if index == len(found):
            return 1
        last = found[index]
        return last

    return find


def _package_lock(text: str) -> tuple[list[Package], list[str]]:
    lock = json.loads(text)
    find = _entry_finder(text)
    packages: list[Package | None] = []
    if "packages" not in lock:
        find("dependencies")
        _npm_tree(lock.get("dependencies", {}), find, packages)
        known, notes = _checked(packages)
        return known, [*notes, "lockfile version 1 records no licences"]
    find("packages")
    links = 0
    for path, entry in lock["packages"].items():
        line = find(path)
        if not isinstance(entry, dict):
            packages.append(None)
        elif entry.get("link"):
            links += 1
        # The rest is the repository's own: the root and the folders that links lead to.
        elif "node_modules/" in path:
            details = {"dev": entry.get("dev") is True, "public": _is_npm(entry.get("resolved")), "has_licences": True, "licence": _licence_text(entry.get("license"))}
            packages.append(_package("npm", entry.get("name") or path.rpartition("node_modules/")[2], entry.get("version"), line, **details))
    return _checked(packages, links)


def _npm_tree(tree: dict, find: Callable[[str], int], packages: list[Package | None]) -> None:
    for name, entry in tree.items():
        packages.append(_package("npm", name, entry.get("version"), find(name), dev=entry.get("dev") is True, public=_is_npm(entry.get("resolved"))))
        if "dependencies" in entry:
            find("dependencies")
            _npm_tree(entry["dependencies"], find, packages)


def _licence_text(licence: Any) -> str | None:
    # Old packages have {"type": "MIT", "url": ...}.
    if isinstance(licence, dict):
        licence = licence.get("type")
    return licence if licence is None or isinstance(licence, str) else json.dumps(licence)


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """The lines of a requirements file without comments, and the number of the first line of each.

    As pip does it (join_lines and ignore_comments in pip/_internal/req/req_file.py): a line that ends with a backslash
    goes on in the next one, except a comment line, which always ends there. After that, a `#` at the start or after
    white space starts a comment.
    """
    parts: list[str] = []
    first = 0
    for number, line in enumerate(text.splitlines(), 1):
        if not parts:
            first = number
        comment = line.lstrip().startswith("#")
        if line.endswith("\\") and not comment:
            parts.append(line.strip("\\"))
            continue
        # The space makes sure that the `#` counts as one after white space.
        parts.append(f" {line}" if comment else line)
        yield first, COMMENT.sub("", "".join(parts)).strip()
        parts = []
    if parts:
        yield first, COMMENT.sub("", "".join(parts)).strip()


NO_LICENCES = "their lock files record no licences, so these were not checked"
UNPINNED = "requirement(s) not pinned with == were not checked"


def _requirements(text: str) -> tuple[list[Package], list[str]]:
    pins, unpinned, index = [], 0, None
    for number, line in _logical_lines(text):
        option = INDEX_OPTION.match(line)
        if option:
            index = option[1]
        if not line or line.startswith("-"):
            continue
        match = PINNED.fullmatch(line)
        if match:
            pins.append((match[1], match[2], number))
        else:
            unpinned += 1
    # An --extra-index-url does not say which packages come from there, so it changes nothing here.
    packages, notes = _checked([_package("PyPI", name, version, number, public=_is_pypi(index)) for name, version, number in pins])
    return packages, [*notes, *([f"{unpinned} {UNPINNED}"] if unpinned else [])]


def _toml_lock(text: str) -> tuple[list[Package], list[str]]:
    """poetry.lock and uv.lock, which both list [[package]] tables."""
    entries = tomllib.loads(text.replace("\r\n", "\n")).get("package", [])
    lines = [number for number, line in enumerate(text.split("\n"), 1) if line.startswith("[[package]]")]
    if len(lines) != len(entries):
        lines = [1] * len(entries)
    packages = []
    for entry, line in zip(entries, lines):
        source = entry.get("source", {})
        if "." in (source.get("virtual"), source.get("editable")):
            # The project itself.
            continue
        groups = entry.get("groups", [])
        dev = entry.get("category") == "dev" or (bool(groups) and "main" not in groups)
        packages.append(_package("PyPI", entry.get("name"), entry.get("version"), line, dev=dev, public=_is_public_source(source)))
    return _checked(packages)


def _is_public_source(source: dict) -> bool:
    # uv names the kind of source in the key, poetry in "type".
    return not source or _is_pypi(source.get("registry", source.get("url") if source.get("type") == "legacy" else ""))


def _pipfile_lock(text: str) -> tuple[list[Package], list[str]]:
    lock = json.loads(text)
    find = _entry_finder(text)
    sources = lock.get("_meta", {}).get("sources", [])
    # An entry without an index comes from the first one.
    urls = {None: sources[0].get("url") if sources else None, **{source.get("name"): source.get("url") for source in sources}}
    packages = []
    for section in sorted({"default", "develop"} & lock.keys(), key=list(lock).index):
        find(section)
        for name, entry in lock[section].items():
            version = entry.get("version")
            exact = version.removeprefix("==") if isinstance(version, str) else None
            public = not entry.keys() & {"git", "hg", "svn", "bzr", "path", "file"} and _is_pypi(urls.get(entry.get("index"), ""))
            packages.append(_package("PyPI", name, exact, find(name), dev=section == "develop", public=public))
    return _checked(packages)


NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
NPM_FILES = (*NPM_LOCKS, "yarn.lock", "pnpm-lock.yaml")
EXTRA_LOCKS = {"Cargo.lock": "crates.io", "go.mod": "Go", "composer.lock": "Packagist", "gradle.lockfile": "Maven", "pnpm-lock.yaml": "npm"}
PACKAGE_NAMES = {
    "npm": NPM_NAME, "PyPI": PYPI_NAME,
    "crates.io": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*"),
    "Go": re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]+(?:/[A-Za-z0-9_~-][A-Za-z0-9_.~-]*)*"),
    "Packagist": re.compile(r"[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*"),
    "Maven": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*"),
}


def _yarn_classic(text: str) -> tuple[list[Package], list[str]]:
    """Read only top-level Classic entries. Never infer a public registry from a missing URL."""
    if not re.search(r"(?m)^# yarn lockfile v1[ \t]*\r?$", text):
        return [], ["unsupported yarn.lock format, only Yarn Classic v1 is read"]
    packages: list[Package | None] = []
    name = version = resolved = None
    start = 0
    for number, raw in enumerate(chain(StringIO(text), ("",)), 1):
        line = raw.rstrip("\r\n")
        if line.startswith("#"):
            continue
        if not line or not line[0].isspace():
            if start:
                public = bool(resolved) and _is_at(resolved, "registry.yarnpkg.com", "registry.npmjs.org")
                packages.append(_package("npm", name, version, start, public=public))
            start = 0
            if not line:
                continue
            if len(packages) >= MAX_GRAPH_PACKAGES:
                known, notes = _checked(packages)
                return known, [*notes, "Yarn package limit reached, remaining entries were skipped"]
            start = number
            name = version = resolved = None
            selector = line[:-1].partition(", ")[0].strip('"') if line.endswith(":") else ""
            split = selector.find("@", 1)
            if split > 0:
                name = selector[:split]
                # An npm alias refers to the target, not the local alias.
                spec = selector[split + 1:]
                if spec.startswith("npm:"):
                    name = spec[4:].rpartition("@")[0]
        elif line.startswith("  version "):
            version = line[10:].strip().strip('"')
        elif line.startswith("  resolved "):
            resolved = line[11:].strip().strip('"')
    return _checked(packages)


def _parser(file: str) -> Callable[[str], tuple[list[Package], list[str]]] | None:
    name = file.rpartition("/")[2]
    if name in EXTRA_LOCKS:
        from .lockformats import PARSERS
        return PARSERS[name]
    if name.endswith(".txt") and (name.startswith("requirements") or (file.endswith(f"requirements/{name}") and REQUIREMENT_FILE.search(file) and "constraint" not in name)):
        return _requirements
    if name in NPM_LOCKS:
        return _package_lock
    if name == "yarn.lock":
        return _yarn_classic
    return {"poetry.lock": _toml_lock, "uv.lock": _toml_lock, "Pipfile.lock": _pipfile_lock}.get(name)


def _distinct(packages: Iterable[Package]) -> list[Package]:
    """Each package version once. As a development dependency only when every entry says so."""
    distinct: dict[tuple, Package] = {}
    for package in packages:
        key = (package.key, package.public)
        known = distinct.get(key)
        if not known or (known.dev and not package.dev):
            distinct[key] = package
    return list(distinct.values())


# How the project depends on each package

# A requirement is [name, constraint, extras, whether from the public registry], with None for what the file does not say.
Requirement = list
NPM_NEEDS = ("dependencies", "optionalDependencies", "peerDependencies")
# The files next to a lock file that name its direct dependencies, for the kinds of lock file that do not.
MANIFESTS = {**dict.fromkeys(NPM_FILES, "package.json"), "poetry.lock": "pyproject.toml", "Pipfile.lock": "Pipfile"}
# In place of the number of a package: a folder of the project itself.
LINK = -1


class _Truncated(Exception):
    """A dependency graph is over one of the limits."""


@dataclass(slots=True)
class _Graph:
    """The packages of a lock file by number, and which of them each one needs. Those that a package needs only for an extra are at a number of their own."""

    nodes: list[Node] = field(default_factory=list)
    needs: list[list[int]] = field(default_factory=list)
    # What a requirement can mean by a name.
    named: dict[str, list[int]] = field(default_factory=dict)
    extras: dict[tuple[int, str], int] = field(default_factory=dict)
    # None when it is not known which these are.
    direct: set[int] | None = None
    # Of these it is not known whether they are direct.
    unsure: set[int] = field(default_factory=set)
    # Whether some direct dependencies can be missing in `direct`, so that no other package is surely transitive.
    is_partial: bool = False
    # Those that are transitive even if no edge leads to them.
    transitive: set[int] = field(default_factory=set)
    # Of a compiled requirements file: by the source that it says names them, the packages.
    claims: dict[str, set[int]] | None = None
    # Why the direct ones are, when that is not said anywhere.
    basis: str | None = None
    # Whether something shows that a tool wrote the requirements file, which then has the whole set of packages.
    is_by_tool: bool = False
    problem: str | None = None
    edges: int = 0
    steps: int = 0

    def spend(self, steps: int = 1) -> None:
        self.steps += steps
        if self.steps > MAX_GRAPH_STEPS:
            raise _Truncated

    def add(self, name: Any, version: Any, public: bool) -> int:
        if not isinstance(name, str):
            raise ValueError("a name is not text")
        if len(self.nodes) >= MAX_GRAPH_PACKAGES:
            raise _Truncated
        self.nodes.append((name, version if isinstance(version, str) else None, public))
        self.needs.append([])
        return len(self.nodes) - 1

    def link(self, node: int, need: int) -> None:
        self.edges += 1
        if self.edges > MAX_GRAPH_EDGES:
            raise _Truncated
        self.needs[node].append(need)

    def meant(self, requirement: Requirement) -> list[int] | None:
        """The packages that fit a requirement. None when the file does not settle which of several versions do."""
        name, constraint, extras, public = requirement
        found = self.named.get(name, [])
        if len(found) > 1:
            # A comparison of versions takes longer than any other step, and a constraint can have many.
            self.spend((5 + min(len(str(constraint)), MAX_CONSTRAINT)) * len(found))
            found = [node for node in found if public in (None, self.nodes[node][2])]
        if len(found) > 1:
            fits = [_satisfies(self.nodes[node][1], constraint) for node in found]
            if None in fits:
                return None
            found = [node for node, does_fit in zip(found, fits) if does_fit]
        self.spend(1 + len(found) * len(extras))
        return found + [self.extras[node, extra] for node in found for extra in extras if (node, extra) in self.extras]

    def mark_direct(self, requirements: Iterable[Requirement]) -> None:
        self.steps = 0
        direct: set[int] = set()
        for requirement in requirements:
            # When none of several versions fits, the lock file is not up to date.
            if meant := self.meant(requirement):
                direct.update(meant)
            else:
                self.unsure.update(self.named.get(requirement[0], []))
        self.direct = direct
        self.steps = 0


def _version_key(version: str) -> tuple | None:
    """Sorts versions as PEP 440 does, without the local part. The first item is the release. None for one with an epoch or in another form."""
    match = RELEASE.fullmatch(version) if len(version) <= MAX_VERSION else None
    if not match:
        return None
    release, kind, number, post, dev = match.groups()
    numbers = [int(part) for part in release.split(".")]
    while len(numbers) > 1 and not numbers[-1]:
        numbers.pop()
    # A development release of a final version is before its first alpha.
    before = (kind, int(number)) if kind else ("", 0) if dev and not post else ("z", 0)
    return tuple(numbers), before, int(post) if post else -1, int(dev) if dev else float("inf")


def _is_below(key: tuple, limit: tuple) -> bool:
    """As `<` does it, which leaves out the early releases of a final version."""
    return key < limit and not (key[0] == limit[0] and limit[1] == ("z", 0) and limit[2] == -1)


def _is_allowed(key: tuple, operator: str, bound: str) -> bool | None:
    if bound == "*":
        return True
    if bound.endswith(".*"):
        prefix = bound.removesuffix(".*").split(".")
        if not all(map(str.isdigit, prefix)) or operator not in ("", "=", "==", "!="):
            return None
        numbers = (*key[0], *[0] * len(prefix))[: len(prefix)]
        return (numbers == tuple(map(int, prefix))) != (operator == "!=")
    limit = _version_key(bound)
    if not limit:
        return None
    if operator in ("^", "~", "~="):
        numbers = [int(part) for part in RELEASE.fullmatch(bound)[1].split(".")]
        last = len(numbers) - 1
        # The number that may not change.
        fixed = {"^": next((i for i, number in enumerate(numbers) if number), last), "~": min(1, last), "~=": last - 1}[operator]
        if fixed < 0:
            return None
        return key >= limit and _is_below(key, _version_key(".".join(map(str, [*numbers[:fixed], numbers[fixed] + 1]))))
    comparisons = {"<": _is_below(key, limit), "<=": key <= limit, ">": key > limit, ">=": key >= limit, "!=": key != limit}
    return comparisons.get(operator, key == limit)


def _satisfies(version: str | None, constraint: Any) -> bool | None:
    """Whether a constraint of Poetry or PEP 440 allows a version. None when that is not clear."""
    if version is None or not isinstance(constraint, str) or len(constraint) > MAX_CONSTRAINT:
        return None
    if constraint.strip() in ("", "*", version):
        return True
    key = _version_key(version)
    choices = re.split(r"\|\|?", constraint)
    if not key or any(TERM.sub("", choice) or not choice.strip() for choice in choices):
        return None
    allowed = [[_is_allowed(key, *term) for term in TERM.findall(choice)] for choice in choices]
    return None if any(None in terms for terms in allowed) else any(map(all, allowed))


def _npm_paths(tree: dict) -> Iterator[tuple[str, dict]]:
    """The tree of a lock file of version 1 as the "packages" of the later ones."""
    trees = [("", tree)]
    while trees:
        folder, tree = trees.pop()
        for name, entry in tree.items():
            path = f"{folder}node_modules/{name}"
            if len(path) > MAX_NPM_PATH:
                raise _Truncated
            requires = entry.get("requires")
            yield path, {"version": entry.get("version"), "resolved": entry.get("resolved"), "dependencies": requires if isinstance(requires, dict) else {}}
            if "dependencies" in entry:
                trees.append((f"{path}/", entry["dependencies"]))


def _npm_graph(graph: _Graph, text: str) -> None:
    lock = json.loads(text)
    entries = lock["packages"] if "packages" in lock else dict(_npm_paths(lock.get("dependencies", {})))
    # By the folder that has the node_modules folder, and the name there, which can be an alias.
    installed: dict[str, dict[str, int]] = {}
    projects, others = [], []
    for path, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        if len(path) > MAX_NPM_PATH:
            raise _Truncated
        folder, found, name = f"/{path}".rpartition("/node_modules/")
        if found and entry.get("link"):
            # What it leads to is part of the project, so whatever that needs is direct. The search for the name ends here.
            installed.setdefault(folder[1:], {})[name] = LINK
        elif found:
            node = graph.add(entry.get("name") or name, entry.get("version"), _is_npm(entry.get("resolved")))
            installed.setdefault(folder[1:], {})[name] = node
            others.append((path, entry, node))
            if entry.get("extraneous"):
                graph.unsure.add(node)
        elif not entry.get("link"):
            projects.append((path, entry))
    graph.named = {name: [node] for name, node in installed.get("", {}).items() if node != LINK}

    def resolved(path: str, names: Iterable[str]) -> Iterator[int]:
        folders = _npm_folders(graph, path, installed)
        for name in names:
            graph.spend(1 + len(folders))
            node = next((folder[name] for folder in folders if name in folder), LINK)
            if node != LINK:
                yield node

    if isinstance(entries.get(""), dict):
        graph.direct = {node for path, entry in projects for node in resolved(path, _npm_names(entry, (*NPM_NEEDS, "devDependencies")))}
        graph.steps = 0
    for path, entry, node in others:
        optional = {name for name, details in (entry.get("peerDependenciesMeta") or {}).items() if details.get("optional")}
        needed = [*_npm_names(entry, NPM_NEEDS[:2]), *(name for name in _npm_names(entry, NPM_NEEDS[2:]) if name not in optional)]
        for need in resolved(path, needed):
            graph.link(node, need)


def _npm_names(entry: dict, sections: Iterable[str]) -> list[str]:
    return [name for section in sections for name in entry.get(section) or {}]


def _npm_folders(graph: _Graph, path: str, installed: dict[str, dict[str, int]]) -> list[dict[str, int]]:
    """What is installed where Node.js looks for the packages that the one at `path` needs: there and in each folder above, the nearest first."""
    found = []
    while True:
        graph.spend()
        if path in installed:
            found.append(installed[path])
        # Above a folder outside the project is not the project.
        if not path or path.endswith(".."):
            return found
        path = path.rpartition("/")[0]


def _poetry_requirements(name: str, value: Any) -> Iterator[tuple[Requirement, bool]]:
    """Of an entry in a table of dependencies, which has a list when the constraint depends on the environment. With whether each is optional."""
    for details in value if isinstance(value, list) else [value]:
        if not isinstance(details, dict):
            details = {"version": details}
        yield [_pypi_name(name), details.get("version"), [_pypi_name(extra) for extra in details.get("extras", [])], None], details.get("optional") is True


def _requirement(text: Any) -> Requirement | None:
    """Of a string as in PEP 508. None for anything else: a dependency group can include another one with a table."""
    match = REQUIREMENT.match(text) if isinstance(text, str) else None
    if not match:
        return None
    # What follows an @ is a URL.
    return [_pypi_name(match[1]), None if match[3].startswith("@") else match[3].strip(), [_pypi_name(extra.strip()) for extra in (match[2] or "").split(",")], None]


def _poetry_needs(entry: dict, graph: _Graph) -> dict[str, list[Requirement]]:
    """The requirements of a package in poetry.lock by extra, with "" for those without one. `graph` counts the steps."""
    needs: dict[str, list[Requirement]] = {"": []}
    optional: dict[str, list[Requirement]] = {}
    for name, value in entry["dependencies"].items():
        for requirement, is_optional in _poetry_requirements(name, value):
            (optional.setdefault(requirement[0], []) if is_optional else needs[""]).append(requirement)
    for extra, texts in entry.get("extras", {}).items():
        listed = needs.setdefault(_pypi_name(extra), [])
        for requirement in filter(None, map(_requirement, texts)):
            found = optional.get(requirement[0], [])
            graph.spend(1 + len(found))
            listed += found
    return needs


def _uv_requirements(rows: list[dict]) -> list[Requirement]:
    return [
        [_pypi_name(row["name"]), row.get("version", row.get("specifier")), row.get("extra", row.get("extras", [])), _is_public_source(row["source"]) if "source" in row else None]
        for row in rows
    ]


def _toml_needs(text: str) -> tuple[list[list], list[Requirement] | None] | None:
    """Each package of a poetry.lock or uv.lock as [name, version, public, requirements by extra, whether it is part of the project],
    and the direct requirements when the file has them. None when it is too much. Runs in the parser process, as does _manifest_needs."""
    lock, counter = tomllib.loads(text.replace("\r\n", "\n")), _Graph()
    manifest = lock.get("manifest", {})
    members = set(manifest.get("members", []))
    direct = _uv_requirements([*manifest.get("requirements", []), *(row for rows in manifest.get("dependency-groups", {}).values() for row in rows)])
    entries = []
    try:
        for entry in lock.get("package", []):
            source = entry.get("source", {})
            is_project = "." in (source.get("virtual"), source.get("editable")) or entry["name"] in members
            if isinstance(entry.get("dependencies"), dict):
                needs = _poetry_needs(entry, counter)
            else:
                needs = {"": _uv_requirements(entry.get("dependencies", []))} | {extra: _uv_requirements(rows) for extra, rows in entry.get("optional-dependencies", {}).items()}
            if is_project:
                direct += [requirement for rows in (*needs.values(), *map(_uv_requirements, entry.get("dev-dependencies", {}).values())) for requirement in rows]
            entries.append([_pypi_name(entry["name"]), entry.get("version"), _is_public_source(source), {} if is_project else needs, is_project])
    except _Truncated:
        return None
    return entries, direct if direct or any(entry[-1] for entry in entries) else None


def _toml_graph(graph: _Graph, entries: list[list], direct: list[Requirement] | None) -> None:
    named: dict[str, list[int]] = {}
    needing: list[tuple[int, list[Requirement]]] = []
    for name, version, public, needs, is_project in entries:
        node = graph.add(name, version, public)
        named.setdefault(name, []).append(node)
        if is_project:
            graph.unsure.add(node)
        for extra, requirements in needs.items():
            if extra:
                graph.extras[node, extra] = graph.add(name, version, public)
            needing.append((graph.extras[node, extra] if extra else node, requirements))
    graph.named = named
    if direct is not None:
        graph.mark_direct(direct)
    for node, requirements in needing:
        for requirement in requirements:
            for need in graph.meant(requirement) or []:
                graph.link(node, need)


def _flat_graph(graph: _Graph, packages: list[Package]) -> None:
    named: dict[str, list[int]] = {}
    for package in packages:
        named.setdefault(package.name, []).append(graph.add(package.name, package.version, package.public))
    graph.named = named


def _annotations(text: str, lines: dict[int, int]) -> Iterator[tuple[int, str]]:
    """What the "# via" comments say about each package, which `lines` has by line: `# via a, b` on one line, or a name on each of the next."""
    node, is_list = None, False
    for number, line in enumerate(text.splitlines(), 1):
        if number in lines:
            node = lines[number]
        elif line[:1].strip() and line[0] != "#":
            node = None
        comment = COMMENT.search(line)
        words = comment[0].strip("# \t") if comment else ""
        if words == "via" or words.startswith("via "):
            is_list, words = True, words[3:]
        elif not words or number in lines:
            is_list = False
        if is_list and node is not None:
            yield from ((node, name.strip()) for name in words.split(",") if name.strip())


BY_HAND = "named in a hand-written requirements file"
# Of a file with only exact versions, when what its packages need shows that it is not a list of all that is installed.
LACKS = "named in a requirements file that lacks packages which these need"
NOT_JUDGED = "the dependency graph is not known: indirect packages were not looked up, and every requirement has an exact version, so nothing shows whether some are missing"
# What tools say in the files that they write.
WRITTEN_BY_TOOL = re.compile(r"^\s*+#.*\b(?:(?:auto)?generated|exported|frozen|pip freeze)\b|^[^#\n]*--hash[= ]", re.MULTILINE | re.IGNORECASE)


def _is_by_hand(text: str) -> bool:
    """Whether a person wrote this requirements file: a line leaves the version open, and nothing shows that a tool made it."""
    if WRITTEN_BY_TOOL.search(text):
        return False
    for _, line in _logical_lines(text):
        # Something from a folder or an address has no version also where pip freeze writes it.
        if line and not line.startswith("-") and "@" not in line and "://" not in line and not PINNED.fullmatch(line) and REQUIREMENT.match(line):
            return True
    return False


def _requirements_graph(graph: _Graph, name: str, text: str, packages: list[Package]) -> None:
    _flat_graph(graph, packages)
    # A constraint asks for nothing.
    if "constraint" not in name and _is_by_hand(text):
        graph.direct, graph.basis = set(range(len(packages))), BY_HAND
        return
    graph.is_by_tool = WRITTEN_BY_TOOL.search(text) is not None
    if not GENERATED.search(text):
        return
    explained, unsure = set(), set()
    graph.claims = {}
    for node, reason in _annotations(text, {package.line: node for node, package in enumerate(packages)}):
        # A file with constraints asks for nothing.
        if reason.startswith("-c "):
            continue
        # As in `-r requirements.in` and `app (pyproject.toml)`. The source can itself be a compiled file, so _read_manifests() reads it.
        if reason.startswith("-r ") or reason.endswith(")"):
            source = reason[3:] if reason.startswith("-r ") else reason.rpartition("(")[2][:-1]
            graph.claims.setdefault(source.strip().replace("\\", "/"), set()).add(node)
            unsure.add(node)
            continue
        needing = graph.named.get(_pypi_name(reason.partition("[")[0]), [])
        (explained if needing else unsure).add(node)
        # With several versions of that one, it does not say which.
        if len(needing) == 1:
            graph.link(needing[0], node)
    if graph.claims or explained:
        graph.direct = set()
        graph.unsure = unsure | (set(range(len(packages))) - explained)
        graph.transitive = explained - unsure


def _graph(file: str, text: str, packages: list[Package], parser: LockReader) -> _Graph:
    """What a lock file, of which `packages` are all entries, tells about how they depend on each other."""
    try:
        return parser.once("graph", file, lambda: _new_graph(file, text, packages, parser))
    except ParserError as err:
        return _Graph(problem=_graph_problem(err))


def _new_graph(file: str, text: str, packages: list[Package], parser: LockReader) -> _Graph:
    graph, name = _Graph(), file.rpartition("/")[2]
    try:
        if name in NPM_LOCKS:
            _npm_graph(graph, text)
        elif name in ("Pipfile.lock", "yarn.lock", "pnpm-lock.yaml"):
            _flat_graph(graph, packages)
        elif name in EXTRA_LOCKS:
            return graph
        elif name.endswith(".lock"):
            found = parser.run(_toml_needs, text)
            if not found:
                raise _Truncated
            _toml_graph(graph, *found)
        else:
            _requirements_graph(graph, name, text, packages)
    except Exception as err:
        graph.problem = _graph_problem(err)
    return graph


def _graph_problem(err: Exception) -> str:
    problem = "was truncated, because it is too large" if isinstance(err, _Truncated) else "could not be read"
    return f"the dependency graph {problem}, so it is not listed which packages bring in the others"


# The keys of the settings of uv, Poetry, PDM and Hatch that can name a package index, and the ends of others.
INDEX_KEYS = ("index", "source", "find-links")
INDEX_KEY_ENDS = ("index-url", "-index", "find-links")
# Where a key like those above can be the name of a package.
PACKAGE_TABLES = ("dependencies", "dev-dependencies", "sources")
# A constraint of Poetry or Pipenv for one version.
EXACT = re.compile(r"\s*+(?:==?)?+\s*+([0-9][\w.+!-]*+)\s*+", re.ASCII)


def _manifest(text: str) -> dict:
    """What the scanners need of a pyproject.toml or a Pipfile. Runs in the parser process.

    needs         the direct requirements, at most MAX_ENTRIES
    more          the number of those left out
    isComplete    whether no other direct dependency can be missing in `needs`
    listed        the texts of the requirements in the lists of a pyproject.toml, as [text, line, whether for development]
    inTables      how many are only in the tables of Poetry
    name, python  the name of the project, and what it says about the version of Python
    otherIndex    whether it names a package index that is not the public one
    elsewhere     the names of packages with a source of their own
    pins          names and exact versions in the tables
    """
    data = tomllib.loads(text.replace("\r\n", "\n"))
    project, tool = data.get("project", {}), data.get("tool", {})
    uv, poetry = tool.get("uv", {}), tool.get("poetry", {})
    lists = [(texts, False) for texts in (project.get("dependencies", []), *project.get("optional-dependencies", {}).values())]
    lists += [(texts, True) for texts in (*data.get("dependency-groups", {}).values(), uv.get("dev-dependencies", []))]
    if not all(isinstance(texts, list) for texts, _ in lists):
        raise ValueError("a list of dependencies is not a list")
    from_poetry = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {}), *(group.get("dependencies", {}) for group in poetry.get("group", {}).values())]
    from_pipfile = [data.get("packages", {}), data.get("dev-packages", {})]
    rows = [(name, value) for table in (*from_poetry, *from_pipfile) for name, value in table.items()]
    # What is not text is a table that includes another group.
    texts = [(entry, dev) for entries, dev in lists for entry in entries if isinstance(entry, str)]
    more = max(0, len(rows) + len(texts) - MAX_ENTRIES)
    rows = rows[:MAX_ENTRIES]
    texts = texts[: MAX_ENTRIES - len(rows)]

    details = [(_pypi_name(name), row) for name, value in rows for row in (value if isinstance(value, list) else [value])]
    from_lists = [requirement for entry, _ in texts if (requirement := _requirement(entry))]
    lines = _string_lines(text) if texts else {}
    dynamic = {"dependencies", "optional-dependencies"} & set(project.get("dynamic", []))
    # A folder in a Pipfile can be the project itself, whose needs are then direct.
    has_folder = any(isinstance(row, dict) and row.keys() & {"path", "file"} for table in from_pipfile for row in table.values())
    versions = [(name, row.get("version") if isinstance(row, dict) else row) for name, row in details]
    return {
        "needs": [requirement for name, value in rows for requirement, _ in _poetry_requirements(name, value)] + from_lists,
        "more": more,
        # Poetry takes what is dynamic from its own tables.
        "isComplete": not more and not has_folder and (not dynamic or any(from_poetry)),
        "listed": [[entry, lines.get(entry, 1), dev] for entry, dev in texts],
        "inTables": len({_pypi_name(name) for table in from_poetry for name in table} - {"python"} - {requirement[0] for requirement in from_lists}),
        "name": _pypi_name(project.get("name") or poetry.get("name") or ""),
        "python": project.get("requires-python") if isinstance(project.get("requires-python"), str) else None,
        "otherIndex": _is_other_index(data.get("source")) or any(_has_other_index(tool.get(name, {})) for name in ("uv", "poetry", "pdm", "hatch")),
        "elsewhere": [*map(_pypi_name, uv.get("sources", {})), *(name for name, row in details if isinstance(row, dict) and row.keys() & {"git", "hg", "svn", "path", "file", "url", "source"})],
        "pins": [[name, match[1]] for name, version in versions if isinstance(version, str) and (match := EXACT.fullmatch(version))],
    }


def _has_other_index(table: dict) -> bool:
    for key, value in table.items():
        key = key.lower().replace("_", "-")
        if key in INDEX_KEYS or key.endswith(INDEX_KEY_ENDS):
            if _is_other_index(value):
                return True
        elif isinstance(value, dict) and key not in PACKAGE_TABLES and _has_other_index(value):
            return True
    return False


def _is_other_index(value: Any) -> bool:
    """Whether the value of a setting, which can be a table or a list of these, has an address that is not that of the public index."""
    if isinstance(value, dict):
        return _is_other_index(value["url"]) if "url" in value else any(map(_is_other_index, (v for v in value.values() if isinstance(v, (dict, list)))))
    if isinstance(value, list):
        return any(map(_is_other_index, value))
    # True is that of no-index.
    return value is True or (isinstance(value, str) and value != "" and not _is_pypi(value))


def _string_lines(text: str) -> dict[str, int]:
    """The first line of each string from the first mention of dependencies on."""
    # ponytail: tomllib gives no lines. A requirement that is also another string further up gets the line of that one.
    lines: dict[str, int] = {}
    is_after = False
    for number, line in enumerate(text.split("\n"), 1):
        is_after = is_after or "dependenc" in line
        if is_after:
            for match in QUOTED.finditer(line):
                lines.setdefault(match[1] if match[2] is None else match[2], number)
    return lines


def _read_manifest(file: str, text: str, parser: LockReader) -> dict:
    return parser.once("manifest", file, lambda: parser.run(_manifest, text))


def _more_entries(more: int) -> str:
    return f"{more} more requirement(s) were not read, because the limit is {MAX_ENTRIES} in one file"


def _needs(file: str, text: str, parser: LockReader) -> tuple[list[Requirement], bool, int]:
    """The requirements in the source of a lock file, whether these are all, and how many were left out."""
    if file.endswith((".toml", "Pipfile")):
        manifest = _read_manifest(file, text, parser)
        return manifest["needs"], manifest["isComplete"], manifest["more"]
    if file.endswith(".json"):
        found = parser.once("manifest", file, lambda: [[name, None, [], None] for name in _npm_names(json.loads(text), (*NPM_NEEDS, "devDependencies"))])
    else:
        # What a compiled file names is not what the project does.
        found = parser.once("names", file, lambda: [] if GENERATED.search(text) else [r for _, line in _logical_lines(text) if (r := _requirement(line))])
    return found[:MAX_ENTRIES], len(found) <= MAX_ENTRIES, max(0, len(found) - MAX_ENTRIES)


def _sources_of(file: str, graph: _Graph) -> Iterator[tuple[str, str | None]]:
    """The files that can say which packages of a lock file are direct, each with the claim that it can prove, None for all packages."""
    folder, slash, name = file.rpartition("/")
    if graph.direct is None and graph.named and name in MANIFESTS:
        yield f"{folder}{slash}{MANIFESTS[name]}", None
    if graph.claims is not None:
        yield f"{folder}{slash}pyproject.toml", None
        for source in graph.claims:
            # They are written as seen from the folder where the command ran.
            for place in {posixpath.normpath(posixpath.join(folder, source)), posixpath.normpath(source)}:
                yield place, source


def _read_manifests(root: str, graphs: dict[str, _Graph], parser: LockReader) -> list[dict]:
    """Find out the direct dependencies of the lock files that do not have them. Gives what was left out."""
    wanted: dict[str, list[tuple[str, _Graph, str | None]]] = {}
    for lock, graph in graphs.items():
        for file, claim in _sources_of(lock, graph):
            wanted.setdefault(file, []).append((lock, graph, claim))
    skipped = []
    for file, reason, text in tracked_texts(root, wanted.__contains__):
        if reason:
            continue
        try:
            requirements, is_complete, more = _needs(file, text, parser)
        except Exception as err:
            # Without this file all that is lost is which ones are direct.
            if str(err) == OUT_OF_TIME:
                skipped.append({"path": file, "reason": OUT_OF_TIME})
            continue
        if more:
            skipped.append({"path": file, "reason": _more_entries(more)})
        for lock, graph, claim in wanted[file]:
            try:
                _mark(lock, graph, claim, requirements, is_complete)
            except _Truncated as err:
                graph.problem = _graph_problem(err)
            except Exception:
                graph.direct = None
    return skipped


NO_LOCK = "dependencies were not checked: no lock file"
# Of each manifest the ecosystem of the lock files that answer for it, "" when none is read, and what shows that it names dependencies.
UNLOCKED = {
    "package.json": ("npm", lambda text: bool(_npm_names(json.loads(text), ("dependencies", "devDependencies", "optionalDependencies")))),
    "setup.py": ("PyPI", re.compile(r"\binstall_requires\b").search),
    "setup.cfg": ("PyPI", re.compile(r"^install_requires\s*=", re.MULTILINE).search),
    "pyproject.toml": ("PyPI", None),
    "Pipfile": ("PyPI", None),
    "Cargo.toml": ("crates.io", re.compile(r"^\s*\[(?:[^\]\n]*\.)?(?:dev-|build-)?dependencies[.\]]", re.MULTILINE).search),
    "composer.json": ("Packagist", lambda text: any("/" in name for name in _npm_names(json.loads(text), ("require", "require-dev")))),
    **dict.fromkeys(("build.gradle", "build.gradle.kts"), ("Maven", re.compile(r"""^\s*(?:\w*[iI]mplementation|\w*[aA]pi|\w*[cC]ompile(?:Only)?|\w*[rR]untime(?:Only)?|classpath|kapt|ksp|annotationProcessor)\b\s*\(?\s*["'\w]""", re.MULTILINE).search)),
    "pom.xml": ("", re.compile(r"<dependency>").search),
    "Gemfile": ("", re.compile(r"^\s*gem\b", re.MULTILINE).search),
    ".csproj": ("", re.compile(r"<PackageReference\b").search),
}
# What in the folder of a lock file says that it is also about folders below.
# ponytail: not whether a folder is one of the members. A project of its own below a workspace leaves no note until someone reads the patterns.
WORKSPACES = {
    "package.json": ("npm", re.compile(r'"workspaces"\s*:')),
    "pnpm-workspace.yaml": ("npm", re.compile("")),
    "Cargo.toml": ("crates.io", re.compile(r"^\s*\[workspace\b", re.MULTILINE)),
    "pyproject.toml": ("PyPI", re.compile(r"^\s*\[tool\.uv\.workspace\b", re.MULTILINE)),
    **dict.fromkeys(("settings.gradle", "settings.gradle.kts"), ("Maven", re.compile(""))),
}


def _kind_of_manifest(file: str) -> str | None:
    """The key in UNLOCKED of a file, or its ending when it is one of requirements that no parser takes."""
    name = file.rpartition("/")[2]
    if name in UNLOCKED:
        return name
    if name.endswith(".csproj"):
        return ".csproj"
    return f".{name.rpartition('.')[2]}" if REQUIREMENT_FILE.search(file) and "constraint" not in name and _parser(file) is None else None


def names_dependencies(file: str) -> bool:
    """Whether a file is a lock file, or a manifest that is not of a test, an example or a package in the repository."""
    return _parser(file) is not None or (_kind_of_manifest(file) is not None and not VENDORED.search(file) and not is_test_code(file))


def without_lock(root: str, files: Mapping[str, Collection], skipped: list[dict], parser: LockReader) -> list[dict]:
    """A note for each manifest with dependencies that no lock file answers for. `files` has the packages of each lock file, and `skipped` what is noted already."""
    # A lock file that was not read whole has a note of its own. One that names nothing does not answer for a manifest that does.
    noted = {item["path"] for item in skipped if _parser(item["path"]) and (item["path"] not in files or item["reason"][0].isdigit())}
    locks: set[tuple[str, str]] = set()
    for file in {*noted, *(file for file, packages in files.items() if packages)}:
        folder, _, name = file.rpartition("/")
        ecosystem = EXTRA_LOCKS.get(name, "npm" if name in NPM_FILES else "PyPI")
        locks |= {(ecosystem, folder), *([(ecosystem, folder.rpartition("/")[0])] if folder.rpartition("/")[2] == "requirements" else [])}
    named, shared = [], set()
    for file, reason, text in tracked_texts(root, lambda name: _kind_of_manifest(name) is not None or name.rpartition("/")[2] in WORKSPACES):
        folder, _, name = file.rpartition("/")
        if VENDORED.search(file) or is_test_code(file):
            continue
        if name in WORKSPACES and WORKSPACES[name][1].search(text):
            shared.add((WORKSPACES[name][0], folder))
        kind = _kind_of_manifest(file)
        if not kind:
            continue
        try:
            has_some = reason or _names_some(file, kind, text, parser)
        except Exception as err:
            has_some = reason = str(err) if isinstance(err, ParserError) else "malformed"
        if has_some:
            # The file that a .in file is compiled to is next to it. Nothing answers for a .txt file but itself.
            named.append((file, folder, UNLOCKED[kind][0] if kind in UNLOCKED else "PyPI" if kind == ".in" else "", reason or NO_LOCK))
    notes = []
    for file, folder, ecosystem, reason in named:
        above = [folder[:at] for at, letter in enumerate(folder) if letter == "/"] + ([""] if folder else [])
        if (ecosystem, folder) not in locks and not any((ecosystem, place) in locks & shared for place in above):
            notes.append({"path": file, "reason": reason})
    return notes


def _names_some(file: str, kind: str, text: str, parser: LockReader) -> bool:
    if kind not in UNLOCKED:
        return any(line and not line.startswith("-") for _, line in _logical_lines(text))
    if test := UNLOCKED[kind][1]:
        return bool(test(text))
    manifest = _read_manifest(file, text, parser)
    return bool(manifest["listed"] or manifest["inTables"] or manifest["needs"])


def _mark(lock: str, graph: _Graph, claim: str | None, requirements: list[Requirement], is_complete: bool) -> None:
    names = {requirement[0] for requirement in requirements}
    if graph.claims is not None:
        proven = {node for node in (range(len(graph.nodes)) if claim is None else graph.claims[claim]) if graph.nodes[node][0] in names}
        graph.direct = (graph.direct or set()) | proven
        graph.unsure -= proven
        return
    graph.mark_direct(requirements)
    graph.is_partial = not is_complete
    # The packages that Pipenv locks are those of the Pipfile and what they need. A name that is missing shows an old lock file.
    if lock.endswith("Pipfile.lock") and names <= graph.named.keys():
        graph.transitive = set(range(len(graph.nodes))) - graph.direct


def _chains(graph: _Graph) -> dict[int, tuple[tuple[Node, ...], int]]:
    """A shortest chain from a direct dependency to each package that has one: at most its first MAX_PATH entries, and its length."""
    chains = {node: ((graph.nodes[node],), 1) for node in sorted(graph.direct)}
    queue = deque(chains)
    while queue:
        node = queue.popleft()
        chain, length = chains[node]
        for need in graph.needs[node]:
            graph.spend()
            # A package that needs an extra of its own is in the chain once.
            is_same = graph.nodes[need] == graph.nodes[node]
            if need not in chains or length + (not is_same) < chains[need][1]:
                chains[need] = (chain, length) if is_same else (chain + (graph.nodes[need],) if length < MAX_PATH else chain, length + 1)
                queue.append(need)
    return chains


def _introducers(graph: _Graph, reached: Iterable[int], names: list[Node]) -> dict[int, int]:
    """For each package that is `reached`, a number with a bit for each of the direct dependencies in `names` that it can be reached from."""
    bits = {name: 1 << i for i, name in enumerate(names)}
    masks = dict.fromkeys(reached, 0)
    for node in graph.direct:
        masks[node] = bits.get(graph.nodes[node], 0)
    queue = deque(masks)
    waiting = set(queue)
    cost = 1 + len(names) // 4096
    while queue:
        node = queue.popleft()
        waiting.remove(node)
        for need in graph.needs[node]:
            graph.spend(cost)
            merged = masks[need] | masks[node]
            if merged != masks[need]:
                masks[need] = merged
                if need not in waiting:
                    waiting.add(need)
                    queue.append(need)
    return masks


def _origins(graph: _Graph) -> dict[Node, dict]:
    """The fields of Package about where each one that can be reached from a direct dependency comes from."""
    graph.steps = 0
    # The others bring in nothing.
    names = list(dict.fromkeys(graph.nodes[node] for node in sorted(graph.direct) if graph.needs[node]))
    chains = _chains(graph)
    if len(names) * len(chains) > MAX_GRAPH_BITS:
        raise _Truncated
    # A package can be at several places in the graph.
    best: dict[Node, tuple[tuple[Node, ...], int]] = {}
    masks: dict[Node, int] = {}
    for node, mask in _introducers(graph, chains, names).items():
        key = graph.nodes[node]
        masks[key] = masks.get(key, 0) | mask
        if key not in best or chains[node][1] < best[key][1]:
            best[key] = chains[node]
    origins = {}
    for key, (chain, length) in best.items():
        # The one of the path first, and then in the order of the file.
        introducers = [chain[0]]
        rest = mask = masks[key]
        while rest and len(introducers) < MAX_INTRODUCERS:
            lowest = rest & -rest
            rest ^= lowest
            name = names[lowest.bit_length() - 1]
            if name != chain[0]:
                introducers.append(name)
        path = chain if length <= MAX_PATH else (*chain[: MAX_PATH - 1], key)
        origins[key] = {"introduced_by": tuple(introducers), "introduced_by_more": mask.bit_count() - len(introducers), "path": path, "path_more": length - len(path)}
    return origins


def _related(packages: list[Package], graph: _Graph) -> list[Package]:
    """The packages with how the project depends on them. Sets the problem of the graph when it is too large for a search."""
    if graph.direct is None:
        return packages
    direct, unsure, transitive = ({graph.nodes[node] for node in nodes} for nodes in (graph.direct, graph.unsure, graph.transitive))
    origins = {}
    if not graph.problem:
        try:
            origins = _origins(graph)
        except _Truncated as err:
            graph.problem = _graph_problem(err)
    related = []
    for package in packages:
        node = package.name, package.version, package.public
        if node in direct:
            package = replace(package, relation="direct", relation_basis=graph.basis)
        elif not graph.is_partial and node not in unsure and (node in origins or node in transitive):
            package = replace(package, relation="transitive", **origins.get(node, {}))
        related.append(package)
    return related


def _relation_fields(package: Package) -> dict:
    """The fields of a finding about how the project depends on its package, and about its version when no file has that."""

    def shown(nodes: tuple[Node, ...]) -> list[dict]:
        # Of a package that is not in the results the version can be a URL, with a password in it.
        return [{"name": clean(name, MAX_NAME), "version": version if version and len(version) <= MAX_VERSION and VERSION.fullmatch(version) else None} for name, version, _ in nodes]

    of_version = {name: value for name, value in (("resolved", package.resolved), ("conflict", package.conflict)) if value}
    if not package.path:
        return {"relation": package.relation, **({"relationBasis": package.relation_basis} if package.relation_basis else {}), **of_version}
    return {
        "relation": package.relation,
        "introducedBy": shown(package.introduced_by),
        "introducedByMore": package.introduced_by_more,
        "path": shown(package.path),
        "pathMore": package.path_more,
        **of_version,
    }


# Known vulnerabilities


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any) -> None:
        # urllib then raises the redirect as an HTTPError.
        return None


def _fetch(url: str, body: bytes | None = None) -> bytes:
    """The answer of one of the two OSV addresses: a POST when there is a body. All HTTP goes through here."""
    if url != QUERY_URL and not (url.startswith(ADVISORY_URL) and ADVISORY_ID.fullmatch(url.removeprefix(ADVISORY_URL))):
        raise ValueError("not an OSV address")
    request = urllib.request.Request(url, data=body, headers={"User-Agent": "openaunt", "Content-Type": "application/json"})
    with urllib.request.build_opener(_NoRedirect).open(request, timeout=TIMEOUT) as response:
        answer = response.read(MAX_RESPONSE_BYTES + 1)
    if len(answer) > MAX_RESPONSE_BYTES:
        raise ValueError("the answer is too large")
    return answer


@dataclass(frozen=True, slots=True)
class Source:
    """What a `fetch` asks and how much one scan may ask of it. One without a `source` asks OSV.dev."""

    name: str
    batches: int
    lookups: int


def source_of(fetch: Callable) -> Source:
    source = getattr(fetch, "source", None)
    return source if isinstance(source, Source) else Source("OSV.dev", MAX_BATCHES, MAX_LOOKUPS)


@dataclass(frozen=True, slots=True)
class _Advisory:
    summary: str
    rating: str
    withdrawn: bool
    aliases: list[str]
    # By ecosystem and name.
    fixed: dict[tuple[str, str], list[str]]
    cvss: dict | None
    # Those that a record gives for one package only.
    cvss_of: dict[tuple[str, str], dict]


def _ask(batch: list[tuple], fetch: Callable, found: dict[tuple, list[str]]) -> list[tuple]:
    """Add the advisory ids of each package version in `batch` to `found`. Gives what to ask for the rest of long answers."""
    queries = [
        {"package": {"name": name, "ecosystem": ecosystem}, "version": version, **({"page_token": token} if token else {})}
        for (ecosystem, name, version), token in batch
    ]
    results = json.loads(fetch(QUERY_URL, json.dumps({"queries": queries}).encode()))["results"]
    if len(results) != len(batch):
        raise ValueError("the number of results is not that of the queries")
    answers = [([vulnerability["id"] for vulnerability in result.get("vulns", [])], result.get("next_page_token")) for result in results]
    if not all(ADVISORY_ID.fullmatch(advisory) for ids, _ in answers for advisory in ids):
        raise ValueError("an advisory id is malformed")
    for (key, _), (ids, _) in zip(batch, answers):
        found[key] = [*found.get(key, []), *ids]
    return [(key, token) for (key, _), (_, token) in zip(batch, answers) if token]


def _ask_again(batch: list[tuple], fetch: Callable, found: dict[tuple, list[str]], errors: list[str]) -> list[tuple]:
    """As _ask, but in two halves after a failure, so that one package which OSV refuses does not take all others with it."""
    try:
        return _ask(batch, fetch, found)
    except Exception:
        pass
    half = (len(batch) + 1) // 2
    following = []
    for part in filter(None, (batch[:half], batch[half:])):
        try:
            following += _ask(part, fetch, found)
        except Exception as err:
            name = source_of(fetch).name
            errors.append(f"{name[0].upper()}{name[1:]} did not say which of {len(part)} package versions are vulnerable: {_describe(err)}")
    return following


def _describe(err: Exception) -> str:
    return clean(f"{type(err).__name__}: {err}", 300)


def _cvss(text: Any) -> dict | None:
    """The version and base score of a CVSS 3 vector. None for anything else, such as a vector of CVSS 2 or 4."""
    if not isinstance(text, str) or len(text) > MAX_VECTOR or not text.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    # 3.0 is scored as 3.1. The base formulas are the same, except that 3.1 defines the rounding up so that floating-point
    # errors do not raise a score by 0.1. The version in the result still says 3.0.
    vector = parse_vector(OPTIONAL_METRIC.sub("", text.replace("CVSS:3.0/", "CVSS:3.1/", 1)))
    return {"version": text[5:8], "vector": text, "score": base_score(vector)} if vector else None


def _highest(entries: Any) -> dict | None:
    """Of the vectors in one `severity` of a record."""
    scores = [_cvss(entry.get("score")) for entry in (entries if isinstance(entries, list) else []) if isinstance(entry, dict)]
    return max(filter(None, scores), key=lambda cvss: cvss["score"], default=None)


def _advisory(record: dict) -> _Advisory:
    fixed: dict[tuple[str, str], list[str]] = {}
    cvss_of: dict[tuple[str, str], dict] = {}
    for affected in record.get("affected", []):
        package = affected.get("package", {})
        ecosystem, name = package.get("ecosystem"), package.get("name")
        key = ecosystem, _pypi_name(name) if ecosystem == "PyPI" else name
        versions = fixed.setdefault(key, [])
        # ponytail: a package listed twice, for different versions, has the higher one. The versions of each entry would tell.
        if (cvss := _highest(affected.get("severity"))) and cvss["score"] >= cvss_of.get(key, cvss)["score"]:
            cvss_of[key] = cvss
        for versions_range in affected.get("ranges", []):
            # In a GIT range these are commits.
            if versions_range.get("type") != "GIT":
                versions += [str(event["fixed"]) for event in versions_range.get("events", []) if "fixed" in event and event["fixed"] not in versions]
    # Some records have no summary, but all have details, in Markdown.
    summary = record.get("summary") or record.get("details", "").strip().split("\n")[0]
    rating = record.get("database_specific", {}).get("severity") or ""
    aliases = [alias for alias in record.get("aliases") or [] if ADVISORY_ID.fullmatch(alias)]
    return _Advisory(summary.strip(), rating.upper(), bool(record.get("withdrawn")), aliases, fixed, _highest(record.get("severity")), cvss_of)


def _preference(advisory_id: str) -> tuple:
    """Sorts the GitHub ids first."""
    return not advisory_id.startswith("GHSA-"), advisory_id


def _look_up(keys: list[tuple[str, str, str]], fetch: Callable) -> tuple[dict[tuple, list[str]], dict[str, _Advisory], list[str], list[str]]:
    """The advisory ids of each package version, the advisories by id, what was left out and what failed."""
    source = source_of(fetch)
    found: dict[tuple, list[str]] = {}
    left_out, errors = [], []
    pending = [(key, None) for key in keys]
    for _ in range(source.batches):
        if pending:
            pending = pending[MAX_QUERIES:] + _ask_again(pending[:MAX_QUERIES], fetch, found, errors)
    if pending:
        left_out.append(f"{len(pending)} package versions were not fully looked up, because the limit is {source.batches} requests of {MAX_QUERIES}")

    # The answers above have ids only, so aliases show up during the lookups. The ids that turn out to be an alias
    # of a record already read go last, so that the limit covers as many different problems as possible.
    ids = sorted({i for found_ids in found.values() for i in found_ids}, key=_preference)
    advisories: dict[str, _Advisory] = {}
    aliases: set[str] = set()
    failed: dict[str, str] = {}
    in_a_row = 0
    for with_aliases in (False, True):
        for advisory_id in ids:
            if advisory_id in advisories or advisory_id in failed or (advisory_id in aliases and not with_aliases):
                continue
            if len(advisories) + len(failed) >= source.lookups or in_a_row >= MAX_FAILURES:
                break
            try:
                advisories[advisory_id] = _advisory(json.loads(fetch(ADVISORY_URL + advisory_id)))
                aliases.update(advisories[advisory_id].aliases)
                in_a_row = 0
            except Exception as err:
                failed[advisory_id] = _describe(err)
                in_a_row += 1
    unread = len(ids) - len(advisories) - len(failed)
    if failed:
        rest = f", and {unread} more were not tried" if in_a_row >= MAX_FAILURES and unread else ""
        errors.append(f"The details of {len(failed)} of {len(ids)} advisories could not be read from {source.name}{rest}: {next(iter(failed.values()))}")
    if unread and in_a_row < MAX_FAILURES:
        left_out.append(f"{unread} of {len(ids)} advisories were not looked up, because the limit is {source.lookups}")
    return found, advisories, left_out, errors


def _groups(ids: list[str], advisories: dict[str, _Advisory]) -> list[set[str]]:
    """The ids that each different problem of a package goes by: those of its advisories and their aliases."""
    withdrawn = {advisory_id for advisory_id, advisory in advisories.items() if advisory.withdrawn}
    groups: list[set[str]] = []
    for advisory_id in ids:
        if advisory_id in withdrawn:
            continue
        names = {advisory_id, *(advisories[advisory_id].aliases if advisory_id in advisories else [])} - withdrawn
        same = [group for group in groups if group & names]
        groups = [group for group in groups if group not in same] + [names.union(*same)]
    return groups


def _title(before: str, package: Package, after: str) -> str:
    """At most MAX_TITLE characters, of which the name of the package gives way first."""
    return f"{before} {clean(f'{package.name} {package.version}', MAX_TITLE - len(before) - len(after) - 1)}{after}"


def _security_severity(package: Package, known: list[_Advisory]) -> dict:
    """The fields about the four-level severity: those of the first advisory with a score or a label. The one that the finding names comes first."""
    for advisory in known:
        cvss = advisory.cvss_of.get((package.ecosystem, package.name)) or advisory.cvss
        if cvss:
            band = cvss_rating(cvss["score"]).lower()
            # A score of 0.0 is in none of the four.
            return {"cvss": cvss, "securitySeverity": band if band in SECURITY_SEVERITIES else None, "securitySeverityBasis": "cvss"}
        if severity := LABELS.get(advisory.rating):
            return {"cvss": None, "securitySeverity": severity, "securitySeverityBasis": "advisory-label"}
    return {"cvss": None, "securitySeverity": None, "securitySeverityBasis": "none"}


def _summary(severities: dict[tuple, set[str | None]], relations: dict[tuple, set[str]], vulnerable: dict[tuple, set[str]]) -> dict:
    """How many package versions are vulnerable, by the highest `securitySeverity` of each. "null" counts those without any.

    Also how many there are and how many are vulnerable by `relation`: the first of RELATIONS that one has in any lock file.
    """

    def count(found: dict[tuple, set], names: tuple[str, ...], other: str) -> dict[str, int]:
        numbers = Counter(next((name for name in names if name in values), other) for values in found.values())
        return {name: numbers[name] for name in dict.fromkeys((*names, other))}

    return {
        "vulnerablePackages": count(severities, SECURITY_SEVERITIES, "null"),
        "packagesByRelation": count(relations, RELATIONS, "unknown"),
        "vulnerablePackagesByRelation": count(vulnerable, RELATIONS, "unknown"),
    }


def _vulnerability(file: str, package: Package, group: set[str], unread: bool, advisories: dict[str, _Advisory]) -> dict:
    """`unread` says that the details of some advisories in the group are missing."""
    names = sorted(group, key=_preference)
    known = [advisories[name] for name in names if name in advisories]
    malicious = any(name.startswith("MAL-") for name in names)
    ratings = {advisory.rating for advisory in known} - {""}
    severity = "critical" if "CRITICAL" in ratings else "major" if "HIGH" in ratings else "minor"
    if malicious:
        severity = "critical"
    elif unread and not ratings:
        severity = "major"
    elif package.dev:
        severity = {"critical": "major"}.get(severity, "minor")
    body = []
    if known:
        fixed = list(dict.fromkeys(v for advisory in known for v in advisory.fixed.get((package.ecosystem, package.name), [])))
        summary = next((advisory.summary for advisory in known if advisory.summary), "The advisory has no summary.")
        body = [clean(summary, 1000), f"Fixed in {clean(', '.join(fixed), 300)}." if fixed else "The advisory names no fixed version."]
    if unread and not ratings:
        body.append("Its details and rating could not be retrieved, so the severity is a guess.")
    elif not ratings:
        body.append("The advisory gives no severity rating.")
    if len(names) > 1:
        body.append(f"Also known as {clean(', '.join(names[1:]), 300)}.")
    if package.dev:
        body.append("This is a development dependency.")
    if package.resolved and package.resolved["how"] == FOLLOWED_HOW:
        body.append(f"No file of the project pins this version. It is the one that a new installation for {package.resolved['target']} would most likely get on {package.resolved['on']}.")
    return {
        "file": file,
        "line": package.line,
        "severity": severity,
        "category": "security",
        "title": _title("Malicious package" if malicious else "Vulnerable dependency", package, f": {names[0]}"),
        # Less than 2,000 characters, because each part has a limit.
        "body": "\n".join(body),
        **_security_severity(package, known),
        "devOnly": package.dev,
        **_relation_fields(package),
    }


# Licences

PERMISSIVE = {
    licence.upper()
    for licence in ["MIT", "ISC", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "0BSD", "Unlicense", "CC0-1.0", "BlueOak-1.0.0", "Python-2.0", "Zlib",
                    "MIT-0", "BSL-1.0", "NCSA", "PostgreSQL", "Artistic-2.0", "WTFPL", "Unicode-3.0", "BSD-3-Clause-Clear", "CC-BY-3.0", "CC-BY-4.0",
                    "Apache-1.0", "Apache-1.1", "PSF-2.0", "CNRI-Python", "MIT-CMU", "HPND", "UPL-1.0", "ECL-2.0", "MulanPSL-2.0", "MirOS", "AAL", "Intel", "VSL-1.0", "W3C", "Xnet",
                    # Families of which only the name is known, see FAMILIES.
                    "Apache-ANY", "BSD-ANY", "PSF-ANY", "AFL-ANY", "Artistic-ANY", "EFL-ANY", "ZPL-ANY"]
}
COPYLEFT = re.compile(
    r"(?<![\w.-])(?:[AL]?GPL|MPL|EPL|CDDL|SSPL|EUPL|OSL|CPL|CECILL|CC-BY(?:-NC)?-SA|GFDL|OFL|APSL|IPL|QPL|SPL|NGPL|RSCPL|SISSL|SLEEPYCAT|NOKIA|MOTOSOTO|NASA)\b", re.IGNORECASE
)
UNSTATED = re.compile(r"([A-Za-z]+) \((?:version|variant) not stated\)")
EXCEPTION = re.compile(r"\s+WITH\s+[\w.-]+", re.IGNORECASE)
WORD = re.compile(r"[\w.+:-]+")
# Of a licence expression, once each licence is a 1 (permissive) or a 0.
GROUP = re.compile(r"\(([01](?:[&|][01])*+)\)")
MAX_LICENCE = 200


def _is_permissive(expression: str) -> bool | None:
    """Whether the user can choose permissive terms. None when this is not an SPDX expression."""

    def reduce(terms: str) -> str:
        return "1" if any("0" not in choice for choice in terms.split("|")) else "0"

    def symbol(word: re.Match) -> str:
        name = word[0].upper()
        return {"AND": "&", "OR": "|"}.get(name) or ("1" if name in PERMISSIVE else "0")

    if len(expression) > MAX_LICENCE:
        return None
    terms = "(" + "".join(WORD.sub(symbol, EXCEPTION.sub("", UNSTATED.sub(r"\1-ANY", expression))).split()) + ")"
    while (reduced := GROUP.sub(lambda group: reduce(group[1]), terms)) != terms:
        terms = reduced
    return {"1": True, "0": False}.get(terms)


def _licence_problem(package: Package) -> str | None:
    """Why the licence of a package needs a look, if it does."""
    licence = (package.licence or "").strip()
    if not licence:
        place = "package index" if package.ecosystem == "PyPI" else "lock file"
        return None if package.dev else f"The {place} records no licence for this package, so its terms are unknown."
    if licence.upper() == "UNLICENSED":
        return "The package says that it is not licensed for use by others."
    permissive = _is_permissive(licence)
    if permissive:
        return None
    if permissive is None:
        return "This is not an SPDX licence expression, so its terms have to be read in the package."
    if COPYLEFT.search(licence):
        return "This is a copyleft licence, which can put conditions on how you distribute software that includes the package."
    return "This licence is not on OpenAunt's list of permissive licences."


def _licence_finding(file: str, package: Package, problem: str) -> dict:
    licence = clean((package.licence or "").strip() or "missing", 100)
    return {
        "file": file,
        "line": package.line,
        "severity": "minor",
        "category": "quality",
        "title": _title("Dependency licence to check:", package, f" ({licence})"),
        "body": problem,
        **_relation_fields(package),
        **({"licenceSource": package.licence_source} if package.licence_source else {}),
    }


# The package index

INDEX_HOST = "pypi.org"
# Requests in one scan, for named and indirect packages together. A project that named 13 packages took 110 in December 2026.
MAX_INDEX_PACKAGES = 600
# Of one request, from the look-up of the name to the last byte.
INDEX_TIMEOUT = 10
# The largest answers list every file of some thousand releases: that of boto3, with 2,187, had 3.4 MB in December 2026.
MAX_INDEX_BYTES = 5 * MEGABYTE
MAX_IN_FLIGHT = 8
# Of the whole resolution step.
INDEX_DEADLINE = 300
# Of one package, and of all in one scan, for the memory they take.
MAX_RELEASES = 20_000
MAX_KEPT_RELEASES = 500_000
MAX_RELEASE = 64
MAX_PYTHON = 200
MAX_REQUIREMENTS = 5000
# Of files that a requirements file includes: how many, and how far the including goes.
MAX_INCLUDES = 100
MAX_ROUNDS = 5
MAX_REQUIREMENT = 1000
MAX_TERMS = 20
MAX_CLASSIFIERS = 500
# Of the packages that one note is about.
MAX_NAMED = 5
RESOLVED_HOW = "newest matching release on the package index"
FOLLOWED_HOW = "newest matching release, following requirements declared on the package index"

# The environment for which requirements are followed, on Linux. The version of Python is for a project that declares none.
DEFAULT_PYTHON = "3.13"
MACHINE = "x86_64"
# Of indirect packages, counted from those that the project names.
MAX_DEPTH = 12
# Requirements in the metadata of one package, and of all in one scan. That of apache-airflow had 263 in December 2026.
MAX_DECLARED = 1000
MAX_KEPT_DECLARED = 100_000
MAX_EXTRAS = 100
# Requirements looked at in one scan, where each extra of a package counts again.
MAX_FOLLOW_STEPS = 200_000
# Of parentheses in a marker.
MAX_NESTING = 50
# Requirements that are listed for one conflict.
MAX_CONFLICTS = 20
MAX_SHOWN_REQUIREMENT = 200

IS_EDITABLE = "it is an editable install"
IS_ELSEWHERE = "it points at an address, a path or a version control system"
OTHER_INDEX = "the project uses another package index, or has settings for one, in {}, so no package name is sent to the public index"
IS_PRIVATE = "the project takes it from another source than the package index"
IS_PINNED = "another file in the project has its exact version"
IS_PINNED_TWICE = "files in the project have different exact versions of it"
IS_UNTOLD = "a file that can have its version could not be read, so its version cannot be told"
IS_PROJECT = "it is the project itself"
IS_UNREADABLE = "it cannot be read as a requirement"
IS_INCOMPARABLE = "its version specifier has a form that is not compared"
IS_EXCLUDED = "its marker excludes the Python versions that the project declares"
TOO_MANY_REQUIREMENTS = f"the limit is {MAX_REQUIREMENTS} requirements in one file and in one scan"
TOO_MANY_PACKAGES = f"the limit is {MAX_INDEX_PACKAGES} packages in one scan"
TOO_LATE = f"the limit for all requests to the package index is {INDEX_DEADLINE} seconds"
TOO_MANY_RELEASES = f"the limit is {MAX_KEPT_RELEASES} releases in one scan"
HAS_EPOCH = "it has releases with an epoch in their version, which is not compared"
MALFORMED_ANSWER = "the answer of the package index could not be used"
NO_MATCH = "no final release that is not yanked satisfies its version specifier"
NO_PYTHON = "no matching release supports the Python version of the target environment"
# About the packages that others need.
OF_ANOTHER = "{} (required by another package)"
IS_CONFLICT = "requirements conflict: no final release that is not yanked satisfies all of them"
EXCLUDES_DECIDED = "requirements conflict: some exclude the version"
NOT_FOLLOWED = "what it needs is not known, as {}"
NO_METADATA = "the package index records no requirements for it and has no wheel of it, so it may have some"
TOO_DEEP = f"the limit is {MAX_DEPTH} packages from one that the project names"
TOO_MANY_DECLARED = f"the limit is {MAX_DECLARED} requirements of one package"
TOO_MANY_KEPT = f"the limit is {MAX_KEPT_DECLARED} declared requirements in one scan"
TOO_MANY_EXTRAS = f"the limit is {MAX_EXTRAS} extras of one package"
TOO_MANY_STEPS = f"the limit is {MAX_FOLLOW_STEPS} steps in one scan"

INDEX_NAME = re.compile(r"[a-z0-9]++(?:-[a-z0-9]++)*+")
EDITABLE = re.compile(r"(?:-e|--editable)\b")
# Name, extras, version specifiers, also in the older form `name (>=1)`, and marker.
NAMED = re.compile(r"([A-Za-z0-9][\w.-]*+)\s*+(?:\[([^\]]*+)\]\s*+)?+(\([\w.,*+!<>=~\s-]*+\)\s*+|[\w.,*+!<>=~\s-]*+)(?:;(.*+))?+", re.ASCII | re.DOTALL)
ARCHIVE = re.compile(r"\.(?:whl|zip|tar\.\w+|tgz)$", re.IGNORECASE)
SPECIFIER = re.compile(r"\s*+(==|!=|<=|>=|~=|<|>)\s*+([0-9][0-9a-z.]*+\*?+)\s*+")
# Epoch, release and number of a post-release, in all the spellings of PEP 440.
FINAL_RELEASE = re.compile(r"v?+(?:([0-9]++)!)?+([0-9]++(?:\.[0-9]++)*+)(?:-([0-9]++)|[-_.]?+(?:post|rev|r)[-_.]?+([0-9]*+))?+", re.IGNORECASE)
PYTHON_MARKER = re.compile(r"""\s*+python_version\s*+(<=|>=|==|!=|~=|<|>)\s*+(["'])([0-9.]++\*?+)\2\s*+""")
PYTHONS = ("2.7", *(f"3.{minor}" for minor in range(31)))
# Of a .python-version file, for CPython.
PYTHON_FILE = re.compile(r"^[ \t]*+(?:c?python-)?([23]\.[0-9]{1,2})(\.[0-9]{1,3})?[ \t\r]*+$", re.MULTILINE)
MARKER_TOKEN = re.compile(r"""\s*+([()]|"[^"]*+"|'[^']*+'|===|[=!<>~]=|[<>]|[a-z_.]++)\s*+""")
QUOTED = re.compile(r""""([^"]*+)"|'([^']*+)'""")
PYTHON_LOCKS = ("poetry.lock", "uv.lock")
# Lock files that the scanners do not read, except for this.
OTHER_LOCK = re.compile(r"pdm\.lock|pylock(?:\.[^/.]+)?\.toml")
# The files with the settings of pip, twine and uv.
INDEX_FILES = ("pip.conf", "pip.ini", ".pypirc", "uv.toml")
REQUIREMENT_FILE = re.compile(r"(?:^|/)(?:[^/]*(?:requirements|constraints)[^/]*|requirements/[^/]*)\.(?:txt|in)$")
INCLUDE = re.compile(r"(?:-r|-c|--requirement\b|--constraint\b)[ =]*+(\S.*+)")
INDEX_OPTIONS = ("-i", "--index-url", "--extra-index-url", "--pypi-url")
# The other options that a requirements file can have and that say nothing about a package index.
HARMLESS_OPTIONS = (
    "-r", "--requirement", "-c", "--constraint", "-e", "--editable", "--no-binary", "--only-binary", "--prefer-binary", "--require-hashes", "--pre", "--use-feature",
    "--hash", "--config-settings", "--config-setting", "--global-option",
)  # fmt: skip
OPTION = re.compile(r"--?[A-Za-z]")
# As in `name @ https://...` and `git+https://...#egg=name`.
OWN_SOURCE = re.compile(r"([A-Za-z0-9][\w.-]*+)\s*+(?:\[[^\]]*+\]\s*+)?+@|[^#]*+#(?:[^#]*?&)?egg=([A-Za-z0-9][\w.-]*+)", re.ASCII)
# The addresses of package indexes in uv.lock and poetry.lock, and in Pipfile.lock.
LOCKED_INDEX = re.compile(r'\bregistry\s*+=\s*+"([^"\n]*+)"|\btype\s*+=\s*+"legacy"[\s,]*+url\s*+=\s*+"([^"\n]*+)"')
PIPENV_INDEX = re.compile(r'"url"\s*+:\s*+"([^"\n]*+)"')

# Classifiers that name a family of licences: what is shown for one, and how the identifiers of its licences start.
FAMILIES = {
    "BSD License": ("BSD (variant not stated)", "BSD-"),
    "Apache Software License": ("Apache (version not stated)", "APACHE-"),
    "Python Software Foundation License": ("PSF (version not stated)", "PSF-"),
    "Academic Free License (AFL)": ("AFL (version not stated)", "AFL-"),
    "Artistic License": ("Artistic (version not stated)", "ARTISTIC-"),
    "Eiffel Forum License": ("EFL (version not stated)", "EFL-"),
    "Zope Public License": ("ZPL (version not stated)", "ZPL-"),
    "Apple Public Source License": ("APSL (version not stated)", "APSL-"),
    "GNU Free Documentation License (FDL)": ("GFDL (version not stated)", "GFDL-"),
    "GNU General Public License (GPL)": ("GPL (version not stated)", "GPL-"),
    "GNU Library or Lesser General Public License (LGPL)": ("LGPL (version not stated)", "LGPL-"),
}
# The identifiers of the OSI approved licences that have a classifier. Not here, because their identifier or their class is not
# certain: Jabber, MITRE CVW and the Open Group Test Suite. Any classifier that is not here stays a licence to check.
CLASSIFIERS = {
    **{name: shown for name, (shown, _) in FAMILIES.items()},
    "Attribution Assurance License": "AAL", "CMU License (MIT-CMU)": "MIT-CMU", "Educational Community License, Version 2.0 (ECL-2.0)": "ECL-2.0",
    "Historical Permission Notice and Disclaimer (HPND)": "HPND", "Intel Open Source License": "Intel", "MirOS License (MirOS)": "MirOS",
    "Mulan Permissive Software License v2 (MulanPSL-2.0)": "MulanPSL-2.0", "Python License (CNRI Python License)": "CNRI-Python", "Universal Permissive License (UPL)": "UPL-1.0",
    "Vovida Software License 1.0": "VSL-1.0", "W3C License": "W3C", "X.Net License": "Xnet",
    "CEA CNRS Inria Logiciel Libre License, version 2.1 (CeCILL-2.1)": "CECILL-2.1", "Common Development and Distribution License 1.0 (CDDL-1.0)": "CDDL-1.0", "Common Public License": "CPL-1.0",
    "European Union Public Licence 1.0 (EUPL 1.0)": "EUPL-1.0", "European Union Public Licence 1.1 (EUPL 1.1)": "EUPL-1.1", "IBM Public License": "IPL-1.0", "Motosoto License": "Motosoto",
    "NASA Open Source Agreement v1.3 (NASA-1.3)": "NASA-1.3", "Nethack General Public License": "NGPL", "Nokia Open Source License": "Nokia", "Open Software License 3.0 (OSL-3.0)": "OSL-3.0",
    "Qt Public License (QPL)": "QPL-1.0", "Ricoh Source Code Public License": "RSCPL", "SIL Open Font License 1.1 (OFL-1.1)": "OFL-1.1", "Sleepycat License": "Sleepycat",
    "Sun Industry Standards Source License (SISSL)": "SISSL", "Sun Public License": "SPL-1.0",
    "MIT License": "MIT", "MIT No Attribution License (MIT-0)": "MIT-0", "ISC License (ISCL)": "ISC", "The Unlicense (Unlicense)": "Unlicense", "Zero-Clause BSD (0BSD)": "0BSD",
    "CC0 1.0 Universal (CC0 1.0) Public Domain Dedication": "CC0-1.0", "Boost Software License 1.0 (BSL-1.0)": "BSL-1.0", "Blue Oak Model License (BlueOak-1.0.0)": "BlueOak-1.0.0",
    "University of Illinois/NCSA Open Source License": "NCSA", "PostgreSQL License": "PostgreSQL", "zlib/libpng License": "Zlib",
    "Mozilla Public License 1.0 (MPL)": "MPL-1.0", "Mozilla Public License 1.1 (MPL 1.1)": "MPL-1.1", "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "Eclipse Public License 1.0 (EPL-1.0)": "EPL-1.0", "Eclipse Public License 2.0 (EPL-2.0)": "EPL-2.0", "European Union Public Licence 1.2 (EUPL 1.2)": "EUPL-1.2",
    "GNU General Public License v2 (GPLv2)": "GPL-2.0-only", "GNU General Public License v2 or later (GPLv2+)": "GPL-2.0-or-later",
    "GNU General Public License v3 (GPLv3)": "GPL-3.0-only", "GNU General Public License v3 or later (GPLv3+)": "GPL-3.0-or-later",
    "GNU Lesser General Public License v2 (LGPLv2)": "LGPL-2.0-only", "GNU Lesser General Public License v2 or later (LGPLv2+)": "LGPL-2.0-or-later",
    "GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0-only", "GNU Lesser General Public License v3 or later (LGPLv3+)": "LGPL-3.0-or-later",
    "GNU Affero General Public License v3": "AGPL-3.0-only", "GNU Affero General Public License v3 or later (AGPLv3+)": "AGPL-3.0-or-later",
}  # fmt: skip
# What people write in the free text for one licence, in lower case.
LICENCE_NAMES = {
    "mit license": "MIT", "the mit license": "MIT", "isc license": "ISC", "mozilla public license 2.0": "MPL-2.0",
    **dict.fromkeys(["apache 2.0", "apache license 2.0", "apache license, version 2.0", "apache-2.0 license"], "Apache-2.0"),
    **dict.fromkeys(["bsd 3-clause", "bsd 3-clause license", "bsd-3-clause license"], "BSD-3-Clause"),
    **dict.fromkeys(["bsd 2-clause", "bsd 2-clause license", "bsd-2-clause license"], "BSD-2-Clause"),
}  # fmt: skip


class _IndexNetwork(_Network):
    def _get(self, sock: socket.socket, scheme: str, host: str, port: int, path: str, end: float, tls: dict | None) -> Response:
        # ponytail: the same as in dast.py, where the user agent and the limit are constants. Parameters there would replace this.
        connection = http.client.HTTPSConnection(host, port, context=self.context)
        connection.sock = _TimedSocket(sock, end)
        connection.response_class = _FinalResponse
        connection.auto_open = 0
        connection.request("GET", path, headers={"User-Agent": "openaunt", "Accept": "application/json"})
        response = connection.getresponse()
        body = bytearray()
        while len(body) <= MAX_INDEX_BYTES and (chunk := response.read1(min(CHUNK, MAX_INDEX_BYTES + 1 - len(body)))):
            body += chunk
        return Response(response.status, [], bytes(body), len(body) > MAX_INDEX_BYTES, tls)


class _NotUsable(Exception):
    """The reason there is no answer about a package."""


@dataclass(frozen=True, slots=True)
class _Listed:
    """What the package index says about a package. The licence is that of `version`."""

    version: str
    licence: str | None
    licence_source: str | None
    # The final ones that are not yanked, the newest first, each with the versions of Python that it supports.
    releases: list[tuple[str, str | None]]
    is_yanked: bool
    # The versions of Python that `version` supports.
    python: str | None
    # The texts of the requirements of `version`, at most MAX_DECLARED, how many are left out, and why there are none if that is not certain.
    declared: list[str]
    declared_more: int = 0
    undeclared: str | None = None


def _index_text(text: Any) -> str:
    text = clean(" ".join(text[: 10 * MAX_LICENCE].split()), MAX_LICENCE).strip() if isinstance(text, str) else ""
    return "" if text.upper() == "UNKNOWN" else text


def _index_licence(info: dict) -> tuple[str | None, str | None]:
    """The licence, and which field it is from: "expression", "classifiers" or "text". With "classifiers+text" the classifier
    names a family of licences, and the text says which one of these it is."""
    if expression := _index_text(info.get("license_expression")):
        return expression, "expression"
    text = _index_text(info.get("license"))
    text = LICENCE_NAMES.get(text.lower(), text)
    classifiers = info.get("classifiers")
    parts = [c.split(" :: ") for c in (classifiers if isinstance(classifiers, list) else [])[:MAX_CLASSIFIERS] if isinstance(c, str)]
    names = list(dict.fromkeys(_index_text(part[-1]) for part in parts if part[0] == "License" and part[1:] not in ([], ["OSI Approved"])))
    names = [name for name in names if name]
    if len(names) == 1 and names[0] in FAMILIES and WORD.fullmatch(text) and text.upper().startswith(FAMILIES[names[0]][1]):
        return text, "classifiers+text"
    if names:
        licences = [CLASSIFIERS.get(name, name) for name in names]
        # They do not say whether all of them apply or one can be chosen, which is the same when all are permissive.
        return clean((" AND " if all(map(_is_permissive, licences)) else ", ").join(licences), MAX_LICENCE), "classifiers"
    return (text, "text") if text else (None, None)


def _final(version: str) -> str | None:
    """A version in its usual spelling. None for a pre-release, a local version or anything else that is no final release."""
    match = FINAL_RELEASE.fullmatch(version) if len(version) <= MAX_RELEASE else None
    if not match:
        return None
    epoch, release, number, post = match.groups()
    if int(epoch or 0):
        raise _NotUsable(HAS_EPOCH)
    return release if number is None and post is None else f"{release}.post{int(number or post or 0)}"


def _python_of(described: dict) -> str | None:
    python = described.get("requires_python")
    return python if isinstance(python, str) and len(python) <= MAX_PYTHON else None


def _releases(releases: Any) -> list[tuple[str, str | None]]:
    if not isinstance(releases, dict) or len(releases) > MAX_RELEASES:
        raise _NotUsable(MALFORMED_ANSWER)
    found = []
    for version, files in releases.items():
        file = next((f for f in files if isinstance(f, dict) and f.get("yanked") is False), None) if isinstance(files, list) else None
        if file and (final := _final(version)):
            found.append((final, _python_of(file)))
    return sorted(found, key=lambda release: _version_key(release[0]), reverse=True)


def _declared(data: dict, info: dict) -> tuple[list[str], int, str | None]:
    """The last three fields of _Listed."""
    rows = info.get("requires_dist")
    if rows is None:
        files = data.get("urls")
        kinds = [file.get("packagetype") for file in files if isinstance(file, dict)] if isinstance(files, list) else []
        # The index reads the metadata of a wheel. Without one, no requirements can also mean that they are not known.
        return [], 0, NO_METADATA if kinds and "bdist_wheel" not in kinds else None
    if not isinstance(rows, list):
        return [], 0, MALFORMED_ANSWER
    # One that is too long, or no text, stays one that cannot be read.
    return [row[: MAX_REQUIREMENT + 1] if isinstance(row, str) else "" for row in rows[:MAX_DECLARED]], max(0, len(rows) - MAX_DECLARED), None


def _is_same_version(one: str, other: str) -> bool:
    one, other = (_final(version) or version for version in (one, other))
    return one == other or ("+" not in one + other and _version_key(one) is not None and _version_key(one) == _version_key(other))


def _listed(body: bytes, name: str, version: str | None) -> _Listed:
    data = json.loads(body)
    info = data["info"]
    found, described = info["name"], info["version"]
    if not isinstance(found, str) or len(found) > MAX_NAME or _pypi_name(found) != name:
        raise _NotUsable("the package index answered about another package")
    if not isinstance(described, str) or len(described) > MAX_VERSION or not VERSION.fullmatch(described):
        raise _NotUsable(MALFORMED_ANSWER)
    if version and not _is_same_version(described, version):
        raise _NotUsable("the package index answered about another version")
    return _Listed(described, *_index_licence(info), [] if version else _releases(data["releases"]), info.get("yanked") is True, _python_of(info), *_declared(data, info))


class PackageIndex:
    """What the package index says about the Python packages of one scan. A scanner that gets one resolves requirements with it.

    All functions that share one also share its limits and its answers, so each request is sent once.
    Files in `excluded` are not read for it. `transport` is one as in dast.py, by default the network.
    """

    def __init__(self, transport: Transport | None = None, excluded: Collection[str] = ()) -> None:
        self.transport = transport or _IndexNetwork()
        self.excluded = excluded
        self.day = datetime.now(timezone.utc).date().isoformat()
        self.end: float | None = None
        self.requests = 0
        self.releases = 0
        self.declared = 0
        # By name and version, with None for all versions. A text is the reason there is none.
        self.answers: dict[tuple[str, str | None], _Listed | str] = {}
        self.chosen: dict[tuple, tuple[str | None, str | None]] = {}
        self.parsed: dict[tuple[str, str], tuple[list[_Need], str | None]] = {}
        # The requirements that _Walk can still look at, and what it found for each file.
        self.steps = MAX_FOLLOW_STEPS
        self.walks: dict[str, _Walk] = {}
        # For each file with only exact versions, whether packages are missing in it: see _judge().
        self.lacking: dict[str, bool | None] = {}
        # The numbers of all of these, see _numbers().
        self.followed: dict | None = None

    def ask(self, keys: Iterable[tuple[str, str | None]]) -> None:
        new = [key for key in dict.fromkeys(keys) if key not in self.answers]
        if new and self.end is None:
            self.end = time.monotonic() + INDEX_DEADLINE
        room = MAX_INDEX_PACKAGES - self.requests
        self.answers.update(dict.fromkeys(new[room:], TOO_MANY_PACKAGES))
        new = new[:room]
        self.requests += len(new)
        # The first one alone, so that the name of the host is looked up once, and the others use the address that was checked.
        for key in new[:1]:
            self._keep(key, self._answer(key))
        with ThreadPoolExecutor(MAX_IN_FLIGHT) as pool:
            for key, answer in zip(new[1:], pool.map(self._answer, new[1:])):
                self._keep(key, answer)

    def _keep(self, key: tuple[str, str | None], answer: _Listed | str) -> None:
        if isinstance(answer, _Listed):
            self.releases += len(answer.releases)
            self.declared += len(answer.declared)
            if self.declared > MAX_KEPT_DECLARED:
                answer = replace(answer, declared=[], declared_more=0, undeclared=TOO_MANY_KEPT)
        self.answers[key] = answer if self.releases <= MAX_KEPT_RELEASES else TOO_MANY_RELEASES

    def _answer(self, key: tuple[str, str | None]) -> _Listed | str:
        try:
            return _listed(self._get(*key), *key)
        except _NotUsable as err:
            return str(err)
        except Exception:
            return MALFORMED_ANSWER

    def _get(self, name: str, version: str | None) -> bytes:
        """All requests go through here, to INDEX_HOST only. No redirect is followed."""
        if not INDEX_NAME.fullmatch(name) or not (version is None or VERSION.fullmatch(version)):
            raise _NotUsable(IS_UNREADABLE)
        left = self.end - time.monotonic()
        if left <= 0:
            raise _NotUsable(TOO_LATE)
        path = f"/pypi/{name}/json" if version is None else f"/pypi/{name}/{urllib.parse.quote(version, safe='')}/json"
        try:
            response = self.transport("https", INDEX_HOST, 443, path, min(INDEX_TIMEOUT, left))
        except Exception as err:
            raise _NotUsable(f"the package index did not answer: {_network_problem(err)}") from None
        if response.error:
            raise _NotUsable(f"the package index did not answer: {clean(response.error, 200)}")
        if response.status in REDIRECTS:
            raise _NotUsable("the package index redirected the request, which is not followed")
        if response.status == 404:
            raise _NotUsable("the package index does not have it")
        if response.status != 200:
            raise _NotUsable(f"the package index answered with status {response.status}")
        if response.truncated or len(response.body) > MAX_INDEX_BYTES:
            raise _NotUsable(f"the answer of the package index is over {MAX_INDEX_BYTES // MEGABYTE} MB")
        return response.body

    def choose(self, name: str, *specifiers: str, python: str | None = None) -> tuple[str | None, str | None]:
        """The newest release that satisfies all specifiers and that one of the versions of Python can install, or else the reason there is none. After ask()."""
        key = name, specifiers, python
        if key not in self.chosen:
            self.chosen[key] = self._choose(*key)
        return self.chosen[key]

    def _choose(self, name: str, specifiers: tuple[str, ...], python: str | None) -> tuple[str | None, str | None]:
        answer = self.answers[name, None]
        if isinstance(answer, str):
            return None, answer
        if time.monotonic() > self.end:
            return None, TOO_LATE
        if not answer.releases:
            return None, "the package index has no final release of it that is not yanked"
        sets = [_terms(specifier) for specifier in specifiers]
        if None in sets:
            return None, IS_INCOMPARABLE
        matching = [(_version_key(version), version, supported) for version, supported in answer.releases]
        for term in dict.fromkeys(term for terms in sets for term in terms):
            if time.monotonic() > self.end:
                return None, TOO_LATE
            matching = [release for release in matching if _fits(release[0], *term)]
        if not matching:
            return None, NO_MATCH
        version = next((version for _, version, supported in matching if _can_run(supported, python)), None)
        return version, None if version else NO_PYTHON

    def about(self, name: str, version: str) -> _Listed | str | None:
        """The answer about one version, or the reason there is none. None when only a request for this version would tell."""
        answer = self.answers.get((name, version)) or self.answers.get((name, None))
        return None if isinstance(answer, _Listed) and not _is_same_version(answer.version, version) else answer

    def ask_about(self, versions: Iterable[tuple[str, str]]) -> None:
        self.ask([key for key in versions if not isinstance(self.about(*key), _Listed)])

    def licence(self, name: str, version: str) -> tuple[str | None, str | None] | str:
        """The licence and the field it is from, or the reason these are not known. After ask()."""
        answer = self.about(name, version)
        if answer is None:
            return "the answer of the package index has the licence of another version"
        return answer if isinstance(answer, str) else (answer.licence, answer.licence_source)

    def needs(self, name: str, version: str) -> tuple[list["_Need"], str | None]:
        """What this version declares that it needs, and why this is not all. After ask_about()."""
        if (name, version) not in self.parsed:
            answer = self.about(name, version)
            if isinstance(answer, _Listed):
                more = f"{TOO_MANY_DECLARED}, and it has {answer.declared_more} more" if answer.declared_more else None
                self.parsed[name, version] = list(map(_need, answer.declared)), answer.undeclared or more
            else:
                self.parsed[name, version] = [], answer or MALFORMED_ANSWER
        return self.parsed[name, version]


def _fits(key: tuple, operator: str, bound: str) -> bool | None:
    allowed = _is_allowed(key, operator, bound)
    if allowed and operator == ">":
        # In PEP 440, 1.7.post1 is not above 1.7.
        limit = _version_key(bound)
        return not (key[0] == limit[0] and key[2] != -1 and limit[2] == -1)
    return allowed


def _terms(specifier: str) -> list[tuple[str, str]] | None:
    """The operators and versions of a set of PEP 440 specifiers. None when one of them has a form that is not compared."""
    parts = [part for part in specifier.split(",") if part.strip()]
    matches = [SPECIFIER.fullmatch(part) for part in parts]
    if len(parts) > MAX_TERMS or len(specifier) > MAX_CONSTRAINT or not all(matches):
        return None
    terms = [match.groups() for match in matches]
    # Whether a bound can be compared does not depend on the version.
    return None if any(_fits(_version_key("1"), *term) is None for term in terms) else terms


# A repository can have thousands of requirements with the same marker, and packages thousands of releases for the same Python.
@lru_cache(maxsize=1024)
def _pythons(specifier: str | None) -> frozenset[str]:
    """The versions of Python in a `requires-python`. None of them when it is not clear."""
    terms = _terms(specifier or "")
    # A specifier can leave out the first patch releases of a minor version, or the later ones.
    return frozenset(minor for minor in PYTHONS if terms and any(all(_fits(_version_key(v), *term) for term in terms) for v in (minor, f"{minor}.99")))


def _can_run(supported: str | None, declared: str | None) -> bool:
    """Whether a release supports any version of Python that the project declares. True when that is not clear."""
    release, project = _pythons(supported), _pythons(declared)
    return not release or not project or not release.isdisjoint(project)


@lru_cache(maxsize=1024)
def _applies(marker: str, python: str | None) -> bool | None:
    """Whether a marker holds on every version of Python that the project declares. None when that is not clear."""
    match = PYTHON_MARKER.fullmatch(marker)
    held = {_fits(_version_key(minor), match[1], match[3]) for minor in _pythons(python)} if match else ()
    return next(iter(held)) if len(held) == 1 else None


@dataclass(frozen=True, slots=True)
class _Unpinned:
    """A requirement without an exact version."""

    text: str
    line: int
    dev: bool = False
    name: str | None = None
    specifier: str = ""
    marker_ignored: bool = False
    # Why it is not resolved.
    problem: str | None = None


# One for all of them, because a file can have millions.
OVER_LIMIT = _Unpinned("", 0, problem=TOO_MANY_REQUIREMENTS)


def _unpinned(text: str, line: int, dev: bool, python: str | None) -> _Unpinned:
    """Of a requirement as in PEP 508. In a requirements file, options can follow it."""
    text = _without_options(text)
    match = _named(text)
    if isinstance(match, str):
        # Without the text, because an address can have a password in it.
        return _Unpinned("", line, dev, problem=match)
    specifier = _specifier(match)
    applies = _applies(match[4], python) if match[4] else True
    problem = IS_INCOMPARABLE if _terms(specifier) is None else IS_EXCLUDED if applies is False else None
    return _Unpinned(clean(text, MAX_REQUIREMENT), line, dev, _pypi_name(match[1]), specifier, applies is None, problem)


def _without_options(text: str) -> str:
    return re.split(r"\s--", text[: MAX_REQUIREMENT + 1], maxsplit=1)[0].strip()


def _named(text: str) -> re.Match | str:
    """The match of NAMED, or the reason a requirement cannot be looked up."""
    match = NAMED.fullmatch(text) if len(text) <= MAX_REQUIREMENT else None
    if "@" in text.partition(";")[0] or text.startswith(".") or (not match and re.search(r"[/\\]", text)) or (match and ARCHIVE.search(match[1])):
        return IS_ELSEWHERE
    if not match or len(match[1]) > MAX_NAME or not PYPI_NAME.fullmatch(match[1]):
        return IS_UNREADABLE
    return match


def _specifier(match: re.Match) -> str:
    return match[3].strip().removeprefix("(").removesuffix(")").strip()


@dataclass(frozen=True, slots=True)
class _Lines:
    """What a requirements or constraints file, or the lists of a pyproject.toml, say."""

    # Those without an exact version, and the editable ones.
    unpinned: list[_Unpinned] = field(default_factory=list)
    pinned: list[Package] = field(default_factory=list)
    # The requirements of these, as _without_options() leaves them, at most MAX_ENTRIES.
    pins: list[tuple[Package, str]] = field(default_factory=list)
    # As they are written, so they can lead anywhere.
    includes: list[str] = field(default_factory=list)
    # Those of `includes` that ask for nothing.
    constraints: set[str] = field(default_factory=set)
    # The names of packages with a source of their own.
    elsewhere: set[str] = field(default_factory=set)
    has_other_index: bool = False

    def add_pin(self, package: Package, text: str) -> None:
        self.pinned.append(package)
        if len(self.pins) < MAX_ENTRIES:
            self.pins.append((package, _without_options(text)))


def _requirement_lines(text: str, python: str | None) -> _Lines:
    lines, has_other_index = _Lines(), False
    for number, line in _logical_lines(text):
        entry = None
        if line.startswith("-"):
            has_other_index = has_other_index or _names_other_index(line)
            if include := INCLUDE.match(line):
                lines.includes.append(include[1])
                if line.startswith(("-c", "--c")):
                    lines.constraints.add(include[1])
            entry = _Unpinned("", number, problem=IS_EDITABLE) if EDITABLE.match(line) else None
        elif pin := PINNED.fullmatch(line):
            if package := _package("PyPI", pin[1], pin[2], number):
                lines.add_pin(package, line)
        elif line:
            entry = _unpinned(line, number, False, python) if len(lines.unpinned) < MAX_ENTRIES else OVER_LIMIT
        if entry and len(lines.unpinned) >= MAX_ENTRIES:
            lines.unpinned.append(OVER_LIMIT)
        elif entry:
            lines.unpinned.append(entry)
            if entry.problem in (IS_EDITABLE, IS_ELSEWHERE) and (source := OWN_SOURCE.match(line)):
                lines.elsewhere.add(_pypi_name(source[1] or source[2]))
    return replace(lines, has_other_index=has_other_index)


def _names_other_index(line: str) -> bool:
    """Whether a line of options says that packages can come from elsewhere. pip accepts shortened names, so any option that is not known counts."""
    words = line.replace("=", " ").split()
    for word, value in zip(words, [*words[1:], ""]):
        if word in INDEX_OPTIONS:
            if not _is_pypi(value.strip("\"'")):
                return True
        # The short ones can have their value right after them.
        elif OPTION.match(word) and word not in HARMLESS_OPTIONS and word[:2] not in ("-r", "-c", "-e"):
            return True
    return False


def _listed_requirements(manifest: dict) -> _Lines:
    """The lists of a pyproject.toml."""
    lines = _Lines()
    for text, line, dev in manifest["listed"]:
        pin = PINNED.fullmatch(text.strip())
        package = _package("PyPI", pin[1], pin[2], line, dev=dev, relation="direct") if pin else None
        if package:
            lines.add_pin(package, text)
            continue
        entry = _unpinned(text, line, dev, manifest["python"])
        lines.unpinned.append(entry)
        if entry.problem == IS_ELSEWHERE and (source := OWN_SOURCE.match(text.strip())):
            lines.elsewhere.add(_pypi_name(source[1] or source[2]))
    return lines


def _other_lock(text: str) -> dict:
    """The names and exact versions in a pdm.lock or a pylock.toml, and where its packages are from. Runs in the parser process."""
    data = tomllib.loads(text.replace("\r\n", "\n"))
    rows = [*data.get("package", []), *data.get("packages", [])]
    return {
        "pins": [[_pypi_name(row["name"]), row["version"]] for row in rows if isinstance(row.get("version"), str)],
        "elsewhere": [_pypi_name(row["name"]) for row in rows if row.keys() & {"git", "hg", "svn", "path", "url", "vcs", "directory", "archive"}],
        "otherIndex": any(_is_other_index(row.get("index")) for row in rows),
    }


@dataclass(slots=True)
class _Repository:
    """What the files of a repository say about the versions of Python packages and where these come from."""

    # The first file that names a package index which is not the public one, or that has settings which can do so.
    other_index: str | None = None
    # The names of its own projects, and of packages with a source of their own.
    own: set[str] = field(default_factory=set)
    elsewhere: set[str] = field(default_factory=set)
    # The exact versions by name, in the order in which they were found, in all files but those that a person wrote.
    pins: dict[str, dict[str, None]] = field(default_factory=dict)
    # Those of each manifest and requirements file. The ones that a person wrote have an environment of their own.
    own_pins: dict[str, dict[str, dict[str, None]]] = field(default_factory=dict)
    # The requirements files that a person wrote, and those of which nothing shows whether they have the whole set of packages.
    by_hand: set[str] = field(default_factory=set)
    unclear: set[str] = field(default_factory=set)
    # Folders with a file that could not be read.
    broken: set[str] = field(default_factory=set)
    # By folder, the versions of Python that the project there declares.
    pythons: dict[str, str | None] = field(default_factory=dict)
    # By folder, the version in its .python-version, as its minor version and the rest.
    python_files: dict[str, tuple[str, str]] = field(default_factory=dict)
    # Folders with a lock file, which has the whole set of packages.
    locked: set[str] = field(default_factory=set)
    lines: dict[str, _Lines] = field(default_factory=dict)
    # The files whose requirements are to be resolved.
    wanted: list[str] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    _named: dict[str, dict[str, list[_Unpinned]]] = field(default_factory=dict)
    # What included() and together() found.
    _included: dict[str, list[str] | None] = field(default_factory=dict)
    _together: dict[tuple[str, str], "_Together"] = field(default_factory=dict)

    def pin(self, name: str, version: str) -> None:
        self.pins.setdefault(name, {})[version] = None

    def pin_in(self, file: str, name: str, version: str) -> None:
        self.own_pins.setdefault(file, {}).setdefault(name, {})[version] = None

    def pins_for(self, file: str, name: str) -> dict[str, None]:
        """The exact versions that count for a requirement in a file: those there and in what it includes, or else in the files with whole sets and constraints."""
        own = {version: None for f in self.included(file) or [file] for version in self.own_pins.get(f, {}).get(name, {})}
        return own or self.pins.get(name, {})

    def add_lines(self, file: str, lines: _Lines) -> None:
        self.lines[file] = lines
        self.elsewhere |= lines.elsewhere
        named = self._named[file] = {}
        for entry in lines.unpinned:
            named.setdefault(entry.name, []).append(entry)
        for package in lines.pinned:
            self.pin_in(file, package.name, package.version)

    def included(self, file: str) -> list[str] | None:
        """A file with all that it includes, also as constraints. None when a file that can have a version was not read."""
        if file not in self._included:
            # A lock file above can be that of a workspace.
            is_told = self.broken.isdisjoint(_folders(file))
            self._included[file] = self._include(file) if is_told else None
        return self._included[file]

    def _include(self, file: str) -> list[str] | None:
        found = [file]
        for including in found:
            for path in dict.fromkeys(_included_path(including, path) for path in self.lines[including].includes):
                if path not in self.lines or len(found) > MAX_INCLUDES:
                    return None
                if path not in found:
                    found.append(path)
        return found

    def installed_with(self, file: str) -> list[str]:
        """A file with the ones that it includes, except as constraints. After included() found all of these."""
        found = [file]
        for including in found:
            lines = self.lines[including]
            found += dict.fromkeys(path for path in (_included_path(including, path) for path in lines.includes if path not in lines.constraints) if path not in found)
        return found

    def together(self, file: str, name: str) -> "_Together":
        """What a file and those that it includes say about one package."""
        if (file, name) not in self._together:
            files = self.included(file)
            entries = [entry for f in files or [] for entry in self._named[f].get(name, []) if entry.problem != IS_EXCLUDED]
            specifiers = tuple(dict.fromkeys(entry.specifier for entry in entries if entry.specifier and not entry.marker_ignored))
            is_comparable = not any(entry.problem for entry in entries) and len(specifiers) <= MAX_TERMS
            self._together[file, name] = _Together(specifiers, any(entry.marker_ignored for entry in entries), IS_UNTOLD if files is None else None if is_comparable else IS_INCOMPARABLE)
        return self._together[file, name]


@dataclass(frozen=True, slots=True)
class _Together:
    # Of the requirements that hold in every environment.
    specifiers: tuple[str, ...]
    # Whether there are also others.
    has_markers: bool
    problem: str | None


def _folders(file: str) -> Iterator[str]:
    """The folder of a file and those above it."""
    while file:
        file = file.rpartition("/")[0]
        yield file


def _included_path(file: str, path: str) -> str:
    # An address or a path out of the repository then has no file.
    return posixpath.normpath(posixpath.join(file.rpartition("/")[0], path.strip("\"'").replace("\\", "/")))


def _read_locks_and_manifests(repository: _Repository, root: str, files: dict[str, list[Package]], graphs: dict[str, _Graph], index: PackageIndex, parser: LockReader) -> None:
    def kind(file: str) -> str:
        return file.rpartition("/")[2].lower()

    def is_wanted(file: str) -> bool:
        return kind(file) in (*INDEX_FILES, *PYTHON_LOCKS, "pipfile.lock", "pipfile", "pyproject.toml", ".python-version") or OTHER_LOCK.fullmatch(kind(file)) is not None

    for file, reason, text in tracked_texts(root, is_wanted, MAX_LOCK_BYTES):
        folder, is_vendored = file.rpartition("/")[0], VENDORED.search(file)
        is_read_elsewhere = kind(file) in (*PYTHON_LOCKS, "pipfile.lock")
        try:
            has_other_index = kind(file) in INDEX_FILES
            if has_other_index:
                continue
            if kind(file) == ".python-version":
                # The first version is the one that is used.
                if not is_vendored and (version := PYTHON_FILE.search(text[:1000])):
                    repository.python_files[folder] = version[1], version[2] or ""
                continue
            if is_read_elsewhere:
                # Also of one that is broken otherwise.
                pattern = PIPENV_INDEX if kind(file) == "pipfile.lock" else LOCKED_INDEX
                has_other_index = any(not _is_pypi(next(filter(None, match.groups()), "")) for match in pattern.finditer(text))
            if reason or (is_read_elsewhere and file not in files and not is_vendored):
                raise ParserError(reason or "malformed")
            if not is_vendored and (is_read_elsewhere or OTHER_LOCK.fullmatch(kind(file))):
                repository.locked.add(folder)
            if is_read_elsewhere:
                continue
            if kind(file) not in ("pipfile", "pyproject.toml"):
                found = parser.once("other lock", file, lambda: parser.run(_other_lock, text))
            else:
                found = _read_manifest(file, text, parser)
            has_other_index = found["otherIndex"]
            if is_vendored:
                continue
            repository.elsewhere.update(found["elsewhere"])
            for name, version in found["pins"]:
                if kind(file) in ("pipfile", "pyproject.toml"):
                    repository.pin_in(file, name, version)
                else:
                    repository.pin(name, version)
            if kind(file) == "pyproject.toml":
                _add_pyproject(repository, file, found, graphs, index, parser)
        except Exception as err:
            if not is_vendored:
                repository.broken.add(folder)
                # The scanner of lock files says so of the others.
                if not is_read_elsewhere and file not in index.excluded:
                    repository.skipped.append({"path": file, "reason": str(err) if isinstance(err, ParserError) else "malformed"})
        finally:
            repository.other_index = repository.other_index or (file if has_other_index else None)


def _add_pyproject(repository: _Repository, file: str, manifest: dict, graphs: dict[str, _Graph], index: PackageIndex, parser: LockReader) -> None:
    repository.pythons[file.rpartition("/")[0]] = manifest["python"]
    repository.own |= {manifest["name"]} - {""}
    if _is_locked(file, manifest["name"], graphs, parser):
        return
    repository.add_lines(file, parser.once("lines", file, lambda: _listed_requirements(manifest)))
    if file in index.excluded:
        return
    repository.wanted.append(file)
    if manifest["more"]:
        repository.skipped.append({"path": file, "reason": _more_entries(manifest["more"])})
    if manifest["inTables"]:
        repository.skipped.append({"path": file, "reason": f"{manifest['inTables']} requirement(s) in the tables of Poetry were not resolved, because their constraints have a form of their own"})


def _is_own_environment(file: str, lines: _Lines, graphs: dict[str, _Graph]) -> bool:
    """Whether a person wrote this requirements file, as far as that can be told, so that its versions are not those of other files."""
    if file in graphs:
        return graphs[file].basis == BY_HAND
    return "constraint" not in file.rpartition("/")[2] and any(entry.name for entry in lines.unpinned)


def _read_requirement_files(repository: _Repository, root: str, files: dict[str, list[Package]], graphs: dict[str, _Graph], index: PackageIndex, parser: LockReader) -> None:
    """Those with a usual name, and what they include."""
    names = {file for file in files if _parser(file) is _requirements}
    seen: set[str] = set()
    for number in range(MAX_ROUNDS):
        for file, reason, text in tracked_texts(root, lambda name: name in names or (number == 0 and REQUIREMENT_FILE.search(name) is not None), MAX_LOCK_BYTES):
            seen.add(file)
            folder = file.rpartition("/")[0]
            try:
                if reason:
                    raise ParserError(reason)
                lines = parser.once("lines", file, lambda: _requirement_lines(text, repository.pythons.get(folder)))
            except Exception as err:
                if not VENDORED.search(file):
                    repository.broken.add(folder)
                    repository.skipped.append({"path": file, "reason": str(err) if isinstance(err, ParserError) else "malformed"})
                continue
            if lines.has_other_index:
                repository.other_index = repository.other_index or file
            if VENDORED.search(file):
                continue
            repository.add_lines(file, lines)
            if _is_own_environment(file, lines, graphs):
                repository.by_hand.add(file)
            # A constraint asks for nothing.
            if file in files and file not in index.excluded and "constraint" not in file.rpartition("/")[2]:
                repository.wanted.append(file)
        names = {_included_path(file, path) for file, lines in repository.lines.items() for path in lines.includes} - seen
        if not names:
            break


def _is_locked(file: str, name: str, graphs: dict[str, _Graph], parser: LockReader) -> bool:
    """Whether a lock file has the versions for the pyproject.toml of the project `name`: one next to it, or a uv.lock above it that has the project as a member."""
    if any(posixpath.join(file.rpartition("/")[0], lock) in graphs for lock in PYTHON_LOCKS):
        return True
    for folder in _folders(file):
        lock = posixpath.join(folder, "uv.lock")
        if lock in graphs and name in parser.once("members", lock, lambda: {graphs[lock].nodes[node][0] for node in graphs[lock].unsure}):
            return True
    return False


def _read_repository(root: str, files: dict[str, list[Package]], graphs: dict[str, _Graph], index: PackageIndex, parser: LockReader) -> _Repository:
    """Also reads the excluded files, and what vendored ones say about a package index."""
    repository = _Repository()
    _read_locks_and_manifests(repository, root, files, graphs, index, parser)
    _read_requirement_files(repository, root, files, graphs, index, parser)
    listed = [(file, package) for file, packages in files.items() if not VENDORED.search(file) for package in packages if package.ecosystem == "PyPI"]
    repository.elsewhere |= {package.name for _, package in listed if not package.public}
    _judge(repository, files, graphs, index)
    for file, lines in repository.lines.items():
        if file not in repository.by_hand and not file.endswith("pyproject.toml"):
            for package in lines.pinned:
                repository.pin(package.name, package.version)
    for file, package in listed:
        if file not in repository.by_hand:
            repository.pin(package.name, package.version)
    return repository


def _has_only_pins(file: str, graphs: dict[str, _Graph], packages: list[Package]) -> bool:
    """Whether each requirement of a requirements file has an exact version, and nothing in it shows that a tool wrote it. Not when a lock file is next to it."""
    graph, folder = graphs.get(file), file.rpartition("/")[0]
    if not packages or not graph or _parser(file) is not _requirements or graph.is_by_tool or graph.basis or "constraint" in file.rpartition("/")[2] or VENDORED.search(file):
        return False
    return not any(posixpath.join(folder, lock) in graphs for lock in (*PYTHON_LOCKS, "Pipfile.lock"))


def not_judged(files: dict[str, list[Package]], graphs: dict[str, _Graph]) -> list[dict]:
    """The notes about these files when the package index is not asked."""
    return [{"path": file, "reason": NOT_JUDGED} for file, packages in files.items() if _has_only_pins(file, graphs, packages)]


def _judge(repository: _Repository, files: dict[str, list[Package]], graphs: dict[str, _Graph], index: PackageIndex) -> None:
    """Find out which files with only exact versions do not have all that their packages need, so that these are no lists of what a tool installed."""
    if repository.other_index:
        return
    whole = _whole_sets(files, graphs)
    for file in repository.wanted:
        if not _has_only_pins(file, graphs, files.get(file, [])) or file.rpartition("/")[0] in repository.locked or repository.included(file) is None:
            continue
        if file not in index.lacking:
            index.lacking[file] = _is_lacking(repository, index, file, list(islice(_roots(repository, files, {}, whole, file), MAX_REQUIREMENTS)))
        if index.lacking[file]:
            repository.by_hand.add(file)
        elif index.lacking[file] is None:
            repository.unclear.add(file)


def _is_lacking(repository: _Repository, index: PackageIndex, file: str, roots: "list[_Root]") -> bool | None:
    """Whether a package needs one that neither the file nor what it includes names. None when that is not certain."""
    variables, is_certain = _target(repository, file).variables, True
    # Those that are from elsewhere can be there in a line without a name.
    names = {name for place in repository.installed_with(file) for name in (*repository.own_pins.get(place, {}), *(entry.name for entry in repository.lines[place].unpinned))} | repository.own | repository.elsewhere
    extras: dict[str, set[str]] = {}
    versions: dict[str, str] = {}
    for root in roots:
        need = _need(root.text)
        if root.is_open and need.holds(variables, [""]) is not False:
            versions.setdefault(root.package.name, root.package.version)
            extras.setdefault(root.package.name, {""}).update(need.extras)
    index.ask_about(versions.items())
    waiting = deque(versions)
    while waiting:
        name = waiting.popleft()
        needs, problem = index.needs(name, versions[name])
        is_certain = is_certain and not problem
        for need in needs:
            index.steps -= len(extras[name]) if need.is_for_extra else 1
            if index.steps <= 0:
                return None
            holds = need.holds(variables, extras[name])
            if holds is False:
                continue
            if holds and need.name and need.name not in names:
                return True
            is_certain = is_certain and holds is True and need.name in names
            if need.name in versions and (new := set(need.extras) - extras[need.name]) and len(extras[need.name]) + len(new) <= MAX_EXTRAS:
                extras[need.name] |= new
                waiting.append(need.name)
    return False if is_certain else None


def _source_problem(repository: _Repository, name: str) -> str | None:
    """Why a package is not to be looked up at the package index."""
    if repository.other_index:
        return OTHER_INDEX.format(clean(repository.other_index, 100))
    return IS_PROJECT if name in repository.own else IS_PRIVATE if name in repository.elsewhere else None


def _joined(repository: _Repository, file: str, entry: _Unpinned) -> _Unpinned:
    """A requirement with what the others for the same package in its file and in the included ones add to it."""
    others = repository.together(file, entry.name)
    # Two for different environments do not hold together, so at most one of those is in it: this one.
    specifiers = dict.fromkeys(filter(None, (entry.specifier, *others.specifiers)))
    return replace(entry, specifier=",".join(specifiers), marker_ignored=others.has_markers, problem=others.problem)


def _named_in(file: str, graphs: dict[str, _Graph]) -> dict:
    """How the project depends on a package that a line of this file names without a version: as on the pinned ones there."""
    if file.endswith("pyproject.toml"):
        return {"relation": "direct"}
    basis = graphs[file].basis if file in graphs else None
    return {"relation": "direct", "relation_basis": basis} if basis else {}


def _to_resolve(
    repository: _Repository, files: dict[str, list[Package]], graphs: dict[str, _Graph], excluded: Collection[str], left_out: dict[tuple[str, str], list[str]]
) -> list[tuple[str, _Unpinned]]:
    """The requirements that need the package index, joined with the others for the same package. Adds to `files` the packages with an exact version."""
    for file in repository.wanted:
        packages = files.setdefault(file, [])
        for package in repository.lines[file].pinned if file.endswith("pyproject.toml") else []:
            if problem := _source_problem(repository, package.name):
                left_out.setdefault((file, problem), []).append(package.name)
            else:
                packages.append(package)
    names = {file: {package.name for package in packages if package.ecosystem == "PyPI"} for file, packages in files.items() if file not in excluded and not VENDORED.search(file)}
    shared = set().union(*(found for file, found in names.items() if file in graphs and file not in repository.by_hand))
    found: list[tuple[str, _Unpinned]] = []
    joined: dict[tuple[str, _Unpinned], _Unpinned] = {}
    for file in repository.wanted:
        listed = shared.union(*(names.get(f, ()) for f in repository.included(file) or [file]))
        for entry in repository.lines[file].unpinned:
            problem, versions = entry.problem or _source_problem(repository, entry.name), repository.pins_for(file, entry.name)
            if not problem and entry.name in listed:
                problem = IS_PINNED
            elif not problem and versions:
                package = _package("PyPI", entry.name, next(iter(versions)), entry.line, dev=entry.dev, **_named_in(file, graphs))
                if len(versions) == 1 and package:
                    files[file].append(package)
                    continue
                problem = IS_PINNED_TWICE
            elif not problem and len(found) >= MAX_REQUIREMENTS:
                problem = TOO_MANY_REQUIREMENTS
            elif not problem:
                # Many lines can be the same but for their number.
                key = file, replace(entry, line=0)
                joined[key] = joined.get(key) or _joined(repository, file, entry)
                problem = joined[key].problem
            if problem:
                left_out.setdefault((file, problem), []).append(entry.name or "")
            else:
                found.append((file, replace(joined[key], line=entry.line)))
    return found


def _some(names: Iterable[str]) -> str:
    names = list(dict.fromkeys(filter(None, names)))
    more = f" and {len(names) - MAX_NAMED} more" if len(names) > MAX_NAMED else ""
    return f": {', '.join(clean(name, 80) for name in names[:MAX_NAMED])}{more}" if names else ""


# What the packages of a project need


@dataclass(frozen=True, slots=True)
class _Target:
    """The environment for which requirements are followed: CPython on 64-bit Linux."""

    # The minor version, and the patch release if a file has that.
    python: str
    patch: str
    # Where the version is from.
    basis: str

    def __str__(self) -> str:
        return f"CPython {self.python}{self.patch} on Linux, 64-bit ({MACHINE})"

    @property
    def specifier(self) -> str:
        return f"=={self.python}.*"

    @property
    def variables(self) -> dict[str, str]:
        # Without a patch release it is the newest one, which is above all that a marker can name.
        return {
            "python_version": self.python, "python_full_version": self.python + (self.patch or ".99"), "sys_platform": "linux", "platform_system": "Linux", "os_name": "posix",
            "platform_machine": MACHINE, "implementation_name": "cpython", "platform_python_implementation": "CPython", "python_implementation": "CPython",
        }  # fmt: skip


def _target(repository: _Repository, file: str) -> _Target:
    """What the nearest files in the folder of `file` and those above declare. A version that `requires-python` does not allow gives way to the nearest one that it does."""
    folders = list(_folders(file))
    place = next((folder for folder in folders if folder in repository.python_files), None)
    python, patch = (DEFAULT_PYTHON, "") if place is None else repository.python_files[place]
    declaring = next((folder for folder in folders if _pythons(repository.pythons.get(folder))), None)
    allowed = _pythons(None if declaring is None else repository.pythons[declaring])
    if allowed and python not in allowed:
        ordered = [minor for minor in PYTHONS if minor in allowed]
        below = [minor for minor in ordered if _version_key(minor) < _version_key(python)]
        return _Target(below[-1] if below else ordered[0], "", f"the nearest to {python} that {clean(posixpath.join(declaring, 'pyproject.toml'), 200)} allows")
    if place is not None:
        return _Target(python, patch, f"from {clean(posixpath.join(place, '.python-version'), 200)}")
    return _Target(python, "", "default: no version declared in the project's dependency files" if declaring is None else f"default, which {clean(posixpath.join(declaring, 'pyproject.toml'), 200)} allows")


# A marker is ("and" or "or", list of markers), (left, operator, right) as they are written, or None when it cannot be read.
Marker = tuple | None
FLIPPED = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "~=": "?"}


def _marker(text: str) -> Marker:
    tokens, end = [], 0
    while match := MARKER_TOKEN.match(text, end):
        tokens.append(match[1])
        end = match.end()
    if end < len(text) or not tokens:
        return None
    # From the end, because that is where a list can be shortened.
    tokens.reverse()
    try:
        marker = _choices(tokens, 0)
    except (IndexError, ValueError):
        return None
    return None if tokens else marker


def _choices(tokens: list[str], depth: int, word: str = "or") -> Marker:
    """Markers with `word` between them. Those of an "or" are ones with "and"."""

    def one() -> Marker:
        return _choices(tokens, depth, "and") if word == "or" else _comparison(tokens, depth)

    found = [one()]
    while tokens and tokens[-1] == word:
        tokens.pop()
        found.append(one())
    return found[0] if len(found) == 1 else (word, found)


def _comparison(tokens: list[str], depth: int) -> Marker:
    left = tokens.pop()
    if left == "(":
        if depth >= MAX_NESTING:
            raise ValueError("too deep")
        inside = _choices(tokens, depth + 1)
        if tokens.pop() != ")":
            raise ValueError("no closing parenthesis")
        return inside
    operator = tokens.pop()
    if operator == "not":
        operator = f"not {tokens.pop()}"
    right = tokens.pop()
    if operator not in ("===", "==", "!=", "<=", ">=", "~=", "<", ">", "in", "not in") or any(side in ("(", ")", "and", "or", "in", "not") or side[0] in "=!<>~" for side in (left, right)):
        raise ValueError("not a comparison")
    return left, operator, right


def _holds(marker: Marker, variables: dict[str, str]) -> bool | None:
    """Whether a marker holds. None when that depends on a part that cannot be evaluated."""
    if marker is None:
        return None
    if marker[0] in ("and", "or"):
        held = {_holds(part, variables) for part in marker[1]}
        settled = marker[0] == "or"
        return settled if settled in held else None if None in held else not settled
    return _compare(*marker, variables)


def _compare(left: str, operator: str, right: str, variables: dict[str, str]) -> bool | None:
    is_text = [side[0] in "\"'" for side in (left, right)]
    # Older metadata has names such as os.name.
    name = (right if is_text[0] else left).replace(".", "_")
    value, text = variables.get(name), (left if is_text[0] else right)[1:-1]
    if is_text[0] == is_text[1] or value is None:
        return None
    if operator in ("in", "not in"):
        if name == "python_full_version":
            return None
        # No extra is in no list of extras.
        is_in = value != "" and (text in value if is_text[0] else value in text)
        return is_in == (operator == "in")
    if is_text[0]:
        operator = FLIPPED.get(operator, operator)
    if name in ("python_version", "python_full_version"):
        terms = _terms(f"{'==' if operator == '===' else operator}{text}")
        return _fits(_version_key(value), *terms[0]) if terms and len(terms) == 1 else None
    if operator not in ("===", "==", "!="):
        return None
    if name == "extra":
        text = _pypi_name(text)
    return (value == text) != (operator == "!=")


@dataclass(frozen=True, slots=True)
class _Need:
    """A requirement as in PEP 508, in the metadata of a package or in a file of the project."""

    text: str
    name: str = ""
    specifier: str = ""
    extras: tuple[str, ...] = ()
    # True without one.
    marker: Marker | bool = True
    is_for_extra: bool = False
    # Why it cannot be followed.
    problem: str | None = None

    def holds(self, variables: dict[str, str], extras: Iterable[str]) -> bool | None:
        """Whether it does with any of the extras, of which "" is none."""
        if self.marker is True:
            return True
        held = {_holds(self.marker, {**variables, "extra": extra}) for extra in extras}
        return True if True in held else None if None in held else False


@lru_cache(maxsize=4096)
def _need(text: str) -> _Need:
    # The specifier or the marker can be in what was cut off.
    text, match = text.strip(), _named(text.strip()) if len(text) <= MAX_REQUIREMENT else IS_UNREADABLE
    if isinstance(match, str):
        source = OWN_SOURCE.match(text) if match == IS_ELSEWHERE else None
        # An address can have a semicolon, but then no white space next to it.
        parts = re.split(r"\s;|;\s", text, maxsplit=1)
        name, written = _pypi_name((source and source[1]) or ""), parts[1] if len(parts) == 2 and match == IS_ELSEWHERE else None
        return _Need("", name[:MAX_NAME], marker=True if written is None else _marker(written), is_for_extra="extra" in (written or ""), problem=match)
    specifier = _specifier(match)
    extras = dict.fromkeys(_pypi_name(extra) for extra in map(str.strip, (match[2] or "").split(",")) if PYPI_NAME.fullmatch(extra))
    problem = IS_INCOMPARABLE if _terms(specifier) is None else None
    return _Need(clean(text, MAX_SHOWN_REQUIREMENT), _pypi_name(match[1]), specifier, tuple(extras), _marker(match[4]) if match[4] else True, "extra" in (match[4] or ""), problem)


@dataclass(slots=True)
class _Step:
    """A package on the way, with the version that was decided for it. That is "" when no version satisfies all requirements."""

    name: str
    version: str
    # The number of requirements between it and the project.
    depth: int
    # Its number in the graph.
    node: int
    # Those it was required with, of which "" is the package itself. Empty when what it needs is not followed.
    extras: set[str] = field(default_factory=set)
    # The numbers of its requirements that were followed.
    followed: set[int] = field(default_factory=set)
    resolved: dict | None = None
    # The requirements that its version does not satisfy, with who has them.
    conflicts: dict[tuple[str, str], None] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class _Root:
    """A package that a file of the project names."""

    package: Package
    text: str
    # Whether this is the file that is followed, and not one that it includes.
    is_own: bool
    # Whether what it needs is to be followed.
    is_open: bool


class _Walk:
    """What the packages that one file of a project names need, level by level, as the package index declares it.

    The version of a package is decided once, after all requirements for it at the level where it first appears are known, and
    is not changed by later ones: there is no backtracking. A requirement that the version does not satisfy is a conflict.
    """

    def __init__(self, repository: _Repository, index: PackageIndex, file: str, roots: Iterable[_Root]) -> None:
        self.repository, self.index, self.file = repository, index, file
        self.roots = list(islice(roots, max(0, min(MAX_REQUIREMENTS, index.steps))))
        index.steps -= len(self.roots)
        self.target = _target(repository, file)
        self.variables = self.target.variables
        self.graph = _Graph(direct=set())
        self.steps: dict[str, _Step] = {}
        # What the project names with this version for other environments.
        self.elsewhere: set[tuple[str, str]] = set()
        # By reason, the names of the packages that were not followed.
        self.left: dict[str, list[str]] = {}
        # As in the result for all packages, see _related().
        self.origins: dict[Node, dict] = {}
        self.dev: set[int] = set()
        for root in self.roots:
            self._start(root)
        if next(iter(roots), None):
            self._leave(NOT_FOLLOWED.format(TOO_MANY_REQUIREMENTS), "")
        level = [(step, set(step.extras)) for step in self.steps.values() if step.extras]
        while level:
            level = self._next(level)
        self._finish()

    def _leave(self, reason: str, name: str) -> None:
        self.left.setdefault(reason, []).append(name)

    def _start(self, root: _Root) -> None:
        need = _need(root.text)
        package = root.package
        if need.holds(self.variables, [""]) is False:
            self.elsewhere.add((package.name, package.version))
            return
        step = self.steps.get(package.name)
        if not step:
            step = self.steps[package.name] = self._step(package.name, package.version, 0)
        if step.version == package.version:
            if root.is_own:
                self.graph.direct.add(step.node)
            if root.is_open:
                self._add_extras(step, need.extras)

    def _step(self, name: str, version: str, depth: int) -> _Step:
        return _Step(name, version, depth, self.graph.add(name, version, True))

    def _add_extras(self, step: _Step, extras: Iterable[str]) -> set[str]:
        """The ones that are new."""
        new = {"", *extras} - step.extras
        if len(step.extras) + len(new) > MAX_EXTRAS:
            self._leave(TOO_MANY_EXTRAS, step.name)
            new = {""} - step.extras
        step.extras |= new
        return new

    def _next(self, level: list[tuple[_Step, set[str]]]) -> list[tuple[_Step, set[str]]]:
        self.index.ask_about((step.name, step.version) for step, _ in level)
        following: list[tuple[_Step, set[str]]] = []
        asked: dict[str, list[tuple[_Need, _Step]]] = {}
        for step, extras in level:
            for need in self._needed(step, extras):
                known = self.steps.get(need.name)
                if not known:
                    asked.setdefault(need.name, []).append((need, step))
                elif new := self._add_requirement(known, need, step):
                    following.append((known, new))
        self.index.ask([(name, _exact(requests)) for name, requests in asked.items() if not self._is_left(name, requests) and not self._pinned(name)])
        for name, requests in asked.items():
            if step := self._decided(name, requests):
                self.steps[name] = step
                for need, by in requests:
                    self._add_requirement(step, need, by)
                if step.version:
                    following.append((step, set(step.extras)))
        return following

    def _needed(self, step: _Step, extras: set[str]) -> Iterator[_Need]:
        needs, problem = self.index.needs(step.name, step.version)
        if problem and "" in extras:
            self._leave(NOT_FOLLOWED.format(problem), f"{step.name} {step.version}")
        for number, need in enumerate(needs):
            if number in step.followed or ("" not in extras and not need.is_for_extra):
                continue
            if self.index.steps <= 0:
                self._leave(NOT_FOLLOWED.format(TOO_MANY_STEPS), f"{step.name} {step.version}")
                return
            # Each extra is an evaluation.
            self.index.steps -= len(extras) if need.is_for_extra else 1
            if need.holds(self.variables, extras if need.is_for_extra else [""]) is False:
                continue
            step.followed.add(number)
            if need.problem:
                self._leave(OF_ANOTHER.format(need.problem), need.name)
            else:
                yield need

    def _add_requirement(self, step: _Step, need: _Need, by: _Step) -> set[str]:
        """Note that `by` has a requirement for a package that has a version. Gives the extras that are new, if what it needs is followed."""
        if step is not by:
            self.graph.link(by.node, step.node)
        if step.version and _satisfied(step.version, need.specifier) is False:
            step.conflicts[need.text, f"{by.name} {by.version}"] = None
        if step.resolved and need.holds(self.variables, by.extras) is None:
            step.resolved["markerIgnored"] = True
        # Of a package that the project names, but whose needs are in a lock file, and of one without a version.
        return self._add_extras(step, need.extras) if step.extras else set()

    def _pinned(self, name: str) -> dict[str, None]:
        return {version: None for version in self.repository.pins_for(self.file, name) if (name, version) not in self.elsewhere}

    def _is_left(self, name: str, requests: list[tuple[_Need, _Step]]) -> str | None:
        """Why no version is looked for."""
        if min(by.depth for _, by in requests) >= MAX_DEPTH:
            return TOO_DEEP
        if problem := _source_problem(self.repository, name) or self.repository.together(self.file, name).problem:
            return problem
        return IS_PINNED_TWICE if len(self._pinned(name)) > 1 else None

    def _decided(self, name: str, requests: list[tuple[_Need, _Step]]) -> _Step | None:
        """The package with its version, or None when that is not known."""
        depth = 1 + min(by.depth for _, by in requests)
        if problem := self._is_left(name, requests):
            self._leave(OF_ANOTHER.format(problem), name)
            return None
        if pinned := self._pinned(name):
            step = self._step(name, next(iter(pinned)), depth)
            step.extras.add("")
            return step
        # Such as those in a file with constraints.
        own = self.repository.together(self.file, name)
        version, problem = self._chosen(name, _exact(requests), tuple(dict.fromkeys([*(need.specifier for need, _ in requests), *own.specifiers])))
        if problem and problem != NO_MATCH:
            self._leave(OF_ANOTHER.format(problem), name)
            return None
        step = self._step(name, version or "", depth)
        requirements = [(need.text, f"{by.name} {by.version}") for need, by in requests] + [(f"{name}{specifier}", "a file of the project") for specifier in own.specifiers]
        if not version:
            step.conflicts = dict.fromkeys(requirements)
            return step
        step.extras.add("")
        step.resolved = {"from": _texts([text for text, _ in requirements]), "how": FOLLOWED_HOW, "on": self.index.day, "target": str(self.target), **({"markerIgnored": True} if own.has_markers else {})}
        return step

    def _chosen(self, name: str, exact: str | None, specifiers: tuple[str, ...]) -> tuple[str | None, str | None]:
        if exact is None:
            return self.index.choose(name, *specifiers, python=self.target.specifier)
        if any(_terms(specifier) is None for specifier in specifiers):
            return None, IS_INCOMPARABLE
        answer = self.index.answers[name, exact]
        if isinstance(answer, str):
            return None, answer
        if answer.is_yanked or not all(_satisfied(exact, specifier) for specifier in specifiers):
            return None, NO_MATCH
        return (exact, None) if _can_run(answer.python, self.target.specifier) else (None, NO_PYTHON)

    def _finish(self) -> None:
        try:
            self.origins = _origins(self.graph)
        except _Truncated:
            self._leave(OF_ANOTHER.format("their dependency graph is too large"), "")
        # What only development dependencies lead to.
        nodes = {root.package.name: self.steps[root.package.name].node for root in self.roots if root.is_own and not root.package.dev and root.package.name in self.steps}
        reached = [node for node in nodes.values() if node in self.graph.direct]
        seen = set(reached)
        for node in reached:
            new = set(self.graph.needs[node]) - seen
            seen |= new
            reached += new
        self.dev = set(range(len(self.graph.nodes))) - seen

    def packages(self) -> list[Package]:
        """Those that are not named by the project, each at the line of the first package in its path."""
        lines = {(root.package.name, root.package.version): root.package.line for root in reversed(self.roots) if root.is_own}
        found = []
        for step in self.steps.values():
            origin = self.origins.get(self.graph.nodes[step.node])
            if step.depth and origin:
                line = lines[origin["path"][0][:2]]
                found.append(Package("PyPI", step.name, step.version, line, step.node in self.dev, relation="transitive", resolved=step.resolved, conflict=_conflict(step), **origin))
        return found

    def with_conflict(self, package: Package) -> Package:
        """A package that the file names, with the requirements of others that exclude its version."""
        step = self.steps.get(package.name)
        return replace(package, conflict=_conflict(step)) if step and step.version == package.version and step.conflicts else package

    def inapplicable(self) -> set[tuple[str, str, int]]:
        """The requirements that were read and are for other environments or extras."""
        return {(step.name, step.version, number) for step in self.steps.values() if step.extras for number in range(len(self.index.needs(step.name, step.version)[0])) if number not in step.followed}


def _satisfied(version: str, specifier: str) -> bool | None:
    """None when a version, as of a pin, cannot be compared."""
    key = _version_key(version)
    return all(_fits(key, *term) for term in _terms(specifier) or []) if key else None


def _exact(requests: list[tuple[_Need, _Step]]) -> str | None:
    """The version that a requirement names as the only one, which can be a pre-release. As for a pinned package, only that version is asked for."""
    for need, _ in requests:
        for operator, bound in _terms(need.specifier) or []:
            if operator == "==" and not bound.endswith("*"):
                return bound
    return None


def _conflict(step: _Step) -> dict | None:
    if not step.conflicts:
        return None
    listed = [{"requirement": text, "by": clean(by, MAX_NAME + MAX_VERSION)} for text, by in list(step.conflicts)[:MAX_CONFLICTS]]
    return {"why": EXCLUDES_DECIDED if step.version else IS_CONFLICT, "requirements": listed, "more": len(step.conflicts) - len(listed)}


def _texts(texts: list[str]) -> str:
    texts = list(dict.fromkeys(texts))
    more = f" and {len(texts) - MAX_NAMED} more" if len(texts) > MAX_NAMED else ""
    return " and ".join(texts[:MAX_NAMED]) + more


def _whole_sets(files: dict[str, list[Package]], graphs: dict[str, _Graph]) -> set[tuple[str, str]]:
    """The packages, with their versions, of the files that have what these need as well: lock files, and requirements files that a tool wrote."""
    whole = [file for file, graph in graphs.items() if not VENDORED.search(file) and (file.endswith(".lock") or graph.is_by_tool)]
    return {(package.name, package.version) for file in whole for package in files.get(file, []) if package.ecosystem == "PyPI"}


def _roots(repository: _Repository, files: dict[str, list[Package]], resolved: dict[tuple[str, str], str], whole: set[tuple[str, str]], file: str) -> Iterator[_Root]:
    """The packages that a file and those that it includes name, with a version from any file or in `resolved`, which has them by file and text."""
    for place in repository.installed_with(file):
        listed = {(package.name, package.version): package for package in files.get(place, []) if package.ecosystem == "PyPI"}
        by_name = {name: version for name, version in reversed(listed)}
        named = [(package.line, package.name, package.version, text) for package, text in repository.lines[place].pins]
        for entry in repository.lines[place].unpinned:
            pins = repository.pins_for(place, entry.name)
            version = resolved.get((place, entry.text)) or by_name.get(entry.name) or (next(iter(pins)) if len(pins) == 1 else None)
            if version and not entry.problem:
                named.append((entry.line, entry.name, version, entry.text))
        for _, name, version, text in sorted(named):
            if not _source_problem(repository, name):
                package = listed.get((name, version))
                yield _Root(package or Package("PyPI", name, version, 1), text, place == file and package is not None, package is not None and (name, version) not in whole)


def _follow(
    repository: _Repository, files: dict[str, list[Package]], graphs: dict[str, _Graph], index: PackageIndex, resolved: dict[tuple[str, str], str], left_out: dict[tuple[str, str], list[str]]
) -> list[dict]:
    """Add to `files` what the packages of the files that a person wrote need, unless a lock file has that. Gives a note about all of it."""
    whole = _whole_sets(files, graphs)
    walks = []
    for file in repository.wanted:
        is_followed = file.endswith("pyproject.toml") or file in repository.by_hand | repository.unclear
        if not is_followed or repository.other_index or file.rpartition("/")[0] in repository.locked:
            continue
        if repository.included(file) is None:
            if pinned := [package.name for package in repository.lines[file].pinned]:
                left_out[file, NOT_FOLLOWED.format(IS_UNTOLD)] = pinned
            continue
        if file not in index.walks:
            index.walks[file] = _Walk(repository, index, file, _roots(repository, files, resolved, whole, file))
        walk = index.walks[file]
        if index.lacking.get(file):
            files[file][:] = [replace(package, relation="direct", relation_basis=LACKS) for package in files[file]]
        files[file][:] = [*map(walk.with_conflict, files[file]), *walk.packages()]
        for reason, names in walk.left.items():
            left_out.setdefault((file, reason), []).extend(names)
        if conflicts := [step.name for step in walk.steps.values() if not step.version]:
            left_out[file, OF_ANOTHER.format(IS_CONFLICT)] = conflicts
        walks.append(walk)
    index.followed = numbers = _numbers(walks, index.day) if walks else None
    has_news = numbers and (numbers["indirect"] or numbers["conflicts"] or not numbers["isComplete"])
    return [{"path": "Python dependencies", "reason": _followed_text(numbers)}] if has_news else []


def _numbers(walks: list[_Walk], day: str) -> dict:
    """What was followed in one scan, each package version once."""
    named = {(root.package.name, root.package.version) for walk in walks for root in walk.roots if root.is_own}
    not_followed = Counter()
    for walk in walks:
        not_followed.update({reason: len(names) for reason, names in walk.left.items()})
    return {
        "on": day,
        "targets": [{"environment": environment, "basis": basis} for environment, basis in dict.fromkeys((str(walk.target), walk.target.basis) for walk in walks)],
        "named": len(named),
        "indirect": len({(package.name, package.version) for walk in walks for package in walk.packages()} - named),
        "conflicts": len({step.name for walk in walks for step in walk.steps.values() if step.conflicts}),
        # For another environment, or for an extra that nothing asks for.
        "notApplicable": len(set().union(*(walk.inapplicable() for walk in walks))),
        "notFollowed": dict(not_followed),
        "isComplete": not not_followed and all(step.version for walk in walks for step in walk.steps.values()),
    }


def _followed_text(numbers: dict) -> str:
    reasons = "; ".join(f"{reason} ({count})" for reason, count in numbers["notFollowed"].items())
    targets = " and for ".join(f"{target['environment']} ({target['basis']})" for target in numbers["targets"])
    return " ".join([
        f"{numbers['named']} package(s) that the project names need {numbers['indirect']} other(s), in the newest matching releases of {numbers['on']} for {targets}.",
        "This is what a new installation there would most likely get, not what is deployed.",
        f"{numbers['conflicts']} package(s) have requirements that conflict.",
        f"{numbers['notApplicable']} declared requirement(s) are for other environments or for extras that nothing asks for.",
        *([f"Not followed: {reasons}."] if reasons else []),
        *([] if numbers["isComplete"] else ["So the list of packages is incomplete."]),
    ])  # fmt: skip


def resolve_with_index(
    root: str, files: dict[str, list[Package]], graphs: dict[str, _Graph], skipped: list[dict], index: PackageIndex, parser: LockReader
) -> tuple[dict[str, list[Package]], list[dict]]:
    """`files` with the packages of requirements without an exact version, what these need and the licences of Python packages, and `skipped` as this changes it."""
    files = {file: [*packages] for file, packages in files.items()}
    repository = _read_repository(root, files, graphs, index, parser)
    left_out: dict[tuple[str, str], list[str]] = {}
    wanted = _to_resolve(repository, files, graphs, index.excluded, left_out)
    included = {file: packages for file, packages in files.items() if file not in index.excluded and not VENDORED.search(file)}
    public = {
        (package.name, package.version)
        for packages in included.values()
        for package in packages
        if package.ecosystem == "PyPI" and package.public and not _source_problem(repository, package.name)
    }
    # The versions first, because known vulnerabilities depend on these.
    index.ask([*((entry.name, None) for _, entry in wanted), *sorted(public)])

    targets = {file: _target(repository, file) for file in dict.fromkeys(file for file, _ in wanted)}
    chosen: dict[tuple[str, str], str] = {}
    for file, entry in wanted:
        version, problem = index.choose(entry.name, entry.specifier, python=targets[file].specifier)
        if problem:
            left_out.setdefault((file, problem), []).append(entry.name)
            continue
        resolved = {"from": entry.text, "how": RESOLVED_HOW, "on": index.day, "target": str(targets[file]), **({"markerIgnored": True} if entry.marker_ignored else {})}
        chosen[file, entry.text] = version
        files[file].append(Package("PyPI", entry.name, version, entry.line, entry.dev, resolved=resolved, **_named_in(file, graphs)))
    followed = _follow(repository, files, graphs, index, chosen, left_out)
    notes = [{"path": file, "reason": f"{len(names)} requirement(s) were not resolved, because {problem}{_some(names)}"} for (file, problem), names in left_out.items()] + followed

    unread: dict[str, dict[str, None]] = {}
    for file, packages in included.items():
        files[file] = _distinct(_with_licence(package, repository, index, unread) for package in packages)
    notes += [{"path": "Python dependencies", "reason": f"the licences of {len(names)} package version(s) were not read, because {problem}{_some(names)}"} for problem, names in unread.items()]
    if repository.other_index:
        notes += not_judged(included, graphs)
    kept = [note for note in skipped if note["path"] not in repository.wanted or not note["reason"].endswith((UNPINNED, NO_LOCK))]
    return files, kept + [note for note in repository.skipped if note not in kept] + notes


def _with_licence(package: Package, repository: _Repository, index: PackageIndex, unread: dict[str, dict[str, None]]) -> Package:
    if package.ecosystem != "PyPI" or not package.version:
        return package
    found = "they are not from the public registry" if not package.public else _source_problem(repository, package.name) or index.licence(package.name, package.version)
    if isinstance(found, str):
        unread.setdefault(found, {})[f"{package.name} {package.version}"] = None
        return package
    return replace(package, has_licences=True, licence=found[0], licence_source=found[1])


def _parse(file: str, text: str, parser: LockReader) -> tuple[list[Package], list[str]]:
    def parsed() -> tuple[list[Package], list[str]]:
        function = _parser(file)
        name = file.rpartition("/")[2]
        if name in EXTRA_LOCKS or (name == "yarn.lock" and re.search(r"(?m)^__metadata:", text)):
            from .lockformats import yarn_modern
            rows, notes = parser.run(yarn_modern if name == "yarn.lock" else function, text)
            packages = [Package(*row) for row in rows]
            if parser.lookup_unverified:
                packages = [replace(p, public=True) if p.unverified else p for p in packages]
            elif count := sum(p.unverified for p in packages):
                notes.append(f"{count} package(s) with unverified registry origin kept offline")
            return packages, notes
        if function is not _toml_lock:
            return function(text)
        packages, notes = parser.run(function, text)
        return [Package(*package) for package in packages], notes

    return parser.once("packages", file, parsed)


def scan_dependencies(
    root: str,
    *,
    offline: bool = False,
    fetch: Callable[[str, bytes | None], bytes] = _fetch,
    on_lookup: Callable[[int], None] = lambda count: None,
    excluded: Collection[str] = (),
    index: PackageIndex | None = None,
    reader: LockReader | None = None,
) -> dict:
    """Report known vulnerabilities and licences to check in the lock files of a repository.

    With an `index`, also in the requirements that it resolves: see the top of this file, also for what this sends to it.
    The functions of one scan share a `reader`, so that each file is parsed once.

    Unless `offline`, sends registry package names and versions to OSV.dev. A reader can opt in to including
    unverified origins. Before that, `on_lookup` gets the number of packages.
    After a lookup the result also has a "summary", see _summary(). With an `index` it has "pythonResolution" about the indirect Python packages, see _numbers(), also when `offline`. With "errors", more packages may be vulnerable than it says.
    The summary does not count what is in the `excluded` files. Their findings are for the caller to leave out.
    """
    files: dict[str, list[Package]] = {}
    graphs: dict[str, _Graph] = {}
    skipped, findings, errors = [], [], []
    with reader or LockReader() as parser:
        for file, reason, text in tracked_texts(root, lambda name: _parser(name) is not None, MAX_LOCK_BYTES):
            notes = [reason] if reason else []
            if not reason:
                try:
                    packages, notes = _parse(file, text, parser)
                    files[file] = _distinct(packages)
                    graphs[file] = _graph(file, text, packages, parser)
                except ParserError as err:
                    notes = [str(err)]
                except Exception:
                    notes = ["malformed"]
            skipped += [{"path": file, "reason": note} for note in notes]
        skipped += without_lock(root, files, skipped, parser) + _read_manifests(root, graphs, parser)
        for file, graph in graphs.items():
            files[file] = _related(files[file], graph)
            if graph.problem:
                skipped.append({"path": file, "reason": graph.problem})
        if index:
            files, skipped = resolve_with_index(root, files, graphs, skipped, index, parser)
        else:
            skipped += not_judged(files, graphs)

    # One without a version has requirements that conflict.
    keys = sorted({package.key for packages in files.values() for package in packages if package.public and package.version})
    found, advisories = {}, {}
    if offline:
        skipped.append({"path": "OSV.dev", "reason": "offline, so known vulnerabilities were not looked up"})
    elif keys:
        on_lookup(min(len(keys), source_of(fetch).batches * MAX_QUERIES))
        found, advisories, left_out, errors = _look_up(keys, fetch)
        skipped += [{"path": "OSV.dev", "reason": reason} for reason in left_out]
    # Those of Python packages need the metadata of each package.
    if not index and any(package.ecosystem == "PyPI" for package_list in files.values() for package in package_list):
        skipped.append({"path": "Python dependencies", "reason": NO_LICENCES})

    severities: dict[tuple, set[str | None]] = {}
    relations: dict[tuple, set[str]] = {}
    vulnerable: dict[tuple, set[str]] = {}
    for file, packages in files.items():
        is_counted = file not in excluded
        for package in packages:
            if is_counted:
                relations.setdefault(package.key, set()).add(package.relation)
            ids = found.get(package.key, []) if package.public else []
            for group in _groups(ids, advisories):
                findings.append(_vulnerability(file, package, group, bool((group & set(ids)) - advisories.keys()), advisories))
                if is_counted:
                    severities.setdefault(package.key, set()).add(findings[-1]["securitySeverity"])
                    vulnerable.setdefault(package.key, set()).add(package.relation)
            problem = _licence_problem(package) if package.has_licences else None
            if problem:
                findings.append(_licence_finding(file, package, problem))
    findings.sort(key=lambda f: (f["file"], f["line"], f["title"]))
    summary = {"summary": _summary(severities, relations, vulnerable)} if keys and not offline else {}
    if index and index.followed:
        summary = {"summary": {**summary.get("summary", {}), "pythonResolution": index.followed}}
    return {"findings": findings, "skipped": skipped, "errors": errors, **summary}
