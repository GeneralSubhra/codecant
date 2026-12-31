"""One scan of a repository with every scanner, and the form in which its findings are kept.

A finding gets a `kind`, one of KINDS, and a `key`, which stays the same from scan to scan: see finding_key().
Where two scanners report the same thing, one of them keeps it: see without_repeats().
"""

import hashlib
import io
import json
import re
import tokenize
from collections import Counter
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from .. import dast
from ..advisories import Local, with_exploits
from ..gitdiff import _excluded_files, git
from ..review import by_severity, describe, is_auth_error, scan_repository
from ..secretscan import fixture_reason, scanner_modules, scanner_test
from . import tracked_texts
from .antipatterns import scan_antipatterns
from .complexity import JS_FILES, _is_generated, clean, scan_complexity, summarise_complexity
from .crypto import scan_crypto, summarise_crypto
from .deadcode import scan_deadcode
from .dependencies import INDEX_HOST, MAX_QUERIES, QUERY_URL, LockReader, Package, PackageIndex, _fetch, _title, scan_dependencies, source_of
from .docstrings import VENDORED, is_test_code, scan_docstrings, summarise_docstrings
from .duplicates import scan_duplicates, summarise_duplicates
from .iac import scan_iac
from .sast import MAX_LINE, NEWLINE, REDACTED, redact_line, scan_sast
from .sbom import build_sbom
from .supplychain import full_line, scan_supplychain

KINDS = ("secrets", "sast", "iac", "sca", "licence", "supplychain", "crypto", "complexity", "docstrings", "deadcode", "duplicates", "antipattern", "ai")
# About security. The other kinds are about quality, except that a finding of the model says itself which it is.
SECURITY_KINDS = ("secrets", "sast", "iac", "sca", "licence", "supplychain", "crypto")
# A finding shows only a part of what it is about, so these have a digest: see with_digests().
DIGESTED = ("sast", "iac", "supplychain", "crypto")
# ponytail: of one kind in one scan, the most severe first. A repository with more needs its rules changed, not a longer list.
MAX_FINDINGS = 5000
MAX_SKIPPED = 500

Key = tuple[str, str, str]
Transport = Callable[[str, "bytes | None"], bytes]


def is_security(finding: dict) -> bool:
    return finding["kind"] in SECURITY_KINDS or (finding["kind"] == "ai" and finding["category"] == "security")


# Keys


def finding_key(finding: dict, occurrence: int = 0) -> str:
    """What remembers the state of a finding across scans: a hash of its kind and of what identifies it, never of its line.

    secrets                the fingerprint of the secret and the file
    sca                    ecosystem, package, version and the preferred id of the advisory: one state in every lock file
    licence                ecosystem, package and version
    ai                     file, category and title
    of the other scanners  rule, file, and the trimmed snippet, or the title where a scanner gives no snippet, or the `subject` of
                           supplychain, a hash of the whole command or of all packages and addresses that it is about without passwords, and which
                           `occurrence` of these in the file it is, from the top. A copy of the line above it takes over its key.
    """
    kind = finding["kind"]
    if kind == "secrets":
        names = finding.get("fingerprint") or finding.get("title"), finding.get("file")
    elif kind in ("sca", "licence"):
        names = tuple(finding.get(name) for name in ("ecosystem", "package", "version", *(["advisory"] if kind == "sca" else [])))
    elif kind == "ai":
        names = finding.get("file"), finding.get("category"), finding.get("title")
    else:
        names = finding.get("rule"), finding.get("file"), (finding.get("subject") or finding.get("snippet") or finding.get("title") or "").strip(), occurrence
    return hashlib.sha256(json.dumps([kind, *names]).encode()).hexdigest()[:16]


def identified(findings: list[dict], kind: str | None = None) -> list[dict]:
    """The findings with a kind and a key. Those without a kind are `kind`, or by default secrets if they have a fingerprint, and else of the model."""
    seen = Counter()
    keys = {}
    named = [f if "kind" in f else {"kind": kind or ("secrets" if "fingerprint" in f else "ai"), **f} for f in findings]
    for i, finding in sorted(enumerate(named), key=lambda item: item[1].get("line") or 0):
        first = finding_key(finding)
        keys[i] = finding_key(finding, seen[first]) if seen[first] else first
        seen[first] += 1
    return [{**finding, "key": keys[i]} for i, finding in enumerate(named)]


# Of one scan. Each takes about 0.07 s.
MAX_SLOW_DIGESTS = 500


def _statements(text: str) -> dict[int, tuple[int, int]]:
    """The first and last line of the Python statement that each line is part of, as far as the text can be read. The body of a block is not part of its first line."""
    spans = {}
    start = 0
    try:
        for token in tokenize.generate_tokens(io.StringIO(text, newline=None).readline):
            if token.type == tokenize.NEWLINE:
                spans.update(dict.fromkeys(range(start, token.start[0] + 1), (start, token.start[0])))
                start = 0
            elif token.type not in (tokenize.NL, tokenize.COMMENT, tokenize.INDENT, tokenize.DEDENT):
                start = start or token.start[0]
    except (tokenize.TokenError, SyntaxError):
        pass
    return spans


def _is_hidden(finding: dict, text: str) -> bool:
    """Whether a finding does not show all of its text, because that can be a password. A long text counts as such without a look at it."""
    flat = " ".join(text.split("\n"))
    literals = finding["kind"] == "crypto"
    hides = "subject" not in finding and REDACTED in (finding.get("snippet") or "")
    return hides or len(flat) > MAX_LINE or any(redact_line(part, literals=literals) != part for part in (flat, *text.split("\n")))


def _slow_digest(key: str, text: str) -> str | None:
    try:
        return hashlib.scrypt(text.encode(errors="replace"), salt=key.encode(), n=2**15, r=8, p=1, maxmem=2**26, dklen=8).hex()
    except (AttributeError, ValueError):
        # Not every build of OpenSSL has it.
        return None


def with_digests(root: str, findings: list[dict], abouts: dict[tuple[str, int, str], str]) -> list[dict]:
    """The findings with a `digest` where the kind is one of DIGESTED: a hash of all that the finding is about, as it is in the file.

    A snippet is cut and redacted, so the text can change without a change of the key. Whoever trusts an earlier decision has to compare both.
    That text is what `abouts` has for a finding, else the whole statement in Python, and in other files the line. A text that can have a
    password in it gets a hash that is slow to guess from, and none after MAX_SLOW_DIGESTS of these.
    """
    texts: dict[tuple[str, int], str] = {}
    wanted: dict[str, set[int]] = {}
    for finding in findings:
        if finding["kind"] in DIGESTED and "subject" not in finding:
            wanted.setdefault(finding["file"], set()).add(finding["line"])
    for file, _, text in tracked_texts(root, wanted.__contains__):
        # Python counts a lone \r as a line end.
        lines = NEWLINE.split(text) if file.endswith(".py") else text.split("\n")
        spans = _statements(text) if file.endswith(".py") else {}
        for number in wanted[file]:
            first, last = spans.get(number, (0, 0))
            texts[file, number] = "\n".join(map(str.strip, lines[first - 1 : last])) if last else full_line(lines, number)
    digests: dict[str, str | None] = {}
    slow = []
    for finding in findings:
        if finding["kind"] in DIGESTED:
            place = finding["file"], finding["line"]
            text = abouts.get((*place, finding["rule"]), "") if "subject" in finding else texts.get(place) or finding.get("snippet") or finding["title"]
            if _is_hidden(finding, text):
                slow.append((finding["key"], text))
            else:
                digests[finding["key"]] = hashlib.sha256(text.encode(errors="replace")).hexdigest()[:16]
    slow = slow[:MAX_SLOW_DIGESTS]
    if slow:
        # Each takes 32 MB.
        with ThreadPoolExecutor(4) as pool:
            digests.update(zip((key for key, _ in slow), pool.map(_slow_digest, *zip(*slow))))
    return [{**f, "digest": digests[f["key"]]} if digests.get(f["key"]) else f for f in findings]


# Repeats

# The scanners in the order of who keeps a weakness that several of them see on the same line.
OWNERS = ("secrets", "crypto", "sast", "iac")
# A password or key in the code: use of hard-coded credentials, a password, a cryptographic key. A secret is one of these.
CREDENTIAL = {"CWE-798", "CWE-259", "CWE-321"}


def without_repeats(findings: list[dict]) -> list[dict]:
    """Leaves out each finding whose weakness an earlier scanner in OWNERS reports for the same line. Weaknesses are the same when their CWE is."""

    def place(finding: dict) -> tuple:
        cwe = "CWE-798" if finding["kind"] == "secrets" or finding.get("cwe") in CREDENTIAL else finding.get("cwe")
        return finding["file"], finding["line"], cwe

    owned = [f for f in findings if f["kind"] in OWNERS and place(f)[2]]
    owners = {}
    for finding in sorted(owned, key=lambda f: OWNERS.index(f["kind"])):
        owners.setdefault(place(finding), finding["kind"])
    return [f for f in findings if owners.get(place(f), f["kind"]) == f["kind"]]


# Dependencies


def excluded_files(root: str, patterns: Sequence[str]) -> set[str]:
    return _excluded_files(root, patterns, ("ls-files",))


def packages_to_look_up(root: str, excluded: set[str], index: PackageIndex | None = None, reader: LockReader | None = None, transport: Transport = _fetch) -> set[Key]:
    """The packages whose names and versions a scan sends to OSV.dev. This itself sends nothing, unless there is an `index` to ask."""
    components = build_sbom(root, offline=True, index=index, reader=reader)["components"]
    keys = {(c["ecosystem"], c["name"], c["version"]) for c in components
            if (c["source"] == "registry" or (reader and reader.lookup_unverified and c.get("registryUnverified")))
            and c["version"] and c["file"] not in excluded}
    # As in scan_dependencies().
    return set(sorted(keys)[: source_of(transport).batches * MAX_QUERIES])


class Osv:
    """The way to OSV.dev for the two scanners that ask it the same: each question is sent once, and only about `packages`."""

    def __init__(self, packages: set[Key], transport: Transport):
        self.packages = packages
        self.transport = transport
        self.source = source_of(transport)
        # When the advisories were published, by id. The scanners do not keep that.
        self.published: dict[str, str] = {}
        self._answers: dict = {}

    def __call__(self, url: str, body: bytes | None = None) -> bytes:
        if (url, body) not in self._answers:
            try:
                self._answers[url, body] = self._ask(url, body)
            except Exception as err:
                # Nor is one that fails tried again: each can take 20 seconds.
                self._answers[url, body] = err
        answer = self._answers[url, body]
        if isinstance(answer, Exception):
            raise answer
        return answer

    def _ask(self, url: str, body: bytes | None) -> bytes:
        if url != QUERY_URL:
            answer = self.transport(url, body)
            self._note_date(answer)
            return answer
        queries = json.loads(body)["queries"]
        wanted = [(q["package"]["ecosystem"], q["package"]["name"], q["version"]) in self.packages for q in queries]
        if all(wanted):
            return self.transport(url, body)
        # The others are in excluded files.
        kept = [q for q, is_wanted in zip(queries, wanted) if is_wanted]
        results = json.loads(self.transport(url, json.dumps({"queries": kept}).encode()))["results"] if kept else []
        if len(results) != len(kept):
            raise ValueError("the number of results is not that of the queries")
        given = iter(results)
        return json.dumps({"results": [next(given) if is_wanted else {} for is_wanted in wanted]}).encode()

    def _note_date(self, answer: bytes) -> None:
        try:
            record = json.loads(answer)
            if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{5,20}Z", record["published"]):
                self.published[record["id"]] = record["published"]
        except (ValueError, KeyError, TypeError):
            # Without a date, or an answer that the scanner refuses as well.
            pass


def _dependency_finding(finding: dict, by_place: dict[tuple[str, int], list[dict]]) -> dict:
    """A finding of scan_dependencies() with the package that it is about, from the components of the SBOM."""
    vulnerable = finding["category"] == "security"
    for component in by_place.get((finding["file"], finding["line"]), []):
        # Its title is all that says which one it is when a line has several, as in a lock file on one line.
        package = Package(component["ecosystem"], component["name"], component["version"], component["line"])
        shared = {"package": component["name"], "version": component["version"], "ecosystem": component["ecosystem"], "dev": component["dev"], "direct": component["direct"]}
        if not vulnerable:
            if finding["title"] == _title("Dependency licence to check:", package, f" ({clean(component['licence'] or 'missing', 100)})"):
                return {**finding, "kind": "licence", **shared, "licence": component["licence"], "licenceClass": component["licenceClass"]}
            continue
        for v in component["vulnerabilities"]:
            if finding["title"] == _title("Malicious package" if v["malicious"] else "Vulnerable dependency", package, f": {v['id']}"):
                return {**finding, "kind": "sca", **shared, "advisory": v["id"], "aliases": v["aliases"], "fixedVersions": v["fixed"], "malicious": v["malicious"], "published": v["published"]}
    # Such as a licence with control characters. The title still tells it from others.
    return {**finding, "kind": "sca" if vulnerable else "licence", "package": finding["title"], "version": None, "ecosystem": None}


def _dependencies(root: str, scan: "_Scan") -> dict:
    index = PackageIndex(scan.index_transport, scan.excluded) if scan.resolve_unpinned else None
    if index:
        scan.on_progress(f"Sending the names and versions of the Python packages, and of those that they need, to {INDEX_HOST} for the versions, requirements and licences…")
    reader = scan.reader = LockReader(lookup_unverified=scan.lookup and scan.lookup_unverified)
    local = scan.transport if isinstance(scan.transport, Local) else None
    transport = scan.transport or _fetch
    packages = scan.looked_up = packages_to_look_up(root, scan.excluded, index, reader, transport) if scan.lookup else set()
    if packages and local:
        scan.on_progress(f"Looking up {len(packages)} package(s) in the local advisory database…")
    elif packages:
        scan.on_progress(f"Sending the names and versions of {len(packages)} package(s) to OSV.dev to look up known vulnerabilities…")
    osv = Osv(packages, transport)
    found = scan_dependencies(root, offline=not scan.lookup, fetch=osv, excluded=scan.excluded, index=index, reader=reader)
    bom = build_sbom(root, offline=not scan.lookup, transport=osv, index=index, reader=reader)
    by_place: dict[tuple[str, int], list[dict]] = {}
    for component in bom["components"]:
        by_place.setdefault((component["file"], component["line"]), []).append(component)
        for v in component["vulnerabilities"]:
            v["published"] = next((osv.published[name] for name in (v["id"], *v["aliases"]) if name in osv.published), None)
    findings = [_dependency_finding(f, by_place) for f in found["findings"]]
    # Both read the same files and got the same answers.
    both = {"skipped": list({(s["path"], s["reason"]): s for s in found["skipped"] + bom["skipped"]}.values()), "errors": list(dict.fromkeys(found["errors"] + bom["errors"]))}
    if local:
        # The scanners give their notes about the look-up this path, whatever they asked.
        notes = [{**s, "path": "advisories"} if s["path"] == "OSV.dev" else s for s in both["skipped"]]
        both = {"skipped": notes + local.skipped, "errors": both["errors"] + local.errors}
        # What could not be judged does not count as healthy.
        scan.looked_up = packages - local.unjudged.keys() - local.missing - local.late
    return {"findings": findings, **both, "components": bom["components"], "summary": found.get("summary")}


def _crypto(root: str, scan: "_Scan") -> dict:
    result = scan_crypto(root)
    # Whether the use is in test or example code, by the rule of the scanner.
    return {**result, "assets": [{**asset, "test": is_test_code(asset["file"])} for asset in result["assets"]]}


# Test code

# The kinds whose findings say where they are, in `context`: "test" or "source". See is_test_code() for what test code is.
CONTEXT_KINDS = ("secrets", "sast", "crypto")


def with_context(root: str, findings: list[dict]) -> list[dict]:
    """The findings, those of CONTEXT_KINDS with their `context`, and secrets in test code with `fixture` when they are made up: see fixture_reason()."""
    placed = [{**f, "context": "test" if is_test_code(f["file"]) else "source"} if f["kind"] in CONTEXT_KINDS else f for f in findings]
    in_tests: dict[str, list[dict]] = {}
    for finding in placed:
        if finding["kind"] == "secrets" and finding["context"] == "test":
            in_tests.setdefault(finding["file"], []).append(finding)
    if in_tests:
        modules = scanner_modules([name for name in git(root, "ls-files", "-z").split("\0") if not is_test_code(name)])
        for name, _, text in tracked_texts(root, in_tests.__contains__):
            lines, tests_scanner = text.split("\n"), scanner_test(text, modules)
            # Once for equal secrets on a line, of which a long one can have hundreds.
            reasons = {place: fixture_reason(lines, *place, tests_scanner) for place in {(f["line"], f["fingerprint"]) for f in in_tests[name]}}
            for finding in in_tests[name]:
                if reason := reasons[finding["line"], finding["fingerprint"]]:
                    finding["fixture"] = reason
    return placed


# Lines of code

# How comments are written in the languages that the scanners read: what starts one that takes the rest of its line, and what is around one of any length.
C_LIKE = (("//",), ("/*", "*/"))
HASH = (("#",), None)
COMMENTS = {
    **dict.fromkeys((*JS_FILES, ".c", ".cc", ".cpp", ".h", ".java", ".go", ".rs", ".cs", ".kt", ".swift", ".scss"), C_LIKE),
    **dict.fromkeys((".py", ".rb", ".yml", ".yaml", ".dockerfile"), HASH),
    **dict.fromkeys((".php", ".tf", ".tfvars"), (("//", "#"), ("/*", "*/"))),
    ".css": ((), ("/*", "*/")),
    **dict.fromkeys((".html", ".htm"), ((), ("<!--", "-->"))),
    ".json": ((), None),
}


def code_lines(name: str, text: str) -> int | None:
    """How many lines of a file are neither blank nor only a comment, None for a language that is not in COMMENTS. A docstring is code here."""
    base = name.rpartition("/")[2].lower()
    rule = HASH if base == "dockerfile" or base.startswith("dockerfile.") else COMMENTS.get(f".{base.rpartition('.')[2]}")
    if not rule:
        return None
    (starts, block), count, is_inside = rule, 0, False
    # ponytail: a line in a string that looks like a comment counts as one, and a block that starts behind code is read as code. The parsers of the scanners would tell.
    for line in map(str.strip, text.split("\n")):
        while line and block and (is_inside or line.startswith(block[0])):
            _, end, rest = line[0 if is_inside else len(block[0]) :].partition(block[1])
            line, is_inside = rest.strip(), not end
        count += bool(line) and not line.startswith(starts)
    return count


# The scan


@dataclass
class _Scan:
    """What one scan was asked to do."""

    exclude: Sequence[str]
    lookup: bool
    transport: Transport | None
    review: Callable[[], dict] | None
    on_progress: Callable[[str], None]
    excluded: set[str] = field(default_factory=set)
    resolve_unpinned: bool = False
    index_transport: dast.Transport | None = None
    lookup_unverified: bool = False
    # What the dependency step parsed, for the steps after it.
    reader: LockReader | None = None
    # The packages that OSV.dev was asked about.
    looked_up: set[Key] = field(default_factory=set)


# What each step finds, what is said when it starts, and how it is done. The findings of a step are of its first kind unless they say so.
STEPS = (
    (("secrets",), "Scanning every file for secrets…", lambda root, scan: scan_repository(root, scan.exclude)),
    (("sast",), "Analysing the source code…", lambda root, scan: scan_sast(root)),
    (("iac",), "Checking infrastructure files…", lambda root, scan: scan_iac(root)),
    (("sca", "licence"), "Reading the dependencies…", _dependencies),
    (("supplychain",), "Checking where dependencies come from…", lambda root, scan: scan_supplychain(root, scan.reader)),
    (("crypto",), "Listing the cryptography…", _crypto),
    (("complexity",), "Measuring complexity…", lambda root, scan: scan_complexity(root)),
    (("docstrings",), "Looking for missing documentation…", lambda root, scan: scan_docstrings(root)),
    (("deadcode",), "Looking for dead code…", lambda root, scan: scan_deadcode(root)),
    (("duplicates",), "Looking for duplicated code…", lambda root, scan: scan_duplicates(root)),
    (("antipattern",), "Looking for bad practices…", lambda root, scan: scan_antipatterns(root)),
    (("ai",), "Reviewing the code with the model…", lambda root, scan: scan.review() if scan.review else {"findings": []}),
)
SUMMARISE = {"complexity": summarise_complexity, "docstrings": summarise_docstrings, "duplicates": summarise_duplicates}


def _size(root: str, excluded: set[str]) -> dict:
    """How much text the repository has. `codeLines` are the code_lines() of what is written by hand and is no test code."""
    size = {"files": 0, "lines": 0, "codeLines": 0}
    for name, reason, text in tracked_texts(root, lambda name: name not in excluded):
        if not reason:
            size["files"] += 1
            size["lines"] += text.count("\n") + (not text.endswith("\n") and text != "")
            if not is_test_code(name) and not VENDORED.search(name) and not _is_generated(name, text):
                size["codeLines"] += code_lines(name, text) or 0
    return size


def scan_everything(
    root: str,
    *,
    security_only: bool = False,
    lookup_unverified: bool = False,
    exclude: Sequence[str] = (),
    lookup: bool = True,
    transport: Transport | None = None,
    review: Callable[[], dict] | None = None,
    on_progress: Callable[[str], None] = lambda line: None,
    on_error: Callable[[Exception], None] = lambda err: None,
    resolve_unpinned: bool = False,
    index_transport: dast.Transport | None = None,
) -> dict:
    """Run every scanner on the files of `root` that git tracks, as they are in the working tree, one after the other.

    With `security_only`, run just the built-in security scanners, without a model or quality checks.
    `review` is the review by the model, which gives {"findings", "errors"}, or None to do without. With `lookup`, package
    names and versions go to OSV.dev, through `transport` if there is one, which can be a Local to send nothing. A scanner that fails does not stop the others.
    Findings of the kind sca have `exploit` when there is local data about exploitation: see advisories.py.
    With `resolve_unpinned`, the names and versions of Python packages, and of those that they need, go to the package index, through
    `index_transport` if there is one, for the versions, the requirements and the licences: see dependencies.py.
    Returns {
        findings   identified, without repeats and the most severe first. Those of DIGESTED have a `digest`, but for a few in a scan with very many
        kinds      the kinds that this scan has an answer for. Not the one of a scanner that failed. One that was turned off is among them
        errorsByKind, skippedByKind    only kinds that have any
        facts      numbers for the report
        summaries  what a scanner itself counts, by kind. Only those of SUMMARISE and that of the dependencies do
        components, assets    of the SBOM and the cryptography, None when these failed
    }
    """
    scan = _Scan(exclude, lookup, transport, review, on_progress, excluded_files(root, exclude), resolve_unpinned, index_transport, lookup_unverified)
    findings: list[dict] = []
    kinds: list[str] = []
    errors: dict[str, list[str]] = {}
    skipped: dict[str, list[dict]] = {}
    lists: dict[str, list | None] = {"components": None, "assets": None}
    summaries: dict[str, dict] = {}
    abouts: dict[tuple[str, int, str], str] = {}

    def kept(items: list[dict], name: str) -> list[dict]:
        # ponytail: the scanners have no exclusions of their own, so they still read these files. A duplicated block goes by its first place.
        return [item for item in items if item[name] not in scan.excluded]

    for step_kinds, line, work in STEPS:
        if security_only and step_kinds[0] not in SECURITY_KINDS:
            continue
        if step_kinds != ("ai",) or review:
            on_progress(line)
        try:
            result = work(root, scan)
        except Exception as err:
            on_error(err)
            # Its own text can hold paths.
            errors[step_kinds[0]] = [describe(err) if is_auth_error(err) else "This scanner failed; the terminal has the details."]
            continue
        found = [{"kind": step_kinds[0], **f} for f in kept(result["findings"], "file")]
        if step_kinds == ("ai",):
            # It looks for secrets as well. Only those are news that are in the last commit and not in the files.
            known = {(f["fingerprint"], f["file"]) for f in findings if f["kind"] == "secrets"}
            found = [{**f, "kind": "secrets"} if "fingerprint" in f else f for f in found if "fingerprint" not in f or (f["fingerprint"], f["file"]) not in known]
        findings += found
        abouts.update(result.get("abouts", {}))
        if result.get("errors"):
            errors[step_kinds[0]] = list(result["errors"])
        if left_out := kept(result.get("skipped", []), "path"):
            more = result.get("skippedMore", 0) + max(0, len(left_out) - MAX_SKIPPED)
            skipped[step_kinds[0]] = left_out[:MAX_SKIPPED] + ([{"path": "…", "reason": f"{more} more"}] if more else [])
        # Errors and nothing found, as when offline: "nothing" would then take the place of what an earlier scan found.
        kinds += [kind for kind in step_kinds if not result.get("errors") or any(f["kind"] == kind for f in found) or kind != step_kinds[0]]
        for name in lists:
            if name in result:
                lists[name] = kept(result[name], "file")
        if result.get("summary"):
            # Again without the excluded files, which these scanners do not know.
            summarise = SUMMARISE.get(step_kinds[0])
            summaries[step_kinds[0]] = summarise(found) if summarise else result["summary"]

    ordered = with_digests(root, sorted(identified(with_context(root, without_repeats(findings))), key=by_severity), abouts)
    for kind, number in Counter(f["kind"] for f in ordered if f["kind"] in DIGESTED and "digest" not in f).items():
        skipped.setdefault(kind, []).append({"path": "digests", "reason": f"{number} findings have no digest, so a later scan cannot tell whether their text changed"})
    try:
        ordered = with_exploits(ordered)
    except Exception as err:
        on_error(err)
        skipped.setdefault("sca", []).append({"path": "advisories", "reason": "the local data about exploitation could not be read"})
    count = Counter()
    stored = []
    for finding in ordered:
        count[finding["kind"]] += 1
        if count[finding["kind"]] <= MAX_FINDINGS:
            stored.append(finding)
    for kind, number in count.items():
        if number > MAX_FINDINGS:
            skipped.setdefault(kind, []).append({"path": "findings", "reason": f"{number - MAX_FINDINGS} more, none of them more severe, are not listed"})
    return {"findings": stored, "kinds": kinds, "errorsByKind": errors, "skippedByKind": skipped, "facts": _facts(root, scan, lists, errors), "summaries": summaries, **lists}


def _facts(root: str, scan: _Scan, lists: dict, errors: dict) -> dict:
    components, assets = lists["components"], lists["assets"]
    facts = {"size": _size(root, scan.excluded)}
    if components is not None:
        # Each version once, however many lock files it is in.
        packages, vulnerable, conflicting = set(), set(), set()
        for c in components:
            # One of which the requirements conflict has none, and was not looked up.
            if not c["version"]:
                continue
            packages.add((c["ecosystem"], c["name"], c["version"]))
            if c["vulnerabilities"]:
                vulnerable.add((c["ecosystem"], c["name"], c["version"]))
            elif "conflict" in c:
                conflicting.add((c["ecosystem"], c["name"], c["version"]))
        # Nobody knows without an answer from OSV.dev.
        is_answered = scan.lookup and "sca" not in errors
        checked = packages & scan.looked_up
        facts |= {"packages": len(packages), "healthyPackages": len(checked - vulnerable - conflicting) if is_answered else None, "uncheckedPackages": len(packages - checked - vulnerable) if is_answered else None}
    if assets is not None:
        summary = summarise_crypto(assets)
        facts |= {"cryptoByRating": summary["byRating"], "callSites": summary["total"], "testCallSites": sum(asset["test"] for asset in assets)}
    return facts
