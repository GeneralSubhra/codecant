"""Supply-chain risks in the files of a repository: installation scripts, integrity in lock files, and where dependencies come from.

Reads tracked files only. It asks no registry, runs no script and no package manager, and does not look at installed packages.
"""

import hashlib
import json
import posixpath
import re
import tomllib
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import unquote, urlsplit

from ..gitdiff import git
from ..secretscan import redact_secrets
from . import tracked_texts
from .complexity import ParserError
from .dependencies import EDITABLE, MAX_LOCK_BYTES, NPM_FILES, NPM_LOCKS, OTHER_LOCK, REQUIREMENT_FILE, LockReader, _entry_finder, _logical_lines, _read_manifest
from .docstrings import VENDORED, Budget, is_test_code
from .iac import COMMIT
from .lockformats import _yaml
from .sast import IGNORED, MAX_VALUE, OUT_OF_MEMORY, REDACTED, TOO_MUCH_WORK, Hit, Rule, TooManySteps, add_findings, build_findings, redact_line, visible
from .sbom import _address

RULES = {
    "OC-SC-SCRIPT-001": Rule("major", "CWE-494", "Installation script runs a download", "This runs when the package is installed or built. It downloads something and executes it without checking what arrived. Whoever controls the address, now or later, runs commands on every machine that installs this. Ship the file, or check a known hash before running it."),
    "OC-SC-SCRIPT-002": Rule("critical", "CWE-506", "Installation script runs encoded code", "This runs when the package is installed or built. It decodes base64 or hexadecimal text and executes it, which hides what is run. Malicious packages do this, honest ones rarely have a reason to. Decode the text without running it, and find out who added it."),
    "OC-SC-SCRIPT-003": Rule("critical", "CWE-506", "Installation script sends credentials", "This runs when the package is installed or built. It reads credentials or environment secrets and passes them to a network request. That is how malicious packages steal the keys of developers and build servers. Find out who added it, and replace the credentials of machines that ran it."),
    "OC-SC-SCRIPT-004": Rule("major", "CWE-73", "Installation script writes outside the project", "This runs when the package is installed or built. It changes files of the user or the system, such as a shell profile or a program folder. Installing a dependency should not do that, and it can keep code running after the project is removed. Make it a separate step that the user starts."),
    "OC-SC-SCRIPT-005": Rule("minor", None, "Packages with installation scripts", "The lock file marks packages that run a script of their own when they are installed, with the rights of whoever installs them. That is ordinary for packages with native code, so this is only a list to look over. Install with --ignore-scripts and allow the ones that are needed."),
    "OC-SC-LOCK-001": Rule("major", "CWE-353", "Locked packages without a checksum", "The lock file names packages from a registry but no checksum for them. The package manager then accepts whatever the registry or a mirror delivers under that version. Remove these entries and lock them again, so that the checksums are added."),
    "OC-SC-LOCK-002": Rule("minor", "CWE-328", "Locked packages with only a SHA-1 checksum", "SHA-1 is the only checksum of these packages. Two different files with the same SHA-1 can be made, so it proves little. Lock them again with a current version of the package manager, which records SHA-512."),
    "OC-SC-LOCK-003": Rule("major", "CWE-319", "Packages downloaded without encryption", "These packages are fetched over plain http://. Anyone on the network path can see the request and change the answer. Use the https:// address."),
    "OC-SC-LOCK-004": Rule("minor", "CWE-353", "Only some requirements have hashes", "Some requirements in this file have a hash and others have none. pip refuses to install such a file, and other tools install the ones without a hash unchecked. Generate the file again with hashes for all of them."),
    "OC-SC-LOCK-005": Rule("critical", "CWE-345", "Lock file replaces a package with another", "The address that the lock file gives for this package is that of a package with another name, and nothing in the project asks for that. The checksum then fits the replacement, so an installation does not notice. That is how a poisoned lock file brings in malicious code. Find out who changed it, do not install from it, and lock the package again."),
    "OC-SC-LOCK-006": Rule("major", "CWE-345", "Lock file names one version and downloads another", "The version that the lock file gives for this package is not the one at its address. Reviews and vulnerability checks then look at a version that is not installed. Find out who changed it, and lock the package again."),
    "OC-SC-SOURCE-001": Rule("major", "CWE-829", "Git dependency without a fixed commit", "This dependency comes from a Git repository, by a branch, a tag or no version at all, and no lock file fixes the commit. Its owner can change what you install at any time. Refer to a full commit hash."),
    "OC-SC-SOURCE-002": Rule("minor", "CWE-829", "Dependency from a direct address", "This dependency is a file at an address and not a package of a registry. No registry keeps its versions, and known vulnerabilities are not matched to it. Prefer the registry, or keep a checked copy of the file."),
    "OC-SC-SOURCE-003": Rule("major", "CWE-345", "Locked packages from another host", "The lock file takes these packages from another host than the rest of the same scope. An edited lock file can replace a package that way, and its checksum then fits the replacement. Check that the host is a mirror you use, or lock the packages again."),
    "OC-SC-SOURCE-004": Rule("minor", "CWE-829", "Dependency is another package under its name", "This entry installs a package with a different name than the one the code imports. That can be on purpose, as with a compatible replacement, but it hides which package runs. Check that the target is the one you mean."),
    "OC-SC-SOURCE-005": Rule("major", "CWE-295", "Package downloads without a certificate check", "This setting turns off the check of the server's certificate, or uses a package index over plain http://. Anyone on the network path can then replace packages. Remove it, and add the certificate of a private authority if there is one."),
    "OC-SC-SOURCE-006": Rule("major", "CWE-427", "Private packages can be replaced from a public index", "pip looks for every package in all of these indexes and takes the highest version. If one of them is public, anyone can publish a package there with the name of a private one and a higher version. Use one index that serves both, or pin every requirement with hashes."),
    "OC-SC-SOURCE-007": Rule("minor", None, "Dependencies without a lock file", "This application names dependencies, but no lock file is tracked for them. Each installation can then get other versions, without a checksum and without anyone looking. Commit the lock file of the package manager."),
    "OC-SC-SOURCE-008": Rule("major", "CWE-829", "Lock file takes a package from a place the project does not ask for", "The lock file takes this package from a Git repository, an address, a folder or a package with another name, and no manifest of the project asks for that. The address can also be one that does not clearly name the package. Either another package asks for it, or someone changed the lock file. In both cases the code does not come from where the name suggests. Find out what asks for it, and check that place before you install."),
}

# Names that a finding lists.
MAX_NAMED = 5
MAX_NAME = 100


@dataclass(slots=True)
class _Repository:
    # The names of all tracked files.
    names: set[str]
    # Where the manifests themselves take packages from, other than by a version: see _source(), and as they write it. Not by name, because a lock file can have another one.
    declared: set[str] = field(default_factory=set)
    # The names of packages that a package.json asks for under another name, also where it overrides what others ask for.
    aliased: set[str] = field(default_factory=set)
    # The hosts of the registries that an .npmrc names.
    registries: set[str] = field(default_factory=set)
    # The hosts that a composer.json has packages from, next to Packagist.
    composer_hosts: set[str] = field(default_factory=set)
    # The files that an installation script runs, with the event, the manifest and its commands.
    run_by: dict[str, tuple[str, str, str]] = field(default_factory=dict)
    # Which package.json files are of packages in a workspace and which are not, each with whether test code says so.
    members: list[tuple[re.Pattern, bool]] = field(default_factory=list)
    others: list[tuple[re.Pattern, bool]] = field(default_factory=list)
    # What could not be checked in a file.
    notes: dict[str, list[str]] = field(default_factory=dict)

    # The same by folder.
    folders: dict[str, set[str]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for name in self.names:
            self.folders.setdefault(posixpath.dirname(name), set()).add(posixpath.basename(name))

    def beside(self, file: str, wanted: Callable[[str], bool], *, above: bool = False) -> bool:
        """Whether there is such a file in the folder of `file`, or also in one above it, where a workspace has its lock file."""
        folder = posixpath.dirname(file)
        while not any(map(wanted, self.folders.get(folder, ()))):
            if not above or not folder:
                return False
            folder = posixpath.dirname(folder)
        return True

    def asks(self, specs: Iterable[str], folder: str) -> None:
        """Notes from where these specs of a manifest in `folder` take a package."""
        for spec in map(_unpatched, specs):
            if ":" in spec or "/" in spec:
                self.declared |= {_source(spec, folder), spec.partition("#")[0]}

    def is_asked(self, address: str, folder: str) -> bool:
        """Whether a manifest asks for this address in a lock file in `folder`, or it is a package of the workspace."""
        source = _source(address, folder)
        is_local = source.startswith("file:")
        return source in self.declared or address.partition("#")[0] in self.declared or (is_local and (source[5:] == (folder or ".") or self.is_member(source[5:])))

    def is_member(self, folder: str, *, tests: bool = True) -> bool:
        """Whether a folder is a package of a workspace. Without `tests`, not when only test code says so."""
        file = posixpath.normpath(posixpath.join(folder, "package.json"))
        return file in self.names and not any(pattern.fullmatch(file) for pattern, _ in self.others) and any(pattern.fullmatch(file) for pattern, in_tests in self.members if tests or not in_tests)

    def is_test(self, file: str) -> bool:
        """Whether this is test code, which is not installed. A package of a workspace is, whatever its folder is called."""
        file = self.run_by[file][1] if file in self.run_by else file
        return is_test_code(file) and not (posixpath.basename(file) == "package.json" and self.is_member(posixpath.dirname(file), tests=False))


# What is shown

# What is before the last @ of the host is the user, whatever characters it has.
URL = re.compile(r"""(?<![\w+.-])([A-Za-z][\w+.-]{0,20}://)(?:[^/\s]*@)?([^\s"'`<>,|)]*+)""")


def _without_secrets(text: str) -> str:
    """The text with only those addresses that have nothing in them that can be a secret. The others keep their scheme."""
    return URL.sub(lambda url: _address(url[1] + url[2]) or f"{url[1]}{REDACTED}", text)


def _shown(name: str) -> str:
    return visible(redact_secrets(_without_secrets(name[:MAX_VALUE])))[:MAX_NAME]


# ponytail: a command that goes on in more lines than this is cut. With the whole file every change in it would make each of its findings new.
MAX_CONTINUED = 200


def full_line(lines: list[str], number: int) -> str:
    """A line with those below that continue it after a backslash. "" for one that the file does not have."""
    parts = []
    for line in lines[number - 1 : number - 1 + MAX_CONTINUED]:
        parts.append(line.strip())
        if not parts[-1].endswith("\\"):
            break
    return "\n".join(parts)


@dataclass(frozen=True, slots=True)
class _Place(Hit):
    """A hit that is about more or something else than its line.

    A decision about its finding holds for its `subject` and not for another one, such as a package that comes later.
    `about` is all that has to stay as it is for the finding to be the same, by default the subject. It can hold passwords.
    """

    subject: tuple[str, ...] = ()
    about: str | None = None


def _grouped(rule: str, rows: Iterable[tuple[str | int, ...]], lines: list[str], also: Iterable[str] = ()) -> Iterator[_Place]:
    """One hit for all of these places in a file, and one for each that has the ignore marker.

    Each is a line, a name, an address, and what else has to stay as it is. `also` has to as well.
    """
    rows = list(rows)
    ignored = {row[0] for row in rows if IGNORED.search(lines[row[0] - 1])}
    yield from (_Place(line, rule) for line in ignored)
    rows = [row for row in rows if row[0] not in ignored]
    if rows:
        names = [f"{_shown(name)} (line {line})" for line, name, *_ in rows[:MAX_NAMED]]
        more = f" and {len(rows) - MAX_NAMED} more" if len(rows) > MAX_NAMED else ""
        # Nearly every update of a project changes which packages have a script. That they have one is no more than a hint.
        is_hint = rule == "OC-SC-SCRIPT-005"
        subject = () if is_hint else tuple(sorted({f"{row[1]} {row[2]}" for row in rows}))
        about = "" if is_hint else "\n".join([*sorted({" ".join(row[1:]) for row in rows}), *also])
        yield _Place(rows[0][0], rule, detail=f" {len(rows)} here: {', '.join(names)}{more}.", subject=subject, about=about)


def _line_of(lines: list[str], budget: Budget, text: str, after: str = "") -> int:
    """The first line with `text`, from the first one with `after` on."""
    # ponytail: the standard parsers give no lines. A name that is also further up gets that line. A parser with positions would tell.
    budget.spend(len(lines))
    start = next((i for i, line in enumerate(lines) if after in line), 0)
    return next((i for i, line in enumerate(lines[start:], start + 1) if text in line), start + 1)


# Installation scripts
#
# ponytail: patterns on lines, with names followed from assignment to use inside one file. Files that a script imports, and code
# that is put together from pieces, are not seen. The upgrade path is the tokenizer of sast.py and a real data flow.

DOWNLOAD = r"(?:\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b|\bDownloadString\()"
SHELL = r"(?:(?:ba|z|da|a|k)?sh|iex|Invoke-Expression|pwsh|powershell)"
# `| python -m json.tool` reads the download as data.
INTERPRETER = rf"(?:sudo\s{{1,9}}(?:-\S{{1,20}}\s{{1,9}}){{0,3}})?(?:/\S{{1,50}}/)?(?:{SHELL}|(?:node|python[0-9.]{{0,4}}|perl|ruby|php)(?!\s{{1,9}}-[a-z]))(?=[\s;|&)\"'\\]|\Z)"
PIPE = r"(?:(?:[^|;&\n]|&(?!&)){1,300}\|){1,3}\s{0,9}"
# `sh -c "$(`, `bash <(`, `eval "$(`
SUBSTITUTE = r"(?:\b(?:ba|z|da|a|k)?sh(?:\s{1,9}-\w{1,9})?|\beval|\bsource|(?<!\S)\.)\s{1,9}[\\\"']{0,4}(?:\$\(|<\(|`)\s{0,9}"
DECODER = r"\b(?:base64\s{1,9}(?:-\w{0,3}[dD]\b|--decode)|xxd\s{1,9}-r|openssl\s{1,9}(?:enc\s{1,9})?-?base64\s{1,9}-d)"
SHELL_RUNS_DOWNLOAD = re.compile(rf"{DOWNLOAD}{PIPE}{INTERPRETER}|{SUBSTITUTE}{DOWNLOAD}|\b(?:iex|Invoke-Expression)\b[^\n;]{{0,200}}?{DOWNLOAD}", re.IGNORECASE)
SHELL_RUNS_ENCODED = re.compile(rf"{DECODER}{PIPE}{INTERPRETER}|{SUBSTITUTE}[^;\n]{{0,500}}?{DECODER}|\b(?:powershell|pwsh)\b[^\n;|]{{0,200}}?\s-e\w{{0,14}}\s{{1,9}}[\"']?[A-Za-z0-9+/=]{{40}}", re.IGNORECASE)
FETCHED = re.compile(r"\b(?:curl|wget)\b(?P<rest>[^;|&\n]{1,1000})", re.IGNORECASE)
OUTPUT = re.compile(r"(?:\s-[a-zA-Z]{0,9}[oO]|\s--output(?:-document)?|>)[\s=]{0,3}[\"']?([^\s\"';|&]{1,200})")
FETCHED_NAME = re.compile(r"://[^\s\"';|&?#]{1,300}/([\w.-]{1,100})")
# The word after each place where a command can start, and after each program that runs a file. The word itself is not taken, because it can be such a program.
STARTS = re.compile(rf"(?:(?:\A|[;&|(\"'])\s{{0,9}}(?:sudo\s{{1,9}})?|\b(?:{SHELL}|node|python[0-9.]{{0,4}}|perl|ruby|php|source|exec|sudo)\s{{1,9}}(?:-\S{{1,20}}\s{{1,9}}){{0,3}})[\"']?(?=([^\s\"';&|:]{{1,200}}+))")
CHECKED = re.compile(r"sha(?:1|224|256|384|512)|md5|createHash|hashlib|--verify|cosign|minisign", re.IGNORECASE)
SECRET_WORD = r"\w{0,40}(?:TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|_KEY)"
SECRET_FILE = r"\.(?:ssh/|aws/|netrc\b|npmrc\b|pypirc\b|git-credentials\b|docker/config|kube/config|config/gcloud)"
SENDER = re.compile(r"\b(?:curl|wget|nc|ncat)\b")
SHELL_READS_SECRET = re.compile(rf"\$\{{?{SECRET_WORD}\b\}}?(?!@)|\$\((?:env|printenv|set)\b|(?:~|\$HOME|\$\{{HOME\}})/{SECRET_FILE}|(?:\A|[;&|(])\s{{0,9}}(?:env|printenv|set)\s{{0,9}}\|[^;&\n]{{0,200}}?\b(?:curl|wget|nc)\b")
# A token that is sent to log in with is not stolen, as in a download from a private repository.
LOG_IN = re.compile(r"authorization|private-token|job-token|_authToken|\bauth\b|\s(?:-u|--user|--netrc\S{0,9}|--key|--cert|-H|--header)\b", re.IGNORECASE)
OUTSIDE = r"(?:(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|%APPDATA%)[/\\](?!\.cache\b|\.npm\b|Library/Caches)|/(?:etc|usr|bin|sbin|opt|root|Library)/)"
SHELL_WRITES_OUTSIDE = re.compile(rf"(?:>\s{{0,9}}|\btee\s{{1,9}}(?:-a\s{{1,9}})?)[\"']?{OUTSIDE}|\b(?:cp|mv|ln|install|rsync)\s[^;&|\n]{{1,300}}?\s[\"']?{OUTSIDE}[^\s;&|)]{{0,200}}\s{{0,9}}(?=\Z|[;&|)])|\bcrontab\s{{1,9}}(?!-l\b)\S|\bsystemctl\s{{1,9}}(?:--user\s{{1,9}})?enable\b")
SHELL_RULES = (("OC-SC-SCRIPT-001", SHELL_RUNS_DOWNLOAD), ("OC-SC-SCRIPT-002", SHELL_RUNS_ENCODED), ("OC-SC-SCRIPT-004", SHELL_WRITES_OUTSIDE))

# In JavaScript, Python, Rust and PHP. The names of variables are followed from these on.
NETWORK = re.compile(
    r"\b(?:fetch|urlopen|urlretrieve|got|needle|axios(?:\.\w{1,20})?|superagent\.\w{1,20}|request(?:\.(?:get|post|put))?|https?\.(?:get|request)|requests\.(?:get|post|put|request)|httpx\.\w{1,20}|(?:ureq|reqwest(?:::blocking)?)::\w{1,20})\s{0,3}\(|\bfile_get_contents\(\s{0,9}[\"']https?:"
)
DECODES = re.compile(r"\b(?:b(?:64|32|85)decode|unhexlify|bytes\.fromhex|atob|base64_decode|hex2bin)\s{0,3}\(|(?<!digest\()(?<!toString\()[\"'](?:base64|hex)[\"']\s{0,3}\)")
READS_SECRET = re.compile(
    rf"(?:stringify|dict|str|repr|dumps|Object\.\w{{1,20}})\(\s{{0,9}}(?:process\.env|os\.environ)\s{{0,9}}[,)]|process\.env(?:\.|\[[\"']){SECRET_WORD}\b|(?:environ(?:\.get)?|getenv)[\[(]\s{{0,9}}[\"']{SECRET_WORD}\b"
    rf"|[\"'`/~]{SECRET_FILE}|\bid_(?:rsa|ed25519)\b"
)
HOME = re.compile(r"\bhomedir\(\)|process\.env\.(?:HOME|USERPROFILE|APPDATA)\b|expanduser\(|\bPath\.home\(\)|[\"'`](?:~|/etc|/usr|/opt|/Library)/")
# An ordinary place for downloads, and the other thing that is asked of a path.
CACHE = re.compile(r"cache|exists|\btmp", re.IGNORECASE)
CALLS = r"(?:system|[pP]open|run|(?:subprocess\.|(?<![\w.]))call|check_call|check_output|spawn(?:Sync|[lv]p?e?)?|exec(?:Sync|Async|File|FileSync|a|[lv]p?e?)?|shell_exec|passthru|startfile)"
RUNS = re.compile(rf"\b{CALLS}\s{{0,3}}\((.{{0,500}})")
# Such as `Command::new("sh").arg("-c")`.
NEAR_RUN = re.compile(rf"\b{CALLS}\s{{0,3}}\(|\.args?\(")
EVALUATES = re.compile(r"(?:(?<![\w.$])(?:eval|Function)|\bvm\.\w{1,30}|\._compile)\s{0,3}\((.{0,500})")
WRITES = re.compile(r"\b(?:(?:write|append)File(?:Sync)?|createWriteStream|open|file_put_contents)\s{0,3}\(([^,\n]{0,200}),?(.{0,200})|^(.{1,300}?)\.write_(?:text|bytes)\((.{0,200})")
RETRIEVES = re.compile(r"\burlretrieve\([^,\n]{1,300},([^,)\n]{1,200})")
SENDS = re.compile(r"\b([\w$]{1,60})\.(?:write|end|send\w{0,10})\((.{0,300})")
# What an argument starts with before its first name: calls, brackets and text prefixes.
WRAPPED = re.compile(r"(?:[\w.]{1,50}\s{0,3}\(|\[|\s|(?:await|new)\s)*+")
WORD = re.compile(r"[A-Za-z_$][\w$]*+")
ASSIGNED = re.compile(r"(?<![\w$])([\w$]{1,60}+)\s{0,9}[+:]?=(?![=>])|\{\s{0,9}([\w$]{1,60})[^{}\n]{0,100}\}\s{0,9}=(?![=>])|\bas\s{1,9}([\w$]{1,60})|(?<![\w$])([\w$]{1,60}+)\)?\s{0,9}=>|\bfunction\s{0,9}\w{0,60}\(([\w$]{1,60})")
COMMENT = ("#", "//", "*", "/*")
# How many lines later the arguments of a call can be.
NEAR = 3
# Downloaded files that are looked for in the lines after them.
MAX_FETCHED = 20
MAX_CALL_LINES = 20


class _Names:
    """The variables of a file that can hold what a pattern gives."""

    def __init__(self, source: re.Pattern, stops: re.Pattern | None = None) -> None:
        self.source, self.stops, self.names = source, stops, set()

    def has(self, text: str) -> bool:
        return not (self.stops and self.stops.search(text)) and (bool(self.source.search(text)) or not self.names.isdisjoint(WORD.findall(text)))

    def follow(self, unit: str) -> None:
        if self.has(unit):
            self.names.update(name for groups in ASSIGNED.findall(unit) for name in groups if name)

    def leads(self, arguments: str) -> bool:
        """Whether the arguments start with it. `run("git checkout " + version)` does not run the version."""
        wrapped = WRAPPED.match(arguments)
        word = WORD.match(arguments, wrapped.end())
        return bool(self.source.search(arguments)) or bool(word and word[0] in self.names) or not self.names.isdisjoint(WORD.findall(wrapped[0]))


def _script_lines(text: str, budget: Budget) -> Iterator[tuple[int, str]]:
    """The lines without comments, each with those that it goes on in after a backslash."""
    start, parts = 0, []
    for number, line in enumerate(text.split("\n"), 1):
        budget.spend()
        line = line.strip()
        start = start or number
        if not line.startswith(COMMENT):
            parts.append(line.removesuffix("\\"))
        if line.endswith("\\") and not line.startswith(COMMENT):
            continue
        if parts:
            yield start, " ".join(parts)
        start, parts = 0, []
    if parts:
        yield start, " ".join(parts)


def _shell_hits(lines: list[tuple[int, str]], budget: Budget, is_shell: bool) -> Iterator[Hit]:
    # The latest last. A dictionary keeps that order.
    fetched: dict[str, None] = {}
    near = 0
    for number, line in lines:
        if not is_shell:
            # In other languages only what is passed to a shell, not a help text.
            if call := NEAR_RUN.search(line):
                near = number + (NEAR if line.count("(", call.start()) > line.count(")", call.start()) else 0)
            if number > near:
                continue
        for rule, pattern in SHELL_RULES:
            if pattern.search(line):
                yield Hit(number, rule)
        if SENDER.search(line) and SHELL_READS_SECRET.search(line) and not LOG_IN.search(line):
            yield Hit(number, "OC-SC-SCRIPT-003")
        if CHECKED.search(line):
            fetched.clear()
            continue
        for command in FETCHED.finditer(line):
            output = OUTPUT.search(command["rest"])
            name = output[1].replace("\\", "/").rpartition("/")[2] if output and "://" not in output[1] else ""
            if not name:
                name = next(iter(FETCHED_NAME.findall(command["rest"])), "")
            if len(name) > 1:
                fetched[name] = None
            if len(fetched) > MAX_FETCHED:
                fetched.pop(next(iter(fetched)))
        if fetched:
            for path in _started(line, budget):
                if path.rstrip(")").rpartition("/")[2] in fetched:
                    yield Hit(number, "OC-SC-SCRIPT-001")
                    break


def _started(line: str, budget: Budget) -> Iterator[str]:
    for match in STARTS.finditer(line):
        budget.spend()
        yield match[1]


def _code_hits(lines: list[tuple[int, str]], budget: Budget, is_checked: bool) -> Iterator[Hit]:
    network, decoded, home = _Names(NETWORK), _Names(DECODES), _Names(HOME, CACHE)
    secret = _Names(READS_SECRET, LOG_IN)
    # Files that a download was written to: variables, and names in quotes.
    saved: set[str] = set()
    depth = last = 0
    for number, line in lines:
        for unit in line.split(";"):
            budget.spend()
            for names in (network, decoded, home, secret):
                names.follow(unit)
            for match in EVALUATES.finditer(unit):
                if network.has(match[1]):
                    yield Hit(number, "OC-SC-SCRIPT-001")
                if decoded.has(match[1]):
                    yield Hit(number, "OC-SC-SCRIPT-002")
            for match in RUNS.finditer(unit):
                if network.leads(match[1]) or (not is_checked and any(name in match[1] for name in saved)):
                    yield Hit(number, "OC-SC-SCRIPT-001")
                if decoded.leads(match[1]):
                    yield Hit(number, "OC-SC-SCRIPT-002")
            for match in WRITES.finditer(unit):
                target, data = (match[1], match[2]) if match[1] is not None else (match[3], match[4])
                if match[0].startswith("open") and not re.search(r"[\"'][rbt+]{0,3}[wax]", data):
                    continue
                if home.has(target):
                    yield Hit(number, "OC-SC-SCRIPT-004")
                if network.has(data):
                    saved.update(_file_names(target))
            for match in RETRIEVES.finditer(unit):
                saved.update(_file_names(match[1]))
            call = NETWORK.search(unit)
            if call and depth <= 0:
                depth, last = 0, number + MAX_CALL_LINES
            is_inside = call or (depth > 0 and number <= last)
            if is_inside:
                depth += (after := unit[call.start() if call else 0 :]).count("(") - after.count(")")
                if secret.has(after):
                    yield Hit(number, "OC-SC-SCRIPT-003")
            elif any(match[1] in network.names and secret.has(match[2]) for match in SENDS.finditer(unit)):
                yield Hit(number, "OC-SC-SCRIPT-003")


def _file_names(target: str) -> Iterator[str]:
    """The variable or the literal that a path is given by."""
    target = target.strip()
    text = target.strip("\"'`")
    if len(text) > 2 and (text != target or WORD.fullmatch(text)):
        yield text


SHELL_FILE = re.compile(r"\.(?:sh|bash|ps1)\Z")
SCRIPT_FILE = re.compile(r"\.(?:[cm]?[jt]s|py|sh|bash|ps1|php|rb|pl)\Z")


def _script_hits(name: str, text: str, budget: Budget) -> Iterator[Hit]:
    lines = list(_script_lines(text, budget))
    is_shell = bool(SHELL_FILE.search(name))
    yield from _shell_hits(lines, budget, is_shell)
    if not is_shell:
        yield from _code_hits(lines, budget, bool(CHECKED.search(text)))


NPM_EVENTS = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare", "dependencies", "pnpm:devPreinstall")
COMPOSER_EVENTS = re.compile(r"(?:pre|post)-(?:install-cmd|update-cmd|autoload-dump|package-(?:install|update))|post-(?:root-package-install|create-project-cmd)")
OTHER_SCRIPT = re.compile(r"(?:\b(?:npm|pnpm|yarn|bun)\s{1,9}(?:run|run-script)\s{1,9}|(?:\A|\s)@)([\w:.-]{1,100})")
TOKEN = re.compile(r"[^\s;&|\"'`()<>=]++")


def _manifest_scripts(file: str, scripts: Any, events: Callable[[str], bool], lines: list[str], repo: _Repository, budget: Budget) -> Iterator[Hit]:
    """What the commands do that run at an installation. Notes the files of the repository that they run in `repo`."""
    if not isinstance(scripts, dict):
        return
    hits = []
    # The event that starts each script.
    started = {name: name for name in scripts if events(name)}
    queue = list(started)
    while queue:
        name = queue.pop()
        commands = scripts[name] if isinstance(scripts[name], list) else [scripts[name]]
        line = _line_of(lines, budget, f'"{name}"', '"scripts"')
        for command in (command for command in commands if isinstance(command, str)):
            rows = [(1, command.replace("\n", " "))]
            for hit in (*_shell_hits(rows, budget, True), *_code_hits(rows, budget, bool(CHECKED.search(command)))):
                hits.append(_Place(line, hit.rule, detail=f" It is run by {started[name]}.", subject=tuple(filter(_is_text, commands))))
            for other in OTHER_SCRIPT.findall(command):
                if other in scripts and other not in started:
                    started[other] = started[name]
                    queue.append(other)
            for token in TOKEN.findall(command):
                budget.spend()
                path = posixpath.normpath(posixpath.join(posixpath.dirname(file), token.replace("\\", "/")))
                for candidate in (path, f"{path}.js", f"{path}/index.js"):
                    if candidate in repo.names and SCRIPT_FILE.search(candidate):
                        repo.run_by.setdefault(candidate, (started[name], file, ""))
    # A script can get a value from the one that starts it.
    about = json.dumps({name: scripts[name] for name in sorted(started)})
    repo.run_by.update({script: (event, manifest, about) for script, (event, manifest, _) in repo.run_by.items() if manifest == file})
    yield from (replace(hit, about=about) for hit in hits)


def _is_text(value: Any) -> bool:
    return isinstance(value, str)


# Addresses

GIT = re.compile(r"git[+:@]|(?:github|gitlab|bitbucket|gist):|[\w+]{1,20}://[^\s#]{1,500}\.git(?:[#@?]|\Z)|https?://(?:www\.)?github\.com/[^/\s]{1,100}/[^/\s#]{1,100}(?:#|\Z)", re.IGNORECASE)
# As in `user/repository#branch`.
SHORTHAND = re.compile(r"[A-Za-z0-9][\w.-]{0,100}/[\w.-]{1,100}(?:#.{0,200})?", re.ASCII)
FULL_COMMIT = re.compile(rf"(?<![0-9a-f])(?:{COMMIT.pattern})(?![0-9a-f])")
# An archive that these hosts make of a commit has no checksum, but its address says what is in it. Only there: any host can have 40 digits in a path.
OWNED = r"[\w.-]{1,100}/[\w.-]{1,100}"
ARCHIVE = r"\.(?:tar\.gz|tgz|zip)"
COMMIT_ARCHIVE = re.compile(
    rf"https://(?:codeload\.github\.com/({OWNED})/(?:legacy\.)?(?:tar\.gz|zip)/(?:{COMMIT.pattern})|github\.com/({OWNED})/archive/(?:{COMMIT.pattern}){ARCHIVE}"
    rf"|api\.github\.com/repos/({OWNED})/(?:tar|zip)ball/(?:{COMMIT.pattern})|bitbucket\.org/({OWNED})/get/(?:{COMMIT.pattern}){ARCHIVE}"
    rf"|gitlab\.com/({OWNED}(?:/[\w.-]{{1,100}}){{0,9}}?)/(?:-/archive/(?:{COMMIT.pattern})/[\w.-]{{1,200}}|repository/archive{ARCHIVE}\?ref=(?:{COMMIT.pattern}))"
    rf"|gitlab\.com/api/v4/projects/([\w.%-]{{1,400}})/repository/archive{ARCHIVE}\?(?:ref|sha)=(?:{COMMIT.pattern}))(?:#.*)?"
)
HOSTED = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org", "gist": "gist.github.com"}
LOOPBACK = ("localhost", "127.0.0.1", "::1")
NPM_HOST = "registry.npmjs.org"
# Yarn's name for it.
SAME_HOST = {"registry.yarnpkg.com": NPM_HOST}


def _host(url: str) -> str:
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return SAME_HOST.get(host, host)


def _is_web(url: Any) -> bool:
    return isinstance(url, str) and url.lower().startswith(("https://", "http://"))


def _is_plain(url: Any) -> bool:
    return isinstance(url, str) and "http://" in url[:40].lower() and _host(url[url.lower().find("http://") :]) not in LOOPBACK


# Python, npm and Git read a backslash, white space, a missing slash and `..` in different ways, so an address with one of these tells nothing.
HOST = r"([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)"
SEGMENT = r"(?!\.{1,2}(?:[/?#]|\Z))[\w.~!$'()*+,;=:@-]+"
ADDRESS = re.compile(rf"https?://{HOST}(?::\d{{1,5}})?((?:/[^/?#\\\s]+)+)", re.ASCII)
PATH = re.compile(rf"(?:/{SEGMENT})+", re.ASCII)
GIT_ADDRESS = re.compile(
    rf"(?:git\+)?(?:(?:https?|ssh|git)://(?:[^@/?#\\\s]*@)?{HOST}(:\d{{1,5}})?[/:]|git@{HOST}:|(github|gitlab|bitbucket|gist):)({SEGMENT}(?:/{SEGMENT})*)/?(?:\?[^#\s]*)?(?:#.*)?", re.ASCII | re.IGNORECASE
)
DEFAULT_PORTS = (":443", ":80", ":22")
LOCAL = re.compile(r"(?:file|link|portal|exec|workspace):([^#]*)(?:#.*)?|(\.{1,2}(?:/[^#]*)?)")


def _host_and_path(url: str) -> tuple[str, str] | None:
    """Of an address that can be read in one way only."""
    match = ADDRESS.fullmatch(url)
    path = unquote(match[2]) if match else ""
    return (SAME_HOST.get(match[1], match[1]), path) if PATH.fullmatch(path) else None


def _unpatched(source: str) -> str:
    """What a `patch:` of Yarn is made from, as in `patch:a@npm%3A1.0.0#./a.patch`."""
    while source.startswith("patch:"):
        inner = unquote(source[6:].partition("#")[0])
        source = inner[inner.find("@", 1) + 1 :]
    return source


def _source(spec: str, folder: str = "") -> str:
    """Where a dependency of a file in `folder` is from, the same for every way to write it: `github.com/user/repository`, `file:path`, or the address as it is."""
    if local := LOCAL.fullmatch(spec):
        return f"file:{posixpath.normpath(posixpath.join(folder, local[1] or local[2] or ''))}"
    if archive := COMMIT_ARCHIVE.fullmatch(spec):
        host = next(host for host in HOSTED.values() if host in _host(spec))
        return f"{host}/{unquote(next(filter(None, archive.groups())))}".lower().removesuffix(".git")
    spec = f"github:{spec}" if SHORTHAND.fullmatch(spec) else spec
    if GIT.match(spec) and (git_address := GIT_ADDRESS.fullmatch(spec)):
        host, port, other, kind, path = git_address.groups()
        host = HOSTED[kind.lower()] if kind else (host or other).lower().removeprefix("www.")
        return f"{host}{'' if port in DEFAULT_PORTS else port or ''}/{path}".lower().removesuffix(".git")
    return spec.partition("#")[0]


# Lock files


@dataclass(slots=True)
class _Row:
    """An entry of a lock file. One without a name could not be read."""

    name: str | None
    line: int
    # Where it is from, also for one from a folder. None for a package of the registry whose address the lock file leaves out.
    url: str | None = None
    # "strong", "weak", "none", or "" where there is nothing to check.
    checksum: str = ""
    # Whether something asks for this address itself, and not for a version.
    is_direct: bool = False
    has_script: bool = False
    # The kinds of lock file with one registry for each scope. In others a dependency names its registry.
    is_npm: bool = True
    version: str = ""
    # The name that this package is installed under, when that is another one, and whether something in the lock file asks for that.
    installed_as: str = ""
    is_alias_asked: bool = False
    # Of Cargo, when it is not crates.io.
    registry: str = ""
    integrity: Any = None

    def is_valid(self) -> bool:
        return all(map(_is_text, (self.name, self.version, self.installed_as))) and isinstance(self.url, str | None)


def _strength(integrity: Any, fallback: str = "none") -> str:
    kinds = {part.partition("-")[0].lower() for part in integrity.split()} if isinstance(integrity, str) else set()
    return "strong" if kinds & {"sha256", "sha384", "sha512"} else "weak" if kinds else fallback


# The target of `npm:other@1`.
ALIAS = re.compile(r"\bnpm:((?:@[^/@\s\"]{1,200}/)?[^/@\s\"]{1,200})")


def _npm_rows(text: str) -> list[_Row]:
    lock = json.loads(text)
    find = _entry_finder(text)
    # What the project itself asks for as the lock file has it, which only the later versions do. A manifest is what counts.
    projects = []
    if "packages" in lock:
        find("packages")
        entries = []
        for path, entry in lock["packages"].items():
            line = find(path)
            if "node_modules/" in path:
                entries.append((path.rpartition("node_modules/")[2], entry, line))
            else:
                projects.append(entry)
    else:
        entries = list(_npm_tree(lock.get("dependencies") or {}, find))
    tables = [entry.get(key) for entry in (*projects, *(entry for _, entry, _ in entries)) if isinstance(entry, dict) for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "requires")]
    specs = [(name, spec) for table in tables if isinstance(table, dict) for name, spec in table.items() if isinstance(spec, str)]
    asked = {name for name, spec in specs if _is_web(spec)}
    aliases = {(name, target[1]) for name, spec in specs if (target := ALIAS.match(spec))}
    rows = []
    for installed, entry, line in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("resolved", ""), str | bool):
            rows.append(_Row(None, line))
            continue
        url, version = entry.get("resolved"), entry.get("version")
        version = version if isinstance(version, str) else ""
        name = entry.get("name") or installed
        if target := ALIAS.match(version):
            # As version 1 has it: `npm:other@1.0.0`.
            name, version = target[1], version[target.end() + 1 :]
        # Version 1 has the address of a package without a registry as its version.
        url = url if isinstance(url, str) else _if_address(version)
        if entry.get("link") and url is not None and ":" not in url:
            url = f"file:{url}"
        # A bundled package is inside another one, which has the checksum.
        is_local = entry.get("inBundle") or entry.get("bundled") or (url or "").startswith("file:")
        integrity = entry.get("integrity")
        rows.append(_Row(name, line, url, "" if is_local else _strength(integrity), installed in asked or url == version, entry.get("hasInstallScript") is True, version=version, installed_as=installed if name != installed else "", is_alias_asked=(installed, name) in aliases, integrity=integrity))
    return rows


def _if_address(version: str) -> str | None:
    """What a lock file has in place of a version, when it is not one."""
    return version if ":" in version or "/" in version else None


def _npm_tree(tree: dict, find: Callable[[str], int]) -> Iterator[tuple[str, dict, int]]:
    for name, entry in tree.items():
        yield name, entry, find(name)
        if isinstance(entry, dict) and isinstance(entry.get("dependencies"), dict):
            find("dependencies")
            yield from _npm_tree(entry["dependencies"], find)


SHA1 = re.compile(r"[0-9a-f]{40}")


def _yarn_rows(text: str) -> list[_Row]:
    """Of Yarn Classic."""
    rows: list[_Row] = []
    is_open = False
    for number, line in enumerate(text.split("\n"), 1):
        line = line.rstrip("\r")
        if line.endswith(":") and line[0] not in " #":
            specs = [spec.strip(' "') for spec in line[:-1].split(",")]
            at = specs[0].find("@", 1)
            name = target[1] if (target := next(filter(None, map(ALIAS.search, specs)), None)) else specs[0][:at] if at > 0 else specs[0]
            sources = [spec[spec.find("@", 1) + 1 :] for spec in specs]
            local = next((source for source in sources if source.startswith("file:")), None)
            own = specs[0][:at] if target else name
            rows.append(_Row(name, number, local, "" if local else "none", any(map(_is_web, sources)), installed_as=own if own != name else "", is_alias_asked=True))
            is_open = True
        elif not line:
            is_open = False
        elif is_open and line.startswith("  version "):
            rows[-1].version = line[10:].strip(' "')
        elif is_open and line.startswith("  resolved "):
            rows[-1].url, _, fragment = (url := line[11:].strip(' "')).partition("#")
            if GIT.match(url) or SHORTHAND.fullmatch(url):
                rows[-1].url = url
            # Before integrity was a field of its own, the SHA-1 was here.
            elif rows[-1].checksum == "none" and SHA1.fullmatch(fragment):
                rows[-1].checksum = "weak"
        elif is_open and rows[-1].checksum and line.startswith("  integrity "):
            rows[-1].integrity = line[12:].strip(' "')
            rows[-1].checksum = _strength(rows[-1].integrity, rows[-1].checksum)
    return rows


def _yaml_rows(text: str) -> list[dict]:
    """Of pnpm and of Yarn from version 2 on, as the fields of _Row. Runs in the parser process, as do the other functions that parse YAML and TOML."""
    data, lines = _yaml(text)
    if "__metadata" in data:
        return [_or_unread(_berry_row, key, entry, lines) for key, entry in data.items() if key != "__metadata"]
    aliases = _pnpm_aliases(data)
    return [_or_unread(_pnpm_row, key, entry, lines, aliases) for key, entry in (data.get("packages") or {}).items()]


def _or_unread(row: Callable[..., dict], key: str, entry: Any, lines: dict[str, int], *more: Any) -> dict:
    try:
        return {"line": lines[key], **row(key, entry, *more)}
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return {"line": lines.get(key, 1), "name": None}


def _berry_row(key: str, entry: dict) -> dict:
    # Such as `a@npm:1.0.0`.
    target = entry.get("resolution") or key
    if (source := target[target.find("@", 1) + 1 :]).startswith("patch:"):
        # A patch says itself which package it changes.
        target = unquote(source[6:].partition("#")[0])
    at = target.find("@", 1)
    name, source = target[:at], _unpatched(target[at + 1 :])
    is_npm = source.startswith("npm:")
    # Yarn leaves out the checksum of a package that is only for another platform.
    has_none = "checksum" not in entry and "conditions" not in entry
    checksum = "" if source.startswith(("workspace:", "file:", "link:", "portal:", "exec:")) else "none" if has_none else "strong"
    # `a@npm:1.0.0::__archiveUrl=https%3A%2F%2F...`, for an address that is not the usual one of the registry.
    source, _, bindings = source.partition("::")
    archive = unquote(bindings.partition("__archiveUrl=")[2].partition("&")[0])
    own = key[: key.find("@", 1)]
    # Yarn takes the version of the resolution, whatever the entry says next to it.
    is_usual = is_npm and source[4:] == entry.get("version")
    return {
        "name": name, "url": (archive or None) if is_usual else source, "checksum": checksum, "is_direct": _is_web(source), "version": source[4:] if is_npm else "",
        "installed_as": own if own != name else "", "is_alias_asked": True, "integrity": entry.get("checksum"),
    }  # fmt: skip


# As in `a: other@1.0.0`, where other packages have `a: 1.0.0`.
PNPM_ALIAS = re.compile(r"/?((?:@[^/@()\s]{1,200}/)?[^/@()\s]{1,200})@\d")


def _pnpm_aliases(data: dict) -> dict[str, str]:
    """The names that packages are installed under when these are others, by package. Of several one that does not say what it is."""
    aliases: dict[str, str] = {}
    for group in ("importers", "packages", "snapshots"):
        entries = data.get(group)
        for entry in entries.values() if isinstance(entries, dict) else ():
            for table in [entry.get(key) for key in ("dependencies", "devDependencies", "optionalDependencies")] if isinstance(entry, dict) else ():
                for own, value in table.items() if isinstance(table, dict) else ():
                    value = value.get("version") if isinstance(value, dict) else value
                    if isinstance(value, str) and (target := PNPM_ALIAS.match(value)) and target[1] != own and not (target[1] in aliases and _says_so(own, target[1])):
                        aliases[target[1]] = own
    return aliases


# `/@a/b/1.0.0_c@2.0.0`, `/a@1.0.0(c@2.0.0)` and `a@1.0.0`, from the oldest version to the newest.
PNPM_KEY = re.compile(r"/?((?:@[^/@]+/)?[^/@]+)(?:@([^(]+)|/([^/_]+)).*")


def _pnpm_row(key: str, entry: dict, aliases: dict[str, str]) -> dict:
    source = entry.get("resolution", {})
    package = PNPM_KEY.fullmatch(key)
    name, version = (package[1], package[2] or package[3]) if package else (key, "")
    if "commit" in source:
        return {"name": name, "url": f"git+{source.get('repo', '')}#{source['commit']}"}
    url = f"file:{source['directory']}" if "directory" in source else source.get("tarball") or _if_address(version)
    checksum = "" if (url or "").startswith("file:") else _strength(source.get("integrity"))
    return {"name": name, "url": url, "checksum": checksum, "is_direct": _is_web(version), "version": version, "installed_as": aliases.get(name, ""), "is_alias_asked": True, "integrity": source.get("integrity")}


def _cargo_rows(text: str) -> list[dict]:
    lock = tomllib.loads(text.replace("\r\n", "\n"))
    lines = [number for number, line in enumerate(text.split("\n"), 1) if line.strip().startswith("[[package]]")]
    # Version 1 has the checksums in a table of their own.
    checksums = {key for key, value in lock.get("metadata", {}).items() if value != "<none>"}
    rows = []
    for entry, line in zip(lock.get("package", []), lines):
        source, name, version = (entry.get(key, "") for key in ("source", "name", "version"))
        if not all(isinstance(text, str) for text in (source, name, version)):
            rows.append({"name": None, "line": line})
        elif source.startswith("git+"):
            rows.append({"name": name, "line": line, "url": source, "is_npm": False})
        elif source:
            is_known = "checksum" in entry or f"checksum {name} {version} ({source})" in checksums
            # The address of the index is not where the package is from.
            rows.append({"name": name, "line": line, "checksum": "strong" if is_known else "none", "is_npm": False, "registry": "" if source == CRATES else _registry(source), "integrity": entry.get("checksum")})
    return rows


CRATES = "registry+https://github.com/rust-lang/crates.io-index"


def _registry(address: str) -> str:
    # `sparse+` and `registry+` say how it is read.
    return re.sub(r"\A(?:sparse|registry)\+", "", address).rstrip("/")


def _composer_rows(text: str) -> list[_Row]:
    # Only the addresses: Packagist gives no checksum for the archives of GitHub, so nearly every entry has an empty `shasum`.
    lock, lines = json.loads(text), {}
    for number, line in enumerate(text.split("\n"), 1):
        if match := re.match(r'\s*+"name"\s*+:\s*+"([^"]++)"', line):
            lines.setdefault(match[1], number)
    rows = []
    for entry in (entry for group in ("packages", "packages-dev") for entry in lock.get(group) or []):
        try:
            dist = entry.get("dist") or {}
            rows.append(_Row(entry["name"], lines.get(entry["name"], 1), dist.get("url"), is_npm=False, integrity=dist.get("shasum")))
        except (AttributeError, KeyError, TypeError):
            rows.append(_Row(None, 1))
    return rows


def _at_address(path: str) -> tuple[str, str] | None:
    """The name of the package whose file is at this path of an npm registry, and its version if the file name tells. None for a path of another form."""
    before, found, file = path.rpartition("/-/")
    *_, scope, base = ("", "", *before.split("/"))
    if not found or not base or not file.endswith(".tgz"):
        return None
    version = file.rpartition("/")[2].removesuffix(".tgz")
    # Without a version when the file has a name of its own.
    has_version = version.lower().startswith(f"{base.lower()}-")
    return f"{scope}/{base}" if scope.startswith("@") else base, version[len(base) + 1 :] if has_version else ""


def _fits(host: str, path: str, name: str, version: str) -> bool:
    """Whether this is the address of a package in a form that is known. The part before the name is that of the registry or a mirror, and can be a path.

    https://registry.npmjs.org/@a/b/-/b-1.0.0.tgz                   also with @a%2fb
    https://a.example/artifactory/api/npm/npm/@a/b/-/@a/b-1.0.0.tgz
    https://npm.fontawesome.com/@a/b/-/1.0.0/b-1.0.0.tgz
    https://npm.pkg.github.com/download/@a/b/1.0.0/<hash>
    https://npm.jsr.io/~/11/@a/b/1.0.0.tgz
    """
    name, version, path = name.lower(), _without_build(version), re.sub(r"\+[\w.-]*(?=\.tgz\Z)", "", path.lower())
    base = name.rpartition("/")[2]
    forms = [f"/{name}/-/{base}-{version}.tgz", f"/{name}/-/{name}-{version}.tgz"]
    if host == NPM_HOST:
        return path in forms
    forms += [f"/{name}/-/{version}/{base}-{version}.tgz", f"/{name}/download/{base}-{version}.tgz", f"/{name}/{version}.tgz"]
    path = re.sub(r"/[0-9a-f]{40,128}\Z", ".tgz", path)
    before = next((path.removesuffix(form) for form in forms if path.endswith(form)), None)
    # `/@other/b/` is another package than `b`.
    return before is not None and "/-/" not in f"{before}/" and not before.rpartition("/")[2].startswith("@")


def _form(path: str, row: _Row) -> str:
    """A path without what is different for each package."""
    for part in (row.name, row.name.rpartition("/")[2], _without_build(row.version)):
        path = re.sub(rf"(?<![a-z0-9]){re.escape(part.lower())}(?![a-z0-9])", "*", path.lower()) if part else path
    return re.sub(r"[0-9a-f]{8,}|\d+", "#", path)


def _without_build(version: str) -> str:
    # The registry leaves out the part after a +.
    return version.partition("+")[0].lower()


# As in `string-width-cjs`, `@jest/react-is-19` and `@babel/traverse--for-generate-function-map`.
SAYS_WHY = re.compile(r"-(?:v?\d[\w.]*|cjs|esm|commonjs|-for-.+)")


def _says_so(own: str, target: str) -> bool:
    """Whether a package is installed under a name that says which one it is, and that it is another version or form of it."""
    return any(name.startswith(target) and SAYS_WHY.fullmatch(name, len(target)) for name in (own, own.rpartition("/")[2]))


def _replaced(row: _Row, path: str, repo: _Repository) -> tuple[str, str] | None:
    """The rule that an entry breaks at whose address there is another package or version, and what it gets."""
    if not (found := _at_address(path)):
        return None
    name, version = found
    # Yarn Classic keeps the name that was asked for when package.json overrides it.
    if name.lower() != row.name.lower() and name not in repo.aliased:
        return "OC-SC-LOCK-005", f"{row.name} gets {name}"
    if version and row.version and _without_build(version) != _without_build(row.version):
        return "OC-SC-LOCK-006", f"{row.name} {row.version} gets {version}"
    return None


def _is_odd_alias(row: _Row, repo: _Repository) -> bool:
    return bool(row.installed_as) and row.name not in repo.aliased and not (row.is_alias_asked and _says_so(row.installed_as, row.name))


# Where Packagist has its packages from.
COMPOSER_HOSTS = ("github.com", "gitlab.com", "bitbucket.org")


def _is_part_of(host: str, others: Iterable[str]) -> bool:
    """Whether a host is one of these or below the same domain, as `ftp.drupal.org` and `packages.drupal.org` are."""
    return any(other and host.split(".")[-2:] == other.split(".")[-2:] for other in others)


# From how many addresses of one form on that this is the form of a registry, and not one that somebody put there.
MIN_OF_FORM = 3


def _lock_hits(file: str, rows: list[_Row], lines: list[str], repo: _Repository, budget: Budget) -> Iterator[Hit]:
    """What is not accepted is reported: a package of a registry at an address that fits, or a place that a manifest asks for."""
    found: dict[str, list[tuple[int, str, str, str]]] = {}
    hosts: dict[str, Counter[str]] = {}
    forms: dict[str, Counter[str]] = {}
    from_registry, unread = [], []
    folder, is_composer = posixpath.dirname(file), posixpath.basename(file) == "composer.lock"

    def add(rule: str, row: _Row, name: str = "") -> None:
        found.setdefault(rule, []).append((row.line, name or row.name, row.url or row.registry, str(row.integrity or "")))

    for row in rows:
        budget.spend()
        if not row.is_valid():
            unread.append(row.line)
            continue
        url = row.url or ""
        if row.has_script:
            add("OC-SC-SCRIPT-005", row)
        if _is_plain(url or row.registry):
            add("OC-SC-LOCK-003", row)
        if is_composer:
            # A folder has no scheme.
            known = _host_and_path(url.partition("?")[0])
            if ":" in url and not (known and _is_part_of(known[0], (*COMPOSER_HOSTS, *repo.composer_hosts))):
                add("OC-SC-SOURCE-003", row, f"{row.name} from {_host(url)}")
            continue
        is_git = bool(GIT.match(url) or SHORTHAND.fullmatch(url))
        if is_git and not FULL_COMMIT.search(url.partition("#")[2]):
            add("OC-SC-SOURCE-001", row)
        if row.checksum in ("none", "weak") and not is_git and not COMMIT_ARCHIVE.fullmatch(url):
            add("OC-SC-LOCK-001" if row.checksum == "none" else "OC-SC-LOCK-002", row)
        if row.registry and row.registry not in repo.declared:
            add("OC-SC-SOURCE-003", row, f"{row.name} from {_host(row.registry)}")
        if row.url is not None and repo.is_asked(url, folder):
            continue
        if _is_odd_alias(row, repo):
            add("OC-SC-SOURCE-008" if row.is_alias_asked else "OC-SC-LOCK-005", row, f"{row.installed_as} gets {row.name}")
        place = _host_and_path(url)
        if row.url is not None and (is_git or row.is_direct or not place):
            add("OC-SC-SOURCE-008", row)
        elif row.is_npm and (place or row.checksum):
            # pnpm gives an address only where it is not the usual one of the registry.
            host, path = place or (NPM_HOST, "")
            scope = row.name.partition("/")[0] if row.name.startswith("@") else ""
            hosts.setdefault(scope, Counter())[host] += 1
            if place:
                from_registry.append((scope, host, path, row))
    # ponytail: a scope of which every package is from one odd host is not seen, because a private registry looks the same. An .npmrc that names the registry of the scope would tell.
    usual = {scope: max(count, key=lambda host: (count[host], host == NPM_HOST)) for scope, count in hosts.items()}
    unknown = []
    for scope, host, path, row in from_registry:
        form = ""
        if replaced := _replaced(row, path, repo):
            add(replaced[0], row, replaced[1])
        if host != usual[scope] and host not in repo.registries:
            add("OC-SC-SOURCE-003", row, f"{row.name} from {host}")
        elif not replaced and not any(_fits(host, path, name, row.version) for name in (row.name, (_at_address(path) or [row.name])[0])):
            form = _form(path, row)
            unknown.append((host, form, row))
        forms.setdefault(host, Counter())[form] += 1
    unchecked = Counter()
    for host, form, row in unknown:
        if host != NPM_HOST and forms[host][form] >= MIN_OF_FORM and form == forms[host].most_common(1)[0][0]:
            unchecked[host] += 1
        else:
            add("OC-SC-SOURCE-008", row)
    notes = [f"{len(unread)} {'entry' if len(unread) == 1 else 'entries'} could not be read, the first one on line {unread[0]}"] if unread else []
    notes += [f"{number} addresses at {_shown(host)} could not be checked, because their form does not tell which package is there" for host, number in unchecked.items()]
    repo.notes[file] = notes
    for rule, places in found.items():
        yield from _grouped(rule, places, lines)


def _read_lock(file: str, text: str, parser: LockReader) -> list[_Row]:
    name = posixpath.basename(file)
    if name in NPM_LOCKS:
        return _npm_rows(text)
    if name == "composer.lock":
        return _composer_rows(text)
    if name == "yarn.lock" and not re.search(r"(?m)^__metadata:", text):
        return _yarn_rows(text)
    return [_Row(**row) for row in parser.run(_cargo_rows if name == "Cargo.lock" else _yaml_rows, text)]


# Manifests

NPM_LOCK_NAMES = {*NPM_FILES, "bun.lock", "bun.lockb"}
PYTHON_LOCK_NAMES = {"uv.lock", "poetry.lock"}


def _is_python_lock(name: str) -> bool:
    return name in PYTHON_LOCK_NAMES or OTHER_LOCK.fullmatch(name) is not None


def _all_specs(manifest: dict) -> Iterator[tuple[str, str]]:
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        specs = manifest.get(section)
        yield from ((name, spec) for name, spec in (specs.items() if isinstance(specs, dict) else ()) if isinstance(spec, str))


def _all_strings(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        for inner in value.values():
            yield from _all_strings(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from _all_strings(inner)
    elif isinstance(value, str):
        yield value


def _package_json(file: str, text: str, lines: list[str], repo: _Repository, budget: Budget) -> Iterator[Hit]:
    manifest = json.loads(text)
    repo.aliased.update(ALIAS.findall(text))
    yield from _manifest_scripts(file, manifest.get("scripts"), NPM_EVENTS.__contains__, lines, repo, budget)
    specs = list(_all_specs(manifest))
    is_locked = repo.beside(file, NPM_LOCK_NAMES.__contains__, above=True)
    pnpm = manifest.get("pnpm")
    asked = [manifest.get(name) for name in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides", "resolutions")]
    repo.asks(_all_strings([*asked, pnpm.get("overrides") if isinstance(pnpm, dict) else None]), posixpath.dirname(file))
    found: dict[str, list[tuple[int | str, ...]]] = {}
    for name, spec in specs:
        budget.spend()
        rule = None
        # Yarn from version 2 on also writes `npm:^1.0.0` for the package of that name.
        if spec.startswith("npm:") and not spec.startswith(tuple(f"npm:{start}" for start in "0123456789^~<>=*")):
            target = spec[4:].rpartition("@")[0] or spec[4:]
            # `string-width-cjs` and `typescript-5` say what they are, and so does `rolldown-vite` as `vite`.
            own, other = (part.rpartition("/")[2].lower() for part in (name, target))
            rule = None if own in other or other in own else "OC-SC-SOURCE-004"
        elif GIT.match(spec) or SHORTHAND.fullmatch(spec):
            rule = None if is_locked or FULL_COMMIT.search(spec.partition("#")[2]) else "OC-SC-SOURCE-001"
        elif _is_web(spec) and not COMMIT_ARCHIVE.fullmatch(spec):
            rule = "OC-SC-SOURCE-002"
            if _is_plain(spec):
                found.setdefault("OC-SC-LOCK-003", []).append((_line_of(lines, budget, f'"{name}"', "ependencies"), name, spec))
        if rule:
            found.setdefault(rule, []).append((_line_of(lines, budget, f'"{name}"', "ependencies"), name if rule != "OC-SC-SOURCE-004" else f"{name} is {target}", "" if rule == "OC-SC-SOURCE-004" else spec))
    for rule, places in found.items():
        yield from _grouped(rule, places, lines)
    # What is published is used with the lock file of whoever installs it.
    is_library = not manifest.get("private") and any(key in manifest for key in ("exports", "files", "module", "types", "typings", "publishConfig", "peerDependencies"))
    if specs and not is_locked and not is_library and not is_test_code(file):
        yield _Place(_line_of(lines, budget, "ependencies"), "OC-SC-SOURCE-007")


def _composer_json(file: str, text: str, lines: list[str], repo: _Repository, budget: Budget) -> Iterator[Hit]:
    manifest = json.loads(text)
    yield from _manifest_scripts(file, manifest.get("scripts"), lambda name: bool(COMPOSER_EVENTS.fullmatch(name)), lines, repo, budget)
    repo.composer_hosts.update(map(_host, filter(_is_web, _all_strings(manifest.get("repositories")))))
    # Those without a / are PHP itself and its extensions.
    has_packages = any("/" in name for name in manifest.get("require") or ())
    if manifest.get("type") == "project" and has_packages and not repo.beside(file, "composer.lock".__eq__) and not is_test_code(file):
        yield _Place(_line_of(lines, budget, '"require"'), "OC-SC-SOURCE-007")


def _toml_origins(text: str) -> dict:
    """Of a pyproject.toml, a Pipfile or a Cargo.toml: the dependencies from Git as [name, address, commit, branch or tag] and from addresses as [name, address], and whether it is built into a package."""
    data = tomllib.loads(text.replace("\r\n", "\n"))
    tool = data.get("tool", {})
    poetry = tool.get("poetry", {})
    tables = [tool.get("uv", {}).get("sources", {}), data.get("packages", {}), data.get("dev-packages", {})]
    tables += [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {}), *(group.get("dependencies", {}) for group in poetry.get("group", {}).values())]
    for place in (data, data.get("workspace", {}), *data.get("target", {}).values()):
        tables += place.get("patch", {}).values()
        tables += [place.get(key, {}) for key in ("dependencies", "dev-dependencies", "build-dependencies")]
    rows = [(name, row) for table in tables if isinstance(table, dict) for name, value in table.items() for row in (value if isinstance(value, list) else [value]) if isinstance(row, dict)]
    git_rows = [[name, row["git"], row.get("rev") or row.get("ref") or "", str(row.get("branch") or row.get("tag") or "")] for name, row in rows if isinstance(row.get("git"), str)]
    url_rows = [[name, row["url"]] for name, row in rows if isinstance(row.get("url"), str)]
    count = sum(len(table) for table in tables if isinstance(table, dict))
    return {"git": git_rows, "url": url_rows, "count": count, "isPackage": "build-system" in data or poetry.get("package-mode") is True, "hasProgram": bool(data.get("bin"))}


AT_ADDRESS = re.compile(r"\s*+(?:([A-Za-z0-9][\w.-]*+)\s*+(?:\[[^\]]*+\]\s*+)?@\s*+)?((?:git\+|https?://)\S++)", re.IGNORECASE)
CONTENT_HASH = re.compile(r"[#&]sha(?:224|256|384|512)=|--hash[= ]")


def _requirement_origin(text: str) -> tuple[str, str] | None:
    """The rule that a requirement at an address breaks, and its name."""
    match = AT_ADDRESS.match(text)
    if not match:
        return None
    url = match[2]
    name = match[1] or (egg[1] if (egg := re.search(r"[#&]egg=([\w.-]{1,100})", url)) else url)
    if url.lower().startswith("git+"):
        # `git+https://user@host/repository@commit#egg=name`
        return None if FULL_COMMIT.fullmatch(url.partition("#")[0].rpartition("@")[2]) else ("OC-SC-SOURCE-001", name)
    return None if CONTENT_HASH.search(text) or COMMIT_ARCHIVE.fullmatch(url) else ("OC-SC-SOURCE-002", name)


BUILT = re.compile(r"^\[build-system\]", re.MULTILINE)
NAMES_ADDRESS = re.compile(r"""@\s{0,9}(?:git\+|https?:)|\b(?:git|url)["']?\s{0,9}=""", re.IGNORECASE)


def _toml_manifest(file: str, text: str, lines: list[str], repo: _Repository, parser: LockReader, budget: Budget) -> Iterator[Hit]:
    kind = posixpath.basename(file)
    # Starting the parser process takes most of the time of a scan. That of a library has something to find only with one of these.
    if kind == "pyproject.toml" and BUILT.search(text) and not NAMES_ADDRESS.search(text):
        return
    origins = parser.once("origins", file, lambda: parser.run(_toml_origins, text))
    count, is_application = origins["count"], not origins["isPackage"]
    texts = []
    if kind == "Cargo.toml":
        is_locked = repo.beside(file, "Cargo.lock".__eq__, above=True)
        folder = posixpath.dirname(file)
        is_application = (origins["hasProgram"] or posixpath.join(folder, "src/main.rs") in repo.names) and posixpath.join(folder, "src/lib.rs") not in repo.names
    else:
        manifest = _read_manifest(file, text, parser)
        texts, count = manifest["listed"], len(manifest["needs"])
        is_locked = repo.beside(file, "Pipfile.lock".__eq__) if kind == "Pipfile" else repo.beside(file, _is_python_lock, above=True)
    found: dict[str, list[tuple[int | str, ...]]] = {}
    for name, url, commit, branch in origins["git"]:
        # Cargo.lock has it with this prefix.
        repo.declared.add(_source(f"git+{url}"))
        if not is_locked and not FULL_COMMIT.fullmatch(str(commit)):
            found.setdefault("OC-SC-SOURCE-001", []).append((_line_of(lines, budget, name, "git"), name, url, str(commit), branch))
    for name, url in origins["url"]:
        if not CONTENT_HASH.search(url):
            found.setdefault("OC-SC-SOURCE-002", []).append((_line_of(lines, budget, url), name, url))
    for requirement, line, _ in texts:
        origin = _requirement_origin(requirement)
        if origin and not (is_locked and origin[0] == "OC-SC-SOURCE-001"):
            found.setdefault(origin[0], []).append((line, origin[1], requirement))
    for rule, places in found.items():
        yield from _grouped(rule, places, lines)
    has_pins = kind == "pyproject.toml" and repo.beside(file, lambda name: bool(REQUIREMENT_FILE.search(name)))
    if count and is_application and not is_locked and not has_pins and not is_test_code(file):
        yield _Place(_line_of(lines, budget, "packages" if kind == "Pipfile" else "dependencies"), "OC-SC-SOURCE-007")


SETTING = re.compile(r"\s*+([^=\s]++)\s*+=\s*+(.*+)|\s*+([\w-]++)\s*+:\s++(.*+)")


def _settings(text: str) -> Iterator[tuple[int, str, str]]:
    """The settings of an .npmrc, a pip.conf or a requirements file, a value on each line for one that goes on in the lines below."""
    key = ""
    for number, line in enumerate(text.split("\n"), 1):
        content = line.strip()[:MAX_VALUE]
        if not content or content[0] in "#;[":
            continue
        match = SETTING.match(content)
        if match and not (key and line[0].isspace() and "://" in content.partition("=")[0]):
            key = (match[1] or match[3]).lower().replace("_", "-")
            content = match[2] if match[1] else match[4]
        if content:
            yield number, key, content.strip("\"' ")


def _index_hits(settings: Iterable[tuple[int, str, str]], lines: list[str]) -> Iterator[Hit]:
    """Of the settings of npm and pip about where packages come from."""
    unchecked, extra, places = [], [], []
    for line, key, value in settings:
        # `trusted-host` can have a port, and several hosts.
        is_open = key == "trusted-host" and any(host.partition(":")[0] not in LOOPBACK for host in value.split())
        is_place = key in ("index-url", "extra-index-url", "find-links") or key.endswith("registry")
        is_plain = is_place and any(map(_is_plain, value.split()))
        if is_place:
            places.append(f"{key} {value}")
        if is_open or is_plain or (key == "strict-ssl" and value.lower() == "false"):
            unchecked.append((line, f"{key} {value}", ""))
        if key == "extra-index-url":
            extra.append((line, value, ""))
    # Without a check of the certificate it matters more where packages are from.
    yield from _grouped("OC-SC-SOURCE-005", unchecked, lines, places)
    yield from _grouped("OC-SC-SOURCE-006", extra, lines)


OPTION = re.compile(r"(-i|--(?:index-url|extra-index-url|trusted-host|find-links))[ =]\s*+(\S++)")


def _requirements_file(text: str, lines: list[str], budget: Budget) -> Iterator[Hit]:
    settings, hashed, unhashed = [], 0, []
    found: dict[str, list[tuple[int | str, ...]]] = {}
    for number, line in _logical_lines(text):
        budget.spend()
        if option := OPTION.match(line):
            settings.append((number, {"-i": "index-url"}.get(option[1], option[1][2:]), option[2]))
        requirement = EDITABLE.sub("", line, count=1) if EDITABLE.match(line) else line
        if not requirement or requirement.startswith("-"):
            continue
        if origin := _requirement_origin(requirement):
            found.setdefault(origin[0], []).append((number, origin[1], requirement))
        if CONTENT_HASH.search(line):
            hashed += 1
        elif requirement is line and not line.startswith((".", "/")):
            unhashed.append((number, re.split(r"[\s;=<>~!\[@]", line, maxsplit=1)[0], ""))
    # A package with a known hash cannot be replaced from another index.
    is_whole = hashed and not unhashed
    yield from _index_hits([row for row in settings if not (is_whole and row[1] == "extra-index-url" and not _is_plain(row[2]))], lines)
    for rule, places in found.items():
        yield from _grouped(rule, places, lines)
    if hashed:
        yield from _grouped("OC-SC-LOCK-004", unhashed, lines)


# The scan

LOCKS = {*NPM_FILES, "Cargo.lock", "composer.lock"}
SETTING_FILES = {".npmrc", "pip.conf", "pip.ini"}
SCRIPTS = {"setup.py", "build.rs"}
MANIFESTS = {"package.json", "composer.json", "pyproject.toml", "Pipfile", "Cargo.toml"}
WORKSPACE_FILE = "pnpm-workspace.yaml"
# The registries of a project, next to its own name for each.
CARGO_SETTINGS = re.compile(r"(?:^|/)\.cargo/config(?:\.toml)?\Z")
# Python tools check the hashes in their lock files, but this module does not look whether these are there and where the files come from.
NOT_CHECKED = {
    **dict.fromkeys(("uv.lock", "poetry.lock", "Pipfile.lock", "pdm.lock", "bun.lock", "bun.lockb"), "not checked for missing checksums and unusual addresses"),
    "composer.lock": "not checked for missing checksums and for the names of the source repositories",
}
INSTALLED = re.compile(r"(?:^|/)(?:node_modules|site-packages)/")


def _is_requirements(name: str) -> bool:
    # A .in file is what these are made from.
    return name.endswith(".txt") and REQUIREMENT_FILE.search(name) is not None


def _is_input(name: str) -> bool:
    return posixpath.basename(name) in SETTING_FILES | SCRIPTS | MANIFESTS | {WORKSPACE_FILE} or _is_requirements(name) or CARGO_SETTINGS.search(name) is not None


def _member_pattern(folder: str, pattern: str) -> re.Pattern | None:
    """For the manifests that an entry of `workspaces` in a manifest in `folder` means. None for one that could take long."""
    pattern = posixpath.normpath(posixpath.join(folder, pattern, "package.json"))
    if len(pattern) > MAX_NAME or pattern.count("**") > 2 or pattern.count("*") > 6:
        return None
    parts = re.split(r"(\*\*/|\*\*|\*)", pattern)
    return re.compile("".join({"**/": "(?:.*/)?", "**": ".*", "*": "[^/]*"}.get(part, re.escape(part)) for part in parts))


def _read_workspaces(root: str, repo: _Repository) -> None:
    """Notes which folders are packages of a workspace."""
    for file, reason, text in tracked_texts(root, lambda name: name in repo.names and posixpath.basename(name) in ("package.json", WORKSPACE_FILE)):
        if reason:
            continue
        if file.endswith(".yaml"):
            # ponytail: every list in it, not only `packages`. The others have names of packages, which are no folders here.
            patterns = re.findall(r"""(?m)^\s*+-\s++["']?([^\s"'#]++)""", text)
        else:
            try:
                manifest = json.loads(text)
            except (ValueError, RecursionError):
                continue
            patterns = manifest.get("workspaces") if isinstance(manifest, dict) else None
            patterns = patterns.get("packages") if isinstance(patterns, dict) else patterns
        for pattern in patterns if isinstance(patterns, list) else ():
            if isinstance(pattern, str) and (made := _member_pattern(posixpath.dirname(file), pattern.removeprefix("!"))):
                (repo.others if pattern.startswith("!") else repo.members).append((made, is_test_code(file)))


def _hits(file: str, text: str, lines: list[str], repo: _Repository, parser: LockReader) -> Iterator[Hit]:
    name, budget = posixpath.basename(file), Budget()
    if name in LOCKS:
        yield from _lock_hits(file, parser.once("supplychain", file, lambda: _read_lock(file, text, parser)), lines, repo, budget)
    elif name == "package.json":
        yield from _package_json(file, text, lines, repo, budget)
    elif name == "composer.json":
        yield from _composer_json(file, text, lines, repo, budget)
    elif name == WORKSPACE_FILE:
        # What it overrides, and its catalogs.
        repo.aliased.update(ALIAS.findall(text))
        repo.asks(re.findall(r""":\s++["']?([^\s"']++)""", text), posixpath.dirname(file))
    elif CARGO_SETTINGS.search(file):
        repo.declared.update(_registry(address) for address in re.findall(r"""["']([^\s"']++)["']""", text) if "://" in address)
    elif name in MANIFESTS:
        yield from _toml_manifest(file, text, lines, repo, parser, budget)
    elif name in SETTING_FILES:
        settings = list(_settings(text))
        repo.registries.update(_host(value) for _, key, value in settings if key.endswith("registry"))
        yield from _index_hits(settings, lines)
    elif _is_requirements(file):
        yield from _requirements_file(text, lines, budget)
    else:
        event, manifest, commands = repo.run_by.get(file, ("", "", ""))
        by = f" It is run by {_shown(f'{event} in {manifest}')}." if event else ""
        # The line can use what any other line sets.
        about = f"{commands}\n{text.rstrip()}"
        yield from (_Place(hit.line, hit.rule, detail=by, subject=(full_line(lines, hit.line),), about=about) for hit in _script_hits(name, text, budget))


def scan_supplychain(root: str, reader: LockReader | None = None) -> dict:
    """Report suspicious installation scripts, missing integrity and dependencies from unusual places. The functions of one scan share a `reader`.

    Next to the findings it gives what each of them is `about`, by file, line and rule. That can hold passwords, so it is only for a digest.
    """
    findings: list[dict] = []
    abouts: dict[tuple[str, int, str], str] = {}
    skipped: list[dict] = []
    repo = _Repository({name for name in git(root, "ls-files", "-z").split("\0") if name and not INSTALLED.search(name)})
    _read_workspaces(root, repo)

    def read(wanted: Callable[[str], bool], **limit: int) -> None:
        for file, reason, text in tracked_texts(root, wanted, **limit):
            # A script of the project can be in a folder such as build/.
            if INSTALLED.search(file) or (VENDORED.search(file) and file not in repo.run_by):
                reason = "vendored"
            text = text.replace("\r\n", "\n")
            found, left_out = [], []
            if not reason:
                # In a requirements file pip counts more characters as line ends, and so does _logical_lines().
                lines = text.splitlines() if _is_requirements(file) else text.split("\n")
                try:
                    hits = list(_hits(file, text, lines, repo, parser))
                    # The ignore marker is still in the lines after this.
                    shown = [*lines]
                    for hit in hits:
                        shown[hit.line - 1] = _without_secrets(lines[hit.line - 1])
                    found = build_findings(file, shown, hits, RULES, in_tests=repo.is_test(file), skipped=left_out)
                    # Of all hits for a line, although only one of each rule is listed.
                    places: dict[tuple[int, str], list[_Place]] = {}
                    for hit in hits:
                        places.setdefault((hit.line, hit.rule), []).append(hit)
                    for finding in found:
                        same = places[finding["line"], finding["rule"]]
                        subject = sorted({redact_line(text) for hit in same for text in hit.subject})
                        finding["subject"] = hashlib.sha256(json.dumps(subject).encode()).hexdigest()[:16]
                        abouts[file, finding["line"], finding["rule"]] = "\n".join(sorted({"\n".join(hit.subject) if hit.about is None else hit.about for hit in same}))
                    left_out += [{"path": file, "reason": note} for note in repo.notes.get(file, ())]
                except TooManySteps:
                    reason = TOO_MUCH_WORK
                except (MemoryError, RecursionError):
                    reason = OUT_OF_MEMORY
                except ParserError as err:
                    reason = str(err)
                except Exception:
                    # The files are read as far as they have the form that the package manager gives them.
                    reason = "malformed"
            skipped.extend([{"path": file, "reason": reason}] if reason else left_out)
            add_findings(findings, found, skipped)

    with reader or LockReader() as parser:
        # The manifests first: they say which files run at an installation, and which addresses are meant.
        read(_is_input)
        read(lambda name: posixpath.basename(name) in LOCKS, max_bytes=MAX_LOCK_BYTES)
        read(lambda name: name in repo.run_by and not _is_input(name))
    skipped += [{"path": name, "reason": NOT_CHECKED[base]} for name in sorted(repo.names) if (base := posixpath.basename(name)) in NOT_CHECKED and not VENDORED.search(name)]
    return {"findings": sorted(findings, key=lambda finding: (finding["file"], finding["line"], finding["rule"])), "skipped": skipped, "errors": [], "abouts": abouts}
