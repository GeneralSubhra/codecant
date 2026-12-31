"""Static security analysis of Python, JavaScript and TypeScript files.

A line that contains the marker openaunt:ignore is not reported, by this scanner or by iac.py. How many findings that leaves out of a file is in `skipped`.
"""

import ast
import math
import re
import warnings
from bisect import bisect_left
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from itertools import islice

from .. import legacy
from ..secretscan import PLACEHOLDER, redact_secrets
from . import tracked_texts
from .complexity import BEFORE_EXPRESSION, JS_FILES, LITERAL, LOOK_BACK, UNBALANCED, UNSAFE, ParserError, ParserProcess, _is_generated, _is_word, _JsScanner

# ponytail: the rules here look at one file at a time and resolve import aliases, nothing more. For Python, taint.py adds where
# the data comes from, through functions and files. JavaScript has no such analysis, so both misses and some false positives
# are expected there. The upgrade path is a parser for it, which the standard library does not have.

IGNORE = "openaunt:ignore"
IGNORED = re.compile(rf"(?:openaunt|{legacy.MARKER}):ignore")
MAX_SNIPPET = 200
# How much of one expression the rules look at, which keeps the scan linear when expressions are nested.
MAX_NODES = 2000
MAX_TOKENS = 500
# How many steps the JavaScript rules may take in one file. Ordinary files of 1 MB need far fewer.
MAX_STEPS = 5_000_000
MAX_SQL = 500
# How much of a value the regular expressions read.
MAX_VALUE = 512
MAX_FINDINGS_PER_RULE = 50
MAX_FINDINGS = 5000
# Python files that were not parsed in time, each of which takes 10 seconds.
MAX_TIMEOUTS = 10
# How much of a line is read for its snippet.
MAX_LINE = 2000
# Of the Python files that are kept in memory until the data flow is known.
MAX_KEPT_BYTES = 300_000_000
MAX_BODY = 2000
TOO_MUCH_WORK = "too much work to scan"
OUT_OF_MEMORY = "needs too much memory to scan"


@dataclass(frozen=True, slots=True)
class Rule:
    severity: str
    cwe: str | None
    title: str
    body: str


@dataclass(frozen=True, slots=True)
class Hit:
    line: int
    rule: str
    # Instead of that of the rule.
    severity: str | None = None
    # The name of a credential. What follows it in the line is not shown.
    credential: str | None = None
    # Added to the body. It can quote the repository.
    detail: str = ""


# Findings


def visible(text: str) -> str:
    """`text` with a marker such as <U+202E> for each character that can hide or reorder what a reader sees."""
    return UNSAFE.sub(lambda match: f"<U+{ord(match[0]):04X}>", text.replace("\t", " "))


# Redaction. A snippet can show a password that has nothing to do with the finding, so every line goes through this.

REDACTED = "[redacted]"
STRING = r"""(?:"(?:[^"\\]|\\.)*+(?:"|\Z)|'(?:[^'\\]|\\.)*+(?:'|\Z)|`(?:[^`\\]|\\.)*+(?:`|\Z))"""
WHOLE_STRING = re.compile(r"""(["'`])(?:(?!\1)[^\\]|\\.)*+\1""")
# A quote or comma inside a value belongs to it when more of the value follows.
BARE = r"""(?:[^\s,;)}\]"'`&|]|[,;)}\]"'`&|](?=[^\s,;)}\]"'`&|]))++"""
OPTION_VALUE = rf"(?:{STRING}|{BARE})"
ADDRESS = re.compile(r"""(?<=://)[^\s"'`<>]++""")
REDACTIONS = [
    # In quotes a password can have spaces.
    (re.compile(r"""((?<![\w-])(?:-u|-U|--user|--proxy-user)[\s,=]{0,8}(["'`])[^"'`:]{0,200}+:)[^"'`]++(?=\2)"""), rf"\1{REDACTED}"),
    (re.compile(r"""((?<![\w-])(?:-u|-U|--user|--proxy-user)["'\s,=]{0,8}[^\s"'`:,]*+:)(?!\[redacted\])""" + BARE), rf"\1{REDACTED}"),
    (re.compile(rf"((?<![\w-])(?:sshpass\s+-p\s*|-p)){OPTION_VALUE}"), rf"\1{REDACTED}"),
    (re.compile(rf"(\bIDENTIFIED\s+(?:WITH\s+\S+\s+)?BY\s+(?:PASSWORD\s+)?){OPTION_VALUE}", re.IGNORECASE), rf"\1{REDACTED}"),
]
# The apostrophe of `don't` opens no string.
WORD_OR_STRING = re.compile(rf"(?P<name>(?<![\w$-])-{{0,2}}[\w$][\w$-]*+(?:'(?:t|s|re|ve|ll|d|m)\b)?+)|(?P<string>{STRING})")
SENSITIVE = re.compile(r"USER_?DATA|PASS(?:W|PHRASE|CODE)|PWD|SECRET|TOKEN|CREDENTIAL|(?:PASS|KEY)[0-9]*(?:_|$)|(?:^|_)(?:PW|AUTH|AUTHORIZATION|BEARER|JWT|HMAC)(?:_|$)|HMAC")
# Of a JSON Web Token library, imported by name.
SIGNING_CALL = re.compile(r"(?:decode|encode|sign|verify)\s*+\(")
SEPARATOR = re.compile(r"""["'`\])]*+\s*+(?:[=!:]=*+>?|\+=)\s*+""")
DASHES = re.compile(r"(?<!\S)--[\w.-]{0,50}\Z")
OPTION_SEPARATOR = re.compile(r"""["'`]?(?:\s*+[,=:]\s*+|\s++)""")
INSTRUCTION = re.compile(r"\s*+(?:ENV|ARG)\s+\Z", re.IGNORECASE)
STATEMENT = re.compile(r"\s*+(?:if|elif|while|for|def|async|else|lambda|case|with|return|class|function|export|const|let|var)\b(?!\s*+:)")
VALUE_STRING = re.compile(rf"([rRbBuUfF]{{0,2}})({STRING})")
VALUE_BARE = re.compile(BARE)
VALUE_PLAIN = re.compile(rf"(?:{STRING}|[^,}}\]\s]|[,}}\]](?!\s|\Z)|\s(?![\s#}}\]]))*+")
# Not a value: a constant or a variable, and the start of a call or a list.
VALUE_KEPT = re.compile(r"(?:None|null|nil|undefined|true|false|True|False|\$\{[A-Za-z_]\w*+\}|\$\{\{[^{}]*+\}\}|\{[A-Za-z_]\w*+\})(?=[\s,;)}\]\"'`]|\Z)")
VALUE_CALL = re.compile(r"(?:new\s+)?[A-Za-z_][\w.]*+[(\[]|[(\[{]")
KEY_STRING = re.compile(r"""["'][\w.-]*+["']\]?\s*+[:=]""")
ALGORITHM = re.compile(r"(?:[HREP]S[0-9]{3}|EdDSA|none|sha-?[0-9]{1,3}|md5|algorithms?|verify\w*+|utf-?8)", re.IGNORECASE)
LONG_STRING = re.compile(r"""(["'`])[A-Za-z0-9+/_=.~-]{16,}+\1""")


# What a string on a line of cryptography may be without being a key, a password or data: names of algorithms, modes, curves,
# encodings and protocols, in lower case and without separators.
CRYPTO_TERMS = (
    *"md2 md4 md5 sha sha1 sha224 sha256 sha384 sha512 sha512224 sha512256 sha3224 sha3256 sha3384 sha3512 shake128 shake256 blake2b blake2s blake2b512 blake2s256 blake3".split(),
    *"ripemd160 rmd160 whirlpool sm3 rsasha1 rsasha256 rsasha384 rsasha512 rsamd5 rsa dsa dh ec ecdh ecdsa eddsa ed25519 ed448 x25519 x448 curve25519 rsapss rsaoaep rsassapkcs1v15".split(),
    *(f"{cipher}{bits}{mode}" for cipher in ("aes", "camellia", "aria") for bits in ("", 128, 192, 256) for mode in ("", "gcm", "ccm", "ocb", "siv", "cbc", "ecb", "ctr", "cfb", "cfb8", "ofb", "xts", "kw", "wrap")),
    *(f"{cipher}{mode}" for cipher in ("des", "desede", "desede3", "des3", "bf", "blowfish", "cast5", "idea", "seed", "rc2", "sm4") for mode in ("", "cbc", "ecb", "cfb", "ofb", "ctr")),
    *"3des tripledes arc2 rc4 arc4 chacha20 chacha20poly1305 gcm ccm eax ocb siv gcmsiv cbc ecb ctr cfb cfb1 cfb8 cfb128 ofb ofb8 xts".split(),
    *"p192 p224 p256 p384 p521 nistp192 nistp224 nistp256 nistp384 nistp521 prime192v1 prime256v1 secp192r1 secp224r1 secp256r1 secp384r1 secp521r1 secp256k1".split(),
    *"brainpoolp256r1 brainpoolp384r1 brainpoolp512r1 hmac cmac gmac poly1305 pbkdf2 hkdf scrypt bcrypt argon2 argon2i argon2d argon2id hs256 hs384 hs512".split(),
    *"rs256 rs384 rs512 ps256 ps384 ps512 es256 es384 es512 es256k none hex base64 base64url utf8 utf16 utf16le ascii latin1 binary raw pem der jwk pkcs1 pkcs7 pkcs8 spki sec1".split(),
    *"ssl tls sslv2 sslv3 sslv23 tlsv1 tlsv11 tlsv12 tlsv13 sslv23method tlsmethod tlsv1method tlsv11method tlsv12method".split(),
)
TERM_SEPARATORS = re.compile(r"[-_/. ]")
LONGEST_TERM = 40


def _is_algorithm(text: str) -> bool:
    return bool(ALGORITHM.fullmatch(text))


def _is_crypto_term(text: str) -> bool:
    return len(text) <= LONGEST_TERM and TERM_SEPARATORS.sub("", text).lower() in CRYPTO_TERMS


def _without_literals(line: str) -> str:
    """The line with only the names of algorithms and the like left in its strings."""
    parts, pos, first = [], 0, -1
    for match in WORD_OR_STRING.finditer(line):
        text = match["string"]
        if not text:
            continue
        first = match.start() if first < 0 else first
        if not WHOLE_STRING.fullmatch(text):
            # A string without an end, so where the others start and end is not certain either.
            return f"{line[:first]}{line[first]}{REDACTED}"
        shown = len(text) == 2 or _is_crypto_term(text[1:-1])
        parts += [line[pos : match.start()], text if shown else f"{text[0]}{REDACTED}{text[0]}"]
        pos = match.end()
    return "".join([*parts, line[pos:]])


def _without_user(address: re.Match) -> str:
    """The part of an address after `://`, without a user name, password or token before the @."""
    user, at, host = address[0].rpartition("@")
    # `https://a.b/c@1` has no user.
    return f"{REDACTED}@{host}" if at and (":" in user or "/" not in user) else address[0]


def redact_line(line: str, *, literals: bool = False) -> str:
    """A line of code or configuration without the passwords, keys and tokens in it, as far as names, options and forms tell.

    With `literals`, for a line of cryptography, without the content of any string but the name of an algorithm and the like.
    """
    if literals:
        line = _without_literals(line)
    line = ADDRESS.sub(_without_user, redact_secrets(line))
    for pattern, replacement in REDACTIONS:
        line = pattern.sub(replacement, line)
    line = _redact_named(line, _is_crypto_term if literals else _is_algorithm)
    if literals:
        return line
    return LONG_STRING.sub(lambda match: f"{match[1]}{REDACTED}{match[1]}", line)


def _redact_named(line: str, is_shown: Callable[[str], bool]) -> str:
    """Without the value of each name such as `password`, and without the strings after the first one, unless they are to be shown."""
    parts, pos, sensitive = [], 0, False
    # The quote of the string that is being read for names.
    inside = ""
    while match := WORD_OR_STRING.search(line, pos):
        parts.append(line[pos : match.start()])
        pos = match.end()
        if match["string"]:
            quote = match[0][0]
            if inside and (quote == inside or inside in match[0]):
                shown, inside = True, "" if quote == inside else inside
            else:
                # The text of a string can have names in it too.
                shown = not sensitive or bool(KEY_STRING.match(line, match.start()))
                inside = inside or (quote if shown else "")
            pos = match.start() + 1 if shown else pos
            parts.append(quote if shown else _redacted_string(match[0], is_shown))
            continue
        parts.append(match[0])
        name = snake(match["name"].lstrip("-")[-MAX_SNIPPET:])
        if not SENSITIVE.search(name) and not (SIGNING_CALL.match(line, match.start()) and line[match.start() - 1 : match.start()] != "."):
            continue
        sensitive = True
        end = _separator_end(line, match)
        if inside and inside in line[pos:end]:
            inside = ""
        parts.append(line[pos:end])
        value, pos = _redacted_value(line, end, match.start(), is_shown) if end > pos else ("", end)
        parts.append(value)
    return "".join([*parts, line[pos:]])


def _separator_end(line: str, name: re.Match) -> int:
    """Where the value of a name starts, or the end of the name when it has none."""
    is_option = name[0].startswith("--") or DASHES.search(line, max(0, name.start() - 60), name.start())
    pattern = OPTION_SEPARATOR if is_option or INSTRUCTION.match(line, 0, name.start()) else SEPARATOR
    separator = pattern.match(line, name.end())
    return separator.end() if separator else name.end()


def _redacted_string(text: str, is_shown: Callable[[str], bool]) -> str:
    if is_shown(text[1:-1]) or REDACTED in text[:20] or len(text) < 3:
        return text
    return f"{text[0]}{REDACTED}{text[0] if text[-1] == text[0] else ''}"


def _redacted_value(line: str, start: int, name: int, is_shown: Callable[[str], bool]) -> tuple[str, int]:
    """What to show for the value that starts there, and where it ends. `name` is where its name starts."""
    if match := VALUE_STRING.match(line, start):
        return match[1] + _redacted_string(match[2], is_shown), match.end()
    if match := VALUE_KEPT.match(line, start):
        return match[0], match.end()
    if line[start - 1].isspace() and INSTRUCTION.match(line, 0, name):
        # `ENV NAME value`
        return REDACTED, len(line)
    # In YAML a value can have spaces.
    if line[:start].rstrip().endswith(":") and line[start - 1].isspace() and not STATEMENT.match(line):
        match = VALUE_PLAIN.match(line, start)
    elif match := VALUE_CALL.match(line, start):
        return match[0], match.end()
    else:
        match = VALUE_BARE.match(line, start)
    return (REDACTED, match.end()) if match and match[0] else ("", start)


# After the name of a credential that a rule found.
REDACTED_NEXT = re.compile(rf"""["'`\])]*+(?:\s*+[=:]|\s)\s*+[rRbBuUfF]{{0,2}}["'`]?{re.escape(REDACTED)}""")


def _snippet(line: str, credentials: Iterable[str] = (), *, literals: bool = False) -> str:
    """The line as a finding shows it. All snippets come from here. For `literals`, see redact_line."""
    line = line.lstrip()
    head = line[:MAX_LINE]
    if len(line) > MAX_LINE:
        # What is cut in two may no longer look like a secret.
        head = head.rstrip()
        head = head[: len(head) - len(re.split(r"\s", head)[-1])]
    text = redact_line(head.rstrip(), literals=literals)
    end = len(text)
    for name in credentials:
        at = text.find(name)
        if at < 0:
            end = 0 if len(line) <= MAX_LINE else end
        elif not REDACTED_NEXT.match(text, at + len(name)):
            end = min(end, at + len(name))
    if end < len(text):
        text = f"{text[:end]} {REDACTED}".lstrip()
    text = visible(text)
    return text if len(text) <= MAX_SNIPPET else text[: MAX_SNIPPET - 1] + "…"


def build_findings(file: str, lines: list[str], hits: Iterable[Hit], rules: dict[str, Rule], *, in_tests: bool = False, skipped: list[dict] | None = None) -> list[dict]:
    """The findings of one file, one for each line and rule, in order. Leaves out the lines with the ignore marker.

    These, and what is over the limit for a rule, are counted in `skipped`.
    """
    distinct: dict[tuple[int, str], Hit] = {}
    credentials: dict[int, set[str]] = {}
    for hit in hits:
        if hit.credential:
            credentials.setdefault(hit.line, set()).add(hit.credential)
        known = distinct.get((hit.line, hit.rule))
        if not known or hit.severity == "critical":
            distinct[hit.line, hit.rule] = hit
    texts = {number: lines[number - 1] if number <= len(lines) else "" for number, _ in distinct}
    ignored = {number for number, text in texts.items() if IGNORED.search(text)}
    snippets: dict[int, str] = {}
    count: Counter[str] = Counter()
    findings = []
    for (number, rule_id), hit in sorted(distinct.items(), key=lambda item: item[0]):
        if number in ignored:
            continue
        count[rule_id] += 1
        if count[rule_id] > MAX_FINDINGS_PER_RULE:
            continue
        if number not in snippets:
            snippets[number] = _snippet(texts[number], credentials.get(number, ()))
        rule = rules[rule_id]
        body = rule.body + hit.detail + (" This is in test or example code, so it is rated minor." if in_tests else "")
        findings.append(
            {
                "file": file,
                "line": number,
                "severity": "minor" if in_tests else hit.severity or rule.severity,
                "category": "security",
                "title": rule.title,
                "body": body if len(body) <= MAX_BODY else body[: MAX_BODY - 1] + "…",
                "rule": rule_id,
                "cwe": rule.cwe,
                "snippet": snippets[number],
            }
        )
    if skipped is not None:
        skipped += suppressed(file, sum(number in ignored for number, _ in distinct))
        skipped += [_left_out(file, rule_id, number - MAX_FINDINGS_PER_RULE, f"{MAX_FINDINGS_PER_RULE} for each rule in a file") for rule_id, number in sorted(count.items()) if number > MAX_FINDINGS_PER_RULE]
    return findings


def _left_out(file: str, rule: str, number: int, limit: str) -> dict:
    return {"path": file, "reason": f"{number} more {rule} finding(s) not listed, because the limit is {limit}"}


def suppressed(file: str, number: int) -> list[dict]:
    """The note about the findings of a file that the ignore marker leaves out, if there are any."""
    return [{"path": file, "reason": f"{number} finding(s) suppressed by an ignore comment"}] if number else []


def add_findings(findings: list[dict], found: list[dict], skipped: list[dict]) -> None:
    """Add the findings of one file, up to the limit for a repository."""
    room = MAX_FINDINGS - len(findings)
    findings += found[:room]
    for rule, number in sorted(Counter(finding["rule"] for finding in found[room:]).items()):
        skipped.append(_left_out(found[0]["file"], rule, number, f"{MAX_FINDINGS:,} for the repository"))


# Credentials

CREDENTIAL = re.compile(r"(?:^|_)(?:[A-Z0-9]*(?:PASSWORD|PASSWD|SECRETS?|TOKEN)|(?:API|ACCESS|AUTH|PRIVATE|SECRET)?KEY)(?:_|$)")
# Without a lone "key" or "token", which mostly name something else in source code.
CLEAR_CREDENTIAL = re.compile(
    r"(?:^|_)(?:[A-Z0-9]*(?:PASSWORD|PASSWD)|PWD|SECRET|(?:API|ACCESS|SECRET|PRIVATE|ENCRYPTION|SIGNING|MASTER)_?KEY|(?:API|ACCESS|AUTH|BEARER|REFRESH|SESSION|BOT|GITHUB)_?TOKEN)$|SECRET_KEY_BASE$"
)
NOT_CREDENTIAL = re.compile(
    r"PUBLIC|PUBLISHABLE|GPG|PGP|FINGERPRINT|THUMBPRINT|KEY_?ID|_(?:FILE|PATH|DIR|URL|URI|NAME|ID|TTL|TYPE|HEADER|LENGTH|SIZE|ALGORITHM|EXPIR[A-Z]*|LIFETIME|PREFIX|POLICY|ENABLED|REQUIRED|HINT|FIELD|LABEL|COUNT|VERSION|ARN|REGEX|PATTERN)$"
)
CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|[-.]")
NOT_A_VALUE = re.compile(
    r"\s|://|^[./~]|\$\{?\w|\{\{|^<|^(?:none|null|nil|undefined|true|false|yes|no|on|off|todo|tbd|dummy|redacted|empty|test|optional|required|unset|string|bearer|basic|refresh)$|change.?(?:me|this|it)|replace.?(?:me|this)|\*{3}|^\d+(?:\.\d+)+$|^(.)\1*$",
    re.IGNORECASE,
)
NAME_LIKE = re.compile(r"(?=[a-z_.-]*+\Z).*?(?:passw|secret|token|key)", re.IGNORECASE)


def snake(name: str) -> str:
    """The name in upper case, with underscores between its words."""
    return CAMEL.sub("_", name[:MAX_SNIPPET]).upper()


# Keys of a cache, a list or a table.
OTHER_KEY = re.compile(r"(?:CACHE|ROW|ITEM|STORAGE|SORT|LIST|REACT|RENDER|REFRESH|RELOAD|OBJECT|FILE|PARTITION|PRIMARY|FOREIGN|UNIQUE|RANDOM)_?KEY$")


def is_credential_name(name: str, pattern: re.Pattern = CREDENTIAL) -> bool:
    name = snake(name)
    return bool(pattern.search(name)) and not NOT_CREDENTIAL.search(name) and not OTHER_KEY.search(name)


def is_credential_value(value: str) -> bool:
    """False for a placeholder, a reference to a variable, a path and the like."""
    value = value[:MAX_VALUE]
    return bool(value) and not PLACEHOLDER.search(value) and not NOT_A_VALUE.search(value)


def is_name_like(value: str) -> bool:
    """True for the name of a credential, such as that of a form field."""
    return len(value) <= MAX_SNIPPET and bool(NAME_LIKE.match(value))


RANDOM_NAME = re.compile(r"(?:^|_)(?:NONCE|SALT|SESSION_?ID|SID)(?:_|$)")

def _must_be_unpredictable(name: str) -> bool:
    return bool(RANDOM_NAME.search(snake(name))) or is_credential_name(name)


SQL = re.compile(
    r"""(?:^|[;("'`])\s*+(?:select|insert\s++(?:or|into)|update\s++\S++\s++set|delete\s++from|replace\s++into|merge\s++into|with\s++\S++\s++as|pragma|grant
    |(?:create|drop|alter|truncate)\s++(?:table|index|view|database|schema|user|role|temp|temporary|unique|or|extension|sequence|trigger|function))\b
    |\b(?:where|order\s++by)\s""",
    re.IGNORECASE | re.VERBOSE,
)
UPPER_NAME = re.compile(r"_*[A-Z][A-Z0-9_]+")

# Python

PYTHON_RULES = {
    "OC-PY-001": Rule("critical", "CWE-95", "Code built at run time is executed", "This runs a value that is not a constant as Python code. Whoever controls that value can run anything with the rights of this program. Parse the value instead, for example with ast.literal_eval or json, or choose from a fixed table of functions."),
    "OC-PY-002": Rule("major", "CWE-502", "Unsafe deserialisation", "This loads data in a format that can run code while it is being loaded. If anyone else can change the data, they can take over the program. Use a data-only format such as JSON, or check a signature before loading."),
    "OC-PY-003": Rule("major", "CWE-502", "YAML loaded without a safe loader", "This YAML loader can create Python objects that the document names. A document from someone else can then have effects beyond its data. Use yaml.safe_load, or pass Loader=yaml.SafeLoader."),
    "OC-PY-004": Rule("critical", "CWE-78", "Shell command built from a variable", "This runs a command that is not a constant through a shell. Characters such as ; and $ in the variable part start further commands. Pass the program and its arguments as a list and leave out shell=True."),
    "OC-PY-005": Rule("critical", "CWE-78", "Shell command built from a variable", "This function always goes through a shell, and the command is not a constant. Characters such as ; and $ in the variable part start further commands. Use subprocess.run with a list of arguments."),
    "OC-PY-006": Rule("minor", "CWE-377", "Predictable temporary file", "tempfile.mktemp returns a name without creating the file. Another process can create a file or link of that name first. Use tempfile.NamedTemporaryFile or tempfile.mkstemp."),
    "OC-PY-007": Rule("critical", "CWE-89", "SQL statement built from a variable", "This puts a value that is not a constant into the text of an SQL statement. Whoever controls that value can change what the statement does. Pass values as query parameters, and choose table and column names from a fixed list."),
    "OC-PY-008": Rule("major", "CWE-1336", "Template text from a variable", "This compiles text that is not a constant as a template. Template expressions in it run on the server and can reach Python objects. Keep the template fixed and pass the variable parts as template values."),
    "OC-PY-009": Rule("minor", "CWE-776", "XML parsed without protection from entity expansion", "This parses XML with the standard library. A small document with nested entities can use up a lot of memory with an older Expat library. Use the defusedxml package for documents from outside."),
    "OC-PY-010": Rule("major", "CWE-295", "TLS certificate check turned off", "This request accepts any certificate. Anyone on the network path can then read and change the traffic. Remove verify=False, and for a private authority pass its certificate file in verify."),
    "OC-PY-011": Rule("major", "CWE-295", "TLS certificate check turned off", "This sets up TLS connections that do not check who is on the other side. Anyone on the network path can then read and change the traffic. Use ssl.create_default_context, and load the certificate of a private authority into it."),
    "OC-PY-013": Rule("minor", "CWE-338", "Secret made with a predictable random generator", "The random module is made for simulations, and its future output can be computed from what it gave before. The name suggests that this value has to be hard to guess. Use the secrets module."),
    "OC-PY-015": Rule("major", "CWE-798", "Hard-coded credential", "A password or key is written in the source code. Everyone who can read the repository or its history has it, and changing it takes a new release. Read it from the environment or a secret store, and replace the one that was committed."),
    "OC-PY-016": Rule("minor", "CWE-489", "Debug mode turned on", "The server is started in debug mode. Error pages then show source code and variables, and some frameworks let a visitor run code there. Turn it on through a setting that is off by default."),
    "OC-PY-017": Rule("minor", "CWE-1327", "Server listens on every network interface", "The address 0.0.0.0 makes this server reachable from every network the machine is on. That is needed inside a container, but often not elsewhere. Use 127.0.0.1 unless others have to connect directly."),
    "OC-PY-018": Rule("minor", "CWE-942", "Every website may send requests with credentials", "The CORS settings allow any origin together with credentials. Some frameworks then let any website act with the cookies of a visitor. List the origins that need access."),
    "OC-PY-019": Rule("minor", "CWE-347", "Token signature is not checked", "This reads a JSON Web Token without checking its signature. Anyone can write a token with any content. Pass the key and a fixed list of algorithms, and treat unverified content as untrusted."),
    "OC-PY-020": Rule("major", "CWE-22", "Tar archive extracted without a filter", "This extracts every member of a tar archive as it is. Before Python 3.14 a member can have a path or link that leads outside the target directory and overwrite other files. Pass filter=\"data\"."),
    "OC-PY-021": Rule("major", "CWE-409", "Zip archive extracted without a check", "This extracts every member of a zip archive without looking at it first. A small archive can unpack to an enormous size, and members overwrite files of the same name. Check the number, names and sizes in infolist() before extracting."),
    # Only taint.py finds these.
    "OC-PY-022": Rule("major", "CWE-22", "Path taken from a request", "A path that is made of data from a request is opened or changed here. With parts such as ../ or an absolute path, a visitor can reach files that are not meant for them. Use only the last part of the name, and check that the resolved path is still inside the intended folder."),
    "OC-PY-023": Rule("major", "CWE-918", "Request sent to an address that a visitor chooses", "The host of this request comes from data that a visitor sends. The server can then be made to call internal services that the visitor cannot reach. Use a fixed list of hosts and add only the path from outside."),
    "OC-PY-024": Rule("minor", "CWE-601", "Redirect to an address that a visitor chooses", "The target of this redirect comes from the request. A link to this site can then lead to a copy of it that asks for passwords. Use a path of this site, or check the host against a fixed list."),
    "OC-PY-025": Rule("major", "CWE-79", "HTML built from request data", "Data from a request is put into a page without escaping. Script in it runs with the rights of the visitor who opens the link. Use a template that escapes its values, or markupsafe.escape."),
}
HARD_CODED = "OC-PY-015"

# Calls whose first argument has to be a constant.
CONSTANT_ONLY = {
    **dict.fromkeys(["builtins.eval", "builtins.exec", "builtins.compile"], "OC-PY-001"),
    **{f"{module}.{function}": "OC-PY-002" for module in ("pickle", "cPickle", "_pickle", "marshal", "dill") for function in ("load", "loads")},
    **dict.fromkeys(["shelve.open", "joblib.load"], "OC-PY-002"),
    **dict.fromkeys(["os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "asyncio.create_subprocess_shell", "asyncio.subprocess.create_subprocess_shell"], "OC-PY-005"),
    **dict.fromkeys(["flask.render_template_string", "jinja2.Template", "mako.template.Template"], "OC-PY-008"),
    **dict.fromkeys(["PIL.ImageMath.eval", "PIL.ImageMath.unsafe_eval"], "OC-PY-001"),
    **{f"xml.etree.{module}.{function}": "OC-PY-009" for module in ("ElementTree", "cElementTree") for function in ("parse", "iterparse", "fromstring", "fromstringlist", "XML")},
    **{f"xml.{module}.{function}": "OC-PY-009" for module in ("dom.minidom", "dom.pulldom", "sax") for function in ("parse", "parseString")},
}
# Names that are a problem wherever they are used.
NEVER_USE = {
    "ssl._create_unverified_context": "OC-PY-011",
    "ssl.CERT_NONE": "OC-PY-011",
    "tempfile.mktemp": "OC-PY-006",
}
NEVER_USE_LAST = {name.rpartition(".")[2] for name in NEVER_USE}
SHELL_FUNCTIONS = {f"subprocess.{name}" for name in ("run", "call", "Popen", "check_call", "check_output")}
HTTP_CALLS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream", "send", "Client", "AsyncClient", "Session"}
SQL_CALLS = {"execute", "executemany", "executescript", "raw"}
UNSAFE_LOADERS = {"yaml.Loader", "yaml.CLoader", "yaml.UnsafeLoader", "yaml.CUnsafeLoader", "yaml.FullLoader", "yaml.CFullLoader"}
RANDOM_CALLS = {f"random.{name}" for name in ("random", "randint", "randrange", "choice", "choices", "getrandbits", "sample", "uniform", "randbytes")}
# Of a value that cannot change the meaning of a command or a statement.
HARMLESS_CALLS = {"builtins.int", "builtins.float", "builtins.len", "builtins.bool", "shlex.quote", "shlex.join"}
FIRST_ARGUMENTS = {"args", "cmd", "command", "source", "file", "string", "text", "sql", "statement", "query", "operation", "filename", "stream", "data"}
ARCHIVES = {"tarfile.open": "tarfile", "tarfile.TarFile": "tarfile", "tarfile.TarFile.open": "tarfile", "zipfile.ZipFile": "zipfile"}
MEMBER_LISTS = {"getmembers", "getnames", "namelist", "infolist"}
MAX_DOTS = 10
MAX_BINDINGS = 5


class _Scope:
    """The names that a module, class or function binds, each with the expressions assigned to it, or None for any other binding."""

    __slots__ = ("bound", "is_class", "outer")

    def __init__(self, outer: "_Scope | None", is_class: bool = False):
        # The names of a class are not visible in its methods.
        while outer and outer.is_class and not is_class:
            outer = outer.outer
        self.outer = outer
        self.is_class = is_class
        self.bound: dict[str, list[ast.expr | None]] = {}

    def bind(self, name: str | None, value: ast.expr | None = None) -> None:
        values = self.bound.setdefault(name, []) if name else []
        if len(values) < MAX_BINDINGS:
            values.append(value)


def _scoped(node: ast.AST, scope: _Scope) -> Iterator[tuple[ast.AST, _Scope]]:
    """Bind the names that a node binds itself, and give each node below it that is to be visited, with its scope."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        inner = _Scope(scope)
        arguments = node.args
        parameters = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs, *filter(None, [arguments.vararg, arguments.kwarg])]
        for parameter in parameters:
            inner.bind(parameter.arg)
        body = [node.body]
        if not isinstance(node, ast.Lambda):
            scope.bind(node.name)
            body = node.body
            yield from ((child, scope) for child in [*node.decorator_list, node.returns] if child)
        yield from ((child, scope) for child in [*arguments.defaults, *arguments.kw_defaults, *(p.annotation for p in parameters)] if child)
        yield from ((child, inner) for child in body)
        return
    if isinstance(node, ast.ClassDef):
        scope.bind(node.name)
        inner = _Scope(scope, is_class=True)
        yield from ((child, scope) for child in [*node.decorator_list, *node.bases, *node.keywords])
        yield from ((child, inner) for child in node.body)
        return
    targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value else []
    names = [target for target in targets if isinstance(target, ast.Name)]
    for target in names:
        scope.bind(target.id, node.value)
    if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
        scope.bind(node.id)
    elif isinstance(node, (ast.Import, ast.ImportFrom)):
        for alias in node.names:
            scope.bind(alias.asname or alias.name.partition(".")[0])
    elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
        scope.bind(node.name)
    elif isinstance(node, ast.MatchMapping):
        scope.bind(node.rest)
    elif isinstance(node, (ast.Global, ast.Nonlocal)):
        # The name then changes in more than one function.
        while scope:
            for name in node.names:
                scope.bind(name)
            scope = scope.outer
    yield from ((child, scope) for child in ast.iter_child_nodes(node) if child not in names)


class _Names:
    """What the names in a module stand for, as far as its imports tell."""

    def __init__(self, tree: ast.AST):
        self.imported: dict[str, str] = {}
        self.modules: set[str] = set()
        # The names that the module itself binds. Those hide a builtin everywhere, the others in their function.
        module = _Scope(None)
        self.defined = module.bound
        # Variables by the kind of archive they were opened as, and those whose members are listed somewhere.
        self.archives: dict[str, str] = {}
        self.listed: set[str] = set()
        opened: list[tuple[ast.expr, ast.expr | None]] = []
        nodes: list[tuple[ast.AST, _Scope]] = [(tree, module)]
        while nodes:
            node, scope = nodes.pop()
            nodes += _scoped(node, scope)
            if isinstance(node, ast.Name):
                node.scope = scope
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                self._import(node)
            elif isinstance(node, ast.Assign):
                opened += [(node.value, target) for target in node.targets]
            elif isinstance(node, ast.withitem):
                opened.append((node.context_expr, node.optional_vars))
            elif isinstance(node, ast.Attribute) and node.attr in MEMBER_LISTS and isinstance(node.value, ast.Name):
                self.listed.add(node.value.id)
        for value, target in opened:
            kind = ARCHIVES.get(self.dotted(value.func)) if isinstance(value, ast.Call) else None
            if kind and isinstance(target, ast.Name):
                self.archives[target.id] = kind

    def _import(self, node: ast.Import | ast.ImportFrom) -> None:
        for alias in node.names:
            if isinstance(node, ast.Import):
                self.modules.add(alias.name.partition(".")[0])
                self.imported[alias.asname or alias.name.partition(".")[0]] = alias.name if alias.asname else alias.name.partition(".")[0]
            else:
                module = "." * node.level + (node.module or "")
                self.modules.add(module.partition(".")[0])
                self.imported[alias.asname or alias.name] = f"{module}.{alias.name}"

    def dotted(self, node: ast.AST | None) -> str:
        """The full name of what an expression refers to, such as `subprocess.run`. Empty when the imports do not tell."""
        parts: list[str] = []
        while isinstance(node, ast.Attribute) and len(parts) < MAX_DOTS:
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return ""
        root = self.imported.get(node.id)
        if not root:
            root = "" if self._is_bound(node) else f"builtins.{node.id}"
        return ".".join([root, *reversed(parts)]) if root else ""

    def _is_bound(self, node: ast.Name) -> bool:
        scope = getattr(node, "scope", None)
        while scope:
            if node.id in scope.bound:
                return True
            scope = scope.outer
        return node.id in self.defined

    def assigned(self, node: ast.AST | None) -> list[ast.expr | None]:
        """What is assigned to a name in the function it is used in, with None for a parameter, a loop variable and the like."""
        scope = getattr(node, "scope", None)
        return scope.bound.get(node.id, []) if scope else []

    def only_value(self, node: ast.AST | None) -> ast.expr | None:
        """The expression assigned to a name, when that happens once in the function it is used in."""
        values = self.assigned(node)
        return values[0] if len(values) == 1 else None


def _is_fixed(node: ast.AST | None, names: _Names) -> bool:
    """True for a constant, for a name in capitals, and for what is put together from these and numbers.

    A name that is assigned once in the same function counts as what is assigned to it. That is one step: the names in there do not.
    """
    nodes = [node]
    looked_up: set[ast.AST] = set()
    for _ in range(MAX_NODES):
        if not nodes:
            return True
        node = nodes.pop()
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = node.id if isinstance(node, ast.Name) else node.attr
            if UPPER_NAME.fullmatch(name) or names.dotted(node) == "sys.executable":
                continue
            value = names.only_value(node)
            if value is None or node in looked_up:
                return False
            nodes.append(value)
            looked_up.update(name for name in islice(ast.walk(value), MAX_NODES) if isinstance(name, ast.Name))
        elif isinstance(node, ast.BinOp):
            # A string that is repeated is as fixed as the string.
            repeated = [side for side in (node.left, node.right) if isinstance(side, (ast.Constant, ast.List)) and not _is_number(side)] if isinstance(node.op, ast.Mult) else []
            nodes += repeated or [node.left, node.right]
        elif isinstance(node, ast.JoinedStr):
            nodes += node.values
        elif isinstance(node, (ast.FormattedValue, ast.Starred)):
            nodes.append(node.value)
        elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            nodes += node.elts
        elif isinstance(node, ast.IfExp):
            nodes += [node.body, node.orelse]
        elif isinstance(node, (ast.GeneratorExp, ast.ListComp)):
            nodes.append(node.elt)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr in ("join", "format"):
                nodes += [node.func.value, *node.args, *(k.value for k in node.keywords)]
            elif names.dotted(node.func) not in HARMLESS_CALLS:
                return False
        elif not isinstance(node, ast.Constant):
            return False
    return False


def _is_number(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and not isinstance(node.value, (str, bytes))


def _text_of(node: ast.AST) -> str:
    """The constant parts of a string that is put together, in order, with a ? for each other part."""
    parts, size = [], 0
    nodes = [node]
    for _ in range(MAX_NODES):
        if not nodes or size > MAX_SQL:
            break
        node = nodes.pop()
        if isinstance(node, ast.BinOp):
            nodes += [node.right, node.left] if isinstance(node.op, ast.Add) else [node.left]
        elif isinstance(node, ast.JoinedStr):
            nodes += reversed(node.values)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            nodes.append(node.func.value)
        else:
            parts.append(node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else "?")
            size += len(parts[-1])
    return "".join(parts)[:MAX_SQL]


def _keyword(call: ast.Call, *names: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg in names), None)


def _first_argument(call: ast.Call) -> ast.expr | None:
    return call.args[0] if call.args else _keyword(call, *FIRST_ARGUMENTS)


def _is_constant(node: ast.AST | None, *values: object) -> bool:
    # By type too: 0 is equal to False.
    return isinstance(node, ast.Constant) and any(type(node.value) is type(value) and node.value == value for value in values)


def _last_name(node: ast.AST) -> str:
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def _elements(node: ast.AST | None) -> list[ast.expr | None]:
    return node.elts if isinstance(node, (ast.List, ast.Tuple, ast.Set)) else [node]


# Each gives the rules that a call breaks.


def _constant_only(call: ast.Call, name: str, names: _Names) -> Iterator[str]:
    rule = CONSTANT_ONLY.get(name)
    # mako's Template can also get the name of a file.
    argument = _first_argument(call) if rule != "OC-PY-008" else call.args[0] if call.args else _keyword(call, "source", "text")
    if not rule or argument is None or _is_fixed(argument, names):
        return
    if name == "builtins.compile" and any(isinstance(tree, ast.Call) and names.dotted(tree.func).startswith("ast.") for tree in [argument, *names.assigned(argument)]):
        # Of a tree that was parsed before.
        return
    if name == "builtins.compile" and any(names.dotted(a).endswith(".PyCF_ONLY_AST") for a in [*call.args[3:4], _keyword(call, "flags")]):
        return
    # defusedxml can also protect the standard library as a whole.
    if rule != "OC-PY-009" or "defusedxml" not in names.modules:
        yield rule


def _yaml(call: ast.Call, name: str, names: _Names) -> Iterator[str]:
    if name in ("yaml.load", "yaml.load_all") and not _is_fixed(_first_argument(call), names):
        loader = call.args[1] if len(call.args) > 1 else _keyword(call, "Loader")
        if loader is None or names.dotted(loader) in UNSAFE_LOADERS:
            yield "OC-PY-003"


def _shell(call: ast.Call, name: str, names: _Names) -> Iterator[str]:
    if name in SHELL_FUNCTIONS and _is_constant(_keyword(call, "shell"), True, 1) and not _is_fixed(_first_argument(call), names):
        yield "OC-PY-004"


def _sql(call: ast.Call, name: str, names: _Names) -> Iterator[str]:
    argument = _first_argument(call)
    if isinstance(argument, ast.Name):
        argument = names.only_value(argument)
    # `text` is a method of many other things.
    if name.startswith("sqlalchemy.") and name.endswith(".text"):
        pass
    elif _last_name(call.func) not in SQL_CALLS:
        return
    if not isinstance(argument, (ast.BinOp, ast.JoinedStr, ast.Call)):
        return
    if not _is_fixed(argument, names) and SQL.search(_text_of(argument)):
        yield "OC-PY-007"


def _requests(call: ast.Call, name: str, names: _Names) -> Iterator[str]:
    if _last_name(call.func) in HTTP_CALLS and names.modules & {"requests", "httpx"} and _is_constant(_keyword(call, "verify"), False):
        yield "OC-PY-010"


def _server(call: ast.Call, name: str, names: _Names) -> Iterator[str]:
    function = _last_name(call.func)
    if function == "run" and not name.startswith(("asyncio.", "anyio.")) and _is_constant(_keyword(call, "debug"), True):
        yield "OC-PY-016"
    address = _keyword(call, "host", "hostname", "address", "server_name", "bind")
    if address is None and call.args and (function in ("run", "bind", "create_server") or function.endswith("Server")):
        address = call.args[0]
    if _is_constant(_elements(address)[0] if _elements(address) else None, "0.0.0.0"):
        yield "OC-PY-017"


def _cors(call: ast.Call, name: str, names: _Names) -> Iterator[str]:
    if not _is_constant(_keyword(call, "allow_credentials", "supports_credentials"), True):
        return
    origins = [_keyword(call, "allow_origins", "origins")]
    resources = _keyword(call, "resources")
    for options in resources.values if isinstance(resources, ast.Dict) else []:
        if isinstance(options, ast.Dict):
            origins += [value for key, value in zip(options.keys, options.values) if _is_constant(key, "origins")]
    if any(_is_constant(origin, "*") for value in origins for origin in _elements(value)):
        yield "OC-PY-018"


def _jwt(call: ast.Call, name: str, names: _Names) -> Iterator[str]:
    if name not in ("jwt.decode", "jose.jwt.decode"):
        return
    options = _keyword(call, "options")
    pairs = zip(options.keys, options.values) if isinstance(options, ast.Dict) else []
    unchecked = _is_constant(_keyword(call, "verify"), False) or any(_is_constant(k, "verify_signature") and _is_constant(v, False) for k, v in pairs)
    algorithms = _keyword(call, "algorithms") or (call.args[2] if len(call.args) > 2 else None)
    if unchecked or any(_is_constant(a, "none", "None", "NONE") for a in _elements(algorithms)):
        yield "OC-PY-019"


def _archive(call: ast.Call, name: str, names: _Names) -> Iterator[str]:
    if _last_name(call.func) != "extractall" or not isinstance(call.func, ast.Attribute):
        return
    receiver = call.func.value
    if isinstance(receiver, ast.Call):
        kind = ARCHIVES.get(names.dotted(receiver.func))
    else:
        variable = _last_name(receiver)
        # A parameter, for example. pandas has an extractall too.
        kind = names.archives.get(variable) or next((module for module in ("tarfile", "zipfile") if module in names.modules), None)
        if variable in names.listed:
            return
    checked = len(call.args) > 1 or _keyword(call, "members") or (_keyword(call, "filter") and not _is_constant(_keyword(call, "filter"), "fully_trusted"))
    if kind and not checked:
        yield "OC-PY-020" if kind == "tarfile" else "OC-PY-021"


def _jinja(call: ast.Call, name: str, names: _Names) -> Iterator[str]:
    if _last_name(call.func) == "from_string" and "jinja2" in names.modules and not _is_fixed(call.args[0] if call.args else _keyword(call, "source"), names):
        yield "OC-PY-008"


CALL_CHECKS = [_jinja, _constant_only, _yaml, _shell, _sql, _requests, _server, _cors, _jwt, _archive]


def _hard_coded(name: object, value: ast.expr | None, line: int) -> Iterator[Hit]:
    """A finding when a string literal is given to the name of a credential."""
    if isinstance(name, str) and isinstance(value, ast.Constant) and isinstance(value.value, str) and is_credential_name(name, CLEAR_CREDENTIAL):
        if is_credential_value(value.value) and not is_name_like(value.value):
            yield Hit(line, HARD_CODED, credential=name)


def _credentials_in_call(call: ast.Call, name: str) -> Iterator[Hit]:
    for keyword in call.keywords:
        yield from _hard_coded(keyword.arg, keyword.value, keyword.lineno)
    if name in ("os.getenv", "os.environ.get") and call.args and isinstance(call.args[0], ast.Constant):
        default = call.args[1] if len(call.args) > 1 else _keyword(call, "default")
        yield from _hard_coded(call.args[0].value, default, call.args[0].lineno)


def _assignment(targets: list[ast.expr], value: ast.expr | None, names: _Names) -> Iterator[Hit]:
    if _is_constant(value, False) and any(isinstance(target, ast.Attribute) and target.attr == "check_hostname" for target in targets):
        yield Hit(targets[0].lineno, "OC-PY-011")
    named = []
    for target in [element for target in targets for element in _elements(target)]:
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, str):
            named.append((target.slice.value, target.lineno))
        elif isinstance(target, (ast.Name, ast.Attribute)):
            named.append((_last_name(target), target.lineno))
    for name, line in named:
        yield from _hard_coded(name, value, line)
    unpredictable = [line for name, line in named if _must_be_unpredictable(name)]
    # random.choice alone picks one of the values there are, it does not make a new one.
    if unpredictable and value and not (isinstance(value, ast.Call) and names.dotted(value.func) == "random.choice"):
        if any(isinstance(node, ast.Call) and names.dotted(node.func) in RANDOM_CALLS for node in islice(ast.walk(value), MAX_NODES)):
            yield Hit(unpredictable[0], "OC-PY-013")


def python_hits(tree: ast.AST, names: _Names) -> Iterator[Hit]:
    compared: set[ast.AST] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = names.dotted(node.func)
            for check in CALL_CHECKS:
                for rule in check(node, name, names):
                    yield Hit(node.func.end_lineno, rule)
            if _is_constant(_keyword(node, "cert_reqs"), "CERT_NONE"):
                yield Hit(node.func.end_lineno, "OC-PY-011")
            yield from _credentials_in_call(node, name)
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant):
                    yield from _hard_coded(key.value, value, key.lineno)
        elif isinstance(node, ast.Compare):
            compared.update([node.left, *node.comparators])
        elif isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load) and node not in compared:
            # The last part of the name first, which is cheap. A name can be an alias.
            if isinstance(node, ast.Name) or node.attr in NEVER_USE_LAST:
                rule = NEVER_USE.get(names.dotted(node))
                if rule:
                    yield Hit(node.end_lineno, rule)
        elif isinstance(node, ast.Assign):
            yield from _assignment(node.targets, node.value, names)
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
            yield from _assignment([node.target], node.value, names)


def check_python(source: str) -> tuple[str | None, list[Hit], dict | None]:
    """The reason the source cannot be parsed, if there is one, its hits and what taint.py needs. Runs in the parser process, which has a time limit."""
    # Imported here, because that module needs this one.
    from .taint import extract

    try:
        with warnings.catch_warnings():
            # Such as an invalid escape sequence in a string.
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
        names = _Names(tree)
        return None, list(python_hits(tree, names)), extract(tree, names)
    except (SyntaxError, ValueError):
        return "syntax error", [], None
    except (RecursionError, MemoryError):
        return "nested too deeply to parse", [], None


# JavaScript and TypeScript

JS_RULES = {
    "OC-JS-001": Rule("critical", "CWE-95", "Code built at run time is executed", "This runs a value that is not a constant as JavaScript. Whoever controls that value can run anything with the rights of this page or program. Parse data with JSON.parse, or choose from a fixed table of functions."),
    "OC-JS-002": Rule("minor", "CWE-95", "Timer runs a string as code", "A string given to setTimeout or setInterval is compiled and run as code. Any variable part of it can then inject code, and a content security policy has to allow eval. Pass a function instead."),
    "OC-JS-003": Rule("critical", "CWE-78", "Shell command built from a variable", "This puts a value that is not a constant into a command that goes through a shell. Characters such as ; and $ in it start further commands. Use execFile or spawn with an array of arguments."),
    "OC-JS-004": Rule("critical", "CWE-78", "Process started through a shell", "With the shell option the program and its arguments become one shell command, and part of it is not a constant. Characters such as ; and $ in it start further commands. Leave the option out."),
    "OC-JS-005": Rule("major", "CWE-79", "HTML built from a variable", "This puts a value that is not a constant into the page as HTML. Script in that value runs with the rights of the visitor. Use textContent, build elements, or clean the HTML with a sanitiser first."),
    "OC-JS-006": Rule("major", "CWE-79", "React element filled with raw HTML", "dangerouslySetInnerHTML puts a value into the page without the escaping React normally does. Script in that value runs with the rights of the visitor. Render the value as text or elements, or clean it with a sanitiser first."),
    "OC-JS-007": Rule("major", "CWE-295", "TLS certificate check turned off", "This makes connections accept any certificate. Anyone on the network path can then read and change the traffic. Remove the setting, and for a private authority pass its certificate in the ca option."),
    "OC-JS-008": Rule("minor", "CWE-338", "Secret made with a predictable random generator", "Math.random is not made for security, and its output can be predicted. The name suggests that this value has to be hard to guess. Use crypto.randomUUID or crypto.getRandomValues."),
    "OC-JS-011": Rule("minor", "CWE-347", "Token without a signature is accepted", "The algorithm none stands for a JSON Web Token without a signature. Anyone can write such a token with any content. List only the algorithm that your tokens are signed with."),
    "OC-JS-012": Rule("critical", "CWE-89", "SQL statement built from a variable", "This puts a value that is not a constant into the text of an SQL statement. Whoever controls that value can change what the statement does. Pass values as query parameters, and choose table and column names from a fixed list."),
    "OC-JS-013": Rule("minor", "CWE-346", "Message sent to any origin", "With '*' as the target this message is delivered to whatever page the other window shows by then. That page can belong to someone else and read it. Pass the origin that the message is meant for."),
    "OC-JS-014": Rule("minor", "CWE-942", "Every website may send requests with credentials", "The CORS settings allow any origin together with credentials. Browsers refuse this pair, and code that works around it lets any website act with the cookies of a visitor. List the origins that need access."),
}

GLOBALS = {"window", "globalThis", "global", "self"}
MODIFIERS = {"", "{", "}", ";", "async", "static", "public", "private", "protected", "override", "get", "set", "function", "*"}
FIXED_TOKENS = {"+", ".", "(", ")", "[", "]", "{", "}", ",", ":", LITERAL}
OPERATOR_WORDS = {"in", "instanceof", "as", "satisfies", "of"}
# Whole names of functions, or of the object they belong to.
SANITISER = re.compile(r"DOMPurify|purify|xss|esc|(?:html_?)?(?:saniti[sz]e|escape)r?_?(?:html|xml|attr|attribute|markup)?|(?:html|xml)_?(?:escape|encode)|encode_?html|encodeURIComponent", re.IGNORECASE)
# Of a call that gives a number, or whose argument is what counts.
NUMBER_CALLS = {"Number", "parseInt", "parseFloat", "toFixed"}
# A function such as createKey, which mostly makes the key of a list item.
LONE_KEY = re.compile(r"(?:(?:CREATE|GET|MAKE|NEW|NEXT|BUILD|GENERATE)_)?KEY")
RAW_HTML_ATTRIBUTE = re.compile(r"dangerouslySetInnerHTML\s*+=\s*+\Z")
CHILD_PROCESS = {"child_process", "node:child_process"}


def _plain(token: str) -> str:
    """A token without its quotes."""
    return token[1:-1] if token[:1] in ("'", '"') else token


class TooManySteps(Exception):
    """The rules took more than MAX_STEPS. A count and not a time, so that the result is always the same."""


class _Js:
    """The tokens of a file. An index is that of a token, and a range ends before its second index."""

    steps = 0
    # Only this scanner sets it.
    max_steps: float = math.inf

    def __init__(self, scanner: _JsScanner):
        self.scanner = scanner
        self.source = scanner.source
        self.tokens = scanner.tokens
        self.starts = scanner.starts
        self.opener = scanner.opener
        self.closer = {opener: closer for closer, opener in scanner.opener.items()}
        # In the order in which they end, so an inner function comes before the one around it.
        self.function_ends = [function.end for function in scanner.done]
        # The local names of child_process itself and of its functions.
        self.process_modules: set[str] = set()
        self.process_functions: dict[str, str] = {}
        for i, token in enumerate(self.tokens):
            if token[:1] in ("'", '"') and _plain(token) in CHILD_PROCESS:
                self._import(i)
        for i, token in enumerate(self.tokens):
            if token == "promisify":
                self._import_promisified(i)

    def token(self, i: int) -> str:
        return self.tokens[i] if 0 <= i < len(self.tokens) else ""

    def line(self, i: int) -> int:
        return self.scanner._line(self.starts[i])

    def spend(self, steps: int) -> None:
        self.steps += steps
        if self.steps > self.max_steps:
            raise TooManySteps

    def _import(self, i: int) -> None:
        if self.token(i - 1) == "from":
            names = i - 2
        elif self.token(i - 1) == "(" and self.token(i - 2) in ("require", "import"):
            names = i - 3 - (self.token(i - 3) == "await")
            if self.token(names) != "=":
                return
            names -= 1
            # `const run = require('child_process').exec`
            if self.token(i + 2) == ".":
                self.process_functions[self.token(names)] = self.token(i + 3)
                return
        else:
            return
        if self.token(names) == "}":
            start = self.opener[names]
            k = start + 1
            # child_process has few functions. A limit keeps nested braces from being read again and again.
            for _ in range(LOOK_BACK):
                self.spend(1)
                if k >= names:
                    break
                if self.token(k - 1) in ("{", ","):
                    renamed = self.token(k + 1) in ("as", ":")
                    self.process_functions[self.token(k + 2 if renamed else k)] = self.token(k)
                k = self.closer.get(k, k) + 1
            names = start - 2 if self.token(start - 1) == "," else -1
        if _is_word(self.token(names)):
            self.process_modules.add(self.token(names))

    def _import_promisified(self, i: int) -> None:
        """Remember `run` in `const run = util.promisify(exec)`."""
        function = self._promisified(i)
        before = i - 1 - 2 * (self.token(i - 1) == ".")
        if function and self.token(before) == "=" and _is_word(self.token(before - 1)):
            self.process_functions[self.token(before - 1)] = function

    def _promisified(self, i: int) -> str:
        """The function of child_process in `promisify(...)`."""
        return self.process_function(self.closer.get(i + 1, 0) - 1) if self.token(i) == "promisify" and self.token(i + 1) == "(" else ""

    def process_function(self, name: int) -> str:
        """The function of child_process that the token before a call stands for, if it does."""
        token = self.token(name)
        if token == ")":
            return self._promisified(self.opener[name] - 1)
        if self.token(name - 1) != ".":
            return self.process_functions.get(token, "")
        required = self.token(name - 2) == ")" and _plain(self.token(name - 3)) in CHILD_PROCESS and self.token(name - 5) == "require"
        return token if required or self.token(name - 2) in self.process_modules else ""

    def split(self, start: int, end: int, separator: str) -> list[tuple[int, int]]:
        """The parts of a range between the separators that are in no bracket."""
        parts, k, first = [], start, start
        while k < end:
            self.spend(1)
            if self.tokens[k] == separator:
                parts.append((first, k))
                first = k + 1
            k = self.closer.get(k, k) + 1
        return [(a, b) for a, b in [*parts, (first, end)] if a < b]

    def arguments(self, bracket: int) -> list[tuple[int, int]]:
        return self.split(bracket + 1, self.closer[bracket], ",")

    def options(self, brace: int) -> dict[str, tuple[int, int]]:
        """The value of each key of the object literal that starts at `brace`."""
        if self.token(brace) != "{" or brace not in self.closer:
            return {}
        return {_plain(self.tokens[a]): (a + 2, b) for a, b in self.arguments(brace) if self.token(a + 1) == ":"}

    def is_interpolation(self, i: int) -> bool:
        return self.token(i) == "{" and self.source[self.starts[i] - 1 : self.starts[i]] == "$"

    def is_fixed(self, start: int, end: int) -> bool:
        """True for a literal, for a name in capitals, and for what is put together from these."""
        self.spend(min(end - start, MAX_TOKENS))
        return end - start <= MAX_TOKENS and all(self._is_fixed_token(token) for token in self.tokens[start:end])

    def _is_fixed_token(self, token: str) -> bool:
        return token in FIXED_TOKENS or token[0] in "'\"0123456789" or bool(UPPER_NAME.fullmatch(token))

    def is_built(self, start: int, end: int) -> bool:
        """True for a template literal or a concatenation with a string in it that has a part which is not fixed."""
        k, literal, tagged = start, False, False
        while k < end:
            self.spend(1)
            token = self.tokens[k]
            if self.is_interpolation(k):
                before = k - 1
                if not (self.token(before) == "}" and self.is_interpolation(self.opener[before])):
                    # A tag such as sql`...` gets the parts one by one and can escape them.
                    tagged = k > start and self._ends_value(before)
                if not tagged and not self._is_harmless(k):
                    return True
            literal = literal or token == LITERAL or token[0] in "'\""
            k = self.closer.get(k, k) + 1
        return literal and any(not self.is_fixed(a, b) and self.token(b - 1) != LITERAL for a, b in self._operands(start, end))

    def _operands(self, start: int, end: int) -> list[tuple[int, int]]:
        operands = self.split(start, end, "+")
        return operands if len(operands) > 1 else []

    def _is_harmless(self, brace: int) -> bool:
        """Of an interpolation: fixed, the number of a parameter as in `$${n}`, or a list of placeholders."""
        end = self.closer[brace]
        return self.is_fixed(brace + 1, end) or self.source[self.starts[brace] - 2 : self.starts[brace] - 1] == "$" or any(t in ("'?'", '"?"') for t in self.tokens[brace + 1 : min(end, brace + LOOK_BACK)])

    def _ends_value(self, i: int) -> bool:
        token = self.token(i)
        return (_is_word(token) and token not in BEFORE_EXPRESSION) or token[:1] in (")", "]", "}", "'", '"', "`")

    def _starts_statement(self, i: int) -> bool:
        """True when token `i` starts a statement after one without a semicolon."""
        token = self.token(i)
        return _is_word(token) and token not in OPERATOR_WORDS and self._ends_value(i - 1) and self.line(i - 1) != self.line(i)

    def is_assignment(self, i: int) -> bool:
        return self.token(i) == "=" and self.token(i + 1) != "=" and self.token(i - 1) != "=" and self.source[self.starts[i] - 1 : self.starts[i]] not in ("!", "<", ">")

    def value_after(self, start: int) -> tuple[int, int]:
        """The range of the expression that starts there, without the condition of a conditional one or the targets of an assignment."""
        k, limit = start, min(len(self.tokens), start + LOOK_BACK)
        while k < limit:
            self.spend(1)
            if self.tokens[k] in (";", ",", ")", "]", "}") or (k > start and self._starts_statement(k)):
                break
            # In `a = b = c` it is c that counts.
            if self.tokens[k] == "?" or self.is_assignment(k):
                start = k + 1
            k = self.closer.get(k, k) + 1
        return start, k

    def is_raw_html(self, start: int, end: int) -> bool:
        """True when a part of the value is neither fixed, nor a number, nor what a sanitiser gives."""
        k = start
        end = min(end, start + MAX_TOKENS)
        while k < end:
            self.spend(1)
            token = self.tokens[k]
            if token == "String" and self.token(k + 1) == "(":
                k += 1
            elif _is_word(token) and not self._is_fixed_token(token):
                after = self._after_harmless(k, end)
                if not after:
                    return True
                k = after
            elif not self._is_fixed_token(token) and token not in ("?", "|", "||", "&&", "??"):
                return True
            else:
                k += 1
        return False

    def _after_harmless(self, k: int, end: int) -> int:
        """Where a chain such as `DOMPurify.sanitize(html)` or `items.length` ends. 0 when its value can be HTML."""
        is_safe = False
        while k < end and _is_word(self.tokens[k]):
            self.spend(1)
            token = self.tokens[k]
            is_safe = is_safe or bool(SANITISER.fullmatch(token[:MAX_SNIPPET])) or token in NUMBER_CALLS
            if self.token(k + 1) in (".", "?."):
                k += 2
            elif self.token(k + 1) == "(" and is_safe:
                return self.closer[k + 1] + 1
            else:
                return k + 1 if token == "length" else 0
        return 0

    def is_reference(self, start: int, end: int) -> bool:
        """True for a name such as `props.html`, which says nothing about how the value was made."""
        return end - start <= 2 * MAX_DOTS and all(_is_word(token) or token in (".", "?.", "||", LITERAL, "''", '""') for token in self.tokens[start:end])

    def html_severity(self, start: int, end: int) -> str | None:
        """`minor` when the value may well be safe: for a name alone, and for JSON."""
        return "minor" if self.is_reference(start, end) or self.tokens[start : start + 3] == ["JSON", ".", "stringify"] else None

    def assigned_name(self, i: int) -> str:
        """The name of the variable, property or function that gets the value token `i` is part of."""
        k = i - 1
        for _ in range(LOOK_BACK):
            self.spend(1)
            token = self.token(k)
            if token in ("", ";") or (token == "{" and not self.is_interpolation(k)) or self._starts_statement(k + 1):
                break
            if token == "return":
                return self._function_name(self.line(k))
            if token == "=":
                if not self.is_assignment(k):
                    break
                # `+=` and `||=`
                compound = self.token(k - 1) in ("+", "||", "??")
                return _plain(self.token(self.scanner._before_type(k - 1 - compound)))
            if token == ":" and self.token(k - 2) in ("{", ","):
                return _plain(self.token(k - 1))
            k = self.opener.get(k, k) - 1
        return ""

    def _function_name(self, line: int) -> str:
        at = bisect_left(self.function_ends, line)
        return next((f.name for f in self.scanner.done[at : at + LOOK_BACK] if f.start <= line), "")


# Each gives the rules that a call breaks, with a severity when it is not that of the rule. `name` is the word before the arguments.

Problems = Iterator[tuple[str, str | None]]
Arguments = list[tuple[int, int]]


def _is_global(js: _Js, name: int) -> bool:
    return js.token(name - 1) != "." or js.token(name - 2) in GLOBALS


def _js_eval(js: _Js, name: int, arguments: Arguments) -> Problems:
    wanted = js.token(name) == "eval" or js.token(name - 1) == "new"
    if wanted and _is_global(js, name) and not all(js.is_fixed(a, b) for a, b in arguments):
        yield "OC-JS-001", None


def _js_timer(js: _Js, name: int, arguments: Arguments) -> Problems:
    if arguments and _is_global(js, name):
        start, end = arguments[0]
        first = js.token(start)
        is_template = first == LITERAL and js.source[js.starts[start]] == "`"
        if first[0] in "'\"" or is_template or js.is_interpolation(start):
            yield "OC-JS-002", "critical" if js.is_built(start, end) else None


def _js_html(js: _Js, name: int, arguments: Arguments) -> Problems:
    if js.token(name - 1) != ".":
        return
    if js.token(name) == "insertAdjacentHTML":
        arguments = arguments[1:2]
    elif js.token(name - 2) != "document":
        return
    for a, b in arguments:
        if js.is_raw_html(a, b):
            yield "OC-JS-005", js.html_severity(a, b)


def _js_jwt(js: _Js, name: int, arguments: Arguments) -> Problems:
    for start, _ in arguments:
        a, b = js.options(start).get("algorithms", (0, 0))
        js.spend(min(b - a, LOOK_BACK))
        if any(_plain(token).lower() == "none" for token in js.tokens[a : min(b, a + LOOK_BACK)]):
            yield "OC-JS-011", None


def _js_sql(js: _Js, name: int, arguments: Arguments) -> Problems:
    if arguments and js.is_built(*arguments[0]):
        start, end = arguments[0]
        # From the bracket on: the text of a template literal is no token.
        first = js.starts[start - 1] + 1
        if SQL.search(js.source[first : min(js.starts[end], first + MAX_SQL)]):
            yield "OC-JS-012", None


def _js_message(js: _Js, name: int, arguments: Arguments) -> Problems:
    if len(arguments) > 1:
        start, end = arguments[1]
        a, b = js.options(start).get("targetOrigin", (start, end))
        if b - a == 1 and _plain(js.token(a)) == "*" and js.token(a) != "*":
            yield "OC-JS-013", None


def _js_process(js: _Js, name: int, arguments: Arguments) -> Problems:
    function = js.process_function(name)
    if function in ("exec", "execSync") and arguments and js.is_built(*arguments[0]):
        yield "OC-JS-003", None
    if function in ("spawn", "spawnSync", "execFile", "execFileSync") and len(arguments) > 1:
        a, b = js.options(arguments[-1][0]).get("shell", (0, 0))
        if js.tokens[a:b] == ["true"] and not all(js.is_fixed(*argument) for argument in arguments[:-1]):
            yield "OC-JS-004", None


JS_CALLS: dict[str, Callable[[_Js, int, Arguments], Problems]] = {
    **dict.fromkeys(["eval", "Function"], _js_eval),
    **dict.fromkeys(["setTimeout", "setInterval"], _js_timer),
    **dict.fromkeys(["insertAdjacentHTML", "write", "writeln"], _js_html),
    **dict.fromkeys(["verify", "decode"], _js_jwt),
    **dict.fromkeys(["query", "execute", "raw"], _js_sql),
    "postMessage": _js_message,
}


def _js_call(js: _Js, bracket: int) -> Problems:
    name = js.scanner._before_type_parameters(bracket - 1)
    word = js.token(name)
    check = JS_CALLS.get(word) or (_js_process if js.process_function(name) else None)
    if not word or not check:
        return
    after = js.token(js.closer[bracket] + 1)
    # The definition of a function or method of that name.
    if js.token(name - 1) in MODIFIERS and after in ("{", ":"):
        return
    yield from check(js, name, js.arguments(bracket))


def _js_word(js: _Js, i: int, brace: int) -> Problems:
    """The rules that a word breaks where it is, in the object or block that starts at `brace`."""
    word, following, value = _plain(js.token(i)), js.token(i + 1), _plain(js.token(i + 2))
    is_key = js.token(i - 1) in ("{", ",")
    is_set = (is_key and following == ":") or js.is_assignment(i + 1)
    if word == "rejectUnauthorized" and is_set and value == "false":
        yield "OC-JS-007", None
    elif word == "NODE_TLS_REJECT_UNAUTHORIZED":
        at = i + 1 + (following == "]")
        if ((is_key and js.token(at) == ":") or js.is_assignment(at)) and _plain(js.token(at + 1)) == "0":
            yield "OC-JS-007", None
    elif word in ("innerHTML", "outerHTML") and js.token(i - 1) == ".":
        at = i + 1 + (following == "+")
        if js.is_assignment(at):
            value = js.value_after(at + 1)
            if js.is_raw_html(*value):
                yield "OC-JS-005", js.html_severity(*value)
    elif word == "dangerouslySetInnerHTML" and following == ":" and js.token(i + 2) == "{":
        yield from _raw_html_object(js, i + 2)
    elif word == "random" and js.token(i - 1) == "." and js.token(i - 2) == "Math" and following == "(":
        name = js.assigned_name(i - 2)
        # A lone key is mostly that of a list item.
        if not LONE_KEY.fullmatch(snake(name)) and _must_be_unpredictable(name):
            yield "OC-JS-008", None
    elif word.lower() in ("credentials", "access-control-allow-credentials") and following == ":" and value == "true":
        options = js.options(brace)
        header = "Access-Control-Allow-Origin"
        a, b = options.get("origin") or options.get(header) or options.get(header.lower()) or (0, 0)
        if any(_plain(token) == "*" != token for token in js.tokens[a : min(b, a + LOOK_BACK)]):
            yield "OC-JS-014", None


def _raw_html_object(js: _Js, brace: int) -> Problems:
    html = js.options(brace).get("__html")
    start, end = js.value_after(html[0]) if html else (brace + 1, js.closer[brace])
    if js.is_raw_html(start, end):
        yield "OC-JS-006", js.html_severity(start, end)


def js_hits(js: _Js) -> Iterator[Hit]:
    # The braces around the token, and those of them whose keys were looked at already.
    braces, seen = [], set()
    for i, token in enumerate(js.tokens):
        js.spend(1)
        if token == "{":
            braces.append(i)
            attribute = RAW_HTML_ATTRIBUTE.search(js.source, max(0, js.starts[i] - 60), js.starts[i])
            if attribute:
                for rule, severity in _raw_html_object(js, i + 1 if js.token(i + 1) == "{" else i):
                    yield Hit(js.line(i), rule, severity)
        elif token == "}":
            braces.pop()
        elif token == "(":
            for rule, severity in _js_call(js, i):
                yield Hit(js.line(js.scanner._before_type_parameters(i - 1)), rule, severity)
        elif _is_word(token) or token[0] in "'\"":
            brace = braces[-1] if braces else -1
            if _plain(token).lower().endswith("credentials"):
                if brace in seen:
                    continue
                seen.add(brace)
            for rule, severity in _js_word(js, i, brace):
                yield Hit(js.line(i), rule, severity)


# The scan

TEST_FILE = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|fixtures|__fixtures__|__snapshots__|examples)/|(?:^|/)test_[^/]*\.py\Z|_test\.py\Z|\.(?:test|spec)\.[^/]+\Z", re.IGNORECASE)
NEWLINE = re.compile(r"\r\n|\r|\n")
# How ParserProcess starts the reason for a file that took too long.
NOT_IN_TIME = "not parsed within"


# Added to the body of a finding that is of no use to an attacker as the code is now.
PROVEN = " Every value that gets here is a constant or was made safe for this use, so it is rated minor."


def _read_python(text: str, parser: ParserProcess) -> tuple[list[Hit], dict]:
    """The hits of a file and what taint.py needs of it. Raises ParserError when it cannot be parsed."""
    reason, hits, flow = parser.run(check_python, text)
    if reason:
        raise ParserError(reason)
    return [Hit(*hit) for hit in hits], flow


def _python_findings(file: str, text: str, hits: list[Hit], verdicts: dict[tuple[int, str], dict], skipped: list[dict]) -> list[dict]:
    """The findings of a file, with what solve() of taint.py says about its lines."""
    in_tests = bool(TEST_FILE.search(file))
    known = {(hit.line, hit.rule) for hit in hits}
    hits = [hit for hit in hits if not in_tests or hit.rule != HARD_CODED]
    hits = [replace(hit, severity="minor", detail=PROVEN) if verdicts.get((hit.line, hit.rule), {}).get("confidence") == "low" else hit for hit in hits]
    hits += [Hit(line, rule) for (line, rule), verdict in verdicts.items() if "trace" in verdict and (line, rule) not in known]
    # Python counts a lone \r as a line end.
    findings = build_findings(file, NEWLINE.split(text), hits, PYTHON_RULES, in_tests=in_tests, skipped=skipped)
    return [{**finding, "confidence": "medium", **verdicts.get((finding["line"], finding["rule"]), {})} for finding in findings]


def _scan_js(file: str, text: str, skipped: list[dict] | None = None) -> tuple[str | None, list[dict]]:
    scanner = _JsScanner(text, jsx=not file.endswith(".ts"), typescript=file.endswith((".ts", ".tsx")))
    if scanner.run():
        return UNBALANCED, []
    js = _Js(scanner)
    js.max_steps = MAX_STEPS
    try:
        hits = list(js_hits(js))
    except TooManySteps:
        return TOO_MUCH_WORK, []
    return None, build_findings(file, text.split("\n"), hits, JS_RULES, in_tests=bool(TEST_FILE.search(file)), skipped=skipped)


def scan_sast(root: str) -> dict:
    """Report risky code in the Python, JavaScript and TypeScript files of a repository.

    Each finding has a `confidence`: high when data from outside was followed to it, low when every value that gets there is harmless,
    else medium. The first ones have a `trace`: [{file, line, what}], from where the data comes in to the call.
    """
    # Imported here, because that module needs this one.
    from .taint import MAX_ALL_NODES, solve

    skipped, timeouts, kept, nodes = [], 0, 0, 0
    # Of each file in order. Those in Python have hits and their text instead of findings, until all of them are read.
    read: list[tuple[str, str | None, list[dict], list[dict] | None, list[Hit], str]] = []
    flows: dict[str, dict] = {}
    with ParserProcess() as parser:
        for name, reason, text in tracked_texts(root, lambda name: name.endswith((".py", *JS_FILES))):
            found, left_out, hits = [], [], []
            if _is_generated(name, text):
                reason = "generated"
            elif reason:
                pass
            elif name.endswith(".py") and timeouts >= MAX_TIMEOUTS:
                reason = f"not scanned, because {MAX_TIMEOUTS} other Python files were not parsed in time"
            else:
                try:
                    if name.endswith(".py"):
                        hits, flow = _read_python(text, parser)
                        nodes += flow.get("count", 0)
                        if nodes <= MAX_ALL_NODES and kept <= MAX_KEPT_BYTES:
                            found, flows[name] = None, flow
                        else:
                            flows[name] = {"cut": ["the data flow was not followed, because the repository is too large for it"]}
                            found = _python_findings(name, text, hits, {}, left_out)
                    else:
                        reason, found = _scan_js(name, text, left_out)
                except ParserError as err:
                    reason = str(err)
                    timeouts += reason.startswith(NOT_IN_TIME)
                except (MemoryError, RecursionError):
                    reason = OUT_OF_MEMORY
            if found is not None or not (hits or any(f["sinks"] for f in flows[name].get("functions", {}).values())):
                text = ""
            kept += len(text)
            read.append((name, reason, left_out, found, hits, text))
    verdicts, not_followed = solve(flows)
    findings: list[dict] = []
    for name, reason, left_out, found, hits, text in read:
        if found is None:
            found = _python_findings(name, text, hits, verdicts.get(name, {}), left_out)
        else:
            found = [{**finding, "confidence": "medium"} for finding in found]
        skipped += [{"path": name, "reason": reason}] if reason else left_out
        add_findings(findings, found, skipped)
    return {"findings": findings, "skipped": skipped + not_followed, "errors": []}
