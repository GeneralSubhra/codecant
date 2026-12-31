import base64
import hashlib
import json
import math
import re
from collections import Counter

from . import legacy


def _token(body: str) -> re.Pattern:
    # A token must not be a slice of a longer identifier-like run. Every body is one character class, so no pattern backtracks badly.
    # In source code the letter of a line end or a tab that is written as an escape can be in front of it.
    return re.compile(rf"(?:(?<![A-Za-z0-9_-])|(?<=\\[nrt]))(?:{body})(?![A-Za-z0-9_-])")


SECRET_RULES = [
    {"id": "aws-access-key-id", "name": "AWS access key ID", "pattern": _token(r"(?:AKIA|ASIA)[0-9A-Z]{16}")},
    {"id": "github-token", "name": "GitHub token", "pattern": _token(r"gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}")},
    {"id": "gitlab-token", "name": "GitLab token", "pattern": _token(r"glpat-[A-Za-z0-9_-]{20,}")},
    {"id": "slack-token", "name": "Slack token", "pattern": _token(r"xox[baprs]-[A-Za-z0-9-]{10,}")},
    {
        "id": "slack-webhook",
        "name": "Slack webhook URL",
        "pattern": _token(r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+"),
    },
    {"id": "stripe-live-key", "name": "Stripe live key", "pattern": _token(r"[sr]k_live_[A-Za-z0-9]{20,}")},
    {"id": "google-api-key", "name": "Google API key", "pattern": _token(r"AIza[0-9A-Za-z_-]{35}")},
    {"id": "anthropic-api-key", "name": "Anthropic API key", "pattern": _token(r"sk-ant-[A-Za-z0-9_-]{20,}")},
    {"id": "openai-api-key", "name": "OpenAI API key", "pattern": _token(r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}")},
    {"id": "npm-token", "name": "npm token", "pattern": _token(r"npm_[A-Za-z0-9]{36}")},
    {"id": "sendgrid-api-key", "name": "SendGrid API key", "pattern": _token(r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}")},
    {"id": "pypi-token", "name": "PyPI API token", "pattern": _token(r"pypi-AgEI[A-Za-z0-9_-]{50,}")},
    {"id": "huggingface-token", "name": "Hugging Face access token", "pattern": _token(r"hf_[A-Za-z0-9]{34}")},
    {"id": "digitalocean-token", "name": "DigitalOcean token", "pattern": _token(r"do[por]_v1_[a-f0-9]{64}")},
    {"id": "shopify-token", "name": "Shopify token", "pattern": _token(r"shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}")},
    {"id": "slack-app-token", "name": "Slack app token", "pattern": _token(r"xapp-[0-9]+-[A-Z0-9]+-[0-9]+-[a-fA-F0-9]{32,}")},
    {"id": "discord-webhook", "name": "Discord webhook URL", "pattern": _token(r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/(?:v[0-9]+/)?webhooks/[0-9]{15,22}/[A-Za-z0-9_-]{50,}")},
    # Not wrapped in _token(): the header starts and ends with dashes. The PGP alternative is itself a
    # header, so the scan would report this line without the marker.
    {"id": "private-key", "name": "Private key", "pattern": re.compile(r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY BLOCK-----")},  # openaunt:allow-secret
    # Three parts, of which the last can be empty. The start is that of a JSON object, with or without white space, and _is_token_header() reads the rest.
    # The limit of the first part is also for the time: without one, a text with many starts and no dot would be read again from each. A fourth part is that of an encrypted token.
    {"id": "json-web-token", "name": "JSON Web Token", "pattern": _token(r"(?:ey[JA]|ew[o0k])[A-Za-z0-9_-]{13,1000}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*(?!\.[A-Za-z0-9_-])")},
]

PLACEHOLDER = re.compile("example|your|placeholder|xxxx", re.ASCII | re.IGNORECASE)
# Words joined by dashes fit these patterns, but a real token of these kinds has a digit.
NEEDS_DIGIT = ["slack-token", "anthropic-api-key", "openai-api-key"]
ALLOW_MARKERS = ("openaunt:allow-secret", f"{legacy.MARKER}:allow-secret")

# Fixtures: see fixture_reason().
FIXTURE_REASONS = ("allow-marker", "documentation-example", "placeholder", "no-key-body", "unsigned-token", "scanner-test")
# A word by itself: not next to another letter or digit, so that random text which happens to contain the letters does not count.
FIXTURE_WORDS = ("example", "test", "dummy", "fake", "sample", "placeholder", "xxxx")
FIXTURE_WORD = re.compile(rf"(?<![A-Za-z0-9])(?:{'|'.join(FIXTURE_WORDS)})(?![A-Za-z0-9])", re.IGNORECASE)
# From the documentation of GitHub, without what says the kind of token, and the signatures of the tokens on jwt.io and in RFC 7519. That of AWS has "EXAMPLE" in it, which find_secrets() leaves out everywhere.
PUBLISHED_EXAMPLES = ("16C7e42F292c6912E7710c838347Ae178B4a", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
# Fewer Base64 characters than this behind the header are no private key. The smallest that tools write are 64, an Ed25519 or X25519 key, and one of the curve P-256 without all that
# is optional has 52. It is below both, so that a key with some characters lost still counts.
MIN_KEY_BODY = 40
# Only as many in a row count: words are shorter, and the lines of a key are longer.
KEY_TEXT = re.compile(r"[A-Za-z0-9+/]{16,}")
KEY_FOOTER = re.compile(r"-----END [A-Z ]*PRIVATE KEY")
# How much behind a header is read. The largest RSA keys in use, of 16,384 bits, have 13,000 characters.
MAX_KEY_TEXT = 20_000
# The fields before the body of some keys, such as `Proc-Type: 4,ENCRYPTED`, and the empty line behind them.
KEY_FIELDS = re.compile(r"\s*(?:[A-Za-z][A-Za-z-]*: [^\n]*(?:\n\s*|\Z))*")
EMPTY_LINE = re.compile(r"\n[ \t\r]*\n")
# What can be between two parts of one text in code: `"a" + "b"`, `"a", "b"`, or only a new line.
NEXT_PART = re.compile(r"""\s*[+.,&\\]?\s*[A-Za-z]{0,2}("{3}|'{3}|["'`])""")
# The shortest signature of a registered algorithm, HS256, has 43 characters.
MIN_SIGNATURE = 43
# What says the kind of a key, in front of the part that is random in a real one.
KEY_PREFIX = re.compile(r"AKIA|ASIA|gh[pousr]_|github_pat_|glpat-|xox[baprs]-|https://hooks\.slack\.com/services/|[sr]k_live_|AIza|sk-ant-(?:[a-z]+[0-9]+-)?|sk-(?:proj|svcacct|admin)-|npm_|SG\.|pypi-AgEI|hf_|do[por]_v1_|shp(?:at|ca|pa|ss)_|xapp-[0-9]+-[A-Z0-9]+-[0-9]+-|https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/(?:v[0-9]+/)?webhooks/[0-9]+/")
# The name that a value is given to, at the end of what is before the value: `name = "`, `name: str = "`, `"name": "`, `name=`.
GIVEN_TO = re.compile(r"""([A-Za-z_$][\w$-]*)["'`]?\]?\s*(?::\s*[\w.\[\]| ]+)?(?:=>|[=:])\s*(?:[A-Za-z]{0,2}["'`][^"'`]*)?\Z""")
MAX_BEFORE = 300
NAME_PARTS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
# A module that finds secrets, by its name: secretscan, secret_scanner, secrets-detection.
SCANNER_MODULE = re.compile(r"secrets?[-_]?(?:scan(?:s|ner|ners|ning)?|detect(?:or|ors|ion)?|find(?:er|ers)?)", re.IGNORECASE)


def _is_placeholder(rule: str, match: str) -> bool:
    if rule == "private-key":
        return False
    if rule == "json-web-token":
        return _algorithm(match) is None
    return bool(PLACEHOLDER.search(match)) or (rule in NEEDS_DIGIT and not re.search("[0-9]", match))


def _algorithm(token: str) -> str | None:
    """The `alg` in the header of a JSON Web Token, None when that is no such header. The pattern limits its size."""
    header = token.partition(".")[0]
    try:
        fields = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
    except (ValueError, RecursionError):
        return None
    algorithm = fields.get("alg") if isinstance(fields, dict) else None
    return algorithm if isinstance(algorithm, str) else None


def _redact(rule: str, match: str) -> str:
    return "-----BEGIN … PRIVATE KEY-----" if rule == "private-key" else f"{match[:4]}…({len(match)})"


def _fingerprint(rule: str, match: str) -> str:
    """Tells secrets apart without showing them."""
    return f"{rule}:{hashlib.sha256(match.encode()).hexdigest()[:8]}"


def find_secrets(line: str) -> list[dict]:
    """The secrets in one line of text, in order of position, redacted."""
    matches = _matches(line)
    found = [(match.start(), {"rule": rule["id"], "name": rule["name"], "redacted": _redact(rule["id"], match[0]), "fingerprint": _fingerprint(rule["id"], match[0])}) for rule, match in matches]
    if not is_allowed(line):
        for candidate in ENTROPY_ASSIGNMENT.finditer(_head(line)):
            if _random_literal(candidate[2]) and not any(m.start() < candidate.end(2) and m.end() > candidate.start(2) for _, m in matches):
                found.append((candidate.start(2), {"rule": "high-entropy", "name": "Possible high-entropy credential",
                                                   "redacted": "[redacted]", "fingerprint": _fingerprint("high-entropy", candidate[2])}))
    return [secret for _, secret in sorted(found, key=lambda f: f[0])]


def is_allowed(line: str) -> bool:
    """Whether the line has the marker with which a user silences a false match."""
    return any(marker in line for marker in ALLOW_MARKERS)


def _head(line: str) -> str:
    # The first 10,000 UTF-16 units, which is what JavaScript counts.
    return line[:10_000].encode("utf-16-le", "surrogatepass")[:20_000].decode("utf-16-le", "replace")


def _matches(line: str) -> list[tuple[dict, re.Match]]:
    if is_allowed(line):
        return []
    head = _head(line)
    return [(rule, match) for rule in SECRET_RULES for match in rule["pattern"].finditer(head) if not _is_placeholder(rule["id"], match[0])]


def _is_made_up(match: re.Match) -> bool:
    """Whether a value is an obvious placeholder: by a word in it or in the name that it is given to, or because it repeats itself."""
    if FIXTURE_WORD.search(match[0]):
        return True
    name = GIVEN_TO.search(match.string[max(0, match.start() - MAX_BEFORE) : match.start()])
    if name and any(part.lower() in FIXTURE_WORDS for part in NAME_PARTS.findall(name[1])):
        return True
    prefix = KEY_PREFIX.match(match[0])
    if not prefix:
        return False
    # The part that is random in a real one: the last of a webhook, and the longer one of a key with two.
    body = max(re.split("[./]", match[0][prefix.end() :]), key=len)
    # Only one block, over and over: then the text is in itself twice, at another place than its start.
    is_repeated = len(body) > 1 and body in (body * 2)[1:-1]
    return is_repeated or max(len(run[0]) for run in re.finditer(r"(.)\1*", body)) * 2 >= len(body)


def _in_quotes(text: str, quote: str) -> str:
    """The rest of a text in code that `quote` ends, with the texts that follow it directly, as in `"a" + "b"`."""
    parts, at = [], 0
    while True:
        part = re.compile(rf"(?:\\.|(?!{quote}).)*", re.DOTALL).match(text, at)
        parts.append(part[0])
        following = NEXT_PART.match(text, part.end() + len(quote))
        if not following:
            return "\n".join(parts)
        quote, at = following[1], following.end()


def _has_key(lines: list[str], line: int, header: re.Match) -> bool:
    """Whether what is behind the header of a private key can be one: MIN_KEY_BODY characters of Base64 before its footer, or else before the end of the text in quotes or of the paragraph that it is in."""
    text = lines[line - 1][header.end() :][:MAX_KEY_TEXT]
    for following in lines[line : line + MAX_KEY_TEXT]:
        if len(text) >= MAX_KEY_TEXT:
            break
        text += "\n" + following[:MAX_KEY_TEXT]
    another = header.re.search(text)
    text = text[: another.start()] if another else text
    before = header.string[: header.start()]
    quote = before[max(map(before.rfind, "\"'`")) :][:1]
    if footer := KEY_FOOTER.search(text):
        text = text[: footer.start()]
    elif quote and quote in "\"'`" and before.count(quote) % 2:
        text = _in_quotes(text, quote * 3 if before.rstrip().endswith(quote * 3) else quote)
    else:
        text = EMPTY_LINE.split(text[KEY_FIELDS.match(text).end() :], maxsplit=1)[0]
    return sum(map(len, KEY_TEXT.findall(text))) >= MIN_KEY_BODY


def _is_unsigned(token: str) -> bool:
    return _algorithm(token).lower() == "none" or len(token.rpartition(".")[2]) < MIN_SIGNATURE


def fixture_reason(lines: list[str], line: int, fingerprint: str, tests_scanner: bool) -> str | None:
    """Why a secret on this line of a test file, counted from 1, is a fixture: one of FIXTURE_REASONS, or None when it looks like a real one.

    `lines` are those of the file, and `tests_scanner` is that of scanner_test(). Only for test code: elsewhere no secret is a fixture.
    """
    found = [match for rule, match in _matches(lines[line - 1]) if _fingerprint(rule["id"], match[0]) == fingerprint] if 0 < line <= len(lines) else []
    if not found:
        return None
    # On the line itself it leaves the secret out of the scan.
    if line > 1 and is_allowed(lines[line - 2]):
        return "allow-marker"
    if any(example in found[0][0] for example in PUBLISHED_EXAMPLES):
        return "documentation-example"
    if all(map(_is_made_up, found)):
        return "placeholder"
    if fingerprint.startswith("private-key:") and not any(_has_key(lines, line, match) for match in found):
        return "no-key-body"
    if fingerprint.startswith("json-web-token:"):
        return "unsigned-token" if _is_unsigned(found[0][0]) else None
    return "scanner-test" if tests_scanner else None


def scanner_modules(sources: list[str]) -> set[str]:
    """The names of the modules among these files of a repository, without its tests, that find secrets."""
    names = set()
    for file in sources:
        folder, _, name = file.rpartition("/")
        stem, _, extension = name.rpartition(".")
        # A package has the name of its folder.
        stem = folder.rpartition("/")[2] if stem in ("__init__", "index") else stem
        if extension in ("py", "js", "jsx", "mjs", "cjs", "ts", "tsx") and SCANNER_MODULE.fullmatch(stem):
            names.add(stem)
    return names


def scanner_test(text: str, modules: set[str]) -> bool:
    """Whether a file imports one of the scanner_modules() of its repository."""
    if not modules:
        return False
    names = "|".join(map(re.escape, sorted(modules)))
    python = rf"""^[ \t]*(?:from[ \t]+[\w.]*(?<!\w)(?:{names})[ \t]+import\b|from[ \t]+[\w.]+[ \t]+import[ \t][^#\n]*(?<!\w)(?:{names})(?!\w)|import[ \t]+[^#\n"']*(?<!\w)(?:{names})(?!\w))"""
    script = rf"""^[^\n]*(?:\bfrom|\bimport|\brequire)[ \t]*\(?[ \t]*(["'])(?:[^"'\n]*/)?(?:{names})(?:/index)?(?:\.[cm]?[jt]sx?)?\1"""
    return bool(re.search(f"{python}|{script}", text, re.MULTILINE))


def _loose(rule: str, source: str) -> re.Pattern:
    if rule == "private-key":
        return re.compile(rf"(?:{source})[\s\S]*?(?:{source.replace('BEGIN', 'END')}|\Z)")
    return re.compile(source.replace("![A-Za-z0-9_-])", "![A-Za-z0-9])"))


# Without _ and - at the edges, so that Markdown emphasis such as _token_ does not hide a secret.
# A private key runs from its header to its footer, or to the end of the text. It goes first:
# a token glued to the header would take the dashes and BEGIN with it, and leave the key.
LOOSE_RULES = sorted(
    ((rule["id"], _loose(rule["id"], rule["pattern"].pattern)) for rule in SECRET_RULES),
    key=lambda rule: rule[0] != "private-key",
)


def mask_key_blocks(text: str) -> str:
    """Keep original line numbers when selecting a window of a file."""
    return LOOSE_RULES[0][1].sub(lambda match: "[private key redacted]" + "\n" * match[0].count("\n"), text)


ENTROPY_ASSIGNMENT = re.compile(
    r"""(?i)(\b(?:[\w-]{0,60}[_-])?(?:password|passwd|passphrase|api[_-]?key|token|secret|access[_-]?token|client[_-]?secret|secret[_-]?key|auth[_-]?token)["']?[ \t]*+[:=][ \t]*+["'`]?)([A-Za-z0-9+/=_~-]{24,256}+)(?=["'`\s,;)}\]]|$)""",
    re.ASCII,
)


def _random_literal(value: str) -> bool:
    """A conservative Shannon entropy threshold for hex and mixed-alphabet credentials."""
    if PLACEHOLDER.search(value) or not re.search(r"[0-9]", value) or not re.search(r"[a-zA-Z]", value):
        return False
    if value in (value * 2)[1:-1]:
        return False
    counts = Counter(value)
    entropy = math.log2(len(value)) - sum(n * math.log2(n) for n in counts.values()) / len(value)
    return entropy >= (3.5 if len(value) >= 32 and re.fullmatch(r"[a-fA-F0-9]+", value) else 4.2)


def redact_secrets(text: str, *, keep_lines: bool = False) -> str:
    """`text` with every secret in it redacted. For text the model wrote, which can quote the diff."""
    for rule, pattern in LOOSE_RULES:
        if keep_lines and rule == "private-key":
            text = mask_key_blocks(text)
        else:
            text = pattern.sub(lambda match: _redact(rule, match[0]), text)
    return ENTROPY_ASSIGNMENT.sub(lambda m: m[1] + "[redacted]" if _random_literal(m[2]) else m[0], text)


# Outbound masking is more conservative than reporting a verified token shape.
# Keep these substitutions on one line, including in numbered files and diffs.
MODEL_USERINFO = re.compile(r"""(://)[^\s/?#@"'`]+@""")
MODEL_AUTH = re.compile(r"(?i)(\b(?:basic|bearer)[ \t]++)[a-z0-9._~+/=-]{8,}")
# Also in a text within a text, as in "{\"password\": \"...\"}". There three backslashes are in front of a quote that belongs to the value.
MODEL_ASSIGNMENT = re.compile(
    r"""(?i)((?:\b|(?<=\\[nrt]))(?:[\w-]{0,60}[_-])?(?:password|passwd|passphrase|api[_-]?key|access[_-]?token|client[_-]?secret|secret[_-]?key|auth[_-]?token)(?:\\?["'])?[ \t]*+[:=][ \t]*+)"""
    r"""(\[redacted\]|\\"(?:\\{3}[^\r\n]|\\[^"\r\n]|[^"\\\r\n])*+(?:\\")?|\\'(?:\\{3}[^\r\n]|\\[^'\r\n]|[^'\\\r\n])*+(?:\\')?|"(?:\\[^\r\n]|[^"\\\r\n])*+"?|'(?:\\[^\r\n]|[^'\\\r\n])*+'?|`[^`\r\n]*+`?|[^\s,;)}\]]+)"""
)


def redact_for_model(text: str) -> str:
    """Mask known formats and common inline credentials even on allow-listed lines."""
    text = redact_secrets(text, keep_lines=True)
    text = MODEL_USERINFO.sub(r"\1[redacted]@", text)
    text = MODEL_AUTH.sub(r"\1[redacted]", text)
    return MODEL_ASSIGNMENT.sub(r"\1[redacted]", text)


def model_messages(messages: list[dict]) -> list[dict]:
    """Mask repository text without changing provider-owned assistant messages or tool identifiers."""
    return [
        {**message, "content": redact_for_model(message["content"])}
        if message.get("role") in ("user", "tool", "system") and isinstance(message.get("content"), str) else message
        for message in messages
    ]
