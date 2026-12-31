import hashlib
import re


def _token(body: str) -> re.Pattern:
    # A token must not be a slice of a longer identifier-like run. Every body is one character class, so no pattern backtracks badly.
    return re.compile(f"(?<![A-Za-z0-9_-])(?:{body})(?![A-Za-z0-9_-])")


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
    # Not wrapped in _token(): the header starts and ends with dashes. The PGP alternative is itself a
    # header, so the scan would report this line without the marker.
    {"id": "private-key", "name": "Private key", "pattern": re.compile(r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY BLOCK-----")},  # opencant:allow-secret
]

PLACEHOLDER = re.compile("example|your|placeholder|xxxx", re.ASCII | re.IGNORECASE)
# Words joined by dashes fit these patterns, but a real token of these kinds has a digit.
NEEDS_DIGIT = ["slack-token", "anthropic-api-key", "openai-api-key"]


def _is_placeholder(rule: str, match: str) -> bool:
    if rule == "private-key":
        return False
    return bool(PLACEHOLDER.search(match)) or (rule in NEEDS_DIGIT and not re.search("[0-9]", match))


def _redact(rule: str, match: str) -> str:
    return "-----BEGIN … PRIVATE KEY-----" if rule == "private-key" else f"{match[:4]}…({len(match)})"


def _fingerprint(rule: str, match: str) -> str:
    """Tells secrets apart without showing them."""
    return f"{rule}:{hashlib.sha256(match.encode()).hexdigest()[:8]}"


def find_secrets(line: str) -> list[dict]:
    """The secrets in one line of text, in order of position, redacted."""
    if "opencant:allow-secret" in line:
        return []
    # The first 10,000 UTF-16 units, which is what JavaScript counts.
    head = line[:10_000].encode("utf-16-le", "surrogatepass")[:20_000].decode("utf-16-le", "replace")
    found = [
        (match.start(), {"rule": rule["id"], "name": rule["name"], "redacted": _redact(rule["id"], match[0]), "fingerprint": _fingerprint(rule["id"], match[0])})
        for rule in SECRET_RULES
        for match in rule["pattern"].finditer(head)
        if not _is_placeholder(rule["id"], match[0])
    ]
    return [secret for _, secret in sorted(found, key=lambda f: f[0])]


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


def redact_secrets(text: str) -> str:
    """`text` with every secret in it redacted. For text the model wrote, which can quote the diff."""
    for rule, pattern in LOOSE_RULES:
        text = pattern.sub(lambda match: _redact(rule, match[0]), text)
    return text
