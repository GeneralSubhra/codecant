"""The public internet footprint of a domain: its hosts, DNS records, email authentication, providers and technologies.

It only reads. What leaves the machine:
- The domain goes to the certificate log service (CERTIFICATE_LOG).
- The domain, its host names and a few standard names under it go to the DNS service (DNS_SERVICE).
- Hosts of the domain get the requests that dast.check_site makes, and no others.
No other host is contacted. Names from the services are used only when they are under the domain.
"""

import base64
import http.client
import ipaddress
import json
import re
import time
import urllib.parse
from collections import Counter
from collections.abc import Callable
from datetime import datetime
from typing import Any

from . import dast
from .scanners import MEGABYTE
from .scanners.complexity import UNSAFE, clean

CERTIFICATE_LOG = "https://crt.sh/?q=%25.{domain}&output=json"
DNS_SERVICE = "https://cloudflare-dns.com/dns-query?name={name}&type={kind}"

# Of one call of discover, in seconds.
DEADLINE = 600
CERTIFICATE_TIMEOUT = 20
MAX_CERTIFICATE_BODY = 15 * MEGABYTE
MAX_NAMES = 2000

DNS_TIMEOUT = 5
MAX_DNS_BODY = 256 * 1024
MAX_QUERIES = 400
# Between the starts of two queries, which makes at most 10 per second.
QUERY_INTERVAL = 0.1
MAX_RESOLVED_HOSTS = 100
# Of one answer.
MAX_RECORDS = 50
MAX_VALUE = 500
# Of a TXT record while it is read. Keys can be longer than what is stored.
MAX_TEXT = 20_000

MAX_CHECKED_HOSTS = 15
PAUSE = 2
MAX_REASONS = 5

STATUSES = ("responding", "dns-only", "certificate-only")
SEVERITIES = ("critical", "major", "minor")

MAX_DOMAIN = 253
LABEL = r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
NAME = re.compile(rf"(?:{LABEL}\.)+{LABEL}")
# Never a number, so that no spelling of an address passes for a name.
TOP_LEVEL = re.compile(r"[a-z]{2,}|xn--[a-z0-9-]+")
# Reserved, or common in local networks. Under arpa are the names of addresses, and home.arpa.
NOT_PUBLIC = (
    "alt", "arpa", "corp", "dmz", "domain", "example", "fritz.box", "home", "internal", "intra", "intranet", "invalid", "lan", "loc", "local", "localdomain", "localhost", "localnet",
    "onion", "priv", "private", "test", "workgroup",
)  # fmt: skip
# Everyone can get a name under these, so the hosts under them belong to others, and a record at one proves nothing
# about the names under it.
# ponytail: a few well-known ones. The public suffix list has all, if others are typed in.
SHARED = {
    "amazonaws.com", "azurewebsites.net", "blogspot.com", "cloudfront.net", "firebaseapp.com", "fly.dev", "github.io", "herokuapp.com", "netlify.app", "onrender.com",
    "pages.dev", "run.app", "vercel.app", "web.app", "workers.dev",
}  # fmt: skip
SHARED_COUNTRY = re.compile(r"(?:ac|co|com|edu|gov|ne|net|or|org)\.[a-z]{2}")

RECORD_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}
DOMAIN_TYPES = ("A", "AAAA", "CNAME", "NS", "MX", "TXT")
HOST_TYPES = ("A", "AAAA", "CNAME")
QUOTED = re.compile(r'"((?:[^"\\]|\\.)*+)', re.DOTALL)
ESCAPED = re.compile(r"\\(\d{3}|.)", re.ASCII | re.DOTALL)
REPORT_ADDRESS = re.compile(r"\b(ru[af]\s*=)[^;]*", re.IGNORECASE)

# DKIM keys cannot be listed, so these are the names that common mail services use.
SELECTORS = ("default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2", "mail", "dkim", "resend", "zoho")
KEY_TYPES = ("rsa", "ed25519")
MIN_RSA_BITS = 2048
MAX_SPF_LOOKUPS = 10
SPF_ALL = re.compile(r"([+~?-]?)all", re.IGNORECASE)
SPF_LOOKUP = re.compile(r"[+~?-]?(?:include|a|mx|ptr|exists)(?=[:/]|\Z)", re.IGNORECASE)
POLICIES = ("none", "quarantine", "reject")

# What each state of a control means: its result, the best grade that is still possible with it, and a sentence.
GRADES = "ABCDF"
CONTROLS = {
    "spf": {
        "unknown": (None, None, "The SPF record could not be looked up."),
        "missing": ("fail", "D", "There is no SPF record, so receivers cannot tell which servers may send mail for the domain."),
        "several": ("fail", "D", "There are {records} SPF records, which is an error, so receivers ignore all of them."),
        "open": ("fail", "D", "The SPF record ends in +all, which allows every server to send mail for the domain."),
        "too-many-lookups": ("fail", "D", "The SPF record needs at least {lookups} DNS look-ups, over the limit of 10, so receivers treat it as an error."),
        "neutral": ("warn", "B", "The SPF record does not say what to do with mail from servers that it does not list."),
        "delegated": ("warn", "B", "The SPF record hands over to the record of another domain, which was not followed."),
        "enforced": ("pass", "A", "The SPF record lists the servers that may send mail, and tells receivers to distrust others ({all}all)."),
    },
    "dkim": {
        "unknown": (None, None, "The DKIM keys could not be looked up."),
        "missing": ("warn", "B", "None of the common selectors that were tried publishes a DKIM key, though one can exist under another name."),
        "weak": ("warn", "B", "A published DKIM key is shorter than 2048 bits."),
        "not-needed": ("pass", "A", "No DKIM key was found, and none is needed because the SPF record says that the domain sends no mail."),
        "published": ("pass", "A", "At least one of the common selectors that were tried publishes a DKIM key."),
    },
    "dmarc": {
        "unknown": (None, None, "The DMARC record could not be looked up."),
        "missing": ("fail", "C", "There is no DMARC record, so receivers are not told what to do with forged mail."),
        "several": ("fail", "C", "There are {records} DMARC records, which is an error, so receivers ignore all of them."),
        "invalid": ("fail", "C", "The DMARC record has no valid policy, so it does not protect the domain."),
        "none": ("warn", "B", "The DMARC policy is none, so forged mail is still delivered."),
        "partial": ("warn", "B", "The DMARC policy is {policy}, but it applies to {pct}% of the mail only."),
        "open-subdomains": ("warn", "B", "The DMARC policy is {policy}, but for subdomains it is none."),
        "enforced": ("pass", "A", "The DMARC policy is {policy}, so receivers act on forged mail."),
    },
}  # fmt: skip

# The first match decides. The name is without the domain, so that it is empty for the domain itself.
CATEGORIES = (
    ("name", re.compile(r"(?:api|graphql)\."), "api"),
    ("name", re.compile(r"(?:mail|smtp|mx\d*)\."), "mail"),
    ("name", re.compile(r"(?:status|docs|cdn|static|assets)\."), "supporting-service"),
    ("content type", re.compile(r"application/(?:[\w.-]+\+)?json\b"), "api"),
    ("content type", re.compile(r"text/html\b|application/xhtml\+xml\b"), "web-application"),
)
CATEGORY_NAMES = ("web-application", "api", "mail", "supporting-service", "unknown")

# Of the targets of CNAME, NS and MX records, after _provider dropped the numbers from them.
PROVIDERS = {
    "amazonaws.com": "Amazon Web Services", "awsdns.co.uk": "Amazon Web Services", "awsdns.com": "Amazon Web Services", "awsdns.net": "Amazon Web Services",
    "awsdns.org": "Amazon Web Services", "awsglobalaccelerator.com": "Amazon Web Services", "cloudfront.net": "Amazon Web Services", "elasticbeanstalk.com": "Amazon Web Services",
    "azure-dns.com": "Microsoft Azure", "azure-dns.info": "Microsoft Azure", "azure-dns.net": "Microsoft Azure", "azure-dns.org": "Microsoft Azure", "azureedge.net": "Microsoft Azure",
    "azurefd.net": "Microsoft Azure", "azurestaticapps.net": "Microsoft Azure", "azurewebsites.net": "Microsoft Azure", "cloudapp.azure.com": "Microsoft Azure",
    "cloudapp.net": "Microsoft Azure", "trafficmanager.net": "Microsoft Azure", "windows.net": "Microsoft Azure",
    "firebaseapp.com": "Google Cloud", "googledomains.com": "Google Cloud", "googlehosted.com": "Google Cloud", "run.app": "Google Cloud", "web.app": "Google Cloud",
    "digitalocean.com": "DigitalOcean", "digitaloceanspaces.com": "DigitalOcean", "ondigitalocean.app": "DigitalOcean", "oraclecloud.com": "Oracle Cloud",
    "cdn.cloudflare.net": "Cloudflare", "ns.cloudflare.com": "Cloudflare", "pages.dev": "Cloudflare", "workers.dev": "Cloudflare", "mx.cloudflare.net": "Cloudflare",
    "akamai.net": "Akamai", "akamaiedge.net": "Akamai", "akam.net": "Akamai", "edgekey.net": "Akamai", "edgesuite.net": "Akamai", "fastly.net": "Fastly", "b-cdn.net": "Bunny",
    "vercel-dns.com": "Vercel", "vercel.app": "Vercel", "netlify.app": "Netlify", "netlify.com": "Netlify", "nsone.net": "NS1", "github.io": "GitHub Pages", "gitlab.io": "GitLab Pages",
    "herokuapp.com": "Heroku", "herokudns.com": "Heroku", "fly.dev": "Fly.io", "onrender.com": "Render", "railway.app": "Railway", "myshopify.com": "Shopify",
    "squarespace.com": "Squarespace", "squarespacedns.com": "Squarespace", "webflow.com": "Webflow", "webflow.io": "Webflow", "wixdns.net": "Wix", "wordpress.com": "WordPress.com",
    "wpengine.com": "WP Engine", "domaincontrol.com": "GoDaddy", "secureserver.net": "GoDaddy", "registrar-servers.com": "Namecheap", "hostinger.com": "Hostinger", "dns-parking.com": "Hostinger",
    "google.com": "Google Workspace", "googlemail.com": "Google Workspace", "mail.protection.outlook.com": "Microsoft 365", "mx.microsoft": "Microsoft 365", "zoho.com": "Zoho Mail",
    "zoho.eu": "Zoho Mail", "zoho.in": "Zoho Mail", "protonmail.ch": "Proton Mail", "messagingengine.com": "Fastmail", "mimecast.com": "Mimecast", "pphosted.com": "Proofpoint",
    "mailgun.org": "Mailgun", "sendgrid.net": "SendGrid", "improvmx.com": "ImprovMX",
    "statuspage.io": "Atlassian Statuspage", "stspg-customer.com": "Atlassian Statuspage", "betteruptime.com": "Better Stack", "instatus.com": "Instatus", "readme.io": "ReadMe",
    "gitbook.io": "GitBook", "readthedocs.io": "Read the Docs", "zendesk.com": "Zendesk",
}  # fmt: skip
# How the Server header of a provider starts.
SERVERS = {
    "akamai": "Akamai", "amazons3": "Amazon Web Services", "awselb": "Amazon Web Services", "cloudflare": "Cloudflare", "cloudfront": "Amazon Web Services", "fly/": "Fly.io",
    "github.com": "GitHub Pages", "google frontend": "Google Cloud", "netlify": "Netlify", "pepyaka": "Wix", "squarespace": "Squarespace", "vercel": "Vercel",
}  # fmt: skip
# The headers that name a technology, and what to put before their value.
TECHNOLOGIES = {"server": "", "x-powered-by": "", "x-generator": "", "x-aspnet-version": "ASP.NET "}

# Gets a name, a record type and the seconds it may take. Gives the decoded answer in the JSON form of DNS over HTTPS.
Resolver = Callable[[str, str, float], Any]


class _Failure(Exception):
    """Why an answer of a service cannot be used."""


# The domain


def _under(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def _is_internal(name: str) -> bool:
    """Whether a name in lower case is reserved or one of a local network, which nobody outside needs to know."""
    return any(_under(name, ending) for ending in NOT_PUBLIC)


def _is_name(name: str) -> bool:
    return len(name) <= MAX_DOMAIN and bool(NAME.fullmatch(name))


def _domain(domain: Any) -> str:
    """The domain in lower case. A ValueError says why it is not one."""
    if not isinstance(domain, str) or len(domain) > MAX_DOMAIN:
        raise ValueError(f"the domain is not a text of at most {MAX_DOMAIN} characters")
    if UNSAFE.search(domain):
        raise ValueError("the domain has control or text direction characters")
    name = domain.strip(" ").lower().removesuffix(".")
    if _is_internal(name):
        raise ValueError("the name is reserved for local networks or tests, and only public domains can be looked up")
    if not domain.isascii() or not _is_name(name) or not TOP_LEVEL.fullmatch(name.rpartition(".")[2]):
        raise ValueError("the domain is not a plain host name such as example.com, with international names in their xn-- form")
    if name in SHARED or SHARED_COUNTRY.fullmatch(name):
        raise ValueError("the names under this domain belong to many owners")
    return name


# The services


class _Service(dast._Network):
    """The transport for one of the two services, with the header and the size limit it needs."""

    def __init__(self, accept: str, limit: int) -> None:
        super().__init__()
        self.accept, self.limit = accept, limit

    def _connect(self, host: str, port: int, end: float) -> Any:
        # A run is much longer than one check, so a look-up that failed is tried again.
        self.failed.clear()
        return super()._connect(host, port, end)

    # ponytail: a new connection for every query, keep one open if the look-ups take too long.
    def _get(self, sock: Any, scheme: str, host: str, port: int, path: str, end: float, tls: dict | None) -> dast.Response:
        if scheme == "https":
            connection = http.client.HTTPSConnection(host, port, context=self.context)
        else:
            connection = http.client.HTTPConnection(host, port)
        connection.sock = dast._TimedSocket(sock, end)
        connection.response_class = dast._FinalResponse
        connection.auto_open = 0
        connection.request("GET", path, headers={"User-Agent": dast.USER_AGENT, "Accept": self.accept})
        response = connection.getresponse()
        body = bytearray()
        while len(body) <= self.limit and (chunk := response.read1(min(dast.CHUNK, self.limit + 1 - len(body)))):
            body += chunk
        return dast.Response(response.status, [], bytes(body), len(body) > self.limit, tls)


def _fetch(transport: dast.Transport, address: str, limit: int, timeout: float) -> Any:
    """The decoded JSON at an address of a service. Redirects are not followed."""
    parts = urllib.parse.urlsplit(address)
    response = transport("https", parts.hostname or "", 443, f"{parts.path}?{parts.query}", timeout)
    if response.error:
        raise _Failure(clean(response.error, dast.MAX_QUOTE))
    if response.status != 200:
        raise _Failure(f"it answered with status {response.status}")
    if response.truncated or len(response.body) > limit:
        raise _Failure(f"the answer is larger than {limit // 1024} KB")
    try:
        return json.loads(response.body)
    except (ValueError, RecursionError):
        raise _Failure("the answer is not valid JSON") from None


def _reason(err: Exception) -> str:
    return str(err) if isinstance(err, _Failure) else dast._describe(err)


def _dns_over(transport: dast.Transport) -> Resolver:
    def resolve(name: str, kind: str, timeout: float) -> Any:
        return _fetch(transport, DNS_SERVICE.format(name=name, kind=kind), MAX_DNS_BODY, timeout)

    return resolve


def _certificate_names(answer: Any, domain: str) -> set[str]:
    """The names under the domain in an answer of crt.sh. Everything else in it is dropped."""
    if not isinstance(answer, list):
        raise _Failure("the answer is malformed")
    names = set()
    for entry in answer:
        for key in ("common_name", "name_value"):
            text = entry.get(key) if isinstance(entry, dict) else None
            for line in text.split("\n") if isinstance(text, str) else ():
                name = line.removeprefix("*.")
                # Before the change to lower case, which turns some other characters into ASCII letters.
                if _is_name(name) and _under(name.lower(), domain):
                    names.add(name.lower())
    return names


# The records


def _target(name: str) -> str | None:
    """The host name in a record. It is only shown and compared, never contacted."""
    name = name.removesuffix(".").lower()
    return name if len(name) <= MAX_DOMAIN and dast.HOST.fullmatch(name) else None


def _text(data: str) -> str:
    """The text of a TXT record, made safe to show."""
    return clean(_unquoted(data), MAX_TEXT)


def _unquoted(data: str) -> str:
    """The text of a TXT record as it was published. It comes as one or more quoted parts."""
    data = data[:MAX_TEXT]
    if data.startswith('"'):
        data = ESCAPED.sub(lambda match: chr(int(match[1])) if len(match[1]) == 3 else match[1], "".join(_parts(data)))
    return data


def _parts(data: str) -> list[str]:
    parts, at = [], 0
    while match := QUOTED.search(data, at):
        parts.append(match[1])
        at = match.end() + 1
    return parts


def _value(kind: str, data: Any) -> str | None:
    """The value of a record in the form it is stored in, or None when it is malformed."""
    if not isinstance(data, str):
        return None
    if kind == "TXT":
        return _text(data)
    if kind in ("A", "AAAA"):
        try:
            return str(ipaddress.IPv4Address(data) if kind == "A" else ipaddress.IPv6Address(data if "%" not in data else ""))
        except ValueError:
            return None
    if kind == "MX":
        priority, _, host = data.partition(" ")
        target = "." if host == "." else _target(host)
        return f"{priority} {target}" if target and re.fullmatch(r"[0-9]{1,5}", priority) else None
    return _target(data)


def _records(answer: Any, kind: str) -> tuple[list[tuple[str, int | None]], int]:
    """The value and TTL of the records of this type in an answer, and how many were malformed."""
    status = answer.get("Status") if isinstance(answer, dict) else None
    rows = (answer.get("Answer") or []) if isinstance(answer, dict) else None
    if type(status) is not int or not 0 <= status < 4096 or not isinstance(rows, list):
        raise _Failure("the answer is malformed")
    # 3 means that the name does not exist.
    if status not in (0, 3):
        raise _Failure(f"the DNS status is {status}")
    records, malformed = [], 0
    for row in rows:
        if not isinstance(row, dict):
            malformed += 1
        elif row.get("type") == RECORD_TYPES[kind] and len(records) < MAX_RECORDS:
            value, ttl = _value(kind, row.get("data")), row.get("TTL")
            if value is None:
                malformed += 1
            else:
                records.append((value, ttl if type(ttl) is int and 0 <= ttl < 2**32 else None))
    return records, malformed


# The steps


class _Run:
    """One call of discover: its limits and what it learned."""

    def __init__(self, domain: str, transport: dast.Transport | None, resolver: Resolver | None, now: datetime | None, say: Callable[[str], None]) -> None:
        self.domain, self.transport, self.now, self.say = domain, transport, now, say
        self.resolver_host = "injected resolver" if resolver else urllib.parse.urlsplit(DNS_SERVICE).hostname
        self.resolver = resolver or _dns_over(transport or _Service("application/dns-json", MAX_DNS_BODY))
        self.end = time.monotonic() + DEADLINE
        self.errors: list[str] = []
        self.certificate_names: list[str] = []
        self.certificates: dict = {}
        # None for a look-up that failed or was not made.
        self.answers: dict[tuple[str, str], list[tuple[str, int | None]] | None] = {}
        self.queries = self.failures = self.malformed = 0
        self.next_query = 0.0
        self.reasons: Counter[str] = Counter()
        self.skipped: Counter[str] = Counter()

    def left(self) -> float:
        return self.end - time.monotonic()

    def look_up(self, name: str, kind: str) -> list[str] | None:
        """The values of the records of a name, asked for once. None when they are not known."""
        if (name, kind) not in self.answers:
            self.answers[name, kind] = self._ask(name, kind)
        records = self.answers[name, kind]
        return None if records is None else [value for value, _ in records]

    def _ask(self, name: str, kind: str) -> list[tuple[str, int | None]] | None:
        if self.queries < MAX_QUERIES and (wait := self.next_query - time.monotonic()) > 0:
            time.sleep(wait)
        left = self.left()
        if self.queries >= MAX_QUERIES or left <= 0:
            self.skipped[f"{DEADLINE} seconds" if left <= 0 else f"{MAX_QUERIES} queries"] += 1
            return None
        self.next_query = time.monotonic() + QUERY_INTERVAL
        self.queries += 1
        try:
            records, malformed = _records(self.resolver(name, kind, min(DNS_TIMEOUT, left)), kind)
        except Exception as err:
            self.failures += 1
            self.reasons[_reason(err)] += 1
            return None
        self.malformed += malformed
        return records

    def dns_errors(self) -> list[str]:
        errors = [f"{count} DNS look-up(s) failed: {reason}" for reason, count in self.reasons.most_common(MAX_REASONS)]
        errors += [f"{count} DNS look-up(s) were not made, because the limit is {limit}" for limit, count in self.skipped.items()]
        return errors + ([f"{self.malformed} malformed DNS record(s) were dropped"] if self.malformed else [])


def _read_certificates(run: _Run) -> None:
    host = urllib.parse.urlsplit(CERTIFICATE_LOG).hostname
    run.say(f"Asking {host} for certificates of {run.domain}")
    names: list[str] = []
    failures = 0
    try:
        transport = run.transport or _Service("application/json", MAX_CERTIFICATE_BODY)
        answer = _fetch(transport, CERTIFICATE_LOG.format(domain=run.domain), MAX_CERTIFICATE_BODY, CERTIFICATE_TIMEOUT)
        names = sorted(_certificate_names(answer, run.domain), key=lambda name: (len(name), name))
    except Exception as err:
        failures = 1
        run.errors.append(f"The certificate log at {host} could not be read: {_reason(err)}")
    run.certificate_names = names[:MAX_NAMES]
    dropped = len(names) - len(run.certificate_names)
    if dropped:
        run.errors.append(f"{dropped} more name(s) in the certificate log were not kept, because the limit is {MAX_NAMES}")
    run.certificates = {"host": host, "requests": 1, "failures": failures, "names": len(run.certificate_names), "names_dropped": dropped}


def _read_dns(run: _Run) -> list[str]:
    """Look up the domain and its hosts. Gives all known host names, those that were looked up first."""
    run.say(f"Looking up the DNS records of {run.domain}")
    for kind in DOMAIN_TYPES:
        run.look_up(run.domain, kind)
    run.look_up(f"_dmarc.{run.domain}", "TXT")
    for selector in SELECTORS:
        run.look_up(f"{selector}._domainkey.{run.domain}", "TXT")
    names = list(dict.fromkeys([run.domain, f"www.{run.domain}", *run.certificate_names]))
    run.say(f"Looking up the addresses of {min(len(names), MAX_RESOLVED_HOSTS)} host(s)")
    for name in names[:MAX_RESOLVED_HOSTS]:
        for kind in HOST_TYPES:
            run.look_up(name, kind)
    return names


def _stored(run: _Run) -> list[dict]:
    rows = []
    for (name, kind), records in run.answers.items():
        for value, ttl in records or ():
            # Who gets the reports of DMARC is a mailbox of a person.
            shown = REPORT_ADDRESS.sub(r"\1(set)", value) if name.startswith("_dmarc.") else value
            rows.append({"name": name, "type": kind, "value": clean(shown, MAX_VALUE), "ttl": ttl})
    return rows


# Email


def _tags(text: str) -> dict[str, str]:
    """The tags of a DKIM or DMARC record, as in `v=DMARC1; p=none`."""
    tags: dict[str, str] = {}
    for part in text.split(";"):
        name, equals, value = part.partition("=")
        if equals:
            tags.setdefault(name.strip().lower(), value.strip())
    return tags


def _spf(texts: list[str] | None) -> tuple[str, dict]:
    found = [text for text in texts or () if text.lower() == "v=spf1" or text.lower().startswith("v=spf1 ")]
    facts: dict = {"records": len(found), "all": None, "lookups": 0, "sends_mail": True}
    if len(found) != 1:
        return "unknown" if texts is None else "several" if found else "missing", facts
    terms = found[0].split()[1:]
    for term in terms:
        if match := SPF_ALL.fullmatch(term):
            # What comes after it has no effect.
            facts["all"] = match[1] or "+"
            break
        facts["lookups"] += bool(SPF_LOOKUP.match(term))
    delegated = not facts["all"] and any(term.lower().startswith("redirect=") for term in terms)
    facts["lookups"] += delegated
    facts["sends_mail"] = [term.lower() for term in terms] != ["-all"]
    if facts["all"] == "+":
        return "open", facts
    if facts["lookups"] > MAX_SPF_LOOKUPS:
        return "too-many-lookups", facts
    if delegated:
        return "delegated", facts
    return "enforced" if facts["all"] in ("-", "~") else "neutral", facts


def _der(data: bytes, at: int) -> tuple[int, int, int]:
    """The tag of the DER element at a position, and where its content starts and ends."""
    size, start = data[at + 1], at + 2
    if size & 0x80:
        start += size & 0x7F
        size = int.from_bytes(data[at + 2 : start], "big")
    return data[at], start, start + size


def _key_bits(kind: str, key: str) -> int | None:
    """The length of a public key, or None when it cannot be read."""
    try:
        data = base64.b64decode(re.sub(r"\s", "", key), validate=True)
        if kind != "rsa":
            return len(data) * 8 if kind == "ed25519" else None
        _, start, _ = _der(data, 0)
        tag, start, end = _der(data, start)
        if tag == 0x30:
            # That was the name of the algorithm. The key follows as a bit string, whose first byte is a count.
            _, start, _ = _der(data, end)
            _, start, _ = _der(data, start + 1)
            tag, start, end = _der(data, start)
        return int.from_bytes(data[start:end], "big").bit_length() if tag == 2 and end <= len(data) else None
    except (ValueError, IndexError):
        return None


def _dkim(answers: dict[str, list[str] | None], sends_mail: bool) -> tuple[str, dict]:
    keys = []
    for selector, texts in answers.items():
        for tags in map(_tags, texts or ()):
            # An empty key means that it was withdrawn.
            if tags.get("p") and tags.get("v", "DKIM1") == "DKIM1":
                kind = tags.get("k", "rsa").lower()
                keys.append({"selector": selector, "key_type": kind if kind in KEY_TYPES else "unknown", "bits": _key_bits(kind, tags["p"])})
    facts = {"selectors": keys, "tried": list(answers)}
    if keys:
        weak = any(key["key_type"] == "rsa" and key["bits"] is not None and key["bits"] < MIN_RSA_BITS for key in keys)
        return "weak" if weak else "published", facts
    if all(texts is None for texts in answers.values()):
        return "unknown", facts
    return "missing" if sends_mail else "not-needed", facts


def _dmarc(texts: list[str] | None) -> tuple[str, dict]:
    found = [tags for text in texts or () if re.match(r"v\s*=\s*DMARC1\s*(?:;|\Z)", text) and (tags := _tags(text))]
    facts: dict = {"records": len(found), "policy": None, "subdomain_policy": None, "pct": None, "reporting": False}
    if len(found) != 1:
        return "unknown" if texts is None else "several" if found else "missing", facts
    tags = found[0]
    policy, subdomains, pct = tags.get("p", "").lower(), tags.get("sp", "").lower(), tags.get("pct", "")
    facts["reporting"] = bool(tags.get("rua"))
    if policy not in POLICIES:
        return "invalid", facts
    facts["policy"] = policy
    facts["subdomain_policy"] = subdomains if subdomains in POLICIES else policy
    facts["pct"] = int(pct) if re.fullmatch(r"[0-9]{1,3}", pct) and int(pct) <= 100 else 100
    if policy == "none":
        return "none", facts
    if facts["pct"] < 100:
        return "partial", facts
    return "open-subdomains" if facts["subdomain_policy"] == "none" else "enforced", facts


def _grade(controls: dict[str, dict]) -> tuple[str | None, str]:
    """The worst of the grades in CONTROLS, or F when nothing is published."""
    states = [control["state"] for control in controls.values()]
    if "unknown" in states:
        return None, "Not graded, because a look-up failed."
    if set(states) == {"missing"}:
        return "F", "No SPF, DKIM or DMARC record was found, so anyone can send mail in the name of the domain."
    caps = {name: CONTROLS[name][control["state"]][1] or "" for name, control in controls.items()}
    grade = max(caps.values(), key=GRADES.index)
    return grade, " ".join(controls[name]["sentence"] for name, cap in caps.items() if cap == grade)


def _email(run: _Run) -> dict:
    spf, spf_facts = _spf(run.look_up(run.domain, "TXT"))
    sends_mail = spf_facts.pop("sends_mail")
    dkim, dkim_facts = _dkim({selector: run.look_up(f"{selector}._domainkey.{run.domain}", "TXT") for selector in SELECTORS}, sends_mail)
    dmarc, dmarc_facts = _dmarc(run.look_up(f"_dmarc.{run.domain}", "TXT"))
    controls = {}
    for name, state, facts in (("spf", spf, spf_facts), ("dkim", dkim, dkim_facts), ("dmarc", dmarc, dmarc_facts)):
        result, _, sentence = CONTROLS[name][state]
        controls[name] = {"result": result, "state": state, "sentence": sentence.format(**facts), **facts}
    servers = run.look_up(run.domain, "MX")
    # A single "." says that there is no mail server.
    receives = None if servers is None else any(not server.endswith(" .") for server in servers)
    mail = {None: "not known", True: "receives mail", False: "does not receive mail"}[receives]
    grade, reason = _grade(controls)
    return {"grade": grade, "reason": reason, "receives_mail": receives, "mail": mail, "controls": controls}


# The hosts


def _host(run: _Run, name: str) -> dict | None:
    """What DNS and certificates say about a host. None when neither knows it."""
    known = {kind: run.answers.get((name, kind)) for kind in HOST_TYPES}
    addresses = [value for kind in ("A", "AAAA") for value, _ in known[kind] or ()]
    cname = next((value for value, _ in known["CNAME"] or ()), None)
    recorded = any(records for (owner, _), records in run.answers.items() if owner == name)
    if not recorded and name not in run.certificate_names:
        return None
    notes = []
    if (name, "A") not in run.answers:
        notes.append(f"Not looked up in DNS, because the limit is {MAX_RESOLVED_HOSTS} hosts.")
    elif None in known.values():
        notes.append("Not all of its DNS look-ups succeeded.")
    elif recorded and not addresses:
        notes.append("It has DNS records but no address.")
    status = "dns-only" if recorded else "certificate-only"
    return {"name": name, "status": status, "addresses": addresses, "cname": cname, "category": "unknown", "provider": None, "web_check": None, "notes": notes}


def _pinned(host: dict) -> dast.Transport:
    """The transport of the web check, with the addresses from the public records instead of a look-up of its own."""
    network = dast._Network()
    network.addresses[host["name"]] = host["addresses"]
    return network


def _check_hosts(run: _Run, hosts: list[dict]) -> None:
    """Run the passive web check on the hosts with public addresses only, one at a time."""
    waiting = []
    for host in hosts:
        if not all(dast._may_contact(host["name"], address) for address in host["addresses"]):
            host["notes"].append("Not checked, because it has an address that is not public.")
        elif host["addresses"] and _under(host["name"], run.domain):
            waiting.append(host)
    waiting.sort(key=lambda host: (host["name"] != run.domain, host["name"] != f"www.{run.domain}", host["name"]))
    late = 0
    for number, host in enumerate(waiting):
        if number >= MAX_CHECKED_HOSTS:
            host["notes"].append(f"Not checked, because the limit is {MAX_CHECKED_HOSTS} hosts.")
            continue
        # A check that could not end in time is not started.
        if run.left() < dast.DEADLINE + PAUSE:
            late += 1
            host["notes"].append(f"Not checked, because the limit is {DEADLINE} seconds.")
            continue
        if number:
            time.sleep(PAUSE)
        run.say(f"Checking https://{host['name']}/ ({number + 1} of {min(len(waiting), MAX_CHECKED_HOSTS)})")
        host["web_check"] = dast.check_site(f"https://{host['name']}/", True, run.transport or _pinned(host), run.now)
        if any(request["status"] for request in _front_requests(host)):
            host["status"] = "responding"
        else:
            host["notes"].append("Its front page gave no answer.")
    if late:
        run.errors.append(f"{late} host(s) were not checked, because the limit is {DEADLINE} seconds")


def _front_requests(host: dict) -> list[dict]:
    requests = host["web_check"]["requests"] if host["web_check"] else []
    return [request for request in requests if not request["address"].endswith("/.well-known/security.txt")]


def _headers(host: dict, wanted: str) -> list[str]:
    """The different values of a header in the answers of a host."""
    requests = host["web_check"]["requests"] if host["web_check"] else []
    return list(dict.fromkeys(header["value"] for request in requests for header in request["headers"] if header["name"] == wanted and header.get("value")))


def _content_type(host: dict) -> str:
    """Of the front page. Redirects and refusals say nothing about the site."""
    for request in _front_requests(host):
        if request["status"] and request["status"] not in dast.REDIRECTS + dast.REFUSALS:
            return next((header["value"].lower() for header in request["headers"] if header["name"] == "content-type"), "")
    return ""


def _categorise(host: dict, domain: str) -> None:
    clues = {"name": host["name"].removesuffix(domain), "content type": _content_type(host)}
    for clue, pattern, category in CATEGORIES:
        if pattern.match(clues[clue]):
            host["category"] = category
            host["notes"].append(f"The category is a guess from its {clue}.")
            return


# Providers and technologies


def _provider(target: str) -> str | None:
    # As in ns-1.awsdns-45.com and cname.vercel-dns-017.com.
    target = re.sub(r"-\d+(?=\.)", "", target)
    return next((provider for suffix, provider in PROVIDERS.items() if _under(target, suffix)), None)


def _server_provider(server: str) -> str | None:
    return next((provider for start, provider in SERVERS.items() if server.lower().startswith(start)), None)


def _providers(run: _Run, hosts: list[dict]) -> list[dict]:
    """The providers in the records, with how many hosts are at each. Sets the provider of each host too."""
    found: dict[str, dict] = {}

    def add(provider: str | None, evidence: str, host: dict | None = None) -> None:
        if not provider:
            return
        entry = found.setdefault(provider, {"evidence": [], "hosts": set()})
        entry["evidence"].append(evidence)
        if host:
            entry["hosts"].add(host["name"])
            host["provider"] = host["provider"] or provider

    for host in hosts:
        if host["cname"]:
            add(_provider(host["cname"]), f"CNAME of {host['name']}: {host['cname']}", host)
        for server in _headers(host, "server"):
            add(_server_provider(server), f"Server header of {host['name']}: {clean(server, dast.MAX_QUOTE)}", host)
    for kind in ("NS", "MX"):
        for value in run.look_up(run.domain, kind) or ():
            add(_provider(value.rpartition(" ")[2]), f"{kind} of {run.domain}: {value}")
    total = sum(host["status"] != "certificate-only" for host in hosts)
    rows = [{"name": name, "evidence": entry["evidence"], "hosts": len(entry["hosts"]), "share": round(len(entry["hosts"]) / total, 3) if total else 0.0} for name, entry in found.items()]
    return sorted(rows, key=lambda row: (-row["hosts"], row["name"]))


def _technologies(hosts: list[dict]) -> list[dict]:
    found: dict[str, list[str]] = {}
    for host in hosts:
        for header, prefix in TECHNOLOGIES.items():
            for value in _headers(host, header):
                found.setdefault(prefix + clean(value, dast.MAX_QUOTE), []).append(f"{header} header of {host['name']}")
    return [{"name": name, "evidence": found[name]} for name in sorted(found)]


# The result


def _result(domain: str, errors: list[str]) -> dict:
    email = {"grade": None, "reason": "", "receives_mail": None, "mail": "not known", "controls": {}}
    return {"domain": domain, "hosts": [], "dns": [], "email": email, "providers": [], "technologies": [], "sources": {}, "requests": [], "errors": errors}


def discover(
    domain: str,
    confirmed: bool,
    transport: dast.Transport | None = None,
    resolver: Resolver | None = None,
    now: datetime | None = None,
    on_progress: Callable[[str], None] | None = None,
) -> dict:
    """List what public records and the front pages of its hosts show about a domain.

    `confirmed` is the statement of the user that the domain is theirs, or that they may assess it. `now`, with a time
    zone, is the time that certificates are compared with.
    """
    shown = clean(domain, MAX_DOMAIN) if isinstance(domain, str) else ""
    if confirmed is not True:
        return _result(shown, ["Confirmation is required that you own this domain or are authorised to assess it"])
    try:
        name = _domain(domain)
    except ValueError as err:
        return _result(shown, [f"Nothing was looked up: {err}"])
    run = _Run(name, transport, resolver, now, on_progress or (lambda line: None))
    _read_certificates(run)
    hosts = [host for known in _read_dns(run) if (host := _host(run, known))]
    _check_hosts(run, hosts)
    for host in hosts:
        _categorise(host, name)

    providers = _providers(run, hosts)
    names = len({owner for (owner, _), records in run.answers.items() if records})
    dns = {"host": run.resolver_host, "requests": run.queries, "failures": run.failures, "names": names}
    lookups = [{"service": source["host"], "count": source["requests"], "failures": source["failures"]} for source in (run.certificates, dns)]
    checked = [{"host": host["name"], **request} for host in hosts if host["web_check"] for request in host["web_check"]["requests"]]
    return {
        "domain": name,
        "hosts": hosts,
        "dns": _stored(run),
        "email": _email(run),
        "providers": providers,
        "technologies": _technologies(hosts),
        "sources": {"certificate_log": run.certificates, "dns": dns},
        "requests": lookups + checked,
        "errors": run.errors + run.dns_errors(),
    }


def summarise_recon(result: dict) -> dict:
    """The numbers for a report about a result of discover."""
    hosts = result["hosts"]
    statuses, categories = Counter(host["status"] for host in hosts), Counter(host["category"] for host in hosts)
    findings = [host["web_check"]["findings"] for host in hosts if host["web_check"]]
    severities = Counter(finding["severity"] for found in findings for finding in found)
    email = result["email"]
    return {
        "hosts": len(hosts),
        "by_status": {status: statuses[status] for status in STATUSES},
        "by_category": {category: categories[category] for category in CATEGORY_NAMES},
        "hosts_with_findings": sum(map(bool, findings)),
        "findings": {severity: severities[severity] for severity in SEVERITIES},
        "dns_records": len(result["dns"]),
        "providers": [{key: provider[key] for key in ("name", "hosts", "share")} for provider in result["providers"]],
        "email": {"grade": email["grade"], "controls": {name: control["result"] for name, control in email["controls"].items()}},
    }
