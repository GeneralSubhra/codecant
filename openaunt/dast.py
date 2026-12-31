"""Passive checks of a web site: what its front page shows to anyone who opens it, without trying anything on it."""

import http.client
import io
import ipaddress
import re
import socket
import ssl
import threading
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from . import legacy
from .scanners import MEGABYTE
from .scanners.complexity import UNSAFE, clean

USER_AGENT = legacy.WEB_CHECK_AGENT
# Of one call of check_site.
MAX_REQUESTS = 6
MAX_HOPS = 3
DEADLINE = 45
# Of one request, from the look-up of the name to the last byte.
TIMEOUT = 10
MAX_BODY = 2 * MEGABYTE
MAX_SCANNED = MEGABYTE
# Of all bytes before the body: the status line, the headers and any interim responses.
MAX_HEAD = 256 * 1024
# How many bytes may be read for each byte of the body, on top of MAX_HEAD. A chunk of one byte takes six.
FRAMING = 8
CHUNK = 64 * 1024

MAX_URL = 2000
MAX_HOST = 253
MAX_ADDRESSES = 4
MAX_HEADERS = 100
MAX_VALUE = 1000
MAX_QUOTE = 200
MAX_NAME = 80
MAX_NAMES = 10

MIN_HSTS_SECONDS = 15_552_000
EXPIRY_DAYS = 30

PORTS = {"http": 80, "https": 443}
REDIRECTS = (301, 302, 303, 307, 308)
# With these a platform in front of the site turns clients away, so they say nothing about the site.
REFUSALS = (401, 403, 429)
HOST = re.compile(r"[A-Za-z0-9._-]+")
# The user's own machine.
LOOPBACK = ("localhost", "127.0.0.1", "::1")
# All public IPv6 addresses are in the first. Those in the second hold an IPv4 address, which is the one that counts.
PUBLIC_IPV6 = ipaddress.IPv6Network("2000::/3")
NAT64 = ipaddress.IPv6Network("64:ff9b::/96")

# Parts of a path that can be a secret: long ones, and those that look like a token. Some harmless ones are hidden too.
MAX_SEGMENT = 40
TOKEN = re.compile(r"(?=.*\d)(?=.*[A-Za-z]).{10,}|(?=.*[A-Z]).{12,}|\d{6,}|[a-z]{20,}", re.ASCII | re.DOTALL)
HIDDEN = "(hidden)"
# An absolute address in the value of a header, with or without its scheme. A `;` ends it, unless a parameter follows.
ADDRESS = re.compile(r"""(?:[a-z][a-z0-9+.-]{0,19}:)?[/\\]{2}(?:[^\s"'<>;]|;[\w.-]{1,40}=)*[^\s"'<>;,)]""", re.IGNORECASE)

# Whose value goes in the result. Of all others at most the name does.
RECORDED = {
    "access-control-allow-credentials", "access-control-allow-origin", "content-encoding", "content-security-policy", "content-type", "referrer-policy", "server",
    "strict-transport-security", "x-aspnet-version", "x-content-type-options", "x-frame-options", "x-generator", "x-powered-by",
}  # fmt: skip
SENSITIVE = ("auth", "token", "key", "secret")
COOKIE_ATTRIBUTES = {"domain", "expires", "httponly", "max-age", "partitioned", "path", "priority", "samesite", "secure"}
SESSION_COOKIE = ("sess", "sid", "auth", "token", "jwt", "login")
# Scripts have to read these, to send them back in a header.
SCRIPT_COOKIE = ("xsrf", "csrf")

VERSION_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator")
VERSION = re.compile(r"\d\.\d|[/ ]\d++(?!\w)", re.ASCII)
TITLE = re.compile(r"<title\b[^<>]{0,200}+>\s{0,100}+index of /", re.IGNORECASE)
# Text of well-known error pages. Without the plain "Traceback" that a page about Python can show too.
DEBUG_MARKERS = (
    ("Django", "seeing this error because you have <code>DEBUG = True</code>"),
    ("Werkzeug", "// Werkzeug Debugger</title>"),
    ("Ruby on Rails", "Action Controller: Exception caught</title>"),
    ("PHP", "<b>Fatal error</b>:"),
    ("ASP.NET", "<b>Stack Trace:</b>"),
)
# Neither of these goes past the next `<`, so that a page of nothing but tags is still read once.
RESOURCE_TAG = re.compile(r"<(script|iframe|frame|link)\b([^<>]*+)", re.IGNORECASE)
PLAIN_SOURCE = re.compile(r"""(?<![\w-])(?:src|href)\s*+=\s*+["']?+\s*+http://(?:[^\s"'<>/?#@]*+@)?+([^\s"'<>/?#@]++)""", re.IGNORECASE)
CONTACT = re.compile(r"^[ \t]*+contact[ \t]*+:[ \t]*+\S", re.IGNORECASE | re.MULTILINE)

EXPIRED = "certificate has expired"
NOT_ACCEPTED = "so its names and dates are not shown and the https pages were not checked"
OLD_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "below TLSv1.2")
DEFAULT_PORTS_ONLY = "it applies to the default ports only"
FIRST_PART = f"{MAX_SCANNED // MEGABYTE} MB"
PARTIAL_NOTE = f"covers the first {FIRST_PART} of the page only"


@dataclass(frozen=True, slots=True)
class Response:
    """What a transport gives. Without a status there was no answer, and `error` says why."""

    status: int | None = None
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    truncated: bool = False
    # Of a https connection, also of one that failed on its certificate.
    tls: dict | None = None
    error: str | None = None
    # Whether the connection was refused, which shows that nothing is served there. Other errors do not show that.
    refused: bool = False


# Gets the scheme, host, port and path to request, and the seconds it may take.
Transport = Callable[[str, str, int, str, float], Response]


# The address


def _parse(url: Any) -> urllib.parse.SplitResult:
    """The parts of an address that can be requested. The messages never repeat it, because it can hold a password."""
    if not isinstance(url, str) or len(url) > MAX_URL:
        raise ValueError(f"the address is not a text of at most {MAX_URL} characters")
    if UNSAFE.search(url):
        raise ValueError("the address has control or text direction characters")
    try:
        parts = urllib.parse.urlsplit(url.strip())
    except ValueError:
        raise ValueError("the address is malformed") from None
    if parts.scheme not in PORTS:
        raise ValueError("the address does not start with http:// or https://")
    if "@" in parts.netloc:
        raise ValueError("the address has a user name or password in it")
    try:
        port = parts.port
    except ValueError:
        port = 0
    if port == 0:
        raise ValueError("the port is not a number from 1 to 65535")
    return parts


def _host(parts: urllib.parse.SplitResult) -> str:
    # Of the whole part, because the change to lower case turns some other characters into ASCII letters.
    if not parts.netloc.isascii():
        raise ValueError("the address has an international host name, which has to be in its xn-- form")
    host = (parts.hostname or "").removesuffix(".")
    try:
        if ":" in host:
            return str(ipaddress.IPv6Address(host if "%" not in host else ""))
        # Only for its rules about the labels. The length first: this encoding is slow on long names.
        host = host.encode("idna").decode("ascii") if len(host) <= MAX_HOST else ""
    except ValueError:
        host = ""
    if not HOST.fullmatch(host) or host.endswith("."):
        raise ValueError("the address has no valid host name")
    return host


def _origin(scheme: str, host: str, port: int) -> str:
    return f"{scheme}://{f'[{host}]' if ':' in host else host}:{port}"


# The network


# ponytail: a target on a private network is not supported. An explicit opt-in, stored with the target, would add it.
def _may_contact(host: str, address: str) -> bool:
    """Whether a host may be contacted at an address that its name leads to: this computer under its own names, others at public ones."""
    ip = ipaddress.ip_address(address)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if host in LOOPBACK:
        return ip.is_loopback
    if ip.version == 6 and ip in NAT64:
        ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip.is_global and not ip.is_multicast and (ip.version == 4 or ip in PUBLIC_IPV6)


def _left(end: float) -> float:
    left = end - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


class _Reader(io.RawIOBase):
    """Reads a socket until `end`. The timeout of a socket alone starts again with every byte."""

    def __init__(self, sock: socket.socket, end: float) -> None:
        self.sock, self.end = sock, end
        # The bytes it may still read, and what it means when there are more. _FinalResponse changes both for the body.
        self.allowed = MAX_HEAD
        self.problem = f"the headers are larger than {MAX_HEAD // 1024} KB"

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        self.sock.settimeout(_left(self.end))
        if not self.allowed:
            raise OSError(None, self.problem)
        size = self.sock.recv_into(buffer, min(len(buffer), self.allowed))
        self.allowed -= size
        return size


class _FinalResponse(http.client.HTTPResponse):
    """The response after any interim ones, of which http.client itself skips only those with status 100."""

    def _read_status(self) -> tuple[str, int, str]:
        while 100 <= (found := super()._read_status())[1] < 200:
            http.client.parse_headers(self.fp)
        return found

    def begin(self) -> None:
        super().begin()
        self.reader = self.fp.raw
        self.reader.allowed, self.reader.problem = MAX_HEAD, "too much came besides the content"

    def read1(self, n: int = -1) -> bytes:
        """As http.client does it, which has no limit for the parts between chunks and after them, and takes an early end for the end."""
        chunk = super().read1(n)
        # The caller limits the content, so this limits all that comes with it.
        self.reader.allowed += FRAMING * len(chunk)
        if not chunk and n and self.length:
            raise OSError(None, "the connection ended before the body did")
        return chunk


class _TimedSocket:
    """The part of a socket that http.client uses."""

    def __init__(self, sock: socket.socket, end: float) -> None:
        self.sock, self.end = sock, end

    def makefile(self, mode: str) -> io.BufferedReader:
        return io.BufferedReader(_Reader(self.sock, self.end))

    def sendall(self, data: bytes) -> None:
        self.sock.settimeout(_left(self.end))
        self.sock.sendall(data)

    def close(self) -> None:
        # http.client does this before the body is read. _Network closes the socket.
        pass


def _look_up(host: str, timeout: float) -> list[str]:
    """The addresses of a host. In a thread, because the system's look-up has no timeout."""
    answers: list[Any] = []

    def ask() -> None:
        try:
            answers.append([info[4][0] for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)])
        except Exception as err:
            answers.append(err)

    thread = threading.Thread(target=ask, daemon=True)
    thread.start()
    thread.join(timeout)
    if not answers:
        raise TimeoutError
    if isinstance(answers[0], Exception):
        raise answers[0]
    return list(dict.fromkeys(answers[0]))


class _Network:
    """The transport for real use. Looks a name up once and connects to that address only, whatever the name says later."""

    def __init__(self) -> None:
        self.addresses: dict[str, list[str]] = {}
        # Of the look-ups that failed, which are not repeated either.
        self.failed: dict[str, Exception] = {}
        self.context = ssl.create_default_context()
        self.context.set_alpn_protocols(["http/1.1"])

    def __call__(self, scheme: str, host: str, port: int, path: str, timeout: float) -> Response:
        end = time.monotonic() + timeout
        tls = None
        sock = self._connect(host, port, end)
        try:
            if scheme == "https":
                sock.settimeout(_left(end))
                try:
                    sock = self.context.wrap_socket(sock, server_hostname=host)
                except ssl.SSLError as err:
                    return Response(tls=_failed_tls(err), error=_describe(err))
                tls = _tls_facts(sock)
            return self._get(sock, scheme, host, port, path, end, tls)
        finally:
            sock.close()

    def _connect(self, host: str, port: int, end: float) -> socket.socket:
        if host in self.failed:
            raise self.failed[host]
        if host not in self.addresses:
            try:
                self.addresses[host] = _look_up(host, _left(end))
            except Exception as err:
                self.failed[host] = err
                raise
        # All of them, also those that would not be tried.
        if not all(_may_contact(host, address) for address in self.addresses[host]):
            raise OSError(None, "the name resolves to a non-public address")
        addresses = self.addresses[host][:MAX_ADDRESSES]
        for tried, address in enumerate(addresses, 1):
            try:
                sock = socket.create_connection((address, port), _left(end) / (len(addresses) - tried + 1))
            except OSError:
                if tried == len(addresses):
                    raise
            else:
                self.addresses[host] = [address]
                return sock
        raise OSError(None, "the name has no address")

    def _get(self, sock: socket.socket, scheme: str, host: str, port: int, path: str, end: float, tls: dict | None) -> Response:
        if scheme == "https":
            connection = http.client.HTTPSConnection(host, port, context=self.context)
        else:
            connection = http.client.HTTPConnection(host, port)
        # With a socket already there, http.client neither looks the name up nor connects.
        connection.sock = _TimedSocket(sock, end)
        connection.response_class = _FinalResponse
        connection.auto_open = 0
        try:
            connection.request("GET", path, headers={"User-Agent": USER_AGENT})
            response = connection.getresponse()
        except Exception as err:
            return Response(tls=tls, error=_describe(err))
        body, error = _read_body(response)
        return Response(response.status, _header_list(response.msg), body[:MAX_BODY], len(body) > MAX_BODY, tls, error)


def _read_body(response: http.client.HTTPResponse) -> tuple[bytes, str | None]:
    """The body up to one byte over the limit, or what there is of it when it fails."""
    body = bytearray()
    try:
        while len(body) <= MAX_BODY and (chunk := response.read1(min(CHUNK, MAX_BODY + 1 - len(body)))):
            body += chunk
    except Exception as err:
        return bytes(body), f"the body is incomplete: {_describe(err)}"
    return bytes(body), None


def _header_list(message: http.client.HTTPMessage) -> list[tuple[str, str]]:
    # The parser takes a line that is not a header for the start of the body, with all headers after it.
    rest = str(message.get_payload() or "").splitlines()
    return [(name, str(value)) for name, value in message.items()] + [(name, value) for name, colon, value in (line.partition(":") for line in rest) if colon]


def _names(name: Any) -> str:
    """The subject or issuer of a certificate, as in `commonName=example.com`."""
    return clean(", ".join(f"{key}={value}" for part in name or () for key, value in part), MAX_QUOTE)


def _date(certificate: dict, key: str) -> str | None:
    """A date of a certificate. None when it has none, or one that the platform cannot convert, such as the year 9999 on Windows."""
    try:
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(certificate[key]), timezone.utc).isoformat() if key in certificate else None
    except (OSError, OverflowError, ValueError):
        return None


def _tls_facts(sock: ssl.SSLSocket) -> dict:
    certificate = sock.getpeercert() or {}
    return {
        "protocol": sock.version(),
        "cipher": (sock.cipher() or (None,))[0],
        "subject": _names(certificate.get("subject")),
        "issuer": _names(certificate.get("issuer")),
        "not_before": _date(certificate, "notBefore"),
        "not_after": _date(certificate, "notAfter"),
        "verified": True,
        "reason": None,
    }


def _failed_tls(err: ssl.SSLError) -> dict | None:
    """What a failed handshake says about the site. None when it does not even show that the site speaks TLS."""
    facts = dict.fromkeys(("protocol", "cipher", "subject", "issuer", "not_before", "not_after", "verified", "reason"))
    # ponytail: Python shows no certificate that it did not accept, so its names and dates stay unknown. They would need
    # a second handshake without verification and a parser for certificates.
    if isinstance(err, ssl.SSLCertVerificationError):
        return {**facts, "verified": False, "reason": clean(err.verify_message, MAX_QUOTE)}
    # Python offers TLS 1.2 and later, like browsers do. These two say that the site has only older ones.
    if err.reason in ("UNSUPPORTED_PROTOCOL", "TLSV1_ALERT_PROTOCOL_VERSION"):
        return {**facts, "protocol": "below TLSv1.2"}
    return None


def _describe(err: Exception) -> str:
    """Never the message of an error of http.client, which can repeat what the site sent, such as a cookie."""
    if isinstance(err, TimeoutError):
        return "it took too long"
    if isinstance(err, ssl.SSLCertVerificationError):
        return clean(f"the certificate was not accepted: {err.verify_message}", MAX_QUOTE)
    if isinstance(err, http.client.HTTPException):
        return f"the response is malformed ({type(err).__name__})"
    if isinstance(err, OSError):
        return clean(str(getattr(err, "reason", None) or err.strerror or type(err).__name__), MAX_QUOTE)
    return type(err).__name__


# The requests


@dataclass(frozen=True, slots=True)
class _Exchange:
    scheme: str
    port: int
    path: str
    response: Response

    def values(self, name: str) -> list[str]:
        """Of all headers with this name that are not empty."""
        return [text for key, value in self.response.headers if key.strip().lower() == name and (text := value.strip())]

    @property
    def location(self) -> str | None:
        """Where a redirect leads to."""
        return next(iter(self.values("location")), None) if self.response.status in REDIRECTS else None

    @property
    def served(self) -> bool:
        """Whether this is a page. Platforms also answer a client they do not trust with other statuses, such as 202."""
        return self.response.status == 200 and bool(self.response.body)

    @property
    def partial(self) -> bool:
        """Whether the body goes on after the part that is judged."""
        return self.response.truncated or len(self.response.body) > MAX_SCANNED

    @property
    def failed(self) -> bool:
        """Whether this is an error of the site itself, and not a refusal."""
        return (self.response.status or 0) >= 400 and self.response.status not in REFUSALS

    @property
    def text(self) -> str | None:
        """The start of the body. None when it is compressed, which was not asked for."""
        if any(value.lower() != "identity" for value in self.values("content-encoding")):
            return None
        return self.response.body[:MAX_SCANNED].decode("latin-1")


class _Site:
    """The site under test and everything it answered. All requests go through `visit`."""

    def __init__(self, scheme: str, host: str, port: int, transport: Transport, now: datetime) -> None:
        self.scheme, self.host, self.port, self.transport, self.now = scheme, host, port, transport, now
        # On another port the default ones can belong to someone else, so they are not requested.
        self.on_default_port = port == PORTS[scheme]
        self.end = time.monotonic() + DEADLINE
        self.requests: list[dict] = []
        self.errors: list[str] = []
        self.exchanges: list[_Exchange] = []
        # The front page: the redirects to it and the last answer.
        self.chain: list[_Exchange] = []
        # The front page over the other scheme.
        self.other: _Exchange | None = None
        self.security_txt: _Exchange | None = None

    def visit(self, scheme: str, port: int, path: str) -> _Exchange | None:
        """Request one page of this site, of which the caller cannot choose the host. None when a limit forbids it."""
        page, query, _ = path.partition("?")
        # The parameters of a redirect can hold secrets.
        address = clean(_origin(scheme, self.host, port) + _shown_path(page), MAX_QUOTE) + ("?..." if query else "")
        left = self.end - time.monotonic()
        if len(self.requests) >= MAX_REQUESTS or left <= 0:
            limit = f"{DEADLINE} seconds" if left <= 0 else f"{MAX_REQUESTS} requests"
            self.errors.append(f"{address} was not requested, because the limit is {limit}")
            return None
        start = time.monotonic()
        try:
            response = self.transport(scheme, self.host, port, path, min(TIMEOUT, left))
        except Exception as err:
            response = Response(error=_describe(err), refused=isinstance(err, ConnectionRefusedError))
        exchange = _Exchange(scheme, port, path, response)
        self.exchanges.append(exchange)
        self.requests.append(_record(address, exchange, time.monotonic() - start))
        if response.error:
            self.errors.append(f"{address}: {clean(response.error, MAX_QUOTE)}")
        return exchange

    @property
    def page(self) -> _Exchange | None:
        """The last answer to the request for the front page."""
        return next((exchange for exchange in reversed(self.chain) if exchange.response.status), None)

    @property
    def not_served(self) -> str | None:
        """Why there is no front page to judge. Any other status than 200 can come from something in front of the site."""
        last = self.chain[-1] if self.chain else None
        if not last or not last.response.status:
            return "the front page gave no answer"
        if last.location:
            return "the front page redirects to an address that was not followed"
        empty = " without a body" if last.response.status == 200 else ""
        return None if last.served else f"the site did not serve its front page to this client (status {last.response.status}{empty})"

    @property
    def fallback(self) -> _Exchange | None:
        """When the front page was not served, another HTML page of the site, whose headers can stand in for it."""
        page = self.security_txt
        status = page.response.status or 0 if page else 0
        if not self.not_served or not page or not (status == 200 or 400 <= status < 500) or status in REFUSALS:
            return None
        return page if "html" in " ".join(page.values("content-type")[:1]).lower() else None

    @property
    def tls(self) -> dict | None:
        return next((exchange.response.tls for exchange in self.exchanges if exchange.response.tls), None)


def _shown_path(path: str) -> str:
    """The path of a redirect without what can be a secret: the parameters of its parts, and the parts that look like a token."""
    parts = [re.split(";|%3b", part, maxsplit=1, flags=re.IGNORECASE)[0] for part in re.split(r"/|\\|%5c", path, flags=re.IGNORECASE)]
    return "/".join(HIDDEN if len(part) > MAX_SEGMENT or TOKEN.fullmatch(urllib.parse.unquote(part)) else part for part in parts)


def _shown_address(address: str, base: str = "") -> str:
    """An address from a response without its user name, password, parameters and what looks like a token."""
    try:
        # Browsers read a backslash as a slash.
        parts = urllib.parse.urlsplit(urllib.parse.urljoin(base, address.replace("\\", "/")))
        # What is no port fails here. It can be a password without its `@`. A policy can have a `*` for all ports.
        if (parts.scheme and not parts.netloc) or (not parts.netloc.endswith(":*") and parts.port == 0):
            return "a malformed address"
        return parts._replace(netloc=parts.netloc.rpartition("@")[2], path=_shown_path(parts.path), query="", fragment="").geturl()
    except ValueError:
        return "a malformed address"


def _shown_location(exchange: _Exchange) -> str:
    return clean(_shown_address(exchange.location or "", exchange.path), MAX_QUOTE)


def _shown_value(value: str) -> str:
    """The value of a header as it is stored and shown. The checks read the original."""
    return ADDRESS.sub(lambda match: _shown_address(match[0]), value)


def _cookies(exchange: _Exchange) -> list[tuple[str, list[str]]]:
    """The name of each cookie, and which of the known attributes it has."""
    cookies = []
    for header in exchange.values("set-cookie"):
        pair, *attributes = header.split(";")
        name, equals, _ = pair.partition("=")
        known = {attribute.partition("=")[0].strip().lower() for attribute in attributes} & COOKIE_ATTRIBUTES
        # Without a `=` it is a value that has no name.
        cookies.append((clean(name.strip(), MAX_NAME) if equals and name.strip() else "(unnamed)", sorted(known)))
    return cookies


def _record(address: str, exchange: _Exchange, seconds: float) -> dict:
    response = exchange.response
    headers: list[dict] = []
    for name, value in response.headers[:MAX_HEADERS]:
        name = name.strip().lower()
        if name in RECORDED:
            headers.append({"name": name, "value": clean(_shown_value(value.strip()), MAX_VALUE)})
        elif any(word in name for word in SENSITIVE):
            headers.append({"name": clean(name, MAX_NAME), "value": None})
    headers += [{"name": "set-cookie", "cookie": name, "attributes": attributes} for name, attributes in _cookies(exchange)[:MAX_HEADERS]]
    if exchange.location:
        headers.append({"name": "location", "value": _shown_location(exchange)})
    return {
        "method": "GET",
        "address": address,
        "status": response.status,
        "headers": headers,
        "bytes": len(response.body),
        "truncated": response.truncated,
        "seconds": round(seconds, 3),
        "error": clean(response.error, MAX_QUOTE) if response.error else None,
    }


def _destination(site: _Site, exchange: _Exchange) -> tuple[str, int, str]:
    """The scheme, port and path with parameters a redirect leads to. A ValueError says why it is not followed."""
    base = _origin(exchange.scheme, site.host, exchange.port) + exchange.path
    location = exchange.location or ""
    if len(location) > MAX_URL:
        raise ValueError("its address is too long")
    try:
        joined = urllib.parse.urljoin(base, location)
    except ValueError:
        raise ValueError("its address is malformed") from None
    parts = _parse(joined)
    if _host(parts) != site.host:
        raise ValueError("it leads to another host, which needs a check of its own")
    port = parts.port or PORTS[parts.scheme]
    if port != (PORTS[parts.scheme] if site.on_default_port else site.port):
        raise ValueError("it leads to another port, which needs a check of its own")
    # As the site sent them, except for characters that cannot be in a request, which browsers encode too.
    path = urllib.parse.quote(parts.path or "/", safe="/%:@!$&'()*+,;=~", encoding="latin-1", errors="replace")
    if parts.query:
        path += "?" + urllib.parse.quote(parts.query, safe="/%:@!$&'()*+,;=~?[]{}|^`\\", encoding="latin-1", errors="replace")
    return parts.scheme, port, path


def _front_page(site: _Site) -> None:
    following = (site.scheme, site.port, "/")
    while exchange := site.visit(*following):
        site.chain.append(exchange)
        if not exchange.location:
            return
        try:
            following = _destination(site, exchange)
            if any(following == (known.scheme, known.port, known.path) for known in site.chain):
                raise ValueError("it leads back to an address already requested")
            if len(site.chain) > MAX_HOPS:
                raise ValueError(f"the limit is {MAX_HOPS} redirects")
        except ValueError as err:
            site.errors.append(f"The redirect to {_shown_location(exchange)} was not followed: {err}")
            return


def _visit_all(site: _Site) -> None:
    _front_page(site)
    other = "http" if site.scheme == "https" else "https"
    # A redirect can have led there already, which answers the question.
    site.other = next((exchange for exchange in site.chain if exchange.scheme == other), None)
    if not site.other and site.on_default_port:
        site.other = site.visit(other, PORTS[other], "/")
    if page := site.page:
        site.security_txt = site.visit(page.scheme, page.port, "/.well-known/security.txt")
    if site.not_served and page is site.chain[-1] and not page.location:
        checked = "only checked for debug details" if page.failed else "not checked"
        site.errors.append(
            f"{site.not_served[0].upper()}{site.not_served[1:]}, so it was {checked}. The site, or the platform in front of it, may be refusing automated clients. "
            f"The owner of the site can allow the user agent {USER_AGENT} in the firewall settings of the platform to have the front page checked."
        )


# The checks. Each gives what it observed when there is a problem, and "" when there is none.


class _NotChecked(Exception):
    """Why a check cannot tell."""


def _quote(name: str, value: str) -> str:
    return f'"{clean(f"{name}: {_shown_value(value)}", MAX_QUOTE)}"'


def _listed(names: list[str]) -> str:
    names = list(dict.fromkeys(names))
    more = f" and {len(names) - MAX_NAMES} more" if len(names) > MAX_NAMES else ""
    return ", ".join(names[:MAX_NAMES]) + more


def _front(site: _Site) -> _Exchange:
    """The front page, for the checks of what is in it."""
    if site.not_served:
        raise _NotChecked(site.not_served)
    return site.chain[-1]


def _judged(site: _Site) -> _Exchange:
    """The page for the checks of response headers: the front page, or the fallback when that was not served."""
    return site.fallback or _front(site)


def _html(page: _Exchange) -> _Exchange:
    types = page.values("content-type")
    if types and "html" not in types[0].lower():
        raise _NotChecked("the front page is not HTML")
    return page


def _text(page: _Exchange) -> str:
    if page.text is None:
        raise _NotChecked("the front page is compressed, which was not asked for")
    return page.text


def _found(page: _Exchange, observed: str) -> str:
    """What a check of a body found. When that is nothing, the body has to be complete, up to the limit."""
    if not observed and page.response.error:
        raise _NotChecked(f"the front page was not read to its end: {clean(page.response.error, MAX_QUOTE)}")
    return observed


def _plain_http(site: _Site) -> str:
    page = site.page
    if site.scheme == "https" and (not page or page.scheme == "https"):
        if not page and not site.tls and not (site.other and site.other.response.status):
            raise _NotChecked("the site gave no answer")
        if not site.other and not site.on_default_port:
            raise _NotChecked(DEFAULT_PORTS_ONLY)
        page = site.other
        if page and not page.response.status:
            if page.response.refused:
                return ""
            raise _NotChecked(f"the request over plain http failed: {clean(page.response.error or 'no answer', MAX_QUOTE)}")
    if not page:
        raise _NotChecked("the site was not asked over plain http, or gave no answer")
    if page.scheme == "https":
        return ""
    if page.location:
        # A redirect to http can still end at https.
        if page.location.lower().startswith("https://"):
            return ""
        raise _NotChecked("plain http redirects to an address that was not followed")
    if page.response.status != 200:
        raise _NotChecked(f"plain http answered with status {page.response.status}")
    return f"{_origin(page.scheme, site.host, page.port)} answered with status {page.response.status} and did not redirect to https."


def _no_https(site: _Site) -> str:
    attempts = [exchange.response for exchange in site.exchanges if exchange.scheme == "https"]
    if any(response.tls or response.status for response in attempts):
        return ""
    if not attempts and not site.on_default_port:
        raise _NotChecked(DEFAULT_PORTS_ONLY)
    if not attempts or not any(exchange.response.status for exchange in site.exchanges):
        raise _NotChecked("the site was not asked over https, or gave no answer at all")
    return f"The site answers over http, but a https connection failed: {clean(attempts[0].error or 'no answer', MAX_QUOTE)}."


def _tls(site: _Site) -> dict:
    if not site.tls:
        raise _NotChecked("there was no https connection" if site.on_default_port or site.scheme == "https" else DEFAULT_PORTS_ONLY)
    return site.tls


def _untrusted_certificate(site: _Site) -> str:
    tls = _tls(site)
    if tls["verified"] is None:
        raise _NotChecked("the https connection failed before the certificate was checked")
    if tls["reason"] == EXPIRED:
        raise _NotChecked("the certificate has expired, which is reported on its own")
    return "" if tls["verified"] else f"The certificate was not accepted ({tls['reason']}), {NOT_ACCEPTED}."


def _days_left(site: _Site) -> float:
    not_after = _tls(site)["not_after"]
    if not not_after:
        raise _NotChecked("the certificate has a date that this computer cannot convert" if _tls(site)["verified"] else "the dates of the certificate are not known")
    return (datetime.fromisoformat(not_after) - site.now).total_seconds() / 86400


def _expired_certificate(site: _Site) -> str:
    if _tls(site)["reason"] == EXPIRED:
        return f"The certificate has expired, {NOT_ACCEPTED}."
    return f"The certificate expired on {_tls(site)['not_after'][:10]}." if _days_left(site) < 0 else ""


def _expiring_certificate(site: _Site) -> str:
    days = _days_left(site)
    if days < 0:
        raise _NotChecked("the certificate has expired already")
    return f"The certificate expires on {_tls(site)['not_after'][:10]}, in {int(days)} days." if days < EXPIRY_DAYS else ""


def _old_tls(site: _Site) -> str:
    protocol = _tls(site)["protocol"]
    if not protocol:
        raise _NotChecked("the https connection failed, so its protocol version is not known")
    return f"The connection got the protocol version {clean(protocol, MAX_NAME)}." if protocol in OLD_PROTOCOLS else ""


def _hsts(site: _Site) -> list[str]:
    page = _judged(site)
    if page.scheme != "https":
        raise _NotChecked("the page was not served over https")
    return page.values("strict-transport-security")


def _no_hsts(site: _Site) -> str:
    return "" if _hsts(site) else "The https response has no Strict-Transport-Security header."


def _short_hsts(site: _Site) -> str:
    headers = _hsts(site)
    if not headers:
        raise _NotChecked("there is no Strict-Transport-Security header")
    # Browsers use the first header.
    directives = [directive.partition("=") for directive in headers[0].split(";")]
    ages = [value.strip().strip('"') for name, _, value in directives if name.strip().lower() == "max-age"]
    age = ages[0] if ages else ""
    # Python refuses to read very long numbers.
    if age.isascii() and age.isdigit() and (len(age) > 20 or int(age) >= MIN_HSTS_SECONDS):
        return ""
    return f"The site sent {_quote('Strict-Transport-Security', headers[0])}, which has no max-age of at least {MIN_HSTS_SECONDS} seconds."


def _policies(page: _Exchange) -> list[dict[str, list[str]]]:
    """The directives of each Content-Security-Policy. A header can hold several, with commas between them."""
    policies = []
    for policy in ",".join(page.values("content-security-policy")).split(","):
        directives: dict[str, list[str]] = {}
        for name, *sources in filter(None, (directive.lower().split() for directive in policy.split(";"))):
            directives.setdefault(name, sources)
        if directives:
            policies.append(directives)
    return policies


def _no_csp(site: _Site) -> str:
    return "" if _policies(_html(_judged(site))) else "The page has no Content-Security-Policy header."


def _script_gaps(policy: dict[str, list[str]]) -> set[str]:
    """What a policy allows scripts to do that it should not."""
    lists = [policy[name] for name in ("script-src", "script-src-elem", "script-src-attr") if name in policy]
    if "script-src" not in policy and "default-src" in policy:
        lists.append(policy["default-src"])
    if not lists:
        return {"inline scripts", "eval", "scripts from any address"}
    gaps = set()
    for sources in lists:
        strict = "'strict-dynamic'" in sources
        # Next to these, browsers ignore 'unsafe-inline', which is there for old ones only.
        if "'unsafe-inline'" in sources and not strict and not any(source.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for source in sources):
            gaps.add("inline scripts")
        if "'unsafe-eval'" in sources:
            gaps.add("eval")
        if "*" in sources and not strict:
            gaps.add("scripts from any address")
    return gaps


def _weak_csp(site: _Site) -> str:
    page = _html(_judged(site))
    policies = _policies(page)
    if not policies:
        raise _NotChecked("there is no Content-Security-Policy header")
    # A script has to pass all policies.
    gaps = set.intersection(*map(_script_gaps, policies))
    return f"The policy allows {' and '.join(sorted(gaps))}: {_quote('Content-Security-Policy', ', '.join(page.values('content-security-policy')))}." if gaps else ""


def _framable(site: _Site) -> str:
    page = _html(_judged(site))
    options = page.values("x-frame-options")
    if any(option.lower() in ("deny", "sameorigin") for option in options) or any("frame-ancestors" in policy for policy in _policies(page)):
        return ""
    got = f"The page sends {_quote('X-Frame-Options', options[0])}, which browsers ignore," if options else "The page has no X-Frame-Options header"
    return f"{got} and no frame-ancestors directive."


def _sniffable(site: _Site) -> str:
    options = _html(_judged(site)).values("x-content-type-options")
    if options and options[0].partition(",")[0].strip().lower() == "nosniff":
        return ""
    return f"The page sends {_quote('X-Content-Type-Options', options[0])}." if options else "The page has no X-Content-Type-Options header."


def _no_referrer_policy(site: _Site) -> str:
    return "" if _html(_judged(site)).values("referrer-policy") else "The page has no Referrer-Policy header."


def _open_cors(site: _Site) -> str:
    page = _html(_judged(site))
    if "*" in page.values("access-control-allow-origin") and "true" in map(str.lower, page.values("access-control-allow-credentials")):
        return 'The page sends "Access-Control-Allow-Origin: *" together with "Access-Control-Allow-Credentials: true".'
    return ""


def _is_session(name: str) -> bool:
    name = name.lower()
    return any(word in name for word in SESSION_COOKIE) and not any(word in name for word in SCRIPT_COOKIE)


def _cookies_without(attribute: str, wanted: Callable[[_Exchange, str], bool]) -> Callable[[_Site], str]:
    def test(site: _Site) -> str:
        _front(site)
        if attribute == "Secure" and not any(page.scheme == "https" for page in site.chain):
            raise _NotChecked("the front page was not served over https")
        names = [name for page in site.chain for name, attributes in _cookies(page) if attribute.lower() not in attributes and wanted(page, name)]
        return f"The front page sets cookies without {attribute}: {_listed(names)}." if names else ""

    return test


def _versions(site: _Site) -> str:
    page = _judged(site)
    found = [_quote(name, value) for name in VERSION_HEADERS for value in page.values(name.lower()) if VERSION.search(value)]
    return f"The site sent {_listed(found)}." if found else ""


def _directory_listing(site: _Site) -> str:
    page = _front(site)
    return _found(page, 'The title of the front page starts with "Index of /".' if TITLE.search(_text(page)) else "")


def _debug_page(site: _Site) -> str:
    # Frameworks send these pages with an error status, for which no other check looks at the front page.
    last = site.chain[-1] if site.chain else None
    text = _text(last if last and last.failed else _front(site))
    for framework, marker in DEBUG_MARKERS:
        if marker in text:
            return f"The front page is an error page of {framework} with details for developers."
    # An error page without them says nothing about the front page.
    return _found(_front(site), "")


def _mixed_content(site: _Site) -> str:
    page = _html(_front(site))
    if page.scheme != "https":
        raise _NotChecked("the front page was not served over https")
    first, *rest = _text(page).split("<!--")
    hosts = []
    for tag in RESOURCE_TAG.finditer(first + "".join(part.partition("-->")[2] for part in rest)):
        source = PLAIN_SOURCE.search(tag[2])
        if source and (tag[1].lower() != "link" or "stylesheet" in tag[2].lower()):
            hosts.append(f"{tag[1].lower()} from http://{clean(source[1], MAX_NAME)}")
    return _found(page, f"The https front page refers to {_listed(hosts)}." if hosts else "")


def _no_contact(site: _Site) -> str:
    answer = site.security_txt
    if not answer or not answer.response.status:
        raise _NotChecked("security.txt was not requested or gave no answer")
    if answer.location:
        raise _NotChecked("security.txt redirects to another address, which was not followed")
    if answer.response.status in REFUSALS:
        raise _NotChecked(f"security.txt answered with status {answer.response.status}")
    if answer.text is None:
        raise _NotChecked("security.txt is compressed, which was not asked for")
    if answer.response.status == 200 and CONTACT.search(answer.text):
        return ""
    if answer.response.status == 200 and answer.response.error:
        raise _NotChecked(f"security.txt was not read to its end: {clean(answer.response.error, MAX_QUOTE)}")
    part = f" in its first {FIRST_PART}" if answer.partial else ""
    return f"/.well-known/security.txt answered with status {answer.response.status} and no Contact: line{part}."


@dataclass(frozen=True, slots=True)
class Check:
    rule: str
    severity: str
    title: str
    # What is true when nothing was found.
    passed: str
    test: Callable[[_Site], str]
    advice: str
    # Whether it is about response headers only, so that the fallback page will do.
    headers: bool = False
    # Whether it is about the body of the front page.
    body: bool = False


CHECKS = (
    Check("OC-WEB-PLAIN-HTTP", "major", "Site is served over plain http", "Plain http is redirected to https or not served", _plain_http,
          "Anyone on the network path can read and change what goes over plain http. Redirect every http address to https."),
    Check("OC-WEB-NO-HTTPS", "major", "Site is not available over https", "The site is available over https", _no_https,
          "Without it nothing protects the traffic of visitors. Install a certificate and serve the site over https."),
    Check("OC-WEB-CERT-INVALID", "major", "Certificate is not valid", "The certificate is trusted and matches the host", _untrusted_certificate,
          "Browsers warn visitors away, and those who go on cannot tell the site from an impostor. Install a certificate for this host name from a public authority, with its intermediate certificates."),
    Check("OC-WEB-CERT-EXPIRED", "major", "Certificate has expired", "The certificate has not expired", _expired_certificate,
          "Browsers refuse to open the site without a warning. Renew the certificate and automate its renewal."),
    Check("OC-WEB-CERT-EXPIRING", "minor", "Certificate expires soon", f"The certificate is valid for at least {EXPIRY_DAYS} days", _expiring_certificate,
          "After that day browsers warn visitors away. Renew it now, and check that automatic renewal works."),
    Check("OC-WEB-TLS-OLD", "major", "TLS version is outdated", "The connection uses TLS 1.2 or later", _old_tls,
          "Versions before TLS 1.2 have known weaknesses and browsers no longer accept them. Enable TLS 1.2 and 1.3, and disable the older ones."),
    Check("OC-WEB-HSTS-MISSING", "minor", "No Strict-Transport-Security header", "Strict-Transport-Security is set", _no_hsts,
          'Browsers may then make their first request over plain http, which can be intercepted. Send "Strict-Transport-Security: max-age=31536000" once all of the site works over https.', headers=True),
    Check("OC-WEB-HSTS-SHORT", "minor", "Strict-Transport-Security period is short", "Strict-Transport-Security lasts at least 180 days", _short_hsts,
          'Browsers soon forget to use https only. Set "max-age=31536000", which is one year.', headers=True),
    Check("OC-WEB-CSP-MISSING", "minor", "No Content-Security-Policy header", "Content-Security-Policy is set", _no_csp,
          "The browser then runs any script that an attacker manages to put in a page. Start with \"default-src 'self'\" and add the sources the site needs.", headers=True),
    Check("OC-WEB-CSP-WEAK", "minor", "Content-Security-Policy allows unsafe scripts", "Content-Security-Policy restricts scripts", _weak_csp,
          "That gives up most of the protection against injected scripts. List the script sources the site needs in script-src, and use nonces or hashes for inline scripts.", headers=True),
    Check("OC-WEB-CLICKJACKING", "minor", "No protection against framing", "Other sites cannot frame the page", _framable,
          "Another site can show this one in a hidden frame and trick visitors into clicking in it. Send \"Content-Security-Policy: frame-ancestors 'self'\" or \"X-Frame-Options: SAMEORIGIN\".", headers=True),
    Check("OC-WEB-NOSNIFF", "minor", "No X-Content-Type-Options: nosniff", "X-Content-Type-Options is nosniff", _sniffable,
          'Browsers may then guess the type of a file, and run an upload as a script. Send "X-Content-Type-Options: nosniff" with every response.', headers=True),
    Check("OC-WEB-REFERRER-POLICY", "minor", "No Referrer-Policy header", "Referrer-Policy is set", _no_referrer_policy,
          'What other sites learn about the addresses of your pages is then up to the browser. Send "Referrer-Policy: strict-origin-when-cross-origin" or a stricter one.', headers=True),
    Check("OC-WEB-CORS", "major", "Cross-origin access is open to all sites with credentials", "Cross-origin access with credentials is not open to all sites", _open_cors,
          "Browsers refuse this combination, but it shows that any site is meant to read responses for a logged-in visitor. Name the origins that need access, or leave out the credentials header.", headers=True),
    Check("OC-WEB-COOKIE-SECURE", "minor", "Cookie without Secure", "All cookies are Secure", _cookies_without("Secure", lambda page, _: page.scheme == "https"),
          "The browser also sends such a cookie over plain http, where it can be read. Add the Secure attribute."),
    Check("OC-WEB-COOKIE-HTTPONLY", "major", "Session cookie without HttpOnly", "Session cookies are HttpOnly",
          _cookies_without("HttpOnly", lambda _, name: _is_session(name)),
          "By their names these look like session or authentication cookies, and an injected script can read them. Add the HttpOnly attribute, unless the scripts of the site have to read the cookie."),
    Check("OC-WEB-COOKIE-SAMESITE", "minor", "Cookie without SameSite", "All cookies have SameSite", _cookies_without("SameSite", lambda *_: True),
          'Browsers differ in whether they send such a cookie with requests from other sites, which allows forged requests. Add "SameSite=Lax" or "SameSite=Strict".'),
    Check("OC-WEB-VERSION-DISCLOSED", "minor", "Response headers disclose software versions", "Response headers disclose no software versions", _versions,
          "A version number tells attackers which known weaknesses to try. Remove the header or leave the version out of it.", headers=True),
    Check("OC-WEB-DIRECTORY-LISTING", "major", "Front page is a directory listing", "The front page is not a directory listing", _directory_listing,
          "It shows every file in the folder to anyone, including those that no page links to. Turn off directory listings in the web server and add an index page.", body=True),
    Check("OC-WEB-DEBUG-PAGE", "major", "Front page is a debug or error page", "The front page shows no debug details", _debug_page,
          "Such pages disclose code, paths and settings. Turn off debug mode in production and show a plain error page.", body=True),
    Check("OC-WEB-MIXED-CONTENT", "minor", "Page loads resources over plain http", "The page loads no scripts, stylesheets or frames over plain http", _mixed_content,
          "Browsers block these or let others on the network change them. Use https addresses.", body=True),
    Check("OC-WEB-SECURITY-TXT", "minor", "No security.txt with a contact", "security.txt has a contact", _no_contact,
          'People who find a weakness then do not know whom to tell. Publish the file with a "Contact:" and an "Expires:" line, as in RFC 9116.'),
)  # fmt: skip


def check_site(url: str, confirmed: bool, transport: Transport | None = None, now: datetime | None = None) -> dict:
    """Report the weaknesses that the front page of a web site shows, with at most MAX_REQUESTS plain requests.

    `confirmed` is the statement of the user that the site is theirs, or that they may test it. `now`, with a time zone,
    is the time that certificates are compared with.
    """
    if confirmed is not True:
        return _refused("Confirmation is required that you own this site or are authorised to test it")
    try:
        parts = _parse(url)
        host = _host(parts)
    except ValueError as err:
        return _refused(f"The site was not checked: {err}")
    port = parts.port or PORTS[parts.scheme]
    site = _Site(parts.scheme, host, port, transport or _Network(), now or datetime.now(timezone.utc))
    _visit_all(site)

    origin = _origin(site.scheme, host, port)
    status = site.chain[-1].response.status if site.chain else None
    partial = bool(site.chain) and site.chain[-1].partial
    findings, not_checked = [], []
    for check in CHECKS:
        try:
            observed = check.test(site)
        except _NotChecked as reason:
            not_checked.append({"rule": check.rule, "title": check.title, "reason": str(reason)})
            continue
        if observed:
            note = f" This was {_fallback_note(status, site.fallback.response.status)}." if check.headers and site.fallback else f" This check {PARTIAL_NOTE}." if check.body and partial else ""
            findings.append({
                "file": origin,
                "line": 1,
                "severity": check.severity,
                "category": "security",
                "title": check.title,
                "body": f"{observed} {check.advice}{note}",
                "rule": check.rule,
            })  # fmt: skip
    target = {
        "origin": origin, "scheme": site.scheme, "host": host, "port": port, "tls": site.tls, "front_status": status,
        "evaluated_on": "fallback" if site.fallback else None if site.not_served else "front", "not_checked": not_checked, **({"partial_body": True} if partial else {}),
        **({"fallback_status": site.fallback.response.status} if site.fallback else {}),
    }  # fmt: skip
    return {"target": target, "requests": site.requests, "findings": findings, "errors": site.errors}


def _fallback_note(status: int | None, fallback_status: int) -> str:
    why = f"was refused (status {status})" if status and status >= 400 else "was not served"
    page = "the site's not-found page" if fallback_status == 404 else f"the page at /.well-known/security.txt (status {fallback_status})"
    return f"evaluated on {page}, because the front page {why}"


def _refused(error: str) -> dict:
    return {"target": {}, "requests": [], "findings": [], "errors": [error]}


def summarise_site(result: dict) -> dict:
    """The number of findings by severity, and the checks that found nothing and those that could not be made."""
    target = result["target"]
    severities = [finding["severity"] for finding in result["findings"]]
    not_checked = target.get("not_checked", [{"rule": check.rule, "title": check.title, "reason": "the site was not checked"} for check in CHECKS])
    others = {entry["rule"] for entry in [*result["findings"], *not_checked]}
    note = f" ({_fallback_note(target['front_status'], target['fallback_status'])})" if target.get("evaluated_on") == "fallback" else ""
    partial = f" ({PARTIAL_NOTE})" if target.get("partial_body") else ""
    return {
        "counts": {severity: severities.count(severity) for severity in ("critical", "major", "minor")},
        "passed": [{"rule": check.rule, "title": check.passed + (note if check.headers else partial if check.body else "")} for check in CHECKS if check.rule not in others],
        "not_checked": not_checked,
    }
