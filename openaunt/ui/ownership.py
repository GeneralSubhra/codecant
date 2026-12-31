"""Whether the user controls a web site: a line that only its owner can publish, in the DNS or on the site itself."""

import contextlib
import math
import secrets
import threading
import time
from collections.abc import Callable, Iterator

from .. import dast, legacy, recon
from .repo import HttpError

TXT_NAME = "_openaunt-verify"
FILE = "/.well-known/openaunt-verify.txt"
PREFIX = "openaunt-verify="
# Those that count, the new ones first. A record or a file from before the tool was renamed stays a proof.
TXT_NAMES = (TXT_NAME, legacy.TXT_NAME)
FILES = (FILE, legacy.PROOF_FILE)
PREFIXES = (PREFIX, legacy.PROOF_PREFIX)
# Of the file, which has one short line.
MAX_PROOF = 4 * 1024
# Of one verification, in seconds, and between the end of one and the start of the next of the same target.
DEADLINE = 60
VERIFY_PAUSE = 10
LOOKUP_FAILED = "the lookup failed"
LOOKUPS_TOO_SLOW = "the lookups took too long"
# The answers about the file that show that it is not there. After any other the proof can still be there.
NOT_FOUND = "file not found"
MISMATCH = "value mismatch"
# The user's own machine, which needs no proof.
LOOPBACK = dast.LOOPBACK

# The ids of the targets that are being verified, and when the last verification of others ended.
_lock = threading.Lock()
_running: set[str] = set()
_ended: dict[str, float] = {}

# Gives the values of the TXT records with a name, and raises when it cannot tell.
Txt = Callable[[str], list[str]]


def look_up_txt(name: str) -> list[str]:
    """Asks the DNS-over-HTTPS service in recon.DNS_SERVICE."""
    answer = recon._dns_over(recon._Service("application/dns-json", recon.MAX_DNS_BODY))(name, "TXT", recon.DNS_TIMEOUT)
    # Raises when the answer cannot be used. Its values are made safe to show, so they are not exactly what was published.
    recon._records(answer, "TXT")
    # The answer follows a CNAME, and has the records of the name that this leads to. Those are of someone else.
    asked = name.lower().removesuffix(".")
    rows = [row for row in answer.get("Answer") or [] if isinstance(row, dict) and row.get("type") == recon.RECORD_TYPES["TXT"] and str(row.get("name")).lower().removesuffix(".") == asked]
    return [recon._unquoted(row["data"]) for row in rows[: recon.MAX_RECORDS] if isinstance(row.get("data"), str)]


def _domains(host: str) -> list[str]:
    """The host and the domains above it that can have the record, the host first. None for an address or a name of a local network."""
    labels = host.rstrip(".").split(".")
    if not recon.TOP_LEVEL.fullmatch(labels[-1]):
        return []
    found = [".".join(labels[i:]) for i in range(len(labels) - 1)]
    # Some domains give a name to anyone, so a record there says nothing about the names below.
    return [name for i, name in enumerate(found) if i == 0 or not (name in recon.SHARED or recon.SHARED_COUNTRY.fullmatch(name))]


def to_publish(target: dict) -> dict:
    """What the owner has to publish: one of `dns`, None where that is not possible, and `file`."""
    line = PREFIX + target["token"]
    names = [f"{TXT_NAME}.{domain}" for domain in _domains(target["host"])]
    return {"dns": {"type": "TXT", "names": names, "value": line} if names else None, "file": {"url": target["origin"] + FILE, "path": FILE, "content": line}}


def record_names(target: dict) -> list[str]:
    """Where a DNS record can prove the ownership: at the host and the domains above it, the host first, and at each under both names."""
    return [f"{name}.{domain}" for domain in _domains(target["host"]) for name in TXT_NAMES]


def _is_line(found: bytes, token: str) -> bool:
    """Whether this is one of the two lines and nothing else, apart from one line ending."""
    # As bytes: with other than ASCII text the comparison raises.
    found = found.removesuffix(b"\n").removesuffix(b"\r")
    return any([secrets.compare_digest(found, (prefix + token).encode()) for prefix in PREFIXES])


def _ask_dns(target: dict, txt: Txt, end: float = math.inf) -> str | None:
    """Why there is no proof in the DNS, or None when there is. No lookup starts that could last until after `end`."""
    names = record_names(target)
    if not names:
        return "not possible for this host"
    problem, incomplete = "record not found", None
    for name in names:
        if time.monotonic() + recon.DNS_TIMEOUT > end:
            incomplete = LOOKUPS_TOO_SLOW
            break
        try:
            values = txt(name)
        except Exception:
            # The record can still be at one of the next names.
            incomplete = LOOKUP_FAILED
            continue
        if any(_is_line(value.encode("utf-8", "replace"), target["token"]) for value in values):
            return None
        if any(value.strip().startswith(PREFIXES) for value in values):
            problem = MISMATCH
    return incomplete or problem


def _ask_site(target: dict, transport: dast.Transport | None) -> str | None:
    """The same for the file, under both names."""
    problems = []
    for path in FILES:
        problem = _ask_file(target, transport, path)
        if problem is None:
            return None
        problems.append(problem)
    # The one that leaves the most open: the proof can still be there after any other answer than these two.
    return min(problems, key=lambda problem: (problem.startswith((NOT_FOUND, MISMATCH)), problem.startswith(NOT_FOUND)))


def _ask_file(target: dict, transport: dast.Transport | None, path: str) -> str | None:
    """One request, and no redirect is followed."""
    # Like the transport of a check, but it reads no more than a small file.
    transport = transport or recon._Service("text/plain", MAX_PROOF)
    try:
        response = transport(target["scheme"], target["host"], target["port"], path, dast.TIMEOUT)
    except Exception as err:
        return f"no answer, {dast._describe(err)}"
    if response.error or not response.status:
        return f"no answer, {dast.clean(response.error or 'the site sent nothing', dast.MAX_QUOTE)}"
    if response.status in dast.REDIRECTS:
        return "the site redirects to another address, which is not followed"
    if 400 <= response.status < 500:
        return f"{NOT_FOUND} (status {response.status})"
    if response.status != 200:
        return f"no usable answer (status {response.status})"
    return None if not response.truncated and len(response.body) <= MAX_PROOF and _is_line(response.body, target["token"]) else MISMATCH


@contextlib.contextmanager
def _attempt(id: str) -> Iterator[None]:
    """One verification of a target at a time, with a pause after it, so that nobody can use the dashboard to load a site."""
    with _lock:
        now = time.monotonic()
        for known in [known for known, ended in _ended.items() if now - ended >= VERIFY_PAUSE]:
            del _ended[known]
        if id in _running:
            raise HttpError(409, "a verification of this site is already running")
        if id in _ended:
            raise HttpError(429, f"the proof was looked for a moment ago; wait {math.ceil(_ended[id] + VERIFY_PAUSE - now)} second(s)")
        _running.add(id)
    try:
        yield
    finally:
        with _lock:
            _running.remove(id)
            _ended[id] = time.monotonic()


def verify(target: dict, txt: Txt | None, transport: dast.Transport | None) -> dict:
    """Look for the proof: {verified, method, reason}. This takes a few seconds, and at most DEADLINE.

    An HttpError says that it was not looked for, or not everywhere, so that an earlier proof stays as it is.
    """
    if target["host"] in LOOPBACK:
        return {"verified": True, "method": "loopback", "reason": None}
    if recon._is_internal(target["host"].removesuffix(".")):
        return {"verified": False, "method": None, "reason": "the name is reserved or internal, and only public sites and this computer (localhost) are supported"}
    with _attempt(target["id"]):
        # The rest of the time is for the files.
        dns = _ask_dns(target, txt or look_up_txt, time.monotonic() + DEADLINE - len(FILES) * dast.TIMEOUT)
        if dns is None:
            return {"verified": True, "method": "dns", "reason": None}
        file = _ask_site(target, transport)
    if file is None:
        return {"verified": True, "method": "file", "reason": None}
    inconclusive = dns in (LOOKUP_FAILED, LOOKUPS_TOO_SLOW) or not file.startswith((NOT_FOUND, MISMATCH))
    if inconclusive and target["verification"]["verified"]:
        # Not at the top, because the server imports this module.
        from .server import VERIFIED_DAYS, _is_recent

        recent = _is_recent(target["verification"], target["host"])
        effect = f"which allows checks until it is {VERIFIED_DAYS} days old" if recent else "but no check can start now"
        raise HttpError(503, f"the search for the proof of ownership could not be completed. The earlier proof is kept, {effect}. DNS record: {dns}. File: {file}. Try again later")
    return {"verified": False, "method": None, "reason": f"DNS record: {dns}. File: {file}."}
