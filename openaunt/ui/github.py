import base64
import contextlib
import math
import os
import re
import secrets
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import dataclass, field
from typing import Any, NamedTuple
from urllib.parse import urlencode

from .. import legacy
from ..gitdiff import SETTINGS, STOP_SECONDS, GitError, find_program, git, git_environment, stop_tree
from ..scanners.complexity import clean
from .repo import HEADS, MAX_NAME, MAX_REF, HttpError
from .store import iso_date, now_ms, parse_json

# The project's OAuth app. Public by design: the device flow has no client secret.
CLIENT_ID = "Ov23liZBOJTijeETx9ux"
WEB_URL = "https://github.com"
TIMEOUT = 15
GH_TIMEOUT = 10
MAX_RESPONSE = 10 * 1024 * 1024
# Enough for the names of about 20,000 branches.
MAX_OUTPUT = 2 * 1024 * 1024
PAGE_SIZE = 100
# ponytail: 1,000 repositories, all read before the first is shown. Page through them in the browser if that is too few.
MAX_PAGES = 10
CACHE_MS = 5 * 60_000
PULLS_CACHE_MS = 60_000
# Without a sign-in GitHub allows about 60 requests an hour.
PULLS_CACHE_ANONYMOUS_MS = 5 * 60_000
# How many repositories one refresh of the board asks GitHub about, and how long that counts as the same refresh: the page repeats it every 20 seconds.
# ponytail: the others have to wait for the next refreshes, while the answers of these are kept. Ask for several repositories in one GraphQL request if people have more.
MAX_PULLS_ASKED = 20
PULLS_REFRESH_MS = 15_000
# How long a rate limit is taken to last when GitHub does not say so, which is what it advises, and at most.
LIMIT_SECONDS = 60
MAX_LIMIT_SECONDS = 60 * 60
# Of the numbers about reviews.
SAMPLE_SIZE = 12
MAX_TITLE = 300
REDIRECT_MS = 10 * 60_000
GIT_TIMEOUT = 10 * 60
# For the list of the branches of a repository: how long git can take, how long the answer is kept, and how long also when the user asks for it again.
LIST_TIMEOUT = 30
BRANCHES_CACHE_MS = 2 * 60_000
BRANCHES_REFRESH_MS = 10_000
EXPIRED = "The code expired before it was entered on GitHub."

# For every git command in the dashboard's copies of GitHub repositories, whose content anyone can have written.
GIT_SETTINGS = [
    *SETTINGS,
    # Empties the list of helpers, so that the user's stored credentials are neither used nor changed.
    "-c", "credential.helper=",
    "-c", "core.symlinks=false",
    "-c", "core.hooksPath=/dev/null",
    "-c", "protocol.file.allow=never",
    # As in _fetch(): the token must not follow a redirect to another host.
    "-c", "http.followRedirects=false",
    # What is checked out is limited by .git/info/sparse-checkout, see clone.py.
    "-c", "core.sparseCheckout=true",
    "-c", "core.sparseCheckoutCone=false",
    # In the background it would hold files open that are to be deleted.
    "-c", "gc.autoDetach=false",
    "-c", "maintenance.autoDetach=false",
    # Without it git for Windows refuses paths over 260 characters, and one such file fails the whole repository.
    "-c", "core.longpaths=true",
    # For `git init`: whatever the user's own defaults are, repo.py must be able to read the copy, and GitHub to serve it.
    "-c", "init.defaultRefFormat=files",
    "-c", "init.defaultObjectFormat=sha1",
]
# Inherited variables that point git at another repository, make it log or ask for credentials, or win over the two init settings.
GIT_INHERITED = re.compile(r"GIT_(DEFAULT_HASH|DEFAULT_REF_FORMAT|DIR|WORK_TREE|INDEX_FILE|COMMON_DIR|OBJECT_DIRECTORY|ALTERNATE_OBJECT_DIRECTORIES|NAMESPACE|TRACE.*|CURL_VERBOSE|CONFIG_(COUNT|KEY_.*|VALUE_.*|PARAMETERS))", re.I)

# `fetch(method, url, headers, body)` returns the status, the headers and the body of the answer.
Fetch = Callable[[str, str, dict, "bytes | None"], "tuple[int, Any, bytes]"]
# `run(command, cwd, env, timeout)` returns the exit code and what the program wrote to stdout and stderr.
Run = Callable[..., "tuple[int, str, str]"]


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    def http_error_302(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> None:
        fp.close()
        raise OSError("a redirect")

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _fetch(method: str, url: str, headers: dict, body: bytes | None) -> tuple[int, Any, bytes]:
    """One request. Follows no redirect, and uses no proxy, as JavaScript's fetch: one for http: would see the token."""
    answer = Future()

    def ask() -> None:
        try:
            opener = urllib.request.build_opener(_RefuseRedirects, urllib.request.ProxyHandler({}))
            request = urllib.request.Request(url, data=body, headers=headers, method=method)
            try:
                response = opener.open(request, timeout=TIMEOUT)
            except urllib.error.HTTPError as err:
                response = err
            with response:
                answer.set_result((response.status, response.headers, response.read(MAX_RESPONSE + 1)))
        except BaseException as err:
            answer.set_exception(err)

    # ponytail: urllib's own limit starts again with each packet, so the whole request is waited for from here. One that
    # goes on after that is left behind, until GitHub stops sending or the answer is too large.
    threading.Thread(target=ask, daemon=True).start()
    return answer.result(TIMEOUT)


# The programs that run now. See stop_programs().
_programs = set()


def _run(command: list[str], *, cwd: str | None = None, env: dict | None = None, timeout: float) -> tuple[int, str, str]:
    # No window of its own, which a program for the terminal gets when the dashboard was started without one.
    flags = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {"start_new_session": True}
    process = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, **flags)
    _programs.add(process)
    outputs = bytearray(), bytearray()

    def read(pipe: Any, output: bytearray) -> None:
        with pipe:
            while chunk := pipe.read(1 << 16):
                # The rest is thrown away.
                output += chunk[: MAX_OUTPUT - len(output)]

    readers = [threading.Thread(target=read, args=pair, daemon=True) for pair in zip((process.stdout, process.stderr), outputs)]
    try:
        for reader in readers:
            reader.start()
        process.wait(timeout)
    except BaseException:
        # With the one that downloads for git: that has the token and holds the copy.
        stop_tree(process)
        # They hold the pipes, so these end when the last of them is gone.
        for reader in readers:
            reader.join(STOP_SECONDS)
        raise
    finally:
        _programs.discard(process)
    # Not without end: a program it started can still hold the pipes.
    for reader in readers:
        reader.join(5)
    out, err = (bytes(output).decode("utf-8", "replace") for output in outputs)
    return process.returncode, out, err


def stop_programs() -> None:
    """Before the server ends at once. A download would go on without it, and hold the copy."""
    for process in list(_programs):
        stop_tree(process)


class _Redirect(NamedTuple):
    """A redirect login that waits for the browser to come back."""

    state: str
    access: str
    uri: str
    expires: int


@dataclass(eq=False, repr=False)
class _Connection:
    """The one connection to GitHub: "signedOut", "pending" or "signedIn". Replaced as a whole, so work that was started for an earlier one can tell.

    Only status() may show it: it picks the fields without secrets. The token itself goes to the API and, in the environment of one command, to git.
    ponytail: in memory only, so signing in repeats after a restart. Use the credential store of the system if that becomes a nuisance.
    """

    status: str = "signedOut"
    failure: str | None = None
    redirect: _Redirect | None = None
    # Of a sign-in with a code that is pending.
    device_code: str | None = None
    user_code: str | None = None
    verification_uri: str | None = None
    expires: int = 0
    interval: float = 0
    timer: threading.Timer | None = None
    # Of a signed-in user.
    login: str | None = None
    access: str | None = None
    source: str | None = None
    token: str | None = None
    refresh_token: str | None = None
    # Held while the refresh token is exchanged, by requests that need the new token. Never taken while `Github._lock` is held.
    renewing: threading.Lock = field(default_factory=threading.Lock)
    repos: list | None = None
    repos_at: int = 0
    # The time of the request and its answer, a Future, by repository. Requests that come together share it.
    pulls: dict = field(default_factory=dict)
    # When the requests of the last refresh were made, and the last one about each repository, also when it failed.
    pulls_asked: list = field(default_factory=list)
    pulls_asked_about: dict = field(default_factory=dict)
    # As `pulls`, for review_sample().
    samples: dict = field(default_factory=dict)
    # As `pulls`, for branches().
    branches: dict = field(default_factory=dict)
    # When GitHub's rate limit ends, once it was reached. See _read().
    limited_until: int = 0


class _Answer(NamedTuple):
    status: int
    # With names in lower case.
    headers: dict
    # None when it is not JSON. The callers check what they need.
    data: Any


def _signed_out(message: str) -> HttpError:
    return HttpError(409, message, "github_signed_out")


def _failed(message: str) -> HttpError:
    return HttpError(502, message, "github_failed")


def same_text(given: str, expected: str) -> bool:
    """Compare in constant time."""
    # As bytes: compare_digest refuses text that is not ASCII.
    return secrets.compare_digest(given.encode("utf-8", "replace"), expected.encode())


def _clean_token(text: Any) -> str | None:
    """A token that is safe to put in a header. The library quotes a header value it refuses in its error."""
    match = re.fullmatch(r"\s*([\x21-\x7e]+)\s*", text) if isinstance(text, str) else None
    return match and match[1]


def is_full_name(text: Any) -> bool:
    """True for `owner/name` in the characters that GitHub allows, which are safe in an address."""
    return isinstance(text, str) and bool(re.fullmatch("[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", text)) and not {".", ".."} & set(text.split("/"))


def _is_branch(name: Any) -> bool:
    """True for a branch name that git accepts. It comes from GitHub, and goes into refspecs and commands."""
    if not isinstance(name, str) or name.startswith("-") or clean(name, MAX_REF) != name:
        return False
    try:
        git(os.getcwd(), "check-ref-format", f"refs/heads/{name}")
        return True
    except Exception:
        return False


def _field(data: Any, name: str) -> Any:
    return data.get(name) if isinstance(data, dict) else None


def _typed(data: Any, name: str, kind: type, optional: bool = False) -> Any:
    """A field of an answer from GitHub, which must be a `kind`. One that is `optional` can also be null or missing, which gives None."""
    value = _field(data, name)
    if (value is None and optional) or type(value) is kind:
        return value
    raise _failed(f"GitHub gave an unusable answer: {name} is missing or not what it should be")


def _text(data: Any, name: str, limit: int = MAX_NAME, optional: bool = False) -> str | None:
    """As _typed(), for text that is only shown."""
    value = _typed(data, name, str, optional)
    return value and clean(value, limit)


def _date(data: Any, name: str) -> str | None:
    value = _typed(data, name, str, optional=True)
    if value and not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{1,20}(Z|[+-][0-9:]{1,6})", value):
        raise _failed(f"GitHub gave an unusable answer: {name} is not a date")
    return value or None


def _web_address(data: Any, optional: bool = False) -> str | None:
    value = _typed(data, "html_url", str, optional)
    # A page can make a link of it, so never `javascript:`.
    if value is not None and not _origin_and_path(value):
        raise _failed("GitHub gave an unusable answer: html_url is not a web address")
    return value


def _to_repo(r: Any) -> dict:
    size = _field(r, "size")
    # Not above what any repository has: JSON can hold numbers that are infinite, or have hundreds of digits.
    if type(size) not in (int, float) or not 0 <= size <= 10**12 or not is_full_name(_field(r, "full_name")):
        raise _failed("GitHub gave an unusable answer about a repository")
    return {
        "fullName": r["full_name"],
        "owner": _text(_field(r, "owner"), "login"),
        "name": _text(r, "name"),
        "private": _typed(r, "private", bool),
        "fork": bool(_typed(r, "fork", bool, optional=True)),
        "archived": bool(_typed(r, "archived", bool, optional=True)),
        "language": _text(r, "language", optional=True),
        "sizeKb": size,
        "pushedAt": _date(r, "pushed_at"),
        "defaultBranch": _text(r, "default_branch", MAX_REF),
        "htmlUrl": _web_address(r),
    }


def _commit_id(text: Any) -> str | None:
    """A full commit id from GitHub, or None."""
    return text if isinstance(text, str) and re.fullmatch("[0-9a-f]{40,64}", text) else None


def _to_pull(p: Any) -> dict:
    number, user, head = _typed(p, "number", int), _typed(p, "user", dict, optional=True), _field(p, "head")
    if number < 1:
        raise _failed("GitHub gave an unusable answer: number is not that of a pull request")
    return {
        "number": number,
        "title": _text(p, "title", MAX_TITLE),
        # None when the account was deleted.
        "author": _text(user, "login", optional=True),
        "baseRef": _text(_field(p, "base"), "ref", MAX_REF),
        "headRef": _text(head, "ref", MAX_REF),
        "draft": bool(_typed(p, "draft", bool, optional=True)),
        "updatedAt": _date(p, "updated_at"),
        "htmlUrl": _web_address(p, optional=True),
        "headSha": _commit_id(_field(head, "sha")),
    }


# Without a user name, which can make another host look like this one.
URL = re.compile(r"(https?)://([a-z0-9.-]+|\[[0-9a-f:.]+\])(?::([0-9]{1,5}))?(/[!-~]*)?", re.I)


def _origin_and_path(text: Any) -> tuple[str, str] | None:
    """The two parts of a plain web address, or None."""
    match = URL.fullmatch(text) if isinstance(text, str) else None
    if not match:
        return None
    scheme, host = match[1].lower(), match[2].lower()
    port = f":{int(match[3])}" if match[3] and int(match[3]) != {"http": 80, "https": 443}[scheme] else ""
    return f"{scheme}://{host}{port}", match[4] or "/"


def _base_url(name: str, fallback: str) -> str:
    """The base URL in the environment variable `name`, or `fallback`. It may have a path, as the API of GitHub Enterprise Server does."""
    origin, path = _origin_and_path(legacy.variable(name) or fallback) or ("", "")
    if not re.match(r"https://|http://(127\.0\.0\.1|localhost)(:|\Z)", origin) or re.search(r"[?#\\]", path):
        raise ValueError(f"{name} must be a plain https: URL (http: only for 127.0.0.1 and localhost)")
    return origin + path.rstrip("/")


def _find_gh() -> str | None:
    """The `gh` executable on PATH. Run by its full path: Windows would look in the working directory first."""
    try:
        return find_program("gh")
    except Exception:
        return None


def _env_token() -> str | None:
    return _clean_token(os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"))


def _number(text: str | None) -> float:
    return float(text) if text and re.fullmatch(r"[0-9]{1,15}(\.[0-9]*)?", text) else 0


def _limited_until(answer: _Answer) -> int:
    """When the rate limit ends that this answer is about, or 0. GitHub has a second one, whose answers do not always have the headers."""
    status, headers, data = answer
    message, remaining = _field(data, "message"), headers.get("x-ratelimit-remaining")
    says_so = isinstance(message, str) and re.search("rate limit|abuse detection", message, re.I)
    if status != 429 and not (status == 403 and (remaining == "0" or "retry-after" in headers or says_so)):
        return 0
    # With requests left it is the second limit, and the time is that of the first.
    reset = _number(headers.get("x-ratelimit-reset")) if remaining in (None, "0") else 0
    seconds = _number(headers.get("retry-after")) or reset - now_ms() / 1000
    return now_ms() + int(min(seconds if seconds > 0 else LIMIT_SECONDS, MAX_LIMIT_SECONDS) * 1000)


def _rate_limited(until: int) -> HttpError:
    return HttpError(429, f"GitHub's rate limit is reached; try again in {max(1, math.ceil((until - now_ms()) / 60_000))} min", "github_rate_limited")


def _data_of(answer: _Answer) -> Any:
    """The JSON of a successful answer."""
    if until := _limited_until(answer):
        raise _rate_limited(until)
    if not 200 <= answer.status <= 299:
        raise _failed(f"GitHub answered with status {answer.status}")
    return answer.data


def _scope_of(access: str) -> str:
    return "repo" if access == "private" else ""


class Github:
    """The GitHub side of the dashboard. `fetch` and `run` are replaced in tests. Raises when a URL in the environment is refused."""

    def __init__(self, fetch: Fetch = _fetch, run: Run = _run):
        self._fetch = fetch
        self._run = run
        self._client_id = CLIENT_ID if (own := legacy.variable("OPENAUNT_GITHUB_CLIENT_ID")) is None else own
        self._client_secret = (legacy.variable("OPENAUNT_GITHUB_CLIENT_SECRET") or "").strip()
        self._web_url = _base_url("OPENAUNT_GITHUB_WEB_URL", WEB_URL)
        self._api_url = _base_url("OPENAUNT_GITHUB_API_URL", "https://api.github.com")
        if bool(legacy.variable("OPENAUNT_GITHUB_WEB_URL")) != bool(legacy.variable("OPENAUNT_GITHUB_API_URL")):
            raise ValueError("set both OPENAUNT_GITHUB_WEB_URL and OPENAUNT_GITHUB_API_URL, or neither: a token for one host must not go to the other")
        self._connection = _Connection()
        # Guards which connection is the current one, and every field of a connection. Held for moments only: never while
        # GitHub or a program is waited for, and never while another lock is taken. After waiting, look again whether the connection is still the current one.
        self._lock = threading.RLock()

    def _replace(self, connection: _Connection) -> _Connection:
        with self._lock:
            if self._connection.timer:
                self._connection.timer.cancel()
            self._connection = connection
        return connection

    def sign_out(self) -> _Connection:
        return self._replace(_Connection())

    def _still_current(self, mine: _Connection) -> None:
        with self._lock:
            if self._connection is not mine:
                raise HttpError(409, "this sign-in was cancelled, or another one was started", "github_cancelled")

    def _finish(self, mine: _Connection, connection: _Connection) -> None:
        """Replace `mine` with the connection it led to, unless it was cancelled meanwhile."""
        with self._lock:
            self._still_current(mine)
            self._replace(connection)

    def _request(self, method: str, url: str, headers: dict, body: bytes | None = None) -> _Answer:
        """Every request to GitHub. Errors never quote what was sent or received."""
        try:
            status, answered, content = self._fetch(method, url, {"User-Agent": "openaunt", **headers}, body)
        except Exception:
            raise HttpError(502, "GitHub could not be reached, or answered with a redirect", "github_unreachable") from None
        if len(content) > MAX_RESPONSE:
            raise _failed("the answer from GitHub is too large")
        data = None
        with contextlib.suppress(ValueError):
            data = parse_json(content.decode("utf-8", "replace"))
        return _Answer(status, {name.lower(): value for name, value in answered.items()}, data)

    def _post_web(self, name: str, **form: str) -> _Answer:
        headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8"}
        return self._request("POST", self._web_url + name, headers, urlencode({"client_id": self._client_id, **form}).encode())

    def _get_api(self, name: str, token: str | None = None) -> _Answer:
        """The only place that sends a token as Authorization, besides fetch_into()."""
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        return self._request("GET", self._api_url + name, {**headers, **({"Authorization": f"Bearer {token}"} if token else {})})

    def _verify(self, token: str, source: str, access: str | None = None, refresh_token: str | None = None) -> _Connection:
        """The signed-in connection for a new token, once GitHub has accepted it."""
        answer = self._get_api("/user", token)
        if answer.status == 401:
            raise _signed_out("GitHub rejected this token")
        login = _field(_data_of(answer), "login")
        if not isinstance(login, str):
            raise _failed("GitHub gave no login name for this token")
        # What was granted, which can be more than was asked for when the app was authorised before. Fine-grained tokens do not have it.
        scopes = answer.headers.get("x-oauth-scopes")
        if scopes is not None:
            access = "private" if "repo" in re.split(r"[\s,]+", scopes) else "public"
        return _Connection(status="signedIn", token=token, refresh_token=refresh_token, source=source, access=access, login=clean(login, MAX_NAME))

    def status(self) -> dict:
        with self._lock:
            mine = self._connection
            shown = {
                "status": mine.status,
                "login": mine.login,
                "access": mine.access,
                "source": mine.source,
                "userCode": mine.user_code,
                "verificationUri": mine.verification_uri,
                "expiresAt": iso_date(mine.expires) if mine.expires else None,
                "failure": mine.failure,
            }
        return {
            **{name: value for name, value in shown.items() if value is not None},
            "ghAvailable": _find_gh() is not None,
            "envTokenAvailable": _env_token() is not None,
            "clientIdConfigured": self._client_id != "",
            **({"redirectLoginAvailable": True} if self._client_secret else {}),
            **({} if self._web_url == WEB_URL else {"webUrl": self._web_url}),
        }

    # Signing in

    def _need_client_id(self) -> None:
        if not self._client_id:
            raise HttpError(409, "OPENAUNT_GITHUB_CLIENT_ID is empty, so this sign-in is not available", "github_no_client_id")

    def start_redirect(self, access: str, redirect_uri: str) -> dict:
        """Begin a redirect login. GitHub sends the browser back to `redirect_uri`, which finish_redirect() handles."""
        self._need_client_id()
        if not self._client_secret:
            raise HttpError(409, "OPENAUNT_GITHUB_CLIENT_SECRET is not set, so this sign-in is not available", "github_no_client_secret")
        state = secrets.token_hex(32)
        self._replace(_Connection(redirect=_Redirect(state, access, redirect_uri, now_ms() + REDIRECT_MS)))
        query = urlencode({"client_id": self._client_id, "redirect_uri": redirect_uri, "scope": _scope_of(access), "state": state})
        return {"authorizeUrl": f"{self._web_url}/login/oauth/authorize?{query}"}

    def finish_redirect(self, query: dict) -> str | None:
        """Finish it with the query of the callback, which anyone can send. Returns an error code of the contract, or None when signed in."""
        with self._lock:
            mine = self._connection
            redirect = mine.redirect
            if not redirect or not same_text(query.get("state", ""), redirect.state):
                return "state"
            # Used up, whatever comes next.
            mine.redirect = None
        if now_ms() >= redirect.expires:
            return "expired"
        if "error" in query:
            return "denied" if query["error"] == "access_denied" else "failed"
        if not query.get("code"):
            return "failed"
        try:
            data = self._post_web("/login/oauth/access_token", client_secret=self._client_secret, code=query["code"], redirect_uri=redirect.uri).data
            token = _clean_token(_field(data, "access_token"))
            if not token:
                return "secret" if _field(data, "error") == "incorrect_client_credentials" else "failed"
            self._finish(mine, self._verify(token, "redirect", redirect.access, _clean_token(_field(data, "refresh_token"))))
        except Exception as err:
            return "unreachable" if getattr(err, "code", None) == "github_unreachable" else "failed"
        return None

    def start_device(self, access: str) -> dict:
        self._need_client_id()
        mine = self.sign_out()
        answer = self._post_web("/login/device/code", scope=_scope_of(access))
        self._still_current(mine)
        # Any other status, such as the 404 for an unknown client ID, comes without the fields and is explained below.
        data = _data_of(answer) if answer.status in (403, 429) else answer.data
        device_code, user_code, uri, seconds, interval = (_field(data, name) for name in ("device_code", "user_code", "verification_uri", "expires_in", "interval"))
        if not _clean_token(device_code) or not _clean_token(user_code) or not isinstance(seconds, (int, float)) or not seconds > 0:
            raise _failed("GitHub did not start the sign-in; check the client ID and that its app has Device Flow enabled")
        origin, path = _origin_and_path(uri) or (None, "")
        if origin != _origin_and_path(self._web_url)[0]:
            raise _failed("GitHub gave a sign-in address on another host, so the sign-in was stopped")
        with self._lock:
            self._still_current(mine)
            mine.status, mine.access, mine.device_code, mine.user_code, mine.verification_uri = "pending", access, device_code, user_code, origin + path
            mine.expires = now_ms() + int(min(seconds, 3600) * 1000)
            mine.interval = min(max(interval if isinstance(interval, (int, float)) and interval else 5, 1), 60)
            self._schedule(mine)
            return {"userCode": user_code, "verificationUri": mine.verification_uri, "expiresAt": iso_date(mine.expires)}

    def _schedule(self, mine: _Connection) -> None:
        """Ask again later. The caller holds the lock, and `mine` is the current connection."""
        mine.timer = threading.Timer(mine.interval, self._poll, [mine])
        mine.timer.daemon = True
        mine.timer.start()

    def _poll(self, mine: _Connection) -> None:
        """Ask once whether the user has entered the code. Handles its own errors: this is the thread of a timer, and nobody else would."""

        def stop(failure: str) -> None:
            with self._lock:
                if self._connection is mine:
                    self._replace(_Connection(failure=failure))

        try:
            self._ask_for_token(mine, stop)
        except Exception as err:
            # Its text can quote what was sent.
            print(f"openaunt: the GitHub sign-in stopped: {type(err).__name__}", file=sys.stderr, flush=True)
            stop("The sign-in could not be completed.")

    def _ask_for_token(self, mine: _Connection, stop: Callable[[str], None]) -> None:
        with self._lock:
            # Cancelled in the moment the timer went off.
            if self._connection is not mine:
                return
            expired = now_ms() >= mine.expires
        if expired:
            return stop(EXPIRED)
        data = None
        # Offline for a moment. Asked again until the code expires.
        with contextlib.suppress(HttpError):
            data = self._post_web("/login/oauth/access_token", device_code=mine.device_code, grant_type="urn:ietf:params:oauth:grant-type:device_code").data
        token = _clean_token(_field(data, "access_token"))
        if token:
            try:
                self._still_current(mine)
                self._finish(mine, self._verify(token, "device", mine.access, _clean_token(_field(data, "refresh_token"))))
            except Exception as err:
                stop(f"The sign-in could not be completed: {err}.")
            return
        error = _field(data, "error")
        if error == "expired_token":
            return stop(EXPIRED)
        if error == "access_denied":
            return stop("The sign-in was denied on GitHub.")
        if error and error not in ("slow_down", "authorization_pending"):
            return stop("GitHub refused the sign-in.")
        with self._lock:
            if self._connection is mine:
                mine.interval += 5 if error == "slow_down" else 0
                self._schedule(mine)

    def _sign_in_with(self, source: str, get_token: Callable[[], str]) -> dict:
        mine = self.sign_out()
        self._finish(mine, self._verify(get_token(), source))
        return self.status()

    def sign_in_with_gh(self) -> dict:
        gh = _find_gh()
        if not gh:
            raise HttpError(409, "the gh command-line tool is not on PATH", "github_gh_missing")

        def ask() -> str:
            token = None
            with contextlib.suppress(Exception):
                # With the host: the token of one host must not go to another.
                code, out, _ = self._run([gh, "auth", "token", "--hostname", self._web_url.split("/")[2]], timeout=GH_TIMEOUT)
                token = _clean_token(out) if code == 0 else None
            if not token:
                raise HttpError(409, 'gh gave no token; run "gh auth login" in a terminal first', "github_gh_failed")
            return token

        return self._sign_in_with("gh", ask)

    def sign_in_with_env(self) -> dict:
        token = _env_token()
        if not token:
            raise HttpError(409, "there is no usable GH_TOKEN or GITHUB_TOKEN in the environment", "github_no_env_token")
        return self._sign_in_with("env", lambda: token)

    # The API

    def _renewed(self, mine: _Connection, rejected: str) -> str | None:
        """The token after `rejected`, for which the refresh token is exchanged, which works once. None when that fails."""
        # Requests that fail together share one exchange.
        with mine.renewing:
            with self._lock:
                if mine.token != rejected:
                    return mine.token
                refresh_token, mine.refresh_token = mine.refresh_token, None
            if not refresh_token:
                return None
            data = None
            with contextlib.suppress(HttpError):
                form = {"client_secret": self._client_secret} if self._client_secret else {}
                data = self._post_web("/login/oauth/access_token", grant_type="refresh_token", refresh_token=refresh_token, **form).data
            token = _clean_token(_field(data, "access_token"))
            if token:
                with self._lock:
                    mine.token, mine.refresh_token = token, _clean_token(_field(data, "refresh_token"))
            return token

    def _get_as(self, mine: _Connection, name: str) -> _Answer:
        """GET from the API as the signed-in user, with one refresh when GitHub rejects the token."""
        with self._lock:
            token = mine.token
        answer = self._get_api(name, token)
        if answer.status == 401 and (token := self._renewed(mine, token)):
            answer = self._get_api(name, token)
        if answer.status == 401:
            with self._lock:
                if self._connection is mine:
                    self.sign_out()
            raise _signed_out("the GitHub session ended; sign in again")
        return answer

    def _read(self, mine: _Connection, name: str) -> _Answer:
        """Every GET for what the dashboard shows: as the signed-in user, or as anyone. Until a rate limit ends, it is the answer, without a request."""
        with self._lock:
            until, signed_in = mine.limited_until, mine.status == "signedIn"
        if now_ms() < until:
            raise _rate_limited(until)
        answer = self._get_as(mine, name) if signed_in else self._get_api(name)
        if until := _limited_until(answer):
            with self._lock:
                mine.limited_until = max(mine.limited_until, until)
        return answer

    def repos(self, refresh: bool) -> dict:
        with self._lock:
            mine = self._connection
            if mine.status != "signedIn":
                raise _signed_out("not signed in to GitHub")
            if not refresh and mine.repos is not None and now_ms() - mine.repos_at < CACHE_MS:
                return {"repos": mine.repos}
        found = []
        for page in range(1, MAX_PAGES + 1):
            answer = self._read(mine, f"/user/repos?affiliation=owner,collaborator,organization_member&per_page={PAGE_SIZE}&page={page}")
            listed = _data_of(answer)
            if not isinstance(listed, list):
                raise _failed("GitHub gave no list of repositories")
            found += map(_to_repo, listed)
            # A page can be short and still not be the last.
            if len(listed) < PAGE_SIZE and 'rel="next"' not in answer.headers.get("link", ""):
                break
        with self._lock:
            mine.repos, mine.repos_at = found, now_ms()
            if self._connection is not mine:
                raise _signed_out("not signed in to GitHub any more")
        return {"repos": found}

    def _repo_data(self, name: str) -> Any:
        """The data of a GET from the API about one repository: as the signed-in user, or without a sign-in as anyone."""
        with self._lock:
            mine = self._connection
            signed_in = mine.status == "signedIn"
        answer = self._read(mine, name)
        if answer.status != 404:
            return _data_of(answer)
        if signed_in:
            raise HttpError(404, "GitHub does not have this, or your sign-in does not give access to it", "github_not_found")
        # GitHub does not tell a private repository from one that does not exist.
        raise _signed_out("GitHub does not show this without a sign-in; a private repository needs one")

    def repo(self, full_name: str) -> dict:
        """One repository, as in repos()."""
        data = self._repo_data(f"/repos/{full_name}")
        found = _to_repo(data)
        if not _is_branch(data["default_branch"]):
            raise _failed("GitHub gave an unusable answer about this repository")
        return found

    # ponytail: the first page only. Read more pages if 100 are too few.
    def pulls(self, full_name: str, sort: str = "created") -> list[dict]:
        """The open pull requests of a repository, newest first by `sort`: "created" or "updated"."""
        listed = self._repo_data(f"/repos/{full_name}/pulls?state=open&sort={sort}&direction=desc&per_page={PAGE_SIZE}")
        if not isinstance(listed, list):
            raise _failed("GitHub gave no list of pull requests")
        return [_to_pull(p) for p in listed]

    def _kept(self, answers: dict, name: str, keep_ms: int, ask: Callable[[], Any], check: Callable[[], None] = lambda: None) -> Any:
        """What `ask` gave for `name`, kept in `answers` for a while. It is asked once `check`, which holds the lock, has raised nothing. Failures are not kept."""
        with self._lock:
            at, answer = answers.get(name, (0, None))
            asking = answer is None or now_ms() - at >= keep_ms
            if asking:
                check()
                answer = Future()
                answers[name] = now_ms(), answer
        if asking:
            try:
                answer.set_result(ask())
            except BaseException as err:
                with self._lock:
                    # Not one that was asked for since.
                    if answers.get(name, (0, None))[1] is answer:
                        del answers[name]
                answer.set_exception(err)
        return answer.result()

    def review_sample(self, full_name: str) -> dict:
        """The most recently updated pull requests with their reviews, kept for five minutes: {pulls, listed, partial, reason, sampledAt}."""
        with self._lock:
            mine = self._connection
        return self._kept(mine.samples, full_name, CACHE_MS, lambda: self._ask_for_sample(full_name))

    def _ask_for_sample(self, full_name: str) -> dict:
        path, at, reason = f"/repos/{full_name}/pulls", iso_date(now_ms()), None
        pulls = self._repo_data(f"{path}?state=all&sort=updated&direction=desc&per_page={SAMPLE_SIZE}")
        if not isinstance(pulls, list):
            raise _failed("GitHub gave no list of pull requests")
        pulls, rows = pulls[:SAMPLE_SIZE], []
        for raw in pulls:
            pull = _to_pull(raw)
            try:
                reviews = self._repo_data(f"{path}/{pull['number']}/reviews?per_page={PAGE_SIZE}")
            except HttpError as err:
                if err.code != "github_rate_limited" or not rows:
                    raise
                reason = f"GitHub's rate limit was reached after the reviews of {len(rows)} of {len(pulls)} pull requests"
                break
            if not isinstance(reviews, list):
                raise _failed("GitHub gave no list of reviews")
            shown = [{key: review.get(key) for key in ("user", "state", "submitted_at")} for review in reviews[:PAGE_SIZE] if isinstance(review, dict)]
            rows.append({**pull, "created": raw.get("created_at"), "merged": raw.get("merged_at"), "state": _text(raw, "state", optional=True), "reviews": shown})
        return {"pulls": rows, "listed": len(pulls), "partial": reason is not None, "reason": reason, "sampledAt": at}

    def pulls_asked_at(self, full_name: str) -> int:
        """When recent_pulls() last asked about this repository, or 0. In this order each one gets its turn, however many there are."""
        with self._lock:
            return self._connection.pulls_asked_about.get(full_name, 0)

    def _count_refresh(self, mine: _Connection, full_name: str) -> None:
        """Raises when this refresh of the board has asked about enough repositories. The caller holds the lock."""
        now = now_ms()
        if now < mine.limited_until:
            # Then there is no request.
            return
        mine.pulls_asked = [at for at in mine.pulls_asked if now - at < PULLS_REFRESH_MS]
        if len(mine.pulls_asked) >= MAX_PULLS_ASKED:
            raise HttpError(503, f"not asked yet: GitHub is asked about at most {MAX_PULLS_ASKED} repositories at a time, and the next refreshes ask about the others", "github_deferred")
        mine.pulls_asked.append(now)
        mine.pulls_asked_about[full_name] = now

    def recent_pulls(self, full_name: str) -> list[dict]:
        """The most recently updated open pull requests, kept for a minute, or five without a sign-in. With the connection, so that signing out drops them."""
        with self._lock:
            mine = self._connection
            keep_ms = PULLS_CACHE_MS if mine.status == "signedIn" else PULLS_CACHE_ANONYMOUS_MS
        return self._kept(mine.pulls, full_name, keep_ms, lambda: self.pulls(full_name, "updated"), lambda: self._count_refresh(mine, full_name))

    def forget_pulls(self, full_name: str) -> None:
        with self._lock:
            self._connection.pulls.pop(full_name, None)

    def pull(self, full_name: str, number: int) -> dict:
        """The base branch of a pull request and its newest commit."""
        data = self._repo_data(f"/repos/{full_name}/pulls/{number}")
        base = _field(_field(data, "base"), "ref")
        if not _is_branch(base):
            raise _failed("GitHub gave no usable base branch for this pull request")
        return {"base": base, "headSha": _commit_id(_field(_field(data, "head"), "sha"))}

    # git

    def git(self, root: str, args: list[str], settings: list[str] = [], env: dict = {}, hidden: list[str] = [], timeout: float = GIT_TIMEOUT) -> str:
        """Run git in a copy that belongs to the dashboard. Returns what it prints. What is `hidden` is kept out of the log."""
        inherited = {name: value for name, value in git_environment().items() if not GIT_INHERITED.fullmatch(name)}
        env = {
            **inherited,
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            # Set but empty, it also turns off core.askPass and SSH_ASKPASS.
            "GIT_ASKPASS": "",
            "GCM_INTERACTIVE": "never",
            "GIT_LFS_SKIP_SMUDGE": "1",
            "LC_ALL": "C",
            **env,
        }
        stopped = False
        try:
            # With the two paths, git does not look for a repository around a damaged copy.
            code, out, said = self._run([find_program("git"), *GIT_SETTINGS, *settings, "--git-dir=.git", "--work-tree=.", *args], cwd=root, env=env, timeout=timeout)
            if code == 0:
                return out
            said = said or str(code)
        except subprocess.TimeoutExpired:
            # Not its message, which has the whole command.
            stopped, said = True, "it took too long"
        except Exception as err:
            said = str(err) if isinstance(err, GitError) else type(err).__name__
        for secret in hidden:
            said = said.replace(secret, "[redacted]")
        said = re.sub(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", "", said).strip()
        print(f"openaunt: git {args[0]} failed: {said}", file=sys.stderr, flush=True)
        if stopped:
            raise HttpError(504, f"git {args[0]} took longer than {'10 minutes' if timeout == GIT_TIMEOUT else f'{timeout:g} seconds'} and was stopped")
        if args[0] == "ls-remote":
            raise HttpError(502, "GitHub did not list the branches of this repository; it may be private and need a sign-in, and the terminal has the details", "github_failed")
        if "couldn't find remote ref" in said:
            raise HttpError(409, "GitHub does not have this branch or pull request; the repository may be empty")
        raise HttpError(502, "the download from GitHub failed; the terminal has the details" if args[0] == "fetch" else "the files of the copy could not be written; the terminal has the details")

    def fetch_into(self, root: str, full_name: str, refspecs: list[str], options: list[str] = []) -> None:
        """Fetch into a copy."""
        self._ask_with_git(root, full_name, ["fetch", "--quiet", "--prune", "--no-recurse-submodules", *options], refspecs)

    def _ask_with_git(self, root: str, full_name: str, command: list[str], rest: list[str] = [], **options: Any) -> str:
        """A git command that asks GitHub. The token goes to git in the environment only, for the web host only, and into no file."""
        address = f"{self._web_url}/{full_name}.git"
        # The longest match wins, so this keeps an insteadOf rule of the user from sending git elsewhere, such as to ssh with the user's key.
        settings = ["-c", f"url.{address}.insteadOf={address}"]
        args = [*command, address, *rest]
        with self._lock:
            token = self._connection.token
        if not token:
            return self.git(root, args, settings, **options)
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"http.{self._web_url}/.extraheader", "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}"}
        return self.git(root, args, settings, env, [token, basic], **options)

    def branches(self, directory: str, full_name: str, refresh: bool = False) -> tuple[dict[str, str], str]:
        """The commit of each branch of a repository by its name, and when GitHub said so. Kept for two minutes, and with `refresh` for ten seconds.

        `directory` is where git runs. Nothing is read or written there.
        """
        with self._lock:
            mine = self._connection
        return self._kept(mine.branches, full_name, BRANCHES_REFRESH_MS if refresh else BRANCHES_CACHE_MS, lambda: self._ask_for_branches(directory, full_name))

    def _ask_for_branches(self, directory: str, full_name: str) -> tuple[dict[str, str], str]:
        at = iso_date(now_ms())
        listed = self._ask_with_git(directory, full_name, ["ls-remote", "--quiet", "--heads"], timeout=LIST_TIMEOUT)
        if len(listed.encode()) >= MAX_OUTPUT:
            raise _failed("this repository has more branches than the dashboard can list")
        found = {}
        for line in listed.split("\n"):
            commit, _, ref = line.partition("\t")
            if _commit_id(commit) and ref.startswith(HEADS):
                found[ref.removeprefix(HEADS)] = commit
        return found, at
