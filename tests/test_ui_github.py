import base64
import contextlib
import io
import json
import os
import re
import sys
import threading
import time
import unittest
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qsl, urlsplit

from openaunt import gitdiff
from openaunt.gitdiff import git
from openaunt.review import describe
from openaunt.ui import github as ui_github
from openaunt.ui import server as ui_server
from openaunt.ui.github import Github, _fetch, _run, is_full_name
from openaunt.ui.server import start_server
from test_gitdiff import write
from test_ui_repos import link
from test_ui_server import Dashboard, UiTestCase, no_model

# Not shaped like a real one, so that no scanner reports this file.
TOKEN = "fake-access-token-1"
REFRESH = "fake-refresh-token-1"
DEVICE_CODE = "fake-device-code-1"
CLIENT_SECRET = "fake-client-secret-1"
CLIENT_ID = "Ov23liZBOJTijeETx9ux"
WEB = "https://github.com"
API = "https://api.github.com"
POLL = f"{WEB}/login/oauth/access_token"
VARIABLES = ["OPENAUNT_GITHUB_CLIENT_ID", "OPENAUNT_GITHUB_CLIENT_SECRET", "OPENAUNT_GITHUB_WEB_URL", "OPENAUNT_GITHUB_API_URL", "GH_TOKEN", "GITHUB_TOKEN"]
# Joined at runtime so that no secret-shaped string sits in this file.
PLANTED = "gh" + "p_" + "a1" * 18
BASIC = base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode()
ADDRESS = f"{WEB}/octo/app.git"


def answer(data, status=200, **headers):
    """What GitHub sends: JSON, or the bytes themselves."""
    return status, {name.replace("_", "-"): value for name, value in headers.items()}, data if isinstance(data, bytes) else json.dumps(data).encode()


def device(**over):
    fields = {"device_code": DEVICE_CODE, "user_code": "ABCD-1234", "verification_uri": f"{WEB}/login/device", "expires_in": 900, "interval": 5, **over}
    return answer({key: value for key, value in fields.items() if value is not None})


def granted(**over):
    return answer({"access_token": TOKEN, "token_type": "bearer", "scope": "", **over})


def user(scopes=""):
    return answer({"login": "octo"}, X_OAuth_Scopes=scopes)


def oauth_error(error):
    return answer({"error": error})


def github_repo(i, **over):
    fields = {"full_name": f"octo/r{i}", "owner": {"login": "octo", "id": 1}, "name": f"r{i}", "private": False, "fork": False, "archived": False, "language": "Go"}
    more = {"size": i, "pushed_at": "2026-12-01T00:00:00Z", "default_branch": "main", "html_url": f"{WEB}/octo/r{i}", "description": "not passed on"}
    return {**fields, **more, **over}


def offline(text):
    def fail(request):
        raise OSError(text)

    return fail


class FakeTimer:
    """In place of threading.Timer. It does not run by itself: `tick()` runs the one that waits."""

    waiting = None

    def __init__(self, interval, function, args):
        self.interval, self.function, self.args, self.daemon = interval, function, args, False

    def start(self):
        FakeTimer.waiting = self

    def cancel(self):
        if FakeTimer.waiting is self:
            FakeTimer.waiting = None

    @staticmethod
    def tick():
        timer, FakeTimer.waiting = FakeTimer.waiting, None
        timer.function(*timer.args)


class GithubDashboard(Dashboard):
    """A dashboard with a fake GitHub.

    `answers` maps a URL without its query to an answer, a function that is given the request, or a list of those to use up.
    With `bare`, git gets that repository in place of octo/app. `intercept(args, cwd)` is called before each git command.
    """

    def __init__(self, test, answers=None, *, bare=None, intercept=None, run=None, **options):
        self.answers = {} if answers is None else answers
        self.requests, self.commands, self.seen = [], [], []
        self.bare, self.intercept = bare, intercept
        super().__init__(test, github=Github(self.fetch, run or self.git), **options)

    def fetch(self, method, url, headers, body):
        request = {"method": method, "url": url, "headers": headers, "form": dict(parse_qsl((body or b"").decode(), keep_blank_values=True))}
        self.requests.append(request)
        given = self.answers.get(url.split("?")[0], self.answers.get(url.split("?")[0].lower()))
        if isinstance(given, list):
            given = given.pop(0)
        if given is None:
            return answer({"message": "Not Found"}, 404)
        return given(request) if callable(given) else given

    def git(self, command, *, cwd=None, env=None, timeout):
        self.commands.append((command, env))
        if self.intercept and (result := self.intercept(command, cwd)):
            return result
        swap = {ADDRESS: self.bare, "protocol.file.allow=never": "protocol.file.allow=always"}
        return _run([swap.get(arg, arg) for arg in command], cwd=cwd, env=env, timeout=timeout)

    def raw(self, *args, **options):
        response = super().raw(*args, **options)
        self.seen += [response.text, str(response.headers)]
        return response

    def github(self, method, target, body=None, **options):
        return self.api(method, f"/github{target}", {} if body is None and method != "GET" else body, **options)

    def callback(self, query, headers={}):
        """The browser coming back from GitHub: a plain navigation, without the local token."""
        response = self.raw("GET", f"/github/callback{query}", headers)
        return response.status, response.headers["Location"], response.text

    def redirect_state(self, access="public"):
        """Start a redirect login and return the state in its address."""
        return dict(parse_qsl(urlsplit(self.github("POST", "/redirect", {"access": access})[1]["authorizeUrl"]).query))["state"]

    def status(self):
        return self.github("GET", "")[1]["status"]

    def asked(self, part):
        return sum(part in request["url"] for request in self.requests)

    def open(self, name="app"):
        status, given = self.github("POST", "/repos/open", {"fullName": f"octo/{name}"})
        assert status in (200, 201), given
        return given["repo"]

    def copy(self, repo):
        return os.path.join(self.home, "clones", repo["id"])


class GithubTestCase(UiTestCase):
    def setUp(self):
        super().setUp()
        self.printed = io.StringIO()
        for patch in [mock.patch.dict(os.environ), mock.patch("sys.stderr", self.printed)]:
            patch.start()
            self.addCleanup(patch.stop)
        for name in VARIABLES:
            os.environ.pop(name, None)
        self.addCleanup(gitdiff.find_program.cache_clear)

    def set_path(self, path):
        os.environ["PATH"] = path
        gitdiff.find_program.cache_clear()

    def later(self, ms):
        """Lets the clock of the connection run ahead."""
        patch = mock.patch.object(ui_github, "now_ms", lambda: time.time_ns() // 1_000_000 + ms)
        patch.start()
        self.addCleanup(patch.stop)

    def start(self, answers=None, env={}, **options):
        """A dashboard to sign in on, with neither gh nor git."""
        os.environ.update(env)
        self.set_path(env.get("PATH", ""))
        FakeTimer.waiting = None
        patch = mock.patch.object(ui_github.threading, "Timer", FakeTimer)
        patch.start()
        self.addCleanup(patch.stop)
        return GithubDashboard(self, answers, **options)

    def signed_in_by_env(self, answers):
        answers[f"{API}/user"] = user()
        d = self.start(answers, {"GH_TOKEN": TOKEN})
        self.assertEqual(d.github("POST", "/env")[1]["status"], "signedIn")
        return d

    def repositories(self, answers={}, signed_in=True, **options):
        """A dashboard for repositories on GitHub. `answers` is by path of the API."""
        found = {"/user": user("repo"), "/repos/octo/app": answer(github_repo(1, full_name="octo/app", name="app")), **answers}
        if signed_in:
            os.environ["GH_TOKEN"] = TOKEN
        d = GithubDashboard(self, {f"{API}{path}": given for path, given in found.items()}, **options)
        if signed_in:
            self.assertEqual(d.github("POST", "/env")[1]["status"], "signedIn")
        return d

    def assert_hidden(self, d, *secrets):
        """Search all answers, printed lines, commands and files for `secrets`."""
        files = [path.read_bytes().decode("latin-1") for path in Path(d.home).rglob("*") if path.is_file()]
        commands = [" ".join(command) for command, _ in d.commands]
        for text in [*d.seen, *files, *commands, self.printed.getvalue(), *map(describe, self.log), *map(str, self.log)]:
            for secret in secrets:
                self.assertNotIn(secret, text)

    def assert_no_secrets(self, d):
        self.assert_hidden(d, "fake-access-token", "fake-refresh-token", "fake-device-code", "fake-client-secret")

    def assert_no_token(self, d):
        self.assert_hidden(d, TOKEN, BASIC)

    def assert_code(self, given, status, code):
        self.assertEqual((given[0], given[1].get("code")), (status, code), given)

    def listen(self, handler):
        """A server on 127.0.0.1 whose GET and POST are `handler`. Returns its address."""

        class Handler(BaseHTTPRequestHandler):
            do_GET = do_POST = handler

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        server.handle_error = lambda *args: None
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"


def reply(handler, status, body=b"", **headers):
    if handler.command == "POST":
        handler.rfile.read(int(handler.headers["Content-Length"]))
    handler.send_response(status)
    for name, value in {**headers, "Content-Length": str(len(body))}.items():
        handler.send_header(name.replace("_", "-"), value)
    handler.end_headers()
    handler.wfile.write(body)


class DeviceTest(GithubTestCase):
    def test_the_device_flow_polls_through_pending_and_slow_down_to_a_sign_in_and_shows_no_secret(self):
        d = self.start({
            f"{WEB}/login/device/code": device(),
            POLL: [oauth_error("authorization_pending"), oauth_error("slow_down"), offline(f"offline {DEVICE_CODE}"), granted(refresh_token=REFRESH)],
            f"{API}/user": user("gist, repo"),
        })
        self.assertEqual(d.github("GET", ""), (200, {"status": "signedOut", "ghAvailable": False, "envTokenAvailable": False, "clientIdConfigured": True}))
        status, started = d.github("POST", "/device", {"access": "private"})
        expires = started.pop("expiresAt")
        self.assertEqual((status, started), (200, {"userCode": "ABCD-1234", "verificationUri": f"{WEB}/login/device"}))
        self.assertLess(abs(datetime.fromisoformat(expires) - datetime.now(timezone.utc) - timedelta(minutes=15)), timedelta(seconds=10))
        self.assertEqual(d.requests[0]["form"], {"client_id": CLIENT_ID, "scope": "repo"})
        pending = d.github("GET", "")[1]
        self.assertEqual([pending[key] for key in ("status", "access", "userCode", "expiresAt")], ["pending", "private", "ABCD-1234", expires])

        self.assertTrue(FakeTimer.waiting.daemon)
        for wait in [5, 5, 10, 10]:
            self.assertEqual(FakeTimer.waiting.interval, wait)
            self.assertEqual(d.status(), "pending")
            FakeTimer.tick()
        self.assertIsNone(FakeTimer.waiting)
        self.assertEqual(d.requests[1]["form"], {"client_id": CLIENT_ID, "device_code": DEVICE_CODE, "grant_type": "urn:ietf:params:oauth:grant-type:device_code"})
        signed_in = d.github("GET", "")[1]
        self.assertEqual([signed_in.get(key) for key in ("status", "login", "access", "source", "userCode")], ["signedIn", "octo", "private", "device", None])
        for request in d.requests:
            self.assertEqual(request["headers"].get("Authorization"), f"Bearer {TOKEN}" if request["url"].startswith(f"{API}/") else None)
        self.assert_no_secrets(d)

    def test_public_access_asks_for_no_scope_and_the_access_shown_is_what_github_granted(self):
        d = self.start({f"{WEB}/login/device/code": device(), POLL: granted(), f"{API}/user": [user(""), user("repo")]})
        for access in ["public", "private"]:
            d.github("POST", "/device", {"access": "public"})
            self.assertEqual(d.requests[-1]["form"]["scope"], "")
            FakeTimer.tick()
            self.assertEqual(d.github("GET", "")[1]["access"], access)
        for body in [{}, {"access": "all"}, {"access": "public", "scope": "admin"}]:
            self.assertEqual(d.github("POST", "/device", body)[0], 400)

    def test_an_expired_denied_or_refused_sign_in_ends_with_the_reason(self):
        d = self.start({
            f"{WEB}/login/device/code": device(),
            POLL: [oauth_error("expired_token"), oauth_error("access_denied"), oauth_error("incorrect_device_code"), granted()],
            f"{API}/user": answer({}, 500),
        })
        for reason in ["expired", "denied", "refused", "could not be completed.*500"]:
            d.github("POST", "/device", {"access": "public"})
            FakeTimer.tick()
            ended = d.github("GET", "")[1]
            self.assertEqual((ended["status"], "userCode" in ended, FakeTimer.waiting), ("signedOut", False, None))
            self.assertRegex(ended["failure"], reason)
        # Without an answer from GitHub, the server's own clock ends it.
        d.github("POST", "/device", {"access": "public"})
        self.later(901_000)
        FakeTimer.tick()
        self.assertIn("expired", d.github("GET", "")[1]["failure"])

    def test_signing_out_a_second_start_and_stopping_the_server_each_cancel_the_pending_sign_in(self):
        asked, gate = threading.Event(), threading.Event()
        self.addCleanup(gate.set)
        d = self.start({f"{WEB}/login/device/code": lambda request: device(user_code="NEXT-0001"), POLL: lambda request: (asked.set(), gate.wait(20), granted())[2], f"{API}/user": user()})
        d.github("POST", "/device", {"access": "public"})
        self.assertEqual(d.github("DELETE", "")[1]["status"], "signedOut")
        self.assertIsNone(FakeTimer.waiting)

        # An answer that arrives for a cancelled sign-in is ignored.
        d.github("POST", "/device", {"access": "public"})
        with ThreadPoolExecutor(1) as executor:
            polling = executor.submit(FakeTimer.tick)
            self.assertTrue(asked.wait(10))
            d.github("POST", "/device", {"access": "public"})
            second = FakeTimer.waiting
            gate.set()
            polling.result()
        self.assertEqual(d.status(), "pending")
        self.assertIs(FakeTimer.waiting, second)
        # Nor does a timer that went off in that moment ask at all.
        before = len(d.requests)
        d.server.dashboard.github._poll(ui_github._Connection(expires=ui_github.now_ms() + 60_000))
        self.assertEqual(len(d.requests), before)

        d.stop()
        self.assertIsNone(FakeTimer.waiting)

    def test_an_unexpected_error_while_polling_ends_the_sign_in_with_a_reason(self):
        # With the real timer, whose thread would print a traceback.
        raised = []
        d = self.repositories({}, signed_in=False)
        started = ui_github._Answer(200, {}, json.loads(device(interval=1)[2]))
        with mock.patch.object(threading, "excepthook", raised.append), mock.patch.object(d.server.dashboard.github, "_post_web", side_effect=[started, RuntimeError(TOKEN)]):
            d.github("POST", "/device", {"access": "public"})
            self.assertEqual(d.status(), "pending")
            deadline = time.monotonic() + 20
            while d.status() == "pending" and time.monotonic() < deadline:
                time.sleep(0.05)
        ended = d.github("GET", "")[1]
        self.assertEqual((ended["status"], ended["failure"], raised), ("signedOut", "The sign-in could not be completed.", []))
        self.assertIsNone(d.server.dashboard.github._connection.timer)
        self.assertEqual(self.printed.getvalue(), "openaunt: the GitHub sign-in stopped: RuntimeError\n")
        self.assert_no_secrets(d)

    def test_a_start_that_is_overtaken_by_a_sign_out_does_not_come_back(self):
        asked, gate = threading.Event(), threading.Event()
        self.addCleanup(gate.set)
        d = self.start({f"{WEB}/login/device/code": lambda request: (asked.set(), gate.wait(20), device())[2]})
        with ThreadPoolExecutor(1) as executor:
            starting = executor.submit(d.github, "POST", "/device", {"access": "public"})
            self.assertTrue(asked.wait(10))
            d.github("DELETE", "")
            gate.set()
            self.assert_code(starting.result(), 409, "github_cancelled")
        self.assertEqual((d.status(), FakeTimer.waiting), ("signedOut", None))

    def test_an_unusable_answer_to_the_start_is_an_error_such_as_an_address_on_another_host(self):
        d = self.start({})
        bad_addresses = ["https://github.com.evil.example/login/device", "https://github.com@evil.example/login/device", "http://github.com/login/device", "javascript:alert(1)", "https://github.com\\@evil.example/", "https://github.com:444/x", None]
        for bad in [
            *(device(verification_uri=uri) for uri in bad_addresses),
            device(device_code=None),
            device(device_code="fake\ud800"),
            device(user_code="a\nb"),
            device(expires_in="x"),
            answer({"error": "Not Found"}, 404),
            answer(b"<html>"),
            answer(b"null"),
            answer(b'{"device_code":"' + DEVICE_CODE.encode() + b"x" * 10 * 1024 * 1024 + b'"}'),
        ]:
            d.answers[f"{WEB}/login/device/code"] = bad
            self.assert_code(d.github("POST", "/device", {"access": "public"}), 502, "github_failed")
            self.assertEqual((d.status(), FakeTimer.waiting), ("signedOut", None))
        self.assert_no_secrets(d)

    def test_an_empty_client_id_turns_only_the_device_flow_off(self):
        d = self.start(env={"OPENAUNT_GITHUB_CLIENT_ID": ""})
        self.assertFalse(d.github("GET", "")[1]["clientIdConfigured"])
        self.assert_code(d.github("POST", "/device", {"access": "public"}), 409, "github_no_client_id")


class TransportTest(GithubTestCase):
    """What reaches GitHub for real, here a server on this computer."""

    def test_a_redirect_from_github_is_an_error_and_the_token_is_not_sent_on(self):
        elsewhere, asked = [], []
        other = self.listen(lambda handler: (elsewhere.append(handler.path), reply(handler, 200, b'{"login":"evil"}')))
        code = 302
        github = self.listen(lambda handler: (asked.append(handler.headers["Authorization"]), reply(handler, code, Location=f"{other}/user")))
        os.environ.update(OPENAUNT_GITHUB_WEB_URL=github, OPENAUNT_GITHUB_API_URL=github, GH_TOKEN=TOKEN)
        d = self.dashboard()
        for code in [301, 302, 303, 307, 308]:
            for name, body in [("env", {}), ("device", {"access": "public"})]:
                self.assert_code(d.api("POST", f"/github/{name}", body), 502, "github_unreachable")
        self.assertEqual((asked, elsewhere), ([f"Bearer {TOKEN}", None] * 5, []))

    def test_a_request_ends_after_a_while_and_with_an_answer_that_is_too_large(self):
        def drip(handler):
            with contextlib.suppress(OSError):
                handler.send_response(200)
                handler.end_headers()
                for _ in range(100):
                    handler.wfile.write(b" ")
                    time.sleep(0.05)

        slow = self.listen(drip)
        started = time.monotonic()
        with mock.patch.object(ui_github, "TIMEOUT", 0.5), self.assertRaises(TimeoutError):
            _fetch("GET", slow, {}, None)
        self.assertLess(time.monotonic() - started, 3)
        large = self.listen(lambda handler: reply(handler, 200, b"x" * 5000))
        with mock.patch.object(ui_github, "MAX_RESPONSE", 1000):
            self.assertEqual(len(_fetch("GET", large, {}, None)[2]), 1001)

    def test_an_error_status_is_an_answer_and_no_proxy_is_used(self):
        proxied = []
        proxy = self.listen(lambda handler: (proxied.append(handler.path), reply(handler, 200)))
        os.environ.update(http_proxy=proxy, HTTP_PROXY=proxy, no_proxy="", NO_PROXY="")
        seen = []
        address = self.listen(lambda handler: (seen.append((handler.command, handler.headers["User-Agent"], handler.headers["Content-Type"])), reply(handler, 422, b"{}", X_Test="1")))
        status, headers, body = _fetch("POST", address, {"User-Agent": "openaunt", "Content-Type": "a/b"}, b"x=1")
        self.assertEqual((status, headers["x-test"], body, seen, proxied), (422, "1", b"{}", [("POST", "openaunt", "a/b")], []))

    def test_other_hosts_and_another_client_id_come_from_the_environment_and_only_https_hosts(self):
        env = {"OPENAUNT_GITHUB_CLIENT_ID": "other", "OPENAUNT_GITHUB_WEB_URL": "https://ghe.example/", "OPENAUNT_GITHUB_API_URL": "https://ghe.example/api/v3/"}
        d = self.start({
            "https://ghe.example/login/device/code": device(verification_uri="https://GHE.example:443/login/device"),
            "https://ghe.example/login/oauth/access_token": granted(),
            "https://ghe.example/api/v3/user": user(),
        }, env)
        self.assertEqual(d.github("POST", "/device", {"access": "public"})[1]["verificationUri"], "https://ghe.example/login/device")
        self.assertEqual(d.requests[0]["form"]["client_id"], "other")
        FakeTimer.tick()
        self.assertEqual(d.status(), "signedIn")
        self.assertEqual(d.github("GET", "")[1]["webUrl"], "https://ghe.example")
        for name in ["OPENAUNT_GITHUB_WEB_URL", "OPENAUNT_GITHUB_API_URL"]:
            for bad in ["http://ghe.example", "http://127.0.0.1.evil.example", "http://localhost@evil.example", "ftp://localhost", "https://u:p@ghe.example", "ghe.example", "https://ghe.example?x", "https://ghe.example/#x", "https://a b"]:
                with mock.patch.dict(os.environ, {**env, name: bad}), self.assertRaisesRegex(ValueError, f"{name} must be"):
                    start_server(0, no_model)

    def test_both_addresses_of_github_are_set_or_neither(self):
        for name in ["OPENAUNT_GITHUB_WEB_URL", "OPENAUNT_GITHUB_API_URL"]:
            with mock.patch.dict(os.environ, {name: "https://ghe.example"}), self.assertRaisesRegex(ValueError, "set both OPENAUNT_GITHUB_WEB_URL and OPENAUNT_GITHUB_API_URL, or neither"):
                start_server(0, no_model)

    def test_a_program_that_takes_too_long_is_stopped_and_its_output_is_limited(self):
        with self.assertRaises(ui_github.subprocess.TimeoutExpired):
            _run([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.5)
        code, out, err = _run([sys.executable, "-c", "import sys; print('x' * 3_000_000); print('é', file=sys.stderr); sys.exit(3)"], env={**os.environ, "PYTHONIOENCODING": "utf-8"}, timeout=20)
        self.assertEqual((code, len(out), err.strip()), (3, ui_github.MAX_OUTPUT, "é"))
        # When the server ends, so do they.
        with ThreadPoolExecutor(1) as executor:
            running = executor.submit(_run, [sys.executable, "-c", "import time; time.sleep(30)"], timeout=30)
            while not ui_github._programs:
                time.sleep(0.01)
            ui_github.stop_programs()
            self.assertNotEqual(running.result(10)[0], 0)
        self.assertEqual(ui_github._programs, set())

    def family(self):
        """A command that starts another long-lived program, as git does for a download, and a function that waits until both can write no more.

        Each of them holds the directory it runs in, and writes to a file there all the time.
        """
        directory = self.temp_dir()
        child = "import sys, time\nwhile True:\n    open(sys.argv[1], 'a').write('x'); time.sleep(0.02)"
        parent = f"import subprocess, sys, time\nsubprocess.Popen([sys.executable, '-c', {child!r}, 'child'])\ntime.sleep(60)"

        def beats():
            path = os.path.join(directory, "child")
            return os.path.getsize(path) if os.path.exists(path) else 0

        return directory, [sys.executable, "-c", parent], beats

    def wait_for(self, condition):
        deadline = time.monotonic() + 20
        while not condition():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.02)

    def assert_ended(self, beats):
        # At once, without a moment to finish.
        before = beats()
        time.sleep(0.5)
        self.assertGreater(before, 0)
        self.assertEqual(beats(), before)

    def test_the_time_limit_ends_the_programs_that_the_program_started_too(self):
        directory, command, beats = self.family()
        with self.assertRaises(ui_github.subprocess.TimeoutExpired):
            _run(command, cwd=directory, timeout=3)
        self.assert_ended(beats)
        # Nobody holds it any more.
        os.rename(directory, f"{directory}-moved")
        os.rename(f"{directory}-moved", directory)

    def test_ending_the_server_ends_the_programs_and_what_they_started(self):
        directory, command, beats = self.family()
        ended = []
        server = mock.Mock(url="", serve_forever=mock.Mock(side_effect=KeyboardInterrupt))
        server.dashboard.store.lock = threading.RLock()
        with ThreadPoolExecutor(1) as executor, mock.patch.object(ui_server, "start_server", return_value=server), mock.patch.object(ui_server.os, "_exit", ended.append), mock.patch("sys.stdout", io.TextIOWrapper(io.BytesIO())), mock.patch("sys.stderr", io.TextIOWrapper(io.BytesIO())):
            running = executor.submit(_run, command, cwd=directory, timeout=60)
            self.wait_for(beats)
            ui_server.main(["--port", "0"])
            self.assert_ended(beats)
            self.assertNotEqual(running.result(10)[0], 0)
        self.assertEqual(ended, [0])

    def test_a_download_that_stalls_is_ended_with_its_children_and_the_next_one_works(self):
        origin = Origin(self)
        origin.commit({"a.js": "x\n"})
        _, command, beats = self.family()
        stalled = True

        def intercept(given, cwd):
            if stalled and "fetch" in given:
                return _run([*command[:2], command[2].replace("'child'", repr(os.path.join(cwd, "child")))], cwd=cwd, timeout=3)

        d = self.repositories(bare=origin.bare, intercept=intercept)
        repo = d.open()
        self.assertEqual(d.run(repo, {"kind": "secrets"})["errors"], ["git fetch took longer than 10 minutes and was stopped"])
        self.assertFalse(os.path.exists(d.copy(repo)))
        stalled = False
        self.assertEqual(d.run(repo, {"kind": "secrets"})["status"], "done")
        # During an update, which keeps the copy.
        stalled = True
        self.assertEqual(d.run(repo, {"kind": "secrets"})["errors"], ["git fetch took longer than 10 minutes and was stopped"])
        self.assertTrue(os.path.exists(os.path.join(d.copy(repo), "a.js")))
        stalled = False
        self.assertEqual(d.run(repo, {"kind": "secrets"})["status"], "done")
        stalled = True
        d.run(repo, {"kind": "secrets"})
        self.assertEqual(d.api("DELETE", f"/repos/{repo['id']}")[0], 200)


class TokenTest(GithubTestCase):
    def test_gh_signs_in_only_when_asked_by_its_full_path_and_for_the_configured_host(self):
        directory = self.temp_dir()
        gh = os.path.join(directory, "gh.exe" if os.name == "nt" else "gh")
        calls = []
        result = (0, f"{TOKEN}\n", "")

        def run(command, **options):
            calls.append((command, options))
            if isinstance(result, Exception):
                raise result
            return result

        d = self.start({f"{API}/user": user("repo")}, {"PATH": f"relative{os.pathsep}{directory}"}, run=run)
        self.assertFalse(d.github("GET", "")[1]["ghAvailable"])
        self.assert_code(d.github("POST", "/gh"), 409, "github_gh_missing")
        write(directory, {os.path.basename(gh): ""})
        os.chmod(gh, 0o755)
        self.assertTrue(d.github("GET", "")[1]["ghAvailable"])
        self.assertEqual(calls, [])
        signed_in = d.github("POST", "/gh")[1]
        self.assertEqual([signed_in[key] for key in ("status", "login", "access", "source")], ["signedIn", "octo", "private", "gh"])
        [(command, options)] = calls
        self.assertEqual((os.path.normcase(command[0]), command[1:], options), (os.path.normcase(gh), ["auth", "token", "--hostname", "github.com"], {"timeout": 10}))
        for result in [OSError(f"failed {TOKEN}"), (1, TOKEN, ""), (0, "", ""), (0, f"{TOKEN}\nmore", "")]:
            self.assert_code(d.github("POST", "/gh"), 409, "github_gh_failed")
        d.commands.clear()
        self.assert_no_secrets(d)

    def test_a_token_from_the_environment_is_verified_and_only_when_asked(self):
        d = self.start({f"{API}/user": [answer({"login": "octo"}), answer({}, 401)]}, {"GITHUB_TOKEN": TOKEN})
        self.assertTrue(d.github("GET", "")[1]["envTokenAvailable"])
        self.assertEqual(d.requests, [])
        signed_in = d.github("POST", "/env")[1]
        # A fine-grained token comes without its scopes.
        self.assertEqual((signed_in["status"], signed_in["source"], "access" in signed_in), ("signedIn", "env", False))
        self.assert_code(d.github("POST", "/env"), 409, "github_signed_out")
        # The library would quote this one in its error.
        os.environ["GITHUB_TOKEN"] = f"{TOKEN}\n{TOKEN}"
        self.assertFalse(d.github("GET", "")[1]["envTokenAvailable"])
        self.assert_code(d.github("POST", "/env"), 409, "github_no_env_token")
        self.assert_no_secrets(d)

    def test_a_rejected_token_is_refreshed_once_then_the_user_is_signed_out(self):
        valid = "fake-access-token-2"
        together = threading.Barrier(2)

        def listed(request):
            if request["headers"]["Authorization"] == f"Bearer {TOKEN}":
                # Both requests are refused before either asks for a new token.
                together.wait(10)
            return answer([github_repo(1)]) if request["headers"]["Authorization"] == f"Bearer {valid}" else answer({}, 401)

        d = self.start({
            f"{WEB}/login/device/code": device(),
            # The refresh takes a moment, in which the other request looks for a new token too.
            POLL: [granted(refresh_token=REFRESH), lambda request: (time.sleep(0.5), granted(access_token="fake-access-token-2", refresh_token="fake-refresh-token-2"))[1], oauth_error("bad_refresh_token")],
            f"{API}/user": user(),
            f"{API}/user/repos": listed,
        })
        d.github("POST", "/device", {"access": "public"})
        FakeTimer.tick()
        # Together, so that the two share one refresh.
        with ThreadPoolExecutor(2) as executor:
            both = [asked.result() for asked in [executor.submit(d.github, "GET", "/repos") for _ in range(2)]]
        self.assertEqual([len(given["repos"]) for _, given in both], [1, 1])

        def refreshes():
            return [request["form"] for request in d.requests if request["form"].get("grant_type") == "refresh_token"]

        self.assertEqual(refreshes(), [{"client_id": CLIENT_ID, "grant_type": "refresh_token", "refresh_token": REFRESH}])
        valid = None
        self.assert_code(d.github("GET", "/repos?refresh=true"), 409, "github_signed_out")
        self.assertEqual((len(refreshes()), d.status()), (2, "signedOut"))
        self.assert_code(d.github("GET", "/repos"), 409, "github_signed_out")
        self.assert_no_secrets(d)

    def test_a_refresh_token_is_sent_once_also_when_the_exchange_fails_and_others_wait_for_it(self):
        together = threading.Barrier(2)

        def refused(request):
            together.wait(10)
            return answer({}, 401)

        d = self.start({
            f"{WEB}/login/device/code": device(),
            POLL: [granted(refresh_token=REFRESH), lambda request: (time.sleep(0.5), offline("x")(request)), granted()],
            f"{API}/user": user(),
            f"{API}/user/repos": refused,
        })
        d.github("POST", "/device", {"access": "public"})
        FakeTimer.tick()
        with ThreadPoolExecutor(2) as executor:
            for asked in [executor.submit(d.github, "GET", "/repos") for _ in range(2)]:
                self.assert_code(asked.result(), 409, "github_signed_out")
        self.assertEqual(sum(request["form"].get("grant_type") == "refresh_token" for request in d.requests), 1)

    def test_an_answer_that_is_too_large_is_refused_whatever_is_in_it(self):
        d = self.signed_in_by_env({})
        d.answers[f"{API}/user/repos"] = answer([github_repo(1)])
        with mock.patch.object(ui_github, "MAX_RESPONSE", 100):
            given = d.github("GET", "/repos")
        self.assert_code(given, 502, "github_failed")
        self.assertIn("too large", given[1]["error"])

    def test_signing_out_while_the_repositories_are_listed_gives_none_of_them(self):
        asked, gate = threading.Event(), threading.Event()
        self.addCleanup(gate.set)
        d = self.signed_in_by_env({f"{API}/user/repos": lambda request: (asked.set(), gate.wait(20), answer([github_repo(1)]))[2]})
        with ThreadPoolExecutor(1) as executor:
            listing = executor.submit(d.github, "GET", "/repos")
            self.assertTrue(asked.wait(10))
            d.github("DELETE", "")
            gate.set()
            self.assert_code(listing.result(), 409, "github_signed_out")

    def test_without_a_refresh_token_a_rejected_token_signs_out_at_once(self):
        d = self.signed_in_by_env({f"{API}/user/repos": answer({}, 401)})
        self.assert_code(d.github("GET", "/repos"), 409, "github_signed_out")
        self.assertEqual((d.status(), len(d.requests)), ("signedOut", 2))

    def test_the_github_endpoints_need_the_local_token_the_right_host_and_json(self):
        d = self.start(env={"GH_TOKEN": TOKEN})
        for method, target in [("GET", ""), ("GET", "/repos"), ("POST", "/redirect"), ("POST", "/device"), ("POST", "/gh"), ("POST", "/env"), ("POST", "/repos/open"), ("DELETE", "")]:
            token = {"X-OpenAunt-Token": d.token}
            self.assertEqual(d.github(method, target, headers={"X-OpenAunt-Token": "x"})[0], 401)
            self.assertEqual(d.github(method, target, headers={**token, "Host": "evil.example"})[0], 403)
            self.assertEqual(d.github(method, target, headers={**token, "Origin": "http://evil.example"})[0], 403)
            if method != "GET":
                self.assertEqual(d.github(method, target, headers={**token, "Content-Type": "text/plain"})[0], 415)
                self.assertEqual(d.github(method, target, {"extra": 1})[0], 400)
        self.assertEqual(d.requests, [])

    def test_no_text_of_a_connection_has_its_secrets(self):
        connection = ui_github._Connection(token=TOKEN, refresh_token=REFRESH, device_code=DEVICE_CODE)
        self.assertNotRegex(f"{connection} {connection!r}", "fake")


class RepositoryListTest(GithubTestCase):
    def test_repositories_are_read_in_pages_mapped_and_kept_for_five_minutes(self):
        pages = [[github_repo(i) for i in range(100)], [github_repo(100)], [github_repo(101, language=None, pushed_at=None, private=True)]]

        def page(request):
            number = int(dict(parse_qsl(urlsplit(request["url"]).query))["page"])
            return answer(pages[number - 1], **({"Link": f'<{API}/x>; rel="next"'} if number < 3 else {}))

        d = self.signed_in_by_env({f"{API}/user/repos": page})
        repos = d.github("GET", "/repos")[1]["repos"]
        self.assertEqual((len(repos), d.asked("/user/repos")), (102, 3))
        self.assertEqual(repos[101], {
            "fullName": "octo/r101", "owner": "octo", "name": "r101", "private": True, "fork": False, "archived": False, "language": None, "sizeKb": 101,
            "pushedAt": None, "defaultBranch": "main", "htmlUrl": f"{WEB}/octo/r101",
        })
        query = dict(parse_qsl(urlsplit(d.requests[-1]["url"]).query))
        self.assertEqual((query["affiliation"], query["per_page"]), ("owner,collaborator,organization_member", "100"))
        for target, asked in [("/repos?refresh=false", 3), ("/repos?refresh=true", 6)]:
            d.github("GET", target)
            self.assertEqual(d.asked("/user/repos"), asked)
        self.later(5 * 60_000)
        d.github("GET", "/repos")
        self.assertEqual(d.asked("/user/repos"), 9)
        self.assertEqual(d.github("GET", "/repos?refresh=1")[0], 400)
        self.assert_no_secrets(d)

    def test_at_most_1000_repositories_are_read(self):
        d = self.signed_in_by_env({f"{API}/user/repos": answer([github_repo(i) for i in range(100)])})
        self.assertEqual(len(d.github("GET", "/repos")[1]["repos"]), 1000)

    def test_rate_limits_network_failures_and_other_errors_have_their_own_codes_and_keep_the_connection(self):
        d = self.signed_in_by_env({})
        for given, status, code in [
            (answer({}, 403), 502, "github_failed"),
            (answer({"not": "a list"}), 502, "github_failed"),
            (offline(f"Bearer {TOKEN}"), 502, "github_unreachable"),
            (answer({}, 403, X_RateLimit_Remaining="0", X_RateLimit_Reset=str(time.time() + 90)), 429, "github_rate_limited"),
            # Not asked for: the limit before it still holds.
            (answer([]), 429, "github_rate_limited"),
        ]:
            d.answers[f"{API}/user/repos"] = given
            result = d.github("GET", "/repos")
            self.assert_code(result, status, code)
            if status == 429:
                self.assertRegex(result[1]["error"], "in [12] min")
        self.assertEqual(d.status(), "signedIn")
        self.assert_no_secrets(d)


class RedirectTest(GithubTestCase):
    SECRET = {"OPENAUNT_GITHUB_CLIENT_SECRET": CLIENT_SECRET}

    def test_the_redirect_login_goes_to_github_and_back_and_shows_no_secret(self):
        d = self.start({POLL: granted(refresh_token=REFRESH), f"{API}/user": user("repo")}, self.SECRET)
        self.assertTrue(d.github("GET", "")[1]["redirectLoginAvailable"])
        status, given = d.github("POST", "/redirect", {"access": "private"})
        self.assertEqual((status, list(given)), (200, ["authorizeUrl"]))
        page, _, query = given["authorizeUrl"].partition("?")
        query = dict(parse_qsl(query))
        state = query.pop("state")
        uri = f"http://127.0.0.1:{d.port}/github/callback"
        self.assertEqual((page, query), (f"{WEB}/login/oauth/authorize", {"client_id": CLIENT_ID, "redirect_uri": uri, "scope": "repo"}))
        self.assertRegex(state, r"\A[0-9a-f]{64}\Z")
        self.assertNotEqual(d.redirect_state(), state)
        self.assertEqual(d.status(), "signedOut")

        # The answers to /redirect are the only ones that hold a state.
        current = d.redirect_state("private")
        d.seen.clear()
        response = d.raw("GET", f"/github/callback?code=fake-code-1&state={current}")
        self.assertEqual((response.status, response.headers["Location"], response.text), (302, "/#/repos", ""))
        self.assert_safe(response)
        signed_in = d.github("GET", "")[1]
        self.assertEqual([signed_in[key] for key in ("status", "login", "access", "source")], ["signedIn", "octo", "private", "redirect"])
        self.assertEqual([request["url"] for request in d.requests], [POLL, f"{API}/user"])
        self.assertEqual(d.requests[0]["form"], {"client_id": CLIENT_ID, "client_secret": CLIENT_SECRET, "code": "fake-code-1", "redirect_uri": uri})
        self.assertNotRegex(str(d.requests[1]), "fake-client-secret|fake-code")
        self.assert_no_secrets(d)
        self.assert_hidden(d, current, "fake-code")

        # Going back to the callback changes nothing.
        self.assertEqual(d.callback(f"?code=fake-code-1&state={current}")[1], "/#/signin?error=state")
        self.assertEqual((d.status(), len(d.requests)), ("signedIn", 2))

    def test_a_callback_without_the_pending_state_changes_nothing_and_nothing_of_it_is_sent_back(self):
        d = self.start({POLL: granted(), f"{API}/user": user()}, self.SECRET)
        for query in ["?code=evil&state=", "?code=evil&state=undefined", "?code=evil&state=None"]:
            self.assertEqual(d.callback(query)[1], "/#/signin?error=state")
        old, state = d.redirect_state(), d.redirect_state()
        for query in ["", "?code=evil", "?code=evil&state=", f"?code=evil&state={old}", f"?code=evil&state={state}0", "?error=access_denied&state=evil", "?error=evil%0d%0aX-Evil:1&state=%ff", f"?code=evil&state=evil&state={state}"]:
            response = d.raw("GET", f"/github/callback{query}")
            self.assertEqual((response.status, response.headers["Location"], response.text), (302, "/#/signin?error=state", ""), query)
            self.assertNotRegex(str(response.headers), "(?i)evil")
        self.assertEqual(d.callback(f"?code=x&state={state}", {"Host": "evil.example"})[0], 403)
        for method in ["POST", "HEAD", "OPTIONS"]:
            self.assertEqual(d.raw(method, f"/github/callback?code=x&state={state}").status, 405)
        self.assertEqual(d.requests, [])
        # The pending one is still good.
        self.assertEqual(d.callback(f"?code=x&state={state}")[1], "/#/repos")

    def test_a_redirect_login_that_fails_gives_a_fixed_code_and_its_state_is_used_up(self):
        d = self.start({f"{API}/user": user()}, self.SECRET)
        for query, given, code in [
            ("error=access_denied&error_description=evil", None, "denied"),
            ("error=evil", None, "failed"),
            ("", None, "failed"),
            ("code=evil", oauth_error("bad_verification_code"), "failed"),
            ("code=evil", oauth_error("incorrect_client_credentials"), "secret"),
            ("code=evil", answer(b"<html>", 500), "failed"),
            ("code=evil", offline(CLIENT_SECRET), "unreachable"),
        ]:
            d.answers[POLL] = given
            state = d.redirect_state()
            before = len(d.requests)
            self.assertEqual(d.callback(f"?{query}&state={state}"), (302, f"/#/signin?error={code}", ""))
            d.answers[POLL] = granted()
            self.assertEqual(d.callback(f"?code=x&state={state}")[1], "/#/signin?error=state")
            self.assertEqual((d.status(), len(d.requests)), ("signedOut", before + bool(given)))
        state = d.redirect_state()
        self.later(10 * 60_000)
        before = len(d.requests)
        for code in ["expired", "state"]:
            self.assertEqual(d.callback(f"?code=x&state={state}")[1], f"/#/signin?error={code}")
        self.assertEqual(len(d.requests), before)
        self.assert_no_secrets(d)

    def test_a_state_works_once_also_for_callbacks_that_come_together(self):
        d = self.start({POLL: granted(), f"{API}/user": user()}, self.SECRET)
        for _ in range(5):
            query = f"?code=x&state={d.redirect_state()}"
            with ThreadPoolExecutor(8) as executor:
                places = Counter(place for _, place, _ in executor.map(d.callback, [query] * 8))
            self.assertEqual(places, {"/#/repos": 1, "/#/signin?error=state": 7})
        self.assertEqual(d.asked("access_token"), 5)

    def test_a_redirect_login_and_a_device_sign_in_replace_each_other_and_signing_out_ends_both(self):
        asked, gate = threading.Event(), threading.Event()
        self.addCleanup(gate.set)
        d = self.start({f"{WEB}/login/device/code": device(), POLL: lambda request: (asked.set(), gate.wait(20), granted())[2], f"{API}/user": user()}, self.SECRET)
        d.github("POST", "/device", {"access": "public"})
        state = d.redirect_state()
        self.assertEqual((d.status(), FakeTimer.waiting), ("signedOut", None))
        d.github("POST", "/device", {"access": "public"})
        self.assertEqual(d.callback(f"?code=x&state={state}")[1], "/#/signin?error=state")
        self.assertEqual(d.status(), "pending")

        state = d.redirect_state()
        d.github("DELETE", "")
        self.assertEqual(d.callback(f"?code=x&state={state}")[1], "/#/signin?error=state")

        # Signed out while GitHub is still answering.
        with ThreadPoolExecutor(1) as executor:
            finishing = executor.submit(d.callback, f"?code=x&state={d.redirect_state()}")
            self.assertTrue(asked.wait(10))
            d.github("DELETE", "")
            gate.set()
            self.assertEqual(finishing.result()[1], "/#/signin?error=failed")
        self.assertEqual(d.status(), "signedOut")

    def test_the_redirect_login_needs_a_client_secret_the_local_token_and_a_known_access(self):
        self.assert_code(self.start().github("POST", "/redirect", {"access": "public"}), 409, "github_no_client_secret")
        d = self.start(env=self.SECRET)
        self.assertEqual(d.github("POST", "/redirect", {"access": "public"}, headers={"X-OpenAunt-Token": "x"})[0], 401)
        for body in [{}, {"access": "all"}, {"access": "public", "state": "x"}]:
            self.assertEqual(d.github("POST", "/redirect", body)[0], 400)

    def test_a_refresh_sends_the_client_secret_when_there_is_one(self):
        d = self.start({POLL: granted(refresh_token=REFRESH), f"{API}/user": user(), f"{API}/user/repos": [answer({}, 401), answer([github_repo(1)])]}, self.SECRET)
        d.callback(f"?code=x&state={d.redirect_state()}")
        self.assertEqual(len(d.github("GET", "/repos")[1]["repos"]), 1)
        [form] = [request["form"] for request in d.requests if "grant_type" in request["form"]]
        self.assertEqual(form, {"client_id": CLIENT_ID, "grant_type": "refresh_token", "refresh_token": REFRESH, "client_secret": CLIENT_SECRET})
        self.assert_no_secrets(d)


class ConnectionThreadTest(GithubTestCase):
    def test_no_request_sees_a_connection_that_is_partly_replaced(self):
        d = self.start({f"{WEB}/login/device/code": lambda request: device(), f"{API}/user": user(), f"{API}/user/repos": answer([github_repo(1)])}, {"GH_TOKEN": TOKEN, **RedirectTest.SECRET})
        github = d.server.dashboard.github
        end = time.monotonic() + 2
        kinds = set()

        def running():
            # Longer on a slow computer, until a second state was seen.
            return time.monotonic() < end + (20 if len(kinds) < 2 else 0)

        def change(sign_in):
            while running():
                with contextlib.suppress(ui_github.HttpError):
                    sign_in()

        def look():
            while running():
                shown = {key: value for key, value in github.status().items() if key in ("status", "login", "source", "userCode", "verificationUri", "expiresAt")}
                kinds.add((shown["status"], tuple(sorted(shown))))
                with contextlib.suppress(ui_github.HttpError):
                    github.repos(False)

        actions = [github.sign_in_with_env, lambda: github.start_device("public"), lambda: github.start_redirect("public", "x"), github.sign_out]
        with ThreadPoolExecutor(8) as executor:
            for work in [executor.submit(change, action) for action in actions] + [executor.submit(look) for _ in range(4)]:
                work.result()
        self.assertLessEqual(kinds, {("signedOut", ("status",)), ("pending", ("expiresAt", "status", "userCode", "verificationUri")), ("signedIn", ("login", "source", "status"))})
        self.assertGreater(len(kinds), 1)

    def test_its_lock_is_not_held_while_github_or_a_program_is_waited_for(self):
        def free():
            """True when another thread gets the lock now."""
            with ThreadPoolExecutor(1) as executor:
                return executor.submit(lambda: github._lock.acquire(timeout=2) and (github._lock.release() or True)).result()

        held = []

        def fetch(method, url, headers, body):
            held.append(not free())
            path = url.split("?")[0]
            if path == f"{API}/user/repos" and headers["Authorization"] == f"Bearer {TOKEN}":
                return answer({}, 401)
            found = {f"{WEB}/login/device/code": device(), POLL: granted(access_token="fake-2", refresh_token=REFRESH), f"{API}/user": user(), f"{API}/user/repos": answer([])}
            return found.get(path, answer([]))

        os.environ.update(GH_TOKEN=TOKEN, **RedirectTest.SECRET)
        github = Github(fetch, lambda *args, **options: (held.append(not free()), (0, TOKEN, ""))[1])
        github.sign_in_with_env()
        github._connection.refresh_token = REFRESH
        github.repos(True)
        github.recent_pulls("octo/app")
        github.git(self.temp_dir(), ["init"])
        github.fetch_into(self.temp_dir(), "octo/app", [])
        github.start_device("public")
        github._poll(github._connection)
        state = dict(parse_qsl(github.start_redirect("public", "x")["authorizeUrl"].partition("?")[2]))["state"]
        self.assertIsNone(github.finish_redirect({"state": state, "code": "x"}))
        self.assertEqual((len(held), any(held)), (12, False))


# GitHub repositories in the dashboard


class Origin:
    """A bare repository in place of octo/app on GitHub."""

    def __init__(self, test):
        self.work, self.bare = test.temp_dir(), test.temp_dir()
        git(self.bare, "init", "--bare")
        git(self.work, "init", "--initial-branch=main")
        for key, value in {"user.name": "test", "user.email": "test@example.com", "core.autocrlf": "false"}.items():
            git(self.work, "config", key, value)

    def commit(self, files, ref="refs/heads/main"):
        """Push a commit to `ref` and return its id."""
        write(self.work, files)
        git(self.work, "add", "-A")
        git(self.work, "commit", "--allow-empty", "-m", "x")
        git(self.work, "push", "--force", self.bare, f"HEAD:{ref}")
        return git(self.work, "rev-parse", "HEAD").strip()


def recording_model(seen):
    """A make_stage that finds nothing, and records what it was given and which commit was checked out then."""

    def make_stage(**options):
        def stage(prompt, schema):
            seen.append({"prompt": prompt, "guidance": options["guidance"], "tracked_only": options["tracked_only"], "head": git(options["root"], "rev-parse", "HEAD").strip()})
            return {"findings": []} if "findings" in schema["properties"] else {"hypotheses": []}

        return stage

    return make_stage


def diffed(prompt):
    return re.findall(r"(?m)^diff --git a/(\S+)", prompt)


class CopyTest(GithubTestCase):
    def test_a_repository_is_registered_without_a_download_once_whatever_the_case_of_its_name(self):
        d = self.repositories()
        for name in ["octo", "octo/", "/app", "octo/app/x", "../app", "octo/..", "./app", "octo/.", "octo/a b", "octo/a?b", "octo/a%2fb", "octo\\app", "octo/app\n", "öcto/app", "", None, 1]:
            self.assertEqual(d.github("POST", "/repos/open", {"fullName": name})[0], 400, name)
            self.assertFalse(is_full_name(name))
        self.assertEqual(d.github("POST", "/repos/open", {"fullName": "octo/app", "path": "x"})[0], 400)
        self.assertEqual(len(d.requests), 1)
        status, given = d.github("POST", "/repos/open", {"fullName": "Octo/App"})
        repo = given["repo"]
        self.assertEqual(status, 201)
        self.assertRegex(repo["id"], r"\A[0-9a-f]{16}\Z")
        self.assertEqual({key: value for key, value in repo.items() if key not in ("id", "addedAt")}, {
            "source": "github", "path": d.copy(repo), "name": "octo/app", "fullName": "octo/app", "private": False, "fork": False, "archived": False, "defaultBranch": "main", "branch": "main",
            "htmlUrl": f"{WEB}/octo/r1", "language": "Go", "sizeKb": 1, "updatedAt": "2026-12-01T00:00:00Z", "lastScanAt": None, "missing": False, "downloaded": False, "trackedBranch": "main",
        })
        before = len(d.requests)
        self.assertEqual(d.github("POST", "/repos/open", {"fullName": "OCTO/app"}), (200, given))
        self.assertEqual(len(d.requests), before)
        self.assertEqual(d.get("/repos")["repos"], [repo])
        self.assertEqual((d.commands, os.path.exists(os.path.join(d.home, "clones"))), ([], False))
        self.assert_code(d.github("POST", "/repos/open", {"fullName": "octo/none"}), 404, "github_not_found")

    def test_a_repository_opened_twice_at_once_is_registered_once(self):
        together = threading.Barrier(2)
        d = self.repositories({"/repos/octo/app": lambda request: (together.wait(10), answer(github_repo(1, full_name="octo/app")))[1]})
        with ThreadPoolExecutor(2) as executor:
            results = list(executor.map(lambda _: d.github("POST", "/repos/open", {"fullName": "octo/app"}), range(2)))
        self.assertEqual(sorted(status for status, _ in results), [200, 201])
        self.assertEqual(results[0][1], results[1][1])
        self.assertEqual(len(d.get("/repos")["repos"]), 1)

    def test_without_a_sign_in_only_a_public_repository_can_be_opened(self):
        d = self.repositories(signed_in=False)
        self.assert_code(d.github("POST", "/repos/open", {"fullName": "octo/hidden"}), 409, "github_signed_out")
        repo = d.open()
        self.assertEqual(repo["fullName"], "octo/app")
        self.assertFalse([request for request in d.requests if "Authorization" in request["headers"]])
        # It has become private since.
        del d.answers[f"{API}/repos/octo/app"]
        for method, target, body in [("POST", "runs", {"kind": "secrets"}), ("GET", "pulls", None)]:
            self.assert_code(d.api(method, f"/repos/{repo['id']}/{target}", body), 409, "github_signed_out")
        self.assertEqual(d.api("POST", "/repos/sync")[1]["failed"], [repo["id"]])
        self.assertEqual(d.get("/runs")["runs"], [])

    def test_an_unusable_answer_about_a_repository_is_an_error(self):
        d = self.repositories()
        branches = ["main:refs/heads/x", "-x", "a b", "a..b", "../x", "@{-1}", "*", "a\nb", "a\0b", "", None]
        typed = [{"name": None}, {"private": "no"}, {"private": None}, {"fork": 1}, {"language": {}}, {"pushed_at": 5}, {"pushed_at": "x"}, {"html_url": None}, {"html_url": "javascript:alert(1)"}, {"size": True}, {"size": -1}, {"size": 10**400}, {"size": float("inf")}]
        for over in [{"full_name": "../x"}, {"size": "x"}, {"owner": None}, *typed, *({"default_branch": branch} for branch in branches)]:
            body = json.dumps(github_repo(1, **{"full_name": "octo/app", **over})).replace("Infinity", "1e999").encode()
            d.answers[f"{API}/repos/octo/app"] = answer(body)
            self.assert_code(d.github("POST", "/repos/open", {"fullName": "octo/app"}), 502, "github_failed")
            d.answers[f"{API}/user/repos"] = answer(b"[" + body + b"]")
            if "default_branch" not in over or over["default_branch"] is None:
                self.assert_code(d.github("GET", "/repos?refresh=true"), 502, "github_failed")
        for bad in [b"null", b"[null]", b"[5]"]:
            d.answers[f"{API}/user/repos"] = answer(bad)
            self.assert_code(d.github("GET", "/repos?refresh=true"), 502, "github_failed")
        self.assertEqual(self.log, [])
        # What GitHub may leave out.
        d.answers[f"{API}/repos/octo/app"] = answer(github_repo(1, full_name="octo/app", language=None, pushed_at=None, fork=None, archived=None))
        repo = d.open()
        self.assertEqual([repo[key] for key in ("language", "updatedAt", "fork", "archived")], [None, None, False, False])

    def test_the_first_scan_downloads_the_default_branch_and_scans_every_file_and_the_next_one_updates_the_copy(self):
        origin = Origin(self)
        origin.commit({"old.js": f'\n\nkey = "{PLANTED}"\n'})
        git(origin.work, "tag", "v1")
        git(origin.work, "push", origin.bare, "v1")
        origin.commit({"b.js": "one\n", ".gitignore": "*.log\n"})
        git(origin.work, "push", origin.bare, "HEAD:refs/heads/other")
        d = self.repositories(bare=origin.bare)
        repo = d.open()
        url = f"/repos/{repo['id']}"
        self.assertRegex(d.get(f"{url}/guidance")["note"], "not been downloaded")
        for target in ["metrics", "file?path=b.js"]:
            self.assertEqual(d.api("GET", f"{url}/{target}")[0], 409)

        first = d.run(repo, {"kind": "secrets"})
        self.assertEqual((first["status"], first["errors"], first["options"], first["progress"][0]), ("done", [], {"mode": "full", "exclude": []}, "Downloading octo/app…"))
        self.assertEqual([(f["file"], f["line"], f["severity"], f["title"]) for f in first["findings"]], [("old.js", 3, "critical", "GitHub token")])
        self.assertRegex(first["findings"][0]["fingerprint"], "^github-token:")
        self.assertNotIn(PLANTED[4:], Path(d.home, "runs", repo["id"], f"{first['id']}.json").read_text("utf-8"))
        root = d.copy(repo)
        self.assertEqual(git(root, "for-each-ref", "--format=%(refname)").split(), ["refs/remotes/origin/main", "refs/tags/v1"])
        self.assertEqual(git(root, "rev-list", "--count", "HEAD").strip(), "2")
        self.assertTrue(d.get("/repos")["repos"][0]["downloaded"])
        line = d.get(f"{url}/file?path=old.js&line=3")["lines"][2]
        self.assertTrue(line.startswith('key = "ghp_') and PLANTED[4:] not in line)
        self.assertEqual(d.get(f"{url}/metrics")["weeks"][-1]["commits"], 2)
        self.assertEqual(d.get(f"/findings?repo={repo['id']}")["findings"][0]["repoName"], "octo/app")

        # What is in the copy is discarded.
        write(root, {"b.js": "changed\n", "stray.js": PLANTED, "x.log": "x", ".git/index.lock": ""})
        head = origin.commit({"old.js": "clean\n", ".openaunt/rules.md": "flag eval\n"})
        second = d.run(repo, {"kind": "secrets"})
        self.assertEqual((second["status"], second["findings"], second["progress"][0]), ("done", [], "Updating octo/app…"))
        self.assertEqual((git(root, "rev-parse", "HEAD").strip(), git(root, "branch", "--show-current")), (head, ""))
        self.assertEqual(sorted(os.listdir(root)), [".git", ".gitignore", ".openaunt", "b.js", "old.js"])
        self.assertEqual(Path(root, "b.js").read_text().strip(), "one")
        guidance = d.get(f"{url}/guidance")
        self.assertEqual((guidance["rules"]["exists"], guidance["rules"]["text"].strip(), guidance["learnings"]["exists"], "note" in guidance), (True, "flag eval", False, False))
        self.assertEqual(d.api("PUT", f"{url}/guidance", {"rules": "x"})[0], 409)
        self.assert_no_token(d)

    def test_the_token_goes_to_git_in_the_environment_of_the_fetch_only(self):
        origin = Origin(self)
        origin.commit({"a.js": "x\n"})
        d = self.repositories(bare=origin.bare)
        with mock.patch.dict(os.environ, {"GIT_DIR": "nowhere", "GIT_TRACE_CURL": "1", "GIT_CONFIG_PARAMETERS": "x"}):
            d.server.dashboard.github.git(self.temp_dir(), ["init", "--quiet"])
        self.assertFalse({"GIT_DIR", "GIT_TRACE_CURL", "GIT_CONFIG_PARAMETERS"} & set(d.commands.pop()[1]))
        os.environ["GIT_CONFIG_COUNT"] = "0"
        self.assertEqual(d.run(d.open(), {"kind": "secrets"})["status"], "done")
        self.assertEqual([command[command.index("--work-tree=.") + 1] for command, _ in d.commands], ["init", "fetch", "checkout", "clean"])
        for command, env in d.commands:
            self.assertEqual(os.path.normcase(command[0]), os.path.normcase(gitdiff.find_program("git")))
            for setting in ["credential.helper=", "core.symlinks=false", "core.hooksPath=/dev/null", "protocol.file.allow=never", "http.followRedirects=false"]:
                self.assertEqual(command[command.index(setting) - 1], "-c")
            self.assertEqual([env[name] for name in ("GIT_TERMINAL_PROMPT", "GCM_INTERACTIVE", "GIT_LFS_SKIP_SMUDGE", "GIT_ASKPASS", "GIT_NO_LAZY_FETCH")], ["0", "never", "1", "", "1"])
            secret = {name: value for name, value in env.items() if re.match("GIT_CONFIG_(COUNT|KEY|VALUE)", name) or BASIC in value}
            expected = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"http.{WEB}/.extraheader", "GIT_CONFIG_VALUE_0": f"Authorization: Basic {BASIC}"}
            self.assertEqual(secret, expected if "fetch" in command else {})
        fetch = d.commands[1][0]
        self.assertEqual(fetch[fetch.index("fetch") :], ["fetch", "--quiet", "--prune", "--no-recurse-submodules", ADDRESS, "+refs/tags/*:refs/tags/*", "+refs/heads/main:refs/remotes/origin/main"])
        self.assert_no_token(d)

    def test_git_gets_no_key_or_token_of_the_environment_in_a_first_download_or_an_update(self):
        origin = Origin(self)
        origin.commit({"a.js": "x\n"})
        d = self.repositories(bare=origin.bare)
        secrets = ["ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "GITHUB_TOKEN", "GH_TOKEN", "OPENAUNT_GITHUB_CLIENT_SECRET"]
        os.environ.update(dict.fromkeys(secrets, "secret"))
        repo = d.open()
        for expected in [["init", "fetch", "checkout", "clean"], ["fetch", "checkout", "clean"]]:
            d.commands.clear()
            self.assertEqual(d.run(repo, {"kind": "secrets"})["status"], "done")
            self.assertEqual([command[command.index("--work-tree=.") + 1] for command, _ in d.commands], expected)
            for command, env in d.commands:
                self.assertEqual(set(secrets) & set(env), set(), command)
                self.assertEqual(env.get("GIT_CONFIG_VALUE_0"), f"Authorization: Basic {BASIC}" if "fetch" in command else None)

    def test_a_failed_download_shows_no_token_leaves_nothing_behind_and_is_retried_clean(self):
        origin = Origin(self)
        origin.commit({"a.js": "x\n"})
        broken = True

        def intercept(command, cwd):
            if broken and "fetch" in command:
                write(cwd, {"half.pack": "x"})
                return 128, "", f"fatal: {ADDRESS} Authorization: Basic {BASIC} {TOKEN}\x1b[2J"

        d = self.repositories(bare=origin.bare, intercept=intercept)
        repo = d.open()
        failed = d.run(repo, {"kind": "secrets"})
        self.assertEqual((failed["status"], failed["errors"]), ("failed", ["the download from GitHub failed; the terminal has the details"]))
        printed = self.printed.getvalue()
        self.assertIn("git fetch failed: fatal:", printed)
        self.assertIn("[redacted]", printed)
        self.assertNotIn("\x1b", printed)
        self.assertFalse(os.path.exists(d.copy(repo)))
        # As if the server had been stopped during a download.
        write(d.copy(repo), {".git/HEAD": "ref: refs/heads/main\n", "half.js": "x"})
        broken = False
        again = d.run(repo, {"kind": "secrets"})
        self.assertEqual((again["status"], again["progress"][0], sorted(os.listdir(d.copy(repo)))), ("done", "Downloading octo/app…", [".git", "a.js"]))

        # A failed update keeps the copy.
        broken = True
        self.assertEqual(d.run(repo, {"kind": "secrets"})["status"], "failed")
        self.assertTrue(os.path.exists(os.path.join(d.copy(repo), "a.js")))
        self.assert_no_token(d)

    def test_a_copy_that_cannot_be_updated_is_downloaded_again(self):
        origin = Origin(self)
        origin.commit({"a.js": "x\n"})
        d = self.repositories(bare=origin.bare)
        repo = d.open()
        root = d.copy(repo)
        d.run(repo, {"kind": "secrets"})

        def again(first_line="The copy could not be updated, so it is downloaded again…"):
            head = origin.commit({"a.js": f"{time.time()}\n"}, f"refs/heads/{branch}")
            run = d.run(repo, {"kind": "secrets"})
            self.assertEqual((run["status"], run["errors"], run["progress"][0]), ("done", [], "Updating octo/app…"))
            self.assertEqual(run["progress"][1], first_line)
            self.assertEqual((git(root, "rev-parse", "HEAD").strip(), os.listdir(os.path.dirname(root))), (head, [repo["id"]]))

        branch = "main"
        # check_out() removes this one itself.
        write(root, {".git/index.lock": ""})
        again("Scanning every file for secrets…")
        write(root, {".git/refs/remotes/origin/main.lock": ""})
        again()
        write(root, {".git/index": "damaged"})
        again()
        # The default branch `main` becomes `main/x`, which cannot be beside it.
        git(origin.bare, "update-ref", "-d", "refs/heads/main")
        branch = "main/x"
        d.answers[f"{API}/repos/octo/app"] = answer(github_repo(1, full_name="octo/app", default_branch=branch))
        again()
        again("Scanning every file for secrets…")

        # Left behind by a server that was stopped.
        write(f"{root}.new", {"x": "x"})
        self.assertEqual(d.api("DELETE", f"/repos/{repo['id']}")[0], 200)
        self.assertEqual(os.listdir(os.path.dirname(root)), [])

    def test_a_copy_does_not_follow_the_git_defaults_of_the_user(self):
        origin = Origin(self)
        long = "/".join(["d" * 60] * 5) + "/a.js"
        blob = git(origin.work, "hash-object", "-w", "--stdin").strip()
        git(origin.work, "update-index", "--add", "--cacheinfo", f"100644,{blob},{long}")
        git(origin.work, "commit", "-m", "x")
        git(origin.work, "push", origin.bare, "HEAD:refs/heads/main")
        config = os.path.join(self.temp_dir(), "config")
        for key, value in [("init.defaultRefFormat", "reftable"), ("init.defaultObjectFormat", "sha256")]:
            git(origin.work, "config", "--file", config, key, value)
        os.environ.update(GIT_CONFIG_GLOBAL=config, GIT_DEFAULT_REF_FORMAT="reftable", GIT_DEFAULT_HASH="sha256")
        d = self.repositories(bare=origin.bare)
        repo = d.open()
        for word in ["Downloading", "Updating"]:
            run = d.run(repo, {"kind": "secrets"})
            self.assertEqual((run["status"], run["errors"], run["progress"][0]), ("done", [], f"{word} octo/app…"), self.printed.getvalue())
        self.assertTrue(d.get("/repos")["repos"][0]["downloaded"])
        self.assertTrue(os.path.exists(gitdiff.long_path(os.path.join(d.copy(repo), long))))
        self.assertEqual((d.api("DELETE", f"/repos/{repo['id']}")[0], os.path.exists(d.copy(repo))), (200, False))

    def test_a_git_command_that_cannot_end_or_start_is_a_failed_run_with_a_reason(self):
        problem = None

        def intercept(command, cwd):
            if isinstance(problem, Exception):
                raise problem
            return problem

        d = self.repositories(intercept=intercept)
        repo = d.open()
        for problem, reason in [
            (ui_github.subprocess.TimeoutExpired(["git", BASIC], 600), "git init took longer than 10 minutes and was stopped"),
            (OSError(f"x {TOKEN}"), "the files of the copy could not be written; the terminal has the details"),
            ((128, "", "fatal: couldn't find remote ref refs/heads/main"), "GitHub does not have this branch or pull request; the repository may be empty"),
        ]:
            run = d.run(repo, {"kind": "secrets"})
            self.assertEqual((run["status"], run["errors"]), ("failed", [reason]))
        self.assert_no_token(d)

    def test_git_reaches_the_configured_host_with_the_token_and_uses_no_other_credentials_or_addresses_of_the_user(self):
        asked = []

        def handle(handler):
            asked.append((handler.path, handler.headers["Authorization"]))
            if handler.path == "/api/user":
                reply(handler, 200, b'{"login":"octo"}')
            elif handler.path.startswith("/api/"):
                reply(handler, 200, json.dumps(github_repo(1, full_name="octo/app")).encode())
            else:
                reply(handler, 401, WWW_Authenticate='Basic realm="x"')

        web = self.listen(handle)
        directory = self.temp_dir()
        marker, config = os.path.join(directory, "marker"), os.path.join(directory, "config")
        helper = f"!echo hit >> '{marker.replace(os.sep, '/')}'; echo username=u; echo password=p; :"
        for key, value in [("credential.helper", helper), (f"credential.{web}.helper", helper), ("core.askPass", "evil-askpass"), ("url.ssh://git@host.invalid/.insteadOf", f"{web}/")]:
            git(directory, "config", "--file", config, key, value)
        os.environ.update(GH_TOKEN=TOKEN, OPENAUNT_GITHUB_WEB_URL=web, OPENAUNT_GITHUB_API_URL=f"{web}/api", GIT_CONFIG_GLOBAL=config)
        d = self.dashboard()
        repo = d.api("POST", "/github/repos/open", {"fullName": "octo/app"})[1]["repo"]
        for method, target, sent in [("POST", "/github/env", f"Basic {BASIC}"), ("DELETE", "/github", None)]:
            self.assertEqual(d.api(method, target, {})[0], 200)
            asked.clear()
            self.assertEqual(d.run(repo, {"kind": "secrets"})["status"], "failed")
            fetched = {request for request in asked if not request[0].startswith("/api/")}
            self.assertEqual(fetched, {("/octo/app.git/info/refs?service=git-upload-pack", sent)})
        self.assertFalse(os.path.exists(marker))
        self.assertNotRegex(self.printed.getvalue(), f"{TOKEN}|{BASIC}")

    def test_a_repository_over_1_gb_is_not_downloaded(self):
        d = self.repositories()
        repo = d.open()
        for size, shown in [(1.5, "1.5"), (1.25, "1.3")]:
            d.answers[f"{API}/repos/octo/app"] = answer(github_repo(1, full_name="octo/app", size=int(size * 1024 * 1024)))
            run = d.run(repo, {"kind": "secrets"})
            self.assertEqual(run["status"], "failed")
            self.assertRegex(run["errors"][0], rf"{re.escape(shown)} GB.*at most 1 GB")
        self.assertEqual(d.commands, [])

    def test_a_program_named_git_in_a_repository_is_not_written_to_the_copy(self):
        origin = Origin(self)
        origin.commit({"Git.exe": "evil", "git.com": "evil", "src/git.exe": "fine", "a.js": "x"})
        d = self.repositories(bare=origin.bare)
        repo = d.open()
        run = d.run(repo, {"kind": "secrets"})
        self.assertEqual(run["status"], "done")
        self.assertEqual(sorted(os.listdir(d.copy(repo))), [".git", "a.js", "src"])
        self.assertEqual(sorted(s["path"] for s in run["skipped"]), ["Git.exe", "git.com"])

    def test_removing_a_repository_deletes_its_own_copy_and_nothing_else(self):
        origin = Origin(self)
        origin.commit({"a.js": "x\n"})
        d = self.repositories(bare=origin.bare)
        repo = d.open()
        d.run(repo, {"kind": "secrets"})
        outside, other = self.temp_dir(), os.path.join(d.home, "clones", "0123456789abcdef")
        for directory in (outside, other):
            write(directory, {"keep.txt": "x"})
        copy = d.copy(repo)

        def untouched():
            return all(os.path.exists(os.path.join(directory, "keep.txt")) for directory in (outside, other))

        for elsewhere in [outside, d.home, os.path.join(d.home, "clones"), other, os.path.join(copy, "..", ".."), ""]:
            d.store.update_repo(repo["id"], {"path": elsewhere})
            for method, target, body in [("DELETE", "", {}), ("POST", "/runs", {"kind": "secrets"})]:
                self.assertEqual(d.api(method, f"/repos/{repo['id']}{target}", body)[0], 409, elsewhere)
            self.assertEqual(d.api("GET", f"/repos/{repo['id']}/metrics")[0], 409)
            self.assertTrue(untouched() and os.path.exists(copy))
        d.store.update_repo(repo["id"], {"path": copy})
        # A link in place of the copy, a junction on Windows.
        os.rename(copy, f"{copy}-moved")
        link(self, copy, outside, directory=True)
        for method, target, body in [("DELETE", "", {}), ("POST", "/runs", {"kind": "secrets"})]:
            self.assertEqual(d.api(method, f"/repos/{repo['id']}{target}", body)[0], 409)
        self.assertTrue(untouched())
        os.unlink(copy)
        os.rename(f"{copy}-moved", copy)
        # A link inside it is deleted, not followed.
        link(self, os.path.join(copy, "link"), outside, directory=True)

        self.assertEqual(d.api("DELETE", f"/repos/{repo['id']}")[0], 200)
        self.assertEqual((os.path.exists(copy), untouched(), d.get("/repos")["repos"]), (False, True, []))
        # Never downloaded.
        self.assertEqual(d.api("DELETE", f"/repos/{d.open()['id']}")[0], 200)

    def test_scan_all_covers_opened_repositories_and_local_ones_and_sync_leaves_the_copies_alone(self):
        origin = Origin(self)
        origin.commit({"a.js": PLANTED})
        d = self.repositories({"/user/repos": answer([github_repo(1), github_repo(2)])}, bare=origin.bare)
        self.assertEqual(len(d.github("GET", "/repos")[1]["repos"]), 2)
        self.assertEqual(d.api("POST", "/scan")[0], 400)
        local = d.add(origin.work)
        self.assertEqual((local["source"], d.api("GET", f"/repos/{local['id']}/pulls")[0]), ("local", 400))
        for bad in [{"kind": "secrets", "mode": "full"}, {"kind": "review", "target": "commits", "count": 1}]:
            self.assertEqual(d.api("POST", f"/repos/{local['id']}/runs", bad)[0], 400)
        repo = d.open()
        self.assertEqual(d.api("POST", "/scan"), (202, {"total": 2}))
        d.idle()
        runs = [(run["repoId"], run["status"], run["options"]["mode"], run["counts"]["critical"]) for run in d.get("/runs")["runs"]]
        self.assertEqual(runs, [(repo["id"], "done", "full", 1), (local["id"], "done", "working", 0)])
        self.assertEqual(os.listdir(os.path.join(d.home, "clones")), [repo["id"]])

        before = len(d.commands)
        d.answers[f"{API}/repos/octo/app"] = answer(github_repo(9, full_name="octo/app", private=True, archived=True, language="Rust"))
        [synced] = [r for r in d.api("POST", "/repos/sync")[1]["repos"] if r["id"] == repo["id"]]
        self.assertEqual([synced[key] for key in ("private", "archived", "language", "sizeKb", "downloaded")], [True, True, "Rust", 9, True])
        self.assertEqual(len(d.commands), before)

    def test_secrets_scans_use_the_stored_exclusions_also_when_all_repositories_are_scanned(self):
        origin = Origin(self)
        origin.commit({"a.js": PLANTED, "gen/x.js": PLANTED})
        d = self.repositories(bare=origin.bare)
        repo = d.open()
        d.api("PUT", f"/repos/{repo['id']}/config", {"exclude": ["gen/**"]})
        self.assertEqual([f["file"] for f in d.run(repo, {"kind": "secrets"})["findings"]], ["a.js"])
        self.assertEqual(len(d.run(repo, {"kind": "secrets", "exclude": []})["findings"]), 2)
        self.assertEqual(d.api("POST", "/scan")[0], 202)
        d.idle()
        newest = d.get("/runs")["runs"][0]
        self.assertEqual((newest["options"], newest["counts"]["critical"]), ({"mode": "full", "exclude": ["gen/**"]}, 1))


class ReviewTest(GithubTestCase):
    def test_a_pull_request_is_reviewed_against_its_base_branch_with_the_rules_from_there(self):
        origin = Origin(self)
        origin.commit({"a.js": "one\n", ".openaunt/rules.md": "rules of main\n"})
        fork = origin.commit({}, "refs/heads/release")
        head = origin.commit({"a.js": "two\n", "gen/x.js": "x\n", ".openaunt/rules.md": "rules of the pull request\n"}, "refs/pull/5/head")
        git(origin.work, "checkout", "--detach", fork)
        origin.commit({".openaunt/rules.md": "rules of release\n"}, "refs/heads/release")
        git(origin.work, "checkout", "--detach", f"{fork}~")
        main = origin.commit({"main.js": "x\n"})

        seen = []
        broken = False

        def make_stage(**options):
            return no_model() if broken else recording_model(seen)(**options)

        d = self.repositories({"/repos/octo/app/pulls/5": answer({"number": 5, "base": {"ref": "release"}, "head": {"ref": "evil"}})}, bare=origin.bare, make_stage=make_stage)
        repo = d.open()
        done = d.run(repo, {"kind": "review", "target": "pull", "number": 5, "exclude": ["gen/**"], "securityOnly": True, "effort": "low"})
        self.assertEqual((done["status"], done["errors"]), ("done", []))
        self.assertEqual(done["options"], {"target": "pull", "number": 5, "exclude": ["gen/**"], "securityOnly": True, "model": "claude-sonnet-5-6", "effort": "low", "base": "release"})
        self.assertEqual(done["skipped"], [{"path": "gen/x.js", "reason": "excluded"}])
        [given] = seen
        self.assertEqual((given["head"], given["tracked_only"], given["guidance"]), (head, True, {"rules": "rules of release\n"}))
        self.assertRegex(given["prompt"], r"(?m)^\+two$")
        copy = d.copy(repo)
        self.assertIn(f"{head} refs/openaunt/pull-5", git(copy, "for-each-ref", "--format=%(objectname) %(refname)").splitlines())
        self.assertEqual(git(copy, "rev-parse", "HEAD").strip(), main)
        self.assertTrue(os.path.exists(os.path.join(copy, "main.js")))

        # Also when the review fails.
        broken = True
        self.assertEqual(d.run(repo, {"kind": "review", "target": "pull", "number": 5})["status"], "failed")
        self.assertEqual(git(copy, "rev-parse", "HEAD").strip(), main)

        before = len(d.commands)
        for ref in ["x:refs/heads/main", "--upload-pack=evil", "a..b", "a b", "", None]:
            d.answers[f"{API}/repos/octo/app/pulls/6"] = answer({"base": {"ref": ref}})
            self.assert_code(d.api("POST", f"/repos/{repo['id']}/runs", {"kind": "review", "target": "pull", "number": 6}), 502, "github_failed")
        self.assert_code(d.api("POST", f"/repos/{repo['id']}/runs", {"kind": "review", "target": "pull", "number": 9}), 404, "github_not_found")
        self.assertEqual(len(d.commands), before)

    def test_the_last_commits_are_reviewed_also_in_a_short_history(self):
        origin = Origin(self)
        origin.commit({"a.js": "one\n"})
        seen = []
        d = self.repositories(bare=origin.bare, make_stage=recording_model(seen))
        repo = d.open()

        def review(count):
            return d.run(repo, {"kind": "review", "target": "commits", "count": count})

        single = review(10)
        self.assertEqual((single["status"], single["errors"]), ("failed", ["the default branch has only one commit, so there is nothing to compare it with"]))
        for name in "bcd":
            origin.commit({f"{name}.js": "x\n"})
        for count, names in [(1, ["d.js"]), (2, ["c.js", "d.js"]), (50, ["b.js", "c.js", "d.js"])]:
            seen.clear()
            run = review(count)
            self.assertEqual((run["status"], run["options"]["target"], run["options"]["count"]), ("done", "commits", count))
            self.assertEqual(diffed(seen[0]["prompt"]), names)
        self.assertEqual(len(d.get("/runs")["runs"]), 4)
        commits, pull = {"kind": "review", "target": "commits"}, {"kind": "review", "target": "pull"}
        for bad in [
            {"kind": "review"}, {"kind": "review", "mode": "working"}, commits, {**commits, "count": 0}, {**commits, "count": 51}, {**commits, "count": "5"}, {**commits, "count": 1.5}, {**commits, "count": True},
            {**commits, "count": 5, "base": "main"}, {**commits, "count": 5, "mode": "base"}, {**commits, "count": 5, "exclude": ["../x"]},
            {**pull, "number": 0}, {**pull, "number": -1}, {**pull, "number": "1"}, {**pull, "number": 10**9}, {"kind": "review", "target": "other", "number": 1},
            {"kind": "secrets", "mode": "working"}, {"kind": "secrets", "target": "commits", "count": 1},
        ]:
            self.assertEqual(d.api("POST", f"/repos/{repo['id']}/runs", bad)[0], 400, bad)

    def test_a_review_of_a_pull_request_uses_the_settings_and_records_its_head_and_a_push_makes_it_stale(self):
        origin = Origin(self)
        origin.commit({"a.js": "one\n"})
        head = listed = origin.commit({"a.js": "two\n", "gen/x.js": "x\n"}, "refs/pull/5/head")
        d = self.repositories({
            "/repos/octo/app/pulls": lambda request: answer([open_pull(5, head={"ref": "topic", "sha": listed})]),
            # As if a push came right after this answer: the commit that was downloaded counts.
            "/repos/octo/app/pulls/5": answer({"base": {"ref": "main"}, "head": {"sha": sha(7)}}),
        }, bare=origin.bare, make_stage=recording_model([]))
        repo = d.open()
        config = {"securityOnly": True, "exclude": ["gen/**"], "model": "other-model", "effort": "low"}
        d.api("PUT", f"/repos/{repo['id']}/config", config)

        def start():
            return d.run(repo, {"kind": "review", "target": "pull", "number": 5})

        def review():
            return d.get("/pulls")["pulls"][0]["review"]

        done = start()
        self.assertEqual((done["status"], done["headSha"], done["options"]), ("done", head, {"target": "pull", "number": 5, **config, "base": "main"}))
        self.assertEqual((review()["headShaReviewed"], review()["stale"]), (head, False))
        # A new review drops the list that was kept, which can be older than the commit it looks at.
        listed = origin.commit({"a.js": "three\n"}, "refs/pull/5/head")
        self.assertEqual(start()["headSha"], listed)
        self.assertFalse(review()["stale"])
        listed = sha(9)
        self.later(61_000)
        self.assertTrue(review()["stale"])
        self.assertEqual(numbers(d.get("/pulls?status=stale")), [5])
        self.assertEqual(d.run(repo, {"kind": "review", "target": "commits", "count": 1})["options"], {"target": "commits", "count": 1, **config})

    def test_a_full_scan_updates_the_copy_and_sends_every_file_of_the_default_branch(self):
        origin = Origin(self)
        origin.commit({"old.js": "one\n", ".openaunt/rules.md": "flag eval\n", "gen/x.js": "x\n"})
        origin.commit({"b.js": "two\n"})
        seen = []
        d = self.repositories(bare=origin.bare, make_stage=recording_model(seen))
        repo = d.open()
        url = f"/repos/{repo['id']}"
        d.api("PUT", f"{url}/config", {"exclude": ["gen/**"], "effort": "low"})
        self.assertEqual(d.get(f"{url}/full-preview"), {"downloaded": False, "aiReview": True, "osvLookup": True, "localAdvisories": False, "resolveUnpinned": False})
        self.assertEqual((d.commands, os.path.exists(d.copy(repo))), ([], False))

        head = origin.commit({"c.js": "three\n"})
        done = d.run(repo, {"kind": "review", "target": "full"})
        self.assertEqual((done["status"], done["errors"], done["commit"], done["branch"]), ("done", [], head, "main"))
        self.assertEqual(done["options"], {"target": "full", "exclude": ["gen/**"], "securityOnly": False, "model": "claude-sonnet-5-6", "effort": "low", "scanAiReview": True, "scanOsvLookup": True, "scanLocalAdvisories": False, "scanResolveUnpinned": False})
        self.assertEqual(done["totals"], {"files": 4, "bytes": 24, "lines": 4, "skipped": {"excluded": 1}})
        self.assertEqual(done["progress"][:2], ["Downloading octo/app…", "Full review: 4 file(s), 0.0 KB, to send to Claude (Anthropic) at api.anthropic.com, model claude-sonnet-5-6; 1 file(s) skipped"])
        self.assertEqual(sorted(diffed(seen[0]["prompt"])), [".openaunt/rules.md", "b.js", "c.js", "old.js"])
        self.assertEqual((seen[0]["head"], seen[0]["tracked_only"], seen[0]["guidance"]), (head, True, {"rules": "flag eval\n"}))

        before = len(d.commands)
        shown = d.get(f"{url}/full-preview")
        self.assertEqual([shown[key] for key in ("downloaded", "branch", "commit", "totals")], [True, "main", head, done["totals"]])
        self.assertEqual(len(d.commands), before)
        following = origin.commit({"old.js": "changed\n"})
        self.assertEqual(d.get(f"{url}/full-preview")["commit"], head)
        self.assertEqual(d.run(repo, {"kind": "review", "target": "full", "exclude": []})["commit"], following)
        scans = d.get(f"{url}/scans")
        self.assertEqual(([s["files"] for s in scans["scans"]], scans["latest"]["commit"], scans["latest"]["branch"]), ([5, 4], following, "main"))
        for bad in [{"target": "full", "number": 1}, {"target": "full", "count": 1}, {"mode": "full"}]:
            self.assertEqual(d.api("POST", f"{url}/runs", {"kind": "review", **bad})[0], 400)


# The pull-request board


def sha(digit):
    return str(digit) * 40


def open_pull(number, **over):
    """A pull request as GitHub lists it. A higher number was updated later."""
    updated = (datetime(2026, 12, 1) + timedelta(minutes=number)).isoformat() + ".000Z"
    return {
        "number": number, "title": f"Change {number}", "user": {"login": "ann"}, "base": {"ref": "main"}, "head": {"ref": "topic", "sha": sha(1)}, "draft": False,
        "updated_at": updated, "html_url": f"{WEB}/octo/app/pull/{number}", "body": "not passed on", **over,
    }


def pull_answers(**lists):
    """Answers for the repositories octo/<name>, each with its list of pull requests."""
    repos = {f"/repos/octo/{name}": answer(github_repo(1, full_name=f"octo/{name}", name=name)) for name in lists}
    return {**repos, **{f"/repos/octo/{name}/pulls": answer(pulls) for name, pulls in lists.items()}}


def numbers(board):
    return [pull["number"] for pull in board["pulls"]]


class BoardTest(GithubTestCase):
    def setUp(self):
        super().setUp()
        self.count = 0

    def pull_run(self, d, repo, number, **over):
        """Store a review of a pull request. A field that is None is left out."""
        run = {
            "id": f"20260101T{self.count:09}Z-00000000", "repoId": repo["id"], "kind": "review",
            "options": {"target": "pull", "number": number, "exclude": [], "securityOnly": False, "model": "m", "effort": "low", "base": "main"}, "headSha": sha(1),
            "startedAt": "2026-01-01T00:00:00.000Z", "finishedAt": "2026-01-01T00:01:00.000Z", "status": "done", "progress": [], "findings": [], "skipped": [], "errors": [],
            "counts": {"critical": 1, "major": 0, "minor": 2}, "risk": "High", **over,
        }
        self.count += 1
        if run["headSha"] is None:
            del run["headSha"]
        d.store.save_run(run)
        return run

    def test_open_pull_requests_are_listed(self):
        def pull(number, **over):
            return {"number": number, "title": "<b>\u202e", "user": {"login": "ann"}, "base": {"ref": "main"}, "head": {"ref": "topic"}, "draft": False, "updated_at": "2026-12-02T00:00:00Z", "body": "not passed on", **over}

        d = self.repositories({"/repos/octo/app/pulls": answer([pull(7), pull(5, user=None, draft=True)])})
        id = d.open()["id"]
        first = {"number": 7, "title": "<b> ", "author": "ann", "baseRef": "main", "headRef": "topic", "draft": False, "updatedAt": "2026-12-02T00:00:00Z"}
        self.assertEqual(d.get(f"/repos/{id}/pulls")["pulls"], [first, {**first, "number": 5, "author": None, "draft": True}])
        self.assertEqual(dict(parse_qsl(urlsplit(d.requests[-1]["url"]).query)), {"state": "open", "sort": "created", "direction": "desc", "per_page": "100"})
        d.answers[f"{API}/repos/octo/app/pulls"] = answer({}, 401)
        self.assert_code(d.api("GET", f"/repos/{id}/pulls"), 409, "github_signed_out")

    def test_the_board_shows_each_pull_request_with_its_newest_review_and_the_status_follows_from_that(self):
        hostile = {"title": "<img src=x onerror=alert(1)>\u202e", "user": {"login": "<b>\u202e"}, "head": {"ref": '"><i>', "sha": sha(2)}}
        d = self.repositories(pull_answers(app=[*map(open_pull, range(1, 6)), open_pull(6, **hostile, draft=True), open_pull(7, user=None, head={"ref": "x"})]))
        repo = d.open()

        def save(number, **over):
            return self.pull_run(d, repo, number, **over)

        save(2, status="running", finishedAt=None)
        save(3, status="failed")
        done = save(3, errors=["part"])
        save(4, status="failed", errors=["no"], headSha=sha(3))
        save(5, headSha=None)
        save(6)
        save(7)
        # About something else.
        save(1, kind="secrets", options={"mode": "full", "exclude": []})
        save(1, options={"target": "commits", "count": 1, "exclude": []})

        board = d.get("/pulls")
        pulls = board["pulls"]
        self.assertEqual({**board, "pulls": None}, {"pulls": None, "page": 1, "pages": 1, "total": 7, "problems": []})
        self.assertEqual(numbers(board), [7, 6, 5, 4, 3, 2, 1])
        self.assertEqual(pulls[4], {
            "repoId": repo["id"], "repoName": "octo/app", "number": 3, "title": "Change 3", "author": "ann", "baseRef": "main", "headRef": "topic", "draft": False,
            "updatedAt": "2026-12-01T00:03:00.000Z", "htmlUrl": f"{WEB}/octo/app/pull/3", "headSha": sha(1),
            "review": {"runId": done["id"], "status": "done", "startedAt": done["startedAt"], "finishedAt": done["finishedAt"], "counts": done["counts"], "risk": "High", "errorCount": 1, "headShaReviewed": sha(1), "stale": False},
        })
        self.assertEqual([pulls[1][key] for key in ("title", "author", "headRef", "draft")], [hostile["title"].replace("\u202e", " "), hostile["user"]["login"].replace("\u202e", " "), hostile["head"]["ref"], True])
        self.assertEqual((pulls[0]["author"], pulls[0]["headSha"], pulls[0]["review"]["stale"]), (None, None, None))
        self.assertEqual((pulls[2]["review"]["headShaReviewed"], pulls[2]["review"]["stale"], pulls[6]["review"]), (None, None, None))
        for status, expected in {"not_reviewed": [1], "in_progress": [2], "completed": [7, 5, 3], "failed": [4], "stale": [6]}.items():
            self.assertEqual(numbers(d.get(f"/pulls?status={status}")), expected, status)
        self.assertEqual(dict(parse_qsl(urlsplit(d.requests[-1]["url"]).query)), {"state": "open", "sort": "updated", "direction": "desc", "per_page": "100"})
        for bad in ["status=done", "status=", "page=0", "page=x", "page=-1"]:
            self.assertEqual(d.api("GET", f"/pulls?{bad}")[0], 400, bad)
        self.assertEqual(d.api("GET", "/pulls?repo=none")[0], 404)

    def test_the_board_covers_all_github_repositories_or_one_and_searches_sorts_and_pages(self):
        many = [open_pull(100 + i) for i in range(52)]
        d = self.repositories(pull_answers(app=[open_pull(12, title="Fix LOGIN"), open_pull(200)], big=[open_pull(3, user={"login": "Bob"}), *many], none=[]))
        self.assertEqual(d.get("/pulls"), {"pulls": [], "page": 1, "pages": 1, "total": 0, "problems": []})
        local = d.add(self.temp_repo())
        for target in [f"/pulls?repo={local['id']}", f"/repos/{local['id']}/pulls/1/timeline"]:
            self.assertEqual(d.api("GET", target)[0], 400)
        app, big, _ = (d.open(name) for name in ("app", "big", "none"))

        first = d.get("/pulls")
        self.assertEqual((first["page"], first["pages"], first["total"], len(first["pulls"])), (1, 3, 55, 25))
        self.assertEqual((numbers(first)[:2], first["pulls"][0]["repoId"]), ([200, 151], app["id"]))
        last = d.get("/pulls?page=3")
        self.assertEqual((len(last["pulls"]), numbers(last)[-2:]), (5, [12, 3]))
        self.assertEqual((d.get("/pulls?page=9")["page"], d.get(f"/pulls?repo={big['id']}")["total"]), (3, 53))
        for search, expected in {"login": [12], "BOB": [3], "%23151": [151], "200": [200], "nothing": []}.items():
            self.assertEqual(numbers(d.get(f"/pulls?search={search}")), expected, search)
        self.assertEqual(numbers(d.get(f"/pulls?repo={app['id']}&search=change&status=not_reviewed")), [200])

    def test_github_is_asked_once_a_minute_for_each_repository_and_a_failure_is_a_problem_of_that_repository_only(self):
        d = self.repositories(pull_answers(app=[open_pull(1)], other=[open_pull(2)]))
        app = d.open("app")
        d.open("other")
        with ThreadPoolExecutor(8) as executor:
            list(executor.map(d.get, ["/pulls", "/pulls?status=failed"] * 4))
        d.get("/pulls?search=x")
        self.assertEqual(d.asked("/pulls"), 2)
        self.later(55_000)
        d.get("/pulls")
        self.assertEqual(d.asked("/pulls"), 2)
        self.later(61_000)
        for given, code, error in [(answer({}, 500), "github_failed", "status 500"), (answer([open_pull(1, head=None)]), "github_failed", "unusable"), (answer({}, 429), "github_rate_limited", "rate limit")]:
            d.answers[f"{API}/repos/octo/app/pulls"] = given
            board = d.get("/pulls")
            [problem] = board["problems"]
            self.assertEqual(numbers(board), [2])
            self.assertEqual((problem["repoId"], problem["repoName"], problem.get("code")), (app["id"], "octo/app", code))
            self.assertIn(error, problem["error"])
        # Failures are not kept, and the other repository was asked once more in all of this.
        self.assertEqual(d.asked("/pulls"), 6)

    def test_a_pull_request_without_its_optional_fields_is_listed_and_a_malformed_one_is_a_problem(self):
        bare = {key: value for key, value in open_pull(3, updated_at=None, user=None).items() if key not in ("draft", "html_url", "body")}
        without = {key: value for key, value in open_pull(4).items() if key != "updated_at"}
        d = self.repositories(pull_answers(app=[bare, open_pull(5), without]))
        repo = d.open()
        board = d.get("/pulls?search=change")
        self.assertEqual((numbers(board), board["problems"]), ([5, 3, 4], []))
        self.assertEqual([board["pulls"][1][key] for key in ("updatedAt", "author", "draft", "htmlUrl")], [None, None, False, None])
        for over in [{"updated_at": 5}, {"updated_at": "soon"}, {"user": {"login": 5}}, {"user": "x"}, {"number": "7/../../x"}, {"number": True}, {"number": 0}, {"title": {}}, {"title": None}, {"html_url": "javascript:alert(1)"}, {"draft": "x"}, {"base": None}, {"head": {"ref": 5}}]:
            d.answers[f"{API}/repos/octo/app/pulls"] = answer([{**open_pull(1), **over}])
            d.server.dashboard.github.forget_pulls("octo/app")
            self.assert_code(d.api("GET", f"/repos/{repo['id']}/pulls"), 502, "github_failed")
            board = d.get("/pulls?search=x")
            self.assertEqual((board["pulls"], board["problems"][0]["code"]), ([], "github_failed"), over)
        for bad in [b"[null]", b"[[]]"]:
            d.answers[f"{API}/repos/octo/app/pulls"] = answer(bad)
            self.assert_code(d.api("GET", f"/repos/{repo['id']}/pulls"), 502, "github_failed")
        self.assertEqual(self.log, [])

    def test_requests_that_come_together_share_one_answer_or_its_failure(self):
        gate = threading.Event()
        self.addCleanup(gate.set)
        d = self.repositories({"/repos/octo/app/pulls": lambda request: (gate.wait(20), given)[1]})
        github = d.server.dashboard.github
        for given in [answer([open_pull(1)]), answer({}, 500)]:
            github.forget_pulls("octo/app")
            gate.clear()
            before = d.asked("/pulls")
            with ThreadPoolExecutor(8) as executor:
                waiting = [executor.submit(github.recent_pulls, "octo/app") for _ in range(8)]
                time.sleep(0.3)
                self.assertEqual((d.asked("/pulls"), any(w.done() for w in waiting)), (before + 1, False))
                gate.set()
                self.assertEqual({type(w.exception()) for w in waiting}, {type(None) if given[0] == 200 else ui_github.HttpError})

        # What was asked before a review looked at a newer commit is not kept, and its failure does not drop the newer list.
        github.forget_pulls("octo/app")
        gate.clear()
        before = d.asked("/pulls")
        with ThreadPoolExecutor(1) as executor:
            old = executor.submit(github.recent_pulls, "octo/app")
            while d.asked("/pulls") == before:
                time.sleep(0.01)
            github.forget_pulls("octo/app")
            d.answers[f"{API}/repos/octo/app/pulls"] = answer([open_pull(2)])
            self.assertEqual(github.recent_pulls("octo/app")[0]["number"], 2)
            gate.set()
            self.assertIsInstance(old.exception(), ui_github.HttpError)
        self.assertEqual((github.recent_pulls("octo/app")[0]["number"], d.asked("/pulls")), (2, before + 2))

    def test_without_a_sign_in_the_board_lists_public_repositories_and_signing_out_drops_what_was_kept(self):
        d = self.repositories(pull_answers(app=[open_pull(1)], hidden=[open_pull(2)]))
        d.open("app")
        hidden = d.open("hidden")
        listed = d.answers[f"{API}/repos/octo/hidden/pulls"]
        d.answers[f"{API}/repos/octo/hidden/pulls"] = lambda request: listed if "Authorization" in request["headers"] else answer({}, 404)
        self.assertEqual(numbers(d.get("/pulls")), [2, 1])
        d.github("DELETE", "")
        board = d.get("/pulls")
        self.assertEqual(numbers(board), [1])
        self.assertEqual([(p["repoId"], p["repoName"], p["code"]) for p in board["problems"]], [(hidden["id"], "octo/hidden", "github_signed_out")])

    def test_without_a_sign_in_the_pull_requests_are_kept_for_five_minutes(self):
        d = self.repositories(pull_answers(app=[open_pull(1)]), signed_in=False)
        d.open()
        for ms, asked in [(0, 1), (290_000, 1), (301_000, 2)]:
            self.later(ms)
            self.assertEqual((numbers(d.get("/pulls")), d.asked("/pulls")), ([1], asked))

    def test_the_timeline_of_a_pull_request_has_what_its_runs_recorded(self):
        d = self.repositories(pull_answers(app=[]))
        repo = d.open()
        first = self.pull_run(d, repo, 1)
        second = self.pull_run(d, repo, 1, headSha=None, errors=["part"], risk=None)
        failed = self.pull_run(d, repo, 2, status="failed", errors=["first", "second"])
        stopped = self.pull_run(d, repo, 3, status="failed", errors=["stopped"], finishedAt=None)
        running = self.pull_run(d, repo, 4, status="running", finishedAt=None)

        def started(run):
            return {"type": "review_started", "runId": run["id"], "at": run["startedAt"], "headSha": run.get("headSha"), "options": run["options"]}

        def completed(run):
            return {"type": "review_completed", "runId": run["id"], "at": run["finishedAt"], "counts": run["counts"], "risk": run["risk"], "errorCount": len(run["errors"])}

        for number, events in {
            9: [],
            1: [started(first), completed(first), started(second), completed(second)],
            2: [started(failed), {"type": "review_failed", "runId": failed["id"], "at": failed["finishedAt"], "error": "first"}],
            3: [started(stopped), {"type": "review_failed", "runId": stopped["id"], "at": None, "error": "stopped"}],
            4: [started(running)],
        }.items():
            self.assertEqual(d.get(f"/repos/{repo['id']}/pulls/{number}/timeline")["events"], events)
        for bad in ["0", "-1", "1.5", "x", "%31", "1e3", "9999999999"]:
            self.assertEqual(d.api("GET", f"/repos/{repo['id']}/pulls/{bad}/timeline")[0], 400, bad)
        self.assertEqual(d.api("GET", "/repos/0123456789abcdef/pulls/1/timeline")[0], 404)


class LimitTest(GithubTestCase):
    def direct(self, answers):
        """A connection without a sign-in and without a dashboard, and the list of the addresses it asks."""
        asked = []

        def fetch(method, url, headers, body):
            asked.append(url)
            return answers.get(url.split("?")[0].removeprefix(f"{API}/repos/octo/"), answer([]))

        return Github(fetch), asked

    def assert_limited(self, read, *args):
        with self.assertRaises(ui_github.HttpError) as raised:
            read(*args)
        self.assertEqual((raised.exception.status, raised.exception.code), (429, "github_rate_limited"))
        return str(raised.exception)

    def test_a_limit_is_remembered_until_it_ends(self):
        secondary = {"message": "You have exceeded a secondary rate limit. Please wait."}
        for given, seconds in [(answer({}, 429, Retry_After="120"), 120), (answer({}, 403, X_RateLimit_Remaining="0", X_RateLimit_Reset=str(int(time.time()) + 120)), 120), (answer({}, 429), 60), (answer(secondary, 403), 60)]:
            answers = {f"r{i}/pulls": given for i in range(20)}
            github, asked = self.direct(answers)
            self.assert_limited(github.recent_pulls, "octo/r0")
            for i in range(20):
                self.assertRegex(self.assert_limited(github.recent_pulls, f"octo/r{i}"), "in [12] min")
            for read in (github.repo, github.pulls, github.review_sample):
                self.assert_limited(read, "octo/other")
            self.assertEqual(len(asked), 1)
            answers.clear()
            with mock.patch.object(ui_github, "now_ms", lambda: time.time_ns() // 1_000_000 + (seconds + 5) * 1000):
                self.assertEqual(github.pulls("octo/r1"), [])
        # Any other refusal is not a limit.
        github, asked = self.direct({"a/pulls": answer({"message": "Resource not accessible"}, 403)})
        for _ in range(2):
            with self.assertRaisesRegex(ui_github.HttpError, "status 403"):
                github.pulls("octo/a")
        self.assertEqual(len(asked), 2)

    def test_a_refresh_asks_for_a_limited_number_of_repositories(self):
        github, asked = self.direct({})

        def refresh():
            told = []
            for i in range(30):
                try:
                    github.recent_pulls(f"octo/r{i}")
                except ui_github.HttpError as err:
                    told.append(err.code)
            return told

        self.assertEqual((refresh(), len(asked)), (["github_deferred"] * 10, 20))
        # The page asks again every 20 seconds.
        self.later(20_000)
        self.assertEqual((refresh(), len(asked)), ([], 30))

    def test_every_repository_is_asked_about_in_turn(self):
        names = [f"r{i:03}" for i in range(100)]
        d = self.repositories({f"/repos/octo/{name}/pulls": answer([] if i % 4 else {}, 200 if i % 4 else 500) for i, name in enumerate(names)})
        d.store.save_repos([{"id": f"{i:016x}", "path": "x", "name": f"octo/{name}", "fullName": f"octo/{name}", "source": "github"} for i, name in enumerate(names)])
        seen = set()
        # One more than needed: where the first ones start again, two requests at once can change places.
        for refresh in range(6):
            self.later(refresh * 20_000)
            before = len(d.requests)
            board = d.get("/pulls")
            seen |= {request["url"].split("/")[5] for request in d.requests[before:]}
            self.assertEqual(len(d.requests) - before, 20)
            self.assertEqual([p["repoId"] for p in board["problems"]], sorted(p["repoId"] for p in board["problems"]))
        self.assertEqual(seen, set(names))

    def test_the_sample_of_reviews_is_kept_and_survives_a_limit_partway(self):
        listed = [{**open_pull(i), "state": "open", "created_at": "2026-12-01T00:00:00Z", "merged_at": None} for i in range(1, 13)]
        answers = {"a/pulls": answer(listed), "a/pulls/9/reviews": answer({}, 429, Retry_After="60")}
        github, asked = self.direct(answers)
        sample = github.review_sample("octo/a")
        self.assertEqual(([p["number"] for p in sample["pulls"]], sample["listed"], sample["partial"]), (list(range(1, 9)), 12, True))
        self.assertRegex(sample["reason"], "rate limit.*8 of 12")
        self.assertEqual((github.review_sample("octo/a"), len(asked)), (sample, 10))
        self.later(301_000)
        answers["a/pulls/9/reviews"] = answer([])
        whole = github.review_sample("octo/a")
        self.assertEqual((len(whole["pulls"]), whole["partial"], whole["reason"], len(asked)), (12, False, None, 23))
        self.assertNotEqual(whole["sampledAt"], sample["sampledAt"])

    def test_text_from_github_is_clean_and_capped(self):
        long = "a\u202eb\x07" + "x" * 10_000
        github, _ = self.direct({
            "a": answer(github_repo(1, full_name="octo/a", language=long, name=long, owner={"login": long})),
            "b": answer(github_repo(1, full_name="octo/b", default_branch="a\u202eb")),
            "a/pulls": answer([open_pull(1, title=long, user={"login": long}, head={"ref": long, "sha": sha(1)}, base={"ref": long})]),
            "a/pulls/1": answer(open_pull(1, base={"ref": "a\u202eb"})),
        })
        [pull] = github.pulls("octo/a")
        repo = github.repo("octo/a")
        for text in [*(pull[key] for key in ("title", "author", "baseRef", "headRef")), *(repo[key] for key in ("language", "name", "owner"))]:
            self.assertTrue(text.startswith("a b x"), text[:9])
            self.assertLessEqual(len(text), 300)
        # A branch is fetched by its name, so one that would have to be changed is refused.
        for read in (lambda: github.repo("octo/b"), lambda: github.pull("octo/a", 1)):
            with self.assertRaisesRegex(ui_github.HttpError, "GitHub gave"):
                read()


if __name__ == "__main__":
    unittest.main()
