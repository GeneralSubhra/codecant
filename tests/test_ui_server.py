import contextlib
import http.client
import io
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from random import Random
from types import SimpleNamespace
from unittest import mock

from openaunt.gitdiff import git, long_path, real_path
from openaunt.ui import server as ui_server
from openaunt.ui.server import start_server
from openaunt.ui.store import iso_date, make_private, new_run_id, now_ms
from test_gitdiff import temp_dir, temp_repo, write

PROJECT = Path(__file__).parent.parent
# Joined at runtime so that no secret-shaped string sits in this file.
SECRET = "gh" + "p_" + "a1" * 18
CSP = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


def finding(**over):
    return {"file": "a.js", "line": 1, "severity": "major", "category": "bug", "title": "model bug", "body": "b", **over}


def fake_model(findings=(), gate=None):
    """A make_stage that reports `findings` and keeps them all. `gate`, if given, is waited for before each answer."""

    def stage(prompt, schema):
        if gate:
            gate.wait(20)
        if "hypotheses" in schema["properties"]:
            return {"hypotheses": []}
        if "findings" in schema["properties"]:
            return {"findings": list(findings)}
        return {"verdicts": [{"index": i, "keep": True, "reason": ""} for i in range(len(findings))]}

    return lambda **options: stage


def no_model(**options):
    raise AssertionError("the model was called")


def no_audit(prompt, schema, next_turn):
    raise AssertionError("the model was called for an audit")


def no_web(scheme, host, port, path, timeout):
    raise AssertionError("a web site was asked")


def no_txt(name):
    raise AssertionError("the DNS was asked")


def no_osv(url, body=None):
    raise AssertionError("OSV.dev was asked")


def stored_run(repo, **over):
    now = iso_date(now_ms())
    return {
        "id": new_run_id(),
        "repoId": repo["id"],
        "kind": "secrets",
        "options": {"mode": "working", "exclude": []},
        "startedAt": now,
        "finishedAt": now,
        "status": "done",
        "progress": [],
        "findings": [],
        "skipped": [],
        "errors": [],
        "counts": {"critical": 0, "major": 0, "minor": 0},
        "risk": "Low",
        **over,
    }


class Dashboard:
    """A running server on its own data directory, with helpers to call it."""

    def __init__(self, test, make_stage=no_model, home=None, github=None, osv=no_osv, audit_stage=no_audit, web=no_web, txt=no_txt):
        self.home = home or test.temp_dir()
        with mock.patch.dict(os.environ, {"OPENAUNT_HOME": self.home}):
            self.server = start_server(0, make_stage, github, osv, audit_stage, web, txt)
        self.port, self.token, self.url = self.server.port, self.server.token, self.server.url
        self.origin = f"http://127.0.0.1:{self.port}"
        self.store = self.server.dashboard.store
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self._stopped = False
        test.addCleanup(self.stop)

    def stop(self):
        if not self._stopped:
            self._stopped = True
            self.server.shutdown()
            self.server.server_close()

    def raw(self, method, target, headers={}, body=None):
        """Sends only these headers, and a Host and a Content-Length if they are not among them."""
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        connection.putrequest(method, target, skip_host="Host" in headers, skip_accept_encoding=True)
        body = body.encode() if isinstance(body, str) else body or b""
        if method != "GET" and "Content-Length" not in headers:
            connection.putheader("Content-Length", str(len(body)))
        for name, value in headers.items():
            connection.putheader(name, value)
        connection.endheaders(body)
        response = connection.getresponse()
        text = response.read().decode()
        connection.close()
        return SimpleNamespace(status=response.status, headers=response.headers, text=text)

    def send(self, data, wait=True):
        """What the server sends back for these bytes, until it closes the connection."""
        with socket.create_connection(("127.0.0.1", self.port), timeout=20) as connection:
            connection.sendall(data)
            if wait:
                connection.shutdown(socket.SHUT_WR)
            answer = b""
            while chunk := connection.recv(65536):
                answer += chunk
        return answer.decode()

    def api(self, method, target, body=None, headers=None):
        headers = {"X-OpenAunt-Token": self.token} if headers is None else headers
        if method != "GET":
            headers = {"Content-Type": "application/json", **headers}
        response = self.raw(method, f"/api{target}", headers, None if body is None else json.dumps(body))
        return response.status, json.loads(response.text)

    def get(self, target):
        status, answer = self.api("GET", target)
        assert status == 200, answer
        return answer

    def add(self, root):
        status, answer = self.api("POST", "/repos", {"path": root})
        assert status == 201, answer
        return answer["repo"]

    def idle(self):
        deadline = time.monotonic() + 30
        while self.get("/state")["job"]:
            assert time.monotonic() < deadline, "the job does not end"
            time.sleep(0.01)

    def run(self, repo, body):
        """Start a run and return it when it has finished."""
        status, answer = self.api("POST", f"/repos/{repo['id']}/runs", body)
        assert status == 202, answer
        self.idle()
        return self.get(f"/runs/{repo['id']}/{answer['runId']}")["run"]


class UiTestCase(unittest.TestCase):
    def setUp(self):
        # What the server prints for the terminal.
        self.log = []
        patch = mock.patch.object(ui_server, "_log", self.log.append)
        patch.start()
        self.addCleanup(patch.stop)

    def temp_dir(self):
        return real_path(temp_dir(self, "openaunt-ui-"))

    def temp_repo(self, files=None):
        root = real_path(temp_repo(self, files or {"a.js": "one\n"}))
        git(root, "config", "core.autocrlf", "false")
        return root

    def dashboard(self, **options):
        return Dashboard(self, **options)

    def assert_safe(self, response):
        """The headers that every answer has, and none that tells about the server or lets another site in."""
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIsNone(response.headers["Server"])
        self.assertFalse([name for name in response.headers if name.lower().startswith("access-control-")])


class LogTest(unittest.TestCase):
    def test_paths_are_printed_in_their_normal_form(self):
        home = os.path.abspath("home")
        for path in [os.path.join(home, "repos.json"), *([r"\\server\share\repos.json"] if os.name == "nt" else [])]:
            for spelling in [path, long_path(path)]:
                with mock.patch("sys.stderr", io.StringIO()) as stderr:
                    ui_server._log(PermissionError(13, "Permission denied", spelling))
                self.assertRegex(stderr.getvalue(), rf"\Aopenaunt: E[A-Z]+: .+, open '{re.escape(path)}'\n\Z")


class ServerTest(UiTestCase):
    def test_the_server_listens_on_127_0_0_1_only(self):
        self.assertEqual(self.dashboard().server.socket.getsockname()[0], "127.0.0.1")

    def test_an_unexpected_error_answers_500_without_a_stack_trace_or_a_path(self):
        d = self.dashboard()
        error = PermissionError(13, "Permission denied", os.path.abspath("/private/place"))
        with mock.patch("openaunt.ui.store.read_text", side_effect=error):
            response = d.raw("GET", "/api/repos", {"X-OpenAunt-Token": d.token})
        self.assertEqual(response.status, 500)
        self.assertEqual(list(json.loads(response.text)), ["error"])
        self.assertNotRegex(response.text, r"private|Permission|EACCES|Traceback|\.py")
        self.assert_safe(response)
        self.assertEqual(self.log, [error])

    def test_every_request_needs_the_right_host_and_every_response_has_the_security_headers(self):
        d = self.dashboard()
        self.assertEqual(d.url, f"http://127.0.0.1:{d.port}/#token={d.token}")
        self.assertRegex(d.token, r"\A[0-9a-f]{64}\Z")
        headers = {"X-OpenAunt-Token": d.token}
        for host in ["evil.example", f"evil.example:{d.port}", "127.0.0.1", f"127.0.0.1:{d.port + 1}", f"localhost.evil.example:{d.port}", ""]:
            for target in ["/", "/api/state"]:
                response = d.raw("GET", target, {**headers, "Host": host})
                self.assertEqual(response.status, 403, host)
                self.assert_safe(response)
        self.assertIn(" 403 ", d.send(b"GET / HTTP/1.0\r\n\r\n"))
        evil = {"Origin": "https://evil.example"}
        responses = [
            d.raw("GET", "/"),
            d.raw("GET", "/api/state", {**headers, "Host": f"localhost:{d.port}"}),
            d.raw("GET", "/api/state", {**headers, **evil}),
            d.raw("OPTIONS", "/api/state"),
            d.raw("OPTIONS", "/api/state", evil),
            d.raw("GET", "/missing"),
        ]
        self.assertEqual([r.status for r in responses], [200, 200, 403, 401, 403, 404])
        for response in responses:
            self.assert_safe(response)
        self.assertEqual(responses[0].headers["Content-Security-Policy"], CSP)

    def test_the_api_needs_the_token_in_the_header_only(self):
        d = self.dashboard()
        for headers in [{}, {"X-OpenAunt-Token": ""}, {"X-OpenAunt-Token": "x" * 64}, {"X-OpenAunt-Token": f"{d.token}0"}, {"X-OpenAunt-Token": "é" * 64}, {"Cookie": f"token={d.token}"}, {"Cookie": f"openaunt-session-{d.port}={d.token}"}]:
            response = d.raw("GET", f"/api/state?token={d.token}&X-OpenAunt-Token={d.token}", headers)
            self.assertEqual(response.status, 401)
            self.assertNotIn(d.token, response.text)
            self.assertIsNone(response.headers["Set-Cookie"])

    def test_changes_need_a_json_content_type_and_a_json_object_of_at_most_1_mb(self):
        d = self.dashboard()

        def post(type, body):
            return d.raw("POST", "/api/repos", {"X-OpenAunt-Token": d.token, **({"Content-Type": type} if type else {})}, body).status

        for type in [None, "text/plain", "application/x-www-form-urlencoded", "application/jsonx"]:
            self.assertEqual(post(type, "{}"), 415, type)
        for body in ["{", "[]", "null", "1", "NaN", '{"path": NaN}', "[" * 100_000, "\ufeff{}", b"\xff"]:
            self.assertEqual(post("application/json", body), 400, body[:20])
        self.assertEqual(post("application/json; charset=utf-8", "{}"), 400)

        def sized(n):
            return json.dumps({"path": "x" * (n - 12)})

        self.assertEqual(len(sized(1024 * 1024)), 1024 * 1024)
        self.assertEqual(post("application/json", sized(1024 * 1024)), 400)
        self.assertEqual(post("application/json", sized(1024 * 1024 + 1)), 413)
        self.assertEqual(d.raw("GET", "/api/scan", {"X-OpenAunt-Token": d.token}).status, 405)

    def test_only_the_listed_static_files_are_served(self):
        d = self.dashboard()
        page = d.raw("GET", "/")
        self.assertEqual(page.headers["Content-Type"], "text/html; charset=utf-8")
        self.assertIn("OpenAunt", page.text)
        for name, type in {"app.js": "text/javascript; charset=utf-8", "style.css": "text/css; charset=utf-8", "favicon.svg": "image/svg+xml"}.items():
            self.assertEqual(d.raw("GET", f"/{name}").headers["Content-Type"], type)
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"{d.origin}/logo.png", timeout=30) as logo:
            self.assertEqual((logo.headers["Content-Type"], logo.read()), ("image/png", (PROJECT / "openaunt/ui/public/logo.png").read_bytes()))
            self.assert_safe(logo)
        self.assertEqual(set(ui_server.STATIC), {"/", "/app.js", "/style.css", "/favicon.svg", "/logo.png"})
        self.assertEqual(page.text.count('src="/logo.png" alt="OpenAunt"'), 3)
        for target in ["/logo.jpg", "/../server.py", "/..%2fserver.py", "/%2e%2e/server.py", "/..\\server.py", "/server.py", "/public/index.html", "//index.html", "/index.html", "//", "//app.js", "//api/state", "/app.js/", "/__class__"]:
            self.assertEqual(d.raw("GET", target, {"X-OpenAunt-Token": d.token}).status, 404, target)
        self.assertEqual(d.raw("POST", "/").status, 405)

    def test_no_answer_sets_a_cookie_and_no_other_header_is_needed(self):
        d = self.dashboard()
        self.assertEqual(d.api("POST", "/repos/sync")[0], 200)
        for target in ["/", "/app.js", "/missing", "/api/state"]:
            for headers in [{}, {"X-OpenAunt-Token": d.token}]:
                self.assertIsNone(d.raw("GET", target, headers).headers["Set-Cookie"])

    def test_a_request_from_another_site_is_refused(self):
        d = self.dashboard()
        token = {"X-OpenAunt-Token": d.token}
        for origin in ["https://evil.example", "null", "", f"http://127.0.0.1:{d.port + 1}", f"https://127.0.0.1:{d.port}", f"http://localhost:{d.port}", f"{d.origin}/", f"{d.origin}.evil.example"]:
            for method in ["GET", "POST"]:
                self.assertEqual(d.api(method, "/repos", {}, {**token, "Origin": origin})[0], 403, origin)
        self.assertEqual(d.api("GET", "/state", headers={**token, "Origin": d.origin})[0], 200)
        self.assertEqual(d.api("GET", "/state", headers={"Origin": d.origin})[0], 401)
        local = {"Host": f"localhost:{d.port}", "Origin": f"http://localhost:{d.port}"}
        self.assertEqual(d.api("GET", "/state", headers={**token, **local})[0], 200)

    def test_a_get_changes_nothing_on_disk(self):
        d = self.dashboard()
        root = self.temp_repo()
        repo = d.add(root)
        write(root, {"a.js": f"{SECRET}\n", ".openaunt/rules.md": "x\n"})
        run = d.run(repo, {"kind": "secrets"})
        found = {"id": new_run_id(), "domain": "acme.com", "targetId": "x", "startedAt": run["startedAt"], "finishedAt": None, "status": "failed", "progress": [], "result": None, "summary": None, "checks": None, "errors": []}
        d.store.save_discovery(found)

        def files():
            return {str(p): (p.read_bytes(), p.stat().st_mtime_ns) for top in (d.home, root) for p in Path(top).rglob("*") if p.is_file()}

        before = files()
        id = repo["id"]
        targets = ["state", "profile", "advisories", "advisories/update", "repos", "runs", f"runs/{id}/{run['id']}", "findings", "hotlist", "overview", f"repos/{id}/file?path=a.js", f"repos/{id}/guidance", f"repos/{id}/metrics", "report", "reports/fixed", "reports/quality", "github", f"repos/{id}/config", f"repos/{id}/full-preview", f"repos/{id}/scans", f"repos/{id}/branches", f"repos/{id}/scan-plan", "pulls", "assessments", "discoveries", "discoveries/domains", f"discoveries/{found['id']}", f"repos/{id}/activity", f"repos/{id}/delivery", f"repos/{id}/review-metrics"]
        # Those about scans are in test_ui_scans.py, and those about coverage and gates in test_ui_coverage.py.
        # Those about audits, web sites and infrastructure are in test_ui_security.py, and the download of an assessment in test_ui_assessments.py.
        of_scans = sum(method == "GET" and bool(re.search("/scans/|/api/[sc]bom/|/coverage|/gates|/audits|/web-checks|/web-targets|/api/cloud/|/assessments/", pattern)) for method, pattern, _ in ui_server.ROUTES)
        # No GET endpoint is missing here, apart from the three that are for GitHub only.
        self.assertEqual(len(targets) + of_scans + 3, sum(method == "GET" for method, _, _ in ui_server.ROUTES))
        # The review metrics are for a GitHub repository. Here one without pull requests answers for them.
        dashboard = d.server.dashboard
        with mock.patch.object(dashboard, "_find_github_repo", return_value={"fullName": "octo/app"}), mock.patch.object(dashboard.github, "_repo_data", return_value=[]):
            for target in targets:
                self.assertEqual(d.raw("GET", f"/api/{target}", {"X-OpenAunt-Token": d.token}).status, 200, target)
                self.assertEqual(files(), before, target)

    def test_a_get_leaves_a_damaged_file_alone_and_names_it(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        id, run = repo["id"], d.run(repo, {"kind": "secrets"})

        def files():
            return {str(p): (p.read_bytes(), p.stat().st_mtime_ns) for p in Path(d.home).rglob("*") if p.is_file()}

        registry = Path(d.home, "repos.json").read_bytes()
        deployment = {"deployments": [{"id": "1", "deployedAt": "2026-01-01T00:00:00Z", "failed": False}]}
        for name, targets, change in [
            (f"coverage/{id}/deployments.json", [f"repos/{id}/delivery"], ("PUT", f"/repos/{id}/delivery", deployment)),
            (f"states/{id}.json", ["findings", "overview"], ("PUT", f"/repos/{id}/findings/state", {"keys": ["0" * 16], "state": "dismissed"})),
            ("repos.json", ["repos", "overview"], ("POST", "/repos", {"path": self.temp_repo()})),
            (f"runs/{id}/{run['id']}.json", [f"runs/{id}/{run['id']}"], None),
        ]:
            write(d.home, {name: '[{"id":'})
            before = files()
            for target in targets:
                status, answer = d.api("GET", f"/{target}")
                self.assertEqual((status, answer), (409, {"error": f"this data file is damaged: {name}", "code": "damaged_file", "file": name}), target)
                self.assertEqual(files(), before, target)
            if change:
                # Only what has to write the file puts the old one aside.
                self.assertIn(d.api(*change)[0], (200, 201), name)
                [aside] = Path(d.home, name).parent.glob(f"{Path(name).name}.corrupt-*")
                self.assertEqual(aside.read_text(), '[{"id":')
                self.assertEqual(d.api("GET", f"/{targets[0]}")[0], 200)
            if name == "repos.json":
                write(d.home, {name: registry})
        # One of many is left out of a list, which says nothing about the others then.
        before = files()
        self.assertEqual((d.get("/runs")["runs"], files()), ([], before))

    def test_a_get_does_not_rewrite_a_registry_with_an_unusable_entry(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        write(d.home, {"repos.json": json.dumps([None, repo])})
        before = Path(d.home, "repos.json").read_bytes()
        self.assertEqual(d.get("/repos")["repos"], [repo])
        self.assertEqual((os.listdir(d.home).count("repos.json"), Path(d.home, "repos.json").read_bytes()), (1, before))
        self.assertFalse(list(Path(d.home).glob("repos.json.corrupt-*")))

    def test_the_date_of_an_import_is_that_of_its_file(self):
        d = self.dashboard()
        url = f"/repos/{d.add(self.temp_repo())['id']}/delivery"
        self.assertIsNone(d.get(url)["span"]["importedAt"])
        status, answer = d.api("PUT", url, {"deployments": [{"id": "1", "deployedAt": "2026-01-01T00:00:00Z", "failed": False}]})
        self.assertEqual(status, 200)
        self.assertLess(abs(datetime.fromisoformat(answer["span"]["importedAt"]) - datetime.now(timezone.utc)), timedelta(minutes=1))
        self.assertEqual(d.get(url)["span"], answer["span"])

    def test_the_contract_has_the_routes_about_metrics(self):
        for route in ("GET    /api/repos/:id/activity", "GET    /api/repos/:id/delivery", "PUT    /api/repos/:id/delivery", "GET    /api/repos/:id/review-metrics"):
            self.assertIn(route, ui_server.__doc__)


class Wire:
    """A connection in memory. Thousands of real ones would use up the ports of a Windows computer for minutes."""

    def __init__(self, data):
        self._data, self.sent = io.BytesIO(data), b""

    def recv_into(self, buffer):
        return self._data.readinto(buffer)

    def sendall(self, data):
        self.sent += data

    def makefile(self, *args):
        return io.BytesIO()

    def settimeout(self, *args):
        pass

    setsockopt = settimeout


class RefusedRequestTest(UiTestCase):
    """The requests that the standard library would answer with a page of its own."""

    def check(self, d, data, status, wait=True):
        answer = d.send(data, wait)
        head, _, body = answer.partition("\r\n\r\n")
        self.assertRegex(head, rf"\AHTTP/1\.\d {status} ", data[:60])
        self.assertEqual(list(json.loads(body)), ["error"])
        for header in ["Content-Type: application/json; charset=utf-8", "X-Content-Type-Options: nosniff", "Referrer-Policy: no-referrer", "Cache-Control: no-store"]:
            self.assertIn(header, head.split("\r\n"))
        self.assertNotRegex(answer, "(?i)marker|python|basehttp|<html|traceback|access-control")

    def head(self, d, *lines):
        return "\r\n".join([*lines, f"Host: 127.0.0.1:{d.port}", f"X-OpenAunt-Token: {d.token}", "Content-Type: application/json"]).encode()

    def test_a_malformed_request_is_answered_in_json_without_an_echo(self):
        d = self.dashboard()
        host = f"Host: 127.0.0.1:{d.port}\r\n".encode()
        for data, status in [
            (b"MARKER\r\n\r\n", 400),
            (b"GET /MARKER MARKER\r\n\r\n", 400),
            (b"GET /MARKER HTTP/1.1 MARKER\r\n\r\n", 400),
            (b"GET /MARKER HTTP/x\r\n\r\n", 400),
            (b"GET /MARKER HTTP/2.0\r\n\r\n", 505),
            (b"\x16\x03\x01MARKER\r\n\r\n", 400),
            # HTTP/0.9, whose answers have no headers.
            (b"GET /\r\n\r\n", 403),
            (b"POST /MARKER\r\n\r\n", 400),
            (b"MARKER / HTTP/1.1\r\n" + host + b"\r\n", 405),
            (b"TRACE /MARKER HTTP/1.1\r\n" + host + b"\r\n", 404),
            (b"MARKER / HTTP/1.1\r\nHost: MARKER\r\n\r\n", 403),
            (b"GET /" + b"MARKER" * 12_000 + b" HTTP/1.1\r\n" + host + b"\r\n", 414),
            (b"GET /MARKER HTTP/1.1\r\n" + host + b"X-Long: " + b"MARKER" * 12_000 + b"\r\n\r\n", 431),
            (b"GET /MARKER HTTP/1.1\r\n" + host + b"X-Many: MARKER\r\n" * 200 + b"\r\n", 431),
            (b"GET / HTTP/1.1\r\n" + host + b"MARKER\r\nOrigin: http://evil.example\r\n\r\n", 400),
        ]:
            self.check(d, data, status)
        self.assertEqual(self.log, [])

    def test_a_content_type_that_the_library_cannot_read_is_answered(self):
        d = self.dashboard()
        with mock.patch("sys.stderr") as stderr:
            for type in [b"multipart/form-data; boundary*=idna''x", b"multipart/x; boundary*0*=a; boundary*=b", b"multipart/x; boundary*" + b"9" * 5000 + b"=x"]:
                self.check(d, b"POST /x HTTP/1.1\r\nHost: evil\r\nContent-Type: " + type + b"\r\nContent-Length: 0\r\n\r\n", 400)
        self.assertEqual((self.log, stderr.mock_calls), ([], []))

    def test_a_multipart_type_is_refused_like_any_other_that_is_not_json(self):
        d = self.dashboard()
        for type in ["multipart/form-data", "multipart/form-data; boundary=x", "multipart/mixed; boundary=", "message/rfc822", "message/delivery-status", "text/plain"]:
            headers = {"X-OpenAunt-Token": d.token, "Content-Type": type}
            response = d.raw("POST", "/api/repos", headers, "{}")
            self.assertEqual((response.status, response.text), (415, '{"error":"Content-Type must be application/json"}'), type)
            self.assertEqual(d.raw("POST", "/api/repos", {**headers, "Host": "evil.example"}).status, 403)
            self.assertEqual(d.raw("POST", "/api/repos", {"Content-Type": type}).status, 401)
            self.assertEqual(d.raw("GET", "/api/state", headers).status, 200)

    def test_no_malformed_headers_get_past_the_checks_or_print_anything(self):
        d = self.dashboard()
        random = Random(1)
        parts = [b"Host: ", f"127.0.0.1:{d.port}".encode(), b"Content-Type: ", b"multipart/", b"message/", b"form-data", b"; ", b"boundary", b"charset", b"*", b"0", b"*=", b"=", b"''", b"idna", b"utf-7", b'"', b"%ff", b"\\", b"(", b"x", b"9" * 5000, b"\xff", b"\0", b"\x85", b"\r", b" ", b"\t", b":", b"=?utf-8?q?", b"?=", b"Content-Transfer-Encoding: ", b"base64", b"Content-Length: ", b"-1", b"From ", b"Origin: "]
        requests = []
        for i in range(4000):
            # Half of them have a type that gets the special treatment.
            start = b"Content-Type: multipart/x; boundary" if i % 2 else b""
            lines = [start if n == 0 else b"" for n in range(random.randint(1, 4))]
            head = b"\r\n".join(line + b"".join(random.choices(parts, k=random.randint(1, 7))) for line in lines)
            requests.append(random.choice([b"GET", b"POST"]) + b" /api/repos HTTP/1.1\r\n" + head + b"\r\n\r\n")
        answers = []
        with mock.patch("sys.stderr") as stderr, mock.patch("sys.stdout") as stdout:
            for request in requests:
                wire = Wire(request)
                ui_server._Handler(wire, None, d.server)
                answers.append(wire.sent.decode())
        for request, answer in zip(requests, answers):
            self.assertRegex(answer, r"\AHTTP/1\.\d 4\d\d ", request[:300])
            self.assertIn("X-Content-Type-Options: nosniff", answer)
            self.assertEqual(list(json.loads(answer.partition("\r\n\r\n")[2])), ["error"])
        self.assertEqual((self.log, stderr.mock_calls, stdout.mock_calls), ([], [], []))

    def test_connections_over_the_limit_are_closed_at_once(self):
        d = self.dashboard()

        def connect():
            connection = socket.create_connection(("127.0.0.1", d.port), timeout=10)
            self.addCleanup(connection.close)
            return connection

        held = [connect() for _ in range(ui_server.MAX_CONNECTIONS)]
        started = time.monotonic()
        with contextlib.suppress(ConnectionError):
            self.assertEqual(connect().recv(1), b"")
        self.assertLess(time.monotonic() - started, 5)
        # The others still get their answer, and make room.
        held[0].sendall(self.head(d, "GET /api/state HTTP/1.1") + b"\r\n\r\n")
        self.assertIn(b" 200 ", held[0].recv(100))
        for connection in held:
            connection.close()
        deadline = time.monotonic() + 10
        while True:
            try:
                d.get("/state")
                break
            except OSError:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.05)

    def test_a_body_needs_a_usable_length(self):
        d = self.dashboard()
        post = self.head(d, "POST /api/repos HTTP/1.1") + b"\r\n"
        for rest, status in [
            (b"\r\n{}", 411),
            (b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n", 411),
            (b"Transfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}", 411),
            (b"Content-Length: 2\r\nContent-Length: 3\r\n\r\n{}", 400),
            (b"Content-Length: -1\r\n\r\n{}", 400),
            (b"Content-Length: +2\r\n\r\n{}", 400),
            (b"Content-Length: 0x2\r\n\r\n{}", 400),
            (b"Content-Length: MARKER\r\n\r\n{}", 400),
            (b"Content-Length: 1048577\r\n\r\n{}", 413),
            (b"Content-Length: " + b"9" * 5000 + b"\r\n\r\n{}", 413),
            (b"Content-Length: 20\r\n\r\n{}", 400),
        ]:
            self.check(d, post + rest, status)

    def test_an_over_long_body_is_refused_before_it_is_sent(self):
        d = self.dashboard()
        started = time.monotonic()
        with mock.patch.object(ui_server, "DRAIN_SECONDS", 0.2):
            self.check(d, self.head(d, "POST /api/repos HTTP/1.1") + b"\r\nContent-Length: 99999999\r\n\r\n", 413, wait=False)
        self.assertLess(time.monotonic() - started, 5)

    def test_a_slow_request_does_not_hold_its_thread(self):
        d = self.dashboard()
        with mock.patch.object(ui_server, "REQUEST_SECONDS", 0.6), mock.patch.object(ui_server, "DRAIN_SECONDS", 0.2):
            self.check(d, self.head(d, "POST /api/repos HTTP/1.1") + b"\r\nContent-Length: 20\r\n\r\n{", 408, wait=False)
            # Each byte comes well within the time, but all of them do not.
            for start in [b"", self.head(d, "POST /api/repos HTTP/1.1") + b"\r\nContent-Length: 1000\r\n\r\n"]:
                started = time.monotonic()
                with socket.create_connection(("127.0.0.1", d.port), timeout=10) as connection:
                    connection.sendall(start)
                    with self.assertRaises(OSError):
                        while True:
                            connection.sendall(b"x")
                            time.sleep(0.1)
                            self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(self.log, [])

    def test_head_and_options_have_no_answer_of_their_own(self):
        d = self.dashboard()
        token = {"X-OpenAunt-Token": d.token}
        for method in ["HEAD", "OPTIONS", "PATCH", "TRACE", "MARKER"]:
            for target, headers, status in [("/", {}, 405), ("/missing", {}, 404), ("/api/state", {}, 401), ("/api/state", token, 405), ("/api/missing", token, 404)]:
                response = d.raw(method, target, headers)
                self.assertEqual(response.status, status, (method, target))
                self.assertIsNone(response.headers["Allow"])
                self.assert_safe(response)
                if method == "HEAD":
                    self.assertEqual(response.text, "")
                else:
                    self.assertEqual(list(json.loads(response.text)), ["error"])

    def test_nothing_is_printed_for_a_request(self):
        d = self.dashboard()
        with mock.patch("sys.stderr") as stderr, mock.patch("sys.stdout") as stdout:
            d.get("/state")
            d.raw("GET", f"/missing?{d.token}")
            d.send(b"MARKER\r\n\r\n")
            # Gone before the answer.
            for _ in range(5):
                with socket.create_connection(("127.0.0.1", d.port)) as connection:
                    connection.sendall(self.head(d, "GET /api/state HTTP/1.1") + b"\r\n\r\n")
                    connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0" if os.name == "nt" else b"\1\0\0\0\0\0\0\0")
            with mock.patch.object(ui_server, "REQUEST_SECONDS", 0.1):
                self.assertEqual(d.send(b"GET / HTTP/1.1\r\n", wait=False), "")
            time.sleep(0.3)
        self.assertEqual((stderr.mock_calls, stdout.mock_calls), ([], []))


class StartTest(UiTestCase):
    def setUp(self):
        super().setUp()
        self.home, self.cwd = self.temp_dir(), self.temp_dir()

    def ui(self, *args):
        return [sys.executable, "-m", "openaunt.ui", *args]

    def options(self):
        env = {**os.environ, "OPENAUNT_HOME": self.home, "PYTHONPATH": str(PROJECT)}
        return {"cwd": self.cwd, "env": env, "stdin": subprocess.DEVNULL, "encoding": "utf-8"}

    def test_it_refuses_a_bad_or_taken_port(self):
        port = self.dashboard().port
        for args, message in [
            (["--port", str(port)], f"port {port} is already in use"),
            (["--port", "x"], "--port must be 0 or a number from 1024 to 65535"),
            (["--port", "80"], "--port must be"),
            (["--port", "65536"], "--port must be"),
            (["--port="], "--port must be"),
            (["--port"], "Option '--port <value>' argument missing"),
            (["--port", "--help"], "Option '--port' argument is ambiguous."),
            (["--json"], "Unknown option '--json'"),
            (["x"], "Unexpected argument 'x'. This command does not take positional arguments"),
        ]:
            result = subprocess.run(self.ui(*args), capture_output=True, timeout=30, **self.options())
            self.assertEqual((result.returncode, result.stdout), (2, ""), args)
            self.assertTrue(result.stderr.startswith(f"openaunt: {message}"), result.stderr)
            self.assertEqual(result.stderr.count("\n"), 1)
        result = subprocess.run(self.ui("--help"), capture_output=True, timeout=30, **self.options())
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertIn("4319", result.stdout)

    def test_a_data_directory_on_a_missing_drive_is_an_error_at_the_start(self):
        with mock.patch("os.path.isdir", return_value=False):
            message = r"\Athe data directory .+ is on a drive that does not exist"
            self.assertRaisesRegex(RuntimeError, message, self.dashboard)
        free = [f"{letter}:\\" for letter in "QRSTUVWXYZ" if not os.path.exists(f"{letter}:\\")]
        if os.name == "nt" and free:
            options = self.options()
            options["env"]["OPENAUNT_HOME"] = f"{free[0]}nope\\x"
            result = subprocess.run(self.ui("--port", "0"), capture_output=True, timeout=30, **options)
            self.assertEqual((result.returncode, result.stdout), (2, ""))
            self.assertRegex(result.stderr, r"\Aopenaunt: the data directory .+ does not exist; .+\n\Z")
            self.assertRaises(OSError, make_private, options["env"]["OPENAUNT_HOME"])

    def read_url(self, process):
        self.addCleanup(process.stdout.close)
        # It is still running when a check here fails.
        self.addCleanup(lambda: (process.kill(), process.wait()))
        match = re.fullmatch(r"OpenAunt dashboard: (http://127\.0\.0\.1:[0-9]+)/#token=([0-9a-f]{64})\n", process.stdout.readline())
        self.assertTrue(match)
        self.assertEqual(process.stdout.readline(), "This link gives access to your registered repositories, so do not share it. Press Ctrl+C to stop.\n")
        return match[1], match[2]

    def test_it_prints_the_url_and_serves(self):
        # Modules of the working directory are not imported.
        write(self.cwd, {"json.py": "raise SystemExit(9)\n", "anthropic.py": "raise SystemExit(9)\n"})
        process = subprocess.Popen(self.ui("--port", "0"), stdout=subprocess.PIPE, **self.options())
        origin, token = self.read_url(process)
        with urllib.request.urlopen(urllib.request.Request(f"{origin}/api/state", headers={"X-OpenAunt-Token": token}), timeout=20) as response:
            state = json.load(response)
        self.assertEqual(state["dataDir"], self.home)
        self.assertIsInstance(state["hasApiKey"], bool)

    def test_ctrl_c_stops_it_without_a_traceback(self):
        # A signal cannot be sent to only one process on Windows. This does in the process what Ctrl+C does.
        code = "import _thread, sys, threading\nfrom openaunt.ui.server import main\nthreading.Thread(target=lambda: (sys.stdin.read(), _thread.interrupt_main()), daemon=True).start()\nsys.exit(main(['--port', '0']))"
        process = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, **{**self.options(), "stdin": subprocess.PIPE})
        self.addCleanup(process.stderr.close)
        self.read_url(process)
        process.stdin.close()
        self.assertEqual((process.wait(20), process.stderr.read()), (0, ""))


if __name__ == "__main__":
    unittest.main()
