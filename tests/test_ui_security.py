"""Checks of web sites, security audits and the infrastructure of all repositories in the dashboard."""

import io
import json
import os
import re
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import addModuleCleanup, main, mock

from openaunt import recon
from openaunt.dast import CHECKS, Response
from openaunt.gitdiff import git, read_text
from openaunt.scanners.iac import RULES
from openaunt.scanners.run import KINDS
from openaunt.ui import ownership
from openaunt.ui import server as ui_server
from openaunt.ui.inventory import iac_type
from openaunt.ui.store import MAX_WEB_CHECKS, Store, iso_date, now_ms
from test_audit import TEN, candidate, entry, fake_stage, surface
from test_dast import SECRET as PLANTED_VALUE
from test_dast import TLS, Web, page, redirect, secure_site
from test_gitdiff import write
from test_review import auth_errors
from test_ui_github import GithubDashboard, GithubTestCase, Origin
from test_ui_scans import FULL, OFF, ScanTestCase
from test_ui_server import UiTestCase, finding, stored_run

PROOF = "/.well-known/openaunt-verify.txt"
DAY = 24 * 60 * 60 * 1000
NO_COUNTS = {"critical": 0, "major": 0, "minor": 0}


def setUpModule():
    # The sites here are under test, which is reserved, so that no real name is in a test.
    patch = mock.patch.object(recon, "NOT_PUBLIC", tuple(ending for ending in recon.NOT_PUBLIC if ending != "test"))
    patch.start()
    addModuleCleanup(patch.stop)


class Held:
    """A transport that waits for `gate` before each answer."""

    def __init__(self, web):
        self.web, self.gate, self.asked = web, threading.Event(), threading.Event()

    def __call__(self, *args):
        self.asked.set()
        assert self.gate.wait(20)
        return self.web(*args)


class Dns:
    """In place of the lookup of TXT records."""

    def __init__(self):
        self.records, self.asked, self.error = {}, [], None

    def __call__(self, name):
        self.asked.append(name)
        if self.error:
            raise self.error
        return self.records.get(name, [])


def add_target(d, url="https://site.test", verify=True, **more):
    """A target, by default one that is verified by a record in the Dns of `d`."""
    status, answer = d.api("POST", "/web-targets", {"url": url, "environment": "production", **more})
    assert status == 201, answer
    target = answer["target"]
    if verify and not target["verification"]["verified"]:
        dns = target["publish"]["dns"]
        d.server.dashboard._txt.records[dns["names"][0]] = [dns["value"]]
        status, answer = d.api("POST", f"/web-targets/{target['id']}/verify")
        assert answer["target"]["verification"]["method"] == "dns", answer
        target = answer["target"]
    return target


def check_and_wait(d, target=None):
    target = target or next(iter(d.get("/web-targets")["targets"]), None) or add_target(d)
    status, answer = d.api("POST", f"/web-targets/{target['id']}/checks")
    assert status == 202, answer
    deadline = time.monotonic() + 30
    while d.server.dashboard._web_check:
        assert time.monotonic() < deadline, "the check does not end"
        time.sleep(0.01)
    return d.get(f"/web-checks/{answer['id']}")["check"]


def stored_target(id="20250101T000000000Z-00000000", **over):
    verification = {"verified": True, "method": "dns", "at": iso_date(now_ms()), "reason": None}
    return {"id": id, "origin": "https://site.test:443", "scheme": "https", "host": "site.test", "port": 443, "environment": "unknown", "repoId": None, "label": None, "createdAt": "2025-01-01T00:00:00.000Z", "token": "0" * 32, "verification": verification, **over}


def stored_check(id, **over):
    return {"id": id, "targetId": stored_target()["id"], "startedAt": "2026-01-01T00:00:00.000Z", "finishedAt": None, "status": "done", "target": {"origin": "https://site.test:443", "front_status": 200}, "requests": [], "findings": [], "passed": [], "notChecked": [], "errors": [], "counts": NO_COUNTS, **over}


class WebTestCase(UiTestCase):
    def setUp(self):
        super().setUp()
        patch = mock.patch.object(ownership, "VERIFY_PAUSE", 0)
        patch.start()
        self.addCleanup(patch.stop)

    def dashboard(self, **options):
        return super().dashboard(**{"txt": Dns(), **options})


class WebCheckTest(WebTestCase):
    def setUp(self):
        super().setUp()
        patch = mock.patch.object(ui_server, "WEB_CHECK_PAUSE", 0)
        patch.start()
        self.addCleanup(patch.stop)

    def test_there_is_no_way_to_check_a_site_that_is_not_verified(self):
        web = Web({})
        d = self.dashboard(web=web)
        target = add_target(d, verify=False)
        status, answer = d.api("POST", f"/web-targets/{target['id']}/checks")
        self.assertEqual((status, answer["code"]), (409, "target_unverified"))
        self.assertIn("publish the DNS record or the file", answer["error"])
        for body in [{"confirmed": True}, {"url": "https://other.test"}]:
            self.assertEqual(d.api("POST", f"/web-targets/{target['id']}/checks", body)[0], 400)
        for path in ["/web-checks", f"/web-checks/{target['id']}"]:
            self.assertIn(d.api("POST", path, {"url": "https://site.test", "confirmed": True})[0], (404, 405))
        self.assertEqual(d.api("POST", "/web-targets/20260101T000000000Z-00000000/checks")[0], 404)
        self.assertEqual((web.asked, d.get(f"/web-targets/{target['id']}/checks")["total"], os.path.exists(os.path.join(d.home, "web-checks"))), ([], 0, False))

    def test_a_check_is_stored_without_any_secret_value(self):
        more = [("Set-Cookie", f"sid={PLANTED_VALUE}; Path=/{PLANTED_VALUE}"), ("X-Api-Key", PLANTED_VALUE), ("Authorization", PLANTED_VALUE), ("X-Other", PLANTED_VALUE)]
        d = self.dashboard(web=secure_site(page(Referrer_Policy=None, more=more, tls={**TLS, "not_after": "2999-01-01T00:00:00+00:00"})))
        target = add_target(d, f"https://Site.test/{PLANTED_VALUE}?q={PLANTED_VALUE}")
        check = check_and_wait(d, target)
        self.assertEqual(check["targetId"], target["id"])
        self.assertEqual(set(check), {"id", "targetId", "startedAt", "finishedAt", "status", "target", "requests", "findings", "passed", "notChecked", "errors", "counts"})
        self.assertEqual((check["status"], check["errors"], check["counts"]), ("done", [], {"critical": 0, "major": 1, "minor": 3}))
        self.assertLessEqual(check["startedAt"], check["finishedAt"])
        target = check["target"]
        self.assertEqual({key: value for key, value in target.items() if key != "tls"}, {"origin": "https://site.test:443", "scheme": "https", "host": "site.test", "port": 443, "front_status": 200, "evaluated_on": "front"})
        self.assertEqual(target["tls"]["protocol"], "TLSv1.3")
        self.assertEqual({f["rule"] for f in check["findings"]}, {"OC-WEB-REFERRER-POLICY", "OC-WEB-COOKIE-SECURE", "OC-WEB-COOKIE-HTTPONLY", "OC-WEB-COOKIE-SAMESITE"})
        self.assertEqual(len(check["findings"]) + len(check["passed"]) + len(check["notChecked"]), len(CHECKS))
        [cookie] = [header for header in check["requests"][0]["headers"] if header["name"] == "set-cookie"]
        self.assertEqual(cookie, {"name": "set-cookie", "cookie": "sid", "attributes": ["path"]})
        [name] = os.listdir(os.path.join(d.home, "web-checks"))
        with open(os.path.join(d.home, "web-checks", name), encoding="utf-8") as f:
            stored = f.read()
        self.assertEqual((name, json.loads(stored)), (f"{check['id']}.json", check))
        self.assertNotIn(PLANTED_VALUE, stored)
        # In no list of findings of repositories.
        self.assertEqual(d.get("/findings")["total"], 0)

    def test_one_at_a_time_apart_from_the_runs_and_shown_while_it_runs(self):
        web = Held(secure_site())
        self.addCleanup(web.gate.set)
        d = self.dashboard(web=web)
        repo = d.add(self.temp_repo())
        target, other = add_target(d), add_target(d, "https://other.test")
        id = d.api("POST", f"/web-targets/{target['id']}/checks")[1]["id"]
        self.assertTrue(web.asked.wait(10))
        check = d.get(f"/web-checks/{id}")["check"]
        self.assertEqual((check["status"], check["finishedAt"], check["target"]["origin"], check["findings"]), ("running", None, "https://site.test:443", []))
        self.assertEqual(d.get(f"/web-targets/{target['id']}/checks")["checks"][0]["status"], "running")
        self.assertEqual(d.get("/web-targets")["targets"][0]["newestCheck"]["status"], "running")
        self.assertEqual(d.api("POST", f"/web-targets/{other['id']}/checks")[0], 409)
        self.assertEqual((d.api("DELETE", f"/web-checks/{id}")[0], d.api("DELETE", f"/web-targets/{target['id']}")[0]), (409, 409))
        self.assertEqual(d.run(repo, {"kind": "secrets"})["status"], "done")
        web.gate.set()
        while d.server.dashboard._web_check:
            time.sleep(0.01)
        self.assertEqual(d.get(f"/web-checks/{id}")["check"]["status"], "done")

    def test_a_host_is_left_alone_for_a_while_after_a_check(self):
        web = secure_site()
        d = self.dashboard(web=web)
        with mock.patch.object(ui_server, "WEB_CHECK_PAUSE", 10):
            target = add_target(d)
            others = [add_target(d, url) for url in ["http://SITE.test:8080/x", "http://site.test."]]
            check_and_wait(d, target)
            asked = len(web.asked)
            for same in [target, *others]:
                url = same["origin"]
                status, answer = d.api("POST", f"/web-targets/{same['id']}/checks")
                self.assertEqual((status, set(answer)), (429, {"error", "retryAfter"}), url)
                self.assertIn(answer["retryAfter"], range(1, 11))
                self.assertIn(str(answer["retryAfter"]), answer["error"])
            self.assertEqual((len(web.asked), len(d.store.web_checks())), (asked, 1))
            check_and_wait(d, add_target(d, "https://other.test"))
            # The time counts from the end.
            ended = d.server.dashboard._web_ended
            ended["site.test"] -= 10
            check_and_wait(d, target)
            self.assertEqual(set(ended := d.server.dashboard._web_ended), {"site.test", "other.test"})
            self.assertGreater(ended["site.test"], time.monotonic() - 10)

    def test_another_host_that_the_front_page_leads_to_is_offered(self):
        for location, expected in [
            ("https://www.site.test/home?x=1", "https://www.site.test:443"), ("//www.site.test", "https://www.site.test:443"), ("http://www.site.test:8080/", "http://www.site.test:8080"), (f"https://u:{PLANTED_VALUE}@www.site.test/", "https://www.site.test:443"),
            ("/", None), ("/moved", None), ("ftp://www.site.test/", None), ("https://" + "a" * 60 + "." + "b" * 60 + "." + "c" * 60 + "." + "d" * 60, None),
        ]:
            check = check_and_wait(self.dashboard(web=secure_site(redirect(location))))
            self.assertEqual((check["status"], check.get("redirected_to")), ("done", expected), location)
            self.assertNotIn(PLANTED_VALUE, json.dumps(check))
        # A redirect of another request does not count.
        check = check_and_wait(self.dashboard(web=secure_site(**{"http://site.test:80/": redirect("https://evil.test/", None)})))
        self.assertNotIn("redirected_to", check)

    def test_the_list_has_pages_and_a_check_can_be_deleted(self):
        d = self.dashboard()
        ids = [f"20260101T000000{i:03}Z-00000000" for i in range(60)]
        target = stored_target()["id"]
        for other in [target, "20250101T000000001Z-00000000"]:
            d.store.save_web_target(stored_target(other))
        for id in ids:
            d.store.save_web_check(stored_check(id))
        url = f"/web-targets/{target}/checks"
        first, second = d.get(url), d.get(f"{url}?page=2")
        self.assertEqual(([c["id"] for c in first["checks"] + second["checks"]], first["pages"], first["total"]), (ids[::-1], 2, 60))
        self.assertEqual(first["checks"][0], {"id": ids[-1], "targetId": target, "origin": "https://site.test:443", "startedAt": "2026-01-01T00:00:00.000Z", "finishedAt": None, "status": "done", "counts": NO_COUNTS, "frontStatus": 200})
        self.assertEqual(d.api("DELETE", f"/web-checks/{ids[5]}"), (200, {}))
        self.assertEqual((d.get(url)["total"], d.get("/web-targets/20250101T000000001Z-00000000/checks")["total"]), (59, 0))
        for method in ["GET", "DELETE"]:
            for id in [ids[5], "0", "20260101T000000000Z-0000000"]:
                self.assertEqual(d.api(method, f"/web-checks/{id}")[0], 404)
        self.assertEqual(d.api("GET", f"{url}?page=0")[0], 400)

    def test_the_newest_are_kept_and_a_damaged_file_is_left_out(self):
        store = Store(self.temp_dir())
        store.save_web_target(stored_target())
        ids = [f"20260101T000000{i:03}Z-00000000" for i in range(MAX_WEB_CHECKS + 3)]
        for id in ids:
            store.save_web_check(stored_check(id))
        self.assertEqual([check["id"] for check in store.web_checks()], ids[:2:-1])
        write(os.path.join(store._directory, "web-checks"), {f"{ids[-1]}.json": "{"})
        self.assertEqual(store.web_checks()[0]["id"], ids[-2])

    def test_an_interrupted_check_is_failed_at_the_next_start(self):
        home = self.temp_dir()
        id = "20260101T000000000Z-00000000"
        store = Store(home)
        store.save_web_target(stored_target())
        store.save_web_check(stored_check(id, status="running"))
        d = self.dashboard(home=home)
        check = d.get(f"/web-checks/{id}")["check"]
        self.assertEqual((check["status"], check["errors"], check["finishedAt"]), ("failed", ["The server stopped during this check."], None))

    def test_no_damaged_file_keeps_the_dashboard_from_starting(self):
        home, repo = self.temp_dir(), {"id": "aa"}
        ids = [f"20260101T00000000{i}Z-00000000" for i in range(6)]
        store = Store(home)
        store.save_web_target(stored_target())
        store.save_web_check(stored_check(ids[0], status="running"))
        store.save_run(stored_run(repo, id=ids[1], status="running", finishedAt=None))
        damaged = {f"web-targets/{stored_target()['id']}.json": "{", f"web-checks/{ids[2]}.json": "[]", f"discoveries/{ids[3]}.json": "", f"runs/aa/{ids[4]}.json": "{\u202e", f"runs/aa/{ids[5]}.json": json.dumps(stored_run(repo, id=ids[5], triage="x"))}
        write(home, damaged)
        d = self.dashboard(home=home)
        self.assertEqual(d.get("/repos")["repos"], [])
        # What could be read is recovered, and the others stay as they are, with one line about each.
        self.assertEqual((d.store.read_web_check(ids[0])["status"], d.store.read_run("aa", ids[1])["status"]), ("failed", "failed"))
        self.assertEqual({name: read_text(os.path.join(home, name)) for name in damaged}, damaged)
        self.assertEqual(sorted(map(str, self.log)), sorted(f"this data file is damaged: {name}" for name in damaged))

    def test_failures_end_the_check_and_let_the_next_one_start(self):
        d = self.dashboard(web=Web({f"{scheme}://site.test:{port}/": ConnectionRefusedError(111, "refused") for scheme, port in [("https", 443), ("http", 80)]}))
        check = check_and_wait(d)
        self.assertEqual((check["status"], len(check["errors"]) > 0, check["target"]["front_status"]), ("failed", True, None))
        with mock.patch("openaunt.dast.summarise_site", side_effect=RuntimeError("C:/private")):
            check = check_and_wait(d)
        self.assertEqual((check["status"], check["errors"], check["counts"]), ("failed", ["The check failed; the terminal has the details."], NO_COUNTS))
        with mock.patch.object(d.store, "save_web_check", side_effect=PermissionError(13, "x")):
            self.assertEqual(d.api("POST", f"/web-targets/{check['targetId']}/checks")[0], 500)
        # Only the second write fails: the result is served from memory.
        save, calls = d.store.save_web_check, []

        def once(check):
            calls.append(check)
            if len(calls) > 1:
                raise PermissionError(13, "x")
            save(check)

        with mock.patch.object(d.store, "save_web_check", once), mock.patch("openaunt.ui.store.SAVE_DELAY", 0):
            check = check_and_wait(d)
        self.assertIn("could not be saved", check["errors"][-1])
        self.assertEqual((d.get("/web-targets")["targets"][0]["newestCheck"]["status"], d.api("DELETE", f"/web-checks/{check['id']}")[0]), ("failed", 200))
        self.assertEqual(len(d.store.web_checks()), 2)

    def test_a_real_site_on_this_computer(self):
        asked = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append(self.path)
                self.send_response(200)
                for name, value in {"Content-Type": "text/html", "Set-Cookie": f"sid={PLANTED_VALUE}", "Content-Length": "2"}.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(b"hi")

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        # None is the way to the network. The other scheme is on port 443, where another program can listen.
        with mock.patch.dict("openaunt.dast.PORTS", {"https": server.server_port}):
            d = self.dashboard(web=None)
            check = check_and_wait(d, add_target(d, f"http://127.0.0.1:{server.server_port}"))
        self.assertEqual((check["status"], check["target"]["front_status"], asked), ("done", 200, ["/", "/.well-known/security.txt"]))
        self.assertIn("OC-WEB-COOKIE-HTTPONLY", [f["rule"] for f in check["findings"]])
        self.assertNotIn(PLANTED_VALUE, json.dumps(check))


class TargetTest(WebTestCase):
    def verify(self, d, target):
        status, answer = d.api("POST", f"/web-targets/{target['id']}/verify")
        self.assertEqual(status, 200, answer)
        self.assertEqual(d.get(f"/web-targets/{target['id']}"), answer)
        return answer["target"]["verification"]

    def test_a_target_keeps_the_origin_only_and_says_what_to_publish(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        status, answer = d.api("POST", "/web-targets", {"url": f"https://WWW.Site.test/{PLANTED_VALUE}?q={PLANTED_VALUE}#x", "environment": "non_production", "repoId": repo["id"], "label": "<b>Shop</b>"})
        target = answer["target"]
        self.assertEqual(status, 201)
        [name] = os.listdir(os.path.join(d.home, "web-targets"))
        with open(os.path.join(d.home, "web-targets", name), encoding="utf-8") as f:
            stored = json.load(f)
        self.assertRegex(stored["token"], r"\A[0-9a-f]{32}\Z")
        line = f"openaunt-verify={stored['token']}"
        self.assertEqual(target, {
            "id": target["id"], "origin": "https://www.site.test:443", "scheme": "https", "host": "www.site.test", "port": 443, "environment": "non_production", "label": "<b>Shop</b>", "createdAt": target["createdAt"],
            "verification": {"verified": False, "method": None, "at": None, "reason": None}, "repoId": repo["id"], "repoName": repo["name"], "newestCheck": None,
            "publish": {"dns": {"type": "TXT", "names": ["_openaunt-verify.www.site.test", "_openaunt-verify.site.test"], "value": line}, "file": {"url": f"https://www.site.test:443{PROOF}", "path": PROOF, "content": line}},
        })
        self.assertNotIn(PLANTED_VALUE, json.dumps(stored))
        self.assertEqual(d.get(f"/web-targets/{target['id']}"), answer)
        # The list has all of it but the token.
        self.assertEqual(d.get("/web-targets"), {"targets": [{key: value for key, value in target.items() if key != "publish"}], "page": 1, "pages": 1, "total": 1})
        other = add_target(d, "http://www.site.test", verify=False)
        self.assertNotEqual(other["publish"]["file"]["content"], line)
        d.api("DELETE", f"/repos/{repo['id']}")
        self.assertEqual([d.get(f"/web-targets/{target['id']}")["target"][key] for key in ("repoId", "repoName")], [None, None])

    def test_the_domains_that_can_have_the_record(self):
        for host, expected in {
            "a.b.site.test": ["a.b.site.test", "b.site.test", "site.test"], "site.test": ["site.test"], "site.test.": ["site.test"], "intranet": [], "10.0.0.7": [], "2001:db8::1": [], "127.1": [],
            # Names under these are given to anyone.
            "me.github.io": ["me.github.io"], "www.shop.co.uk": ["www.shop.co.uk", "shop.co.uk"], "github.io": ["github.io"],
        }.items():
            self.assertEqual(ownership._domains(host), expected, host)
        self.assertIsNone(add_target(self.dashboard(), "http://10.0.0.7", verify=False)["publish"]["dns"])

    def test_bad_and_repeated_targets_are_refused(self):
        web = Web({})
        d = self.dashboard(web=web)
        good = {"url": "https://site.test", "environment": "unknown"}
        for url in [None, 5, "", "site.test", "ftp://site.test", "http://", "http://site.test:0", "http://a b", f"https://user:{PLANTED_VALUE}@site.test/", f"https://site.test:{PLANTED_VALUE}/", "https://site.test/\u202e", "https://site.test/" + "x" * 2000]:
            status, answer = d.api("POST", "/web-targets", {**good, "url": url})
            self.assertEqual(status, 400, url)
            self.assertNotIn(PLANTED_VALUE, answer["error"])
        for bad in [{"environment": "test"}, {"environment": None}, {"environment": ["unknown"]}, {"repoId": "0123456789abcdef"}, {"repoId": 5}, {"repoId": []}, {"label": ""}, {"label": "x" * 101}, {"label": "a\nb"}, {"label": 5}, {"token": "x"}, {"verification": {"verified": True}}, {"confirmed": True}]:
            self.assertEqual(d.api("POST", "/web-targets", {**good, **bad})[0], 400, bad)
        self.assertEqual(d.api("POST", "/web-targets", {"url": "https://site.test"})[0], 400)
        self.assertEqual(d.api("POST", "/web-targets", {**good, "label": "x" * 100, "repoId": None})[0], 201)
        for url in ["https://SITE.test:443/other", "https://site.test"]:
            self.assertEqual(d.api("POST", "/web-targets", {**good, "url": url})[0], 409, url)
        self.assertEqual((d.get("/web-targets")["total"], web.asked), (1, []))

    def test_a_target_is_changed_and_deleted_with_its_checks(self):
        with mock.patch.object(ui_server, "WEB_CHECK_PAUSE", 0):
            d = self.dashboard(web=secure_site())
            repo = d.add(self.temp_repo())
            one, two = add_target(d), add_target(d, "https://other.test")
            checks = [check_and_wait(d, target) for target in (one, one, two)]
        url = f"/web-targets/{one['id']}"
        self.assertEqual((d.get(f"{url}/checks")["total"], d.get(url)["target"]["newestCheck"]["id"]), (2, checks[1]["id"]))
        changed = d.api("PUT", url, {"label": "Shop", "repoId": repo["id"]})[1]["target"]
        self.assertEqual([changed[key] for key in ("label", "repoId", "environment", "origin", "verification", "publish")], ["Shop", repo["id"], "production", one["origin"], one["verification"], one["publish"]])
        changed = d.api("PUT", url, {"label": None, "environment": "unknown"})[1]["target"]
        self.assertEqual([changed[key] for key in ("label", "repoId", "environment")], [None, repo["id"], "unknown"])
        for bad in [{"url": "https://x.test"}, {"origin": "x"}, {"verification": {}}, {"environment": "x"}, {"environment": None}, {"label": 5}]:
            self.assertEqual(d.api("PUT", url, bad)[0], 400, bad)
        self.assertEqual(d.api("DELETE", url), (200, {}))
        self.assertEqual([check["id"] for check in d.store.web_checks()], [checks[2]["id"]])
        for method, path in [("GET", ""), ("PUT", ""), ("DELETE", ""), ("GET", "/checks"), ("POST", "/checks"), ("POST", "/verify")]:
            self.assertEqual(d.api(method, url + path)[0], 404, path)
        # A check that ends after that is not kept.
        d.store.save_web_check(checks[0])
        self.assertEqual(d.api("GET", f"/web-checks/{checks[0]['id']}")[0], 404)

    def test_ownership_is_verified_by_a_record_at_the_host_or_above_it(self):
        for name in ["a.www.site.test", "www.site.test", "site.test"]:
            dns, web = Dns(), Web({})
            d = self.dashboard(txt=dns, web=web)
            target = add_target(d, "https://a.www.site.test", verify=False)
            value = target["publish"]["dns"]["value"]
            dns.records = {f"_openaunt-verify.{name}": ["v=spf1 -all", value], "site.test": [value]}
            found = self.verify(d, target)
            self.assertEqual((found["verified"], found["method"], found["reason"], web.asked), (True, "dns", None, []), name)
            self.assertRegex(found["at"], r"\A\d{4}-.*Z\Z")

    def test_ownership_is_verified_by_a_file(self):
        dns = Dns()
        web = secure_site()
        d = self.dashboard(txt=dns, web=web)
        target = add_target(d, verify=False)
        line = target["publish"]["file"]["content"]
        for error in [None, OSError("no DNS")]:
            dns.error = error
            web.pages[f"https://site.test:443{PROOF}"] = Response(200, [], f"{line}\r\n".encode())
            self.assertEqual({key: value for key, value in self.verify(d, target).items() if key != "at"}, {"verified": True, "method": "file", "reason": None})
        # One request each time.
        self.assertEqual(web.asked, [f"https://site.test:443{PROOF}"] * 2)
        self.assertEqual(d.api("POST", f"/web-targets/{target['id']}/checks")[0], 202)

    def test_what_does_not_prove_ownership(self):
        dns, web = Dns(), Web({})
        d = self.dashboard(txt=dns, web=web)
        target = add_target(d, verify=False)
        other = add_target(d, "https://other.test", verify=False)
        line, file, name = target["publish"]["file"]["content"], f"https://site.test:443{PROOF}", "_openaunt-verify.site.test"
        for records, answer, reason in [
            ([], Response(404), "DNS record: record not found. File: file not found (status 404)."),
            (["v=spf1 -all"], Response(200, [], b"<html>" + line.encode()), "DNS record: record not found. File: value mismatch."),
            ([other["publish"]["dns"]["value"]], Response(200, [], other["publish"]["dns"]["value"].encode()), "DNS record: value mismatch. File: value mismatch."),
            ([line.upper(), line + "0", line[:-1], "openaunt-verify=\u00e9\ud800"], Response(200, [], b"\xff\xfe\0"), "DNS record: value mismatch. File: value mismatch."),
            (["\u00e9", ""], Response(200, [], b""), "DNS record: record not found. File: value mismatch."),
            ([], Response(200, [], line.encode() + b" " * 5000), "DNS record: record not found. File: value mismatch."),
            ([], Response(200, [], line.encode(), True), "DNS record: record not found. File: value mismatch."),
            ([], Response(403, [], line.encode()), "DNS record: record not found. File: file not found (status 403)."),
            ([], TimeoutError(), "DNS record: record not found. File: no answer, it took too long."),
            ([], Response(302, [("Location", f"https://evil.test{PROOF}")], line.encode()), "DNS record: record not found. File: the site redirects to another address, which is not followed."),
        ]:
            dns.records = {name: records}
            web.pages = {file: answer, f"https://evil.test:443{PROOF}": Response(200, [], line.encode())}
            found = self.verify(d, target)
            self.assertEqual((found["verified"], found["method"], found["reason"]), (False, None, reason))
        self.assertEqual(set(web.asked), {f"https://site.test:443{path}" for path in ownership.FILES})
        dns.error = RuntimeError(PLANTED_VALUE)
        self.assertRegex(self.verify(d, target)["reason"], r"\ADNS record: the lookup failed\. ")
        status, answer = d.api("POST", f"/web-targets/{target['id']}/checks")
        self.assertEqual((status, answer["code"]), (409, "target_unverified"))
        self.assertIn("the lookup failed", answer["error"])

    def test_this_computer_needs_no_proof(self):
        dns = Dns()
        d = self.dashboard(txt=dns, web=Web({}))
        for url in ["http://localhost:3000", "http://127.0.0.1", "https://[::1]:8443"]:
            target = add_target(d, url, verify=False)
            self.assertEqual((target["verification"]["verified"], target["verification"]["method"], target["publish"]), (True, "loopback", None), url)
            self.assertEqual(self.verify(d, target)["method"], "loopback")
            stored = d.store.read_web_target(target["id"])
            d.store.save_web_target({**stored, "verification": {**stored["verification"], "at": "2020-01-01T00:00:00.000Z"}})
            with mock.patch.object(ui_server, "WEB_CHECK_PAUSE", 0):
                check_and_wait(d, target)
        for url in ["http://localhost.site.test", "http://127.0.0.2", "http://site.test"]:
            self.assertFalse(add_target(d, url, verify=False)["verification"]["verified"], url)
        self.assertEqual(dns.asked, [])

    def test_an_old_proof_is_looked_for_again_before_a_check(self):
        dns = Dns()
        d = self.dashboard(txt=dns, web=secure_site())
        target = add_target(d)

        def age(days):
            stored = d.store.read_web_target(target["id"])
            at = iso_date(now_ms() - int(days * DAY))
            d.store.save_web_target({**stored, "verification": {**stored["verification"], "at": at}})
            dns.asked.clear()
            return at

        with mock.patch.object(ui_server, "WEB_CHECK_PAUSE", 0):
            at = age(29.9)
            check_and_wait(d, target)
            self.assertEqual((dns.asked, d.get(f"/web-targets/{target['id']}")["target"]["verification"]["at"]), ([], at))
            # Also one from a clock that was wrong.
            for days in [30.1, -1]:
                at = age(days)
                check_and_wait(d, target)
                self.assertEqual(len(dns.asked), 1)
                self.assertNotEqual(d.get(f"/web-targets/{target['id']}")["target"]["verification"]["at"], at)
            age(31)
            dns.records = {}
            status, answer = d.api("POST", f"/web-targets/{target['id']}/checks")
            self.assertEqual((status, answer["code"]), (409, "target_unverified"))
            self.assertEqual((d.get(f"/web-targets/{target['id']}")["target"]["verification"]["verified"], len(d.store.web_checks())), (False, 3))
            # The refusal does not count as a check that runs.
            self.assertIsNone(d.server.dashboard._web_check)

    def test_the_token_is_not_logged(self):
        with mock.patch("sys.stderr", io.StringIO()) as stderr, mock.patch("sys.stdout", io.StringIO()) as stdout:
            d = self.dashboard(web=Web({}))
            target = add_target(d, verify=False)
            token = target["publish"]["file"]["content"].partition("=")[2]
            self.verify(d, target)
            with mock.patch.object(d.store, "save_web_target", side_effect=PermissionError(13, "x", "file")), mock.patch("openaunt.ui.store.SAVE_DELAY", 0):
                self.assertEqual(d.api("POST", f"/web-targets/{target['id']}/verify")[0], 500)
        self.assertTrue(self.log)
        for text in [stderr.getvalue(), stdout.getvalue(), *map(repr, self.log)]:
            self.assertNotIn(token, text)

    def test_the_lookup_reads_the_answers_of_the_service(self):
        asked = []

        def service(self, scheme, host, port, path, timeout):
            asked.append((scheme, host, path))
            return Response(200, [], json.dumps({"Status": 0, "Answer": answer}).encode())

        name = "_openaunt-verify.site.test"
        answer = [{"name": name, "type": 16, "TTL": 1, "data": '"openaunt-" "verify=1"'}, {"name": name, "type": 16, "data": '"other"'}]
        with mock.patch("openaunt.recon._Service.__call__", service, create=True):
            self.assertEqual(ownership.look_up_txt(name), ["openaunt-verify=1", "other"])
            self.assertEqual(asked, [("https", "cloudflare-dns.com", f"/dns-query?name={name}&type=TXT")])
            # What a CNAME leads to belongs to someone else. The case of a name and one dot at its end mean nothing.
            answer = [
                {"name": name, "type": 5, "data": "saas.example.net."}, {"name": "saas.example.net.", "type": 16, "data": '"openaunt-verify=1"'}, {"name": f"{name}..", "type": 16, "data": '"two dots"'},
                {"type": 16, "data": '"no name"'}, {"name": None, "type": 16, "data": '"none"'}, {"name": "_OPENAUNT-verify.Site.test.", "type": 16, "data": '"mine"'},
            ]
            self.assertEqual(ownership.look_up_txt(name), ["mine"])
            self.assertEqual(ownership.look_up_txt(f"{name.upper()}."), ["mine"])
            answer = answer[:2]
            self.assertEqual(ownership._ask_dns({**stored_target(), "token": "1"}, ownership.look_up_txt), "record not found")

    def test_the_file_is_read_from_a_real_site_with_a_size_limit_and_without_redirects(self):
        asked, body = [], b""
        target = {**stored_target(), "scheme": "http", "host": "127.0.0.1"}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append((self.path, self.headers["User-Agent"]))
                self.send_response(302 if body is None else 200)
                if body is None:
                    self.send_header("Location", "/elsewhere")
                self.end_headers()
                self.wfile.write(body or b"")

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        target["port"] = server.server_port
        line = b"openaunt-verify=" + b"0" * 32
        for body, expected in [(line + b"\n", None), (line + b"\n" * 100_000, "value mismatch"), (None, "the site redirects to another address, which is not followed")]:
            with mock.patch("openaunt.recon._Service", wraps=recon._Service) as service:
                self.assertEqual(ownership._ask_file(target, None, PROOF), expected)
            # Which reads no more than that.
            service.assert_called_once_with("text/plain", 4096)
        self.assertEqual(asked, [(PROOF, "opencant-passive-check")] * 3)


class VerificationTest(UiTestCase):
    """The limits of one verification, and what happens when it cannot be completed."""

    LINE = "openaunt-verify=" + "0" * 32

    def test_the_file_is_not_fetched_from_an_internal_address(self):
        for address in ["127.0.0.1", "192.168.1.1", "169.254.169.254", "64:ff9b::a9fe:a9fe"]:
            found = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))]
            with mock.patch.object(socket, "getaddrinfo", lambda *_, **__: found), mock.patch.object(socket, "create_connection", side_effect=ConnectionRefusedError(111, "refused")) as connect:
                self.assertEqual(ownership._ask_site(stored_target(), None), "no answer, the name resolves to a non-public address")
            connect.assert_not_called()

    def test_a_failed_lookup_does_not_hide_the_record_of_a_parent(self):
        records = {"_openaunt-verify.site.test": [self.LINE]}

        def txt(name):
            if name == "_openaunt-verify.a.site.test":
                raise recon._Failure("the DNS status is 2")
            return records.get(name, [])

        target = {**stored_target("20250101T000000002Z-00000000"), "host": "a.site.test"}
        self.assertEqual(ownership._ask_dns(target, txt), None)
        for values in [[], ["openaunt-verify=1"]]:
            records["_openaunt-verify.site.test"] = values
            self.assertEqual(ownership._ask_dns(target, txt), "the lookup failed")

    def test_an_old_proof_is_kept_when_the_lookup_fails(self):
        dns, web = Dns(), secure_site()
        d = self.dashboard(txt=dns, web=web)
        old = {"verified": True, "method": "dns", "at": "2025-01-01T00:00:00.000Z", "reason": None}
        target = stored_target("20250101T000000003Z-00000000", verification=old)
        d.store.save_web_target(target)
        dns.error = OSError("no network")
        status, answer = d.api("POST", f"/web-targets/{target['id']}/checks")
        self.assertEqual(status, 503)
        self.assertIn("the lookup failed", answer["error"])
        self.assertIn("earlier proof is kept", answer["error"])
        self.assertEqual((d.store.read_web_target(target["id"])["verification"], d.store.web_checks(), d.server.dashboard._web_check), (old, [], None))
        self.assertNotIn("https://site.test:443/", web.asked)

    def test_an_old_proof_is_kept_until_every_answer_is_definite(self):
        file = f"https://site.test:443{PROOF}"
        for number, (answer, kept) in enumerate([
            (TimeoutError(), True), (ConnectionRefusedError(111, "refused"), True), (Response(503), True), (Response(302, [("Location", "/login")]), True), (Response(200, [], b"x", error="the body is incomplete"), True),
            (Response(404), False), (Response(200, [], b"other"), False),
        ]):
            with self.subTest(answer=answer):
                d = self.dashboard(txt=Dns(), web=Web({file: answer}))
                old = {"verified": True, "method": "file", "at": "2025-01-01T00:00:00.000Z", "reason": None}
                target = stored_target(f"20250101T0000001{number:02}Z-00000000", verification=old)
                d.store.save_web_target(target)
                status, answer = d.api("POST", f"/web-targets/{target['id']}/checks")
                stored = d.store.read_web_target(target["id"])["verification"]
                self.assertEqual((status, stored["verified"], d.store.web_checks()), (503 if kept else 409, kept, []))
                if kept:
                    self.assertEqual(stored, old)
                    self.assertIn("could not be completed", answer["error"])
                    self.assertIn("no check can start now", answer["error"])

    def test_a_recent_proof_still_allows_checks_when_the_lookup_fails(self):
        dns = Dns()
        d = self.dashboard(txt=dns, web=secure_site())
        target = add_target(d)
        recent = stored_target("20250101T000000200Z-00000000", origin="https://other.test:443", host="other.test")
        d.store.save_web_target(recent)
        dns.error = OSError("no network")
        status, answer = d.api("POST", f"/web-targets/{recent['id']}/verify")
        self.assertEqual(status, 503)
        self.assertNotIn("no check can start", answer["error"])
        self.assertIn("until it is 30 days old", answer["error"])
        self.assertEqual(d.api("POST", f"/web-targets/{target['id']}/checks")[0], 202)

    def test_a_target_is_verified_once_at_a_time_and_then_left_alone(self):
        gate, entered, calls = threading.Event(), threading.Event(), []
        self.addCleanup(gate.set)

        def txt(name):
            calls.append(name)
            if len(calls) == 1:
                entered.set()
                assert gate.wait(20)
            return []

        web = Web({})
        d = self.dashboard(txt=txt, web=web)
        target, other = add_target(d, verify=False), add_target(d, "https://other.test", verify=False)
        url, answers = f"/web-targets/{target['id']}/verify", []
        first = threading.Thread(target=lambda: answers.append(d.api("POST", url)))
        first.start()
        self.assertTrue(entered.wait(10))
        status, answer = d.api("POST", url)
        self.assertEqual(status, 409, answer)
        self.assertIn("already running", answer["error"])
        gate.set()
        first.join(20)
        self.assertEqual(answers[0][0], 200)
        for _ in range(3):
            status, answer = d.api("POST", url)
            self.assertEqual(status, 429)
            self.assertRegex(answer["error"], r"wait ([1-9]|10) second\(s\)")
        self.assertEqual((len(calls), web.asked), (2, [f"https://site.test:443{path}" for path in ownership.FILES]))
        self.assertEqual(d.api("POST", f"/web-targets/{other['id']}/verify")[0], 200)

    def test_a_verification_has_a_deadline(self):
        clock = [1000.0]

        def slow(name):
            clock[0] += 5
            return []

        def site(scheme, host, port, path, timeout):
            clock[0] += timeout
            raise TimeoutError

        target = {**stored_target("20250101T000000004Z-00000000", verification={"verified": False}), "host": "a." * 124 + "com"}
        with mock.patch.object(time, "monotonic", lambda: clock[0]):
            found = ownership.verify(target, slow, site)
        self.assertLessEqual(clock[0] - 1000, 60)
        self.assertEqual(found["reason"], "DNS record: the lookups took too long. File: no answer, it took too long.")

    def test_only_one_line_ending_is_ignored(self):
        def service(self, scheme, host, port, path, timeout):
            return Response(200, [], json.dumps({"Status": 0, "Answer": [{"name": "_openaunt-verify.site.test", "type": 16, "data": data}]}).encode())

        for data, expected in [(f'"{self.LINE}"', None), (f'" {self.LINE}"', "value mismatch"), (f'"{self.LINE}\\000"', "value mismatch"), (f'"{self.LINE} "', "value mismatch")]:
            with mock.patch("openaunt.recon._Service.__call__", service, create=True):
                self.assertEqual(ownership._ask_dns(stored_target(), ownership.look_up_txt), expected, data)
        for end, expected in [("", None), ("\n", None), ("\r\n", None), ("\n\n", "value mismatch"), (" ", "value mismatch"), (" \n", "value mismatch"), ("\0", "value mismatch")]:
            web = Web({f"https://site.test:443{PROOF}": Response(200, [], (self.LINE + end).encode())})
            self.assertEqual(ownership._ask_site(stored_target(), web), expected, repr(end))

    def test_an_internal_name_is_not_sent_to_anyone(self):
        dns, web = Dns(), Web({})
        d = self.dashboard(txt=dns, web=web)
        for url in ["https://db.corp", "http://nas.home:8080", "https://intranet", "https://x.home.arpa", "https://fritz.box"]:
            status, answer = d.api("POST", "/web-targets", {"url": url, "environment": "unknown"})
            self.assertEqual(status, 400, url)
            self.assertIn("only public sites and this computer (localhost) are supported", answer["error"])
            # One from before they were refused, also when it was verified.
            scheme, _, host = url.partition("://")
            old = {"verified": True, "method": "dns", "at": "2025-01-01T00:00:00.000Z", "reason": None}
            target = {**stored_target(), "origin": url, "scheme": scheme, "host": host.partition(":")[0], "verification": old}
            d.store.save_web_target(target)
            status, answer = d.api("POST", f"/web-targets/{target['id']}/checks")
            self.assertEqual((status, answer["code"]), (409, "target_unverified"), url)
            self.assertEqual((dns.asked, web.asked), ([], []))
            status, answer = d.api("POST", f"/web-targets/{target['id']}/verify")
            found = answer["target"]["verification"]
            self.assertEqual((status, found["verified"], found["method"]), (200, False, None))
            self.assertIn("only public sites and this computer (localhost) are supported", found["reason"])
        self.assertEqual((dns.asked, web.asked), ([], []))
        self.assertEqual(ownership.verify({**stored_target(), "host": "localhost"}, dns, web)["method"], "loopback")

    def test_the_host_of_a_target_has_one_spelling(self):
        d = self.dashboard(txt=Dns(), web=Web({}))
        self.assertEqual(add_target(d, "https://site.test.", verify=False)["origin"], "https://site.test:443")
        self.assertEqual(d.api("POST", "/web-targets", {"url": "https://site.test", "environment": "unknown"})[0], 409)
        status, answer = d.api("POST", "/web-targets", {"url": "https://stra\u00dfe.de", "environment": "unknown"})
        self.assertEqual(status, 400)
        self.assertIn("xn--", answer["error"])


FILES = {"src/a.py": TEN, "b.py": TEN}
FOUND = [candidate("src/a.py", 2, severity="critical", title="Injection"), candidate("src/a.py", 5, title="Open redirect")]


def auditor(found=FOUND, entries=None):
    return fake_stage(surface(*(entries or [entry("src/a.py", 1)])), lambda prompt: found)[0]


class AuditTestCase(ScanTestCase):
    def audited(self, stage=None, body={}, **options):
        d = self.dashboard(audit_stage=stage or auditor(), **options)
        repo = d.add(self.temp_repo(FILES))
        return d, repo, self.audit(d, repo, body)

    def audit(self, d, repo, body={}):
        status, answer = d.api("POST", f"/repos/{repo['id']}/audits", body)
        self.assertEqual(status, 202, answer)
        d.idle()
        return d.get(f"/repos/{repo['id']}/audits/{answer['runId']}")["audit"]


class AuditTest(AuditTestCase):
    def test_an_audit_is_stored_with_its_map_findings_and_usage(self):
        d, repo, audit = self.audited()
        self.assertEqual((audit["kind"], audit["status"], audit["errors"], audit["branch"], audit["commit"]), ("audit", "done", [], repo["branch"], git(repo["path"], "rev-parse", "HEAD").strip()))
        self.assertEqual(audit["options"], {"maxCalls": 100, "focus": [], "model": "claude-sonnet-5-6", "effort": "medium", "exclude": []})
        self.assertEqual(audit["surface"], surface(entry("src/a.py", 1)))
        self.assertEqual(audit["usage"], {"requests": 4, "calls": 4, "maxCalls": 100, "inputTokens": 0, "outputTokens": 0, "candidates": 2, "verified": 2, "dropped": 0})
        self.assertEqual((audit["counts"], audit["risk"]), ({"critical": 1, "major": 1, "minor": 0}, "High"))
        self.assertIn("Mapping the attack surface of 2 file(s)", audit["progress"])
        found = audit["findings"][0]
        self.assertRegex(found.pop("key"), r"\A[0-9a-f]{16}\Z")
        self.assertEqual(found, {
            "file": "src/a.py", "line": 2, "severity": "critical", "category": "security", "kind": "pentest", "title": "Injection", "body": "body", "cwe": "CWE-89",
            "entry": {"kind": "http", "name": "GET /src/a.py/1", "file": "src/a.py", "line": 1}, "path": [{"file": "src/a.py", "line": 1, "note": "enters"}, {"file": "src/a.py", "line": 2, "note": "reaches"}],
            "preconditions": "pre", "scenario": "how", "impact": "impact", "fix": "fix", "confidence": "confirmed", "state": "open",
        })
        [row] = d.get("/audits")["audits"]
        self.assertEqual(row, {
            "repoId": repo["id"], "repoName": repo["name"], "runId": audit["id"], "startedAt": audit["startedAt"], "finishedAt": audit["finishedAt"], "branch": repo["branch"], "commit": audit["commit"], "status": "done",
            "counts": audit["counts"], "entryPoints": 1, "calls": 4, "maxCalls": 100, "errorCount": 0,
            "model": "claude-sonnet-5-6", "provider": audit["provider"],
            "auditStatus": "complete", "coverage": {"groups_examined": 1, "groups_total": 1, "files_read": 0, "files_in_scope": 2, "requests_sent": 4, "request_cap": 100, "refuted": 0},
        })
        self.assertEqual(audit["coverage"]["files_read"], [])
        # Those of earlier versions did not say.
        for status, said in [("done", "partial"), ("failed", "failed"), ("running", None)]:
            d.store.save_run(stored_run(repo, kind="audit", status=status, options=audit["options"]))
            row = d.get("/audits")["audits"][0]
            self.assertEqual((row["status"], row["auditStatus"], row["coverage"]), (status, said, None))
            os.remove(d.store._run_file(repo["id"], row["runId"]))
        [summary] = d.get("/runs?kind=audit")["runs"]
        self.assertFalse({"surface", "findings"} & summary.keys())
        self.assertEqual(d.get("/repos")["repos"][0]["lastScanAt"], audit["finishedAt"])

    def test_the_options_come_from_the_request_and_then_the_settings(self):
        d, repo, _ = self.audited()
        url = f"/repos/{repo['id']}"
        d.api("PUT", f"{url}/config", {"model": "other", "effort": "low", "exclude": ["b.py"], "securityOnly": True})
        audit = self.audit(d, repo, {"maxCalls": 40.0, "focus": ["src"]})
        self.assertEqual(audit["options"], {"maxCalls": 40, "focus": ["src"], "model": "other", "effort": "low", "exclude": ["b.py"]})
        self.assertEqual((audit["usage"]["maxCalls"], audit["skipped"]), (40, [{"path": "b.py", "reason": "excluded"}]))
        self.assertEqual(self.audit(d, repo, {"exclude": [], "model": "mine", "effort": "high", "maxCalls": 150})["options"], {"maxCalls": 150, "focus": [], "model": "mine", "effort": "high", "exclude": []})
        for bad in [
            {"maxCalls": 39}, {"maxCalls": 151}, {"maxCalls": 50.5}, {"maxCalls": True}, {"maxCalls": "50"}, {"maxCalls": None}, {"focus": "src"}, {"focus": ["../x"]}, {"focus": ["/x"]}, {"focus": [""]}, {"focus": [5]}, {"focus": None},
            {"exclude": ["../x"]}, {"exclude": ""}, {"exclude": ["C:/x"]}, {"model": ""}, {"model": 5}, {"model": "a\nb"}, {"effort": "huge"}, {"effort": []}, {"effort": None}, {"kind": "audit"}, {"max_calls": 50},
        ]:
            self.assertEqual(d.api("POST", f"{url}/audits", bad)[0], 400, bad)
        # The only way to start one.
        self.assertEqual(d.api("POST", f"{url}/runs", {"kind": "audit"})[0], 400)
        self.assertEqual((d.get("/audits")["total"], d.api("POST", "/repos/0123456789abcdef/audits", {})[0]), (3, 404))

    def test_the_preview_counts_what_an_audit_reads_and_calls_no_model(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo({**FILES, "yarn.lock": "x\n"}))
        url = f"/repos/{repo['id']}"
        d.api("PUT", f"{url}/config", {"exclude": ["b.py"], "effort": "low"})
        preview = d.get(f"{url}/audits/preview")
        self.assertEqual((preview["downloaded"], preview["branch"], preview["model"], preview["effort"], preview["exclude"]), (True, repo["branch"], "claude-sonnet-5-6", "low", ["b.py"]))
        self.assertEqual(preview["totals"], d.get(f"{url}/full-preview")["totals"])
        self.assertEqual((preview["totals"]["files"], preview["totals"]["bytes"], preview["limits"]["maxCalls"]), (1, len(TEN), {"minimum": 40, "maximum": 150, "default": 100}))
        # With the values of the form, one on each line, in place of those of the settings.
        form = d.get(f"{url}/audits/preview?focus=b.py&exclude=src/**%0A%0Ax.py")
        self.assertEqual((form["focus"], form["exclude"], form["totals"]["files"], form["totals"]["skipped"]), (["b.py"], ["src/**", "x.py"], 1, {"excluded": 1, "generated": 1}))
        self.assertEqual((d.get(f"{url}/audits/preview?exclude=")["totals"]["files"], preview["focus"]), (2, []))
        # Refused as at the start.
        for query, error in [("focus=lib", "focus: no tracked file"), ("focus=b.py", "focus: no tracked file"), ("focus=../x", "focus patterns must be relative"), ("exclude=/x", "exclude patterns must be relative")]:
            status, answer = d.api("GET", f"{url}/audits/preview?{query}")
            self.assertEqual((status, answer["error"][: len(error)]), (400, error), query)
        self.assertEqual(d.get("/audits")["total"], 0)

    def test_an_audit_and_other_runs_exclude_each_other(self):
        started, gate = threading.Event(), threading.Event()
        self.addCleanup(gate.set)
        answers = auditor()

        def held(*args):
            started.set()
            assert gate.wait(20)
            return answers(*args)

        d = self.dashboard(audit_stage=held)
        repo = d.add(self.temp_repo(FILES))
        url = f"/repos/{repo['id']}"
        id = d.api("POST", f"{url}/audits", {})[1]["runId"]
        self.assertTrue(started.wait(10))
        self.assertEqual(d.get("/state")["job"]["runId"], id)
        for target, body in [("/scan", {}), (f"{url}/runs", {"kind": "secrets"}), (f"{url}/audits", {})]:
            self.assertEqual(d.api("POST", target, body)[0], 409, target)
        self.assertEqual(d.api("DELETE", url)[0], 409)
        audit = d.get(f"{url}/audits/{id}")["audit"]
        self.assertEqual((audit["status"], audit["progress"], audit["surface"], audit["usage"], audit["findings"]), ("running", ["Mapping the attack surface of 2 file(s)"], None, None, []))
        [row] = d.get("/audits")["audits"]
        self.assertEqual((row["status"], row["entryPoints"], row["calls"], row["maxCalls"]), ("running", None, None, 100))
        gate.set()
        d.idle()
        self.assertEqual(d.get(f"{url}/audits/{id}")["audit"]["status"], "done")

    def test_keys_stay_the_same_and_states_are_applied(self):
        d, repo, audit = self.audited()
        self.set_state(d, repo, audit["findings"][:1], "dismissed", reason="accepted_risk")
        # The same weaknesses, two lines further down.
        moved = auditor([{**found, "line": found["line"] + 2} for found in FOUND])
        with mock.patch.object(d.server.dashboard, "_audit_stage", moved):
            again = self.audit(d, repo)
        self.assertEqual([f["line"] for f in again["findings"]], [4, 7])
        self.assertEqual([f["key"] for f in again["findings"]], [f["key"] for f in audit["findings"]])
        self.assertEqual(len({f["key"] for f in again["findings"]}), 2)
        self.assertEqual([(f["state"], f.get("reason")) for f in again["findings"]], [("dismissed", "accepted_risk"), ("open", None)])
        self.assertEqual((again["counts"], d.get("/audits")["audits"][0]["counts"]), ({"critical": 0, "major": 1, "minor": 0},) * 2)
        # What the run itself found does not change.
        self.assertEqual(d.get(f"/runs/{repo['id']}/{again['id']}")["run"]["counts"], {"critical": 1, "major": 1, "minor": 0})

    def test_open_findings_are_current_and_in_no_scan_or_gate(self):
        d, repo, audit = self.audited(osv=lambda url, body=None: b"{}")
        url = f"/repos/{repo['id']}"
        scan = d.run(repo, OFF)
        others = len(scan["findings"])

        def current():
            return [f["title"] for f in d.get("/findings")["findings"] if f["kind"] == "pentest"]

        # The audit is older than the scan, and still the newest one.
        self.assertEqual((current(), d.get("/findings")["total"]), (["Injection", "Open redirect"], others + 2))
        self.assertEqual(sum(d.get("/overview")["findings"].values()), others + 2)
        self.assertEqual(d.get("/overview")["topRepositories"][0]["findings"], others + 2)
        for format in ["md", "html"]:
            text = d.raw("GET", f"/api/report?format={format}", {"X-OpenAunt-Token": d.token}).text
            self.assertIn("Injection", text)
            self.assertIn("pentest", text)
        report = d.get(f"{url}/scans/{scan['id']}/report")
        self.assertEqual(([entry["kind"] for entry in report["kinds"]], sum(report["totals"].values())), (list(KINDS), others))
        self.assertEqual(d.get(f"{url}/scans/{scan['id']}/findings")["total"], others)
        self.assertEqual(d.api("GET", f"{url}/scans/{scan['id']}/findings?kind=pentest")[0], 400)
        self.assertEqual(d.api("GET", f"{url}/scans/{audit['id']}/report")[0], 404)
        self.assertEqual((scan["status"], d.get(f"{url}/scans")["latest"]["gateStatus"], len(d.get(f"{url}/scans")["scans"])), ("done", "passed", 1))
        self.assertEqual(d.api("PUT", f"{url}/gates", {"gates": [{"id": "x", "gate": "pentest", "threshold": 0}]})[0], 400)
        self.assertEqual(d.api("POST", f"{url}/gates/evaluate", {"runId": audit["id"]})[0], 404)

        self.set_state(d, repo, audit["findings"][:1], "false_positive")
        self.assertEqual((current(), sum(d.get("/overview")["findings"].values())), (["Open redirect"], others + 1))
        # The findings of the reviews and secrets runs are not in the way, nor is a failed audit.
        for kind in ["secrets", "review"]:
            d.store.save_run(stored_run(repo, kind=kind, findings=[finding(kind="ai", key="a" * 16)] if kind == "review" else []))
        d.store.save_run(stored_run(repo, kind="audit", status="failed", options=audit["options"]))
        self.assertEqual(current(), ["Open redirect"])
        d.store.save_run(stored_run(repo, kind="audit", options=audit["options"], auditStatus="complete"))
        self.assertEqual(current(), [])

    def test_an_audit_does_not_change_which_of_the_other_findings_are_current(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo(FILES))
        # Secrets from before the newest review are not current. An audit after both is no review and no secrets run.
        for i, (kind, title) in enumerate([("secrets", "old secret"), ("review", "bug"), ("audit", "attack")]):
            d.store.save_run(stored_run(repo, id=f"20260101T000000{i:03}Z-00000000", kind=kind, findings=[finding(title=title, kind={"review": "ai", "audit": "pentest"}.get(kind, kind), key=str(i) * 16)]))
        self.assertEqual({f["title"] for f in d.get("/findings")["findings"]}, {"bug", "attack"})

    def test_the_cap_keeps_the_newest_completed_audit(self):
        store = Store(self.temp_dir())
        repo = {"id": "aa"}
        for i, status in enumerate(["done", "done", "failed"]):
            store.save_run(stored_run(repo, id=f"20260101T000000{i:03}Z-00000000", kind="audit", status=status))
        for i in range(3, 60):
            store.save_run(stored_run(repo, id=f"20260101T000000{i:03}Z-00000000", kind="review" if i % 2 else "secrets"))
        self.assertEqual([run["id"][15:18] for run in store.audits("aa")], ["001"])
        self.assertEqual(len(list(store.runs("aa"))), 51)

    def test_runs_that_are_no_audit_are_read_once_to_find_the_audits(self):
        d, repo, _ = self.audited()
        d.run(repo, {"kind": "secrets"})
        with mock.patch.object(d.store, "read_run", wraps=d.store.read_run) as read:
            self.assertEqual(len(list(d.store.audits(repo["id"]))), 1)
        self.assertEqual(read.call_count, 1)

    def test_a_rejected_sign_in_fails_the_audit(self):
        for err in auth_errors():

            def rejected(*args):
                raise err

            _, _, audit = self.audited(rejected)
            self.assertEqual((audit["status"], len(audit["errors"]), audit["surface"]), ("failed", 1, None))
            self.assertRegex(audit["errors"][0], r"\ANot signed in to the Claude API")
        # With findings before it, the audit says itself that it is partial, as at a limit.
        found = [candidate("src/a.py", line) for line in range(2, 10)]
        answers, answered = auditor(found), []

        def later(prompt, schema, next_turn):
            if "keep" in schema["properties"]:
                answered.append(1)
                if len(answered) > 2:
                    time.sleep(0.3)
                    raise err
            return answers(prompt, schema, next_turn)

        d, repo, complete = self.audited(auditor([candidate("b.py", 3, title="Earlier")]))
        with mock.patch.object(d.server.dashboard, "_audit_stage", later):
            audit = self.audit(d, repo)
        self.assertEqual((complete["auditStatus"], audit["status"], audit["auditStatus"], len(audit["findings"]) > 0), ("complete", "done", "partial", True))
        # It does not take the place of the current ones: those stay beside its own.
        current = {f["title"] for f in d.get("/findings")["findings"]}
        self.assertEqual((d.get("/findings")["total"], "Earlier" in current), (1 + len(audit["findings"]), True))
        self.assertRegex(audit["errors"][0], r"\ANot signed in to the Claude API")

    def test_an_audit_in_which_every_trace_failed_is_failed_and_replaces_nothing(self):
        d, repo, first = self.audited()
        answers = auditor()

        def lost(prompt, schema, next_turn):
            if "candidates" in schema["properties"]:
                raise RuntimeError("the connection was lost")
            return answers(prompt, schema, next_turn)

        with mock.patch.object(d.server.dashboard, "_audit_stage", lost):
            audit = self.audit(d, repo)
        self.assertEqual((audit["status"], audit["auditStatus"], audit["coverage"]["groups_failed"], audit["findings"]), ("failed", "failed", 1, []))
        self.assertEqual(d.get("/findings")["total"], len(first["findings"]))

    def test_the_status_of_the_audit_decides_and_not_its_errors(self):
        surface_, signed_out = {"entryPoints": []}, "Not signed in to the Claude API"
        for given, expected in [
            ({"status": "partial", "surface": surface_, "errors": [signed_out]}, "done"), ({"status": "complete", "surface": None, "errors": ["x"]}, "done"), ({"status": "failed", "surface": surface_, "errors": []}, "failed"),
            # An audit that does not say.
            ({"surface": surface_, "errors": [signed_out]}, "failed"), ({"surface": None, "errors": ["x"]}, "failed"), ({"surface": surface_, "errors": []}, "done"),
        ]:  # fmt: skip
            self.assertEqual(ui_server._audit_status(given, []), expected, given)

    def test_an_audit_that_would_be_refused_is_not_started(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo(FILES))
        url = f"/repos/{repo['id']}/audits"
        nothing = "focus: no tracked file that is part of the audit is at or under {}"
        for body, message in [({"focus": ["src", "lib"]}, nothing.format("lib")), ({"focus": ["b.py"], "exclude": ["b.py"]}, nothing.format("b.py")), ({"maxCalls": 10}, "maxCalls must be a whole number from 40 to 150")]:
            self.assertEqual(d.api("POST", url, body), (400, {"error": message}))
        self.assertEqual((d.get("/audits")["total"], d.get("/state")["job"], self.log), (0, None, []))

    def test_an_audit_without_any_credentials_is_not_started(self):
        d = self.dashboard(audit_stage=None)
        repo = d.add(self.temp_repo(FILES))
        url = f"/repos/{repo['id']}/audits"
        home = self.temp_dir()
        # Neither a key nor a saved sign-in of the user of this computer.
        env = {**{name: value for name, value in os.environ.items() if not name.startswith("ANTHROPIC_")}, **dict.fromkeys(["APPDATA", "HOME", "USERPROFILE", "XDG_CONFIG_HOME"], home)}
        with mock.patch.dict(os.environ, env, clear=True):
            status, answer = d.api("POST", url, {})
            self.assertEqual((status, d.get("/audits")["total"], d.get("/state")["job"]), (409, 0, None))
            self.assertIn("ANTHROPIC_API_KEY", answer["error"])
            # Either will do. Nothing is sent: the audit itself is a fake.
            for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
                with mock.patch.dict(os.environ, {name: "x"}), mock.patch.object(ui_server, "run_audit", side_effect=RuntimeError("not in this test")):
                    self.assertEqual(d.api("POST", url, {})[0], 202, name)
                    d.idle()

    def test_an_audit_at_its_limit_of_calls_is_done_and_says_so(self):
        answers = auditor([candidate("src/a.py", 2, title=f"t{i}") for i in range(20)])

        def slow(prompt, schema, next_turn):
            if "keep" in schema["properties"]:
                for _ in range(5):
                    next_turn()
            return answers(prompt, schema, next_turn)

        d, _, audit = self.audited(slow, {"maxCalls": 40})
        self.assertEqual((audit["status"], audit["usage"]["calls"]), ("done", 40))
        self.assertTrue(any("to stay within the limit of 40 API calls" in error for error in audit["errors"]), audit["errors"])
        self.assertEqual(d.get("/findings")["total"], len(audit["findings"]))

    def test_an_audit_that_examined_nothing_is_failed_and_leaves_the_current_findings(self):
        d, repo, _ = self.audited()
        # A file without an entry point.
        self.assertEqual(self.audit(d, repo, {"focus": ["b.py"]})["status"], "failed")
        with mock.patch.object(d.server.dashboard, "_audit_stage", mock.Mock(side_effect=RuntimeError("offline"))):
            audit = self.audit(d, repo)
        self.assertEqual((audit["status"], audit["surface"]), ("failed", None))
        self.assertIn("offline", audit["errors"][0])
        with mock.patch("openaunt.ui.server.run_audit", side_effect=OSError(13, "x", "C:/private")):
            audit = self.audit(d, repo)
        self.assertEqual((audit["status"], audit["errors"]), ("failed", ["The run failed; the terminal has the details."]))
        self.assertEqual(d.get("/findings")["total"], 2)

    def test_the_list_is_newest_first_over_all_repositories_in_pages(self):
        d, one, audit = self.audited()
        two = d.add(self.temp_repo(FILES))
        for i in range(55):
            d.store.save_run(stored_run([one, two][i % 2], id=f"20260101T000000{i:03}Z-00000000", kind="audit", options=audit["options"], surface=None, usage=None))
        first = d.get("/audits")
        self.assertEqual((first["pages"], first["total"], len(first["audits"]), first["audits"][0]["runId"]), (2, 56, 50, audit["id"]))
        self.assertEqual([row["runId"] for row in first["audits"]], sorted((row["runId"] for row in first["audits"]), reverse=True))
        self.assertEqual((d.get(f"/audits?repo={two['id']}")["total"], len(d.get("/audits?page=2")["audits"])), (27, 6))
        self.assertEqual((d.api("GET", "/audits?repo=0123456789abcdef")[0], d.api("GET", "/audits?page=x")[0]), (404, 400))
        secrets = d.run(one, {"kind": "secrets"})
        for id in [secrets["id"], "0"]:
            self.assertEqual(d.api("GET", f"/repos/{one['id']}/audits/{id}")[0], 404)


class GithubAuditTest(GithubTestCase):
    def test_the_preview_downloads_nothing_and_an_audit_updates_the_copy(self):
        origin = Origin(self)
        origin.commit(FILES)
        d = self.repositories(bare=origin.bare, audit_stage=auditor())
        repo = d.open()
        url = f"/repos/{repo['id']}"
        preview = d.get(f"{url}/audits/preview")
        self.assertEqual((preview["downloaded"], "totals" in preview, preview["limits"]["maxCalls"]["default"]), (False, False, 100))
        self.assertEqual((d.commands, os.path.exists(d.copy(repo))), ([], False))
        for _ in range(2):
            head = origin.commit({"c.py": f"{time.monotonic()}\n"})
            status, answer = d.api("POST", f"{url}/audits", {})
            self.assertEqual(status, 202, answer)
            d.idle()
            audit = d.get(f"{url}/audits/{answer['runId']}")["audit"]
            self.assertEqual((audit["status"], audit["branch"], audit["commit"], len(audit["findings"])), ("done", "main", head, 2))
        self.assertIn("Updating octo/app…", audit["progress"])
        before = len(d.commands)
        self.assertEqual((d.get(f"{url}/audits/preview")["totals"]["files"], len(d.commands)), (3, before))
        # The files are known only once the copy is up to date, so there the run says why it was refused.
        id = d.api("POST", f"{url}/audits", {"focus": ["lib"]})[1]["runId"]
        d.idle()
        audit = d.get(f"{url}/audits/{id}")["audit"]
        self.assertEqual((audit["status"], audit["errors"]), ("failed", ["focus: no tracked file that is part of the audit is at or under lib"]))
        # An error of GitHub leaves no run.
        del d.answers["https://api.github.com/repos/octo/app"]
        self.assertEqual(d.api("POST", f"{url}/audits", {})[1]["code"], "github_not_found")
        self.assertEqual(d.get("/audits")["total"], 3)


POD = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\nspec:\n  containers:\n    - name: x\n      image: nginx:latest\n      securityContext:\n        privileged: true\n"
INFRASTRUCTURE = {
    "Dockerfile": "FROM python:latest\nCMD python app.py\n",
    "docker-compose.yml": "services:\n  db:\n    image: postgres:16\n    privileged: true\n    network_mode: host\n",
    "k8s/pod.yaml": POD,
    "main.tf": 'resource "aws_security_group" "x" {\n  ingress {\n    from_port   = 22\n    to_port     = 22\n    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n',
    ".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: someone/thing@v1\n",
}
TYPES = {"Dockerfile": "container", "docker-compose.yml": "compose", "k8s/pod.yaml": "kubernetes", "main.tf": "terraform", ".github/workflows/ci.yml": "ci"}


class CloudTest(ScanTestCase):
    def setUp(self):
        super().setUp()
        self.d = self.dashboard()
        self.one, self.two, self.three = (self.d.add(self.temp_repo(files)) for files in [INFRASTRUCTURE, {"Dockerfile": INFRASTRUCTURE["Dockerfile"]}, None])
        self.first, self.second = (self.d.run(repo, OFF) for repo in (self.one, self.two))
        self.iac = [f for run in (self.first, self.second) for f in run["findings"] if f["kind"] == "iac"]

    def test_the_summary_counts_open_findings_by_severity_type_and_rule(self):
        d = self.d
        summary = d.get("/cloud/summary")
        self.assertEqual({f["file"] for f in self.iac}, set(TYPES))
        by_type = {name: sum(TYPES[f["file"]] == name for f in self.iac) for name in TYPES.values()}
        self.assertEqual((summary["open"], summary["byType"]), (len(self.iac), {**by_type, "other": 0}))
        self.assertEqual(summary["bySeverity"], {name: sum(f["severity"] == name for f in self.iac) for name in NO_COUNTS})
        self.assertEqual(summary["repositories"], {"withFindings": 2, "scanned": 2, "registered": 3, "oldestScanAt": self.first["finishedAt"], "newestScanAt": self.second["finishedAt"]})
        rules = summary["topRules"]
        self.assertEqual((len(rules), set(rules[0])), (5, {"rule", "title", "severity", "count", "type"}))
        self.assertEqual([r["count"] for r in rules], sorted((r["count"] for r in rules), reverse=True))
        self.assertEqual((rules[0]["count"], rules[0]["type"]), (2, "container"))

        self.set_state(d, self.two, self.second["findings"], "dismissed")
        summary = d.get("/cloud/summary")
        self.assertEqual((summary["open"], summary["repositories"]["withFindings"], summary["repositories"]["scanned"]), (len(self.iac) - len([f for f in self.second["findings"] if f["kind"] == "iac"]), 1, 2))

    def test_findings_are_filtered_grouped_and_lead_to_their_scan(self):
        d, one, two = self.d, self.one, self.two

        def ask(query=""):
            return d.get(f"/cloud/findings?{query}")

        shown = ask()
        self.assertEqual((shown["total"], {(f["file"], f["type"]) for f in shown["findings"]}), (len(self.iac), set(TYPES.items())))
        found = ask(f"repo={two['id']}")["findings"][0]
        self.assertEqual([found[key] for key in ("repoId", "repoName", "runId", "scannedAt", "state")], [two["id"], two["name"], self.second["id"], self.second["finishedAt"], "open"])
        extra = {"repoId", "repoName", "runId", "scannedAt", "type"}
        [same] = [f for f in d.get(f"/repos/{two['id']}/scans/{found['runId']}/findings?kind=iac")["findings"] if f["key"] == found["key"]]
        self.assertEqual({key: value for key, value in found.items() if key not in extra}, same)

        for type in TYPES.values():
            self.assertEqual({TYPES[f["file"]] for f in ask(f"type={type}")["findings"]}, {type})
        self.assertEqual(ask("type=other")["total"], 0)
        for severity in NO_COUNTS:
            self.assertEqual(ask(f"severity={severity}")["total"], sum(f["severity"] == severity for f in self.iac))
        self.assertEqual({f["file"] for f in ask("search=MAIN.TF")["findings"]}, {"main.tf"})
        self.assertEqual(ask("sort=-file")["findings"][0]["file"], "main.tf")

        groups = ask("group=rule&type=container")["groups"]
        self.assertTrue(all(g["count"] == 2 and {f["repoId"] for f in g["findings"]} == {one["id"], two["id"]} for g in groups))
        self.assertEqual(ask(f"rule={groups[0]['rule']}")["total"], 2)
        self.set_state(d, two, [found], "false_positive")
        self.assertEqual([(f["repoId"], f["key"]) for f in ask("state=false_positive")["findings"]], [(two["id"], found["key"])])
        self.assertEqual((ask()["total"], ask("state=dismissed")["total"]), (len(self.iac) - 1, 0))
        self.assert_refused(d, "/cloud/findings", "type=x", "severity=x", "state=x", "group=type", "sort=x", "sort=count", "page=0")
        self.assertEqual(d.api("GET", "/cloud/findings?repo=0123456789abcdef")[0], 404)

    def test_pages_and_a_type_for_every_rule(self):
        many = [finding(file=f"f{i:03}", severity="minor", category="security", title=f"Rule {i:03}", rule=f"NEW-{i:03}", cwe=None, snippet="x") for i in range(120)]
        with mock.patch("openaunt.scanners.run.scan_iac", return_value={"findings": many, "skipped": [], "errors": []}):
            self.d.run(self.three, OFF)
        shown = self.d.get("/cloud/findings?type=other&page=2")
        self.assertEqual((shown["pages"], shown["total"], len(shown["findings"])), (2, 120, 20))
        groups = self.d.get("/cloud/findings?type=other&group=rule&page=3")
        self.assertEqual((groups["pages"], len(groups["groups"])), (3, 20))
        self.assertEqual({iac_type(rule) for rule in RULES}, set(TYPES.values()))

    def test_the_repositories(self):
        d = self.d
        rows = d.get("/cloud/repos")["repositories"]
        self.assertEqual([(r["repoId"], r["runId"], r["scannedAt"], r["checked"]) for r in rows], [(self.one["id"], self.first["id"], self.first["finishedAt"], True), (self.two["id"], self.second["id"], self.second["finishedAt"], True), (self.three["id"], None, None, None)])
        self.assertEqual((rows[0]["open"] + rows[1]["open"], sum(rows[1]["byType"].values()), rows[1]["byType"]["container"], rows[2]["open"], rows[2]["byType"]), (len(self.iac), rows[1]["open"], rows[1]["open"], None, None))
        self.assertEqual(sum(rows[0]["bySeverity"].values()), rows[0]["open"])
        self.assertEqual([r["repoId"] for r in d.get("/cloud/repos?sort=open")["repositories"]], [self.three["id"], self.two["id"], self.one["id"]])
        with mock.patch("openaunt.scanners.run.scan_iac", side_effect=OSError("x")):
            d.run(self.two, OFF)
        row = d.get("/cloud/repos")["repositories"][1]
        self.assertEqual((row["checked"], row["open"]), (False, None))
        summary = d.get("/cloud/summary")
        self.assertEqual(([r["repoId"] for r in summary["not_checked"]], summary["never_scanned"], summary["repositories"]["scanned"]), ([self.two["id"]], 1, 1))


class EndpointTest(AuditTestCase):
    def test_every_new_endpoint_needs_the_token_and_reading_changes_nothing(self):
        d, repo, audit = self.audited(web=secure_site(), txt=Dns())
        check = check_and_wait(d)
        site = f"web-targets/{check['targetId']}"
        targets = ["web-targets", site, f"{site}/checks", f"web-checks/{check['id']}", f"web-checks/{check['id']}/report", "audits", f"repos/{repo['id']}/audits/preview", f"repos/{repo['id']}/audits/{audit['id']}", "cloud/summary", "cloud/findings", "cloud/repos"]
        routes = [(method, pattern) for method, pattern, _ in ui_server.ROUTES if re.search("/audits|/web-checks|/web-targets|/api/cloud/", pattern)]
        self.assertEqual((len(targets), len(routes)), (sum(method == "GET" for method, _ in routes), len(targets) + 7))

        def files():
            return {path: os.stat(path).st_mtime_ns for top in (d.home, repo["path"]) for folder, _, names in os.walk(top) for path in (os.path.join(folder, name) for name in names)}

        before = files()
        for target in targets:
            self.assertEqual(d.raw("GET", f"/api/{target}").status, 401, target)
            response = d.raw("GET", f"/api/{target}", {"X-OpenAunt-Token": d.token})
            self.assertEqual(response.status, 200, target)
            self.assert_safe(response)
        for method, target in [("POST", "web-targets"), ("PUT", site), ("DELETE", site), ("POST", f"{site}/verify"), ("POST", f"{site}/checks"), ("DELETE", f"web-checks/{check['id']}"), ("POST", f"repos/{repo['id']}/audits")]:
            self.assertEqual(d.api(method, f"/{target}", {}, headers={})[0], 401, target)
            self.assertEqual(d.raw(method, f"/api/{target}", {"X-OpenAunt-Token": d.token, "Content-Type": "text/plain"}, "{}").status, 415, target)
        self.assertEqual(files(), before)


if __name__ == "__main__":
    main()
