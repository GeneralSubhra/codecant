import ast
import base64
import contextlib
import hashlib
import http.server
import json
import os
import re
import secrets
import socket
import ssl
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from openaunt import dast
from openaunt.dast import CHECKS, Response, check_site, summarise_site

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
SECRET = "PLANTED-b7c1"
TLS = {
    "protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "subject": "commonName=site.test", "issuer": "commonName=CA",
    "not_before": "2025-12-01T00:00:00+00:00", "not_after": "2026-12-01T00:00:00+00:00", "verified": True, "reason": None,
}  # fmt: skip
GOOD = {
    "Content-Type": "text/html",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}
CONTACT = Response(200, [("Content-Type", "text/plain")], b"# hello\nContact: mailto:a@site.test\n")
MISSING = Response(404)


def page(body="<p>hello</p>", status=200, more=(), tls=TLS, **changes):
    """A response without weaknesses, except for `changes` of its headers: `X_Frame_Options="x"`, or None to leave one out."""
    headers = {**GOOD, **{name.replace("_", "-"): value for name, value in changes.items()}}
    return Response(status, [*((name, value) for name, value in headers.items() if value is not None), *more], body.encode(), tls=tls)


def redirect(location, tls=TLS, status=301):
    return Response(status, [("Location", location)], tls=tls)


class Web:
    """A transport that answers from a table of addresses."""

    def __init__(self, pages):
        self.pages = pages
        self.asked = []

    def __call__(self, scheme, host, port, path, timeout):
        url = f"{scheme}://{host}:{port}{path}"
        self.asked.append(url)
        answer = self.pages.get(url, MISSING)
        if isinstance(answer, Exception):
            raise answer
        return answer


def secure_site(front=None, **pages):
    return Web({
        "https://site.test:443/": front or page(),
        "http://site.test:80/": redirect("https://site.test/", None),
        "https://site.test:443/.well-known/security.txt": CONTACT,
        **pages,
    })  # fmt: skip


def check(web, url="https://site.test", now=NOW):
    return check_site(url, True, web, now)


def rules(result):
    return [finding["rule"] for finding in result["findings"]]


def unchecked(result):
    """The reason for each check that was not made."""
    return {entry["rule"]: entry["reason"] for entry in result["target"]["not_checked"]}


class InputTest(unittest.TestCase):
    def refuse(self, url, confirmed=True):
        web = Web({})
        result = check_site(url, confirmed, web)
        self.assertEqual(web.asked, [], url)
        self.assertEqual((result["target"], result["requests"], result["findings"], len(result["errors"])), ({}, [], [], 1), url)
        return result["errors"][0]

    def test_confirmation_is_required(self):
        for confirmed in (False, None, 1, "true", "yes"):
            self.assertIn("Confirmation is required", self.refuse("https://site.test", confirmed))

    def test_refused_addresses(self):
        for url in (
            "ftp://site.test", "file:///etc/passwd", "javascript:alert(1)", "site.test", "//site.test", "", None, 5, b"http://site.test", "http://", "http:///path", "https:site.test",
            "http://site.test:0", "http://site.test:65536", "http://site.test:x", "http://[::1", "http://[fe80::1%25eth0]", "http://a b.test", "http://a..test", "http://a%2e.test",
            "http://site.test\\x", "http://" + "a" * 64 + ".test", "http://" + "a." * 200 + "test",
        ):  # fmt: skip
            self.refuse(url)

    def test_control_and_direction_characters(self):
        for character in "\0\n\r\t\x1b\x7f\x85\u202e\u2066\u200f\u2028":
            self.assertIn("control", self.refuse(f"http://site{character}.test"))

    def test_length(self):
        self.assertIn("2000", self.refuse("http://site.test/" + "a" * 1984))
        self.assertEqual(len(check(secure_site(), "https://site.test/" + "a" * 1982)["requests"]), 3)

    def test_credentials_are_refused_and_not_repeated(self):
        for url in (f"http://user:{SECRET}@site.test/", f"https://{SECRET}@site.test", f"http://site.test\\@{SECRET}", f"{SECRET}:x@site.test", f"http:{SECRET}@site.test", f"http://site.test:{SECRET}"):
            self.assertNotIn(SECRET.lower(), self.refuse(url).lower())

    def test_only_the_front_page_is_requested(self):
        web = secure_site()
        result = check(web, f"  HTTPS://Site.TEST/admin/{SECRET}?q={SECRET}#{SECRET} ")
        self.assertEqual(web.asked[0], "https://site.test:443/")
        self.assertNotIn(SECRET, repr(web.asked) + repr(result))
        self.assertEqual({key: result["target"][key] for key in ("origin", "scheme", "host", "port")}, {"origin": "https://site.test:443", "scheme": "https", "host": "site.test", "port": 443})

    def test_hosts(self):
        for url, origin in (("http://[::1]:81", "http://[::1]:81"), ("http://127.0.0.1", "http://127.0.0.1:80"), ("https://XN--bcher-kva.test", "https://xn--bcher-kva.test:443")):
            self.assertEqual(check(Web({}), url)["target"]["origin"], origin)


    def test_one_dot_at_the_end_is_removed(self):
        web = secure_site()
        self.assertEqual(check(web, "https://site.test.")["target"]["host"], "site.test")
        self.assertEqual(web.asked[0], "https://site.test:443/")
        for url in ("https://site.test..", "https://.", "https://.."):
            self.refuse(url)

    def test_international_names_need_their_ascii_form(self):
        for url in ("https://stra\u00dfe.de", "https://b\u00fccher.test", "https://\u212aelvin.test"):
            self.assertIn("xn--", self.refuse(url))
        self.assertEqual(check(Web({}), "https://xn--strae-oqa.de")["target"]["host"], "xn--strae-oqa.de")


class AddressTest(unittest.TestCase):
    """The addresses that the transport for real use connects to. Each connection is refused before it is made."""

    PUBLIC = "93.184.216.34"

    def connect(self, host, *addresses):
        tried = []

        def refuse(address, timeout):
            tried.append(address[0])
            raise ConnectionRefusedError(111, "refused")

        found = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0)) for address in addresses]
        with mock.patch.object(socket, "getaddrinfo", lambda *_, **__: found), mock.patch.object(socket, "create_connection", refuse):
            return check_site(f"http://{host}", True), tried

    def test_a_name_with_an_internal_address_is_not_contacted(self):
        for address in (
            "127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1%3", "fd00::1", "fec0::1", "ff02::1", "::7f00:1",
            "::ffff:127.0.0.1", "::ffff:0:a00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b:1::1", "2002:7f00:1::",
        ):  # fmt: skip
            # The last place is over the number of addresses that are tried.
            for addresses in ((address,), (self.PUBLIC, address), (*(f"93.184.216.{n}" for n in range(9)), address)):
                result, tried = self.connect("owned.test", *addresses)
                self.assertEqual(tried, [], addresses)
                self.assertIn("resolves to a non-public address", result["requests"][0]["error"])
                self.assertEqual(result["findings"], [])

    def test_public_addresses_are_contacted(self):
        for address in (self.PUBLIC, "2606:2800:220:1::1", "::ffff:93.184.216.34", "64:ff9b::5db8:d822"):
            self.assertEqual(set(self.connect("site.test", address)[1]), {address})

    def test_this_computer_is_contacted_under_its_own_names_only(self):
        for host in ("localhost", "127.0.0.1", "[::1]"):
            for address in ("127.0.0.1", "::1"):
                self.assertEqual(set(self.connect(host, address)[1]), {address})
            for address in (self.PUBLIC, "10.0.0.1"):
                self.assertEqual(self.connect(host, address)[1], [])
        self.assertEqual(self.connect("localhost.site.test", "127.0.0.1")[1], [])

    def test_a_failed_look_up_is_not_repeated(self):
        asked = []

        def fail(host, *_, **__):
            asked.append(host)
            raise socket.gaierror(11001, "no such host")

        with mock.patch.object(socket, "getaddrinfo", fail):
            result = check_site("https://site.test", True)
        self.assertEqual(asked, ["site.test"])
        self.assertEqual([request["error"] for request in result["requests"]], ["no such host"] * 2)


class RequestTest(unittest.TestCase):
    def test_a_target_on_another_port_is_judged_on_that_port_only(self):
        reason = "applies to the default ports only"
        web = Web({"http://localhost:3000/": page(tls=None), "https://localhost:443/": page()})
        result = check(web, "http://localhost:3000")
        self.assertEqual(web.asked, ["http://localhost:3000/", "http://localhost:3000/.well-known/security.txt"])
        self.assertIsNone(result["target"]["tls"])
        for rule in ("NO-HTTPS", "CERT-INVALID", "CERT-EXPIRED", "CERT-EXPIRING", "TLS-OLD"):
            self.assertIn(reason, unchecked(result)[f"OC-WEB-{rule}"])
        web = Web({"https://site.test:8443/": page(), "http://site.test:80/": page(tls=None)})
        result = check(web, "https://site.test:8443")
        self.assertEqual(web.asked, ["https://site.test:8443/", "https://site.test:8443/.well-known/security.txt"])
        self.assertIn(reason, unchecked(result)["OC-WEB-PLAIN-HTTP"])
        # Its own certificate still counts.
        self.assertIn("OC-WEB-CERT-INVALID", [entry["rule"] for entry in summarise_site(result)["passed"]])

    def test_redirects_to_another_port_are_not_followed(self):
        for url, location in (("https://site.test", "http://site.test:6379/a"), ("https://site.test", "https://site.test:8443/"), ("http://site.test:3000", "https://site.test/")):
            web = Web({f"{dast._origin(*known)}/": redirect(location) for known in (("https", "site.test", 443), ("http", "site.test", 3000))})
            result = check(web, url)
            self.assertNotIn("6379", repr(web.asked))
            self.assertNotIn("8443", repr(web.asked))
            if "3000" in url:
                self.assertEqual(web.asked, ["http://site.test:3000/", "http://site.test:3000/.well-known/security.txt"])
            self.assertIn("it leads to another port", result["errors"][0])

    def test_secrets_in_the_path_of_a_redirect_are_not_in_the_result(self):
        token = "PLANTEDSECRET0123"
        web = secure_site(redirect(f"/home;jsessionid={token}?x=1"), **{f"https://site.test:443/home;jsessionid={token}?x=1": page()})
        result = check(web)
        self.assertIn(f"https://site.test:443/home;jsessionid={token}?x=1", web.asked)
        self.assertEqual(result["requests"][1]["address"], "https://site.test:443/home?...")
        self.assertEqual(result["requests"][0]["headers"][-1], {"name": "location", "value": "/home"})
        self.assertNotIn(token, repr(result))
        for secret in (token, "PLANTEDSECRET", "a1b2c3d4e5", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", "x-" * 21, "48392017", "QWxhZGRpbjpvcGVu", f"(S({token}))", "%50LANTED%53ECRET", f"%3Bsid={token}"):
            for start in ("https://sso.test/login/", "/login/"):
                web = secure_site(redirect(f"{start}{secret}/next"))
                result = check(web)
                self.assertNotIn(secret, repr(result))
                self.assertIn("/login/", result["requests"][0]["headers"][-1]["value"])
        # Browsers read a backslash as a slash.
        for location in (f"https://a.test\\{token}/x", f"https:\\\\a.test\\{token}\\x", f"/a\\{token}\\x", f"/a\\b;sid={token}"):
            self.assertNotIn(token, repr(check(secure_site(redirect(location)))), location)
        self.assertIn("The redirect to https://a.test/(hidden)/x was not followed", check(secure_site(redirect(f"https://a.test\\{token}/x")))["errors"][0])
        # A port that is none can be a password.
        self.assertNotIn(token, repr(check(secure_site(redirect(f"https://user:{token}")))))
        self.assertIn("The redirect to https://www.site.test/en-us/home.html was not followed", check(secure_site(redirect("https://www.site.test/en-us/home.html")))["errors"][0])

    def test_requests_to_a_https_site(self):
        web = secure_site()
        result = check(web)
        expected = ["https://site.test:443/", "http://site.test:80/", "https://site.test:443/.well-known/security.txt"]
        self.assertEqual(web.asked, expected)
        self.assertEqual([(r["method"], r["address"]) for r in result["requests"]], [("GET", address) for address in expected])
        self.assertEqual((result["findings"], result["errors"]), ([], []))

    def test_requests_to_a_http_site(self):
        web = Web({"http://site.test:80/": page(tls=None), "https://site.test:443/": ConnectionRefusedError(111, "refused")})
        check(web, "http://site.test")
        self.assertEqual(web.asked, ["http://site.test:80/", "https://site.test:443/", "http://site.test:80/.well-known/security.txt"])

    def test_https_is_not_asked_again_after_a_redirect_to_it(self):
        web = secure_site()
        self.assertEqual(rules(check(web, "http://site.test")), [])
        self.assertEqual(web.asked, ["http://site.test:80/", "https://site.test:443/", "https://site.test:443/.well-known/security.txt"])

    def test_redirects_up_to_the_limit(self):
        hops = {f"https://site.test:443/{n or ''}": redirect(f"/{n + 1}") for n in range(3)}
        web = secure_site(**{**hops, "https://site.test:443/3": page(X_Frame_Options="DENY", Referrer_Policy=None)})
        result = check(web)
        self.assertEqual(rules(result), ["OC-WEB-REFERRER-POLICY"])
        self.assertEqual(len(web.asked), dast.MAX_REQUESTS)
        self.assertEqual(web.asked[4:], ["http://site.test:80/", "https://site.test:443/.well-known/security.txt"])
        self.assertEqual(result["errors"], [])

    def test_request_limit(self):
        web = secure_site()
        with mock.patch.object(dast, "MAX_REQUESTS", 2):
            result = check(web)
        self.assertEqual(len(web.asked), 2)
        self.assertEqual(result["errors"], ["https://site.test:443/.well-known/security.txt was not requested, because the limit is 2 requests"])

    def test_redirect_with_parameters_of_the_site(self):
        web = secure_site(redirect(f"/login?next=/&state={SECRET}%2F&q=a b#x"), **{f"https://site.test:443/login?next=/&state={SECRET}%2F&q=a%20b": page(Referrer_Policy=None)})
        result = check(web, "https://site.test/typed?mine=typed")
        self.assertEqual(web.asked[:3], ["https://site.test:443/", f"https://site.test:443/login?next=/&state={SECRET}%2F&q=a%20b", "http://site.test:80/"])
        self.assertEqual(rules(result), ["OC-WEB-REFERRER-POLICY"])
        self.assertEqual((result["errors"], result["target"]["not_checked"]), ([], []))
        self.assertEqual(result["requests"][1]["address"], "https://site.test:443/login?...")
        self.assertNotIn(SECRET, repr(result))
        self.assertNotIn("typed", repr(web.asked) + repr(result))

    def test_redirects_over_the_limit(self):
        web = secure_site(**{f"https://site.test:443/{n or ''}": redirect(f"/{n + 1}") for n in range(9)})
        result = check(web)
        self.assertEqual(web.asked[:5], [*(f"https://site.test:443/{n or ''}" for n in range(4)), "http://site.test:80/"])
        self.assertIn("The redirect to /4 was not followed: the limit is 3 redirects", result["errors"])
        self.assertIn("OC-WEB-CSP-MISSING", unchecked(result))

    def test_redirects_that_are_not_followed(self):
        for location, reason in (
            ("https://www.site.test/", "another host"), ("//evil.test/", "another host"), ("https://site.test.evil.test", "another host"), ("https://169.254.169.254/", "another host"),
            ("ftp://site.test/", "http://"), (f"https://user:{SECRET}@site.test/", "password"), (f"https://u:{SECRET}@site.test/a?b={SECRET}", "password"), (f"https://a.test/?b={SECRET}", "another host"), ("/?a=" + "a" * 1997, "too long"), ("/", "already"),
            ("https://[", "malformed"), ("/" + "a" * 3000, "too long"), ("/\u0085x", "control"),
        ):  # fmt: skip
            web = secure_site(redirect(location))
            result = check(web)
            self.assertEqual(web.asked, ["https://site.test:443/", "http://site.test:80/", "https://site.test:443/.well-known/security.txt"], location)
            self.assertIn("was not followed", result["errors"][0])
            self.assertIn(reason, result["errors"][0])
            self.assertNotIn(SECRET, repr(result))
            self.assertEqual(result["requests"][0]["headers"][-1]["name"], "location")
            self.assertIn("OC-WEB-CSP-MISSING", unchecked(result))

    def test_redirect_to_an_odd_path(self):
        web = secure_site(redirect("https://SITE.test:443/a b/\u00fc#x"))
        check(web)
        self.assertEqual(web.asked[1], "https://site.test:443/a%20b/%FC")

    def test_deadline(self):
        clock = [1000.0]
        timeouts = []

        def slow(scheme, host, port, path, timeout):
            timeouts.append(timeout)
            clock[0] += 23
            return page()

        with mock.patch.object(dast.time, "monotonic", lambda: clock[0]):
            result = check(slow)
        self.assertEqual(timeouts, [10, 10])
        self.assertEqual(result["errors"], ["https://site.test:443/.well-known/security.txt was not requested, because the limit is 45 seconds"])

    def test_no_request_starts_after_one_that_the_deadline_cut_short(self):
        clock = [1000.0]
        timeouts = []

        def cut_short(scheme, host, port, path, timeout):
            timeouts.append(timeout)
            clock[0] += timeout
            raise TimeoutError

        with mock.patch.object(dast.time, "monotonic", lambda: clock[0]), mock.patch.object(dast, "DEADLINE", 5):
            result = check(cut_short)
        self.assertEqual(timeouts, [5])
        self.assertEqual(result["errors"], ["https://site.test:443/: it took too long", "http://site.test:80/ was not requested, because the limit is 5 seconds"])

    def test_failures_become_errors(self):
        for err in (OSError("x"), TimeoutError(), ssl.SSLError(1, "x"), ValueError(SECRET), RuntimeError(SECRET), socket.gaierror(11001, "no such host")):
            result = check(Web(dict.fromkeys(("https://site.test:443/", "http://site.test:80/"), err)))
            self.assertEqual((result["findings"], len(result["errors"]), len(result["requests"])), ([], 2, 2))
            self.assertNotIn(SECRET, repr(result))
            self.assertEqual(summarise_site(result)["passed"], [])


class CheckTest(unittest.TestCase):
    def fails(self, rule, web, url="https://site.test", quoted=""):
        result = check(web, url)
        found = [finding for finding in result["findings"] if finding["rule"] == rule]
        self.assertEqual(len(found), 1, (rule, rules(result)))
        known = next(c for c in CHECKS if c.rule == rule)
        self.assertEqual((found[0]["severity"], found[0]["category"], found[0]["line"], found[0]["file"]), (known.severity, "security", 1, result["target"]["origin"]))
        self.assertIn(quoted, found[0]["body"])
        return result

    def passes(self, rule, web, url="https://site.test"):
        result = check(web, url)
        self.assertIn(rule, [p["rule"] for p in summarise_site(result)["passed"]])

    def unknown(self, rule, web, url="https://site.test"):
        self.assertIn(rule, unchecked(check(web, url)))

    def test_a_good_site_passes_everything_that_applies(self):
        result = check(secure_site())
        self.assertEqual((result["findings"], result["target"]["not_checked"]), ([], []))
        self.assertEqual(len(summarise_site(result)["passed"]), len(CHECKS))

    def test_plain_http(self):
        rule = "OC-WEB-PLAIN-HTTP"
        plain = {"http://site.test:80/": page(tls=None)}
        self.fails(rule, secure_site(**plain), quoted="http://site.test:80 answered with status 200")
        self.fails(rule, secure_site(**plain), "http://site.test")
        self.fails(rule, secure_site(redirect("http://site.test/"), **plain))
        self.fails(rule, Web({**plain, "https://site.test:443/": ConnectionRefusedError()}))
        self.passes(rule, secure_site(), "http://site.test")
        self.passes(rule, secure_site(**{"http://site.test:80/": ConnectionRefusedError()}))
        self.unknown(rule, secure_site(**{"http://site.test:80/": MISSING}))
        self.unknown(rule, Web({"http://site.test:80/": Response(403)}), "http://site.test")
        self.passes(rule, secure_site(**{"http://site.test:80/": redirect("https://www.site.test/", None)}), "http://site.test")
        self.unknown(rule, secure_site(**{"http://site.test:80/": redirect("http://www.site.test/", None)}))

    def test_plain_http_without_an_answer(self):
        for failure in (TimeoutError(), Response(error="the response is malformed (BadStatusLine)"), OSError("x")):
            result = check(secure_site(**{"http://site.test:80/": failure}))
            self.assertIn("plain http", unchecked(result)["OC-WEB-PLAIN-HTTP"])
            self.assertNotIn("OC-WEB-PLAIN-HTTP", [entry["rule"] for entry in summarise_site(result)["passed"]])

    def test_a_body_that_did_not_arrive_completely(self):
        late, rules_of_body = "the body is incomplete: it took too long", ("OC-WEB-DIRECTORY-LISTING", "OC-WEB-DEBUG-PAGE", "OC-WEB-MIXED-CONTENT")
        result = check(secure_site(Response(200, list(GOOD.items()), b"<p>", tls=TLS, error=late)))
        for rule in rules_of_body:
            self.assertIn("it took too long", unchecked(result)[rule])
        self.assertIn("OC-WEB-CSP-MISSING", [entry["rule"] for entry in summarise_site(result)["passed"]])
        # What did arrive can still show a problem.
        result = check(secure_site(Response(200, list(GOOD.items()), b"<title>Index of /</title>", tls=TLS, error=late)))
        self.assertEqual(rules(result), ["OC-WEB-DIRECTORY-LISTING"])
        # Without any of it there is no front page.
        result = check(secure_site(Response(200, list(GOOD.items()), tls=TLS, error=late)))
        self.assertLessEqual({*rules_of_body, "OC-WEB-CSP-MISSING"}, set(unchecked(result)))
        self.assertIsNone(result["target"]["evaluated_on"])
        contact = {"https://site.test:443/.well-known/security.txt": Response(200, [], b"# hello", error=late)}
        self.assertIn("it took too long", unchecked(check(secure_site(**contact)))["OC-WEB-SECURITY-TXT"])

    def test_a_body_over_the_limit_is_judged_on_its_first_part(self):
        note = "covers the first 1 MB of the page only"
        for front in (page(" " * dast.MAX_SCANNED + "<script src=http://a.test>"), Response(200, list(GOOD.items()), b"<p>", True, TLS)):
            passed = {entry["rule"]: entry["title"] for entry in summarise_site(check(secure_site(front)))["passed"]}
            self.assertEqual({rule for rule, title in passed.items() if note in title}, {"OC-WEB-DIRECTORY-LISTING", "OC-WEB-DEBUG-PAGE", "OC-WEB-MIXED-CONTENT"})
        found = check(secure_site(page("<title>Index of /</title>" + " " * dast.MAX_SCANNED)))["findings"]
        self.assertIn(note, found[0]["body"])
        self.assertNotIn(note, repr(summarise_site(check(secure_site()))))
        contact = {"https://site.test:443/.well-known/security.txt": Response(200, [], b"\n" * dast.MAX_SCANNED + b"Contact: a")}
        self.assertIn("in its first 1 MB", check(secure_site(**contact))["findings"][0]["body"])

    def test_only_status_200_is_a_front_page(self):
        for status in (202, 103, 201, 204, 401, 403, 404, 405, 406, 429, 451, 500, 503, 999):
            result = check(secure_site(page("Just a moment...", status)))
            missing = {known.rule for known in CHECKS if known.headers} | {"OC-WEB-COOKIE-SECURE", "OC-WEB-COOKIE-HTTPONLY", "OC-WEB-COOKIE-SAMESITE", "OC-WEB-DIRECTORY-LISTING", "OC-WEB-DEBUG-PAGE", "OC-WEB-MIXED-CONTENT"}
            self.assertEqual(missing - set(unchecked(result)), set(), status)
            self.assertIsNone(result["target"]["evaluated_on"])
            self.assertIn(f"did not serve its front page to this client (status {status})", result["errors"][0])
        # The same page of the platform for every address says nothing about the site.
        waiting = page("Just a moment...", 202)
        self.assertIsNone(check(secure_site(waiting, **{"https://site.test:443/.well-known/security.txt": waiting}))["target"]["evaluated_on"])

    def test_certificate_dates_that_the_platform_cannot_convert(self):
        class Narrow(datetime):
            @classmethod
            def fromtimestamp(cls, *_):
                raise OSError(22, "Invalid argument")

        connection = mock.Mock(**{"version.return_value": "TLSv1.3", "cipher.return_value": None})
        connection.getpeercert.return_value = {"notBefore": "Jan  1 00:00:00 1960 GMT", "notAfter": "Dec 31 23:59:59 9999 GMT"}
        with mock.patch.object(dast, "datetime", Narrow):
            facts = dast._tls_facts(connection)
        self.assertEqual((facts["not_before"], facts["not_after"], facts["verified"]), (None, None, True))
        result = check(secure_site(page(tls=facts)))
        self.assertEqual(result["findings"], [])
        for rule in ("OC-WEB-CERT-EXPIRED", "OC-WEB-CERT-EXPIRING"):
            self.assertIn("cannot convert", unchecked(result)[rule])

    def test_no_https(self):
        rule = "OC-WEB-NO-HTTPS"
        web = Web({"http://site.test:80/": page(tls=None), "https://site.test:443/": ConnectionRefusedError(111, "refused")})
        self.fails(rule, web, "http://site.test", "refused")
        self.fails(rule, web)
        self.passes(rule, secure_site())
        self.unknown(rule, Web(dict.fromkeys(("https://site.test:443/", "http://site.test:80/"), OSError())))

    def test_certificate(self):
        failed = {**dict.fromkeys(TLS), "verified": False, "reason": "Hostname mismatch"}
        web = secure_site(Response(tls=failed, error="the certificate was not accepted"))
        result = self.fails("OC-WEB-CERT-INVALID", web, quoted="Hostname mismatch")
        self.assertEqual(rules(result), ["OC-WEB-CERT-INVALID"])
        self.assertIn("the https pages were not checked", result["findings"][0]["body"])
        self.assertEqual(len(web.asked), 2)
        result = self.fails("OC-WEB-CERT-EXPIRED", secure_site(Response(tls={**failed, "reason": dast.EXPIRED}, error="x")))
        self.assertEqual(rules(result), ["OC-WEB-CERT-EXPIRED"])
        for days, rule in ((-1, "OC-WEB-CERT-EXPIRED"), (0, "OC-WEB-CERT-EXPIRING"), (29, "OC-WEB-CERT-EXPIRING")):
            self.fails(rule, secure_site(page(tls={**TLS, "not_after": (NOW + timedelta(days=days)).isoformat()})))
        self.passes("OC-WEB-CERT-EXPIRING", secure_site(page(tls={**TLS, "not_after": (NOW + timedelta(days=30)).isoformat()})))

    def test_old_tls(self):
        self.fails("OC-WEB-TLS-OLD", secure_site(page(tls={**TLS, "protocol": "TLSv1.1"})), quoted="TLSv1.1")
        self.passes("OC-WEB-TLS-OLD", secure_site(page(tls={**TLS, "protocol": "TLSv1.2"})))

    def test_hsts(self):
        self.fails("OC-WEB-HSTS-MISSING", secure_site(page(Strict_Transport_Security=None)))
        self.unknown("OC-WEB-HSTS-MISSING", Web({"http://site.test:80/": page(tls=None), "https://site.test:443/": OSError()}), "http://site.test")
        for value in ("max-age=15551999", "max-age=0", "includeSubDomains", "max-age=x", "max-age=\u00b2"):
            self.fails("OC-WEB-HSTS-SHORT", secure_site(page(Strict_Transport_Security=value)), quoted=value)
        for value in ("max-age=15552000", ' ; Max-Age = "31536000" ;preload', "max-age=" + "9" * 9000):
            self.passes("OC-WEB-HSTS-SHORT", secure_site(page(Strict_Transport_Security=value)))

    def test_csp(self):
        self.fails("OC-WEB-CSP-MISSING", secure_site(page(Content_Security_Policy=None, more=[("Content-Security-Policy-Report-Only", "default-src 'self'")])))
        for policy in (
            "script-src 'self' 'unsafe-inline'", "default-src 'self' 'UNSAFE-EVAL'", "script-src *", "img-src 'self'", "script-src 'unsafe-inline'; script-src 'self'",
            "script-src 'nonce-a' 'unsafe-eval'", "script-src 'self'; script-src-elem *", "default-src *, script-src *",
        ):  # fmt: skip
            self.fails("OC-WEB-CSP-WEAK", secure_site(page(Content_Security_Policy=policy)), quoted=policy)
        for policy in (
            "script-src 'self'; style-src 'unsafe-inline'", "default-src *; script-src 'self'", "script-src 'nonce-a' 'unsafe-inline'", "script-src 'strict-dynamic' 'sha256-a' * 'unsafe-inline'",
            "script-src 'unsafe-inline', script-src 'self'", " ; SCRIPT-SRC  'self' ;; ",
        ):  # fmt: skip
            self.passes("OC-WEB-CSP-WEAK", secure_site(page(Content_Security_Policy=policy)))

    def test_clickjacking(self):
        rule, policy = "OC-WEB-CLICKJACKING", "default-src 'self'"
        self.fails(rule, secure_site(page(Content_Security_Policy=policy)))
        self.fails(rule, secure_site(page(Content_Security_Policy=policy, X_Frame_Options="ALLOWALL")), quoted="ALLOWALL")
        self.passes(rule, secure_site(page(Content_Security_Policy=policy, X_Frame_Options=" sameorigin ")))
        self.passes(rule, secure_site())

    def test_other_page_headers(self):
        self.fails("OC-WEB-NOSNIFF", secure_site(page(X_Content_Type_Options=None)))
        self.fails("OC-WEB-NOSNIFF", secure_site(page(X_Content_Type_Options="sniff")), quoted="sniff")
        self.passes("OC-WEB-NOSNIFF", secure_site(page(X_Content_Type_Options=None, more=[("x-content-TYPE-options ", " NoSniff ")])))
        self.fails("OC-WEB-REFERRER-POLICY", secure_site(page(Referrer_Policy="")))
        self.passes("OC-WEB-REFERRER-POLICY", secure_site())
        self.fails("OC-WEB-CORS", secure_site(page(Access_Control_Allow_Origin="*", Access_Control_Allow_Credentials="true")))
        self.passes("OC-WEB-CORS", secure_site(page(Access_Control_Allow_Origin="*")))
        self.passes("OC-WEB-CORS", secure_site(page(Access_Control_Allow_Origin="https://a.test", Access_Control_Allow_Credentials="true")))
        self.unknown("OC-WEB-CSP-MISSING", secure_site(page(Content_Type="application/json")))

    def test_cookies(self):
        def cookie(*values):
            return secure_site(page(more=[("Set-Cookie", value) for value in values]))

        result = self.fails("OC-WEB-COOKIE-SECURE", cookie("theme=a; HttpOnly; SameSite=Lax", "ok=b; secure; samesite=lax"), quoted="Secure: theme.")
        self.assertEqual(rules(result), ["OC-WEB-COOKIE-SECURE"])
        self.assertEqual(result["requests"][0]["headers"][-2:], [
            {"name": "set-cookie", "cookie": "theme", "attributes": ["httponly", "samesite"]}, {"name": "set-cookie", "cookie": "ok", "attributes": ["samesite", "secure"]},
        ])  # fmt: skip
        for name in ("PHPSESSID", "connect.sid", "Auth", "x_token", "jwt", "login"):
            self.fails("OC-WEB-COOKIE-HTTPONLY", cookie(f"{name}=1; Secure; SameSite=Lax"), quoted=name)
        for name in ("XSRF-TOKEN", "csrftoken", "_Csrf_session"):
            self.passes("OC-WEB-COOKIE-HTTPONLY", cookie(f"{name}=1; Secure; SameSite=Lax"))
            self.assertEqual(rules(check(cookie(f"{name}=1"))), ["OC-WEB-COOKIE-SECURE", "OC-WEB-COOKIE-SAMESITE"])
        self.fails("OC-WEB-COOKIE-SAMESITE", cookie("a=1; Secure"), quoted="SameSite: a.")
        good = cookie("sid=1;SECURE ; httponly;SameSite = Strict", "theme=1; Secure; SameSite=None")
        for rule in ("OC-WEB-COOKIE-SECURE", "OC-WEB-COOKIE-HTTPONLY", "OC-WEB-COOKIE-SAMESITE"):
            self.passes(rule, good)
        plain = {"http://site.test:80/": page(tls=None, more=[("Set-Cookie", "a=1")]), "https://site.test:443/": OSError()}
        self.unknown("OC-WEB-COOKIE-SECURE", Web(plain), "http://site.test")
        # One that a redirect to the front page sets.
        first = Response(302, [("Set-Cookie", "sid=1; Secure; SameSite=Lax"), ("Location", "/home")], tls=TLS)
        self.fails("OC-WEB-COOKIE-HTTPONLY", secure_site(first, **{"https://site.test:443/home": page()}), quoted="sid")

    def test_versions(self):
        rule = "OC-WEB-VERSION-DISCLOSED"
        for name, value in (("Server", "nginx/1.18.0"), ("X-Powered-By", "PHP/8"), ("X-AspNet-Version", "4.0.30319"), ("X-Generator", "Drupal 10 (https://www.drupal.org)")):
            self.fails(rule, secure_site(page(more=[(name, value)])), quoted=f'"{name}: {value}"')
        for value in ("cloudflare", "Express", "ECS (dcb/7F83)", ""):
            self.passes(rule, secure_site(page(more=[("Server", value)])))

    def test_directory_listing(self):
        self.fails("OC-WEB-DIRECTORY-LISTING", secure_site(page("<html><TITLE>\n Index of /files</title>")))
        self.passes("OC-WEB-DIRECTORY-LISTING", secure_site(page("<title>Our Index of /</title><p>Index of /")))

    def test_debug_page(self):
        for name, marker in dast.DEBUG_MARKERS:
            self.fails("OC-WEB-DEBUG-PAGE", secure_site(page(f"<p>{marker}")), quoted=name)
            for status in (404, 500, 503):
                result = self.fails("OC-WEB-DEBUG-PAGE", secure_site(page(f"<p>{marker}", status)), quoted=name)
                # The only one that looks at such a page.
                self.assertEqual(rules(result), ["OC-WEB-DEBUG-PAGE"])
                self.assertIn("OC-WEB-MIXED-CONTENT", unchecked(result))
                self.assertIn(f"(status {status}), so it was only checked for debug details", result["errors"][0])
            for status in dast.REFUSALS:
                self.unknown("OC-WEB-DEBUG-PAGE", secure_site(page(f"<p>{marker}", status)))
            # Not on a page that stands in for the front page, nor on a redirect.
            fallback = {"https://site.test:443/.well-known/security.txt": page(f"<p>{marker}", 404)}
            for front in (Response(403, tls=TLS), page("<p>sorry", 500), Response(302, [("Location", "https://a.test/")], f"<p>{marker}".encode(), tls=TLS)):
                self.assertNotIn("OC-WEB-DEBUG-PAGE", rules(check(secure_site(front, **fallback))))
        self.unknown("OC-WEB-DEBUG-PAGE", secure_site(page("<p>sorry", 500)))
        self.unknown("OC-WEB-DEBUG-PAGE", secure_site(page("x", 500, Content_Encoding="gzip")))
        self.unknown("OC-WEB-DEBUG-PAGE", Web({"https://site.test:443/": OSError()}))
        self.passes("OC-WEB-DEBUG-PAGE", secure_site(page("<p>Traceback (most recent call last)")))

    def test_mixed_content(self):
        rule = "OC-WEB-MIXED-CONTENT"
        for body in ("<script async src='http://a.test/x.js?k=1'>", "<LINK rel=stylesheet HREF = http://a.test>", '<iframe\nsrc="HTTP://a.test">', "<!-- x --><frame src=http://u:p@a.test>"):
            self.fails(rule, secure_site(page(body)), quoted="from http://a.test.")
        for body in (
            '<script src="https://a.test">', '<a href="http://a.test">', "<link rel=canonical href=http://a.test>", '<script data-src="http://a.test">', "<!-- <script src=http://a.test> -->",
            " " * dast.MAX_SCANNED + "<script src=http://a.test>",
        ):  # fmt: skip
            self.passes(rule, secure_site(page(body)))
        self.unknown(rule, secure_site(page("x", Content_Encoding="gzip")))

    def test_security_txt(self):
        rule, address = "OC-WEB-SECURITY-TXT", "https://site.test:443/.well-known/security.txt"
        self.passes(rule, secure_site(**{address: Response(200, [], b"\r\n CONTACT : https://a.test\r\n")}))
        for answer in (MISSING, Response(200, [], b"<p>Contact: us"), Response(200, [], b"Contact:\n"), Response(500, [], b"Contact: a")):
            self.fails(rule, secure_site(**{address: answer}))
        for answer in (redirect("https://a.test/"), TimeoutError(), Response(403)):
            self.unknown(rule, secure_site(**{address: answer}))

    def test_front_status(self):
        target = check(secure_site())["target"]
        self.assertEqual((target["front_status"], target["evaluated_on"]), (200, "front"))
        target = check(secure_site(redirect("https://www.site.test/")))["target"]
        self.assertEqual((target["front_status"], target["evaluated_on"]), (301, None))
        target = check(Web({"https://site.test:443/": OSError()}))["target"]
        self.assertEqual((target["front_status"], target["evaluated_on"]), (None, None))

    def test_summary(self):
        summary = summarise_site(check(secure_site(page(Referrer_Policy=None, more=[("Set-Cookie", "sid=1; Secure; SameSite=Lax")]))))
        self.assertEqual(summary["counts"], {"critical": 0, "major": 1, "minor": 1})
        self.assertEqual((len(summary["passed"]), summary["not_checked"]), (len(CHECKS) - 2, []))
        self.assertIn({"rule": "OC-WEB-CSP-MISSING", "title": "Content-Security-Policy is set"}, summary["passed"])
        refused = summarise_site(check_site("x", False))
        self.assertEqual((refused["counts"], refused["passed"], len(refused["not_checked"])), ({"critical": 0, "major": 0, "minor": 0}, [], len(CHECKS)))


class RefusedTest(unittest.TestCase):
    """A platform in front of the site turns the client away, but the not-found page comes from the application."""

    HEADERS = {"OC-WEB-HSTS-MISSING", "OC-WEB-HSTS-SHORT", "OC-WEB-CSP-MISSING", "OC-WEB-CSP-WEAK", "OC-WEB-CLICKJACKING", "OC-WEB-NOSNIFF", "OC-WEB-REFERRER-POLICY", "OC-WEB-CORS", "OC-WEB-VERSION-DISCLOSED"}
    CONTENT = {"OC-WEB-COOKIE-SECURE", "OC-WEB-COOKIE-HTTPONLY", "OC-WEB-COOKIE-SAMESITE", "OC-WEB-DIRECTORY-LISTING", "OC-WEB-DEBUG-PAGE", "OC-WEB-MIXED-CONTENT"}
    NOTE = "evaluated on the site's not-found page, because the front page was refused (status 403)"

    def site(self, answer=None, status=403, more=()):
        front = Response(status, [("Content-Type", "text/plain"), ("Server", "platform/9.9"), ("Set-Cookie", "sid=1"), *more], b"x" * 59, tls=TLS)
        headers = [
            ("Content-Type", "text/html; charset=utf-8"), ("Strict-Transport-Security", "max-age=63072000"), ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "SAMEORIGIN"), ("Referrer-Policy", "strict-origin-when-cross-origin"), ("Set-Cookie", "sid=1"),
        ]  # fmt: skip
        body = b"<title>Index of /</title><script src=http://a.test></script><b>Fatal error</b>:"
        return secure_site(front, **{
            "http://site.test:80/": redirect("https://site.test/", None, 308),
            "https://site.test:443/.well-known/security.txt": answer or Response(404, headers, body, tls=TLS),
        })  # fmt: skip

    def test_header_checks_use_the_not_found_page(self):
        web = self.site()
        result = check(web)
        self.assertEqual(rules(result), ["OC-WEB-CSP-MISSING", "OC-WEB-SECURITY-TXT"])
        self.assertIn(self.NOTE, result["findings"][0]["body"])
        self.assertNotIn(self.NOTE, result["findings"][1]["body"])
        self.assertEqual((result["target"]["front_status"], result["target"]["evaluated_on"]), (403, "fallback"))
        self.assertEqual(unchecked(result), {"OC-WEB-CSP-WEAK": "there is no Content-Security-Policy header", **dict.fromkeys(self.CONTENT, "the site did not serve its front page to this client (status 403)")})
        self.assertEqual(len(web.asked), 3)
        self.assertEqual(len(result["errors"]), 1)
        for part in ("The site did not serve its front page to this client (status 403)","may be refusing automated clients", "can allow the user agent opencant-passive-check"):
            self.assertIn(part, result["errors"][0])

        summary = summarise_site(result)
        passed = {entry["rule"]: entry["title"] for entry in summary["passed"]}
        self.assertEqual({rule for rule, title in passed.items() if self.NOTE in title}, self.HEADERS - {"OC-WEB-CSP-MISSING", "OC-WEB-CSP-WEAK"})
        self.assertIn("OC-WEB-PLAIN-HTTP", passed)
        self.assertEqual(summary["not_checked"], result["target"]["not_checked"])
        self.assertEqual(set(summary["not_checked"][0]), {"rule", "title", "reason"})

    def test_missing_hsts_on_the_not_found_page(self):
        result = check(self.site(Response(404, [("Content-Type", "text/html")], tls=TLS)))
        finding = next(finding for finding in result["findings"] if finding["rule"] == "OC-WEB-HSTS-MISSING")
        self.assertIn(self.NOTE, finding["body"])

    def test_no_usable_fallback(self):
        html = [("Content-Type", "text/html"), ("Server", "x/1.0")]
        for answer in (Response(404, [("Content-Type", "text/plain")]), Response(404), Response(500, html), Response(403, html), Response(429, html), Response(302, [*html, ("Location", "/x")]), TimeoutError()):
            for status in (403, 404, 503):
                result = check(self.site(answer, status))
                self.assertLessEqual(set(rules(result)), {"OC-WEB-SECURITY-TXT"})
                self.assertIsNone(result["target"]["evaluated_on"])
                reasons = unchecked(result)
                unknown = self.HEADERS | self.CONTENT
                self.assertEqual({reasons[rule] for rule in unknown}, {f"the site did not serve its front page to this client (status {status})"})
                self.assertFalse(unknown & {entry["rule"] for entry in summarise_site(result)["passed"]})

    def test_a_served_front_page_needs_no_fallback(self):
        result = check(self.site(status=200, more=GOOD.items()))
        self.assertEqual(result["target"]["evaluated_on"], "front")
        self.assertNotIn("not-found page", repr(result) + repr(summarise_site(result)))
        self.assertEqual(result["errors"], [])


class HostileTest(unittest.TestCase):
    def test_secret_values_are_never_in_the_result(self):
        more = [
            ("Set-Cookie", f"sid={SECRET}; Path=/{SECRET}; Domain={SECRET}"), ("Set-Cookie", SECRET), ("Set-Cookie", f'a="x; {SECRET}"'), ("set-cookie ", f"=b{SECRET}"),
            ("Authorization", SECRET), ("X-Auth", SECRET), ("X-Api-Key", SECRET), ("X-CSRF-Token", SECRET), ("Client-Secret", SECRET), ("WWW-Authenticate", SECRET), ("X-Other", SECRET),
        ]  # fmt: skip
        result = check(secure_site(page(f"<p>{SECRET}", more=more)))
        self.assertNotIn(SECRET, json.dumps(result) + json.dumps(summarise_site(result)))
        names = {header["name"] for header in result["requests"][0]["headers"] if header.get("value", "") is None}
        self.assertEqual(names, {"authorization", "x-auth", "x-api-key", "x-csrf-token", "client-secret", "www-authenticate"})

    def test_addresses_in_header_values_are_reduced(self):
        token = "PLANTEDSECRET0123"
        policy = f"script-src * https://*.a.test:* ; report-uri https://u:{token}@r.test:444/csp/{token}/x;sid={token}?key={token},{token}#{token} //s.test/y?k={token}; img-src https://b.test/i, script-src *"
        shown = "script-src * https://*.a.test:* ; report-uri https://r.test:444/csp/(hidden)/x //s.test/y; img-src https://b.test/i, script-src *"
        result = check(secure_site(page(Content_Security_Policy=policy, more=[("X-Generator", f"Drupal 10 (https://www.drupal.org/?k={token})")])))
        headers = {header["name"]: header.get("value") for header in result["requests"][0]["headers"]}
        self.assertEqual((headers["content-security-policy"], headers["x-generator"]), (shown, "Drupal 10 (https://www.drupal.org/)"))
        self.assertNotIn(token, json.dumps(result) + json.dumps(summarise_site(result)))
        # The checks read the original, and what they quote is reduced too.
        self.assertIn("OC-WEB-CSP-WEAK", rules(result))
        self.assertIn("OC-WEB-VERSION-DISCLOSED", rules(result))
        # A space or a cut does not bring back a part of an address.
        self.assertNotIn("PLANTED", json.dumps(check(secure_site(page(Content_Security_Policy="report-uri " + "x " * 480 + f"https://u:{token}@r.test/")))))
        start = time.monotonic()
        for part in ("a", "//", "//,", "a://", "https://a;b=", ","):
            dast._shown_value(part * (1_000_000 // len(part)))
        self.assertLess(time.monotonic() - start, 10)

    def test_hostile_headers(self):
        nasty = "\x1b[31m\u202e\x00\r\n" + "a1.2" * 100_000
        more = [(name, nasty) for name in ("Server", "Set-Cookie", "X-Powered-By", "Content-Security-Policy", "X-Token", "Token" + nasty)] + [("Set-Cookie", f"{nasty}{n}=1") for n in range(50)]
        start = time.monotonic()
        result = check(secure_site(page(more=more + [("Server", "x/1.0")] * 10_000)))
        self.assertLess(time.monotonic() - start, 5)
        text = json.dumps(result, ensure_ascii=False)
        self.assertLess(len(text), 200_000)
        self.assertIsNone(dast.UNSAFE.search(text))
        self.assertLess(max(len(finding["body"]) for finding in result["findings"]), 3000)

    def test_scans_are_linear(self):
        for part in ("<script", "<script ", "<!--", "<title", "<title>" + " " * 90, "src", "src ", "<link src =", "<link " + "src  " * 50, "<script src=http://", "\n", "\n ", "contact ", "//", " 1"):
            body = part * (dast.MAX_SCANNED // len(part))
            start = time.monotonic()
            check(secure_site(page(body, more=[("Server", body[:65000]), ("Set-Cookie", body[:65000])], Content_Security_Policy=(part + ";,") * 5000), **{
                "https://site.test:443/.well-known/security.txt": Response(200, [], body.encode())
            }))  # fmt: skip
            self.assertLess(time.monotonic() - start, 5, part)


# A certificate made with the standard library: ECDSA on the curve P-256, and the few parts of DER that it takes.

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296, 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def add(a, b):
    if not a or not b:
        return a or b
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    slope = (3 * a[0] ** 2 - 3) * pow(2 * a[1], -1, P) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (slope**2 - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def multiply(k, point):
    result = None
    while k:
        if k & 1:
            result = add(result, point)
        point, k = add(point, point), k >> 1
    return result


def der(tag, *parts):
    data = b"".join(parts)
    size = len(data)
    length = bytes([size]) if size < 128 else (b"\x81" + bytes([size]) if size < 256 else b"\x82" + size.to_bytes(2, "big"))
    return bytes([tag]) + length + data


def number(value):
    return der(2, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def pem(kind, data):
    return f"-----BEGIN {kind}-----\n{base64.encodebytes(data).decode()}-----END {kind}-----\n"


def certificate(before, after):
    """A self-signed certificate for 127.0.0.1 and its key."""
    key = secrets.randbelow(N - 1) + 1
    public = der(3, b"\0\4", *(c.to_bytes(32, "big") for c in multiply(key, G)))
    curve = der(6, bytes.fromhex("2a8648ce3d030107"))
    algorithm = der(0x30, der(6, bytes.fromhex("2a8648ce3d040302")))
    name = der(0x30, der(0x31, der(0x30, der(6, b"\x55\x04\x03"), der(12, b"local test"))))
    dates = der(0x30, *(der(0x17, day.strftime("%y%m%d%H%M%SZ").encode()) for day in (before, after)))
    names = der(0xA3, der(0x30, der(0x30, der(6, b"\x55\x1d\x11"), der(4, der(0x30, der(0x87, bytes([127, 0, 0, 1])))))))
    public_info = der(0x30, der(0x30, der(6, bytes.fromhex("2a8648ce3d0201")), curve), public)
    body = der(0x30, der(0xA0, number(2)), number(secrets.randbits(64)), algorithm, name, dates, name, public_info, names)
    nonce = secrets.randbelow(N - 1) + 1
    r = multiply(nonce, G)[0] % N
    s = pow(nonce, -1, N) * (int.from_bytes(hashlib.sha256(body).digest(), "big") + r * key) % N
    signed = der(0x30, body, algorithm, der(3, b"\0", der(0x30, number(r), number(s))))
    return pem("CERTIFICATE", signed) + pem("EC PRIVATE KEY", der(0x30, number(1), der(4, key.to_bytes(32, "big")), der(0xA0, curve), der(0xA1, public)))


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        status, headers, body = self.server.pages.get(self.path, (404, {}, b""))
        self.send_response_only(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        with contextlib.suppress(OSError):
            self.wfile.write(body)

    def log_message(self, *args):
        pass


class QuietServer(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass


class LocalTest(unittest.TestCase):
    """Real connections, to servers on 127.0.0.1 that take the place of ports 80 and 443."""

    def serve(self, pages, pem_text=None, prepare=lambda context: None):
        server = QuietServer(("127.0.0.1", 0), Handler)
        server.pages, server.seen = pages, []
        if pem_text:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(self.file(pem_text))
            prepare(context)
            server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def raw(self, *parts, pause=0.0, forever=False):
        """The port of a server that sends these bytes whatever it is asked."""
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        stop = threading.Event()
        self.addCleanup(stop.set)

        def answer(connection):
            with contextlib.suppress(OSError), connection:
                connection.recv(65536)
                for part in parts:
                    connection.sendall(part)
                while forever and not stop.wait(pause):
                    connection.sendall(parts[-1])

        def accept():
            with contextlib.suppress(OSError):
                while True:
                    threading.Thread(target=answer, args=(listener.accept()[0],), daemon=True).start()

        threading.Thread(target=accept, daemon=True).start()
        return listener.getsockname()[1]

    def file(self, text):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = os.path.join(folder.name, "a.pem")
        with open(path, "w") as file:
            file.write(text)
        return path

    def ports(self, http_port=None, https_port=None):
        # Without a server a port hangs up at once. Windows takes two seconds to refuse a connection.
        patch = mock.patch.dict(dast.PORTS, {"http": http_port or self.raw(b""), "https": https_port or self.raw(b"")})
        patch.start()
        self.addCleanup(patch.stop)

    def trust(self, pem_text):
        patch = mock.patch.dict(os.environ, {"SSL_CERT_FILE": self.file(pem_text)})
        patch.start()
        self.addCleanup(patch.stop)

    def secure(self, days, pages, **options):
        today = datetime.now(timezone.utc)
        text = certificate(today - timedelta(days=100), today + timedelta(days=days))
        self.trust(text)
        return self.serve(pages, text, **options)

    def test_http_site(self):
        front = {"Content-Type": "text/html", "Set-Cookie": f"sid={SECRET}", "Server": "x/1.2"}
        server = self.serve({"/": (302, {"Location": "/home", "Set-Cookie": f"a={SECRET}"}, b""), "/home": (200, front, b"<title>Index of /</title>")})
        self.ports(server.server_port)
        with mock.patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9"}):
            result = check_site("http://127.0.0.1/x?y", True)
        self.assertEqual([path for _, path, _ in server.seen], ["/", "/home", "/.well-known/security.txt"])
        for method, _, headers in server.seen:
            self.assertEqual((method, headers), ("GET", {"Host": f"127.0.0.1:{server.server_port}", "Accept-Encoding": "identity", "User-Agent": "opencant-passive-check"}))
        for rule in ("PLAIN-HTTP", "NO-HTTPS", "COOKIE-HTTPONLY", "COOKIE-SAMESITE", "VERSION-DISCLOSED", "DIRECTORY-LISTING"):
            self.assertIn(f"OC-WEB-{rule}", rules(result))
        self.assertNotIn(SECRET, json.dumps(result))

    def test_https_site(self):
        secure = self.secure(300, {"/": (200, GOOD, b"hello"), "/.well-known/security.txt": (200, {}, b"Contact: a")})
        plain = self.serve({"/": (301, {"Location": f"https://127.0.0.1:{secure.server_port}/"}, b"")})
        self.ports(plain.server_port, secure.server_port)
        result = check_site("https://127.0.0.1", True)
        self.assertEqual((result["findings"], result["errors"], result["target"]["not_checked"]), ([], [], []))
        tls = result["target"]["tls"]
        self.assertEqual((tls["protocol"], tls["subject"], tls["issuer"], tls["verified"]), ("TLSv1.3", "commonName=local test", "commonName=local test", True))
        self.assertEqual(result["requests"][0]["bytes"], 5)
        self.assertEqual(rules(check_site("https://127.0.0.1", True, now=datetime.now(timezone.utc) + timedelta(days=280))), ["OC-WEB-CERT-EXPIRING"])

    def test_certificates_that_are_not_accepted(self):
        expired = self.secure(-1, {})
        self.ports(None, expired.server_port)
        result = check_site("https://127.0.0.1", True)
        self.assertEqual(rules(result), ["OC-WEB-CERT-EXPIRED"])
        self.assertEqual(expired.seen, [])
        self.secure(300, {})
        other = self.serve({}, certificate(datetime.now(timezone.utc) - timedelta(days=1), datetime.now(timezone.utc) + timedelta(days=300)))
        self.ports(None, other.server_port)
        result = check_site("https://127.0.0.1", True)
        self.assertEqual(rules(result), ["OC-WEB-CERT-INVALID"])
        self.assertIs(result["target"]["tls"]["verified"], False)

    def test_wrong_host_name(self):
        server = self.secure(300, {})
        self.ports(None, server.server_port)
        result = check_site("https://localhost", True)
        self.assertEqual(rules(result), ["OC-WEB-CERT-INVALID"])
        self.assertIn("ostname mismatch", result["findings"][0]["body"])

    def test_old_protocol(self):
        def only_old(context):
            context.set_ciphers("ALL:@SECLEVEL=0")
            context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            context.options |= ssl.OP_NO_TLSv1_2 | ssl.OP_NO_TLSv1_3

        with self.assertWarns(DeprecationWarning):
            server = self.secure(300, {}, prepare=only_old)
        self.ports(None, server.server_port)
        self.assertEqual(rules(check_site("https://127.0.0.1", True)), ["OC-WEB-TLS-OLD"])

    def test_https_port_that_speaks_no_tls(self):
        plain = self.serve({"/": (200, {}, b"")})
        self.ports(plain.server_port, self.raw(b"HTTP/1.1 400 Bad Request\r\n\r\n"))
        self.assertIn("OC-WEB-NO-HTTPS", rules(check_site("http://127.0.0.1", True)))

    def test_the_name_is_resolved_once(self):
        server = self.serve({"/": (302, {"Location": "/home"}, b""), "/home": (200, {}, b"")})
        self.ports(server.server_port)
        real, connect, asked, connected = socket.getaddrinfo, socket.create_connection, [], []

        def changing(host, port, *args, **options):
            if host == "rebind.test":
                asked.append(host)
                # Later answers lead elsewhere.
                addresses = ["93.184.216.34"] if len(asked) == 1 else ["127.0.0.1"]
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0)) for address in addresses]
            return real(host, port, *args, **options)

        def here(address, timeout):
            # The local server takes the place of the public one.
            connected.append(address[0])
            return connect(("127.0.0.1", address[1]), timeout)

        with mock.patch.object(socket, "getaddrinfo", changing), mock.patch.object(socket, "create_connection", here):
            result = check_site("http://rebind.test", True)
        self.assertEqual((asked, set(connected)), (["rebind.test"], {"93.184.216.34"}))
        self.assertEqual([request["status"] for request in result["requests"]], [302, 200, None, 404])
        self.assertEqual(server.seen[0][2]["Host"], f"rebind.test:{server.server_port}")

    def test_slow_look_up(self):
        release = threading.Event()
        self.addCleanup(release.set)
        with mock.patch.object(socket, "getaddrinfo", lambda *args, **options: release.wait(30)), mock.patch.object(dast, "TIMEOUT", 0.3):
            start = time.monotonic()
            result = check_site("http://slow.test", True)
        self.assertLess(time.monotonic() - start, 3)
        self.assertEqual([request["error"] for request in result["requests"]], ["it took too long"] * 2)

    def test_large_body(self):
        server = self.serve({"/": (200, {"Content-Type": "text/html"}, b"x" * 10 * dast.MEGABYTE)})
        self.ports(server.server_port)
        request = check_site("http://127.0.0.1", True)["requests"][0]
        self.assertEqual((request["bytes"], request["truncated"], request["error"]), (dast.MAX_BODY, True, None))

    def test_slow_responses(self):
        head = b"HTTP/1.1 200 OK\r\nServer: x/1.0\r\n"
        for parts, status in (((b"",), None), ((b"HTTP/1.1 200 OK\r\n", b"a"), None), ((b"HTTP/1.1 100 Continue\r\n\r\n",), None), ((head + b"\r\n", b"a"), 200)):
            self.ports(self.raw(*parts, pause=0.01, forever=True))
            with mock.patch.object(dast, "TIMEOUT", 0.5):
                start = time.monotonic()
                result = check_site("http://127.0.0.1", True)
            self.assertLess(time.monotonic() - start, 4)
            self.assertEqual(result["requests"][0]["status"], status)
            self.assertIn("it took too long", result["requests"][0]["error"])
            # What came before the time was up still counts.
            self.assertEqual("OC-WEB-VERSION-DISCLOSED" in rules(result), status == 200)

    def test_the_bytes_before_the_body_have_a_limit(self):
        interim = b"HTTP/1.1 100 Continue\r\nX: " + b"a" * 60_000 + b"\r\n\r\n"
        many = b"HTTP/1.1 200 OK\r\n" + (b"X: " + b"a" * 60_000 + b"\r\n") * 50
        for port in (self.raw(interim, forever=True), self.raw(many + b"\r\n", b"x")):
            self.ports(port)
            with mock.patch.object(dast, "TIMEOUT", 2):
                request = check_site("http://127.0.0.1", True)["requests"][0]
            self.assertEqual((request["status"], request["error"]), (None, "the headers are larger than 256 KB"))

    def test_a_body_shorter_than_its_declared_length_is_incomplete(self):
        self.ports(self.raw(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5000\r\n\r\n" + b"x" * 300))
        result = check_site("http://127.0.0.1", True)
        self.assertEqual((result["requests"][0]["status"], result["requests"][0]["bytes"]), (200, 300))
        self.assertIn("the connection ended before the body did", result["requests"][0]["error"])
        for rule in ("OC-WEB-DIRECTORY-LISTING", "OC-WEB-DEBUG-PAGE", "OC-WEB-SECURITY-TXT"):
            self.assertIn("the connection ended before the body did", unchecked(result)[rule])
        self.ports(self.raw(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 300\r\n\r\n" + b"x" * 300))
        self.assertIsNone(check_site("http://127.0.0.1", True)["requests"][0]["error"])

    def test_what_comes_besides_the_content_has_a_limit(self):
        head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        trailer, extension = b"X: " + b"a" * 60_000 + b"\r\n", b"1;" + b"a" * 60_000 + b"\r\nx\r\n"
        for parts in ((head + b"1\r\nx\r\n0\r\n", trailer), (head, extension)):
            self.ports(self.raw(*parts, forever=True))
            with mock.patch.object(dast, "TIMEOUT", 2):
                request = check_site("http://127.0.0.1", True)["requests"][0]
            self.assertEqual((request["status"], request["error"]), (200, "the body is incomplete: too much came besides the content"))
        # Many small chunks and a trailer are no reason to stop.
        self.ports(self.raw(head + b"1\r\nx\r\n" * 200_000 + b"0\r\nX: y\r\n\r\n"))
        request = check_site("http://127.0.0.1", True)["requests"][0]
        self.assertEqual((request["bytes"], request["error"]), (200_000, None))

    def test_interim_responses_are_skipped(self):
        early = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\nServer: early/1.0\r\n\r\n"
        self.ports(self.raw(early * 2 + b"HTTP/1.1 100 Continue\r\n\r\n" + early + b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>Index of /"))
        result = check_site("http://127.0.0.1", True)
        self.assertEqual((result["requests"][0]["status"], result["requests"][0]["headers"]), (200, [{"name": "content-type", "value": "text/html"}]))
        self.assertIn("OC-WEB-DIRECTORY-LISTING", rules(result))

    def test_the_deadline_cuts_a_request_short(self):
        self.ports(self.raw(b"", pause=0.05, forever=True))
        with mock.patch.object(dast, "DEADLINE", 1):
            start = time.monotonic()
            result = check_site("http://127.0.0.1", True)
        # Without the deadline the request would take the 10 seconds of TIMEOUT.
        self.assertLess(time.monotonic() - start, 5)
        # The timer of a socket can end just before the deadline, so whether a second request starts is not certain here.
        self.assertEqual(result["requests"][0]["error"], "it took too long")

    def test_malformed_responses(self):
        ok = b"HTTP/1.1 200 OK\r\n"
        for data in (
            b"", b"\0\xff" * 100, f"Set-Cookie: sid={SECRET}\r\n\r\n".encode(), f"HTTP/1.1 {SECRET}\r\n\r\n".encode(), b"HTTP/1.1 99999 x\r\n\r\n", ok + b"a: b\r\n" * 200 + b"\r\n",
            ok + b"a: " + b"b" * 70_000 + b"\r\n\r\n", ok + b"Transfer-Encoding: chunked\r\n\r\nzz\r\n", ok + b"Content-Length: -5\r\n\r\nx",
        ):  # fmt: skip
            self.ports(self.raw(data))
            result = check_site("http://127.0.0.1", True)
            self.assertNotIn(SECRET, json.dumps(result))
            self.assertEqual(result["requests"][0]["method"], "GET")
            if not data.startswith(ok) or len(data) > 1000 or b"zz" in data:
                self.assertIsNotNone(result["requests"][0]["error"], data[:50])

    def test_headers_after_a_malformed_line(self):
        self.ports(self.raw(b"HTTP/1.1 200 OK\r\nX-Frame-Options: DENY\r\nthis is no header\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n\r\nhello"))
        found = rules(check_site("http://127.0.0.1", True))
        self.assertFalse({"OC-WEB-REFERRER-POLICY", "OC-WEB-NOSNIFF", "OC-WEB-CLICKJACKING"} & set(found))


class SourceTest(unittest.TestCase):
    def setUp(self):
        with open(dast.__file__, encoding="utf-8") as file:
            self.source = file.read()

    def test_python_3_11(self):
        ast.parse(self.source, feature_version=(3, 11))

    def test_get_is_the_only_method(self):
        self.assertEqual(re.findall(r"\b(?:POST|PUT|DELETE|PATCH|OPTIONS|TRACE|HEAD|CONNECT)\b", self.source), [])
        self.assertEqual(re.findall(r"\.request\(([^,]+),", self.source), ['"GET"'])

    def test_rules_are_unique(self):
        self.assertEqual(len({known.rule for known in CHECKS}), len(CHECKS))
        for known in CHECKS:
            self.assertRegex(known.rule, r"\AOC-WEB-[A-Z-]+\Z")


if __name__ == "__main__":
    unittest.main()
