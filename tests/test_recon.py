import ast
import base64
import contextlib
import http.server
import json
import re
import socket
import threading
import unittest
import urllib.parse
from datetime import datetime, timezone
from unittest import mock

from openaunt import dast, recon
from openaunt.dast import Response
from openaunt.recon import CONTROLS, SELECTORS, discover, summarise_recon

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
DOMAIN = "acme.com"
TLS = {
    "protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "subject": "commonName=acme.com", "issuer": "commonName=CA",
    "not_before": "2025-12-01T00:00:00+00:00", "not_after": "2026-12-01T00:00:00+00:00", "verified": True, "reason": None,
}  # fmt: skip
HTML = Response(200, [("Content-Type", "text/html; charset=utf-8")], b"<p>hello</p>", tls=TLS)
SERVICES = {"crt.sh", "cloudflare-dns.com"}
SPF, DMARC = "v=spf1 include:_spf.google.com -all", "v=DMARC1; p=reject; rua=mailto:jane@acme.com"


def der(tag, *parts):
    body = b"".join(parts)
    size = bytes([len(body)]) if len(body) < 128 else b"\x82" + len(body).to_bytes(2, "big")
    return bytes([tag]) + size + body


def rsa_key(bits, wrapped=True):
    """The `p` of a DKIM record with an RSA key of this length."""
    key = der(0x30, der(2, b"\0" + ((1 << bits - 1) | 1).to_bytes(bits // 8, "big")), der(2, b"\1\0\1"))
    if wrapped:
        key = der(0x30, der(0x30, der(6, bytes.fromhex("2a864886f70d010101")), der(5)), der(3, b"\0", key))
    return base64.b64encode(key).decode()


DKIM = f"v=DKIM1; k=rsa; p={rsa_key(2048)}"


def certificates(*names):
    """An answer of crt.sh, with one certificate for each group of names."""
    return [
        {"issuer_ca_id": 1, "issuer_name": "C=US, O=CA", "common_name": name.split("\n")[0], "name_value": name, "id": number, "not_before": "2026-09-26T22:49:11", "serial_number": "01"}
        for number, name in enumerate(names)
    ]


def quoted(text):
    return " ".join(f'"{text[at : at + 255]}"' for at in range(0, len(text), 255))


def dns_answer(name, kind, *values, status=0, ttl=300):
    number = recon.RECORD_TYPES[kind]
    rows = [{"name": name, "type": number, "TTL": ttl, "data": quoted(value) if kind == "TXT" else value} for value in values]
    return {"Status": status, "TC": False, "RD": True, "RA": True, "Question": [{"name": name, "type": number}], **({"Answer": rows} if rows else {})}


class Clock:
    """Stands in for the time module. Sleeping only moves it."""

    def __init__(self):
        self.now, self.slept = 1000.0, []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


class Internet:
    """A transport that plays both services and the hosts. `records` maps (name, type) to values, a whole answer or an error."""

    def __init__(self, names=(), records=None, sites=None):
        self.log = Response(200, [("Content-Type", "application/json")], json.dumps(certificates(*names)).encode())
        self.records, self.sites = records or {}, sites or {}
        self.asked, self.queries = [], []

    def __call__(self, scheme, host, port, path, timeout):
        self.asked.append((scheme, host, port, path, timeout))
        if host == "crt.sh":
            return self.give(self.log)
        if host == "cloudflare-dns.com":
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
            return Response(200, [], json.dumps(self.resolve(query["name"][0], query["type"][0], timeout)).encode())
        return self.give(self.sites.get(host, HTML) if path == "/" else Response(404))

    def give(self, answer):
        if isinstance(answer, Exception):
            raise answer
        return answer

    def resolve(self, name, kind, timeout):
        self.queries.append((name, kind))
        values = self.records.get((name, kind), ())
        if isinstance(values, tuple):
            return dns_answer(name, kind, *values, status=0 if values else 3)
        return self.give(values)

    @property
    def visited(self):
        return list(dict.fromkeys(host for _, host, *_ in self.asked if host not in SERVICES))


def hosts_at(*names, address="93.184.216.34"):
    return {(name, "A"): (address,) for name in names}


class ReconTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        for patch in (
            mock.patch.object(recon, "time", self.clock),
            mock.patch.object(socket, "create_connection", side_effect=AssertionError("network")),
            mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("network")),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def run_on(self, web, **options):
        return discover(DOMAIN, True, web, now=NOW, **options)

    def host(self, result, name):
        return next(host for host in result["hosts"] if host["name"] == name)

    def email(self, spf=(), dkim=(), dmarc=(), mx=("10 mx.acme.com.",)):
        records = {(DOMAIN, "TXT"): spf, ("google._domainkey.acme.com", "TXT"): dkim, ("_dmarc.acme.com", "TXT"): dmarc, (DOMAIN, "MX"): mx}
        return self.run_on(Internet(records=records))["email"]


class RefusalTest(ReconTest):
    def test_domains(self):
        web = Internet()
        for domain in (
            None, 5, "", "acme", "localhost", "a.localhost", "printer.local", "x.internal", "nas.lan", "x.home.arpa", "home.arpa", "site.test", "a.example", "b.invalid",
            "https://acme.com", "acme.com/x", "acme.com:443", "me@acme.com", "*.acme.com", "127.0.0.1", "127.0.0.0x1", "[::1]", "::1", "acme..com", ".acme.com", "acme.com..",
            "-a.com", "a-.com", "a_b.com", "a" * 64 + ".com", "a." * 126 + "com", "caf\u00e9.com", "\u212aite.com", "a b.com", "acme.com\n", "ac\u202eme.com", "acme.com?x", "a.1",
            "co.uk", "github.io", "acme.com&type=A", "%61cme.com",
        ):  # fmt: skip
            with self.subTest(domain=domain):
                result = discover(domain, True, web, now=NOW)
                self.assertEqual((len(result["errors"]), result["hosts"]), (1, []))
                self.assertIn("Nothing was looked up", result["errors"][0])
                self.assertNotRegex(result["domain"], "[\n\u202e]")
        self.assertEqual(web.asked, [])

    def test_internal_names_are_not_sent_to_anyone(self):
        web = Internet()
        for domain in (
            "db.corp", "nas.home", "pc.lan", "x.local", "pc.localdomain", "x.internal", "x.intranet", "x.private", "abc.onion", "a.test", "a.example", "a.invalid", "a.localhost",
            "x.home.arpa", "1.0.10.in-addr.arpa", "ip6.arpa", "x.alt", "fritz.box", "DB.Corp", "db.corp.",
            "nas.localnet", "x.intra", "x.priv", "x.loc", "x.dmz", "pc.workgroup", "pc.domain",
        ):  # fmt: skip
            result = discover(domain, True, web, now=NOW)
            self.assertIn("reserved", result["errors"][0], domain)
        self.assertEqual(web.asked, [])

    def test_one_dot_at_the_end_is_removed(self):
        self.assertEqual(discover("acme.com.", True, Internet(), now=NOW)["domain"], "acme.com")
        self.assertIn("Nothing was looked up", discover("acme.com..", True, Internet(), now=NOW)["errors"][0])

    def test_valid_domains(self):
        for domain, expected in (("ACME.com", "acme.com"), (" acme.com ", "acme.com"), ("a.b-c.co.uk", "a.b-c.co.uk"), ("xn--caf-dma.com", "xn--caf-dma.com"), ("example.com", "example.com")):
            self.assertEqual(discover(domain, True, Internet(), now=NOW)["domain"], expected)

    def test_confirmation(self):
        web = Internet()
        for confirmed in (False, None, 1, "yes"):
            result = discover(DOMAIN, confirmed, web, now=NOW)
            self.assertEqual(len(result["errors"]), 1)
            self.assertIn("Confirmation is required", result["errors"][0])
        self.assertEqual(web.asked, [])
        self.assertEqual(result.keys(), self.run_on(web).keys())
        self.assertEqual(summarise_recon(result)["email"], {"grade": None, "controls": {}})


class CertificateTest(ReconTest):
    def names(self, web):
        result = self.run_on(web)
        return sorted(host["name"] for host in result["hosts"]), result

    def test_names(self):
        web = Internet(["*.acme.com\nacme.com", "API.Acme.com", "api.acme.com\nshop.acme.com", "*.dev.acme.com", "evilacme.com", "acme.com.evil.net", "me@acme.com", "*.*.x.acme.com",
                        "a b.acme.com", "sit\u212a.acme.com", "x.acme.com.", "-x.acme.com", "http://y.acme.com", "", "a" * 64 + ".acme.com"])  # fmt: skip
        names, result = self.names(web)
        self.assertEqual(names, ["acme.com", "api.acme.com", "dev.acme.com", "shop.acme.com"])
        self.assertEqual(result["sources"]["certificate_log"], {"host": "crt.sh", "requests": 1, "failures": 0, "names": 4, "names_dropped": 0})
        self.assertEqual(web.asked[0], ("https", "crt.sh", 443, "/?q=%25.acme.com&output=json", 20))
        self.assertEqual({host["status"] for host in result["hosts"]}, {"certificate-only"})

    def test_too_many_names(self):
        names, result = self.names(Internet([f"h{number}.acme.com" for number in range(3000)]))
        self.assertEqual(len(names), 2000)
        self.assertEqual(result["sources"]["certificate_log"]["names_dropped"], 1000)
        self.assertTrue(any("1000 more name(s)" in error for error in result["errors"]))
        self.assertIn("limit is 100 hosts", self.host(result, "h1999.acme.com")["notes"][0])

    def test_failures(self):
        for log, reason in (
            (Response(200, [], b"<html>busy"), "not valid JSON"), (Response(200, [], b"[" * 100_000), "not valid JSON"), (Response(200, [], b'{"a": 1}'), "malformed"),
            (Response(503), "status 503"), (Response(302, [("Location", "https://evil.net/")]), "status 302"), (TimeoutError(), "it took too long"), (OSError("x"), "OSError"),
            (Response(error="the body is incomplete"), "incomplete"), (Response(200, [], b"[]", truncated=True), "larger than 15360 KB"),
            (Response(200, [], b"[" + b" " * recon.MAX_CERTIFICATE_BODY + b"]"), "larger than 15360 KB"),
        ):  # fmt: skip
            with self.subTest(reason=reason):
                web = Internet(records=hosts_at(DOMAIN))
                web.log = log
                result = self.run_on(web)
                self.assertEqual(len(result["errors"]), 1)
                self.assertIn(reason, result["errors"][0])
                self.assertEqual(self.host(result, DOMAIN)["status"], "responding")
                self.assertEqual(result["requests"][0], {"service": "crt.sh", "count": 1, "failures": 1})

    def test_entries_of_other_types(self):
        web = Internet()
        web.log = Response(200, [], json.dumps([1, None, [], {}, {"name_value": 5}, {"name_value": ["a.acme.com"]}, {"common_name": "b.acme.com"}]).encode())
        self.assertEqual(self.names(web)[0], ["b.acme.com"])


class DnsTest(ReconTest):
    def test_record_types(self):
        records = {
            (DOMAIN, "A"): ("93.184.216.34",), (DOMAIN, "AAAA"): ("2606:2800:0220:0001::1",), (DOMAIN, "NS"): ("NS-1.awsdns-45.com.",), (DOMAIN, "MX"): ("10 ASPMX.l.google.com.",),
            (DOMAIN, "TXT"): (SPF, 'a \\"b\\" \\195'), ("www.acme.com", "CNAME"): ("cname.vercel-dns-017.com.",), ("_dmarc.acme.com", "TXT"): (DMARC,),
        }  # fmt: skip
        web = Internet(records=records)
        result = self.run_on(web)
        rows = {(row["name"], row["type"], row["value"], row["ttl"]) for row in result["dns"]}
        self.assertEqual(rows, {
            (DOMAIN, "A", "93.184.216.34", 300), (DOMAIN, "AAAA", "2606:2800:220:1::1", 300), (DOMAIN, "NS", "ns-1.awsdns-45.com", 300), (DOMAIN, "MX", "10 aspmx.l.google.com", 300),
            (DOMAIN, "TXT", SPF, 300), (DOMAIN, "TXT", 'a "b" \u00c3', 300), ("www.acme.com", "CNAME", "cname.vercel-dns-017.com", 300),
            ("_dmarc.acme.com", "TXT", "v=DMARC1; p=reject; rua=(set)", 300),
        })  # fmt: skip
        self.assertEqual(self.host(result, "www.acme.com")["cname"], "cname.vercel-dns-017.com")
        self.assertEqual(len(web.queries), len(set(web.queries)))
        self.assertEqual({name for name, _ in web.queries}, {DOMAIN, "www.acme.com", "_dmarc.acme.com", *(f"{selector}._domainkey.acme.com" for selector in SELECTORS)})
        self.assertLessEqual(len(SELECTORS), 12)
        self.assertEqual(result["sources"]["dns"], {"host": "cloudflare-dns.com", "requests": len(web.queries), "failures": 0, "names": 3})
        self.assertTrue(all(timeout <= 5 for _, host, _, _, timeout in web.asked if host == "cloudflare-dns.com"))

    def test_records_of_another_type_are_left_out(self):
        answer = dns_answer("www.acme.com", "A", "93.184.216.34")
        answer["Answer"].insert(0, {"name": "www.acme.com", "type": 5, "TTL": 1, "data": "x.acme.net."})
        result = self.run_on(Internet(records={("www.acme.com", "A"): answer}))
        self.assertEqual([row["type"] for row in result["dns"]], ["A"])

    def test_injected_resolver(self):
        web, other = Internet(), Internet(records=hosts_at(DOMAIN))
        result = self.run_on(web, resolver=other.resolve)
        self.assertEqual(self.host(result, DOMAIN)["status"], "responding")
        self.assertNotIn("cloudflare-dns.com", [host for _, host, *_ in web.asked])
        self.assertEqual(result["sources"]["dns"]["host"], "injected resolver")

    def test_failing_resolver(self):
        def fail(name, kind, timeout):
            raise TimeoutError

        result = self.run_on(Internet(["api.acme.com"]), resolver=fail)
        self.assertRegex(result["errors"][0], r"\A\d+ DNS look-up\(s\) failed: it took too long\Z")
        self.assertEqual([host["name"] for host in result["hosts"]], ["api.acme.com"])
        self.assertIn("Not all of its DNS look-ups succeeded.", result["hosts"][0]["notes"])
        self.assertEqual((result["email"]["grade"], result["email"]["mail"]), (None, "not known"))
        self.assertEqual({control["result"] for control in result["email"]["controls"].values()}, {None})

    def test_malformed_answers(self):
        for answer in (None, 5, [], "x", {}, {"Status": "0"}, {"Status": True}, {"Status": 2}, {"Status": 0, "Answer": "x"}, {"Status": 0, "Answer": {"a": 1}}, {"Status": -1}):
            with self.subTest(answer=answer):
                result = self.run_on(Internet(), resolver=lambda *_, answer=answer: answer)
                self.assertEqual((result["hosts"], result["dns"], len(result["errors"])), ([], [], 1))

    def test_malformed_records(self):
        rows = [5, {}, {"type": 1}, {"type": 1, "data": 7}, {"type": 1, "data": "999.1.1.1"}, {"type": 1, "data": "::1"}, {"type": 1, "data": "1.1.1.1", "TTL": "x"}]
        result = self.run_on(Internet(records={(DOMAIN, "A"): {"Status": 0, "Answer": rows}}))
        self.assertEqual(result["dns"], [{"name": DOMAIN, "type": "A", "value": "1.1.1.1", "ttl": None}])
        self.assertIn("5 malformed DNS record(s) were dropped", result["errors"])

    def test_limits(self):
        names = [f"h{number:03}.acme.com" for number in range(150)]
        web = Internet(names)
        with mock.patch.object(recon, "MAX_QUERIES", 50):
            result = self.run_on(web)
        self.assertEqual(len(web.queries), 50)
        self.assertTrue(any("were not made, because the limit is 50 queries" in error for error in result["errors"]))
        web = Internet(names)
        self.run_on(web)
        self.assertLessEqual(len(web.queries), 400)
        self.assertEqual(len({name for name, kind in web.queries if kind == "A"}), 100)
        web = Internet(records={(DOMAIN, "A"): tuple(f"93.184.216.{number}" for number in range(200))})
        self.assertEqual(len(self.run_on(web)["dns"]), 50)

    def test_rate(self):
        times = []
        web = Internet()

        def resolve(name, kind, timeout):
            times.append(self.clock.now)
            return web.resolve(name, kind, timeout)

        self.run_on(web, resolver=resolve)
        self.assertGreater(len(times), 20)
        for first, eleventh in zip(times, times[10:]):
            self.assertGreaterEqual(eleventh - first, 1 - 1e-6)

    def test_shortest_names_first(self):
        web = Internet(["very-long-name.acme.com", "b.acme.com", "a.acme.com"])
        self.run_on(web)
        looked_up = [name for name, kind in web.queries if kind == "CNAME"]
        self.assertEqual(looked_up, [DOMAIN, "www.acme.com", "a.acme.com", "b.acme.com", "very-long-name.acme.com"])


class EmailTest(ReconTest):
    def test_grades(self):
        quarantine, weak = DMARC.replace("reject", "quarantine"), f"v=DKIM1; p={rsa_key(1024)}"
        many = "v=spf1 " + "include:a.com " * 11 + "-all"
        for spf, dkim, dmarc, grade, states in (
            ((SPF,), (DKIM,), (DMARC,), "A", "enforced published enforced"),
            ((SPF.replace("-", "~"),), (DKIM,), (quarantine,), "A", "enforced published enforced"),
            (("v=spf1 -all",), (), ("v=DMARC1;p=reject",), "A", "enforced not-needed enforced"),
            ((SPF,), (DKIM,), ("v=DMARC1; p=none",), "B", "enforced published none"),
            ((SPF,), (DKIM,), ("v=DMARC1; p=reject; pct=20",), "B", "enforced published partial"),
            ((SPF,), (DKIM,), ("v=DMARC1; p=reject; sp=none",), "B", "enforced published open-subdomains"),
            ((SPF,), (), (DMARC,), "B", "enforced missing enforced"),
            ((SPF,), (weak,), (DMARC,), "B", "enforced weak enforced"),
            (("v=spf1 mx ?all",), (DKIM,), (DMARC,), "B", "neutral published enforced"),
            (("v=spf1 mx",), (DKIM,), (DMARC,), "B", "neutral published enforced"),
            (("v=spf1 redirect=_spf.acme.net",), (DKIM,), (DMARC,), "B", "delegated published enforced"),
            ((SPF,), (DKIM,), (), "C", "enforced published missing"),
            ((SPF,), (DKIM,), (DMARC, DMARC), "C", "enforced published several"),
            ((SPF,), (DKIM,), ("v=DMARC1; p=rejct",), "C", "enforced published invalid"),
            ((), (DKIM,), (DMARC,), "D", "missing published enforced"),
            ((SPF, SPF), (DKIM,), (DMARC,), "D", "several published enforced"),
            (("v=spf1 +all",), (DKIM,), (DMARC,), "D", "open published enforced"),
            (("v=spf1 ALL",), (DKIM,), (DMARC,), "D", "open published enforced"),
            ((many,), (DKIM,), (DMARC,), "D", "too-many-lookups published enforced"),
            ((), (DKIM,), (), "D", "missing published missing"),
            (("google-site-verification=x", "v=spf10 -all"), (), (), "F", "missing missing missing"),
        ):  # fmt: skip
            with self.subTest(spf=spf, dkim=dkim[:1], dmarc=dmarc):
                email = self.email(spf, dkim, dmarc)
                self.assertEqual((email["grade"], " ".join(control["state"] for control in email["controls"].values())), (grade, states))
                for name, control in email["controls"].items():
                    self.assertEqual(control["result"], CONTROLS[name][control["state"]][0])
                    self.assertNotRegex(control["sentence"], "[{}]")
                self.assertTrue(email["reason"])

    def test_spf_facts(self):
        facts = self.email(("v=spf1 a mx:a.com ip4:1.2.3.4 include:b.com ~exists:c.com ptr a/24 allow ~all include:late.com",))["controls"]["spf"]
        self.assertEqual((facts["lookups"], facts["all"], facts["records"], facts["result"]), (6, "~", 1, "pass"))
        self.assertEqual(self.email(("v=spf1 " + "mx " * 10 + "-all",))["controls"]["spf"]["result"], "pass")

    def test_dkim_facts(self):
        ed = "v=DKIM1; k=ed25519; p=" + base64.b64encode(b"k" * 32).decode()
        for text, expected in ((DKIM, ("rsa", 2048)), (f"p={rsa_key(1024, False)}", ("rsa", 1024)), (f"v=DKIM1; p={rsa_key(4096)}", ("rsa", 4096)), (ed, ("ed25519", 256)),
                               ("v=DKIM1; p=!!", ("rsa", None)), ("v=DKIM1; p=MIIB", ("rsa", None)), ("v=DKIM1; k=<b>; p=AAAA", ("unknown", None))):  # fmt: skip
            facts = self.email(dkim=(text,))["controls"]["dkim"]
            self.assertEqual(facts["selectors"], [{"selector": "google", "key_type": expected[0], "bits": expected[1]}])
        for text in ("v=DKIM1; p=", "v=spf1 -all", "hello"):
            self.assertEqual(self.email(dkim=(text,))["controls"]["dkim"]["selectors"], [])

    def test_dmarc_facts(self):
        facts = self.email(dmarc=(DMARC,))["controls"]["dmarc"]
        self.assertEqual((facts["policy"], facts["subdomain_policy"], facts["pct"], facts["reporting"]), ("reject", "reject", 100, True))
        facts = self.email(dmarc=("v=DMARC1; p=quarantine; sp=reject; pct=x",))["controls"]["dmarc"]
        self.assertEqual((facts["policy"], facts["subdomain_policy"], facts["pct"], facts["reporting"]), ("quarantine", "reject", 100, False))

    def test_the_report_address_is_not_shown(self):
        result = self.run_on(Internet(records={("_dmarc.acme.com", "TXT"): ("v=DMARC1; p=none; RUA = mailto:jane@acme.com,mailto:b@x.com; ruf=mailto:jane@acme.com",)}))
        self.assertNotIn("jane", json.dumps(result))
        self.assertIs(result["email"]["controls"]["dmarc"]["reporting"], True)

    def test_domains_without_mail(self):
        for mx, receives in (((), False), (("0 .",), False), (("10 mx.acme.com.",), True)):
            email = self.email((SPF,), (DKIM,), (DMARC,), mx)
            self.assertEqual((email["receives_mail"], email["mail"], email["grade"]), (receives, "receives mail" if receives else "does not receive mail", "A"))

    def test_one_failed_look_up(self):
        records = {(DOMAIN, "TXT"): (SPF,), ("_dmarc.acme.com", "TXT"): TimeoutError()}
        email = self.run_on(Internet(), resolver=Internet(records=records).resolve)["email"]
        self.assertEqual((email["grade"], email["controls"]["dmarc"]["state"], email["controls"]["spf"]["result"]), (None, "unknown", "pass"))


class HostTest(ReconTest):
    def test_statuses(self):
        web = Internet(["old.acme.com", "down.acme.com", "dangling.acme.com", "vpn.acme.com"],
                       {**hosts_at(DOMAIN, "down.acme.com"), ("dangling.acme.com", "CNAME"): ("gone.herokuapp.com.",), ("vpn.acme.com", "A"): ("10.0.0.5",)},
                       {"down.acme.com": TimeoutError()})  # fmt: skip
        result = self.run_on(web)
        self.assertEqual({host["name"]: host["status"] for host in result["hosts"]}, {
            DOMAIN: "responding", "down.acme.com": "dns-only", "dangling.acme.com": "dns-only", "vpn.acme.com": "dns-only", "old.acme.com": "certificate-only",
        })  # fmt: skip
        self.assertEqual(web.visited, [DOMAIN, "down.acme.com"])
        self.assertIn("Not checked, because it has an address that is not public.",self.host(result, "vpn.acme.com")["notes"])
        self.assertIn("It has DNS records but no address.", self.host(result, "dangling.acme.com")["notes"])
        front = self.host(result, DOMAIN)
        self.assertTrue(front["web_check"]["findings"])
        self.assertEqual(front["addresses"], ["93.184.216.34"])
        self.assertEqual([row for row in result["requests"] if row.get("host") == DOMAIN], [{"host": DOMAIN, **request} for request in front["web_check"]["requests"]])

    def test_a_domain_with_mail_only(self):
        result = self.run_on(Internet(records={(DOMAIN, "MX"): ("10 mx.zoho.com.",)}))
        self.assertEqual([(host["name"], host["status"]) for host in result["hosts"]], [(DOMAIN, "dns-only")])

    def test_at_most_15_with_pauses(self):
        names = [f"h{number:02}.acme.com" for number in range(20)]
        web = Internet(reversed(names), hosts_at(DOMAIN, "www.acme.com", *names))
        starts = []

        def transport(scheme, host, *rest):
            if host not in SERVICES and host not in web.visited:
                starts.append(self.clock.now)
            return web(scheme, host, *rest)

        result = self.run_on(transport)
        self.assertEqual(web.visited, [DOMAIN, "www.acme.com", *names[:13]])
        self.assertTrue(all(later - earlier >= 2 - 1e-6 for earlier, later in zip(starts, starts[1:])))
        self.assertEqual(self.clock.slept.count(2), 14)
        unchecked = self.host(result, "h13.acme.com")
        self.assertEqual((unchecked["status"], unchecked["web_check"]), ("dns-only", None))
        self.assertIn("Not checked, because the limit is 15 hosts.", unchecked["notes"])

    def test_categories(self):
        json_page = Response(200, [("Content-Type", "application/json")], b"{}")
        refused = Response(403, [("Content-Type", "text/html")], b"")
        expected = {
            "api.acme.com": "api", "graphql.eu.acme.com": "api", "mail.acme.com": "mail", "smtp.acme.com": "mail", "mx1.acme.com": "mail", "docs.acme.com": "supporting-service",
            "status.acme.com": "supporting-service", "shop.acme.com": "web-application", "data.acme.com": "api", "wall.acme.com": "unknown", "apis.acme.com": "web-application",
        }  # fmt: skip
        web = Internet(expected, hosts_at(*expected), {"data.acme.com": json_page, "wall.acme.com": refused})
        result = self.run_on(web)
        self.assertEqual({host["name"]: host["category"] for host in result["hosts"]}, expected)
        for host in result["hosts"]:
            self.assertEqual(any("guess" in note for note in host["notes"]), host["category"] != "unknown")
        # The name of the domain itself is no clue.
        result = discover("api.com", True, Internet(records=hosts_at("api.com")), now=NOW)
        self.assertEqual(result["hosts"][0]["category"], "web-application")

    def test_a_host_with_an_address_that_is_not_public_is_not_checked(self):
        for kind, address in (("A", "10.0.0.5"), ("A", "224.0.0.1"), ("AAAA", "64:ff9b::a9fe:a9fe"), ("AAAA", "fec0::1")):
            records = {(DOMAIN, "A"): ("93.184.216.34",)}
            records[DOMAIN, kind] = (*records.get((DOMAIN, kind), ()), address)
            web = Internet(records=records)
            result = self.run_on(web)
            self.assertEqual(web.visited, [], address)
            self.assertIn("Not checked, because it has an address that is not public.", self.host(result, DOMAIN)["notes"])

    def test_addresses_are_pinned(self):
        """Without a transport the web check connects to the public addresses from the records, not to what the system says."""
        seen = []

        def connect(address, timeout):
            seen.append(address[0])
            raise OSError("no")

        web = Internet(records=hosts_at(DOMAIN))
        with mock.patch.object(socket, "create_connection", connect), mock.patch.object(recon, "_Service", lambda accept, limit: web):
            discover(DOMAIN, True, now=NOW)
        self.assertEqual(set(seen), {"93.184.216.34"})


class ProviderTest(ReconTest):
    def test_tables(self):
        for target, provider in (
            ("ns-12.awsdns-45.co.uk", "Amazon Web Services"), ("d1.cloudfront.net", "Amazon Web Services"), ("cname.vercel-dns.com", "Vercel"), ("x.vercel-dns-017.com", "Vercel"),
            ("ada.ns.cloudflare.com", "Cloudflare"), ("aspmx.l.google.com", "Google Workspace"), ("a-com.mail.protection.outlook.com", "Microsoft 365"), ("x.statuspage.io", "Atlassian Statuspage"),
            ("evilgithub.io", None), ("github.io.evil.net", None),
        ):  # fmt: skip
            self.assertEqual(recon._provider(target), provider, target)
        self.assertGreater(len(recon.PROVIDERS), 36)
        for suffix in recon.PROVIDERS:
            self.assertTrue(recon._is_name(suffix) and suffix == suffix.lower(), suffix)
            self.assertEqual(recon._provider(f"x.{suffix}"), recon.PROVIDERS[suffix])

    def test_shares_and_evidence(self):
        site = Response(200, [("Server", "Vercel"), ("X-Powered-By", "Next.js"), ("X-AspNet-Version", "4.0"), ("Content-Type", "text/html")], b"", tls=TLS)
        records = {**hosts_at(DOMAIN, "www.acme.com"), ("www.acme.com", "CNAME"): ("cname.vercel-dns.com.",), ("docs.acme.com", "CNAME"): ("acme.gitbook.io.",),
                   ("x.acme.com", "CNAME"): ("y.acme.com.",), (DOMAIN, "NS"): ("ada.ns.cloudflare.com.",), (DOMAIN, "MX"): ("1 smtp.google.com.",)}  # fmt: skip
        result = self.run_on(Internet(["docs.acme.com", "x.acme.com", "old.acme.com"], records, {DOMAIN: site}))
        self.assertEqual([(row["name"], row["hosts"], row["share"]) for row in result["providers"]], [("Vercel", 2, 0.5), ("GitBook", 1, 0.25), ("Cloudflare", 0, 0.0), ("Google Workspace", 0, 0.0)])
        self.assertEqual(result["providers"][0]["evidence"], ["Server header of acme.com: Vercel", "CNAME of www.acme.com: cname.vercel-dns.com"])
        self.assertEqual(result["providers"][3]["evidence"], ["MX of acme.com: 1 smtp.google.com"])
        self.assertEqual({host["name"]: host["provider"] for host in result["hosts"]},
                         {DOMAIN: "Vercel", "www.acme.com": "Vercel", "docs.acme.com": "GitBook", "x.acme.com": None, "old.acme.com": None})  # fmt: skip
        self.assertEqual(result["technologies"], [
            {"name": "ASP.NET 4.0", "evidence": ["x-aspnet-version header of acme.com"]}, {"name": "Next.js", "evidence": ["x-powered-by header of acme.com"]},
            {"name": "Vercel", "evidence": ["server header of acme.com"]},
        ])  # fmt: skip


class SafetyTest(ReconTest):
    def test_no_other_host_is_contacted(self):
        names = ["api.acme.com", "evil.net", "acme.com.evil.net", "localhost", "169.254.169.254", "notacme.com"]
        records = {**hosts_at(DOMAIN, "www.acme.com", "api.acme.com", "evil.net", "notacme.com"), ("api.acme.com", "CNAME"): ("db.corp.internal.",), (DOMAIN, "MX"): ("5 mail.evil.net.",)}
        web = Internet(names, records, {DOMAIN: Response(302, [("Location", "https://evil.net/")])})
        result = self.run_on(web)
        for scheme, host, port, path, _ in web.asked:
            self.assertTrue(host in SERVICES or host == DOMAIN or host.endswith(".acme.com"), host)
            self.assertIn((scheme, port), (("https", 443), ("http", 80)))
            if host not in SERVICES:
                self.assertIn(path, ("/", "/.well-known/security.txt"))
        self.assertEqual({name for name, _ in web.queries if not name.endswith("acme.com") or name == "notacme.com"}, set())
        self.assertEqual(web.visited, [DOMAIN, "www.acme.com", "api.acme.com"])
        self.assertEqual(self.host(result, "api.acme.com")["cname"], "db.corp.internal")
        self.assertEqual([row["service"] for row in result["requests"] if "service" in row], ["crt.sh", "cloudflare-dns.com"])
        self.assertNotIn("dns-query", json.dumps(result))

    def test_hostile_content(self):
        records = {
            **hosts_at(DOMAIN), (DOMAIN, "TXT"): ("a\u202eb\x00c", "x" * 1_000_000), ("www.acme.com", "CNAME"): ("<script>alert(1)</script>.",),
            (DOMAIN, "MX"): ("10 <img>.", "x mx.acme.com."), (DOMAIN, "NS"): ("a" * 300 + ".com.",),
        }  # fmt: skip
        web = Internet(["<script>.acme.com", "a\u202e.acme.com", "b\x00.acme.com", "&type=ANY.acme.com"], records)
        result = self.run_on(web, resolver=web.resolve)
        self.assertEqual([host["name"] for host in result["hosts"]], [DOMAIN])
        self.assertNotRegex(json.dumps(result, ensure_ascii=False), "<script|<img|[\x00\u202e]")
        self.assertEqual({row["value"]: len(row["value"]) for row in result["dns"] if row["type"] == "TXT"}, {"a b c": 5, "x" * 499 + "\u2026": 500})
        self.assertIn("4 malformed DNS record(s) were dropped", result["errors"])

    def test_large_dns_answer(self):
        web = Internet(records={(DOMAIN, "TXT"): ("x" * recon.MAX_DNS_BODY,)})
        self.assertIn("1 DNS look-up(s) failed: the answer is larger than 256 KB", self.run_on(web)["errors"])

    def test_deadline_during_dns(self):
        web = Internet([f"h{number}.acme.com" for number in range(50)], hosts_at(DOMAIN))

        def slow(name, kind, timeout):
            self.clock.now += 5
            return web.resolve(name, kind, timeout)

        with mock.patch.object(recon, "DEADLINE", 100):
            result = self.run_on(web, resolver=slow)
        self.assertLessEqual(len(web.queries), 20)
        self.assertEqual(web.visited, [])
        self.assertTrue(any("DNS look-up(s) were not made, because the limit is 100 seconds" in error for error in result["errors"]))
        self.assertIn("1 host(s) were not checked, because the limit is 100 seconds", result["errors"])

    def test_deadline_during_web_checks(self):
        names = [f"h{number}.acme.com" for number in range(9)]
        web = Internet(names, hosts_at(*names))
        start = self.clock.now

        def slow(scheme, host, *rest):
            self.clock.now += 0 if host in SERVICES else 40
            return web(scheme, host, *rest)

        result = self.run_on(slow)
        self.assertLessEqual(self.clock.now - start, 600 + 3 * 40)
        self.assertLess(len(web.visited), 9)
        self.assertIn(f"{9 - len(web.visited)} host(s) were not checked, because the limit is 600 seconds", result["errors"])

    def test_progress(self):
        lines = []
        self.run_on(Internet(records=hosts_at(DOMAIN)), on_progress=lines.append)
        self.assertEqual(lines, ["Asking crt.sh for certificates of acme.com", "Looking up the DNS records of acme.com", "Looking up the addresses of 2 host(s)", "Checking https://acme.com/ (1 of 1)"])


class SummaryTest(ReconTest):
    def test_numbers(self):
        records = {**hosts_at(DOMAIN, "api.acme.com"), (DOMAIN, "TXT"): (SPF,), (DOMAIN, "NS"): ("ada.ns.cloudflare.com.",), ("_dmarc.acme.com", "TXT"): (DMARC,)}
        result = self.run_on(Internet(["api.acme.com", "old.acme.com"], records, {"api.acme.com": TimeoutError()}))
        summary = summarise_recon(result)
        found = [finding["severity"] for host in result["hosts"] if host["web_check"] for finding in host["web_check"]["findings"]]
        self.assertTrue(found)
        self.assertEqual(summary, {
            "hosts": 3,
            "by_status": {"responding": 1, "dns-only": 1, "certificate-only": 1},
            "by_category": {"web-application": 1, "api": 1, "mail": 0, "supporting-service": 0, "unknown": 1},
            "hosts_with_findings": 1,
            "findings": {severity: found.count(severity) for severity in ("critical", "major", "minor")},
            "dns_records": 5,
            "providers": [{"name": "Cloudflare", "hosts": 0, "share": 0.0}],
            "email": {"grade": "B", "controls": {"spf": "pass", "dkim": "warn", "dmarc": "pass"}},
        })  # fmt: skip


class ServiceTest(unittest.TestCase):
    """The transport for the services, over a real connection to 127.0.0.1."""

    def test_request(self):
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, dict(self.headers)))
                self.send_response_only(302 if self.path == "/away" else 200)
                self.send_header("Location", "/other")
                self.end_headers()
                with contextlib.suppress(OSError):
                    self.wfile.write(b"x" * 5000)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        service = recon._Service("application/dns-json", 1000)
        response = service("http", "127.0.0.1", server.server_port, "/dns-query?name=a", 5)
        self.assertEqual((response.status, len(response.body), response.truncated), (200, 1001, True))
        self.assertEqual(service("http", "127.0.0.1", server.server_port, "/away", 5).status, 302)
        self.assertEqual([path for path, _ in seen], ["/dns-query?name=a", "/away"])
        self.assertEqual(seen[0][1], {"Host": f"127.0.0.1:{server.server_port}", "Accept-Encoding": "identity", "User-Agent": dast.USER_AGENT, "Accept": "application/dns-json"})


    def test_the_bytes_before_the_body_have_a_limit(self):
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def answer():
            with contextlib.suppress(OSError), listener.accept()[0] as connection:
                connection.recv(65536)
                while True:
                    connection.sendall(b"HTTP/1.1 100 Continue\r\nX: " + b"a" * 60_000 + b"\r\n\r\n")

        threading.Thread(target=answer, daemon=True).start()
        with self.assertRaisesRegex(OSError, "the headers are larger than 256 KB"):
            recon._Service("text/plain", 1000)("http", "127.0.0.1", listener.getsockname()[1], "/", 2)

    def test_a_failed_look_up_is_repeated_in_a_run(self):
        """One moment without a network does not end a run of up to ten minutes."""
        asked = []

        def fail(host, *_, **__):
            asked.append(host)
            raise socket.gaierror(11001, "no such host")

        service = recon._Service("application/dns-json", 1000)
        with mock.patch.object(socket, "getaddrinfo", fail):
            for _ in range(2):
                with self.assertRaises(socket.gaierror):
                    service("https", "cloudflare-dns.com", 443, "/", 1)
        self.assertEqual(len(asked), 2)


class SourceTest(unittest.TestCase):
    def setUp(self):
        with open(recon.__file__, encoding="utf-8") as file:
            self.source = file.read()

    def test_python_3_11(self):
        ast.parse(self.source, feature_version=(3, 11))

    def test_get_is_the_only_method(self):
        self.assertEqual(re.findall(r"\b(?:POST|PUT|DELETE|PATCH|OPTIONS|TRACE|HEAD|CONNECT)\b", self.source), [])
        self.assertEqual(re.findall(r"\.request\(([^,]+),", self.source), ['"GET"'])
        self.assertNotRegex(self.source, r"urlopen|putrequest|import (?:socket|subprocess)")


if __name__ == "__main__":
    unittest.main()
