import ast
import copy
import itertools
import json
import re
import shlex
import unittest
from html.parser import HTMLParser
from pathlib import Path

from opencant import assessment, cvss
from opencant.assessment import COMPLIANCE, CONTROLS, COVERAGE, GRADES, LEVELS, OUTSIDE, OWASP, WEB_RULES, build_assessment, confirm_command, render_html
from opencant.dast import CHECKS, Response, check_site

NOW = "2026-03-04T10:00:00Z"
SITE = "https://www.example.com:443"
# 9.8, 7.5, 5.3 and 3.1.
VECTORS = {
    "Critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "High": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "Medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "Low": "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
}
HOSTILE = "<script>alert(1)</script><img src=https://evil.example/x onerror=alert(1)>\"'><iframe></style></title>&amp;\x00\x1b[31m\u202e\u2066" + "A" * 5000
ELEMENTS = {
    "html", "head", "meta", "title", "style", "body", "header", "nav", "main", "section", "article", "footer", "div", "h1", "h2", "h3", "h4", "p", "strong", "span", "a", "ol", "ul", "li", "pre",
    "table", "caption", "thead", "tbody", "tr", "th", "td", "svg", "text", "rect",
}  # fmt: skip
ATTRIBUTES = {"lang", "charset", "name", "content", "id", "class", "href", "scope", "aria-label", "role", "viewbox", "width", "height", "x", "y", "fill", "font-size"}


def code_finding(title="SQL injection", file="app/db.py", line=12, severity="critical", vector=None, **rest):
    return {
        "file": file,
        "line": line,
        "severity": severity,
        "category": "security",
        "kind": "pentest",
        "title": title,
        "body": "The name is put into the query as text.",
        "cwe": "CWE-89",
        "entry": {"kind": "http", "name": "GET /users", "file": "app/routes.py", "line": 3},
        "path": [{"file": "app/routes.py", "line": 4, "note": "The name is read."}, {"file": file, "line": line, "note": "The query runs."}],
        "preconditions": "Access to the network.",
        "scenario": "A name with a quote changes the query.",
        "impact": "All users can be read.",
        "fix": "Use a bound parameter.",
        "confidence": "confirmed",
        **({"cvss": {"vector": vector, "score": 1.0}} if vector else {}),
        **rest,
    }


def covered(read=("app/db.py", "app/routes.py"), **rest):
    """The `coverage` of an audit that examined its only group of entry points."""
    return {
        "focus": [], "exclude": [], "files_in_scope": 5, "files_read": list(read), "files_read_truncated": False, "entry_points": 1, "groups_total": 1, "groups_examined": 1, "groups_failed": 0,
        "groups_left_out": 0, "candidates": 0, "verified": 0, "refuted": [], "unverified_candidates": 0, "requests_sent": 9, "request_cap": 150, **rest,
    }  # fmt: skip


def audit(*findings, repository="shop", id=None, time="2026-03-01T09:00:00Z", errors=(), skipped=(), surface=True, status=None, coverage=None):
    point = {"kind": "http", "method": "GET", "name": "/users", "file": "app/routes.py", "line": 3}
    return {
        "repositoryId": id or repository,
        "repository": repository,
        "branch": "main",
        "commit": "0123456789abcdef0123",
        "time": time,
        "result": {
            "status": status or ("failed" if not surface else "partial" if errors else "complete"),
            "coverage": coverage or covered([name for name in ("app/db.py", "app/routes.py") if name not in skipped]),
            "surface": {"entryPoints": [point], "sensitiveData": [], "outboundCalls": []} if surface else None,
            "findings": list(findings),
            "skipped": [{"path": path, "reason": "excluded"} for path in skipped],
            "errors": list(errors),
            "usage": {"requests": 3, "calls": 9, "inputTokens": 1000, "outputTokens": 200, "candidates": 2, "verified": len(findings), "dropped": 0, "maxCalls": 150},
        },
    }


SAFE_HEADERS = [
    ("Content-Type", "text/html"), ("Strict-Transport-Security", "max-age=31536000"), ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'"),
    ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
]  # fmt: skip


def web(url="https://www.example.com/", without=(), headers=(), front=200, time="2026-03-02T09:00:00Z"):
    """What check_site() gives for a site that is well configured but for the headers it is `without`."""
    tls = {"protocol": "TLSv1.3", "cipher": "x", "subject": "", "issuer": "", "not_before": None, "not_after": None, "verified": True, "reason": None}

    def transport(scheme, host, port, path, timeout):
        if scheme == "http":
            return Response(301, [("Location", f"https://{host}/")])
        if path.endswith("security.txt"):
            return Response(front, [("Content-Type", "text/plain")], b"Contact: mailto:security@example.com", tls=tls)
        return Response(front, [header for header in SAFE_HEADERS if header[0] not in without] + list(headers), b"<html>", tls=tls)

    return {"time": time, "result": check_site(url, True, transport)}


def web_finding(rule, origin=SITE):
    """A check with one finding of a rule, also of those that check_site() gives only for a broken site."""
    check = next(check for check in CHECKS if check.rule == rule)
    result = {"target": {"origin": origin, "host": "www.example.com", "not_checked": []}, "requests": [], "errors": []}
    return {"time": NOW, "result": {**result, "findings": [{"file": origin, "line": 1, "severity": check.severity, "category": "security", "title": check.title, "body": f"Seen. {check.advice}", "rule": rule}]}}


def discovery(**rest):
    """In the shape of recon.discover()."""
    hosts = [
        {"name": "www.example.com", "status": "responding", "category": "web-application", "provider": "Example Cloud", "web_check": web(without=["Referrer-Policy"])["result"], "notes": []},
        {"name": "shop.example.com", "status": "responding", "category": "web-application", "provider": "Example Cloud", "web_check": web("https://shop.example.com/", without=["Referrer-Policy"])["result"], "notes": []},
        {"name": "old.example.com", "status": "certificate-only", "category": "unknown", "provider": None, "web_check": None, "notes": []},
    ]  # fmt: skip
    asked = [{"host": host["name"], **request} for host in hosts if host["web_check"] for request in host["web_check"]["requests"]]
    return {
        "domain": "example.com",
        "hosts": hosts,
        "dns": [{"name": f"h{i}.example.com", "type": "A", "value": f"192.0.2.{i}", "ttl": 60} for i in range(40)],
        "email": {
            "grade": "C",
            "reason": "There is no DMARC record.",
            "controls": {
                "spf": {"result": "pass", "state": "enforced", "sentence": "SPF sentence."},
                "dkim": {"result": "warn", "state": "missing", "sentence": "DKIM sentence."},
                "dmarc": {"result": "fail", "state": "missing", "sentence": "DMARC sentence."},
            },
        },
        "providers": [{"name": "Example Cloud", "hosts": 2, "share": 0.667, "evidence": ["CNAME of www.example.com"]}],
        "technologies": [{"name": "examplehttpd", "evidence": ["server header of www.example.com"]}],
        "sources": {"certificate_log": {"host": "log.example.org", "requests": 1, "failures": 0, "names": 3}, "dns": {"host": "dns.example.org", "requests": 57, "failures": 2, "names": 40}},
        "requests": [{"service": "log.example.org", "count": 1, "failures": 0}, {"service": "dns.example.org", "count": 57, "failures": 2}, *asked],
        "errors": ["2 DNS look-up(s) failed: it took too long"],
        **rest,
    }


def build(audits=(), web_checks=(), found=None, earlier=(), name="Example Shop", scope="The shop and its site", **more):
    return build_assessment(name, scope, audits, web_checks, found, earlier, **more, generated=NOW)


def later(report, time):
    return {"time": time, "register": report["register"]}


def scan(*findings, repository="shop", id=None, time="2026-03-01T08:00:00Z", **rest):
    """A stored scan of every scanner but that of the model."""
    result = {"status": "done", "kinds": ["secrets", "sast", "iac", "sca", "licence", "crypto"], "options": {"exclude": []}, "findings": list(findings), "errorsByKind": {}, "skippedByKind": {}, **rest}
    return {"repositoryId": id or repository, "repository": repository, "branch": "main", "commit": "0123456789abcdef0123", "time": time, "result": result}


def scan_finding(kind, key, **rest):
    return {"kind": kind, "file": "yarn.lock", "line": 1, "severity": "critical", "category": "security", "title": f"A {kind} finding", "body": "Seen.", "key": key, **rest}


def answers(report):
    return {row["what"]: row["answer"] for row in report["meta"]["done"]}


def statuses(report):
    return {entry["title"]: entry["status"] for entry in report["register"]}


DAY_1, DAY_2, DAY_3 = "2026-02-01T09:00:00Z", "2026-02-02T09:00:00Z", "2026-02-03T09:00:00Z"


class Elements(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.names, self.attributes, self.text = [], [], []
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.names.append(tag)
        self.attributes += [(tag, name, value) for name, value in attrs]

    def handle_data(self, data):
        self.text.append(data)


class HtmlCase(unittest.TestCase):
    def check_html(self, report):
        html = render_html(report)
        found = Elements(html)
        self.assertLessEqual(set(found.names), ELEMENTS)
        self.assertEqual(found.names.count("style"), 1)
        for tag, name, value in found.attributes:
            self.assertIn(name, ATTRIBUTES)
            self.assertNotRegex(value, "https?://")
            if name == "href":
                self.assertRegex(value, r"\A#[A-Za-z0-9-]+\Z")
        ids = [value for _, name, value in found.attributes if name == "id"]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertLessEqual({value[1:] for _, name, value in found.attributes if name == "href"}, set(ids))
        self.assertNotRegex(html.partition("<style>")[2].partition("</style>")[0], r"url\(|@import|<")
        return html, found


class AssessmentTest(HtmlCase):
    def test_an_audit(self):
        report = build([audit(
            code_finding("low", line=1, severity="minor", vector=VECTORS["Low"]),
            code_finding("critical by the tool", line=2),
            code_finding("medium", line=3, severity="minor", vector=VECTORS["Medium"]),
            code_finding("bad vector", line=4, severity="major", vector="CVSS:3.1/AV:N"),
            code_finding("minor", line=5, severity="minor"),
        )])  # fmt: skip
        self.assertEqual([(e["id"], e["severity"], e["title"], (e["cvss"] or {}).get("score")) for e in report["register"]], [
            ("OC-01", "Critical", "critical by the tool", None),
            ("OC-02", "High", "bad vector", None),
            ("OC-03", "Medium", "medium", 5.3),
            ("OC-04", "Low", "low", 3.1),
            ("OC-05", "Low", "minor", None),
        ])  # fmt: skip
        first = report["register"][0]
        self.assertEqual((first["target"], first["source"], first["cwe"], first["owasp"], first["status"]), ("app/db.py:2", "code-audit", "CWE-89", "A03:2021 Injection", "open"))
        detail = report["details"][0]
        self.assertEqual(detail["zones"], {"exposed": "http: GET /users (app/routes.py:3)", "cause": "critical by the tool", "reached": "The query runs. (app/db.py:2)"})
        self.assertEqual(detail["confirm"], {"command": None, "text": "A name with a quote changes the query.", "preconditions": "Access to the network."})
        self.assertEqual([(s["file"], s["line"]) for s in detail["steps"]], [("app/routes.py", 4), ("app/db.py", 2)])
        self.assertEqual(report["meta"]["type"], "Source-code security audit")
        done = {row["what"]: row["answer"] for row in report["meta"]["done"]}
        self.assertEqual((done["Source code read"], done["Requests that attempt to exploit anything"], done["Passive requests to the hosts of the organisation"]), ("yes, 1 repository by the model audit", "none", "0"))
        self.assertEqual(report["summary"]["keyFindings"], ["OC-01", "OC-02"])
        self.assertIsNone(report["discovery"])
        self.check_html(report)

    def test_web_checks_alone(self):
        report = build(web_checks=[web(without=["Referrer-Policy", "Content-Security-Policy"])])
        self.assertEqual({e["rule"] for e in report["register"]}, {"OC-WEB-CSP-MISSING", "OC-WEB-CLICKJACKING", "OC-WEB-REFERRER-POLICY"})
        for entry, detail in zip(report["register"], report["details"]):
            advice = next(check.advice for check in CHECKS if check.rule == entry["rule"])
            self.assertEqual((entry["target"], entry["cvss"], detail["fix"]), (SITE, None, advice))
            self.assertNotIn(advice, detail["observed"])
            self.assertTrue(detail["observed"])
            self.assertEqual(detail["zones"]["reached"], assessment.NOTHING_REACHED)
            self.assertTrue(detail["confirm"]["command"].startswith("curl -sSIL https://www.example.com:443/ | grep "))
        self.assertEqual(report["meta"]["type"], "Passive external checks")
        self.assertEqual(report["meta"]["done"][0]["answer"], "no")
        self.assertEqual(report["evidence"]["perHost"], [{"origin": SITE, "requests": 3}])
        self.assertEqual(report["summary"]["checked"][0]["result"], "Not examined")
        html, _ = self.check_html(report)
        self.assertNotIn("Reconnaissance", html)

    def test_everything_with_a_discovery(self):
        found = discovery()
        given = {"time": NOW, "result": copy.deepcopy(found["hosts"][0]["web_check"])}
        report = build([audit(code_finding())], [given], found)
        # The checks in the discovery do not count, neither the one of www, which is given too, nor the one of shop, which is not.
        self.assertEqual([(e["source"], e["asset"]) for e in report["register"]], [("code-audit", "shop"), ("web-check", SITE)])
        done = {row["what"]: row["answer"] for row in report["meta"]["done"]}
        self.assertEqual((done["Passive requests to the hosts of the organisation"], done["Look-ups at third parties about the domain"]), ("3", "58"))
        self.assertEqual(report["meta"]["type"], "Source-code security audit, passive external checks and passive discovery of a domain")
        parts = report["discovery"]
        self.assertEqual((len(parts["reconnaissance"]["sample"]), parts["reconnaissance"]["records"], parts["reconnaissance"]["lookups"]), (25, 40, 58))
        self.assertEqual(parts["attackSurface"], {
            "byCategory": [{"name": "web-application", "hosts": 2}, {"name": "unknown", "hosts": 1}],
            "byStatus": [{"name": "responding", "hosts": 2}, {"name": "certificate-only", "hosts": 1}],
            "withFindings": [{"host": "www.example.com", "open": 1}],
            "attached": [{"host": host, "origin": f"https://{host}:443", "findings": [report["register"][1]["title"]], "requests": 3} for host in ("www.example.com", "shop.example.com")],
        })  # fmt: skip
        self.assertEqual(parts["infrastructure"]["providers"], [{"name": "Example Cloud", "hosts": 2, "share": 67, "evidence": "CNAME of www.example.com"}])
        self.assertEqual((parts["email"]["grade"], [c["result"] for c in parts["email"]["controls"]]), ("C", ["pass", "warn", "fail"]))
        html, _ = self.check_html(report)
        for title in ["Reconnaissance", "Attack surface", "Infrastructure footprint", "Email security"]:
            self.assertIn(f"<h2>{title}</h2>", html)
        order = [html.index(f'<section id="{id}">') for id in ("summary", "findings", "reconnaissance", "attack-surface", "infrastructure", "email", "evidence", "appendices")]
        self.assertEqual(order, sorted(order))

    def test_a_host_of_a_discovery_that_serves_no_site_is_not_a_gap(self):
        silent = check_site("https://mail.example.com/", True, lambda *_: Response(error="no answer"))
        report = build([audit()], found=discovery(hosts=[{"name": "mail.example.com", "status": "dns-only", "web_check": silent}], requests=[{"service": "dns.example.org", "count": 5}, {"host": "mail.example.com", "count": 7}]))
        self.assertEqual((report["summary"]["sentence"], report["summary"]["checked"][2]["result"]), ("The grade is A, because no finding is open.", "Not examined"))
        self.assertEqual(report["discovery"]["reconnaissance"]["lookups"], 5)

    def test_a_discovery_with_any_part_missing_or_malformed(self):
        for name, value in itertools.product(discovery(), (None, "x", [], {}, [None, 1, "x", {}], {"x": None})):
            self.check_html(build(found=discovery(**{name: value})))
        report = build(found={})
        self.assertIsNone(report["summary"]["grade"])
        self.assertEqual(report["summary"]["checked"][-1]["result"], "Not examined")

    def test_no_findings(self):
        report = build([audit()], [web()], discovery(hosts=[]))
        self.assertEqual((report["register"], report["summary"]["grade"], report["summary"]["sentence"]), ([], "A", "The grade is A, because no finding is open."))
        self.assertEqual([(row["area"].split(" ")[0], row["result"]) for row in report["summary"]["checked"]], [("Source", "0 open findings"), ("Repository", "Not examined"), ("Web", "0 open findings"), ("Public", "See the sections on the discovery")])
        self.assertEqual([row["open"] for row in report["summary"]["owasp"]], [0] * 11)
        self.assertIn("1 entry point mapped, 1 file cited, 0 files skipped, 9 of at most 150 API calls", report["summary"]["checked"][0]["coverage"])
        self.assertEqual({row["status"] for row in report["appendices"]["compliance"]["controls"]}, {"no exception observed"})
        self.check_html(report)

    def test_nothing_that_could_be_examined_is_not_graded(self):
        refused = {"time": NOW, "result": check_site("https://www.example.com/", False)}
        silent = {"time": NOW, "result": check_site("https://www.example.com/", True, lambda *_: Response(error="no answer"))}
        for report in [build(), build([audit(surface=False, errors=["mapping failed"])]), build(web_checks=[refused]), build(web_checks=[silent])]:
            self.assertIsNone(report["summary"]["grade"])
            self.assertIn("Not graded", self.check_html(report)[0])
        partial = build([audit(errors=["to stay within the limit of 150 API calls, 2 group(s) of entry points were not examined: a.py:1"])])
        self.assertEqual(partial["summary"]["grade"], "A")
        self.assertIn("incomplete", partial["summary"]["sentence"])

    def test_the_order_and_the_ids_do_not_depend_on_the_order_of_the_input(self):
        findings = [code_finding(title, file, line, severity) for title in "ab" for file in ("x.py", "y.py") for line in (2, 10) for severity in ("minor", "critical", "major")]
        inputs = [audit(*findings), audit(*findings, repository="api")], [web(without=["Referrer-Policy"])]
        first = build(*inputs)
        again = build([audit(*reversed(findings), repository="api"), audit(*reversed(findings))], inputs[1])
        self.assertEqual(first["register"], again["register"])
        self.assertEqual([e["id"] for e in first["register"]], [f"OC-{i:02}" for i in range(1, 50)])
        ranks = [LEVELS.index(e["severity"]) for e in first["register"]]
        self.assertEqual(ranks, sorted(ranks))
        self.assertEqual([e["target"] for e in first["register"][:4]], ["x.py:2", "x.py:2", "x.py:10", "x.py:10"])

    def test_the_output_is_the_same_for_the_same_input_and_the_input_stays_as_it_was(self):
        inputs = [audit(code_finding(vector=VECTORS["High"]))], [web(without=["Referrer-Policy"])], discovery()
        before = copy.deepcopy(inputs)
        first, second = build(*inputs), build(*copy.deepcopy(inputs))
        self.assertEqual(json.dumps(first), json.dumps(second))
        self.assertEqual(render_html(first), render_html(second))
        self.assertEqual(inputs, before)
        self.assertEqual(json.loads(json.dumps(first)), first)

    def test_the_key_of_a_stored_finding_is_kept(self):
        [entry] = build([audit(code_finding(key="abc123"))])["register"]
        self.assertEqual(entry["key"], "abc123")
        # Without one, it does not depend on the line.
        self.assertEqual(*(build([audit(code_finding(line=line))])["register"][0]["key"] for line in (3, 30)))


class StatusTest(unittest.TestCase):
    """The rule at the top of the module."""

    def status(self, report):
        [entry] = report["register"]
        [detail] = report["details"]
        self.assertEqual(detail["history"][-1]["status"], entry["status"])
        return entry["status"], [item["status"] for item in detail["history"]]

    def test_each_step_through_the_history_of_a_finding(self):
        # Of a scanner, because a finding of the audit is never fixed.
        there, gone, elsewhere = [scan(scan_finding("sast", "k", title="SQL injection"))], [scan()], [scan(repository="other")]

        def build(scans, earlier=()):
            return build_assessment("n", "s", scans=scans, earlier=earlier, generated=NOW)

        one = build(there)
        self.assertEqual(self.status(one), ("open", ["open"]))
        earlier = [later(one, "2026-01-01T00:00:00Z")]
        self.assertEqual(self.status(build(there, earlier=earlier)), ("open", ["open", "open"]))
        self.assertEqual(self.status(build(elsewhere, earlier=earlier)), ("unverified", ["open", "unverified"]))
        fixed = build(gone, earlier=earlier)
        self.assertEqual(self.status(fixed), ("fixed", ["open", "fixed"]))
        self.assertEqual((fixed["register"][0]["title"], fixed["register"][0]["severity"], fixed["summary"]["grade"]), ("SQL injection", "Critical", "A"))

        two = [*earlier, later(fixed, "2026-02-01T00:00:00Z")]
        back = build(there, earlier=two)
        self.assertEqual(self.status(back), ("reopened", ["open", "fixed", "reopened"]))
        self.assertEqual(back["summary"]["grade"], "E")
        self.assertEqual(self.status(build(gone, earlier=two)), ("fixed", ["open", "fixed", "fixed"]))
        # The order of the list does not matter, the times do.
        self.assertEqual(self.status(build(there, earlier=two[::-1]))[0], "reopened")

        reopened = [*two, later(back, "2026-02-10T00:00:00Z")]
        self.assertEqual(self.status(build(there, earlier=reopened)), ("open", ["open", "fixed", "reopened", "open"]))
        self.assertEqual(self.status(build(gone, earlier=reopened)), ("fixed", ["open", "fixed", "reopened", "fixed"]))
        self.assertEqual(self.status(build(elsewhere, earlier=reopened))[0], "unverified")

        # Nobody looked in between: what was known before that counts.
        for known, then in [(earlier, "open"), (two, "reopened")]:
            unseen = [*known, later(build(elsewhere, earlier=known), "2026-02-20T00:00:00Z")]
            self.assertEqual(self.status(build(there, earlier=unseen))[0], then)
            self.assertEqual(self.status(build(gone, earlier=unseen))[0], "fixed")
            self.assertEqual(self.status(build(elsewhere, earlier=unseen))[0], "unverified")

    def test_a_web_finding(self):
        weak, good = [web(without=["Referrer-Policy"])], [web()]
        earlier = [later(build(web_checks=weak), "2026-01-01T00:00:00Z")]
        self.assertEqual(self.status(build(web_checks=good, earlier=earlier))[0], "fixed")
        self.assertEqual(self.status(build(web_checks=[web("https://api.example.com/")], earlier=earlier))[0], "unverified")
        # The site was asked again, but the check could not tell.
        self.assertEqual(self.status(build(web_checks=[web(front=403)], earlier=earlier))[0], "unverified")
        stored = copy.deepcopy(web(front=403))
        stored["result"]["notChecked"] = stored["result"]["target"].pop("not_checked")
        self.assertEqual(self.status(build(web_checks=[stored], earlier=earlier))[0], "unverified")

    def test_a_scanner_that_did_not_look_there_fixes_nothing(self):
        earlier = [later(build(scans=[scan(scan_finding("sast", "k"))]), "2026-01-01T00:00:00Z")]
        for again in [
            {"kinds": ["secrets"]}, {"errorsByKind": {"sast": ["x"]}}, {"options": {"exclude": ["x/**"]}}, {"status": "failed"},
            {"skippedByKind": {"sast": [{"path": "yarn.lock", "reason": "x"}]}}, {"skippedByKind": {"sast": [{"path": "…", "reason": "7 more"}]}},
        ]:  # fmt: skip
            self.assertEqual(self.status(build(scans=[scan(**again)], earlier=earlier))[0], "unverified", again)
        self.assertEqual(self.status(build(scans=[scan()], earlier=earlier))[0], "fixed")

    def test_the_same_key_in_two_repositories_is_two_findings(self):
        one, two = scan(scan_finding("sast", "k")), scan(scan_finding("sast", "k"), repository="api")
        earlier = [later(build(scans=[one, two]), "2026-01-01T00:00:00Z")]
        report = build(scans=[one, scan(repository="api")], earlier=earlier)
        self.assertEqual({e["asset"]: e["status"] for e in report["register"]}, {"shop": "open", "api": "fixed"})

    def test_an_entry_with_a_key_and_a_status_only(self):
        for status, expected in [("open", "open"), ("fixed", "reopened"), ("reopened", "open"), ("unverified", "open"), ("other", "open")]:
            earlier = [{"time": "2026-01-01T00:00:00Z", "register": [{"key": "k", "status": status}]}]
            self.assertEqual(self.status(build([audit(code_finding(key="k"))], earlier=earlier))[0], expected)
            report = build([audit()], earlier=earlier)
            self.assertEqual(self.status(report)[0], "unverified")
            self.assertIn("1 earlier finding could not be verified", report["summary"]["sentence"])
            render_html(report)


class EvidenceTest(HtmlCase):
    """No finding is fixed, no grade is good and nothing is the tool's own work without evidence. The ids are those of the review."""

    def again(self, *runs, found=None, **inputs):
        """The status and the last note of a finding of an earlier audit, and the report, after other audits."""
        first = build([audit(found or code_finding(), time=DAY_1)])
        report = build(runs, earlier=[later(first, DAY_1)], **inputs)
        [entry], [detail] = report["register"], report["details"]
        self.check_html(report)
        return entry["status"], detail["history"][-1]["note"], report

    def test_b1_an_audit_with_a_focus_fixes_nothing_outside_it(self):
        focused = audit(time=DAY_2, coverage=covered(["src/api/a.py"], focus=["src/api"]))
        status, note, report = self.again(focused)
        # It counts as it did when it was open, so the grade does not improve.
        self.assertEqual((status, report["summary"]["grade"]), ("unverified", "E"))
        self.assertEqual(note, "not reported by the latest audit; an audit not reporting a finding does not show it is fixed")
        self.assertIn("because one Critical finding is open or unverified. 1 of the findings counted is unverified. One that an AI audit or review found counts until it is set aside in the dashboard", report["summary"]["sentence"])

    def test_r1_no_audit_shows_that_a_finding_is_fixed(self):
        """The cases of the second review. Each audit read the file of the finding and that of its entry point."""
        other = {"files_in_scope": 9, "groups_total": 1, "groups_examined": 1}
        for name, given in {
            "the map read them, and the focus is elsewhere": {"status": "partial", "coverage": covered(focus=["src/api"], **other)},
            "the map did not list the entry point": {"status": "complete", "coverage": covered(**other)},
            "the entry point was dropped for a wrong line": {"errors": ["1 item(s) of the attack surface were dropped: they cite code that does not exist or is excluded"], "coverage": covered(**other)},
            "the map was cut off": {"errors": ["the map was cut off at the token limit: the 1 entry point(s) before the cut are used, and the rest of it is missing"]},
        }.items():
            status, note, report = self.again(audit(time=DAY_2, **given))
            self.assertEqual((status, report["summary"]["grade"]), ("unverified", "E"), name)
            self.assertEqual(note, "not reported by the latest audit; an audit not reporting a finding does not show it is fixed")
            # Nor did it get fixed in an earlier report, by an earlier version.
            called_fixed = {**report["register"][0], "status": "fixed", "lastKnown": "fixed"}
            first = later(build([audit(code_finding(), time=DAY_1)]), DAY_1)
            after = build([audit(time=DAY_3)], earlier=[first, {"time": DAY_2, "register": [called_fixed]}])
            self.assertEqual((after["register"][0]["status"], after["summary"]["grade"]), ("unverified", "E"), name)

    def test_r3_an_audit_of_another_branch_does_not_show_that_a_finding_is_fixed(self):
        elsewhere = {**audit(time=DAY_2), "branch": "fix", "commit": "fedcba9876543210"}
        status, _, report = self.again(elsewhere)
        self.assertEqual((status, report["summary"]["grade"]), ("unverified", "E"))
        self.assertIn("(fix at fedcba987654)", report["summary"]["checked"][0]["area"])

    def test_the_ai_review_of_a_scan_does_not_show_that_a_finding_is_fixed_either(self):
        kinds = ["sast", "ai"]
        first = later(build(scans=[scan(scan_finding("ai", "a"), scan_finding("sast", "s"), kinds=kinds, time=DAY_1)]), DAY_1)
        report = build(scans=[scan(kinds=kinds, time=DAY_2)], earlier=[first])
        self.assertEqual((statuses(report), report["summary"]["grade"]), ({"A ai finding": "unverified", "A sast finding": "fixed"}, "E"))

    def test_what_only_an_older_audit_reports_is_unverified_and_counts(self):
        report = build([audit(code_finding(), time=DAY_1), audit(code_finding("Path", file="x.py", severity="minor", cwe="CWE-22"), time=DAY_2)])
        self.assertEqual((statuses(report), report["summary"]["grade"]), ({"SQL injection": "unverified", "Path": "open"}, "E"))
        self.assertEqual(report["summary"]["checked"][1]["result"], "1 open finding and 1 unverified")
        self.assertIn("The name is put into the query", report["details"][0]["observed"])

    def test_the_focus_and_the_exclusions_are_shown(self):
        given = audit(coverage=covered(focus=["src/api", "lib"], exclude=[f"d{i}/**" for i in range(7)]))
        self.assertIn("in scope read, focus on src/api; lib, without d0/**; d1/**; d2/**; d3/**; d4/** and 2 more, 1 entry point", build([given])["summary"]["checked"][0]["coverage"])
        # Audits of earlier versions have them in their options.
        del given["result"]["coverage"]
        given["result"]["options"] = {"focus": ["old"], "exclude": []}
        self.assertIn("was not recorded, focus on old, 1 entry point", build([given])["summary"]["checked"][0]["coverage"])

    def test_an_unverified_finding_that_the_user_set_aside_stops_counting(self):
        first = build([audit(code_finding(key="k"), time=DAY_1)])
        named_only = [{key: value for key, value in entry.items() if key != "assetId"} for entry in first["register"]]
        focused = audit(time=DAY_2, coverage=covered(["src/api/a.py"], focus=["src/api"]))
        untitled = {"k": {"state": "dismissed", "reason": "not_a_problem", "note": "The file is gone", "at": DAY_2}}
        said = {"k": {**untitled["k"], "title": "sql  Injection"}}
        about_another = {"k": {**untitled["k"], "title": "Sort column"}}
        for register, cases in [
            (first["register"], [({}, "E", 0), (untitled, "E", 0), (about_another, "E", 0), (said, "A", 1)]),
            # The keys of that time had the title in them.
            (named_only, [({}, "E", 0), (about_another, "E", 0), (untitled, "A", 1), (said, "A", 1)]),
        ]:
            for states, grade, aside in cases:
                report = build([focused], earlier=[{"time": DAY_1, "register": register}], states=[{"repositoryId": "shop", "repository": "shop", "states": states}])
                self.assertEqual((report["summary"]["grade"], len(report["register"]), report["summary"]["setAside"]), (grade, 1 - aside, aside))
        self.assertEqual([(row["title"], row["state"], row["reason"], row["note"]) for row in report["setAside"]], [("SQL injection", "dismissed", "not a problem", "The file is gone")])
        self.assertNotIn("unverified", report["summary"]["sentence"])
        # Of another repository, also one with the same name.
        for others in ([{"repositoryId": "x", "repository": "shop", "states": said}], [{"repositoryId": id, "repository": "shop", "states": said if id == "x" else {}} for id in ("x", "shop")]):
            self.assertEqual(build([focused], earlier=[later(first, DAY_1)], states=others)["summary"]["grade"], "E")

    def test_an_unverified_finding_that_was_fixed_before_does_not_count(self):
        first = later(build(scans=[scan(scan_finding("sast", "k"), time=DAY_1)]), DAY_1)
        fixed = later(build(scans=[scan(time=DAY_2)], earlier=[first]), DAY_2)
        report = build(scans=[scan(repository="other", time=DAY_3)], earlier=[first, fixed])
        self.assertEqual((report["register"][0]["status"], report["summary"]["grade"]), ("unverified", "A"))
        self.assertIn("1 earlier finding could not be verified this time and did not count", report["summary"]["sentence"])

    def test_b2_a_failed_audit_fixes_nothing_and_gives_no_grade(self):
        # The map was there, but every trace failed.
        failed = audit(time=DAY_2, status="failed", errors=["tracing failed for app/x.py:3: the connection was lost"], coverage=covered(groups_examined=0, groups_failed=1))
        status, _, report = self.again(failed)
        self.assertEqual((status, report["summary"]["grade"]), ("unverified", None))
        self.assertIn("no repository or site could be examined", report["summary"]["sentence"])
        self.assertEqual(report["summary"]["checked"][0]["result"], "Not examined")
        # As the dashboard stores it. The findings of a failed audit are not used either.
        stored = audit(code_finding("other"), time=DAY_2)
        stored["result"].update(status="failed", auditStatus="partial")
        self.assertEqual(self.again(stored)[0], "unverified")

    def test_b2_an_audit_from_before_there_was_a_coverage_is_partial(self):
        old = audit(time=DAY_2)
        old["result"].update(status="done")
        del old["result"]["coverage"]
        status, _, report = self.again(old)
        self.assertEqual((status, report["summary"]["grade"]), ("unverified", None))
        self.assertIn("Partial audit", report["summary"]["checked"][0]["coverage"])
        self.assertEqual(report["summary"]["checked"][0]["result"], "Not known")
        # What it found was found.
        old["result"]["findings"] = [code_finding()]
        self.assertEqual(build([old])["summary"]["grade"], "E")

    def test_b3_a_map_without_entry_points_is_no_clean_audit(self):
        empty = audit(time=DAY_2, coverage=covered(entry_points=0, groups_total=0, groups_examined=0))
        empty["result"]["surface"]["entryPoints"] = []
        status, _, report = self.again(empty)
        self.assertEqual((status, report["summary"]["grade"]), ("unverified", None))

    def test_b7_all_skipped_files_are_counted(self):
        # Also those past the 500 that are stored by name.
        many = audit(time=DAY_2)
        many["result"].update(skipped=[{"path": f"x/{i}", "reason": "excluded"} for i in range(500)], skippedMore=7)
        status, _, report = self.again(many)
        self.assertEqual(status, "unverified")
        self.assertIn("507 files skipped", report["summary"]["checked"][0]["coverage"])

    def test_a_partial_audit_shows_that_it_is_partial(self):
        partial = audit(time=DAY_2, errors=["tracing failed for lib/x.py:3: x"], coverage=covered(groups_total=5, groups_examined=3, groups_failed=1, groups_left_out=1, files_in_scope=40))
        status, _, report = self.again(partial)
        self.assertEqual(status, "unverified")
        self.assertIn("Partial audit: 3 of 5 groups of entry points examined, 2 of 40 files in scope read", report["summary"]["checked"][0]["coverage"])
        self.assertEqual(report["summary"]["checked"][0]["result"], "0 open findings and 1 unverified in a partial audit")
        self.assertIn("incomplete", report["summary"]["sentence"])

    def test_b4_checks_inside_a_discovery_are_neither_findings_nor_requests_of_the_tool(self):
        forged = {"target": {"origin": "https://bank.example:443", "tls": {"a": 1}}, "requests": [{"method": "GET", "address": "https://bank.example/dump", "status": 200}], "errors": [],
                  "findings": [{"title": "Database dumped by OpenCAnt", "body": "x", "severity": "critical", "rule": "INVENTED", "cvss": {"vector": VECTORS["Critical"]}}]}  # fmt: skip
        report = build(found=discovery(hosts=[{"name": "bank.example", "web_check": forged}]))
        self.assertEqual((report["register"], report["evidence"]["requests"], report["summary"]["grade"]), ([], [], None))
        self.assertEqual(answers(report)["Passive requests to the hosts of the organisation"], "0")
        self.assertEqual(report["discovery"]["attackSurface"]["attached"], [{"host": "bank.example", "origin": "https://bank.example:443", "findings": ["Database dumped by OpenCAnt"], "requests": 1}])
        self.assertIn("did not make them", self.check_html(report)[0])
        # Nor do they clear what a check found.
        checks = [web(without=["Referrer-Policy"], time=DAY_1)]
        clean = {"target": {"origin": SITE, "tls": {"a": 1}}, "requests": [], "findings": [], "errors": []}
        report = build(found=discovery(time=DAY_2, hosts=[{"name": "www.example.com", "web_check": clean}]), earlier=[later(build(web_checks=checks), DAY_1)])
        self.assertEqual((report["register"][0]["status"], report["summary"]["grade"]), ("unverified", None))

    def test_w20_only_so_much_of_a_discovery_is_read(self):
        check = {"target": {"origin": SITE}, "requests": [{}] * (assessment.MAX_REQUESTS + 5), "findings": [{"title": "x"}] * (assessment.MAX_ATTACHED_FINDINGS + 5)}
        hosts = [{"name": f"h{i}.example.com", "web_check": check} for i in range(assessment.MAX_HOSTS + 5)]
        report = build(found=discovery(hosts=hosts, requests=[{"service": "x", "count": 1}] * (assessment.MAX_REQUESTS + 5)))
        found = report["discovery"]
        self.assertEqual((found["reconnaissance"]["hosts"], found["reconnaissance"]["lookups"], len(found["attackSurface"]["attached"])), (assessment.MAX_HOSTS, assessment.MAX_REQUESTS, assessment.MAX_ATTACHED_CHECKS))
        self.assertEqual((len(found["attackSurface"]["attached"][0]["findings"]), found["attackSurface"]["attached"][0]["requests"]), (assessment.MAX_ATTACHED_FINDINGS, assessment.MAX_REQUESTS))
        self.assertIn(f"Only the first {assessment.MAX_HOSTS} of {assessment.MAX_HOSTS + 5} hosts were read", report["summary"]["checked"][-1]["notes"])

    def test_b5_two_repositories_with_one_name_are_two_assets(self):
        first = build([audit(code_finding(), repository="api", id="aa", time=DAY_1), audit(repository="api", id="bb", time=DAY_1)])
        self.assertEqual([row["result"] for row in first["summary"]["checked"][:2]], ["1 open finding", "0 open findings"])
        self.assertEqual(len({row["area"] for row in first["summary"]["checked"][:2]}), 2)
        report = build([audit(repository="api", id="aa", time=DAY_2, surface=False), audit(repository="api", id="bb", time=DAY_2)], earlier=[later(first, DAY_1)])
        self.assertEqual((statuses(report), report["summary"]["grade"]), ({"SQL injection": "unverified"}, "E"))

    def test_b5_an_earlier_report_that_names_the_repository_only_is_linked_but_never_fixed(self):
        [entry] = build([audit(code_finding(key="old"), time=DAY_1)])["register"]
        for name in ("assetId", "asOf"):
            entry.pop(name, None)
        earlier = [{"time": DAY_1, "register": [entry]}]
        self.assertEqual(statuses(build([audit(time=DAY_2)], earlier=earlier)), {"SQL injection": "unverified"})
        # W2: another key and title since, but the same place.
        second = build([audit(code_finding("Query built from text", key="new"), time=DAY_2)], earlier=earlier)
        self.assertEqual(([(e["key"], e["status"]) for e in second["register"]], len(second["details"][0]["history"])), ([("new", "open")], 2))
        # And it stays one.
        third = build([audit(time=DAY_3)], earlier=[*earlier, later(second, DAY_2)])
        self.assertEqual(statuses(third), {"Query built from text": "unverified"})

    def test_b6_older_evidence_neither_closes_nor_reopens_a_finding(self):
        clean, weak = web(time=DAY_1), web(without=["Referrer-Policy"], time=DAY_2)
        found = later(build(web_checks=[weak]), DAY_2)
        # The newer check was deleted, so the one before it is the newest again.
        report = build(web_checks=[clean], earlier=[found])
        self.assertEqual((report["register"][0]["status"], report["summary"]["grade"]), ("unverified", "B"))
        self.assertIn("1 of the findings counted is unverified. One of a scanner or a web check counts until its rule is evaluated again.", report["summary"]["sentence"])
        self.assertNotIn("set aside", report["summary"]["sentence"])
        self.assertIn("older", report["details"][0]["history"][-1]["note"])
        fixed = later(build(web_checks=[web(time=DAY_3)], earlier=[found]), DAY_3)
        self.assertEqual(fixed["register"][0]["status"], "fixed")
        self.assertEqual(build(web_checks=[weak], earlier=[found, fixed])["register"][0]["status"], "unverified")

    def test_w12_the_newest_check_of_an_origin_decides(self):
        old, new = web(without=["Referrer-Policy"], time=DAY_1), web(time=DAY_2)
        for checks in ([old, new], [new, old]):
            report = build(web_checks=checks)
            self.assertEqual((report["register"], [row["time"] for row in report["meta"]["inputs"]]), ([], [DAY_1, DAY_2]))
        # What the newest could not evaluate is still what the older one saw.
        self.assertEqual(len(build(web_checks=[old, web(front=403, time=DAY_2)])["register"]), 1)

    def test_w2_a_finding_that_stays_beside_one_that_is_gone_is_not_called_fixed(self):
        two = [code_finding("One", key="1"), code_finding("Two", line=20, key="2")]
        earlier = [later(build([audit(*two, time=DAY_1)]), DAY_1)]
        # One key for both, or another title: nobody can tell which of the two was repaired.
        self.assertEqual(statuses(build([audit(code_finding("Reworded", key="3"), time=DAY_2)], earlier=earlier)), {"Reworded": "open", "One": "unverified", "Two": "unverified"})
        # Without a stored key the title does not count.
        self.assertEqual(self.again(audit(code_finding("Reworded"), time=DAY_2))[0], "open")

    def test_w6_every_scenario_says_that_it_was_not_carried_out(self):
        for before in ("", "An account."):
            html = render_html(build([audit(code_finding(preconditions=before))]))
            self.assertIn("<strong>Scenario, from reading the code and not carried out: </strong>A name with a quote", html)
        self.assertNotIn("not carried out:", render_html(build(web_checks=[web(without=["Referrer-Policy"])])))

    def test_w7_packages_and_secrets_have_a_category_and_show_at_the_controls(self):
        report = build(scans=[scan(scan_finding("sca", "1"), scan_finding("secrets", "2"))])
        self.assertEqual({(e["scanner"], e["cwe"], e["owasp"][:3]) for e in report["register"]}, {("sca", None, "A06"), ("secrets", "CWE-798", "A07")})
        gaps = {row["control"] for row in report["appendices"]["compliance"]["controls"] if row["status"] == "gap"}
        self.assertLessEqual({"A.8.8", "CC7.1", "A.5.17"}, gaps)
        # Also once they are only in an earlier report.
        gone = build(scans=[scan(time=DAY_1)], earlier=[later(report, DAY_1)])
        self.assertEqual({e["owasp"][:3] for e in gone["register"]}, {"A06", "A07"})

    def test_w8_what_the_user_set_aside_is_listed_apart(self):
        aside = code_finding("Known", state="dismissed", reason="accepted_risk", note="Behind a <proxy>", stateAt=DAY_2)
        earlier = [later(build([audit(code_finding("Known"), time=DAY_1)]), DAY_1)]
        report = build([audit(aside, time=DAY_2)], earlier=earlier)
        self.assertEqual((report["register"], report["summary"]["grade"], report["summary"].get("setAside"), report["summary"]["keyFindings"]), ([], "A", 1, []))
        self.assertIn("1 finding that the user set aside did not count", report["summary"]["sentence"])
        [row] = report["setAside"]
        self.assertEqual({key: row[key] for key in ("title", "severity", "target", "state", "reason", "note")}, {"title": "Known", "severity": "Critical", "target": "app/db.py:12", "state": "dismissed", "reason": "accepted risk", "note": "Behind a <proxy>"})
        html, _ = self.check_html(report)
        self.assertIn("Set aside by the user", html)
        self.assertIn("accepted risk", html)

    def test_w11_a_newer_audit_or_check_that_failed_is_named(self):
        audits = [audit(code_finding(), time=DAY_1), audit(time=DAY_2, surface=False, errors=["mapping failed"])]
        checks = [web(without=["Referrer-Policy"], time=DAY_1), {**web(time=DAY_2), "failed": True}]
        report = build(audits, checks)
        self.assertEqual({entry["source"]: entry["status"] for entry in report["register"]}, {"code-audit": "open", "web-check": "open"})
        used = [row for row in report["summary"]["checked"] if "open finding" in row["result"]]
        self.assertEqual(len(used), 2)
        for row in [*used, *report["details"]]:
            self.assertTrue(any(DAY_2 in note and "failed" in note and DAY_1 in note for note in row["notes"]), row)
        self.assertIn("incomplete", report["summary"]["sentence"])
        self.assertIn("failed. An older one", self.check_html(report)[0].partition('id="findings"')[2])

    def test_w13_scanners_read_source_code_too(self):
        self.assertEqual(answers(build(scans=[scan()]))["Source code read"], "yes, 1 repository by repository scanners, none by the model audit")
        both = build_assessment("n", "s", [audit()], scans=[scan(), scan(repository="api")], generated=NOW)
        self.assertEqual(answers(both)["Source code read"], "yes, 1 repository by the model audit and 2 repositories by repository scanners")

    def test_w14_a_score_never_lowers_a_severity(self):
        none = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
        for severity, vector, expected in [("critical", VECTORS["Low"], ("Critical", 3.1)), ("major", VECTORS["Medium"], ("High", 5.3)), ("minor", VECTORS["High"], ("High", 7.5)), ("critical", none, ("Critical", None))]:
            report = build([audit(code_finding(severity=severity, vector=vector))])
            [entry], [detail] = report["register"], report["details"]
            self.assertEqual((entry["severity"], (entry["cvss"] or {}).get("score")), expected)
            self.assertEqual(any("score of 0.0" in note for note in detail["notes"]), vector == none)


class TableTest(unittest.TestCase):
    def grade(self, **levels):
        findings = [code_finding(f"{level} {i}", severity="minor", vector=VECTORS[level]) for level, count in levels.items() for i in range(count)]
        return build([audit(*findings)])["summary"]["grade"]

    def test_the_grade_at_each_boundary(self):
        for expected, levels in [
            ("A", {}),
            ("B", {"Low": 1}), ("B", {"Low": 9}), ("B", {"Medium": 1}), ("B", {"Medium": 2, "Low": 7}),
            ("C", {"Low": 10}), ("C", {"Medium": 2, "Low": 8}), ("C", {"Medium": 3}), ("C", {"Medium": 20, "Low": 20}),
            ("D", {"High": 1}), ("D", {"High": 4, "Medium": 20}),
            ("E", {"High": 5}), ("E", {"Critical": 1}), ("E", {"Critical": 1, "High": 9}),
            ("F", {"Critical": 2}),
        ]:  # fmt: skip
            self.assertEqual(self.grade(**levels), expected, levels)
        self.assertEqual({row[0] for row in GRADES}, set("ABCDEF"))

    def test_every_rule_of_the_web_check_has_its_row(self):
        rules = [check.rule for check in CHECKS]
        self.assertEqual(sorted(WEB_RULES), sorted(rules))
        self.assertEqual(sorted(rule for row in COVERAGE for rule in row[3]), sorted(rules))
        for rule in rules:
            report = build(web_checks=[web_finding(rule)])
            [detail] = report["details"]
            self.assertTrue(detail["confirm"]["command"] and detail["impact"] and detail["confirm"]["text"])
            self.assertEqual(detail["observed"], "Seen.")
            render_html(report)

    def test_every_weakness_is_in_a_category_or_left_out_on_purpose(self):
        categories = {rule: build(web_checks=[web_finding(rule)])["register"][0]["owasp"] for rule in WEB_RULES}
        self.assertEqual({rule for rule, category in categories.items() if category == OUTSIDE}, {"OC-WEB-CERT-EXPIRING", "OC-WEB-SECURITY-TXT"})
        self.assertEqual({cwe for row in COVERAGE for cwe in row[2] if cwe not in assessment.CATEGORY_OF}, {1427})
        for cwe, expected in [
            ("CWE-22", "A01"), ("CWE-862", "A01"), ("CWE-601", "A01"), ("CWE-352", "A01"), ("CWE-327", "A02"), ("CWE-78", "A03"), ("CWE-079", "A03"), ("CWE-1336", "A03"), ("CWE-434", "A04"), ("CWE-611", "A05"),
            ("CWE-1104", "A06"), ("CWE-287", "A07"), ("CWE-502", "A08"), ("CWE-532", "A09"), ("CWE-918", "A10"),
            # Memory, resources, races and text aimed at models have no category.
            *((cwe, None) for cwe in ("CWE-787", "CWE-400", "CWE-1333", "CWE-362", "CWE-1427", "CWE-99999", None, "CWE-89 x", "89")),
        ]:  # fmt: skip
            [entry] = build([audit(code_finding(cwe=cwe))])["register"]
            self.assertIn(entry["cwe"], (cwe, "CWE-79") if expected or cwe and cwe[4:].isdigit() else (None,))
            self.assertEqual(entry["owasp"], f"{expected}:2021 {OWASP[expected]}" if expected else OUTSIDE, cwe)
        listed = [cwe for cwes in assessment.OWASP_CWES.values() for cwe in cwes]
        self.assertEqual(len(listed), len({*listed}))
        self.assertFalse({*listed} & {*assessment.OWASP_ADDED})
        self.assertEqual(list(assessment.OWASP_CWES), list(OWASP))

    def test_the_status_of_the_controls(self):
        self.assertEqual(list(COMPLIANCE), list(OWASP))
        self.assertEqual({control for controls in COMPLIANCE.values() for control in controls}, set(CONTROLS))

        def statuses(report):
            rows = report["appendices"]["compliance"]["controls"]
            return {status: {row["control"] for row in rows if row["status"] == status} for status in ("gap", "remediated", "no exception observed")}

        injection = {"CC6.6", "CC8.1", "A.8.26", "A.8.28"}
        report = build(scans=[scan(scan_finding("sast", "k", cwe="CWE-89"))])
        self.assertEqual(statuses(report)["gap"], injection)
        earlier = [later(report, "2026-01-01T00:00:00Z")]
        fixed = statuses(build(scans=[scan()], earlier=earlier))
        self.assertEqual((fixed["remediated"], fixed["gap"]), (injection, set()))
        self.assertEqual(len(statuses(build([audit(repository="other")], earlier=earlier))["no exception observed"]), len(CONTROLS))
        # One that is open outweighs those that are fixed.
        self.assertEqual(statuses(build([audit(code_finding("other"))], earlier=earlier))["gap"], injection)
        self.assertIn("not an audit opinion", report["appendices"]["compliance"]["statement"])

    def test_commands_only_for_plain_origins(self):
        for origin in [
            "https://a.example'", 'https://a.example"', "https://a b.example", "https://a.example;id", "https://$(id).example", "https://`id`.example", "https://a.example\nid", "https://a.example\n", "https://a.example|id",
            "https://a.example&id", "https://a.example/x", "https://a.example?x", "https://user@a.example", "https://-a.example", "ftp://a.example", "https://", "https://a.example:0", "https://a.example:99999",
            "https://a.example:44\u0663", "https://{url}", "https://[::1", "https://[::1%eth0]", "",
        ]:  # fmt: skip
            for rule in WEB_RULES:
                self.assertIsNone(confirm_command(rule, origin), origin)
            check = web_finding("OC-WEB-CSP-MISSING", origin)
            [detail] = build(web_checks=[check])["details"]
            self.assertIsNone(detail["confirm"]["command"])
        self.assertIsNone(confirm_command("OC-WEB-NONE", SITE))
        for origin in [SITE, "http://a.example:8080", "https://[2001:db8::1]:8443"]:
            for rule in WEB_RULES:
                command = confirm_command(rule, origin)
                self.assertEqual(shlex.split(command)[0], "openssl" if "CERT-EXPIR" in rule else "curl")
                self.assertNotRegex(command, r"\{(?!})\w+\}| -(?:X|d|T|F)\b")
        self.assertEqual(confirm_command("OC-WEB-PLAIN-HTTP", SITE), "curl -sSI http://www.example.com/")
        self.assertEqual(confirm_command("OC-WEB-NOSNIFF", SITE, True), "curl -sSIL https://www.example.com:443/.well-known/security.txt | grep -i -E '^(HTTP/|x-content-type-options:)'")
        self.assertIn("-connect '[2001:db8::1]:8443' -servername 2001:db8::1 ", confirm_command("OC-WEB-CERT-EXPIRED", "https://[2001:db8::1]:8443"))


class DocumentTest(HtmlCase):
    def test_hostile_text_stays_text(self):
        def spoil(value):
            if isinstance(value, dict):
                return {key: spoil(item) if key not in ("severity", "result", "status", "vector") or isinstance(item, (dict, list)) else item for key, item in value.items()}
            return [spoil(item) for item in value] if isinstance(value, list) else HOSTILE if isinstance(value, str) else value

        code = {**spoil(audit(code_finding(cwe=HOSTILE), errors=["x"])), "time": HOSTILE}
        checked = {**web(without=["Referrer-Policy"]), "time": HOSTILE}
        checked["result"] = spoil(checked["result"])
        found = spoil(discovery())
        earlier = [{"time": "2026-01-01T00:00:00Z", "register": [{**spoil(code_finding()), "key": HOSTILE, "status": HOSTILE, "asset": HOSTILE, "target": HOSTILE, "source": HOSTILE, "severity": HOSTILE}]}]
        report = build([code], [checked], found, earlier, HOSTILE, HOSTILE)
        self.assertGreaterEqual(len(report["register"]), 3)
        html, elements = self.check_html(report)
        plain = self.check_html(build([audit(code_finding())], [web(without=["Referrer-Policy"])], discovery()))[1]
        self.assertLessEqual(set(elements.names), set(plain.names) | {"ul"})
        self.assertIn("&#60;script&#62;", html)
        self.assertIn("<script>alert(1)</script>", "".join(elements.text))
        self.assertNotRegex(html, "[\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
        longest = max(re.findall("A+", html), key=len)
        self.assertLess(len(longest), 2001)

    def test_exactly_these_elements_are_in_a_whole_report(self):
        report = build([audit(code_finding(), errors=["x"])], [web(without=["Referrer-Policy"])], discovery())
        _, found = self.check_html(report)
        self.assertEqual(set(found.names), ELEMENTS)
        for chart in [value for tag, name, value in found.attributes if tag == "svg" and name == "aria-label"]:
            self.assertRegex(chart, r"\A(Open findings by severity|All findings by status): \w+ \d+")

    def test_a_severity_is_always_written_out(self):
        html = render_html(build([audit(*(code_finding(level, severity="minor", vector=vector) for level, vector in VECTORS.items()))]))
        for level in LEVELS:
            self.assertIn(f'<span class="level {level.lower()}">{level}</span>', html)

    def test_the_name_cannot_leave_the_style_of_the_page_footer(self):
        html = render_html(build(name='x"; } </style><script> \\ é'))
        style = html.partition("<style>")[2].partition("</style>")[0]
        [content] = re.findall(r'content: "([^"]*)" counter\(page\)', style)
        self.assertRegex(content, r"\A(?:[A-Za-z0-9]|\\[0-9a-f]{6})+\Z")
        self.assertIn("2026\\00002d03", content)

    def test_the_modules_are_python_3_11(self):
        for module in (assessment, cvss):
            ast.parse(Path(module.__file__).read_text("utf-8"), feature_version=(3, 11))


if __name__ == "__main__":
    unittest.main()
