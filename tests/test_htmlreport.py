import unittest
from html.parser import HTMLParser

from openaunt.htmlreport import scan_report

BAD = "<script>alert(1)</script><img src=x onerror=y>\"'&\u202e"


def finding(**more):
    return {"kind": "sast", "key": "0" * 16, "file": "a.py", "line": 3, "severity": "major", "category": "security", "title": "t", "body": "b", **more}


def scan(findings=(), **more):
    return {"findings": list(findings), "errorsByKind": {}, "skippedByKind": {}, "facts": {"healthyPackages": 1}, **more}


class Tags(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.tags, self.attributes = set(), set()
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        self.tags.add(tag)
        self.attributes |= {name for name, _ in attrs}


class HtmlReportTest(unittest.TestCase):
    def test_everything_is_escaped_and_nothing_is_loaded(self):
        hostile = finding(file=BAD, title=BAD, body=BAD, rule=BAD, cwe=BAD, confidence=BAD, trace=[{"file": BAD, "line": 1, "what": BAD}], kind=BAD, baseline="notCompared")
        baseline = {"new": 0, "existing": 0, "notCompared": 1, "fixed": [{"key": "0", "kind": BAD, "file": BAD, "title": BAD}], "notices": [BAD]}
        page = scan_report(scan([hostile], errorsByKind={BAD: [BAD]}, skippedByKind={BAD: [{"path": BAD, "reason": BAD}]}, baseline=baseline), BAD, BAD, [BAD])
        tags = Tags(page)
        self.assertEqual(tags.tags & {"script", "img", "link", "a", "iframe"}, set())
        self.assertLessEqual(tags.attributes, {"lang", "charset", "http-equiv", "content", "name", "class"})
        self.assertNotIn("\u202e", page)
        self.assertNotIn("http", page.replace("http-equiv", ""))
        self.assertIn("@media print", page)

    def test_it_says_what_was_not_checked(self):
        page = scan_report(scan(errorsByKind={"sast": ["failed"]}, facts={"healthyPackages": None}), "app", "today")
        self.assertIn("Static analysis: failed", page)
        self.assertIn("were not looked up", page)
        self.assertNotIn("did not check", scan_report(scan(), "app", "today"))

    def test_new_findings_come_first(self):
        found = [finding(title="old", baseline="existing"), finding(title="fresh", baseline="new")]
        page = scan_report(scan(found, baseline={"new": 1, "existing": 1, "notCompared": 0, "fixed": [], "notices": []}), "app", "today")
        self.assertLess(page.index("<h3>fresh"), page.index("<h3>old"))
        self.assertIn("<h2>later: Static analysis (1)</h2>", scan_report(scan([finding(baseline="later")], baseline={"new": 0, "existing": 0, "notCompared": 0, "fixed": [], "notices": []}), "app", "today"))

    def test_a_kind_that_nothing_knows_yet(self):
        page = scan_report(scan([finding(kind="later", baseline="notCompared")], baseline={"new": 0, "existing": 0, "notCompared": 1, "fixed": [], "notices": []}), "app", "today")
        self.assertIn("<li>later: 1 open</li>", page)
        self.assertIn("<h2>Not in the baseline: later (1)</h2>", page)

    def test_exploitation_and_secrets(self):
        token = "hf_" + "ab12" * 8 + "cd"
        sca = {"kind": "sca", "package": "p", "version": "1", "ecosystem": "npm", "advisory": "GHSA-x", "securitySeverity": "high", "malicious": False}
        page = scan_report(scan([finding(**sca, body=token, exploit={"kev": {"added": "x"}, "epss": 0.123, "percentile": 0.9})]), "app", "today")
        self.assertIn("known to be exploited (CISA KEV), EPSS 12.3%", page)
        self.assertIn("<strong>high</strong>", page)
        self.assertNotIn(token, page)


if __name__ == "__main__":
    unittest.main()
