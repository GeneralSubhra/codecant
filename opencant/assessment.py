"""One security assessment report from what the audits, the web checks and a discovery have found, and its HTML form.

Nothing here reads a repository, sends a request or knows how runs are stored: build_assessment() takes plain dicts and
lists and returns the report as one dict, and render_html() turns that into a single document.

The status of a finding, from the earlier registers in the order of their times. "Seen before" is the last status
that is not `unverified`, because that one only says that nobody looked:

    in this assessment, not seen before                              open
    in this assessment, seen before as open or reopened              open
    in this assessment, seen before as fixed                         reopened
    not in this assessment, its rule was evaluated again             fixed
    not in this assessment, its rule was not evaluated again         unverified
    of a model, and not reported by its latest run                   unverified

Only a fixed rule can show that a finding is gone: a rule of the web check that was evaluated on the same origin, or a
scanner that completed on the same repository, by its id. A model that does not report a weakness again shows nothing, so a
finding of the audit or of the AI review is never fixed here, whatever the run covered, and `fixed` in an earlier register is read as
unverified. It leaves the count when the user sets it aside: then it is not in the register but in a list of its own.
No run closes or reopens a finding on evidence that is older than what the status rests on (`asOf`). Of two runs of one
source the newer decides, for all that it covers. A finding that is not in this assessment stays in the register.
"""

import hashlib
import json
import re
import shlex
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .cvss import base_score, parse_vector, rating
from .dast import CHECKS
from .scanners.complexity import clean
from .ui.report import _escape_html
from .ui.scans import same_title

MAX_NAME = 200
MAX_LINE = 300
MAX_PROSE = 2000
MAX_KEY = 64
MAX_KEY_FINDINGS = 10
MAX_RECORDS = 25
# Of each other list of a discovery, and of the errors of one input.
MAX_ROWS = 50
# Of one provider or technology.
MAX_EVIDENCE = 5
# Of a discovery. The second and third are of the web checks attached to its hosts, and the last is of each list of requests.
MAX_HOSTS = 2000
MAX_ATTACHED_CHECKS = 50
MAX_ATTACHED_FINDINGS = 50
MAX_REQUESTS = 2000

LEVELS = ("Critical", "High", "Medium", "Low")
STATUSES = ("open", "reopened", "fixed", "unverified")
# A finding that came back is as open as any other.
OPEN = ("open", "reopened")
CODE, SCAN, WEB = "code-audit", "repository-scan", "web-check"
SOURCES = {CODE: "Code audit", SCAN: "Repository scan", WEB: "Web check"}
# The tool's three levels on the scale of the report. Medium comes only from a CVSS score.
LEVEL_OF = {"critical": "Critical", "major": "High", "minor": "Low"}
NOT_RECORDED = "Not recorded"
# The states that a user can give a finding in the dashboard, apart from open.
SET_ASIDE = ("dismissed", "false_positive")
# In the skipped files of a scan, in place of the names of the others.
MORE = "…"
NOT_REPORTED = "not reported by the latest {0}; an {0} not reporting a finding does not show it is fixed"
# As dast._origin() writes it, and nothing that a shell could read as more than a word.
ORIGIN = re.compile(r"(https?)://([a-z0-9_](?:[a-z0-9._-]{0,252})|\[[0-9a-f:.]{2,45}\])(?::([0-9]{1,5}))?")


# The tables

OWASP = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery",
}
OUTSIDE = "outside the Top 10"
# The weaknesses that the OWASP Top 10 of 2021 lists under each category.
OWASP_CWES = {
    "A01": (22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425, 441, 497, 538, 540, 548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275),
    "A02": (261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337, 338, 340, 347, 523, 720, 757, 759, 760, 780, 818, 916),
    "A03": (20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 113, 116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917),
    "A04": (73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434, 444, 451, 472, 501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799, 807, 840, 841, 927, 1021, 1173),
    "A05": (2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004, 1032, 1174),
    "A06": (937, 1035, 1104),
    "A07": (255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613, 620, 640, 798, 940, 1216),
    "A08": (345, 353, 426, 494, 502, 565, 784, 829, 830, 915),
    "A09": (117, 223, 532, 778),
    "A10": (918,),
}  # fmt: skip
# Not in those lists. Each is put where its parent or its nearest relative is.
OWASP_ADDED = {
    36: "A01",  # absolute path traversal, under 22
    693: "A05",  # a protection of the browser that is not turned on
    943: "A03",  # queries of other databases, the parent of 89
    1321: "A08",  # prototype pollution, under 915
    1336: "A03",  # template injection, under 94
}
CATEGORY_OF = {**{cwe: category for category, cwes in OWASP_CWES.items() for cwe in cwes}, **OWASP_ADDED}
# What the scanners that name no weakness look for: hard-coded credentials, and packages with known vulnerabilities.
SCANNER_CWE = {"secrets": 798}
SCANNER_CATEGORY = {"sca": "A06"}

# For each rule of the web check: the weakness, what it can mean for the organisation, what is reached directly, and how to see it again.
# The commands only read. {url} is the address checked, {page} the page whose headers were judged, {http} and {https} the
# front page over that scheme, {txt} the security.txt, {host} and {connect} are for the certificate. All of them are quoted.
_HEADERS = "curl -sSIL {{page}} | grep -i -E '^(HTTP/|{}:)'"
_CERTIFICATE = "openssl s_client -connect {connect} -servername {host} </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates"
_ABSENT = "The status line shows that the site answered. The weakness is confirmed if no line with the header follows it."
_SHOWN = "The weakness is confirmed if the header is shown with the value described above."
_COOKIES = "The weakness is confirmed if a cookie named above is shown without the attribute. The output can hold cookie values, so do not share it."
WEB_RULES = {
    "OC-WEB-PLAIN-HTTP": (319, "What visitors send and read on the site can be seen or altered by others on the same network.", None,
                          "curl -sSI {http}", "The weakness is confirmed if the answer is a page (status 200) and not a redirect to https."),
    "OC-WEB-NO-HTTPS": (319, "Customers cannot use the site privately, and browsers mark it as not secure.", None,
                        "curl -sSI {https}", "The weakness is confirmed if the connection fails."),
    "OC-WEB-CERT-INVALID": (295, "Visitors meet a browser warning and leave, or learn to click such warnings away.", None,
                            "curl -sSI {https}", "The weakness is confirmed if curl reports a problem with the certificate."),
    "OC-WEB-CERT-EXPIRED": (324, "The site is in effect unavailable to visitors who heed the warning of their browser.", None,
                            _CERTIFICATE, "The weakness is confirmed if the date after notAfter has passed."),
    "OC-WEB-CERT-EXPIRING": (None, "If the renewal is missed, the site becomes unavailable to most visitors from one day to the next.", None,
                             _CERTIFICATE, "The date after notAfter is the last day of the certificate."),
    "OC-WEB-TLS-OLD": (327, "Current browsers cannot connect, and what older ones exchange with the site is weakly protected.", None,
                       "curl -sSI --tlsv1.2 {https}", "The weakness is confirmed if the connection fails because of the protocol version."),
    "OC-WEB-HSTS-MISSING": (319, "On a hostile network, a visitor's first request can be redirected to an imitation of the site.", None,
                            _HEADERS.format("strict-transport-security"), _ABSENT),
    "OC-WEB-HSTS-SHORT": (319, "Visitors who come back after a while are again exposed on their first request.", None,
                          _HEADERS.format("strict-transport-security"), _SHOWN),
    "OC-WEB-CSP-MISSING": (693, "If a page ever has an injection flaw, nothing in the browser limits what the injected script does to customers.", None,
                           _HEADERS.format("content-security-policy"), _ABSENT),
    "OC-WEB-CSP-WEAK": (693, "The policy gives a sense of protection, but an injected script would still run.", None,
                        _HEADERS.format("content-security-policy"), _SHOWN),
    "OC-WEB-CLICKJACKING": (1021, "Customers could be tricked into actions on the site that they did not intend.", None,
                            _HEADERS.format("x-frame-options|content-security-policy"),
                            "The status line shows that the site answered. The weakness is confirmed if there is neither a valid X-Frame-Options line nor a frame-ancestors directive."),
    "OC-WEB-NOSNIFF": (693, "Where the site hosts files of its users, one of them could be run as a script for other visitors.", None,
                       _HEADERS.format("x-content-type-options"), "The status line shows that the site answered. The weakness is confirmed if no line with nosniff follows it."),
    "OC-WEB-REFERRER-POLICY": (200, "Addresses of internal or personal pages can become known to other sites that visitors go to.", None,
                               _HEADERS.format("referrer-policy"), _ABSENT),
    "OC-WEB-CORS": (942, "The intent to share data of logged-in customers with every site can turn into a leak with one further change.", None,
                    _HEADERS.format("access-control-allow-[a-z]+"), _SHOWN),
    "OC-WEB-COOKIE-SECURE": (614, "A cookie read on an open network can give away what the site keeps about a visitor.", None,
                             _HEADERS.format("set-cookie"), _COOKIES),
    "OC-WEB-COOKIE-HTTPONLY": (1004, "One injected script would be enough to take over the sessions of customers.", None,
                               _HEADERS.format("set-cookie"), _COOKIES),
    "OC-WEB-COOKIE-SAMESITE": (1275, "Another site may be able to act on this one in the name of a visitor.", None,
                               _HEADERS.format("set-cookie"), _COOKIES),
    "OC-WEB-VERSION-DISCLOSED": (497, "It becomes easier to pick this site out when a flaw in that software is published.", "The names and versions of the software behind the site.",
                                 _HEADERS.format("server|x-powered-by|x-aspnet-version|x-generator"), _SHOWN),
    "OC-WEB-DIRECTORY-LISTING": (548, "Files that were never meant for the public can be found and downloaded.", "The list of files in the folder behind the front page.",
                                 "curl -sSL {url} | grep -i '<title'", "The weakness is confirmed if the title starts with Index of."),
    "OC-WEB-DEBUG-PAGE": (209, "Details of the code and its settings are public, which shortens the way to a real attack.", "The details for developers that the error page shows.",
                          "curl -sSL {url} | head -c 2000", "The weakness is confirmed if the page is the error page of the framework named above."),
    "OC-WEB-MIXED-CONTENT": (319, "Parts of the page do not load, or can be replaced by others on the visitor's network.", None,
                             "curl -sSL {url} | grep -i -o -E '(src|href)=.?http://[^ >]+'", "The weakness is confirmed if a script, stylesheet or frame is among the addresses shown."),
    "OC-WEB-SECURITY-TXT": (None, "A report about a weakness may arrive late, at the wrong desk, or in public.", None,
                            "curl -sSi {txt}", "The gap is confirmed if there is no line that starts with Contact:."),
}  # fmt: skip
ADVICE = {check.rule: check.advice for check in CHECKS}
HEADER_RULES = {check.rule for check in CHECKS if check.headers}
NOTHING_REACHED = "Nothing is reached directly. This weakens a protection that would limit another attack."

# The first row that applies gives the grade: so many findings of these levels that are open, or that were when they were last seen.
GRADES = (
    ("F", ("Critical",), 2, "two or more Critical findings are open or unverified"),
    ("E", ("Critical",), 1, "one Critical finding is open or unverified"),
    ("E", ("High",), 5, "five or more High findings are open or unverified"),
    ("D", ("High",), 1, "at least one High finding is open or unverified"),
    ("C", ("Medium",), 3, "three or more Medium findings are open or unverified, and none above"),
    ("C", ("Medium", "Low"), 10, "ten or more Medium and Low findings are open or unverified, and none above"),
    ("B", ("Medium", "Low"), 1, "only a few Medium or Low findings are open or unverified"),
    ("A", (), 0, "no finding is open"),
)

# What the prompts of the audit name, with the usual weakness ids, and the rules of the web check.
COVERAGE = (
    ("Injection", "Database queries built from input", (89, 943), ()),
    ("Injection", "Operating system commands built from input", (77, 78, 88), ()),
    ("Injection", "Input in templates and HTML", (79, 94, 1336), ()),
    ("Files and data", "File paths taken from input", (22, 73), ()),
    ("Files and data", "Deserialisation of untrusted data", (502,), ()),
    ("Access", "Authentication that is missing or can be passed by", (287, 306), ()),
    ("Access", "Authorisation decisions", (285, 639, 862, 863), ()),
    ("Requests to elsewhere", "Outbound requests to an address taken from input", (918,), ()),
    ("Requests to elsewhere", "Redirects to an address taken from input", (601,), ()),
    ("Cryptography", "Weak or misused cryptographic operations", (326, 327, 328, 330), ()),
    ("Automated readers", "Text in the repository that tries to steer a language model", (1427,), ()),
    ("Encrypted transport", "Https, certificates, protocol versions and mixed content", (), (
        "OC-WEB-PLAIN-HTTP", "OC-WEB-NO-HTTPS", "OC-WEB-CERT-INVALID", "OC-WEB-CERT-EXPIRED", "OC-WEB-CERT-EXPIRING", "OC-WEB-TLS-OLD", "OC-WEB-HSTS-MISSING", "OC-WEB-HSTS-SHORT", "OC-WEB-MIXED-CONTENT")),
    ("Browser protections", "Response headers that limit scripts, frames and access from other sites", (), (
        "OC-WEB-CSP-MISSING", "OC-WEB-CSP-WEAK", "OC-WEB-CLICKJACKING", "OC-WEB-NOSNIFF", "OC-WEB-REFERRER-POLICY", "OC-WEB-CORS")),
    ("Cookies", "Attributes of the cookies that the front page sets", (), ("OC-WEB-COOKIE-SECURE", "OC-WEB-COOKIE-HTTPONLY", "OC-WEB-COOKIE-SAMESITE")),
    ("Disclosure", "Versions, directory listings and debug pages", (), ("OC-WEB-VERSION-DISCLOSED", "OC-WEB-DIRECTORY-LISTING", "OC-WEB-DEBUG-PAGE")),
    ("Contact", "Where to report a weakness", (), ("OC-WEB-SECURITY-TXT",)),
)  # fmt: skip

SEVERITY_SCALE = (
    ("Critical", "9.0 to 10.0", "An attacker can cause serious loss and needs nothing unusual. Fix it before anything else."),
    ("High", "7.0 to 8.9", "Serious harm is realistic, though the attacker may need something first, such as an ordinary account. Fix it in the current cycle of work."),
    ("Medium", "4.0 to 6.9", "The harm is limited, or the conditions are hard to meet. Plan the fix."),
    ("Low", "0.1 to 3.9","A protection is missing or little is gained by an attacker. Fix it along with other work."),
)

SOC2, ISO = "SOC 2", "ISO/IEC 27001:2022"
CONTROLS = {
    (SOC2, "CC6.1"): "Logical access security",
    (SOC2, "CC6.2"): "Registration and removal of users",
    (SOC2, "CC6.3"): "Access by role and least privilege",
    (SOC2, "CC6.6"): "Protection against threats from outside the system boundary",
    (SOC2, "CC6.7"): "Protection of information in transmission",
    (SOC2, "CC6.8"): "Prevention and detection of unauthorised software",
    (SOC2, "CC7.1"): "Detection of configuration changes and new vulnerabilities",
    (SOC2, "CC7.2"): "Monitoring of system components for anomalies",
    (SOC2, "CC7.3"): "Evaluation of security events",
    (SOC2, "CC8.1"): "Change management",
    (SOC2, "CC9.2"): "Management of vendor risk",
    (ISO, "A.5.14"): "Information transfer",
    (ISO, "A.5.15"): "Access control",
    (ISO, "A.5.17"): "Authentication information",
    (ISO, "A.5.21"): "Security in the ICT supply chain",
    (ISO, "A.8.3"): "Information access restriction",
    (ISO, "A.8.5"): "Secure authentication",
    (ISO, "A.8.8"): "Management of technical vulnerabilities",
    (ISO, "A.8.9"): "Configuration management",
    (ISO, "A.8.15"): "Logging",
    (ISO, "A.8.16"): "Monitoring activities",
    (ISO, "A.8.20"): "Network security",
    (ISO, "A.8.22"): "Segregation of networks",
    (ISO, "A.8.24"): "Use of cryptography",
    (ISO, "A.8.25"): "Secure development life cycle",
    (ISO, "A.8.26"): "Application security requirements",
    (ISO, "A.8.27"): "Secure architecture and engineering principles",
    (ISO, "A.8.28"): "Secure coding",
    (ISO, "A.8.32"): "Change management",
}
COMPLIANCE = {
    "A01": ((SOC2, "CC6.1"), (SOC2, "CC6.3"), (ISO, "A.5.15"), (ISO, "A.8.3")),
    "A02": ((SOC2, "CC6.1"), (SOC2, "CC6.7"), (ISO, "A.5.14"), (ISO, "A.8.24")),
    "A03": ((SOC2, "CC6.6"), (SOC2, "CC8.1"), (ISO, "A.8.26"), (ISO, "A.8.28")),
    "A04": ((SOC2, "CC8.1"), (ISO, "A.8.25"), (ISO, "A.8.27")),
    "A05": ((SOC2, "CC6.6"), (SOC2, "CC7.1"), (ISO, "A.8.9")),
    "A06": ((SOC2, "CC7.1"), (SOC2, "CC9.2"), (ISO, "A.5.21"), (ISO, "A.8.8")),
    "A07": ((SOC2, "CC6.1"), (SOC2, "CC6.2"), (ISO, "A.5.17"), (ISO, "A.8.5")),
    "A08": ((SOC2, "CC6.8"), (SOC2, "CC8.1"), (ISO, "A.8.28"), (ISO, "A.8.32")),
    "A09": ((SOC2, "CC7.2"), (SOC2, "CC7.3"), (ISO, "A.8.15"), (ISO, "A.8.16")),
    "A10": ((SOC2, "CC6.6"), (ISO, "A.8.20"), (ISO, "A.8.22"), (ISO, "A.8.28")),
}
COMPLIANCE_STATEMENT = (
    "This mapping is indicative. It is generated from the weakness classes of the findings, it does not test any control, and it is not an audit opinion. "
    '"No exception observed" means only that no open finding of this report maps to the control, not that the control works or was examined.'
)

METHODS = (
    (CODE, "Source code audit",
     "A language model reads the tracked files of the repository, maps where input from outside enters, and follows it through the code. Every step of a path has to cite a file and line that exist. A second pass tries to refute each candidate, and only those it confirms are reported.",
     "It runs no code and contacts no application, so no finding was demonstrated on a running system. A model can miss weaknesses and can be wrong, and a second run can find other ones."),
    (SCAN, "Repository scanners",
     "Static analysis, secrets, infrastructure, dependency, licence, cryptography, and code-quality scanners examine the tracked repository. The AI review is included only when that scan was configured to run it.",
     "These scanners do not build or run the application. Dependency advisories are only checked when the OSV lookup was enabled, and files or scanner families can be left out."),
    (WEB, "Passive web check",
     "A few plain requests ask for the front page of a site over https and http and for its security.txt, as a browser would. The answers are compared with a fixed list of rules.",
     "It sends no credentials, form data or attack input, and visits no other page of the site. What lies behind a login or on other pages was not seen."),
    ("discovery", "Passive discovery",
     "Public sources run by third parties, such as certificate logs and DNS resolvers, are asked what they know about the domain.",
     "The look-ups send nothing to the hosts of the organisation. A host that no public source knows of is not found."),
)  # fmt: skip
LIMITS = "No weakness was exploited, no credentials were used or guessed, and availability was not tested. A scenario in this report describes what the code or the answers suggest, not something that was done."

GLOSSARY = (
    ("CVSS", "A public formula that turns the properties of a vulnerability into a score from 0 to 10."),
    ("CWE", "A public list of kinds of software weakness, each with a number."),
    ("DKIM", "A signature on outgoing mail that receivers can check against a key in the DNS."),
    ("DMARC", "A DNS record that tells receivers what to do with mail that fails SPF and DKIM."),
    ("Entry point", "A place where data from outside reaches a program, such as the address of a web page."),
    ("Finding", "One weakness in one place, with what was seen and how to fix it."),
    ("Origin", "The scheme, host and port of a web site."),
    ("OWASP Top 10", "A widely used list of the ten most important groups of risks for web applications. This report uses the edition of 2021."),
    ("Passive", "Only looking at what is shown to anyone who asks, without trying to break anything."),
    ("SPF", "A DNS record that lists the servers allowed to send mail for a domain."),
)


# Text from outside


def _line(value: Any, limit: int = MAX_LINE) -> str:
    return clean("" if value is None else str(value), limit).strip()


def _prose(value: Any) -> str:
    """Text that keeps its line breaks."""
    text = str(value or "")[: MAX_PROSE + 1].replace("\r\n", "\n")
    text = "\n".join(clean(line, MAX_PROSE) for line in text.split("\n"))
    return (text if len(text) <= MAX_PROSE else text[: MAX_PROSE - 1] + "…").strip()


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _number(count: int, noun: str) -> str:
    return f"{count} {noun if count == 1 else noun.removesuffix('y') + 'ies' if noun.endswith('ry') else noun + 's'}"


def _moment(value: str) -> datetime:
    moment = datetime.fromisoformat(value)
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _when(value: str) -> datetime:
    """The time of some evidence. One that cannot be read is older than all others, so it decides nothing."""
    try:
        return _moment(value)
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)


# The inputs, each as a run: {source, asset, assetId, time, failed, examined, complete, errors, findings, ...}


def _audit_status(result: dict) -> str:
    """complete, partial or failed. A stored run says so in `auditStatus`, and in `status` whether the run itself failed."""
    if result.get("status") == "failed":
        return "failed"
    said = result.get("auditStatus") or result.get("status")
    # Audits of earlier versions did not say what they covered, so nobody knows that they are complete.
    return said if said == "failed" or said == "complete" and isinstance(result.get("coverage"), dict) else "partial"


def _audit_run(audit: dict) -> dict:
    result = audit["result"]
    surface = _dict(result.get("surface"))
    errors = [_line(error) for error in _list(result.get("errors"))]
    status = _audit_status(result)
    coverage = result["coverage"] if isinstance(result.get("coverage"), dict) else None
    findings = _list(result.get("findings")) if status != "failed" else []
    cited = [*(item for name in ("entryPoints", "sensitiveData", "outboundCalls") for item in _list(surface.get(name))), *(step for finding in findings for step in finding["path"]), *findings]
    read = {_line(name) for name in _list(_dict(coverage).get("files_read"))}
    skipped = {_line(item["path"]) for item in _list(result.get("skipped"))}
    # Audits of earlier versions have these in their options only.
    limits = coverage or _dict(result.get("options"))
    return {
        "source": CODE,
        "asset": _line(audit["repository"], MAX_NAME),
        "assetId": _line(audit["repositoryId"]),
        "branch": _line(audit.get("branch"), MAX_NAME),
        "commit": _line(audit.get("commit"), MAX_KEY),
        "time": _line(audit["time"], MAX_KEY),
        "status": status,
        "failed": status == "failed",
        # What an audit without a coverage found is the only sign that it examined something.
        "examined": status != "failed" and bool(findings or _whole(_dict(coverage).get("groups_examined"))),
        "complete": status == "complete",
        "errors": errors,
        "findings": findings,
        "coverage": coverage,
        "read": read,
        "limits": {name: [_line(item) for item in _list(limits.get(name))] for name in ("focus", "exclude")},
        # A file with an entry point or a candidate that was left out can have been read.
        "skippedCount": len(skipped - read) + _whole(result.get("skippedMore")),
        "entryPoints": len(_list(surface.get("entryPoints"))),
        "files": len({item["file"] for item in cited}),
        "usage": {name: value for name, value in _dict(result.get("usage")).items() if type(value) is int},
    }


def _scan_run(scan: dict) -> dict:
    result = scan["result"]
    from .scanners.run import SECURITY_KINDS, is_security

    kinds = set(_list(result.get("kinds"))) & {*SECURITY_KINDS, "ai"}
    if not result.get("options", {}).get("scanOsvLookup", True):
        kinds.discard("sca")
    errors_by_kind = _dict(result.get("errorsByKind"))
    skipped_by_kind = _dict(result.get("skippedByKind"))
    errors = [_line(error) for values in errors_by_kind.values() for error in _list(values)]
    skipped = {kind: {_line(item.get("path")) for item in _dicts(_list(items))} for kind, items in skipped_by_kind.items()}
    findings = _list(result.get("findings"))
    return {
        "source": SCAN,
        "asset": _line(scan["repository"], MAX_NAME),
        "assetId": _line(scan["repositoryId"]),
        "branch": _line(scan.get("branch"), MAX_NAME),
        "commit": _line(scan.get("commit"), MAX_KEY),
        "time": _line(scan["time"], MAX_KEY),
        "failed": not kinds,
        "examined": bool(kinds),
        "complete": result.get("status") == "done" and bool(kinds) and not errors and not result.get("options", {}).get("exclude"),
        "errors": errors,
        "findings": [finding for finding in findings if is_security(finding)],
        "examinedKinds": kinds,
        "skipped": skipped,
        "entryPoints": 0,
        "files": 0,
        "usage": {},
        "requests": [],
        "notChecked": set(),
    }


def _web_run(check: dict) -> dict:
    result = check["result"]
    target = _dict(result.get("target"))
    requests = _list(result.get("requests"))
    # The dashboard keeps the list beside the target.
    not_checked = _list(target.get("not_checked") or result.get("notChecked"))
    examined = not check.get("failed") and bool(target.get("origin")) and (bool(target.get("tls")) or any(request.get("status") for request in requests))
    return {
        "source": WEB,
        "asset": _line(target.get("origin"), MAX_LINE),
        "assetId": _line(target.get("origin"), MAX_LINE),
        # As it came, because a command is only made when nothing in it had to be cleaned.
        "origin": str(target.get("origin")),
        "host": _line(target.get("host"), MAX_LINE),
        "time": _line(check.get("time"), MAX_KEY),
        "failed": not examined,
        "examined": examined,
        "complete": examined,
        "errors": [_line(error, MAX_PROSE) for error in _list(result.get("errors"))],
        "findings": [] if check.get("failed") else _list(result.get("findings")),
        "notChecked": {_line(entry["rule"]) for entry in not_checked},
        "fallback": target.get("evaluated_on") == "fallback",
        "requests": [
            {
                "origin": _line(target.get("origin")),
                "method": _line(request.get("method"), 20),
                "address": _line(request.get("address")),
                "status": request.get("status") if type(request.get("status")) is int else None,
                "seconds": request["seconds"] if type(request.get("seconds")) in (int, float) and 0 <= request["seconds"] < 86400 else None,
                "error": _line(request.get("error")),
            }
            for request in requests
        ],
    }


def _subject(item: dict) -> tuple:
    """What a run or an entry is about: a repository or an origin, and the kind of examination."""
    return item["source"], item["assetId"]


def _in_order(runs: list[dict]) -> list[dict]:
    """The runs, the oldest first. Repositories that share a name get a part of their id with it."""
    ids: dict[str, set] = {}
    for run in runs:
        ids.setdefault(run["asset"], set()).add(run["assetId"])
    named = [{**run, "asset": f"{run['asset']} ({run['assetId'][:8]})"} if len(ids[run["asset"]]) > 1 else run for run in runs]
    return sorted(named, key=lambda run: (_when(run["time"]), run["source"], run["assetId"]))


def _found(runs: list[dict]) -> list[tuple[dict, dict, dict]]:
    """An (entry, run, finding) for each finding, except where a newer run of the same source decides."""
    found = []
    for i, run in enumerate(runs):
        newer = [other for other in runs[i + 1 :] if _subject(other) == _subject(run)]
        newer_keys = {_key(other, finding) for other in newer for finding in other["findings"]}
        rules = set()
        for finding in run["findings"]:
            entry = _entry(run, finding)
            if entry["key"] in newer_keys or any(not _gap(other, entry) for other in newer):
                continue
            if run["source"] != WEB or entry["rule"] not in rules:
                found.append((entry, run, finding))
            rules.add(entry["rule"])
    return found


def _outdated(source: str | None, asset: str | None, runs: list[dict]) -> str:
    """What to say about a repository or an origin whose newest audit or check failed, so that an older one is used."""
    mine = [run for run in runs if _subject(run) == (source, asset)]
    used = next((run for run in reversed(mine) if not run["failed"]), None)
    if not used or used is mine[-1]:
        return ""
    return f"The newest {'web check' if source == WEB else 'audit' if source == CODE else 'scan'}, of {mine[-1]['time']}, failed. An older one, of {used['time']}, is used, so what changed since is not known."


# The register


def _cwe(value: Any) -> int | None:
    found = re.fullmatch(r"CWE-0*([0-9]{1,5})", value, re.ASCII) if isinstance(value, str) else None
    return int(found[1]) if found else None


def _by_model(source: str | None, scanner: str | None) -> bool:
    """Whether a finding comes from a model and not from a fixed rule."""
    return source == CODE or scanner == "ai"


def _weakness(cwe: int | None, scanner: str | None) -> dict:
    """The weakness id and the category of a finding."""
    cwe = SCANNER_CWE.get(scanner, cwe)
    category = SCANNER_CATEGORY.get(scanner) or CATEGORY_OF.get(cwe)
    return {"cwe": f"CWE-{cwe}" if cwe else None, "owasp": f"{category}:2021 {OWASP[category]}" if category else OUTSIDE}


def _score(finding: dict) -> dict | None:
    """From the vector alone, whatever score is written next to it. None also for 0.0, which would say that a finding has no impact."""
    vector = _dict(finding.get("cvss")).get("vector")
    metrics = parse_vector(vector)
    score = base_score(metrics) if metrics else 0.0
    return {"vector": vector, "score": score} if score else None


def _level(severity: str, score: dict | None) -> str:
    """The level that the tool gave, or that of the score if it is higher."""
    given = LEVEL_OF[severity]
    return min(given, rating(score["score"]), key=LEVELS.index) if score else given


def _key(run: dict, finding: dict) -> str:
    """The key that the stored finding has, or else one that does not depend on its line, nor on the words of the model."""
    if finding.get("key"):
        return _line(finding["key"], MAX_KEY)
    what = _dict(finding.get("entry")).get("name") if run["source"] == CODE else finding["title"]
    names = [run["source"], run["assetId"], finding.get("rule") or [finding["file"], finding.get("cwe"), what]]
    return hashlib.sha256(json.dumps(names).encode()).hexdigest()[:16]


def _entry(run: dict, finding: dict) -> dict:
    code = run["source"] in (CODE, SCAN)
    rule = None if run["source"] == CODE else _line(finding.get("rule") or finding.get("kind"), MAX_KEY)
    cwe = _cwe(finding.get("cwe")) if run["source"] in (CODE, SCAN) else WEB_RULES.get(rule, (None,))[0]
    scanner = _line(finding.get("kind"), MAX_KEY) if run["source"] == SCAN else None
    score = _score(finding)
    return {
        "key": _key(run, finding),
        "source": run["source"],
        "scanner": scanner,
        "asset": run["asset"],
        "assetId": run["assetId"],
        "rule": rule,
        "severity": _level(finding["severity"], score),
        "title": _line(finding["title"], MAX_NAME),
        "target": f"{_line(finding.get('file'))}:{_line(finding.get('line'), 20)}" if code else run["asset"],
        **_weakness(cwe, scanner),
        "cvss": score,
        "asOf": run["time"],
    }


def _earlier_entry(entry: dict, time: str) -> dict:
    """An entry of an earlier register, of that `time`. Only `key` and `status` have to be there."""
    scanner = _line(entry.get("scanner"), MAX_KEY) or None
    source, asset = entry.get("source") if entry.get("source") in SOURCES else None, _line(entry.get("asset"))
    return {
        "key": _line(entry["key"], MAX_KEY),
        "source": source,
        "scanner": scanner,
        "asset": asset,
        # The reports of earlier versions have only the name of a repository, which another one can have too.
        "assetId": _line(entry.get("assetId")) or (asset if source == WEB else None),
        "rule": _line(entry.get("rule"), MAX_KEY) or None,
        "severity": entry.get("severity") if entry.get("severity") in LEVELS else NOT_RECORDED,
        "title": _line(entry.get("title"), MAX_NAME) or "A finding of an earlier assessment",
        "target": _line(entry.get("target"), 2 * MAX_LINE),
        **_weakness(_cwe(entry.get("cwe")), scanner),
        "cvss": _score(entry),
        "asOf": _line(entry.get("asOf"), MAX_KEY) or time,
        # Earlier versions called a finding fixed when a model did not report it again.
        "status": entry["status"] if entry["status"] in STATUSES and not (entry["status"] == "fixed" and _by_model(source, scanner)) else "unverified",
    }


def _place_of(entry: dict) -> tuple:
    """The file and the weakness, which stay when the model finds other words and another line."""
    return entry["target"].rpartition(":")[0], entry["cwe"]


def _scan_gap(run: dict, entry: dict) -> str:
    if not run["complete"]:
        return "The scan did not cover the whole repository"
    skipped = run["skipped"].get(entry["scanner"], set())
    if entry["scanner"] not in run["examinedKinds"] or _place_of(entry)[0] in skipped or MORE in skipped:
        return "The scanner did not run or left files out"
    return ""


def _web_gap(run: dict, entry: dict) -> str:
    if not run["complete"]:
        return "The site could not be checked"
    return "The check could not evaluate this rule" if not entry["rule"] or entry["rule"] in run["notChecked"] else ""


def _gap(run: dict, entry: dict) -> str:
    """Why a run of the same source that does not have this finding cannot show that it is gone, or nothing when it can."""
    if _by_model(entry["source"], entry["scanner"]):
        return NOT_REPORTED.format("audit" if entry["source"] == CODE else "AI review")
    return (_scan_gap if run["source"] == SCAN else _web_gap)(run, entry)


def _examined_again(entry: dict, runs: list[dict]) -> tuple[dict | None, str]:
    """The newest run that shows that a finding is gone, or None, and what to say about it."""
    if entry["source"] and not entry["assetId"]:
        return None, "The earlier report has only the name of the repository, which does not tell which one it was"
    reasons = []
    for run in reversed(runs):
        if _subject(run) != _subject(entry):
            continue
        reason = _gap(run, entry) or ("This evidence is older than that of the earlier report" if _when(run["time"]) < _when(entry["asOf"]) else "")
        if not reason:
            return run, f"{'The repository was scanned again' if entry['source'] == SCAN else 'The site was checked again'} and this was not found"
        reasons.append(reason)
    return None, reasons[0] if reasons else "Not examined again in this assessment"


def _identities(registers: list[tuple[str, list[dict]]], present: list[dict]) -> Callable[[dict], tuple]:
    """A function that gives what a finding goes by from report to report.

    That is its source, its repository or origin and its key. An entry without a source goes with the one that has its key.
    One of an earlier version, with only the name of its repository, goes with the finding that has its key or else,
    because the key had the title in it, with the only one at its place, in a repository of that name.
    """
    everything = [*(entry for _, entries in registers for entry in entries), *present]
    known = [entry for entry in everything if entry["source"] and entry["assetId"]]
    owner = {entry["key"]: entry for entry in everything if entry["source"]}
    by_key: dict[tuple, set] = {}
    by_place: dict[tuple, set] = {}
    for entry in known:
        name = (*_subject(entry), entry["key"])
        by_key.setdefault((entry["source"], entry["asset"], entry["key"]), set()).add(name)
        if entry["source"] == CODE:
            by_place.setdefault((entry["asset"], *_place_of(entry)), set()).add(name)
    # Of those that name no repository, so that two findings at one place do not become one.
    crowded = {place for _, entries in registers for place, count in Counter((e["asset"], *_place_of(e)) for e in entries if e["source"] == CODE and not e["assetId"]).items() if count > 1}

    def identity(entry: dict) -> tuple:
        entry = entry if entry["source"] else {**owner.get(entry["key"], entry), "key": entry["key"]}
        if entry["assetId"]:
            return (*_subject(entry), entry["key"])
        place = (entry["asset"], *_place_of(entry))
        found = by_key.get((entry["source"], entry["asset"], entry["key"])) or (by_place.get(place) if entry["source"] == CODE and place not in crowded else None) or set()
        return next(iter(found)) if len(found) == 1 else (entry["source"], None, entry["asset"], entry["key"])

    return identity


def _with_history(found: list[tuple[dict, dict, dict]], earlier: Iterable[dict], runs: list[dict], generated: str) -> list[dict]:
    """A row {entry, run, finding, history} for each finding, and for each one that only the earlier registers have."""
    ordered = sorted(((_line(item["time"], MAX_KEY), item["register"]) for item in earlier), key=lambda item: _moment(item[0]))
    registers = [(time, [_earlier_entry(entry, time) for entry in entries]) for time, entries in ordered]
    identity = _identities(registers, [entry for entry, _, _ in found])
    # Where a newer audit that did not fail was given too, it does not have the findings that are left of an older one.
    latest = {_subject(run): run for run in runs if not run["failed"]}
    past: dict[tuple, list[dict]] = {}
    last_entry: dict[tuple, dict] = {}
    for time, entries in registers:
        for name, entry in {identity(entry): entry for entry in entries}.items():
            past.setdefault(name, []).append({"time": time, "status": entry["status"], "note": "From an earlier assessment"})
            if entry["source"] or name not in last_entry:
                last_entry[name] = entry
    rows, names = [], set()

    def last_known(history: list[dict]) -> str | None:
        return next((item["status"] for item in reversed(history) if item["status"] != "unverified"), None)

    def add(entry: dict, run: dict | None, finding: dict | None, history: list[dict], status: str, note: str) -> None:
        known = last_known(history) or (run and "open") if status == "unverified" else status
        rows.append({"entry": {**entry, "status": status, "lastKnown": known}, "run": run, "finding": finding, "history": [*history, {"time": generated, "status": status, "note": note}]})

    for entry, run, finding in found:
        name = identity(entry)
        history, before = past.get(name, []), last_entry.get(name)
        last = last_known(history)
        older = before is not None and _when(entry["asOf"]) < _when(before["asOf"])
        if older and last == "fixed":
            # Newer evidence said that it is gone, and what is given now cannot say otherwise.
            continue
        names.add(name)
        status, note = ("reopened", "Found again after it had been fixed") if last == "fixed" else ("open", "Still there" if last else "Found in this assessment")
        if _by_model(entry["source"], entry["scanner"]) and latest.get(_subject(run), run) is not run:
            status, note = "unverified", _gap(run, entry)
        add({**entry, "asOf": before["asOf"] if older else entry["asOf"]}, run, finding, history, status, note)
    for name, entry in last_entry.items():
        if name not in names:
            run, note = _examined_again(entry, runs)
            add({**entry, "asOf": run["time"] if run else entry["asOf"]}, None, None, past[name], "fixed" if run else "unverified", note)
    return rows


def _said(row: dict, states: list[dict]) -> dict:
    """What the user said about a finding: with the finding, or for one that is unverified in the `states` of its repository."""
    if row["run"] is not None:
        return row["finding"]
    entry = row["entry"]
    if entry["status"] != "unverified" or entry["source"] not in (CODE, SCAN):
        return {}
    # A report of an earlier version has only the name, which will do when one repository has it.
    of = [item for item in states if (_line(item["repositoryId"]) == entry["assetId"] if entry["assetId"] else _line(item["repository"], MAX_NAME) == entry["asset"])]
    state = _dict(of[0]["states"].get(entry["key"])) if len(of) == 1 else {}
    if entry["source"] == CODE and not (same_title(_line(state["title"], MAX_NAME), entry["title"]) if "title" in state else entry["assetId"] is None):
        # Said about another weakness at this place. In reports without the id of the repository, the key had the title in it.
        return {}
    return {**state, "stateAt": state.get("at")}


def _set_aside(rows: list[dict], states: list[dict]) -> tuple[list[dict], list[dict]]:
    """The rows of the register, and apart from them what the user dismissed or called a false positive, with the reason given."""
    kept, aside = [], []
    for row in rows:
        said = _said(row, states)
        if said.get("state") not in SET_ASIDE:
            kept.append(row)
            continue
        aside.append({
            **{key: row["entry"][key] for key in ("key", "source", "asset", "assetId", "severity", "title", "target", "cwe", "owasp")},
            "state": said["state"].replace("_", " "),
            "reason": _line(said.get("reason")).replace("_", " "),
            "note": _prose(said.get("note")),
            "time": _line(said.get("stateAt"), MAX_KEY),
        })  # fmt: skip
    return kept, aside


def _order(row: dict) -> tuple:
    entry = row["entry"]
    place, _, line = entry["target"].rpartition(":")
    return (
        (*LEVELS, NOT_RECORDED).index(entry["severity"]),
        (*SOURCES, None).index(entry["source"]),
        entry["asset"],
        place,
        int(line) if line.isdecimal() else 0,
        entry["title"],
        entry["key"],
        row["run"] is None,
    )


# The write-ups


def confirm_command(rule: str, origin: str, fallback: bool = False) -> str | None:
    """A command that shows a web finding again and only reads, or None without one for the rule or with an origin that is not plain."""
    parts = ORIGIN.fullmatch(origin)
    if not parts or rule not in WEB_RULES or int(parts[3] or 1) not in range(1, 65536):
        return None
    scheme, host, port = parts[1], parts[2], parts[3]
    fronts = {name: f"{origin}/" if name == scheme else f"{name}://{host}/" for name in ("http", "https")}
    txt = f"{origin}/.well-known/security.txt"
    values = {
        **fronts,
        "url": f"{origin}/",
        "page": txt if fallback and rule in HEADER_RULES else f"{origin}/",
        "txt": txt,
        "host": host.strip("[]"),
        "connect": f"{host}:{port or 443}" if scheme == "https" else f"{host}:443",
    }
    # Without -g, curl takes the brackets of an IPv6 address for a pattern.
    command = WEB_RULES[rule][3].replace("curl ", "curl -g ") if "[" in host else WEB_RULES[rule][3]
    return command.format(**{name: shlex.quote(value) for name, value in values.items()})


def _place(item: dict) -> str:
    return f"{_line(item['file'])}:{_line(item['line'], 20)}"


def _code_detail(finding: dict) -> dict:
    entry = _dict(finding.get("entry"))
    steps = [{"file": _line(step["file"]), "line": step["line"] if type(step["line"]) is int else 0, "note": _line(step["note"])} for step in finding["path"]]
    impact = _prose(finding["impact"])
    return {
        "observed": _prose(finding["body"]),
        "impact": impact,
        "zones": {
            "exposed": f"{_line(entry['kind'], 40)}: {_line(entry['name'])} ({_place(entry)})" if entry else "Not stated",
            "cause": _line(finding["title"], MAX_NAME),
            "reached": f"{steps[-1]['note']} ({_place(steps[-1])})" if steps else impact,
        },
        "steps": steps,
        "confirm": {"command": None, "text": _prose(finding["scenario"]), "preconditions": _prose(finding["preconditions"])},
        "fix": _prose(finding["fix"]),
        "confidence": _line(finding.get("confidence"), 40),
    }


def _web_detail(run: dict, finding: dict) -> dict:
    rule = _line(finding.get("rule"), MAX_KEY)
    _, impact, reached, _, reading = WEB_RULES.get(rule, (None, "Not stated for this rule.", None, None, ""))
    advice = ADVICE.get(rule, "")
    body = str(finding["body"])
    before, _, after = body.partition(advice) if advice else (body, "", "")
    command = confirm_command(rule, run["origin"], run["fallback"])
    return {
        "observed": _prose(f"{before.strip()} {after.strip()}"),
        "impact": impact,
        "zones": {"exposed": run["asset"], "cause": _line(finding["title"], MAX_NAME), "reached": reached or NOTHING_REACHED},
        "steps": [],
        "confirm": {"command": command, "text": reading if command else "No command is given, because there is none for this rule or the address is not a plain one.", "preconditions": ""},
        "fix": advice or "See what was observed.",
        "confidence": "",
    }


def _notes(row: dict, runs: list[dict]) -> list[str]:
    """What limits the evidence for one finding."""
    finding = row["finding"] or {}
    vector = _dict(finding.get("cvss")).get("vector")
    # With an open finding of the dashboard: what was set aside at the same place before.
    said = _prose(finding.get("note")) if finding.get("state") == "open" else ""
    ignored = "The CVSS vector given for this finding has a score of 0.0, no impact, which contradicts it. It was ignored." if parse_vector(vector) and not row["entry"]["cvss"] else ""
    return [note for note in (_outdated(*_subject(row["entry"]), runs), said, ignored) if note]


def _detail(row: dict, id: str, runs: list[dict]) -> dict:
    if row["run"] is None:
        # ponytail: the write-up of a finding that is not there now is in the earlier report. Take it over from that one's details if readers miss it.
        found = {"observed": "This finding is from an earlier assessment, whose report has its description.", "impact": "", "zones": None, "steps": [], "confirm": None, "fix": "", "confidence": ""}
    elif row["run"]["source"] == CODE:
        found = _code_detail(row["finding"])
    elif row["run"]["source"] == SCAN:
        finding = row["finding"]
        found = {
            "observed": _prose(finding.get("body")),
            "impact": _prose(finding.get("impact") or finding.get("body")),
            "zones": {"exposed": _line(finding.get("kind"), 40), "cause": _line(finding.get("title"), MAX_NAME), "reached": "Repository finding"},
            "steps": [],
            "confirm": {"command": None, "text": "Re-run the relevant repository scanner and inspect the cited file and line.", "preconditions": ""},
            "fix": _prose(finding.get("fix") or finding.get("remediation")),
            "confidence": "",
        }
    else:
        found = _web_detail(row["run"], row["finding"])
    return {"id": id, **found, "notes": _notes(row, runs), "history": row["history"]}


# The summary


def _grade_row(entries: Iterable[dict]) -> tuple:
    levels = Counter(entry["severity"] for entry in entries)
    return next(row for row in GRADES if sum(levels[level] for level in row[1]) >= row[2])


def _grade(register: list[dict], runs: list[dict], aside: int) -> dict:
    if not any(run["examined"] for run in runs):
        return {"grade": None, "sentence": "There is no grade, because no repository or site could be examined."}
    still_open = [entry for entry in register if entry["status"] in OPEN]
    unverified = [entry for entry in register if entry["status"] == "unverified"]
    # Nothing has shown that these are gone.
    doubtful = [entry for entry in unverified if entry["lastKnown"] != "fixed" and entry["severity"] in LEVELS]
    grade, _, _, reason = _grade_row([*still_open, *doubtful])
    sentence = f"The grade is {grade}, because {reason if doubtful else reason.replace(' or unverified', '')}."
    if doubtful:
        sentence += f" {len(doubtful)} of the findings counted {'is' if len(doubtful) == 1 else 'are'} unverified."
        if any(_by_model(entry["source"], entry["scanner"]) for entry in doubtful):
            sentence += " One that an AI audit or review found counts until it is set aside in the dashboard, because not being reported again does not show that it is fixed."
        if any(not _by_model(entry["source"], entry["scanner"]) for entry in doubtful):
            sentence += " One of a scanner or a web check counts until its rule is evaluated again."
    if others := len(unverified) - len(doubtful):
        sentence += f" {_number(others, 'earlier finding')} could not be verified this time and did not count, because of an earlier fix or because no severity is recorded."
    if aside:
        sentence += f" {_number(aside, 'finding')} that the user set aside did not count."
    if not all(run["complete"] for run in runs):
        sentence += " Part of the assessment is incomplete, see what was checked."
    return {"grade": grade, "sentence": sentence}


def _open_in(register: list[dict], run: dict) -> int:
    return sum(entry["status"] in OPEN and _subject(entry) == _subject(run) for entry in register)


def _area_notes(run: dict, runs: list[dict]) -> list[str]:
    outdated = "" if run["failed"] else _outdated(*_subject(run), runs)
    return [*filter(None, [outdated]), *run["errors"][:MAX_ROWS]]


def _audit_limits(run: dict) -> str:
    """The focus and the exclusions of an audit, each after a comma."""
    text = ""
    for name, what in (("focus", "focus on"), ("exclude", "without")):
        given = run["limits"][name]
        more = f" and {len(given) - MAX_EVIDENCE} more" if len(given) > MAX_EVIDENCE else ""
        text += f", {what} {'; '.join(given[:MAX_EVIDENCE])}{more}" if given else ""
    return text


def _audit_scope(run: dict) -> str:
    """How much of the repository an audit examined."""
    name, coverage = f"{run['status'].capitalize()} audit", run["coverage"]
    if coverage is None:
        return f"{name}, what it examined was not recorded"
    read = f"{'at least ' if coverage.get('files_read_truncated') else ''}{len(run['read'])} of {_number(_whole(coverage.get('files_in_scope')), 'file')} in scope read"
    return f"{name}: {_whole(coverage.get('groups_examined'))} of {_number(_whole(coverage.get('groups_total')), 'group')} of entry points examined, {read}"


def _audit_result(run: dict, register: list[dict]) -> str:
    if not run["examined"]:
        return "Not known" if run["coverage"] is None and not run["failed"] else "Not examined"
    unverified = sum(entry["status"] == "unverified" and _subject(entry) == _subject(run) for entry in register)
    return _number(_open_in(register, run), "open finding") + (f" and {unverified} unverified" if unverified else "") + ("" if run["complete"] else " in a partial audit")


def _audit_area(run: dict, register: list[dict], runs: list[dict]) -> dict:
    usage = run["usage"]
    version = " at ".join(filter(None, (run["branch"], run["commit"][:12])))
    return {
        "area": f"Source code of {run['asset']}" + (f" ({version})" if version else ""),
        "how": "Read by a language model, each finding checked by a second pass",
        "coverage": f"{_audit_scope(run)}{_audit_limits(run)}, {_number(run['entryPoints'], 'entry point')} mapped, {_number(run['files'], 'file')} cited, {_number(run['skippedCount'], 'file')} skipped, {usage.get('calls', 0)} of at most {usage.get('maxCalls', 0)} API calls",
        "result": _audit_result(run, register),
        "notes": _area_notes(run, runs),
    }


def _scan_area(run: dict, register: list[dict], runs: list[dict]) -> dict:
    return {
        "area": f"Repository scan of {run['asset']}" + (f" at {run['commit'][:12]}" if run["commit"] else ""),
        "how": "Local scanners for security, dependencies and code quality",
        "coverage": f"{len(run['examinedKinds'])} scanner families completed, {sum(len(paths) for paths in run['skipped'].values())} skipped file(s)",
        "result": _number(_open_in(register, run), "open finding") if run["examined"] else "Not examined",
        "notes": _area_notes(run, runs),
    }


def _web_area(run: dict, register: list[dict], runs: list[dict]) -> dict:
    return {
        "area": f"Web site {run['asset'] or '(address refused)'}",
        "how": "Plain requests for public pages, compared with a list of rules",
        "coverage": f"1 host, {_number(len(run['requests']), 'request')}, {len(CHECKS) - len(run['notChecked']) if run['examined'] else 0} of {len(CHECKS)} rules evaluated" if run["asset"] else "Nothing was requested",
        "result": _number(_open_in(register, run), "open finding") if run["examined"] else "Not examined",
        "notes": _area_notes(run, runs),
    }


def _absent_area(area: str) -> dict:
    return {"area": area, "how": "Not part of this assessment", "coverage": "None", "result": "Not examined", "notes": []}


def _checked(runs: list[dict], discovery: dict | None, register: list[dict]) -> list[dict]:
    areas = [_audit_area(run, register, runs) for run in runs if run["source"] == CODE] or [_absent_area("Source code")]
    areas += [_scan_area(run, register, runs) for run in runs if run["source"] == SCAN] or [_absent_area("Repository scanners")]
    areas += [_web_area(run, register, runs) for run in runs if run["source"] == WEB] or [_absent_area("Web sites")]
    if discovery is None:
        return [*areas, _absent_area("Public records of the domain")]
    hosts, checked = _dicts(discovery.get("hosts")), len(discovery["attached"])
    sources, records = len(_dict(discovery.get("sources"))), len(_dicts(discovery.get("dns")))
    return [*areas, {
        "area": f"Public records of {_line(discovery.get('domain'))}",
        "how": "Look-ups at third parties",
        "coverage": f"{_number(sources, 'source')}, {_number(_lookups(discovery), 'look-up')}, {_number(records, 'DNS record')}, {_number(len(hosts), 'host')}, {_number(checked, 'web check')} attached that this assessment did not make",
        "result": "See the sections on the discovery" if sources else "Not examined",
        "notes": [_line(error) for error in _list(discovery.get("errors"))[:MAX_ROWS]],
    }]  # fmt: skip


def _owasp_counts(register: list[dict]) -> list[dict]:
    rows = [(category, name, f"{category}:2021 {name}") for category, name in OWASP.items()] + [(None, "Outside the Top 10", OUTSIDE)]
    return [{"id": id, "name": name, "open": sum(e["owasp"] == label and e["status"] in OPEN for e in register), "total": sum(e["owasp"] == label for e in register)} for id, name, label in rows]


def _summary(register: list[dict], runs: list[dict], discovery: dict | None, aside: int) -> dict:
    by_severity = {level: {status: 0 for status in STATUSES} for level in LEVELS}
    for entry in register:
        by_severity.setdefault(entry["severity"], dict.fromkeys(STATUSES, 0))[entry["status"]] += 1
    return {
        **_grade(register, runs, aside),
        "setAside": aside,
        "bySeverity": by_severity,
        "byStatus": {status: sum(entry["status"] == status for entry in register) for status in STATUSES},
        "owasp": _owasp_counts(register),
        "keyFindings": [entry["id"] for entry in register if entry["status"] in OPEN and entry["severity"] in ("Critical", "High")][:MAX_KEY_FINDINGS],
        "checked": _checked(runs, discovery, register),
    }


# The discovery: what discover() of recon.py returns, of which every part can be missing


def _dicts(value: Any) -> list[dict]:
    return [item for item in _list(value) if isinstance(item, dict)]


def _whole(value: Any) -> int:
    return value if type(value) is int else 0


def _attached(host: dict, first: Callable[[Any, int, str], list]) -> dict:
    """The web check that came with a host of a discovery, as data: this tool cannot tell who made it, so it is no evidence."""
    check = host["web_check"]
    return {
        "host": _line(host.get("name")),
        "origin": _line(_dict(check.get("target")).get("origin")),
        "findings": [_line(finding.get("title"), MAX_NAME) for finding in _dicts(first(check.get("findings"), MAX_ATTACHED_FINDINGS, "findings of an attached web check"))],
        "requests": len(first(check.get("requests"), MAX_REQUESTS, "requests of an attached web check")),
    }


def _bounded(discovery: dict) -> dict:
    """The discovery with at most so many hosts, web checks and requests, and what was left out among its errors. The web checks go to `attached`."""
    left_out: dict[str, None] = {}

    def first(items: Any, most: int, what: str) -> list:
        items = _list(items)
        if len(items) > most:
            left_out[f"Only the first {most} of {len(items)} {what} were read"] = None
        return items[:most]

    hosts = _dicts(first(discovery.get("hosts"), MAX_HOSTS, "hosts"))
    requests = first(discovery.get("requests"), MAX_REQUESTS, "rows of requests")
    checked = first([host for host in hosts if isinstance(host.get("web_check"), dict)], MAX_ATTACHED_CHECKS, "attached web checks")
    attached = [_attached(host, first) for host in checked]
    return {**discovery, "hosts": hosts, "requests": requests, "attached": attached, "errors": [*left_out, *_list(discovery.get("errors"))]}


def _lookups(discovery: dict) -> int:
    """The requests to third parties. In the same list are those of the web checks, which count as requests to the organisation."""
    return sum(_whole(row.get("count")) for row in _dicts(discovery.get("requests")) if "service" in row)


def _tally(hosts: list[dict], name: str) -> list[dict]:
    counts = Counter(_line(host.get(name)) or "unknown" for host in hosts)
    return [{"name": value, "hosts": count} for value, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]


def _evidence_of(item: dict) -> str:
    return "; ".join(_line(text) for text in _list(item.get("evidence"))[:MAX_EVIDENCE])


def _providers(discovery: dict) -> list[dict]:
    rows = []
    for item in _dicts(discovery.get("providers"))[:MAX_ROWS]:
        share = item.get("share")
        rows.append({"name": _line(item.get("name")), "hosts": _whole(item.get("hosts")), "share": round(100 * share) if isinstance(share, (int, float)) else None, "evidence": _evidence_of(item)})
    return rows


def _email_security(email: dict) -> dict:
    controls = _dict(email.get("controls"))
    return {
        "grade": email["grade"] if email.get("grade") in tuple("ABCDEF") else None,
        "reason": _prose(email.get("reason")),
        "controls": [
            {"name": name.upper(), "result": _line(_dict(controls.get(name)).get("result")) or "not known", "sentence": _line(_dict(controls.get(name)).get("sentence")) or "It was not looked up."}
            for name in ("spf", "dkim", "dmarc")
        ],
    }


def _discovery(discovery: dict, runs: list[dict], register: list[dict]) -> dict:
    hosts, records = _dicts(discovery.get("hosts")), _dicts(discovery.get("dns"))
    open_on = Counter()
    for run in runs:
        if run["source"] == WEB:
            open_on[run["host"]] += _open_in(register, run)
    sources = [source for source in _dict(discovery.get("sources")).values() if isinstance(source, dict)]
    return {
        "domain": _line(discovery.get("domain")),
        "reconnaissance": {
            "statement": "The look-ups of this step went to the third parties below and sent nothing to the hosts of the organisation. Web checks that came with it are shown under the attack surface and are not part of the evidence of this report.",
            "sources": [{"name": _line(source.get("host")), **{key: _whole(source.get(key)) for key in ("requests", "failures", "names")}} for source in sources],
            "lookups": _lookups(discovery),
            "hosts": len(hosts),
            "records": len(records),
            "sample": [{key: _line(record.get(key)) for key in ("name", "type", "value")} for record in records[:MAX_RECORDS]],
        },
        "attackSurface": {
            "byCategory": _tally(hosts, "category"),
            "byStatus": _tally(hosts, "status"),
            "withFindings": [{"host": name, "open": count} for name, count in sorted(open_on.items(), key=lambda item: (-item[1], item[0])) if count],
            "attached": discovery["attached"],
        },
        "infrastructure": {
            "providers": _providers(discovery),
            "technologies": [{"name": _line(item.get("name")), "evidence": _evidence_of(item)} for item in _dicts(discovery.get("technologies"))[:MAX_ROWS]],
        },
        "email": _email_security(_dict(discovery.get("email"))),
    }


# The other parts


def _joined(parts: Sequence[str]) -> str:
    return " and ".join(filter(None, (", ".join(parts[:-1]), parts[-1]))) if parts else ""


def _code_read(audits: list[dict], scans: list[dict]) -> str:
    """Whether source code was read, and by what."""
    read = len({run["assetId"] for run in audits if run["examined"] or run["read"]})
    scanned = len({run["assetId"] for run in scans if run["examined"]})
    if not read and not scanned:
        return "no"
    by = [*([f"{_number(read, 'repository')} by the model audit"] if read else []), *([f"{_number(scanned, 'repository')} by repository scanners"] if scanned else [])]
    return f"yes, {_joined(by)}" + ("" if read else ", none by the model audit")


def _meta(name: str, scope: str, runs: list[dict], discovery: dict | None, generated: str) -> dict:
    audits = [run for run in runs if run["source"] == CODE]
    scans = [run for run in runs if run["source"] == SCAN]
    sites = [run for run in runs if run["source"] == WEB]
    kinds = [*(["source-code security audit"] if audits else []), *(["passive external checks"] if sites else []), *(["passive discovery of a domain"] if discovery is not None else [])]
    if scans:
        kinds.insert(1 if audits else 0, "repository scanners")
    kind = _joined(kinds) or "no assessment"
    inputs = [{"source": SOURCES[run["source"]], "name": run["asset"], "time": run["time"]} for run in runs]
    if discovery is not None:
        inputs.append({"source": "Discovery", "name": _line(discovery.get("domain")), "time": _line(discovery.get("time"), MAX_KEY)})
    return {
        "name": _line(name, MAX_NAME),
        "scope": _prose(scope),
        "type": kind[0].upper() + kind[1:],
        "inputs": inputs,
        "generated": generated,
        "tool": {"name": "OpenCAnt", "version": __version__},
        "done": [
            {"what": "Source code read", "answer": _code_read(audits, scans)},
            {"what": "Repository scanner families completed", "answer": str(sum(len(run["examinedKinds"]) for run in scans))},
            {"what": "Passive requests to the hosts of the organisation", "answer": str(sum(len(run["requests"]) for run in sites))},
            {"what": "Look-ups at third parties about the domain", "answer": str(_lookups(discovery or {}))},
            {"what": "Requests that attempt to exploit anything", "answer": "none"},
            {"what": "Credentials used or guessed", "answer": "none"},
            {"what": "Tests of availability", "answer": "none"},
        ],
    }


def _evidence(runs: list[dict]) -> dict:
    requests = [request for run in runs if run["source"] == WEB for request in run["requests"]]
    return {
        "requests": requests,
        "perHost": [{"origin": origin, "requests": count} for origin, count in sorted(Counter(request["origin"] for request in requests).items())],
        "audits": [{"repository": run["asset"], "time": run["time"], **run["usage"]} for run in runs if run["source"] == CODE],
        "scans": [{"repository": run["asset"], "time": run["time"], "families": sorted(run["examinedKinds"]), "errors": run["errors"]} for run in runs if run["source"] == SCAN],
    }


def _compliance(register: list[dict]) -> list[dict]:
    rows = []
    for (framework, control), title in CONTROLS.items():
        categories = [category for category, controls in COMPLIANCE.items() if (framework, control) in controls]
        mapped = [entry for entry in register if entry["owasp"][:3] in categories]
        if any(entry["status"] in OPEN for entry in mapped):
            status = "gap"
        elif mapped and all(entry["status"] == "fixed" for entry in mapped):
            status = "remediated"
        else:
            status = "no exception observed"
        rows.append({"framework": framework, "control": control, "title": title, "categories": categories, "status": status, "findings": [{"id": entry["id"], "status": entry["status"]} for entry in mapped]})
    return rows


def _coverage() -> list[dict]:
    rows = []
    for family, looked_for, cwes, rules in COVERAGE:
        ids = cwes or sorted({WEB_RULES[rule][0] for rule in rules} - {None})
        rows.append({"family": family, "lookedFor": looked_for, "by": SOURCES[WEB if rules else CODE], "cwes": [f"CWE-{cwe}" for cwe in ids], "rules": list(rules)})
    return rows


def _appendices(register: list[dict], used: set[str]) -> dict:
    return {
        "methodology": {"limits": LIMITS, "inputs": [{"name": name, "used": source in used, "does": does, "doesNot": does_not} for source, name, does, does_not in METHODS]},
        "coverage": _coverage(),
        "severityScale": [{"level": level, "band": band, "meaning": meaning} for level, band, meaning in SEVERITY_SCALE],
        "gradeScale": [{"grade": grade, "reason": reason} for grade, _, _, reason in GRADES],
        "compliance": {
            "statement": COMPLIANCE_STATEMENT,
            "categories": [{"id": category, "name": OWASP[category], "controls": [f"{framework} {control}" for framework, control in controls]} for category, controls in COMPLIANCE.items()],
            "controls": _compliance(register),
        },
        "glossary": [{"term": term, "meaning": meaning} for term, meaning in GLOSSARY],
    }


def build_assessment(name: str, scope: str, audits: Iterable[dict] = (), web_checks: Iterable[dict] = (), discovery: dict | None = None, earlier: Iterable[dict] = (), *, scans: Iterable[dict] = (), states: Iterable[dict] = (), generated: str) -> dict:
    """The report as one dict of plain values: meta, register, setAside, details, summary, discovery (or None), evidence and appendices.

    `audits` are {repositoryId, repository, branch, commit, time, result} with the result of run_audit(), `scans` the same
    with a stored scan, and `web_checks` {time, result} with the result of check_site(), and with a true `failed` if the
    check failed. The id tells repositories apart, the name is only shown. Give of each repository and origin the newest,
    and when that failed also the newest one before it that did not. Findings can have the `state`, `reason`, `note` and
    `stateAt` that the user gave them. For those that are only in earlier reports, `states` are {repositoryId, repository,
    states: {key: {state, reason, note, at}}}, one for each repository. `earlier` are {time, register} with the `register` of earlier reports. Its entries need
    `key` and `status`; without `source`, `assetId`, `target` and `rule` an entry that is not found now can only be
    unverified. `discovery` is the result of discover(), and may have a `time`; the web checks of its hosts are shown as
    attached data and are no evidence. Times are texts in ISO 8601.
    """
    _moment(generated)
    generated = _line(generated, MAX_KEY)
    discovery = _bounded(discovery) if discovery is not None else None
    runs = _in_order([*map(_audit_run, audits), *map(_scan_run, scans), *map(_web_run, web_checks)])
    rows, aside = _set_aside(sorted(_with_history(_found(runs), earlier, runs, generated), key=_order), list(states))
    ids = [f"OC-{number:02}" for number in range(1, len(rows) + 1)]
    register = [{"id": id, **row["entry"]} for id, row in zip(ids, rows)]
    used = {run["source"] for run in runs} | ({"discovery"} if discovery is not None else set())
    return {
        "meta": _meta(name, scope, runs, discovery, generated),
        "summary": _summary(register, runs, discovery, len(aside)),
        "register": register,
        "setAside": aside,
        "details": [_detail(row, id, runs) for id, row in zip(ids, rows)],
        "discovery": _discovery(discovery, runs, register) if discovery is not None else None,
        "evidence": _evidence(runs),
        "appendices": _appendices(register, used),
    }


# The document
# ponytail: a PDF is made by printing this from a browser. A writer for PDF is the upgrade, if reports must be made without one.

COLOURS = {"Critical": "#8b1a1a", "High": "#c2410c", "Medium": "#a16207", "Low": "#1d4ed8", "open": "#c2410c", "reopened": "#8b1a1a", "fixed": "#15803d", "unverified": "#6b7280"}
STYLE = """
:root { color-scheme: light; }
body { font: 15px/1.5 system-ui, sans-serif; color: #1a1a1a; background: #fff; max-width: 62rem; margin: 2rem auto; padding: 0 1rem; overflow-wrap: anywhere; }
h1 { font-size: 2rem; } h2 { border-bottom: 2px solid #444; padding-bottom: .2rem; margin-top: 3rem; } h3 { margin-top: 2rem; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0; font-size: .9rem; }
caption { text-align: left; font-weight: 600; padding: .3rem 0; }
th, td { border: 1px solid #999; padding: .35rem .5rem; text-align: left; vertical-align: top; }
th { border-bottom-width: 2px; min-width: 3.5rem; overflow-wrap: normal; }
.grade { font-size: 4rem; font-weight: 700; margin: 0; line-height: 1.1; }
.body, pre { white-space: pre-wrap; }
pre { border: 1px solid #999; padding: .6rem; font-size: .85rem; }
.level { font-weight: 700; border: 1px solid; border-left-width: .5rem; padding: 0 .4rem; white-space: nowrap; }
.critical { color: #8b1a1a; } .high { color: #c2410c; } .medium { color: #854d0e; } .low { color: #1d4ed8; }
.zones { display: flex; gap: .6rem; padding: 0; list-style: none; } .zones li { flex: 1; border: 1px solid #999; padding: .5rem; }
.zones strong { display: block; }
article { border-top: 1px solid #999; margin-top: 2rem; }
svg { max-width: 100%; height: auto; }
footer { border-top: 1px solid #999; margin-top: 3rem; font-size: .85rem; }
@media print {
  body { font-size: 10.5pt; max-width: none; margin: 0; padding: 0; }
  a { color: inherit; text-decoration: none; }
  h2, h3, h4, caption, .head { break-after: avoid; } .head, tr, li, svg, .zones { break-inside: avoid; }
  h2 { margin-top: 0; } thead { display: table-header-group; } p { orphans: 3; widows: 3; }
  nav, section { break-before: page; } pre { break-inside: avoid; }
}
"""


class _Html(str):
    """Markup made here, which is not escaped again."""


def _html(value: Any) -> str:
    return value if isinstance(value, _Html) else _escape_html("" if value is None else value)


def _tag(name: str, *content: Any, **attributes: str) -> _Html:
    listed = "".join(f' {key.rstrip("_").replace("_", "-")}="{_escape_html(value)}"' for key, value in attributes.items())
    return _Html(f"<{name}{listed}>{''.join(map(_html, content))}</{name}>")


def _rows(items: Iterable[Any]) -> _Html:
    return _Html("\n".join(map(_html, items)))


def _table(caption: str, heads: Sequence[str], rows: Iterable[Sequence[Any]], empty: str = "None.") -> _Html:
    rows = list(rows)
    if not rows:
        return _tag("p", f"{caption}: {empty}")
    head = _tag("thead", _tag("tr", *(_tag("th", title, scope="col") for title in heads)))
    return _tag("table", _tag("caption", caption), head, _tag("tbody", *(_tag("tr", *(_tag("td", cell) for cell in row)) for row in rows)))


def _list_of(items: Iterable[Any]) -> _Html:
    return _tag("ul", *(_tag("li", item) for item in items))


def _severity(level: str) -> _Html:
    return _tag("span", level, class_=f"level {level.lower()}") if level in LEVELS else _tag("span", level)


def _chart(title: str, counts: dict[str, int]) -> _Html:
    """Horizontal bars. The label and the number are next to each bar, and the whole is a sentence for those who cannot see it."""
    most = max(counts.values(), default=0) or 1
    bars = []
    for i, (name, count) in enumerate(counts.items()):
        y = 24 * i
        bars.append(_tag("text", name, x="0", y=str(y + 16)))
        bars.append(_tag("rect", x="110", y=str(y + 4), width=str(round(300 * count / most)), height="16", fill=COLOURS.get(name, "#444")))
        bars.append(_tag("text", count, x=str(118 + round(300 * count / most)), y=str(y + 16)))
    spoken = f"{title}: " + ", ".join(f"{name} {count}" for name, count in counts.items())
    height = 24 * len(counts)
    return _tag("svg", *bars, viewBox=f"0 0 460 {height}", width="460", height=str(height), role="img", aria_label=spoken, font_size="13")


def _css_text(text: str) -> str:
    """A CSS string. The HTML escapes mean nothing inside a style element, so everything but letters and digits becomes an escape of CSS."""
    return '"' + re.sub(r"[^A-Za-z0-9]", lambda match: f"\\{ord(match[0]):06x}", text) + '"'


def _page_footer(meta: dict) -> str:
    # ponytail: only browsers with page margin boxes repeat this line, the others show the footer at the end once.
    line = _css_text(f"{clean(meta['name'], 80)}, {meta['generated'][:10]}, page ")
    return f"@page {{ margin: 16mm 14mm 20mm; @bottom-center {{ content: {line} counter(page); font: 8pt sans-serif; }} }}"


def _cover(report: dict) -> _Html:
    meta, summary = report["meta"], report["summary"]
    dates = [item["time"][:10] for item in meta["inputs"] if item["time"]]
    period = (min(dates) if min(dates) == max(dates) else f"{min(dates)} to {max(dates)}") if dates else "not recorded"
    counts = ", ".join(f"{sum(statuses[s] for s in OPEN)} {level}" for level, statuses in summary["bySeverity"].items())
    return _tag("header",
                _tag("p", "Security assessment report"),
                _tag("h1", meta["name"]),
                _tag("p", meta["type"]),
                _tag("p", meta["scope"], class_="body"),
                _tag("p", f"Examined: {period}. Report made: {meta['generated'][:10]}."),
                _tag("p", "Overall risk grade"),
                _tag("p", summary["grade"] or "Not graded", class_="grade"),
                _tag("p", "A is the lowest risk and F the highest. ", summary["sentence"]),
                _tag("p", f"Open findings: {counts}."),
                _tag("p", LIMITS))  # fmt: skip


def _executive(report: dict) -> _Html:
    meta, summary = report["meta"], report["summary"]
    register = {entry["id"]: entry for entry in report["register"]}
    overview = [("Type", meta["type"]), ("Scope", meta["scope"]), *((f"{item['source']}", f"{item['name']}, {item['time'] or 'time not recorded'}") for item in meta["inputs"]), *((row["what"], row["answer"]) for row in meta["done"])]
    return _rows([
        _tag("p", "This report describes weaknesses that may still be open. Give it only to people who need it to fix or judge them, and store it as you would store other confidential records."),
        _table("Overview", ["Item", "Value"], overview),
        _tag("h3", "Scorecard"),
        _tag("p", summary["sentence"]),
        _table("Findings by OWASP Top 10 category (2021)", ["Category", "Name", "Open", "All"], ((row["id"] or "", row["name"], row["open"], row["total"]) for row in summary["owasp"])),
        _tag("h3", "What was checked"),
        _table("Areas", ["Area", "How", "Coverage", "Result"], ([row[key] for key in ("area", "how", "coverage", "result")] for row in summary["checked"])),
        *(_rows([_tag("p", f"Limits and problems, {row['area']}:"), _list_of(row["notes"])]) for row in summary["checked"] if row["notes"]),
        _tag("h3", "Key findings"),
        _table("Open Critical and High findings, at most ten", ["Id", "Severity", "Title", "Target"],
               ((_tag("a", id, href=f"#{id}"), _severity(register[id]["severity"]), register[id]["title"], register[id]["target"]) for id in summary["keyFindings"])),
    ])  # fmt: skip


def _facts(entry: dict, detail: dict) -> _Html:
    score = f"{entry['cvss']['score']} ({entry['cvss']['vector']})" if entry["cvss"] else "none"
    facts = [("Severity", _severity(entry["severity"])), ("Status", entry["status"]), ("Target", entry["target"]), ("Asset", entry["asset"]), ("Source", SOURCES.get(entry["source"], "not recorded")),
             ("Weakness", entry["cwe"] or "none given"), ("OWASP", entry["owasp"]), ("CVSS 3.1", score), ("Key", entry["key"])]  # fmt: skip
    if detail["confidence"]:
        facts.append(("Confidence", detail["confidence"]))
    return _table("Facts", ["Item", "Value"], facts)


def _confirm(confirm: dict, scenario: bool) -> _Html:
    parts = [_tag("h4", "How to confirm")]
    if confirm["command"]:
        parts += [_tag("p", "This command only reads. Run it yourself against the site:"), _tag("pre", confirm["command"])]
    if confirm["preconditions"]:
        parts.append(_tag("p", _tag("strong", "What an attacker needs: "), confirm["preconditions"], class_="body"))
    if scenario:
        parts.append(_tag("p", _tag("strong", "Scenario, from reading the code and not carried out: "), confirm["text"], class_="body"))
    else:
        parts.append(_tag("p", confirm["text"], class_="body"))
    return _rows(parts)


def _finding(entry: dict, detail: dict) -> _Html:
    parts = [_tag("div", _tag("h3", f"{entry['id']} {entry['title']}"), _tag("h4", "What was observed"), _tag("p", detail["observed"], class_="body"), class_="head"), _facts(entry, detail)]
    # Reports of earlier versions have no notes.
    parts += [_tag("p", note) for note in detail.get("notes", [])]
    if zones := detail["zones"]:
        shown = [("Exposed surface", zones["exposed"]), ("Root cause", zones["cause"]), ("What is reached", zones["reached"])]
        parts += [_tag("h4", "Business impact"), _tag("p", detail["impact"], class_="body"),
                  _tag("h4", "Attack path"), _tag("ol", *(_tag("li", _tag("strong", label), text) for label, text in shown), class_="zones")]  # fmt: skip
    if detail["steps"]:
        parts.append(_table("Steps through the code", ["Step", "Place", "What happens"], ((i, f"{step['file']}:{step['line']}", step["note"]) for i, step in enumerate(detail["steps"], 1))))
    if detail["confirm"]:
        parts += [_confirm(detail["confirm"], entry["source"] == CODE),_tag("h4", "How to fix"), _tag("p", detail["fix"], class_="body")]
    parts.append(_table("History", ["Time", "Status", "Note"], ([item[key] for key in ("time", "status", "note")] for item in detail["history"])))
    return _tag("article", _rows(parts), id=entry["id"])


def _aside_part(aside: list[dict]) -> list[_Html]:
    if not aside:
        return []
    rows = ((_severity(row["severity"]), row["title"], row["asset"], row["target"], row["state"], row["reason"] or "none given", row["note"]) for row in aside)
    return [
        _tag("h3", "Set aside by the user"),
        _tag("p", "The user of the tool dismissed these findings or called them false positives. They are not in the register and do not count in the grade."),
        _table(f"{_number(len(aside), 'finding')} set aside by the user", ["Severity", "Title", "Asset", "Target", "State", "Reason", "Note"], rows),
    ]


def _findings(report: dict) -> _Html:
    summary, register = report["summary"], report["register"]
    distribution = [(_severity(level), *(statuses[status] for status in STATUSES), sum(statuses.values())) for level, statuses in summary["bySeverity"].items()]
    return _rows([
        _tag("h3", "Distribution"),
        _chart("Open findings by severity", {level: sum(statuses[s] for s in OPEN) for level, statuses in summary["bySeverity"].items()}),
        _chart("All findings by status", summary["byStatus"]),
        _table("Findings by severity and status", ["Severity", *map(str.capitalize, STATUSES), "All"], distribution),
        _tag("h3", "Register"),
        _tag("p", "The ids belong to this report. The key of a finding stays the same from report to report."),
        _table("All findings", ["Id", "Severity", "Title", "Target", "Weakness", "CVSS", "Status"],
               ((_tag("a", e["id"], href=f"#{e['id']}"), _severity(e["severity"]), e["title"], e["target"], e["cwe"], e["cvss"] and e["cvss"]["score"], e["status"]) for e in register)),
        *(_finding(entry, detail) for entry, detail in zip(register, report["details"])),
        *_aside_part(report.get("setAside", [])),
        _tag("h3", "Remediation status"),
        _table("Status of each finding", ["Id", "Title", "First recorded", "Status", "Why"],
               ((e["id"], e["title"], d["history"][0]["time"][:10], e["status"], d["history"][-1]["note"]) for e, d in zip(register, report["details"]))),
    ])  # fmt: skip


def _named_table(caption: str, head: str, rows: list[dict]) -> _Html:
    return _table(caption, [head, "Hosts"], ((row["name"], row["hosts"]) for row in rows))


def _reconnaissance(found: dict) -> _Html:
    part = found["reconnaissance"]
    return _rows([
        _tag("p", part["statement"]),
        _tag("p", f"Domain {found['domain']}: {_number(part['lookups'], 'look-up')}, {_number(part['hosts'], 'host')}, {_number(part['records'], 'DNS record')}."),
        _table("Sources", ["Source", "Requests", "Failed", "Names found"], ([row[key] for key in ("name", "requests", "failures", "names")] for row in part["sources"])),
        _table(f"Sample of the DNS records, {len(part['sample'])} of {part['records']}", ["Name", "Type", "Value"], ([row[key] for key in ("name", "type", "value")] for row in part["sample"])),
    ])  # fmt: skip


def _attack_surface(found: dict) -> _Html:
    part = found["attackSurface"]
    attached = part.get("attached", [])
    return _rows([
        *([_tag("p", "Web checks came with the data of the discovery. This assessment did not make them and cannot confirm them, so they are not in the findings, the requests or the grade."),
           _table("Web checks attached to the discovery", ["Host", "Site", "What it lists", "Requests it lists"], ((row["host"], row["origin"], "; ".join(row["findings"]), row["requests"]) for row in attached))] if attached else []),
        _named_table("Hosts by category", "Category", part["byCategory"]),
        _named_table("Hosts by status", "Status", part["byStatus"]),
        _table("Hosts with open findings", ["Host", "Open findings"], ((row["host"], row["open"]) for row in part["withFindings"])),
    ])  # fmt: skip


def _infrastructure(found: dict) -> _Html:
    part = found["infrastructure"]
    return _rows([
        _table("Providers", ["Provider", "Hosts", "Share", "Evidence"], ((row["name"], row["hosts"], "" if row["share"] is None else f"{row['share']}%", row["evidence"]) for row in part["providers"])),
        _table("Technologies", ["Technology", "Evidence"], ((row["name"], row["evidence"]) for row in part["technologies"])),
    ])  # fmt: skip


def _email(found: dict) -> _Html:
    part = found["email"]
    return _rows([
        _tag("p", _tag("strong", f"Grade {part['grade'] or 'not given'}."), f" {part['reason']} A is the best and F the worst. This grade is about forged mail only and does not change the overall grade."),
        _table("Controls", ["Control", "Result", "What it means"], ([row[key] for key in ("name", "result", "sentence")] for row in part["controls"])),
    ])  # fmt: skip


USAGE = {"requests": "Conversations", "calls": "API calls", "maxCalls": "Limit of calls", "inputTokens": "Tokens in", "outputTokens": "Tokens out", "candidates": "Candidates", "verified": "Verified", "dropped": "Dropped"}


def _evidence_part(report: dict) -> _Html:
    part = report["evidence"]
    return _rows([
        _tag("p", "These are all requests that the passive web checks made, and what each audit used."),
        _table("Requests", ["Method", "Address", "Status", "Seconds"], ((row["method"], row["address"], row["status"] or row["error"] or "no answer", row.get("seconds")) for row in part["requests"])),
        _table("Requests per site", ["Site", "Requests"], ((row["origin"], row["requests"]) for row in part["perHost"])),
        _table("Audits", ["Repository", *USAGE.values()], ((row["repository"], *(row.get(name, "") for name in USAGE)) for row in part["audits"])),
        _table("Repository scans", ["Repository", "Completed scanner families", "Errors"], ((row["repository"], ", ".join(row["families"]), "; ".join(row["errors"])) for row in part.get("scans", []))),
    ])  # fmt: skip


def _appendix_part(report: dict) -> _Html:
    part = report["appendices"]
    methods, compliance = part["methodology"], part["compliance"]
    return _rows([
        _tag("h3", "Methodology"),
        _tag("p", methods["limits"]),
        _table("Methods", ["Method", "Used here", "What it does", "What it does not do"], ((row["name"], "yes" if row["used"] else "no", row["does"], row["doesNot"]) for row in methods["inputs"])),
        _tag("h3", "Coverage"),
        _table("What each method looks for", ["Family", "Looked for", "Method", "Weakness ids"], ((row["family"], row["lookedFor"], row["by"], ", ".join(row["cwes"])) for row in part["coverage"])),
        _tag("h3", "Severity scale"),
        _tag("p", "A finding has the severity that the tool gave it: critical is Critical, major is High and minor is Low. A CVSS score in a higher band raises it to that band. A lower one does not lower it."),
        _table("Severities", ["Severity", "CVSS 3.1", "Meaning"], ((_severity(row["level"]), row["band"], row["meaning"]) for row in part["severityScale"])),
        _tag("p", "An unverified finding counts in the grade like an open one, because it was open when it was last seen. One that had been fixed before does not count, nor does one that the user set aside. There is no grade when nothing was examined."),
        _table("Overall grade, the first row that applies",["Grade", "When"], ((row["grade"], row["reason"]) for row in part["gradeScale"])),
        _tag("h3", "Compliance mapping"),
        _tag("p", compliance["statement"]),
        _table("Categories and controls", ["Category", "Name", "Controls"], ((row["id"], row["name"], ", ".join(row["controls"])) for row in compliance["categories"])),
        _table("Status of the controls", ["Framework", "Control", "Subject", "Categories", "Status", "Findings"],
               ((row["framework"], row["control"], row["title"], ", ".join(row["categories"]), row["status"], ", ".join(f"{f['id']} ({f['status']})" for f in row["findings"])) for row in compliance["controls"])),
        _tag("h3", "Glossary"),
        _table("Terms", ["Term", "Meaning"], ((row["term"], row["meaning"]) for row in part["glossary"])),
    ])  # fmt: skip


def render_html(report: dict) -> str:
    """What build_assessment() returned as one HTML document without scripts and without anything from elsewhere."""
    meta, found = report["meta"], report["discovery"]
    sections = [("summary", "Executive summary", _executive(report)), ("findings", "Findings", _findings(report))]
    if found:
        sections += [("reconnaissance", "Reconnaissance", _reconnaissance(found)), ("attack-surface", "Attack surface", _attack_surface(found)),
                     ("infrastructure", "Infrastructure footprint", _infrastructure(found)), ("email", "Email security", _email(found))]  # fmt: skip
    sections += [("evidence", "Evidence", _evidence_part(report)), ("appendices", "Appendices", _appendix_part(report))]
    contents = _tag("nav", _tag("h2", "Contents"), _tag("ol", *(_tag("li", _tag("a", title, href=f"#{id}")) for id, title, _ in sections)), aria_label="Contents")
    body = _rows([
        _cover(report),
        contents,
        _tag("main", *(_tag("section", _tag("h2", title), content, id=id) for id, title, content in sections)),
        _tag("footer", f"{meta['name']}, {meta['generated'][:10]}. Made with {meta['tool']['name']} {meta['tool']['version']}."),
    ])  # fmt: skip
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>{_escape_html(meta['name'])}: security assessment report</title>
<style>{STYLE}{_page_footer(meta)}
</style>
</head>
<body>
{body}
</body>
</html>
"""
