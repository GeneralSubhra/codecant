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

A discovery that this tool ran itself is evidence like any other: the web checks of its hosts are runs, and so are the
email records. One that a caller supplies is only shown, because nobody can tell who made it.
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
from .dast import CHECKS, USER_AGENT
from .scanners import crypto, iac, sast, supplychain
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
# Of a DNS record in the section on email. The discovery keeps no more.
MAX_RECORD = 500
# Of one provider or technology.
MAX_EVIDENCE = 5
# Why the basis of the grade is partial, before it refers to the rest.
MAX_REASONS = 5
# Of a discovery. The second and third are of the web checks attached to its hosts, and the last is of each list of requests.
MAX_HOSTS = 2000
MAX_ATTACHED_CHECKS = 50
MAX_ATTACHED_FINDINGS = 50
MAX_REQUESTS = 2000

LEVELS = ("Critical", "High", "Medium", "Low")
STATUSES = ("open", "reopened", "fixed", "unverified")
# A finding that came back is as open as any other.
OPEN = ("open", "reopened")
CODE, SCAN, WEB, EMAIL = "code-audit", "repository-scan", "web-check", "email-records"
SOURCES = {CODE: "Code audit", SCAN: "Repository scan", WEB: "Web check", EMAIL: "Email records"}
# The tool's three levels on the scale of the report. Medium comes only from a CVSS score.
LEVEL_OF = {"critical": "Critical", "major": "High", "minor": "Low"}
NOT_RECORDED = "Not recorded"
# The states that a user can give a finding in the dashboard, apart from open.
SET_ASIDE = ("dismissed", "false_positive")
# Why a finding of a fixed rule is fixed.
AGAIN = {SCAN: "The repository was scanned again", WEB: "The site was checked again", EMAIL: "The records were looked up again"}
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
# The weaknesses and the categories that the rules of each scanner can report. The licence scanner and the AI review have no fixed ones.
SCANNER_CWES = {
    "sast": {int(rule.cwe[4:]) for rule in (*sast.PYTHON_RULES.values(), *sast.JS_RULES.values()) if rule.cwe},
    "iac": {int(rule.cwe[4:]) for rule in iac.RULES.values() if rule.cwe},
    "crypto": {int(rule.cwe[4:]) for rule in crypto.RULES.values() if rule.cwe},
    # Only integrity: its rules on paths, TLS and SHA-1 look at manifests, and would claim that the code was examined for these.
    "supplychain": {int(rule.cwe[4:]) for rule in supplychain.RULES.values() if rule.cwe} & {*OWASP_CWES["A08"]},
    **{kind: {cwe} for kind, cwe in SCANNER_CWE.items()},
}
# What the static analysis looks for in Python files only. A stored scan does not say which languages the repository has.
PYTHON_ONLY = {918}
SCANNER_CATEGORIES = {
    **{kind: {CATEGORY_OF[cwe] for cwe in cwes if cwe in CATEGORY_OF} for kind, cwes in SCANNER_CWES.items()},
    **{kind: {category} for kind, category in SCANNER_CATEGORY.items()},
}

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
PASSED = {check.rule: check.passed for check in CHECKS}
SECURITY_TXT = "/.well-known/security.txt"

# For each email control: its rule, what it can mean for the organisation, where its record is, what to publish, and how to read the record.
# The templates have no values of the user in them, because the tool does not know who sends mail for the domain.
EMAIL_RULES = {
    "spf": ("OC-EMAIL-SPF", "Receivers have less to tell forged mail in the name of the domain from genuine mail.", "{domain}",
            "Publish one TXT record at {domain} that lists every service that sends mail for the domain. As a template:\nv=spf1 include:<SPF name of your mail service> -all\nFor a domain that sends no mail:\nv=spf1 -all",
            "The weakness is confirmed if the line that starts with v=spf1 is as described above, or if there is none."),
    "dkim": ("OC-EMAIL-DKIM", "If the mail of the domain has no valid signature, receivers cannot check that it is genuine and unchanged.", "default._domainkey.{domain}",
             "If your mail service does not sign yet, turn on DKIM there, and publish the key that it gives, of at least 2048 bits. As a template, a TXT record at <selector>._domainkey.{domain}:\nv=DKIM1; k=rsa; p=<public key from your mail service>",
             "Put the selector that your mail service uses in place of the first part of the name. The weakness is confirmed if no key is shown for it, or a short one."),
    "dmarc": ("OC-EMAIL-DMARC", "Forged mail in the name of the domain can reach customers and staff, because receivers are not told to refuse it.", "_dmarc.{domain}",
              "Publish one TXT record at _dmarc.{domain}. As a template, to see first who sends mail for the domain:\nv=DMARC1; p=none; rua=mailto:<mailbox for the reports>\nOnce the reports show only your own services, change it to:\nv=DMARC1; p=reject; rua=mailto:<mailbox for the reports>",
              "The weakness is confirmed if the line that starts with v=DMARC1 is as described above, or if there is none."),
}  # fmt: skip
# The severity of each state of a control that is not a pass, its weakness and its title. The states are those of recon.CONTROLS.
# Medium is for a control that does nothing, and Low for one that is there but weak or that could not be found for certain.
EMAIL_STATES = {
    ("spf", "missing"): ("Medium", 290, "No SPF record"),
    ("spf", "several"): ("Medium", 290, "Several SPF records, which receivers ignore"),
    ("spf", "open"): ("Medium", 290, "SPF record allows every server"),
    ("spf", "too-many-lookups"): ("Medium", 290, "SPF record needs too many DNS look-ups"),
    ("spf", "neutral"): ("Low", 290, "SPF record does not say what to do with other servers"),
    ("spf", "delegated"): ("Low", None, "SPF record hands over to another domain, which was not followed"),
    ("dkim", "missing"): ("Low", None, "DKIM key not found among the selectors tried"),
    ("dkim", "weak"): ("Low", 326, "DKIM key is shorter than 2048 bits"),
    ("dmarc", "missing"): ("Medium", 290, "No DMARC record"),
    ("dmarc", "several"): ("Medium", 290, "Several DMARC records, which receivers ignore"),
    ("dmarc", "invalid"): ("Medium", 290, "DMARC record has no valid policy"),
    ("dmarc", "none"): ("Medium", 290, "DMARC policy is none"),
    ("dmarc", "partial"): ("Low", 290, "DMARC policy applies to a part of the mail only"),
    ("dmarc", "open-subdomains"): ("Low", 290, "DMARC policy is none for subdomains"),
}
# For a state that is not in the table.
EMAIL_LEVELS = {"fail": "Medium", "warn": "Low"}
# What the SPF record of a domain names when it sends mail through the provider that receives its mail.
MAIL_SENDERS = {"Google Workspace": "google.com", "Microsoft 365": "outlook.com", "Zoho Mail": "zoho", "Proton Mail": "protonmail.ch", "Fastmail": "messagingengine.com"}
# How the evidence for a provider starts, and what it does for the domain.
ROLES = {"CNAME of ": "hosting", "Server header of ": "hosting", "NS of ": "DNS", "MX of ": "mail"}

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
    ("Email", "SPF, DKIM and DMARC records in the public DNS", (), tuple(row[0] for row in EMAIL_RULES.values())),
)  # fmt: skip
AUDIT_CATEGORIES = {CATEGORY_OF.get(cwe) for row in COVERAGE for cwe in row[2]} - {None}
NOT_EXAMINED = "not examined in this assessment"

SEVERITY_SCALE = (
    ("Critical", "9.0 to 10.0", "An attacker can cause serious loss and needs nothing unusual. Fix it before anything else, if possible within 2 days."),
    ("High", "7.0 to 8.9", "Serious harm is realistic, though the attacker may need something first, such as an ordinary account. Fix it in the current cycle of work, if possible within 7 days."),
    ("Medium", "4.0 to 6.9", "The harm is limited, or the conditions are hard to meet. Plan the fix, if possible within 30 days."),
    ("Low", "0.1 to 3.9", "A protection is missing or little is gained by an attacker. Fix it along with other work, if possible within 90 days."),
)
STATUS_MEANING = (
    ("open", "It was there when it was last looked for, and no earlier report called it fixed."),
    ("reopened", "It was there when it was last looked for, after an earlier report had called it fixed."),
    ("fixed", "Its rule was evaluated again on the same site, repository or domain, and it was not found. No attack was repeated."),
    ("unverified", "It is known from earlier, and nothing in this assessment could show whether it is still there."),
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
    '"No exception observed" means only that weakness classes of the control were looked for and that no open finding of this report maps to it, not that the control works. '
    '"Not examined" means that nothing in this assessment looked for any of them.'
)

METHODS = (
    (CODE, "Source code audit",
     "A language model reads the tracked files of the repository, maps where input from outside enters, and follows it through the code. Every step of a path has to cite a file and line that exist. A second pass tries to refute each candidate, and only those it confirms are reported.",
     "It runs no code and contacts no application, so no finding was demonstrated on a running system. A model can miss weaknesses and can be wrong, and a second run can find other ones."),
    (SCAN, "Repository scanners",
     "Static analysis, secrets, infrastructure, dependency, licence, cryptography, and code-quality scanners examine the tracked repository. The AI review is included only when that scan was configured to run it.",
     "These scanners do not build or run the application. Dependency advisories are only checked when the OSV lookup was enabled, and files or scanner families can be left out."),
    (WEB, "Passive web check",
     f"A few plain requests ask for the front page of a site over https and http and for its security.txt. They name themselves as {USER_AGENT}, not as a browser, so a firewall can answer them differently. The answers are compared with a fixed list of rules.",
     "It sends no credentials, form data or attack input, and visits no other page of the site. What lies behind a login or on other pages was not seen."),
    ("discovery", "Passive discovery",
     "Public sources run by third parties, such as certificate logs and DNS resolvers, are asked what they know about the domain. The passive web check then opens the front pages of the hosts that have a public address.",
     "The look-ups send nothing to the hosts of the organisation, only the web checks do. A host that no public source knows of is not found. DKIM selectors cannot be listed, so only common ones are tried."),
)  # fmt: skip
LIMITS = "No weakness was exploited, no credentials were used or guessed, and availability was not tested. A scenario in this report describes what the code or the answers suggest, not something that was done. The report shows one moment, and later changes can open new gaps."

GLOSSARY = (
    ("Certificate log", "A public list of the certificates that were issued, which shows names of hosts."),
    ("CSP", "Content-Security-Policy, a header that tells the browser which scripts and other content a page may load."),
    ("CVSS", "A public formula that turns the properties of a vulnerability into a score from 0 to 10."),
    ("CWE", "A public list of kinds of software weakness, each with a number."),
    ("DKIM", "A signature on outgoing mail that receivers can check against a key in the DNS."),
    ("DMARC", "A DNS record that tells receivers what to do with mail that fails SPF and DKIM."),
    ("Entry point", "A place where data from outside reaches a program, such as the address of a web page."),
    ("Finding", "One weakness in one place, with what was seen and how to fix it."),
    ("HSTS", "Strict-Transport-Security, a header that tells the browser to use https only."),
    ("Origin", "The scheme, host and port of a web site."),
    ("OWASP Top 10", "A widely used list of the ten most important groups of risks for web applications. This report uses the edition of 2021."),
    ("Passive", "Only looking at what is shown to anyone who asks, without trying to break anything."),
    ("security.txt", "A file on a web site that says where to report a weakness."),
    ("Selector", "The name under which a DKIM key is published. A domain can have several, and they cannot be listed from outside."),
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


def _header_text(header: dict) -> str:
    """A response header as the check stored it: of a cookie only its name and attributes, and of some others only the name."""
    if "cookie" in header:
        return _line(f"set-cookie: {_line(header['cookie'])} (attributes: {', '.join(map(str, _list(header.get('attributes')))) or 'none'})")
    return _line(f"{_line(header.get('name'))}: {'(value not stored)' if header.get('value') is None else header['value']}")


def _certificate(tls: dict) -> str:
    """What the check stored about the connection."""
    if not tls:
        return ""
    facts = [_line(tls.get("protocol")), f"issued by {_line(tls['issuer'])}" if tls.get("issuer") else "", f"valid until {_line(tls['not_after'])}" if tls.get("not_after") else "", _line(tls.get("reason"))]
    return ", ".join(filter(None, facts))


def _not_checked(result: dict, target: dict) -> dict[str, str]:
    """The rules that a check could not evaluate, each with the reason. The dashboard keeps the list beside the target."""
    reasons = {_line(entry.get("rule")): _line(entry.get("reason")) or "no reason was recorded" for entry in _dicts(target.get("not_checked") or result.get("notChecked"))}
    if passed := _dicts(result.get("passed")):
        # A rule that is newer than the check has no result.
        known = {_line(entry.get("rule")) for entry in [*passed, *_dicts(result.get("findings"))]} | {*reasons}
        reasons.update({check.rule: "the check has no result for this rule" for check in CHECKS if check.rule not in known})
    return reasons


def _web_run(check: dict, by_discovery: bool = False) -> dict:
    result = check["result"]
    target = _dict(result.get("target"))
    requests = _dicts(result.get("requests"))
    examined = not check.get("failed") and bool(target.get("origin")) and (bool(target.get("tls")) or any(request.get("status") for request in requests))
    return {
        "source": WEB,
        "byDiscovery": by_discovery,
        # A host of a discovery that has no web site, which is not a check that went wrong.
        "silent": by_discovery and not examined,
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
        "notChecked": _not_checked(result, target),
        "fallback": target.get("evaluated_on") == "fallback",
        # Checks of earlier versions do not say it.
        "frontMissing": examined and target.get("evaluated_on", "front") != "front",
        "frontStatus": _whole(target.get("front_status")),
        "certificate": _certificate(_dict(target.get("tls"))),
        "requests": [
            {
                "origin": _line(target.get("origin")),
                "by": "discovery" if by_discovery else "web check",
                "time": _line(check.get("time"), MAX_KEY),
                "headers": [_header_text(header) for header in _dicts(request.get("headers"))[:MAX_ROWS]],
                "method": _line(request.get("method"), 20),
                "address": _line(request.get("address")),
                "status": request.get("status") if type(request.get("status")) is int else None,
                "seconds": request["seconds"] if type(request.get("seconds")) in (int, float) and 0 <= request["seconds"] < 86400 else None,
                "error": _line(request.get("error")),
            }
            for request in requests
        ],
    }


def _email_records(discovery: dict, control: str) -> list[dict]:
    """The records of an email control as they were published."""
    domain, found = _line(discovery.get("domain")), []
    for record in _dicts(discovery.get("dns")):
        name, value = _line(record.get("name")), _line(record.get("value"), MAX_RECORD)
        if record.get("type") != "TXT":
            continue
        if {"spf": name == domain and value.lower().startswith("v=spf1"), "dkim": name.endswith(f"._domainkey.{domain}"), "dmarc": name == f"_dmarc.{domain}"}[control]:
            found.append({"name": name, "value": value})
    return found[:MAX_ROWS]


def _controls_of(discovery: dict) -> dict[str, dict]:
    controls = _dict(_dict(discovery.get("email")).get("controls"))
    return {name: _dict(controls.get(name)) for name in EMAIL_RULES}


def _selectors(control: dict) -> str:
    return ", ".join(_line(name, MAX_KEY) for name in _list(control.get("tried"))[:MAX_ROWS])


def _email_finding(discovery: dict, name: str, control: dict) -> dict:
    """The finding for a control that failed or that has a warning."""
    result, records = control["result"], _email_records(discovery, name)
    level, cwe, title = EMAIL_STATES.get((name, control.get("state")), (EMAIL_LEVELS[result], None, f"{name.upper()} does not fully protect the domain"))
    shown = "\n".join(f"{record['name']} TXT {record['value']}" for record in records)
    absent = f"No key was found among the selectors tried: {_selectors(control) or 'not recorded'}." if name == "dkim" else "No such record was found."
    return {
        "rule": EMAIL_RULES[name][0],
        "control": name,
        "severity": level,
        "cwe": f"CWE-{cwe}" if cwe else None,
        "title": title,
        "body": f"{_line(control.get('sentence')) or 'The control did not pass.'}\n" + (f"As published:\n{shown}" if shown else absent),
    }


def _email_run(discovery: dict) -> dict:
    """The look-ups of the email records of a discovery that this tool made."""
    controls, domain = _controls_of(discovery), _line(discovery.get("domain"), MAX_LINE)
    not_checked = {EMAIL_RULES[name][0]: "its records could not be looked up" for name, control in controls.items() if control.get("result") not in ("pass", "warn", "fail")}
    examined = len(not_checked) < len(controls)
    return {
        "source": EMAIL,
        "asset": domain,
        "assetId": domain,
        "time": _line(discovery.get("time"), MAX_KEY),
        "failed": not examined,
        "examined": examined,
        "complete": examined,
        "errors": [],
        "findings": [_email_finding(discovery, name, control) for name, control in controls.items() if control.get("result") in EMAIL_LEVELS],
        "notChecked": not_checked,
        "grade": _email_grade(discovery),
    }


def _email_grade(discovery: dict) -> str | None:
    grade = _dict(discovery.get("email")).get("grade")
    return grade if grade in tuple("ABCDEF") else None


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
    cwe = _cwe(finding.get("cwe")) if run["source"] != WEB else WEB_RULES.get(rule, (None,))[0]
    scanner = _line(finding.get("kind"), MAX_KEY) if run["source"] == SCAN else None
    score = _score(finding)
    return {
        "key": _key(run, finding),
        "source": run["source"],
        "scanner": scanner,
        "asset": run["asset"],
        "assetId": run["assetId"],
        "rule": rule,
        "severity": finding["severity"] if run["source"] == EMAIL else _level(finding["severity"], score),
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
        "assetId": _line(entry.get("assetId")) or (asset if source in (WEB, EMAIL) else None),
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
    """Also of the email records, whose rules are fixed in the same way."""
    if not run["complete"]:
        return "The site could not be checked" if run["source"] == WEB else "The records could not be looked up"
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
            return run, f"{AGAIN[entry['source']]} and this was not found"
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


def _event(status: str, evidence: str, reported: str, note: str) -> dict:
    """A row of a history. Its time is that of the evidence, and of the report only when there was no new evidence."""
    return {"time": reported if status == "unverified" else evidence or "not recorded", "status": status, "note": note, "reported": reported}


def _with_checks(history: list[dict], entry: dict, checks: list[dict]) -> list[dict]:
    """The history of a web finding with a row for each check of the site that no report rests on, from the first that has the finding."""
    known, rows = {entry["asOf"], *(item["time"] for item in history)}, list(history)
    seen = []
    for check in checks:
        if _subject(check) != _subject(entry) or check["time"] in known or _gap(check, entry):
            continue
        found = any(_line(finding.get("rule"), MAX_KEY) == entry["rule"] for finding in check["findings"])
        if found or seen or history and _when(check["time"]) > _when(history[0]["time"]):
            seen.append({"time": check["time"], "status": "seen" if found else "not seen", "note": "A check of the site that no report rests on", "reported": ""})
    for item in seen[-MAX_ROWS:]:
        at = next((i for i, row in enumerate(rows) if _when(row["time"]) > _when(item["time"])), len(rows))
        rows.insert(at, item)
    return rows


def _with_history(found: list[tuple[dict, dict, dict]], earlier: Iterable[dict], runs: list[dict], generated: str, checks: list[dict]) -> list[dict]:
    """A row {entry, run, finding, history} for each finding, and for each one that only the earlier registers have.

    The `checks` of web sites only add to the history. What a status rests on are the runs and the earlier registers.
    """
    ordered = sorted(((_line(item["time"], MAX_KEY), item["register"]) for item in earlier), key=lambda item: _moment(item[0]))
    registers = [(time, [_earlier_entry(entry, time) for entry in entries]) for time, entries in ordered]
    identity = _identities(registers, [entry for entry, _, _ in found])
    # Where a newer audit that did not fail was given too, it does not have the findings that are left of an older one.
    latest = {_subject(run): run for run in runs if not run["failed"]}
    past: dict[tuple, list[dict]] = {}
    last_entry: dict[tuple, dict] = {}
    for time, entries in registers:
        for name, entry in {identity(entry): entry for entry in entries}.items():
            past.setdefault(name, []).append(_event(entry["status"], entry["asOf"], time, "From an earlier assessment"))
            if entry["source"] or name not in last_entry:
                last_entry[name] = entry
    rows, names = [], set()

    def last_known(history: list[dict]) -> str | None:
        return next((item["status"] for item in reversed(history) if item["status"] != "unverified"), None)

    def add(entry: dict, run: dict | None, finding: dict | None, history: list[dict], status: str, note: str) -> None:
        known = last_known(history) or (run and "open") if status == "unverified" else status
        history = _with_checks(history, entry, checks) if entry["source"] == WEB else history
        rows.append({"entry": {**entry, "status": status, "lastKnown": known}, "run": run, "finding": finding, "history": [*history, _event(status, entry["asOf"], generated, note)]})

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


def _answer(run: dict, rule: str) -> dict | None:
    """The stored answer that a rule was judged on, and None when the check has no such request."""
    of_file = [request for request in run["requests"] if request["address"].endswith(SECURITY_TXT)]
    front = [request for request in run["requests"] if request not in of_file]
    if rule == "OC-WEB-SECURITY-TXT" or run["fallback"] and rule in HEADER_RULES:
        judged = of_file
    elif rule == "OC-WEB-PLAIN-HTTP":
        judged = [request for request in front if request["address"].startswith("http://")]
    else:
        judged = [request for request in front if request["status"] and not 300 <= request["status"] < 400] or front
    if not judged:
        return None
    return {**{key: judged[0][key] for key in ("address", "status", "error", "headers")}, "time": run["time"], "certificate": run["certificate"]}


def _web_detail(run: dict, finding: dict) -> dict:
    rule = _line(finding.get("rule"), MAX_KEY)
    _, impact, reached, _, reading = WEB_RULES.get(rule, (None, "Not stated for this rule.", None, None, ""))
    advice = ADVICE.get(rule, "")
    body = str(finding["body"])
    before, _, after = body.partition(advice) if advice else (body, "", "")
    # The first sentence of the advice says what follows from what was observed, and the rest what to do.
    consequence, _, fix = advice.partition(". ")
    command = confirm_command(rule, run["origin"], run["fallback"])
    return {
        "observed": _prose(" ".join(filter(None, (before.strip(), f"{consequence}." if fix else "", after.strip())))),
        "impact": impact,
        "zones": {"exposed": run["asset"], "cause": _line(finding["title"], MAX_NAME), "reached": reached} if reached else None,
        "steps": [],
        "confirm": {"command": command, "text": reading if command else "No command is given, because there is none for this rule or the address is not a plain one.", "preconditions": ""},
        "fix": fix or advice or "See what was observed.",
        "retest": f"Check the site again. This is then in the list of rules that passed: {PASSED[rule]}." if rule in PASSED else "",
        "answer": _answer(run, rule),
        "confidence": "",
    }


def _email_detail(run: dict, finding: dict) -> dict:
    _, impact, name, fix, reading = EMAIL_RULES[finding["control"]]
    name = name.format(domain=run["asset"])
    command = f"dig +short TXT {shlex.quote(name)}" if ORIGIN.fullmatch(f"https://{name}") else None
    return {
        "observed": _prose(finding["body"]),
        "impact": impact,
        "zones": None,
        "steps": [],
        "confirm": {"command": command, "text": reading if command else "No command is given, because the domain is not a plain name.", "preconditions": ""},
        "fix": _prose(fix.format(domain=run["asset"])),
        "retest": f"Run the discovery of the domain again. The result of {finding['control'].upper()} is pass once the last record above is in place and can be found.",
        "confidence": "",
    }


def _references(entry: dict) -> list[str]:
    """Addresses to read, as text, because the report links to nothing outside of it."""
    category = entry["owasp"][:3]
    found = [f"https://cwe.mitre.org/data/definitions/{entry['cwe'][4:]}.html"] if entry["cwe"] else []
    if category in OWASP:
        found.append(f"https://owasp.org/Top10/{category}_2021-{OWASP[category].replace(' ', '_')}{'_%28SSRF%29' if category == 'A10' else ''}/")
    return found


def _controls(entry: dict) -> list[str]:
    return [f"{framework} {control}" for framework, control in COMPLIANCE.get(entry["owasp"][:3], ())]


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
            "impact": _prose(finding.get("impact")) or "The scanner does not state one.",
            "zones": None,
            "steps": [],
            "confirm": {"command": None, "text": "Re-run the relevant repository scanner and inspect the cited file and line.", "preconditions": ""},
            "fix": _prose(finding.get("fix") or finding.get("remediation")) or "See what was observed.",
            "confidence": "",
        }
    else:
        found = (_email_detail if row["run"]["source"] == EMAIL else _web_detail)(row["run"], row["finding"])
    entry = row["entry"]
    return {"id": id, "retest": "", "answer": None, **found, "controls": _controls(entry), "references": _references(entry), "notes": _notes(row, runs), "history": row["history"]}


# The summary


def _grade_row(entries: Iterable[dict]) -> tuple:
    levels = Counter(entry["severity"] for entry in entries)
    return next(row for row in GRADES if sum(levels[level] for level in row[1]) >= row[2])


def _grade(register: list[dict], runs: list[dict], aside: int, incomplete: bool) -> dict:
    # DNS records alone do not make a grade, because no part of the application was looked at.
    if not any(run["examined"] and run["source"] != EMAIL for run in runs):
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
            sentence += " One of a scanner, a web check or the email records counts until its rule is evaluated again."
    if others := len(unverified) - len(doubtful):
        sentence += f" {_number(others, 'earlier finding')} could not be verified this time and did not count, because of an earlier fix or because no severity is recorded."
    if aside:
        sentence += f" {_number(aside, 'finding')} that the user set aside did not count."
    if incomplete or not all(run["complete"] or run.get("silent") for run in runs):
        sentence += " Part of the assessment is incomplete, see what was checked."
    return {"grade": grade, "sentence": sentence}


# What the grade rests on


def _sites(runs: list[dict]) -> dict[str, list[dict]]:
    """The checks that examined each site, the newest last."""
    sites: dict[str, list[dict]] = {}
    for run in runs:
        if run["source"] == WEB and run["examined"]:
            sites.setdefault(run["assetId"], []).append(run)
    return sites


def _evaluated(checks: list[dict]) -> set[str]:
    """The rules that at least one of the checks of a site could evaluate."""
    return {check.rule for check in CHECKS if any(check.rule not in run["notChecked"] for run in checks)}


def _front_gap(run: dict) -> str:
    """What it means that a check did not see the front page."""
    if not run["frontMissing"]:
        return ""
    status = run["frontStatus"]
    why = "redirects to an address that was not followed" if 300 <= status < 400 else f"was not served to this tool (status {status})" if status else "was not served to this tool"
    return f"The front page of {run['asset']} {why}, so {len(run['notChecked'])} of {len(CHECKS)} rules were not evaluated in its last check. That little or nothing was found there does not show that the site is in order."


def _source_gaps(discovery: dict) -> list[tuple[str, str]]:
    """Each source of a discovery that gave less than it could: in a few words, and as a sentence with what follows from it."""
    gaps, sources, domain = [], _dict(discovery.get("sources")), _line(discovery.get("domain"))
    log, dns = _dict(sources.get("certificate_log")), _dict(sources.get("dns"))
    names = {_line(host.get("name")) for host in _dicts(discovery.get("hosts"))}
    if log and not _whole(log.get("names")):
        short = "the certificate log failed" if _whole(log.get("failures")) else "the certificate log listed no names"
        only = f" The host list contains only the names that are always tried, {domain} and www.{domain}." if names <= {domain, f"www.{domain}"} else ""
        gaps.append((f"{short}, so subdomains were not discovered", f"{short[0].upper()}{short[1:]}, so subdomains were not discovered.{only} Other hosts can exist, and the attack surface in this report is therefore incomplete."))
    if failures := _whole(dns.get("failures")):
        what = f"{failures} of {_whole(dns.get('requests'))} DNS look-ups failed"
        gaps.append((what, f"{what}, so hosts, addresses and records can be missing, and the attack surface in this report is therefore incomplete."))
    for error in _list(discovery.get("errors"))[:MAX_ROWS]:
        # What the discovery says itself, and _bounded().
        if "because the limit is" in str(error) or str(error).startswith("Only the first "):
            gaps.append(("the discovery was cut short by a limit", f"The discovery was cut short by a limit, so the attack surface in this report is incomplete: {_line(error).rstrip('.')}."))
    if limited := sum(any("because the limit is" in str(note) for note in _list(host.get("notes"))) for host in _dicts(discovery.get("hosts"))):
        gaps.append((f"{_number(limited, 'host')} not looked at because of a limit", f"{_number(limited, 'host')} of the list could not be looked up or checked because of a limit, so nothing is known about what is there."))
    return gaps


def _site_reasons(runs: list[dict]) -> list[str]:
    reasons = []
    for origin, checks in _sites(runs).items():
        if missing := len(CHECKS) - len(_evaluated(checks)):
            front = ", because its front page was not seen" if all(run["frontMissing"] for run in checks) else ""
            reasons.append(f"{missing} of {len(CHECKS)} rules were not evaluated on {origin}{front}")
    return reasons


def _partial_reasons(runs: list[dict], discovery: dict | None) -> list[str]:
    """Why the assessment is less than its inputs suggest."""
    reasons = []
    for run in runs:
        if run["complete"] or run.get("silent"):
            continue
        what = {CODE: "the source-code audit of", SCAN: "the repository scan of", WEB: "the web check of", EMAIL: "the look-up of the email records of"}[run["source"]]
        reasons.append(f"{what} {run['asset'] or 'an address'} {'failed' if run['failed'] else 'was partial'}")
    if discovery is not None:
        reasons += dict.fromkeys(short for short, _ in _source_gaps(discovery))
    reasons += [f"{_number(len(run['notChecked']), 'email control')} could not be looked up" for run in runs if run["source"] == EMAIL and run["examined"] and run["notChecked"]]
    return reasons + _site_reasons(runs)


def _basis(runs: list[dict], discovery: dict | None, own: bool) -> str:
    """One line on what the grade rests on, which has to be read before it."""
    examined = {source: {run["assetId"] for run in runs if run["source"] == source and run["examined"]} for source in SOURCES}
    looked_up = discovery is not None and bool(_lookups(discovery))
    parts = [f"{what} {_number(len(examined[source]), noun)}" for source, what, noun in ((CODE, "a source-code audit of", "repository"), (SCAN, "scans of", "repository"), (WEB, "passive checks of", "site")) if examined[source]]
    if looked_up:
        parts.append("public records of one domain" + ("" if own else ", from a discovery that this assessment did not make"))
    if not parts:
        return "Nothing was examined."
    no_code = not examined[CODE] and not examined[SCAN]
    line = f"{'This report examined little, only what is visible from outside. ' if no_code else ''}Based on {_joined(parts)}; {'no source code was read; ' if no_code else ''}nothing was tested by attack."
    if reasons := _partial_reasons(runs, discovery):
        more = f"; and {len(reasons) - MAX_REASONS} more, see what was checked" if len(reasons) > MAX_REASONS else ""
        line += f" Partial: {'; '.join(reasons[:MAX_REASONS])}{more}."
    return line


# What was examined, by category of weakness


def _examined_by(register: list[dict], runs: list[dict]) -> dict[str, list[str]]:
    """What looked for the weaknesses of each category in this assessment. An empty list means that nothing did."""
    by: dict[str, list[str]] = {category: [] for category in OWASP}
    if audits := [run for run in runs if run["source"] == CODE and run["examined"]]:
        complete = all(run["complete"] for run in audits)
        for category in AUDIT_CATEGORIES:
            by[category].append("source-code audit" if complete else "source-code audit, in part")
    for category in OWASP:
        if scanners := _scanners_for(runs, lambda kind: category in SCANNER_CATEGORIES.get(kind, ()), {*OWASP_CWES[category]} <= PYTHON_ONLY):
            by[category].append(scanners)
    sites = _sites(runs)
    evaluated = {rule for checks in sites.values() for rule in _evaluated(checks)}
    for category in OWASP:
        rules = {rule for rule, row in WEB_RULES.items() if CATEGORY_OF.get(row[0]) == category}
        if rules & evaluated:
            by[category].append(f"passive web check, {len(rules & evaluated)} of {len(rules)} rules{' on at least one site' if len(sites) > 1 else ''}")
    if any(run["source"] == EMAIL and not {EMAIL_RULES["spf"][0], EMAIL_RULES["dmarc"][0]} <= {*run["notChecked"]} for run in runs):
        by["A07"].append("email records")
    for entry in register:
        # A model can report what its instructions do not name.
        if entry["status"] in OPEN and not by.get(entry["owasp"][:3], True):
            by[entry["owasp"][:3]].append(f"{SOURCES.get(entry['source'], 'an earlier assessment').lower()}, for its finding only")
    return by


def _would_examine(categories: Iterable[str]) -> str:
    """Which inputs would look for the weaknesses of these categories."""
    wanted = {*categories}
    kinds = [
        ("a source-code audit", AUDIT_CATEGORIES),
        ("the repository scanners", set().union(*SCANNER_CATEGORIES.values())),
        ("a passive web check", {CATEGORY_OF.get(row[0]) for row in WEB_RULES.values()}),
    ]
    found = [name for name, covered in kinds if wanted & covered]
    if not found:
        return "an active test or a review of the operation would examine it, which this tool does not do"
    return f"{' or '.join(found)} would examine it"


def _examined_text(by: list[str], would: str) -> str:
    return f"examined: {'; '.join(by)}" if by else f"{NOT_EXAMINED}; {would}"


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


def _web_area(checks: list[dict], register: list[dict], runs: list[dict]) -> dict:
    """A row for all the checks that examined a site, or for one that did not."""
    run = checks[-1]
    made = f"{_number(len(checks), 'check')}, " if len(checks) > 1 else ""
    evaluated = len(_evaluated(checks)) if run["examined"] else 0
    notes = [*filter(None, [_front_gap(run)]), *(note for check in checks for note in _area_notes(check, runs))]
    return {
        "area": f"Web site {run['asset'] or '(address refused)'}",
        "how": "Plain requests for public pages, compared with a list of rules" + (", made by the discovery" if all(check["byDiscovery"] for check in checks) else ""),
        "coverage": f"1 host, {made}{_number(sum(len(check['requests']) for check in checks), 'request')}, {evaluated} of {len(CHECKS)} rules evaluated" if run["asset"] else "Nothing was requested",
        "result": _number(_open_in(register, run), "open finding") if run["examined"] else "Not examined",
        "notes": list(dict.fromkeys(notes)),
    }


def _web_areas(register: list[dict], runs: list[dict]) -> list[dict]:
    failed = [[run] for run in runs if run["source"] == WEB and not run["examined"]]
    return [_web_area(checks, register, runs) for checks in (*_sites(runs).values(), *failed)]


def _email_area(run: dict, register: list[dict]) -> dict:
    known = len(EMAIL_RULES) - len(run["notChecked"])
    return {
        "area": f"Email records of {run['asset']}",
        "how": "Look-ups in the public DNS",
        "coverage": f"{known} of {len(EMAIL_RULES)} controls evaluated",
        "result": f"Email grade {run['grade'] or 'not given'}, {_number(_open_in(register, run), 'open finding')}" if run["examined"] else "Not examined",
        "notes": [f"{rule}: {reason}" for rule, reason in run["notChecked"].items()],
    }


def _absent_area(area: str) -> dict:
    return {"area": area, "how": "Not part of this assessment", "coverage": "None", "result": "Not examined", "notes": []}


def _checked(runs: list[dict], discovery: dict | None, register: list[dict], own: bool) -> list[dict]:
    areas = [_audit_area(run, register, runs) for run in runs if run["source"] == CODE] or [_absent_area("Source code")]
    areas += [_scan_area(run, register, runs) for run in runs if run["source"] == SCAN] or [_absent_area("Repository scanners")]
    areas += _web_areas(register, runs) or [_absent_area("Web sites")]
    areas += [_email_area(run, register) for run in runs if run["source"] == EMAIL]
    if discovery is None:
        return [*areas, _absent_area("Public records of the domain")]
    hosts, checked = _dicts(discovery.get("hosts")), len(discovery["attached"])
    sources, records = [_dict(source) for source in _dict(discovery.get("sources")).values()], len(_dicts(discovery.get("dns")))
    answered = sum(_whole(source.get("requests")) > _whole(source.get("failures")) for source in sources)
    attached = "" if own else f", {_number(checked, 'web check')} attached that this assessment did not make"
    return [*areas, {
        "area": f"Public records of {_line(discovery.get('domain'))}",
        "how": "Look-ups at third parties",
        "coverage": f"{answered} of {_number(len(sources), 'source')} answered, {_number(_lookups(discovery), 'look-up')}, {_number(records, 'DNS record')}, {_number(len(hosts), 'host')}{attached}",
        "result": f"{_number(len(hosts), 'host')}, {_number(len(_dicts(discovery.get('providers'))), 'provider')}; see the sections on the discovery" if answered else "Not examined",
        "notes": [_line(error) for error in _list(discovery.get("errors"))[:MAX_ROWS]],
    }]  # fmt: skip


def _owasp_counts(register: list[dict], by: dict[str, list[str]], any_run: bool) -> list[dict]:
    """The findings in each category. One that nothing looked for has no numbers, unless an earlier finding is in it."""
    rows = [(category, name, f"{category}:2021 {name}") for category, name in OWASP.items()] + [(None, "Outside the Top 10", OUTSIDE)]
    counted = []
    for id, name, label in rows:
        mine = [entry for entry in register if entry["owasp"] == label]
        looked = bool(by[id]) if id else any_run
        text = _examined_text(by[id], _would_examine([id])) if id else "findings that fit no category" if any_run else NOT_EXAMINED
        counted.append({"id": id, "name": name, "open": sum(e["status"] in OPEN for e in mine) if looked else None, "total": len(mine) if looked or mine else None, "examined": text})
    return counted


def _figures(register: list[dict], runs: list[dict], discovery: dict | None) -> list[dict]:
    """The numbers for a reader who reads nothing else. What was not examined has none."""
    examined = any(run["examined"] for run in runs)
    severe = sum(entry["status"] in OPEN and entry["severity"] in ("Critical", "High") for entry in register)
    fixed = sum(entry["status"] == "fixed" for entry in register)
    known = examined or bool(register)
    figures = [
        ("Findings in the register", str(len(register)) if known else None),
        ("Open when last checked", str(sum(entry["status"] in OPEN for entry in register)) if known else None),
        ("Open and Critical or High", str(severe) if known else None),
        ("Fixed", _share_fixed(fixed, len(register)) if known else None),
    ]
    hosts = {_line(host.get("name")) for host in _dicts(_dict(discovery).get("hosts"))}
    hit = {run["host"] for run in runs if run["source"] == WEB and _open_in(register, run)}
    figures += [
        ("Hosts in the discovery", f"{len(hosts)}, {len(hosts & hit)} with open findings" if discovery is not None else None),
        ("Email grade", _email_grade(discovery) or "not given" if discovery is not None else None),
        ("Rules of the web check evaluated, by site", "; ".join(f"{len(_evaluated(checks))} of {len(CHECKS)} on {origin}" for origin, checks in _sites(runs).items()) or None),
    ]
    return [{"what": what, "answer": answer or "not examined"} for what, answer in figures]


def _share_fixed(fixed: int, all_of_them: int) -> str:
    return f"{fixed} of {all_of_them}" + (f" ({round(100 * fixed / all_of_them)}%)" if all_of_them else "")


def _summary(register: list[dict], runs: list[dict], discovery: dict | None, aside: int, own: bool, by: dict[str, list[str]]) -> dict:
    by_severity = {level: {status: 0 for status in STATUSES} for level in LEVELS}
    for entry in register:
        by_severity.setdefault(entry["severity"], dict.fromkeys(STATUSES, 0))[entry["status"]] += 1
    gaps = [sentence for _, sentence in _source_gaps(discovery)] if discovery is not None else []
    return {
        **_grade(register, runs, aside, own and bool(gaps)),
        "basis": _basis(runs, discovery, own),
        "incomplete": [*gaps, *filter(None, (_front_gap(checks[-1]) for checks in _sites(runs).values()))],
        "figures": _figures(register, runs, discovery),
        "setAside": aside,
        "bySeverity": by_severity,
        "byStatus": {status: sum(entry["status"] == status for entry in register) for status in STATUSES},
        "owasp": _owasp_counts(register, by, any(run["examined"] for run in runs)),
        # The register has the most severe first.
        "keyFindings": [entry["id"] for entry in register if entry["status"] in OPEN][:MAX_KEY_FINDINGS],
        "checked": _checked(runs, discovery, register, own),
    }


# The discovery: what discover() of recon.py returns, of which every part can be missing


def _dicts(value: Any) -> list[dict]:
    return [item for item in _list(value) if isinstance(item, dict)]


def _whole(value: Any) -> int:
    return value if type(value) is int else 0


def _attached(host: dict, first: Callable[[Any, int, str], list]) -> dict:
    """The web check that came with a host of a discovery of a caller, as data: this tool cannot tell who made it, so it is no evidence."""
    check = host["web_check"]
    return {
        "host": _line(host.get("name")),
        "origin": _line(_dict(check.get("target")).get("origin")),
        "findings": [_line(finding.get("title"), MAX_NAME) for finding in _dicts(first(check.get("findings"), MAX_ATTACHED_FINDINGS, "findings of an attached web check"))],
        "requests": len(first(check.get("requests"), MAX_REQUESTS, "requests of an attached web check")),
    }


def _bounded(discovery: dict, own: bool) -> dict:
    """The discovery with at most so many hosts, web checks and requests, and what was left out among its errors.

    The web checks go to `checks` when this tool made them, and otherwise to `attached`.
    """
    left_out: dict[str, None] = {}

    def first(items: Any, most: int, what: str) -> list:
        items = _list(items)
        if len(items) > most:
            left_out[f"Only the first {most} of {len(items)} {what} were read"] = None
        return items[:most]

    hosts = _dicts(first(discovery.get("hosts"), MAX_HOSTS, "hosts"))
    requests = first(discovery.get("requests"), MAX_REQUESTS, "rows of requests")
    checked = first([host for host in hosts if isinstance(host.get("web_check"), dict)], MAX_ATTACHED_CHECKS, "attached web checks")
    attached = [] if own else [_attached(host, first) for host in checked]
    checks = [host["web_check"] for host in checked] if own else []
    return {**discovery, "hosts": hosts, "requests": requests, "attached": attached, "checks": checks, "errors": [*left_out, *_list(discovery.get("errors"))]}


def _discovery_runs(discovery: dict) -> list[dict]:
    """What a discovery that this tool made has examined: the front pages of its hosts, and the email records."""
    return [*(_web_run({"time": discovery.get("time"), "result": check}, True) for check in discovery["checks"]), _email_run(discovery)]


def _lookups(discovery: dict) -> int:
    """The requests to third parties. In the same list are those of the web checks, which count as requests to the organisation."""
    return sum(_whole(row.get("count")) for row in _dicts(discovery.get("requests")) if "service" in row)


def _tally(hosts: list[dict], name: str) -> list[dict]:
    counts = Counter(_line(host.get(name)) or "unknown" for host in hosts)
    return [{"name": value, "hosts": count} for value, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]


def _evidence_of(item: dict) -> str:
    return "; ".join(_line(text) for text in _list(item.get("evidence"))[:MAX_EVIDENCE])


def _role(item: dict) -> str:
    evidence = [str(text) for text in _list(item.get("evidence"))]
    return ", ".join(dict.fromkeys(role for start, role in ROLES.items() if any(text.startswith(start) for text in evidence)))


def _providers(discovery: dict) -> list[dict]:
    """The providers that the discovery recognised, and the servers for names and mail of others."""
    rows, items = [], _dicts(discovery.get("providers"))
    for item in items[:MAX_ROWS]:
        share = item.get("share")
        rows.append({"name": _line(item.get("name")), "role": _role(item), "hosts": _whole(item.get("hosts")), "share": round(100 * share) if isinstance(share, (int, float)) else None, "evidence": _evidence_of(item)})
    known = {text for item in items for text in _list(item.get("evidence")) if isinstance(text, str)}
    for kind in ("NS", "MX"):
        texts = [f"{kind} of {record.get('name')}: {record.get('value')}" for record in _dicts(discovery.get("dns")) if record.get("type") == kind]
        if others := [text for text in texts if text not in known and not text.endswith(" .")]:
            rows.append({"name": "A provider that this tool does not know", "role": ROLES[f"{kind} of "], "hosts": 0, "share": None, "evidence": _evidence_of({"evidence": others})})
    return rows


def _technologies(discovery: dict) -> list[dict]:
    """Without those that only repeat the name of a provider."""
    known = {_line(item.get("name")).lower() for item in _dicts(discovery.get("providers"))}
    rows = [{"name": _line(item.get("name")), "evidence": _evidence_of(item)} for item in _dicts(discovery.get("technologies"))]
    return [row for row in rows if row["name"].lower() not in known][:MAX_ROWS]


def _mail_remark(discovery: dict) -> str:
    """Whether the SPF record leaves out the provider that receives the mail of the domain."""
    records = [record["value"].lower() for record in _email_records(discovery, "spf")]
    if len(records) != 1 or re.search(r"[ +~?-]mx\b|redirect=", records[0]):
        return ""
    receivers = {_line(item.get("name")) for item in _dicts(discovery.get("providers")) if "mail" in _role(item).split(", ")}
    left_out = [name for name, sender in MAIL_SENDERS.items() if name in receivers and sender not in records[0]]
    if not left_out:
        return ""
    return f"Mail to the domain goes to {_joined(left_out)}, but the SPF record does not name that service. If the organisation also sends from there, the record does not cover that mail. This is an inference from two records: the records that the SPF record includes were not followed."


def _email_facts(control: dict) -> str:
    """What the discovery noted about a control beside its result."""
    facts = [f"selectors tried: {_selectors(control)}"] if _list(control.get("tried")) else []
    if type(control.get("lookups")) is int:
        facts.append(f"DNS look-ups that the record needs: at least {control['lookups']}")
    if type(control.get("reporting")) is bool and _whole(control.get("records")):
        facts.append(f"address for reports: {'set' if control['reporting'] else 'not set'}")
    return "; ".join(facts)


def _email_security(discovery: dict, own: bool) -> dict:
    domain = _line(discovery.get("domain"))
    return {
        "grade": _email_grade(discovery),
        "reason": _prose(_dict(discovery.get("email")).get("reason")),
        "inRegister": own,
        "remark": _mail_remark(discovery),
        "controls": [
            {
                "name": name.upper(),
                "result": _line(control.get("result")) or "not known",
                "sentence": _line(control.get("sentence")) or "It was not looked up.",
                "facts": _email_facts(control),
                "records": [f"{record['name']} TXT {record['value']}" for record in _email_records(discovery, name)],
                "fix": _prose(EMAIL_RULES[name][3].format(domain=domain)) if control.get("result") in EMAIL_LEVELS else "",
            }
            for name, control in _controls_of(discovery).items()
        ],
    }  # fmt: skip


def _host_rows(hosts: list[dict], runs: list[dict], register: list[dict]) -> list[dict]:
    """Each host by name, with what the web checks of this report found there."""
    sites = _sites(runs)
    on_host: dict[str, list[str]] = {}
    for origin, checks in sites.items():
        on_host.setdefault(checks[-1]["host"], []).append(origin)
    tried = {run["host"] for run in runs if run["source"] == WEB}
    rows = []
    for host in hosts:
        name = _line(host.get("name"))
        origins = on_host.get(name, [])
        rules = "; ".join(f"{len(_evaluated(sites[origin]))} of {len(CHECKS)}" for origin in origins)
        rows.append({
            "name": name,
            "status": _line(host.get("status")) or "unknown",
            "category": _line(host.get("category")) or "unknown",
            "addresses": [_line(address, 100) for address in _list(host.get("addresses"))[:MAX_EVIDENCE]],
            "cname": _line(host.get("cname")),
            "provider": _line(host.get("provider")),
            "rules": rules or ("no answer" if name in tried else "not checked"),
            "findings": [entry["id"] for entry in register if entry["source"] == WEB and entry["assetId"] in origins and entry["status"] in OPEN],
            "certificate": "; ".join(filter(None, (sites[origin][-1]["certificate"] for origin in origins))),
            "notes": [_line(note) for note in _list(host.get("notes"))[:MAX_EVIDENCE]],
        })  # fmt: skip
    return rows


def _recon_statement(discovery: dict, own: bool) -> str:
    if not own:
        return "The look-ups of this step went to the third parties below and sent nothing to the hosts of the organisation. Web checks that came with it are shown under the attack surface and are not part of the evidence of this report."
    made = sum(len(_dicts(check.get("requests"))) for check in discovery["checks"])
    opened = f"The tool then opened the front pages of {_number(len(discovery['checks']), 'host')} with the passive web check, in {_number(made, 'request')}. They are listed with the evidence, and what they found is in the register."
    return f"The look-ups of this step went to the third parties below and sent nothing to the hosts of the organisation. {opened if discovery['checks'] else 'No host was opened.'}"


def _discovery(discovery: dict, runs: list[dict], register: list[dict], own: bool) -> dict:
    hosts, records = _dicts(discovery.get("hosts")), _dicts(discovery.get("dns"))
    open_on = Counter()
    # Two checks of one site have the same findings.
    for run in {_subject(run): run for run in runs if run["source"] == WEB}.values():
        open_on[run["host"]] += _open_in(register, run)
    sources = [source for source in _dict(discovery.get("sources")).values() if isinstance(source, dict)]
    return {
        "domain": _line(discovery.get("domain")),
        "incomplete": [sentence for _, sentence in _source_gaps(discovery)],
        "reconnaissance": {
            "statement": _recon_statement(discovery, own),
            "sources": [{"name": _line(source.get("host")), **{key: _whole(source.get(key)) for key in ("requests", "failures", "names")}} for source in sources],
            "lookups": _lookups(discovery),
            "hosts": len(hosts),
            "records": len(records),
            "sample": [{key: _line(record.get(key)) for key in ("name", "type", "value")} for record in records[:MAX_RECORDS]],
        },
        "attackSurface": {
            "hosts": _host_rows(hosts, runs, register),
            "byCategory": _tally(hosts, "category"),
            "byStatus": _tally(hosts, "status"),
            "withFindings": [{"host": name, "open": count} for name, count in sorted(open_on.items(), key=lambda item: (-item[1], item[0])) if count],
            "attached": discovery["attached"],
        },
        "infrastructure": {
            "providers": _providers(discovery),
            "technologies": _technologies(discovery),
        },
        "email": _email_security(discovery, own),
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
    # The runs of a discovery came with it.
    inputs = [{"source": SOURCES[run["source"]], "name": run["asset"], "time": run["time"]} for run in runs if run["source"] != EMAIL and not run.get("byDiscovery")]
    if discovery is not None:
        inputs.append({"source": "Discovery", "name": _line(discovery.get("domain")), "time": _line(discovery.get("time"), MAX_KEY)})
    return {
        "name": _line(name, MAX_NAME),
        "scope": _prose(scope),
        "type": kind[0].upper() + kind[1:],
        "inputs": inputs,
        "generated": generated,
        "tool": {"name": "OpenAunt", "version": __version__},
        "done": [
            {"what": "Source code read", "answer": _code_read(audits, scans)},
            {"what": "Repository scanner families completed", "answer": str(sum(len(run["examinedKinds"]) for run in scans))},
            {"what": "Passive requests to the hosts of the organisation", "answer": str(sum(len(run["requests"]) for run in sites))},
            {"what": "Hosts of the organisation that got these requests", "answer": str(len({run["host"] for run in sites if run["requests"]}))},
            {"what": "Look-ups at third parties about the domain", "answer": str(_lookups(discovery or {}))},
            {"what": "Requests that attempt to exploit anything", "answer": "none"},
            {"what": "Credentials used or guessed", "answer": "none"},
            {"what": "Tests of availability", "answer": "none"},
        ],
    }


def _rule_results(run: dict) -> list[dict]:
    """Every rule of the web check with what came of it in one check."""
    if not run["examined"]:
        return []
    found = {_line(finding.get("rule"), MAX_KEY): _line(finding.get("title"), MAX_NAME) for finding in run["findings"]}
    rows = []
    for check in CHECKS:
        if check.rule in found:
            result, title, reason = "finding", found[check.rule], ""
        elif check.rule in run["notChecked"]:
            result, title, reason = "not evaluated", check.title, run["notChecked"][check.rule]
        else:
            result, title, reason = "passed", check.passed, ""
        rows.append({"rule": check.rule, "title": title, "result": result, "reason": reason})
    return rows


def _web_evidence(run: dict) -> dict:
    return {
        "origin": run["asset"],
        "time": run["time"],
        "by": "discovery" if run["byDiscovery"] else "web check",
        "examined": run["examined"],
        "certificate": run["certificate"],
        "rules": _rule_results(run),
    }


def _status_classes(requests: list[dict]) -> list[dict]:
    counts = Counter(f"{request['status'] // 100}xx" if request["status"] else "no answer" for request in requests)
    return [{"name": name, "requests": count} for name, count in sorted(counts.items())]


def _evidence(runs: list[dict]) -> dict:
    checks = [run for run in runs if run["source"] == WEB]
    requests = [request for run in checks for request in run["requests"]]
    return {
        "requests": requests,
        "checks": [_web_evidence(run) for run in checks],
        "byStatus": _status_classes(requests),
        "perHost": [{"origin": origin, "requests": count} for origin, count in sorted(Counter(request["origin"] for request in requests).items())],
        "audits": [{"repository": run["asset"], "time": run["time"], **run["usage"]} for run in runs if run["source"] == CODE],
        "scans": [{"repository": run["asset"], "time": run["time"], "families": sorted(run["examinedKinds"]), "errors": run["errors"]} for run in runs if run["source"] == SCAN],
    }


def _compliance(register: list[dict], by: dict[str, list[str]]) -> list[dict]:
    rows = []
    for (framework, control), title in CONTROLS.items():
        categories = [category for category, controls in COMPLIANCE.items() if (framework, control) in controls]
        mapped = [entry for entry in register if entry["owasp"][:3] in categories]
        looked = [category for category in categories if by[category]]
        if any(entry["status"] in OPEN for entry in mapped):
            status = "gap"
        elif mapped and all(entry["status"] == "fixed" for entry in mapped):
            status = "remediated"
        elif any(entry["status"] == "unverified" and entry["lastKnown"] != "fixed" for entry in mapped):
            # The grade counts it too.
            status = "unverified finding"
        elif not looked:
            status = NOT_EXAMINED
        else:
            status = "no exception observed" + ("" if looked == categories else " in the part examined")
        examined = f"{', '.join(looked)} of {', '.join(categories)}" if looked else f"none; {_would_examine(categories)}"
        rows.append({"framework": framework, "control": control, "title": title, "categories": categories, "examined": examined, "status": status, "findings": [{"id": entry["id"], "status": entry["status"]} for entry in mapped]})
    return rows


def _scanners_for(runs: list[dict], covers: Callable[[str], bool], python_only: bool) -> str:
    """The scanners that ran and look for something, and whether they saw all of it."""
    scans = [run for run in runs if run["source"] == SCAN and run["examined"]]
    names = sorted({kind for run in scans for kind in run["examinedKinds"] if covers(kind)})
    return f"repository scanners ({', '.join(names)}{', Python code only' if python_only else ''})" + ("" if all(run["complete"] for run in scans) else ", in part") if names else ""


def _row_examined(source: str, cwes: Sequence[int], rules: Sequence[str], runs: list[dict]) -> str:
    """What looked for the weaknesses of a row of the coverage, and how far."""
    mine = [run for run in runs if run["source"] == source and run["examined"]]
    if source == CODE:
        audit = ("source-code audit" if all(run["complete"] for run in mine) else "source-code audit, in part") if mine else ""
        return "; ".join(filter(None, (audit, _scanners_for(runs, lambda kind: bool({*cwes} & SCANNER_CWES.get(kind, set())), {*cwes} <= PYTHON_ONLY))))
    evaluated = {rule for checks in _sites(runs).values() for rule in _evaluated(checks)} if source == WEB else {rule for run in mine for rule in rules if rule not in run["notChecked"]}
    count = len(evaluated & {*rules})
    return f"{count} of {_number(len(rules), 'rule')}{' on at least one site' if len(_sites(runs)) > 1 and source == WEB else ''}" if count else ""


def _coverage(register: list[dict], runs: list[dict]) -> list[dict]:
    rows = []
    for family, looked_for, cwes, rules in COVERAGE:
        source = CODE if not rules else WEB if rules[0] in WEB_RULES else EMAIL
        ids = cwes or sorted(({WEB_RULES[rule][0] for rule in rules} if source == WEB else {row[1] for row in EMAIL_STATES.values()}) - {None})
        names = [f"CWE-{cwe}" for cwe in ids]
        text = _row_examined(source, cwes, rules, runs)
        needed = {CODE: "a source-code audit", WEB: "a passive web check", EMAIL: "a discovery of the domain"}[source]
        found = sum(entry["status"] in OPEN and (entry["rule"] in rules if rules else entry["cwe"] in names and entry["source"] in (CODE, SCAN)) for entry in register)
        rows.append({"family": family, "lookedFor": looked_for, "by": SOURCES[source], "cwes": names, "rules": list(rules), "open": found if text else None,
                     "examined": _examined_text([text] if text else [], f"{needed} would examine it")})  # fmt: skip
    return rows


def _appendices(register: list[dict], runs: list[dict], used: set[str], by: dict[str, list[str]]) -> dict:
    return {
        "methodology": {"limits": LIMITS, "inputs": [{"name": name, "used": source in used, "does": does, "doesNot": does_not} for source, name, does, does_not in METHODS]},
        "coverage": _coverage(register, runs),
        "severityScale": [{"level": level, "band": band, "meaning": meaning} for level, band, meaning in SEVERITY_SCALE],
        "gradeScale": [{"grade": grade, "reason": reason} for grade, _, _, reason in GRADES],
        "compliance": {
            "statement": COMPLIANCE_STATEMENT,
            "categories": [{"id": category, "name": OWASP[category], "controls": [f"{framework} {control}" for framework, control in controls]} for category, controls in COMPLIANCE.items()],
            "controls": _compliance(register, by),
        },
        "glossary": [{"term": term, "meaning": meaning} for term, meaning in GLOSSARY],
    }


def build_assessment(name: str, scope: str, audits: Iterable[dict] = (), web_checks: Iterable[dict] = (), discovery: dict | None = None, earlier: Iterable[dict] = (), *, scans: Iterable[dict] = (), states: Iterable[dict] = (), own_discovery: bool = False, history_checks: Iterable[dict] = (), generated: str) -> dict:
    """The report as one dict of plain values: meta, register, setAside, details, summary, discovery (or None), evidence and appendices.

    `audits` are {repositoryId, repository, branch, commit, time, result} with the result of run_audit(), `scans` the same
    with a stored scan, and `web_checks` {time, result} with the result of check_site(), and with a true `failed` if the
    check failed. The id tells repositories apart, the name is only shown. Give of each repository and origin the newest,
    and when that failed also the newest one before it that did not. Findings can have the `state`, `reason`, `note` and
    `stateAt` that the user gave them. For those that are only in earlier reports, `states` are {repositoryId, repository,
    states: {key: {state, reason, note, at}}}, one for each repository. `earlier` are {time, register} with the `register` of earlier reports. Its entries need
    `key` and `status`; without `source`, `assetId`, `target` and `rule` an entry that is not found now can only be
    unverified. `discovery` is the result of discover(), and may have a `time`. Only with `own_discovery`, which says that
    this tool made it, are the web checks of its hosts and its email records evidence like the other inputs. Otherwise the
    checks are shown as attached data. `history_checks` are other web checks, as `web_checks`, which only add rows to the
    histories of the findings. Times are texts in ISO 8601.
    """
    _moment(generated)
    generated = _line(generated, MAX_KEY)
    own = own_discovery and discovery is not None
    discovery = _bounded(discovery, own) if discovery is not None else None
    runs = _in_order([*map(_audit_run, audits), *map(_scan_run, scans), *map(_web_run, web_checks), *(_discovery_runs(discovery) if own else [])])
    others = _in_order(list(map(_web_run, history_checks)))
    rows, aside = _set_aside(sorted(_with_history(_found(runs), earlier, runs, generated, others), key=_order), list(states))
    ids = [f"OC-{number:02}" for number in range(1, len(rows) + 1)]
    register = [{"id": id, **row["entry"]} for id, row in zip(ids, rows)]
    used = {run["source"] for run in runs} | ({"discovery"} if discovery is not None else set())
    by = _examined_by(register, runs)
    return {
        "meta": _meta(name, scope, runs, discovery, generated),
        "summary": _summary(register, runs, discovery, len(aside), own, by),
        "register": register,
        "setAside": aside,
        "details": [_detail(row, id, runs) for id, row in zip(ids, rows)],
        "discovery": _discovery(discovery, runs, register, own) if discovery is not None else None,
        "evidence": _evidence(runs),
        "appendices": _appendices(register, runs, used, by),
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


MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def _date(value: str) -> str:
    """The day of a time in ISO 8601, for a reader. What is no time stays as it is."""
    try:
        moment = _moment(value).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return value
    return f"{moment.day} {MONTHS[moment.month - 1]} {moment.year}"


def _time(value: str) -> str:
    try:
        return f"{_date(value)}, {_moment(value).astimezone(timezone.utc):%H:%M} UTC"
    except (ValueError, OverflowError):
        return value


def _heading(title: str) -> _Html:
    """A heading inside a section, with an anchor for the contents before it."""
    return _Html(f'<div id="part-{re.sub("[^a-z0-9]+", "-", title.lower())}"></div>{_tag("h3", title)}')


# What _heading() makes. Text from elsewhere has no tags of its own in a section.
HEADING = re.compile(r'<div id="(part-[a-z0-9-]+)"></div><h3>([^<]*)</h3>')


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
    period = (_date(min(dates)) if min(dates) == max(dates) else f"{_date(min(dates))} to {_date(max(dates))}") if dates else "not recorded"
    counts = ", ".join(f"{sum(statuses[s] for s in OPEN)} {level}" for level, statuses in summary["bySeverity"].items())
    unknown = summary["grade"] is None and not report["register"]
    return _tag("header",
                _tag("p", "Security assessment report"),
                _tag("p", _tag("strong", "Confidential")),
                _tag("h1", meta["name"]),
                _tag("p", meta["type"]),
                _tag("p", meta["scope"], class_="body"),
                _tag("p", f"Examined: {period}. Report made: {_date(meta['generated'])}."),
                *_basis_part(summary),
                _tag("p", "Overall risk grade"),
                _tag("p", summary["grade"] or "Not graded", class_="grade"),
                _tag("p", "A is the lowest risk and F the highest. ", summary["sentence"]),
                _tag("p", "Open findings: not known, because no repository or site was examined." if unknown else f"Open findings: {counts}."),
                _table("What was done", ["Item", "Answer"], ((row["what"], row["answer"]) for row in meta["done"])),
                _tag("p", LIMITS))  # fmt: skip


def _basis_part(summary: dict) -> list[_Html]:
    """What the grade rests on. Reports of earlier versions do not say it."""
    return [_tag("p", _tag("strong", "What the grade rests on: "), summary["basis"])] if summary.get("basis") else []


def _incomplete_part(sentences: list[str]) -> list[_Html]:
    return [_tag("p", _tag("strong", "Incomplete: "), sentence) for sentence in sentences]


def _key_findings(report: dict) -> _Html:
    """From the register, because reports of earlier versions name only some of them."""
    still_open = [(entry, detail) for entry, detail in zip(report["register"], report["details"]) if entry["status"] in OPEN]
    rows = ((_tag("a", e["id"], href=f"#{e['id']}"), _severity(e["severity"]), e["title"], e["target"], d["impact"]) for e, d in still_open[:MAX_KEY_FINDINGS])
    more = f", the first {MAX_KEY_FINDINGS} of {len(still_open)}" if len(still_open) > MAX_KEY_FINDINGS else ""
    return _table(f"Open findings, the most severe first{more}", ["Id", "Severity", "Title", "Target", "What it can mean"], rows, "none is known to be open.")


def _count(value: int | None) -> Any:
    return "not examined" if value is None else value


def _executive(report: dict) -> _Html:
    meta, summary = report["meta"], report["summary"]
    overview = [("Type", meta["type"]), ("Scope", meta["scope"]), *((f"{item['source']}", f"{item['name']}, {_time(item['time']) or 'time not recorded'}") for item in meta["inputs"]), ("Report made", _time(meta["generated"])), *((row["what"], row["answer"]) for row in meta["done"])]
    return _rows([
        _tag("p", "This report describes weaknesses that may still be open. Give it only to people who need it to fix or judge them, and store it as you would store other confidential records."),
        _table("Overview", ["Item", "Value"], overview),
        _heading("Scorecard"),
        *_basis_part(summary),
        _tag("p", summary["sentence"]),
        *_incomplete_part(summary.get("incomplete", [])),
        *([_table("In figures", ["What", "Answer"], ((row["what"], row["answer"]) for row in summary["figures"]))] if summary.get("figures") else []),
        _table("Findings by OWASP Top 10 category (2021)", ["Category", "Name", "Open", "All", "In this assessment"],
               ((row["id"] or "", row["name"], _count(row["open"]), _count(row["total"]), row.get("examined", "not recorded")) for row in summary["owasp"])),
        _heading("What was checked"),
        _table("Areas", ["Area", "How", "Coverage", "Result"], ([row[key] for key in ("area", "how", "coverage", "result")] for row in summary["checked"])),
        *(_rows([_tag("p", f"Limits and problems, {row['area']}:"), _list_of(row["notes"])]) for row in summary["checked"] if row["notes"]),
        _heading("Key findings"),
        _key_findings(report),
    ])  # fmt: skip


def _facts(entry: dict, detail: dict) -> _Html:
    unscored = "the audit gave no usable vector" if entry["source"] == CODE else "the rule has a fixed severity and no vector"
    score = f"{entry['cvss']['score']} ({entry['cvss']['vector']})" if entry["cvss"] else f"not scored, because {unscored}"
    facts = [("Severity", _severity(entry["severity"])), ("Status", entry["status"]), ("Target", entry["target"]), ("Asset", entry["asset"]), ("Source", SOURCES.get(entry["source"], "not recorded")),
             ("Last evidence", _time(entry.get("asOf") or "not recorded")), ("Weakness", entry["cwe"] or "none given"), ("OWASP", entry["owasp"]), ("CVSS 3.1", score),
             ("Compliance controls", ", ".join(detail.get("controls", [])) or "none mapped"), ("Key", entry["key"])]  # fmt: skip
    if detail["confidence"]:
        facts.append(("Confidence", detail["confidence"]))
    if detail.get("references"):
        facts.append(("To read", _list_of(detail["references"])))
    return _table("Facts", ["Item", "Value"], facts)


def _headers_cell(headers: list[str]) -> _Html | str:
    return _list_of(headers) if headers else "none stored"


def _answer_part(answer: dict | None) -> list[_Html]:
    """What the server answered, as the check stored it."""
    if not answer:
        return []
    rows = [("Address", answer["address"]), ("Status", answer["status"] or answer["error"] or "no answer"), ("Time of the check", _time(answer["time"]) or "not recorded"),
            ("Response headers that the check stored", _headers_cell(answer["headers"]))]  # fmt: skip
    if answer["certificate"]:
        rows.append(("Connection", answer["certificate"]))
    return [_table("What the server answered", ["Item", "Value"], rows)]


def _confirm(confirm: dict, scenario: bool) -> _Html:
    parts = [_tag("h4", "How to confirm")]
    if confirm["command"]:
        parts += [_tag("p", "This command only reads. Run it yourself:"), _tag("pre", confirm["command"])]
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
    parts += _answer_part(detail.get("answer"))
    if detail["impact"]:
        parts += [_tag("h4", "Business impact"), _tag("p", detail["impact"], class_="body")]
    # A rule about a missing protection has none, because nothing is reached.
    if zones := detail["zones"]:
        shown = [("Exposed surface", zones["exposed"]), ("Root cause", zones["cause"]), ("What is reached", zones["reached"])]
        parts += [_tag("h4", "Attack path"), _tag("ol", *(_tag("li", _tag("strong", label), text) for label, text in shown), class_="zones")]
    if detail["steps"]:
        parts.append(_table("Steps through the code", ["Step", "Place", "What happens"], ((i, f"{step['file']}:{step['line']}", step["note"]) for i, step in enumerate(detail["steps"], 1))))
    if detail["confirm"]:
        parts += [_confirm(detail["confirm"], entry["source"] == CODE), _tag("h4", "How to fix"), _tag("p", detail["fix"], class_="body")]
    if detail.get("retest"):
        parts += [_tag("h4", "After the fix"), _tag("p", detail["retest"], class_="body")]
    parts.append(_table("History", ["Observed", "Status", "Note", "In the report of"], map(_history_row, detail["history"])))
    return _tag("article", _rows(parts), id=entry["id"])


def _observed(item: dict) -> str:
    """When a row of a history was observed. Reports of earlier versions have only the time of the report."""
    return "not recorded" if "reported" not in item else "no new evidence" if item["status"] == "unverified" else _time(item["time"])


def _history_row(item: dict) -> tuple:
    return _observed(item), item["status"], item["note"], _time(item.get("reported", item["time"]))


def _code_map(report: dict) -> list[_Html]:
    """All findings of the audit from entry point to what is reached, and the places that several of them go through."""
    found = [(entry, detail) for entry, detail in zip(report["register"], report["details"]) if entry["source"] == CODE and detail["zones"]]
    if not found:
        return []
    through: dict[str, dict] = {}
    for entry, detail in found:
        for place in (detail["zones"]["exposed"], *(f"{step['file']}:{step['line']}" for step in detail["steps"])):
            through.setdefault(place, {})[entry["id"]] = None
    shared = ((place, ", ".join(ids)) for place, ids in sorted(through.items()) if len(ids) > 1 and place != "Not stated")
    return [
        _heading("Paths through the code"),
        _tag("p", "These paths are from reading the code. Nobody walked them on a running system."),
        _table("From entry point to what is reached", ["Finding", "Entry point", "Root cause", "What is reached"],
               ((_tag("a", e["id"], href=f"#{e['id']}"), d["zones"]["exposed"], d["zones"]["cause"], d["zones"]["reached"]) for e, d in found)),
        _table("Places that several findings share", ["Place", "Findings"], shared),
    ]  # fmt: skip


def _aside_part(aside: list[dict]) -> list[_Html]:
    if not aside:
        return []
    rows = ((_severity(row["severity"]), row["title"], row["asset"], row["target"], row["state"], row["reason"] or "none given", row["note"]) for row in aside)
    return [
        _heading("Set aside by the user"),
        _tag("p", "The user of the tool dismissed these findings or called them false positives. They are not in the register and do not count in the grade."),
        _table(f"{_number(len(aside), 'finding')} set aside by the user", ["Severity", "Title", "Asset", "Target", "State", "Reason", "Note"], rows),
    ]


def _findings(report: dict) -> _Html:
    summary, register = report["summary"], report["register"]
    distribution = [(_severity(level), *(statuses[status] for status in STATUSES), sum(statuses.values())) for level, statuses in summary["bySeverity"].items()]
    rows = list(zip(register, report["details"]))
    fixed = [row for row in rows if row[0]["status"] == "fixed"]
    return _rows([
        _heading("Distribution"),
        _chart("Open findings by severity", {level: sum(statuses[s] for s in OPEN) for level, statuses in summary["bySeverity"].items()}),
        _chart("All findings by status", summary["byStatus"]),
        _table("Findings by severity and status", ["Severity", *map(str.capitalize, STATUSES), "All"], distribution),
        _heading("Register"),
        _tag("p", "The ids belong to this report. The key of a finding stays the same from report to report."),
        _table("All findings", ["Id", "Severity", "Title", "Target", "Weakness", "OWASP", "CVSS", "Status"],
               ((_tag("a", e["id"], href=f"#{e['id']}"), _severity(e["severity"]), e["title"], e["target"], e["cwe"] or "none given", e["owasp"], e["cvss"]["score"] if e["cvss"] else "not scored", e["status"]) for e in register)),
        *([_heading("Each finding")] if register else []),
        *(_finding(entry, detail) for entry, detail in rows),
        *_code_map(report),
        *_aside_part(report.get("setAside", [])),
        _heading("Remediation status"),
        _table("What each status means", ["Status", "Meaning"], STATUS_MEANING),
        *([_tag("p", f"Fixed: {_share_fixed(len(fixed), len(rows))} findings in the register.")] if rows else []),
        _remediation("Findings that are open or unverified", [row for row in rows if row[0]["status"] != "fixed"]),
        _remediation("Findings that are fixed", fixed),
    ])  # fmt: skip


def _remediation(caption: str, rows: list[tuple[dict, dict]]) -> _Html:
    return _table(caption, ["Id", "Severity", "Title", "First recorded", "Last evidence", "Status", "Why"],
                  ((e["id"], _severity(e["severity"]), e["title"], _date(d["history"][0]["time"]), _time(e.get("asOf") or "not recorded"), e["status"], d["history"][-1]["note"]) for e, d in rows))  # fmt: skip


def _named_table(caption: str, head: str, rows: list[dict]) -> _Html:
    return _table(caption, [head, "Hosts"], ((row["name"], row["hosts"]) for row in rows))


def _reconnaissance(found: dict) -> _Html:
    part = found["reconnaissance"]
    return _rows([
        *_incomplete_part(found.get("incomplete", [])),
        _tag("p", part["statement"]),
        _tag("p", f"Domain {found['domain']}: {_number(part['lookups'], 'look-up')}, {_number(part['hosts'], 'host')}, {_number(part['records'], 'DNS record')}."),
        _tag("p", "For the DNS service, the names are those that have a record among the names that the tool asked for. It does not discover names."),
        _table("Sources", ["Source", "Requests", "Failed", "Names"], ([row[key] for key in ("name", "requests", "failures", "names")] for row in part["sources"])),
        _table(f"Sample of the DNS records, {len(part['sample'])} of {part['records']}", ["Name", "Type", "Value"], ([row[key] for key in ("name", "type", "value")] for row in part["sample"])),
    ])  # fmt: skip


def _attack_surface(found: dict) -> _Html:
    part = found["attackSurface"]
    attached = part.get("attached", [])
    hosts = ((row["name"], row["status"], row["category"], ", ".join(row["addresses"]) or row["cname"] or "none known", row["provider"] or "not known", row["rules"],
              _rows([_tag("a", id, href=f"#{id}") for id in row["findings"]]) or ("not examined" if row["rules"] in ("not checked", "no answer") else "none open"), row["certificate"], " ".join(row["notes"])) for row in part.get("hosts", []))  # fmt: skip
    return _rows([
        *_incomplete_part(found.get("incomplete", [])),
        *([_table("Hosts", ["Host", "Status", "Category", "Address", "Provider", "Rules evaluated", "Findings", "Connection", "Notes"], hosts)] if "hosts" in part else []),
        *([_tag("p", "Web checks came with the data of the discovery. This assessment did not make them and cannot confirm them, so they are not in the findings, the requests or the grade."),
           _table("Web checks attached to the discovery", ["Host", "Site", "What it lists", "Requests it lists"], ((row["host"], row["origin"], "; ".join(row["findings"]), row["requests"]) for row in attached))] if attached else []),
        _named_table("Hosts by category", "Category", part["byCategory"]),
        _named_table("Hosts by status", "Status", part["byStatus"]),
        _table("Hosts with open findings", ["Host", "Open findings"], ((row["host"], row["open"]) for row in part["withFindings"])),
    ])  # fmt: skip


def _infrastructure(found: dict) -> _Html:
    part = found["infrastructure"]
    return _rows([
        _table("Providers", ["Provider", "Role", "Hosts", "Share of hosts", "Evidence"],
               ((row["name"], row.get("role") or "not recorded", row["hosts"] or "none", f"{row['share']}%" if row["hosts"] and row["share"] is not None else "", row["evidence"]) for row in part["providers"])),
        _table("Technologies", ["Technology", "Evidence"], ((row["name"], row["evidence"]) for row in part["technologies"])),
    ])  # fmt: skip


def _email(found: dict) -> _Html:
    part = found["email"]
    counted = "The controls that fail or have a warning are also findings in the register, and count in the overall grade like any other." if part.get("inRegister") else "It does not change the overall grade."
    fixes = [row for row in part["controls"] if row.get("fix")]
    return _rows([
        _tag("p", _tag("strong", f"Grade {part['grade'] or 'not given'}."), f" {part['reason']} A is the best and F the worst. This grade is about forged mail only. {counted}"),
        _table("Controls", ["Control", "Result", "What it means", "Facts"], ((row["name"], row["result"], row["sentence"], row.get("facts", "")) for row in part["controls"])),
        _table("Records as published", ["Control", "Record"], ((row["name"], record) for row in part["controls"] for record in row.get("records", [])), "none was found."),
        *([_tag("p", part["remark"])] if part.get("remark") else []),
        *(item for row in fixes for item in (_tag("h4", f"How to fix {row['name']}"), _tag("p", row["fix"], class_="body"))),
    ])  # fmt: skip


USAGE = {"requests": "Conversations", "calls": "API calls", "maxCalls": "Limit of calls", "inputTokens": "Tokens in", "outputTokens": "Tokens out", "candidates": "Candidates", "verified": "Verified", "dropped": "Dropped"}


MADE_BY = {"discovery": "the discovery", "web check": "a web check"}


def _rules_part(check: dict) -> _Html:
    """The result of every rule in one check, so that a site without findings does not read as clean when little was evaluated."""
    name = f"{check['origin'] or '(address refused)'}, checked by {MADE_BY[check['by']]} at {_time(check['time']) or 'an unknown time'}"
    if not check["examined"]:
        return _tag("p", f"{name}: no rule was evaluated, because the check failed or got no answer.")
    results = Counter(row["result"] for row in check["rules"])
    caption = f"{name}: {len(check['rules']) - results['not evaluated']} of {len(check['rules'])} rules evaluated, {_number(results['finding'], 'finding')}, {results['passed']} passed"
    return _table(caption, ["Rule", "What it says", "Result", "Why it was not evaluated"], ([row[key] for key in ("rule", "title", "result", "reason")] for row in check["rules"]))


def _evidence_part(report: dict) -> _Html:
    part = report["evidence"]
    requests = ((row["method"], row["address"], row["status"] or row["error"] or "no answer", row.get("seconds"), MADE_BY.get(row.get("by"), "not recorded"), _time(row.get("time", "")) or "not recorded",
                 _headers_cell(row["headers"]) if "headers" in row else "not recorded") for row in part["requests"])  # fmt: skip
    return _rows([
        _tag("p", "These are all requests that the passive web checks made, those of the discovery included when this tool ran it, and what each audit used."),
        _heading("Requests to the hosts"),
        _table("Requests", ["Method", "Address", "Status", "Seconds", "Made by", "Time of the check", "Response headers that the check stored"], requests),
        _table("Requests per site", ["Site", "Requests"], ((row["origin"], row["requests"]) for row in part["perHost"])),
        _table("Answers by class of status", ["Class", "Requests"], ((row["name"], row["requests"]) for row in part.get("byStatus", []))),
        *([_heading("Results rule by rule"), *map(_rules_part, part["checks"])] if part.get("checks") else []),
        _heading("Audits and scans"),
        _table("Audits", ["Repository", *USAGE.values()], ((row["repository"], *(row.get(name, "") for name in USAGE)) for row in part["audits"])),
        _table("Repository scans", ["Repository", "Completed scanner families", "Errors"], ((row["repository"], ", ".join(row["families"]), "; ".join(row["errors"])) for row in part.get("scans", []))),
    ])  # fmt: skip


def _appendix_part(report: dict) -> _Html:
    part = report["appendices"]
    methods, compliance = part["methodology"], part["compliance"]
    return _rows([
        _heading("Methodology"),
        _tag("p", methods["limits"]),
        _table("Methods", ["Method", "Used here", "What it does", "What it does not do"], ((row["name"], "yes" if row["used"] else "no", row["does"], row["doesNot"]) for row in methods["inputs"])),
        _heading("Coverage"),
        _table("What each method looks for", ["Family", "Looked for", "Method", "Weakness ids", "In this assessment", "Open findings"],
               ((row["family"], row["lookedFor"], row["by"], ", ".join(row["cwes"]), row.get("examined", "not recorded"), _count(row["open"]) if "open" in row else "not recorded") for row in part["coverage"])),
        _heading("Severity scale"),
        _tag("p", "A finding has the severity that the tool gave it: critical is Critical, major is High and minor is Low. A CVSS score in a higher band raises it to that band. A lower one does not lower it. Findings about email records have the severity of a fixed table. The days are a recommendation."),
        _table("Severities", ["Severity", "CVSS 3.1", "Meaning"], ((_severity(row["level"]), row["band"], row["meaning"]) for row in part["severityScale"])),
        _tag("p", "An unverified finding counts in the grade like an open one, because it was open when it was last seen. One that had been fixed before does not count, nor does one that the user set aside. There is no grade when no repository or site was examined."),
        _table("Overall grade, the first row that applies", ["Grade", "When"], ((row["grade"], row["reason"]) for row in part["gradeScale"])),
        _heading("Compliance mapping"),
        _tag("p", compliance["statement"]),
        _table("Categories and controls", ["Category", "Name", "Controls"], ((row["id"], row["name"], ", ".join(row["controls"])) for row in compliance["categories"])),
        _table("Status of the controls", ["Framework", "Control", "Subject", "Categories", "Categories examined", "Status", "Findings"],
               ((row["framework"], row["control"], row["title"], ", ".join(row["categories"]), row.get("examined", "not recorded"), row["status"], ", ".join(f"{f['id']} ({f['status']})" for f in row["findings"])) for row in compliance["controls"])),
        _heading("Glossary"),
        _table("Terms", ["Term", "Meaning"], ((row["term"], row["meaning"]) for row in part["glossary"])),
    ])  # fmt: skip


def _contents_of(section: _Html) -> _Html | str:
    """The links to the parts of a section."""
    parts = HEADING.findall(section)
    return _tag("ol", *(_tag("li", _tag("a", _Html(title), href=f"#{id}")) for id, title in parts)) if parts else ""


def render_html(report: dict) -> str:
    """What build_assessment() returned as one HTML document without scripts and without anything from elsewhere."""
    meta, found = report["meta"], report["discovery"]
    sections = [("summary", "Executive summary", _executive(report)), ("findings", "Findings", _findings(report))]
    if found:
        sections += [("reconnaissance", "Reconnaissance", _reconnaissance(found)), ("attack-surface", "Attack surface", _attack_surface(found)),
                     ("infrastructure", "Infrastructure footprint", _infrastructure(found)), ("email", "Email security", _email(found))]  # fmt: skip
    sections += [("evidence", "Evidence", _evidence_part(report)), ("appendices", "Appendices", _appendix_part(report))]
    contents = _tag("nav", _tag("h2", "Contents"), _tag("ol", *(_tag("li", _tag("a", title, href=f"#{id}"), _contents_of(content)) for id, title, content in sections)), aria_label="Contents")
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
