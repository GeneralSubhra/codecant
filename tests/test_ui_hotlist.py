"""The Hotlist and its priority score, the numbers of the Overview, and the newest scans in the list of repositories."""

import itertools
import os
import unittest
from unittest import mock
from urllib.parse import urlencode

from openaunt.assessment import ADVICE
from openaunt.scanners.run import KINDS, identified
from openaunt.ui import inventory
from openaunt.ui.inventory import EPSS_BANDS, FACTORS, SEVERITY_POINTS, hot_level, is_hot, package_levels, priority, ranked
from openaunt.ui.store import iso_date, now_ms
from test_ui_scans import ScanTestCase
from test_ui_server import stored_run

FULL = {"mode": "full", "exclude": [], "scanAiReview": True, "scanOsvLookup": True}
REAL = {"verdict": "real", "reason": "r", "confidence": "high"}
NUMBERS = itertools.count()
FALSE = {"verdict": "false_positive", "reason": "r", "confidence": "medium"}
SURELY_FALSE = {**FALSE, "confidence": "high"}


def next_id():
    """Ids in the order they are asked for. Those of one millisecond are in any order."""
    return f"20260101T{next(NUMBERS):09}Z-00000000"


def found(kind="sast", **more):
    return {"kind": kind, "file": "a.py", "line": 1, "severity": "major", "category": "security", "title": "t", "body": "b", **more}


def package(name="lodash", **more):
    return found("sca", **{
        "file": "package-lock.json", "title": f"Vulnerable dependency {name}", "package": name, "version": "1.0.0", "ecosystem": "npm", "dev": False, "direct": True, "advisory": f"GHSA-{name}", "aliases": [], "fixedVersions": [], "malicious": False,
        "published": None, "cvss": None, "securitySeverity": None, "securitySeverityBasis": "none", "devOnly": False, **more,
    })


def exploit(epss=None, kev=False, ransomware=False):
    return {"kev": {"added": "2026-01-02", "due": "2026-01-23", "ransomware": ransomware} if kev else None, "epss": epss, "percentile": epss, "asOf": "2026-12-01"}


def scored(score, level, name="lodash", **more):
    return package(name, cvss={"version": "3.1", "vector": "v", "score": score}, securitySeverity=level, securitySeverityBasis="cvss", **more)


def row(finding, repo="aa", environment="none", name=None):
    finding = {"key": f"{finding['title']}{finding['file']}", **finding}
    return {"finding": finding, "environment": environment, "repoId": repo, "repoName": name or repo, "source": {"type": "scan", "runId": "x"}}


class ScoreTest(unittest.TestCase):
    def names(self, finding, environment="none"):
        score, factors = priority(finding, environment)
        self.assertEqual(score, sum(f["value"] for f in factors))
        self.assertTrue(all(set(f) == {"name", "value", "reason"} and f["reason"].endswith(".") and "{" not in f["reason"] for f in factors))
        return {f["name"]: f["value"] for f in factors}

    def test_the_severity_is_the_base(self):
        for severity, level in inventory.LEVEL_OF.items():
            self.assertEqual(self.names(found(severity=severity)), {f"{severity.capitalize()} severity": SEVERITY_POINTS[level]})
        # Of a package that of its advisory, whatever the scanner made of it.
        self.assertEqual(self.names(package(severity="minor", securitySeverity="medium", securitySeverityBasis="advisory-label")), {"Medium severity": 200})
        self.assertEqual(self.names(package()), {"No severity data": 300})
        self.assertEqual(self.names(scored(7.5, "high", severity="minor")), {"High severity": 300, "CVSS score": 8})
        # Below the lowest band there is no severity from the score.
        self.assertEqual(self.names(package(severity="minor", cvss={"version": "3.1", "vector": "v", "score": 0.0}, securitySeverityBasis="cvss")), {"No severity data": 100})

    def test_each_factor_alone(self):
        cases = {
            "malicious": (package(malicious=True), "none"),
            "audit-confirmed": (found("pentest", confidence="confirmed"), "none"),
            "audit-likely": (found("pentest", confidence="likely"), "none"),
            "production-repository": (found(), "production"),
            "production-target": (found("web"), "production"),
            "secret": (found("secrets", fingerprint="github-token:1a2b3c4d"), "none"),
            "triage-real": (found(triage=REAL), "none"),
            "triage-false-positive": (found(triage=FALSE), "none"),
            "triage-surely-false": (found(triage=SURELY_FALSE), "none"),
            "development": (package(devOnly=True), "none"),
            "fix": (package(fixedVersions=["2.0.0"]), "none"),
            "exploited": (package(exploit=exploit(kev=True)), "none"),
            **{band: (package(exploit=exploit(least)), "none") for band, least in EPSS_BANDS.items()},
            "confidence-high": (found(confidence="high"), "none"),
            "confidence-low": (found(confidence="low"), "none"),
            "direct": (package(relation="direct"), "none"),
            "transitive": (package(relation="transitive"), "none"),
        }
        for factor, (finding, environment) in cases.items():
            points, name, _ = FACTORS[factor]
            self.assertEqual(self.names(finding, environment), {"No severity data" if finding["kind"] == "sca" else "Major severity": 300, name: points}, factor)
        live = self.names(found("secrets", fingerprint="stripe-live-key:1a2b3c4d"))
        self.assertEqual(live, {"Major severity": 300, FACTORS["secret"][1]: 700, FACTORS["live-secret"][1]: 10})
        self.assertEqual(set(FACTORS), {*cases, "live-secret", "cvss", "ransomware"})

    def test_what_changes_nothing(self):
        same = {"Major severity": 300}
        for finding in (found(triage={**REAL, "confidence": "medium"}), found(triage={**FALSE, "verdict": "uncertain"}), found(triage=None), found("pentest"), found(confidence="medium"), found("iac", confidence="high")):
            self.assertEqual(self.names(finding), same)
        for environment in ("non_production", "unknown"):
            self.assertEqual(self.names(found(), environment), same)
            self.assertEqual(self.names(found("web"), environment), same)

    def test_factors_add_up(self):
        self.assertEqual(sum(self.names(scored(9.8, "critical", devOnly=True, fixedVersions=["2"], malicious=True, triage=FALSE), "production").values()), 400 + 700 + 10 + 20 - 10 - 10 + 5)
        self.assertEqual(sum(self.names(found("pentest", severity="critical", confidence="likely"), "production").values()), 430)

    def test_what_crosses_a_severity_upward(self):
        """Over all combinations of the modifiers that a finding of each kind can have."""
        overrides = {"malicious", "secret"}
        # The score of a package gives up to 10 of its points.
        values = {name: points * (10 if name == "cvss" else 1) for name, (points, _, _) in FACTORS.items() if name not in overrides}
        # Only one of each can apply.
        shared = [("production-repository", "production-target"), ("triage-real", "triage-false-positive", "triage-surely-false")]
        choices = {
            "sca": [*shared, ("cvss",), ("development",), ("fix",), tuple(EPSS_BANDS), ("direct", "transitive")],
            "sast": [*shared, ("confidence-high", "confidence-low")],
            "pentest": [*shared, ("audit-confirmed", "audit-likely")],
            "secrets": [*shared, ("live-secret",)],
        }
        self.assertEqual({name for groups in choices.values() for names in groups for name in names} | {"exploited", "ransomware"}, values.keys())
        sums = [(sum(values[name] for name in chosen if name), "triage-surely-false" in chosen) for groups in choices.values() for chosen in itertools.product(*((None, *names) for names in groups))]
        most = max(total for total, _ in sums)
        usual = min(total for total, is_lowered in sums if not is_lowered)
        lowered = min(total for total, _ in sums)
        points = list(SEVERITY_POINTS.values())
        for higher, lower in zip(points, points[1:]):
            # Not even above the lowest finding of the next severity.
            self.assertLess(lower + most, higher + usual)
            # But the least one that is known to be exploited is above the most urgent one of the next severity that is not.
            self.assertGreater(lower + usual + values["exploited"], higher + most)
        for higher, two_below in zip(points, points[2:]):
            # A likely false positive goes down by one severity and not by two.
            self.assertGreater(higher + lowered, two_below + most)
        self.assertEqual(values["triage-surely-false"], -min(a - b for a, b in zip(points, points[1:])))
        for name in overrides:
            self.assertGreater(points[-1] + FACTORS[name][0] + lowered, points[0] + most + values["exploited"] + values["ransomware"])

    def test_without_the_new_fields_the_order_is_as_before(self):
        """The points of the two overrides grew by 200, to make room for what is known to be exploited, and nothing else changed for these findings."""
        triages, environments = (None, REAL, FALSE, SURELY_FALSE), ("none", "production")
        findings = [found(kind, severity=severity, triage=triage) for kind in ("sast", "iac", "web", "secrets") for severity in inventory.LEVEL_OF for triage in triages]
        findings += [found("pentest", severity=severity, confidence=confidence, triage=triage) for severity in inventory.LEVEL_OF for confidence in ("confirmed", "likely") for triage in triages]
        findings += [scored(score, level, devOnly=dev, fixedVersions=fixed, malicious=malicious, triage=triage) for score, level in ((9.8, "critical"), (7.0, "high"), (5.0, "medium"), (0.1, "low")) for dev in (True, False) for fixed in ([], ["2.0.0"]) for malicious in (True, False) for triage in triages]
        before = {"malicious": 500, "secret": 500}
        old_factors = {name: (before.get(name, points), *more) for name, (points, *more) in FACTORS.items()}
        now, then = [], []
        for finding, environment in itertools.product(findings, environments):
            now.append(priority(finding, environment)[0])
            with mock.patch.dict(FACTORS, old_factors):
                then.append(priority(finding, environment)[0])
        by_now, by_then = (sorted(range(len(now)), key=lambda i: -scores[i]) for scores in (now, then))
        self.assertEqual(by_now, by_then)
        self.assertEqual({name: FACTORS[name][0] for name in ("audit-confirmed", "audit-likely", "cvss", "production-repository", "production-target", "live-secret", "triage-real", "triage-false-positive", "triage-surely-false", "development", "fix")},
                         {"audit-confirmed": 25, "audit-likely": 10, "cvss": 1, "production-repository": 20, "production-target": 20, "live-secret": 10, "triage-real": 15, "triage-false-positive": -10, "triage-surely-false": -100, "development": -10, "fix": 5})

    def test_exploitation_is_shown_with_its_source(self):
        for epss, name in [(0.974, "epss-high"), (0.5, "epss-high"), (0.4999, "epss-raised"), (0.1, "epss-raised"), (0.0999, "epss-some"), (0.01, "epss-some"), (0.0099, "epss-low"), (0.0, "epss-low")]:
            self.assertEqual(self.names(package(exploit=exploit(epss))), {"No severity data": 300, FACTORS[name][1]: FACTORS[name][0]}, epss)
        reasons = {f["name"]: f["reason"] for f in priority(package(exploit=exploit(0.4999, kev=True)), "none")[1]}
        self.assertIn("49.9%", reasons["Exploitation is possible"])
        self.assertIn("2026-12-01", reasons["Exploitation is possible"])
        self.assertIn("since 2026-01-02, as of 2026-12-01", reasons["Known to be exploited"])
        self.assertIn("less than 0.1%", priority(package(exploit=exploit(0.0004)), "none")[1][-1]["reason"])
        # Listed nowhere, or no data at all: no points and no claim.
        for nothing in (exploit(None), None):
            self.assertEqual(self.names(package(exploit=nothing)), {"No severity data": 300})
        self.assertEqual(self.names(found(exploit=exploit(0.9, kev=True))), {"Major severity": 300})


class OrderTest(unittest.TestCase):
    def order(self, *rows):
        listed = ranked(list(rows))
        self.assertEqual([r["rank"] for r in listed], list(range(1, len(rows) + 1)))
        return [r["finding"]["title"] for r in listed]

    def test_what_comes_first(self):
        self.assertEqual(
            self.order(
                row(found(title="minor", severity="minor")),
                row(found(title="likely false", triage=FALSE)),
                row(found(title="untriaged")),
                row(found(title="real", triage=REAL)),
                row(found(title="critical", severity="critical")),
                row(found("pentest", title="confirmed", severity="minor", confidence="confirmed")),
                row({**package(malicious=True, severity="critical"), "title": "malicious"}),
            ),
            ["malicious", "critical", "real", "untriaged", "likely false", "confirmed", "minor"],
        )

    def test_a_verified_path_decides_within_a_severity_only(self):
        path = {"kind": "pentest", "confidence": "confirmed"}
        self.assertEqual(self.order(row(found(**path, title="minor with a path", severity="minor")), row(found(title="critical", severity="critical"))), ["critical", "minor with a path"])
        self.assertEqual(self.order(row(found(title="plain")), row(found(**{**path, "confidence": "likely"}, title="likely", file="z.py")), row(found(**path, title="confirmed", file="z.py"))), ["confirmed", "likely", "plain"])

    def test_a_sure_false_positive_goes_down_by_one_severity(self):
        others = [row(found(title="high")), row(package(title="medium", securitySeverity="medium")), row(found(title="critical", severity="critical"))]
        self.assertEqual(self.order(*others, row(found(title="false", severity="critical", triage=SURELY_FALSE))), ["critical", "high", "false", "medium"])
        for confidence in ("medium", "low"):
            self.assertEqual(self.order(*others, row(found(title="false", severity="critical", triage={**FALSE, "confidence": confidence}))), ["critical", "false", "high", "medium"])

    def test_a_secret_and_a_malicious_package_come_before_any_severity(self):
        rows = [row(found("secrets", title="secret", severity="minor", fingerprint="github-token:1")), row(package(title="malicious", malicious=True, securitySeverity="low", devOnly=True)), row(found("pentest", title="best", severity="critical", confidence="confirmed", triage=REAL), environment="production")]
        self.assertEqual(self.order(*rows)[2], "best")

    def test_what_is_known_to_be_exploited_is_above_the_next_severity_and_below_the_overrides(self):
        used = package(title="exploited", securitySeverity="medium", devOnly=True, relation="transitive", exploit=exploit(kev=True))
        likely = {**scored(8.9, "high", fixedVersions=["2.0.0"], relation="direct", exploit=exploit(0.99)), "title": "likely"}
        worst = {**scored(10.0, "critical", fixedVersions=["2.0.0"], relation="direct", exploit=exploit(0.99, kev=True, ransomware=True)), "title": "worst"}
        rows = [row(likely, environment="production"), row(used), row(worst, environment="production"), row(found("secrets", title="secret", severity="minor", fingerprint="github-token:1", triage=FALSE)), row(package(title="malicious", malicious=True, securitySeverity="low", devOnly=True))]
        self.assertEqual(self.order(*rows)[2:], ["worst", "exploited", "likely"])

    def test_a_development_package_is_below_the_same_one_in_production_and_a_higher_score_above(self):
        self.assertEqual(self.order(row(scored(9.8, "critical", "dev", devOnly=True)), row(scored(9.8, "critical", "used")), row(scored(9.0, "critical", "less"))), [f"Vulnerable dependency {name}" for name in ("used", "less", "dev")])

    def test_ties_go_by_severity_repository_and_file(self):
        def tied(title, **more):
            return row(found(title=title, **{key: more[key] for key in ("file", "line") if key in more}), more.get("repo", "aa"), name=more.get("name"))

        self.assertEqual(self.order(tied("4", repo="bb", name="b"), tied("3", file="b.py", name="A"), tied("2", line=2, name="A"), tied("1", name="A")), ["1", "2", "3", "4"])
        # Two severities can only have one score with other weights.
        with mock.patch.dict(SEVERITY_POINTS, {"high": 400}):
            self.assertEqual(self.order(row(found(title="high")), row(found(title="critical", severity="critical", file="z.py"))), ["critical", "high"])

    def test_findings_that_share_a_key_have_ids_of_their_own(self):
        rows = ranked([row({**found(line=line), "key": "k"}) for line in (2, 1)] + [{**row(found("web", rule="OC-WEB-1")), "finding": found("web", rule="OC-WEB-1"), "source": {"type": "target", "targetId": "T"}}])
        self.assertEqual(sorted(r["id"] for r in rows), ["T-OC-WEB-1", "aa-k", "aa-k-2"])

    def test_which_findings_are_listed(self):
        self.assertEqual({kind for kind in (*KINDS, "pentest", "web") if is_hot(found(kind))}, {"secrets", "sca", "sast", "iac", "supplychain", "crypto", "ai", "pentest", "web"})
        self.assertFalse(is_hot(found("ai", category="bug")))
        self.assertEqual(hot_level(found(severity="minor")), "low")

    def test_packages_are_counted_once_under_their_highest_level(self):
        rows = [scored(5.0, "medium"), scored(9.8, "critical"), scored(9.8, "critical", "evil", malicious=True), package("plain")]
        counts = package_levels([{**f, "repoId": repo} for f in rows for repo in "ab"])
        self.assertEqual(counts, {"malicious": 1, "critical": 1, "high": 0, "medium": 0, "low": 0, "none": 1})


class HotlistTestCase(ScanTestCase):
    def scan(self, d, repo, findings=(), **over):
        run = stored_run(repo, **{"id": next_id(), "kind": "review", "options": FULL, "findings": identified(list(findings)), "kinds": list(KINDS), "errorsByKind": {}, "skippedByKind": {}, "facts": {}, **over})
        d.store.save_run(run)
        return run

    def audit(self, d, repo, findings=(), **over):
        named = [{"key": f"{i:016x}", "entry": None, "path": [], **f} for i, f in enumerate(findings, 1)]
        run = stored_run(repo, **{"id": next_id(), "kind": "audit", "options": {"maxCalls": 100, "focus": [], "exclude": []}, "auditStatus": "complete", "findings": named, **over})
        d.store.save_run(run)
        return run

    def target(self, d, repo=None, environment="production", verified=True, findings=None, host="a.example"):
        target = {"id": next_id(), "origin": f"https://{host}", "scheme": "https", "host": host, "port": 443, "token": "x", "environment": environment, "label": None, "createdAt": iso_date(now_ms()), "repoId": repo and repo["id"], "verification": {"verified": verified, "method": "file" if verified else None, "at": iso_date(now_ms()) if verified else None, "reason": None}}
        d.store.save_web_target(target)
        if findings is not None:
            now = iso_date(now_ms())
            d.store.save_web_check({"id": next_id(), "targetId": target["id"], "startedAt": now, "finishedAt": now, "status": "done", "target": {"origin": target["origin"]}, "requests": [], "findings": findings, "passed": [], "notChecked": [], "errors": [], "counts": {"critical": 0, "major": 0, "minor": 0}})
        return target

    def hot(self, d, **query):
        return d.get(f"/hotlist?{urlencode(query)}")


WEB_RULE, WEB_ADVICE = next(iter(ADVICE.items()))
WEB = {"file": "https://a.example", "line": 1, "severity": "major", "category": "security", "title": "Header missing", "body": f"It was not sent. {WEB_ADVICE} This was the front page.", "rule": WEB_RULE}


class HotlistTest(HotlistTestCase):
    def built(self):
        """Two scanned repositories, one that was never scanned, an audit and a production site of the first."""
        d = self.dashboard()
        one, two, three = (d.add(self.temp_repo()) for _ in range(3))
        self.first = self.scan(d, one, [
            found(title="eval", rule="OC-PY-001", cwe="CWE-95", snippet="eval(x)"), found(title="shell", rule="OC-PY-004", snippet="sh", severity="critical", triage=FALSE),
            package(malicious=True, severity="critical"), scored(9.8, "critical", "tool", fixedVersions=["2.0.0"]), found("secrets", severity="critical", fingerprint="github-token:1a2b3c4d", title="GitHub token"),
            found("ai", title="Open door"), found("ai", title="Slow", category="performance"), found("licence", title="GPL", package="x", version="1", ecosystem="npm"),
            *(found(kind, title=kind, category="quality", severity="critical") for kind in ("complexity", "docstrings", "deadcode", "duplicates", "antipattern")),
        ])
        self.second = self.scan(d, two, [found("iac", title="root user", rule="OC-IAC-DOCKER-001"), found("crypto", title="Broken hash function: MD5", rule="OC-CRYPTO-001", severity="minor")], kinds=[k for k in KINDS if k != "sast"], options={**FULL, "scanOsvLookup": False})
        self.audited = self.audit(d, one, [found("pentest", title="Injection", confidence="confirmed", cwe="CWE-89"), found("pentest", title="Redirect", confidence="likely", severity="minor", file="b.py")], commit="c" * 40)
        self.site = self.target(d, one, findings=[WEB])
        return d, one, two, three

    def test_the_list_has_every_open_security_finding_in_order(self):
        d, one, two, three = self.built()
        answer = self.hot(d)
        self.assertEqual([(i["rank"], i["score"], i["kind"], i["finding"]["title"], i["repoId"]) for i in answer["items"]], [
            (1, 1120, "secrets", "GitHub token", one["id"]),
            (2, 1120, "sca", "Vulnerable dependency lodash", one["id"]),
            (3, 435, "sca", "Vulnerable dependency tool", one["id"]),
            (4, 410, "sast", "shell", one["id"]),
            (5, 345, "pentest", "Injection", one["id"]),
            (6, 320, "ai", "Open door", one["id"]),
            (7, 320, "sast", "eval", one["id"]),
            (8, 320, "web", "Header missing", one["id"]),
            (9, 300, "iac", "root user", two["id"]),
            (10, 130, "pentest", "Redirect", one["id"]),
            (11, 100, "crypto", "Broken hash function: MD5", two["id"]),
        ])
        for item in answer["items"]:
            self.assertEqual(item["score"], sum(f["value"] for f in item["factors"]))
        self.assertEqual((answer["matching"], answer["of"], answer["total"]), (11, 11, 11))
        self.assertEqual(answer["choices"]["level"], [{"value": "critical", "count": 4}, {"value": "high", "count": 5}, {"value": "low", "count": 2}])
        self.assertEqual({c["value"]: c["count"] for c in answer["choices"]["kind"]}, {"secrets": 1, "sca": 2, "sast": 2, "iac": 1, "crypto": 1, "ai": 1, "pentest": 2, "web": 1})
        self.assertEqual({c["value"]: (c["title"], c["count"]) for c in answer["choices"]["repo"]}, {one["id"]: (one["name"], 9), two["id"]: (two["name"], 2)})
        self.assertEqual(answer["repositories"], {
            "registered": 3, "scanned": 2, "unscanned": [{"repoId": three["id"], "repoName": three["name"], "runId": None}],
            "notCompleted": [{"repoId": two["id"], "repoName": two["name"], "runId": self.second["id"], "kinds": ["sast"]}], "notLookedUp": [{"repoId": two["id"], "repoName": two["name"], "runId": self.second["id"]}],
        })

    def test_a_row_says_where_it_is_from_and_has_the_parts_of_the_finding(self):
        d, one, _, _ = self.built()
        items = {i["finding"]["title"]: i for i in self.hot(d)["items"]}
        self.assertEqual({key: items["eval"]["source"][key] for key in ("type", "runId")}, {"type": "scan", "runId": self.first["id"]})
        self.assertEqual({key: items["Injection"]["source"][key] for key in ("type", "runId", "commit")}, {"type": "audit", "runId": self.audited["id"], "commit": "c" * 40})
        self.assertEqual((items["Header missing"]["source"]["type"], items["Header missing"]["source"]["targetId"]), ("target", self.site["id"]))
        self.assertEqual({key: items["Header missing"]["finding"][key] for key in ("why", "fix", "place")}, {"why": "It was not sent.", "fix": WEB_ADVICE, "place": "This was the front page."})
        self.assertEqual((items["eval"]["finding"]["owasp"], items["eval"]["finding"]["affects"], items["eval"]["finding"]["state"]), ("A03:2021 Injection", {"findings": 1, "places": [{"file": "a.py", "line": 1}]}, "open"))
        # The other lists have no trace of it.
        self.assertFalse([f for f in d.get("/findings")["findings"] if "source" in f])

    def test_what_is_set_aside_leaves_the_list(self):
        d, one, _, _ = self.built()
        gone = [i for i in self.hot(d)["items"] if i["finding"]["title"] in ("eval", "Injection", "GitHub token")]
        self.set_state(d, one, [i["finding"] for i in gone[:2]], "dismissed", reason="accepted_risk")
        self.set_state(d, one, [gone[2]["finding"]], "false_positive")
        answer = self.hot(d)
        self.assertEqual((answer["of"], {i["id"] for i in gone} & {i["id"] for i in answer["items"]}), (8, set()))
        aside = d.get("/overview?details=true")["details"]["setAside"]
        self.assertEqual((aside["dismissed"], aside["falsePositives"], sorted((p["type"], p["count"]) for p in aside["places"])), (2, 1, [("audit", 1), ("scan", 2)]))

    def test_filters_keep_the_rank_and_the_true_totals(self):
        d, one, two, _ = self.built()

        def ranks(**query):
            answer = self.hot(d, **query)
            self.assertEqual((answer["of"], answer["matching"], answer["choices"]), (11, len(answer["items"]), everything))
            return [i["rank"] for i in answer["items"]]

        everything = self.hot(d)["choices"]
        self.assertEqual(ranks(kind="pentest"), [5, 10])
        self.assertEqual(ranks(level="low"), [10, 11])
        self.assertEqual(ranks(level="critical", kind="sast"), [4])
        self.assertEqual(ranks(repo=two["id"]), [9, 11])
        self.assertEqual(ranks(triage="false_positive"), [4])
        self.assertEqual(len(ranks(triage="none")), 10)
        self.assertEqual((len(ranks(environment="production")), ranks(environment="none"), ranks(environment="unknown")), (9, [9, 11], []))
        self.assertEqual(ranks(search=" MD5 "), [11])
        self.assertEqual(ranks(repo="none"), [])
        [item] = self.hot(d, kind="web")["items"]
        self.assertEqual(ranks(id=item["id"]), [item["rank"]])
        self.assertEqual(ranks(id="nothing"), [])
        self.assert_refused(d, "/hotlist", "kind=licence", "kind=complexity", "level=major", "triage=x", "environment=x", "page=0", "page=x")
        self.assert_refused(d, "/hotlist", "repo=0123456789abcdef", status=404)

    def test_pages_and_the_cap_give_the_true_total(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        self.scan(d, repo, [found(line=i, title=f"t{i}", snippet=f"{i}", severity="critical" if i == 120 else "minor") for i in range(1, 121)])
        pages = [self.hot(d, page=page) for page in (1, 2, 3, 9)]
        self.assertEqual([(p["page"], p["pages"], p["total"], len(p["items"])) for p in pages], [(1, 3, 120, 50), (2, 3, 120, 50), (3, 3, 120, 20), (3, 3, 120, 20)])
        self.assertEqual([i["rank"] for p in pages[:3] for i in p["items"]], list(range(1, 121)))
        self.assertEqual(pages[0]["items"][0]["finding"]["line"], 120)
        with mock.patch.object(inventory, "MAX_RANKED", 60):
            capped = self.hot(d, page=2)
            self.assertEqual((capped["total"], capped["pages"], len(capped["items"]), capped["matching"], capped["of"]), (60, 2, 10, 120, 120))
            # The rest can be reached with a filter.
            self.assertEqual(self.hot(d, search="t119")["matching"], 1)

    def test_the_environment_of_a_repository_is_that_of_its_most_important_target(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        self.scan(d, repo, [found()])
        self.assertEqual(self.hot(d)["items"][0]["environment"], "none")
        for environment in ("unknown", "non_production", "production"):
            self.target(d, repo, environment, host=f"{environment.replace('_', '-')}.example")
            self.assertEqual(self.hot(d)["items"][0]["environment"], environment)

    def test_a_site_without_a_repository_is_listed_with_its_newest_finished_check(self):
        d = self.dashboard()
        site = self.target(d, environment="unknown", findings=[WEB])
        [item] = self.hot(d)["items"]
        self.assertEqual((item["repoId"], item["repoName"], item["environment"], item["score"]), (None, None, "unknown", 300))
        self.assertEqual(self.hot(d)["choices"]["repo"], [{"value": "none", "title": "No repository", "count": 1}])
        self.assertEqual(self.hot(d, repo="none")["matching"], 1)
        [check] = d.store.web_checks()
        d.store.save_web_check({**check, "id": next_id(), "status": "failed", "findings": []})
        self.assertEqual(self.hot(d)["of"], 1)
        d.store.save_web_check({**check, "id": next_id(), "findings": []})
        self.assertEqual((self.hot(d)["of"], site["repoId"]), (0, None))

    def test_the_token_is_needed_and_reading_changes_nothing(self):
        d, one, _, _ = self.built()

        def files():
            return {path: os.stat(path).st_mtime_ns for top in (d.home, one["path"]) for folder, _, names in os.walk(top) for path in (os.path.join(folder, name) for name in names)}

        before = files()
        for target in ("hotlist", "hotlist?kind=sca&page=2", "overview?details=true", "repos?details=true"):
            self.assertEqual(d.raw("GET", f"/api/{target}").status, 401, target)
            response = d.raw("GET", f"/api/{target}", {"X-OpenAunt-Token": d.token})
            self.assertEqual(response.status, 200, target)
            self.assert_safe(response)
        self.assertEqual(files(), before)
        self.assertEqual(d.api("POST", "/hotlist", {})[0], 405)


class OverviewTest(HotlistTestCase):
    def details(self, d):
        return d.get("/overview?details=true")["details"]

    def test_nothing_is_not_zero(self):
        d = self.dashboard()
        self.assertNotIn("details", d.get("/overview"))
        empty = self.details(d)
        self.assertEqual((empty["repositories"]["registered"], empty["security"]["open"], empty["quality"]["open"], empty["packages"], empty["top"], empty["trend"]), (0, None, None, None, [], []))
        self.assertEqual(empty["next"], [{"step": "add_repository", "count": 1, "id": ""}])
        repo = d.add(self.temp_repo())
        never = self.details(d)
        self.assertEqual((never["repositories"]["never"], never["repositories"]["scanned"], never["security"]["open"]), (1, 0, None))
        self.assertEqual(never["next"], [{"step": "scan_repositories", "count": 1, "id": repo["id"]}])
        # A scan without the lookup says nothing about packages, and a clean one is a zero.
        self.scan(d, repo, options={**FULL, "scanOsvLookup": False})
        clean = self.details(d)
        kinds = {row["kind"]: (row["open"], row["done"], row["off"]) for row in clean["security"]["kinds"]}
        self.assertEqual((kinds["sast"], kinds["sca"], kinds["pentest"], kinds["web"]), ((0, 1, 0), (None, 0, 1), (None, 0, 0), (None, 0, 0)))
        self.assertEqual((clean["security"]["open"], clean["quality"]["open"], clean["packages"], clean["next"]), (0, 0, None, []))

    def test_the_numbers_of_several_repositories(self):
        d = self.dashboard()
        one, two, three, four = (d.add(self.temp_repo()) for _ in range(4))
        for errors in ([], ["x"]):
            self.scan(d, one, [found(title="old")], errors=errors)
        run = self.scan(d, one, [found(title="eval"), found("secrets", severity="critical", fingerprint="github-token:1", title="GitHub token"), scored(9.8, "critical"), scored(5.0, "medium", advisory="GHSA-2"), found("ai", title="Slow", category="performance"),
                                 found("complexity", title="c", category="quality"), found("licence", title="GPL", package="x", version="1", ecosystem="npm")])
        d.store.add_gate_result(one["id"], run["id"], {"id": next_id(), "runId": run["id"], "at": run["startedAt"], "commit": None, "branch": None, "status": "failed", "gates": []})
        self.scan(d, two, [found("complexity", title="c", category="quality", file=f"{i}.py") for i in range(2)], kinds=[k for k in KINDS if k != "iac"])
        self.scan(d, three, status="failed", kinds=[], errors=["x"])
        d.store.add_coverage(one["id"], {"id": next_id(), "at": run["startedAt"], "commit": "c" * 40, "percent": 71.5, "lines": 10, "covered": 7, "files": 1}, [])
        self.audit(d, two, auditStatus="partial")
        self.audit(d, two, status="running", finishedAt=None, auditStatus=None)
        self.target(d, one, verified=False)
        self.target(d, one, findings=[WEB], host="b.example")
        self.target(d, one, host="c.example")

        given = self.details(d)
        self.assertEqual(given["repositories"], {"registered": 4, "scanned": 2, "never": 1, "failed": 1, "running": 0, "incomplete": 1})
        self.assertEqual((given["security"]["open"], given["security"]["byLevel"]), (5, {"critical": 2, "high": 2, "medium": 1, "low": 0}))
        self.assertEqual({row["kind"]: row["open"] for row in given["security"]["kinds"]}, {"secrets": 1, "sca": 2, "sast": 1, "iac": 0, "supplychain": 0, "crypto": 0, "ai": 0, "pentest": 0, "web": 1})
        self.assertEqual(given["security"]["open"], d.get("/hotlist")["of"])
        quality = {row["kind"]: row for row in given["quality"]["kinds"]}
        self.assertEqual((given["quality"]["open"], quality.keys()), (4, {"complexity", "docstrings", "deadcode", "duplicates", "antipattern", "ai"}))
        self.assertEqual([(p["repoId"], p["count"]) for p in quality["complexity"]["repositories"]], [(two["id"], 2), (one["id"], 1)])
        self.assertEqual((quality["ai"]["open"], given["licences"]["open"], given["security"]["kinds"][3]["failed"]), (1, 1, 1))
        # Two advisories of one package.
        self.assertEqual(given["packages"], {"malicious": 0, "critical": 1, "high": 0, "medium": 0, "low": 0, "none": 0})
        self.assertEqual(({key: given["gates"][key] for key in ("passed", "failed", "none")}, [p["repoId"] for p in given["gates"]["failedIn"]]), ({"passed": 0, "failed": 1, "none": 1}, [one["id"]]))
        self.assertEqual([(c["repoId"], c["percent"], c["target"]) for c in given["coverage"]], [(one["id"], 71.5, 80)])
        self.assertEqual([(a["repoId"], a["status"], a["auditStatus"]) for a in given["audits"]], [(two["id"], "running", None)])
        self.assertEqual(given["targets"], {"registered": 3, "verified": 2, "unverified": 1, "checked": 1, "withFindings": 1})
        self.assertEqual([item["rank"] for item in given["top"]], [1, 2, 3, 4, 5])
        self.assertEqual([(s["step"], s["count"]) for s in given["next"]], [("scan_repositories", 1), ("repeat_scans", 2), ("review_critical", 2), ("review_gates", 1), ("verify_targets", 1)])
        [trend] = given["trend"]
        self.assertEqual((trend["repoId"], [(s["securityCount"], s["qualityCount"], s["errorCount"]) for s in trend["scans"]]), (one["id"], [(1, 0, 0), (1, 0, 1), (5, 2, 0)]))

    def test_repositories_have_their_newest_scan_only_when_asked(self):
        d = self.dashboard()
        one, two, three, four = (d.add(self.temp_repo()) for _ in range(4))
        done = self.scan(d, one, [found()])
        self.scan(d, two, status="failed", kinds=[])
        self.scan(d, three, [found()])
        self.scan(d, three, status="failed", kinds=[])
        d.store.save_run(stored_run(four, id=next_id()))
        self.assertNotIn("latestScan", d.get("/repos")["repos"][0])
        rows = d.get("/repos?details=true")["repos"]
        self.assertEqual([(r["scanState"], r["latestScan"] and r["latestScan"]["counts"]["major"]) for r in rows], [("done", 1), ("failed", None), ("failed", 1), ("never", None)])
        self.assertEqual(rows[0]["latestScan"], d.get(f"/repos/{one['id']}/scans")["latest"])
        self.assertEqual(rows[0]["latestScan"]["runId"], done["id"])


if __name__ == "__main__":
    unittest.main()
