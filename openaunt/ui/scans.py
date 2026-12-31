"""What the pages about one scan show: numbers by kind, findings in groups, packages and licences. Without reading or writing anything."""

import hashlib
import json
import math
import os
import re
from collections import Counter
from collections.abc import Callable, Iterable

from ..review import SEVERITIES, by_severity
from ..scanners import antipatterns, complexity, crypto, deadcode, docstrings, duplicates, iac, sast, supplychain
from ..scanners.complexity import LONG
from ..scanners.dependencies import EXTRA_LOCKS, NPM_FILES, RELATIONS, SECURITY_SEVERITIES, _is_permissive, _version_key
from ..scanners.docstrings import RULES as DOCUMENTED
from ..scanners.run import CONTEXT_KINDS, KINDS, finding_key, is_security
from ..scanners.sbom import MAX_LISTED

# Of one group, and of the lists inside a row. A page asks for the findings of one rule to get the others.
MAX_IN_GROUP = 100
MAX_IN_ROW = 20
MAX_LICENCE = 120
OTHER_TITLE = "A finding with the same location was set aside earlier under another title."
# The titles of the rules, from the scanners: that of a finding can name something in it.
GROUP_TITLES = {
    **{id: rule.title for rules in (sast.PYTHON_RULES, sast.JS_RULES, iac.RULES, supplychain.RULES, crypto.RULES, antipatterns.RULES) for id, rule in rules.items()},
    **complexity.GROUP_TITLES,
    **docstrings.GROUP_TITLES,
    **deadcode.GROUP_TITLES,
    **duplicates.GROUP_TITLES,
}
# Of the values of one filter that a page offers.
MAX_CHOICES = 200
# How urgent a vulnerable package is, the worst first. A malicious one comes before any score, and None is for no severity data.
LEVELS = ("malicious", *SECURITY_SEVERITIES, None)
# How the licence rules see a licence, in the order of concern. "none" is without any.
STANDINGS = ("copyleft", "unknown", "none", "permissive")
# How the project depends on a package, from its findings. Those of earlier versions have none of these.
RELATION_FIELDS = ("relation", "relationBasis", "introducedBy", "introducedByMore", "path", "pathMore")
# What the scanner says about Python requirements that it could not resolve.
UNRESOLVED = re.compile(r"([0-9]+) (?:more )?requirement\(s\) (?:in the tables of Poetry )?were not (?:resolved|read), because (.*)", re.DOTALL)
# What a run can have been.
RUN_NAMES = ("full", "full_ai", "review_changes", "review_pull", "review_commits", "secrets", "audit")


def used_model(run: dict) -> bool:
    """Whether the model gave this run an answer. Of one that still runs, whether it was asked for."""
    kind, options = run["kind"], run["options"]
    if kind == "secrets":
        return False
    if run["status"] == "running":
        return kind == "audit" or options.get("scanAiReview") is not False
    if "usedModel" in run:
        return run["usedModel"]
    # The run is of an earlier version, which did not store it.
    if kind == "audit":
        return (run.get("usage") or {}).get("requests", run["status"] == "done") > 0
    if options.get("scanAiReview") is False or (run["status"] == "failed" and not run.get("kinds")):
        return False
    if (run.get("totals") or {}).get("files") == 0:
        # There was no file to send.
        return False
    return "kinds" not in run or "ai" in run["kinds"]


def what_it_was(run: dict) -> dict:
    """{did, usedModel}: which of RUN_NAMES a run was, from what it did and not only from what was asked for."""
    kind, options, used = run["kind"], run["options"], used_model(run)
    if kind != "review":
        did = kind
    elif "full" in (options.get("mode"), options.get("target")):
        did = "full_ai" if used else "full"
    else:
        did = {"pull": "review_pull", "commits": "review_commits"}.get(options.get("target"), "review_changes")
    return {"did": did, "usedModel": used}


def place_of(run: dict) -> dict:
    """What a scan was of beside its branch and commit, when there is something to say: {workingTree: true} for a working tree, {scope} for one that read only some files."""
    scope = run["options"].get("scope")
    return {**({"workingTree": True} if run.get("workingTree") else {}), **({"scope": scope} if scope else {})}


def count_by_severity(findings: Iterable[dict]) -> dict:
    counts = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    return counts


def same_title(a: str, b: str) -> bool:
    return a.lower().split() == b.lower().split()


def state_of(finding: dict, states: dict) -> dict | None:
    """What the user said about this finding, None when it is open.

    The key of a finding of the audit does not have its title, so another weakness at the same place can have the same key.
    What was said about one title does not count for another. The key of one of the review has the title in it.
    """
    state = states.get(finding["key"])
    if not state or finding.get("kind") != "pentest":
        return state
    if "title" not in state:
        # From before states had one. Then the key had it.
        former = ["pentest", finding["file"], finding.get("cwe"), finding["title"]]
        return state if finding["key"] == _key_of(former) else None
    return state if same_title(state["title"], finding["title"]) else None


def with_states(findings: list[dict], states: dict) -> list[dict]:
    """The findings with `state`, and with reason, note and stateAt when that is not open. An open one can have a note about another title."""
    shown = []
    for finding in findings:
        state = state_of(finding, states)
        more = {"state": state["state"], "reason": state.get("reason"), "note": state.get("note"), "stateAt": state.get("at")} if state else {"state": "open"}
        if not state and finding["key"] in states:
            more["note"] = OTHER_TITLE
        shown.append({**finding, **more})
    return shown


def in_test_code(finding: dict) -> bool:
    """Whether a finding is counted apart from the open ones, as "in test code". A secret only when it is a fixture too: a real key can be in a test file.

    By what its scan stored, so that one of an earlier scan, which did not say it, counts as open.
    """
    return finding.get("context") == "test" and (finding["kind"] != "secrets" or bool(finding.get("fixture")))


def is_open(finding: dict) -> bool:
    """Whether a finding of with_states() counts as open."""
    return finding["state"] == "open" and not in_test_code(finding)


def _key_of(names: list) -> str:
    return hashlib.sha256(json.dumps(names).encode()).hexdigest()[:16]


def audit_findings(repo: str, findings: list[dict]) -> list[dict]:
    """The findings of a security audit with the keys for their states: the repository, the file, the weakness and the entry point.

    The model finds the line and the words anew each time. Only when several findings are the same in all four does the
    title count too. Else a dismissal of one would hide the others.
    """
    places = [["pentest", repo, f["file"], f.get("cwe"), (f.get("entry") or {}).get("name")] for f in findings]
    names = [[*place, finding["title"]] if places.count(place) > 1 else place for place, finding in zip(places, findings)]
    return [{**finding, "key": _key_of(name)} for name, finding in zip(names, findings)]


# The report


def _status(run: dict, kind: str) -> str:
    """Whether a kind was looked for in this scan."""
    if run["status"] == "failed" and not run.get("kinds"):
        return "failed"
    if "kinds" not in run:
        # A full review of an earlier version. What it stored counts as the model's.
        return "done" if kind == "ai" else "off"
    turned_off = {"ai": "scanAiReview", "sca": "scanOsvLookup"}.get(kind)
    if turned_off and not run["options"].get(turned_off, True):
        return "off"
    if kind == "supplychain" and run["status"] == "done" and kind not in run["kinds"] and not (run.get("errorsByKind") or {}).get(kind):
        # A scan of an earlier version, which did not have this check.
        return "off"
    return "done" if kind in run["kinds"] else "failed"


def shown_triage(run: dict) -> dict | None:
    """The newest triage that gave a verdict, with a later one that runs, failed or gave none as `lastAttempt`. Without such a one the newest.

    It is stored the other way round, with the one before as `earlier`, so that what stops with the server is where the store looks for it.
    """
    if not run.get("triage"):
        return None
    newest = {key: value for key, value in run["triage"].items() if key != "earlier"}
    if not run["triage"].get("earlier"):
        return newest
    reasons = [*newest["errors"], *(reason["why"] for reason in newest["untriaged"]["reasons"])]
    return {**run["triage"]["earlier"], "lastAttempt": {**newest, "reason": reasons[0] if reasons else None}}


def reviewed_size(run: dict) -> dict | None:
    """How much the model got in a full scan, None when it did not review."""
    totals = run.get("totals") if used_model(run) else None
    return totals and {"files": totals["files"], "lines": totals["lines"], "skipped": sum(totals["skipped"].values())}


def _skipped(run: dict) -> dict:
    """What each kind left out. One scanner reads the packages and their licences, and what it says about these is about them only."""
    skipped = dict(run.get("skippedByKind") or {})
    about = [item for item in skipped.get("sca", []) if "record no licences" in item["reason"] or item["reason"].startswith("the licences of ")]
    if about:
        skipped |= {"sca": [item for item in skipped["sca"] if item not in about], "licence": [*skipped.get("licence", []), *about]}
    return {kind: items for kind, items in skipped.items() if items}


def resolution(run: dict, components: list[dict]) -> dict:
    """What a scan that resolved unpinned Python requirements did with them: {packages, on: [day], unresolved: [{reason, count, places: [{file, names|None}]}], isCut, followed}.

    `followed` is what it says about the packages that others need, see _numbers() in dependencies.py. None when it followed nothing, as in earlier versions."""
    found =[c for c in components if "resolved" in c]
    skipped = (run.get("skippedByKind") or {}).get("sca", [])
    left: dict[str, dict] = {}
    for item in skipped:
        if match := UNRESOLVED.fullmatch(item["reason"]):
            # The scanner puts the names of the first packages after its reason.
            before, _, names = match[2].rpartition(": ")
            group = left.setdefault(before or names, {"reason": before or names, "count": 0, "places": []})
            group["count"] += int(match[1])
            group["places"].append({"file": item["path"], "names": names if before else None})
    return {
        "packages": len({(c["name"], c["version"]) for c in found}),
        "on": sorted({c["resolved"]["on"] for c in found}),
        "unresolved": sorted(left.values(), key=lambda group: -group["count"]),
        # A scan keeps a limited number of what it skipped, and then says how many more there were.
        "isCut": any(item["path"] == "…" for item in skipped),
        "followed": run.get("summaries", {}).get("sca", {}).get("pythonResolution"),
    }


def report(run: dict, states: dict) -> dict:
    """The numbers of a scan: one entry for each kind, and the totals."""
    facts = run.get("facts") or {}
    extra = {
        "sca": {"healthyPackages": facts.get("healthyPackages"), **({"uncheckedPackages": facts["uncheckedPackages"]} if facts.get("uncheckedPackages") else {})},
        "licence": {"packages": facts.get("packages")},
        "crypto": {"byRating": facts.get("cryptoByRating"), "callSites": facts.get("callSites"), **({"testCallSites": facts["testCallSites"]} if facts.get("testCallSites") else {})},
    }
    findings = with_states(run["findings"], states)
    entries = []
    for kind in KINDS:
        mine = [f for f in findings if f["kind"] == kind]
        still_open = [f for f in mine if is_open(f)]
        entries.append(
            {
                "kind": kind,
                "status": "running" if run["status"] == "running" else _status(run, kind),
                "open": len(still_open),
                "bySeverity": count_by_severity(still_open),
                "falsePositives": sum(f["state"] == "false_positive" for f in mine),
                "dismissed": sum(f["state"] == "dismissed" for f in mine),
                "extra": extra.get(kind, {}),
                # None for a scan of an earlier version, which did not say it.
                **({"testCode": count_by_severity(f for f in mine if f["state"] == "open" and in_test_code(f)) if all("context" in f for f in mine) else None} if kind in CONTEXT_KINDS else {}),
            }
        )
    still_open = [f for f in findings if is_open(f)]
    security = sum(map(is_security, still_open))
    size = facts.get("size") or {}
    return {
        "scan": {
            "runId": run["id"],
            "status": run["status"],
            "branch": run.get("branch"),
            "commit": run.get("commit"),
            "startedAt": run["startedAt"],
            "finishedAt": run["finishedAt"],
            "files": size.get("files"),
            "lines": size.get("lines"),
            "codeLines": size.get("codeLines"),
            "reviewed": reviewed_size(run),
            "options": run["options"],
            "advisorySources": run.get("advisorySources"),
            "errors": run.get("errorsByKind") or ({"ai": run["errors"]} if run["errors"] else {}),
            "skipped": _skipped(run),
            "triage": shown_triage(run),
            **place_of(run),
        },
        "kinds": entries,
        "totals": {"security": security, "quality": len(still_open) - security},
        "vulnerable": vulnerable(still_open),
        "summaries": {"sca":_by_level(findings, run.get("summaries", {}).get("sca", {}).get("vulnerablePackages")), "duplicates": _duplicated(still_open), **_parts(run, still_open)},
    }


def funnel(mine: list[dict]) -> dict:
    """How many findings are left after each step from all of them to the most urgent ones. notFalsePositive is None without any verdict."""
    still_open = [f for f in mine if is_open(f)]
    likely = [f for f in still_open if verdict_of(f) != "false_positive"]
    return {
        "found": len(mine),
        "testCode": sum(f["state"] == "open" and in_test_code(f) for f in mine),
        "open": len(still_open),
        "judged": sum(verdict_of(f) != "none" for f in still_open),
        "notFalsePositive": len(likely) if any(f.get("triage") for f in mine) else None,
        "severe": sum(f["severity"] in SEVERITIES[:2] for f in likely),
    }


# The title of a finding about a vulnerable package: its name, its version and the advisory.
PACKAGE_TITLE = re.compile(r"(?:Vulnerable dependency|Malicious package) (.+) (\S+): (\S+)", re.DOTALL)


def package_of(finding: dict) -> tuple[str | None, str | None, str | None]:
    """The ecosystem, name and version that a finding of kind sca is about. A finding in a vendored lock file has these in its title only, as such a file is not in the list of packages."""
    title = PACKAGE_TITLE.fullmatch(finding["title"]) if finding.get("ecosystem") is None and finding.get("version") is None else None
    if not title:
        return finding.get("ecosystem"), finding.get("package"), finding.get("version")
    name = finding["file"].rpartition("/")[2]
    return EXTRA_LOCKS.get(name, "npm" if name in NPM_FILES else "PyPI"), title[1], title[2]


def with_packages(findings: list[dict]) -> list[dict]:
    """The findings, where those in vendored lock files have what the one about the same package and advisory in another file says. Their keys stay, as these remember their states."""
    known = {(*package_of(f), f["advisory"]): f for f in findings if f["kind"] == "sca" and f.get("advisory")}
    shown = []
    for f in findings:
        if f["kind"] == "sca" and not f.get("advisory") and (title := PACKAGE_TITLE.fullmatch(f["title"])):
            ecosystem, name, version = package_of(f)
            same = known.get((ecosystem, name, version, title[3]), {})
            f = {**f, "ecosystem": ecosystem, "package": name, "version": version, "advisory": title[3], **{field: same.get(field, usual) for field, usual in (("aliases", []), ("fixedVersions", []), ("malicious", f["title"].startswith("Malicious")), ("published", None), ("dev", f.get("devOnly", False)), ("direct", None))}}
        shown.append(f)
    return shown


def package_levels(findings: list[dict]) -> dict:
    """How many package versions the open findings of kind sca are about, each once under its highest level or under malicious, whatever number of files and repositories has it."""
    levels: dict[tuple, str | None] = {}
    for f in with_packages(findings):
        package = package_of(f)
        levels[package] = min(levels.get(package), level_of(f), key=LEVELS.index)
    counts = Counter(levels.values())
    return {level or "none": counts[level] for level in LEVELS}


def vulnerable(findings: list[dict]) -> dict:
    """The two numbers about vulnerable dependencies, from the open findings: the packages, each version once, and the advisories, once for each lock file."""
    mine = [f for f in findings if f["kind"] == "sca"]
    levels = package_levels(mine)
    return {"packages": sum(levels.values()), "advisories": len(mine), "byLevel": levels}


# Each kind has one scale: vulnerable packages that of their advisories, and all others that of the checks. In the order of the points of the Hotlist.
SHOWN_SEVERITIES = ("malicious", "critical", "high", "major", "medium", "low", "minor", "none")


def shown_severity(finding: dict) -> str:
    """The word of SHOWN_SEVERITIES that every page has for the severity of this finding."""
    return level_of(finding) or "none" if finding["kind"] == "sca" else finding["severity"]


def tally(findings: list[dict]) -> dict:
    """The findings by severity: those about vulnerable packages on their scale, and all others on theirs."""
    counts = Counter(shown_severity(f) for f in findings if f["kind"] == "sca")
    return {"packages": {level or "none": counts[level or "none"] for level in LEVELS}, "others": count_by_severity(f for f in findings if f["kind"] != "sca")}


def _by_level(findings: list[dict], counted: dict | None) -> dict | None:
    """The vulnerable package versions of the summary of the scanner, `counted`, each under one of LEVELS. The scanner has no level for malicious ones."""
    if not counted:
        return None
    packages: dict[tuple, list[dict]] = {}
    for finding in with_packages(findings):
        if finding["kind"] == "sca":
            packages.setdefault(package_of(finding), []).append(finding)
    levels = {"malicious": 0, **counted}
    for found in packages.values():
        if any(f.get("malicious") for f in found):
            levels["malicious"] += 1
            levels[_highest(found) or "null"] -= 1
    levels["none"] = levels.pop("null")
    return levels


def _highest(found: list[dict]) -> str | None:
    """The highest of the four security severities, None when there is none."""
    return min((f["securitySeverity"] for f in found if f.get("securitySeverity")), key=SECURITY_SEVERITIES.index, default=None)


def _duplicated(findings: list[dict]) -> dict:
    """The number of blocks, and that of the lines which would go if each block was there once. Also the lines of all copies, and those of one copy of each block."""
    blocks = [measures_of(f) for f in findings if f["kind"] == "duplicates"]
    known = [b for b in blocks if b]
    return {"blocks": len(blocks), "lines": sum(b["lines"] * (b["copies"] - 1) for b in known), "linesAllCopies": sum(b["lines"] * b["copies"] for b in known), "linesOneCopy": sum(b["lines"] for b in known)}


def _parts(run: dict, still_open: list[dict]) -> dict:
    """The open functions by why they are reported, {complex, long}, and what has no documentation, {function, method, class}. Neither for a scan of an earlier version, which told these apart otherwise."""
    parts = {}
    for kind, rules in {"complexity": {"complex": "complexity", "long": LONG}, "docstrings": DOCUMENTED}.items():
        if kind in (run.get("summaries") or {}):
            counts = Counter(rule_of(f) for f in still_open if f["kind"] == kind)
            parts[kind] = {name: counts[rule] for name, rule in rules.items()}
    return parts


# Findings


def rule_of(finding: dict) -> str:
    """What findings are grouped by. Only some scanners give a rule."""
    kind = finding["kind"]
    if finding.get("rule"):
        return finding["rule"]
    if kind == "secrets":
        # The id of the pattern, as in github-token:1a2b3c4d.
        return finding.get("fingerprint", "").partition(":")[0] or finding["title"]
    if kind == "sca":
        return finding.get("advisory") or finding["title"]
    if kind == "licence":
        return finding.get("licence") or "missing"
    return finding["category"] if kind == "ai" else kind


def verdict_of(finding: dict) -> str:
    """What the model said about a finding in a triage, or "none"."""
    return finding["triage"]["verdict"] if finding.get("triage") else "none"


def _group_title(rule: str, finding: dict) -> str:
    kind = finding["kind"]
    if kind == "sca":
        # The summary of the advisory.
        return finding["body"].partition("\n")[0]
    if kind == "licence":
        return f"Licence to check: {rule}"
    if kind == "ai":
        return {"bug": "Bug", "security": "Security problem", "performance": "Performance problem", "quality": "Quality problem"}[rule]
    # Such as the kind of a secret, or a rule that a scanner had in an earlier version.
    return GROUP_TITLES.get(rule) or finding["title"]


def grouped(findings: list[dict], by: str = "rule") -> list[dict]:
    """The findings by rule, file or title, the most severe group first, then the largest. Those with one title in two categories are two groups."""
    name_of = {"rule": lambda f: (rule_of(f), None), "file": lambda f: (None, f["file"]), "title": lambda f: (rule_of(f), f["title"])}[by]
    groups: dict[tuple, list[dict]] = {}
    for finding in sorted(findings, key=by_severity):
        groups.setdefault((finding["kind"], *name_of(finding)), []).append(finding)
    rows = [
        {"kind": kind, "rule": rule, "title": title or _group_title(rule, found[0]), "cwe": found[0].get("cwe"), "severity": found[0]["severity"], "count": len(found), "findings": found[:MAX_IN_GROUP],
         **({"affects": sum({f["key"]: f["affects"]["findings"] for f in found}.values())} if "affects" in found[0] else {})}
        for (kind, rule, title), found in groups.items()
    ]
    return sorted(rows, key=lambda g: (SEVERITIES.index(g["severity"]), -g["count"], g["title"], g["rule"] or ""))


def is_in(finding: dict, names: dict) -> bool:
    """Whether a finding is in the group that `names` says: its rule, file and title, or only some of them."""
    return names.get("rule") in (None, rule_of(finding)) and names.get("file") in (None, finding["file"]) and names.get("title") in (None, finding["title"])


# What a page shows of a finding beyond its fields. All of it comes from the texts that the finding has.

# The rules of the scanners explain first and then say what to do, in sentences that start with one of these words.
ADVICE = re.compile(r"(?:\A|(?<=[.] ))(?:Add|Allow|Check|Commit|Create|Decode|Download|Find|Generate|Give|Install|Keep|Leave|Limit|List|Lock|Make|Name|Parse|Pass|Prefer|Put|Read|Refer|Remove|Render|Replace|Set|Ship|Turn|Use)\b")
ADVISING = ("secrets", "sast", "iac", "supplychain", "crypto")
# What a scanner adds to the text of the rule about one place.
ABOUT_PLACE = re.compile(r"( Used here: .*?| [0-9]+ here: .*?| It is run by .*?)?( This is in test or example code, so it is rated minor\.)?\Z", re.DOTALL)
COMPLEXITY = re.compile(r"Its cyclomatic complexity is ([0-9]+) and it is ([0-9]+) lines long\.")
BLOCK_TITLE = re.compile(r"Duplicated block of ([0-9]+) lines")
BLOCK_PLACES = re.compile(r"Lines ([0-9]+)-([0-9]+) are repeated at (.+?)(?: and ([0-9]+) more)?\. Blank lines, comments, imports", re.DOTALL)
BLOCK_PLACE = re.compile(r"(.+?):([0-9]+)-([0-9]+)(?:, |\Z)", re.DOTALL)
NAMED = {"complexity": re.compile(r"(?:Complex|Long) function (.+)", re.DOTALL), "docstrings": re.compile(r"Undocumented (?:function|method|class) (.+)", re.DOTALL)}


def texts_of(finding: dict) -> dict:
    """The parts of the body: why it matters, what is about this place only, and how to fix it. The last two are None when it says nothing about that."""
    body, rule = finding["body"], antipatterns.RULES.get(finding.get("rule"))
    if finding["kind"] == "antipattern" and rule and body.startswith(f"{rule.why} {rule.fix}"):
        return {"why": rule.why, "place": body[len(rule.why) + len(rule.fix) + 1 :].strip() or None, "fix": rule.fix}
    if finding["kind"] == "web":
        # Not at the top, because that module needs this one.
        from ..assessment import ADVICE as WEB_ADVICE

        advice = WEB_ADVICE.get(finding["rule"])
        if advice and advice in body:
            # What was observed, what to do, and how it was looked at.
            why, _, about = body.partition(advice)
            return {"why": why.strip(), "place": about.strip() or None, "fix": advice}
    if finding["kind"] not in ADVISING:
        return {"why": body, "place": None, "fix": None}
    # That is the reason for the confidence, see with_details().
    body = body.replace(sast.PROVEN, "")
    end = ABOUT_PLACE.search(body).start()
    advice = ADVICE.search(body[:end])
    start = advice.start() if advice else end
    return {"why": body[:start].strip(), "place": body[end:].strip() or None, "fix": body[start:end] or None}


def measures_of(finding: dict) -> dict | None:
    """What a scanner of quality has measured: {name}, for a complex function also {complexity, lines}, and for a block {lines, copies, places}."""
    # ponytail: read from the words of the finding, which are fixed. The scanners would have to store the numbers to avoid that.
    if finding["kind"] == "duplicates":
        title, body = BLOCK_TITLE.fullmatch(finding["title"]), BLOCK_PLACES.match(finding["body"])
        if not title or not body:
            return None
        others = [{"file": file, "line": int(line), "end": int(end)} for file, line, end in BLOCK_PLACE.findall(body[3])]
        places = [{"file": finding["file"], "line": int(body[1]), "end": int(body[2])}, *others]
        return {"lines": int(title[1]), "copies": len(places) + int(body[4] or 0), "places": places}
    name = NAMED[finding["kind"]].fullmatch(finding["title"]) if finding["kind"] in NAMED else None
    numbers = COMPLEXITY.match(finding["body"]) if finding["kind"] == "complexity" else None
    return {"name": name[1], **({"complexity": int(numbers[1]), "lines": int(numbers[2])} if numbers else {})} if name else None


def category_of(finding: dict) -> str | None:
    """The category of its weakness in the OWASP Top 10, such as "A03:2021 Injection"."""
    # Not at the top, because that module needs this one.
    from ..assessment import OUTSIDE, _cwe, _weakness

    category = _weakness(_cwe(finding.get("cwe")), finding["kind"])["owasp"]
    return None if category == OUTSIDE else category


def with_affects(findings: list[dict]) -> list[dict]:
    """The findings of a scan with `affects`: how many have the same key, so that they get a state together, and the first places of these."""
    places: dict[str, list[dict]] = {}
    for finding in findings:
        places.setdefault(finding["key"], []).append({"file": finding["file"], "line": finding["line"]})
    return [{**f, "affects": {"findings": len(places[f["key"]]), "places": places[f["key"]][:MAX_IN_ROW]}} for f in findings]


def with_details(finding: dict) -> dict:
    confidence = {"confidenceWhy": sast.PROVEN.strip()} if finding["kind"] == "sast" and sast.PROVEN in finding["body"] else {}
    return {**finding, "rule": rule_of(finding), **texts_of(finding), **confidence, "measures": measures_of(finding), "owasp": category_of(finding)}


def group_with_details(group: dict) -> dict:
    """The explanation of a group is that of its findings, when they all have the same."""
    found = [with_details(f) for f in group["findings"]]
    shared = {name: found[0][name] if len({f[name] for f in found}) == 1 else None for name in ("why", "fix", "owasp")}
    return {**group, **shared, "findings": found}


def choices(findings: list[dict]) -> dict:
    """For each filter the values that these findings have and how many have them: {name: [{value, title?, count}]}."""
    titles: dict[str, str] = {}
    for finding in findings:
        titles.setdefault(rule_of(finding), _group_title(rule_of(finding), finding))
    values = {
        "severity": Counter(f["severity"] for f in findings),
        "state": Counter(f["state"] for f in findings),
        "triage": Counter(map(verdict_of, findings)),
        "rule": Counter(map(rule_of, findings)),
        "owasp": Counter(filter(None, map(category_of, findings))),
    }
    if relations := Counter(f["relation"] for f in findings if "relation" in f):
        values["relation"] = relations
    return {name: [{"value": value, **({"title": titles[value]} if name == "rule" else {}), "count": count} for value, count in found.most_common(MAX_CHOICES)] for name, found in values.items()}


# Paths


def _glob_parts(pattern: str) -> list | None:
    """What a pattern asks for, one after the other: "*", "**", "**/" or the set of bytes that can be there. None when git would never match it."""
    parts, i = [], 0
    text = pattern.encode("utf-8", "surrogateescape")
    # Git compares what is before the first special character by itself, so that ** there counts as one at the start.
    plain = re.search(rb"[*?\[\\]|\Z", text).start()
    while i < len(text):
        if text[i] == ord("*"):
            end = i
            while end < len(text) and text[end] == ord("*"):
                end += 1
            alone = end - i > 1 and (i == plain or text[i - 1] == ord("/")) and (end == len(text) or text[end] == ord("/"))
            parts.append("*" if not alone else "**" if end == len(text) else "**/")
            i = end + (parts[-1] == "**/")
        elif text[i] == ord("?"):
            parts.append(ANY)
            i += 1
        elif text[i] == ord("["):
            allowed, i = _glob_class(text, i + 1)
            if allowed is None:
                return None
            parts.append(allowed)
        else:
            i += text[i] == ord("\\")
            if i == len(text):
                return None
            parts.append({text[i]})
            i += 1
    return parts


ANY = frozenset(range(256)) - {ord("/")}


def _glob_class(text: bytes, i: int) -> tuple[frozenset | None, int]:
    """The bytes that a class such as [a-z] allows, and where it ends. `i` is behind the bracket."""
    negated = text[i : i + 1] in (b"!", b"^")
    i += negated
    allowed, first, last = set(), True, None
    while i < len(text) and (first or text[i] != ord("]")):
        is_range = text[i] == ord("-") and last is not None and i + 1 < len(text) and text[i + 1] != ord("]")
        i += is_range
        i += text[i] == ord("\\")
        if i == len(text):
            return None, i
        allowed.update(range(last, text[i] + 1) if is_range else {text[i]})
        # The end of a range cannot start another one.
        first, last = False, None if is_range else text[i]
        i += 1
    return (ANY - allowed if negated else ANY & allowed, i + 1) if i < len(text) else (None, i)


def _matches(parts: list, name: bytes) -> bool:
    # Where in the name the parts so far can have ended. Each part goes over the name once, so no pattern takes long.
    ends = {0}
    for part in parts:
        if not ends:
            return False
        if part == "*":
            starts, ends = sorted(ends), set()
            for start in starts:
                if start not in ends:
                    ends.update(range(start, name.find(b"/", start) + 1 or len(name) + 1))
        elif part == "**":
            ends = set(range(min(ends), len(name) + 1))
        elif part == "**/":
            ends |= {i + 1 for i in range(min(ends), len(name)) if name[i] == ord("/")}
        else:
            ends = {i + 1 for i in ends if i < len(name) and name[i] in part}
    return len(name) in ends


def path_filter(include: list[str], exclude: list[str]) -> Callable[[str], bool]:
    """Whether a path is in one of `include`, if there are any, and in none of `exclude`.

    The patterns mean what those of a scan do, where git matches them with :(glob): a path that a pattern names in full, or a
    directory with all that is in it. The files of a stored scan can be gone, so git cannot be asked here.
    """
    # ponytail: without named classes such as [[:digit:]], which here are read as plain ones.

    def compiled(patterns: list[str]) -> list[tuple[bytes, list | None]]:
        # On Windows git takes a \ as a /, also here.
        plain = [re.sub("/+", "/", p.replace("\\", "/") if os.name == "nt" else p) for p in patterns]
        plain = [re.sub(r"(?:(?<=/)|\A)\.(?:/|\Z)", "", p) for p in plain]
        return [(p.encode("utf-8", "surrogateescape"), _glob_parts(p)) for p in plain]

    def is_named(name: bytes, patterns: list[tuple[bytes, list | None]]) -> bool:
        return any(not p or name == p or name.startswith(p if p.endswith(b"/") else p + b"/") or (parts is not None and _matches(parts, name)) for p, parts in patterns)

    included, excluded = compiled(include), compiled(exclude)
    known: dict[str, bool] = {}

    def is_wanted(file: str) -> bool:
        if file not in known:
            name = file.encode("utf-8", "surrogateescape")
            known[file] = (not included or is_named(name, included)) and not is_named(name, excluded)
        return known[file]

    return is_wanted


# Packages


def _versions(components: list[dict]) -> list[list[dict]]:
    """The components of each package version, which can be in several lock files."""
    versions: dict[tuple, list[dict]] = {}
    for component in components:
        versions.setdefault((component["ecosystem"], component["name"], component["version"]), []).append(component)
    return [versions[key] for key in sorted(versions)]


def advisory_key(component: dict, vulnerability: dict) -> str:
    """The key of the finding about this vulnerability."""
    return finding_key({"kind": "sca", "ecosystem": component["ecosystem"], "package": component["name"], "version": component["version"], "advisory": vulnerability["id"]})


def advisories(component: dict, states: dict) -> list[dict]:
    """The vulnerabilities of a component with the state and the key of the finding for each."""
    return with_states([{**v, "key": advisory_key(component, v)} for v in component["vulnerabilities"]], states)


def worst(severities: Iterable[str]) -> str | None:
    return min(severities, key=SEVERITIES.index, default=None)


def is_direct(components: list[dict]) -> bool | None:
    known = [c["direct"] for c in components if c["direct"] is not None]
    return any(known) if known else None


def resolved_of(components: list[dict]) -> dict:
    """{resolved} of a package version when no file has this version itself, as in the export, and {conflicts: [{file, why, requirements, more}]} when requirements exclude it."""
    conflicts = [{"file": c["file"], **c["conflict"]} for c in components if "conflict" in c][:MAX_IN_ROW]
    return {**({"resolved": components[0]["resolved"]} if all("resolved" in c for c in components) else {}), **({"conflicts": conflicts} if conflicts else {})}


def licence_standing(component: dict) -> str:
    """One of STANDINGS: the class that the licence rules give, or "none" without a licence."""
    return "none" if component["licence"] is None else component["licenceClass"]


def _package(components: list[dict]) -> dict:
    first = components[0]
    files = sorted({c["file"] for c in components})
    return {
        **resolved_of(components),
        **({"licenceSource": first["licenceSource"]} if "licenceSource" in first else {}),
        "ecosystem": first["ecosystem"],
        "name": first["name"],
        "version": first["version"],
        "file": first["file"],
        "line": first["line"],
        "files": files[:MAX_IN_ROW],
        "fileCount": len(files),
        # Only when every lock file says so.
        "dev": all(c["dev"] for c in components),
        "direct": is_direct(components),
    }


def _shared_numbers(a: tuple, b: tuple) -> int:
    """How many numbers two releases have in common from the left. The keys of versions are without the zeros at their end."""
    size = max(len(a), len(b))
    same = [x == y for x, y in zip((*a, *[0] * (size - len(a))), (*b, *[0] * (size - len(b))))]
    return same.index(False) if False in same else size


def can_compare(version: str | None, fixed: list[str]) -> bool:
    """Whether shared_fix() can tell if one of the fixed versions of an advisory is above the one in use. Without any there is nothing to compare."""
    return not fixed or (len(fixed) < MAX_LISTED and all(_version_key(name) for name in (version or "", *fixed)))


def shared_fix(version: str | None, fixes: list[list[str]]) -> str | None:
    """The version that fixes all advisories, of which `fixes` has the fixed versions of each. Never one at or below the version in use.

    Of each advisory the nearest fixed version above that one counts, and the highest of these is the answer. None when an advisory has
    no such version, or when versions cannot be compared.
    """
    current = _version_key(version or "")
    if current is None or not fixes:
        return None
    nearest, lists = [], []
    for fixed in fixes:
        keys = {name: _version_key(name) for name in fixed}
        above = [name for name in fixed if keys[name] and keys[name] > current]
        # A list that was cut can lack one.
        if None in keys.values() or not above or len(fixed) >= MAX_LISTED:
            return None
        nearest.append(min(above, key=keys.get))
        lists.append(sorted(keys[name] for name in above))
    answer = max(nearest, key=_version_key)
    key = _version_key(answer)
    for name, above in zip(nearest, lists):
        # It can be in a release line that has the fix of this advisory only later, as 3.0.1 is for one that is fixed in 2.3.1 and 3.0.2.
        later = next((other for other in above if other > key), None)
        if key not in above and later and _shared_numbers(key[0], later[0]) >= _shared_numbers(key[0], _version_key(name)[0]):
            return None
    return answer


def with_fixes(findings: list[dict]) -> list[dict]:
    """The findings with `fixesAll` for those about vulnerable packages: {version|None, advisories}, about all advisories that `findings` has for the package."""
    findings = with_packages(findings)
    fixes: dict[tuple, dict[str, list[str]]] = {}
    for f in findings:
        if f["kind"] == "sca":
            fixes.setdefault(package_of(f), {})[f.get("advisory") or f["title"]] = f.get("fixedVersions") or []
    known = {package: {"version": shared_fix(package[2], list(found.values())), "advisories": len(found)} for package, found in fixes.items()}
    return [{**f, "fixesAll": known[package_of(f)]} if f["kind"] == "sca" else f for f in findings]


def epss_percent(probability: float) -> float:
    """In percent with one decimal, rounded down, so that a comparison agrees with what is shown."""
    return math.floor(round(probability * 1000, 6)) / 10


def epss_text(probability: float) -> str:
    return f"{epss_percent(probability):g}%" if probability >= 0.001 else "less than 0.1%"


def level_of(advisory: dict) -> str | None:
    """Which of LEVELS an advisory with the fields of its finding has."""
    return "malicious" if advisory.get("malicious") else advisory.get("securitySeverity")


def _relations(findings: list[dict]) -> dict[tuple, dict]:
    """The RELATION_FIELDS of each package version, from its findings in all lock files: direct before transitive, and one with a path before one without."""
    found: dict[tuple, dict] = {}
    for f in findings:
        if f["kind"] in ("sca", "licence") and "relation" in f:
            found.setdefault((f.get("ecosystem"), f.get("package"), f.get("version")), []).append(f)
    return {package: relation_of(same) for package, same in found.items()}


def relation_of(items: list[dict], older: bool = False) -> dict:
    """The RELATION_FIELDS of one package version from its components or findings in all lock files. {} when none has them: with `older` what the `direct` of components of earlier versions says."""
    known = [item for item in items if "relation" in item]
    if older:
        known += [{"relation": "direct" if c["direct"] else "transitive"} for c in items if "relation" not in c and c["direct"] is not None]
    best = min(known, key=lambda item: (RELATIONS.index(item["relation"]), "path" not in item), default={})
    return {name: best[name] for name in RELATION_FIELDS if name in best}


def with_levels(components: list[dict], findings: list[dict]) -> list[dict]:
    """The components, whose vulnerabilities have the securitySeverity of the findings about them."""
    levels = {f["key"]: f.get("securitySeverity") for f in findings if f["kind"] == "sca"}
    return [{**c, "vulnerabilities": [{**v, "securitySeverity": levels.get(advisory_key(c, v))} for v in c["vulnerabilities"]]} if c["vulnerabilities"] else c for c in components]


def package_rows(components: list[dict], states: dict, tab: str | None = None, findings: list[dict] | None = None, older: bool = False) -> list[dict]:
    """`tab` is vulnerable (with an open advisory), dismissed (all of its advisories are dismissed or false positives), conflicts (without any, but with requirements that exclude its version) or healthy (the others); None is for all.

    With the `findings` of the scan, its advisories also have securitySeverity, securitySeverityBasis, cvss and exploit, and the package has the highest `level`
    and, where the scan has them, the RELATION_FIELDS. `older` is as for relation_of().
    """
    relations = _relations(findings or [])
    unknown = {"securitySeverity": None, "securitySeverityBasis": None, "cvss": None, "exploit": None, "affects": None}
    scored = {f["key"]: {name: f.get(name) for name in unknown} for f in with_affects(findings or []) if f["kind"] == "sca"}
    # The same advisories in vendored lock files, which are not among the components.
    vendored: dict[tuple, list[dict]] = {}
    for f in with_packages(with_states(with_affects([f for f in findings or [] if f["kind"] == "sca"]), states)):
        if f["key"] in scored and finding_key(f) != f["key"]:
            vendored.setdefault((*package_of(f), f.get("advisory")), []).append(f)
    rows = []
    for versions in _versions(components):
        found = {v["id"]: v for component in versions for v in advisories(component, states)}.values()
        listed = {v["id"] for v in found if v["state"] == "open"}
        others: dict[str, list[dict]] = {}
        if findings is not None:
            others = {v["id"]: vendored.get((versions[0]["ecosystem"], versions[0]["name"], versions[0]["version"], v["id"]), []) for v in found}
            found = [{**v, **scored.get(v["key"], unknown), "others": list({f["key"]: {"key": f["key"], "affects": f["affects"], "state": f["state"]} for f in others[v["id"]]}.values())} for v in found]
            # Open as long as it is in one of the files.
            found = [{**v, "state": "open"} if any(f["state"] == "open" for f in v["others"]) else v for v in found]
        still_open = [v for v in found if v["state"] == "open"]
        if tab not in (None, "vulnerable" if still_open else "dismissed" if found else "conflicts" if any("conflict" in c for c in versions) else "healthy"):
            continue
        counted = still_open or list(found)
        ids = {v["id"] for v in counted}
        shown = _package(versions)
        if any(others.values()):
            files = sorted({c["file"] for c in versions} | {f["file"] for same in others.values() for f in same})
            shown |= {"files": files[:MAX_IN_ROW], "fileCount": len(files)}
        rows.append(
            {
                **shown,
                "source": versions[0]["source"],
                "licence": versions[0]["licence"],
                "licenceClass": versions[0]["licenceClass"],
                "severity": worst(v["severity"] for v in counted),
                "vulnerabilities": len(counted),
                "malicious": any(v["malicious"] for v in counted),
                "fixedVersion": shared_fix(versions[0]["version"], [v["fixed"] for v in counted]),
                "advisories": sorted(found, key=lambda v: (v["state"] != "open", *([] if findings is None else [LEVELS.index(level_of(v))]), SEVERITIES.index(v["severity"]), v["id"]))[:MAX_IN_ROW * 5],
                **({} if findings is None else {"level": min(map(level_of, counted), key=LEVELS.index, default=None), "fixAvailable": any(shared_fix(versions[0]["version"], [v["fixed"]]) for v in counted),
                    # As vulnerable() counts them.
                    "advisoryFindings": sum(v["id"] in (listed if still_open else ids) for component in versions for v in component["vulnerabilities"]) + sum(not still_open or f["state"] == "open" for id in ids for f in others[id]),
                    **(relation_of(versions) or relations.get((versions[0]["ecosystem"], versions[0]["name"], versions[0]["version"])) or relation_of(versions, older))}),
            }
        )
    return rows


def licence_rows(components: list[dict], findings: list[dict], states: dict, tab: str, details: bool = False) -> list[dict]:
    """`tab` is attention (its licence is an open finding), dismissed (one that is not open) or healthy (none). With `details` the rows have the RELATION_FIELDS."""
    problems = {(f.get("ecosystem"), f.get("package"), f.get("version")): f for f in with_states(findings, states) if f["kind"] == "licence"}
    relations = _relations(findings)
    rows = []
    # Of one without a version nothing is known about the licence.
    for versions in _versions([c for c in components if c["version"]]):
        row = _package(versions)
        problem = problems.get((row["ecosystem"], row["name"], row["version"]))
        if tab != ("healthy" if not problem else "attention" if problem["state"] == "open" else "dismissed"):
            continue
        licence = versions[0]["licence"]
        is_long = licence is not None and len(licence) > MAX_LICENCE and _is_permissive(licence) is None
        rows.append(
            {
                **row,
                "licence": licence[: MAX_LICENCE - 1] + "…" if is_long else licence,
                "licenceTruncated": is_long,
                "licenceClass": versions[0]["licenceClass"],
                "why": problem and problem["body"],
                "key": problem and problem["key"],
                "state": problem["state"] if problem else None,
                **({"affects": problem["affects"]} if problem and "affects" in problem else {}),
                **(relation_of(versions) or relations.get((row["ecosystem"], row["name"], row["version"]), {}) if details else {}),
                **({name: problem[name] for name in ("reason", "note", "stateAt")} if problem and problem["state"] != "open" else {}),
            }
        )
    return rows
