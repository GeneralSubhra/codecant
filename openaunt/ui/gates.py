"""Quality gates: conditions of a repository that describe failure, and what they say about a scan. Without reading or writing anything."""

import re
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from ..review import SEVERITIES
from ..scanners.complexity import clean
from ..scanners.run import CONTEXT_KINDS, KINDS, MAX_FINDINGS, SECURITY_KINDS, is_security
from .coverage import rows
from .repo import HttpError
from .scans import STANDINGS, can_compare, epss_percent, epss_text, in_test_code, licence_standing, package_of, shared_fix, with_packages
from .score import LOOKUPS, NO_EXPLOITATION

# What a gate looks at: the open findings of a kind, or the coverage.
GATES = (*KINDS, "coverage", "coverage_change")
# What else a gate can look at, which no repository has at first: security policies. They are about the open security findings, by more than their number and severity.
POLICIES = ("known_exploited", "epss", "fix_available", "open_days", "licence_class")
OPERATORS = {**dict.fromkeys((*KINDS, *POLICIES), "more_than"), "coverage": "below", "coverage_change": "drops_more_than", "epss": "at_or_above", "open_days": "open_longer_than"}
FIELDS = ["id", "gate", "enabled", "operator", "threshold", "severity", "testCode", "confidence", "licenceClass"]
# The gates whose findings count from a severity on.
WITH_SEVERITY = (*KINDS, "fix_available", "open_days")
CONFIDENCES = ("high", "medium", "low")
# What the page calls them: the evidence that there is, and not how sure anybody can be.
EVIDENCE = {"high": "Input traced", "medium": "Pattern or partly traced", "low": "Likely safe"}
# Permissive licences are no finding, so no gate can be about them.
DENIABLE = tuple(standing for standing in STANDINGS if standing != "permissive")
MAX_GATES = 30
MAX_DAYS = 3650
# On at first, and the severity from which on a finding counts.
ENABLED = {"secrets": "minor", "sast": "critical", "iac": "critical", "sca": "critical", "supplychain": "critical", "ai": "critical"}


CANNOT = "This cannot be judged: "
# The gates that need an answer about the vulnerabilities of every package, and notes about dependency files that say nothing against one: the first is about files that are looked up, but not listed.
LOOKED_UP = ("sca", "known_exploited", "epss", "fix_available")
NO_GAP = re.compile(
    r"vendored|lockfile version 1 records no licences|the dependency graph (?:was truncated, because it is too large|could not be read), so it is not listed which packages bring in the others"
    r"|[0-9]+ package\(s\) that the project names need (?!.*So the list of packages is incomplete\.).*",
    re.DOTALL,
)
# Of these packages the licence is known.
NOT_LOOKED_UP = re.compile(r"[0-9]+ (?:entries are not from the public registry, so their vulnerabilities were not looked up|package\(s\) with unverified registry origin kept offline)")


def default_gates(coverage_target: float) -> list[dict]:
    thresholds = {"coverage": coverage_target, "coverage_change": 1}
    return [
        {"id": gate, "gate": gate, "enabled": gate in ENABLED, "operator": OPERATORS[gate], "threshold": thresholds.get(gate, 0), "severity": ENABLED.get(gate, "minor") if gate in KINDS else None, **({"testCode": False} if gate in CONTEXT_KINDS else {})}
        for gate in GATES
    ]


def percent_number(name: str, value: Any) -> float:
    """A number from 0 to 100. With one decimal at most, as percentages here have, so that a comparison agrees with what is shown."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 100 or round(value, 1) != value:
        raise HttpError(400, f"{name} must be a number from 0 to 100 with at most one decimal")
    return value


def _check_gate(gate: Any) -> dict:
    if not isinstance(gate, dict):
        raise HttpError(400, "each gate must be an object")
    for key in gate:
        if key not in FIELDS:
            raise HttpError(400, f'unknown field "{key}" of a gate')
    id, kind = gate.get("id"), gate.get("gate")
    if not isinstance(id, str) or not re.fullmatch("[A-Za-z0-9_-]{1,64}", id):
        raise HttpError(400, 'the id of a gate must have 1 to 64 letters, digits, "-" and "_"')
    if kind not in (*GATES, *POLICIES):
        raise HttpError(400, f"gate must be one of {', '.join((*GATES, *POLICIES))}")
    enabled = gate.get("enabled", True)
    if not isinstance(enabled, bool):
        raise HttpError(400, "enabled must be true or false")
    if gate.get("operator", OPERATORS[kind]) != OPERATORS[kind]:
        raise HttpError(400, f"the operator of a {kind} gate must be {OPERATORS[kind]}")
    if kind not in CONTEXT_KINDS and "testCode" in gate:
        raise HttpError(400, f"a {kind} gate has no testCode")
    if not isinstance(gate.get("testCode", False), bool):
        raise HttpError(400, "testCode must be true or false")
    if "confidence" in gate and kind != "sast":
        raise HttpError(400, f"a {kind} gate has no confidence")
    if gate.get("confidence", "low") not in CONFIDENCES:
        raise HttpError(400, f"confidence must be one of {', '.join(CONFIDENCES)}")
    if kind != "licence_class" and "licenceClass" in gate:
        raise HttpError(400, f"a {kind} gate has no licenceClass")
    if kind == "licence_class" and gate.get("licenceClass") not in DENIABLE:
        raise HttpError(400, f"licenceClass must be one of {', '.join(DENIABLE)}")
    threshold, severity = gate.get("threshold"), gate.get("severity")
    if kind in ("coverage", "coverage_change", "epss"):
        percent_number("threshold", threshold)
    else:
        # No more findings than that are stored, so a higher limit would never be reached.
        most = MAX_DAYS if kind == "open_days" else MAX_FINDINGS - 1
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 0 <= threshold <= most or threshold % 1 != 0:
            raise HttpError(400, f"threshold must be a whole number from 0 to {most}")
        threshold = int(threshold)
    if kind in WITH_SEVERITY:
        severity = "minor" if severity is None else severity
        if severity not in SEVERITIES:
            raise HttpError(400, f"severity must be one of {', '.join(SEVERITIES)}")
    elif severity is not None:
        raise HttpError(400, f"a {kind} gate has no severity")
    more = {**({"testCode": gate.get("testCode", False)} if kind in CONTEXT_KINDS else {}), **{name: gate[name] for name in ("confidence", "licenceClass") if name in gate}}
    return {"id": id, "gate": kind, "enabled": enabled, "operator": OPERATORS[kind], "threshold": threshold, "severity": severity, **more}


def check_gates(gates: Any) -> list[dict]:
    """The gates with every field."""
    if not isinstance(gates, list) or len(gates) > MAX_GATES:
        raise HttpError(400, f"gates must be a list of at most {MAX_GATES}")
    checked = [_check_gate(gate) for gate in gates]
    if len({gate["id"] for gate in checked}) < len(checked):
        raise HttpError(400, "two gates have the same id")
    return checked


# Evaluation. Each of these returns the status, the value and the message.


def _unanswered(kind: str, report: dict) -> tuple[str, None, str] | None:
    """What a gate says when the scanner of a kind has no whole answer, None when it has one."""
    entry = next(entry for entry in report["kinds"] if entry["kind"] == kind)
    errors = report["scan"]["errors"]
    # One scanner reads the packages and their licences, and its errors are under sca. They are about the licences only when there are none of these.
    error = errors.get(kind) or (entry["status"] == "failed" and (errors.get("sca") if kind == "licence" else None) or [])
    if error or entry["status"] == "failed":
        # Whatever it found before that: the rest is not known.
        return "failed", None, f"The scanner reported an error: {clean(error[0], 300)}" if error else "The scan has no answer from this scanner."
    if entry["status"] == "off":
        return "not_applicable", None, "This check was not part of the scan yet." if kind == "supplychain" else "This was turned off for the scan."
    return None


def _from(severity: str) -> list[str]:
    """This severity and those above it."""
    return SEVERITIES[: SEVERITIES.index(severity) + 1]


def _words(severity: str) -> str:
    # Those of the last one are all.
    return "" if severity == SEVERITIES[-1] else f"{' or '.join(_from(severity))} "


def _cannot(why: str) -> tuple[str, None, str]:
    return "not_applicable", None, f"{CANNOT}{why}"


def _findings(gate: dict, report: dict, findings: list[dict], excluded: str | None) -> tuple[str, float | None, str]:
    kind, limit, severity = gate["gate"], gate["threshold"], gate["severity"]
    if said := _unanswered(kind, report):
        return said
    if "confidence" in gate:
        return _confident(gate, findings)
    entry = next(entry for entry in report["kinds"] if entry["kind"] == kind)
    count, in_tests = (sum(numbers[name] for name in _from(severity)) for numbers in (entry["bySeverity"], entry.get("testCode") or dict.fromkeys(SEVERITIES, 0)))
    more = f", and {in_tests} in test code{'' if gate.get('testCode') else ', not counted'}" if in_tests else ""
    text = f"{count} open {_words(severity)}finding{'' if count == 1 else 's'}{more}; the limit is {limit}."
    count += in_tests if gate.get("testCode") else 0
    if count <= limit and (gap := _gap(kind, report, excluded)):
        return _cannot(gap)
    return "failed" if count > limit else "passed", count, text


def _confident(gate: dict, findings: list[dict]) -> tuple[str, float | None, str]:
    """A gate that counts only findings of at least some confidence. Those without any are of a scan of an earlier version."""
    limit, wanted = gate["threshold"], CONFIDENCES[: CONFIDENCES.index(gate["confidence"]) + 1]
    mine = [f for f in findings if f["kind"] == gate["gate"] and f["severity"] in _from(gate["severity"]) and (gate.get("testCode") or not in_test_code(f))]
    count, unknown = sum(f.get("confidence") in wanted for f in mine), sum("confidence" not in f for f in mine)
    if count <= limit < count + unknown:
        return _cannot(f"{unknown} open finding{' does' if unknown == 1 else 's do'} not say what evidence there is. A new scan does.")
    # They have at least the last of these.
    which = " with the evidence " + " or ".join(f'"{EVIDENCE[name]}"' for name in wanted)
    return "failed" if count > limit else "passed", count, f"{count} open {_words(gate['severity'])}finding{'' if count == 1 else 's'}{which}; the limit is {limit}."


def _vulnerabilities(count: int) -> str:
    return f"{count} open vulnerabilit{'y' if count == 1 else 'ies'}"


def _exploited(gate: dict, vulnerabilities: list[dict]) -> tuple[str, float | None, str]:
    """The gates about known and about likely exploitation. Without the local data nobody knows, which is not the same as no."""
    limit, unknown = gate["threshold"], sum(not f.get("exploit") for f in vulnerabilities)
    known = [f["exploit"] for f in vulnerabilities if f.get("exploit")]
    cannot = _cannot(f"{unknown} open vulnerabilit{'y has' if unknown == 1 else 'ies have'} no data about exploitation. Run openaunt advisories update, then scan again.")
    if gate["gate"] == "known_exploited":
        count = sum(bool(exploit["kev"]) for exploit in known)
        if count <= limit < count + unknown:
            return cannot
        return "failed" if count > limit else "passed", count, f"{count} open vulnerabilit{'y' if count == 1 else 'ies'} known to be exploited; the limit is {limit}."
    scores = [exploit["epss"] for exploit in known if exploit["epss"] is not None]
    highest = max(scores, default=None)
    is_reached = highest is not None and epss_percent(highest) >= limit
    if unknown and not is_reached:
        return cannot
    if (unscored := len(known) - len(scores)) and not is_reached:
        return _cannot(f"EPSS has no value for {_vulnerabilities(unscored)}.")
    if highest is None:
        return "passed", None, f"No open vulnerability has a probability of exploitation of {limit:g}% or more."
    return "failed" if is_reached else "passed", epss_percent(highest), f"The highest probability of exploitation of an open vulnerability is {epss_text(highest)}; it must be below {limit:g}%."


def _open_days(gate: dict, mine: list[dict], history: dict) -> tuple[str, float | None, str]:
    limit, now = gate["threshold"], datetime.fromisoformat(history["now"])
    ages = {f["key"]: (now - datetime.fromisoformat(history["since"].get(f["key"], history["now"]))).days for f in mine}
    count, oldest = sum(age > limit for age in ages.values()), max(ages.values(), default=0)
    if not count and history["cut"] and any(history["since"].get(key) == history["cut"] for key in ages):
        return _cannot("some findings are at least as old as the oldest stored scan, and older scans were deleted.")
    which = f"open {_words(gate['severity'])}security finding"
    return "failed" if count else "passed", oldest, f"{count} {which}{'' if count == 1 else 's'} for more than {limit} day{'' if limit == 1 else 's'}, by the stored scans; the oldest has been open for {oldest}."


def _gap(gate: str, report: dict, excluded: str | None) -> str | None:
    """Why this gate does not have all the packages, or all that is known about them, if it needs that and has not. A note counts unless it is known to say nothing about it."""
    if gate not in (*LOOKED_UP, "licence_class"):
        return None
    for item in report["scan"].get("skipped", {}).get("sca", []):
        path, reason = item["path"], item["reason"]
        if gate == "licence_class":
            if path not in (*LOOKUPS, "findings") and not NO_GAP.fullmatch(reason) and not NOT_LOOKED_UP.fullmatch(reason):
                return clean(f"{path}: {reason}", 300)
        elif path == "findings":
            return "the scan has more findings than are stored."
        elif path in LOOKUPS:
            # Without that data the vulnerabilities have none either.
            if reason != NO_EXPLOITATION:
                return f"the look-up is not complete: {clean(reason, 300)}"
        elif not NO_GAP.fullmatch(reason):
            return clean(f"{path}: {reason}", 300)
    return excluded


def _no_licences(report: dict, findings: list[dict], components: Iterable[dict]) -> str | None:
    """Why the licences of some packages are not known, if they are not. A file that records them and has none for a package leads to a finding."""
    # Among these the notes about licences are under their own kind.
    notes = report["scan"].get("skipped", {}).get("licence", [])
    if notes:
        return "the scan has more findings than are stored." if notes[0]["path"] == "findings" else clean(notes[0]["reason"], 300)
    said = {package_of(f) for f in findings if f["kind"] == "licence"}
    silent = {place for c in components if c["licence"] is None and not c["dev"] and (place := (c["ecosystem"], c["name"], c["version"])) not in said}
    return f"the lock files record no licence for {len(silent)} package{'' if len(silent) == 1 else 's'}." if silent else None


def _policy(gate: dict, report: dict, findings: list[dict], history: dict | None, components: Iterable[dict], excluded: str | None) -> tuple[str, float | None, str]:
    """What a policy says. A violation that is known fails it. Without one it passes only when the data that this policy uses is whole."""
    # The kinds that a scan can leave out say nothing about the others.
    kinds = _kinds_of(gate, report)
    if said := next(filter(None, (_unanswered(k, report) for k in kinds)), None):
        return said
    said = _known(gate, [f for f in findings if f["state"] == "open"], history, kinds)
    if said[0] != "passed":
        return said
    gap = _gap(gate["gate"], report, excluded) or (gate["gate"] == "licence_class" and _no_licences(report, findings, components))
    return _cannot(gap) if gap else said


def _kinds_of(gate: dict, report: dict) -> list[str]:
    if gate["gate"] != "open_days":
        return ["licence" if gate["gate"] == "licence_class" else "sca"]
    return [k for k in (*SECURITY_KINDS, "ai") if next(e for e in report["kinds"] if e["kind"] == k)["status"] != "off"]


def _known(gate: dict, findings: list[dict], history: dict | None, kinds: list[str]) -> tuple[str, float | None, str]:
    """What a policy says by the open findings alone."""
    kind, limit = gate["gate"], gate["threshold"]
    mine = [f for f in findings if not in_test_code(f) and (is_security(f) if kind == "open_days" else f["kind"] == kinds[0]) and (kind not in WITH_SEVERITY or f["severity"] in _from(gate["severity"]))]
    if kind in ("known_exploited", "epss"):
        return _exploited(gate, mine)
    if kind == "open_days":
        return _open_days(gate, mine, history)
    if kind == "fix_available":
        shown = with_packages(mine)
        count = sum(shared_fix(f.get("version"), [f.get("fixedVersions") or []]) is not None for f in shown)
        unknown = sum(not can_compare(f.get("version"), f.get("fixedVersions") or []) for f in shown)
        if count <= limit < count + unknown:
            return _cannot(f"the fixed versions of {_vulnerabilities(unknown)} cannot be compared with the one in use.")
        return "failed" if count > limit else "passed", count, f"{count} open {_words(gate['severity'])}vulnerabilit{'y' if count == 1 else 'ies'} with a fix available; the limit is {limit}."
    count, unknown = sum("licenceClass" in f and licence_standing(f) == gate["licenceClass"] for f in mine), sum("licenceClass" not in f for f in mine)
    if count <= limit < count + unknown:
        return _cannot(f"the class of {unknown} licence{'' if unknown == 1 else 's'} is not known.")
    of = "without a licence" if gate["licenceClass"] == "none" else f"with {'an' if gate['licenceClass'] == 'unknown' else 'a'} {gate['licenceClass']} licence"
    return "failed" if count > limit else "passed", count, f"{count} open finding{'' if count == 1 else 's'} about packages {of}; the limit is {limit}."


def _coverage(gate: dict, upload: dict | None) -> tuple[str, float | None, str]:
    limit = gate["threshold"]
    if not upload:
        return "not_applicable", None, "There is no coverage upload for the commit of this scan."
    if gate["gate"] == "coverage":
        return "failed" if upload["percent"] < limit else "passed", upload["percent"], f"Coverage is {upload['percent']:g}%; the minimum is {limit:g}%."
    change = upload["change"]
    if change is None:
        return "not_applicable", None, "There is no earlier coverage upload to compare with."
    moved = f"fell by {-change:g} points" if change < 0 else f"rose by {change:g} points" if change else "did not change"
    return "failed" if -change > limit else "passed", change, f"Coverage {moved}; the most it may fall is {limit:g}."


def evaluate(gates: list[dict], report: dict, uploads: list[dict], findings: Iterable[dict] = (), history: dict | None = None, components: Iterable[dict] = (), excluded: str | None = None) -> dict | None:
    """What the enabled gates say about a scan: {status, gates}, or None when none is enabled.

    `report` is that of scans.report(), and `uploads` are the coverage uploads of the repository, oldest first.
    `findings` are those of the scan with their states. `history` is only for gates of the kind open_days: {since: {<key>: <time>}, now, cut}, where cut is the time of the
    oldest stored scan when older ones may have been deleted, else None. `components` are the packages of the scan, for the licences that no file records.
    `excluded` says why some dependency files are not known, if some are not: see unknown_by_exclude().
    The status is not_judged when none of the gates could be judged, and also when the one about vulnerable dependencies could not. Its answer is not that nothing is wrong.
    """
    commit = report["scan"]["commit"]
    upload = next((row for row in rows(uploads) if row["commit"] == commit), None)
    findings = list(findings)
    still_open = [f for f in findings if f["state"] == "open"]
    lines = []
    for gate in gates:
        if gate["enabled"]:
            status, value, message = _findings(gate, report, still_open, excluded) if gate["gate"] in KINDS else _policy(gate, report, findings, history, components, excluded) if gate["gate"] in POLICIES else _coverage(gate, upload)
            lines.append({"id": gate["id"], "gate": gate["gate"], "status": status, "value": value, "threshold": gate["threshold"], "message": message})
    said = {line["status"] for line in lines}
    if any(line["gate"] == "sca" and line["message"].startswith(CANNOT) for line in lines):
        said -= {"passed"}
    return {"status": next((status for status in ("failed", "passed") if status in said), "not_judged"), "gates": lines} if lines else None
