"""Quality gates: conditions of a repository that describe failure, and what they say about a scan. Without reading or writing anything."""

import re
from typing import Any

from ..review import SEVERITIES
from ..scanners.complexity import clean
from ..scanners.run import CONTEXT_KINDS, KINDS, MAX_FINDINGS
from .coverage import rows
from .repo import HttpError

# What a gate looks at: the open findings of a kind, or the coverage.
GATES = (*KINDS, "coverage", "coverage_change")
OPERATORS = {**dict.fromkeys(KINDS, "more_than"), "coverage": "below", "coverage_change": "drops_more_than"}
FIELDS = ["id", "gate", "enabled", "operator", "threshold", "severity", "testCode"]
MAX_GATES = 30
# On at first, and the severity from which on a finding counts.
ENABLED = {"secrets": "minor", "sast": "critical", "iac": "critical", "sca": "critical", "ai": "critical"}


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
    if kind not in GATES:
        raise HttpError(400, f"gate must be one of {', '.join(GATES)}")
    enabled = gate.get("enabled", True)
    if not isinstance(enabled, bool):
        raise HttpError(400, "enabled must be true or false")
    if gate.get("operator", OPERATORS[kind]) != OPERATORS[kind]:
        raise HttpError(400, f"the operator of a {kind} gate must be {OPERATORS[kind]}")
    if kind not in CONTEXT_KINDS and "testCode" in gate:
        raise HttpError(400, f"a {kind} gate has no testCode")
    if not isinstance(gate.get("testCode", False), bool):
        raise HttpError(400, "testCode must be true or false")
    threshold, severity = gate.get("threshold"), gate.get("severity")
    if kind not in KINDS:
        percent_number("threshold", threshold)
        if severity is not None:
            raise HttpError(400, f"a {kind} gate has no severity")
    else:
        # No more findings than that are stored, so a higher limit would never be reached.
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 0 <= threshold < MAX_FINDINGS or threshold % 1 != 0:
            raise HttpError(400, f"threshold must be a whole number from 0 to {MAX_FINDINGS - 1}")
        threshold = int(threshold)
        severity = "minor" if severity is None else severity
        if severity not in SEVERITIES:
            raise HttpError(400, f"severity must be one of {', '.join(SEVERITIES)}")
    return {"id": id, "gate": kind, "enabled": enabled, "operator": OPERATORS[kind], "threshold": threshold, "severity": severity, **({"testCode": gate.get("testCode", False)} if kind in CONTEXT_KINDS else {})}


def check_gates(gates: Any) -> list[dict]:
    """The gates with every field."""
    if not isinstance(gates, list) or len(gates) > MAX_GATES:
        raise HttpError(400, f"gates must be a list of at most {MAX_GATES}")
    checked = [_check_gate(gate) for gate in gates]
    if len({gate["id"] for gate in checked}) < len(checked):
        raise HttpError(400, "two gates have the same id")
    return checked


# Evaluation. Each of these returns the status, the value and the message.


def _findings(gate: dict, report: dict) -> tuple[str, float | None, str]:
    kind, limit = gate["gate"], gate["threshold"]
    entry = next(entry for entry in report["kinds"] if entry["kind"] == kind)
    errors = report["scan"]["errors"]
    # One scanner reads the packages and their licences, and its errors are under sca. They are about the licences only when there are none of these.
    error = errors.get(kind) or (entry["status"] == "failed" and (errors.get("sca") if kind == "licence" else None) or [])
    if error or entry["status"] == "failed":
        # Whatever it found before that: the rest is not known.
        return "failed", None, f"The scanner reported an error: {clean(error[0], 300)}" if error else "The scan has no answer from this scanner."
    if entry["status"] == "off":
        return "not_applicable", None, "This was turned off for the scan."
    severity = gate["severity"]
    counted = SEVERITIES[: SEVERITIES.index(severity) + 1]
    count, in_tests = (sum(numbers[name] for name in counted) for numbers in (entry["bySeverity"], entry.get("testCode") or dict.fromkeys(SEVERITIES, 0)))
    more = f", and {in_tests} in test code{'' if gate.get('testCode') else ', not counted'}" if in_tests else ""
    # Those of the last one are all.
    which = "" if severity == SEVERITIES[-1] else f"{severity} " if severity == SEVERITIES[0] else f"{' or '.join(counted)} "
    text = f"{count} open {which}finding{'' if count == 1 else 's'}{more}; the limit is {limit}."
    count += in_tests if gate.get("testCode") else 0
    return "failed" if count > limit else "passed", count, text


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


def evaluate(gates: list[dict], report: dict, uploads: list[dict]) -> dict | None:
    """What the enabled gates say about a scan: {status, gates}, or None when none is enabled.

    `report` is that of scans.report(), and `uploads` are the coverage uploads of the repository, oldest first.
    """
    commit = report["scan"]["commit"]
    upload = next((row for row in rows(uploads) if row["commit"] == commit), None)
    lines = []
    for gate in gates:
        if gate["enabled"]:
            status, value, message = _findings(gate, report) if gate["gate"] in KINDS else _coverage(gate, upload)
            lines.append({"id": gate["id"], "gate": gate["gate"], "status": status, "value": value, "threshold": gate["threshold"], "message": message})
    return {"status": "failed" if any(line["status"] == "failed" for line in lines) else "passed", "gates": lines} if lines else None
