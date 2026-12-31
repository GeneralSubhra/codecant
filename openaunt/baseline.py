"""Which findings of a scan are new, compared with what `openaunt scan --json` printed for an earlier one."""

import json
import re
from collections import Counter
from collections.abc import Iterable
from typing import Any

from .gitdiff import long_path
from .review import file_error
from .scanners.run import DIGESTED

KEY = re.compile(r"[0-9a-f]{16}")
# Of the changed findings that a notice names.
MAX_PLACES = 5
AGAIN = "Make the baseline again with the options of this scan: openaunt scan --json"


def read_baseline(file: str) -> dict:
    """The earlier scan in `file`. ValueError when it is not one."""
    try:
        with open(long_path(file), "rb") as f:
            # As bytes, because Windows PowerShell writes UTF-16 when the output of a program goes to a file.
            report = json.loads(f.read())
    except OSError as err:
        raise ValueError(f"cannot read the baseline: {file_error(err, file)}") from None
    except (ValueError, RecursionError):
        raise ValueError("the baseline is not JSON, or only a part of it. Write it again with: openaunt scan --json") from None
    if problem := _problem(report):
        raise ValueError(f"the baseline is not the output of openaunt scan --json: {problem}")
    return report


def _problem(report: Any) -> str | None:
    types = {"findings": list, "kinds": list, "errorsByKind": dict, "skippedByKind": dict, "facts": dict}
    if not isinstance(report, dict):
        return "it is not an object"
    if wrong := next((name for name, type in types.items() if not isinstance(report.get(name), type)), None):
        return f"it has no valid {wrong}"
    if not all(isinstance(kind, str) for kind in report["kinds"]) or not isinstance(report.get("history", {}), dict):
        return "it has no valid kinds or history"
    if not isinstance(report.get("history", {}).get("requested", 0), int) or not all(isinstance(errors, list) for errors in report["errorsByKind"].values()):
        return "it has no valid history or errorsByKind"
    if not all(isinstance(entries, list) and all(isinstance(entry, dict) for entry in entries) for entries in report["skippedByKind"].values()):
        return "it has no valid skippedByKind"
    for finding in report["findings"]:
        named = isinstance(finding, dict) and all(isinstance(finding.get(name), str) for name in ("key", "kind", "file", "title"))
        if not named or not KEY.fullmatch(finding["key"]):
            return "a finding has no key, kind, file or title"
        if not isinstance(finding.get("digest", ""), str):
            return "a finding has no valid digest"
    return None


def _group(finding: dict) -> str:
    """What has to be answered in both scans for a finding to be compared: its kind, or the history for a secret that is only there."""
    return "history" if "commit" in finding else finding["kind"]


def _unanswered(report: dict, group: str) -> str | None:
    if group == "history":
        return "it failed" if group in report["errorsByKind"] else None if group in report else "it was off"
    if group in report["errorsByKind"]:
        return "it failed"
    if group not in report["kinds"]:
        return "it failed" if group == "licence" and "sca" in report["errorsByKind"] else "it was off or did not exist yet"
    # The kind has an answer without a lookup as well, namely nothing.
    if group == "sca" and report["facts"].get("healthyPackages") is None:
        return "known vulnerabilities were not looked up"
    return None


def _depth(report: dict) -> int:
    depth = report.get("history", {}).get("requested")
    return depth if isinstance(depth, int) else 0


def _not_comparable(report: dict, baseline: dict, group: str) -> str | None:
    """Why neither "new" nor "fixed" can be said about a group of findings."""
    if why := _unanswered(report, group):
        return f"in this scan {why}"
    if why := _unanswered(baseline, group):
        return f"in the baseline {why}. {AGAIN}"
    if group == "history" and _depth(report) > _depth(baseline):
        return f"this scan goes further back than the baseline. {AGAIN}"
    return None


def _notices(report: dict, baseline: dict, groups: Iterable[str]) -> list[str]:
    """What can make the comparison of `groups` wrong, although both scans have an answer."""
    notices = [
        f"{group}: one of the scans did not list all findings, so some can be called new or fixed that are not"
        for group in groups
        if any(isinstance(s, dict) and s.get("path") == "findings" for scan in (report, baseline) for s in scan["skippedByKind"].get(group) or [])
    ]
    if "sca" in groups and any(bool(report.get(option)) != bool(baseline.get(option)) for option in ("lookupLocal", "lookupUnverified")):
        notices.append("sca: the two scans looked up packages in different ways, so some can be called new or fixed that are not")
    return notices


def compare(report: dict, baseline: dict) -> dict:
    """Marks each finding of the scan `report` with its `baseline`, and adds what came of it to `report["baseline"]`.

    The mark is "existing" when `baseline` has the finding, else "new", or "notCompared" when a kind is not in both scans: then nobody knows,
    and none of that kind are fixed. A finding of DIGESTED with another digest is new, although its key is the same: the text that it is about
    changed. Without a digest in both it is "notCompared". What it adds is {new, existing, notCompared, fixed: [{key, kind, file, title}], notices}.
    """
    known = {f["key"]: f for f in baseline["findings"]}
    groups = dict.fromkeys([*report["kinds"], *baseline["kinds"], *report["errorsByKind"], *baseline["errorsByKind"], *(["history"] if "history" in report or "history" in baseline else [])])
    reasons = {group: _not_comparable(report, baseline, group) for group in groups}
    count = {"new": 0, "existing": 0, "notCompared": 0}
    changed: dict[str, list[str]] = {}
    unsure: Counter[str] = Counter()
    for finding in report["findings"]:
        old = known.get(finding["key"])
        is_digested = old is not None and finding["kind"] in DIGESTED
        has_none = is_digested and not (old.get("digest") and finding.get("digest"))
        is_same = old is not None and (not is_digested or old.get("digest") == finding.get("digest"))
        state = "notCompared" if has_none else "existing" if is_same else "notCompared" if reasons.get(_group(finding)) else "new"
        unsure[finding["kind"]] += has_none
        if old and state == "new":
            changed.setdefault(finding["kind"], []).append(f"{finding['file']}:{finding['line']}")
        count[state] += 1
        finding["baseline"] = state
    left = {f["key"] for f in report["findings"]}
    # A secret is no longer in the last commits when enough others were made, and is as public as before.
    fixed = {key: f for key, f in known.items() if key not in left and _group(f) != "history" and not reasons.get(_group(f))}
    compared = [group for group, why in reasons.items() if not why]
    result = {
        **count,
        "fixed": [{name: f[name] for name in ("key", "kind", "file", "title")} for f in fixed.values()],
        "notices": [f"{group}: not compared, because {why}" for group, why in reasons.items() if why]
        + [f"{kind}: new, because the text changed since the baseline: {', '.join(places[:MAX_PLACES])}" + (f" and {len(places) - MAX_PLACES} more" if len(places) > MAX_PLACES else "") for kind, places in changed.items()]
        + [f"{kind}: {number} not compared, because one of the scans has no digest of their text. {AGAIN}" for kind, number in unsure.items() if number]
        + _notices(report, baseline, compared),
    }
    report["baseline"] = result
    return result


def counted(findings: list[dict]) -> list[dict]:
    """Those that a gate counts after compare(): all that the baseline does not have, also when nobody could compare them."""
    return [f for f in findings if f["baseline"] != "existing"]
