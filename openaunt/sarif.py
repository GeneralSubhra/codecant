from collections.abc import Iterable
from urllib.parse import quote

from . import __version__
from .secretscan import redact_secrets

LEVELS = {"critical": "error", "major": "warning", "minor": "note"}
# As in scanners/sbom.py, which a review does without.
OSV_PAGE = "https://osv.dev/vulnerability/"
# What baseline.py says of a finding, in the words of SARIF, which has none for one that was not compared.
BASELINE_STATES = {"new": "new", "existing": "unchanged"}


def _uri(file: str) -> str:
    # The characters encodeURIComponent leaves alone.
    return "/".join(quote(part, safe="!~*'()") for part in redact_secrets(file).split("/"))


def rule_name(finding: dict) -> str:
    """What found it, without the prefix that is on every rule id: the rule of the scanner, the advisory, or else the kind. For the model, also in a review, the category."""
    kind = finding.get("kind", "ai")
    return finding.get("rule") or (kind == "sca" and finding.get("advisory")) or (finding["category"] if kind == "ai" else kind)


def _rule(name: str, findings: list[dict]) -> dict:
    """The rule of these findings. GitHub takes the severity of an alert from it, not from the result."""
    first = findings[0]
    advisory, cwe = first.get("advisory"), first.get("cwe")
    text = f"OpenAunt {name} finding"
    if advisory:
        text = f"{advisory} in {first['package']}"
    elif first.get("rule") and cwe:
        # Titles of the security scanners are those of the rule, some with what it is about after a colon.
        text = first["title"].partition(": ")[0]
    scores = [f["cvss"]["score"] for f in findings if f.get("cvss")]
    tags = [*(["security"] if first["category"] == "security" else []), *([f"external/cwe/{cwe.lower()}"] if cwe else [])]
    properties = {**({"tags": tags} if tags else {}), **({"security-severity": f"{max(scores):.1f}"} if scores else {})}
    return {
        "id": f"openaunt/{name}",
        "shortDescription": {"text": redact_secrets(text)},
        **({"helpUri": OSV_PAGE + quote(advisory)} if advisory else {}),
        # A review has neither, so its rules stay as they were.
        **({"properties": properties} if "kind" in first and properties else {}),
    }


def _place(file: str, line: int) -> dict:
    # The line can come from the model, and one line number below 1 makes the whole file invalid.
    return {"physicalLocation": {"artifactLocation": {"uri": _uri(file)}, "region": {"startLine": max(1, line)}}}


def _result(finding: dict, has_states: bool) -> dict:
    steps = [{"location": {**_place(step["file"], step["line"]), "message": {"text": redact_secrets(step["what"])}}} for step in finding.get("trace") or []]
    return {
        "ruleId": f"openaunt/{rule_name(finding)}",
        "level": LEVELS[finding["severity"]],
        "message": {"text": redact_secrets(f"{finding['title']}\n\n{finding['body']}")},
        "locations": [_place(finding["file"], finding["line"])],
        **({"codeFlows": [{"threadFlows": [{"locations": steps}]}]} if steps else {}),
        **({"partialFingerprints": {"openauntKey/v1": finding["key"]}} if "key" in finding else {}),
        **({"baselineState": BASELINE_STATES[finding["baseline"]]} if has_states else {}),
    }


def all_errors(result: dict) -> list[str]:
    """What failed in a scan, one line for each."""
    return [f"{kind}: {error}" for kind, errors in result["errorsByKind"].items() for error in errors]


def unjudged(result: dict) -> list[str]:
    """What the local advisory database could not say about packages. Without these lines a report looks as if they had no vulnerability."""
    return [entry["reason"] for entry in result["skippedByKind"].get("sca", []) if entry["path"] == "advisories"]


def to_sarif(findings: list[dict], errors: Iterable[str] = ()) -> dict:
    """The findings as a SARIF 2.1.0 log, the format GitHub code scanning reads. Those of a review have no kind, and no key, trace or baseline.

    `errors` say what failed, so that nobody takes what is missing for fixed.
    """
    failed = [{"level": "error", "message": {"text": redact_secrets(error)}} for error in errors]
    by_rule: dict[str, list[dict]] = {}
    for finding in findings:
        by_rule.setdefault(rule_name(finding), []).append(finding)
    # SARIF wants it on all results or on none, and some cannot be compared: see baseline.py.
    has_states = all(finding.get("baseline") in BASELINE_STATES for finding in findings)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "OpenAunt", "version": __version__, "rules": [_rule(name, same) for name, same in by_rule.items()]}},
                **({"invocations": [{"executionSuccessful": False, "toolExecutionNotifications": failed}]} if failed else {}),
                "results": [_result(finding, has_states) for finding in findings],
            },
        ],
    }
