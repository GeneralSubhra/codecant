"""One scan as a file for other tools: what the command line writes for the scan it does itself. Without reading or writing anything."""

from typing import Any

from ..htmlreport import scan_report
from ..sarif import to_sarif
from ..scanners.sbom import _reference, to_cyclonedx
from ..secretscan import redact_secrets
from ..vex import to_openvex, with_analysis
from .scans import advisories, is_open, with_states

NO_NOTE = "Marked as a false positive in the OpenAunt dashboard, without a note."
FROM_DASHBOARD = "Decision made in the OpenAunt dashboard."
FROM_FILE = "Decision from the file .openaunt-vex.json of the scanned repository."
# What is compared: hashes, and what names a package or a part of the document.
IDENTITIES = ("key", "fingerprint", "digest", "subject", "purl", "bom-ref", "ref", "@id", "dependsOn", "dependencies", "commit", "serialNumber")


def _redacted(value: Any) -> Any:
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [_redacted(item) for item in value]
    return {name: item if name in IDENTITIES else _redacted(item) for name, item in value.items()} if isinstance(value, dict) else value


def _result(run: dict) -> dict:
    """The run in the form of scan_everything(). Scans of earlier versions lack some of it."""
    return {name: run.get(name) or usual for name, usual in {"findings": [], "kinds": [], "errorsByKind": {}, "skippedByKind": {}, "facts": {}, "summaries": {}}.items()}


def as_json(run: dict, states: dict, components: list[dict] | None, assets: list[dict] | None) -> dict:
    """All findings, each with its state, in the form of `openaunt scan --json`, which can take it as a baseline."""
    options = run["options"]
    lookup, local = bool(options.get("scanOsvLookup")), bool(options.get("scanLocalAdvisories"))
    about = {name: run.get(name) for name in ("startedAt", "finishedAt", "branch", "commit")}
    asked = {"lookupRequested": lookup and not local, "lookupLocal": lookup and local, "lookupUnverified": lookup and local}
    return _redacted({**_result(run), "findings": with_states(run["findings"], states), "components": components, "assets": assets, **about, **asked})


def as_sarif(run: dict, states: dict) -> dict:
    return to_sarif([f for f in with_states(run["findings"], states) if is_open(f)])


def as_html(run: dict, states: dict, name: str) -> str:
    found = with_states(run["findings"], states)
    listed = [f for f in found if is_open(f)]
    aside = sum(f["state"] != "open" for f in found)
    in_tests = len(found) - len(listed) - aside
    notes = [f"{number} finding{' is' if number == 1 else 's are'} not listed, because {why}" for number, why in ((aside, "somebody dismissed them or marked them as false positives."), (in_tests, "they are in test code.")) if number]
    return scan_report({**_result(run), "findings": listed}, name, f"{run['finishedAt'][:16].replace('T', ' ')} UTC", notes)


def decisions(components: list[dict], states: dict) -> list[dict]:
    """The statements that the states in the dashboard make. Only a false positive means the same in VEX: a risk that is accepted, or a dismissal for another reason, says nothing about whether the project is affected."""
    return [
        # Not by the name: a package of another ecosystem can have the same one, and the same advisory.
        {"id": v["id"], "package": _reference(c), "status": "false_positive", "note": (v["note"] or "").strip() or NO_NOTE, "source": FROM_DASHBOARD}
        for c in components
        for v in advisories(c, states)
        if v["state"] == "false_positive"
    ]


def as_vex(run: dict, states: dict, components: list[dict], name: str, now: str, statements: list[dict], problem: str | None, *, openvex: bool) -> dict:
    """The packages with the decisions about their vulnerabilities, or only these decisions as OpenVEX. `statements` are those of the repository, and `problem` says why they could not be read. ValueError for an OpenVEX without a vulnerability."""
    document, _ = with_analysis(to_cyclonedx(components, name, run.get("commit"), timestamp=now), [*decisions(components, states), *({**s, "source": FROM_FILE} for s in statements)])
    document = _redacted(document)
    if openvex:
        made = to_openvex(document, f"Maintainers of {name}", now)
        return {**made, "tooling": f"{made['tooling']}. {problem}"} if problem else made
    if problem:
        document["metadata"].setdefault("properties", []).append({"name": "openaunt:decisions", "value": problem})
    return document
