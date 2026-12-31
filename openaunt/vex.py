"""What people decided about known vulnerabilities (VEX), as CycloneDX and as OpenVEX.

The decisions of a repository are in the file .openaunt-vex.json at its root, which Git has to track:

    {"statements": [
      {"id": "CVE-2021-23337", "package": "lodash", "status": "not_affected",
       "justification": "code_not_reachable", "note": "template() is never called"}
    ]}

id             of the advisory, or one of its aliases
package        its name, as in the lock file, or its package URL, as pkg:npm/lodash. A name is about the packages of every ecosystem that have it
version        only this one, if the package URL has none. Without it the decision is about every version, also later ones
status         one of STATUSES
justification  one of JUSTIFICATIONS, required for not_affected and only for that
note           why. Required for not_affected and false_positive

Statuses and justifications are those of CycloneDX 1.5. A vulnerability without a decision is in_triage: nothing here ever finds out by itself
that a project is not affected. And no finding is left out because of a decision, since a pull request can bring its own.
"""

import json
import os
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import quote, unquote

from .scanners import tracked_texts
from .scanners.sbom import shown
from .secretscan import redact_secrets

# Not in the folder .openaunt: that one would then hide the rules of a repository that still has them in the folder with the old name.
FILE = ".openaunt-vex.json"
# By the status in OpenVEX. CycloneDX also has resolved_with_pedigree, for which the document would need evidence that nobody gave.
STATUSES = {"in_triage": "under_investigation", "exploitable": "affected", "not_affected": "not_affected", "false_positive": "not_affected", "resolved": "fixed"}
# By the one of OpenVEX that says the same. The others go into its text.
JUSTIFICATIONS = {
    "code_not_present": "vulnerable_code_not_present",
    "code_not_reachable": "vulnerable_code_not_in_execute_path",
    "requires_configuration": None,
    "requires_dependency": None,
    "requires_environment": None,
    "protected_by_compiler": "inline_mitigations_already_exist",
    "protected_at_runtime": "inline_mitigations_already_exist",
    "protected_at_perimeter": None,
    "protected_by_mitigating_control": None,
}
FIELDS = ("id", "package", "version", "status", "justification", "note")
MAX_STATEMENTS = 5000
MAX_FIELD = 300
MAX_NOTE = 2000
OPENVEX = "https://openvex.dev/ns/v0.2.0"
# The type, the name and the version. What comes after these is not compared.
PURL = re.compile(r"(pkg:[^/?#]+/)([^?#]*?)(?:@([^/@?#]*))?(?:[?#].*)?", re.IGNORECASE | re.DOTALL)
# The property with the "source" that the caller gave a decision.
SOURCE = "openaunt:decision-source"


def checked(statements: Any) -> list[dict]:
    """The decisions, with only FIELDS. ValueError says which one is wrong and why."""
    if not isinstance(statements, list) or len(statements) > MAX_STATEMENTS:
        raise ValueError(f"statements must be a list of at most {MAX_STATEMENTS}")
    seen = set()
    for number, statement in enumerate(statements, 1):
        if problem := _problem(statement):
            raise ValueError(f"statement {number}: {problem}")
        about = _id(statement["id"]), *_about(statement)
        if about in seen:
            raise ValueError(f"statement {number}: there is another one about the same id, package and version")
        seen.add(about)
    return statements


def _problem(statement: Any) -> str | None:
    if not isinstance(statement, dict) or not all(isinstance(value, str) and value.strip() for value in statement.values()):
        return "it must be an object in which every value is text"
    if unknown := statement.keys() - set(FIELDS):
        return f"{shown(sorted(unknown)[0], MAX_FIELD)} is not one of {', '.join(FIELDS)}"
    if missing := [name for name in ("id", "package", "status") if name not in statement]:
        return f"it has no {missing[0]}"
    if any(len(value) > (MAX_NOTE if name == "note" else MAX_FIELD) for name, value in statement.items()):
        return f"a value is longer than {MAX_FIELD} characters, or its note than {MAX_NOTE}"
    if "version" in statement and _package(statement["package"])[1]:
        return "it has the version twice"
    status, justification = statement["status"], statement.get("justification")
    if status not in STATUSES:
        return f"status must be one of {', '.join(STATUSES)}"
    if justification is not None and justification not in JUSTIFICATIONS:
        return f"justification must be one of {', '.join(JUSTIFICATIONS)}"
    if (status == "not_affected") != (justification is not None):
        return "not_affected needs a justification, and no other status can have one"
    if status in ("not_affected", "false_positive") and "note" not in statement:
        return f"{status} needs a note that says why"
    return None


def read_statements(root: str) -> list[dict]:
    """The decisions in FILE, [] without it. ValueError when it cannot be used, because leaving it out silently would look like no decision."""
    for _, reason, text in tracked_texts(root, FILE.__eq__):
        if reason:
            raise ValueError(f"{FILE} was not read: {reason}")
        try:
            document = json.loads(text)
        except (ValueError, RecursionError):
            raise ValueError(f"{FILE} is not valid JSON") from None
        if not isinstance(document, dict) or document.keys() != {"statements"}:
            raise ValueError(f"{FILE} must be an object with statements and nothing else")
        try:
            return checked(document["statements"])
        except ValueError as err:
            raise ValueError(f"{FILE}, {err}") from None
    if os.path.lexists(os.path.join(root, FILE)):
        raise ValueError(f"{FILE} was not read, because Git does not track it. Add it with git add")
    return []


def _id(text: str) -> str:
    return text.upper()


def _name(text: str) -> str:
    # As in PyPI. Two npm packages that differ only in this do not share an advisory.
    return re.sub(r"[-_.]+", "-", text).lower()


def _package(text: str) -> tuple[str, str | None]:
    """What to compare the name or the package URL of a package by, and the version that such an address can have."""
    match = PURL.fullmatch(text)
    if not match:
        return _name(text), None
    kind, name, version = match[1].lower(), unquote(match[2]), unquote(match[3] or "")
    return kind + (_name(name) if kind == "pkg:pypi/" else name), version or None


def _about(statement: dict) -> tuple[str, str | None]:
    package, version = _package(statement["package"])
    return package, statement.get("version", version)


def with_analysis(document: dict, statements: Iterable[dict]) -> tuple[dict, list[dict]]:
    """A document of to_cyclonedx() with an `analysis` of each vulnerability, and the decisions about something that it does not have.

    When several decisions are about the same, the one for the version counts, and then the first. So those of the caller go before those of the file.
    These can name a package by its bom-ref, and have a "source", which the document then has as well.
    """
    statements = list(statements)
    about = [_about(statement) for statement in statements]
    by_place: dict[tuple[str, str], list[int]] = {}
    for number, statement in enumerate(statements):
        by_place.setdefault((_id(statement["id"]), about[number][0]), []).append(number)
    components = {c["bom-ref"]: c for c in document["components"]}
    used, vulnerabilities = set(), []
    for vulnerability in document.get("vulnerabilities", []):
        component = components[vulnerability["affects"][0]["ref"]]
        ids = dict.fromkeys(_id(name) for name in (vulnerability["id"], *(r["id"] for r in vulnerability.get("references", []))))
        places = _name(component["name"]), _package(component["bom-ref"])[0]
        found = [n for name in ids for place in places for n in by_place.get((name, place), []) if about[n][1] in (None, component.get("version"))]
        used.update(found)
        chosen = min(found, key=lambda n: (about[n][1] is None, n), default=None)
        statement = statements[chosen] if chosen is not None else {"status": "in_triage"}
        source = {"properties": [*vulnerability.get("properties", []), {"name": SOURCE, "value": statement["source"]}]} if "source" in statement else {}
        vulnerabilities.append({**vulnerability, "analysis": _analysis(statement), **source})
    unused = [statement for number, statement in enumerate(statements) if number not in used]
    return {**document, **({"vulnerabilities": vulnerabilities} if vulnerabilities else {})}, unused


def _analysis(statement: dict) -> dict:
    return {
        "state": statement["status"],
        **({"justification": statement["justification"]} if "justification" in statement else {}),
        **({"detail": shown(redact_secrets(statement["note"]), MAX_NOTE)} if "note" in statement else {}),
    }


def to_openvex(document: dict, author: str, timestamp: str) -> dict:
    """The same decisions as OpenVEX 0.2.0, from what with_analysis() made. ValueError without a vulnerability, because it has to have a statement.

    The product is the repository, and the package a part of it: that a project is not affected says nothing about the package.
    """
    # ponytail: the product id is the name of the folder, since a repository has no package URL. Tools that match by it need an option for the real one.
    product = f"pkg:generic/{quote(redact_secrets(document['metadata']['component']['name']), safe='')}"
    purls = {c["bom-ref"]: c.get("purl") for c in document["components"]}
    statements = []
    for vulnerability in document.get("vulnerabilities", []):
        purl = purls[vulnerability["affects"][0]["ref"]]
        aliases = list(dict.fromkeys(r["id"] for r in vulnerability.get("references", [])))
        statements.append({
            "vulnerability": {"name": vulnerability["id"], **({"aliases": aliases} if aliases else {})},
            "products": [{"@id": product, **({"subcomponents": [{"@id": purl, "identifiers": {"purl": purl}}]} if purl else {})}],
            **_openvex_status(vulnerability),
        })
    if not statements:
        raise ValueError("there is no known vulnerability to make a statement about, and OpenVEX does not allow a document without one")
    return {"@context": OPENVEX, "@id": document["serialNumber"], "author": author, "timestamp": timestamp, "version": 1, "tooling": "OpenAunt", "statements": statements}


def _openvex_status(vulnerability: dict) -> dict:
    analysis = vulnerability["analysis"]
    state, justification, note = analysis["state"], analysis.get("justification"), analysis.get("detail", "")
    fields: dict = {"status": STATUSES[state]}
    if state == "exploitable":
        # Required, and the advisory knows no more than this.
        fields["action_statement"] = note or vulnerability.get("recommendation") or "No fixed version is known."
    elif fields["status"] == "not_affected":
        if name := justification and JUSTIFICATIONS[justification]:
            fields["justification"] = name
        fields["impact_statement"] = f"{justification or state}: {note}"
    source = next((p["value"] for p in vulnerability.get("properties", []) if p["name"] == SOURCE), "")
    # The other statuses have the note in a field of their own.
    if notes := [text for text in (note if fields.keys() == {"status"} else "", source) if text]:
        fields["status_notes"] = " ".join(notes)
    return fields
