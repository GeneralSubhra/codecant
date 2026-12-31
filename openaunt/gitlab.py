"""The findings of a scan as the reports that GitLab reads from a job: see ci/gitlab.yml.

Code Quality shows all of them in merge requests on every tier. The security reports need GitLab Ultimate to be shown.
"""

import hashlib
import os
import uuid
from collections import Counter
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone

from . import __version__
from .gitdiff import long_path
from .review import to_json
from .sarif import OSV_PAGE, rule_name, unjudged
from .scanners.sbom import CYCLONEDX_SEVERITY
from .secretscan import redact_secrets

# Not the newest: an older GitLab refuses a minor version that it does not know, and a newer one takes this.
SCHEMA = "15.1.4"
SCHEMA_PAGE = "https://gitlab.com/gitlab-org/security-products/security-report-schemas/-/raw/v{}/dist/{}-report-format.json"
VENDOR = {"id": "openaunt", "name": "OpenAunt", "version": __version__, "vendor": {"name": "OpenAunt"}}
MAX_NAME = 255
MAX_DESCRIPTION = 100_000
MAX_SOLUTION = 7000
# More are not kept by GitLab.
MAX_IDENTIFIERS = 20


def _identified(findings: list[dict]) -> Iterator[tuple[dict, str]]:
    """Each finding with a hash that stays the same between scans. The key alone is shared by the same package in several files, of which GitLab would show one.
    And a finding whose text changed since is another one, as in baseline.py: Code Quality compares with the target branch by this hash."""
    seen = Counter()
    for finding in findings:
        place = f"{finding['key']}\0{finding['file']}\0{finding.get('digest') or ''}"
        yield finding, hashlib.sha256(f"{place}\0{seen[place]}".encode(errors="replace")).hexdigest()
        seen[place] += 1


def _severity(finding: dict) -> str:
    # Of a vulnerable package that of its advisory, as in the dashboard.
    level = "critical" if finding.get("malicious") else finding.get("securitySeverity") if finding["kind"] == "sca" else CYCLONEDX_SEVERITY[finding["severity"]]
    return (level or "unknown").capitalize()


def code_quality(findings: list[dict]) -> list[dict]:
    return [
        {
            "description": redact_secrets(finding["title"]),
            "check_name": f"openaunt/{rule_name(finding)}",
            "fingerprint": fingerprint,
            # The three words are the same there.
            "severity": finding["severity"],
            "location": {"path": redact_secrets(finding["file"]), "lines": {"begin": max(1, finding["line"])}},
        }
        for finding, fingerprint in _identified(findings)
    ]


def _identifiers(finding: dict) -> list[dict]:
    """What the finding is about. GitLab recognises it in later scans by the first one and its place."""
    if finding["kind"] == "sca" and finding.get("advisory"):
        names = [finding["advisory"], *finding.get("aliases", [])][:MAX_IDENTIFIERS]
        return [{"type": name.partition("-")[0].lower(), "name": name, "value": name, "url": OSV_PAGE + name} for name in names]
    name = f"openaunt/{rule_name(finding)}"
    number = (finding.get("cwe") or "").removeprefix("CWE-")
    return [
        {"type": "openaunt", "name": name, "value": name},
        *([{"type": "cwe", "name": f"CWE-{number}", "value": number, "url": f"https://cwe.mitre.org/data/definitions/{number}.html"}] if number else []),
    ]


def _vulnerability(finding: dict, fingerprint: str) -> dict:
    trace = [f"{step['file']}:{step['line']}: {step['what']}" for step in finding.get("trace") or []]
    location = {"file": redact_secrets(finding["file"]), "start_line": max(1, finding["line"])}
    if finding["kind"] == "sca":
        package = {"package": {"name": finding["package"]}, "version": finding.get("version") or ""}
        location = {"file": location["file"], "dependency": {**package, **({"direct": finding["direct"]} if finding.get("direct") is not None else {})}}
    fixed = finding.get("fixedVersions")
    return {
        "id": str(uuid.uuid5(uuid.NAMESPACE_OID, fingerprint)),
        "name": redact_secrets(finding["title"])[:MAX_NAME],
        "description": redact_secrets("\n".join([finding["body"], *trace]))[:MAX_DESCRIPTION],
        "severity": _severity(finding),
        **({"solution": f"Upgrade {finding['package']} to {' or '.join(fixed)}."[:MAX_SOLUTION]} if fixed else {}),
        "identifiers": _identifiers(finding),
        "location": location,
    }


def _security_report(type: str, findings: list[dict], errors: list[str], started: datetime, ended: datetime, warnings: Iterable[str] = ()) -> dict:
    messages = [{"level": level, "value": redact_secrets(text) or "failed"} for level, texts in (("fatal", errors), ("warn", warnings)) for text in texts]
    start, end = (time.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") for time in (started, ended))
    return {
        "schema": SCHEMA_PAGE.format(SCHEMA, type.replace("_", "-")),
        "version": SCHEMA,
        "scan": {
            "type": type,
            "analyzer": VENDOR,
            "scanner": VENDOR,
            "start_time": start,
            "end_time": end,
            # Otherwise what a part that failed did not find would count as fixed.
            "status": "failure" if errors else "success",
            **({"messages": messages} if messages else {}),
        },
        "vulnerabilities": [_vulnerability(finding, fingerprint) for finding, fingerprint in _identified(findings)],
    }


def gitlab_reports(result: dict, started: datetime, ended: datetime) -> dict[str, list | dict]:
    """The reports about the result of scan_everything(), by file name. Without the one about dependencies when known vulnerabilities were not looked up.

    The security reports are about findings of the scanners of code and packages, not about licences or code quality.
    """
    errors = result["errorsByKind"]
    code = [f for f in result["findings"] if f["category"] == "security" and f["kind"] not in ("sca", "licence")]
    packages = [f for f in result["findings"] if f["kind"] == "sca"]
    code_errors = [f"{kind}: {error}" for kind, texts in errors.items() if kind != "sca" for error in texts]
    reports = {
        "gl-code-quality-report.json": code_quality(result["findings"]),
        "gl-sast-report.json": _security_report("sast", code, code_errors, started, ended),
    }
    if "sca" in errors or result["facts"].get("healthyPackages") is not None:
        # An empty one would tell GitLab that all known vulnerabilities are gone.
        reports["gl-dependency-scanning-report.json"] = _security_report("dependency_scanning", packages, errors.get("sca", []), started, ended, unjudged(result))
    return reports


def write_reports(directory: str, reports: dict[str, list | dict]) -> None:
    """Into a new directory. ValueError when there is something at this place: a merge request can bring files that pass for reports, or a link out of the repository."""
    try:
        os.mkdir(long_path(directory))
    except FileExistsError:
        raise ValueError(f"{directory} already exists. The reports need a folder of their own, so remove it or name another one") from None
    for name, report in reports.items():
        with open(long_path(os.path.join(directory, name)), "x", encoding="utf-8", newline="\n") as f:
            f.write(to_json(report, 2))
