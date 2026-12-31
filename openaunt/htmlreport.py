"""One scan as an HTML file that stands alone: no script, nothing loaded, and print styles, so that a browser makes the PDF of it."""

from collections import Counter
from collections.abc import Iterable
from typing import Any

from .secretscan import redact_secrets
from .ui.report import KIND_NAMES, _by_kind, _escape_html, _severity

# Skip notices and fixed findings, of each kind.
MAX_LISTED = 100
BASELINE_NAMES = {"new": "New", "notCompared": "Not in the baseline", "existing": "Existing"}
STYLE = """body { font: 16px/1.5 system-ui, sans-serif; max-width: 60rem; margin: 2rem auto; padding: 0 1rem; color: #111; background: #fff; }
article { border-top: 1px solid #ccc; }
h2, h3 { line-height: 1.3; }
code, .body { overflow-wrap: anywhere; }
.body { white-space: pre-wrap; }
@page { margin: 1.5cm; }
@media print {
  body { font-size: 10pt; max-width: none; margin: 0; padding: 0; }
  article { break-inside: avoid; }
  h2, h3 { break-after: avoid; }
}"""


def _text(value: Any) -> str:
    return _escape_html(redact_secrets(str(value)))


def _list(lines: Iterable[str]) -> str:
    listed = [f"<li>{_text(line)}</li>" for line in lines]
    return f"<ul>{''.join(listed)}</ul>" if listed else ""


def _exploited(finding: dict) -> list[str]:
    exploit = finding.get("exploit") or {}
    score = exploit.get("epss")
    return [*(["known to be exploited (CISA KEV)"] if exploit.get("kev") else []), *([f"EPSS {score:.1%}"] if score is not None else [])]


def _finding(f: dict) -> str:
    about = [f.get("rule"), f.get("cwe"), f"confidence {f['confidence']}" if f.get("confidence") else None, "in test code" if f.get("context") == "test" else None, *_exploited(f)]
    steps = [(f"{step['file']}:{step['line']}", step["what"]) for step in f.get("trace") or []]
    trace = "".join(f"<li><code>{_text(place)}</code> {_text(what)}</li>" for place, what in steps)
    return f"""<article>
<h3>{_text(f['title'])}</h3>
<p><strong>{_text(_severity(f))}</strong>, <code>{_text(f"{f['file']}:{f['line']}")}</code>{''.join(f', {_text(part)}' for part in about if part)}</p>
<p class="body">{_text(f['body'])}</p>
{f'<p>How the data gets there:</p><ol>{trace}</ol>' if trace else ''}
</article>"""


def _findings(findings: list[dict], heading: str = "") -> str:
    """Under a heading for each kind, in the order of the dashboard."""
    kinds = sorted({f["kind"] for f in findings}, key=lambda kind: (list(KIND_NAMES).index(kind) if kind in KIND_NAMES else len(KIND_NAMES), kind))
    parts = []
    for kind in kinds:
        mine = [f for f in findings if f["kind"] == kind]
        parts += [f"<h2>{heading}{_text(KIND_NAMES.get(kind, kind))} ({len(mine)})</h2>", *map(_finding, mine)]
    return "\n".join(parts)


def _limits(result: dict) -> list[str]:
    """What keeps the scan from being complete."""
    lines = [f"{KIND_NAMES.get(kind, kind)}: {error}" for kind, errors in result["errorsByKind"].items() for error in errors]
    if result["facts"].get("healthyPackages") is None and "sca" not in result["errorsByKind"]:
        lines.append("Known vulnerabilities of the dependencies were not looked up.")
    for kind, skipped in result["skippedByKind"].items():
        lines += [f"{KIND_NAMES.get(kind, kind)}: {entry['path']}: {entry['reason']}" for entry in skipped[:MAX_LISTED]]
        lines += [f"{KIND_NAMES.get(kind, kind)}: {len(skipped) - MAX_LISTED} more notices"] if len(skipped) > MAX_LISTED else []
    return lines


def scan_report(result: dict, name: str, date: str, notes: Iterable[str] = ()) -> str:
    """The page about the result of scan_everything(), also after baseline.compare(). `notes` are lines of the caller, such as the decisions of vex.py."""
    findings, baseline = result["findings"], result.get("baseline")
    # A kind that the dashboard has no name for yet.
    others = Counter(f["kind"] for f in findings if f["kind"] not in KIND_NAMES)
    parts = [f"<p>Findings: {len(findings)}.</p>", _list([*_by_kind({"findings": findings}), *(f"{kind}: {number} open" for kind, number in others.items())])]
    if baseline:
        parts += ["<h2>Compared with the baseline</h2>", _list([f"New: {baseline['new']}", f"Existing: {baseline['existing']}", f"Fixed: {len(baseline['fixed'])}", *([f"Not in the baseline, because it could not be compared: {baseline['notCompared']}"] if baseline["notCompared"] else []), *baseline["notices"]])]
        parts += ["<h3>Fixed</h3>", _list(f"{f['file']}: {f['title']}" for f in baseline["fixed"][:MAX_LISTED])] if baseline["fixed"] else []
        parts += [f"<p>And {len(baseline['fixed']) - MAX_LISTED} more.</p>"] if len(baseline["fixed"]) > MAX_LISTED else []
    if notes := list(notes):
        parts += ["<h2>Notes</h2>", _list(notes)]
    if limits := _limits(result):
        parts += ["<h2>What this scan did not check</h2>", _list(limits)]
    if baseline:
        # Also a state that has no name here: its findings must not be missing.
        states = dict.fromkeys([*BASELINE_NAMES, *(f["baseline"] for f in findings)])
        parts += [_findings(mine, f"{_text(BASELINE_NAMES.get(state, state))}: ") for state in states if (mine := [f for f in findings if f["baseline"] == state])]
    else:
        parts.append(_findings(findings))
    body = "\n".join(filter(None, parts))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width">
<title>OpenAunt scan of {_text(name)}</title>
<style>
{STYLE}
</style>
</head>
<body>
<h1>OpenAunt scan of {_text(name)}</h1>
<p>Created {_text(date)}</p>
{body}
</body>
</html>
"""
