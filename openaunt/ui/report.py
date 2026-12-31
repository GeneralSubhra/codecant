import re
from typing import Any

from ..gitdiff import JS_SPACE
from ..scanners.complexity import LONG, clean
from .scans import _duplicated, level_of, vulnerable


def plain(s: Any) -> str:
    """A value for a file that is exported, without control characters and those that change the direction of text. Lines stay."""
    return "\n".join(clean(line, len(line)) for line in re.split(r"\r\n?|\n", str(s)))


def _escape_html(s: Any) -> str:
    return re.sub("[&<>\"']", lambda match: f"&#{ord(match[0])};", plain(s))


def _escape_markdown(s: Any) -> str:
    """Text as literal Markdown: every punctuation character escaped, and no indentation that would start a code block."""
    return "  \n".join(re.sub(r"[!-/:-@\[-`{-~]", r"\\\g<0>", line.strip(JS_SPACE)) for line in plain(s).split("\n"))


def _markdown_line(s: Any) -> str:
    return _escape_markdown(re.sub(f"[{JS_SPACE}]+", " ", plain(s)))


def _category(f: dict) -> str:
    """With the origin of a finding of the security audit, which is about an attack and not about a line."""
    return f"{f['category']} (pentest)" if f.get("kind") == "pentest" else f["category"]


def _severity(f: dict) -> str:
    """Of a vulnerable package that of its advisory, as on the pages."""
    return level_of(f) or "no severity data" if f.get("kind") == "sca" else f["severity"]


def _scanned(repo: dict) -> str:
    return f"Last scan: {repo['lastScanAt']}" if repo.get("lastScanAt") else "Not scanned yet"


# As the pages call them, in their order.
KIND_NAMES = {
    "sast": "Static analysis", "secrets": "Exposed secrets", "iac": "Infrastructure as code", "sca": "Vulnerable dependencies", "supplychain": "Supply chain", "crypto": "Weak cryptography", "licence": "Restrictive licences", "ai": "AI review findings",
    "antipattern": "Antipatterns", "docstrings": "Missing documentation", "complexity": "Complex functions", "duplicates": "Duplicated code", "deadcode": "Dead code", "pentest": "Security audit",
}  # fmt: skip
IN_TEST_CODE = "In test code"
ABOUT_TEST_CODE = "These are in test, fixture or example files, by their path, and are not in the number of open findings. That says where they are, not that they are false."


def _counted(section: dict) -> str:
    """The two numbers of findings of a repository."""
    in_tests = len(section.get("testCode", ()))
    return f"{_scanned(section['repo'])}. Open findings: {len(section['findings'])}.{f' {IN_TEST_CODE}: {in_tests}.' if in_tests else ''}"


def _by_kind(section: dict) -> list[str]:
    """For each kind that has any the numbers of its card."""
    lines = []
    for kind, name in KIND_NAMES.items():
        found, in_tests = ([f for f in section.get(part, ()) if f.get("kind") == kind] for part in ("findings", "testCode"))
        if not found and not in_tests:
            continue
        text = f"{len(found)} open"
        if kind == "sca":
            packages = vulnerable(found)
            text = f"{packages['packages']} vulnerable package version(s), {packages['advisories']} open finding(s) about them"
        elif kind == "complexity" and (long := sum(f.get("rule") == LONG for f in found)):
            text = f"{len(found) - long} open, and {long} long function(s)"
        elif kind == "duplicates":
            text = f"{_duplicated(found)['linesAllCopies']} lines in all copies, {len(found)} open block(s)"
        lines.append(f"{name}: {text}{f', {len(in_tests)} in test code' if in_tests else ''}")
    return lines


def _markdown_finding(f: dict, level: str) -> list[str]:
    place = _markdown_line(f"{f['file']}:{f['line']}")
    return [f"{level} {_markdown_line(f['title'])}", f"{_markdown_line(_severity(f))},{_markdown_line(_category(f))}, {place}", _escape_markdown(f["body"])]


def markdown_report(sections: list[dict], date: str) -> str:
    """`sections` is a list of `{repo, findings, testCode?}`, of which the last are the findings that are counted apart."""
    parts = ["# OpenAunt report", f"Created {date}"]
    for section in sections:
        parts += [f"## {_markdown_line(section['repo']['name'])}", _counted(section)]
        if lines := _by_kind(section):
            parts.append("  \n".join(map(_escape_markdown, lines)))
        for f in section["findings"]:
            parts += _markdown_finding(f, "###")
        if in_tests := section.get("testCode"):
            parts += [f"### {_escape_markdown(f'{IN_TEST_CODE} ({len(in_tests)})')}", ABOUT_TEST_CODE]
            for f in in_tests:
                parts += _markdown_finding(f, "####")
    return "\n\n".join(parts) + "\n"


def _html_finding(f: dict, heading: str = "h3") -> str:
    place = _escape_html(f"{f['file']}:{f['line']}")
    return f"""<article>
<{heading}>{_escape_html(f['title'])}</{heading}>
<p><strong>{_escape_html(_severity(f))}</strong>, {_escape_html(_category(f))}, <code>{place}</code></p>
<p class="body">{_escape_html(f['body'])}</p>
</article>"""


def _html_section(section: dict) -> str:
    listed = [_html_finding(f) for f in section["findings"]]
    if in_tests := section.get("testCode"):
        listed += [f"<h3>{IN_TEST_CODE} ({len(in_tests)})</h3>", f"<p>{ABOUT_TEST_CODE}</p>", *(_html_finding(f, "h4") for f in in_tests)]
    kinds = "".join(f"<li>{_escape_html(line)}</li>" for line in _by_kind(section))
    return "\n".join([f"<h2>{_escape_html(section['repo']['name'])}</h2>", f"<p>{_escape_html(_counted(section))}</p>", *([f"<ul>{kinds}</ul>"] if kinds else []), *listed])


def html_report(sections: list[dict], date: str) -> str:
    """`sections` is as for markdown_report()."""
    body = "\n".join(map(_html_section, sections))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>OpenAunt report</title>
<style>
body {{ font: 16px/1.5 system-ui, sans-serif; max-width: 60rem; margin: 2rem auto; padding: 0 1rem; }}
article {{ border-top: 1px solid #ccc; }}
.body {{ white-space: pre-wrap; }}
</style>
</head>
<body>
<h1>OpenAunt report</h1>
<p>Created {_escape_html(date)}</p>
{body}
</body>
</html>
"""
