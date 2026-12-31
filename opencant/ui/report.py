import re
from typing import Any

from ..gitdiff import JS_SPACE
from ..scanners.complexity import clean
from .scans import level_of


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


def markdown_report(sections: list[dict], date: str) -> str:
    """`sections` is a list of `{repo, findings}`."""
    parts = ["# OpenCAnt report", f"Created {date}"]
    for section in sections:
        repo, findings = section["repo"], section["findings"]
        parts += [f"## {_markdown_line(repo['name'])}", f"{_scanned(repo)}. Current findings: {len(findings)}."]
        for f in findings:
            place = _markdown_line(f"{f['file']}:{f['line']}")
            parts += [f"### {_markdown_line(f['title'])}", f"{_markdown_line(_severity(f))},{_markdown_line(_category(f))}, {place}", _escape_markdown(f["body"])]
    return "\n\n".join(parts) + "\n"


def _html_finding(f: dict) -> str:
    place = _escape_html(f"{f['file']}:{f['line']}")
    return f"""<article>
<h3>{_escape_html(f['title'])}</h3>
<p><strong>{_escape_html(_severity(f))}</strong>, {_escape_html(_category(f))}, <code>{place}</code></p>
<p class="body">{_escape_html(f['body'])}</p>
</article>"""


def _html_section(repo: dict, findings: list[dict]) -> str:
    listed = "\n".join(_html_finding(f) for f in findings)
    return f"""<h2>{_escape_html(repo['name'])}</h2>
<p>{_escape_html(_scanned(repo))}. Current findings: {len(findings)}.</p>
{listed}"""


def html_report(sections: list[dict], date: str) -> str:
    """`sections` is a list of `{repo, findings}`."""
    body = "\n".join(_html_section(section["repo"], section["findings"]) for section in sections)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>OpenCAnt report</title>
<style>
body {{ font: 16px/1.5 system-ui, sans-serif; max-width: 60rem; margin: 2rem auto; padding: 0 1rem; }}
article {{ border-top: 1px solid #ccc; }}
.body {{ white-space: pre-wrap; }}
</style>
</head>
<body>
<h1>OpenCAnt report</h1>
<p>Created {_escape_html(date)}</p>
{body}
</body>
</html>
"""
