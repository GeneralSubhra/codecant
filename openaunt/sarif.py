from urllib.parse import quote

from . import __version__

LEVELS = {"critical": "error", "major": "warning", "minor": "note"}


def _uri(file: str) -> str:
    # The characters encodeURIComponent leaves alone.
    return "/".join(quote(part, safe="!~*'()") for part in file.split("/"))


def to_sarif(findings: list[dict]) -> dict:
    """The findings as a SARIF 2.1.0 log, the format GitHub code scanning reads."""
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "OpenAunt",
                        "version": __version__,
                        "rules": [
                            {"id": f"openaunt/{category}", "shortDescription": {"text": f"OpenAunt {category} finding"}}
                            for category in dict.fromkeys(f["category"] for f in findings)
                        ],
                    },
                },
                "results": [
                    {
                        "ruleId": f"openaunt/{f['category']}",
                        "level": LEVELS[f["severity"]],
                        "message": {"text": f"{f['title']}\n\n{f['body']}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": _uri(f["file"])},
                                    # The line comes from the model, and one line number below 1 makes the whole file invalid.
                                    "region": {"startLine": max(1, f["line"])},
                                },
                            },
                        ],
                    }
                    for f in findings
                ],
            },
        ],
    }
