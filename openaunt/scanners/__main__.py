import os
import sys

# As in openaunt/__main__.py: the working directory can be the repository to scan, and none of its modules may be imported.
sys.path[:] = [p for p in sys.path if os.path.abspath(p) != os.getcwd()]

import argparse  # noqa: E402
import json  # noqa: E402

from ..gitdiff import JS_SPACE, GitError, git  # noqa: E402
from .antipatterns import scan_antipatterns  # noqa: E402
from .complexity import UNSAFE, scan_complexity  # noqa: E402
from .crypto import scan_crypto  # noqa: E402
from .deadcode import scan_deadcode  # noqa: E402
from .dependencies import scan_dependencies  # noqa: E402
from .docstrings import scan_docstrings  # noqa: E402
from .duplicates import scan_duplicates  # noqa: E402
from .iac import scan_iac  # noqa: E402
from .sast import scan_sast  # noqa: E402
from .sbom import build_sbom  # noqa: E402

# What runs without --only. The others have to be asked for.
DEFAULT = ("complexity", "dependencies", "sast", "iac")
SCANNERS = (*DEFAULT, "crypto", "docstrings", "deadcode", "duplicates", "antipattern", "sbom")


def _printable(s: str) -> str:
    # As in cli.py. Findings quote the repository and OSV: keep escape sequences off the terminal.
    return UNSAFE.sub("", s)


def _announce(count: int) -> None:
    print(
        f"Sending the names and versions of {count} packages to OSV.dev to look up known vulnerabilities. Use --offline to skip this.",
        file=sys.stderr,
        flush=True,
    )


def _print_findings(findings: list[dict]) -> None:
    for f in findings:
        print(f"{_printable(f['file'])}:{f['line']}  {f['severity'].upper()}  {f['category']}  {_printable(f['title'])}")
        if "rule" in f:
            # Those about quality have a rule only.
            print("  ".join(["", f["rule"], *([f["cwe"] or "no CWE"] if "cwe" in f else []), *([_printable(f["snippet"])] if "snippet" in f else [])]))
        print("".join(f"  {_printable(line)}\n" for line in f["body"].split("\n")))
    print(f"{len(findings)} finding(s).")


def _packages(root: str) -> dict:
    """The components only: `dependencies` looks up and reports their vulnerabilities, so that nothing was looked up here is no news."""
    bom = build_sbom(root)
    return {"findings": [], **bom, "skipped": [s for s in bom["skipped"] if s["path"] != "OSV.dev"]}


def _scanner_names(text: str) -> list[str]:
    names = text.split(",")
    unknown = [name for name in names if name not in SCANNERS]
    if unknown:
        raise argparse.ArgumentTypeError(f"no such scanner: {', '.join(unknown)} (choose from {', '.join(SCANNERS)})")
    return names


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python -m openaunt.scanners",
        description="Scan a repository for complex functions, vulnerable dependencies, dependency licences, risky code, risky infrastructure files, weak cryptography, "
        "missing documentation, dead code and duplicated code, and list its packages. "
        "This command is temporary, until the scanners are part of the main openaunt command.",
    )
    parser.add_argument("path", help="a folder in a git repository; the whole repository is scanned")
    parser.add_argument("--json", action="store_true", help="print one JSON document: {findings, skipped, errors}, with components from sbom and assets from crypto")
    parser.add_argument("--offline", action="store_true", help="do not look up known vulnerabilities at OSV.dev")
    parser.add_argument("--only", type=_scanner_names, default=DEFAULT, metavar="NAME[,NAME]", help=f"run only these scanners: {', '.join(SCANNERS)}. Without it: {', '.join(DEFAULT)}")
    args = parser.parse_args()
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        root = git(args.path, "rev-parse", "--show-toplevel").strip(JS_SPACE)
    except (GitError, ValueError) as err:
        print(f"not a git repository: {_printable(args.path)}\n{_printable(str(err))}", file=sys.stderr)
        return 2

    scanners = {
        "complexity": scan_complexity,
        "dependencies": lambda root: scan_dependencies(root, offline=args.offline, on_lookup=_announce),
        "sast": scan_sast,
        "iac": scan_iac,
        "crypto": scan_crypto,
        "docstrings": scan_docstrings,
        "deadcode": scan_deadcode,
        "duplicates": scan_duplicates,
        "antipattern": scan_antipatterns,
        "sbom": _packages,
    }
    results = [scanners[name](root) for name in SCANNERS if name in args.only]
    result = {key: [item for r in results for item in r[key]] for key in ("findings", "skipped", "errors")}
    # Two scanners can skip the same file for the same reason.
    result["skipped"] = list({(s["path"], s["reason"]): s for s in result["skipped"]}.values())
    result |= {key: r[key] for r in results for key in ("components", "assets") if key in r}
    result["findings"].sort(key=lambda f: (f["file"], f["line"], f["title"]))
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    for s in result["skipped"]:
        print(f"skipped {_printable(s['path'])}: {_printable(s['reason'])}", file=sys.stderr)
    for e in result["errors"]:
        print(f"error: {_printable(e)}", file=sys.stderr)
    for key, name in {"components": "package(s) in lock files", "assets": "use(s) of cryptography"}.items():
        if key in result:
            print(f"{len(result[key])} {name}; --json lists them", file=sys.stderr)
    _print_findings(result["findings"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
