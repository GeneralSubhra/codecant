import os
import re
import signal
import stat
import sys
import threading
import uuid
from typing import TextIO

from . import legacy
from .gitdiff import FULL_LIMITS, JS_SPACE, collect_changes, git, long_path, repo_root
from .github import post_review, read_context
from .llm import CHAT_EFFORTS, PROVIDERS, Connection, connect
from .review import DEFAULT_EFFORT, DEFAULT_MODEL, EFFORTS, SEVERITIES, anthropic_stage, describe,file_error, review_changes, scan_repository, secret_findings, should_fail, to_json, well_formed
from .sarif import all_errors, to_sarif, unjudged

# The dashboard has its own, and is imported only for `ui`.
DEFAULT_PORT = 4319
USAGE = f"""OpenAunt: Your coding aunt reviews your code and judges everything.

Usage: openaunt [review] [options]
       openaunt scan [path] [--history N] [--lookup | --local] [--fail-on <level>] [--baseline <file>]
                     [--html <file>] [--gitlab <folder>] [--json | --sarif | --sbom | --vex | --openvex | --cbom]
       openaunt image <archive.tar> [--local | --lookup] [--platform <os/arch>] [--fail-on <level>] [--json | --sarif | --sbom]
       openaunt advisories update [--ecosystem <name>] | status [--json]
       openaunt fix <findings.json | -> [--finding <key>] [--max N] [--output <file>] [--json]
       openaunt coverage <report-file> [--repo <path>] [--commit <id>] [--branch <name>]
       openaunt recon <domain> --authorized
       openaunt ui [--port <n>]

Review uncommitted changes in the current git repository.
With ui, start the local dashboard instead (default port {DEFAULT_PORT}, 0 picks a free one).
With scan, run the built-in security checks on tracked files, offline unless --lookup is given.
With advisories, download known vulnerabilities, so that scan --local finds them without any network.
With image, list the packages in a container image that `docker save` wrote to a file, and check them.
With fix, ask the model for the cause, a fix and a regression test of findings, shown as a diff and never applied.
With coverage, store a coverage report, Cobertura XML or LCOV, in the dashboard instead. The repository
must be registered there; by default the current one, its HEAD and its current branch.
With recon, discover a domain's public hosts and assess up to 15 of their front pages. It requires
--authorized, your statement that you own the domain or may assess it.

  --staged            review only what is staged
  --base <branch>     review everything since the merge-base with <branch>
  --full              review every file of the last commit instead of changes, without uncommitted work.
                      Sends up to {FULL_LIMITS['files']} files and {FULL_LIMITS['bytes'] / 1024 / 1024} MB to the provider of the model, which costs accordingly
  --exclude <pattern>  do not review files matching this git glob pathspec; can be repeated
  --security-only     report only security findings
  --secrets-only      only scan added lines for secrets: no model, API key or network.
                      With --full, scan every tracked file as it is on disk
  --json              print one JSON document: {{findings, skipped, errors}}
  --sarif <file>      also write the findings to this file as SARIF 2.1.0
  --fail-on <level>   exit 1 at this severity or above: {', '.join(SEVERITIES)} (default critical)
  --github            post the review to the pull request of the current GitHub Actions run
  --comment-on <level>  with --github, comment inline at this severity or above (default major)
  --provider <name>   where the model is: {', '.join(PROVIDERS)}
                      (default anthropic). The key comes from the environment variable of the provider
  --model <id>        model of that provider (default {DEFAULT_MODEL}, needed for the others)
  --base-url <url>    address of the API, needed for {', '.join(id for id, p in PROVIDERS.items() if not p.address and id != 'anthropic')}
  --effort <level>    {', '.join(EFFORTS)} (default {DEFAULT_EFFORT}). For other providers than
                      anthropic {', '.join(CHAT_EFFORTS)}, sent only when you give it
  --help              show this help

OPENAUNT_PROVIDER, OPENAUNT_MODEL and OPENAUNT_BASE_URL stand in for these options."""

# Of a finding of a scan with a baseline. The last one could not be compared.
STATES = {"new": "NEW", "existing": "EXISTING", "notCompared": "NOT IN THE BASELINE"}
# Of the packages that the local advisory database could not judge.
MAX_SHOWN = 5
SARIF_NOT_WRITTEN = "The SARIF file was not written, because part of the review failed."

FLAGS = ["staged", "full", "security-only", "secrets-only", "json", "github", "help"]
DEFAULTS = {"base": None, "exclude": [], "sarif": None, "fail-on": "critical", "comment-on": "major", "provider": None, "model": None, "base-url": None, "effort": None}


def _parse_args(args: list[str], flags: list[str] = FLAGS, defaults: dict = DEFAULTS) -> tuple[dict, list[str]]:
    """The options and the positional arguments, with the rules and messages of Node's util.parseArgs."""
    # Not argparse: it accepts abbreviated options and words its errors differently.
    values = {**dict.fromkeys(flags, False), **defaults}
    positionals = []
    rest = list(args)
    while rest:
        arg = rest.pop(0)
        if arg == "--":
            positionals += rest
            break
        if arg == "-" or not arg.startswith("-"):
            positionals.append(arg)
            continue
        # From 3 on, so that the name has at least one character.
        name, equals, value = arg[2:3] + arg[3:].partition("=")[0], "=" in arg[3:], arg[3:].partition("=")[2]
        if not arg.startswith("--") or name not in values:
            option = f"--{name}" if arg.startswith("--") else arg[:2]
            raise ValueError(f"Unknown option '{option}'. To specify a positional argument starting with a '-', place it at the end of the command after '--', as in '-- {to_json(option)}")
        if name in flags:
            if equals:
                raise ValueError(f"Option '--{name}' does not take an argument")
            values[name] = True
            continue
        if not equals:
            if not rest:
                raise ValueError(f"Option '--{name} <value>' argument missing")
            value = rest.pop(0)
            if len(value) > 1 and value.startswith("-"):
                raise ValueError(f"Option '--{name}' argument is ambiguous.")
        values[name] = [*values[name], value] if name == "exclude" else value
    return values, positionals


def parse(args: list[str]) -> dict:
    values, positionals = _parse_args(args)
    if len(positionals) > 1 or (positionals and positionals[0] != "review"):
        raise ValueError(f'unknown command "{" ".join(positionals)}", see --help')
    if values["base"] == "":
        raise ValueError("--base needs a branch name")
    if values["base"] and values["staged"]:
        raise ValueError("--staged and --base cannot be used together")
    for flag in ["staged", "base", "github"]:
        if values["full"] and values[flag]:
            raise ValueError(f"--full and --{flag} cannot be used together")
    if values["secrets-only"] and values["github"]:
        raise ValueError("--secrets-only and --github cannot be used together")
    if any(not pattern.strip(JS_SPACE) for pattern in values["exclude"]):
        raise ValueError("--exclude needs a pattern")
    if values["sarif"] is not None and not values["sarif"].strip(JS_SPACE):
        raise ValueError("--sarif needs a file path")
    for flag in ["fail-on", "comment-on"]:
        if values[flag] not in SEVERITIES:
            raise ValueError(f"--{flag} must be one of {', '.join(SEVERITIES)}")
    if values["effort"] not in [None, *EFFORTS, *CHAT_EFFORTS]:
        raise ValueError(f"--effort must be one of {', '.join(EFFORTS)}")
    return values


def _connection(options: dict) -> Connection:
    """The provider and the model from the options and the environment. Raises ValueError. Nothing in a repository counts."""
    env = {flag: (legacy.variable(f"OPENAUNT_{flag.replace('-', '_').upper()}") or "").strip() for flag in ("provider", "model", "base-url")}
    if options["provider"] not in (None, env["provider"] or "anthropic"):
        # They are about another provider, and its address must not get the key of this one.
        env = dict.fromkeys(env, "")
    given = {flag: env[flag] if options[flag] is None else options[flag] for flag in env}
    provider = given["provider"] or "anthropic"
    if provider in PROVIDERS and not given["model"] and not PROVIDERS[provider].default_model:
        raise ValueError(f"--provider {provider} needs --model")
    return connect(provider, given["model"], options["effort"] or "", given["base-url"])


def _printable(s: str) -> str:
    # Findings are model text about an untrusted diff: keep escape sequences off the terminal.
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "", s)


# Batches report progress from their own threads.
_printing = threading.Lock()


def _write(stream: TextIO, text: str | None = None) -> None:
    """Print `text`, if any. When nobody reads `stream` any more the text is lost and the run goes on, as in Node."""
    try:
        if text is not None:
            print(well_formed(text), file=stream)
        stream.flush()
    except OSError:
        # What is still buffered would fail again when Python exits, with exit code 120.
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, stream.fileno())
        os.close(null)


def _out(text: str) -> None:
    with _printing:
        _write(sys.stdout, text)


def _err(text: str) -> None:
    # sys.stderr is looked up under the lock, so that _without_runner_commands can replace it.
    with _printing:
        _write(sys.stderr, text)


def _without_runner_commands(options: dict) -> int:
    """Run the review with the commands of the Actions runner turned off.

    The runner obeys commands such as `::error::` and `##[add-mask]` found in the log, and findings
    can quote them from the pull request.
    """
    stdout = sys.stdout
    token = uuid.uuid4()
    # One stream only: the runner reads stdout and stderr separately, so their order is not fixed.
    sys.stderr = stdout
    _out(f"::stop-commands::{token}")
    notice = None
    try:
        code, notice = _run(options)
    except Exception as err:
        code = _fail(err)
    with _printing:
        _write(stdout, f"::{token}::")
        # After a failure other batches may still be running. They must not print from here on.
        sys.stdout = sys.stderr = open(os.devnull, "w", encoding="utf-8")
        if notice:
            _write(stdout, f"::notice::{notice}")
    return code


def _run(options: dict) -> tuple[int, str | None]:
    """The exit code, and a notice for the Actions run when there is one."""
    base, github, sarif = options["base"], options["github"], options["sarif"]
    ctx = None
    if github:
        ctx = read_context()
        if not ctx:
            raise ValueError("--github needs a pull_request event (GITHUB_EVENT_PATH)")
        if ctx["is_fork"]:
            return 0, "OpenAunt does not review pull requests from forks"
        if ctx["is_dependabot"]:
            return 0, "OpenAunt does not review pull requests from Dependabot, because GitHub gives them no secrets"
        if git(os.getcwd(), "rev-parse", "HEAD").strip() != ctx["sha"]:
            raise ValueError(
                "the checked-out commit is not the pull request head. Use actions/checkout with ref: ${{ github.event.pull_request.head.sha }} and fetch-depth: 0"
            )
        if not base:
            raise ValueError("--github needs --base")
        # Such a token cannot be sent. Without this the review would run, and then fail to be posted.
        if re.search("[^ -~]", ctx["token"] or ""):
            raise ValueError("GITHUB_TOKEN contains a line break or another character that cannot be part of a token. Set it to the token alone")

    # Before any work, because it can be wrong.
    connection = None if options["secrets-only"] else _connection(options)
    full = options["full"]
    scan_all = full and options["secrets-only"]
    if scan_all:
        changes = scan_repository(repo_root(os.getcwd()), options["exclude"])
    else:
        changes = collect_changes(os.getcwd(), staged=options["staged"], base=base, committed=github, full=full, exclude=options["exclude"])
    files, skipped, skipped_more, totals = changes.get("files"), changes["skipped"], changes.get("skippedMore"), changes.get("totals")
    if scan_all:
        result = {"findings": changes["findings"], "errors": []}
        _err("Secrets scan only: the model did not review these files.")
    elif options["secrets-only"]:
        result = {"findings": secret_findings(files), "errors": []}
        _err("Secrets scan only: the model did not review these changes.")
    else:
        if totals:
            # Rounded half up, as JavaScript's toFixed does.
            tenths = (totals["bytes"] * 10 + 512) // 1024
            _err(f"Full review: {totals['files']} file(s), {tenths // 10}.{tenths % 10} KB, to send to {connection.place}, model {connection.model}; {len(skipped)} file(s) skipped")
        if os.environ.get("ANTHROPIC_LOG") == "debug":
            _err("ANTHROPIC_LOG=debug: OpenAunt does not log request bodies, because they hold your code. Logging at the info level instead.")
        try:
            result = review_changes(
                changes,
                base=base,
                committed=github,
                exclude=options["exclude"],
                security_only=options["security-only"],
                model=connection.model,
                effort=connection.effort,
                on_progress=_err,
                make_stage=lambda **stage: anthropic_stage(**stage, client=connection.open()),
            )
        except Exception:
            if sarif:
                _err(SARIF_NOT_WRITTEN)
            raise
    findings, errors = result["findings"], result["errors"]

    for s in skipped:
        _err(f"skipped {s['path']}: {s['reason']}")
    if skipped_more:
        _err(f"skipped {skipped_more} more file(s)")
    for e in errors:
        _err(f"error: {e}")
    if options["json"]:
        more = {"skippedMore": skipped_more} if skipped_more else {}
        _out(to_json({"findings": findings, "skipped": skipped, **more, "errors": errors}, 2))
    elif not files and not scan_all:
        _out("No reviewable files." if full else "No reviewable changes.")
    else:
        _print_findings(findings, errors, "the repository" if scan_all else f"{len(files)} file(s)")
    code = 1 if should_fail(findings, options["fail-on"]) else 2 if errors else 0
    if sarif and errors:
        # Uploading a partial file would close the alerts of the files whose review failed.
        _err(SARIF_NOT_WRITTEN)
    elif sarif:
        # Not raised: the review must still be posted. And written first, in case posting fails.
        try:
            with open(long_path(sarif), "w", encoding="utf-8", newline="\n") as f:
                f.write(to_json(to_sarif(findings), 2))
        except OSError as err:
            code = _fail(RuntimeError(f"cannot write the SARIF file: {file_error(err, sarif)}"))
    if ctx:
        post_review(ctx=ctx, files=files, findings=findings, skipped=skipped, errors=errors, comment_on=options["comment-on"], security_only=options["security-only"])
    return code, None


def _print_findings(findings: list[dict], errors: list[str], where: str) -> None:
    for f in findings:
        _out(f"{_printable(f['file'])}:{f['line']}  {f['severity'].upper()}  {f['category']}  {_printable(f['title'])}")
        _out("".join(f"  {_printable(line)}\n" for line in f["body"].split("\n")))
    count = f"{len(findings)} finding(s) in {where}"
    _out(f"Review incomplete: {len(errors)} error(s), {count}." if errors else f"{count}.")


def _fail(err: Exception) -> int:
    _err(describe(err))
    return 2


def _scan(args: list[str]) -> int:
    """Run the dashboard's security checks without starting the server or calling a model."""
    import argparse

    parser = argparse.ArgumentParser(prog="openaunt scan", allow_abbrev=False,
                                     description="Scan tracked files for secrets, risky code, infrastructure, dependencies, licences and cryptography. Offline by default.")
    parser.add_argument("path", nargs="?", default=".", help="folder in a Git repository (default current directory)")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--lookup", action="store_true", help="send public package names and versions to OSV.dev for vulnerability checks")
    source.add_argument("--local", action="store_true", help="check for vulnerabilities in the database of 'openaunt advisories update', and send nothing")
    parser.add_argument("--lookup-unverified", action="store_true", help="with --lookup, also send names and versions with uncertain registry origin, which may be private")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="critical", help="exit 1 at this severity or higher (default critical)")
    parser.add_argument("--ignore-fixtures", action="store_true", help="report suspected secret fixtures in tests but omit them from the exit threshold")
    parser.add_argument("--history", type=int, metavar="N", help="also scan added lines in the last N first-parent commits for secrets (1-100)")
    parser.add_argument("--baseline", metavar="FILE", help="what an earlier 'openaunt scan --json' printed: say which findings are new. --fail-on then counts all but those that the baseline has")
    parser.add_argument("--html", metavar="FILE", help="also write the findings to this file as a page without scripts, which a browser can print to PDF")
    parser.add_argument("--gitlab", metavar="FOLDER", help="also write the Code Quality, SAST and dependency scanning reports of GitLab to this folder, which must not exist yet")
    output = parser.add_mutually_exclusive_group()
    for flag, description in (("json", "full scanner report"), ("sarif", "SARIF findings"), ("sbom", "CycloneDX software inventory"), ("vex", "CycloneDX software inventory with the decisions in .openaunt-vex.json about its vulnerabilities"), ("openvex", "these decisions as OpenVEX"), ("cbom", "CycloneDX cryptography inventory")):
        output.add_argument("--" + flag, action="store_true", help="print " + description + " as JSON")
    options = parser.parse_args(args)
    if options.lookup_unverified and not options.lookup:
        parser.error("--lookup-unverified requires --lookup")
    is_vex = options.vex or options.openvex
    if is_vex and not (options.lookup or options.local):
        parser.error("--vex and --openvex require --lookup or --local")
    if options.history is not None:
        from .scanners.history import MAX_COMMITS, add_history
        if not 1 <= options.history <= MAX_COMMITS:
            parser.error(f"--history must be between 1 and {MAX_COMMITS}")

    from datetime import datetime, timezone

    from .advisories import Local
    from .baseline import compare, counted, read_baseline
    from .scanners.crypto import to_cbom
    from .scanners.run import scan_everything
    from .scanners.sbom import to_cyclonedx
    from .vex import read_statements, to_openvex, with_analysis

    root = repo_root(options.path)
    # Both before the scan, because they can be wrong.
    baseline = read_baseline(options.baseline) if options.baseline else None
    statements = read_statements(root) if is_vex or options.html else []
    started = datetime.now(timezone.utc)
    local = Local() if options.local else None
    if local:
        _err("Offline scan with the local advisory database. Nothing is sent.")
    elif not options.lookup:
        _err("Offline scan. Known vulnerabilities were not looked up. Use --lookup to query OSV.dev, or --local after 'openaunt advisories update'.")
    if options.lookup_unverified:
        _err("Including packages with uncertain registry origin in OSV.dev queries. Their names may be private.")
    result = scan_everything(root, security_only=True, lookup=options.lookup or options.local, transport=local, lookup_unverified=options.lookup_unverified or options.local, on_progress=_err)
    if local and local.old:
        _err(f"warning: the local data is old: {', '.join(local.old)}. Run: openaunt advisories update")
    result["lookupRequested"] = options.lookup
    result["lookupLocal"] = options.local
    result["lookupUnverified"] = options.lookup_unverified
    if options.history:
        _err(f"Checking up to {options.history} local first-parent commits for secrets.")
        add_history(root, result, options.history)
    findings = result["findings"]
    if baseline:
        compared = compare(result, baseline)
        _err(f"Compared with the baseline: {compared['new']} new, {compared['existing']} existing, {len(compared['fixed'])} fixed, {compared['notCompared']} not in the baseline.")
        for notice in compared["notices"]:
            _err(f"baseline: {_printable(notice)}")
    gated = [f for f in findings if not (options.ignore_fixtures and f.get("fixture") and f.get("kind") == "secrets" and f.get("context") == "test")]
    result["gate"] = {"failOn": options.fail_on, "ignoredFixtures": len(findings) - len(gated), "thresholdReached": should_fail(counted(gated) if baseline else gated, options.fail_on)}
    if len(gated) != len(findings):
        _err(f"Excluded {len(findings) - len(gated)} suspected secret fixture(s) from the exit threshold.")
    for kind, errors in result["errorsByKind"].items():
        for error in errors:
            _err(f"{kind}: {_printable(error)}")
    for kind, skipped in result["skippedByKind"].items():
        _err(f"{kind}: {len(skipped)} skip notices (see --json for details)")
    # Not only counted: without them a package looks as if it had no vulnerability.
    unclear = unjudged(result)
    for reason in unclear[:MAX_SHOWN]:
        _err(f"sca: {_printable(reason)}")
    if len(unclear) > MAX_SHOWN:
        _err(f"sca: and {len(unclear) - MAX_SHOWN} more like these")
    ended = datetime.now(timezone.utc)
    if options.gitlab:
        from .gitlab import gitlab_reports, write_reports

        write_reports(options.gitlab, gitlab_reports(result, started, ended))
    if options.html:
        from .htmlreport import scan_report

        notes = [f"Decision about {s['id']} in {s['package']}: {s['status']}" + (f", {s['justification']}" if "justification" in s else "") + (f". {s['note']}" if "note" in s else "") for s in statements]
        with open(long_path(options.html), "w", encoding="utf-8", newline="\n") as f:
            f.write(well_formed(scan_report(result, os.path.basename(root), f"{ended:%Y-%m-%d %H:%M} UTC", notes)))
    if options.json:
        _out(to_json(result, indent=2))
    elif options.sarif:
        _out(to_json(to_sarif(findings, all_errors(result)), indent=2))
    elif options.sbom or options.cbom or is_vex:
        items = result["assets" if options.cbom else "components"]
        if items is None:
            _err("Inventory unavailable because its scanner failed.")
            return 2
        now = f"{ended:%Y-%m-%dT%H:%M:%SZ}"
        document = to_cbom(items, os.path.basename(root)) if options.cbom else to_cyclonedx(items, os.path.basename(root), timestamp=now if is_vex else None)
        if is_vex:
            document, unused = with_analysis(document, statements)
            for s in unused:
                _err(_printable(f"vex: this scan did not find {s['id']} in {s['package']} {s.get('version', '')}".rstrip()))
        _out(to_json(to_openvex(document, f"Maintainers of {os.path.basename(root)}", now) if options.openvex else document, indent=2))
    else:
        for f in findings:
            _out(_printable(f"{f['file']}:{f['line']}  {f['severity'].upper()}  {f['kind']}  {f['title']}" + (f"  {STATES[f['baseline']]}" if "baseline" in f else "")))
        _out(f"{len(findings)} finding(s).")
    if result["errorsByKind"]:
        return 2
    return int(result["gate"]["thresholdReached"])


def _image(args: list[str]) -> int:
    """`openaunt image`: the packages in a saved container image, and their known vulnerabilities."""
    import argparse

    parser = argparse.ArgumentParser(prog="openaunt image", allow_abbrev=False,
                                     description="List the packages in a container image that was saved to a file. Nothing is pulled or run, and nothing is sent unless --lookup is given.")
    parser.add_argument("file", help="what 'docker save' writes, or an OCI image layout as a tar, also compressed with gzip")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--lookup", action="store_true", help="send the names and versions of the packages of the distribution to OSV.dev for vulnerability checks")
    source.add_argument("--local", action="store_true", help="check for vulnerabilities in the database of 'openaunt advisories update', and send nothing")
    parser.add_argument("--lookup-unverified", action="store_true", help="with --lookup, also send names and versions of Python and npm packages, which may be private")
    parser.add_argument("--platform", metavar="OS/ARCH", help="which image to read when the file has several, as in linux/arm64")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="critical", help="exit 1 at this severity or higher (default critical)")
    output = parser.add_mutually_exclusive_group()
    for flag, description in (("json", "full report"), ("sarif", "SARIF findings"), ("sbom", "CycloneDX software inventory")):
        output.add_argument("--" + flag, action="store_true", help="print " + description + " as JSON")
    options = parser.parse_args(args)
    if options.lookup_unverified and not options.lookup:
        parser.error("--lookup-unverified requires --lookup")

    from .advisories import Local
    from .scanners.dependencies import _fetch
    from .scanners.image import scan_image
    from .scanners.sbom import to_cyclonedx

    local = Local() if options.local else None
    if local:
        _err("Offline check with the local advisory database. Nothing is sent.")
    elif options.lookup:
        _err("Sending the names and versions of the packages to OSV.dev to look up known vulnerabilities.")
    else:
        _err("Inventory only. Known vulnerabilities were not looked up. Use --lookup to query OSV.dev, or --local after 'openaunt advisories update'.")
    try:
        result = scan_image(options.file, platform=options.platform, transport=local or (_fetch if options.lookup else None), lookup_unverified=options.lookup_unverified, on_progress=_err)
    except OSError as err:
        raise ValueError(f"cannot read the image: {file_error(err, options.file)}") from None
    if local and local.old:
        _err(f"warning: the local data is old: {', '.join(local.old)}. Run: openaunt advisories update")
    findings, image, facts = result["findings"], result["image"], result["facts"]
    result = {**result, "lookupRequested": options.lookup, "lookupLocal": options.local, "lookupUnverified": options.lookup_unverified, "gate": {"failOn": options.fail_on, "thresholdReached": should_fail(findings, options.fail_on)}}
    for error in result["errors"]:
        _err(f"error: {_printable(error)}")
    for s in result["skipped"]:
        _err(f"skipped {_printable(s['path'])}: {_printable(s['reason'])}")
    if options.json:
        _out(to_json(result, indent=2))
    elif options.sarif:
        _out(to_json(to_sarif(findings, result["errors"]), indent=2))
    elif options.sbom:
        document = to_cyclonedx(result["components"], image["name"] or image["digest"])
        document["metadata"]["component"]["type"] = "container"
        if result["errors"]:
            document["compositions"].append({"aggregate": "incomplete", "assemblies": [document["metadata"]["component"]["bom-ref"]]})
        _out(to_json(document, indent=2))
    else:
        looked_up = options.lookup or options.local
        for c in [] if looked_up else result["components"]:
            _out(_printable(f"{c['name']} {c['version']}  {c['ecosystem']}  {c['file']}"))
        for f in findings:
            _out(_printable(f"{f['file']}:{f['line']}  {f['severity'].upper()}  {f['title']}  " + (f"fixed in {', '.join(f['fixedVersions'])}" if f["fixedVersions"] else "no fixed version") + (f"  {f['distributionStatus']}" if f.get("distributionStatus") not in (None, "fixed", "unfixed") else "")))
        _out(_printable(f"{image['name'] or image['digest'][:12]} ({image['platform']}), {image['distribution'] or 'unknown distribution'}: {facts['packages']} package(s)")
             + (f", {facts['checkedPackages']} checked, {facts['uncheckedPackages']} not checked. {len(findings)} finding(s)." if looked_up else ". Vulnerabilities were not looked up."))
    if result["errors"]:
        _err("The result is not complete.")
        return 2
    return int(result["gate"]["thresholdReached"])


def _advisories(args: list[str]) -> int:
    """`openaunt advisories`: the database that `scan --local` and `image --local` read."""
    import argparse

    from .advisories import DISTRIBUTIONS, ECOSYSTEMS, ecosystems_of, status, update

    parser = argparse.ArgumentParser(prog="openaunt advisories", allow_abbrev=False, description="Known vulnerabilities on this computer, for scans without a network.")
    commands = parser.add_subparsers(dest="command", required=True)
    updating = commands.add_parser("update", allow_abbrev=False, help="download advisories and data about exploitation, after the first time only what changed")
    updating.add_argument("--ecosystem", action="append", choices=ECOSYSTEMS + DISTRIBUTIONS, help=f"can be repeated (default those of the current repository, or all but {', '.join(DISTRIBUTIONS)}, which are for images. That of Ubuntu is over 1 GB)")
    commands.add_parser("status", allow_abbrev=False, help="show what the database has and how old it is").add_argument("--json", action="store_true", help="print it as JSON")
    options = parser.parse_args(args)
    if options.command == "update":
        chosen = options.ecosystem
        if not chosen:
            try:
                chosen = ecosystems_of(repo_root(os.getcwd()))
            except Exception:
                # Not in a repository.
                chosen = []
        errors = update(list(dict.fromkeys(chosen or ECOSYSTEMS)), _err)
        for error in errors:
            _err(f"error: {_printable(error)}")
        return 2 if errors else 0
    state = status()
    if options.json:
        _out(to_json(state, 2))
        return 0
    for row in state["sources"]:
        _out(f"{row['name']}: {row['records']} records, updated {row['ageDays']} day(s) ago" + (f", as of {row['asOf']}" if row["asOf"] else "") + (f", and {row['unread']} that could not be read" if row["unread"] else ""))
    if not state["sources"]:
        _out("The local advisory database is empty. Run: openaunt advisories update")
    return 0


def _ui(args: list[str]) -> int:
    """`openaunt ui`: serve the dashboard until interrupted."""
    try:
        from .ui import server

        # --help is answered here, with the help of this command and not of `python -m openaunt.ui`.
        if server._parse_port(args) is None:
            _out(USAGE)
            return 0
    except Exception as err:
        return _fail(err)
    return server.main(args)


def _read_report(file: str) -> bytes:
    from .coverage import MAX_REPORT_BYTES

    try:
        info = os.stat(long_path(file))
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{_printable(file)} is not a file")
        if info.st_size > MAX_REPORT_BYTES:
            raise ValueError(f"the report is over {MAX_REPORT_BYTES // 1024 // 1024} MB")
        with open(long_path(file), "rb") as f:
            # It can have grown since. One byte more is enough to be refused.
            return f.read(MAX_REPORT_BYTES + 1)
    except OSError as err:
        raise ValueError(f"cannot read the report: {file_error(err, file)}") from None


def _coverage(args: list[str]) -> int:
    """`openaunt coverage`: store a report where the dashboard finds it. The dashboard need not run."""
    values, positionals = _parse_args(args, ["help"], {"repo": None, "commit": None, "branch": None})
    if values["help"]:
        _out(USAGE)
        return 0
    if len(positionals) != 1:
        raise ValueError("coverage needs one report file, see --help")
    for flag in ["repo", "commit", "branch"]:
        if values[flag] is not None and not values[flag].strip(JS_SPACE):
            raise ValueError(f"--{flag} needs a value")
    from .ui.coverage import take_report
    from .ui.repo import commit_of, root_of
    from .ui.store import Store, data_dir_in_use, patiently

    data = _read_report(positionals[0])
    place = values["repo"] or os.getcwd()
    root = root_of(place)
    if not root:
        raise ValueError(f"{_printable(place)} is not in a git repository")
    store = Store(data_dir_in_use())
    # A running dashboard can be replacing the file at this moment.
    repo = next((r for r in patiently(store.list_repos) if os.path.normcase(r["path"]) == os.path.normcase(root)), None)
    if not repo:
        raise ValueError(f"{_printable(root)} is not registered in the dashboard. Add it there first, with openaunt ui")
    commit = values["commit"] or commit_of(root, "HEAD")
    if not commit:
        raise ValueError("this repository has no commit yet")
    # Empty when HEAD is detached.
    branch = values["branch"] or git(root, "branch", "--show-current").strip(JS_SPACE) or None
    upload, warning = take_report(store, repo, root, data, commit, branch, "command")
    if warning:
        _err(f"warning: {warning}")
    change = "the first upload" if upload["change"] is None else f"{upload['change']:+g} points since the last upload" if upload["change"] else "no change since the last upload"
    _out(f"Coverage {upload['percent']}% ({change}): {upload['covered']} of {upload['lines']} lines, commit {upload['commit'][:12]}")
    return 0


def _recon(args: list[str]) -> int:
    """Discover public domain assets and assess their front pages with explicit authorisation."""
    values, positionals = _parse_args(args, ["help", "authorized"], {})
    if values["help"]:
        _out("Usage: openaunt recon <domain> --authorized\n--authorized confirms that you own the domain or may assess it.\n")
        return 0
    if len(positionals) != 1:
        raise ValueError("recon needs one domain name, see --help")
    from .recon import discover, summarise_recon

    result = discover(positionals[0], values["authorized"])
    _out(to_json({**result, "summary": summarise_recon(result)}))
    return 0


def main() -> int:
    # Python has no stream object when it is started with the descriptor closed.
    sys.stdout = sys.stdout or open(os.devnull, "w")
    sys.stderr = sys.stderr or open(os.devnull, "w")
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", newline="\n", line_buffering=True)
    # Before SIGINT is changed: the dashboard shuts down cleanly on Ctrl+C.
    if sys.argv[1:2] == ["ui"]:
        return _ui(sys.argv[2:])
    # Ctrl+C ends the process at once, also while batches are running, and without a traceback.
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    try:
        return _main()
    finally:
        # The SDK's log also goes to stderr.
        for stream in (sys.stdout, sys.stderr):
            _write(stream)


def _main() -> int:
    try:
        if sys.argv[1:2] == ["scan"]:
            return _scan(sys.argv[2:])
        if sys.argv[1:2] == ["image"]:
            return _image(sys.argv[2:])
        if sys.argv[1:2] == ["advisories"]:
            return _advisories(sys.argv[2:])
        if sys.argv[1:2] == ["fix"]:
            # It imports from this module.
            from .fix import main as fix

            return fix(sys.argv[2:])
        if sys.argv[1:2] == ["coverage"]:
            return _coverage(sys.argv[2:])
        if sys.argv[1:2] == ["recon"]:
            return _recon(sys.argv[2:])
        options = parse(sys.argv[1:])
        if options["help"]:
            _out(USAGE)
            return 0
        if options["github"]:
            return _without_runner_commands(options)
        return _run(options)[0]
    except Exception as err:
        return _fail(err)
