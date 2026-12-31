"""What the stored full scans of a repository say when they are compared, and the numbers of the quality checks of all repositories. Without reading or writing anything.

A finding is one key, however many places of a scan have it. Where a scan does not answer for a finding, nothing is concluded from its absence: see _silent().
"""

import re
from collections import Counter
from collections.abc import Callable, Iterable

from ..scanners.run import CREDENTIAL, KINDS, OWNERS
from . import scans

# The options of a scan without which some findings cannot be there.
OPTIONS = ("scanOsvLookup", "scanResolveUnpinned", "scanAiReview")
# What happens to findings between two scans. starting are those that no earlier scan could have reported: nobody knows how old they are. The names of
# OPTIONS are for those of which the reason is that this option was off in all earlier scans.
# rerated is by how many more a severity has because it changed, so that it is 0 for all severities together.
# reclassified is by how many more are open because a scan says otherwise than the one before whether they are in test code, where they do not count as open: below 0 when more moved there.
CHANGES = ("starting", *OPTIONS, "new", "reappeared", "fixed", "noLongerReported", "setAside", "rerated", "reclassified")
# What there is after a scan. unconfirmed are those of the open ones that this scan could not examine again.
STANDING = ("open", "unconfirmed")
# A model that does not report a finding again has not shown that it is gone.
BY_MODEL = ("ai", "pentest")
MIN_SCANS = 2
FIXED_ON_PAGE = 50
# Where a scan says that something was left out, the names that stand for the whole repository and not for a file.
WHOLE = ("…", "findings", "duplicated blocks", "OSV.dev", "advisories")
# The notes about a file that was read, where only other entries or other facts are not known. After any other note the file counts as not read.
# ponytail: known by their words, as a scan stores nothing else. A scanner that gets a new note of this sort needs it here, and until then fewer findings count as fixed.
READ = re.compile(
    r"the dependency graph .*|.* for private names|[0-9]+ unknown id\(s\) in a suppression comment, .*"
    r"|[0-9]+ entries (?:without a valid name and exact version were not checked|are not from the public registry, .*)"
    r"|[0-9]+ requirement\(s\) (?:not pinned with == were not checked|were not resolved, .*|in the tables of Poetry were not resolved, .*)",
    re.DOTALL,
)
# Those of them after which a version that no file has, but the package index gave, can be missing.
UNRESOLVED = re.compile(r"[0-9]+ requirement\(s\) .*", re.DOTALL)
LIMITED = re.compile(r"[0-9]+ more (\S+) finding\(s\) not listed, because the limit is [0-9,]+ for each rule in a file")
SUPPRESSED = re.compile(r"([0-9]+) finding\(s\) suppressed by an ignore comment")
# How the text of a secret starts that is in the newest commit. The scan of the files has another one.
COMMITTED = "This line adds a secret"
# What makes two versions of a package have the same finding.
SAME_PACKAGE = {"sca": "advisory", "licence": "licence"}

QUALITY_KINDS = ("complexity", "duplicates", "deadcode", "docstrings", "antipattern")
# What the findings of a kind are counted by for the list of its places, as on the page of that kind.
PLACES_BY = {"complexity": "file", "duplicates": "file", "deadcode": "rule", "docstrings": "file", "antipattern": "rule"}
MAX_PLACES = 5
MAX_REPOSITORIES = 100


def _time_of(run: dict) -> str:
    """When a run was, as on every page: when it finished."""
    return run["finishedAt"] or run["startedAt"]


def _left_out(run: dict, kind: str) -> list[dict]:
    skipped = run.get("skippedByKind") or {}
    items = skipped.get(kind, [])
    if kind == "licence":
        # One scanner reads the packages and their licences.
        items = [*items, *(item for item in skipped.get("sca", []) if item["path"] not in ("OSV.dev", "advisories", "findings"))]
    return items


def unanswered(run: dict) -> set[str]:
    """The kinds about which this scan does not say everything: turned off, failed, with an error, or with more findings than it keeps."""
    errors = run.get("errorsByKind") or {}

    def is_whole(kind: str) -> bool:
        if scans._status(run, kind) != "done" or errors.get(kind) or (kind == "licence" and errors.get("sca")):
            return False
        return not any(item["path"] in WHOLE or item["reason"].endswith("for the repository") for item in _left_out(run, kind))

    return {kind for kind in KINDS if not is_whole(kind)}


def _weakness(finding: dict) -> tuple:
    return finding["file"], "CWE-798" if finding["kind"] == "secrets" or finding.get("cwe") in CREDENTIAL else finding.get("cwe")


def _suppressed(run: dict, kind: str) -> dict[str, int]:
    """How many findings of a kind the comments in a file suppress, by file."""
    return {item["path"]: int(said[1]) for item in _left_out(run, kind) if (said := SUPPRESSED.fullmatch(item["reason"]))}


def _is_on(run: dict, option: str) -> bool:
    # Earlier versions had no such option for the last two, and always did that.
    return run["options"].get(option, option != "scanResolveUnpinned") is not False


def _silent(run: dict) -> Callable[[dict], bool]:
    """Whether this scan has no answer about a finding that it does not report: its kind was not looked for in full, one of the files that it is about was not
    read, what the scan left out of a file can be this finding, or, in a scan that `is_later` than the one that reported it, another kind has the same weakness."""
    kinds = unanswered(run)
    unread, limited, unresolved = ({kind: set() for kind in KINDS} for _ in range(3))
    for kind in KINDS:
        for item in _left_out(run, kind):
            if limit := LIMITED.fullmatch(item["reason"]):
                limited[kind].add((item["path"], limit[1]))
            elif not SUPPRESSED.fullmatch(item["reason"]) and not READ.fullmatch(item["reason"]):
                unread[kind].add(item["path"])
            elif UNRESOLVED.fullmatch(item["reason"]):
                unresolved[kind].add(item["path"])
    suppressed = {kind: _suppressed(run, kind) for kind in KINDS}
    exclude = run["options"].get("exclude") or []
    in_scope = scans.path_filter([], exclude)
    owned: dict[tuple, set[str]] = {}
    for f in run["findings"]:
        if f["kind"] in OWNERS and _weakness(f)[1]:
            owned.setdefault(_weakness(f), set()).add(f["kind"])

    def is_silent(finding: dict, is_later: bool = False) -> bool:
        kind = finding["kind"]
        if not all(_is_on(run, option) for option in finding["needs"]):
            return True
        # The licences of some Python packages were not read, and the note does not name all of them.
        if kind == "licence" and "scanResolveUnpinned" in finding["needs"] and "Python dependencies" in unread[kind]:
            return True
        if kind in kinds or any(file in unread[kind] or not in_scope(file) for file in finding["files"] | finding["copies"]):
            return True
        if finding["moreCopies"] and (unread[kind] or exclude):
            return True
        if any((file, finding["rule"]) in limited[kind] or suppressed[kind].get(file, 0) > finding["suppressed"].get(file, 0) for file in finding["files"]):
            return True
        if (finding["resolved"] and finding["files"] & unresolved[kind]) or (finding["committed"] and "ai" in kinds):
            return True
        return is_later and kind in OWNERS and bool(owned.get(_weakness(finding), set()) - {kind})

    return is_silent


def _needs(finding: dict) -> list[str]:
    """Those of OPTIONS that a finding needs. The lock files of Python packages record no licences, so these are only read with the versions."""
    kind = finding["kind"]
    is_resolved = kind in SAME_PACKAGE and ("resolved" in finding or (kind == "licence" and finding.get("ecosystem") == "PyPI"))
    needed = {"scanOsvLookup": kind == "sca", "scanResolveUnpinned": is_resolved, "scanAiReview": kind == "ai"}
    return [option for option in OPTIONS if needed[option]]


def _findings(run: dict) -> dict[str, dict]:
    """What is remembered of each finding of a scan, by key. The findings are in the order of their severity, so the first of a key is the worst."""
    found: dict[str, dict] = {}
    suppressed = {kind: _suppressed(run, kind) for kind in KINDS}
    for f in run["findings"]:
        if f["key"] in found:
            found[f["key"]]["files"].add(f["file"])
            # A secret counts as open when one of its lines does.
            found[f["key"]]["inTestCode"] = found[f["key"]]["inTestCode"] and scans.in_test_code(f)
        else:
            block = scans.measures_of(f) if f["kind"] == "duplicates" else None
            found[f["key"]] = {
                "key": f["key"], "title": f["title"], "kind": f["kind"], "severity": scans.shown_severity(f), "file": f["file"], "line": f["line"],
                "cwe": f.get("cwe"), "rule": f.get("rule"), "files": {f["file"]}, "last": {"runId": run["id"], "at": _time_of(run)}, "needs": _needs(f),
                # The other files that a block is in, and whether the scan names only some of them.
                "copies": {place["file"] for place in block["places"]} if block else set(),
                "moreCopies": f["kind"] == "duplicates" and not (block and block["copies"] == len(block["places"])),
                "inTestCode": scans.in_test_code(f), "suppressed": suppressed[f["kind"]], "resolved": "resolved" in f, "committed": f["kind"] == "secrets" and f["body"].startswith(COMMITTED),
                "same": (f["kind"], f.get("ecosystem"), f.get("package"), f.get(SAME_PACKAGE[f["kind"]])) if f["kind"] in SAME_PACKAGE else None,
            }  # fmt: skip
    return found


def _former(finding: dict, left: list[dict]) -> dict | None:
    """Of the open findings about the same package that are not reported any more, one that was in the same file: it was about another version."""
    return next((other for other in left if other["files"] & finding["files"]), None)


def history(runs: Iterable[dict], states: dict, since: dict | None = None) -> tuple[list[dict], list[dict]]:
    """The steps of one repository, one for each of its finished full scans, `runs`, the oldest first, and the findings that were fixed on the way.

    A step is {runId, at, branch, notAnswered, changes, after}: `changes` counts (one of CHANGES, kind, severity) and `after` (one of STANDING, kind, severity).
    After each step the open findings are those before it, with the ones that are starting, new, reappeared, rerated or reclassified and without the others in CHANGES.
    With `since`, that gets the time from which on each finding that is open at the end was, by key. Another version of a package with the same advisory is no new finding.
    """
    known: dict[str, dict] = {}
    # What each known finding is after the scans so far: open, test (in test code, which does not count as open), aside or gone.
    now: dict[str, str] = {}
    # The _silent() of each scan so far.
    earlier: list[Callable[[dict], bool]] = []
    # The options that were on in any of them.
    tried: set[str] = set()
    steps, fixed, last_fix = [], [], {}
    for run in runs:
        here, is_silent, lacking = _findings(run), _silent(run), unanswered(run)
        place = {"runId": run["id"], "at": _time_of(run)}
        changes: Counter = Counter()
        left: dict[tuple, list[dict]] = {}
        for key, state in now.items():
            if state == "open" and key not in here and known[key]["same"]:
                left.setdefault(known[key]["same"], []).append(known[key])

        def is_decided(key: str) -> bool:
            # A decision without a date is from before all scans.
            return key in states and (states[key].get("at") or "") < run["startedAt"]

        def note(change: str, finding: dict) -> None:
            changes[change, finding["kind"], finding["severity"]] += 1

        for key, finding in here.items():
            before, former = now.get(key), known.get(key)
            if before != "open" and (other := _former(finding, left.get(finding["same"], []))):
                left[finding["same"]].remove(other)
                now[other["key"]] = "gone"
                before, former = "open", other
            known[key] = finding
            if before == "open" and former["severity"] != finding["severity"]:
                changes["rerated", finding["kind"], former["severity"]] -= 1
                note("rerated", finding)
            if is_decided(key):
                if before == "open":
                    note("setAside", finding)
                now[key] = "aside"
                continue
            if finding["inTestCode"]:
                changes["reclassified", finding["kind"], finding["severity"]] -= before == "open"
                now[key] = "test"
                continue
            now[key] = "open"
            finding["since"] = former["since"] if before == "open" else place["at"]
            if before == "test":
                note("reclassified", finding)
            elif before == "gone":
                note("reappeared", finding)
                if key in last_fix:
                    last_fix[key]["returned"] = True
            elif before != "open":
                is_first = all(was_silent(finding) for was_silent in earlier)
                switched_on = next((option for option in finding["needs"] if option not in tried), None) if earlier else None
                note((switched_on or "starting") if is_first else "new", finding)
        for key, state in now.items():
            if state not in ("open", "test") or key in here:
                continue
            finding = known[key]
            if state == "test":
                now[key] = "gone" if not is_silent(finding, is_later=True) else state
            elif is_decided(key):
                note("setAside", finding)
                now[key] = "aside"
            elif not is_silent(finding, is_later=True):
                now[key] = "gone"
                if finding["kind"] in BY_MODEL:
                    note("noLongerReported", finding)
                    continue
                note("fixed", finding)
                last_fix[key] = {**{name: finding[name] for name in ("key", "title", "kind", "severity", "file", "line", "last")}, "gone": place, "returned": False}
                fixed.append(last_fix[key])
        earlier.append(is_silent)
        tried.update(option for option in OPTIONS if _is_on(run, option))
        still_open = {key: (known[key]["kind"], known[key]["severity"]) for key, state in now.items() if state == "open"}
        steps.append(
            {
                **place,
                "branch": run.get("branch"),
                "notAnswered": [kind for kind in KINDS if kind in lacking],
                "changes": changes,
                "after": Counter([*(("open", *about) for about in still_open.values()), *(("unconfirmed", *about) for key, about in still_open.items() if key not in here)]),
            }
        )
    if since is not None:
        since |= {key: known[key]["since"] for key, state in now.items() if state == "open"}
    return steps, fixed


def _merged(counters: Iterable[Counter]) -> Counter:
    """Their sum, with the numbers below 0 that + leaves out."""
    total: Counter = Counter()
    for counter in counters:
        total.update(counter)
    return total


def _numbers(changes: Counter, after: Counter, part: int | None = None, value: str | None = None) -> dict:
    """The counts of CHANGES and of STANDING, and by how much the open ones changed. With `part`, 0 for the kind and 1 for the severity, only of the findings with this `value`."""
    counts = {
        name: sum(n for (change, *about), n in counted.items() if change == name and (part is None or about[part] == value))
        for names, counted in ((CHANGES, changes), (STANDING, after))
        for name in names
    }
    by_option = {option: counts.pop(option) for option in OPTIONS}
    return {**counts, "switchedOn": sum(by_option.values()), "byOption": by_option, "net": counts["new"] + counts["reappeared"] - counts["fixed"] - counts["noLongerReported"] - counts["setAside"]}


def _summed(steps: list[dict], after: Counter | None) -> dict:
    """{totals, byKind, bySeverity} of some steps. `after` is what stands after them, None before the first scan."""
    changes, standing = _merged(step["changes"] for step in steps), after or Counter()
    split = {}
    for name, part, order in (("kind", 0, KINDS), ("severity", 1, scans.SHOWN_SEVERITIES)):
        present = {about[part] for counted in (changes, standing) for (_, *about), n in counted.items() if n}
        split[f"by{name.capitalize()}"] = [{name: value, **_numbers(changes, standing, part, value)} for value in order if value in present]
    return {"totals": {**_numbers(changes, standing), **(dict.fromkeys(STANDING) if after is None else {})}, **split}


def over_time(repos: list[dict], first: str, last: str, kept: int) -> dict:
    """The answer about the scans from the day `first` to the day `last`, in UTC. Each of `repos` is {repoId, repoName, runs, stored, states}: `runs` gives its finished
    full scans of its `branch`, the oldest first, and `stored` how many runs of any kind it has. Reading them fills `seen` with the branches that have scans. All scans are compared, whatever the days, of which `kept` are stored."""
    rows, together, fixed = [], [], []
    standing: dict[str, Counter] = {}
    # Whether any scan is from before the end of the days.
    is_known = False
    for repo in repos:
        place = {"repoId": repo["repoId"], "repoName": repo["repoName"]}
        steps, gone = history(repo["runs"], repo["states"])
        until = [step for step in steps if step["at"][:10] <= last]
        within = [step for step in until if step["at"][:10] >= first]
        row = {
            **place,
            "scans": len(steps),
            "since": steps[0]["at"] if steps else None,
            # Then older ones have been deleted.
            "limited": repo["stored"] >= kept,
            # Only the scans of one branch are compared: what another one does not have is not fixed. `branches` counts those with any.
            "branch": repo.get("branch"),
            "branches": len(repo["seen"]) if "seen" in repo else len({step["branch"] for step in steps}),
            "status": "ok" if len(steps) >= MIN_SCANS else "not_enough_history",
        }
        if len(steps) < MIN_SCANS:
            rows.append({**row, "series": None, "totals": None, "byKind": None, "bySeverity": None})
            continue
        before = [step for step in until if step["at"][:10] < first]
        standing[repo["repoId"]] = before[-1]["after"] if before else Counter()
        series = [{**{key: step[key] for key in ("runId", "at", "notAnswered")}, **_numbers(step["changes"], step["after"])} for step in within]
        rows.append({**row, "series": series, **_summed(within, until[-1]["after"] if until else None)})
        is_known = is_known or bool(until)
        together += [{**place, **step} for step in within]
        fixed += [{**place, **finding} for finding in gone if first <= finding["gone"]["at"][:10] <= last]
    together.sort(key=lambda step: (step["at"], step["runId"]))
    series = []
    for step in together:
        standing[step["repoId"]] = step["after"]
        series.append({**{key: step[key] for key in ("repoId", "repoName", "runId", "at", "notAnswered")}, **_numbers(step["changes"], _merged(standing.values()))})
    overall = _summed(together, _merged(standing.values()) if is_known else None) if standing else {"totals": None, "byKind": None, "bySeverity": None}
    fixed.sort(key=lambda finding: (finding["gone"]["at"], finding["gone"]["runId"]), reverse=True)
    return {"repositories": rows, "overall": {"series": series, **overall}, "fixed": fixed}


def quality(repos: list[dict]) -> dict:
    """The open findings of the quality checks in the newest scan of each repository. Each of `repos` is {repoId, repoName, run|None, states}."""
    rows, places = [], {kind: [] for kind in QUALITY_KINDS}
    for repo in repos:
        run = repo["run"]
        place = {"repoId": repo["repoId"], "repoName": repo["repoName"], "runId": run and run["id"]}
        if not run:
            rows.append({**place, "scannedAt": None, "open": None, "kinds": None})
            continue
        lacking, kinds = unanswered(run), {}
        still_open = [f for f in run["findings"] if not scans.state_of(f, repo["states"])]
        for kind in QUALITY_KINDS:
            if scans._status(run, kind) != "done":
                kinds[kind] = {"answered": False, "partial": False, "open": None, "lines": None}
                continue
            mine = [f for f in still_open if f["kind"] == kind]
            kinds[kind] = {"answered": True, "partial": kind in lacking, "open": len(mine), "lines": scans._duplicated(mine)["lines"] if kind == "duplicates" else None}
            named = {scans.rule_of(f): scans._group_title(scans.rule_of(f), f) for f in mine} if PLACES_BY[kind] == "rule" else {}
            counts = Counter(scans.rule_of(f) if PLACES_BY[kind] == "rule" else f["file"] for f in mine)
            places[kind] += [{**place, "name": name, "title": named.get(name), "count": count} for name, count in counts.items()]
        said = [entry["open"] for entry in kinds.values() if entry["answered"]]
        rows.append({**place, "scannedAt": run["finishedAt"], "open": sum(said) if said else None, "kinds": kinds})
    rows.sort(key=lambda row: (row["open"] is None, -(row["open"] or 0), row["repoName"]))
    totals = []
    for kind in QUALITY_KINDS:
        entries = [row["kinds"][kind] for row in rows if row["kinds"]]
        said = [entry for entry in entries if entry["answered"]]
        found = sorted(places[kind], key=lambda p: (-p["count"], p["repoName"], p["name"]))
        totals.append(
            {
                "kind": kind,
                # None when no scan has looked.
                "open": sum(entry["open"] for entry in said) if said else None,
                "lines": sum(entry["lines"] for entry in said) if said and kind == "duplicates" else None,
                "answered": len(said),
                "notAnswered": len(entries) - len(said),
                "partial": sum(entry["partial"] for entry in said),
                "by": PLACES_BY[kind],
                "top": found[:MAX_PLACES],
                "places": len(found),
            }
        )
    return {
        "kinds": totals,
        "repositories": rows[:MAX_REPOSITORIES],
        "repositoryCount": len(rows),
        "scanned": sum(row["kinds"] is not None for row in rows),
        # Those that the numbers are of: a scan can have no answer about quality at all.
        "covered": sum(row["open"] is not None for row in rows),
        "limits": {"places": MAX_PLACES, "repositories": MAX_REPOSITORIES},
    }
