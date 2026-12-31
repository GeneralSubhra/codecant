"""The security score of a repository, from the open security findings of one full scan. Without reading or writing anything.

The letter is that of the assessment reports, by their table and their levels, so that the two never disagree about the same findings. The number is a refinement of it: each
letter has a range, the rule for the letter takes the score to the top of its range, and the findings take away more, down to the bottom of it at most.

There is one exception: a scan that left something out has no A. An assessment says what was left out beside its letter. Every note of a scanner counts as that, except for the few below.
"""

import posixpath
import re
from collections import Counter
from collections.abc import Iterator

from ..assessment import LEVELS, _grade_row, _level, _score
from ..scanners.complexity import clean
from ..scanners.dependencies import NO_LICENCES, _parser, names_dependencies
from ..scanners.run import SECURITY_KINDS, is_security
from ..scanners.supplychain import NOT_CHECKED
from .report import KIND_NAMES
from .scans import _status
from .trends import SUPPRESSED

# The lowest and the highest score of each letter. Only a scan without any open security finding gets the A.
RANGES = {"A": (100, 100), "B": (80, 99), "C": (60, 79), "D": (40, 59), "E": (20, 39), "F": (0, 19)}
# What one open finding takes away within the range, by its level, and what one that is known to be exploited takes away besides.
POINTS = {"Critical": 5, "High": 3, "Medium": 2, "Low": 1}
EXPLOITED_POINTS = 5
# All of these have to have an answer. Else nobody knows what was missed, and a score would say more than the scan does.
CHECKS = (*SECURITY_KINDS, "ai")
# Except these when they were not part of the scan: the review by the model, which needs a key, and the check that scans from before it do not have. The items say so.
OPTIONAL = {"supplychain": "Supply-chain checks were not part of this scan, so nothing is known about them", "ai": "The AI review was not part of this scan"}

# The path in the notes of a look-up, and the one of them that is not about vulnerabilities.
LOOKUPS = ("OSV.dev", "advisories")
NO_EXPLOITATION = "the local data about exploitation could not be read"
# Files that are no gap, whatever the reason. A note that any other file is binary can be about code or settings that were saved in another encoding.
BINARY_FILE = re.compile(
    r"\.(?:png|jpe?g|gif|bmp|ico|icns|webp|avif|heic|tiff?|psd|xcf|woff2?|ttf|otf|eot|zip|gz|tgz|bz2|xz|zst|7z|rar|tar|jar|war|ear|whl|egg|gem|nupkg|mp[34]|m4[av]|ogg|og[av]|opus|wav|flac|aac|webm|mov|avi|mkv"
    r"|exe|dll|so|dylib|a|o|obj|lib|class|pyc|pyo|pyd|wasm|pdf|docx?|xlsx?|pptx?|od[tsp]|mo)",
    re.IGNORECASE,
)
GENERATED = "generated"
# What the format of a lock file cannot say, so that no project could do anything about it. They are named, as the generated files are, and cost nothing.
OF_THE_FORMAT = (NO_LICENCES, "lockfile version 1 records no licences", *dict.fromkeys(NOT_CHECKED.values()))
# How a note starts that is about a part of a lock file. After any other nothing of the file was read.
OF_A_PART = re.compile(r"[0-9]+ |the dependency graph |Yarn package limit |lockfile version 1 ")
MAX_NAMED = 3
MAX_NOTES = 20


def is_unread(kind: str, item: dict) -> bool:
    """Whether a note says that a whole lock file was not read, so that nothing is known about its packages."""
    # Those of other projects in the repository are looked up, and only not listed.
    return kind == "sca" and _parser(item["path"]) is not None and item["reason"] != "vendored" and not OF_A_PART.match(item["reason"])


def is_open_lookup(kind: str, item: dict) -> bool:
    """Whether a note says that some packages have no answer about known vulnerabilities."""
    return kind == "sca" and item["path"] in LOOKUPS and item["reason"] != NO_EXPLOITATION


def unknown_by_exclude(run: dict) -> str | None:
    """Why it is not known what all dependency files have, when `exclude` left some out."""
    exclude = run["options"].get("exclude")
    if not exclude:
        return None
    names = [item["path"] for item in run["skipped"] if item["reason"] == "excluded" and names_dependencies(item["path"])]
    if names:
        return f"`exclude` leaves out {clean(_some(names), 300)}."
    # The list of the files that a scan left out is cut, and is not there when Git could not give it.
    return "it is not known which dependency files `exclude` leaves out." if run.get("skippedMore") or not run.get("totals") else None


def _checked(run: dict) -> Iterator[str]:
    return (kind for kind in CHECKS if kind not in OPTIONAL or _status(run, kind) != "off")


def _notes(run: dict, kind: str) -> list[dict]:
    notes = (run.get("skippedByKind") or {}).get(kind, [])
    if kind != "ai":
        return notes
    # What the model did not get. The patterns of `exclude` have an item of their own.
    more = run.get("skippedMore")
    return [*notes, *(item for item in run["skipped"] if item["reason"] != "excluded" or not run["options"].get("exclude")), *([{"path": "…", "reason": f"{more} more"}] if more else [])]


def _is_cut(kind: str, item: dict) -> bool:
    """Whether a note says that there were too many about the dependencies to keep. One about an unread lock file can be among the rest."""
    return kind == "sca" and item["path"] == "…"


def _is_partial(kind: str, item: dict) -> bool:
    """Whether a note is about one package or a part of the files. That costs the best grade, and not the score."""
    if item["path"] in LOOKUPS:
        return not is_open_lookup(kind, item) or " could not be judged" in item["reason"]
    return not is_unread(kind, item) and not _is_cut(kind, item) and not BINARY_FILE.fullmatch(posixpath.splitext(item["path"])[1])


def _not_checked(run: dict) -> tuple[list[str], list[str]]:
    """What the scan left out, as sentences: the gaps, and what is only named."""
    places: dict[str, dict[str, None]] = {}
    ignored: Counter[str] = Counter()
    for kind in _checked(run):
        for item in filter(lambda item: _is_partial(kind, item), _notes(run, kind)):
            if said := SUPPRESSED.fullmatch(item["reason"]):
                ignored[item["path"]] += int(said[1])
                continue
            # Two of the paths are not of a file, and say nothing without the kind.
            name = {"…": "more notes of", "findings": "findings of"}.get(item["path"])
            places.setdefault(item["reason"], {})[f"{name} {KIND_NAMES.get(kind, kind)}" if name else item["path"]] = None
    said = []
    if exclude := run["options"].get("exclude"):
        said.append(f"the files that `exclude` names: {_some(exclude)}")
    generated = list(places.pop(GENERATED, {}))
    named = [f"{len(generated)} generated or minified file{'' if len(generated) == 1 else 's'}: {_some(generated)}"] if generated else []
    named += [f"{_some(list(places.pop(reason)))}: {reason}" for reason in OF_THE_FORMAT if reason in places]
    said += [f"{_some(list(files))}: {reason}" for reason, files in places.items()]
    more = len(said) - MAX_NOTES
    gaps = [*said[:MAX_NOTES], *([f"{more} more, which the scan report lists"] if more > 0 else [])]
    gaps, named = ([f"not checked: {clean(text, 300)}" for text in texts] for texts in (gaps, named))
    if number := ignored.total():
        # The decision of the owner, as a dismissed finding is.
        named.append(clean(f"{number} finding{'' if number == 1 else 's'} left out by an openaunt:ignore comment: {_some(list(ignored))}", 300))
    return gaps, named


def _some(names: list[str]) -> str:
    more = len(names) - MAX_NAMED
    return ", ".join(names[:MAX_NAMED]) + (f" and {more} more" if more > 0 else "")


def _missing(run: dict) -> list[dict]:
    """Why the scan does not have the whole answer: [{kind, why}]. The kind is None for a reason that is about all of it."""
    if run["status"] != "done":
        return [{"kind": None, "why": "The scan did not finish."}]
    found = [{"kind": None, "why": "The scan read only a part of the files."}] if run["options"].get("scope") else []
    for kind in _checked(run):
        errors = (run.get("errorsByKind") or {}).get(kind)
        unread = [f"{item['path']}: {item['reason']}" for item in _notes(run, kind) if is_unread(kind, item)]
        left_out = [item["reason"] for item in _notes(run, kind) if is_open_lookup(kind, item) and not _is_partial(kind, item)]
        cut = [item["reason"] for item in _notes(run, kind) if _is_cut(kind, item)]
        if errors:
            found.append({"kind": kind, "why": f"The scanner reported an error: {clean(errors[0], 300)}"})
        elif (status := _status(run, kind)) != "done":
            found.append({"kind": kind, "why": "This was off in the scan." if status == "off" else "The scan has no answer from this scanner."})
        elif unread:
            found.append({"kind": kind, "why": f"{'A lock file' if len(unread) == 1 else f'{len(unread)} lock files'} could not be read: {clean(unread[0], 300)}"})
        elif cut:
            found.append({"kind": kind, "why": f"Too many notes about dependency files to keep: {cut[0]}, and a lock file that could not be read can be among them."})
        elif left_out:
            found.append({"kind": kind, "why": f"The lookup is not complete: {clean(left_out[0], 300)}"})
    return found


def security_score(run: dict, findings: list[dict]) -> dict:
    """{score, grade, items: [{reason, points}], missing}. `findings` are the open ones of the scan. The score is 100 without the points of all items. When something is missing both are None, and the items are what was found so far.
    What was not checked is among the items. Without a finding the first gap takes the score to 99 and the grade to B, and else they have no points, as the grade is lower anyway."""
    mine = [f for f in findings if is_security(f)]
    entries = [{"severity": _level(f["severity"], _score(f))} for f in mine]
    grade, _, _, rule = _grade_row(entries)
    lowest, highest = RANGES[grade]
    levels = Counter(entry["severity"] for entry in entries)
    taken = [(f"{levels[level]} open {level} finding{'' if levels[level] == 1 else 's'}", levels[level] * POINTS[level]) for level in LEVELS if levels[level]]
    if exploited := sum(bool((f.get("exploit") or {}).get("kev")) for f in mine):
        taken.append((f"{exploited} finding{'' if exploited == 1 else 's'} known to be exploited", exploited * EXPLOITED_POINTS))
    items = [{"reason": f"Grade {grade}, because {rule.replace(' or unverified', '')}", "points": 100 - highest}] if mine else []
    score = highest
    for reason, points in taken:
        counted = min(points, score - lowest)
        items.append({"reason": reason if counted == points else f"{reason}, which would be {points} points, but {lowest} is the lowest score with the grade {grade}", "points": counted})
        score -= counted
    gaps, named = _not_checked(run)
    if gaps and grade == "A":
        grade, score = "B", RANGES["B"][1]
    items += [{"reason": reason, "points": 100 - score if not mine and not number else 0} for number, reason in enumerate([*gaps, *named])]
    if run["status"] == "done":
        items += [{"reason": reason, "points": 0} for kind, reason in OPTIONAL.items() if _status(run, kind) == "off"]
    missing = _missing(run)
    return {"score": None if missing else score, "grade": None if missing else grade, "items": items, "missing": missing}
