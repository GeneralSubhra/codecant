"""Repository activity and production delivery measurements."""

from collections import Counter
from datetime import datetime, timedelta, timezone
from statistics import median

from ..gitdiff import git
from ..scanners.complexity import clean
from .repo import (HISTORY_RULES, LOG, MAX_NAME, HttpError, _moment, bot_counts, contributor, fetched_at, has_commits,
                   history_of, in_iso, reading_history)

# A median of fewer is not shown, and a rate needs as many deployments over at least this many days.
MIN_SAMPLES = 3
MIN_DAYS = 14
FEW_SAMPLES = f"fewer than {MIN_SAMPLES} samples"
NOT_COVERED = "the imported deployments do not cover this period"
NONE_IMPORTED = "no deployments were imported"
IMPORTED = "imported by the user"
DELIVERY_RULES = {
    "weekly": "Deployments per 7 days, over the part of the period between the first and the last imported deployment. The first one starts that time and is not counted.",
    "failurePercent": "Failed deployments out of all deployments in the period.",
    "leadHours": "From one commit for each deployment, the committedAt of the import, to its deployment. The median.",
    "recoveryHours": "From a failed deployment to its restoredAt in the import. The median.",
}
REVIEW_RULES = [
    "the 12 most recently updated pull requests, with the first 100 reviews of each",
    "the first review is the earliest one by someone other than the author, also when it was dismissed later",
    "without reviews by bots or after the merge",
    "times include that as a draft",
]


@reading_history()
def activity(root, days):
    """Commits by person and day. They end with the last fetch for a copy of a GitHub repository. None when a part of the history is missing."""
    fetched = fetched_at(root)
    end = fetched or datetime.now(timezone.utc)
    start = end.date() - timedelta(days=days - 1)
    people, daily, bots = {}, Counter(), Counter()
    history, log, future = history_of(root), "", 0
    about = {"start": str(start), "end": str(end.date()), "as_of": in_iso(fetched), "history": history, "rules": HISTORY_RULES}
    if not history["complete"]:
        return {**about, **dict.fromkeys(("commits", "active", "people", "bots", "future_dated"))}
    if has_commits(root):
        log = git(root, *LOG, "--no-merges", "--format=%ct%x00%aN%x00%aE", f"--since-as-filter={start}T00:00:00Z", "HEAD", "--")
    for line in log.split("\n"):
        fields = line.split("\0")
        moment = _moment(fields[0]) if len(fields) == 3 else None
        if not moment or moment.date() < start:
            continue
        day = str(min(moment, end).date())
        future += moment > end
        daily[day] += 1
        key, name, is_bot = contributor(*fields[1:])
        if is_bot:
            bots[key] += 1
        else:
            people.setdefault(key, {"id": key, "name": name, "days": Counter()})["days"][day] += 1
    counts = sorted((p["days"].total() for p in people.values()), reverse=True)
    # Equal counts have the same rank, and the next one is as if they had not.
    rows = [{**p, "commits": p["days"].total(), "active": len(p["days"]), "last": max(p["days"]), "rank": counts.index(p["days"].total()) + 1}
            for p in people.values()]
    return {**about, "commits": daily.total(), "active": len(daily), "bots": bot_counts(bots), "future_dated": future,
            "people": sorted(rows, key=lambda p: (-p["commits"], p["name"], p["id"]))}


def _timestamp(value):
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo:
            return dt.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        pass
    raise HttpError(400, "Use ISO 8601 timestamps with a time zone")


def _median(values):
    return median(values) if len(values) >= MIN_SAMPLES else None


def _median_facts(values, source, rule=None):
    return {"source": source, "samples": len(values), "reason": None if len(values) >= MIN_SAMPLES else FEW_SAMPLES, "rule": rule}


def review_metrics(sample):
    """Elapsed hours from creation, including draft time. Count external submitted reviews. `sample` is that of Github.review_sample()."""
    people, rows, cycles, waits = {}, [], [], []
    for pull in sample["pulls"]:
        created = _timestamp(pull["created"])
        merged = _timestamp(pull["merged"]) if pull["merged"] else None
        first, participants = None, set()
        for review in pull["reviews"]:
            if not isinstance(review, dict) or review.get("state") not in ("COMMENTED", "APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
                continue
            user = review.get("user")
            login = user.get("login") if isinstance(user, dict) else None
            login = clean(login, MAX_NAME) if isinstance(login, str) else None
            if not login or login == pull["author"] or user.get("type") == "Bot" or not review.get("submitted_at"):
                continue
            at = _timestamp(review["submitted_at"])
            if at < created or (merged and at > merged):
                continue
            first = min(first, at) if first else at
            person = people.setdefault(login, {"login": login, "reviews": 0, "pulls": 0, "changes": 0})
            person["reviews"] += 1
            person["changes"] += review["state"] == "CHANGES_REQUESTED"
            person["pulls"] += login not in participants
            participants.add(login)
        wait = (first - created).total_seconds() / 3600 if first else None
        cycle = (merged - created).total_seconds() / 3600 if merged and merged >= created else None
        if cycle is not None:
            cycles.append(cycle)
        if wait is not None:
            waits.append(wait)
        rows.append({"number": pull["number"], "title": pull["title"], "author": pull["author"],
                     "status": "merged" if merged else "draft" if pull["draft"] and pull["state"] == "open" else pull["state"],
                     "reviewers": len(participants), "firstHours": wait, "cycleHours": cycle})
    return {"pulls": rows, "reviewers": sorted(people.values(), key=lambda p: (-p["pulls"], p["login"])),
            "medianCycle": _median(cycles), "merged": len(cycles),
            "medianFirst": _median(waits), "reviewed": len(waits),
            "figures": {"medianCycle": _median_facts(cycles, "GitHub"), "medianFirst": _median_facts(waits, "GitHub")},
            "listed": sample["listed"], "partial": sample["partial"], "partialReason": sample["reason"],
            "rules": REVIEW_RULES, "start": min(filter(None, (pull["updatedAt"] for pull in sample["pulls"])), default=None), "sampledAt": sample["sampledAt"]}


def delivery(events, days, imported_at=None):
    """Numbers about the last `days`, as far as the imported deployments reach. What they do not say is None, with the reason in `figures`."""
    if not isinstance(events, list) or len(events) > 4000:
        raise HttpError(400, "Expected up to 4000 production deployments")
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=days)
    seen, dates, lead, recovery = set(), [], [], []
    count = failures = 0
    for row in events:
        if (not isinstance(row, dict) or row.keys() - {"id", "deployedAt", "committedAt", "failed", "restoredAt"}
                or not isinstance(row.get("id"), str) or not 0 < len(row["id"].strip()) <= 100
                or row["id"] in seen or type(row.get("failed")) is not bool):
            raise HttpError(400, "Each deployment needs a unique text id and a boolean failed field")
        seen.add(row["id"])
        deployed = _timestamp(row.get("deployedAt"))
        committed = _timestamp(row["committedAt"]) if row.get("committedAt") is not None else None
        restored = _timestamp(row["restoredAt"]) if row.get("restoredAt") is not None else None
        if deployed > now or (committed and committed > deployed) or (restored and (not row["failed"] or not deployed <= restored <= now)):
            raise HttpError(400, "Check deployment, commit and recovery dates and failure status")
        dates.append(deployed)
        if deployed < start:
            continue
        count += 1
        failures += row["failed"]
        if committed:
            lead.append((deployed - committed).total_seconds() / 3600)
        if restored:
            recovery.append((restored - deployed).total_seconds() / 3600)
    first, last = min(dates, default=None), max(dates, default=None)
    # Without a deployment in the period the import ends before it, so nothing is known about the period.
    covered = (last - max(first, start)) / timedelta(days=1) if count else 0
    reason = None if count >= MIN_SAMPLES and covered >= MIN_DAYS else NOT_COVERED if events else NONE_IMPORTED
    rate = {"source": IMPORTED, "samples": count, "reason": reason}
    # From the first deployment to the last there is one interval less than there are deployments.
    counted = count - (first is not None and first >= start)
    lead_hours, recovery_hours = _median(lead), _median(recovery)
    return {"start": in_iso(start), "end": in_iso(now),
            "span": {"first": in_iso(first), "last": in_iso(last), "count": len(events), "importedAt": imported_at},
            "deployments": count or None, "weekly": None if reason else round(counted * 7 / covered, 2),
            "failurePercent": None if reason else round(100 * failures / count, 2),
            "leadHours": None if lead_hours is None else round(lead_hours, 2), "leadSamples": len(lead),
            "recoveryHours": None if recovery_hours is None else round(recovery_hours, 2), "recoverySamples": len(recovery),
            "failures": failures if count else None, "stored": len(events),
            "figures": {"weekly": {**rate, "rule": DELIVERY_RULES["weekly"]},
                        "failurePercent": {**rate, "rule": DELIVERY_RULES["failurePercent"]},
                        "leadHours": _median_facts(lead, IMPORTED, DELIVERY_RULES["leadHours"]),
                        "recoveryHours": _median_facts(recovery, IMPORTED, DELIVERY_RULES["recoveryHours"])}}
