import os
import re
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import test_ui_github as gh
from opencant import gitdiff
from opencant.gitdiff import git
from opencant.ui.analytics import activity, delivery, review_metrics
from opencant.ui.repo import HttpError, git_info, metrics
from test_gitdiff import write
from test_ui_server import UiTestCase

NOW = datetime.now(timezone.utc)
UNSAFE = "[\x00-\x1f\u202a-\u202e\u2066-\u2069]"
NOT_COVERED = "the imported deployments do not cover this period"


def ago(days):
    return (NOW - timedelta(days=days)).isoformat(timespec="seconds")


def total(result, key):
    return sum(week[key] or 0 for week in result["weeks"])


class HistoryTestCase(UiTestCase):
    def new_repo(self):
        root = self.temp_dir()
        git(root, "init", "--initial-branch=main")
        git(root, "config", "core.autocrlf", "false")
        return root

    def commit(self, root, days, files=None, name="Ann", email="ann@example.com"):
        write(root, files or {"a.js": f"{days}\n"})
        git(root, "add", "-A")
        with mock.patch.dict(os.environ, {"GIT_COMMITTER_DATE": ago(days), "GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email, "GIT_COMMITTER_NAME": "c", "GIT_COMMITTER_EMAIL": "c@example.com"}):
            git(root, "commit", "--allow-empty", "-m", "x")

    def shallow(self, source, depth):
        clone = os.path.join(self.temp_dir(), "clone")
        git(source, "clone", "--quiet", f"--depth={depth}", Path(source).as_uri(), clone)
        return clone


class ShallowTest(HistoryTestCase):
    def setUp(self):
        super().setUp()
        self.root = self.new_repo()
        self.commit(self.root, 300, {"old.txt": "x\n" * 20_000})
        for days, name in [(40, "Ann"), (20, "Bob"), (10, "Bob"), (3, "Ann"), (0, "Ann")]:
            self.commit(self.root, days, name=name, email=f"{name}@example.com")

    def test_a_shallow_clone_gives_no_number_for_any_period(self):
        # One with an old date at the tip, which says nothing about the dates of what is missing.
        old = self.new_repo()
        for days in range(10, 0, -1):
            self.commit(old, days)
        self.commit(old, 9000)
        for source, depth in [(old, 1), (self.root, 1), (self.root, 4)]:
            clone = self.shallow(source, depth)
            result = metrics(clone, 4)
            for key in ("commits", "added", "removed", "authors"):
                self.assertEqual({week[key] for week in result["weeks"]}, {None})
            self.assertEqual({tag["count"] for tag in result["tags"]}, {None})
            self.assertEqual([result[key] for key in ("topFiles", "fileCount", "bots", "future_dated")], [None] * 4)
            self.assertEqual(result["history"], {"complete": False, "reason": "shallow", "commits": depth})
            for days in (1, 28):
                shown = activity(clone, days)
                self.assertEqual([shown[key] for key in ("commits", "active", "people", "bots", "future_dated")], [None] * 5)
                self.assertEqual(shown["history"], result["history"])

    def test_a_whole_history_says_so(self):
        self.assertEqual(metrics(self.root, 12)["history"], {"complete": True})
        self.assertEqual((activity(self.root, 28)["history"], activity(self.root, 28)["commits"]), ({"complete": True}, 4))


class RulesTest(HistoryTestCase):
    def test_a_commit_with_an_old_date_does_not_end_the_history(self):
        root = self.new_repo()
        for days in range(10, 0, -1):
            self.commit(root, days)
        self.commit(root, 9000)
        self.assertEqual((total(metrics(root, 4), "commits"), activity(root, 28)["commits"]), (10, 10))

    def test_both_count_merges_people_and_future_dates_by_the_same_rules(self):
        root = self.new_repo()
        self.commit(root, 5)
        git(root, "checkout", "--quiet", "-b", "side")
        self.commit(root, 4, {"b.js": "1\n"})
        git(root, "checkout", "--quiet", "main")
        self.commit(root, -400, {"c.js": "1\n"})
        git(root, "-c", "user.name=Merger", "-c", "user.email=m@example.com", "merge", "--quiet", "--no-ff", "-m", "m", "side")
        insights, shown = metrics(root, 12), activity(root, 28)
        self.assertEqual((total(insights, "commits"), shown["commits"]), (3, 3))
        self.assertEqual((max(week["authors"] for week in insights["weeks"]), [p["name"] for p in shown["people"]]), (1, ["Ann"]))
        self.assertGreaterEqual(insights["weeks"][-1]["commits"], 1)
        self.assertEqual((insights["future_dated"], shown["future_dated"], shown["people"][0]["last"]), (1, 1, shown["end"]))
        self.assertEqual(insights["rules"], shown["rules"])
        self.assertRegex(" ".join(shown["rules"]), "(?i)committer.*merge commits")

    def test_a_damaged_branch_or_a_timeout_is_an_error_and_a_new_repository_is_empty(self):
        root = self.new_repo()
        self.assertEqual((activity(root, 28)["commits"], total(metrics(root, 4), "commits")), (0, 0))
        self.commit(root, 1)
        for measure in (lambda: activity(root, 28), lambda: metrics(root, 4)):
            with mock.patch.object(gitdiff, "TIMEOUT", 0), self.assertRaises(HttpError) as raised:
                measure()
            self.assertEqual(raised.exception.status, 504)
        for damaged in ("garbage\n", "", "1" * 40 + "\n"):
            write(root, {".git/refs/heads/main": damaged})
            for measure in (lambda: activity(root, 28), lambda: metrics(root, 4)):
                with self.assertRaises(HttpError) as raised:
                    measure()
                self.assertRegex(str(raised.exception), "could not read the history")
                self.assertNotIn(os.path.basename(root), str(raised.exception))

    def test_names_are_clean_and_capped_and_show_no_address(self):
        root = self.new_repo()
        self.commit(root, 1, name="jane@corp.example", email="jane@corp.example")
        self.commit(root, 1, {"a\u202eb.js": "1\n" * 5}, name="x\u202ey\x07" + "z" * 5000, email="x@example.com")
        names = [p["name"] for p in activity(root, 28)["people"]]
        self.assertIn("jane", names)
        self.assertLessEqual(max(map(len, names)), 100)
        self.assertNotRegex("".join(names), UNSAFE + "|@")
        self.assertNotRegex("".join(f["path"] for f in metrics(root, 4)["topFiles"]), UNSAFE)
        git(root, "checkout", "--quiet", "-b", "b\u202ed")
        self.assertNotRegex(git_info(root)["branch"], UNSAFE)

    def test_equal_counts_share_a_rank_and_bots_are_counted_apart(self):
        root = self.new_repo()
        for name, count in [("Cleo", 1), ("Bob", 1), ("Ann", 2), ("Dan", 0), ("dependabot[bot]", 3)]:
            for i in range(count):
                self.commit(root, 1, {f"{name[:3]}.js": f"{i}\n"}, name=name, email=f"{name[:3]}@example.com")
        self.commit(root, 2, {"z.js": "1\n"}, name="Bob", email="Bob@example.com")
        shown = activity(root, 28)
        self.assertEqual([p["name"] for p in shown["people"]], ["Ann", "Bob", "Cleo"])
        self.assertEqual([(p["name"], p["commits"], p["rank"]) for p in shown["people"]], [("Ann", 2, 1), ("Bob", 2, 1), ("Cleo", 1, 3)])
        self.assertEqual((shown["bots"], shown["commits"]), ({"accounts": 1, "commits": 3}, 8))
        insights = metrics(root, 4)
        self.assertEqual((insights["bots"], max(week["authors"] for week in insights["weeks"])), ({"accounts": 1, "commits": 3}, 3))

    def test_names_are_read_in_utf_8(self):
        root = self.new_repo()
        self.commit(root, 1, name="José 张伟")
        git(root, "config", "i18n.logOutputEncoding", "gbk")
        self.assertEqual([p["name"] for p in activity(root, 28)["people"]], ["José 张伟"])

    def test_the_configuration_of_a_repository_names_no_file(self):
        root, outside = self.new_repo(), self.temp_dir()
        write(outside, {"map": "Mallory <m@example.com> <ann@example.com>\n", "order": "b.js\n"})
        self.commit(root, 1)
        for key, value in {"mailmap.file": "map", "diff.orderFile": "missing", "core.attributesFile": "map"}.items():
            git(root, "config", key, os.path.join(outside, value).replace("\\", "/"))
        self.assertEqual([p["name"] for p in activity(root, 28)["people"]], ["Ann"])
        self.assertEqual(total(metrics(root, 4), "commits"), 1)
        # The file in the repository itself still joins the addresses of one person.
        write(root, {".mailmap": "Ann Two <a@example.com> <ann@example.com>\n"})
        self.assertEqual([p["name"] for p in activity(root, 28)["people"]], ["Ann Two"])

    def test_the_weeks_have_a_start_and_an_end(self):
        result = metrics(self.new_repo(), 4)
        self.assertEqual((result["start"], result["end"]), (result["weeks"][0]["start"], str(datetime.now(timezone.utc).date())))

    def test_the_number_of_changed_files_is_beside_the_first_ten(self):
        root = self.new_repo()
        self.commit(root, 1, {f"{i}.js": "1\n" for i in range(12)})
        result = metrics(root, 4)
        self.assertEqual((len(result["topFiles"]), result["fileCount"]), (10, 12))


class CopyAgeTest(gh.GithubTestCase):
    def test_a_copy_is_measured_up_to_its_last_fetch(self):
        origin = gh.Origin(self)
        origin.commit({"a.js": "one\n"})
        d = self.repositories(bare=origin.bare)
        repo = d.open()
        d.run(repo, {"kind": "secrets"})
        noted = Path(d.copy(repo), ".git", "opencant-fetched")
        fetched = noted.read_text() if noted.exists() else None

        # As if that was three weeks ago.
        then = datetime.now(timezone.utc) - timedelta(days=21)
        write(d.copy(repo), {".git/opencant-fetched": then.isoformat()})
        shown = activity(d.copy(repo), 7)
        self.assertEqual((shown["end"], shown["start"]), (str(then.date()), str(then.date() - timedelta(days=6))))
        self.assertLess(abs(datetime.fromisoformat(fetched) - datetime.now(timezone.utc)), timedelta(minutes=2))
        self.assertEqual(datetime.fromisoformat(shown["as_of"]), then.replace(microsecond=then.microsecond // 1000 * 1000))
        insights = d.get(f"/repos/{repo['id']}/metrics?weeks=4")
        self.assertEqual(insights["as_of"], shown["as_of"])
        self.assertLessEqual(insights["weeks"][-1]["start"], str(then.date()))
        self.assertEqual(insights["tags"][-1]["month"], str(then.date())[:7])

        # A copy from before this was noted: the time of git's own record, or an error.
        os.remove(os.path.join(d.copy(repo), ".git", "opencant-fetched"))
        record = os.path.join(d.copy(repo), ".git", "FETCH_HEAD")
        os.utime(record, (then.timestamp(), then.timestamp()))
        self.assertEqual(activity(d.copy(repo), 7)["end"], str(then.date()))
        write(d.copy(repo), {".git/FETCH_HEAD": ""})
        self.assertRaisesRegex(HttpError, "not known", activity, d.copy(repo), 7)
        d.run(repo, {"kind": "secrets"})
        self.assertGreaterEqual(activity(d.copy(repo), 7)["as_of"], fetched)

    def test_a_local_repository_has_no_such_date(self):
        root = self.temp_repo()
        self.assertEqual((activity(root, 7)["as_of"], metrics(root, 4)["as_of"]), (None, None))


def deployment(id, days, **more):
    return {"id": str(id), "deployedAt": ago(days), "failed": False, **more}


class DeliveryTest(unittest.TestCase):
    def test_a_rate_needs_an_import_that_covers_the_period(self):
        for events, days in [([deployment(i, i + 0.1) for i in range(5)], 365), ([deployment(1, 60)], 28), ([deployment(1, 27), deployment(2, 1)], 28)]:
            result = delivery(events, days)
            self.assertEqual((result["weekly"], result["failurePercent"]), (None, None))
            self.assertEqual({result["figures"][key]["reason"] for key in ("weekly", "failurePercent")}, {NOT_COVERED})
        # Nothing is known about the period of the second one, so not that there were none.
        self.assertIsNone(delivery([deployment(1, 60)], 28)["deployments"])
        self.assertEqual(delivery([], 28)["figures"]["weekly"]["reason"], "no deployments were imported")

    def test_a_rate_is_over_the_part_of_the_period_that_the_import_covers(self):
        events = [deployment(i, days, failed=days == 10) for i, days in enumerate((100, 30, 20, 10))]
        result = delivery(events, 90)
        self.assertEqual((result["weekly"], result["deployments"], result["failurePercent"]), (round(3 * 7 / 80, 2), 3, 33.33))
        self.assertEqual(result["span"], {"first": result["span"]["first"], "last": result["span"]["last"], "count": 4, "importedAt": None})
        self.assertEqual([datetime.fromisoformat(result["span"][key]).date() for key in ("first", "last")], [(NOW - timedelta(days=days)).date() for days in (100, 10)])
        self.assertEqual({figure["source"] for figure in result["figures"].values()}, {"imported by the user"})
        self.assertRegex(result["figures"]["leadHours"]["rule"], "one commit")
        self.assertEqual(delivery(events, 90, "2026-12-31T00:00:00Z")["span"]["importedAt"], "2026-12-31T00:00:00Z")

    def test_a_regular_rhythm_has_its_own_rate(self):
        for count in (3, 4, 12):
            self.assertEqual(delivery([deployment(i, 7 * i + 1) for i in range(count)], 90)["weekly"], 1)
        # The first deployment starts the time that is covered, and is not in it.
        self.assertEqual(delivery([deployment(i, 7 * i + 1) for i in range(20)], 90)["weekly"], round(13 * 7 / 89, 2))

    def test_a_median_needs_three_samples(self):
        for count, lead in [(2, None), (3, 24)]:
            events = [deployment(i, i + 1, committedAt=ago(i + 2), failed=True, restoredAt=ago(i)) for i in range(count)]
            result = delivery(events, 28)
            self.assertEqual((result["leadHours"], result["leadSamples"], result["recoveryHours"], result["recoverySamples"]), (lead, count, lead, count))
            self.assertEqual((result["figures"]["leadHours"]["samples"], result["figures"]["leadHours"]["reason"]), (count, None if lead else "fewer than 3 samples"))


def pull(number, reviews, **over):
    """A pull request as GitHub gives it, with its reviews."""
    return {**gh.open_pull(number), "state": "open", "created_at": ago(5), "merged_at": None, "reviews": reviews, **over}


def review(login, days, state="APPROVED"):
    return {"user": {"login": login, "type": "User"}, "state": state, "submitted_at": ago(days)}


def measured(*pulls):
    """The numbers of these pull requests, read through a fake GitHub."""
    lists = {"pulls": list(pulls), **{f"{p['number']}/reviews": p["reviews"] for p in pulls}}
    github = gh.Github(lambda method, url, headers, body: gh.answer(lists[url.split("?")[0].split("/pulls/")[-1].split("/octo/a/")[-1]]))
    return review_metrics(github.review_sample("octo/a"))


class ReviewTest(unittest.TestCase):
    def test_a_dismissed_review_is_a_review(self):
        result = measured(pull(1, [review("bob", 4.9, "DISMISSED"), review("bob", 1), review("ann", 5), {"user": {"login": "cleo"}, "state": "PENDING"}]))
        self.assertAlmostEqual(result["pulls"][0]["firstHours"], 2.4, places=2)
        self.assertEqual([(r["login"], r["reviews"], r["pulls"]) for r in result["reviewers"]], [("bob", 2, 1)])
        self.assertRegex(" ".join(result["rules"]), "(?i)dismissed")

    def test_a_median_needs_three_samples_and_a_login_is_clean(self):
        for count in (2, 3):
            result = measured(*(pull(i + 1, [review("b\u202eb" + "x" * 500, 4)], merged_at=ago(3)) for i in range(count)))
            self.assertEqual((result["medianFirst"] is None, result["medianCycle"] is None, result["reviewed"], result["merged"]), (count < 3, count < 3, count, count))
            self.assertEqual(result["figures"]["medianFirst"]["samples"], count)
            [reviewer] = result["reviewers"]
            self.assertNotRegex(reviewer["login"], UNSAFE)
            self.assertLessEqual(len(reviewer["login"]), 100)

    def test_the_sample_starts_with_the_pull_request_updated_first(self):
        self.assertEqual(measured(pull(7, []), pull(5, []))["start"], gh.open_pull(5)["updated_at"])
        self.assertIsNone(measured()["start"])

    def test_the_sample_says_when_it_was_taken_and_whether_it_is_whole(self):
        result = review_metrics({"pulls": [], "listed": 12, "partial": True, "reason": "x", "sampledAt": "2026-12-31T00:00:00.000Z"})
        self.assertEqual([result[key] for key in ("sampledAt", "partial", "partialReason", "listed")], ["2026-12-31T00:00:00.000Z", True, "x", 12])


if __name__ == "__main__":
    unittest.main()
