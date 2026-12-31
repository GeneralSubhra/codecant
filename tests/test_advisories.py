import contextlib
import gzip
import io
import json
import os
import unittest
import urllib.error
import zipfile
from datetime import timedelta
from unittest import mock

from openaunt import advisories
from openaunt.advisories import EPSS_URL, KEV_URL, OSV_BUCKET, Local, compare, ecosystems_of, status, update, with_exploits
from openaunt.scanners.dependencies import ADVISORY_URL, QUERY_URL
from test_gitdiff import temp_dir, temp_repo

GHSA = "GHSA-aaaa-bbbb-cccc"
SCORES = "https://epss.empiricalsecurity.com/epss_scores-2026-12-30.csv.gz"


def record(id=GHSA, name="smallvec", ecosystem="crates.io", events=({"introduced": "0"}, {"fixed": "1.6.1"}), type="SEMVER", versions=(), **over):
    affected = {"package": {"ecosystem": ecosystem, "name": name}, "ranges": [{"type": type, "events": list(events)}] if events else [], "versions": list(versions)}
    return {"id": id, "modified": "2026-12-01T00:00:00.5Z", "published": "2026-11-01T00:00:00Z", "summary": f"About {name}", "details": "long", "affected": [affected], "database_specific": {"severity": "HIGH"}, **over}


def zipped(*records):
    file = io.BytesIO()
    with zipfile.ZipFile(file, "w", zipfile.ZIP_DEFLATED) as archive:
        for i, item in enumerate(records):
            # As OSV does it, except for what has no valid id.
            name = item["id"] if isinstance(item, dict) and advisories.ADVISORY_ID.fullmatch(item["id"]) else f"bad-{i}"
            archive.writestr(f"{name}.json", item if isinstance(item, bytes) else json.dumps(item))
    return file.getvalue()


def kev(*cves, **over):
    return json.dumps({"dateReleased": "2026-12-29T10:00:00.1Z", "vulnerabilities": [{"cveID": cve, "dateAdded": "2026-01-02", "dueDate": "2026-01-23", "knownRansomwareCampaignUse": "Known", **over} for cve in cves]}).encode()


def epss(*rows):
    return gzip.compress("\n".join(["#model_version:v1,score_date:2026-12-30T12:00:20Z", "cve,epss,percentile", *rows, ""]).encode())


class Answer(io.BytesIO):
    def __init__(self, data, size=None):
        super().__init__(data)
        self.headers = {"Content-Length": str(len(data) if size is None else size)}


class Web:
    """In place of the network: what is at each address."""

    def __init__(self, pages=None, ecosystem="crates.io", records=()):
        self.at = OSV_BUCKET + ecosystem
        self.pages = {KEV_URL: kev("CVE-2021-25900"), SCORES: epss("CVE-2021-25900,0.5,0.9", "CVE-2020-0001,0.7,0.95"), f"{self.at}/all.zip": zipped(*records), f"{self.at}/modified_id.csv": b"", **(pages or {})}
        self.location = "epss_scores-2026-12-30.csv.gz"
        self.asked = []

    def __call__(self, url):
        self.asked.append(url)
        if url == EPSS_URL:
            raise urllib.error.HTTPError(url, 302, "Found", {"Location": self.location}, None)
        page = self.pages.get(url, 404)
        if isinstance(page, int):
            raise urllib.error.HTTPError(url, page, "No", {}, None)
        return page if isinstance(page, Answer) else Answer(page)

    def change(self, *records):
        """Publish changed records, in the list with the newest first."""
        self.pages |= {f"{self.at}/{r['id']}.json": json.dumps(r).encode() for r in records}
        lines = sorted((f"{r['modified']},{r['id']}" for r in records), reverse=True)
        self.pages[f"{self.at}/modified_id.csv"] = "\r\n".join([*lines, "2020-01-01T00:00:00Z,GHSA-old", ""]).encode()


class DatabaseTest(unittest.TestCase):
    def setUp(self):
        self.home = os.path.join(temp_dir(self), "home")
        patched = mock.patch.dict(os.environ, {"OPENAUNT_HOME": self.home})
        patched.start()
        self.addCleanup(patched.stop)

    def fill(self, *records, ecosystem="crates.io"):
        web = Web(ecosystem=ecosystem, records=records)
        self.assertEqual(update([ecosystem], open_url=web), [])
        return web

    def ask(self, name, version, ecosystem="crates.io", local=None):
        local = local or Local()
        body = json.dumps({"queries": [{"package": {"ecosystem": ecosystem, "name": name}, "version": version}]}).encode()
        [result] = json.loads(local(QUERY_URL, body))["results"]
        return [v["id"] for v in result.get("vulns", [])]

    def age(self, days):
        real = advisories._now
        return mock.patch.object(advisories, "_now", lambda: real() + timedelta(days=days))


class UpdateTest(DatabaseTest):
    def test_the_second_update_fetches_only_what_changed(self):
        web = self.fill(record(), record("GHSA-2", "time"), record("GHSA-3", "gone"), b"not json", record("../x", "evil"))
        self.assertEqual((self.ask("smallvec", "1.6.0"), self.ask("gone", "1.0.0"), self.ask("evil", "1.0.0")), ([GHSA], ["GHSA-3"], []))
        self.assertEqual(self.unread(), 2)
        web.change(record(modified="2026-12-02T00:00:00Z", events=[{"introduced": "0"}, {"fixed": "1.5.0"}]), record("GHSA-2", "time"), record("GHSA-3", "gone", modified="2026-12-03T00:00:00Z", withdrawn="2026-12-03T00:00:00Z"), record("GHSA-4", "new", modified="2026-12-03T00:00:00.120Z"))
        web.asked.clear()
        said = []
        self.assertEqual(update(["crates.io"], said.append, web), [])
        # Not GHSA-2, which is as it was, and not the zip.
        self.assertEqual({url.removeprefix(web.at + "/") for url in web.asked if url.startswith(OSV_BUCKET)}, {"modified_id.csv", f"{GHSA}.json", "GHSA-3.json", "GHSA-4.json"})
        self.assertIn("crates.io: incremental update, 3 changed records", said)
        self.assertEqual([self.ask(name, "1.0.0") for name in ("smallvec", "time", "gone", "new")], [[GHSA], ["GHSA-2"], [], ["GHSA-4"]])
        self.assertEqual(self.ask("smallvec", "1.6.0"), [])
        web.asked.clear()
        update(["crates.io"], open_url=web)
        # Nor is a withdrawn record fetched again.
        self.assertEqual([url for url in web.asked if url.endswith(".json") and url != KEV_URL], [])

    def unread(self):
        return next(row["unread"] for row in status()["sources"] if row["name"] == "crates.io")

    def test_a_record_that_could_not_be_read_is_asked_for_until_it_is_read_or_gone(self):
        web = self.fill(record())
        late, broken = record("GHSA-late", "late", modified="2026-12-02T00:00:00Z"), record("GHSA-broken", "broken", modified="2026-12-02T00:00:00Z")
        web.change(late, broken)
        pages = {name: f"{web.at}/{name}.json" for name in ("GHSA-late", "GHSA-broken")}
        good = web.pages.pop(pages["GHSA-late"])
        web.pages[pages["GHSA-broken"]] = b"{}"
        self.assertEqual((update(["crates.io"], open_url=web), self.unread()), ([], 2))
        local = Local()
        self.assertEqual((self.ask("late", "1.0.0", local=local), local.errors, [s["path"] for s in local.skipped]), ([], [], ["advisories"]))
        self.assertIn("2 advisories for crates.io could not be read", local.skipped[0]["reason"])
        # Nothing about an ecosystem that the scan did not ask about.
        self.assertEqual(Local().skipped, [])
        # Much later records come, so the two are no longer among the changes since then. One can be read now, and one is no longer listed.
        web.pages[pages["GHSA-late"]] = good
        web.change(record("GHSA-next", "next", modified="2026-12-20T00:00:00Z"), late)
        listed = web.pages[f"{web.at}/modified_id.csv"]
        said = []
        # A list that ends too early does not say that a record is gone.
        web.pages[f"{web.at}/modified_id.csv"] = Answer(listed, len(listed) + 1)
        self.assertEqual((update(["crates.io"], said.append, web), self.unread()), ([], 1))
        self.assertIn("crates.io: incremental update, 2 changed records, and 1 that could not be read", said)
        self.assertEqual(self.ask("late", "1.0.0"), ["GHSA-late"])
        web.pages[f"{web.at}/modified_id.csv"] = listed
        self.assertEqual((update(["crates.io"], open_url=web), self.unread()), ([], 0))
        local = Local()
        self.assertEqual((self.ask("late", "1.0.0", local=local), local.skipped), (["GHSA-late"], []))

    def test_a_record_from_before_its_change_is_asked_for_again(self):
        web = self.fill(record())
        old, new = record("GHSA-2", "time", modified="2026-12-02T00:00:00Z"), record("GHSA-2", "other", modified="2026-12-02T01:00:00Z")
        web.change(new)
        page = f"{web.at}/GHSA-2.json"
        web.pages[page], changed = json.dumps(old).encode(), web.pages[page]
        self.assertEqual((update(["crates.io"], open_url=web), self.unread(), self.ask("time", "1.0.0")), ([], 1, ["GHSA-2"]))
        # Also when it is no longer among the changes since then.
        web.change(record("GHSA-next", "next", modified="2026-12-20T00:00:00Z"), new)
        web.pages[page] = json.dumps(old).encode()
        for _ in range(2):
            self.assertEqual((update(["crates.io"], open_url=web), self.unread()), ([], 1))
        web.pages[page] = changed
        self.assertEqual((update(["crates.io"], open_url=web), self.unread(), self.ask("other", "1.0.0")), ([], 0, ["GHSA-2"]))

    def test_a_few_records_that_the_server_refuses_do_not_stop_an_update(self):
        web = self.fill(record())
        records = [record(f"GHSA-{i}", "other", modified="2026-12-02T00:00:00Z") for i in range(7)]
        web.change(*records)
        pages = {i: f"{web.at}/GHSA-{i}.json" for i in range(7)}
        good = dict(web.pages)
        web.pages |= {pages[0]: 403, pages[1]: 500, pages[2]: json.dumps({"x": "y" * 3000}).encode()}
        with mock.patch.object(advisories, "MAX_RECORD_BYTES", 2000):
            self.assertEqual((update(["crates.io"], open_url=web), self.unread(), len(self.ask("other", "1.0.0"))), ([], 3, 4))
            # The same in the zip.
            zipped_web = Web(records=[record(), record("GHSA-big", "big", summary="y" * 3000)])
            with advisories._connect(advisories.database_file()) as db:
                db.execute("DELETE FROM sources")
            self.assertEqual((update(["crates.io"], open_url=zipped_web), self.unread()), ([], 1))
        web = self.fill(record())
        web.pages = {**good, **dict.fromkeys(list(pages.values())[:6], 503)}
        [error] = update(["crates.io"], open_url=web)
        self.assertIn("crates.io was not updated", error)
        self.assertEqual(self.ask("other", "1.0.0"), [])

    def test_a_full_update_with_many_unreadable_records_changes_nothing(self):
        web = self.fill(record())
        for unreadable, errors in [(51, ["52 of 53 advisories could not be read", "not updated"]), (3, [])]:
            changed = [record(f"GHSA-{i}", "other", modified="soon") for i in range(unreadable)]
            web.pages[f"{web.at}/all.zip"] = zipped(record("GHSA-new", "new"), *changed, record(modified="soon"))
            found = update(["crates.io"], open_url=web)
            self.assertEqual(len(found), bool(errors))
            self.assertTrue(all(text in found[0] for text in errors))
            # Also after an update that works, a known record that is unreadable now keeps its earlier content.
            self.assertEqual((self.ask("smallvec", "1.0.0"), self.ask("new", "1.0.0"), self.unread()), ([GHSA], [] if errors else ["GHSA-new"], 0 if errors else 4))

    def test_a_database_without_the_list_of_unread_records(self):
        self.fill(record())
        with advisories._connect(advisories.database_file()) as db:
            db.execute("DROP TABLE unread")
        self.assertEqual((self.ask("smallvec", "1.0.0"), self.unread()), ([GHSA], 0))

    def test_very_many_changes_fetch_the_zip_again(self):
        web = self.fill(record())
        web.change(*(record(f"GHSA-{i}", "x", modified="2026-12-02T00:00:00Z") for i in range(4)))
        web.pages[f"{web.at}/all.zip"] = zipped(record("GHSA-9", "new"))
        web.asked.clear()
        with mock.patch.object(advisories, "MIN_CHANGED", 3):
            self.assertEqual(update(["crates.io"], open_url=web), [])
        self.assertIn(f"{web.at}/all.zip", web.asked)
        self.assertEqual((self.ask("new", "1.0.0"), self.ask("smallvec", "1.0.0")), (["GHSA-9"], []))

    def test_a_failed_update_leaves_what_was_there(self):
        web = self.fill(record())
        before = status()["sources"]
        whole = zipped(*(record(f"GHSA-{i}", "other") for i in range(50)))
        # The list of changes is empty, so the zip is needed.
        for page, limits, reason in [
            (whole[:-200], {}, "BadZipFile"),
            (Answer(whole, len(whole) + 1), {}, "incomplete"),
            (whole, {"MAX_ZIP_BYTES": 100}, "over 0 MB"),
            (whole, {"MAX_ENTRIES": 49}, "more than 49"),
            (whole, {"MAX_DIRECTORY_BYTES": 1000}, "the list of files in the zip"),
            (whole, {"MAX_RECORD_BYTES": 100}, "no advisory"),
            (whole, {"MAX_UNPACKED_BYTES": 5000}, "unpacks"),
            (whole, {"FILE_SECONDS": -1}, "took more"),
            (zipped(b"{}"), {}, "no advisory"),
        ]:
            web.pages[f"{web.at}/all.zip"] = page
            with contextlib.ExitStack() as stack:
                for name, value in limits.items():
                    stack.enter_context(mock.patch.object(advisories, name, value))
                errors = update(["crates.io"], open_url=web)
            self.assertIn(reason, errors[0])
            self.assertEqual((self.ask("smallvec", "1.0.0"), self.ask("other", "1.0.0")), ([GHSA], []), reason)
        self.assertEqual([row for row in status()["sources"] if row["name"] == "crates.io"], [row for row in before if row["name"] == "crates.io"])
        self.assertEqual(os.listdir(self.home), ["advisories.sqlite"])

    def test_malformed_lists_are_refused_and_the_old_ones_stay(self):
        web = self.fill(record())
        good = {url: web.pages[url] for url in (KEV_URL, SCORES)}
        for url, page in [(KEV_URL, b"[]"), (KEV_URL, kev()), (KEV_URL, kev("CVE-1; DROP")), (KEV_URL, kev("CVE-2021-1234", dateAdded="soon")), (SCORES, epss()), (SCORES, epss("CVE-2021-1234,7,0.1")), (SCORES, epss("CVE-2021-1234,nan,0.1")), (SCORES, gzip.compress(b"<html>"))]:
            web.pages |= {**good, url: page}
            self.assertEqual(len(update([], open_url=web)), 1, page)
        self.assertEqual({row["name"]: row["records"] for row in status()["sources"]}, {"crates.io": 1, "epss": 2, "kev": 1})

    def test_only_known_addresses_are_opened_and_one_redirect_is_followed(self):
        for url in ("http://osv-vulnerabilities.storage.googleapis.com/npm/all.zip", "https://example.com/", KEV_URL + "?x", "file:///etc/passwd"):
            with self.assertRaisesRegex(ValueError, "not an address"):
                advisories._open(url)
        web = Web()
        for place in ("https://example.com/epss_scores-2026-12-30.csv.gz", "http://epss.empiricalsecurity.com/epss_scores-2026-12-30.csv.gz", "/other", ""):
            web.location, web.asked = place, []
            [error] = update([], open_url=web)
            self.assertIn("epss was not updated", error)
            self.assertEqual(web.asked, [KEV_URL, EPSS_URL])

    def test_the_ecosystems_of_a_repository(self):
        root = temp_repo(self, {"a/Cargo.lock": "", "requirements-dev.txt": "", "b/yarn.lock": "", "README.md": ""})
        self.assertEqual(ecosystems_of(root), ["npm", "PyPI", "crates.io"])


class MatchTest(DatabaseTest):
    def test_versions_are_compared_by_the_rules_of_their_ecosystem(self):
        for order, one, other, expected in [
            ("npm", "1.0.0-alpha.2", "1.0.0-alpha.10", -1),
            ("npm", "1.0.0-alpha.1", "1.0.0-alpha.beta", -1),
            ("npm", "1.0.0-rc.1", "1.0.0", -1),
            ("npm", "1.0.0+build", "1.0.0", 0),
            ("SEMVER", "0.0.0-0", "0", 1),
            ("Go", "0.0.0-20200622213623-75b288015ac9", "0.0.0-20211202192323-5770296d904e", -1),
            ("Go", "v3.2.0+incompatible", "3.2.0", 0),
            ("npm", "1.2.3.4", "1.2.3", None),
            ("PyPI", "1.0rc1", "1.0", -1),
            ("PyPI", "1.0.post1", "1.0", 1),
            ("PyPI", "2.0.0+cu118", "2.0", 0),
            ("PyPI", "1!1.0", "2.0", None),
            ("PyPI", "1.10", "1.9", 1),
            ("Maven", "31.1-jre", "32.0.0-android", -1),
            ("Maven", "32.0.0-jre", "32.0.0-android", None),
            ("Maven", "9.0.0.M2", "9.0.0.M10", -1),
            ("Maven", "4.0.0.Final", "4.0.0", 0),
            ("Packagist", "2.4.6-p6", "2.4.6-p10", -1),
            ("Packagist", "2.4.6-p6", "2.4.6", 1),
            ("Packagist", "1.0.0-beta2", "1.0.0-RC1", -1),
            # The tip of a branch, which can be after any release of it.
            ("Packagist", "2.x-dev", "2.5.0", None),
            ("Packagist", "1.0.x-dev", "1.0", None),
            ("Packagist", "v1.0.x-dev", "1.1.0", -1),
            ("Packagist", "2.x-dev", "1.9", 1),
            ("Packagist", "2.x-dev", "2.1.x-dev", None),
        ]:
            self.assertEqual(compare(order, one, other), expected, (order, one, other))
            self.assertEqual(compare(order, other, one), expected if expected is None else -expected, (order, other, one))

    def test_versions_of_distributions(self):
        # Each list goes from the earliest to the latest, with equal versions in one entry.
        for order, versions in [
            # The first of these is the example in deb-version(7).
            ("Debian:12", [["1~~"], ["1~~a"], ["1~"], ["1", "0:1", "1-0", "01", "1-00"], ["1a"], ["1b"], ["1+b1"]]),
            ("Ubuntu:22.04:LTS", [["1.0~rc1-1"], ["1.0-1~deb12u1"], ["1.0-1"], ["1.0-1ubuntu1"], ["1.0-1+deb12u1"], ["1.0-1.1"], ["1.0-2"], ["1.0-10"], ["1.0-1-1"], ["1.0.1-1"], ["1:0.1"], ["2:0"]]),
            ("Alpine:v3.19", [["1.0_alpha"], ["1.0_alpha2"], ["1.0_beta"], ["1.0_pre1"], ["1.0_rc1"], ["1.0"], ["1.0-r0"], ["1.0-r2"], ["1.0-r10"], ["1.0_git20240101"], ["1.0_p1"], ["1.0a"], ["1.0b"], ["1.0.1"], ["1.1"], ["1.10"], ["2"], ["10"]]),
            # A number with a leading zero is like the digits behind a decimal point.
            ("Alpine:v3.19", [["1.05"], ["1.1"], ["1.5"]]),
        ]:
            for i, same in enumerate(versions):
                for j, others in enumerate(versions):
                    for one in same:
                        for other in others:
                            self.assertEqual(compare(order, one, other), (i > j) - (i < j), (order, one, other))
        for order, one, other in [("Debian:12", "1_0", "1"), ("Debian:12", "a:1", "1"), ("Alpine:v3.19", "3.3.3p1-r3", "3.3.3p2-r0"), ("Alpine:v3.19", "x", "1")]:
            self.assertIsNone(compare(order, one, other), (one, other))
        # Of a malformed one the valid start can decide.
        self.assertEqual(compare("Alpine:v3.19", "3.3.4-r0", "3.3.3p1-r3"), 1)

    def test_each_release_of_a_distribution_is_judged_on_its_own(self):
        both = record("DEBIAN-CVE-2024-0001", "curl", "Debian:12", [{"introduced": "0"}, {"fixed": "2-1"}], "ECOSYSTEM", ["1-1"], upstream=["CVE-2024-0001"])
        both["affected"] += record(name="curl", ecosystem="Debian:13", events=[{"introduced": "0"}], type="ECOSYSTEM")["affected"]
        both["affected"][1]["ecosystem_specific"] = {"urgency": "unimportant"}
        self.fill(both, ecosystem="Debian")
        local = Local()
        self.assertEqual([self.ask("curl", version, release, local) for version, release in [("1-1", "Debian:12"), ("2-1", "Debian:12"), ("2-1", "Debian:13"), ("1-1", "Debian:1")]], [["DEBIAN-CVE-2024-0001"], [], ["DEBIAN-CVE-2024-0001"], []])
        self.assertEqual((local.used, local.errors), ({"Debian"}, []))
        kept = json.loads(local(ADVISORY_URL + "DEBIAN-CVE-2024-0001"))
        self.assertEqual((kept["upstream"], [a.get("ecosystem_specific") for a in kept["affected"]], kept["affected"][0]["versions"]), (["CVE-2024-0001"], [None, {"urgency": "unimportant"}], []))
        self.ask("musl", "1", "Alpine:v3.19", local)
        self.assertIn("Run: openaunt advisories update --ecosystem Alpine", local.errors[0])

    def test_which_versions_are_affected(self):
        self.fill(
            # Not in order.
            record("GHSA-ranges", "a", events=[{"introduced": "2.0.0"}, {"fixed": "2.1.0"}, {"introduced": "0"}, {"fixed": "1.5.0"}]),
            record("GHSA-last", "b", events=[{"introduced": "1.0.0"}, {"last_affected": "1.0.0"}]),
            record("MAL-list", "c", events=(), versions=["1.0.1", "1.0.3"]),
            record("GHSA-withdrawn", "a", withdrawn="2026-12-01T00:00:00Z"),
        )
        for name, affected, others in [("a", ["0.0.1-x", "1.4.9", "2.0.0", "2.1.0-rc.1"], ["1.5.0", "2.0.0-rc.1", "2.1.0", "3.0.0"]), ("b", ["1.0.0"], ["0.9.9", "1.0.1"]), ("c", ["1.0.3"], ["1.0.2"]), ("d", [], ["1.0.0"])]:
            self.assertEqual([v for v in (*affected, *others) if self.ask(name, v)], affected, name)

    def test_what_a_list_or_a_range_does_not_settle_is_not_safe(self):
        for ecosystem, events, versions, version, expected in [
            ("PyPI", (), ["1!2.0.0"], "1!2.0", None),
            ("PyPI", (), ["1.0.post1"], "1.0-1", None),
            ("PyPI", (), ["1.0.post1", "1.0-1"], "1.0-1", True),
            # These are surely others.
            ("PyPI", (), ["dev-1", "2.0", "1!2.0"], "1.1", False),
            ("npm", (), ["1.2.3.4"], "1.2.3", False),
            ("Packagist", (), ["dev-old", "1.5.0"], "dev-main", None),
            ("Packagist", (), ["dev-old", "1.5.0"], "dev-old", True),
            ("Packagist", (), ["dev-old", "1.4.0"], "1.5.0", False),
            ("Packagist", (), ["2.5.0"], "2.x-dev", None),
            ("Packagist", (), ["2.x-dev"], "2.x-dev", True),
            ("npm", [{"fixed": "2.0.0"}], (), "1.0.0", None),
            ("npm", [{}], (), "1.0.0", None),
            ("npm", [{"fixed": "2.0.0"}], ["1.0.0"], "1.0.0", True),
        ]:
            found = record(name="a", ecosystem=ecosystem, events=events, versions=versions, type="ECOSYSTEM")
            self.assertIs(advisories.is_affected(found, ecosystem, "a", version), expected, (events, versions, version))

    def test_names_are_compared_as_the_registry_does(self):
        for ecosystem, name, asked in [("PyPI", "Foo_Bar.baz", "foo-bar-baz"), ("crates.io", "Surreal_DB", "surreal-db"), ("Packagist", "WWBN/AVideo", "wwbn/avideo"), ("Packagist:https://packages.drupal.org/8", "drupal/ai", "drupal/ai")]:
            base = ecosystem.partition(":")[0]
            self.fill(record(name=name, ecosystem=ecosystem, type="ECOSYSTEM"), ecosystem=base)
            self.assertEqual(self.ask(asked, "1.0.0", base), [GHSA], ecosystem)

    def test_what_cannot_be_judged_is_told(self):
        self.fill(
            record("GHSA-1", "a:b", "Maven", [{"introduced": "0"}, {"fixed": "2.0-jre"}], "ECOSYSTEM", ["1.0-android"]),
            record("GHSA-2", "a:b", "Maven", [{"introduced": "0"}, {"fixed": "3.0"}], "ECOSYSTEM"),
            record("GHSA-3", "a:c", "Maven", ()),
            ecosystem="Maven",
        )
        local = Local()
        self.assertEqual([self.ask("a:b", v, "Maven", local) for v in ("1.0-android", "1.5-x", "2.0-android")], [["GHSA-1", "GHSA-2"], ["GHSA-1", "GHSA-2"], ["GHSA-2"]])
        self.ask("a:c", "1", "Maven", local)
        self.assertEqual(local.unjudged, {("Maven", "a:b", "2.0-android"): ["GHSA-1"], ("Maven", "a:c", "1"): ["GHSA-3"]})
        self.assertIn("Maven package a:b 2.0-android could not be judged for GHSA-1", local.skipped[0]["reason"])

    def test_a_record_about_several_ecosystems_is_whole(self):
        both = record()
        both["affected"] += record(name="left", ecosystem="npm", events=[{"introduced": "0"}, {"fixed": "9.0.0"}])["affected"]
        self.fill(both)
        self.fill(both, ecosystem="npm")
        answer = json.loads(Local()(ADVISORY_URL + GHSA))
        self.assertEqual(sorted(a["package"]["name"] for a in answer["affected"]), ["left", "smallvec"])
        self.assertEqual((answer["summary"], answer["database_specific"], answer["published"]), ("About smallvec", {"severity": "HIGH"}, "2026-11-01T00:00:00Z"))

    def test_an_ecosystem_without_data_is_an_error_and_old_data_is_named(self):
        local = Local()
        self.assertEqual((self.ask("smallvec", "1.0.0", local=local), len(local.errors), local.old), ([], 1, []))
        self.assertIn("no data for crates.io, so 1 package version(s) were not checked", local.errors[0])
        self.fill(record())
        with self.age(6):
            local = Local()
            self.ask("smallvec", "1.0.0", local=local)
            self.assertEqual((local.errors, local.old), ([], []))
        with self.age(8):
            local = Local()
            self.ask("smallvec", "1.0.0", local=local)
            self.assertIn("crates.io (8 days)", local.old)


class ExploitTest(DatabaseTest):
    def test_findings_say_what_is_known_about_exploitation(self):
        findings = [
            {"kind": "sca", "advisory": GHSA, "aliases": ["CVE-2021-25900", "CVE-2020-0001"]},
            {"kind": "sca", "advisory": "CVE-1999-0001", "aliases": []},
            {"kind": "sast"},
        ]
        self.assertIs(with_exploits(findings), findings)
        web = Web()
        web.location = "/other"
        update([], open_url=web)
        # With one of the two lists, nobody could tell "not exploited" from "unknown".
        self.assertIs(with_exploits(findings), findings)
        update([], open_url=Web())
        first, second, third = with_exploits(findings)
        self.assertEqual(first["exploit"], {"kev": {"added": "2026-01-02", "due": "2026-01-23", "ransomware": True}, "epss": 0.7, "percentile": 0.95, "asOf": "2026-12-29"})
        self.assertEqual(second["exploit"], {"kev": None, "epss": None, "percentile": None, "asOf": "2026-12-29"})
        self.assertNotIn("exploit", third)


if __name__ == "__main__":
    unittest.main()
