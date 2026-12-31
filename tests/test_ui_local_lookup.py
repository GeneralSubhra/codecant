"""The look-up in the local advisory database, and its update from the dashboard."""

import json
import os
import threading
import time
import unittest
from unittest import mock

from openaunt import advisories
from test_advisories import Web, record
from test_ui_scans import OFF, ScanTestCase
from test_ui_server import no_osv

LOCAL = {**OFF, "scanOsvLookup": True, "scanLocalAdvisories": True}
LOCK = '[[package]]\nname = "smallvec"\nversion = "1.6.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'


class LocalLookupTest(ScanTestCase):
    def setUp(self):
        super().setUp()
        patched = mock.patch.dict(os.environ, {"OPENAUNT_HOME": self.temp_dir()})
        patched.start()
        self.addCleanup(patched.stop)
        # It raises when it is asked.
        self.d = self.dashboard(osv=no_osv)

    def update(self, web, ecosystems=("crates.io",)):
        with mock.patch.object(advisories, "_open", web):
            status, answer = self.d.api("POST", "/advisories/update", {"ecosystems": list(ecosystems)})
            self.assertEqual((status, answer["job"]["ecosystems"]), (202, list(ecosystems)))
            end = time.monotonic() + 20
            while (job := self.d.get("/advisories/update")["job"])["status"] == "running" and time.monotonic() < end:
                time.sleep(0.02)
        return job

    def test_a_scan_asks_the_database_and_says_how_old_it_is(self):
        repo = self.d.add(self.temp_repo({"Cargo.lock": LOCK}))
        before = self.d.run(repo, LOCAL)
        self.assertIn("no data for crates.io", before["errorsByKind"]["sca"][0])
        self.assertEqual(self.d.get("/advisories")["ecosystems"][2], {"name": "crates.io", "bytes": 4_000_000, "records": 0, "updated": None, "ageDays": None})
        job = self.update(Web(records=[record()]))
        self.assertEqual((job["status"], job["errors"]), ("done", []))
        self.assertGreater(job["bytes"], 100)
        self.assertTrue(job["progress"])
        status = self.d.get("/advisories?used=true")
        self.assertEqual([(e["name"], e["records"], e["ageDays"]) for e in status["ecosystems"] if e["used"]], [("crates.io", 1, 0)])
        self.assertEqual((status["exploitation"]["ageDays"], status["exploitation"]["asOf"]), (0, "2026-12-29"))
        run = self.d.run(repo, LOCAL)
        self.assertEqual((run["errors"], [f["advisory"] for f in run["findings"] if f["kind"] == "sca"]), ([], ["GHSA-aaaa-bbbb-cccc"]))
        self.assertEqual([s["name"] for s in run["advisorySources"]], ["crates.io", "epss", "kev"])
        self.assertTrue(any("local advisory database" in line for line in run["progress"]))
        report = json.loads(self.d.raw("GET", f"/api/repos/{repo['id']}/scans/{run['id']}/export?format=json", {"X-OpenAunt-Token": self.d.token}).text)
        self.assertEqual((report["lookupLocal"], report["lookupRequested"]), (True, False))

    def test_a_database_that_cannot_be_read(self):
        os.makedirs(os.environ["OPENAUNT_HOME"], exist_ok=True)
        with open(advisories.database_file(), "w") as f:
            f.write("no database" * 100)
        self.assertEqual(self.d.api("GET", "/advisories")[0], 409)
        run = self.d.run(self.d.add(self.temp_repo({"Cargo.lock": LOCK})), LOCAL)
        self.assertEqual(run["status"], "failed")
        self.assertIn("cannot be read", run["errors"][0])

    def test_one_update_at_a_time_and_what_fails_is_said(self):
        proceed, web = threading.Event(), Web(records=[record()])

        def slow(url):
            proceed.wait(20)
            return web(url)

        with mock.patch.object(advisories, "_open", slow):
            self.assertEqual(self.d.api("POST", "/advisories/update", {"ecosystems": []})[0], 202)
            self.assertEqual(self.d.api("POST", "/advisories/update", {"ecosystems": []})[0], 409)
            proceed.set()
            while self.d.get("/advisories/update")["job"]["status"] == "running":
                time.sleep(0.02)
        job = self.update(Web(), ("npm",))
        self.assertEqual((job["status"], len(job["errors"])), ("failed", 1))
        for bad in ({}, {"ecosystems": "npm"}, {"ecosystems": ["x"]}, {"ecosystems": [[]]}, {"ecosystems": [], "url": "x"}):
            self.assertEqual(self.d.api("POST", "/advisories/update", bad)[0], 400, bad)


if __name__ == "__main__":
    unittest.main()
