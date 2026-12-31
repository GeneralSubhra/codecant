import json
import os
import re
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from opencant.ui.report import html_report, markdown_report
from opencant.ui.server import start_server
from opencant.ui.store import DamagedFile, Store, data_dir, new_run_id
from opencant.ui.workbook import _cell
from test_gitdiff import write
from test_ui_runs import HOSTILE
from test_ui_server import UiTestCase, no_model, stored_run


class StoreTest(UiTestCase):
    def test_the_newest_50_runs_of_each_repository_are_kept(self):
        store = Store(self.temp_dir())

        def id(i):
            return f"20260101T0000000{i:02}Z-00000000"

        for i in range(52):
            store.save_run(stored_run({"id": "aa"}, id=id(i)))
        store.save_run(stored_run({"id": "bb"}))
        self.assertEqual([run["id"] for run in store.runs("aa")], [id(51 - i) for i in range(50)])
        self.assertEqual(len(list(store.runs("bb"))), 1)

    def test_a_file_that_cannot_be_read_is_never_deleted_for_being_old(self):
        home = self.temp_dir()
        store, old = Store(home), "20200101T000000000Z-00000000"
        ids = [f"20260101T000000{i:03}Z-00000000" for i in range(201)]
        damaged = [f"{place}/{old}.json" for place in ("runs/aa", "web-checks", "discoveries", "assessments", "coverage/aa")]
        write(home, dict.fromkeys(damaged, "{"))
        upload = {"id": old, "at": "2020-01-01T00:00:00.000Z", "commit": "a", "percent": 1, "lines": 1, "covered": 1, "files": 1}
        write(home, {"coverage/aa/index.json": json.dumps([upload])})
        store.save_web_target({"id": old, "origin": "x", "scheme": "https", "host": "x", "port": 1, "token": "x", "environment": "x", "createdAt": "x", "repoId": None, "label": None, "verification": {"verified": False}})
        for id in ids:
            store.save_web_check({"id": id, "targetId": old, "startedAt": "x", "status": "done", "target": {}, "counts": {}, "errors": []})
            store.add_coverage("aa", {**upload, "id": id}, [])
        for id in ids[:101]:
            store.save_run(stored_run({"id": "aa"}, id=id))
            store.save_discovery({"id": id, "domain": "x", "startedAt": "x", "status": "failed", "progress": [], "errors": [], "finishedAt": None, "targetId": None})
            store.save_assessment({"id": id, "report": {"meta": {}, "register": [], "summary": {}}})
        self.assertEqual([name for name in damaged if not os.path.exists(os.path.join(home, name))], [])
        self.assertEqual((len(list(store.runs("aa"))), len(store.web_checks())), (50, 200))

    def test_corrupt_files_count_as_empty_and_are_kept_aside(self):
        home = self.temp_dir()
        write(home, {"repos.json": '[{"id":'})
        d = self.dashboard(home=home)
        self.assertRaises(DamagedFile, d.store.list_repos)
        repo = d.add(self.temp_repo())
        [aside] = [name for name in os.listdir(home) if name.startswith("repos.json.corrupt-")]
        self.assertEqual(Path(home, aside).read_text(), '[{"id":')
        self.assertEqual(len(d.store.list_repos()), 1)

        name = f"runs/{repo['id']}/20260101T000000000Z-00000000.json"
        run = stored_run({"id": repo["id"]}, id="20260101T000000000Z-00000000")
        without_status = {key: value for key, value in run.items() if key != "status"}
        for text in ["{}", "[]", "", "[" * 100_000, b"\xff", json.dumps({**run, "repoId": "../../x"}), json.dumps(without_status), json.dumps({**run, "status": None}), json.dumps({**run, "kind": 1})]:
            write(home, {name: text})
            self.assertEqual(d.get("/runs")["runs"], [])
            self.assertRaises(DamagedFile, d.store.read_run, repo["id"], run["id"])
        self.assertEqual(os.listdir(os.path.join(home, "runs", repo["id"])), [f"{run['id']}.json"])

    def test_a_run_without_a_status_does_not_keep_the_server_from_starting(self):
        home = self.temp_dir()
        run = stored_run({"id": "aa"})
        del run["status"]
        write(home, {f"runs/aa/{run['id']}.json": json.dumps(run)})
        self.assertEqual(self.dashboard(home=home).get("/repos")["repos"], [])
        self.assertEqual(os.listdir(os.path.join(home, "runs", "aa")), [f"{run['id']}.json"])

    def test_an_unusable_entry_of_the_registry_is_put_aside_alone(self):
        d = self.dashboard()
        repos = [d.add(self.temp_repo()) for _ in range(2)]
        bad = [{**repos[0], "id": "../x"}, {"id": "ab"}, None]
        write(d.home, {"repos.json": json.dumps([bad[0], repos[0], *bad[1:], repos[1]])})
        for _ in range(2):
            self.assertEqual(d.get("/repos")["repos"], repos)
        repos.append(d.add(self.temp_repo()))
        self.assertEqual([repo["id"] for repo in json.loads(Path(d.home, "repos.json").read_text("utf-8"))], [repo["id"] for repo in repos])
        [aside] = [name for name in os.listdir(d.home) if name.startswith("repos.json.corrupt-")]
        self.assertEqual(json.loads(Path(d.home, aside).read_text("utf-8")), bad)

    def test_an_id_cannot_lead_out_of_the_runs_directory(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        write(d.home, {"runs/x.json": json.dumps(stored_run(repo, id="x"))})
        for id in ["..", "x", "../x", "..%2fx", "..\\x", "20260101T000000000Z-00000000/../../x"]:
            self.assertIsNone(d.store.read_run(repo["id"], id))
            self.assertEqual(d.raw("GET", f"/api/runs/{repo['id']}/{id}", {"X-OpenCAnt-Token": d.token}).status, 404)
            self.assertEqual(d.raw("GET", f"/api/runs/{id}/{new_run_id()}", {"X-OpenCAnt-Token": d.token}).status, 404)
        # Not even read, or it would be put aside.
        self.assertTrue(os.path.exists(os.path.join(d.home, "runs", "x.json")))
        # Nor one in a registry that somebody changed.
        write(d.home, {"repos.json": json.dumps([{**repo, "id": "../x"}])})
        self.assertEqual(d.get("/repos")["repos"], [])

    def test_a_run_the_server_did_not_finish_is_failed_on_the_next_start(self):
        first = self.dashboard()
        repo = first.add(self.temp_repo())
        run = stored_run(repo, status="running", finishedAt=None)
        first.store.save_run(run)
        first.stop()
        after = self.dashboard(home=first.home).get(f"/runs/{repo['id']}/{run['id']}")["run"]
        self.assertEqual((after["status"], after["errors"], after["finishedAt"]), ("failed", ["The server stopped during this run."], None))

    def test_a_second_server_on_a_taken_port_leaves_the_active_run_alone(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        run = stored_run(repo, status="running", finishedAt=None)
        d.store.save_run(run)
        with mock.patch.dict(os.environ, {"OPENCANT_HOME": d.home}), self.assertRaisesRegex(RuntimeError, "already in use"):
            start_server(d.port, no_model)
        self.assertEqual(d.store.read_run(repo["id"], run["id"])["status"], "running")

    def test_stray_files_in_the_runs_directory_are_ignored(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        write(d.home, {"runs/.DS_Store": "x", "runs/Other/x": "x", f"runs/{repo['id']}/Thumbs.db": "x", f"runs/{repo['id']}/20260101T000000000Z-00000000": "x"})
        self.assertEqual(d.get("/runs")["runs"], [])
        d.stop()
        self.dashboard(home=d.home)
        self.assertEqual(len(os.listdir(os.path.join(d.home, "runs", repo["id"]))), 2)

    def test_the_data_directory_follows_the_environment(self):
        place = os.path.abspath("/x")
        self.assertEqual(data_dir({"OPENCANT_HOME": place}), place)
        env = {"APPDATA": place} if sys.platform == "win32" else {"XDG_CONFIG_HOME": place}
        self.assertEqual(data_dir(env), os.path.join(place, "opencant"))
        self.assertEqual(os.path.basename(data_dir({})), "opencant")

    @unittest.skipIf(os.name == "nt", "Windows has no such modes")
    def test_only_the_owner_may_read_the_data(self):
        home = os.path.join(self.temp_dir(), "new")
        Store(home).save_run(stored_run({"id": "aa"}))
        for path in [home, os.path.join(home, "runs"), *Path(home, "runs").rglob("*")]:
            self.assertEqual(os.stat(path).st_mode & 0o077, 0, path)

    def test_no_file_is_read_or_written_while_another_thread_uses_the_store(self):
        store = Store(self.temp_dir())
        run = stored_run({"id": "aa"})
        store.save_run(run)
        calls = [store.list_repos, lambda: store.save_repos([]), lambda: store.update_repo("aa", {}), lambda: store.read_run("aa", run["id"]), lambda: list(store.runs("aa")), lambda: store.save_run(run), lambda: store.keep_run(run)]
        calls += [lambda: store.states("aa"), lambda: store.set_states("aa", ["0"], None), lambda: store.save_part(run, "assets", []), lambda: store.read_part("aa", run["id"], "assets"), lambda: store.forget("bb")]
        calls += [lambda: store.gate_results("aa", run["id"]), lambda: store.all_gate_results("aa"), lambda: store.add_gate_result("aa", run["id"], {"id": "x"})]
        calls += [lambda: store.coverages("aa"), lambda: store.read_coverage("aa", run["id"]), lambda: store.add_coverage("aa", {"id": run["id"]}, []), lambda: store.remove_coverage("aa", run["id"])]
        threads = [threading.Thread(target=call) for call in calls]
        with store.lock:
            for thread in threads:
                thread.start()
            time.sleep(0.3)
            self.assertTrue(all(thread.is_alive() for thread in threads))
        for thread in threads:
            thread.join(10)
            self.assertFalse(thread.is_alive())

    def test_reads_during_writes_never_see_a_part_and_no_change_is_lost(self):
        d = self.dashboard()
        repos = [{"id": f"{i:02x}", "path": f"/none/{i}", "name": f"r{i}", "count": 0} for i in range(4)]
        d.store.save_repos(repos)
        run = stored_run(repos[0], id="20260101T000000000Z-00000000", errors=["x" * 50_000])
        d.store.save_run(run)
        writing = True
        seen = []

        def read():
            while writing:
                seen.append((len(d.get("/repos")["repos"]), len(d.get("/runs")["runs"]), len(d.get(f"/runs/00/{run['id']}")["run"]["errors"][0])))

        def change(i):
            for count in range(1, 26):
                d.store.update_repo(repos[i]["id"], {"count": count})
                d.store.save_run({**run, "errors": ["y" * 50_000]})

        readers = [threading.Thread(target=read) for _ in range(3)]
        for reader in readers:
            reader.start()
        try:
            with ThreadPoolExecutor(4) as executor:
                list(executor.map(change, range(4)))
        finally:
            writing = False
            for reader in readers:
                reader.join()
        self.assertEqual(set(seen), {(4, 1, 50_000)})
        self.assertEqual([r["count"] for r in d.store.list_repos()], [25] * 4)
        self.assertEqual(sorted(os.listdir(d.home)), ["repos.json", "runs"])


class ReportTest(unittest.TestCase):
    def test_reports_escape_the_findings(self):
        sections = [{"repo": {"name": "<i>repo</i>", "lastScanAt": None}, "findings": [HOSTILE]}]
        html = html_report(sections, "now")
        self.assertNotRegex(html, r"<(img|script|i|b)\b")
        self.assertIn("&#60;img src=x onerror=alert(1)&#62;", html)
        self.assertIn("a&#34;&#60;b&#62;.js:1", html)

        markdown = markdown_report(sections, "now")
        # Without the escaped characters, only the report's own headings are markup.
        markup = re.sub(r"\\[!-/:-@\[-`{-~]", "", markdown)
        self.assertNotRegex(markup, r"[<>`*\[\]()!]")
        self.assertEqual([s.strip() for s in re.findall(r"(?m)^\s*#+", markup)], ["#", "##", "###"])
        self.assertNotRegex(markup, r"(?m)^( {4}|\t|-)")

    def test_exports_have_no_control_or_direction_characters(self):
        nasty = "a\u202eb\x1b[31m\x9b\u2066c"
        finding = {**HOSTILE, **dict.fromkeys(("title", "file", "category", "severity"), nasty), "body": f"{nasty}\r\nsecond\tline"}
        sections = [{"repo": {"name": nasty, "lastScanAt": None}, "findings": [finding]}]
        for text in (html_report(sections, "now"), markdown_report(sections, "now"), _cell(finding["body"])):
            self.assertNotRegex(text, "[\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
            self.assertRegex(text, r"a b .*\n *second line")


if __name__ == "__main__":
    unittest.main()
