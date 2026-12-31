import contextlib
import os
import subprocess
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from pathlib import Path
from unittest import mock
from urllib.parse import quote

from openaunt.gitdiff import collect_changes, git
from openaunt.ui.repo import metrics
from test_gitdiff import junction, write
from test_ui_server import SECRET, UiTestCase, stored_run

NONE = {"text": "", "exists": False}


def slashes(p):
    return p.replace("\\", "/")


def link(test, path, target, directory=False):
    """A symbolic link, or for a directory on Windows a junction, which needs no special rights."""
    if directory and sys.platform == "win32":
        return junction(path, target)
    try:
        os.symlink(target, path, directory)
    except OSError as err:
        if getattr(err, "winerror", None) != 1314:
            raise
        test.skipTest("file symlinks need rights this user does not have; the rest of this test passed")


@contextlib.contextmanager
def watched():
    """Gives the list that every path looked up on disk goes to."""
    touched = []

    def noting(original):
        return lambda p=".", *args, **kwargs: (touched.append(slashes(str(p))), original(p, *args, **kwargs))[1]

    with contextlib.ExitStack() as patches:
        for module, name in [*((os, name) for name in ("stat", "lstat", "listdir", "scandir")), *((os.path, name) for name in ("isdir", "exists", "realpath"))]:
            patches.enter_context(mock.patch.object(module, name, noting(getattr(module, name))))
        yield touched


class RepositoryTest(UiTestCase):
    def test_repositories_can_be_added_listed_synced_and_removed(self):
        d = self.dashboard()
        root = self.temp_repo({"a.js": "one\n", "b.js": "one\n", "src/c.py": "one\n"})
        status, answer = d.api("POST", "/repos", {"path": os.path.join(root, "src")})
        repo = answer["repo"]
        self.assertEqual(status, 201)
        self.assertEqual((repo["path"], repo["name"], repo["language"], repo["source"]), (root, os.path.basename(root), "JavaScript", "local"))
        self.assertIsInstance(repo["sizeKb"], int)
        self.assertEqual(repo["branch"], git(root, "branch", "--show-current").strip())
        updated = datetime.fromtimestamp(int(git(root, "log", "-1", "--format=%ct")), timezone.utc)
        self.assertEqual(repo["updatedAt"], updated.strftime("%Y-%m-%dT%H:%M:%S.000Z"))
        self.assertEqual((repo["lastScanAt"], repo["missing"]), (None, False))

        self.assertEqual(d.api("POST", "/repos", {"path": root})[0], 409)
        outside = self.temp_dir()
        write(outside, {"file": "x"})
        for bad in [outside, os.path.join(outside, "file"), os.path.join(outside, "none"), ".", "", "a\0b", None, 5, ["x"], "/\ud800"]:
            status, answer = d.api("POST", "/repos", {"path": bad})
            self.assertEqual(status, 400, bad)
            self.assertNotIn(outside, answer["error"])
        self.assertEqual(d.api("POST", "/repos", {})[0], 400)
        self.assertEqual(d.api("POST", "/repos", {"path": root, "x": 1}), (400, {"error": 'unknown or unsuitable field "x"'}))
        self.assertEqual(d.get("/repos")["repos"], [repo])

        git(root, "checkout", "-b", "other")
        self.assertEqual(d.api("POST", "/repos/sync")[1]["repos"][0]["branch"], "other")

        moved = f"{root}-moved"
        os.rename(root, moved)
        self.addCleanup(os.rename, moved, root)
        synced = d.api("POST", "/repos/sync")[1]
        self.assertEqual((synced["repos"][0]["missing"], synced["repos"][0]["branch"], synced["failed"]), (True, "other", []))
        self.assertEqual(d.api("POST", f"/repos/{repo['id']}/runs", {"kind": "secrets"})[0], 409)
        self.assertEqual(d.api("POST", "/scan")[0], 400)
        self.assertEqual(d.api("GET", f"/repos/{repo['id']}/pulls")[0], 400)

        d.store.save_run(stored_run(repo))
        self.assertEqual(d.api("DELETE", f"/repos/{repo['id']}"), (200, {}))
        self.assertEqual(d.get("/repos")["repos"], [])
        self.assertEqual(d.api("DELETE", f"/repos/{repo['id']}")[0], 404)
        self.assertTrue(os.path.exists(os.path.join(moved, "a.js")))
        self.assertEqual(len(os.listdir(os.path.join(d.home, "runs", repo["id"]))), 1)

    def test_a_repository_added_twice_at_once_is_registered_once(self):
        d = self.dashboard()
        roots = [self.temp_repo(), self.temp_repo()]
        with ThreadPoolExecutor(8) as executor:
            statuses = [status for status, _ in executor.map(lambda i: d.api("POST", "/repos", {"path": roots[i % 2]}), range(8))]
        self.assertEqual(sorted(statuses), [201] * 2 + [409] * 6)
        self.assertEqual(sorted(r["path"] for r in d.get("/repos")["repos"]), sorted(roots))

    def test_the_second_registration_waits_for_the_first(self):
        d = self.dashboard()
        root = self.temp_repo()
        save, last_scan = d.store.save_repos, d.server.dashboard._last_scan_at
        saving, gate, arrived = threading.Event(), threading.Event(), threading.Semaphore(0)
        self.addCleanup(gate.set)

        def slow_save(repos):
            if not saving.is_set():
                saving.set()
                gate.wait(20)
            save(repos)

        # The last thing before the registry is read.
        def noting(id):
            arrived.release()
            return last_scan(id)

        with mock.patch.object(d.store, "save_repos", slow_save), mock.patch.object(d.server.dashboard, "_last_scan_at", noting), ThreadPoolExecutor(2) as executor:
            first = executor.submit(d.api, "POST", "/repos", {"path": root})
            self.assertTrue(saving.wait(10) and arrived.acquire(timeout=10))
            second = executor.submit(d.api, "POST", "/repos", {"path": root})
            self.assertTrue(arrived.acquire(timeout=10))
            time.sleep(0.3)
            self.assertFalse(second.done())
            gate.set()
            self.assertEqual((first.result()[0], second.result()[0]), (201, 409))
        self.assertEqual(len(d.get("/repos")["repos"]), 1)

    def test_a_repository_without_a_commit_can_be_added_and_measured(self):
        d = self.dashboard()
        root = self.temp_dir()
        git(root, "init")
        repo = d.add(root)
        self.assertEqual((repo["language"], repo["updatedAt"]), (None, None))
        result = d.get(f"/repos/{repo['id']}/metrics")
        self.assertEqual((len(result["weeks"]), result["topFiles"]), (12, []))

    def test_a_registered_folder_that_lost_its_git_does_not_fall_through_to_a_repository_around_it(self):
        d = self.dashboard()
        inner = os.path.join(self.temp_repo(), "inner")
        write(inner, {"b.js": "x\n"})
        git(inner, "init")
        repo = d.add(inner)
        os.rename(os.path.join(inner, ".git"), os.path.join(inner, "gone"))
        for empty in [False, True]:
            if empty:
                os.mkdir(os.path.join(inner, ".git"))
            self.assertEqual(d.api("GET", f"/repos/{repo['id']}/file?path=b.js&line=1")[0], 409)
            self.assertEqual(d.api("PUT", f"/repos/{repo['id']}/guidance", {"rules": "x"})[0], 409)

    def test_network_and_device_paths_are_refused_before_anything_touches_them(self):
        d = self.dashboard()
        with watched() as touched, mock.patch("openaunt.ui.repo.git") as ran:
            for bad in ["\\\\host.invalid\\share\\x", "//host.invalid/share/x", "/\\host.invalid/x", "\\\\.\\C:\\", "\\\\?\\C:\\x"]:
                status, answer = d.api("POST", "/repos", {"path": bad})
                self.assertEqual(status, 400, bad)
                self.assertIn("network", answer["error"])
        self.assertEqual([p for p in touched if "host.invalid" in p or p.startswith("//./")], [])
        self.assertEqual(ran.mock_calls, [])

    def test_a_repository_whose_work_tree_git_puts_on_a_network_path_is_not_added(self):
        d = self.dashboard()
        later, root = self.temp_repo(), self.temp_repo()
        registered = d.add(later)
        for directory in [root, later]:
            git(directory, "config", "core.worktree", "//openaunt-test.invalid/share/x")
        status, answer = d.api("POST", "/repos", {"path": root})
        self.assertEqual(status, 400)
        # Elsewhere this is a local path that does not exist, so git refuses it first.
        self.assertIn("work tree is on a network path" if os.name == "nt" else "not in a git work tree", answer["error"])
        self.assertEqual(d.get("/repos")["repos"], [registered])
        synced = d.api("POST", "/repos/sync")[1]
        self.assertEqual((synced["repos"][0]["missing"], synced["failed"]), (True, []) if os.name == "nt" else (False, [registered["id"]]))



class ExcerptTest(UiTestCase):
    def test_a_file_excerpt_shows_tracked_files_only_with_secrets_redacted(self):
        d = self.dashboard()
        lines = [f"line {i}" for i in range(1, 31)]
        lines[19] = f'key = "{SECRET}"'

        def key(word):
            return f"-----{word} RSA " + "PRIVATE" + " KEY-----"

        pem = ["top", key("BEGIN"), *["c2VjcmV0"] * 20, key("END"), "after"]
        root = self.temp_repo({".gitignore": ".env\n", "src/a.js": "\n".join(lines) + "\n", "k.pem": "\n".join(pem), "x.bin": "a\0b", "crlf.js": "a\r\nb\r\n", "big.js": "x" * (5 * 1024 * 1024 + 1)})
        write(root, {".env": "hidden\n"})
        outside = self.temp_dir()
        write(outside, {"o.txt": "hidden\n"})
        repo = d.add(root)

        def get(file, line, id=repo["id"]):
            return d.api("GET", f"/repos/{id}/file?path={quote(file)}&line={line}")

        self.assertEqual(get("src/a.js", 11), (200, {"path": "src/a.js", "start": 3, "lines": lines[2:19], "line": 11}))
        self.assertEqual(get("src/a.js", 1)[1]["lines"], lines[:9])
        self.assertEqual(get("src/a.js", 0)[1]["lines"], lines[:8])
        self.assertEqual(get("src/a.js", 999)[1]["lines"], [])
        self.assertEqual(get("crlf.js", 1)[1]["lines"], ["a", "b"])
        redacted = get("src/a.js", 20)[1]["lines"]
        self.assertTrue(redacted[8].startswith('key = "ghp_'))
        self.assertNotIn(SECRET[4:], "".join(redacted))
        # The key starts above this excerpt.
        self.assertEqual(get("k.pem", 20)[1]["lines"], [*["[redacted]"] * 12, "after"])

        for file, expected in [(".env", 403), (".git/config", 403), (f"../{os.path.basename(outside)}/o.txt", 403), (os.path.join(outside, "o.txt"), 403), ("src", 403), ("none.js", 404), ("x.bin", 415), ("big.js", 413)]:
            status, answer = get(file, 1)
            self.assertEqual(status, expected, file)
            self.assertNotIn(outside, answer["error"])
        self.assertEqual(get("src/a.js", 1, "0123456789abcdef")[0], 404)
        self.assertEqual(get("src/a.js", "x")[0], 400)
        self.assertEqual(d.api("GET", f"/repos/{repo['id']}/file")[0], 400)

    def test_a_path_in_a_submodule_is_not_found(self):
        d = self.dashboard()
        root = self.temp_repo()
        git(root, "-c", "protocol.file.allow=always", "submodule", "add", self.temp_repo(), "sub")
        repo = d.add(root)
        for name in ["sub", "sub/a.js", "sub/none.js"]:
            self.assertEqual(d.api("GET", f"/repos/{repo['id']}/file?path={name}&line=1")[0], 404, name)


class GuidanceTest(UiTestCase):
    def test_guidance_files_can_be_read_written_and_removed(self):
        d = self.dashboard()
        root = self.temp_repo()
        url = f"/repos/{d.add(root)['id']}/guidance"
        self.assertEqual(d.get(url), {"rules": NONE, "learnings": NONE})
        self.assertEqual(d.api("PUT", url, {"rules": "flag eval\r\n"}), (200, {"rules": {"text": "flag eval\r\n", "exists": True}, "learnings": NONE}))
        self.assertEqual(Path(root, ".openaunt/rules.md").read_bytes(), b"flag eval\r\n")

        # Two bytes each, so the cap counts bytes and not characters. Nothing is written when one of the two is refused.
        self.assertEqual(d.api("PUT", url, {"learnings": "ok", "rules": "é" * (16 * 1024) + "x"})[0], 413)
        self.assertEqual(d.get(url)["learnings"], NONE)
        self.assertEqual(d.api("PUT", url, {"rules": "é" * (16 * 1024)})[0], 200)
        for bad in [{}, {"rules": 1}, {"rules": None}, {"rules": "a\0"}, {"other": "x"}]:
            self.assertEqual(d.api("PUT", url, bad)[0], 400)

        self.assertEqual(d.api("PUT", url, {"rules": "", "learnings": ""})[1]["rules"], NONE)
        self.assertEqual(os.listdir(os.path.join(root, ".openaunt")), [])

    def test_guidance_is_not_written_through_a_link_over_a_directory_or_to_an_ignored_file(self):
        d = self.dashboard()
        root = self.temp_repo()
        url = f"/repos/{d.add(root)['id']}/guidance"
        outside = self.temp_dir()
        write(outside, {"rules.md": "outside\n"})
        directory = os.path.join(root, ".openaunt")
        rules = os.path.join(directory, "rules.md")

        def refused(*bodies):
            for body in bodies:
                self.assertEqual(d.api("PUT", url, body)[0], 403, body)

        link(self, directory, outside, directory=True)
        refused({"rules": "x"}, {"rules": ""}, {"learnings": "x"})
        self.assertIn("link", d.get(url)["rules"]["error"])
        self.assertEqual(os.listdir(outside), ["rules.md"])
        self.assertEqual(Path(outside, "rules.md").read_text(), "outside\n")
        os.unlink(directory)

        os.makedirs(rules)
        refused({"rules": "x"})
        os.rmdir(rules)
        os.rmdir(directory)

        write(root, {".gitignore": ".openaunt/\n"})
        refused({"rules": "x"})
        self.assertFalse(os.path.exists(directory))
        os.remove(os.path.join(root, ".gitignore"))

        os.mkdir(directory)
        link(self, rules, os.path.join(outside, "rules.md"))
        refused({"rules": "x"}, {"rules": ""})
        self.assertEqual(Path(outside, "rules.md").read_text(), "outside\n")

    def test_a_guidance_file_that_is_not_utf_8_is_reported_and_left_alone(self):
        d = self.dashboard()
        root = self.temp_repo()
        url = f"/repos/{d.add(root)['id']}/guidance"
        for content in ["caf\u00e9\n".encode("latin-1"), "\ufeffrules".encode("utf-16-le"), "rules".encode("utf-16-le")]:
            write(root, {".openaunt/rules.md": content})
            self.assertEqual(d.get(url)["rules"], {"text": None, "exists": True, "notUtf8": True})
            for rules in ["new", ""]:
                status, answer = d.api("PUT", url, {"rules": rules, "learnings": "x"})
                self.assertEqual(status, 409)
                self.assertRegex(answer["error"], "not UTF-8.*untouched")
            self.assertEqual(Path(root, ".openaunt/rules.md").read_bytes(), content)
            self.assertFalse(os.path.exists(os.path.join(root, ".openaunt/learnings.md")))

    def test_guidance_read_while_it_is_written_is_whole(self):
        d = self.dashboard()
        root = self.temp_repo()
        url = f"/repos/{d.add(root)['id']}/guidance"
        texts = ["a" * 30_000, "b" * 30_000]
        d.api("PUT", url, {"rules": texts[0]})

        def call(i):
            return d.api("PUT", url, {"rules": texts[i % 4 // 3]}) if i % 2 else d.api("GET", url)

        with ThreadPoolExecutor(8) as executor:
            for status, answer in executor.map(call, range(40)):
                self.assertEqual(status, 200)
                self.assertIn(answer["rules"]["text"], texts)
        # A run reads the file in a thread that does not know of the lock.
        done = threading.Event()
        rules = os.path.join(root, ".openaunt/rules.md")

        def hold():
            with open(rules, "rb"):
                done.set()
                time.sleep(0.3)

        thread = threading.Thread(target=hold)
        thread.start()
        done.wait(5)
        self.assertEqual(d.api("PUT", url, {"rules": "new"})[1]["rules"]["text"], "new")
        thread.join()

    def test_guidance_does_not_wait_for_that_of_another_repository(self):
        d = self.dashboard()
        slow, other = d.add(self.temp_repo()), d.add(self.temp_repo())
        entered, gate = threading.Event(), threading.Event()
        self.addCleanup(gate.set)

        def slow_git(cwd, *args):
            if cwd == slow["path"] and args[0] == "check-ignore":
                entered.set()
                gate.wait(20)
            return git(cwd, *args)

        with mock.patch("openaunt.ui.repo.git", slow_git), ThreadPoolExecutor(2) as executor:
            held = executor.submit(d.api, "PUT", f"/repos/{slow['id']}/guidance", {"rules": "x"})
            self.assertTrue(entered.wait(10))
            started = time.monotonic()
            self.assertEqual(d.api("PUT", f"/repos/{other['id']}/guidance", {"rules": "y"})[0], 200)
            self.assertEqual(d.get(f"/repos/{other['id']}/guidance")["rules"]["text"], "y")
            self.assertLess(time.monotonic() - started, 8)
            waiting = executor.submit(d.get, f"/repos/{slow['id']}/guidance")
            time.sleep(0.3)
            self.assertFalse(waiting.done())
            gate.set()
            self.assertEqual((held.result()[0], waiting.result()["rules"]["text"]), (200, "x"))


class MetricsTest(UiTestCase):
    def test_metrics_count_commits_authors_lines_tags_and_files(self):
        root = self.temp_dir()
        git(root, "init")
        git(root, "config", "core.autocrlf", "false")

        def commit(date, author, files):
            write(root, files)
            git(root, "add", "-A")
            with mock.patch.dict(os.environ, {"GIT_COMMITTER_DATE": date}):
                git(root, "-c", "user.name=n", "-c", f"user.email={author}@example.com", "commit", "-m", "x")

        commit("2026-10-01T12:00:00Z", "zoe", {"old.js": "1\n"})
        commit("2026-12-27T23:59:59Z", "ann", {"a.js": "1\n2\n3\n", "b.bin": "a\0b"})
        commit("2026-12-28T00:00:00Z", "ann", {"a.js": "1\n2\n4\n5\n"})
        git(root, "tag", "v1")
        git(root, "mv", "a.js", "é b.js")
        commit("2026-12-31T12:00:00Z", "bob", {"c.js": "x\n"})

        # Friday 2027-01-01 is still in ISO week 53 of 2026.
        result = metrics(root, 2, date(2027, 1, 1))
        self.assertEqual(
            result["weeks"],
            [
                {"week": "2026-W52", "start": "2026-12-21", "commits": 1, "added": 3, "removed": 0, "authors": 1},
                {"week": "2026-W53", "start": "2026-12-28", "commits": 2, "added": 3, "removed": 1, "authors": 2},
            ],
        )
        self.assertEqual(len(result["tags"]), 12)
        self.assertEqual(result["tags"][0]["month"], "2026-02")
        self.assertEqual(result["tags"][-2:], [{"month": "2026-12", "count": 1}, {"month": "2027-01", "count": 0}])
        self.assertEqual(
            result["topFiles"],
            [
                {"path": "a.js", "commits": 2, "added": 5, "removed": 1},
                {"path": "c.js", "commits": 1, "added": 1, "removed": 0},
                {"path": "b.bin", "commits": 1, "added": 0, "removed": 0},
                {"path": "é b.js", "commits": 1, "added": 0, "removed": 0},
            ],
        )

    def test_metrics_of_a_partial_clone_say_what_is_missing(self):
        source = self.temp_repo()
        git(source, "config", "uploadpack.allowFilter", "true")
        clone = os.path.join(self.temp_dir(), "clone")
        git(source, "clone", "--no-checkout", "--filter=blob:none", Path(source).as_uri(), clone)
        d = self.dashboard()
        status, answer = d.api("GET", f"/repos/{d.add(clone)['id']}/metrics")
        self.assertEqual(status, 409)
        self.assertIn("partial clone", answer["error"])
        self.assertEqual(self.log, [])

    def test_the_metrics_endpoint_names_no_author_and_checks_weeks(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        result = d.get(f"/repos/{repo['id']}/metrics?weeks=3")
        self.assertEqual((len(result["weeks"]), result["weeks"][2]["commits"], result["weeks"][2]["authors"]), (3, 1, 1))
        self.assertNotIn("example.com", str(result))
        for bad in ["0", "105", "x", "-1", "", "%D9%A3"]:
            self.assertEqual(d.api("GET", f"/repos/{repo['id']}/metrics?weeks={bad}")[0], 400, bad)

    def test_metrics_leave_out_tags_and_commits_with_an_impossible_date(self):
        d = self.dashboard()
        root = self.temp_repo()
        git(root, "tag", "good")
        head = git(root, "rev-parse", "HEAD").strip()
        tree = git(root, "rev-parse", "HEAD^{tree}").strip()
        raw = self.temp_dir()

        def make(type, text):
            write(raw, {"raw": text})
            return git(root, "hash-object", "-t", type, "-w", "--literally", os.path.join(raw, "raw")).strip()

        for i, when in enumerate(["99999999999999 +0000", "nonsense"]):
            git(root, "update-ref", f"refs/tags/odd{i}", make("tag", f"object {head}\ntype commit\ntag odd{i}\ntagger t <t@example.com> {when}\n\nx\n"))
        for when in ["99999999999999 +0000", "nonsense"]:
            git(root, "update-ref", "HEAD", make("commit", f"tree {tree}\nparent {head}\nauthor t <t@example.com> 1 +0000\ncommitter t <t@example.com> {when}\n\nx\n"))
            repo = d.add(root)
            self.assertIn(repo["updatedAt"], [None, "1970-01-01T00:00:00.000Z"])
            result = d.get(f"/repos/{repo['id']}/metrics")
            self.assertEqual(sum(month["count"] for month in result["tags"]), 1)
            self.assertLessEqual(sum(week["commits"] for week in result["weeks"]), 1)
            self.assertEqual(d.api("DELETE", f"/repos/{repo['id']}")[0], 200)


class HostileRepositoryTest(UiTestCase):
    def use_everywhere(self, d, root):
        """Call each endpoint that runs git on a repository with a changed tracked file."""
        repo = d.add(root)
        self.assertEqual(d.api("POST", "/repos/sync")[1]["failed"], [])
        self.assertEqual(d.run(repo, {"kind": "secrets"})["status"], "done")
        self.assertEqual(d.run(repo, {"kind": "secrets", "mode": "staged"})["status"], "done")
        d.get(f"/repos/{repo['id']}/metrics")

    def test_git_does_not_run_the_fsmonitor_command_a_repository_configures(self):
        d = self.dashboard()
        root = self.temp_repo()
        marker = os.path.join(self.temp_dir(), "marker")
        git(root, "config", "core.fsmonitor", f"echo hit > '{slashes(marker)}'; :")
        write(root, {"a.js": "two\n"})
        # Plain git does run it, so the setting is one that works.
        subprocess.run(["git", "status"], cwd=root, check=True, capture_output=True)
        self.assertTrue(os.path.exists(marker))
        os.remove(marker)
        self.use_everywhere(d, root)
        self.assertFalse(os.path.exists(marker))

    def test_git_does_not_fetch_missing_objects_which_would_run_a_configured_ssh_command(self):
        d = self.dashboard()
        root = self.temp_repo()
        marker = os.path.join(self.temp_dir(), "marker")
        for key, value in {
            "core.repositoryFormatVersion": "1",
            "extensions.partialClone": "origin",
            "remote.origin.url": "ssh://host.invalid/x",
            "remote.origin.promisor": "true",
            "core.sshCommand": f"echo hit > '{slashes(marker)}'; :",
        }.items():
            git(root, "config", key, value)
        blob = git(root, "rev-parse", "HEAD:a.js").strip()
        file = os.path.join(root, ".git/objects", blob[:2], blob[2:])
        os.chmod(file, 0o600)
        os.remove(file)
        write(root, {"a.js": "two\n"})
        subprocess.run(["git", "cat-file", "-p", blob], cwd=root, capture_output=True)
        self.assertTrue(os.path.exists(marker))
        os.remove(marker)
        run = d.run(d.add(root), {"kind": "secrets"})
        self.assertEqual((run["status"], run["errors"]), ("failed", ["The run failed; the terminal has the details."]))
        self.assertFalse(os.path.exists(marker))

    def test_a_gitmodules_file_that_git_refuses_is_a_reason_and_no_failure_here(self):
        d = self.dashboard()
        root = self.temp_repo({"a.js": f'key = "{SECRET}"\n'})
        git(root, "-c", "protocol.file.allow=always", "submodule", "add", self.temp_repo(), "sub")
        git(root, "commit", "-m", "sub")
        write(root, {".gitmodules": '[submodule "sub"]\n\tpath = sub\n\turl = ./x\n\tupdate = !touch pwned\n'})
        git(root, "commit", "-am", "hostile")
        repo = d.add(root)
        url = f"/repos/{repo['id']}"
        for target in ["full-preview", "metrics", "guidance", "file?path=a.js", "scans"]:
            status, answer = d.api("GET", f"{url}/{target}")
            self.assertIn(status, [200, 409], target)
            if status == 409:
                self.assertIn(".gitmodules", answer["error"])
        self.assertEqual(d.api("GET", f"{url}/full-preview")[0], 409)
        # The other scanners do without what git refuses.
        run = d.run(repo, {"kind": "review", "mode": "full"})
        self.assertEqual((run["status"], [f["kind"] for f in run["findings"]], list(run["errorsByKind"]), len(run["commit"])), ("done", ["secrets"], ["ai"], 40))
        self.assertFalse(os.path.exists(os.path.join(root, "pwned")) or os.path.exists(os.path.join(root, "sub", "pwned")))

    def test_the_index_of_a_repository_and_of_its_submodule_stay_as_they_are(self):
        d = self.dashboard()
        root = self.temp_repo({"a.js": "one\n", "b.js": "one\n"})
        git(root, "-c", "protocol.file.allow=always", "submodule", "add", self.temp_repo(), "sub")
        git(root, "commit", "-m", "sub")
        # Same content with a new time, which makes git want to refresh the index.
        later = time.time() + 5
        for name in ["b.js", "sub/a.js"]:
            os.utime(os.path.join(root, name), (later, later))
        write(root, {"a.js": "two\n"})

        def state():
            files = [Path(root, name) for name in (".git/index", ".git/modules/sub/index")]
            return [(file.read_bytes(), file.stat().st_mtime_ns) for file in files]

        before = state()
        self.use_everywhere(d, root)
        self.assertEqual(state(), before)
        # The file with only a new time is still not a change.
        self.assertEqual([f["path"] for f in collect_changes(root)["files"]], ["a.js"])


if __name__ == "__main__":
    unittest.main()
