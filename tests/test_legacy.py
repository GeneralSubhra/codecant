"""What users have from before the tool was renamed from OpenCAnt to OpenAunt keeps working, and the old name is nowhere else."""

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path
from unittest import mock

import openaunt
from openaunt import cli, gitdiff, legacy
from openaunt.dast import USER_AGENT, Response
from openaunt.github import SUMMARY_MARKER, finding_marker, inline_body, post_review
from openaunt.llm import connect
from openaunt.scanners.antipatterns import scan_antipatterns
from openaunt.scanners.crypto import scan_crypto
from openaunt.scanners.deadcode import scan_deadcode
from openaunt.scanners.docstrings import scan_docstrings
from openaunt.scanners.duplicates import scan_duplicates
from openaunt.scanners.iac import scan_iac
from openaunt.scanners.sast import scan_sast
from openaunt.secretscan import find_secrets, fixture_reason
from openaunt.tools import read_guidance
from openaunt.ui import clone, move, ownership
from openaunt.ui import github as ui_github
from openaunt.ui import repo as ui_repo
from openaunt.ui import server as ui_server
from openaunt.ui.clone import copy_path, exported
from openaunt.ui.move import settle_data_dir
from openaunt.ui.server import start_server
from openaunt.ui.store import Store, data_dir_in_use, iso_date, now_ms
from test_dast import secure_site
from test_gitdiff import commit_all, temp_dir, temp_repo, write
from test_github import BOT, COMMENTS, INPUT, ISSUE_COMMENTS, REVIEWS, f, fake_fetch
from test_recon import DOMAIN
from test_scanner_docstrings import braces
from test_ui_discovery import DiscoveryCase
from test_ui_security import DAY, WebTestCase, add_target, check_and_wait
from test_ui_security import setUpModule as setUpModule
from test_ui_server import PROJECT, UiTestCase, no_model, stored_run

# Joined at runtime so that no secret-shaped string sits in this file.
SECRET = "gh" + "p_" + "a1" * 18
MARKERS = ("openaunt", "opencant")
OWN_VARIABLES = re.compile("OPENAUNT_|OPENCANT_")


@contextlib.contextmanager
def environment(**variables):
    """The environment with none of the tool's own variables but these."""
    kept = {name: value for name, value in os.environ.items() if not OWN_VARIABLES.match(name)}
    with mock.patch.dict(os.environ, {**kept, **variables}, clear=True):
        yield


class CommandTest(unittest.TestCase):
    def test_the_old_module_runs_the_tool(self):
        for args, name in [(["opencant", "--help"], "Usage: openaunt "), (["opencant.ui", "--help"], "python -m openaunt.ui"), (["opencant.scanners", "--help"], "python -m openaunt.scanners")]:
            result = subprocess.run([sys.executable, "-m", *args], cwd=temp_dir(self), env={**os.environ, "PYTHONPATH": str(PROJECT)}, capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(name, result.stdout)
        self.assertEqual(result.stderr, "")

    def test_the_old_package_has_every_module(self):
        code = "import opencant, opencant.cli, opencant.scanners.run; print(opencant.__version__, opencant.cli.main.__name__)"
        result = subprocess.run([sys.executable, "-c", code], cwd=temp_dir(self), env={**os.environ, "PYTHONPATH": str(PROJECT)}, capture_output=True, text=True)
        self.assertEqual(result.stdout.split(), [openaunt.__version__, "main"], result.stderr)

    def test_both_commands_are_installed_with_the_same_entry_point(self):
        project = tomllib.loads((PROJECT / "pyproject.toml").read_text("utf-8"))
        self.assertEqual(project["project"]["scripts"], {"openaunt": "openaunt.cli:main", "opencant": "openaunt.cli:main"})
        self.assertEqual(project["tool"]["setuptools"]["packages"]["find"]["include"], ["openaunt*", "opencant"])


class VariableTest(unittest.TestCase):
    def test_the_new_name_goes_first_and_the_old_one_is_read_without_it(self):
        for given in ["OPENAUNT_X", "OPENCANT_X"]:
            self.assertEqual(legacy.variable(given, {"OPENAUNT_X": "new", "OPENCANT_X": "old"}), "new")
            self.assertEqual(legacy.variable(given, {"OPENAUNT_X": "", "OPENCANT_X": "old"}), "")
            self.assertEqual(legacy.variable(given, {"OPENCANT_X": "old"}), "old")
            self.assertIsNone(legacy.variable(given, {}))
        self.assertIsNone(legacy.variable("X", {"OPENCANT_X": "old", "OPENAUNT_X": "new"}))

    def test_the_command_line_takes_the_old_ones(self):
        given = {"PROVIDER": "litellm", "MODEL": "m-1", "BASE_URL": "http://127.0.0.1:1/v1"}
        options = cli.parse([])
        with environment(**{f"OPENCANT_{name}": value for name, value in given.items()}):
            connection = cli._connection(options)
            self.assertEqual((connection.provider.id, connection.model, connection.address), ("litellm", "m-1", "http://127.0.0.1:1/v1"))
            with mock.patch.dict(os.environ, {"OPENAUNT_MODEL": "m-2"}):
                self.assertEqual(cli._connection(options).model, "m-2")

    def test_the_key_and_the_choice_of_the_dashboard_take_the_old_one(self):
        address = "http://127.0.0.1:1/v1"
        for variable in ["", "OPENAUNT_API_KEY", "OPENCANT_API_KEY"]:
            self.assertEqual(connect("custom", "m", "", address, variable, env={"OPENCANT_API_KEY": "old-key"}).key, "old-key")
            self.assertEqual(connect("custom", "m", "", address, variable, env={"OPENCANT_API_KEY": "old-key", "OPENAUNT_API_KEY": "new-key"}).key, "new-key")

    def test_the_sign_in_takes_the_old_ones(self):
        with environment(OPENCANT_GITHUB_CLIENT_ID="id", OPENCANT_GITHUB_CLIENT_SECRET="secret", OPENCANT_GITHUB_WEB_URL="https://ghe.example", OPENCANT_GITHUB_API_URL="https://ghe.example/api/v3"):
            github = ui_github.Github()
            self.assertEqual((github._client_id, github._client_secret, github._web_url, github._api_url), ("id", "secret", "https://ghe.example", "https://ghe.example/api/v3"))
        with environment(OPENCANT_GITHUB_WEB_URL="https://ghe.example"), self.assertRaisesRegex(ValueError, "set both"):
            ui_github.Github()

    def test_git_gets_no_secret_under_either_name(self):
        connect("custom", "m", "", "http://127.0.0.1:1/v1", "OPENAUNT_OTHER_KEY", env={})
        secret = [prefix + name for prefix in ("OPENAUNT_", "OPENCANT_") for name in ("GITHUB_CLIENT_SECRET", "API_KEY", "OTHER_KEY")]
        with environment(**dict.fromkeys(secret, "x"), OPENCANT_MODEL="kept"):
            passed = gitdiff.git_environment()
        self.assertEqual([name for name in passed if OWN_VARIABLES.match(name)], ["OPENCANT_MODEL"])


class DataDirectoryTest(UiTestCase):
    def setUp(self):
        super().setUp()
        # In place of the directory of the user that the platform has for data.
        self.place = self.temp_dir()
        self.old, self.new = (os.path.join(self.place, name) for name in ("opencant", "openaunt"))

    def environment(self, **more):
        return environment(**{"APPDATA" if sys.platform == "win32" else "XDG_CONFIG_HOME": self.place}, **more)

    def settle(self):
        said = io.StringIO()
        with self.environment(), contextlib.redirect_stderr(said):
            return settle_data_dir(), said.getvalue()

    def fill(self):
        self.id = "0123456789abcdef"
        self.elsewhere = os.path.join(self.place, "opencant-notes", "repo")
        copy = os.path.join(self.old, "clones", self.id)
        store = Store(self.old)
        store.save_repos([{"id": self.id, "name": "o/r", "source": "github", "path": copy}, {"id": "aa", "name": "mine", "path": self.elsewhere}])
        self.run = stored_run({"id": self.id}, progress=[f"see {copy}", copy, gitdiff.long_path(copy), f'"{copy}'])
        store.save_run(self.run)
        write(self.old, {f"clones/{self.id}/.git/HEAD": "ref", f"clones/{self.id}/paths.json": json.dumps(copy), "states/x.json": b"{\xff", "exports/1/a": "x"})
        os.chmod(os.path.join(self.old, "clones", self.id, ".git", "HEAD"), 0o444)

    def tree(self, directory):
        return {str(path.relative_to(directory)): path.read_bytes() for path in Path(directory).rglob("*") if path.is_file()}

    def test_the_old_one_is_copied_once_and_the_paths_in_it_lead_to_the_copy(self):
        self.fill()
        before = self.tree(self.old)
        used, said = self.settle()
        self.assertEqual(used, self.new)
        self.assertEqual(said.count("\n"), 1)
        for part in ("copied", self.old, self.new, "backup"):
            self.assertIn(part, said)
        self.assertEqual(self.tree(self.old), before)
        self.assertEqual(sorted(os.listdir(self.place)), ["openaunt", "opencant"])
        store, copy = Store(self.new), os.path.join(self.new, "clones", self.id)
        mine, other = store.list_repos()
        self.assertEqual((mine["path"], other["path"]), (copy, self.elsewhere))
        self.assertEqual(copy_path(self.new, mine), copy)
        old = os.path.join(self.old, "clones", self.id)
        # Not in the middle of a text, which only tells what happened.
        self.assertEqual(store.read_run(self.id, self.run["id"])["progress"], [f"see {old}", copy, gitdiff.long_path(copy), f'"{old}'])
        after = self.tree(self.new)
        self.assertEqual({name for name in before if not name.startswith("exports")}, set(after))
        for name in [os.path.join("clones", self.id, "paths.json"), os.path.join("states", "x.json")]:
            self.assertEqual(after[name], before[name])

        store.save_repos([])
        self.assertEqual(self.settle(), (self.new, ""))
        self.assertEqual(store.list_repos(), [])

    def test_nothing_is_copied_over_a_new_one_or_without_an_old_one(self):
        self.assertEqual(self.settle(), (self.new, ""))
        self.assertEqual(os.listdir(self.place), [])
        self.fill()
        write(self.new, {"repos.json": "[]"})
        self.assertEqual(self.settle(), (self.new, ""))
        self.assertEqual(self.tree(self.new), {"repos.json": b"[]"})

    def test_a_copy_that_fails_leaves_nothing_and_the_old_one_is_used(self):
        self.fill()

        def stops(source, target, **options):
            os.mkdir(target)
            shutil.copy(os.path.join(source, "repos.json"), target)
            raise shutil.Error([("a", "b", "disk full")])

        for patch in (mock.patch.object(shutil, "copytree", stops), mock.patch.object(move, "_rewrite_paths", mock.Mock(side_effect=PermissionError))):
            with patch:
                used, said = self.settle()
            self.assertEqual((used, os.listdir(self.place)), (self.old, ["opencant"]))
            self.assertRegex(said, r"\Aopenaunt: the data in .* could not be copied .* still used.*\n\Z")
        self.assertEqual(self.settle()[0], self.new)

    def test_the_dashboard_copies_it_at_its_start_but_not_when_its_port_is_taken(self):
        self.fill()
        taken = self.dashboard()
        with self.environment(), contextlib.redirect_stderr(io.StringIO()) as said:
            with self.assertRaisesRegex(RuntimeError, "already in use"):
                start_server(taken.port, no_model)
            self.assertEqual((os.listdir(self.place), said.getvalue()), (["opencant"], ""))
            # Other commands use the old one until then.
            self.assertEqual(data_dir_in_use(), self.old)
            server = start_server(0, no_model)
        self.addCleanup(server.server_close)
        self.assertIn("copied", said.getvalue())
        self.assertEqual(server.dashboard.directory, self.new)
        self.assertEqual(server.dashboard.store.list_repos()[0]["path"], os.path.join(self.new, "clones", self.id))

    def test_the_variable_works_under_both_names_and_nothing_is_copied(self):
        self.fill()
        first, second = self.temp_dir(), self.temp_dir()
        for variables, used in [({"OPENCANT_HOME": first}, first), ({"OPENCANT_HOME": first, "OPENAUNT_HOME": second}, second)]:
            with self.environment(**variables):
                self.assertEqual((settle_data_dir(), data_dir_in_use()), (used, used))
        self.assertEqual(os.listdir(self.place), ["opencant"])

    def test_when_a_copy_was_fetched_and_used_is_read_under_both_names(self):
        root = self.temp_repo()
        old, new = (os.path.join(root, ".git", name) for name in ("opencant-fetched", "openaunt-fetched"))
        write(root, {".git/opencant-fetched": "2026-01-02T03:04:05.000Z"})
        self.assertEqual(ui_repo.in_iso(ui_repo.fetched_at(root)), "2026-01-02T03:04:05.000Z")
        os.utime(old, (1000, 1000))
        self.assertEqual(clone._used_at(root), 1000)
        clone.note_use(root)
        self.assertGreater(clone._used_at(root), 1000)
        write(root, {".git/openaunt-fetched": "2026-02-02T03:04:05.000Z"})
        os.utime(new, (2000, 2000))
        self.assertEqual((ui_repo.in_iso(ui_repo.fetched_at(root)), clone._used_at(root)), ("2026-02-02T03:04:05.000Z", 2000))


class GuidanceTest(UiTestCase):
    def test_the_old_folder_counts_only_without_a_new_one(self):
        root = temp_repo(self, {".opencant/rules.md": "old rules", ".opencant/learnings.md": "old learnings"})
        old = {"guidance": {"rules": "old rules", "learnings": "old learnings"}, "skipped": []}
        self.assertEqual((read_guidance(root), read_guidance(root, base="HEAD", committed=True)), (old, old))
        # The commit and the working tree each have their own.
        write(root, {".openaunt/rules.md": "new rules"})
        new = {"guidance": {"rules": "new rules"}, "skipped": []}
        self.assertEqual((read_guidance(root), read_guidance(root, base="HEAD", committed=True)), (new, old))
        commit_all(root, {})
        self.assertEqual(read_guidance(root, base="HEAD", committed=True), new)

    def test_the_dashboard_writes_the_new_folder_and_loses_nothing_of_the_old_one(self):
        d = self.dashboard()
        root = self.temp_repo({".opencant/rules.md": "old rules", ".opencant/learnings.md": "old learnings"})
        url = f"/repos/{d.add(root)['id']}/guidance"
        shown = lambda: {kind: d.get(url)[kind]["text"] for kind in ("rules", "learnings")}
        self.assertEqual(shown(), {"rules": "old rules", "learnings": "old learnings"})
        self.assertEqual(d.api("PUT", url, {"rules": "new rules"})[0], 200)
        self.assertEqual(shown(), {"rules": "new rules", "learnings": "old learnings"})
        self.assertEqual({path.name: path.read_text() for path in Path(root, ".opencant").iterdir()}, {"rules.md": "old rules", "learnings.md": "old learnings"})
        # What is removed does not come back from the old one, also not in a commit, which has no empty folder.
        self.assertEqual(d.api("PUT", url, {"rules": "", "learnings": ""})[0], 200)
        commit_all(root, {})
        self.assertEqual((shown(), read_guidance(root, base="HEAD", committed=True)["guidance"]), ({"rules": "", "learnings": ""}, {}))

    def test_an_old_file_that_cannot_be_taken_over_stops_the_change(self):
        d = self.dashboard()
        root = self.temp_repo({".opencant/learnings.md": b"\xff\xfea\0"})
        status, answer = d.api("PUT", f"/repos/{d.add(root)['id']}/guidance", {"rules": "x"})
        self.assertEqual((status, os.path.lexists(os.path.join(root, ".openaunt"))), (409, False))
        self.assertIn(".opencant/learnings.md", answer["error"])

    def test_the_files_for_a_scan_have_the_folder_that_counts(self):
        root = self.temp_repo({"a.js": "one\n", ".opencant/rules.md": "old rules"})
        head = gitdiff.git(root, "rev-parse", "HEAD").strip()
        with exported(ui_github.Github(), self.temp_dir(), "1", root, head, {"a.js"}) as place:
            self.assertEqual(read_guidance(place)["guidance"], {"rules": "old rules"})
        commit_all(root, {".openaunt/learnings.md": ""})
        head = gitdiff.git(root, "rev-parse", "HEAD").strip()
        with exported(ui_github.Github(), self.temp_dir(), "1", root, head, {"a.js", ".opencant/rules.md"}) as place:
            self.assertEqual(read_guidance(place)["guidance"], {})


class MarkerTest(unittest.TestCase):
    def silent(self, scan, files):
        """The files have MARK where the marker goes. Without it there is a finding, and with it none."""
        for mark in ["other", *MARKERS]:
            found = scan(temp_repo(self, {name: text.replace("MARK", mark) for name, text in files.items()}))["findings"]
            self.assertEqual(not found, mark != "other", (scan.__name__, mark, found))

    def test_every_scanner_knows_both(self):
        python = "".join(f"    a{i} = b({i})\n" for i in range(12))
        copied = "".join(f"value_{i} = call_{i}(first_{i}, second_{i})\n" for i in range(40))
        for scan, files in [
            (scan_sast, {"a.py": "eval(a)  # MARK:ignore\n"}),
            (scan_iac, {".github/workflows/a.yml": "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: a/b@v1 # MARK:ignore\n"}),
            (scan_iac, {"Dockerfile": "FROM a:1@sha256:" + "0" * 64 + "\nUSER a\nRUN chmod 777 b # MARK:ignore\n"}),
            (scan_crypto, {"a.py": "import hashlib\nhashlib.md5(a)  # MARK:ignore\n"}),
            (scan_docstrings, {"a.py": f"def f():  # MARK:ignore\n{python}"}),
            (scan_docstrings, {"a.js": braces("export function f() /* MARK:ignore */", 12)}),
            (scan_deadcode, {"a.py": "import b  # MARK:ignore\n"}),
            (scan_duplicates, {"a.py": copied.replace(")\n", ")  # MARK:ignore\n", 1), "b.py": copied}),
            (scan_antipatterns, {"a.py": "a == None  # MARK: ignore\n"}),
            (scan_antipatterns, {"a.js": "// MARK:ignore\nvar a\n"}),
        ]:
            with self.subTest(scan=scan.__name__, file=next(iter(files))):
                self.silent(scan, files)

    def test_secrets(self):
        for mark in MARKERS:
            self.assertEqual(find_secrets(f'a = "{SECRET}"  # {mark}:allow-secret'), [])
            [found] = find_secrets(SECRET)
            self.assertEqual(fixture_reason([f"# {mark}:allow-secret", SECRET], 2, found["fingerprint"], False), "allow-marker")
            [_, line] = ui_repo._lines_around(f'# x\na = "{SECRET}"  # {mark}:allow-secret', 1)["lines"]
            self.assertIn(SECRET, line)


class PullRequestTest(unittest.TestCase):
    def test_comments_of_earlier_runs_are_known(self):
        marker = finding_marker(f()).replace("openaunt", "opencant")
        self.assertRegex(marker, r"\A<!-- opencant:[0-9a-f]{16} -->\Z")
        fetch, calls = fake_fetch({
            f"GET {COMMENTS}": (200, [{"id": 1, "user": BOT, "body": f"old words\n\n{marker}"}]),
            f"GET {ISSUE_COMMENTS}?per_page=100": (200, [{"id": 9, "user": BOT, "body": "<!-- opencant-summary -->\n\n## Old"}]),
        })
        self.assertEqual(post_review(**INPUT, fetch=fetch), {"posted": 0, "alreadyPosted": 1})
        self.assertNotIn(REVIEWS, [call["path"] for call in calls])
        self.assertEqual((calls[-1]["method"], calls[-1]["path"]), ("PATCH", "/repos/o/r/issues/comments/9"))
        self.assertTrue(calls[-1]["body"]["body"].startswith(SUMMARY_MARKER))
        self.assertNotIn("opencant", calls[-1]["body"]["body"] + inline_body(f()))


class HeaderTest(UiTestCase):
    def test_the_token_is_taken_under_both_names(self):
        d = self.dashboard()
        for name in ["X-OpenAunt-Token", "X-OpenCAnt-Token", "x-opencant-token"]:
            self.assertEqual(d.raw("GET", "/api/state", {name: d.token}).status, 200)
            self.assertEqual(d.raw("GET", "/api/state", {name: d.token[:-1]}).status, 401)
        self.assertEqual(d.raw("GET", "/api/state").status, 401)


class OwnershipTest(WebTestCase):
    OLD_FILE = "/.well-known/opencant-verify.txt"

    def verify(self, d, target):
        return d.api("POST", f"/web-targets/{target['id']}/verify")[1]["target"]["verification"]

    def test_a_new_site_is_told_the_new_names(self):
        publish = add_target(self.dashboard(), verify=False)["publish"]
        self.assertNotIn("opencant", json.dumps(publish))
        self.assertEqual((publish["dns"]["names"], publish["file"]["path"]), (["_openaunt-verify.site.test"], "/.well-known/openaunt-verify.txt"))

    def test_the_record_counts_under_either_name_with_either_value(self):
        d = self.dashboard(web=lambda *args: Response(404))
        target = add_target(d, verify=False)
        token = target["publish"]["dns"]["value"].partition("=")[2]
        for name in ["_openaunt-verify.site.test", "_opencant-verify.site.test"]:
            for prefix in ["openaunt-verify=", "opencant-verify="]:
                d.server.dashboard._txt.records = {name: [prefix + token]}
                found = self.verify(d, target)
                self.assertEqual((found["verified"], found.get("name")), (True, name))
        d.server.dashboard._txt.records = {"_opencant-verify.site.test": ["opencant-verify=other"]}
        found = self.verify(d, target)
        self.assertEqual((found["verified"], found["reason"]), (False, "DNS record: value mismatch. File: file not found (status 404)."))

    def test_the_file_counts_under_either_name(self):
        files = {}
        d = self.dashboard(web=lambda scheme, host, port, path, timeout: Response(200, [], files[path]) if path in files else Response(404))
        target = add_target(d, verify=False)
        token = target["publish"]["dns"]["value"].partition("=")[2]
        files[self.OLD_FILE] = f"opencant-verify={token}\n".encode()
        self.assertEqual(self.verify(d, target)["method"], "file")
        files[self.OLD_FILE] = b"opencant-verify=other"
        self.assertEqual(self.verify(d, target)["reason"], "DNS record: record not found. File: value mismatch.")

    def test_an_answer_about_the_old_file_that_is_not_definite_keeps_the_proof(self):
        target = {**self.old_target(), "id": "x"}

        def site(scheme, host, port, path, timeout):
            return Response(503 if path == self.OLD_FILE else 404)

        with self.assertRaisesRegex(ui_repo.HttpError, "The earlier proof is kept"):
            ownership.verify(target, lambda name: [], site)

    def old_target(self, at=None):
        verification = {"verified": True, "method": "dns", "name": "_opencant-verify.site.test", "at": at or iso_date(now_ms()), "reason": None}
        return {
            "id": "20250101T000000000Z-00000000", "origin": "https://site.test", "scheme": "https", "host": "site.test", "port": 443, "token": "0" * 32, "environment": "production",
            "createdAt": iso_date(now_ms() - 40 * DAY), "repoId": None, "label": None, "verification": verification,
        }

    def test_a_proof_from_before_stays_and_passes_its_check_after_30_days(self):
        d = self.dashboard(web=secure_site())
        d.store.save_web_target(self.old_target())
        d.server.dashboard._txt.records = {"_opencant-verify.site.test": ["opencant-verify=" + "0" * 32]}
        with mock.patch.object(ui_server, "WEB_CHECK_PAUSE", 0):
            check_and_wait(d)
            self.assertEqual(d.server.dashboard._txt.asked, [])
            before = iso_date(now_ms() - 31 * DAY)
            d.store.save_web_target(self.old_target(before))
            check_and_wait(d)
        [target] = d.store.web_targets()
        self.assertGreater(target["verification"].pop("at"), before)
        self.assertEqual(target["verification"], {"verified": True, "method": "dns", "reason": None, "name": "_opencant-verify.site.test"})


class DiscoveryTest(DiscoveryCase):
    def test_a_proof_from_before_qualifies_its_domain(self):
        d = self.dashboard()
        target = add_target(d, f"https://{DOMAIN}", verify=False)
        name = f"_opencant-verify.{DOMAIN}"
        stored = d.store.read_web_target(target["id"])
        d.server.dashboard._txt.records = {name: [f"opencant-verify={stored['token']}"]}
        for at in [iso_date(now_ms()), iso_date(now_ms() - 31 * DAY)]:
            d.store.save_web_target({**stored, "verification": {"verified": True, "method": "dns", "name": name, "at": at, "reason": None}})
            self.assertEqual((self.domains(d), d.get("/discoveries/domains")["waiting"]), ([DOMAIN], []))
            with mock.patch.object(ui_server, "DISCOVERY_PAUSE", 0):
                self.assertEqual(self.finished(d)["status"], "done")
        # Only at the domain itself, as ever.
        d.store.save_web_target({**stored, "verification": {"verified": True, "method": "dns", "name": f"_opencant-verify.www.{DOMAIN}", "at": at, "reason": None}})
        self.assertEqual(self.domains(d), [])


# The repository

RENAMED_AT = "fee8717"
RULE_ID = re.compile(r"\bOC-[A-Z][A-Z0-9-]*[0-9]\b")
# Those that were added before the tool was renamed and after that commit.
ADDED = {
    *(f"OC-AP-JS-{number:03}" for number in range(16, 32)), *(f"OC-AP-PY-{number:03}" for number in range(16, 23)), "OC-DEAD-005", "OC-DOC-003", "OC-LONG-001",
}
OLD_NAME = re.compile("opencant|codecant", re.IGNORECASE)
# The old Node implementation, which is being retired, and dated plans and notes.
OLD_PLACES = ("src/", "test/", "package.json", "package-lock.json", "docs/design/", "docs/plans/", "docs/overnight.md")
# What reads the old names, and its tests.
FALLBACKS = ("opencant/__init__.py", "openaunt/legacy.py", "tests/test_legacy.py")
# The name that did not change: see the end of openaunt/legacy.py.
UNCHANGED = re.compile("opencant-passive-check")
# Single lines that keep an old name working, or tell about it, where the module cannot be used.
LINES = {
    "pyproject.toml": ['opencant = "openaunt.cli:main"', 'include = ["openaunt*", "opencant"]'],
    "openaunt/ui/public/app.js": [
        "// From before the tool was renamed from OpenCAnt.",
        "const LEGACY_KEYS = [[localStorage, 'opencant-token', TOKEN], [sessionStorage, 'opencant-local-only', LOCAL_ONLY], [sessionStorage, 'opencant-coverage-repo', COVERAGE_REPO]];",
    ],
    "ide/vscode/extension.js": ["// The settings from before the tool was renamed from OpenCAnt, for each that has no new value.", "const LEGACY_SECTION = 'opencant';"],
    "ide/vscode/test/extension.test.js": ["const [user, workspace] = section === 'openaunt' ? [settings, workspaceSettings] : section === 'opencant' ? [oldSettings, {}] : [];"],
}
UPGRADE_NOTE = re.compile(r"^## Renamed from OpenCAnt$.*?(?=^## |\Z)", re.MULTILINE | re.DOTALL)


class RepositoryTest(unittest.TestCase):
    def git(self, *args):
        return subprocess.run(["git", *args], cwd=PROJECT, capture_output=True, encoding="utf-8")

    def test_the_old_name_is_nowhere_else(self):
        listed = self.git("ls-files", "-z", "--cached", "--others", "--exclude-standard")
        if listed.returncode:
            self.skipTest("not a git repository")
        left = []
        for name in sorted(set(listed.stdout.split("\0")) - {""}):
            if name.startswith(OLD_PLACES) or name in FALLBACKS or not (PROJECT / name).is_file():
                continue
            if OLD_NAME.search(name):
                left.append(name)
            content = (PROJECT / name).read_bytes()
            if b"\0" in content:
                continue
            text = content.decode("utf-8", "replace").replace("\r\n", "\n")
            if name == "README.md":
                text, count = UPGRADE_NOTE.subn("", text)
                self.assertEqual(count, 1)
            allowed = LINES.get(name, [])
            left += [f"{name}: {line.strip()[:200]}" for line in text.split("\n") if OLD_NAME.search(UNCHANGED.sub("", line)) and line.strip() not in allowed]
        self.assertEqual(left, [])

    def test_no_rule_id_changed(self):
        listed = self.git("ls-tree", "-r", "--name-only", RENAMED_AT, "opencant/")
        if listed.returncode:
            self.skipTest("this clone does not have the commit")
        before = {id for name in listed.stdout.split() if name.endswith(".py") for id in RULE_ID.findall(self.git("show", f"{RENAMED_AT}:{name}").stdout)}
        self.assertGreater(len(before), 100)
        now = {id for file in (PROJECT / "openaunt").rglob("*.py") for id in RULE_ID.findall(file.read_text("utf-8"))}
        self.assertEqual((before | ADDED) - now, set())

    def test_what_deliberately_keeps_the_old_name(self):
        self.assertEqual(USER_AGENT, "opencant-passive-check")


if __name__ == "__main__":
    unittest.main()
