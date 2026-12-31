"""Scans of any branch, of either kind of repository, and scans of a part of the files. A bare repository plays GitHub: nothing here reaches the network."""

import hashlib
import os
import re
import subprocess
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

from openaunt import gitdiff
from openaunt.gitdiff import git
from openaunt.scanners.run import identified
from openaunt.ui import clone
from openaunt.ui import github as ui_github
from openaunt.ui import repo as ui_repo
from openaunt.ui import server as ui_server
from openaunt.ui.clone import MAX_BRANCH_COPIES, exported, make_room
from openaunt.ui.repo import is_branch_name, selected_files
from openaunt.ui.store import MAX_RUNS, Store
from test_gitdiff import write
from test_triage import prompt_of
from test_ui_github import BASIC, TOKEN, GithubTestCase, Origin
from test_ui_server import SECRET, UiTestCase, stored_run
from test_ui_triage import Model

EVAL = "eval(x)\n"
OFF = {"scanAiReview": False, "scanOsvLookup": False}
LOCAL = {"kind": "review", "mode": "full", **OFF}
REMOTE = {"kind": "review", "target": "full", **OFF}
AWKWARD = ["feat/a/b", "-x", "--upload-pack=calc", "$(calc)&whoami;|x", "ünï-çødé", "main@1", "a'b\"c", "HEAD", "refs/heads/x", "%PATH%", "n" * 250]


def manifest(root):
    """Every path below, with its size, its hash and when it was changed."""
    found = {}
    for path in sorted(Path(root).rglob("*")):
        info = path.lstat()
        found[str(path.relative_to(root))] = (info.st_size, info.st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest()) if path.is_file() else None
    return found


def files_of(run):
    return {f["file"] for f in run["findings"]}


def sent_files(model):
    """The files that the requests of a triage are about."""
    return {name for body in model.bodies for name in re.findall(r"\w+\.py", prompt_of(body))}


def exports(d):
    place = os.path.join(d.home, "exports")
    return os.listdir(place) if os.path.isdir(place) else []


class LocalTestCase(UiTestCase):
    def branched(self, **options):
        """A dashboard with a repository on main that has main.py, and a branch `feat/x` that has side.py in its place."""
        root = self.temp_repo({"main.py": EVAL, "both.py": EVAL})
        git(root, "branch", "-M", "main")
        git(root, "checkout", "--quiet", "-b", "feat/x")
        os.remove(os.path.join(root, "main.py"))
        write(root, {"side.py": EVAL, ".openaunt/rules.md": "side rules\n"})
        git(root, "add", "-A")
        git(root, "commit", "--quiet", "-m", "side")
        git(root, "checkout", "--quiet", "main")
        d = self.dashboard(**options)
        return d, d.add(root), root

    def url(self, repo, run=None):
        return f"/repos/{repo['id']}" + (f"/scans/{run['id']}" if run else "")

    def plan(self, d, repo, **query):
        return d.get(f"{self.url(repo)}/scan-plan?{urlencode({**{key: str(value).lower() for key, value in OFF.items()}, **query})}")

    def refused(self, d, repo, status, body, message="."):
        given = d.api("POST", f"{self.url(repo)}/runs", body)
        self.assertEqual(given[0], status, given)
        self.assertRegex(given[1]["error"], message)


class NameTest(UiTestCase):
    def test_the_rules_for_names_are_those_of_git(self):
        bad = ["", "a b", "a..b", "a~1", "a^", "a:b", "a?", "a*", "a[b", "a\\b", "/a", "a/", "a//b", ".a", "a/.b", "a.", "a.lock", "a.lock/b", "a@{1}", "a\nb", "a\x7f", "a\0b"]
        for name in [*AWKWARD, "@", "a.b", "a.locks", "a]", "{", "\u202ex", *bad]:
            with self.subTest(name=name):
                allowed = "\0" not in name and subprocess.run(["git", "check-ref-format", f"refs/heads/{name}"], capture_output=True).returncode == 0
                self.assertEqual(is_branch_name(name), allowed)
                self.assertEqual(allowed, name not in bad)
        for other in [None, 5, ["a"], "x" * 256, "\ud800"]:
            self.assertFalse(is_branch_name(other))


class LocalTest(LocalTestCase):
    def test_the_branches_are_listed_whatever_their_names_are(self):
        d, repo, root = self.branched()
        head = git(root, "rev-parse", "HEAD").strip()
        with open(os.path.join(root, ".git", "packed-refs"), "w", encoding="utf-8", newline="\n") as f:
            f.write("# pack-refs with: peeled fully-peeled sorted \n" + "".join(sorted(f"{head} refs/heads/{name}\n" for name in AWKWARD if name != "feat/a/b")))
        d.run(repo, {**LOCAL, "branch": "feat/x"})
        before = manifest(root)
        given = d.get(f"{self.url(repo)}/branches")
        names = [branch["name"] for branch in given["branches"]]
        self.assertEqual(sorted(names), sorted([*(name for name in AWKWARD if name != "feat/a/b"), "main", "feat/x"]))
        self.assertEqual(names[:2], ["main", "feat/x"])
        self.assertEqual((given["total"], given["matching"], given["workingTree"]), (len(names), len(names), {"branch": "main", "commit": head}))
        self.assertEqual(given["branches"][0], {"name": "main", "commit": head, "default": True, "tracked": False, "scanned": False})
        self.assertEqual([given["branches"][1][key] for key in ("tracked", "scanned")], [True, True])
        self.assertEqual([branch["name"] for branch in d.get(f"{self.url(repo)}/branches?search=UPLOAD")["branches"]], ["--upload-pack=calc"])
        with mock.patch.object(ui_server, "MAX_BRANCHES", 3):
            few = d.get(f"{self.url(repo)}/branches")
        self.assertEqual((len(few["branches"]), few["total"]), (3, len(names)))
        # Each can be scanned, and its name is in no command and no path.
        commands = []
        real = subprocess.Popen

        def noted(command, *args, **options):
            commands.append([*command, str(options.get("cwd"))])
            return real(command, *args, **options)

        with mock.patch("subprocess.Popen", noted):
            for name in ["--upload-pack=calc", "$(calc)&whoami;|x", "n" * 250]:
                run = d.run(repo, {**LOCAL, "branch": name})
                self.assertEqual((run["status"], run["branch"], run["commit"]), ("done", name, head))
                self.assertFalse([part for command in commands for part in command if name in part])
        self.assertTrue(commands)
        self.assertEqual(manifest(root), before)

    def test_another_branch_is_scanned_from_its_commit_and_nothing_in_the_repository_changes(self):
        d, repo, root = self.branched()
        write(root, {"main.py": EVAL * 2, "untracked.py": EVAL})
        git(root, "config", "filter.bad.smudge", "calc")
        before = manifest(root)
        run = d.run(repo, {**LOCAL, "branch": "feat/x"})
        self.assertEqual((run["status"], run["errors"], run["branch"], run["commit"]), ("done", [], "feat/x", git(root, "rev-parse", "feat/x").strip()))
        self.assertEqual(files_of(run), {"side.py", "both.py"})
        self.assertNotIn("workingTree", run)
        self.assertEqual((manifest(root), exports(d)), (before, []))
        here = d.run(repo, LOCAL)
        self.assertEqual((files_of(here), here["branch"], here["workingTree"], here["uncommitted"]), ({"main.py", "both.py"}, "main", True, True))
        self.assertEqual(manifest(root), before)
        # The one that is checked out is the working tree, also by its name.
        named = d.run(repo, {**LOCAL, "branch": "main"})
        self.assertEqual((named["workingTree"], named["options"]), (True, here["options"]))

    def test_a_secrets_scan_of_every_file_takes_a_branch(self):
        d, repo, root = self.branched()
        git(root, "checkout", "--quiet", "feat/x")
        write(root, {"key.js": f'key = "{SECRET}"\n'})
        git(root, "add", "-A")
        git(root, "commit", "--quiet", "-m", "key")
        git(root, "checkout", "--quiet", "main")
        before = manifest(root)
        found = d.run(repo, {"kind": "secrets", "mode": "full", "branch": "feat/x"})
        self.assertEqual((found["status"], files_of(found), found["branch"]), ("done", {"key.js"}, "feat/x"))
        self.assertEqual(d.run(repo, {"kind": "secrets", "mode": "full", "branch": "main"})["findings"], [])
        self.assertEqual((manifest(root), exports(d)), (before, []))
        # It is of another branch than what is checked out.
        self.assertEqual(d.get("/findings")["total"], 0)
        self.refused(d, repo, 400, {"kind": "secrets", "mode": "full"})
        self.refused(d, repo, 400, {"kind": "secrets", "mode": "working", "branch": "main"}, "branch")

    def test_what_cannot_be_scanned_is_refused_before_a_run_is_made(self):
        d, repo, root = self.branched()
        for name in ["", "a b", "main~1", "main..feat/x", "../x", "@{-1}", None, 5]:
            self.refused(d, repo, 400, {**LOCAL, "branch": name}, "git allows")
        self.refused(d, repo, 404, {**LOCAL, "branch": "gone"}, 'no branch "gone"')
        self.refused(d, repo, 400, {"kind": "review", "mode": "working", "branch": "feat/x"}, "branch")
        with mock.patch.object(clone, "MAX_EXPORT_FILES", 2):
            self.refused(d, repo, 413, {**LOCAL, "branch": "feat/x"}, "3 files")
        with mock.patch.object(clone, "MAX_EXPORT_BYTES", 10):
            self.refused(d, repo, 413, {**LOCAL, "branch": "feat/x"}, "at most")
        self.assertEqual(d.get("/runs")["runs"], [])

    def test_an_export_is_deleted_after_a_failure_and_after_a_restart(self):
        d, repo, root = self.branched()
        seen = []

        def fail(place, **options):
            seen.append((os.path.dirname(place), sorted(os.listdir(place))))
            raise OSError("x")

        with mock.patch.object(ui_server, "scan_everything", fail):
            self.assertEqual(d.run(repo, {**LOCAL, "branch": "feat/x"})["status"], "failed")
        self.assertEqual(seen, [(os.path.join(d.home, "exports"), [".git", ".openaunt", "both.py", "side.py"])])
        self.assertEqual(exports(d), [])
        d.stop()
        write(d.home, {"exports/20260101T000000000Z-00000000/left.py": "x\n"})
        again = self.dashboard(home=d.home)
        self.assertEqual(exports(again), [])

    def test_the_review_reads_the_files_and_the_rules_of_the_branch(self):
        seen = []

        def make_stage(**options):
            def stage(prompt, schema):
                seen.append((prompt, options["guidance"], options["root"]))
                return {"findings": []} if "findings" in schema["properties"] else {"hypotheses": []}

            return stage

        d, repo, root = self.branched(make_stage=make_stage)
        self.assertEqual(d.run(repo, {**LOCAL, "branch": "feat/x", "scanAiReview": True})["errors"], [])
        [(prompt, guidance, place)] = seen
        self.assertTrue("side.py" in prompt and "main.py" not in prompt)
        self.assertIn("side rules", str(guidance))
        self.assertTrue(place.startswith(os.path.join(d.home, "exports")))
        seen.clear()
        # The rules count also when the scope leaves them out, and what is not selected is not sent.
        scoped = d.run(repo, {**LOCAL, "branch": "feat/x", "scanAiReview": True, "scope": {"include": ["side.py"]}})
        self.assertEqual((scoped["errors"], files_of(scoped)), ([], {"side.py"}))
        self.assertTrue("side.py" in seen[0][0] and "both.py" not in seen[0][0])
        self.assertIn("side rules", str(seen[0][1]))


class TrackedTest(LocalTestCase):
    def test_the_current_findings_and_every_page_about_them_are_of_the_tracked_branch_only(self):
        d, repo, root = self.branched()
        first = d.run(repo, LOCAL)
        id = repo["id"]
        self.assertEqual(d.get("/repos")["repos"][0]["trackedBranch"], "main")

        def answers():
            targets = ["/findings", "/hotlist", "/overview?details=true", "/repos?details=true", "/gates/results", "/gates/results?newest=true", "/sbom/summary", "/sbom/repos", "/cbom/summary", "/cloud/summary", "/reports/quality", "/reports/fixed", "/audits"]
            given = {target: d.get(target) for target in targets}
            # These two are about all runs.
            given["/overview?details=true"].pop("recentRuns")
            for shown in given["/repos?details=true"]["repos"]:
                shown.pop("lastScanAt")
            for compared in given["/reports/fixed"]["repositories"]:
                compared.pop("branches")
            return given

        before = answers()
        side = d.run(repo, {**LOCAL, "branch": "feat/x"})
        self.assertEqual(answers(), before)
        self.assertEqual({f["runId"] for f in before["/findings"]["findings"]}, {first["id"]})
        self.assertEqual({row["runId"] for row in d.get("/gates/results?allBranches=true")["results"]}, {first["id"], side["id"]})
        listed = d.get(f"{self.url(repo)}/scans")
        self.assertEqual(([scan["runId"] for scan in listed["scans"]], listed["latest"]["runId"]), ([side["id"], first["id"]], first["id"]))
        self.assertEqual([(b["name"], b["tracked"], b["scans"], b["newest"]["runId"]) for b in listed["branches"]], [("main", True, 1, first["id"]), ("feat/x", False, 1, side["id"])])
        # Its own pages work.
        self.assertEqual(d.get(f"{self.url(repo, side)}/report")["scan"]["branch"], "feat/x")
        self.assertIn("side.py", {f["file"] for f in d.get(f"{self.url(repo, side)}/findings?details=true")["findings"]})

        # A decision counts on both.
        key = next(f["key"] for f in side["findings"] if f["file"] == "both.py" and f["kind"] == "sast")
        d.api("PUT", f"/repos/{id}/findings/state", {"keys": [key], "state": "dismissed"})
        for run in (first, side):
            self.assertEqual([f["key"] for f in d.get(f"{self.url(repo, run)}/findings?state=dismissed")["findings"]], [key])

        self.assertEqual(d.api("PUT", self.url(repo), {"trackedBranch": "feat/x"})[1]["repo"]["trackedBranch"], "feat/x")
        self.assertEqual({f["runId"] for f in d.get("/findings")["findings"]}, {side["id"]})
        self.assertEqual(d.get("/repos?details=true")["repos"][0]["latestScan"]["runId"], side["id"])
        self.assertEqual(d.get("/overview?details=true")["details"]["newestScans"][0]["trackedBranch"], "feat/x")
        for body, status in [({"trackedBranch": "gone"}, 404), ({"trackedBranch": "a b"}, 400), ({}, 400), ({"trackedBranch": "main", "name": "x"}, 400)]:
            self.assertEqual(d.api("PUT", self.url(repo), body)[0], status, body)

    def test_the_first_scan_decides_which_branch_is_tracked(self):
        d, repo, root = self.branched()
        d.run(repo, {**LOCAL, "branch": "feat/x"})
        d.run(repo, LOCAL)
        self.assertEqual(d.get("/repos")["repos"][0]["trackedBranch"], "feat/x")

    def test_runs_of_earlier_versions_stay_with_the_branch_that_they_counted_for(self):
        d, repo, root = self.branched()
        d.store.save_run(stored_run(repo, findings=identified([{"file": "old.js", "line": 1, "severity": "major", "category": "security", "title": "x", "body": "b", "fingerprint": "x:1"}])))
        self.assertEqual(d.get("/findings")["total"], 1)
        d.api("PUT", self.url(repo), {"trackedBranch": "feat/x"})
        self.assertEqual(d.get("/findings")["total"], 0)
        d.api("PUT", self.url(repo), {"trackedBranch": "main"})
        self.assertEqual(d.get("/findings")["total"], 1)

    def test_fixed_findings_are_those_of_one_branch(self):
        d, repo, root = self.branched()
        for branch in ["main", "feat/x", "main", "feat/x"]:
            d.run(repo, {**LOCAL, "branch": branch})
        given = d.get("/reports/fixed")
        [row] = given["repositories"]
        self.assertEqual((row["branch"], row["scans"], row["branches"], given["fixed"]["total"], given["overall"]["totals"]["new"]), ("main", 2, 2, 0, 0))
        git(root, "checkout", "--quiet", "feat/x")
        write(root, {"side.py": "pass\n"})
        d.run(repo, LOCAL)
        self.assertEqual(d.get("/reports/fixed")["fixed"]["total"], 0)
        side = d.get(f"/reports/fixed?{urlencode({'repo': repo['id'], 'branch': 'feat/x'})}")
        self.assertEqual((side["repositories"][0]["scans"], {f["file"] for f in side["fixed"]["findings"]}, side["current"]), (3, {"side.py"}, {"scanners": None, "ai": None}))
        self.assertEqual(d.api("GET", "/reports/fixed?branch=main")[0], 400)

    def test_the_newest_scan_of_each_branch_is_kept(self):
        store = Store(self.temp_dir())
        scan = {"kind": "review", "options": {"mode": "full", "exclude": []}, "kinds": ["sast"]}
        saved = [stored_run({"id": "aa"}, id=f"20260101T{i:09}Z-00000000", branch="old" if i < 2 else "main", **scan) for i in range(MAX_RUNS + 3)]
        partial = stored_run({"id": "aa"}, id="20250101T000000000Z-00000000", branch="old", **{**scan, "options": {**scan["options"], "scope": {"include": ["a"], "exclude": []}}})
        for run in [partial, *saved]:
            store.save_run(run)
        kept = {run["id"] for run in store.runs("aa")}
        self.assertIn(saved[1]["id"], kept)
        self.assertFalse({saved[0]["id"], partial["id"]} & kept)

    def test_the_code_of_a_finding_is_that_of_its_scan(self):
        d, repo, root = self.branched()
        side, here = d.run(repo, {**LOCAL, "branch": "feat/x"}), d.run(repo, LOCAL)
        path = f"{self.url(repo)}/file"
        self.assertEqual((lambda f: (f["lines"], f["commit"]))(d.get(f"{path}?path=side.py&run={side['id']}")), (["eval(x)"], side["commit"]))
        self.assertEqual(d.api("GET", f"{path}?path=main.py&run={side['id']}")[0], 404)
        self.assertNotIn("commit", d.get(f"{path}?path=main.py&run={here['id']}"))
        git(root, "checkout", "--quiet", "feat/x")
        self.assertEqual(d.get(f"{path}?path=main.py&run={here['id']}")["commit"], here["commit"])
        self.assertEqual(d.api("GET", f"{path}?path=side.py&run=x")[0], 404)


class TriageTest(LocalTestCase):
    def setUp(self):
        super().setUp()
        patch = mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "x"})
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_triage_reads_the_branch_of_its_scan_or_says_that_it_is_gone(self):
        d, repo, root = self.branched()
        model = Model()
        d.server.dashboard._triage_transport = model.transport
        here, side = d.run(repo, LOCAL), d.run(repo, {**LOCAL, "branch": "feat/x"})
        # A newer scan of another branch does not matter.
        self.assertTrue(d.get(f"{self.url(repo, here)}/triage/preview")["isNewest"])
        for call in [("GET", "/triage/preview"), ("POST", "/triage", {})]:
            status, given = d.api(call[0], self.url(repo, side) + call[1], *call[2:])
            self.assertEqual((status, given["code"]), (409, "copy_gone"))
            self.assertRegex(given["error"], "export.*new scan")
        self.assertEqual(d.api("POST", f"{self.url(repo, here)}/triage", {})[0], 202)
        d.idle()
        self.assertEqual(sent_files(model), {"main.py", "both.py"})
        git(root, "checkout", "--quiet", "feat/x")
        status, given = d.api("GET", f"{self.url(repo, here)}/triage/preview")
        self.assertEqual((status, given["code"]), (409, "copy_gone"))
        self.assertRegex(given["error"], "check out main again")


class AuditTest(LocalTestCase):
    def test_an_audit_reads_the_branch_that_it_is_asked_for_and_else_the_tracked_one(self):
        seen = []

        def audited(root, stage, options, say, **more):
            seen.append(sorted(name for name in os.listdir(root) if name.endswith(".py")))
            return {"findings": [], "errors": [], "skipped": [], "surface": {"entryPoints": []}, "usage": None, "status": "complete"}

        d, repo, root = self.branched()
        before = manifest(root)

        def audit(**body):
            status, given = d.api("POST", f"{self.url(repo)}/audits", body)
            self.assertEqual(status, 202, given)
            d.idle()
            return d.get(f"{self.url(repo)}/audits/{given['runId']}")["audit"]

        with mock.patch.object(ui_server, "run_audit", audited):
            self.assertEqual(audit()["branch"], "main")
            side = audit(branch="feat/x")
            self.assertEqual((side["status"], side["branch"], side["commit"]), ("done", "feat/x", git(root, "rev-parse", "feat/x").strip()))
            d.api("PUT", self.url(repo), {"trackedBranch": "feat/x"})
            self.assertEqual(audit()["branch"], "feat/x")
        self.assertEqual(seen, [["both.py", "main.py"], ["both.py", "side.py"], ["both.py", "side.py"]])
        self.assertEqual((manifest(root), exports(d)), (before, []))
        preview = d.get(f"{self.url(repo)}/audits/preview")
        self.assertEqual((preview["downloaded"], preview["branch"], preview["export"]["files"]), (False, "feat/x", 3))
        self.assertTrue(d.get(f"{self.url(repo)}/audits/preview?branch=main")["downloaded"])
        self.assertEqual((d.get("/audits")["total"], d.get("/audits?tracked=true")["total"]), (3, 2))


class ScopeTest(LocalTestCase):
    FILES = {"a.py": EVAL, "src/b.py": EVAL, "src/gen/c.py": EVAL, "docs/d.md": "x\n", "src/e.js": "x\n", "src/[x].py": EVAL, "ünï.py": EVAL}

    def test_a_scope_selects_what_the_exclusions_of_the_scanners_match_and_reads_no_contents(self):
        root = self.temp_repo(self.FILES)
        names = set(self.FILES)
        cases = [
            (["src"], [], {"src/b.py", "src/gen/c.py", "src/e.js", "src/[x].py"}),
            (["*.py"], [], {"a.py", "ünï.py"}),
            (["**/*.py"], ["src/gen/**"], {"a.py", "ünï.py", "src/b.py", "src/[x].py"}),
            ([], ["src"], {"a.py", "docs/d.md", "ünï.py"}),
            (["src/**", "src/b.py", "docs"], ["src/b.py"], {"src/gen/c.py", "src/e.js", "src/[x].py", "docs/d.md"}),
            (["nothing"], [], set()),
            ([], [], names),
        ]
        commands = []

        def noted(cwd, *args):
            commands.append(args)
            return git(cwd, *args)

        with mock.patch.object(gitdiff, "git", noted), mock.patch.object(ui_repo, "git", noted), mock.patch("openaunt.ui.repo.read_text", side_effect=AssertionError):
            for include, exclude, wanted in cases:
                for commit in [None, git(root, "rev-parse", "HEAD").strip()]:
                    self.assertEqual(selected_files(root, include, exclude, commit), (wanted, len(names)), (include, exclude, commit))
        self.assertEqual({args[0] for args in commands}, {"ls-files", "diff", "hash-object"})
        self.assertTrue(all("--name-only" in args for args in commands if args[0] == "diff"))
        for include, exclude, wanted in cases[:-1]:
            left_out = ui_server.excluded_files(root, exclude)
            self.assertEqual(wanted, (ui_server.excluded_files(root, include) if include else names) - left_out - {""})

    def test_a_partial_scan_reads_only_its_files_and_never_stands_for_the_repository(self):
        d = self.dashboard()
        root = self.temp_repo(self.FILES)
        repo = d.add(root)
        whole = d.run(repo, LOCAL)
        write(root, {"src/b.py": f"{EVAL}{EVAL}", "a.py": "pass\n"})
        pages = ["/findings", "/hotlist", "/gates/results", "/gates/results?allBranches=true", "/reports/quality", "/reports/fixed", "/sbom/summary", "/repos?details=true"]

        def answers():
            given = [d.get(page) for page in pages]
            given[-1]["repos"][0].pop("lastScanAt")
            return given

        before, tree = answers(), manifest(root)
        read, real = [], ui_server.scan_everything

        def noted(place, **options):
            read.append((place, sorted(git(place, "ls-files", "-z").split("\0")[:-1]), sorted(str(p.relative_to(place)).replace(os.sep, "/") for p in Path(place).rglob("*.*") if ".git" not in p.parts and p.is_file())))
            return real(place, **options)

        scope = {"include": ["**/*.py"], "exclude": ["src/gen/**"]}
        d.api("PUT", f"{self.url(repo)}/config", {"exclude": ["src/[[]x].py"]})
        with mock.patch.object(ui_server, "scan_everything", noted):
            run = d.run(repo, {**LOCAL, "scope": scope})
        self.assertEqual((run["status"], run["errors"], run["options"]["scope"], run["commit"]), ("done", [], scope, whole["commit"]))
        [(place, listed, there)] = read
        self.assertEqual((listed, there), (["a.py", "src/b.py", "ünï.py"],) * 2)
        # As they are in the working tree.
        self.assertEqual([(f["file"], f["line"]) for f in run["findings"] if f["kind"] == "sast" and f["file"] == "src/b.py"], [("src/b.py", 1), ("src/b.py", 2)])
        self.assertNotIn("a.py", files_of(run))
        self.assertEqual((manifest(root), exports(d), answers()), (tree, [], before))
        scans = d.get(f"{self.url(repo)}/scans")
        self.assertEqual((scans["scans"][0]["scope"], scans["latest"]["runId"], "scope" in scans["scans"][1]), (scope, whole["id"], False))
        self.assertEqual(d.get(f"{self.url(repo, run)}/report")["scan"]["scope"], scope)
        self.assertEqual(d.api("POST", f"{self.url(repo)}/gates/evaluate", {"runId": run["id"]})[0], 409)

        other = d.run(repo, {**LOCAL, "scope": {"exclude": ["src"]}})
        self.assertEqual(files_of(other) & set(self.FILES), {"ünï.py"})

    def test_patterns_are_checked(self):
        d, repo, root = self.branched()
        good = {"include": ["*.py"]}
        for scope, message in [
            ([], "object"),
            ({"only": []}, "only"),
            ({"include": "x"}, "list"),
            ({"include": [""]}, "non-empty"),
            ({"include": [" "]}, "non-empty"),
            ({"exclude": [5]}, "text"),
            ({"include": ["a\nb"]}, "one line"),
            ({"include": ["a\x07"]}, "one line"),
            ({"include": ["../x"]}, "relative"),
            ({"exclude": ["/x"]}, "relative"),
            ({"include": ["x" * 201]}, "200 characters"),
            ({"include": [f"{i}" for i in range(51)]}, "at most 50"),
            ({"include": ["nothing"]}, "selects no tracked file"),
            ({"include": ["both.py"], "exclude": ["both.py"]}, "selects no tracked file"),
        ]:
            self.refused(d, repo, 400, {**LOCAL, "scope": scope}, message)
        self.refused(d, repo, 400, {"kind": "review", "mode": "working", "scope": good}, "scope")
        self.refused(d, repo, 400, {"kind": "secrets", "scope": good}, "scope")
        self.assertEqual(d.get("/runs")["runs"], [])
        self.assertEqual(d.api("GET", f"{self.url(repo)}/scan-plan?{urlencode({'include': 'x' * 201})}")[0], 400)
        fifty = {"include": ["both.py", *(f"{i:0200}" for i in range(49))], "exclude": []}
        self.assertEqual(d.run(repo, {**LOCAL, "scope": fifty})["options"]["scope"], fifty)

    def test_the_plan_counts_the_files_and_knows_a_scan_of_the_same(self):
        d, repo, root = self.branched()
        self.assertEqual(self.plan(d, repo), {"branch": "main", "commit": git(root, "rev-parse", "HEAD").strip(), "clean": True, "files": {"selected": 2, "total": 2, "commit": git(root, "rev-parse", "HEAD").strip()}, "same": None})
        run = d.run(repo, LOCAL)
        same = {"runId": run["id"], "at": run["finishedAt"], "errorCount": 0}
        self.assertEqual(self.plan(d, repo)["same"], same)
        # Other options, or another scope.
        self.assertIsNone(self.plan(d, repo, scanResolveUnpinned="true")["same"])
        scoped = self.plan(d, repo, include="main.py")
        self.assertEqual((scoped["same"], scoped["files"]["selected"], scoped["files"]["total"]), (None, 1, 2))
        self.assertEqual(self.plan(d, repo, include="nothing")["files"]["selected"], 0)
        # What is not committed always means a new scan.
        write(root, {"main.py": "changed\n"})
        self.assertEqual([self.plan(d, repo)[key] for key in ("clean", "same")], [False, None])
        dirty = d.run(repo, LOCAL)
        git(root, "checkout", "--quiet", "--", "main.py")
        self.assertTrue(dirty["uncommitted"])
        self.assertEqual([self.plan(d, repo)[key] for key in ("clean", "same")], [True, None])
        run = d.run(repo, LOCAL)
        self.assertEqual(self.plan(d, repo)["same"]["runId"], run["id"])
        # A partial one is the newest now, and is the same as itself only.
        part = d.run(repo, {**LOCAL, "scope": {"include": ["main.py"]}})
        self.assertIsNone(self.plan(d, repo)["same"])
        self.assertEqual(self.plan(d, repo, include="main.py")["same"]["runId"], part["id"])
        # The other branch, by its commit.
        side = d.run(repo, {**LOCAL, "branch": "feat/x"})
        found = self.plan(d, repo, branch="feat/x")
        self.assertEqual((found["same"]["runId"], found["clean"], found["files"]["selected"]), (side["id"], None, 3))
        d.api("PUT", f"{self.url(repo)}/config", {"exclude": ["side.py"]})
        found = self.plan(d, repo, branch="feat/x")
        self.assertEqual((found["same"], found["files"]["selected"]), (None, 2))
        git(root, "commit", "--quiet", "--allow-empty", "-m", "later")
        self.assertIsNone(self.plan(d, repo)["same"])
        self.assertEqual(d.api("GET", f"{self.url(repo)}/scan-plan?branch=gone")[0], 404)

    def test_a_scope_works_before_the_first_commit(self):
        d = self.dashboard()
        root = self.temp_dir()
        git(root, "init", "--initial-branch=main")
        write(root, {"a.py": EVAL, "b.py": EVAL})
        git(root, "add", "-A")
        run = d.run(d.add(root), {**LOCAL, "scope": {"include": ["a.py"]}})
        self.assertEqual((run["errors"], files_of(run), run["commit"]), ([], {"a.py"}, None))

    def test_an_export_of_selected_files_stands_alone(self):
        d, repo, root = self.branched()
        before = manifest(root)
        with exported(d.server.dashboard.github, d.home, "x", root, git(root, "rev-parse", "HEAD").strip(), {"main.py"}) as place:
            self.assertFalse(os.path.exists(os.path.join(place, ".git", "objects", "info", "alternates")))
            self.assertEqual(git(place, "ls-tree", "-r", "--name-only", "HEAD").split(), ["main.py"])
        self.assertEqual((manifest(root), exports(d)), (before, []))


class RemoteTest(GithubTestCase):
    def remote(self, **options):
        """GitHub with main.py on main, and side.py in its place on `feat/x`."""
        self.origin = Origin(self)
        self.origin.commit({"main.py": EVAL, "both.py": EVAL})
        os.remove(os.path.join(self.origin.work, "main.py"))
        self.side = self.origin.commit({"side.py": EVAL}, "refs/heads/feat/x")
        git(self.origin.work, "reset", "--quiet", "--hard", "HEAD~1")
        d = self.repositories(bare=self.origin.bare, **options)
        return d, d.open()

    def copies(self, d, repo):
        place = os.path.join(d.home, "branches", repo["id"])
        return sorted(os.listdir(place)) if os.path.isdir(place) else []

    def lists(self, d):
        return sum("ls-remote" in command for command, _ in d.commands)

    def test_the_branches_come_from_one_request_of_git_that_is_kept(self):
        d, repo = self.remote()
        head = git(self.origin.bare, "rev-parse", "main").strip()
        with open(os.path.join(self.origin.bare, "packed-refs"), "w", encoding="utf-8", newline="\n") as f:
            f.write("# pack-refs with: peeled fully-peeled sorted \n" + "".join(sorted(f"{head} refs/heads/{name}\n" for name in AWKWARD if name != "feat/a/b")))
        url, asked = f"/repos/{repo['id']}/branches", len(d.requests)
        given = d.get(url)
        names = [branch["name"] for branch in given["branches"]]
        self.assertEqual(sorted(names), sorted([*(name for name in AWKWARD if name != "feat/a/b"), "main", "feat/x"]))
        self.assertEqual((given["branches"][0], given["workingTree"]), ({"name": "main", "commit": head, "default": True, "tracked": True, "scanned": False}, None))
        self.assertEqual(d.get(url)["readAt"], given["readAt"])
        # Also when it is asked for again, for ten seconds.
        for _ in range(3):
            self.assertEqual(d.get(f"{url}?refresh=true")["readAt"], given["readAt"])
        self.assertEqual((self.lists(d), len(d.requests)), (1, asked))
        self.later(11_000)
        self.assertEqual((d.get(url)["readAt"], self.lists(d)), (given["readAt"], 1))
        d.get(f"{url}?refresh=true")
        self.assertEqual(self.lists(d), 2)
        self.later(140_000)
        d.get(url)
        self.assertEqual(self.lists(d), 3)
        command, env = next(call for call in d.commands if "ls-remote" in call[0])
        self.assertEqual(command[command.index("ls-remote") :], ["ls-remote", "--quiet", "--heads", "https://github.com/octo/app.git"])
        self.assertEqual(env["GIT_CONFIG_VALUE_0"], f"Authorization: Basic {BASIC}")
        self.assert_no_token(d)
        # Signing out forgets them.
        d.github("DELETE", "")
        d.get(url)
        self.assertEqual((self.lists(d), [TOKEN for value in d.commands[-1][1].values() if BASIC in value]), (4, []))

    def test_a_list_that_fails_says_why(self):
        d, repo = self.remote(signed_in=False, intercept=lambda command, cwd: (128, "", "fatal: could not read Username") if "ls-remote" in command else None)
        status, given = d.api("GET", f"/repos/{repo['id']}/branches")
        self.assertEqual(status, 502)
        self.assertRegex(given["error"], "private and need a sign-in")
        d.intercept = lambda command, cwd: (0, "x" * ui_github.MAX_OUTPUT, "") if "ls-remote" in command else None
        self.assertRegex(d.api("GET", f"/repos/{repo['id']}/branches")[1]["error"], "more branches than")

    def test_a_branch_has_a_copy_of_its_own(self):
        d, repo = self.remote()
        first = d.run(repo, REMOTE)
        self.assertEqual((files_of(first), first["branch"], "branch" in first["options"], self.copies(d, repo), self.lists(d)), ({"main.py", "both.py"}, "main", False, [], 0))
        before = manifest(d.copy(repo))
        run = d.run(repo, {**REMOTE, "branch": "feat/x"})
        self.assertEqual((run["status"], run["errors"], files_of(run), run["branch"], run["commit"]), ("done", [], {"side.py", "both.py"}, "feat/x", self.side))
        self.assertEqual((manifest(d.copy(repo)), exports(d)), (before, []))
        [copy] = self.copies(d, repo)
        self.assertRegex(copy, r"\A[0-9a-f]{16}\Z")
        # The name is in the reference of the fetch only, and in no path.
        named = [part for command, _ in d.commands for part in command if "feat/x" in part]
        self.assertEqual(named, ["+refs/heads/feat/x:refs/openaunt/branch"])
        self.assertFalse([path for path in Path(d.home).rglob("*") if "feat" in str(path.relative_to(d.home))])
        self.assert_no_token(d)

        # The current findings are those of the default branch, until another one is tracked.
        self.assertEqual({f["runId"] for f in d.get("/findings")["findings"]}, {first["id"]})
        d.api("PUT", f"/repos/{repo['id']}", {"trackedBranch": "feat/x"})
        self.assertEqual({f["runId"] for f in d.get("/findings")["findings"]}, {run["id"]})
        file = f"/repos/{repo['id']}/file"
        self.assertEqual(d.get(f"{file}?path=side.py&run={run['id']}")["lines"], ["eval(x)"])
        self.assertEqual(d.api("GET", f"{file}?path=main.py&run={run['id']}")[0], 404)
        plan = d.get(f"/repos/{repo['id']}/scan-plan?{urlencode({'branch': 'feat/x', 'scanAiReview': 'false', 'scanOsvLookup': 'false'})}")
        self.assertEqual((plan["same"]["runId"], plan["files"]), (run["id"], {"selected": 2, "total": 2, "commit": self.side}))
        secrets = d.run(repo, {"kind": "secrets", "branch": "feat/x"})
        self.assertEqual((secrets["status"], secrets["branch"]), ("done", "feat/x"))
        # It goes with the repository.
        self.assertEqual(d.api("DELETE", f"/repos/{repo['id']}", {})[0], 200)
        self.assertEqual(self.copies(d, repo), [])

    def test_names_that_look_like_options_and_commands_are_only_references(self):
        d, repo = self.remote()
        head = git(self.origin.bare, "rev-parse", "main").strip()
        names = [name for name in AWKWARD if name not in ("feat/a/b", "HEAD")]
        with open(os.path.join(self.origin.bare, "packed-refs"), "w", encoding="utf-8", newline="\n") as f:
            f.write("# pack-refs with: peeled fully-peeled sorted \n" + "".join(sorted(f"{head} refs/heads/{name}\n" for name in names)))
        for name in names:
            with self.subTest(name=name):
                d.commands.clear()
                run = d.run(repo, {"kind": "secrets", "branch": name})
                self.assertEqual((run["status"], run["branch"], run["commit"]), ("done", name, head))
                self.assertEqual([part for command, _ in d.commands for part in command if name in part], [f"+refs/heads/{name}:refs/openaunt/branch"])

    def test_a_branch_that_was_deleted_on_github_is_named(self):
        d, repo = self.remote()
        git(self.origin.bare, "update-ref", "-d", "refs/heads/feat/x")
        body = {**REMOTE, "branch": "feat/x"}
        status, given = d.api("POST", f"/repos/{repo['id']}/runs", body)
        self.assertEqual((status, d.get("/runs")["runs"]), (404, []))
        self.assertIn('no branch "feat/x"', given["error"])
        # Deleted after the list was read.
        self.later(11_000)
        with mock.patch.object(d.server.dashboard.github, "branches", return_value=({"feat/x": self.side}, "")):
            self.assertRegex(d.run(repo, body)["errors"][0], "GitHub does not have this branch")
        self.assertEqual(self.copies(d, repo), [])

    def test_at_most_five_copies_are_kept_and_never_without_the_one_in_use(self):
        d, repo = self.remote()
        names = [f"b{i}" for i in range(MAX_BRANCH_COPIES + 1)]
        for name in names:
            git(self.origin.bare, "branch", name, "main")
        path = lambda name: clone.branch_copy_path(d.home, {"id": repo["id"]}, name)
        runs = {}
        for i, name in enumerate(names):
            runs[name] = d.run(repo, {**REMOTE, "branch": name})
            os.utime(os.path.join(path(name), ".git", ui_repo.FETCHED), (1000 + i, 1000 + i))
            if i == MAX_BRANCH_COPIES - 1:
                # Used again, as by a triage.
                clone.note_use(path("b0"))
        self.assertEqual({name for name in names if os.path.exists(path(name))}, set(names) - {"b1"})
        status, given = d.api("GET", f"/repos/{repo['id']}/scans/{runs['b1']['id']}/triage/preview")
        self.assertEqual((status, given["code"]), (409, "copy_gone"))
        self.assertIn("a new scan", given["error"])
        # The oldest is in use.
        make_room(d.home, repo, path("b2"))
        self.assertEqual({name for name in names if os.path.exists(path(name))}, set(names) - {"b1"})
        with mock.patch.object(clone, "MAX_BRANCH_COPIES", 1):
            make_room(d.home, repo, path("b2"))
        self.assertEqual([name for name in names if os.path.exists(path(name))], ["b2"])

    def test_a_job_reads_its_own_copy_and_a_triage_that_of_its_scan(self):
        d, repo = self.remote()
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "x"}):
            model = Model()
            d.server.dashboard._triage_transport = model.transport
            side = d.run(repo, {**REMOTE, "branch": "feat/x"})
            d.run(repo, REMOTE)
            self.assertEqual(d.api("POST", f"/repos/{repo['id']}/scans/{side['id']}/triage", {})[0], 202)
            d.idle()
        self.assertEqual(sent_files(model), {"side.py", "both.py"})

    def test_a_partial_scan_of_a_branch(self):
        d, repo = self.remote()
        run = d.run(repo, {**REMOTE, "branch": "feat/x", "scope": {"include": ["side.py"]}})
        self.assertEqual((run["errors"], files_of(run), run["commit"], exports(d)), ([], {"side.py"}, self.side, []))
        whole = d.run(repo, {**REMOTE, "scope": {"include": ["nothing"]}})
        self.assertEqual((whole["status"], whole["errors"]), ("failed", [ui_server.NOTHING_SELECTED]))
        self.assertEqual(d.get("/findings")["total"], 0)


class RouteTest(LocalTestCase):
    def test_the_new_routes_need_the_token_json_and_known_values(self):
        d, repo, root = self.branched()
        run = d.run(repo, LOCAL)
        url = self.url(repo)
        targets = [f"{url}/branches", f"{url}/scan-plan", f"{url}/file?path=main.py&run={run['id']}", f"{url}/full-preview?branch=feat%2Fx", f"{url}/audits/preview?branch=feat%2Fx", f"/reports/fixed?repo={repo['id']}&branch=feat%2Fx", "/gates/results?allBranches=true", "/audits?tracked=true"]
        before = manifest(d.home), manifest(root)
        for target in targets:
            self.assertEqual(d.api("GET", target, headers={})[0], 401, target)
            self.assertEqual(d.api("GET", target)[0], 200, target)
        self.assertEqual((manifest(d.home), manifest(root)), before)
        self.assertEqual(d.api("PUT", url, {"trackedBranch": "main"}, headers={})[0], 401)
        self.assertEqual(d.raw("PUT", f"/api{url}", {"X-OpenAunt-Token": d.token, "Content-Type": "text/plain"}, "{}").status, 415)
        for target in [f"{url}/branches?refresh=1", f"{url}/scan-plan?scanAiReview=x", f"{url}/scan-plan?branch=a..b", f"{url}/full-preview?branch=a..b", "/gates/results?allBranches=1", "/audits?tracked=1"]:
            self.assertEqual(d.api("GET", target)[0], 400, target)
        for path in ["branches", "scan-plan"]:
            self.assertEqual(d.api("GET", f"/repos/0123456789abcdef/{path}")[0], 404)
        self.assertEqual(manifest(root), before[1])

    def test_a_preview_of_another_branch_exports_nothing(self):
        d, repo, root = self.branched()
        before = manifest(d.home)
        given = d.get(f"{self.url(repo)}/full-preview?branch=feat%2Fx")
        self.assertEqual((given["downloaded"], given["branch"], given["commit"], given["export"]["files"]), (False, "feat/x", git(root, "rev-parse", "feat/x").strip(), 3))
        self.assertEqual(manifest(d.home), before)


if __name__ == "__main__":
    unittest.main()
