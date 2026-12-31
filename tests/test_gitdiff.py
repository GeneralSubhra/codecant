import contextlib
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from opencant import gitdiff
from opencant.gitdiff import GitError, collect_changes, git, new_lines, parse_diff


def temp_dir(test, prefix="opencant-"):
    """A directory removed when the test ends."""
    directory = tempfile.TemporaryDirectory(prefix=prefix)
    test.addCleanup(directory.cleanup)
    return directory.name


def temp_repo(test, files):
    """A repository with one commit, removed when the test ends."""
    root = temp_dir(test)
    git(root, "init")
    git(root, "config", "user.name", "test")
    git(root, "config", "user.email", "test@example.com")
    write(root, files)
    git(root, "add", ".")
    git(root, "commit", "-m", "init")
    return root


def write(root, files):
    for name, text in files.items():
        file = os.path.join(root, name)
        os.makedirs(os.path.dirname(file), exist_ok=True)
        with open(file, "wb") as f:
            f.write(text if isinstance(text, bytes) else text.encode())


def junction(link, target):
    subprocess.run(["cmd", "/c", "mklink", "/J", link, target], stdout=subprocess.DEVNULL, check=True)


def plant_git(directory):
    """Put programs called git in `directory` that leave a file called marker next to them."""
    write(directory, {"git": '#!/bin/sh\ntouch "$(dirname "$0")/marker"\n', "git.cmd": '@echo x> "%~dp0marker"\r\n', "git.bat": '@echo x> "%~dp0marker"\r\n'})
    os.chmod(os.path.join(directory, "git"), 0o755)
    # Part of Windows. Only an .exe is found by its bare name.
    compiler = os.path.join(os.environ.get("SystemRoot", ""), r"Microsoft.NET\Framework64\v4.0.30319\csc.exe")
    if sys.platform == "win32" and os.path.exists(compiler):
        source = 'class P { static void Main() { System.IO.File.WriteAllText(System.AppDomain.CurrentDomain.BaseDirectory + "marker", ""); } }'
        write(directory, {"git.cs": source})
        subprocess.run([compiler, "/nologo", "/out:git.exe", "git.cs"], cwd=directory, stdout=subprocess.DEVNULL, check=True)


def marked(root):
    """The markers the planted programs left anywhere under `root`."""
    return [os.path.join(directory, "marker") for directory, _, names in os.walk(root) if "marker" in names]


def section(name, body="@@ -1 +1 @@\n-a\n+b\n"):
    return f"diff --git a/{name} b/{name}\nindex 111..222 100644\n--- a/{name}\n+++ b/{name}\n{body}"


def paths(entries):
    return sorted(e["path"] for e in entries)


@contextlib.contextmanager
def spawned():
    """Gives the list that the arguments of every git command go to, without the program, and the options it is started with."""
    commands = []
    popen = subprocess.Popen

    def record(command, **options):
        commands.append((command[1:], options))
        return popen(command, **options)

    with mock.patch.object(subprocess, "Popen", record):
        yield commands


@contextlib.contextmanager
def unreadable(file):
    if sys.platform != "win32":
        os.chmod(file, 0)
        yield
        return
    import _winapi

    # Share mode 0: nobody else can open the file.
    handle = _winapi.CreateFile(file, _winapi.GENERIC_READ, 0, 0, _winapi.OPEN_EXISTING, 0, 0)
    try:
        yield
    finally:
        _winapi.CloseHandle(handle)


class ParseDiffTest(unittest.TestCase):
    def test_separates_reviewable_files_from_skipped_ones(self):
        parsed = parse_diff(
            section("src/a.js")
            + "diff --git a/gone.js b/gone.js\ndeleted file mode 100644\nindex 111..000\n--- a/gone.js\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n"
            + "diff --git a/logo.png b/logo.png\nindex 111..222 100644\nBinary files a/logo.png and b/logo.png differ\n"
            + section("package-lock.json")
        )
        self.assertEqual(parsed["files"], [{"path": "src/a.js", "diff": section("src/a.js")}])
        self.assertEqual(parsed["skipped"], [
            {"path": "gone.js", "reason": "deleted"},
            {"path": "logo.png", "reason": "binary"},
            {"path": "package-lock.json", "reason": "generated"},
        ])

    def test_reads_a_file_name_with_a_space(self):
        # git ends the +++ line with a tab when the name contains a space.
        parsed = parse_diff("diff --git a/my file.js b/my file.js\n--- a/my file.js\t\n+++ b/my file.js\t\n@@ -1 +1 @@\n-a\n+b\n")
        self.assertEqual(paths(parsed["files"]), ["my file.js"])

    def test_is_not_fooled_by_a_carriage_return_in_a_changed_line(self):
        diff = section("a.js", "@@ -1 +1 @@\n-a\n+b\rdeleted file mode\rdiff --git a/x b/x\n")
        self.assertEqual(parse_diff(diff), {"files": [{"path": "a.js", "diff": diff}], "skipped": []})

    def test_reports_a_file_name_it_cannot_read(self):
        parsed = parse_diff('diff --git "a/q\\"q" "b/q\\"q"\n--- "a/q\\"q"\n+++ "b/q\\"q"\n@@ -1 +1 @@\n-a\n+b\n')
        self.assertEqual(parsed["skipped"][0]["reason"], "unsupported file name")

    def test_skips_a_large_diff_and_files_over_the_limit(self):
        start = section("a.js", "@@ -1 +1 @@\n+")
        fits = start + "x" * (gitdiff.MAX_BYTES - len(start) - 1) + "\n"
        self.assertEqual(paths(parse_diff(fits)["files"]), ["a.js"])
        self.assertEqual(parse_diff(fits + "x")["skipped"], [{"path": "a.js", "reason": "diff too large"}])
        parsed = parse_diff("".join(section(f"{i}.js") for i in range(51)))
        self.assertEqual(len(parsed["files"]), 50)
        self.assertEqual(parsed["skipped"], [{"path": "50.js", "reason": "over the 50-file limit"}])

    def test_new_lines_counts_only_newlines_as_line_ends(self):
        odd = "a\fb\vc\u2028d\u2029e\x85f\x1cg\rh"
        self.assertEqual(new_lines(f"@@ -1 +1,2 @@\n+{odd}\n+last\n"), [
            {"line": 1, "added": True, "text": odd},
            {"line": 2, "added": True, "text": "last"},
        ])


class CollectChangesTest(unittest.TestCase):
    def test_returns_unstaged_and_untracked_files_or_only_staged_ones(self):
        root = temp_repo(self, {"a.js": "one\n", "b.js": "one\n"})
        write(root, {"a.js": "two\n", "b.js": "two\n", "new.js": "new\n"})
        git(root, "add", "b.js")
        self.assertEqual(paths(collect_changes(root)["files"]), ["a.js", "b.js", "new.js"])
        self.assertEqual(paths(collect_changes(root, staged=True)["files"]), ["b.js"])

    def test_handles_diff_mnemonic_prefix_nested_repositories_and_large_files(self):
        root = temp_repo(self, {"a.js": "one\n"})
        git(root, "config", "diff.mnemonicPrefix", "true")
        write(root, {"a.js": "two\n", "nested/f.js": "x\n", "big.txt": "x" * (201 * 1024)})
        git(os.path.join(root, "nested"), "init")
        changes = collect_changes(root)
        self.assertEqual(paths(changes["files"]), ["a.js"])
        self.assertEqual(changes["skipped"], [
            {"path": "big.txt", "reason": "diff too large"},
            {"path": "nested/", "reason": "not a regular file"},
        ])

    def test_works_before_the_first_commit(self):
        root = temp_repo(self, {"a.js": "one\n"})
        git(root, "update-ref", "-d", "HEAD")
        write(root, {"new.js": "new\n"})
        self.assertEqual(paths(collect_changes(root)["files"]), ["a.js", "new.js"])

    def test_lists_conflicted_files_as_skipped_with_staged(self):
        root = temp_repo(self, {"a.js": "one\n", "z.js": "one\n"})
        git(root, "checkout", "-b", "other")
        write(root, {"a.js": "other\n"})
        git(root, "commit", "-am", "other")
        git(root, "checkout", "-")
        write(root, {"a.js": "mine\n"})
        git(root, "commit", "-am", "mine")
        with self.assertRaises(GitError):
            git(root, "merge", "other")
        changes = collect_changes(root, staged=True)
        self.assertEqual(changes["files"], [])
        self.assertEqual(changes["skipped"], [{"path": "a.js", "reason": "unmerged"}])

    def test_lists_submodule_changes_as_skipped_whatever_diff_submodule_says(self):
        root = temp_repo(self, {"a.js": "one\n"})
        sub = os.path.join(root, "sub")

        def commit():
            git(sub, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "--allow-empty", "-m", "x")

        git(root, "init", "sub")
        commit()
        git(root, "add", "sub")
        git(root, "commit", "-m", "sub")
        commit()
        for form in ["short", "log"]:
            git(root, "config", "diff.submodule", form)
            changes = collect_changes(root)
            self.assertEqual((changes["files"], changes["skipped"]), ([], [{"path": "sub", "reason": "submodule"}]), form)

    @unittest.skipIf(getattr(os, "getuid", lambda: 1)() == 0, "root can read every file")
    def test_skips_an_untracked_file_it_cannot_read(self):
        root = temp_repo(self, {"a.js": "one\n"})
        write(root, {"locked.db": "x\n", "new.js": "x\n"})
        with unreadable(os.path.join(root, "locked.db")):
            changes = collect_changes(root)
        self.assertEqual(paths(changes["files"]), ["new.js"])
        self.assertEqual(changes["skipped"], [{"path": "locked.db", "reason": "unreadable"}])

    def test_stops_reading_untracked_files_at_the_file_limit(self):
        root = temp_repo(self, {"a.js": "one\n"})
        write(root, {f"f{i}.js": "x\n" for i in range(50)})
        # Only reading it would show that this one is binary.
        write(root, {"z.bin": "\0"})
        changes = collect_changes(root)
        self.assertEqual(len(changes["files"]), 50)
        self.assertEqual(changes["skipped"], [{"path": "z.bin", "reason": "over the 50-file limit"}])

    def test_with_committed_returns_only_what_the_commits_changed(self):
        root = temp_repo(self, {"a.js": "one\n", "b.js": "one\n"})
        git(root, "branch", "base")
        write(root, {"a.js": "two\n"})
        git(root, "commit", "-am", "change")
        write(root, {"a.js": "three\n", "b.js": "edited\n", "creds.json": "secret\n"})
        self.assertEqual(paths(collect_changes(root, base="base")["files"]), ["a.js", "b.js", "creds.json"])
        changes = collect_changes(root, base="base", committed=True)
        self.assertEqual(paths(changes["files"]), ["a.js"])
        self.assertRegex(changes["files"][0]["diff"], r"\+two\n\Z")
        self.assertEqual(changes["skipped"], [])

    def test_with_committed_works_when_a_file_is_named_head(self):
        root = temp_repo(self, {"a.js": "one\n"})
        git(root, "branch", "base")
        git(root, "checkout", "-b", "change")
        write(root, {"a.js": "two\n", "HEAD": "x\n"})
        git(root, "add", ".")
        git(root, "commit", "-m", "change")
        self.assertEqual(paths(collect_changes(root, base="base", committed=True)["files"]), ["HEAD", "a.js"])

    def test_exclude_removes_matching_files_before_the_file_limit_in_every_mode(self):
        root = temp_repo(self, {"z.js": "one\n"})
        git(root, "branch", "base")
        vendored = [f"gen/deep/{i}.js" for i in range(50)]
        write(root, {"z.js": "two\n", **{name: "x\n" for name in vendored}})

        def check(**options):
            changes = collect_changes(root, **options, exclude=["gen/**"])
            self.assertEqual(paths(changes["files"]), ["z.js"])
            self.assertEqual(paths(changes["skipped"]), sorted(vendored))
            self.assertEqual({s["reason"] for s in changes["skipped"]}, {"excluded"})

        check()
        git(root, "add", ".")
        check()
        check(staged=True)
        git(root, "commit", "-m", "change")
        check(base="base")
        check(base="base", committed=True)

    def test_exclude_patterns_are_git_glob_pathspecs_from_the_repository_root(self):
        root = temp_repo(self, {"x.md": "x\n"})
        write(root, {name: "x\n" for name in ["a.js", "lib/a.js", "lib/sub/a.js", "lib/b.ts", "A.JS.txt"]})

        def excluded(*exclude):
            return paths(collect_changes(root, exclude=exclude)["skipped"])

        for tracked in [False, True]:
            if tracked:
                git(root, "add", ".")
            self.assertEqual(excluded("*.js"), ["a.js"])
            self.assertEqual(excluded("**/*.js"), ["a.js", "lib/a.js", "lib/sub/a.js"])
            self.assertEqual(excluded("lib/*"), ["lib/a.js", "lib/b.ts"])
            self.assertEqual(excluded("lib"), ["lib/a.js", "lib/b.ts", "lib/sub/a.js"])
            self.assertEqual(excluded("lib/sub/", "a.js"), ["a.js", "lib/sub/a.js"])
            self.assertEqual(excluded("none/**"), [])

    def test_a_rename_out_of_an_excluded_directory_is_still_reviewed_as_a_rename(self):
        root = temp_repo(self, {"gen/a.js": "one\ntwo\nthree\nfour\n"})
        git(root, "mv", "gen/a.js", "a.js")
        write(root, {"a.js": "one\ntwo\nthree\n4\n"})
        changes = collect_changes(root, exclude=["gen"])
        self.assertEqual(paths(changes["files"]), ["a.js"])
        self.assertRegex(changes["files"][0]["diff"], r"(?m)^rename from gen/a\.js$")
        self.assertEqual(changes["skipped"], [])

    def test_line_numbers_are_right_after_a_blank_line_whatever_suppress_blank_empty_says(self):
        root = temp_repo(self, {"a.js": "one\n\nthree\n"})
        git(root, "config", "diff.suppressBlankEmpty", "true")
        write(root, {"a.js": "one\n\nthree\nfour\n"})
        lines = new_lines(collect_changes(root)["files"][0]["diff"])
        self.assertEqual([line for line in lines if line["added"]], [{"line": 4, "added": True, "text": "four"}])


    def test_an_untracked_file_has_only_newlines_as_line_ends(self):
        root = temp_repo(self, {"a.js": "one\n"})
        write(root, {"new.js": "a\fb\vc\u2028d\nlast\n"})
        [file] = collect_changes(root)["files"]
        self.assertIn("\n@@ -0,0 +1,2 @@\n+a\fb\vc\u2028d\n+last\n", file["diff"])

    def test_skips_untracked_links_and_binary_files(self):
        root = temp_repo(self, {"a.js": "one\n"})
        write(root, {"link.js": "x\n", "bin.dat": "a\0"})
        lstat = os.lstat

        def fake(path, **options):
            # Making a real symlink needs special rights on Windows.
            return SimpleNamespace(st_mode=stat.S_IFLNK, st_size=1) if str(path).endswith("link.js") else lstat(path, **options)

        with mock.patch("os.lstat", fake):
            changes = collect_changes(root)
        self.assertEqual(changes["files"], [])
        self.assertEqual(changes["skipped"], [{"path": "bin.dat", "reason": "binary"}, {"path": "link.js", "reason": "not a regular file"}])

    def test_diffs_do_not_run_commands_the_repository_configures(self):
        root = temp_repo(self, {"a.js": "one\n"})
        for options in [{}, {"staged": True}, {"base": "HEAD"}, {"base": "HEAD", "committed": True}]:
            with spawned() as commands:
                collect_changes(root, **options)
            [diff] = [command for command, _ in commands if "diff" in command]
            self.assertLessEqual({"--no-ext-diff", "--no-textconv", "--no-color", "--submodule=short", "-M"}, set(diff), options)


def commit_all(root, files):
    write(root, files)
    git(root, "add", ".")
    git(root, "commit", "-m", "change")


class FullCollectionTest(unittest.TestCase):
    def test_has_every_file_at_head_with_its_own_line_numbers(self):
        root = temp_repo(self, {"old.js": "one\n\nthree\n", "a.js": "one\n", "dir/é b.md": "no newline"})
        for text in ["two\n", "three\n", "x\n@@ -1 +9 @@\n"]:
            commit_all(root, {"a.js": text})
        write(root, {"a.js": "uncommitted\n", "staged.js": "x\n", "untracked.js": "x\n"})
        git(root, "add", "staged.js")
        changes = collect_changes(os.path.join(root, "dir"), full=True)

        def added(*texts):
            return [{"line": i, "added": True, "text": text} for i, text in enumerate(texts, 1)]

        self.assertEqual([(f["path"], new_lines(f["diff"])) for f in changes["files"]], [
            ("a.js", added("x", "@@ -1 +9 @@")),
            ("old.js", added("one", "", "three")),
            ("dir/é b.md", added("no newline")),
        ])
        self.assertEqual(changes["skipped"], [])
        self.assertEqual(changes["totals"], {"files": 3, "bytes": len("x\n@@ -1 +9 @@\n" + "one\n\nthree\n" + "no newline"), "skipped": {}})

    def test_works_before_the_first_commit(self):
        root = temp_repo(self, {"a.js": "one\n"})
        git(root, "update-ref", "-d", "HEAD")
        changes = collect_changes(root, full=True, exclude=["a.js"])
        del changes["root"]
        self.assertEqual(changes, {"files": [], "skipped": [], "totals": {"files": 0, "bytes": 0, "skipped": {}}})

    def test_follows_the_skip_rules_and_exclusions_and_counts_the_skipped_files(self):
        root = temp_repo(self, {"a.js": "one\n", "x.bin": "\0", "yarn.lock": "x\n", "b.min.js": "x\n", "big.txt": "x" * 201 * 1024, "gen/a.js": "x\n", "gen/b.js": "x\n"})
        git(root, "update-index", "--add", "--cacheinfo", f"160000,{git(root, 'rev-parse', 'HEAD').strip()},sub")
        git(root, "commit", "-m", "sub")
        # Still in HEAD, so it must still be excluded.
        git(root, "rm", "--cached", "gen/b.js")
        changes = collect_changes(root, full=True, exclude=["gen/**"])
        self.assertEqual(paths(changes["files"]), ["a.js"])
        self.assertEqual({s["path"]: s["reason"] for s in changes["skipped"]}, {
            "x.bin": "binary", "yarn.lock": "generated", "b.min.js": "generated", "big.txt": "diff too large", "gen/a.js": "excluded", "gen/b.js": "excluded", "sub": "submodule",
        })
        self.assertEqual(changes["totals"], {"files": 1, "bytes": 4, "skipped": {"binary": 1, "generated": 2, "diff too large": 1, "excluded": 2, "submodule": 1}})

    def test_admits_source_code_first_then_path_order_up_to_either_limit(self):
        root = temp_repo(self, {"a.md": "1234\n", "b.txt": "1\n", "src/z.PY": "1234\n", "src/m.go": "1234\n", "z.js": "1234\n"})

        def admitted(**options):
            changes = collect_changes(root, full=True, **options)
            files, skipped, totals = changes["files"], changes["skipped"], changes["totals"]
            self.assertEqual(totals["files"], len(files))
            self.assertEqual(totals["skipped"], {"over the full-review limit": len(skipped)} if skipped else {})
            self.assertEqual(len(files) + len(skipped), 5)
            return " ".join(f["path"] for f in files), totals["bytes"]

        self.assertEqual(admitted(), ("src/m.go src/z.PY z.js a.md b.txt", 22))
        self.assertEqual(admitted(limits={"files": 2, "bytes": 1000}), ("src/m.go src/z.PY", 10))
        self.assertEqual(admitted(limits={"files": 9, "bytes": 15}), ("src/m.go src/z.PY z.js", 15))
        # a.md does not fit, and b.txt, which would, comes after it.
        self.assertEqual(admitted(limits={"files": 9, "bytes": 17}), ("src/m.go src/z.PY z.js", 15))

    def test_goes_past_the_50_file_limit_to_200_files(self):
        root = temp_repo(self, {f"{i}.js": "x\n" for i in range(201)})
        changes = collect_changes(root, full=True)
        self.assertEqual(len(changes["files"]), 200)
        self.assertEqual(changes["skipped"], [{"path": "99.js", "reason": "over the full-review limit"}])


class GitTest(unittest.TestCase):
    def test_every_command_gets_the_settings_and_the_environment(self):
        with spawned() as commands, mock.patch.dict(os.environ, {"OPENCANT_TEST": "kept"}):
            git(".", "version")
        [(command, options)] = commands
        self.assertEqual(command, [
            "-c", "core.quotePath=false",
            "-c", "diff.suppressBlankEmpty=false",
            "-c", "core.fsmonitor=false",
            "-c", "diff.autoRefreshIndex=false",
            "version",
        ])
        env = options["env"]
        self.assertEqual((env["GIT_NO_LAZY_FETCH"], env["GIT_OPTIONAL_LOCKS"], env["OPENCANT_TEST"]), ("1", "0", "kept"))
        self.assertEqual(options["stdin"], subprocess.DEVNULL)

    def test_no_command_gets_a_key_or_token_except_as_git_configuration(self):
        secrets = ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "GITHUB_TOKEN", "GH_TOKEN", "OPENCANT_GITHUB_CLIENT_SECRET"]
        # How a caller hands a token to git.
        header = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader", "GIT_CONFIG_VALUE_0": "Authorization: Basic abc"}
        with tempfile.TemporaryDirectory() as root, mock.patch.dict(os.environ, {**dict.fromkeys(secrets, "secret"), **header}):
            git(root, "init", "--quiet")
            write(root, {"a.js": "x\n"})
            with spawned() as commands:
                self.assertEqual(paths(collect_changes(root)["files"]), ["a.js"])
                self.assertEqual(git(root, "config", "--get", header["GIT_CONFIG_KEY_0"]).strip(), header["GIT_CONFIG_VALUE_0"])
        self.assertGreater(len(commands), 2)
        for command, options in commands:
            self.assertEqual(set(secrets) & set(options["env"]), set(), command)

    @unittest.skipIf(os.name == "nt", "Windows has no process groups")
    def test_stopping_processes_that_have_just_ended_is_no_error(self):
        for error in (ProcessLookupError, PermissionError):
            process = mock.Mock(pid=1)
            with mock.patch("os.killpg", side_effect=error):
                gitdiff.stop_tree(process)
            process.kill.assert_called_once_with()

    def test_stops_git_when_the_output_is_over_the_limit(self):
        root = temp_repo(self, {"a.js": "x" * 1000})
        with mock.patch.object(gitdiff, "MAX_BUFFER", 1000):
            self.assertEqual(len(git(root, "cat-file", "blob", ":a.js")), 1000)
        # Neither would end by itself in time.
        git(root, "config", "alias.out", "!yes")
        git(root, "config", "alias.err", "!yes >&2")
        for alias in ["out", "err"]:
            start = time.perf_counter()
            with mock.patch.object(gitdiff, "MAX_BUFFER", 1000), self.assertRaisesRegex(GitError, "^spawnSync git ENOBUFS$"):
                git(os.path.dirname(__file__), "--git-dir", os.path.join(root, ".git"), alias)
            self.assertLess(time.perf_counter() - start, 10)

    def test_a_timeout_does_not_wait_for_what_git_started(self):
        root = temp_repo(self, {"a.js": "one\n"})
        git(root, "config", "alias.slow", "!sleep 5")
        start = time.perf_counter()
        with mock.patch.object(gitdiff, "TIMEOUT", 1), self.assertRaisesRegex(GitError, "ETIMEDOUT"):
            # From elsewhere, because on Windows the sleep keeps its working directory from being removed.
            git(os.path.dirname(__file__), "--git-dir", os.path.join(root, ".git"), "slow")
        self.assertLess(time.perf_counter() - start, 4)

    def test_a_timeout_ends_what_git_started(self):
        root = temp_repo(self, {"a.js": "one\n"})
        late = os.path.join(temp_dir(self), "late").replace("\\", "/")
        git(root, "config", "alias.slow", f"!sleep 4; echo x > '{late}'")
        with mock.patch.object(gitdiff, "TIMEOUT", 1), self.assertRaisesRegex(GitError, "ETIMEDOUT"):
            git(os.path.dirname(__file__), "--git-dir", os.path.join(root, ".git"), "slow")
        time.sleep(5)
        self.assertFalse(os.path.exists(late))

    def test_does_not_run_a_git_from_the_repository_under_review(self):
        root = temp_repo(self, {"a.js": "one\n"})
        plant_git(root)
        write(root, {"bin/x": ""})
        plant_git(os.path.join(root, "bin"))
        env = {**os.environ, "PYTHONPATH": os.path.dirname(os.path.dirname(os.path.abspath(gitdiff.__file__)))}
        # With this set, which some shells do, Windows does not look in the current directory.
        for name in list(env):
            if name.lower() == "nodefaultcurrentdirectoryinexepath":
                del env[name]
        collect = "import os; from opencant.gitdiff import collect_changes; print(len(collect_changes(os.getcwd())['files']))"
        for first in [None, "", ".", "bin", root, os.path.join(root, "bin")]:
            path = env["PATH"] if first is None else first + os.pathsep + env["PATH"]
            result = subprocess.run([sys.executable, "-c", collect], cwd=root, env={**env, "PATH": path}, capture_output=True, text=True)
            self.assertEqual(marked(root), [], f"the planted git ran, PATH starts with {first!r}")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertGreater(int(result.stdout), 0)

    def test_says_so_when_there_is_no_git(self):
        gitdiff.find_program.cache_clear()
        self.addCleanup(gitdiff.find_program.cache_clear)
        with mock.patch.dict(os.environ, {"PATH": "."}), self.assertRaisesRegex(GitError, "git was not found in the directories of PATH"):
            git(".", "version")

    def test_says_so_when_the_only_git_is_in_the_repository_under_review(self):
        root = temp_repo(self, {"a.js": "one\n"})
        name = "git.exe" if sys.platform == "win32" else "git"
        write(root, {f"bin/{name}": ""})
        os.chmod(os.path.join(root, "bin", name), 0o755)
        gitdiff.find_program.cache_clear()
        self.addCleanup(gitdiff.find_program.cache_clear)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(root)
        with mock.patch.dict(os.environ, {"PATH": os.path.join(root, "bin")}), self.assertRaisesRegex(GitError, r"\Agit was found only inside the repository being reviewed.* Put git on PATH from a directory outside it\Z"):
            git(".", "version")

    def test_takes_a_quoted_path_entry_and_never_a_relative_one(self):
        directory = temp_dir(self)
        name = "tool.exe" if sys.platform == "win32" else "tool"
        write(directory, {name: ""})
        os.chmod(os.path.join(directory, name), 0o755)
        relative = [os.path.relpath(directory)] if os.path.splitdrive(directory)[0] == os.path.splitdrive(os.getcwd())[0] else []
        drive, rest = os.path.splitdrive(directory)
        self.addCleanup(gitdiff.find_program.cache_clear)
        # Without this check the others must do.
        with mock.patch.object(gitdiff, "_is_ours", lambda directory: False):
            for entry in [*relative, *([rest] if drive else [])]:
                gitdiff.find_program.cache_clear()
                with mock.patch.dict(os.environ, {"PATH": entry}), self.assertRaisesRegex(GitError, "not found in the directories of PATH"):
                    gitdiff.find_program("tool")
            with mock.patch.dict(os.environ, {"PATH": f'"{directory}"'}):
                self.assertEqual(os.path.dirname(gitdiff.find_program("tool")), directory)

    @unittest.skipIf(sys.platform != "win32", "Windows only")
    def test_does_not_start_a_batch_file_which_would_run_parts_of_its_arguments(self):
        directory = temp_dir(self)
        write(directory, {"tool.cmd": "", "both.cmd": "", "both.exe": ""})
        self.addCleanup(gitdiff.find_program.cache_clear)
        with mock.patch.dict(os.environ, {"PATH": directory, "PATHEXT": ".CMD;.EXE"}):
            self.assertEqual(gitdiff.find_program("both").lower(), os.path.join(directory, "both.exe").lower())
            with self.assertRaises(GitError):
                gitdiff.find_program("tool")


if __name__ == "__main__":
    unittest.main()
