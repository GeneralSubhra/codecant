import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from openaunt import tools
from openaunt.gitdiff import collect_changes, git, long_path, real_path
from openaunt.tools import grep, list_files, make_tools, read_file, read_guidance
from test_gitdiff import junction, paths, spawned, temp_dir, temp_repo, write

windows_only = unittest.skipIf(sys.platform != "win32", "Windows only")
OUTSIDE = r"\Apath is outside the repository\Z"
RULES = ".openaunt/rules.md"
LEARNINGS = ".openaunt/learnings.md"


class ToolsTest(unittest.TestCase):
    def test_tools_read_tracked_files_and_refuse_everything_else(self):
        root = temp_repo(self, {".gitignore": ".env\nsecretsdir/\n", "a.js": "first\nneedle\n"})
        write(root, {".env": "needle hidden\n", "secretsdir/key": "needle hidden\n"})
        self.assertRegex(read_file(root, {"path": "a.js"}), r"\A1\tfirst\n2\tneedle")

        outside = os.path.join(tempfile.gettempdir(), f"{os.path.basename(root)}-outside")
        write(os.path.dirname(outside), {os.path.basename(outside): "needle hidden\n"})
        self.addCleanup(os.remove, outside)
        for path, message in [
            (f"../{os.path.basename(outside)}", "outside the repository"),
            (outside, "outside the repository"),
            (".env", "ignored by git"),
            (".git/config", "ignored by git"),
        ]:
            with self.assertRaisesRegex(ValueError, message):
                read_file(root, {"path": path})

        self.assertEqual(grep(root, {"pattern": "needle"}), "a.js:2:needle")
        self.assertEqual(grep(root, {"pattern": "hidden"}), "no matches")

    def test_tools_refuse_absolute_network_and_device_paths_without_touching_them(self):
        root = temp_repo(self, {"a.js": "one\n"})
        with mock.patch("os.path.realpath", wraps=os.path.realpath) as realpath:
            for p in ["\\\\host.invalid\\share\\x", "//host.invalid/share/x", "\\\\.\\C:\\x", "\\\\?\\C:\\x", "C:\\x", "/etc/passwd", os.path.join(root, "a.js")]:
                for run in [lambda: read_file(root, {"path": p}), lambda: grep(root, {"pattern": "x", "path": p}), lambda: list_files(root, {"pattern": p})]:
                    with self.assertRaisesRegex(ValueError, OUTSIDE, msg=p):
                        run()
            # Nor is a relative path that leaves the repository looked up; only the root is.
            with self.assertRaisesRegex(ValueError, OUTSIDE):
                read_file(root, {"path": "../none"})
        self.assertEqual([call.args[0] for call in realpath.call_args_list], [long_path(root)])

    @windows_only
    def test_tools_refuse_windows_aliases_of_ignored_paths(self):
        root = temp_repo(self, {".gitignore": "secretsdir/\n", "a.js": "one\n"})
        write(root, {"secretsdir/key": "needle\n"})
        for p in ["GIT~1/config", "SECRET~1/key", ".git::$INDEX_ALLOCATION/config"]:
            # "no such file" instead on a volume with short names turned off.
            with self.assertRaisesRegex(ValueError, "ignored by git|no such file", msg=p):
                read_file(root, {"path": p})
            self.assertEqual(grep(root, {"pattern": ".", "path": p}), "no matches", p)
            self.assertEqual(list_files(root, {"pattern": p}), "no matches", p)
        # Without the \\?\ prefix Windows would open a.js for the first two and a device for the third.
        for p in ["a.js.", "a.js ", "nul"]:
            with self.assertRaisesRegex(ValueError, "no such file", msg=p):
                read_file(root, {"path": p})

    @windows_only
    def test_junctions_do_not_expose_ignored_files_git_or_files_outside_the_repository(self):
        root = temp_repo(self, {".gitignore": "secretsdir/\n", "a.js": "needle\n", "d/key": "needle public\n"})
        outside = temp_dir(self, "openaunt-outside-")
        write(root, {"secretsdir/key": "needle hidden\n"})
        write(outside, {"cred.txt": "needle outside\n"})
        shutil.rmtree(os.path.join(root, "d"))
        junction(os.path.join(root, "d"), os.path.join(root, "secretsdir"))
        junction(os.path.join(root, "jin"), os.path.join(root, "secretsdir"))
        junction(os.path.join(root, "jout"), outside)
        junction(os.path.join(root, "jgit"), os.path.join(root, ".git"))

        self.assertEqual(grep(root, {"pattern": "needle"}), "a.js:1:needle")
        self.assertEqual(grep(root, {"pattern": ".", "path": "jin/key"}), "no matches")
        self.assertEqual(grep(root, {"pattern": ".", "path": "jgit/config"}), "no matches")
        self.assertEqual(list_files(root, {}), ".gitignore\na.js")
        self.assertEqual(paths(collect_changes(root)["files"]), [])

    def test_read_file_accepts_a_name_that_starts_with_two_dots(self):
        root = temp_repo(self, {"..notes.md": "hello\n"})
        self.assertRegex(read_file(root, {"path": "..notes.md"}), "hello")

    def test_tool_errors_do_not_contain_local_paths(self):
        root = temp_repo(self, {"src/a.js": "one\n"})
        for run in [
            lambda: read_file(root, {"path": "missing.js"}),
            lambda: read_file(root, {"path": "src"}),
            lambda: grep(root, {"pattern": "x", "path": "../"}),
            lambda: grep(root, {"pattern": "("}),
            lambda: list_files(root, {"pattern": "../"}),
        ]:
            with self.assertRaises(ValueError) as raised:
                run()
            text = str(raised.exception).replace("\\", "/")
            for directory in [root, real_path(root)]:
                self.assertNotIn(directory.replace("\\", "/"), text)
            self.assertIsNone(re.search(r"[A-Za-z]:/|/tmp", text), text)

    def test_tools_with_tracked_only_hide_untracked_files(self):
        root = temp_repo(self, {"a.js": "needle\n"})
        write(root, {"creds.json": "needle secret\n"})
        read, search, list_ = [tool["run"] for tool in make_tools(root, tracked_only=True)]
        self.assertRegex(read({"path": "a.js"}), "needle")
        with self.assertRaisesRegex(ValueError, "not a file"):
            read({"path": "creds.json"})
        self.assertEqual(search({"pattern": "needle"}), "a.js:1:needle")
        self.assertEqual(search({"pattern": "needle", "path": "creds.json"}), "no matches")
        self.assertEqual(list_({}), "a.js")

        read, search, list_ = [tool["run"] for tool in make_tools(root)]
        self.assertRegex(read({"path": "creds.json"}), "secret")
        self.assertEqual(search({"pattern": "needle"}), "a.js:1:needle\ncreds.json:1:needle secret")
        self.assertEqual(sorted(list_({}).split("\n")), ["a.js", "creds.json"])

    def test_tools_with_an_exclusion_leave_those_files_out_and_say_so(self):
        root = temp_repo(self, {"a.js": "needle\n", "ex/b.js": "needle hidden\n", "ex/deep/c.js": "needle hidden\n"})
        read, search, list_ = [tool["run"] for tool in make_tools(root, tracked_only=True, exclude=["ex/**"])]
        self.assertRegex(read({"path": "a.js"}), "needle")
        for path in ["ex/b.js", "./ex/deep/../b.js", "ex\\deep\\c.js" if os.name == "nt" else "ex/deep/c.js"]:
            with self.assertRaisesRegex(ValueError, r"\Athe file is excluded\Z", msg=path):
                read({"path": path})
        note = "\n[excluded files are left out]"
        self.assertEqual(search({"pattern": "needle"}), f"a.js:1:needle{note}")
        # The same whether an excluded file has a match or not, which would tell what is in it.
        for pattern in ["hidden", "absent"]:
            for path in [".", "ex", "ex/b.js"]:
                self.assertEqual(search({"pattern": pattern, "path": path}), f"no matches{note}")
        self.assertEqual((list_({}), list_({"pattern": "ex"})), (f"a.js{note}", f"no matches{note}"))

    def test_read_file_with_tracked_only_refuses_an_untracked_file_that_replaced_a_tracked_directory(self):
        root = temp_repo(self, {"a.js": "one\n", "dir/a.txt": "one\n"})
        shutil.rmtree(os.path.join(root, "dir"))
        write(root, {"dir": "secret\n"})
        with self.assertRaisesRegex(ValueError, "not a file"):
            read_file(root, {"path": "dir"}, True)
        self.assertRegex(read_file(root, {"path": "a.js"}, True), "one")

    def test_read_file_refuses_a_name_in_another_spelling_than_on_disk(self):
        root = temp_repo(self, {".gitignore": "secrets/\nclés/\n", "Src/a.js": "one\n"})
        write(root, {"secrets/key": "hidden\n", "clés/key": "hidden\n"})
        # git then matches the ignore rules against the spelling it is given.
        git(root, "config", "core.ignorecase", "false")
        # On macOS realpath keeps the spelling of the path, and the file opens all the same.
        with mock.patch("os.path.realpath", lambda p, strict=False: p):
            for p in ["SECRETS/key", "secrets/KEY", "cle\u0301s/key", "CLÉS/key", ".GIT/config", "src/a.js", "Src/A.js"]:
                with self.assertRaisesRegex(ValueError, r"\Ano such file in the repository\Z", msg=p):
                    read_file(root, {"path": p})
            for p in ["secrets/key", "clés/key", ".git/config"]:
                with self.assertRaisesRegex(ValueError, "ignored by git", msg=p):
                    read_file(root, {"path": p})
            self.assertEqual(read_file(root, {"path": "Src/a.js"}), "1\tone\n2\t")

    def test_read_file_counts_only_newlines_as_line_ends(self):
        root = temp_repo(self, {"a.js": "a\fb\vc\u2028d\u2029e\x85f\r\nlast"})
        self.assertEqual(read_file(root, {"path": "a.js"}), "1\ta\fb\vc\u2028d\u2029e\x85f\r\n2\tlast")

    def test_read_file_takes_offset_and_limit_as_node_does(self):
        root = temp_repo(self, {"a.js": "1\n2\n3\n4\n5"})
        for args, lines in [
            ({}, "12345"),
            ({"offset": 2, "limit": 2}, "23"),
            ({"offset": 2.0, "limit": 2.0}, "23"),
            ({"offset": None, "limit": None}, "12345"),
            ({"offset": "2"}, "2345"),
            ({"limit": "2"}, "12"),
            # JavaScript joins 1 and "3".
            ({"offset": 2, "limit": "3"}, "2345"),
            ({"offset": -4, "limit": 2}, "12"),
            ({"limit": 0}, ""),
            ({"limit": -1}, "1234"),
            ({"offset": "x"}, ""),
            ({"limit": "x"}, ""),
            ({"offset": 9}, ""),
            ({"offset": 1e30}, ""),
        ]:
            self.assertEqual(read_file(root, {"path": "a.js", **args}), "\n".join(f"{n}\t{n}" for n in lines), args)
        self.assertEqual(read_file(root, {"path": "a.js", "offset": 2.5, "limit": 1}), "2.5\t2")

    def test_other_arguments_of_the_wrong_type_do_what_they_do_in_node(self):
        root = temp_repo(self, {"a.js": "null 2.5 5 true\n", "null": "x\n", "5": "x\n"})
        self.assertEqual(read_file(root, {"path": None}), "1\tx\n2\t")
        self.assertEqual(read_file(root, {"path": 5.0}), "1\tx\n2\t")
        for pattern in [None, 2.5, 5.0, True]:
            self.assertEqual(grep(root, {"pattern": pattern}), "a.js:1:null 2.5 5 true", pattern)
        for value, received in [(None, "null"), (2.5, r"type number \(2\.5\)"), (True, r"type boolean \(true\)")]:
            for run in [lambda: grep(root, {"pattern": "x", "path": value}), lambda: list_files(root, {"pattern": value})]:
                with self.assertRaisesRegex(ValueError, rf'\AThe "path" argument must be of type string\. Received {received}\Z'):
                    run()

    def test_long_files_are_refused_and_long_output_is_cut(self):
        root = temp_repo(self, {"a.js": "x" * 100})
        with mock.patch.object(tools, "MAX_FILE_BYTES", 100):
            self.assertEqual(len(read_file(root, {"path": "a.js"})), 102)
        with mock.patch.object(tools, "MAX_FILE_BYTES", 99), mock.patch.object(tools, "read_text") as read_text:
            with self.assertRaisesRegex(ValueError, r"\Athe file could not be read\Z"):
                read_file(root, {"path": "a.js"})
        read_text.assert_not_called()
        write(root, {"long.js": "x" * 60_000 + "\n", "emoji.js": "\U0001f600" * 30_000})
        self.assertEqual(read_file(root, {"path": "long.js"}), "1\t" + "x" * 59_998 + "\n[output truncated]")
        self.assertEqual(read_file(root, {"path": "emoji.js"}), "1\t" + "\U0001f600" * 29_999 + "\n[output truncated]")
        self.assertEqual(grep(root, {"pattern": "xx", "path": "long.js"}), "long.js:1:" + "x" * 59_990 + "\n[output truncated]")

    def test_model_arguments_reach_git_as_literal_or_icase_pathspecs(self):
        root = temp_repo(self, {"a.js": "one\n"})
        with spawned() as commands:
            read_file(root, {"path": "a.js"})
            grep(root, {"pattern": "-x", "path": "a*"})
            grep(root, {"pattern": "x"}, True)
            list_files(root, {"pattern": "a*"})
        read, search, tracked, listed = [command[8:] for command, _ in commands]
        self.assertEqual(read, ["--literal-pathspecs", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", "a.js"])
        self.assertEqual(search, ["grep", "-nIz", "--no-color", "--untracked", "--no-recurse-submodules", "-E", "-e", "-x", "--", ":(icase)a*"])
        self.assertEqual(tracked, ["grep", "-nIz", "--no-color", "--no-recurse-submodules", "-E", "-e", "x", "--", ":(icase)."])
        self.assertEqual(listed, ["ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", ":(icase)a*"])


class ReadGuidanceTest(unittest.TestCase):
    def test_excluded_guidance_in_base_only_is_not_sent(self):
        root = temp_repo(self, {RULES: "base only", LEARNINGS: "allowed"})
        git(root, "branch", "base")
        git(root, "rm", RULES)
        git(root, "commit", "-m", "remove rules")
        result = read_guidance(root, base="base", committed=True, exclude=[RULES])
        self.assertEqual(result["guidance"], {"learnings": "allowed"})

    def test_reads_both_files_and_says_nothing_about_missing_ones(self):
        root = temp_repo(self, {"a.js": "one\n"})
        self.assertEqual(read_guidance(root), {"guidance": {}, "skipped": []})
        write(root, {RULES: "flag eval\n", LEARNINGS: "ids are trusted\n"})
        self.assertEqual(read_guidance(root), {"guidance": {"rules": "flag eval\n", "learnings": "ids are trusted\n"}, "skipped": []})

    def test_refuses_a_gitignored_file(self):
        root = temp_repo(self, {".gitignore": RULES})
        write(root, {RULES: "hidden\n"})
        result = read_guidance(root)
        self.assertEqual(result["guidance"], {})
        self.assertEqual(paths(result["skipped"]), [RULES])
        self.assertRegex(result["skipped"][0]["reason"], r"ignored by git.*, not applied\Z")

    def test_does_not_follow_a_link_out_of_the_repository_or_to_an_ignored_file(self):
        outside = temp_dir(self, "openaunt-outside-")
        write(outside, {"rules.md": "outside\n"})
        root = temp_repo(self, {".gitignore": "private/\n"})
        write(root, {"private/rules.md": "hidden\n"})
        link = os.path.join(root, ".openaunt")
        for target in [outside, os.path.join(root, "private")]:
            # A junction on Windows, which needs no special rights.
            (junction if sys.platform == "win32" else lambda l, t: os.symlink(t, l))(link, target)
            self.assertEqual(read_guidance(root), {"guidance": {}, "skipped": [{"path": RULES, "reason": "reached through a link, not applied"}]})
            os.unlink(link)

    def test_does_not_use_a_file_over_32_kb_in_the_working_tree_or_in_a_commit(self):
        limit = 32 * 1024
        root = temp_repo(self, {RULES: "x" * (limit + 1), LEARNINGS: "x" * limit})
        for options in [{}, {"base": "HEAD", "committed": True}]:
            result = read_guidance(root, **options)
            self.assertEqual(list(result["guidance"]), ["learnings"])
            self.assertEqual(len(result["guidance"]["learnings"]), limit)
            self.assertEqual(result["skipped"], [{"path": RULES, "reason": "over 32 KB, not applied"}])

    def test_does_not_take_the_target_of_a_committed_symlink_as_rules(self):
        root = temp_repo(self, {"a.js": "one\n"})
        blob = git(root, "hash-object", "-w", "a.js").strip()
        git(root, "update-index", "--add", "--cacheinfo", f"120000,{blob},{RULES}")
        git(root, "commit", "-m", "link")
        self.assertEqual(read_guidance(root, base="HEAD", committed=True), {"guidance": {}, "skipped": [{"path": RULES, "reason": "not a regular file, not applied"}]})

    def test_does_not_use_a_utf_16_or_binary_file(self):
        # The second has no NUL byte, only the byte order mark, and the third is big-endian.
        for text in ["\ufeffflag eval\r\n".encode("utf-16-le"), "\ufeff\u89c4\u5219".encode("utf-16-le"), "\ufeffflag eval".encode("utf-16-be")]:
            root = temp_repo(self, {RULES: text})
            for options in [{}, {"base": "HEAD", "committed": True}]:
                self.assertEqual(read_guidance(root, **options), {"guidance": {}, "skipped": [{"path": RULES, "reason": "UTF-16 or binary, not applied"}]})

    def test_with_committed_never_falls_back_to_the_working_tree(self):
        root = temp_repo(self, {RULES: "WORKTREE-RULES\n"})
        for base in [None, "", "gone"]:
            with self.assertRaises(Exception, msg=base):
                read_guidance(root, base=base, committed=True)


if __name__ == "__main__":
    unittest.main()
