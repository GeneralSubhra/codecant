import random
import time
import unittest
from unittest import mock

from test_gitdiff import temp_repo

from openaunt.scanners import docstrings, duplicates
from openaunt.scanners.duplicates import _Family, _find_clones, scan_duplicates
from openaunt.scanners.run import scan_everything


def unique(count, name="a"):
    return "".join(f"{name}{i} = {i}\n" for i in range(count))


def brute_force(lines):
    """The pairs of positions with MIN_LINES equal lines."""
    n = duplicates.MIN_LINES
    windows = [tuple(lines[i : i + n]) for i in range(len(lines) - n + 1)]
    return {(i, j) for i, a in enumerate(windows) for j in range(i + n, len(windows)) if None not in a and a == windows[j]}


class ScanTest(unittest.TestCase):
    def scan(self, files):
        return scan_duplicates(temp_repo(self, files))

    def found(self, files):
        return [(f["file"], f["line"], f["title"], f["body"].removesuffix(" Blank lines, comments, imports and lines of only brackets or closing tags are not counted or compared.")) for f in self.scan(files)["findings"]]

    def test_a_finding(self):
        result = self.scan({"b.py": "x = 1\n" + unique(100), "a.py": unique(100)})
        self.assertEqual(
            result,
            {
                "findings": [
                    {
                        "file": "a.py",
                        "line": 1,
                        "severity": "major",
                        "category": "quality",
                        "title": "Duplicated block of 100 lines",
                        "body": "Lines 1-100 are repeated at b.py:2-101. Blank lines, comments, imports and lines of only brackets or closing tags are not counted or compared.",
                        "rule": "OC-DUP-001",
                        "lines": 100,
                        "copies": 2,
                    }
                ],
                "skipped": [],
                "errors": [],
                "summary": {"blocks": 1, "linesOneCopy": 100, "linesAllCopies": 200},
            },
        )
        self.assertEqual(self.scan({"a.py": unique(99), "b.py": unique(99)})["findings"][0]["severity"], "minor")

    def test_ten_equal_lines_are_needed(self):
        self.assertEqual(self.found({"a.py": unique(9), "b.py": unique(9)}), [])
        self.assertEqual(self.found({"a.py": unique(10), "b.py": unique(10)}), [("a.py", 1, "Duplicated block of 10 lines", "Lines 1-10 are repeated at b.py:1-10.")])
        self.assertEqual(self.found({"a.py": unique(19), "b.py": unique(19).replace("a9 =", "b =")}), [])

    def test_the_lines_of_all_blocks(self):
        self.assertEqual(self.scan({"a.py": unique(20), "b.py": unique(20), "c.py": unique(20), "d.go": unique(12, "b"), "e.go": unique(12, "b")})["summary"], {"blocks": 2, "linesOneCopy": 32, "linesAllCopies": 84})

    def test_the_summaries_of_a_scan_leave_out_excluded_files(self):
        def long(name):
            return "def f():\n" + "".join(f" {name}({i})\n" for i in range(160))

        blocks = {"a.go": unique(12), "b.go": unique(12), "old/a.go": unique(15, "b"), "old/b.go": unique(15, "b")}
        root = temp_repo(self, {"a.py": long("a"), "old/b.py": long("b"), **blocks})
        summaries = scan_everything(root, exclude=["old/**"], lookup=False)["summaries"]
        self.assertEqual(summaries, {"complexity": {"complex": 0, "long": 1}, "docstrings": {"function": 1, "class": 0, "method": 0}, "duplicates": {"blocks": 1, "linesOneCopy": 12, "linesAllCopies": 24}})

    def test_markup(self):
        rows = [f"<p>{i}</p>" for i in range(10)]
        page = "<!-- One\n<p>\n-->\n\n" + "\n</div>\n</a ></b>\n<!-- x -->\n".join(rows) + "\n<!-- open\n" + "\n".join(f"<i>{i}" for i in range(20))
        self.assertEqual(self.found({"a.html": page, "b.htm": "\n".join(rows)}), [("a.html", 5, "Duplicated block of 10 lines", f"Lines 5-{5 + 9 * 4} are repeated at b.htm:1-10.")])
        self.assertEqual(self.found({"a.html": "</div>\n" * 40, "b.html": "</div>\n" * 40}), [])
        self.assertEqual(self.found({"a.html": "\n".join(rows).replace("0</p>", "0</p> <!-- openaunt:ignore -->"), "b.html": "\n".join(rows)}), [])

    def test_configuration(self):
        # Words that import something in other languages, and a pattern that starts a comment there.
        steps = ["include: /*", "- /* @owner", "use: a", *(f"- run: {i}" for i in range(7))]
        text = "---\n# One\n" + "\n  # More\n\n  ".join(steps) + "\n...\n"
        self.assertEqual(self.found({"a.yml": text, "b.yaml": "\n".join(steps)}), [("a.yml", 3, "Duplicated block of 10 lines", f"Lines 3-{3 + 9 * 3} are repeated at b.yaml:1-10.")])
        self.assertEqual(self.found({"a.yml": "# a\n---\n" * 40, "b.yml": "# a\n---\n" * 40}), [])

    def test_within_one_file(self):
        self.assertEqual(self.found({"a.go": unique(40) + "b\n" + unique(40)}), [("a.go", 1, "Duplicated block of 40 lines", "Lines 1-40 are repeated at a.go:42-81.")])

    def test_line_numbers_with_lines_that_do_not_count(self):
        lines = unique(30).splitlines()
        python = "\n\n# Comment\n" + "\n\n# Comment\n    ".join(lines[:1]) + "\n" + "\n\n  # Other\n".join(lines[1:]) + "\n\n"
        js = "import {\n  a,\n} from 'a'\n" + "\n/* A\n   comment */\n{\n  // Another\n}\n".join(lines) + "\n"
        java = "import a.b;\n/*\n * Text\n */\n" + "\n\n}\n// Comment\n".join(lines)
        self.assertEqual(self.found({"a.py": python, "b.py": unique(30)}), [("a.py", 4, "Duplicated block of 30 lines", f"Lines 4-{4 + 1 + 28 * 3} are repeated at b.py:1-30.")])
        self.assertEqual(self.found({"a.ts": js, "b.jsx": unique(30)}), [("a.ts", 4, "Duplicated block of 30 lines", f"Lines 4-{4 + 29 * 6} are repeated at b.jsx:1-30.")])
        self.assertEqual(self.found({"a.java": java, "b.java": unique(30)}), [("a.java", 5, "Duplicated block of 30 lines", f"Lines 5-{5 + 29 * 4} are repeated at b.java:1-30.")])

    def test_repeats_of_lines_that_do_not_count(self):
        imports = "".join(f"import a{i}\n" for i in range(40))
        many = "from a import (\n" + "".join(f"    a{i},\n" for i in range(40)) + ")\n"
        self.assertEqual(self.found({"a.py": imports + many, "b.py": imports + many}), [])
        text = "import {\n" + "".join(f"  a{i},\n" for i in range(40)) + "} from 'a'\nimport 'b'\n" + "{\n" * 40 + "}\n" * 40 + "// a\n" * 40
        self.assertEqual(self.found({"a.js": text, "b.js": text}), [])
        text = "import (\n" + "".join(f'  "a{i}"\n' for i in range(40)) + ")\n" + "})\n" * 40 + "/*\n" + unique(40) + "*/\n"
        self.assertEqual(self.found({"a.go": text, "b.go": text}), [])

    def test_a_hash_in_a_string_is_no_comment(self):
        text = "a = '''\n" + "".join(f"# {i}\n" for i in range(30)) + "'''\n"
        self.assertEqual(self.found({"a.py": text, "b.py": text})[0][2], "Duplicated block of 32 lines")
        self.assertEqual(self.found({"a.css": text.replace("# ", "#a"), "b.css": text.replace("# ", "#a")})[0][2], "Duplicated block of 32 lines")

    def test_several_places_are_one_finding(self):
        files = {f"{name}.py": f"{name} = 0\n" + unique(35) for name in "cabdefgh"}
        self.assertEqual(self.found(files), [("a.py", 2, "Duplicated block of 35 lines", "Lines 2-36 are repeated at " + ", ".join(f"{n}.py:2-36" for n in "bcdef") + " and 2 more.")])

    def test_a_shorter_clone_in_more_places(self):
        found = self.found({"a.py": unique(100), "b.py": unique(100), "c.py": unique(40)})
        self.assertEqual([(line, title[20:], body) for _, line, title, body in found], [(1, "100 lines", "Lines 1-100 are repeated at b.py:1-100."), (1, "40 lines", "Lines 1-40 are repeated at b.py:1-40, c.py:1-40.")])

    def test_languages_are_kept_apart(self):
        self.assertEqual(self.found({"a.py": unique(40), "b.js": unique(40), "c.rb": unique(40), "d.go": unique(40), "e.txt": unique(40), "f.txt": unique(40)}), [])
        self.assertEqual(len(self.found({"a.c": unique(40), "b.h": unique(40)})), 1)

    def test_the_ignore_marker(self):
        marked = unique(40).replace("a0 = 0", "a0 = 0  # openaunt:ignore")
        self.assertEqual(self.found({"a.py": marked, "b.py": unique(40)}), [])
        # It counts only at the first place.
        self.assertEqual(len(self.found({"b.py": marked, "a.py": unique(40)})), 1)

    def test_files_that_are_not_scanned(self):
        text = unique(40)
        result = self.scan({"a.py": text, "tests/b.py": text, "c_test.py": text, "conftest.py": text, "build/d.py": text, "e.py": text + ")", "f.min.js": text})
        self.assertEqual(result["findings"], [])
        self.assertEqual([(s["path"], s["reason"]) for s in result["skipped"]], [("build/d.py", "vendored"), ("e.py", "syntax error"), ("f.min.js", "generated")])

    def test_at_most_500_findings(self):
        files = {}
        for i in range(17):
            files[f"a{i:02}.go"] = "".join(unique(30, f"b{i}_{k}_") for k in range(30))
            files[f"b{i:02}.go"] = "".join(f"c{k}\n" + unique(30, f"b{i}_{k}_") for k in range(30))
        result = self.scan(files)
        self.assertEqual(len(result["findings"]), 500)
        self.assertEqual(result["skipped"], [{"path": "duplicated blocks", "reason": "10 more, all shorter or as long, are not listed"}])

    def test_at_most_50_findings_in_one_file(self):
        blocks = [unique(30 + (i == 59), f"b{i}_") for i in range(60)]
        result = self.scan({"a.go": "".join(blocks), "b.go": "".join(f"c{i}\n{block}" for i, block in enumerate(blocks))})
        self.assertEqual((len(result["findings"]), result["findings"][-1]["title"]), (50, "Duplicated block of 31 lines"))
        self.assertEqual(result["skipped"], [{"path": "a.go", "reason": "10 more OC-DUP-001 finding(s) not listed, because the limit is 50 for each rule in a file"}])

    def test_one_file_does_not_take_the_others_with_it(self):
        text = unique(40)
        with mock.patch.object(docstrings, "MAX_STEPS", 2000):
            for name in ("c.go", "c.ts"):
                extension = name[1:]
                result = self.scan({f"a{extension}": text, f"b{extension}": text, name: text * 60})
                self.assertEqual((len(result["findings"]), result["skipped"]), (1, [{"path": name, "reason": "too much work to scan"}]))
            self.assertEqual(duplicates.uncounted_python(text * 60), ("too much work to scan", None))
        with mock.patch.object(duplicates, "_other_lines", side_effect=[MemoryError, [(i, str(i)) for i in range(40)], [(i, str(i)) for i in range(40)]]):
            result = self.scan({"a.go": text, "b.go": text, "c.go": text})
        self.assertEqual((len(result["findings"]), result["skipped"]), (1, [{"path": "a.go", "reason": "needs too much memory to scan"}]))

    def test_the_limit_on_the_number_of_lines(self):
        with mock.patch.object(duplicates, "MAX_TOTAL_LINES", 100):
            result = self.scan({"a.go": unique(60), "b.go": unique(60), "c.rs": unique(60)})
        self.assertEqual(result, {"findings": [], "skipped": [{"path": "b.go", "reason": "over the limit of 100 lines to compare"}], "errors": [], "summary": {"blocks": 0, "linesOneCopy": 0, "linesAllCopies": 0}})

    def test_hostile_paths_are_cleaned(self):
        family = _Family()
        family.add("b\u202e/" + "x" * 300, [(5, "a"), (9, "b")])
        self.assertEqual(family.location(0, 2), "b<U+202E>/" + "x" * 189 + "…:5-9")
        [(_, _, _, body)] = self.found({"a.go": unique(30), "b\u202e/c.go": unique(30)})
        self.assertEqual(body, "Lines 1-30 are repeated at b<U+202E>/c.go:1-30.")


class SearchTest(unittest.TestCase):
    def test_every_repeat_is_reported_and_nothing_else(self):
        chance = random.Random(1)
        with mock.patch.object(duplicates, "MIN_LINES", 4):
            for _ in range(3000):
                lines = [chance.choice([*"ab" * 8, "c", None]) for _ in range(chance.randrange(40))] + [None]
                clones = _find_clones(lines)
                covered = set()
                for clone in clones:
                    first, *others = clone.positions
                    self.assertTrue(clone.length >= 4 and others)
                    for before, p in zip(clone.positions, others):
                        self.assertGreaterEqual(p, before + clone.length)
                        self.assertEqual(lines[p : p + clone.length], lines[first : first + clone.length])
                    self.assertNotIn(None, lines[first : first + clone.length])
                    covered.update(i for p in clone.positions for i in range(p, p + clone.length))
                for pair in brute_force(lines):
                    self.assertTrue(any(i in covered for p in pair for i in range(p, p + 4)), lines)

    def test_a_clone_is_as_long_as_can_be(self):
        for size in (30, 31, 63, 64, 100, 1000):
            block = [str(i) for i in range(size)]
            [clone] = _find_clones(["x", *block, "y", None, *block, None])
            self.assertEqual((clone.length, clone.positions), (size, [1, size + 3]))

    def test_a_clone_inside_longer_ones_is_left_out(self):
        # The part in the middle has more windows than the whole, but no place of its own.
        part = [f"p{i}" for i in range(35)]
        whole = ["a", *part, "b", *part, "c"]
        [clone] = _find_clones([*whole, None, *whole, None])
        self.assertEqual((clone.length, clone.positions), (len(whole), [0, len(whole) + 1]))
        # One place outside of them is enough.
        self.assertEqual([c.length for c in _find_clones([*whole, None, *whole, None, *part, None])], [len(whole), 35])

    def test_repetition_in_one_place(self):
        [clone] = _find_clones(["a"] * 30_000 + [None])
        self.assertEqual((clone.length, len(clone.positions)), (10, 3000))
        self.assertEqual(_find_clones(["a"] * 19 + [None]), [])
        [clone] = _find_clones([str(i % 45) for i in range(99)] + [None])
        self.assertEqual((clone.length, clone.positions), (45, [0, 45]))


class TimeTest(unittest.TestCase):
    def timed(self, files, seconds):
        root = temp_repo(self, files)
        start = time.monotonic()
        result = scan_duplicates(root)
        self.assertLess(time.monotonic() - start, seconds)
        return result

    def test_many_identical_files(self):
        [finding] = self.timed({f"d{i % 50}/a{i}.py": unique(200) for i in range(2000)}, 90)["findings"]
        self.assertTrue(finding["title"] == "Duplicated block of 200 lines" and "and 1994 more" in finding["body"])

    def test_identical_lines_in_a_file(self):
        [finding] = self.timed({"a.py": "a = 1\n" * 30_000}, 30)["findings"]
        self.assertIn("and 2994 more", finding["body"])

    def test_a_large_repository(self):
        """400 files of 4,000 lines, where every tenth line is common, with a block of 25 lines in each two files."""
        chance = random.Random(1)
        files = {}
        for i in range(400):
            lines = [f"x = {chance.randrange(50)};" if n % 10 == 0 else f"v{chance.randrange(200_000)} = f({n % 7});" for n in range(4000)]
            at = chance.randrange(3900)
            lines[at : at + 25] = [f"block{i // 2}_{n} = {n};" for n in range(25)]
            files[f"d{i % 20}/a{i}.go"] = "\n".join(lines)
        result = self.timed(files, 90)
        self.assertEqual((result["summary"]["blocks"], {f["lines"] for f in result["findings"]}, result["skipped"]), (200, {25}, []))

    def test_large_identical_files(self):
        text = unique(60_000)
        self.assertLess(len(text), 1024 * 1024)
        [finding] = self.timed({f"{i}.go": text for i in range(10)}, 60)["findings"]
        self.assertEqual(finding["title"], "Duplicated block of 60000 lines")

    def test_files_that_are_the_start_of_each_other(self):
        self.timed({f"{i}.go": unique(30 + i) for i in range(600)}, 60)

    def test_hostile_text(self):
        deep = "".join(" " * i + "if a:\n" for i in range(99)) + " " * 99 + "a\n"
        self.assertEqual(self.timed({"a.py": deep, "b.py": "(" * 100_000, "c.py": "f'''" + "{a}\n" * 5000 + "'''"}, 60)["errors"], [])
        self.timed({"a.go": "/*" * 500_000, "b.go": "import(\n" * 100_000, "c.go": "{ " * 100_000 + "x", "d.rs": "use" + " " * 1_000_000, "e.c": "#" + " " * 1_000_000}, 60)

    def test_random_input_never_raises(self):
        chance = random.Random(1)
        tokens = ["/*", "*/", "//", "#", "import (", ")", "import a", "{", "a", "'''", "\n", "\n", "\r", "\0", "é", "<a>", "`", "openaunt:ignore"]
        files = {}
        for i in range(200):
            for extension in ("py", "ts", "go", "php"):
                files[f"{i}.{extension}"] = "".join(chance.choices(tokens, k=chance.randrange(200)))
        self.assertEqual(self.timed(files, 60)["errors"], [])


if __name__ == "__main__":
    unittest.main()
