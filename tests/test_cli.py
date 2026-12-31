import json
import os
import re
import subprocess
import sys
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

from openaunt.cli import parse
from openaunt.gitdiff import git, real_path
from openaunt.ui.store import Store, repo_id
from test_gitdiff import commit_all, temp_dir, temp_repo, write
from test_review import REDACTED, SECRET, finding
from test_tools import LEARNINGS, RULES

PROJECT = Path(__file__).parent.parent
GITHUB_ARGS = ["--base", "base", "--github"]
SIX = [f"{i}.js" for i in range(1, 7)]


def multiline(pattern):
    return re.compile(pattern, re.M)


class CliTestCase(unittest.TestCase):
    def run_cli(self, cwd, args, *, findings=(), status=200, event=None, github_status=200, read_path=None, reject_key_for=None, show_system=False, show_requests=False, show_posts=False, env={}):
        """Run the CLI with a dummy key and a local server for both APIs, so nothing reaches the network.

        `event` is the pull_request of a GitHub event; `calls` lists the GitHub requests made.
        With `read_path`, the model first calls read_file on it, and `calls` gets the result.
        With `show_system`, `calls` gets the system prompt of each model request.
        With `show_requests`, `calls` gets the whole body of each model request.
        With `show_posts`, `calls` gets the body of each GitHub request that has one, after the request.
        With `reject_key_for`, the batch holding that file gets a 401 and the others answer later.
        """
        calls = []
        answer = {"hypotheses": [], "findings": list(findings), "verdicts": [{"index": i, "keep": True, "reason": ""} for i in range(len(findings))]}

        def model(body):
            """The status and the message for one model request."""
            message = {"id": "m", "type": "message", "role": "assistant", "model": "m", "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 1}}
            message["content"] = [{"type": "text", "text": json.dumps(answer)}]
            if show_system:
                calls.append(json.loads(body)["system"])
            if show_requests:
                calls.append(json.loads(body))
            if reject_key_for and "Here is the whole change" not in body:
                if reject_key_for in body:
                    return 401, message
                time.sleep(0.3)
            last = json.loads(body)["messages"][-1]["content"]
            if read_path and isinstance(last, list):
                calls.append(last[0]["content"])
            elif read_path:
                return 200, {**message, "stop_reason": "tool_use", "content": [{"type": "tool_use", "id": "t", "name": "read_file", "input": {"path": read_path}}]}
            return status, message

        class Handler(BaseHTTPRequestHandler):
            def handle_any(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
                if self.path.startswith("/repos/"):
                    calls.append(f"{self.command} {self.path}")
                    if show_posts and body:
                        calls.append(json.loads(body))
                    code, value = 200 if self.command == "GET" else github_status, []
                else:
                    code, value = model(body)
                data = json.dumps(value).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PATCH = handle_any

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}"
        full_env = {
            **os.environ,
            "PYTHONPATH": str(PROJECT),
            "ANTHROPIC_API_KEY": "dummy",
            "ANTHROPIC_BASE_URL": url,
            "GITHUB_API_URL": url,
            "GITHUB_REPOSITORY": "o/r",
            "GITHUB_TOKEN": "sekret-token",
            "NO_PROXY": "127.0.0.1",
        }
        full_env.pop("GITHUB_EVENT_PATH", None)
        if event:
            directory = temp_dir(self)
            write(directory, {"event.json": json.dumps({"pull_request": event})})
            full_env["GITHUB_EVENT_PATH"] = os.path.join(directory, "event.json")
        try:
            result = subprocess.run([sys.executable, "-m", "openaunt", *args], cwd=cwd, env={**full_env, **env}, stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
        finally:
            server.shutdown()
            server.server_close()
        self.assertNotIn(b"\r", result.stdout + result.stderr)
        self.assertNotIn(b"sekret-token", result.stdout + result.stderr)
        return SimpleNamespace(exit=result.returncode, stdout=result.stdout.decode(), stderr=result.stderr.decode(), calls=calls)

    def pull_request(self, names=("a.js",)):
        """A pull request branch that changes `names`, one line each, and leaves an untracked file behind."""
        root = temp_repo(self, {"readme.md": "x\n"})
        git(root, "branch", "base")
        commit_all(root, {name: "new\n" for name in names})
        write(root, {"untracked.js": "x\n"})
        return root, head_event(root)

    def after_stopped(self, result):
        """Everything must be on stdout between a stop-commands line and its resume line. Returns the token, that, and the lines after."""
        self.assertEqual(result.stderr, "")
        lines = result.stdout.rstrip().split("\n")
        token = re.fullmatch("::stop-commands::([0-9a-f-]{36})", lines[0])
        self.assertIsNotNone(token, result.stdout)
        end = lines.index(f"::{token[1]}::")
        return token[1], lines[1:end], lines[end + 1 :]


def head_event(root):
    return {"number": 7, "user": {"login": "me"}, "head": {"sha": git(root, "rev-parse", "HEAD").strip(), "repo": {"full_name": "o/r"}}}


def posts(result):
    return [c for c in result.calls if isinstance(c, str) and c.startswith("POST")]


class CliTest(CliTestCase):
    def test_exclusions_protect_review_context_and_guidance(self):
        root = temp_repo(self, {"a.js": "one\n", "private/a.js": "PRIVATE_CONTEXT", RULES: "PRIVATE_RULES"})
        write(root, {"a.js": "two\n"})
        run = self.run_cli(root, ["--exclude", "private/**", "--exclude", RULES], show_requests=True, read_path="private/a.js")
        self.assertEqual(run.exit, 0, run.stderr)
        sent = json.dumps(run.calls)
        self.assertIn("the file is excluded", sent)
        self.assertNotIn("PRIVATE_CONTEXT", sent)
        self.assertNotIn("PRIVATE_RULES", sent)

    def test_anthropic_requests_redact_diff_guidance_and_tool_results(self):
        root = temp_repo(self, {"a.js": "one\n", "other.js": "unchanged " + SECRET, RULES: "guidance " + SECRET})
        write(root, {"a.js": "changed " + SECRET + "\n"})
        run = self.run_cli(root, ["--json"], show_requests=True, read_path="other.js")
        self.assertEqual(run.exit, 1, run.stderr)
        requests = json.dumps(run.calls)
        for marker in ("guidance", "changed", "unchanged"):
            self.assertIn(marker, requests)
        self.assertNotIn(SECRET, requests)
        self.assertIn("fingerprint", run.stdout)

    def test_help_does_not_load_the_sdk(self):
        root = temp_repo(self, {"a.js": "one\n"})
        result = self.run_cli(root, ["--help"])
        self.assertEqual((result.exit, result.stderr), (0, ""))
        self.assertRegex(result.stdout, r"\AOpenAunt: Your coding aunt reviews your code and judges everything\.\n\nUsage: openaunt \[review\] \[options\]\n")
        self.assertRegex(result.stdout, multiline(r"^       openaunt ui \[--port <n>\]\n\nReview .*\nWith ui, start the local dashboard instead \(default port 4319, 0 picks a free one\)\.$"))
        self.assertEqual(self.run_cli(root, ["ui", "--help"]).stdout, result.stdout)
        self.assertRegex(result.stdout, multiline("^  --full  .*\n.* 200 files and 1.5 MB "))
        code = "import sys; sys.argv[1:] = ['--secrets-only']; from openaunt.cli import main; code = main(); sys.exit(code or 'anthropic' in sys.modules)"
        loaded = subprocess.run([sys.executable, "-c", code], cwd=root, env={**os.environ, "PYTHONPATH": str(PROJECT)}, capture_output=True)
        self.assertEqual(loaded.returncode, 0, loaded.stderr)

    def test_ui_serves_the_dashboard(self):
        env = {**os.environ, "PYTHONPATH": str(PROJECT), "OPENAUNT_HOME": temp_dir(self)}
        server = subprocess.Popen([sys.executable, "-m", "openaunt", "ui", "--port", "0"], cwd=temp_dir(self), env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)

        def stop():
            server.kill()
            server.communicate()

        self.addCleanup(stop)
        address = re.fullmatch(r"OpenAunt dashboard: (http://127\.0\.0\.1:\d+)/\S*?([0-9a-f]{32,})\n", server.stdout.readline().decode())
        self.assertIsNotNone(address)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        request = urllib.request.Request(f"{address[1]}/api/state", headers={"X-OpenAunt-Token": address[2]})
        with opener.open(request, timeout=30) as response:
            self.assertEqual(response.status, 200)

    def test_without_credentials_the_progress_line_comes_before_the_error(self):
        root = temp_repo(self, {"a.js": "one\n"})
        write(root, {"a.js": "two\n"})
        # Where the SDK looks for a saved login.
        env = {**dict.fromkeys(["APPDATA", "HOME", "USERPROFILE"], temp_dir(self)), "ANTHROPIC_API_KEY": "", "ANTHROPIC_AUTH_TOKEN": "", "ANTHROPIC_PROFILE": "", "ANTHROPIC_LOG": ""}
        result = self.run_cli(root, [], env=env)
        self.assertEqual((result.exit, result.stdout), (2, ""))
        self.assertEqual(result.stderr, 'Reviewing a.js\nNot signed in to the Claude API, or the key was rejected. Run "ant auth login" or set ANTHROPIC_API_KEY.\n')

    def test_does_not_import_modules_from_the_repository_under_review(self):
        root = temp_repo(self, {"a.js": "one\n"})
        trap = "import pathlib; pathlib.Path(__file__).with_name('marker').touch()\n"
        write(root, {"a.js": "two\n", "json.py": trap, "anthropic.py": trap, "uuid.py": trap, "pydantic.py": trap})
        self.assertEqual(self.run_cli(root, []).exit, 0)
        self.assertFalse(os.path.exists(os.path.join(root, "marker")))

    def test_rejects_usage_errors(self):
        root = temp_repo(self, {"a.js": "one\n"})
        for args, message in [
            (["--base", ""], "--base needs a branch name"),
            (["--base="], "--base needs a branch name"),
            (["--staged", "--base", "HEAD"], "--staged and --base cannot be used together"),
            (["--exclude", ""], "--exclude needs a pattern"),
            (["--exclude", "a.js", "--exclude= "], "--exclude needs a pattern"),
            (["--exclude"], "Option '--exclude <value>' argument missing"),
            (["--exclude", "../x"], "outside repository"),
            (["--security-only=yes"], "Option '--security-only' does not take an argument"),
            (["--base", "--staged"], "Option '--base' argument is ambiguous."),
            (["--bas", "x"], "Unknown option '--bas'."),
            (["-xy"], "Unknown option '-x'."),
            (["review", "x"], 'unknown command "review x", see --help'),
            (["--staged", "ui"], 'unknown command "ui", see --help'),
            (["ui", "--port", "abc"], "--port must be 0 or a number from 1024 to 65535"),
            (["ui", "--port", "80"], "--port must be 0 or a number from 1024 to 65535"),
            (["ui", "--port"], "Option '--port <value>' argument missing"),
            (["ui", "--port", "-1"], "Option '--port' argument is ambiguous."),
            (["ui", "--staged"], "Unknown option '--staged'"),
            (["ui", "x"], "Unexpected argument 'x'. This command does not take positional arguments"),
            (["--fail-on", "x"], "--fail-on must be one of critical, major, minor"),
        ]:
            result = self.run_cli(root, args)
            self.assertEqual((result.exit, result.stdout), (2, ""), args)
            self.assertRegex(result.stderr, r"\Aopenaunt: .*\n\Z", args)
            self.assertIn(message, result.stderr)

    def test_a_dash_can_be_the_value_of_an_option(self):
        self.assertEqual(parse(["--exclude", "-"])["exclude"], ["-"])

    def test_model_and_effort_reach_every_request_and_fail_on_the_exit_code(self):
        root = temp_repo(self, {"a.js": "one\n"})
        write(root, {"a.js": "two\n"})
        result = self.run_cli(root, ["--model", "claude-opus-4-20250514", "--effort", "max"], findings=[finding("a.js")], show_requests=True)
        self.assertEqual([(c["model"], c["output_config"]["effort"]) for c in result.calls], [("claude-opus-4-20250514", "max")] * 2)
        self.assertEqual(result.exit, 0)
        for level, code in [("minor", 1), ("major", 1), ("critical", 0)]:
            self.assertEqual(self.run_cli(root, ["--fail-on", level], findings=[finding("a.js")]).exit, code, level)

    def test_debug_logging_does_not_print_request_bodies(self):
        root, event = self.pull_request()
        commit_all(root, {"a.js": f"DIFF-MARKER\n{SECRET}\n"})
        for args in [["--base", "base"], GITHUB_ARGS]:
            result = self.run_cli(root, args, event=head_event(root), read_path="a.js", env={"ANTHROPIC_LOG": "debug"})
            output = result.stdout + result.stderr
            self.assertEqual(result.exit, 1, output)
            self.assertNotIn("DIFF-MARKER", output)
            self.assertNotIn(SECRET, output)
            self.assertEqual(output.count("ANTHROPIC_LOG=debug: OpenAunt does not log request bodies"), 1)
            self.assertNotIn("HTTP Request", output)
        self.assertNotIn("ANTHROPIC_LOG", self.run_cli(root, []).stderr)

    def test_says_the_review_is_incomplete_when_a_batch_failed(self):
        root = temp_repo(self, {"a.js": "one\n"})
        write(root, {"a.js": "two\n"})
        result = self.run_cli(root, [], status=403)
        self.assertEqual(result.exit, 2)
        self.assertRegex(result.stdout, r"incomplete: 1 error\(s\).*\n\Z")

    def test_strips_control_characters_from_human_output_only(self):
        root = temp_repo(self, {"a.js": "one\n"})
        write(root, {"a.js": "two\n"})
        bad = {**finding("a.js", "critical", "x\x1b[2J\ny"), "body": "l1\x1b]0;t\x07\r\nl2\x9b"}
        human = self.run_cli(root, [], findings=[bad])
        self.assertEqual(human.exit, 1)
        self.assertRegex(human.stdout, r"\Aa\.js:1  CRITICAL  bug  x\[2Jy\n  l1\]0;t\n  l2\n")
        self.assertEqual(json.loads(self.run_cli(root, ["--json"], findings=[bad]).stdout)["findings"], [bad])

    def test_output_is_utf_8_whatever_the_locale(self):
        root = temp_repo(self, {"a.js": "one\n"})
        write(root, {"日本 é.js": f"{SECRET}\n"})
        # `…` is part of the redacted secret. Half a character, which model JSON can hold, must not end the run.
        found = finding("日本 é.js", "major", "half \ud83d")
        result = self.run_cli(root, ["--sarif", "out.sarif"], findings=[found], env={"PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"})
        self.assertEqual(result.exit, 1)
        self.assertIn(REDACTED, result.stdout)
        self.assertIn("日本 é.js:1  MAJOR  bug  half \ufffd\n", result.stdout)
        self.assertIn("Reviewing 日本 é.js\n", result.stderr)
        sarif = Path(root, "out.sarif").read_bytes()
        self.assertNotIn(b"\r", sarif)
        self.assertIn(REDACTED.encode(), sarif)
        self.assertIn(b"half \\ud83d", sarif)

    def test_applies_security_only_and_exclude(self):
        root = temp_repo(self, {"a.js": "one\n", "b.js": "one\n", "c.js": "one\n"})
        write(root, {"a.js": "two\n", "b.js": "two\n", "c.js": "two\n"})
        findings = [finding("a.js", "critical"), finding("a.js", "minor", category="security")]
        result = self.run_cli(root, ["--json", "--security-only", "--exclude", "b.js", "--exclude=c.*"], findings=findings)
        self.assertEqual(result.exit, 0)
        self.assertEqual(json.loads(result.stdout), {
            "findings": [findings[1]],
            "skipped": [{"path": "b.js", "reason": "excluded"}, {"path": "c.js", "reason": "excluded"}],
            "errors": [],
        })
        self.assertRegex(result.stderr, multiline(r"^Security-only review: other problems are not reported\.$"))
        self.assertNotIn("Security-only", self.run_cli(root, []).stderr)

    def test_an_oversized_rules_file_is_reported_and_the_review_still_runs(self):
        root = temp_repo(self, {"a.js": "one\n", RULES: "x" * (33 * 1024)})
        write(root, {"a.js": "two\n"})
        result = self.run_cli(root, [])
        self.assertEqual(result.exit, 0)
        self.assertRegex(result.stdout, r"0 finding\(s\) in 1 file")
        self.assertRegex(result.stderr, multiline(r"^skipped \.openaunt/rules\.md: over 32 KB, not applied$"))


class CoverageTest(CliTestCase):
    def setUp(self):
        self.home = temp_dir(self)
        self.root = real_path(temp_repo(self, {"a.py": "one\n", "sub/b.py": "two\n"}))
        write(self.home, {"cov/coverage.xml": '<coverage><class filename="a.py"><line number="1" hits="1"/><line number="2" hits="0"/></class></coverage>', "cov/bad.xml": "<!DOCTYPE x><coverage/>", "cov/other.info": "SF:x.py\nDA:1,1\n"})
        self.report = os.path.join(self.home, "cov", "coverage.xml")

    def coverage(self, *args, cwd=None):
        result = self.run_cli(cwd or self.root, ["coverage", *args], env={"OPENAUNT_HOME": self.home})
        self.assertEqual(result.calls, [])
        return result

    def register(self):
        Store(self.home).save_repos([{"id": repo_id(self.root), "path": self.root, "name": "r"}])

    def test_stores_a_report_and_prints_one_line(self):
        self.register()
        commit = git(self.root, "rev-parse", "HEAD").strip()
        result = self.coverage(self.report, cwd=os.path.join(self.root, "sub"))
        self.assertEqual((result.exit, result.stdout, result.stderr), (0, f"Coverage 50.0% (the first upload): 1 of 2 lines, commit {commit[:12]}\n", ""))
        git(self.root, "checkout", "--detach")
        result = self.coverage("coverage.xml", f"--repo={self.root}", "--commit", commit[:7], cwd=os.path.dirname(self.report))
        self.assertEqual((result.exit, result.stdout), (0, f"Coverage 50.0% (no change since the last upload): 1 of 2 lines, commit {commit[:12]}\n"))
        result = self.coverage(os.path.join(self.home, "cov", "other.info"), "--branch", "x")
        self.assertEqual((result.exit, result.stdout), (0, f"Coverage 100.0% (+50 points since the last upload): 1 of 1 lines, commit {commit[:12]}\n"))
        self.assertRegex(result.stderr, r"\Awarning: None of the files .*\n\Z")
        self.assertEqual([(u["commit"], u["branch"], u["source"]) for u in Store(self.home).coverages(repo_id(self.root))][1:], [(commit, None, "command"), (commit, "x", "command")])
        self.assertEqual(git(self.root, "status", "--porcelain"), "")

    def test_a_repository_that_is_not_registered_is_refused(self):
        result = self.coverage(self.report)
        self.assertEqual((result.exit, result.stdout), (2, ""))
        self.assertRegex(result.stderr, r"\Aopenaunt: .* is not registered in the dashboard\. .*\n\Z")
        self.assertEqual(os.listdir(self.home), ["cov"])

    def test_rejects_usage_errors(self):
        self.register()
        with open(os.path.join(self.home, "cov", "big.info"), "wb") as f:
            f.truncate(20 * 1024 * 1024 + 1)
        for args, message in [
            ([], "coverage needs one report file, see --help"),
            ([self.report, "x"], "coverage needs one report file, see --help"),
            ([self.report, "--staged"], "Unknown option '--staged'."),
            ([self.report, "--commit"], "Option '--commit <value>' argument missing"),
            ([self.report, "--commit="], "--commit needs a value"),
            ([self.report, "--commit", "HEAD"], "commit must be the id of a commit"),
            ([self.report, "--commit", "0" * 40], "commit is not in this repository"),
            ([self.report, "--branch", "a b"], "branch is not a valid branch name"),
            ([self.report, "--repo", self.home], "is not in a git repository"),
            ([self.report, "--repo", os.path.join(self.home, "none")], "is not in a git repository"),
            ([os.path.join(self.home, "none.xml")], "cannot read the report: ENOENT"),
            ([self.home], "is not a file"),
            ([os.path.join(self.home, "cov", "big.info")], "the report is over 20 MB"),
            ([os.path.join(self.home, "cov", "bad.xml")], "document type"),
        ]:
            result = self.coverage(*args)
            self.assertEqual((result.exit, result.stdout), (2, ""), args)
            self.assertRegex(result.stderr, r"\Aopenaunt: .*\n\Z", args)
            self.assertIn(message, result.stderr)
        self.assertEqual(Store(self.home).coverages(repo_id(self.root)), [])

    def test_help_is_that_of_the_program(self):
        result = self.coverage("--help")
        self.assertEqual((result.exit, result.stdout), (0, self.run_cli(self.root, ["--help"]).stdout))
        self.assertIn("\n       openaunt coverage <report-file> [--repo <path>] [--commit <id>] [--branch <name>]\n", result.stdout)


class StreamsTest(CliTestCase):
    """When nobody reads the output, the exit code still follows the findings, as in Node."""

    def run_with(self, cwd, args, *, code=("-m", "openaunt"), env={}, **streams):
        """Run the CLI. The streams named in `streams` are pipes whose reader is gone."""
        pipes = {}
        for name in streams:
            read, pipes[name] = os.pipe()
            os.close(read)
        try:
            options = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, **pipes}
            result = subprocess.run([sys.executable, *code, *args], cwd=cwd, env={**os.environ, "PYTHONPATH": str(PROJECT), **env}, stdin=subprocess.DEVNULL, timeout=120, **options)
        finally:
            for pipe in pipes.values():
                os.close(pipe)
        return result.returncode, (result.stdout or b"").decode(), (result.stderr or b"").decode()

    def repo(self, last=""):
        root = temp_repo(self, {"a.js": "one\n"})
        write(root, {"a.js": "two\n" * 5000 + last})
        return root

    def test_a_reader_that_is_gone(self):
        notice = "Secrets scan only: the model did not review these changes.\n"
        for root, args, code, err in [
            (self.repo(SECRET), ["--secrets-only"], 1, notice),
            (self.repo(f"{SECRET}\n" * 2000), ["--secrets-only", "--json"], 1, notice),
            (self.repo(), ["--secrets-only"], 0, notice),
            (self.repo(), ["--help"], 0, ""),
        ]:
            self.assertEqual(self.run_with(root, args, stdout=True), (code, "", err))
            exit, out, _ = self.run_with(root, args, stderr=True)
            self.assertEqual(exit, code)
            self.assertTrue(out)
            self.assertEqual(self.run_with(root, args, stdout=True, stderr=True)[0], code)
        self.assertEqual(self.run_with(self.repo(), ["--bogus"], stderr=True), (2, "", ""))

    def test_streams_closed_from_the_start(self):
        start = "import sys; {} = None; from openaunt.cli import main; sys.exit(main())"
        root = self.repo(SECRET)
        self.assertEqual(self.run_with(root, ["--secrets-only"], code=["-c", start.format("sys.stdout")]), (1, "", "Secrets scan only: the model did not review these changes.\n"))
        exit, out, err = self.run_with(root, ["--secrets-only"], code=["-c", start.format("sys.stderr")])
        self.assertEqual((exit, err), (1, ""))
        self.assertIn(REDACTED, out)
        self.assertEqual(self.run_with(root, ["--secrets-only"], code=["-c", start.format("sys.stdout = sys.stderr")]), (1, "", ""))


class FullTest(CliTestCase):
    def test_reviews_a_clean_repository_and_says_what_it_sends_before_the_first_request(self):
        root = temp_repo(self, {"a.js": "x" * 1535 + "\n", "b.js": "one\n", "yarn.lock": "x\n"})
        findings = [finding("a.js", "critical"), finding("a.js", category="security")]
        human = self.run_cli(root, ["--full", "--exclude", "b.js"], findings=findings)
        self.assertEqual(human.exit, 1)
        self.assertRegex(human.stderr, r"\AFull review: 1 file\(s\), 1\.5 KB, to send to Claude \(Anthropic\) at 127\.0\.0\.1:\d+, model claude-sonnet-5-6; 2 file\(s\) skipped\nReviewing a\.js\n")
        self.assertRegex(human.stdout, multiline(r"^2 finding\(s\) in 1 file\(s\)\.$"))
        as_json = self.run_cli(root, ["--full", "--json", "--security-only", "--sarif", "out.sarif", "--fail-on", "major"], findings=findings)
        self.assertEqual(as_json.exit, 1)
        self.assertEqual(json.loads(as_json.stdout), {"findings": [findings[1]], "skipped": [{"path": "yarn.lock", "reason": "generated"}], "errors": []})
        self.assertEqual([r["ruleId"] for r in read_sarif(root)["results"]], ["openaunt/security"])
        self.assertRegex(self.run_cli(root, ["--full", "--exclude", "**"]).stdout, multiline(r"^No reviewable files\.$"))
        self.assertNotIn("Full review", self.run_cli(root, []).stderr)

    def test_with_staged_base_or_github_is_a_usage_error(self):
        root, event = self.pull_request()
        for args in [["--staged"], ["--base", "base"], ["--github"]]:
            result = self.run_cli(root, ["--full", *args], event=event, show_system=True)
            self.assertEqual((result.exit, result.stdout, result.calls), (2, "", []))
            self.assertEqual(result.stderr, f"openaunt: --full and {args[0]} cannot be used together\n")

    def test_with_secrets_only_scans_every_tracked_file_from_any_directory_without_the_model(self):
        root = temp_repo(self, {"old.js": f"one\n{SECRET}\n", "sub/a.js": "one\n"})
        commit_all(root, {"sub/a.js": "two\n"})

        def run(*args):
            result = self.run_cli(os.path.join(root, "sub"), ["--full", "--secrets-only", *args], findings=[finding("sub/a.js", "critical")], show_system=True)
            self.assertEqual(result.calls, [])
            self.assertRegex(result.stderr, r"\ASecrets scan only")
            self.assertNotIn(SECRET, result.stdout + result.stderr)
            return result

        found = run()
        self.assertEqual(found.exit, 1)
        self.assertRegex(found.stdout, r"\Aold\.js:2  CRITICAL  security  GitHub token\n[\s\S]*\n1 finding\(s\) in the repository\.\n\Z")
        output = json.loads(run("--json", "--sarif", os.path.join(root, "out.sarif")).stdout)
        self.assertEqual(output, {"findings": output["findings"], "skipped": [], "errors": []})
        self.assertEqual([(f["file"], f["line"]) for f in output["findings"]], [("old.js", 2)])
        self.assertEqual(len(read_sarif(root)["results"]), 1)
        self.assertEqual(run("--exclude", "old.js").exit, 0)

    def test_with_secrets_only_says_how_many_skipped_files_it_does_not_list(self):
        root = temp_repo(self, {f"{i}.min.js": "x\n" for i in range(501)})
        result = self.run_cli(root, ["--full", "--secrets-only", "--json"])
        self.assertEqual(json.loads(result.stdout)["skippedMore"], 1)
        self.assertTrue(result.stderr.endswith("\nskipped 1 more file(s)\n"))


class GithubModeTest(CliTestCase):
    def test_comment_on_decides_what_is_posted_inline(self):
        root, event = self.pull_request()
        for level, inline in [("minor", 2), ("major", 1), ("critical", 0)]:
            result = self.run_cli(root, [*GITHUB_ARGS, "--comment-on", level], event=event, findings=[finding("a.js"), finding("a.js", "minor", category="quality")], show_posts=True)
            self.assertEqual(sum(len(c.get("comments", [])) for c in result.calls if isinstance(c, dict)), inline, level)

    def test_a_token_with_a_line_break_at_its_end_works_and_a_broken_one_is_refused_before_the_review(self):
        root, event = self.pull_request()
        for end in ["\n", " \r\n"]:
            result = self.run_cli(root, GITHUB_ARGS, event=event, findings=[finding("a.js")], env={"GITHUB_TOKEN": f"sekret-token{end}"})
            self.assertEqual((result.exit, len(posts(result))), (0, 2))
        for token in ["sekret-token\nx", "sekret-token\x07x", "sekret-token…x"]:
            result = self.run_cli(root, GITHUB_ARGS, event=event, show_system=True, env={"GITHUB_TOKEN": token})
            self.assertEqual((result.exit, result.calls), (2, []))
            self.assertIn("openaunt: GITHUB_TOKEN contains a line break", result.stdout)
            self.assertNotIn("sekret", result.stdout)

    def test_reviews_the_pull_request_and_posts_with_runner_commands_stopped(self):
        root, event = self.pull_request()
        evil = {**finding("a.js", "critical", "##[add-mask]a"), "body": "::error file=a.js::Forged\n::stop-commands::x"}
        first = self.run_cli(root, GITHUB_ARGS, event=event, findings=[evil])
        self.assertEqual(first.exit, 1)
        self.assertEqual(first.calls, [
            "GET /repos/o/r/pulls/7/comments?per_page=100",
            "POST /repos/o/r/pulls/7/reviews",
            "GET /repos/o/r/issues/7/comments?per_page=100",
            "POST /repos/o/r/issues/7/comments",
        ])
        token, inside, after = self.after_stopped(first)
        self.assertEqual(inside[0], "Reviewing a.js")
        self.assertIn("  ::error file=a.js::Forged", inside)
        self.assertEqual(after, [])
        self.assertNotEqual(self.after_stopped(self.run_cli(root, GITHUB_ARGS, event=event))[0], token)

    def test_resumes_runner_commands_after_a_failure_and_prints_nothing_later(self):
        root, event = self.pull_request()
        refused = self.run_cli(root, GITHUB_ARGS, event=event, findings=[finding("a.js")], github_status=403)
        self.assertEqual(refused.exit, 2)
        _, inside, after = self.after_stopped(refused)
        self.assertRegex(inside[-1], r"\Aopenaunt: GitHub API 403 on POST")
        self.assertEqual(after, [])

        # The first batch is still running when the second one's 401 ends the review.
        root, event = self.pull_request(SIX)
        signed_out = self.run_cli(root, GITHUB_ARGS, event=event, findings=[finding("1.js")], reject_key_for="a/6.js")
        self.assertEqual(signed_out.exit, 2)
        _, inside, after = self.after_stopped(signed_out)
        self.assertRegex(inside[-1], r"\ANot signed in")
        self.assertEqual(after, [])

    def test_skips_fork_and_dependabot_pull_requests_with_a_notice(self):
        root, event = self.pull_request()
        fork = {**event, "head": {**event["head"], "repo": {"full_name": "someone/r"}}}
        for pull, who in [(fork, "forks"), ({**event, "user": {"login": "dependabot[bot]"}}, "Dependabot")]:
            result = self.run_cli(root, GITHUB_ARGS, event=pull)
            self.assertEqual((result.exit, result.calls), (0, []))
            _, inside, after = self.after_stopped(result)
            self.assertEqual(inside, [])
            self.assertEqual(len(after), 1)
            self.assertRegex(after[0], rf"\A::notice::.*{who}")

    def test_refuses_a_wrong_checkout_a_missing_event_and_a_missing_base(self):
        root, event = self.pull_request()
        for args, pull, message in [
            (GITHUB_ARGS, {**event, "head": {**event["head"], "sha": "0" * 40}}, "not the pull request head"),
            (GITHUB_ARGS, None, "needs a pull_request event"),
            (["--github"], event, "needs --base"),
        ]:
            result = self.run_cli(root, args, event=pull)
            self.assertEqual((result.exit, result.calls), (2, []))
            self.assertIn(message, result.stdout)
            self.assertEqual(self.after_stopped(result)[2], [])

    def test_hides_untracked_files_from_the_model(self):
        root, event = self.pull_request()

        def read(args):
            return self.run_cli(root, args, event=event, read_path="untracked.js").calls[0]

        self.assertRegex(read(GITHUB_ARGS), "not a file")
        self.assertRegex(read(["--base", "base"]), "1\tx")

    def run_for_system(self, root, args):
        """The system prompts the CLI sends when it reviews HEAD as a pull request, and what it prints."""
        result = self.run_cli(root, args, event=head_event(root), show_system=True)
        return "\n".join(c for c in result.calls if c.startswith("You are")), result.stdout

    def test_takes_the_rules_from_the_tip_of_the_base_branch_not_from_the_pull_request(self):
        root = temp_repo(self, {"a.js": "one\n", RULES: "OLD-RULES\n"})
        git(root, "checkout", "-b", "base")
        git(root, "branch", "change")
        commit_all(root, {RULES: "BASE-RULES\n"})
        git(root, "checkout", "change")
        commit_all(root, {"a.js": "two\n", RULES: "HEAD-RULES\n", LEARNINGS: "HEAD-LEARNINGS\n"})
        write(root, {RULES: "WORKTREE-RULES\n"})

        system, _ = self.run_for_system(root, GITHUB_ARGS)
        self.assertIn("BASE-RULES", system)
        self.assertNotRegex(system, "OLD-|HEAD-|WORKTREE-")
        system, _ = self.run_for_system(root, ["--base", "base"])
        self.assertRegex(system, r"WORKTREE-RULES[\s\S]*HEAD-LEARNINGS")
        self.assertNotIn("BASE-RULES", system)

    def test_a_tag_named_like_the_base_branch_does_not_change_what_the_action_reviews(self):
        action = (PROJECT / "action.yml").read_text("utf-8")
        base = re.search('--base "(.+?)"', action)[1].replace("$BASE_REF", "main")
        root = temp_repo(self, {"a.js": "one\n", RULES: "BASE-RULES\n"})
        git(root, "update-ref", "refs/remotes/origin/main", "HEAD")
        commit_all(root, {RULES: "HEAD-RULES\n"})
        git(root, "tag", "origin/main")
        commit_all(root, {"a.js": "two\n"})
        system, stdout = self.run_for_system(root, ["--base", base, "--github"])
        self.assertIn("BASE-RULES", system)
        self.assertNotIn("HEAD-RULES", system)
        self.assertRegex(stdout, multiline(r"^Reviewing \.openaunt/rules\.md, a\.js$"))

    def test_tells_the_pull_request_summary_that_the_review_was_security_only(self):
        root, event = self.pull_request()
        for args, check in [([*GITHUB_ARGS, "--security-only"], self.assertIn), (GITHUB_ARGS, self.assertNotIn)]:
            check("Security-only review", self.run_cli(root, args, event=event, show_posts=True).calls[-1]["body"])


class SecretsTest(CliTestCase):
    def test_never_prints_or_posts_a_secret_even_one_the_model_quotes(self):
        root, _ = self.pull_request()
        commit_all(root, {"a.js": f"x\n{SECRET}\n"})
        findings = [{**finding("a.js", severity, SECRET), "body": SECRET} for severity in ["major", "minor"]]
        github = self.run_cli(root, GITHUB_ARGS, event=head_event(root), findings=findings, show_posts=True)
        as_json = self.run_cli(root, ["--base", "base", "--json"], findings=findings)
        for result in [github, as_json, self.run_cli(root, ["--base", "base"], findings=findings)]:
            self.assertEqual(result.exit, 1)
            self.assertIn(REDACTED, result.stdout)
            self.assertNotIn(SECRET, result.stdout + result.stderr + json.dumps(result.calls))
        self.assertEqual(len(json.loads(as_json.stdout)["findings"]), 3)
        comments, summary = [c for c in github.calls if isinstance(c, dict)]
        self.assertEqual([c["line"] for c in comments["comments"]], [2, 1])
        self.assertIn(REDACTED, comments["comments"][0]["body"])
        self.assertIn("Risk: High", summary["body"])

    def test_reports_secrets_when_it_is_not_signed_in(self):
        root, _ = self.pull_request()
        commit_all(root, {"a.js": SECRET})
        local = self.run_cli(root, ["--base", "base", "--json"], status=401)
        self.assertEqual(local.exit, 1)
        output = json.loads(local.stdout)
        self.assertEqual([f["title"] for f in output["findings"]], ["GitHub token"])
        self.assertRegex(output["errors"][0], r"\ANot signed in")
        self.assertRegex(local.stderr, multiline("^error: Not signed in"))
        github = self.run_cli(root, GITHUB_ARGS, event=head_event(root), status=401)
        self.assertEqual(github.exit, 1)
        self.assertEqual(len(posts(github)), 2)

    def test_secrets_only_never_calls_the_model_and_honors_exclude_staged_and_base(self):
        root = temp_repo(self, {"a.js": "one\n"})

        def run(*args):
            # A model request would show up in `calls`, and its finding in the output.
            result = self.run_cli(root, ["--secrets-only", *args], findings=[finding("a.js", "critical")], show_system=True)
            self.assertEqual(result.calls, [])
            self.assertRegex(result.stderr, multiline("^Secrets scan only"))
            return result

        write(root, {"a.js": "two\n"})
        self.assertEqual(run().exit, 0)
        write(root, {"a.js": f"two\n{SECRET}\n"})
        found = run()
        self.assertEqual(found.exit, 1)
        self.assertRegex(found.stdout, r"\Aa\.js:2  CRITICAL  security  GitHub token\n")
        self.assertEqual([(f["file"], f["line"]) for f in json.loads(run("--json").stdout)["findings"]], [("a.js", 2)])
        self.assertEqual(run("--exclude", "a.js").exit, 0)
        self.assertEqual(run("--staged").exit, 0)
        git(root, "add", ".")
        self.assertEqual(run("--staged").exit, 1)
        git(root, "commit", "-m", "change")
        self.assertEqual(run().exit, 0)
        self.assertEqual(run("--base", "HEAD~1").exit, 1)

    def test_secrets_only_with_github_is_a_usage_error(self):
        root, event = self.pull_request()
        result = self.run_cli(root, [*GITHUB_ARGS, "--secrets-only"], event=event)
        self.assertEqual((result.exit, result.stdout, result.calls), (2, "", []))
        self.assertRegex(result.stderr, r"\Aopenaunt: .*--secrets-only and --github.*\n\Z")


def read_sarif(root):
    return json.loads(Path(root, "out.sarif").read_text("utf-8"))["runs"][0]


class SarifTest(CliTestCase):
    def read(self, root):
        return read_sarif(root)

    def test_writes_a_file_next_to_the_normal_output_also_with_no_findings(self):
        root = temp_repo(self, {"a.js": "one\n"})
        args = ["--json", "--exclude", "out.sarif"]
        self.run_cli(root, args)
        self.assertFalse(Path(root, "out.sarif").exists())
        self.assertEqual(self.run_cli(root, [*args, "--sarif", "out.sarif"]).exit, 0)
        self.assertEqual((self.read(root)["results"], self.read(root)["tool"]["driver"]["rules"]), ([], []))

        write(root, {"a.js": "two\n"})
        findings = [finding("a.js", "critical"), finding("a.js", category="security")]
        result = self.run_cli(root, [*args, "--security-only", "--sarif", "out.sarif"], findings=findings)
        self.assertEqual(result.exit, 0)
        self.assertEqual(json.loads(result.stdout)["findings"], [findings[1]])
        self.assertEqual([r["ruleId"] for r in self.read(root)["results"]], ["openaunt/security"])

    def test_keeps_secrets_out_of_the_file_and_writes_it_when_posting_fails(self):
        root, _ = self.pull_request()
        commit_all(root, {"a.js": f"x\n{SECRET}\n"})
        findings = [{**finding("a.js", "major", SECRET), "body": SECRET}]
        for github_status, code in [(200, 1), (403, 2)]:
            Path(root, "out.sarif").unlink(missing_ok=True)
            result = self.run_cli(root, [*GITHUB_ARGS, "--sarif", "out.sarif"], event=head_event(root), findings=findings, github_status=github_status)
            self.assertEqual(result.exit, code)
            self.assertEqual(len(self.read(root)["results"]), 2)
            text = Path(root, "out.sarif").read_text("utf-8")
            self.assertIn(REDACTED, text)
            self.assertNotIn(SECRET, text)

    def test_secrets_only_writes_the_redacted_secret(self):
        root = temp_repo(self, {"a.js": "one\n"})
        write(root, {"a.js": f"one\n{SECRET}\n"})
        self.assertEqual(self.run_cli(root, ["--secrets-only", "--sarif", "out.sarif"]).exit, 1)
        [result] = self.read(root)["results"]
        self.assertEqual((result["ruleId"], result["level"]), ("openaunt/security", "error"))
        self.assertEqual(result["locations"][0]["physicalLocation"]["region"]["startLine"], 2)
        self.assertIn(REDACTED, result["message"]["text"])
        self.assertNotIn(SECRET, json.dumps(result))

    def test_leaves_the_file_alone_when_part_of_the_review_failed(self):
        root = temp_repo(self, {"a.js": "one\n"})
        out = Path(root, "out.sarif")
        args = ["--exclude", "out.sarif", "--sarif", "out.sarif"]
        # A 403 fails the batch, a 401 the whole model stage. Without a secret, both exit 2.
        for text, status, code in [(SECRET, 403, 1), (SECRET, 401, 1), ("two", 403, 2), ("two", 401, 2)]:
            write(root, {"a.js": f"{text}\n"})
            out.unlink(missing_ok=True)
            result = self.run_cli(root, args, status=status)
            self.assertEqual(result.exit, code)
            self.assertRegex(result.stderr, multiline(r"^The SARIF file was not written, because part of the review failed\.$"))
            if text == SECRET:
                self.assertRegex(result.stdout, multiline(r"^a\.js:1  CRITICAL  security  GitHub token$"))
            self.assertFalse(out.exists())
            out.write_text("old")
            self.assertEqual(self.run_cli(root, args, status=status).exit, code)
            self.assertEqual(out.read_text(), "old")

    def test_an_unwritable_path_exits_2_with_the_findings_still_printed_and_posted(self):
        root, event = self.pull_request()
        result = self.run_cli(root, [*GITHUB_ARGS, "--sarif", "missing/out.sarif"], event=event, findings=[finding("a.js", "critical")])
        self.assertEqual(result.exit, 2)
        self.assertRegex(result.stdout, multiline(r"^a\.js:1  CRITICAL  bug  bug$"))
        self.assertRegex(result.stdout, multiline("^openaunt: cannot write the SARIF file: ENOENT"))
        self.assertEqual(len(posts(result)), 2)

    def test_rejects_sarif_without_a_path_and_writes_no_file_when_it_cannot_run(self):
        root = temp_repo(self, {"a.js": "one\n"})
        for args in [["--sarif"], ["--sarif", ""], ["--sarif="], ["--sarif", "out.sarif", "--effort", "x"]]:
            result = self.run_cli(root, args)
            self.assertEqual((result.exit, result.stdout), (2, ""), args)
            self.assertRegex(result.stderr, r"\Aopenaunt: --effort" if len(args) > 2 else r"\Aopenaunt: .*--sarif.*\n\Z")
        self.assertFalse(Path(root, "out.sarif").exists())


if __name__ == "__main__":
    unittest.main()
