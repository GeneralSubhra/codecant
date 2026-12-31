import contextlib
import hashlib
import io
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import unittest
import warnings
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import anthropic
import httpx2

from openaunt.gitdiff import collect_changes, git
from openaunt.review import FINDINGS, PLAN, SYSTEM, VERDICTS, _collation_key, anthropic_stage, describe, is_auth_error, review, review_changes, scan_repository, should_fail, to_json
from test_gitdiff import commit_all, junction, section, temp_dir, temp_repo, write
from test_tools import RULES

PROJECT = Path(__file__).parent.parent


def file(name):
    return {"path": name, "diff": section(name)}


SIX = [file(f"{i}.js") for i in range(1, 7)]
# Joined at runtime so that no secret-shaped string sits in this file.
SECRET = "gh" + "p_" + "a" * 36
REDACTED = "ghp_…(40)"


def finding(name, severity="major", title="bug", **rest):
    return {"file": name, "line": 1, "severity": severity, "category": "bug", "title": title, "body": "b", **rest}


def with_secret(name, body=f'@@ -1,2 +1,3 @@\n one\n-two\n+2\n+key = "{SECRET}"\n'):
    return {"path": name, "diff": section(name, body)}


def fake_stage(generate=lambda prompt: [], keep=lambda title: True):
    """Answers each stage by the schema it asks for, and counts the calls."""
    calls = {"plan": 0, "generate": 0, "verify": 0}
    lock = threading.Lock()

    def stage(prompt, schema):
        name = "plan" if "hypotheses" in schema["properties"] else "generate" if "findings" in schema["properties"] else "verify"
        with lock:
            calls[name] += 1
        if name == "plan":
            return {"hypotheses": []}
        if name == "generate":
            return {"findings": generate(prompt)}
        indexes = re.findall(r"(?m)^(\d+)\. .* \[\w+\] (.*)$", prompt)
        return {"verdicts": [{"index": int(i), "keep": keep(title), "reason": ""} for i, title in indexes]}

    return stage, calls


def raises(err):
    def stage(prompt, schema):
        raise err

    return stage


def auth_errors():
    response = httpx2.Response(401, request=httpx2.Request("POST", "https://x/v1/messages"))
    return [
        anthropic.CredentialsError("none"),
        anthropic.AuthenticationError("bad key", response=response, body={}),
        anthropic.WorkloadIdentityError("expired"),
    ]


class ReviewTest(unittest.TestCase):
    def test_plans_only_when_there_is_more_than_one_batch(self):
        stage, calls = fake_stage()
        review(SIX, stage)
        self.assertEqual(calls, {"plan": 1, "generate": 2, "verify": 0})
        stage, calls = fake_stage()
        review([file("1.js")], stage)
        self.assertEqual(calls, {"plan": 0, "generate": 1, "verify": 0})

    def test_drops_rejected_and_out_of_batch_findings_and_sorts_by_severity(self):
        stage, _ = fake_stage(
            lambda prompt: [
                finding("1.js", "minor"),
                finding("1.js", "major", "rejected"),
                finding("elsewhere.js", "critical"),
                finding("2.js", "critical"),
                finding("1.js", "major"),
            ],
            lambda title: title != "rejected",
        )
        self.assertEqual(review([file("1.js"), file("2.js")], stage), {
            "findings": [finding("2.js", "critical"), finding("1.js", "major"), finding("1.js", "minor")],
            "errors": [],
        })

    def test_keeps_other_batches_when_one_fails(self):
        def generate(prompt):
            if "6.js" in prompt:
                raise RuntimeError("boom")
            return [finding("1.js")]

        result = review(SIX, fake_stage(generate)[0])
        self.assertEqual(result, {"findings": [finding("1.js")], "errors": ["review failed for 6.js: boom"]})

    def test_raises_authentication_errors_instead_of_recording_them(self):
        for err in auth_errors():
            for files in [SIX, [file("1.js")]]:
                with self.assertRaises(type(err)) as raised:
                    review(files, raises(err))
                self.assertIs(raised.exception, err)
            self.assertRegex(describe(err), r"\ANot signed in to the Claude API")

    def test_a_finding_outside_the_schema_fails_its_batch_only_and_is_not_quoted(self):
        for bad in [finding("6.js", SECRET), finding("6.js", "high"), finding("6.js", category=SECRET)]:
            stage, calls = fake_stage(lambda prompt: [bad] if "a/6.js" in prompt else [finding("1.js")])
            self.assertEqual(review(SIX, stage), {"findings": [finding("1.js")], "errors": ["review failed for 6.js: the model gave a finding an unknown severity or category"]})
            self.assertEqual(calls["verify"], 1)

    def test_six_batches_run_at_once_and_an_authentication_error_does_not_wait_for_them(self):
        files = [file(f"{i}.js") for i in range(30)]
        started = threading.Barrier(6, timeout=20)
        release = threading.Event()
        finished = []
        self.addCleanup(release.set)

        def generate(prompt):
            # Passes only when all six batches are here.
            started.wait()
            if "a/29.js" in prompt:
                raise auth_errors()[1]
            release.wait(20)
            finished.append(prompt)
            return []

        with self.assertRaises(anthropic.AuthenticationError):
            review(files, fake_stage(generate)[0])
        self.assertEqual(finished, [])

    def test_runs_at_most_6_batches_at_a_time_and_keeps_the_order_of_the_findings(self):
        files = [file(f"{i}.js") for i in range(100)]
        lock = threading.Lock()
        running = most = 0

        def generate(prompt):
            name = re.search(r"(?m)^\+\+\+ b/(.+)$", prompt)[1]
            if name == "10.js":
                raise RuntimeError("boom")
            # Same file, line and severity, so only the batch order decides.
            return [finding(name, title=name)]

        answer, calls = fake_stage(generate)

        def stage(prompt, schema):
            nonlocal running, most
            with lock:
                running += 1
                most = max(most, running)
            # Later batches answer sooner.
            time.sleep((100 - int(re.search(r"(?m)^\+\+\+ b/(\d+)", prompt)[1])) / 5000)
            try:
                return answer(prompt, schema)
            finally:
                with lock:
                    running -= 1

        result = review(files, stage)
        self.assertEqual(most, 6)
        self.assertEqual(calls, {"plan": 1, "generate": 20, "verify": 19})
        self.assertEqual(result["errors"], ["review failed for 10.js, 11.js, 12.js, 13.js, 14.js: boom"])
        self.assertEqual([f["title"] for f in result["findings"]], sorted((f"{i}.js" for i in range(0, 100, 5) if i != 10), key=_collation_key))

    def test_findings_that_sort_equal_keep_the_order_of_their_batches_whichever_finishes_first(self):
        files = [{"path": "same.js", "diff": f"{section('same.js')} line {i}\n"} for i in range(40)]

        def generate(prompt):
            batch = int(re.search(r"(?m)^ line (\d+)$", prompt)[1]) // 5
            time.sleep((8 - batch) * 0.02)
            return [finding("same.js", "major", f"batch {batch}")]

        self.assertEqual([f["title"] for f in review(files, fake_stage(generate)[0])["findings"]], [f"batch {i}" for i in range(8)])

    def test_starts_no_more_batches_once_the_login_is_rejected(self):
        files = [file(f"{i}.js") for i in range(100)]
        err = auth_errors()[0]
        all_here = threading.Barrier(6, timeout=20)
        started = []

        def generate(prompt):
            started.append(prompt)
            if len(started) > 6:
                return []
            if all_here.wait() == 0:
                raise err
            time.sleep(0.05)
            return []

        with self.assertRaises(anthropic.CredentialsError) as raised:
            review(files, fake_stage(generate)[0])
        self.assertIs(raised.exception, err)
        time.sleep(0.3)
        self.assertEqual(len(started), 6)

    def test_a_batch_holds_at_most_5_files_and_250_kb_of_diff(self):
        KB = 1024

        def grouped(*sizes):
            groups = []
            # Two bytes per character, so that bytes are what counts.
            files = [{"path": str(i), "diff": "é" * (size // 2) + "x" * (size % 2)} for i, size in enumerate(sizes)]
            review(files, fake_stage()[0], lambda line: groups.append(line[10:]) if line.startswith("Reviewing ") else None)
            return sorted(groups, key=lambda group: int(group.split(",")[0]))

        self.assertEqual(grouped(*[50 * KB] * 11), ["0, 1, 2, 3, 4", "5, 6, 7, 8, 9", "10"])
        self.assertEqual(grouped(125 * KB, 125 * KB, 1), ["0, 1", "2"])
        self.assertEqual(grouped(125 * KB, 125 * KB + 1, 1), ["0", "1, 2"])
        self.assertEqual(grouped(1, 251 * KB, 1, 1), ["0", "1", "2, 3"])
        self.assertEqual(grouped(), [])

    def test_security_only_drops_other_findings_whatever_the_model_returns(self):
        security = finding("1.js", "minor", category="security")
        prompts = []

        def generate(prompt):
            prompts.append(prompt)
            return [finding("1.js", "critical", category=c) for c in ["bug", "performance", "quality"]] + [security]

        stage, calls = fake_stage(generate)
        self.assertEqual(review([file("1.js")], stage, security_only=True)["findings"], [security])
        self.assertRegex(prompts[0], "Report only security problems")
        self.assertEqual(len(review([file("1.js")], stage)["findings"]), 4)
        self.assertNotRegex(prompts[1], "only security")
        self.assertEqual(calls["verify"], 2)

    def test_should_fail_compares_against_the_threshold(self):
        for fail_on, expected in {"critical": [True, False, False], "major": [True, True, False], "minor": [True, True, True]}.items():
            self.assertEqual([should_fail([finding("a", s)], fail_on) for s in ["critical", "major", "minor"]], expected, fail_on)
            self.assertFalse(should_fail([], fail_on))

    def test_file_names_sort_as_in_node(self):
        # The order localeCompare gives.
        names = ["_x.js", "-x.js", "a b.js", "a_b.js", "a-b.js", "a.js", "a/b.js", "a1.js", "aa.js", "Aa.js", "ab.js", "äb.js", "abc.js", "B.js", "é.js", "Z.js", "я.js"]
        self.assertEqual(sorted(reversed(names), key=_collation_key), names)

    def test_to_json_escapes_half_a_character_like_json_stringify(self):
        self.assertEqual(to_json({"a": "é\ud83d\x1f\x7f", "b": []}), '{"a":"é\\ud83d\\u001f\x7f","b":[]}')


class FullReviewTest(unittest.TestCase):
    def prompts_of(self, **options):
        """The prompts of a review of six files that plans, reviews and verifies, and its progress. The two batches are put in order."""
        prompts, progress = [], []

        def stage(prompt, schema):
            prompts.append(prompt)
            if "hypotheses" in schema["properties"]:
                return {"hypotheses": ["h1", "h2"]}
            return {"findings": [finding("1.js", category="security")]} if "findings" in schema["properties"] else {"verdicts": []}

        review(SIX, stage, progress.append, **options)
        return sorted(prompts, key=lambda p: ("A reviewer produced" in p, "Review this diff" in p, "a/6.js" in p)), progress

    def test_the_prompts_of_a_review_of_changes_stay_as_they_are_and_a_full_review_adds_one_paragraph_to_each(self):
        # The pins of Node's test. If you change a prompt on purpose, update these.
        for security_only, pinned in [
            (False, "79e7a800d02c10462b48a32295927b73386693f624b5a25f1c27c27c5138d19a"),
            (True, "876c628d62e378e0a94c5f99564d9549145df02123c80ff028fd42e10961b664"),
        ]:
            prompts, _ = self.prompts_of(security_only=security_only)
            self.assertEqual(hashlib.sha256("\0".join(prompts).encode()).hexdigest(), pinned)
            full, _ = self.prompts_of(security_only=security_only, totals={"bytes": 200 * 1024})
            self.assertEqual(len(full), 4)
            paragraph = full[0][len(prompts[0]) :]
            self.assertRegex(paragraph, r"\A\n\nThis is a review of whole files as they stand, not of a change\. [^\n]+\Z")
            self.assertEqual([p.replace(paragraph, "") for p in full], prompts)
            self.assertTrue(all(paragraph in p for p in full))
        self.assertEqual(hashlib.sha256(SYSTEM.encode()).hexdigest(), "c7db856a7ea9ab928e40386962a1e96fc63f496112d9b54d1c36cf848d1ae574")

    def test_over_200_kb_it_skips_the_plan_and_says_so(self):
        prompts, progress = self.prompts_of(totals={"bytes": 200 * 1024 + 1})
        self.assertEqual(len(prompts), 3)
        self.assertFalse(any("Here is the whole change" in p for p in prompts))
        self.assertEqual(progress[0], "Skipping the planning across files: they are over 200 KB in total")
        _, progress = self.prompts_of(totals={"bytes": 200 * 1024})
        self.assertEqual(progress[0], "Planning across 6 files")
        # One batch is never planned, so there is nothing to say.
        progress = []
        review([file("1.js")], fake_stage()[0], progress.append, totals={"bytes": 300 * 1024})
        self.assertEqual(progress, ["Reviewing 1.js"])

    def test_applies_rules_security_only_and_the_secrets_scan_to_unchanged_files(self):
        root = temp_repo(self, {"old.js": f"one\n{SECRET}\nthree\n", RULES: "FLAG-EVAL\n"})
        commit_all(root, {"new.js": "x\n"})

        def at(line, category):
            return finding("old.js", "major", f"leak {SECRET}", line=line, category=category)

        prompts = []

        def generate(prompt):
            prompts.append(prompt)
            return [at(2, "security"), at(3, "security"), at(3, "bug")]

        stage, calls = fake_stage(generate)
        options = {}

        def make_stage(**given):
            options.update(given)
            return stage

        result = review_changes(collect_changes(root, full=True), security_only=True, model="m", effort="low", on_progress=lambda line: None, make_stage=make_stage)
        self.assertEqual(result["errors"], [])
        self.assertEqual([(f["file"], f["line"], f["title"]) for f in result["findings"]], [("old.js", 2, "GitHub token"), ("old.js", 3, f"leak {REDACTED}")])
        self.assertNotIn(SECRET, json.dumps(result["findings"]))
        self.assertEqual(options["guidance"]["rules"], "FLAG-EVAL\n")
        self.assertIn("This is a review of whole files", prompts[0])
        self.assertEqual(calls["verify"], 1)


class ScanRepositoryTest(unittest.TestCase):
    def test_does_not_read_through_a_linked_directory(self):
        root = temp_repo(self, {".gitignore": "private/\n", "d/key": "one\n"})
        write(root, {"private/key": f"{SECRET}\n"})
        shutil.rmtree(os.path.join(root, "d"))
        link, target = os.path.join(root, "d"), os.path.join(root, "private")
        if sys.platform == "win32":
            junction(link, target)
        else:
            os.symlink(target, link)
        self.assertEqual(scan_repository(root), {"findings": [], "skipped": [{"path": "d/key", "reason": "reached through a link"}]})

    def test_follows_the_skip_rules_and_redacts(self):
        root = temp_repo(self, {"readme.md": "x\n"})
        line = f'key = "{SECRET}"'
        commit_all(root, {"a.js": f"x\r\n{line}\r\n", "ok.js": f"{line} // openaunt:allow-secret\n", "x.bin": f"\0{line}", "big.txt": f"{line}\n{'x' * 1024 * 1024}", "package-lock.json": line, "ex/b.js": line, "é b.js": line})
        result = scan_repository(root, ["ex/**"])
        self.assertEqual([(f["file"], f["line"]) for f in result["findings"]], [("a.js", 2), ("é b.js", 1)])
        self.assertIn(REDACTED, result["findings"][0]["body"])
        self.assertNotIn(SECRET[4:], json.dumps(result))
        self.assertEqual({s["path"]: s["reason"] for s in result["skipped"]}, {"big.txt": "over 1 MB", "ex/b.js": "excluded", "package-lock.json": "generated", "x.bin": "binary"})
        self.assertNotIn("skippedMore", result)
        commit_all(root, {f"gen/{i}.min.js": line for i in range(501)})
        many = scan_repository(root)
        self.assertEqual((len(many["skipped"]), many["skippedMore"], len(many["findings"])), (500, 4, 3))


class SecretsTest(unittest.TestCase):
    def test_reports_a_secret_on_an_added_line_at_its_line_in_the_new_file(self):
        stage, calls = fake_stage()
        result = review([file("1.js"), with_secret("2.js")], stage)
        self.assertEqual(result["errors"], [])
        [found] = result["findings"]
        body = found.pop("body")
        self.assertEqual(found, {"file": "2.js", "line": 3, "severity": "critical", "category": "security", "title": "GitHub token", "fingerprint": "github-token:ba94fef9"})
        for part in [REDACTED, "Remove it from the code", "If it was ever committed or pushed, revoke and rotate it", "openaunt:allow-secret", "--exclude"]:
            self.assertIn(part, body)
        self.assertNotIn(SECRET, body)
        self.assertEqual(calls["verify"], 0)

    def test_a_secret_after_a_blank_line_has_the_right_line_number_whatever_suppress_blank_empty_says(self):
        root = temp_repo(self, {"a.js": "one\n\nthree\n"})
        git(root, "config", "diff.suppressBlankEmpty", "true")
        write(root, {"a.js": f"one\n\nthree\n{SECRET}\n"})
        self.assertEqual([f["line"] for f in review(collect_changes(root)["files"], fake_stage()[0])["findings"]], [4])

    def test_ignores_secrets_on_removed_context_and_allow_marked_lines(self):
        body = f"@@ -1,2 +1,2 @@\n {SECRET}\n-{SECRET}\n+{SECRET} // openaunt:allow-secret\n"
        self.assertEqual(review([with_secret("1.js", body)], fake_stage()[0])["findings"], [])

    def test_keeps_one_security_finding_per_secret_and_redacts_what_the_model_quotes(self):
        def at(line, category):
            return finding("1.js", "major", f"leak {SECRET}", line=line, category=category, body=f"_{SECRET}_")

        stage, _ = fake_stage(lambda prompt: [at(3, "security"), at(3, "bug"), at(2, "security")])
        findings = review([with_secret("1.js")], stage)["findings"]
        self.assertEqual([(f["line"], f["category"], f["title"]) for f in findings], [
            (3, "security", "GitHub token"),
            (2, "security", f"leak {REDACTED}"),
            (3, "bug", f"leak {REDACTED}"),
        ])
        self.assertNotIn(SECRET, json.dumps(findings))

    def test_drops_a_fingerprint_the_model_sets(self):
        stage, _ = fake_stage(lambda prompt: [finding("1.js", fingerprint="github-token:00000000")])
        self.assertEqual(review([file("1.js")], stage)["findings"], [finding("1.js")])

    def test_reports_secrets_when_the_model_stage_raises_and_redacts_the_error(self):
        result = review([with_secret("1.js")], raises(RuntimeError(f"bad answer: {SECRET}")))
        self.assertEqual([f["title"] for f in result["findings"]], ["GitHub token"])
        self.assertEqual(result["errors"], [f"review failed for 1.js: bad answer: {REDACTED}"])


def reply(content, stop_reason="end_turn"):
    return httpx2.Response(200, json={"id": "m", "type": "message", "role": "assistant", "model": "m", "stop_reason": stop_reason, "usage": {"input_tokens": 1, "output_tokens": 1}, "content": content})


def text(value):
    return {"type": "text", "text": value if isinstance(value, str) else json.dumps(value)}


class AnthropicStageTest(unittest.TestCase):
    def stage(self, replies, model="m", **options):
        """A stage whose client answers from `replies`, and the list its request bodies go to."""
        requests = []

        def handler(request):
            requests.append(json.loads(request.content))
            return replies.pop(0)

        client = anthropic.Anthropic(max_retries=0, http_client=httpx2.Client(transport=httpx2.MockTransport(handler)), **options)
        root = temp_repo(self, {"a.js": "one\n"})
        return anthropic_stage(model=model, effort="low", root=root, client=client), requests

    def test_rules_and_learnings_reach_the_plan_review_and_verify_stages_in_a_delimited_block(self):
        root = temp_repo(self, {"a.js": "one\n"})

        def run(guidance):
            systems = []
            answer, _ = fake_stage(lambda prompt: [finding("1.js")])

            def tool_runner(*, system, messages, output_config, **_):
                systems.append(system)
                value = answer(messages[0]["content"], output_config["format"]["schema"])
                message = SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text=json.dumps(value))])
                return SimpleNamespace(until_done=lambda: message)

            client = SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(tool_runner=tool_runner)))
            result = review(SIX, anthropic_stage(model="m", effort="low", root=root, client=client, guidance=guidance))
            self.assertEqual(result["errors"], [])
            return systems

        # The plan, two batches, and one verification: only the first batch holds 1.js.
        systems = run({"rules": "FLAG-EVAL", "learnings": "IDS-ARE-TRUSTED"})
        self.assertEqual(len(systems), 4)
        for system in systems:
            block = re.search(r"\n<(maintainer-guidance-[0-9a-f-]{36})>\n([\s\S]*)\n</\1>\Z", system)
            self.assertIsNotNone(block, system)
            self.assertIn("FLAG-EVAL", block[2])
            self.assertIn("IDS-ARE-TRUSTED", block[2])
        for system in run(None):
            self.assertNotIn("guidance", system)

    def test_keeps_the_conversation_off_the_server_and_asks_for_a_fallback_except_for_haiku(self):
        for model in ["claude-opus-5-6", "claude-haiku-5-5"]:
            stage, requests = self.stage([reply([text({"hypotheses": []})])], model, api_key="x")
            stage("hi", PLAN)
            self.assertNotIn("thread", requests[0])
            self.assertEqual(requests[0].get("fallbacks"), None if "haiku" in model else "default")
            self.assertEqual(requests[0]["output_config"]["effort"], "low")

    def test_sends_the_request_as_node_does_also_for_older_models(self):
        # Without a time limit of our own the SDK refuses 16,000 output tokens for some of these.
        for model in ["claude-opus-4-20250514", "claude-opus-4-0", "claude-haiku-5-5"]:
            stage, requests = self.stage([reply([text({"findings": []})])], model, api_key="x")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                stage("hi", FINDINGS)
            [request] = requests
            self.assertEqual((request["model"], request["max_tokens"]), (model, 16000))
            self.assertEqual(request["output_config"]["format"]["schema"], anthropic.transform_schema(FINDINGS))

    def test_a_stage_that_still_calls_tools_after_30_turns_fails(self):
        use = [{"type": "tool_use", "id": "t", "name": "list_files", "input": {}}]
        stage, requests = self.stage([reply(use, "tool_use") for _ in range(31)], api_key="x")
        with self.assertRaisesRegex(RuntimeError, r"stopped early \(tool_use\)"):
            stage("hi", PLAN)
        self.assertEqual(len(requests), 30)

    def test_request_bodies_stay_out_of_the_log_and_stages_add_no_handlers(self):
        handlers = list(logging.getLogger("anthropic").handlers)
        log = io.StringIO()
        handler = logging.StreamHandler(log)
        root = logging.getLogger()
        self.addCleanup(root.setLevel, root.level)
        self.addCleanup(root.removeHandler, handler)
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        names = ["anthropic", "anthropic._base_client", "httpx2", "httpcore2", "httpcore2.http11"]
        for name in names:
            self.addCleanup(logging.getLogger(name).setLevel, logging.getLogger(name).level)
        # The levels ANTHROPIC_LOG=debug gives, and those of a program that turns on every log.
        for level in [logging.DEBUG, logging.NOTSET]:
            for name in names:
                logging.getLogger(name).setLevel(level)
            stage, _ = self.stage([reply([text({"hypotheses": [SECRET]})])], api_key="x")
            stage(f"MARKER {SECRET}", PLAN)
        self.assertNotIn("HTTP Request", log.getvalue())
        self.assertNotRegex(log.getvalue(), f"MARKER|{SECRET}")
        self.assertEqual(logging.getLogger("anthropic").handlers, handlers)

    def test_a_password_in_the_api_address_stays_out_of_the_log(self):
        # In a new process: the SDK reads ANTHROPIC_LOG when it is imported.
        code = """
import logging, sys, anthropic, httpx2
from openaunt.review import PLAN, anthropic_stage

def handler(request):
    content = [{"type": "text", "text": '{"hypotheses": []}'}]
    return httpx2.Response(200, json={"id": "m", "type": "message", "role": "assistant", "model": "m", "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 1}, "content": content})

# As other code might, before the client is made.
for name in ["anthropic._base_client", "httpx2", "httpcore2.http11"]:
    logging.getLogger(name).setLevel(logging.DEBUG)
client = anthropic.Anthropic(api_key="x", max_retries=0, http_client=httpx2.Client(transport=httpx2.MockTransport(handler)))
anthropic_stage(model="m", effort="low", root=sys.argv[1], client=client)(sys.argv[2], PLAN)
"""
        root = temp_repo(self, {"a.js": "one\n"})
        for level in ["info", "debug"]:
            env = {**os.environ, "PYTHONPATH": str(PROJECT), "ANTHROPIC_LOG": level, "ANTHROPIC_BASE_URL": "http://user:PASSWORD-MARKER@127.0.0.1:9"}
            result = subprocess.run([sys.executable, "-c", code, root, f"DIFF-MARKER {SECRET}"], env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotRegex(result.stdout + result.stderr, f"PASSWORD-MARKER|DIFF-MARKER|{SECRET}")

    def test_the_sdk_log_is_not_printed_when_nothing_else_handles_it(self):
        code = "import logging, openaunt.review; logging.getLogger('anthropic.x').warning('LEAK')"
        result = subprocess.run([sys.executable, "-c", code], env={**os.environ, "PYTHONPATH": str(PROJECT), "ANTHROPIC_LOG": ""}, capture_output=True, text=True, timeout=60)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))

    def test_tool_failures_reach_the_model_as_text_and_nothing_reaches_stderr(self):
        calls = [("read_file", {"path": "../x"}), ("read_file", {"offset": 3}), ("grep", {"pattern": "("}), ("secret-name", {}), ("read_file", {"path": "a.js", "extra": 1})]
        uses = [{"type": "tool_use", "id": f"t{i}", "name": name, "input": args} for i, (name, args) in enumerate(calls)]
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            # unittest shows every warning, which would hide the filter.
            with warnings.catch_warnings():
                warnings.resetwarnings()
                stage, requests = self.stage([reply(uses, "tool_use"), reply([text({"hypotheses": ["é"]})])], api_key="x")
                self.assertEqual(stage("hi", PLAN), {"hypotheses": ["é"]})
        self.assertEqual(stderr.getvalue(), "")
        results = requests[1]["messages"][-1]["content"]
        self.assertEqual([r["content"] for r in results], [
            "Error: path is outside the repository",
            "Error: no such file in the repository",
            "Error: git could not run this; check that the pattern is valid and the path is inside the repository",
            "Error: Tool 'secret-name' not found",
            "1\tone\n2\t",
        ])
        self.assertEqual([r.get("is_error", False) for r in results], [True, True, True, True, False])

    def test_an_answer_that_was_cut_off_is_an_error(self):
        for stop, message in [("max_tokens", "ran out of output tokens"), ("refusal", r"stopped early \(refusal\)")]:
            stage, _ = self.stage([reply([text('{"hyp')], stop)], api_key="x")
            with self.assertRaisesRegex(RuntimeError, message):
                stage("hi", PLAN)

    def test_whole_numbers_are_integers(self):
        stage, _ = self.stage([reply([text('{"verdicts": [{"index": 1.0, "keep": true, "reason": ""}]}')])], api_key="x")
        self.assertEqual(json.dumps(stage("hi", VERDICTS)["verdicts"][0]["index"]), "1")

    def test_half_a_character_from_the_model_does_not_break_the_next_request(self):
        stage, requests = self.stage([reply([text({"findings": []})])], api_key="x")
        stage("a\ud83db", FINDINGS)
        self.assertEqual(requests[0]["messages"][0]["content"], "a\ufffdb")

    def test_no_credentials_at_all_is_an_authentication_error(self):
        # Where the SDK looks for a saved login.
        home = dict.fromkeys(["APPDATA", "HOME", "USERPROFILE"], temp_dir(self))
        env = {k: v for k, v in os.environ.items() if not k.startswith("ANTHROPIC_")}
        with mock.patch.dict(os.environ, {**env, **home}, clear=True):
            stage, requests = self.stage([])
            with self.assertRaises(anthropic.CredentialsError) as raised:
                stage("hi", PLAN)
        self.assertEqual(requests, [])
        self.assertTrue(is_auth_error(raised.exception))
        self.assertRegex(describe(raised.exception), "Not signed in")

    def test_another_type_error_is_not_an_authentication_error(self):
        def tool_runner(**_):
            return SimpleNamespace(until_done=mock.Mock(side_effect=TypeError("boom")))

        client = SimpleNamespace(api_key="x", beta=SimpleNamespace(messages=SimpleNamespace(tool_runner=tool_runner)))
        with self.assertRaisesRegex(TypeError, "boom"):
            anthropic_stage(model="m", effort="low", root=temp_repo(self, {"a.js": "one\n"}), client=client)("hi", PLAN)

    def test_secrets_are_reported_when_the_client_cannot_be_made(self):
        root = temp_repo(self, {"a.js": "one\n"})
        write(root, {"a.js": SECRET})

        def make_stage(**_):
            raise anthropic.CredentialsError("no such profile")

        result = review_changes(collect_changes(root), model="m", effort="low", on_progress=lambda line: None, make_stage=make_stage)
        self.assertEqual([f["title"] for f in result["findings"]], ["GitHub token"])
        self.assertRegex(result["errors"][0], r"\ANot signed in")


if __name__ == "__main__":
    unittest.main()
