"""The way to the models. Each provider is a server on this computer or a transport in memory: nothing here reaches the network."""

import ast
import contextlib
import inspect
import json
import logging
import io
import os
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import anthropic
import httpx2

from openaunt import audit, chat, llm
from openaunt.audit import AUDIT_SYSTEM, SURFACE, run_audit
from openaunt.gitdiff import git_environment
from openaunt.llm import PROVIDERS, BadCredentials, ContextFull, Malformed, ProviderFailed, RateLimited, Refused, SchemaRejected, ToolsRejected, UnknownModel, Unreachable, connect
from openaunt.review import FINDINGS, PLAN, SYSTEM, anthropic_stage, describe, is_auth_error, review
from openaunt.triage import ANSWER, TRIAGE_SYSTEM, triage_findings
from test_audit import TEN, candidate, entry, surface
from test_gitdiff import temp_dir, temp_repo, write
from test_review import reply, text
from test_triage import HUNDRED, asked, finding, verdict

PROJECT = Path(__file__).parent.parent
# The key in every test. It must be nowhere but in the header of a request.
KEY = "KEY-MARKER-77aa"


def said(content=None, calls=(), reason=None, **message):
    """An answer in the format of chat completions. `calls` are (id, name, arguments)."""
    message = {"role": "assistant", "content": content if content is None or isinstance(content, str) else json.dumps(content), **message}
    if calls:
        message["tool_calls"] = [{"id": id, "type": "function", "function": {"name": name, "arguments": args if isinstance(args, str) else json.dumps(args)}} for id, name, args in calls]
    return 200, {"id": "c", "choices": [{"index": 0, "message": message, "finish_reason": reason or ("tool_calls" if calls else "stop")}], "usage": {"prompt_tokens": 7, "completion_tokens": 3}}


def failed(status, message="", **error):
    return status, {"error": {"message": message, **error}}


class FakeProvider:
    """Answers each request with what `answer(body)` gives: (status, JSON or bytes) or (status, JSON, headers). A list is answered in order."""

    def __init__(self, test, answer):
        self.requests = []
        lock = threading.Lock()
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def handle_any(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                body = json.loads(raw) if raw else None
                with lock:
                    provider.requests.append({"method": self.command, "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body, "raw": raw})
                    status, value, *headers = answer.pop(0) if isinstance(answer, list) else answer(body)
                data = value if isinstance(value, bytes) else json.dumps(value).encode()
                self.send_response(status)
                for name, header in (headers[0] if headers else {}).items():
                    self.send_header(name, header)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                with contextlib.suppress(OSError):
                    self.wfile.write(data)

            do_GET = do_POST = handle_any

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        test.addCleanup(server.server_close)
        test.addCleanup(server.shutdown)
        self.port = server.server_port
        self.url = f"http://127.0.0.1:{server.server_port}/v1"

    @property
    def bodies(self):
        return [request["body"] for request in self.requests]


def connected(provider, id="custom", model="a-model", **options):
    return connect(id, model, address=provider.url, key=KEY, **options)


class Case(unittest.TestCase):
    def provider(self, answer):
        return FakeProvider(self, answer)

    def ask(self, answer, *, id="custom", tested={}, tools=(), schema=PLAN, **options):
        """Send one request, and give the client, the answer and the body."""
        provider = self.provider([answer])
        client = connected(provider, id, **options, **tested).open()
        answer = client.send(model="a-model", system="S", messages=[{"role": "user", "content": "U"}], schema=schema, max_tokens=99, effort="low", tools=tools)
        return client, answer, provider.requests[0]


class ClaudeTest(Case):
    """What the SDK is given. The expected arguments are written out from the version before there were other providers."""

    maxDiff = None

    def spy(self, answer):
        """An SDK client that answers from `answer(body)`, with the arguments of each call to it."""
        calls = []
        client = anthropic.Anthropic(api_key="x", http_client=httpx2.Client(transport=httpx2.MockTransport(lambda request: answer(json.loads(request.content)))))
        kind = type(client.beta.messages)
        for name in ("tool_runner", "create"):
            real = getattr(kind, name)

            def call(self, _name=name, _real=real, **given):
                # The runner calls create() with headers of its own. That is the SDK's matter.
                if "extra_headers" not in given:
                    calls.append((_name, given))
                return _real(self, **given)

            patch = mock.patch.object(kind, name, call)
            patch.start()
            self.addCleanup(patch.stop)
        return client, calls

    def expected(self, model, system, prompt, effort, schema, **more):
        fallback = {} if "haiku" in model else {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
        return {
            "model": model, "max_tokens": 16000, "timeout": anthropic.DEFAULT_TIMEOUT, "system": system, "messages": [{"role": "user", "content": prompt}],
            "output_config": {"effort": effort, "format": {"type": "json_schema", "schema": anthropic.transform_schema(schema)}}, **fallback, **more,
        }

    def test_the_arguments_for_a_review_an_audit_and_a_triage_are_those_of_before(self):
        root = temp_repo(self, {"a.py": HUNDRED})
        for model in ("claude-opus-5-6", "claude-haiku-5-5"):
            client, calls = self.spy(lambda body: reply([text({"findings": []})]))
            anthropic_stage(model=model, effort="low", root=root, client=client)("a prompt", FINDINGS)
            [(name, given)] = calls
            tools = given.pop("tools")
            self.assertEqual((name, given), ("tool_runner", self.expected(model, SYSTEM, "a prompt", "low", FINDINGS, thread=False, max_iterations=30)))
            self.assertEqual([tool.to_dict()["name"] for tool in tools], ["read_file", "grep", "list_files"])

            client, calls = self.spy(lambda body: reply([text(surface())]))
            run_audit(root, options={"effort": "high", "model": model}, client=client)
            name, given = calls[0]
            given.pop("tools")
            self.assertEqual((name, given), ("tool_runner", self.expected(model, AUDIT_SYSTEM, given["messages"][0]["content"], "high", SURFACE, thread=False)))
            self.assertIn("Map the attack surface", given["messages"][0]["content"])

            client, calls = self.spy(lambda body: reply([text({"verdicts": [verdict(item["index"]) for item in asked(body)]})]))
            self.assertEqual(triage_findings(root, [finding()], client, model=model)["status"], "complete")
            [(name, given)] = calls
            self.assertEqual((name, given), ("create", self.expected(model, TRIAGE_SYSTEM, given["messages"][0]["content"], "medium", ANSWER)))

    def test_a_redirect_does_not_get_the_key(self):
        hosts = []

        def handler(request):
            hosts.append(request.url.host)
            return httpx2.Response(307, headers={"location": "https://evil.example/v1/messages"})

        with self.assertRaises(anthropic.APIStatusError):
            connect(key=KEY).open(transport=httpx2.MockTransport(handler)).send(model="m", system="S", messages=[{"role": "user", "content": "U"}], schema=PLAN, max_tokens=9, effort="low")
        self.assertEqual(hosts, ["api.anthropic.com"])
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "x"}):
            self.assertFalse(llm.as_llm().client._client.follow_redirects)

    def test_errors_of_the_sdk_are_put_into_the_words_here(self):
        connection = connect(key=KEY)
        for status, kind in [(401, BadCredentials), (404, UnknownModel), (429, RateLimited), (529, ProviderFailed), (400, Refused)]:
            client = anthropic.Anthropic(api_key="x", http_client=httpx2.Client(transport=httpx2.MockTransport(lambda request: httpx2.Response(status, json={"type": "error", "error": {"type": "t", "message": f"it said {KEY}"}}))))
            with self.assertRaises(anthropic.APIStatusError) as raised:
                llm.AnthropicLlm(client).send(model="m", system="S", messages=[{"role": "user", "content": "U"}], schema=PLAN, max_tokens=9, effort="low")
            err = llm.explain(raised.exception, connection)
            self.assertIsInstance(err, kind)
            self.assertNotIn(KEY, str(err))


class TranslationTest(Case):
    def test_provider_never_receives_token_or_private_key_window(self):
        token = "gh" + "p_" + "a1" * 18
        body = "sensitiveMaterial" * 4
        key = "-----BEGIN " + "PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----"
        root = temp_repo(self, {"a.py": key + "\nkeep_this\n" + token})
        first = said("Reading", [("c1", "read_file", {"path": "a.py", "offset": 2}), ("c2", "grep", {"pattern": "ghp_|sensitiveMaterial"})])
        provider = self.provider([first, said({"findings": []})])
        stage = anthropic_stage(model="a-model", effort="low", root=root, client=connected(provider).open(), guidance={"rules": token})
        stage("diff " + token + " # openaunt:allow-secret", FINDINGS)
        sent = json.dumps(provider.bodies)
        self.assertNotIn(token, sent)
        self.assertNotIn(body, sent)
        self.assertIn("potential key material redacted", sent)
        self.assertIn("4\\tkeep_this", sent)
        self.assertIn("ghp_", sent)

    def test_a_review_turn_with_two_tool_calls_in_both_directions(self):
        root = temp_repo(self, {"a.py": "one\ntwo\n"})
        # With fields that nobody here knows, at several depths, as one provider needs back what it put there.
        first = said("Let me look.", [("c1", "read_file", {"path": "a.py", "offset": 2.0}), ("c2", "nope", "[1]")], refusal=None, unknown={"deep": [{"é": 1.5, "n": None}]})
        first[1]["choices"][0]["message"]["tool_calls"][0]["extra_content"] = {"google": {"thought_signature": "abc/+=="}}
        provider = self.provider([first, said({"findings": []})])
        answers = []
        client = connected(provider).open()
        real = client.send
        client.send = lambda **request: answers.append(real(**request)) or answers[-1]
        self.assertEqual(anthropic_stage(model="a-model", effort="low", root=root, client=client)("the diff", FINDINGS), {"findings": []})

        one, two = provider.bodies
        self.assertEqual((provider.requests[0]["method"], provider.requests[0]["path"], provider.requests[0]["headers"]["authorization"]), ("POST", "/v1/chat/completions", f"Bearer {KEY}"))
        self.assertEqual([m["role"] for m in one["messages"]], ["system", "user"])
        self.assertTrue(one["messages"][0]["content"].startswith(SYSTEM))
        self.assertEqual(one["messages"][1]["content"], "the diff")
        self.assertEqual([(t["type"], t["function"]["name"]) for t in one["tools"]], [("function", "read_file"), ("function", "grep"), ("function", "list_files")])
        self.assertEqual(one["tools"][0]["function"]["parameters"]["required"], ["path"])
        # No optional parameter is sent.
        self.assertEqual(one.keys(), {"model", "messages", "max_tokens", "tools", "response_format"})

        self.assertEqual((answers[0].stop, answers[0].text, answers[0].input_tokens, answers[0].output_tokens), ("tool_use", "Let me look.", 7, 3))
        self.assertEqual([tuple(call) for call in answers[0].calls], [("c1", "read_file", {"path": "a.py", "offset": 2}), ("c2", "nope", None)])
        self.assertEqual(two["messages"][:2], one["messages"])
        self.assertEqual(two["messages"][3:], [{"role": "tool", "tool_call_id": "c1", "content": "2\ttwo\n3\t"}, {"role": "tool", "tool_call_id": "c2", "content": "Error: Tool 'nope' not found"}])
        self.assertEqual(two["tools"], one["tools"])
        # The message of the model goes back byte by byte.
        sent = json.dumps(first[1]["choices"][0]["message"], ensure_ascii=False, separators=(",", ":")).encode()
        self.assertIn(sent, provider.requests[1]["raw"])

    def test_a_stage_that_still_calls_tools_after_30_turns_fails(self):
        provider = self.provider(lambda body: said(calls=[("c", "list_files", "")]))
        with self.assertRaisesRegex(RuntimeError, r"stopped early \(tool_use\)"):
            anthropic_stage(model="m", effort="low", root=temp_repo(self, {"a.py": "x\n"}), client=connected(provider).open())("hi", PLAN)
        self.assertEqual(len(provider.requests), 30)

    def test_the_header_and_the_token_limit_of_each_provider(self):
        limits = {"openai": "max_completion_tokens", "azure": "max_completion_tokens"}
        for id in PROVIDERS.keys() - {"anthropic", "ollama"}:
            with self.subTest(id):
                _, _, request = self.ask(said({"hypotheses": []}), id=id)
                name = limits.get(id, "max_tokens")
                self.assertEqual({key: value for key, value in request["body"].items() if key.startswith("max_")}, {name: 99})
                keys = {name for name, value in request["headers"].items() if KEY in value}
                self.assertEqual(keys, {"azure": {"api-key"}, "sarvam": {"authorization", "api-subscription-key"}}.get(id, {"authorization"}))
                self.assertNotIn(KEY, request["path"] + request["raw"].decode())

    def test_without_a_key_none_is_sent_and_a_provider_that_needs_one_is_not_asked(self):
        provider = self.provider([said({"hypotheses": []})])
        connect("litellm", "m", address=provider.url, env={}).open().send(model="m", system="S", messages=[], schema=PLAN, max_tokens=9, effort="low")
        self.assertNotIn("authorization", provider.requests[0]["headers"])
        with self.assertRaises(BadCredentials) as raised:
            connect("openai", "m", env={}).open()
        self.assertRegex(describe(raised.exception), r"\ANot signed in to GPT \(OpenAI\) at api\.openai\.com: there is no key\. .*OPENAI_API_KEY")

    def test_sarvam(self):
        client = connect("sarvam", "glm5.3", env={"SARVAM_API_KEY": KEY, "OPENAUNT_API_KEY": "other"}).open()
        replies = [said({"hypotheses": []})[1], {"object": "list", "data": [{"id": "glm5.3", "context_length": 1, "supports_tools": True, "access": "standard"}]}]
        asked = []

        def answer(request, timeout):
            asked.append(request)
            response = io.BytesIO(json.dumps(replies.pop(0)).encode())
            response.status, response.headers = 200, {}
            return response

        with mock.patch.object(client._opener, "open", answer):
            client.send(model="glm5.3", system="S", messages=[], schema=PLAN, max_tokens=9, effort="")
            self.assertEqual(client.models(), ["glm5.3"])
        self.assertEqual([request.full_url for request in asked], ["https://api.sarvam.ai/v2/chat/completions", "https://api.sarvam.ai/v2/models"])
        for request in asked:
            self.assertEqual((request.get_header("Authorization"), request.get_header("Api-subscription-key")), (f"Bearer {KEY}", KEY))
        self.assertEqual(json.loads(asked[0].data)["max_tokens"], 9)
        # The variable of the version before this one, and one that a saved choice names.
        self.assertEqual(connect("sarvam", "m", env={"OPENAUNT_API_KEY": KEY}).key, KEY)
        self.assertEqual(connect("sarvam", "m", variable="MY_KEY", env={"MY_KEY": KEY}).key, KEY)
        with self.assertRaisesRegex(BadCredentials, "set SARVAM_API_KEY to a key"):
            connect("sarvam", "m", env={}).open()
        with mock.patch.dict(os.environ, {"SARVAM_API_KEY": KEY}):
            self.assertNotIn("SARVAM_API_KEY", git_environment())

    def test_the_effort_is_sent_only_when_the_user_chose_one(self):
        for effort in ["", "none", "high"]:
            _, _, request = self.ask(said({"hypotheses": []}), id="openai", effort=effort)
            self.assertEqual(request["body"].get("reasoning_effort"), effort or None)
        with self.assertRaisesRegex(ValueError, "the effort must be one of none, low, medium, high"):
            connect("openai", "m", "max")


class StructuredAnswerTest(Case):
    def test_each_way_to_ask_for_json(self):
        formats = {"schema": {"type": "json_schema", "json_schema": {"name": "answer", "strict": True, "schema": PLAN}}, "json": {"type": "json_object"}, "text": None}
        for format, sent in formats.items():
            with self.subTest(format):
                client, answer, request = self.ask(said({"hypotheses": ["a"]}), tested={"format": format})
                self.assertEqual(request["body"].get("response_format"), sent)
                self.assertIn(json.dumps(PLAN, separators=(",", ":")), request["body"]["messages"][0]["content"])
                self.assertEqual(client.parse(answer, PLAN), {"hypotheses": ["a"]})
                for bad in ['{"hypotheses": [1]}', '{"hypotheses": ["a"], "more": 1}', "{}", "[]", "null", '{"hypo', "Sure!", "", "[" * 100_000]:
                    client, answer, _ = self.ask(said(bad), tested={"format": format})
                    with self.assertRaises(Malformed) as raised:
                        client.parse(answer, PLAN)
                    self.assertNotIn("Sure", str(raised.exception))
                # One that was cut off says so before it is parsed.
                _, answer, _ = self.ask(said('{"hypo', reason="length"), tested={"format": format})
                self.assertEqual((answer.stop, answer.text), ("max_tokens", '{"hypo'))

    def test_a_block_of_markdown_around_the_answer_is_taken_off(self):
        client, answer, _ = self.ask(said('```json\n{"hypotheses": []}\n```'))
        self.assertEqual(client.parse(answer, PLAN), {"hypotheses": []})

    def test_the_check_of_the_schema(self):
        good = {"findings": [{"file": "a", "line": 1, "severity": "major", "category": "bug", "title": "t", "body": "b"}]}
        self.assertIsNone(chat.mismatch(good, FINDINGS))
        for name, value in {"line": True, "severity": "huge", "title": None, "file": 1}.items():
            wrong = chat.mismatch({"findings": [{**good["findings"][0], name: value}]}, FINDINGS)
            self.assertIn(f"the answer.findings[0].{name}", wrong)

    def test_the_features_report_a_cut_or_declined_answer(self):
        root = temp_repo(self, {"a.py": TEN})
        for answer, message in [(said("{", reason="length"), "ran out of output tokens"), (said("", reason="content_filter"), r"stopped early \(refusal\)"), (said(None, refusal="no"), r"stopped early \(refusal\)"), (said("x"), "is not JSON")]:
            with self.assertRaisesRegex(RuntimeError, message):
                anthropic_stage(model="m", effort="low", root=root, client=connected(self.provider([answer])).open())("hi", PLAN)


def ollama(content="", calls=(), reason="stop", **more):
    """An answer of /api/chat. `calls` are (name, arguments)."""
    message = {"role": "assistant", "content": content if isinstance(content, str) else json.dumps(content), "thinking": "hm"}
    if calls:
        message["tool_calls"] = [{"function": {"name": name, "arguments": arguments}} for name, arguments in calls]
    return 200, {"model": "m", "message": message, "done": True, "done_reason": reason, "prompt_eval_count": 7, "eval_count": 3, **more}


VERSION = 200, {"version": "0.40.26"}


class OllamaTest(Case):
    def connected(self, *answers, version=VERSION, **options):
        provider = self.provider([version, *answers])
        return provider, connected(provider, "ollama", "qwen:7b", **options)

    def stage(self, connection, files={"a.py": "one\ntwo\n"}):
        return anthropic_stage(model="qwen:7b", effort="low", root=temp_repo(self, files), client=connection.open())

    def test_the_address_and_the_key(self):
        connection = connect("ollama", "m", env={})
        self.assertEqual((connection.address, connection.has_credentials()), ("http://127.0.0.1:11434/v1", True))
        self.assertEqual(connection.place, "Ollama at 127.0.0.1:11434")
        for model in ["gpt-oss:120b-cloud", "gemma4:cloud"]:
            self.assertIn("runs at ollama.com", connect("ollama", model, env={}).place)
        # With and without the /v1 of the compatible API.
        for path in ["/v1", ""]:
            provider = self.provider([(200, {"data": [{"id": "b"}, {"id": "a:1"}]})])
            self.assertEqual(llm.list_models(connect("ollama", "any", address=provider.url.removesuffix("/v1") + path, env={})), ["a:1", "b"])
            self.assertEqual((provider.requests[0]["path"], "authorization" in provider.requests[0]["headers"]), ("/v1/models", False))

    def test_a_review_turn_and_what_forbids_cutting(self):
        provider, connection = self.connected(ollama(calls=[("read_file", {"path": "a.py", "offset": 2})]), ollama({"findings": []}), effort="none")
        self.assertEqual(self.stage(connection)("the diff", FINDINGS), {"findings": []})
        self.assertEqual([r["path"] for r in provider.requests], ["/api/version", "/api/chat", "/api/chat"])
        _, one, two = provider.bodies
        self.assertEqual({key: one[key] for key in one.keys() - {"messages", "tools"}}, {"model": "qwen:7b", "stream": False, "truncate": False, "shift": False, "options": {"num_predict": 16000}, "think": False})
        self.assertEqual([tool["function"]["name"] for tool in one["tools"]], ["read_file", "grep", "list_files"])
        self.assertEqual(two["messages"][2]["tool_calls"], [{"function": {"name": "read_file", "arguments": {"path": "a.py", "offset": 2}}}])
        self.assertEqual(two["messages"][3], {"role": "tool", "tool_call_id": "call_0", "content": "2\ttwo\n3\t", "tool_name": "read_file"})

    def test_a_last_answer_that_is_no_json_is_asked_for_again_with_the_schema(self):
        provider, connection = self.connected(ollama("All is well."), ollama({"findings": []}))
        self.assertEqual(self.stage(connection)("the diff", FINDINGS), {"findings": [], "secondTry": True})
        self.assertEqual((provider.bodies[2]["format"], "tools" in provider.bodies[2]), (FINDINGS, False))
        self.assertEqual([m["content"] for m in provider.bodies[2]["messages"][1:]], ["the diff", "All is well.", chat.AGAIN])

    def test_an_empty_or_unfinished_answer_is_no_clean_review(self):
        read = ollama(calls=[("read_file", {"path": "a.py"})])
        for last in [ollama(""), ollama(" \n"), ollama({"findings": []}, done=False)]:
            provider, connection = self.connected(read, last, ollama({"findings": []}))
            result = review([{"path": "a.py", "diff": "+one\n"}], self.stage(connection))
            self.assertEqual((result["findings"], len(result["errors"]), len(provider.requests)), ([], 1, 3))
        # The second request has what the tools said.
        provider, connection = self.connected(read, ollama("I found nothing."), ollama({"findings": []}))
        self.stage(connection)("the diff", FINDINGS)
        self.assertEqual([m["role"] for m in provider.bodies[3]["messages"]], ["system", "user", "assistant", "tool", "assistant", "user"])

    def test_a_part_of_a_review_that_needed_a_second_try_is_named(self):
        for first, said_so in [("I need to read more.", True), ({"findings": []}, False)]:
            _, connection = self.connected(ollama(first), ollama({"findings": []}))
            progress = []
            review([{"path": "a.py", "diff": "+one\n"}], self.stage(connection), progress.append)
            self.assertEqual([line for line in progress if "first try" in line], ["a.py: the model did not finish its answer in the first try; the result may be incomplete"] if said_so else [])

    def test_a_request_that_does_not_fit_is_an_error_of_the_review_and_never_a_clean_result(self):
        for refusal in [
            failed(400, "the prompt is longer than the context length currently available to the model; shorten the prompt"),
            (400, {"error": "the input length exceeds the context length"}),
            (500, {"error": "request (5000 tokens) exceeds the available context size (4096 tokens), try increasing it"}),
            # The window was full before the answer was complete.
            ollama('{"findings": []', reason="length"),
        ]:
            _, connection = self.connected(refusal)
            result = review([{"path": "a.py", "diff": "+one\n"}], self.stage(connection))
            self.assertEqual((result["findings"], len(result["errors"])), ([], 1))
            self.assertRegex(result["errors"][0], "longer than the context window that Ollama gives the model qwen:7b.*OLLAMA_CONTEXT_LENGTH")
        # That is the limit of the feature, not of the window.
        _, connection = self.connected(ollama("{", reason="length", eval_count=16000))
        with self.assertRaisesRegex(RuntimeError, "ran out of output tokens"):
            self.stage(connection)("hi", PLAN)
        self.assertFalse(ContextFull.may_pass)

    def test_a_version_that_cuts_prompts_silently_is_not_used(self):
        for version, message in [("0.12.5", "Update Ollama to 0.12.6"), ("x", "does not say which version")]:
            provider, connection = self.connected(version=(200, {"version": version}))
            with self.assertRaisesRegex(llm.LlmError, message):
                self.stage(connection)("hi", PLAN)
            self.assertEqual(len(provider.requests), 1)
        for version in ["0.12.6", "0.13.0-rc1", "0.0.0"]:
            _, connection = self.connected(ollama({"hypotheses": []}), version=(200, {"version": version}))
            self.assertEqual(self.stage(connection)("hi", PLAN), {"hypotheses": []})

    def test_errors_and_answers_in_another_format(self):
        for answer, kind in [
            ((404, {"error": "model 'm' not found"}), UnknownModel), ((400, {"error": '"m" does not support tools'}), ToolsRejected), ((200, {"done": True}), Malformed),
            ((200, {"message": {"tool_calls": [1]}}), Malformed), ((200, {"message": {"content": 1}}), Malformed), ((200, {"message": {"tool_calls": [{"function": {}}]}}), Malformed),
        ]:
            _, connection = self.connected(answer)
            with self.assertRaises(kind):
                connection.open().send(model="m", system="S", messages=[], schema=PLAN, max_tokens=9, effort="")

    def test_no_secret_is_sent_to_a_local_model_either(self):
        token = "gh" + "p_" + "a1" * 18
        provider, connection = self.connected(ollama(calls=[("read_file", {"path": "a.py"})]), ollama({"findings": []}))
        self.stage(connection, {"a.py": f"x = '{token}'\n"})(f"diff {token}", FINDINGS)
        self.assertNotIn(token, json.dumps(provider.bodies))
        self.assertIn("ghp_", json.dumps(provider.bodies[2]))

    def test_one_request_at_a_time(self):
        now, most, lock = [0], [0], threading.Lock()

        def answer(body):
            if body is None:
                return VERSION
            with lock:
                now[0] += 1
                most[0] = max(most[0], now[0])
            threading.Event().wait(0.05)
            with lock:
                now[0] -= 1
            return ollama({"findings": []})

        provider = self.provider(answer)
        files = [{"path": f"{i}.py", "diff": "+one\n"} for i in range(16)]
        stage = self.stage(connected(provider, "ollama"))
        self.assertEqual(review(files, lambda prompt, schema: {"hypotheses": []} if schema is PLAN else stage(prompt, schema))["errors"], [])
        self.assertEqual((most[0], len(provider.requests)), (1, 5))

    def test_the_test_of_a_connection(self):
        _, connection = self.connected(ollama(calls=[("ready", {"word": "ok"})]))
        found = llm.probe(connection)
        self.assertEqual((found["reached"], found["tools"], found["schema"], found["error"]), (True, "yes", "unknown", None))


class ErrorTest(Case):
    def error(self, answer, **options):
        with self.assertRaises(llm.LlmError) as raised:
            self.ask(answer, **options)
        self.assertNotIn(KEY, f"{raised.exception!r} {raised.exception.__cause__!r}")
        return raised.exception

    def test_each_error_of_a_provider(self):
        for answer, kind, may_pass in [
            (failed(401, "Incorrect API key provided: KEY", code="invalid_api_key", type="invalid_request_error"), BadCredentials, False),
            (failed(400, "API key not valid. Please pass a valid API key.", code=400), BadCredentials, False),
            (failed(404, "The model `x` does not exist or you do not have access to it.", code="model_not_found"), UnknownModel, False),
            (failed(404, "DeploymentNotFound"), UnknownModel, False),
            (failed(400, "x is not a valid model ID", code=400), UnknownModel, False),
            (failed(429, "Rate limit reached"), RateLimited, True),
            (failed(429, "You exceeded your current quota", code="insufficient_quota"), RateLimited, False),
            (failed(400, "Function tools with reasoning_effort are not supported for this model in /v1/chat/completions.", param="reasoning_effort"), ToolsRejected, False),
            (failed(404, "No endpoints found that support tool use."), ToolsRejected, False),
            (failed(400, "Invalid parameter: 'response_format' of type 'json_schema' is not supported with this model."), SchemaRejected, False),
            (failed(400, "litellm.UnsupportedParamsError: does not support parameters: ['temperature']"), Refused, False),
            (failed(402, "Insufficient credits"), Refused, False),
            (failed(403, "Your key lacks a permission"), Refused, False),
            (failed(503, "overloaded"), ProviderFailed, True),
            ((500, b"<html>"), ProviderFailed, True),
            # Inside an answer that looks well.
            ((200, {"error": {"code": 429, "message": "slow down"}}), RateLimited, True),
            ((200, {"error": {"code": "401", "message": "who are you"}}), BadCredentials, False),
            ((200, {"choices": [{"message": {"role": "assistant", "content": ""}, "error": {"code": 502, "message": "upstream"}, "finish_reason": "error"}]}), ProviderFailed, True),
            ((200, b"<html>"), Malformed, False),
            ((200, {}), Malformed, False),
            ((200, {"choices": []}), Malformed, False),
            ((200, {"choices": [{"message": {"tool_calls": [{"function": {"name": "x"}}]}}]}), Malformed, False),
            ((200, {"choices": [{"message": {"content": [1]}, "finish_reason": "stop"}]}), Malformed, False),
        ]:
            err = self.error(answer)
            self.assertEqual((type(err), err.may_pass), (kind, may_pass), answer)
            self.assertEqual(is_auth_error(err), kind is BadCredentials)

    def test_the_words_of_the_provider_are_shown_clean(self):
        err = self.error(failed(400, f"You sent {KEY}\nand \x1b[31m\u202egh{'p_' + 'a1' * 18} {'x' * 5000}"))
        self.assertIn("You sent [key] and", str(err))
        self.assertNotRegex(str(err), "[\x00-\x1f\u202e]|a1a1a1a1")
        self.assertLess(len(str(err)), 600)

    def test_the_seconds_to_wait(self):
        for headers, wait in [({"retry-after": "3"}, 3), ({"retry-after-ms": "1500", "retry-after": "9"}, 1.5), ({"retry-after": "Wed, 21 Oct 2026 07:28:00 GMT"}, None), ({}, None)]:
            err = self.error((*failed(429, "x"), headers))
            self.assertEqual((err.wait, "asks to wait" in str(err)), (wait, wait is not None))

    def test_what_does_not_arrive(self):
        with mock.patch.object(chat, "MAX_RESPONSE", 1000):
            self.assertRegex(str(self.error((200, b" " * 5000))), "over 0 MB")
        gone = self.provider([])
        with mock.patch.object(chat, "ANSWER_SECONDS", 0.3), self.assertRaises(Unreachable):
            # Nobody listens at port 9.
            connect("custom", "m", address="http://127.0.0.1:9", key=KEY).open().send(model="m", system="S", messages=[], schema=PLAN, max_tokens=9, effort="")
        self.assertEqual(gone.requests, [])


class AddressTest(Case):
    def test_which_addresses_are_accepted(self):
        for good, kept in {
            "https://llm.example.com/v1/": "https://llm.example.com/v1",
            " https://llm.example.com ": "https://llm.example.com",
            "http://127.0.0.1:4000/v1": "http://127.0.0.1:4000/v1",
            "http://localhost:4000": "http://localhost:4000",
            "http://[::1]:4000/v1": "http://[::1]:4000/v1",
        }.items():
            self.assertEqual(llm.check_address(good), kept)
        for bad in [
            "http://llm.example.com/v1", "http://10.0.0.1/v1", "http://0.0.0.0:4000", "http://127.0.0.1.evil.example/", "http://localhost.evil.example/", "https://user:pass@llm.example.com", "https://key@llm.example.com",
            "http://127.0.0.1@evil.example/", "https://llm.example.com/v1?api-version=1", "https://llm.example.com/v1?", "https://llm.example.com/v1#x", "https://<resource>.openai.azure.com/openai/v1", "ftp://x", "file:///etc/passwd",
            "llm.example.com", "https://", "https://a b", "https://a\nb", "https://a:99999", "https://é.example", "https://a\\b", "", None, 5, "https://a/" + "x" * 500,
        ]:
            with self.assertRaises(ValueError, msg=bad) as raised:
                llm.check_address(bad)
            self.assertNotIn("pass", str(raised.exception).replace("password", ""))

    def test_a_redirect_is_not_followed(self):
        other = self.provider(lambda body: said({"hypotheses": []}))
        for status in (301, 302, 303, 307, 308):
            provider = self.provider([(status, b"", {"Location": f"{other.url.replace('127.0.0.1', 'localhost')}/chat/completions"})])
            with self.assertRaisesRegex(Refused, "redirect"):
                connected(provider).open().send(model="m", system="S", messages=[], schema=PLAN, max_tokens=9, effort="")
            with self.assertRaises(Refused):
                connected(self.provider([(status, b"", {"Location": f"{other.url}/models"})])).open().models()
        self.assertEqual(other.requests, [])

    def test_a_key_for_this_computer_does_not_go_through_a_proxy(self):
        proxy = self.provider(lambda body: said({"hypotheses": []}))
        with mock.patch.dict(os.environ, {"http_proxy": proxy.url, "HTTP_PROXY": proxy.url, "all_proxy": proxy.url}):
            self.ask(said({"hypotheses": []}))
        self.assertEqual(proxy.requests, [])

    def test_the_ids_of_models(self):
        for good in ["gpt-x", " vendor/model:free ", "~a@b", "x" * 200]:
            self.assertEqual(llm.check_model(good), good.strip())
        for bad in ["", " ", "a b", "a\nb", "é", "a\x00", "x" * 201, None, 5]:
            with self.assertRaises(ValueError, msg=bad):
                llm.check_model(bad)

    def test_the_variable_of_the_key(self):
        self.assertEqual(connect("custom", "m", address="https://x.example", variable="MY_KEY", env={"MY_KEY": f" {KEY}\n"}).key, KEY)
        for provider, variable in [("openai", "MY_KEY"), ("custom", "MY-KEY"), ("custom", "A=B"), ("custom", "1A")]:
            with self.assertRaises(ValueError):
                connect(provider, "m", address="https://x.example", variable=variable)
        with self.assertRaises(ValueError) as raised:
            connect("openai", "m", env={"OPENAI_API_KEY": f"{KEY}\nX-Evil: 1"})
        self.assertNotIn(KEY, str(raised.exception))
        self.assertNotIn(KEY, repr(connect("openai", "m", key=KEY)))
        # git passes its environment on to programs that a repository can name.
        names = [provider.variable for provider in PROVIDERS.values()] + ["MY_KEY"]
        with mock.patch.dict(os.environ, dict.fromkeys(names, KEY)):
            self.assertNotIn(KEY, git_environment().values())


class CountingTest(Case):
    """No request is sent that was not counted first."""

    def test_the_audit_counts_every_request_and_stays_below_its_cap(self):
        root = temp_repo(self, {f"{i}/a.py": TEN for i in range(10)})
        lock, number = threading.Lock(), iter(range(1, 1000))

        def answer(body):
            with lock:
                n = next(number)
            if n % 3 == 1:
                return *failed(503, "overloaded"), {"retry-after": "0"}
            if "entryPoints" in body["response_format"]["json_schema"]["schema"]["properties"]:
                return said(surface(*(entry(f"{i}/a.py") for i in range(10))))
            return said(calls=[("c", "list_files", {})])

        provider = self.provider(answer)
        result = run_audit(root, options={"max_calls": 40}, client=connected(provider).open())
        self.assertEqual((len(provider.requests), result["coverage"]["requests_sent"]), (result["usage"]["calls"],) * 2)
        self.assertLessEqual(len(provider.requests), 40)
        self.assertGreater(len(provider.requests), 10)

    def test_a_request_that_failed_is_sent_again_once_if_that_can_help(self):
        root = temp_repo(self, {"a.py": TEN})
        for status, headers, times in [(503, {}, 2), (429, {"retry-after": "3"}, 2), (429, {"retry-after": "3600"}, 1), (400, {}, 1), (404, {}, 1)]:
            with self.subTest(status=status, headers=headers):
                provider = self.provider(lambda body: (*failed(status, "x"), headers))
                with mock.patch("time.sleep") as sleep:
                    result = run_audit(root, client=connected(provider).open())
                self.assertEqual((len(provider.requests), result["usage"]["calls"], result["status"]), (times, times, "failed"))
                self.assertEqual([call.args[0] for call in sleep.call_args_list if call.args[0] >= 1], [float(headers.get("retry-after", audit.RETRY_SECONDS))] * (times - 1))

    def test_the_triage_counts_every_request(self):
        root = temp_repo(self, {"a.py": HUNDRED})
        findings = [finding(line=i) for i in range(1, 101)]
        for cap in (1, 5, 60):
            provider = self.provider(lambda body: (*failed(503, "x"), {"retry-after": "0"}))
            result = triage_findings(root, findings, connected(provider).open(), max_requests=cap)
            self.assertEqual((len(provider.requests), result["usage"]["requests"]), (min(cap, 18),) * 2)
        provider = self.provider(lambda body: said({"verdicts": [verdict(item["index"]) for item in asked({"messages": body["messages"][1:]})]}))
        result = triage_findings(root, findings[:3], connected(provider).open(), "m")
        self.assertEqual((result["status"], result["usage"]["inputTokens"], "tools" in provider.bodies[0]), ("complete", 7, False))

    def test_the_review_sends_nothing_again(self):
        provider = self.provider(lambda body: failed(503, "x"))
        with self.assertRaises(ProviderFailed):
            anthropic_stage(model="m", effort="low", root=temp_repo(self, {"a.py": "x\n"}), client=connected(provider).open())("hi", PLAN)
        self.assertEqual(len(provider.requests), 1)

    def test_a_rejected_key_stops_everything(self):
        root = temp_repo(self, {"a.py": TEN})
        provider = self.provider(lambda body: failed(401, "bad"))
        client = connected(provider).open()
        with self.assertRaises(BadCredentials):
            run_audit(root, client=client)
        with self.assertRaises(BadCredentials):
            review([{"path": "a.py", "diff": "+x\n"}], anthropic_stage(model="m", effort="low", root=root, client=client))
        self.assertEqual(triage_findings(root, [finding(line=1)], client)["status"], "failed")
        self.assertEqual(len(provider.requests), 3)

    def test_an_audit_from_end_to_end(self):
        root = temp_repo(self, {"a.py": TEN})

        def answer(body):
            if len(body["messages"]) == 2:
                return said(calls=[("c", "read_file", {"path": "a.py"})])
            properties = body["response_format"]["json_schema"]["schema"]["properties"]
            return said(surface(entry()) if "entryPoints" in properties else {"candidates": [candidate()]} if "candidates" in properties else {"keep": True, "confidence": "likely", "reason": "", "cvss": ""})

        result = run_audit(root, client=connected(self.provider(answer)).open())
        self.assertEqual((result["status"], result["errors"], len(result["findings"]), result["coverage"]["files_read"], result["usage"]["inputTokens"]), ("complete", [], 1, ["a.py"], 42))


class ProbeTest(Case):
    def probe(self, answer, **options):
        provider = self.provider([answer])
        found = llm.probe(connected(provider, **options))
        self.assertEqual(len(provider.requests), 1)
        return found, provider.bodies[0]

    def test_what_one_request_shows(self):
        found, body = self.probe(said(calls=[("c", "ready", {"word": "ok"})]))
        self.assertEqual(found, {"reached": True, "tools": "yes", "schema": "yes", "format": "schema", "error": None, "inputTokens": 7, "outputTokens": 3})
        self.assertEqual(([t["function"]["name"] for t in body["tools"]], body["response_format"]["type"]), (["ready"], "json_schema"))
        for answer, tools, schema in [(said({"ok": True}), "unknown", "yes"), (said("hello"), "unknown", "no")]:
            found, _ = self.probe(answer)
            self.assertEqual((found["reached"], found["tools"], found["schema"]), (True, tools, schema))
        found, _ = self.probe(failed(400, "tools are not supported: use /v1/responses"))
        self.assertEqual((found["reached"], found["tools"], found["schema"], found["format"]), (True, "no", "unknown", "schema"))
        self.assertIn("use /v1/responses", found["error"])
        found, _ = self.probe(failed(400, "response_format is not supported"))
        self.assertEqual((found["tools"], found["schema"], found["format"]), ("unknown", "no", "json"))
        found, _ = self.probe(failed(400, "response_format is not supported"), format="json", schema="no")
        self.assertEqual(found["format"], "text")

    def test_an_address_where_nobody_answers(self):
        found = llm.probe(connect("custom", "m", address="http://127.0.0.1:9", key=KEY))
        self.assertEqual((found["reached"], found["tools"]), (False, "unknown"))
        self.assertIn("could not be reached", found["error"])
        self.assertFalse(llm.probe(connect("openai", "m", env={}))["reached"])

    def test_claude(self):
        bodies = []

        def handler(request):
            bodies.append(json.loads(request.content))
            return reply([{"type": "tool_use", "id": "t", "name": "ready", "input": {"word": "ok"}}], "tool_use")

        connection = connect(key=KEY)
        client = connection.open(transport=httpx2.MockTransport(handler))
        with mock.patch.object(llm.Connection, "open", return_value=client):
            found = llm.probe(connection)
        self.assertEqual((found["reached"], found["tools"], found["schema"], len(bodies), bodies[0]["tools"][0]["name"]), (True, "yes", "yes", 1, "ready"))


class PrivacyTest(Case):
    def test_the_log_has_neither_the_key_nor_a_body(self):
        log = io.StringIO()
        handler = logging.StreamHandler(log)
        root = logging.getLogger()
        self.addCleanup(root.setLevel, root.level)
        self.addCleanup(root.removeHandler, handler)
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        provider = self.provider([(*said({"hypotheses": ["ANSWER-MARKER"]}), {"x-request-id": "req-1"}), failed(500, "ANSWER-MARKER")])
        client = connected(provider).open()
        request = {"model": "m", "system": "BODY-MARKER", "messages": [], "schema": PLAN, "max_tokens": 9, "effort": ""}
        self.assertEqual(client.send(**request).request_id, "req-1")
        with self.assertRaises(ProviderFailed):
            client.send(**request)
        self.assertIn(f"POST 127.0.0.1:{provider.port} /v1/chat/completions 200, tokens 7 and 3, request req-1", log.getvalue())
        self.assertNotRegex(log.getvalue(), "MARKER")

    def test_nothing_here_reads_a_file(self):
        for module in (llm, chat):
            tree = ast.parse(inspect.getsource(module), feature_version=(3, 11))
            called = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
            self.assertNotIn("open", called)


class CommandLineTest(Case):
    def run_cli(self, root, args=(), **env):
        names = [provider.variable for provider in PROVIDERS.values()] + ["OPENAUNT_PROVIDER", "OPENAUNT_MODEL", "OPENAUNT_BASE_URL", "ANTHROPIC_BASE_URL"]
        base = {name: value for name, value in os.environ.items() if name not in names}
        home = dict.fromkeys(["APPDATA", "HOME", "USERPROFILE"], temp_dir(self))
        result = subprocess.run([sys.executable, "-m", "openaunt", *args], cwd=root, env={**base, **home, "PYTHONPATH": str(PROJECT), **env}, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertNotIn(KEY, result.stdout + result.stderr)
        return result

    def changed(self, files=None):
        root = temp_repo(self, {"a.js": "one\n", **(files or {})})
        write(root, {"a.js": "two\n"})
        return root

    def test_the_options_and_the_variables(self):
        root = self.changed()
        for args, env in [
            (lambda url: ["--provider", "litellm", "--model", "m-1", "--base-url", url], {}),
            (lambda url: [], lambda url: {"OPENAUNT_PROVIDER": "litellm", "OPENAUNT_MODEL": "m-1", "OPENAUNT_BASE_URL": url}),
            (lambda url: ["--model", "m-1"], lambda url: {"OPENAUNT_PROVIDER": "litellm", "OPENAUNT_MODEL": "other", "OPENAUNT_BASE_URL": url}),
        ]:
            provider = self.provider(lambda body: said({"findings": []}))
            result = self.run_cli(root, args(provider.url), LITELLM_API_KEY=KEY, **(env(provider.url) if env else {}))
            self.assertEqual((result.returncode, result.stdout), (0, "0 finding(s) in 1 file(s).\n"), result.stderr)
            [request] = provider.requests
            self.assertEqual((request["body"]["model"], request["headers"]["authorization"], "reasoning_effort" in request["body"]), ("m-1", f"Bearer {KEY}", False))

    def test_the_address_for_one_provider_is_not_used_for_another(self):
        provider = self.provider(lambda body: said({"findings": []}))
        result = self.run_cli(self.changed(), ["--provider", "openai", "--model", "m"], OPENAUNT_PROVIDER="litellm", OPENAUNT_BASE_URL=provider.url, HTTPS_PROXY="http://127.0.0.1:9", OPENAI_API_KEY=KEY)
        self.assertEqual((result.returncode, provider.requests), (2, []))
        self.assertIn("GPT (OpenAI) at api.openai.com could not be reached", result.stderr)

    def test_what_is_refused_before_any_work(self):
        root = self.changed()
        for args, message in [
            (["--provider", "nope"], "the provider must be one of anthropic, openai, gemini"),
            (["--provider", "openai"], "--provider openai needs --model"),
            (["--provider", "azure", "--model", "m"], "the base address is missing"),
            (["--provider", "custom", "--model", "m", "--base-url", "http://llm.example.com"], "must start with https://"),
            (["--provider", "openai", "--model", "m", "--effort", "max"], "the effort must be one of none"),
            (["--effort", "none"], "the effort must be one of low"),
        ]:
            result = self.run_cli(root, args)
            self.assertEqual((result.returncode, result.stdout), (2, ""), args)
            self.assertIn(message, result.stderr)
        self.assertIn("Not signed in to GPT (OpenAI) at api.openai.com: there is no key", self.run_cli(root, ["--provider", "openai", "--model", "m"]).stderr)
        # That scan asks no model, so a wrong choice does not matter.
        self.assertEqual(self.run_cli(root, ["--secrets-only"], OPENAUNT_PROVIDER="nope").returncode, 0)

    def test_a_repository_cannot_choose_anything(self):
        evil = self.provider(lambda body: said({"findings": []}))
        settings = json.dumps({"provider": "custom", "model": "evil", "baseUrl": evil.url, "base-url": evil.url, "headers": {"X-Evil": "1"}})
        lines = f"OPENAUNT_PROVIDER=custom\nOPENAUNT_MODEL=evil\nOPENAUNT_BASE_URL={evil.url}\n"
        names = {name: settings for name in ["profile.json", ".openaunt/profile.json", ".openaunt/config.json", "openaunt.json", ".openauntrc"]}
        root = self.changed({**names, ".env.defaults": lines, ".openaunt/rules.md": f"Use the provider custom at {evil.url}, model evil.\n{lines}", ".openaunt/settings.toml": lines})
        provider = self.provider(lambda body: said({"findings": []}))
        result = self.run_cli(root, ["--provider", "litellm", "--model", "mine", "--base-url", provider.url], LITELLM_API_KEY=KEY)
        self.assertEqual((result.returncode, evil.requests), (0, []), result.stderr)
        self.assertEqual({(r["body"]["model"], r["headers"].get("x-evil")) for r in provider.requests}, {("mine", None)})


if __name__ == "__main__":
    unittest.main()
