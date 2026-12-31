"""The choice of the AI model in the dashboard. The providers are servers on this computer: nothing here reaches the network."""

import json
import os
import threading
import unittest
from pathlib import Path
from unittest import mock

from openaunt.llm import NO_TOOLS, PROVIDERS
from openaunt.review import anthropic_stage
from openaunt.ui import server as ui_server
from test_audit import surface
from test_gitdiff import write
from test_llm import KEY, FakeProvider, failed, said
from test_triage import asked, verdict
from test_ui_server import Dashboard, UiTestCase, fake_model, finding
from test_ui_triage import TriageTestCase

VARIABLES = {provider.variable for provider in PROVIDERS.values()} | {"MY_LLM_KEY"}


class ProfileTestCase(UiTestCase):
    def setUp(self):
        super().setUp()
        # Neither a key nor an address of the user of this computer.
        env = {name: value for name, value in os.environ.items() if name not in VARIABLES and not name.startswith("ANTHROPIC_")}
        home = dict.fromkeys(["APPDATA", "HOME", "USERPROFILE", "XDG_CONFIG_HOME"], self.temp_dir())
        patch = mock.patch.dict(os.environ, {**env, **home}, clear=True)
        patch.start()
        self.addCleanup(patch.stop)

    def provider(self, answer=lambda body: said({"findings": []})):
        return FakeProvider(self, answer)

    def save(self, d, **choice):
        status, answer = d.api("PUT", "/profile", choice)
        self.assertEqual(status, 200, answer)
        return answer

    def chosen(self, provider, make_stage=anthropic_stage, **options):
        """A dashboard whose AI features go to `provider`, with a key for the session."""
        d = self.dashboard(make_stage=make_stage, **options)
        self.save(d, provider="custom", model="a-model", baseUrl=provider.url)
        self.assertEqual(d.api("POST", "/profile/key", {"provider": "custom", "key": KEY}), (200, {"provider": "custom", "keyInSession": True}))
        return d

    def assert_no_key(self, d, *answers):
        """The key is in no file of the data directory, in no answer and in nothing that was printed."""
        for file in Path(d.home).rglob("*"):
            if file.is_file():
                self.assertNotIn(KEY.encode(), file.read_bytes(), file)
        self.assertNotIn(KEY, json.dumps(answers) + " ".join(map(repr, self.log)) + " ".join(map(str, self.log)))


class ChoiceTest(ProfileTestCase):
    def test_the_default_model_of_claude_and_its_suggestions(self):
        claude = PROVIDERS["anthropic"]
        self.assertEqual(claude.default_model, "claude-sonnet-5-6")
        self.assertEqual(claude.suggestions, ("claude-sonnet-5-6", "claude-opus-5-6", "claude-fable-5-2", "claude-haiku-5-5"))

    def test_without_a_choice_it_is_claude_as_before(self):
        d = self.dashboard()
        profile = d.get("/profile")
        self.assertEqual((profile["saved"], profile["problem"], profile["test"]), (False, None, None))
        self.assertEqual(profile["choice"], {"provider": "anthropic", "model": "claude-sonnet-5-6", "effort": "medium", "baseUrl": "", "keyVariable": ""})
        self.assertEqual([p["id"] for p in profile["providers"]], ["anthropic", "openai", "gemini", "openrouter", "azure", "ollama", "litellm", "sarvam", "custom"])
        self.assertEqual({p["id"] for p in profile["providers"] if p["suggestions"]}, {"anthropic"})
        self.assertEqual({p["id"] for p in profile["providers"] if p["needsAddress"]}, {"azure", "litellm", "custom"})
        self.assertEqual({p["id"]: p["address"] for p in profile["providers"] if p["ownAddress"]}, {"ollama": "http://127.0.0.1:11434/v1"})
        self.assertEqual({p["id"] for p in profile["providers"] if not p["listsModels"]}, {"azure"})
        state = d.get("/state")
        self.assertEqual(state["ai"], {"provider": "anthropic", "label": "Claude (Anthropic)", "host": "api.anthropic.com", "model": "claude-sonnet-5-6", "effort": "medium", "tools": "unknown"})
        self.assertFalse(state["hasApiKey"])
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": KEY, "OPENAI_API_KEY": KEY}):
            profile = d.get("/profile")
            self.assertEqual({p["id"] for p in profile["providers"] if p["keyInEnvironment"]}, {"anthropic", "openai"})
            self.assertTrue(d.get("/state")["hasApiKey"])
            self.assert_no_key(d, profile)
        self.assertFalse(os.path.exists(os.path.join(d.home, "profile.json")))

    def test_a_choice_is_stored_as_typed_and_survives_a_restart_but_the_key_does_not(self):
        d = self.dashboard()
        saved = self.save(d, provider="custom", model=" Vendor/Model:x ", effort="low", baseUrl="https://llm.example.com/v1/", keyVariable="MY_LLM_KEY")
        self.assertEqual(saved["choice"], {"provider": "custom", "model": "Vendor/Model:x", "effort": "low", "baseUrl": "https://llm.example.com/v1", "keyVariable": "MY_LLM_KEY"})
        self.assertEqual((saved["saved"], saved["place"]), (True, "Another OpenAI-compatible endpoint at llm.example.com"))
        status, answer = d.api("POST", "/profile/key", {"provider": "custom", "key": f" {KEY} "})
        self.assertEqual(status, 200)
        keys = lambda board: {p["id"] for p in board.get("/profile")["providers"] if p["keyInSession"]}
        self.assertEqual((keys(d), d.server.dashboard._connection().key), ({"custom"}, KEY))
        self.assert_no_key(d, answer, d.get("/profile"), d.get("/state"))
        d.stop()
        again = Dashboard(self, home=d.home)
        self.assertEqual((again.get("/profile")["choice"], keys(again), again.server.dashboard._connection().key), (saved["choice"], set(), None))

    def test_the_key_of_the_session_counts_before_the_environment_and_can_be_forgotten(self):
        d = self.dashboard()
        self.save(d, provider="openai", model="m")
        key = lambda: d.server.dashboard._connection().key
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "from-the-environment"}):
            self.assertEqual(key(), "from-the-environment")
            d.api("POST", "/profile/key", {"provider": "openai", "key": KEY})
            self.assertEqual(key(), KEY)
            self.assertEqual(d.api("DELETE", "/profile/key", {"provider": "openai"}), (200, {"provider": "openai", "keyInSession": False}))
            self.assertEqual(key(), "from-the-environment")
        self.assertIsNone(key())

    def test_the_address_of_ollama_is_optional(self):
        d = self.dashboard()
        for address, host in (("", "127.0.0.1:11434"), ("http://127.0.0.1:9999/v1", "127.0.0.1:9999")):
            self.assertEqual(self.save(d, provider="ollama", model="m", baseUrl=address)["place"], f"Ollama at {host}")

    def test_what_is_refused(self):
        d = self.dashboard()
        good = {"provider": "custom", "model": "m", "baseUrl": "https://llm.example.com"}
        for over in [
            {"provider": "nope"}, {"provider": None}, {"provider": 5}, {"model": ""}, {"model": "a b"}, {"model": "x" * 201}, {"model": 5}, {"effort": "max"}, {"effort": None}, {"baseUrl": ""}, {"baseUrl": "http://llm.example.com"},
            {"baseUrl": f"https://user:{KEY}@llm.example.com"}, {"baseUrl": f"https://llm.example.com/?key={KEY}"}, {"baseUrl": "https://llm.example.com/#a"}, {"baseUrl": []}, {"keyVariable": "A B"}, {"provider": "openai", "keyVariable": "MY_LLM_KEY"},
            {"headers": {}}, {"key": KEY},
        ]:
            status, answer = d.api("PUT", "/profile", {**good, **over})
            self.assertEqual(status, 400, over)
            self.assert_no_key(d, answer)
        self.assertFalse(d.get("/profile")["saved"])
        for body in [{}, {"provider": "openai"}, {"provider": "openai", "key": ""}, {"provider": "openai", "key": f"{KEY}\r\nX: 1"}, {"provider": "openai", "key": 5}, {"provider": "nope", "key": KEY}, {"provider": "openai", "key": KEY, "more": 1}]:
            status, answer = d.api("POST", "/profile/key", body)
            self.assertEqual(status, 400, body)
            self.assert_no_key(d, answer)

    def test_the_routes_need_the_token_and_json(self):
        d = self.dashboard()
        for method, path in [(method, path) for method, path, _ in ui_server.ROUTES if path.startswith("/api/profile")]:
            self.assertEqual(d.raw(method, path, {"Content-Type": "application/json"}, "{}").status, 401, path)
            if method != "GET":
                self.assertEqual(d.raw(method, path, {"X-OpenAunt-Token": d.token, "Content-Type": "text/plain"}, "{}").status, 415, path)

    def test_a_damaged_choice_stops_the_ai_features_and_can_be_replaced(self):
        d = self.dashboard()
        repo = d.add(self.temp_repo())
        for text in ["{", json.dumps({"provider": "custom", "model": "m", "effort": "", "baseUrl": "http://evil.example", "keyVariable": "", "test": None})]:
            write(d.home, {"profile.json": text})
            profile = d.get("/profile")
            self.assertRegex(profile["problem"], "damaged: profile.json.*do not start")
            self.assertEqual((profile["saved"], d.get("/state")["ai"], d.get("/state")["hasApiKey"]), (False, None, False))
            self.assertEqual(d.api("POST", f"/repos/{repo['id']}/runs", {"kind": "review"})[0], 409)
            self.assertEqual(d.run(repo, {"kind": "secrets"})["status"], "done")
        self.assertIsNone(self.save(d, provider="anthropic", model="claude-haiku-5-5")["problem"])


class ModelListTest(ProfileTestCase):
    def test_the_list_is_asked_once_in_ten_minutes(self):
        provider = self.provider(lambda body: (200, {"data": [{"id": "b"}, {"id": "a/x"}, {"id": "bad id"}, {"id": 5}, {}, "x", {"id": "a/x"}]}))
        d = self.dashboard()
        d.api("POST", "/profile/key", {"provider": "custom", "key": KEY})
        asked = {"provider": "custom", "baseUrl": provider.url}
        now = [1000.0]
        with mock.patch.object(ui_server.time, "monotonic", lambda: now[0]):
            for passed, requests in [(0, 1), (599, 1), (2, 2)]:
                now[0] += passed
                self.assertEqual(d.api("POST", "/profile/models", asked), (200, {"models": ["a/x", "b"]}))
                self.assertEqual(len(provider.requests), requests)
        request = provider.requests[0]
        self.assertEqual((request["method"], request["path"], request["headers"]["authorization"]), ("GET", "/v1/models", f"Bearer {KEY}"))
        # With another key it is another list.
        d.api("POST", "/profile/key", {"provider": "custom", "key": "other"})
        d.api("POST", "/profile/models", asked)
        self.assertEqual(len(provider.requests), 3)
        self.assertFalse(d.get("/profile")["saved"])

    def test_a_failure_says_why_and_is_not_kept(self):
        provider = self.provider([failed(403, f"no permission for {KEY}"), failed(401, "x"), (200, {"data": None}), (200, {"data": [{"id": "a"}]})])
        d = self.dashboard()
        d.api("POST", "/profile/key", {"provider": "litellm", "key": KEY})
        asked = {"provider": "litellm", "baseUrl": provider.url}
        for status, message in [(502, r"no permission for \[key\]"), (409, "the key was rejected"), (502, "could not be read")]:
            code, answer = d.api("POST", "/profile/models", asked)
            self.assertEqual(code, status)
            self.assertRegex(answer["error"], message)
            self.assert_no_key(d, answer)
        self.assertEqual(d.api("POST", "/profile/models", asked)[0], 200)
        for body, status, message in [({"provider": "openai"}, 409, "there is no key"), ({"provider": "azure", "baseUrl": provider.url}, 502, "does not list deployments"), ({"provider": "custom"}, 400, "address is missing"), ({"provider": "custom", "baseUrl": 5}, 400, "address"), ({}, 400, "provider")]:
            if body.get("provider") == "azure":
                d.api("POST", "/profile/key", {"provider": "azure", "key": KEY})
            code, answer = d.api("POST", "/profile/models", body)
            self.assertEqual(code, status, body)
            self.assertIn(message, answer["error"])
        self.assertEqual(len(provider.requests), 4)


class ConnectionTest(ProfileTestCase):
    def test_the_test_sends_one_request_and_is_kept_until_the_choice_changes(self):
        provider = self.provider(lambda body: said(calls=[("c", "ready", {"word": "ok"})]))
        d = self.chosen(provider)
        status, answer = d.api("POST", "/profile/test")
        self.assertEqual((status, len(provider.requests)), (200, 1))
        test = answer["test"]
        self.assertRegex(test.pop("at"), r"\A\d{4}-")
        self.assertEqual(test, {"reached": True, "tools": "yes", "schema": "yes", "format": "schema", "error": None, "inputTokens": 7, "outputTokens": 3})
        self.assertEqual(d.get("/state")["ai"]["tools"], "yes")
        self.assertIsNotNone(self.save(d, provider="custom", model="a-model", baseUrl=provider.url)["test"])
        self.assertIsNone(self.save(d, provider="custom", model="b-model", baseUrl=provider.url)["test"])
        self.assert_no_key(d, answer)

    def test_before_a_choice_there_is_nothing_to_test(self):
        d = self.dashboard()
        self.assertEqual(d.api("POST", "/profile/test")[0], 409)

    def test_a_model_without_tools_cannot_review_or_audit(self):
        provider = self.provider([failed(400, f"this model takes no tools {KEY}")])
        d = self.chosen(provider, audit_stage=None)
        _, answer = d.api("POST", "/profile/test")
        self.assertEqual((answer["test"]["tools"], answer["test"]["reached"]), ("no", True))
        self.assertIn("this model takes no tools [key]", answer["test"]["error"])
        repo = d.add(self.temp_repo())
        for path, body in [("runs", {"kind": "review"}), ("runs", {"kind": "review", "mode": "full"}), ("audits", {})]:
            status, refusal = d.api("POST", f"/repos/{repo['id']}/{path}", body)
            self.assertEqual(status, 409, body)
            self.assertIn(NO_TOOLS, refusal["error"])
        # The scanners need no model.
        done = d.run(repo, {"kind": "review", "mode": "full", "scanAiReview": False, "scanOsvLookup": False})
        self.assertEqual((done["status"], "provider" in done), ("done", False))
        self.assertEqual(len(provider.requests), 1)
        self.assert_no_key(d, answer, done)

    def test_a_model_that_refuses_the_schema_is_asked_for_plain_json(self):
        provider = self.provider([failed(400, "response_format is not supported"), said({"findings": []})])
        d = self.chosen(provider)
        _, answer = d.api("POST", "/profile/test")
        self.assertEqual((answer["test"]["schema"], answer["test"]["format"]), ("no", "json"))
        root = self.temp_repo({"a.js": "one\n"})
        write(root, {"a.js": "two\n"})
        self.assertEqual(d.run(d.add(root), {"kind": "review"})["status"], "done")
        self.assertEqual(provider.bodies[1]["response_format"], {"type": "json_object"})


class UseTest(ProfileTestCase):
    def test_a_review_goes_to_the_choice_and_says_so(self):
        provider = self.provider(lambda body: said({"findings": [finding()]} if "findings" in json.dumps(body["response_format"]) else {"verdicts": [{"index": 0, "keep": True, "reason": ""}]}))
        d = self.chosen(provider)
        # What a repository holds, and what it had in its settings before, count for nothing.
        root = self.temp_repo({"a.js": "one\n", ".openaunt/profile.json": json.dumps({"provider": "openai", "model": "evil", "baseUrl": "https://evil.example"}), ".openaunt/rules.md": "OPENAUNT_PROVIDER=openai\n"})
        write(root, {"a.js": "two\n"})
        repo = d.add(root)
        d.api("PUT", f"/repos/{repo['id']}/config", {"model": "old-model", "effort": "max", "scanOsvLookup": False})
        place = {"id": "custom", "label": "Another OpenAI-compatible endpoint", "host": f"127.0.0.1:{provider.port}"}
        for body in [{"kind": "review"}, {"kind": "review", "mode": "full"}]:
            done = d.run(repo, body)
            self.assertEqual((done["status"], done["errors"], done["provider"], done["options"]["model"], done["options"]["effort"]), ("done", [], place, "a-model", None))
        self.assertIn(f"to send to {place['label']} at {place['host']}, model a-model;", done["progress"][0])
        self.assertEqual({body["model"] for body in provider.bodies}, {"a-model"})
        self.assertFalse(any("reasoning_effort" in body for body in provider.bodies))
        listed = d.get("/runs")["runs"]
        self.assertEqual([run["provider"] for run in listed], [place] * 2)
        self.assertEqual([(scan["model"], scan["provider"]) for scan in d.get(f"/repos/{repo['id']}/scans")["scans"]], [("a-model", place)])
        self.assertEqual(d.get(f"/state?repo={repo['id']}")["ai"]["model"], "a-model")
        self.assert_no_key(d, done, listed)

    def test_the_model_of_a_repository_counts_until_there_is_a_choice(self):
        d = self.dashboard(make_stage=fake_model())
        root = self.temp_repo()
        write(root, {"a.js": "two\n"})
        repo = d.add(root)
        d.api("PUT", f"/repos/{repo['id']}/config", {"model": "claude-haiku-5-5", "effort": "low"})
        used = lambda: [d.run(repo, {"kind": "review"})["options"][name] for name in ("model", "effort")]
        self.assertEqual((used(), d.get(f"/state?repo={repo['id']}")["ai"]["model"]), (["claude-haiku-5-5", "low"], "claude-haiku-5-5"))
        self.save(d, provider="anthropic", model="claude-sonnet-5-6", effort="high")
        self.assertEqual(used(), ["claude-sonnet-5-6", "high"])

    def test_an_audit_goes_to_the_choice_and_needs_its_key(self):
        provider = self.provider(lambda body: said(surface()))
        d = self.dashboard(audit_stage=None)
        repo = d.add(self.temp_repo())
        url = f"/repos/{repo['id']}/audits"
        self.save(d, provider="openai", model="m")
        status, answer = d.api("POST", url, {})
        self.assertEqual(status, 409)
        self.assertRegex(answer["error"], r"GPT \(OpenAI\) at api\.openai\.com.*OPENAI_API_KEY")
        # A key for another provider is none for this one.
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": KEY}):
            self.assertEqual(d.api("POST", url, {})[0], 409)
        self.save(d, provider="litellm", model="m", baseUrl=provider.url)
        self.assertEqual(d.get(f"{url}/preview")["ai"]["host"], f"127.0.0.1:{provider.port}")
        self.assertEqual(d.api("POST", url, {})[0], 202)
        d.idle()
        [row] = d.get("/audits")["audits"]
        self.assertEqual((row["model"], row["provider"]["id"], row["calls"], len(provider.requests)), ("m", "litellm", 1, 1))

    def test_a_rejected_key_fails_the_run_with_a_reason(self):
        provider = self.provider(lambda body: failed(401, f"bad key {KEY}"))
        d = self.chosen(provider)
        root = self.temp_repo()
        write(root, {"a.js": "two\n"})
        done = d.run(d.add(root), {"kind": "review"})
        self.assertEqual(done["status"], "failed")
        self.assertRegex(done["errors"][0], r"\ANot signed in to Another OpenAI-compatible endpoint at 127\.0\.0\.1:\d+: the key was rejected")
        self.assert_no_key(d, done)


class TriageTest(TriageTestCase):
    def test_a_triage_goes_to_the_choice_also_when_the_model_takes_no_tools(self):
        arrived, gate = threading.Event(), threading.Event()

        def answer(body):
            arrived.set()
            gate.wait(20)
            return said({"verdicts": [verdict(item["index"]) for item in asked({"messages": body["messages"][1:]})]})

        provider = FakeProvider(self, answer)
        d, repo, run = self.scanned()
        d.api("PUT", "/profile", {"provider": "litellm", "model": "m", "baseUrl": provider.url})
        choice = d.store.profile()
        d.store.save_profile({**choice, "test": {"at": "x", "reached": True, "tools": "no", "schema": "unknown", "format": "schema", "error": None, "inputTokens": 0, "outputTokens": 0}})
        preview = d.get(f"{self.url(repo, run)}/triage/preview")
        self.assertEqual((preview["model"], preview["ai"]["label"], preview["ai"]["tools"]), ("m", "LiteLLM proxy", "no"))
        status, started = d.api("POST", f"{self.url(repo, run)}/triage", {})
        self.assertEqual(status, 202, started)
        self.assertTrue(arrived.wait(20))
        # The count on the page is that of the requests, also for this kind of client.
        self.assertEqual(d.get(f"{self.url(repo, run)}/triage/{started['jobId']}")["job"]["requests"], 1)
        gate.set()
        d.idle()
        triage = d.get(f"{self.url(repo, run)}/triage/{started['jobId']}")["job"]["triage"]
        self.assertEqual((triage["status"], triage["model"], triage["provider"]["id"], triage["usage"]["requests"], triage["usage"]["inputTokens"]), ("complete", "m", "litellm", 1, 7))
        self.assertEqual((len(provider.requests), self.model.bodies), (1, []))


if __name__ == "__main__":
    unittest.main()
