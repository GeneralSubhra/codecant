"""A client for the chat-completions format of OpenAI, over urllib, and one for the API of Ollama. See llm.py for what they are part of.

They send each request once, to the address the user configured, and follow no redirect. They never log or return the key, a
request or an answer. At the debug level the logger openaunt.chat has the method, host, path, status, tokens and request id.
"""

import http.client
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

from . import __version__
from .llm import FORMATS, LIST_SECONDS, Answer, Connection, Counting, LlmError, Malformed, NoCredentials, Refused, ToolCall, Unreachable, clean, context_full, failure, is_loopback, parse_float
from .review import to_json
from .secretscan import model_messages

# As the SDK for Claude. The server answers only when the model is done.
ANSWER_SECONDS = 600
# ponytail: a model on this computer can be slow, and says nothing until it is done. Stream its answers if even this is too short.
LOCAL_SECONDS = 1800
MAX_RESPONSE = 16 * 1024 * 1024
# The words of the format for why the model stopped, in those that the features know.
STOPS = {"stop": "end_turn", "tool_calls": "tool_use", "length": "max_tokens", "content_filter": "refusal"}

log = logging.getLogger(__name__)


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: Any) -> None:
        """None makes it an error with the status of the redirect."""


def mismatch(value: Any, schema: dict, place: str = "the answer") -> str | None:
    """Where `value` is not what `schema` asks for, without quoting it. It knows the keywords that the features use."""
    kinds = {"object": dict, "array": list, "string": str, "integer": int, "number": (int, float), "boolean": bool}
    kind = schema["type"]
    if not isinstance(value, kinds[kind]) or (isinstance(value, bool) and kind != "boolean"):
        return f"{place} is no {kind}"
    if "enum" in schema and value not in schema["enum"]:
        return f"{place} is none of {', '.join(schema['enum'])}"
    if kind == "array":
        return next((found for i, item in enumerate(value) if (found := mismatch(item, schema["items"], f"{place}[{i}]"))), None)
    if kind != "object":
        return None
    properties = schema["properties"]
    if missing := [name for name in schema["required"] if name not in value]:
        return f"{place} has no {missing[0]}"
    if len(value) > len(properties):
        return f"{place} has fields that were not asked for"
    return next((found for name in value if (found := mismatch(value[name], properties[name], f"{place}.{name}"))), None)


def _run(tools: list[dict], call: ToolCall) -> str:
    """What a tool says to the model, in the words that it gets through the SDK too."""
    tool = next((tool for tool in tools if tool["name"] == call.name), None)
    if not tool:
        return f"Error: Tool '{call.name}' not found"
    if call.arguments is None:
        return "Error: the arguments are not a JSON object"
    try:
        return tool["run"](call.arguments)
    except Exception as err:
        return f"Error: {err}"


class ChatLlm:
    list_path = "/models"

    def __init__(self, connection: Connection, on_request: Callable[[], None] | None = None):
        if not connection.key and connection.provider.needs_key:
            raise NoCredentials(f"Not signed in to {connection.place}: there is no key. To sign in, {connection.how_to_sign_in}.")
        self.connection = connection
        self._on_request = on_request
        # A key for a proxy on this computer must not go to another proxy.
        direct = {"proxies": {}} if is_loopback(urlsplit(connection.address).hostname) else {}
        self._opener = urllib.request.build_opener(_NoRedirects, urllib.request.ProxyHandler(**direct))

    def __enter__(self) -> "ChatLlm":
        return self

    def __exit__(self, *_: Any) -> None:
        self._opener.close()

    def send(self, *, counting: Counting | None = None, **request: Any) -> Answer:
        body = self._body(**request)
        try:
            return self._ask(body)
        except LlmError as err:
            if not counting or not err.may_pass:
                raise
            wait = counting.wait if err.wait is None else err.wait
            if not 0 <= wait <= counting.longest:
                raise
        counting.next_request()
        time.sleep(wait)
        return self._ask(body)

    def converse(self, **request: Any) -> Answer:
        return self._talk(**request)[0]

    def _talk(
        self, *, messages: list[dict], tools: list[dict], max_turns: int | None = None, counting: Counting | None = None, on_answer: Callable[[Answer], None] = lambda answer: None, **request: Any
    ) -> tuple[Answer, list[dict]]:
        """The last answer, and the messages that it is an answer to."""
        turns = 0
        while True:
            answer = self.send(messages=messages, tools=tools, counting=counting, **request)
            on_answer(answer)
            turns += 1
            if answer.stop != "tool_use" or turns == max_turns:
                return answer, messages
            if counting:
                counting.next_request()
            # The message goes back as it came: some providers put fields of their own in it, and need them.
            messages = [*messages, answer.raw, *(self._result(call, _run(tools, call)) for call in answer.calls)]

    def _result(self, call: ToolCall, text: str) -> dict:
        return {"role": "tool", "tool_call_id": call.id, "content": text}

    def parse(self, answer: Answer, schema: dict) -> Any:
        """The JSON of an answer, checked here, whatever the provider says about schemas."""
        # Without a schema that is enforced, models like to put it in a block of Markdown.
        fenced = re.fullmatch(r"\s*```(?:json)?\s*\n(.*)\n\s*```\s*", answer.text, re.S)
        try:
            value = json.loads(fenced[1] if fenced else answer.text, parse_float=parse_float)
        except (ValueError, RecursionError, OverflowError):
            raise Malformed("the answer of the model is not JSON") from None
        if wrong := mismatch(value, schema):
            raise Malformed(f"the answer of the model does not have the shape it was asked for: {wrong}")
        return value

    def models(self) -> list[str]:
        value, _ = self._call("GET", self.list_path, None, LIST_SECONDS)
        listed = value.get("data")
        if not isinstance(listed, list):
            raise Malformed(f"{self.connection.place} gave a list of models that could not be read")
        return [item["id"] for item in listed if isinstance(item, dict) and "id" in item]

    def _body(self, *, model: str, system: str, messages: list[dict], schema: dict, max_tokens: int, effort: str = "", tools: list[dict] = ()) -> dict:
        """`effort` is a word of Claude. What is sent is the one that the user chose for this provider, if any."""
        # Also in the prompt when the schema goes along: a provider can leave that out without saying so.
        system = f"{system}\n\nWhen you are done, answer with one JSON object and nothing else, neither around it nor a block of Markdown. It has to match this JSON schema:\n{to_json(schema)}"
        body: dict = {"model": model, "messages": model_messages([{"role": "system", "content": system}, *messages]), self.connection.provider.limit: max_tokens}
        if tools:
            body["tools"] = [{"type": "function", "function": {"name": tool["name"], "description": tool["description"], "parameters": tool["input_schema"]}} for tool in tools]
        if self.connection.format == FORMATS[0]:
            body["response_format"] = {"type": "json_schema", "json_schema": {"name": "answer", "strict": True, "schema": schema}}
        elif self.connection.format == "json":
            body["response_format"] = {"type": "json_object"}
        if self.connection.effort:
            body["reasoning_effort"] = self.connection.effort
        return body

    def _ask(self, body: dict) -> Answer:
        if self._on_request:
            self._on_request()
        value, request_id = self._call("POST", "/chat/completions", to_json(body).encode(), ANSWER_SECONDS)
        return self._answer(value, request_id)

    def _answer(self, value: dict, request_id: str | None) -> Answer:
        def of(container: Any, name: str, kind: type) -> Any:
            found = container.get(name) if isinstance(container, dict) else None
            if found is not None and not isinstance(found, kind):
                raise Malformed(f"{self.connection.place} gave an answer that is not in the format of chat completions")
            return found

        choice = next(iter(of(value, "choices", list) or []), None)
        message = of(choice, "message", dict)
        if message is None:
            raise Malformed(f"{self.connection.place} gave an answer without a message")
        calls = []
        for call in of(message, "tool_calls", list) or []:
            function = of(call, "function", dict)
            id, name, text = of(call, "id", str), of(function, "name", str), of(function, "arguments", str)
            if not id or not name:
                raise Malformed(f"{self.connection.place} gave a tool call without an id or a name")
            try:
                # Some send nothing for a tool without arguments.
                arguments = json.loads(text or "{}", parse_float=parse_float)
            except (ValueError, RecursionError, OverflowError):
                arguments = None
            calls.append(ToolCall(id, name, arguments if isinstance(arguments, dict) else None))
        reason = of(choice, "finish_reason", str)
        stop = STOPS.get(reason, clean(reason, self.connection.key) or "no reason given")
        if of(message, "refusal", str):
            stop = "refusal"
        elif calls and stop == "end_turn":
            stop = "tool_use"
        elif stop == "tool_use" and not calls:
            raise Malformed(f"{self.connection.place} gave an answer that announces tool calls and has none")
        usage = of(value, "usage", dict)
        return Answer(of(message, "content", str) or "", calls, stop, of(usage, "prompt_tokens", int) or 0, of(usage, "completion_tokens", int) or 0, request_id, message)

    def _call(self, method: str, path: str, body: bytes | None, seconds: float) -> tuple[dict, str | None]:
        """The JSON object that the provider answers with, and the id of the request."""
        connection = self.connection
        request = urllib.request.Request(connection.address + path, body, {"Accept": "application/json", "User-Agent": f"OpenAunt/{__version__}"}, method=method)
        if body is not None:
            request.add_header("Content-Type", "application/json")
        for name, value in connection.provider.headers if connection.key else ():
            request.add_unredirected_header(name, value.format(connection.key))
        until = time.monotonic() + seconds
        try:
            try:
                response = self._opener.open(request, timeout=seconds)
            except urllib.error.HTTPError as err:
                response = err
            with response:
                content = b""
                while chunk := response.read1(1 << 16):
                    content += chunk
                    if len(content) > MAX_RESPONSE:
                        raise Malformed(f"the answer of {connection.place} is over {MAX_RESPONSE // 1024 // 1024} MB")
                    if time.monotonic() > until:
                        raise TimeoutError("timed out")
        except (OSError, http.client.HTTPException) as err:
            # Those of http.client can quote what the server sent.
            why = clean(getattr(err, "reason", None) or err, connection.key) if isinstance(err, OSError) else "it does not answer in HTTP"
            raise Unreachable(f"{connection.place} could not be reached: {why}") from None
        status, headers = response.status, response.headers
        request_id = clean(headers.get("x-request-id"), connection.key) or None
        try:
            value = json.loads(content)
        except (ValueError, RecursionError):
            value = None
        value = value if isinstance(value, dict) else {}
        usage = value.get("usage") if isinstance(value.get("usage"), dict) else {}
        log.debug("%s %s %s %s, tokens %s and %s, request %s", method, connection.host, urlsplit(request.full_url).path, status, usage.get("prompt_tokens"), usage.get("completion_tokens"), request_id)
        # Some answer 200 with an error in it, for the whole request or for the choice.
        choices = value.get("choices")
        first = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
        error = value.get("error") or first.get("error")
        if status != 200 or error:
            code = error.get("code") if isinstance(error, dict) else None
            # The code is that of HTTP, as a number or a text. Without one it is not known whose fault it was.
            raise failure(connection, status if status != 200 else int(code) if re.fullmatch("[45][0-9]{2}", str(code)) else 502, error, headers)
        if not value:
            raise Malformed(f"{connection.place} gave an answer that is not a JSON object")
        return value, request_id


# The first version that knows "truncate" and "shift". Those before it ignore them.
OLLAMA_VERSION = (0, 12, 6)
AGAIN = "Give your last answer again, as the one JSON object that was asked for and nothing else."


class OllamaLlm(ChatLlm):
    """Ollama, through its own API.

    When a prompt is longer than the context window, Ollama leaves out the oldest messages or the middle of the text, and the answer
    does not say so. Its OpenAI-compatible API has no way to turn that off or to set the window. With /api/chat it refuses the request.
    """

    list_path = "/v1/models"

    def __init__(self, connection: Connection, on_request: Callable[[], None] | None = None):
        # Its own API is not below /v1.
        super().__init__(replace(connection, address=connection.address.removesuffix("/v1")), on_request)
        self._is_checked = False
        # ponytail: one request at a time. Ollama by default works on one for each model, and the time of those that wait would run out.
        # Send as many as OLLAMA_NUM_PARALLEL allows if someone needs that.
        self._turn = threading.Lock()

    def converse(
        self, *, tools: list[dict], schema: dict, max_turns: int | None = None, counting: Counting | None = None, on_answer: Callable[[Answer], None] = lambda answer: None, **request: Any
    ) -> Answer:
        answer, messages = self._talk(tools=tools, schema=schema, max_turns=max_turns, counting=counting, on_answer=on_answer, **request)
        if not tools or answer.stop != "end_turn":
            return answer
        # Held to the schema, a model that has said nothing yet would find nothing.
        if not answer.text.strip():
            raise Malformed("the last answer of the model is empty")
        try:
            self.parse(answer, schema)
        except Malformed:
            # Now without tools, so that the schema can be enforced: see _body().
            if counting:
                counting.next_request()
            answer = self.send(**{**request, "messages": [*messages, answer.raw, {"role": "user", "content": AGAIN}]}, schema=schema, counting=counting)
            on_answer(answer)
            return answer._replace(second_try=True)
        return answer

    def _result(self, call: ToolCall, text: str) -> dict:
        return {**super()._result(call, text), "tool_name": call.name}

    def _body(self, *, schema: dict, **request: Any) -> dict:
        chat = super()._body(schema=schema, **request)
        body = {"model": chat["model"], "messages": chat["messages"], "stream": False, "truncate": False, "shift": False, "options": {"num_predict": chat["max_tokens"]}}
        if "tools" in chat:
            # Without the schema. Ollama holds every word to it from the first on, so the model could not call a tool.
            body["tools"] = chat["tools"]
        elif "response_format" in chat:
            body["format"] = schema if self.connection.format == FORMATS[0] else "json"
        if self.connection.effort:
            body["think"] = self.connection.effort != "none" and self.connection.effort
        return body

    def _ask(self, body: dict) -> Answer:
        with self._turn:
            if not self._is_checked:
                self._check_version()
            if self._on_request:
                self._on_request()
            value, request_id = self._call("POST", "/api/chat", to_json(body).encode(), LOCAL_SECONDS)
        message = value.get("message")
        if not isinstance(message, dict):
            raise Malformed(f"{self.connection.place} gave an answer without a message")
        if value.get("done") is False:
            raise Malformed(f"{self.connection.place} gave an answer that is not finished")
        # In the format of chat completions, for the checks there. The arguments are an object here, and early versions give no id.
        calls = []
        for call in message.get("tool_calls") or []:
            function = call.get("function") if isinstance(call, dict) else None
            if not isinstance(function, dict):
                raise Malformed(f"{self.connection.place} gave a tool call without a function")
            calls.append({"id": call.get("id") or f"call_{len(calls)}", "function": {**function, "arguments": to_json(function.get("arguments") or {})}})
        chat = {"content": message.get("content"), "tool_calls": calls}
        usage = {"prompt_tokens": value.get("prompt_eval_count"), "completion_tokens": value.get("eval_count")}
        answer = self._answer({"choices": [{"message": chat, "finish_reason": value.get("done_reason")}], "usage": usage}, request_id)
        if answer.stop == "max_tokens" and answer.output_tokens < body["options"]["num_predict"]:
            raise context_full(self.connection, "The request with the answer to it is")
        return answer._replace(raw=message)

    def _check_version(self) -> None:
        value, _ = self._call("GET", "/api/version", None, LIST_SECONDS)
        numbers = re.match(r"(\d+)\.(\d+)\.(\d+)", str(value.get("version")))
        if not numbers:
            raise Malformed(f"{self.connection.place} does not say which version of Ollama it is")
        # One that someone built from the source is 0.0.0.
        if (0, 0, 0) < tuple(map(int, numbers.groups())) < OLLAMA_VERSION:
            raise Refused(f"{self.connection.place} is version {numbers[0]}, which cuts long prompts without saying so. Update Ollama to {'.'.join(map(str, OLLAMA_VERSION))} or newer")
        self._is_checked = True
