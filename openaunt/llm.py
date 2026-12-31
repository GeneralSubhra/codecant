"""How the AI features reach a language model: the providers, what the user chose, and one interface for both kinds of API.

Connection.open() gives a client with

    send(model, system, messages, tools, schema, max_tokens, effort, counting)     one request
    converse(the same, with max_turns and on_answer)                               requests until the model stops calling tools
    parse(answer, schema)                                                          the JSON of the last answer
    models()                                                                       the ids that the provider lists

The first two return an Answer. `tools` are those of make_tools(). AnthropicLlm uses the SDK, and ChatLlm in chat.py the
chat-completions format of OpenAI, which the other providers accept too. OllamaLlm there uses Ollama's own. ChatLlm raises the errors below. Those of the SDK
stay as they are, because the features know them; explain() turns one into these.

Nothing here reads a file, so no repository can choose the provider, the model or the address.
"""

import ipaddress
import json
import logging
import os
import re
import time
import warnings
from collections.abc import Callable, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from typing import Any, NamedTuple
from urllib.parse import urlsplit

from . import legacy
from .secretscan import model_messages, redact_for_model, redact_secrets

DEFAULT_MODEL = "claude-sonnet-5-6"
DEFAULT_EFFORT = "medium"
EFFORTS = ["low", "medium", "high", "xhigh", "max"]
# Of the chat-completions format. None of them is sent unless the user chose it.
CHAT_EFFORTS = ["none", "low", "medium", "high"]
# For the providers whose documentation gave no name for the variable of the key.
OWN_VARIABLE = "OPENAUNT_API_KEY"
MAX_MODEL_ID = 200
MAX_ADDRESS = 500
MAX_KEY = 4000
# Of what a provider said about an error.
MAX_REASON = 400
MAX_MODELS = 2000
LIST_SECONDS = 20
PROBE_SECONDS = 90
# A model that thinks first spends some of these on that.
PROBE_TOKENS = 1000
# How an answer in JSON is asked for, the strictest first: with the schema, as any JSON object, or only in the prompt.
FORMATS = ["schema", "json", "text"]
CAPABILITIES = ["yes", "no", "unknown"]
NO_TOOLS = "this model does not accept tool calls on the chat-completions route; choose another model"

# What the SDK would print to stderr can hold local paths and text the model chose.
logging.getLogger("anthropic").addHandler(logging.NullHandler())


class Provider(NamedTuple):
    id: str
    label: str
    # Without one the user supplies it.
    address: str = ""
    example: str = ""
    variable: str = OWN_VARIABLE
    # The headers with the key.
    headers: tuple[tuple[str, str], ...] = (("Authorization", "Bearer {}"),)
    needs_key: bool = True
    # The name of the token limit.
    limit: str = "max_tokens"
    # Whether the models can be asked for, and else why not.
    lists_models: bool = True
    no_list: str = ""
    model_label: str = "Model"
    efforts: list[str] = CHAT_EFFORTS
    default_model: str = ""
    suggestions: tuple[str, ...] = ()
    note: str = ""


# Section numbers are those of the fact sheet of 2026-12-31, read from the documentation of the providers. Nothing in it was
# tried. What it does not state has the plain OpenAI form here, marked "assumed". No entry says what a model supports: only
# the test of a connection does.
PROVIDERS = {
    provider.id: provider
    for provider in [
        # Section 3a. The SDK knows the address and the headers.
        Provider("anthropic", "Claude (Anthropic)", variable="ANTHROPIC_API_KEY", efforts=EFFORTS, default_model=DEFAULT_MODEL, suggestions=(DEFAULT_MODEL, "claude-opus-5-6", "claude-fable-5-2", "claude-haiku-5-5")),
        # Section 1: address, header, variable, token limit, list.
        Provider(
            "openai", "GPT (OpenAI)", "https://api.openai.com/v1", variable="OPENAI_API_KEY", limit="max_completion_tokens",
            note="The newest models of OpenAI may need an API that OpenAunt does not speak yet: they refuse tools here. Others accept tools only with the reasoning effort \"none\". Test the connection to see.",
        ),
        # Section 2: address, header, variable, list, and the terms for unpaid use. The token limit is assumed.
        Provider(
            "gemini", "Gemini (Google)", "https://generativelanguage.googleapis.com/v1beta/openai", variable="GEMINI_API_KEY",
            note="The terms of Google for unpaid use say that content is used to improve its products and that people may read it. Check them before you send private code.",
        ),
        # Section 4: address, header, variable, token limit, list.
        Provider("openrouter", "OpenRouter", "https://openrouter.ai/api/v1", variable="OPENROUTER_API_KEY", note="OpenRouter passes requests on to other providers, each with terms of its own."),
        # Section 5: address, header, variable, token limit, no list of deployments.
        Provider(
            "azure", "Azure AI Foundry", example="https://<resource>.openai.azure.com/openai/v1", variable="AZURE_OPENAI_API_KEY", headers=(("api-key", "{}"),), limit="max_completion_tokens",
            lists_models=False, no_list="Azure does not list deployments at this address, so type the name of yours.", model_label="Deployment name",
            note="The newest models of OpenAI may need an API that OpenAunt does not speak yet: they refuse tools here. Claude models on Azure do not work here either.",
        ),
        # From the documentation and the source of Ollama 0.40.26. The address is that of its OpenAI-compatible API, of which only the list of models is used: see OllamaLlm.
        Provider(
            "ollama", "Ollama", "http://127.0.0.1:11434/v1", variable="OLLAMA_API_KEY", needs_key=False,
            note="The model has to be downloaded and has to support tools. The default context window of Ollama is often too small for a review: set OLLAMA_CONTEXT_LENGTH to 64000 or more and restart Ollama. "
            "A request that does not fit is refused, not cut. A model whose name ends in \"cloud\" does not run on this computer: Ollama sends the code to ollama.com.",
        ),
        # Section 6: header, variable, list. The token limit is assumed.
        Provider("litellm", "LiteLLM proxy", example="http://127.0.0.1:4000/v1", variable="LITELLM_API_KEY", needs_key=False, note="The proxy decides where your code goes next."),
        # From the documentation of /v2: address, both headers, token limit, tools, list. /v1 is the legacy path, with fewer models.
        Provider(
            "sarvam", "Sarvam", "https://api.sarvam.ai/v2", variable="SARVAM_API_KEY", headers=(("Authorization", "Bearer {}"), ("api-subscription-key", "{}")),
            note="These settings follow the documentation of Sarvam for /v2. Only models that Sarvam marks as supporting tools can do the review.",
        ),
        # All of it is assumed.
        Provider("custom", "Another OpenAI-compatible endpoint", example="https://llm.example.com/v1", needs_key=False),
    ]
}

# git and the programs it starts must not get these. Those that a user names are added.
KEY_VARIABLES = {name for provider in PROVIDERS.values() for name in legacy.variable_names(provider.variable)}


class LlmError(RuntimeError):
    """A request that failed. The text never has the key, and what a provider said only as clean() leaves it."""

    # Whether it can help to send it again, and after how many seconds, if the provider said that.
    may_pass = False
    wait: float | None = None
    # Whether it failed before anything was sent.
    nothing_sent = False


class BadCredentials(LlmError):
    """No key, or one that was rejected. Its text starts like that of review.describe() for Claude."""


class NoCredentials(BadCredentials):
    nothing_sent = True


class UnknownModel(LlmError):
    pass


class RateLimited(LlmError):
    may_pass = True


class ToolsRejected(LlmError):
    pass


class SchemaRejected(LlmError):
    pass


class Unreachable(LlmError):
    may_pass = True


class ProviderFailed(LlmError):
    """A failure on the side of the provider."""

    may_pass = True


class Refused(LlmError):
    """Any other refusal."""


class ContextFull(LlmError):
    """The prompt, or the prompt with the answer, is longer than the context window of a model of Ollama."""


class Malformed(LlmError, ValueError):
    """An answer that is not in its format, or not what the schema asks for."""


class ToolCall(NamedTuple):
    id: str
    name: str
    # None when the model wrote something else than a JSON object.
    arguments: dict | None


class Answer(NamedTuple):
    text: str
    calls: list[ToolCall]
    # end_turn, tool_use, max_tokens or refusal. Others are as the provider has them.
    stop: str
    input_tokens: int
    output_tokens: int
    request_id: str | None = None
    # The message as it arrived, to send back.
    raw: Any = None
    # The model had ended with something else than the result, and was asked again.
    second_try: bool = False


class Counting(NamedTuple):
    """For a feature that counts its requests. A request that failed in a way that may pass is sent again, once, and counted first."""

    # Raises when there may be no more. It is called before every request but the first.
    next_request: Callable[[], None]
    # The seconds before a request is sent again when the provider does not say, and the most it may say.
    wait: float
    longest: float


def parse_float(text: str) -> float | int:
    # The model may write a line number as 4.0.
    number = float(text)
    return int(number) if number.is_integer() else number


def retry_wait(headers: Mapping[str, str]) -> float | None:
    """The seconds to wait that an answer states. None also for a date."""
    for name, unit in (("retry-after-ms", 1000), ("retry-after", 1)):
        try:
            return float(headers.get(name, "")) / unit
        except ValueError:
            continue
    return None


def clean(text: Any, key: str | None = None) -> str:
    """What a provider said, on one line, without the key, other secrets and characters that change how it is shown."""
    text = str(text or "")
    if key:
        text = text.replace(key, "[key]")
    text = re.sub("[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]+", " ", redact_secrets(text))
    text = re.sub("[\u200b-\u200f\u202a-\u202e\u2060-\u2069\u061c\ufeff]", "", text).strip()
    return text if len(text) <= MAX_REASON else f"{text[:MAX_REASON]}…"


# What the user chose


def is_loopback(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def check_address(text: Any) -> str:
    """A base address without a slash at its end. Raises ValueError."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("the base address is missing")
    text = text.strip()
    if len(text) > MAX_ADDRESS or not re.fullmatch(r"[A-Za-z0-9._~:/\[\]@!$&'()*+,;=%?#-]+", text):
        raise ValueError(f"the base address must be a URL of at most {MAX_ADDRESS} characters, without spaces or placeholders")
    try:
        parts = urlsplit(text)
        # Reading it checks it.
        parts.port
    except ValueError:
        raise ValueError("the base address is not a valid URL") from None
    if "@" in parts.netloc:
        raise ValueError("the base address must not have a user name, a password or a key in it")
    if "?" in text or "#" in text:
        raise ValueError("the base address must not have a query or a fragment")
    if not parts.hostname or parts.scheme not in ("https", "http"):
        raise ValueError("the base address must start with https:// and name a host")
    if parts.scheme == "http" and not is_loopback(parts.hostname):
        raise ValueError("the base address must start with https://; http:// is only for this computer, such as http://127.0.0.1:4000/v1")
    return f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}"


def check_model(text: Any) -> str:
    """The id as it was typed, without spaces around it. Raises ValueError."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("the model is missing")
    if not re.fullmatch(rf"[!-~]{{1,{MAX_MODEL_ID}}}", text.strip()):
        raise ValueError(f"the id of a model has at most {MAX_MODEL_ID} letters, digits and signs, and no spaces")
    return text.strip()


def check_key(text: Any) -> str:
    """Raises ValueError, without the key."""
    if not isinstance(text, str) or not re.fullmatch(rf"[!-~]{{1,{MAX_KEY}}}", text.strip()):
        raise ValueError("a key has only letters, digits and signs, on one line")
    return text.strip()


def _one_of(name: str, value: Any, allowed: list[str]) -> None:
    if value not in allowed:
        raise ValueError(f"{name} must be one of {', '.join(allowed)}")


@dataclass(frozen=True)
class Connection:
    """A provider with everything that a request needs."""

    provider: Provider
    model: str
    # Empty for the default of the provider.
    effort: str = ""
    # Empty for Claude where the SDK decides.
    address: str = ""
    variable: str = ""
    key: str | None = field(default=None, repr=False)
    # What the test of the connection found.
    tools: str = "unknown"
    schema: str = "unknown"
    format: str = FORMATS[0]

    @property
    def host(self) -> str:
        try:
            parts = urlsplit(self.address or os.environ.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com")
            return clean(parts.netloc.rpartition("@")[2])
        except ValueError:
            return "an address that is not valid"

    @property
    def place(self) -> str:
        """For notices about what is sent."""
        # Ollama passes these on by itself.
        cloud = " (a cloud model, which runs at ollama.com)" if self.provider.id == "ollama" and re.search("[:-]cloud$", self.model) else ""
        return f"{self.provider.label} at {self.host}{cloud}"

    @property
    def how_to_sign_in(self) -> str:
        more = ', or run "ant auth login"' if self.provider.id == "anthropic" else ""
        return f"set {self.variable} to a key and start again{more}, or, in the dashboard, use a key for this session on the Profile page"

    def has_credentials(self) -> bool:
        """Whether there is a key, or for Claude a saved sign-in. Loads the SDK for that. Raises its errors."""
        if self.key or self.provider.id != "anthropic":
            return bool(self.key) or not self.provider.needs_key
        with self.open() as llm:
            return llm.has_credentials()

    def open(self, on_request: Callable[[], None] | None = None, transport: Any = None) -> Any:
        """A client, which can be used in a with statement. `on_request` is called for each request to a model. In tests `transport`, one of httpx, replaces the network for Claude."""
        if self.provider.id != "anthropic":
            from .chat import ChatLlm, OllamaLlm

            return (OllamaLlm if self.provider.id == "ollama" else ChatLlm)(self, on_request)
        import anthropic

        def count(request: Any) -> None:
            # Those that renew a sign-in are not counted.
            if on_request and request.url.path.endswith("/messages"):
                on_request()

        given = {name: value for name, value in {"api_key": self.key, "base_url": self.address}.items() if value}
        way = {"transport": transport} if transport else {}
        # httpx would send the header with the key on to another host.
        return AnthropicLlm(anthropic.Anthropic(http_client=anthropic.DefaultHttpxClient(follow_redirects=False, event_hooks={"request": [count]}, **way), **given))


def connect(
    provider: Any = "anthropic", model: Any = "", effort: Any = "", address: Any = "", variable: Any = "", key: str | None = None, *, env: Mapping[str, str] | None = None, **tested: str
) -> Connection:
    """The connection for what the user chose, all of it checked. Raises ValueError. The key is `key` or else that in the environment."""
    if not isinstance(provider, str) or provider not in PROVIDERS:
        raise ValueError(f"the provider must be one of {', '.join(PROVIDERS)}")
    chosen = PROVIDERS[provider]
    if effort:
        _one_of("the effort", effort, chosen.efforts)
    if variable:
        # A choice for Sarvam that was saved earlier can name one.
        if chosen.variable != OWN_VARIABLE and provider != "sarvam":
            raise ValueError(f"the variable of the key for {chosen.label} is always {chosen.variable}")
        if not isinstance(variable, str) or not re.fullmatch("[A-Za-z_][A-Za-z0-9_]{0,99}", variable):
            raise ValueError("the name of an environment variable has only letters, digits and _")
    variable = variable or chosen.variable
    KEY_VARIABLES.update(legacy.variable_names(variable))
    if address or not (chosen.address or provider == "anthropic"):
        address = check_address(address)
    # For Claude the SDK reads the environment itself.
    found = None if provider == "anthropic" else (legacy.variable(variable, env) or "").strip()
    # What users of Sarvam were told to set before it had a variable of its own.
    if provider == "sarvam" and not found:
        found = (legacy.variable(OWN_VARIABLE, env) or "").strip()
    try:
        key = check_key(key or found) if key or found else None
    except ValueError:
        raise ValueError(f"{variable} is not a key: it has a line break, a space or another character that a key cannot have") from None
    return Connection(chosen, check_model(model or chosen.default_model), effort or (DEFAULT_EFFORT if provider == "anthropic" else ""), address or chosen.address, variable, key, **tested)


# Errors


def context_full(connection: Connection, what: str) -> ContextFull:
    return ContextFull(
        f"{what} longer than the context window that Ollama gives the model {connection.model}, so there is no result for this part. Nothing was cut off without saying so. "
        "Set OLLAMA_CONTEXT_LENGTH to a larger number, such as 64000, and restart Ollama. That needs more memory"
    )


def failure(connection: Connection, status: int, error: Any, headers: Mapping[str, str]) -> LlmError:
    """The error for an answer that is none. `error` is what the provider has in it about that."""
    error = error if isinstance(error, dict) else {"message": error if isinstance(error, str) else ""}
    said = clean(error.get("message"), connection.key)
    words = " ".join(str(error.get(name) or "") for name in ("message", "code", "type", "param"))
    where = connection.place

    def has(pattern: str) -> bool:
        return re.search(pattern, words, re.I) is not None

    reason = f": {said}" if said else ""
    # Before the status: it differs between the versions of Ollama.
    if connection.provider.id == "ollama" and has(r"context (length|size|window)"):
        return context_full(connection, "The request is")
    if status == 401 or (status in (400, 403) and has(r"api[ _-]?key") and has("invalid|not valid|incorrect|expired|missing")):
        return BadCredentials(f"Not signed in to {where}: the key was rejected. To sign in, {connection.how_to_sign_in}.")
    if status == 429:
        err = RateLimited(f"{where} accepts no more requests for now (429){reason}")
        err.wait = retry_wait(headers)
        if err.wait is not None:
            err.args = (f"{err}. It asks to wait {err.wait:g} seconds",)
        # Waiting does not fill up an account.
        err.may_pass = not has("insufficient_quota|credit|billing")
        return err
    if status in (408, 409) or status >= 500:
        err = ProviderFailed(f"{where} failed ({status}){reason}")
        err.wait = retry_wait(headers)
        return err
    if 300 <= status < 400:
        return Refused(f"{where} answered with a redirect ({status}), which is not followed. Check the base address")
    # The schema first: a refusal of it can also name the tools.
    if has(r"response[_ ]?format|json[_ ]?schema|json[_ ]?object|json mode|structured[_ ]output|response[_ ]?schema"):
        return SchemaRejected(f"the model {connection.model} of {where} does not accept this format of the answer ({status}){reason}")
    if has(r"\btools?\b|tool_|function[_ ]call|functions?\b"):
        return ToolsRejected(f"{NO_TOOLS.capitalize()}. {where} said ({status}){reason or ' nothing more'}")
    if status == 404 or has(r"model_not_found|model.{0,80}(not exist|not found|unknown)|(not a valid|invalid|unknown) model"):
        return UnknownModel(f"{where} does not know the model {connection.model}, or the address is wrong ({status}){reason}")
    return Refused(f"{where} refused the request ({status}){reason}")


def explain(err: BaseException, connection: Connection) -> LlmError:
    """An error of the SDK as one of those here. One that is neither is raised."""
    if isinstance(err, LlmError):
        return err
    import anthropic

    if isinstance(err, (anthropic.CredentialsError, anthropic.WorkloadIdentityError)):
        return NoCredentials(f"Not signed in to {connection.place}: there is no key, or the saved sign-in has ended. To sign in, {connection.how_to_sign_in}.")
    if isinstance(err, anthropic.APIStatusError):
        return failure(connection, err.status_code, {"message": err.api_message or "", "type": err.type}, err.response.headers)
    if isinstance(err, anthropic.APIConnectionError):
        return Unreachable(f"{connection.place} could not be reached")
    if isinstance(err, anthropic.AnthropicError):
        return Malformed(f"{connection.place} gave an answer that could not be read")
    raise err


# Claude


def _keep_bodies_out_of_logs() -> None:
    """At the DEBUG level, which ANTHROPIC_LOG=debug asks for, the SDK logs whole requests: the diff, and any secret in it.

    The HTTP library logs the address, which can hold a password, from the INFO level on.
    """
    floors = {"anthropic": logging.INFO, **dict.fromkeys(["httpx", "httpx2", "httpcore", "httpcore2"], logging.WARNING)}
    # Also the child loggers that already exist: a level set on one overrides its parent's. The parents come first.
    for name in [*floors, *list(logging.Logger.manager.loggerDict)]:
        floor = floors.get(name.partition(".")[0])
        if floor is None:
            continue
        logger = logging.getLogger(name)
        if logger.getEffectiveLevel() < floor:
            logger.setLevel(floor)


def _sdk_tool(tool: dict) -> Any:
    from anthropic import beta_tool
    from anthropic.lib.tools import ToolError

    def call(**args: Any) -> str:
        try:
            return redact_for_model(tool["run"](args))
        except Exception as err:
            # The SDK prints a traceback for any other exception, and sends the model its repr().
            raise ToolError(redact_for_model(f"Error: {err}")) from None

    return beta_tool(call, name=tool["name"], description=tool["description"], input_schema=tool["input_schema"])


def _wait_before_retry(response: Any, counting: Counting, *, renewable: bool) -> float | None:
    """The seconds to wait before a request that got this response is sent again, or None if it is not to be."""
    status, again = response.status_code, response.headers.get("x-should-retry")
    if status == 401:
        # The SDK has dropped the rejected token of a saved login, and renews it for the next request.
        return 0 if renewable else None
    if again == "false" or not (again == "true" or status in (408, 409, 429) or status >= 500):
        return None
    try:
        wait = float(response.headers.get("retry-after", counting.wait))
    except ValueError:
        # It can be a date.
        wait = counting.wait
    return wait if 0 <= wait <= counting.longest else None


def _counted_retry(counting: Counting, *, renewable: bool) -> Callable[[Any, Callable], Any]:
    """Middleware for the SDK that sends a request again, once, after a failure that may pass, and counts it first."""
    import anthropic

    def send(request: Any, call_next: Callable) -> Any:
        try:
            response = call_next(request)
        except anthropic.APIConnectionError:
            wait = counting.wait
        else:
            wait = None if response.http_response.is_success else _wait_before_retry(response.http_response, counting, renewable=renewable)
            if wait is None:
                return response
            response.http_response.close()
        counting.next_request()
        time.sleep(wait)
        return call_next(request)

    return send


class AnthropicLlm:
    """Claude, through the SDK. The loop over the tools is that of the SDK."""

    def __init__(self, client: Any):
        # Here, because the import of the SDK itself sets the level that ANTHROPIC_LOG asks for.
        _keep_bodies_out_of_logs()
        warnings.filterwarnings("ignore", message="Tool ", category=UserWarning)
        self.client = client

    def __enter__(self) -> "AnthropicLlm":
        return self

    def __exit__(self, *_: Any) -> None:
        self.client.close()

    def has_credentials(self) -> bool:
        return not (self.client.api_key is None and self.client.auth_token is None and self.client.credentials is None)

    def send(self, *, tools: list[dict] = (), counting: Counting | None = None, **request: Any) -> Answer:
        named = {"tools": [{key: tool[key] for key in ("name", "description", "input_schema")} for tool in tools]} if tools else {}
        with self._credentials_checked():
            return self._answer(self._counted(counting).beta.messages.create(**self._arguments(**request), **named))

    def converse(self, *, tools: list[dict], max_turns: int | None = None, counting: Counting | None = None, on_answer: Callable[[Answer], None] = lambda answer: None, **request: Any) -> Answer:
        """Without `counting` the retries of the SDK stay on, and only the last answer is seen."""
        turns = {} if max_turns is None else {"max_iterations": max_turns}
        # Keep no conversation on the server; a server-held thread can also skip the fallback.
        runner = (self._counted(counting) if counting else self.client).beta.messages.tool_runner(**self._arguments(**request), thread=False, tools=[_sdk_tool(tool) for tool in tools], **turns)
        with self._credentials_checked():
            if not counting:
                return self._answer(runner.until_done())
            with closing(runner):
                for message in runner:
                    answer = self._answer(message)
                    on_answer(answer)
                    # The stop reasons after which the runner would make another call. It makes none that is not counted.
                    if answer.stop not in ("tool_use", "pause_turn", "compaction"):
                        break
                    counting.next_request()
        return answer

    def parse(self, answer: Answer, schema: dict) -> Any:
        """The API enforces the schema."""
        return json.loads(answer.text, parse_float=parse_float)

    def models(self) -> list[str]:
        with self._credentials_checked():
            return [model.id for model in self.client.with_options(max_retries=0, timeout=LIST_SECONDS).models.list(limit=1000).data]

    def _counted(self, counting: Counting | None) -> Any:
        # The SDK would send a request up to three times, uncounted. The client that was given keeps its retries.
        client = self.client.with_options(max_retries=0)
        return client.with_middleware(_counted_retry(counting, renewable=self.client.credentials is not None)) if counting else client

    def _arguments(self, *, model: str, system: str, messages: list[dict], schema: dict, max_tokens: int, effort: str) -> dict:
        import anthropic

        # Code about security can trip a safety decline; let the API retry on a fallback model. Claude Haiku has no
        # server-side fallback, so leave it out there.
        fallback = {} if "haiku" in model else {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
        return {
            "model": model,
            "max_tokens": max_tokens,
            # The SDK's own default. When it is left out, the SDK refuses max_tokens over 8192 for some older models.
            "timeout": anthropic.DEFAULT_TIMEOUT,
            "system": redact_for_model(system),
            "messages": model_messages(messages),
            "output_config": {"effort": effort, "format": {"type": "json_schema", "schema": anthropic.transform_schema(schema)}},
            **fallback,
        }

    def _answer(self, message: Any) -> Answer:
        # The stand-ins for the runner in the tests have no usage.
        usage = getattr(message, "usage", None)
        return Answer(
            "".join(block.text for block in message.content if block.type == "text"),
            [ToolCall(block.id, block.name, block.input) for block in message.content if block.type == "tool_use"],
            message.stop_reason,
            usage.input_tokens if usage else 0,
            usage.output_tokens if usage else 0,
            getattr(message, "_request_id", None),
            message,
        )

    @contextmanager
    def _credentials_checked(self) -> Any:
        try:
            yield
        except TypeError as err:
            # How the SDK reports that there are no credentials at all. It sent nothing.
            if self.has_credentials():
                raise
            import anthropic

            missing = anthropic.CredentialsError(str(err))
            missing.nothing_sent = True
            raise missing from err


def as_llm(client: Any = None) -> Any:
    """What the features are given as their client: one of Connection.open(), one of the SDK, or None for the SDK with what it finds in the environment."""
    if hasattr(client, "converse"):
        return client
    if client is None:
        # Here, not at the top: it takes over a second.
        import anthropic

        client = anthropic.Anthropic()
        # As in Connection.open().
        client._client.follow_redirects = False
    return AnthropicLlm(client)


# The test of a connection


PROBE_TOOL = {
    "name": "ready",
    "description": "Report that the connection works.",
    "input_schema": {"type": "object", "properties": {"word": {"type": "string"}}, "required": ["word"], "additionalProperties": False},
}
PROBE_SCHEMA = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"], "additionalProperties": False}


def probe(connection: Connection) -> dict:
    """Send one small request with a tool and a schema, and say what came of it.

    Returns {reached, tools, schema, format, error, inputTokens, outputTokens}. Only a call of the tool shows that a model
    accepts tools, because some providers leave out what a model does not support without saying so. `format` is the one to
    use from now on: when this one was refused, the next one in FORMATS.
    """
    found = {"reached": False, "tools": "unknown", "schema": connection.schema, "format": connection.format, "error": None, "inputTokens": 0, "outputTokens": 0}
    try:
        with connection.open() as llm:
            answer = llm.send(
                model=connection.model,
                system="You test a connection.",
                messages=[{"role": "user", "content": 'Call the tool "ready" once, with the word "ok".'}],
                tools=[PROBE_TOOL],
                schema=PROBE_SCHEMA,
                max_tokens=PROBE_TOKENS,
                effort=connection.effort,
            )
            found.update(reached=True, inputTokens=answer.input_tokens, outputTokens=answer.output_tokens)
            if answer.calls:
                found["tools"] = "yes"
            # It was accepted. Whether the model keeps to it, only an answer shows. Ollama did not get it: see OllamaLlm.
            schema = "unknown" if connection.provider.id == "ollama" else "yes" if connection.format == FORMATS[0] else "no"
            if answer.stop == "end_turn":
                try:
                    llm.parse(answer, PROBE_SCHEMA)
                except ValueError:
                    schema = "no"
            found["schema"] = schema
    except Exception as err:
        err = explain(err, connection)
        found.update(error=str(err), reached=not isinstance(err, Unreachable) and not err.nothing_sent)
        if isinstance(err, ToolsRejected):
            found["tools"] = "no"
        if isinstance(err, SchemaRejected):
            found.update(schema="no", format=FORMATS[min(FORMATS.index(connection.format) + 1, len(FORMATS) - 1)])
    return found


def list_models(connection: Connection) -> list[str]:
    """The ids that the provider lists, without those that check_model() refuses. Raises LlmError."""
    if not connection.provider.lists_models:
        raise Refused(connection.provider.no_list)
    try:
        with connection.open() as llm:
            ids = llm.models()
    except Exception as err:
        raise explain(err, connection) from None
    return sorted({id for id in ids if isinstance(id, str) and re.fullmatch(rf"[!-~]{{1,{MAX_MODEL_ID}}}", id)})[:MAX_MODELS]
