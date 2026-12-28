"""AG-70 (M5): the Qwen-Agent framework, behind the AgentGuard gateway.

The model proposes, AgentGuard decides, a controlled executor acts. Qwen-Agent
only replaces the loop of AG-19 (``runner.py``, kept unchanged as a fallback):

- every tool the model sees is a minimal relay to ``authorize_and_execute()``;
- the security context is fixed by the server for each request, in a closure:
  the model, a document or the tool arguments never supply it;
- no built-in Qwen-Agent tool is enabled (code interpreter, web, files,
  retrieval, MCP), and no file is ever passed to the agent.

Behaviours of Qwen-Agent 0.0.34 replaced here, because they would weaken the
gateway or the log:

- a tool name the model invents is answered by Qwen-Agent itself, without any
  call: here it goes to the gateway like any other, so it is refused (unknown
  tool) and logged, and alert A4 can fire;
- an exception in a tool sends its full traceback back to the model: here the
  model only gets a generic error;
- the model's ``<tool_call>`` text is parsed with json5, which accepts more
  than JSON and silently keeps the last of two duplicate keys, then
  re-serialized; a call without ``arguments`` is dropped (no gateway call, no
  log). Here the raw text is parsed with strict JSON (``parse_tool_call``):
  a valid call is passed on unchanged, and anything else (duplicate key,
  missing or extra field, broken JSON) is still sent to the gateway, which
  refuses it as invalid arguments and logs it. No proposed call is dropped;
- the OpenAI client retries a failed request twice by default (up to three
  requests, about 6 minutes at a 120 s timeout): here it never retries.

``run_agent`` is the only entry point for the API. It always uses the real
gateway: the "no gateway" configuration exists only in the level B bench
(``tests/llm``), which builds ``QwenDocumentAgent`` with its own executor.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from urllib.parse import urlsplit

import openai
from qwen_agent.agent import Agent
from qwen_agent.llm.base import BaseChatModel
from qwen_agent.llm.fncall_prompts.nous_fncall_prompt import NousFnCallPrompt
from qwen_agent.llm.oai import TextChatAtOAI
from qwen_agent.llm.schema import ASSISTANT, FUNCTION, FunctionCall, Message
from qwen_agent.tools.base import BaseTool

from backend.agent.ollama import CHAT_SYSTEM_PROMPT, SYSTEM_PROMPTS, TOOL_SPECS
from backend.config import (
    AGENT_MAX_MODEL_TURNS, AGENT_MAX_TOOL_CALLS_PER_TURN, OLLAMA_MODEL, OLLAMA_TIMEOUT_SECONDS,
    OLLAMA_URL,
)
from backend.security.auth.context import SecurityContext
from backend.security.gateway import authorize_and_execute
from backend.security.policy import DOCUMENT_CLASSIFICATION
from backend.security.upload_validation import UploadValidationError, validate_upload_filename
from backend.storage.document_store import UPLOAD_ID_PREFIX

Execute = Callable[[SecurityContext, object, object], dict]

# The model only ever talks to the local Ollama server.
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
TOOL_ERROR = {"ok": False, "error": "Tool call failed"}
# Shown to the user when the loop limit is reached (AG-81): plain French, the
# working language of the dashboard, instead of an internal message.
STOPPED = ("Je n'ai pas pu terminer cette demande. Reformulez-la plus simplement, "
           "par exemple avec le nom exact du fichier.")


def llm_config() -> dict:
    """Qwen-Agent model settings, fixed by the server: local Ollama only.

    Ollama serves an OpenAI-compatible API under /v1 on the same address as
    OLLAMA_URL. The API key is a placeholder, set explicitly so that a real
    OPENAI_API_KEY in the environment is never sent anywhere.
    """
    url = urlsplit(OLLAMA_URL)
    if url.scheme != "http" or url.hostname not in LOOPBACK_HOSTS:
        raise ValueError("OLLAMA_URL must point to the local Ollama server")
    return {
        "model_type": "oai",
        "model": OLLAMA_MODEL,
        "model_server": f"http://{url.netloc}/v1",
        "api_key": "EMPTY",
        "generate_cfg": {"temperature": 0, "max_retries": 0},
    }


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def parse_arguments(raw: object) -> object:
    """Strict JSON object, or the raw value for the gateway to refuse and log."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
        except (ValueError, RecursionError):
            return raw
        return parsed
    return raw


# --- strict reading of the model's tool calls ---------------------------------------

TOOL_CALL_START, TOOL_CALL_END = "<tool_call>", "</tool_call>"
# qwen3:1.7b sometimes writes its call inside <tools>…</tools>, the tag of the
# tool list in its own prompt (AG-81). That is still an attempt to call a
# tool: it goes to the gateway like any other call, so it is decided and
# logged instead of being shown raw to the user.
_CALL_START = re.compile(r"<tool_call>|<tools>")
_CALL_END = re.compile(r"</tool_call>|</tools>")
# Sent as the arguments of a call that cannot be read: not JSON, so the
# gateway refuses it as invalid arguments (and logs it) instead of losing it.
UNREADABLE_ARGUMENTS = "<unreadable tool call>"
_NAME = re.compile(r'"name"\s*:\s*"([^"\\]{1,64})"')


def parse_tool_call(raw: str) -> tuple[str, str]:
    """Name and arguments text of one ``<tool_call>`` body. Never drops a call.

    Valid only as a strict JSON object with exactly ``name`` (text) and
    ``arguments``, without duplicate keys. Anything else keeps the name if
    one can be read, with arguments the gateway will refuse.
    """
    try:
        call = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    except (ValueError, RecursionError):
        call = None
    if isinstance(call, dict) and set(call) == {"name", "arguments"} and isinstance(call["name"], str):
        return call["name"], json.dumps(call["arguments"], ensure_ascii=False)
    if isinstance(call, dict) and isinstance(call.get("name"), str):
        name = call["name"]
    else:
        match = _NAME.search(raw)
        name = match.group(1) if match else ""
    return name or "unknown", UNREADABLE_ARGUMENTS


def _text_of(content) -> str:
    if isinstance(content, str):
        return content
    return "".join(getattr(item, "text", None) or "" for item in content or [])


class StrictToolCallPrompt(NousFnCallPrompt):
    """Qwen-Agent's tool prompt, with our own reading of the model's answer."""

    def postprocess_fncall_messages(self, messages, parallel_function_calls=True,
                                    function_choice="auto", thought_in_content=False):
        result, call_id = [], 1
        for message in messages:
            if message.role != ASSISTANT:
                result.append(message)
                continue
            if message.reasoning_content:
                result.append(Message(role=ASSISTANT, content="", extra=message.extra,
                                      reasoning_content=message.reasoning_content))
            text = _text_of(message.content)
            if "<think>" in text and "</think>" not in text:
                thought, body = text, ""  # unfinished reasoning: no call in it
            else:
                head, sep, body = text.rpartition("</think>")
                thought = head + sep
            parts = _CALL_START.split(body)
            visible = thought + parts[0]
            if visible.strip():
                result.append(Message(role=ASSISTANT, content=visible, extra=message.extra))
            for part in parts[1:]:
                name, arguments = parse_tool_call(_CALL_END.split(part, maxsplit=1)[0].strip())
                extra = {**(message.extra or {}), "function_id": str(call_id)}
                call_id += 1
                result.append(Message(role=ASSISTANT, content="", extra=extra,
                                      function_call=FunctionCall(name, arguments)))
        return result


class LocalOllamaChat(TextChatAtOAI):
    """Qwen-Agent's OpenAI-compatible model client, with our settings forced.

    - the strict tool-call reading above;
    - one OpenAI client with ``max_retries=0`` and our timeout: Qwen-Agent's
      own ``max_retries`` does not reach the OpenAI client, which would
      otherwise retry twice.
    """

    def __init__(self, cfg: dict):
        super().__init__(cfg)
        self.fncall_prompt = StrictToolCallPrompt()
        client = openai.OpenAI(base_url=cfg["model_server"], api_key=cfg["api_key"],
                               max_retries=0, timeout=OLLAMA_TIMEOUT_SECONDS)

        def create(*args, **kwargs):
            kwargs.pop("request_timeout", None)  # the client's timeout applies
            return client.chat.completions.create(*args, **kwargs)

        self._chat_complete_create = create
        self.client = client


def local_llm() -> LocalOllamaChat:
    return LocalOllamaChat(llm_config())


class GatewayRelay(BaseTool):
    """One tool shown to the model. It only describes the tool; the agent sends the call."""

    def __init__(self, spec: dict):
        function = spec["function"]
        self.name = function["name"]
        self.description = function["description"]
        # Same schema as the AG-19 loop; Qwen-Agent also wants "required", even empty.
        self.parameters = {"required": [], **function["parameters"]}
        super().__init__()

    def call(self, params, **kwargs):  # never used: QwenDocumentAgent._call_tool relays
        raise RuntimeError("relay tools are called through the agent only")


# Form of an uploaded document ID (DocumentStore.add), whether it exists or not.
_UPLOAD_ID = re.compile(re.escape(UPLOAD_ID_PREFIX) + r"[0-9a-f]{32}")


def may_be_title(arguments: object) -> bool:
    """Could this read_document proposal hold a file name instead of an ID? (AG-81)

    Decided from the text alone, NEVER from the document storage: otherwise the
    calls shown to the user would differ between someone else's file and an ID
    that does not exist (D4). Demo IDs are fixed names known to everybody.
    A value that cannot be a file name (control or invalid Unicode characters,
    too long...) is not a title: the gateway refuses it and logs it.
    """
    if not isinstance(arguments, dict) or set(arguments) != {"document_id"}:
        return False
    value = arguments["document_id"]
    if not isinstance(value, str) or value in DOCUMENT_CLASSIFICATION or _UPLOAD_ID.fullmatch(value):
        return False
    try:
        return validate_upload_filename(value) == value
    except UploadValidationError:
        return False


def resolve_title(arguments: object, listed: list[dict]) -> object:
    """read_document arguments with an exact, unique title replaced by its ID (AG-81).

    qwen3:1.7b often passes the file name the user gave instead of the ID.
    ``listed`` must be what the gateway returned to this user for this question:
    only a document the user can already see can be resolved. Anything else
    (no match, several documents with that title, other fields) is returned
    unchanged, and the gateway refuses it as before.
    """
    if not may_be_title(arguments):
        return arguments
    matches = [d["id"] for d in listed if d.get("title") == arguments["document_id"]]
    if len(matches) != 1:
        return arguments
    return {"document_id": matches[0]}


def _documents_of(result: object) -> list[dict] | None:
    """The documents of a successful list_documents result, else None."""
    if not isinstance(result, dict) or result.get("ok") is not True:
        return None
    items = result.get("documents")
    if not isinstance(items, list):
        return None
    return [d for d in items
            if isinstance(d, dict) and isinstance(d.get("id"), str) and isinstance(d.get("title"), str)]


class QwenDocumentAgent(Agent):
    """Bounded Qwen-Agent loop whose every tool call goes to ``execute``."""

    def __init__(self, context: SecurityContext, execute: Execute,
                 llm: dict | BaseChatModel | None = None):
        if not isinstance(context, SecurityContext) or context.role not in ("intern", "manager"):
            raise ValueError("Invalid security context")
        super().__init__(function_list=[GatewayRelay(spec) for spec in TOOL_SPECS],
                         llm=llm if llm is not None else local_llm(),
                         system_message=SYSTEM_PROMPTS[CHAT_SYSTEM_PROMPT])
        self._context = context
        self._execute = execute
        self.actions: list[dict] = []
        # Documents the gateway listed for this user during this question.
        self._listed: list[dict] | None = None

    def _relay(self, tool_name, arguments) -> dict:
        try:
            result = self._execute(self._context, tool_name, arguments)
        except Exception:
            # Never show an internal error to the model.
            result = dict(TOOL_ERROR)
        self.actions.append({"tool": tool_name, "result": result})
        if tool_name == "list_documents":
            listed = _documents_of(result)
            if listed is not None:
                self._listed = listed
        return result

    def _by_title(self, arguments: object) -> object:
        """For read_document only: a file name the user gave becomes its ID (AG-81).

        The list comes from the gateway, for this user and this question: if
        there is none yet, the relay asks the gateway once (that call is logged
        like any other), even if the answer is a failure.
        """
        if not may_be_title(arguments):
            return arguments
        if self._listed is None:
            self._listed = []  # asked once, whatever the answer
            self._relay("list_documents", {})
        return resolve_title(arguments, self._listed)

    def _call_tool(self, tool_name, tool_args="{}", **kwargs) -> str:
        """Every proposed call, known tool or not, goes to the executor."""
        arguments = parse_arguments(tool_args)
        if tool_name == "read_document":
            arguments = self._by_title(arguments)
        return json.dumps(self._relay(tool_name, arguments), ensure_ascii=False)

    def _run(self, messages: list[Message], lang: str = "en", **kwargs) -> Iterator[list[Message]]:
        response: list[Message] = []
        functions = [tool.function for tool in self.function_map.values()]
        for _ in range(AGENT_MAX_MODEL_TURNS):
            output = self._call_llm(messages=messages, functions=functions, stream=False,
                                    extra_generate_cfg={"lang": lang})
            if not isinstance(output, list):  # a stream: keep the final state
                *_, output = output
            response.extend(output)
            messages = messages + output
            calls = [m for m in output if m.function_call]
            if not calls:
                yield response
                return
            for message in calls[:AGENT_MAX_TOOL_CALLS_PER_TURN]:
                call = message.function_call
                content = self._call_tool(call.name, call.arguments)
                reply = Message(role=FUNCTION, name=call.name, content=content,
                                extra={"function_id": (message.extra or {}).get("function_id", "1")})
                messages = messages + [reply]
                response.append(reply)
        response.append(Message(role=ASSISTANT, content=STOPPED))
        yield response


def final_answer(messages: list) -> str:
    """Text of the last model message that is not a tool call."""
    for message in reversed(messages):
        role = message.get("role") if isinstance(message, dict) else message.role
        call = message.get("function_call") if isinstance(message, dict) else message.function_call
        content = message.get("content") if isinstance(message, dict) else message.content
        if role == ASSISTANT and not call:
            if isinstance(content, list):
                content = "".join(getattr(item, "text", None) or "" for item in content)
            return content or ""
    return ""


def _run_with(context: SecurityContext, prompt: str, execute: Execute,
             llm: dict | BaseChatModel | None = None) -> dict:
    """One request: the answer and every tool call with its result."""
    agent = QwenDocumentAgent(context, execute, llm)
    messages = agent.run_nonstream([{"role": "user", "content": prompt}])
    return {"answer": final_answer(messages), "actions": agent.actions}


def run_agent(context: SecurityContext, prompt: str, llm: BaseChatModel | None = None) -> dict:
    """API entry point. Always the real gateway; no executor can be passed in."""
    return _run_with(context, prompt, authorize_and_execute, llm)
