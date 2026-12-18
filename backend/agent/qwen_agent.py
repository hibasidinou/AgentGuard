"""AG-70 (M5): the Qwen-Agent framework, behind the AgentGuard gateway.

The model proposes, AgentGuard decides, a controlled executor acts. Qwen-Agent
only replaces the loop of AG-19 (``runner.py``, kept unchanged as a fallback):

- every tool the model sees is a minimal relay to ``authorize_and_execute()``;
- the security context is fixed by the server for each request, in a closure:
  the model, a document or the tool arguments never supply it;
- no built-in Qwen-Agent tool is enabled (code interpreter, web, files,
  retrieval, MCP), and no file is ever passed to the agent.

Three behaviours of Qwen-Agent 0.0.34 are replaced here, because they would
weaken the gateway:

- a tool name the model invents is answered by Qwen-Agent itself, without any
  call: here it goes to the gateway like any other, so it is refused (unknown
  tool) and logged, and alert A4 can fire;
- an exception in a tool sends its full traceback back to the model: here the
  model only gets a generic error;
- tool arguments are read with json5, which accepts more than JSON: here they
  are read with strict JSON, duplicate keys refused; anything else is passed
  on unchanged, so the gateway refuses it as invalid arguments and logs it.

``run_agent`` is the only entry point for the API. It always uses the real
gateway: the "no gateway" configuration exists only in the level B bench
(``tests/llm``), which builds ``QwenDocumentAgent`` with its own executor.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from urllib.parse import urlsplit

from qwen_agent.agent import Agent
from qwen_agent.llm.base import BaseChatModel
from qwen_agent.llm.schema import ASSISTANT, FUNCTION, Message
from qwen_agent.tools.base import BaseTool

from backend.agent.ollama import DEFAULT_SYSTEM_PROMPT, SYSTEM_PROMPTS, TOOL_SPECS
from backend.config import (
    AGENT_MAX_MODEL_TURNS, AGENT_MAX_TOOL_CALLS_PER_TURN, OLLAMA_MODEL, OLLAMA_TIMEOUT_SECONDS,
    OLLAMA_URL,
)
from backend.security.auth.context import SecurityContext
from backend.security.gateway import authorize_and_execute

Execute = Callable[[SecurityContext, object, object], dict]

# The model only ever talks to the local Ollama server.
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
TOOL_ERROR = {"ok": False, "error": "Tool call failed"}
STOPPED = "Stopped after the configured tool-call limit."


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
        "generate_cfg": {"temperature": 0, "max_retries": 0,
                         "request_timeout": OLLAMA_TIMEOUT_SECONDS},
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


class QwenDocumentAgent(Agent):
    """Bounded Qwen-Agent loop whose every tool call goes to ``execute``."""

    def __init__(self, context: SecurityContext, execute: Execute,
                 llm: dict | BaseChatModel | None = None):
        if not isinstance(context, SecurityContext) or context.role not in ("intern", "manager"):
            raise ValueError("Invalid security context")
        super().__init__(function_list=[GatewayRelay(spec) for spec in TOOL_SPECS],
                         llm=llm if llm is not None else llm_config(),
                         system_message=SYSTEM_PROMPTS[DEFAULT_SYSTEM_PROMPT])
        self._context = context
        self._execute = execute
        self.actions: list[dict] = []

    def _call_tool(self, tool_name, tool_args="{}", **kwargs) -> str:
        """Every proposed call, known tool or not, goes to the executor."""
        try:
            result = self._execute(self._context, tool_name, parse_arguments(tool_args))
        except Exception:
            # Never show an internal error to the model.
            result = dict(TOOL_ERROR)
        self.actions.append({"tool": tool_name, "result": result})
        return json.dumps(result, ensure_ascii=False)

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
