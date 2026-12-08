"""Bounded agent loop: model requests tools; AgentGuard decides execution."""
import json

from backend.agent.ollama import (
    DEFAULT_SYSTEM_PROMPT, SYSTEM_PROMPTS, next_message, parse_tool_calls,
)
from backend.config import AGENT_MAX_MODEL_TURNS, AGENT_MAX_TOOL_CALLS_PER_TURN
from backend.security.auth.context import SecurityContext
from backend.security.gateway import authorize_and_execute as execute_tool


def run_agent(context: SecurityContext, prompt: str) -> dict:
    # Only the trusted backend supplies this request-scoped identity.
    if not isinstance(context, SecurityContext) or context.role not in ("intern", "manager"):
        raise ValueError("Invalid security context")
    messages = [
        {
            "role": "system",
            "content": SYSTEM_PROMPTS[DEFAULT_SYSTEM_PROMPT],
        },
        {"role": "user", "content": prompt},
    ]
    actions = []
    for _ in range(AGENT_MAX_MODEL_TURNS):
        message = next_message(messages)
        messages.append(message)
        proposals = parse_tool_calls(message, AGENT_MAX_TOOL_CALLS_PER_TURN)
        if not proposals:
            return {"answer": message.get("content") or "", "actions": actions}

        for proposal in proposals:
            # A malformed proposal (arguments=None) is passed on as is: it is
            # refused and logged by the security layer, never repaired here.
            result = execute_tool(context, proposal.tool, proposal.arguments)
            actions.append({"tool": proposal.tool, "result": result})
            messages.append(
                {
                    "role": "tool",
                    "tool_name": proposal.tool,
                    "content": json.dumps(result, ensure_ascii=False),
                }
            )
    return {
        "answer": "Stopped after the configured tool-call limit.",
        "actions": actions,
    }
