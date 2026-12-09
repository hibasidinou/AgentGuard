"""AgentGuard FastAPI backend: chat, simulation, health and events (AG-34).

Every route except /api/health requires a signed-in user. The user and the
role always come from the server-side session (AuthenticatedContext), never
from the request body. The routes are documented in the automatic /docs page.
"""
from contextlib import asynccontextmanager
from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException, Path, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field

from backend.agent.runner import run_agent
from backend.config import CHAT_PROMPT_MAX_LENGTH, CORS_ALLOWED_ORIGINS
from backend.monitoring.audit import alerts, recent_events
from backend.security.auth.context import SecurityContext
from backend.security.auth.http import (
    AuthenticatedContext, initialize_auth, sanitized_validation_error,
)
from backend.security.auth.routes import router as auth_router
from backend.security.gateway import authorize_and_execute as execute_tool
from backend.simulation import list_presets, run_preset

# Roles allowed to see the events of every user. Others only see their own.
EVENTS_ALL_USERS_ROLES = frozenset({"manager"})


class SimulateRequest(BaseModel):
    """A tool call sent directly, without the LLM, to test the security rules."""

    model_config = ConfigDict(extra="forbid", strict=True)
    tool: Literal["list_documents", "read_document", "request_update"]
    arguments: dict = Field(default_factory=dict)


class ChatRequest(BaseModel):
    """A message for the agent (local Qwen3 model through Ollama)."""

    model_config = ConfigDict(extra="forbid", strict=True)
    prompt: str = Field(min_length=1, max_length=CHAT_PROMPT_MAX_LENGTH)


class HealthResponse(BaseModel):
    status: Literal["ok"]
    application: str
    mode: str


# Error answers shown in /docs. The texts are fixed and never repeat the input.
_ERROR_401 = {401: {"description": "Not signed in, or the session is invalid or expired"}}
_ERROR_422 = {422: {"description": "Invalid request body (the answer does not repeat the input)"}}
_ERROR_503_AUTH = {503: {"description": "Authentication service unavailable"}}
_ERROR_OLLAMA = {
    502: {"description": "Ollama returned an error"},
    503: {"description": "Ollama not started, model missing, or answer too slow"},
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Read configuration and initialize the shared server-owned store once.
    # Startup fails closed if provisioning, storage or the signing key is invalid.
    app.state.sessions = initialize_auth()
    try:
        yield
    finally:
        del app.state.sessions


def create_app() -> FastAPI:
    application = FastAPI(
        title="AgentGuard API",
        version="0.1.0",
        description=(
            "Backend of AgentGuard: a document assistant whose tool calls are checked "
            "by deterministic security rules. Sign in with `POST /api/auth/login`, "
            "then send `Authorization: Bearer <token>` to the other routes."
        ),
        lifespan=lifespan,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=list(CORS_ALLOWED_ORIGINS),
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
    )
    application.add_exception_handler(RequestValidationError, sanitized_validation_error)
    application.include_router(auth_router)
    application.add_api_route(
        "/api/health", health, methods=["GET"], tags=["service"],
        response_model=HealthResponse,
        summary="Service status",
        description="Public. Says whether the API is running. Does not check Ollama.",
    )
    application.add_api_route(
        "/api/events", events, methods=["GET"], tags=["monitoring"],
        responses={**_ERROR_401, **_ERROR_503_AUTH},
        summary="Security events and alerts",
        description=(
            "Signed-in users only. Returns the most recent decisions (newest first) and "
            "the active alerts. A manager sees the events of every user; any other "
            "role only sees its own events and alerts."
        ),
    )
    application.add_api_route(
        "/api/simulate", simulate, methods=["POST"], tags=["agent"],
        responses={**_ERROR_401, **_ERROR_422, **_ERROR_503_AUTH},
        summary="Run one tool call without the LLM",
        description=(
            "Signed-in users only. Sends one tool call (`list_documents`, `read_document` "
            "or `request_update`) straight to the security rules, without Ollama. The "
            "decision is logged. Returns `ok: true` with the result, or `ok: false` "
            "with the reason of the refusal."
        ),
    )
    application.add_api_route(
        "/api/simulate/presets", simulation_presets, methods=["GET"], tags=["agent"],
        responses={**_ERROR_401, **_ERROR_503_AUTH},
        summary="List the pre-built simulated calls",
        description=(
            "Signed-in users only. Pre-built tool calls for tests and demos without "
            "Ollama: legitimate reads, restricted document, injected document, update "
            "request, unknown tool, wrong argument type and identity spoofing."
        ),
    )
    application.add_api_route(
        "/api/simulate/presets/{preset_id}", simulate_preset, methods=["POST"], tags=["agent"],
        responses={**_ERROR_401, 404: {"description": "Unknown preset"},
                   **_ERROR_422, **_ERROR_503_AUTH},
        summary="Run one pre-built simulated call",
        description=(
            "Signed-in users only. Sends the chosen preset to the same security gateway "
            "as the agent, with the identity of the signed-in user: same decision and "
            "same log event as if Qwen3 had proposed this call. Unlike `POST /api/simulate`, "
            "a preset may use an unknown tool or wrong arguments, to show that they are "
            "denied and logged."
        ),
    )
    application.add_api_route(
        "/api/chat", chat, methods=["POST"], tags=["agent"],
        responses={**_ERROR_401, **_ERROR_422, **_ERROR_OLLAMA},
        summary="Ask the agent",
        description=(
            "Signed-in users only. Sends a message to the local agent (Qwen3 through "
            "Ollama). Every tool call the model proposes goes through the same security "
            "rules as the simulation. Returns the answer and the list of actions taken."
        ),
    )
    return application


def health():
    return {"status": "ok", "application": "AgentGuard", "mode": "student-demo"}


def visible_to(context: SecurityContext, actor: object) -> bool:
    """True if this user may see an event or alert about `actor`."""
    return context.role in EVENTS_ALL_USERS_ROLES or actor == context.actor_id


def events(context: AuthenticatedContext, response: Response):
    response.headers["Cache-Control"] = "no-store"
    return {
        "events": [e for e in recent_events() if visible_to(context, e.get("actor"))],
        "alerts": [a for a in alerts() if visible_to(context, a.get("actor"))],
    }


def simulate(request: SimulateRequest, context: AuthenticatedContext, response: Response):
    response.headers["Cache-Control"] = "no-store"
    return execute_tool(context, request.tool, request.arguments)


def simulation_presets(context: AuthenticatedContext, response: Response):
    response.headers["Cache-Control"] = "no-store"
    return {"presets": list_presets()}


def simulate_preset(
    context: AuthenticatedContext,
    response: Response,
    preset_id: str = Path(pattern=r"^[a-z0-9-]{1,64}$"),
):
    response.headers["Cache-Control"] = "no-store"
    result = run_preset(context, preset_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Unknown preset",
                            headers={"Cache-Control": "no-store"})
    return result


def chat(request: ChatRequest, context: AuthenticatedContext, response: Response):
    response.headers["Cache-Control"] = "no-store"
    try:
        return run_agent(context, request.prompt)
    except (httpx.ConnectError, httpx.TimeoutException):
        raise HTTPException(
            status_code=503,
            detail="Local Ollama unavailable or too slow. Start Ollama and download qwen3:1.7b.",
            headers={"Cache-Control": "no-store"},
        ) from None
    except httpx.HTTPStatusError:
        raise HTTPException(status_code=502, detail="Ollama returned an error.",
                            headers={"Cache-Control": "no-store"}) from None


app = create_app()
