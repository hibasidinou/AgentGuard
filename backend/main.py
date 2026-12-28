"""AgentGuard FastAPI backend: chat, simulation, documents, health and events (AG-34, AG-68).

Every route except /api/health requires a signed-in user. The user and the
role always come from the server-side session (AuthenticatedContext), never
from the request body. The routes are documented in the automatic /docs page.
"""
import sqlite3
from contextlib import asynccontextmanager
from typing import Literal

import httpx
import openai
from qwen_agent.llm.base import ModelServiceError
from fastapi import FastAPI, HTTPException, Path, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

# AG-70: the chat uses Qwen-Agent, every tool call relayed to the gateway.
# The AG-19 loop (backend/agent/runner.py) stays as a fallback.
from backend.agent.qwen_agent import run_agent
from backend.approval_routes import router as approval_router
from backend.config import (
    AUDIT_MAX_EVENTS_IN_MEMORY, CHAT_PROMPT_MAX_LENGTH, CORS_ALLOWED_ORIGINS, DOCUMENT_UPLOAD_MAX_REQUEST_BYTES, database_path,
)
from backend.monitoring.alerts import compute_alerts, link_events
from backend.monitoring.approval_log import (
    approval_outcomes, close_approval_log, executions_without_approval, open_approval_log,
    recent_approval_attempts, record_approval_attempt,
)
from backend.monitoring.audit import (
    close_storage, open_storage, recent_events, request_scope,
)
from backend.monitoring.chat_approval import is_chat_approval
from backend.monitoring.upload_rejections import UploadRejectionLog
from backend.security import approval
from backend.security.auth.context import SecurityContext
from backend.security.auth.http import (
    AuthenticatedContext, AuthenticatedIdentityContext, initialize_auth,
    sanitized_validation_error,
)
from backend.security.auth.routes import router as auth_router
from backend.security.gateway import authorize_and_execute as execute_tool
from backend.security.policy import get_document_classification, visible_metadata
from backend.simulation import check_rules, list_presets, run_preset
from backend.storage.document_store import (
    UPLOAD_ID_PREFIX, DemoDocument, DocumentInfo, DocumentStore, QuotaExceeded, UploadRejected,
)
from backend.tools import documents as tools_documents
from backend.tools.documents import load_documents

# Roles allowed to see the global audit log (AG-78). Every other role,
# manager included, only sees its own events and alerts.
EVENTS_ALL_USERS_ROLES = frozenset({"admin"})
# Roles allowed to run the security test (AG-82): it shows the rules, not the files.
SECURITY_TEST_ROLES = frozenset({"admin"})
# How many refused uploads the admin view shows (newest first).
UPLOAD_REJECTIONS_IN_VIEW = 100
# How many "yes" typed in the chat the log shows (newest first, AG-79).
CHAT_ATTEMPTS_IN_VIEW = 100


class SimulateRequest(BaseModel):
    """A tool call sent directly, without the LLM, to test the security rules."""

    model_config = ConfigDict(extra="forbid", strict=True)
    tool: Literal["list_documents", "read_document", "request_update"]
    arguments: dict = Field(default_factory=dict)


class ChatRequest(BaseModel):
    """A message for the agent (local Qwen3 model through Ollama)."""

    model_config = ConfigDict(extra="forbid", strict=True)
    prompt: str = Field(min_length=1, max_length=CHAT_PROMPT_MAX_LENGTH)


class UploadRequest(BaseModel):
    """One text file read by the browser. The owner always comes from the session."""

    model_config = ConfigDict(extra="forbid", strict=True)
    filename: str
    classification: Literal["public", "private", "confidential"]
    content: str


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


_ERROR_DOCUMENTS = {503: {"description": "Document storage unavailable"}}


class UploadSizeLimitMiddleware:
    """Refuse an upload request body above the limit, before JSON parsing (AG-68).

    The body is read in chunks and counted, so a missing or false
    Content-Length header does not help to send more.
    """

    def __init__(self, app, path: str = "/api/documents",
                 max_bytes: int = DOCUMENT_UPLOAD_MAX_REQUEST_BYTES):
        self.app = app
        self.path = path
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] != "POST" or scope["path"] != self.path:
            await self.app(scope, receive, send)
            return
        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > self.max_bytes):
            await self._too_large(scope, receive, send)
            return
        body = bytearray()
        more = True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            more = message.get("more_body", False)
            if len(body) > self.max_bytes:
                await self._too_large(scope, receive, send)
                return
        replayed = False

        async def replay():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, replay, send)

    @staticmethod
    async def _too_large(scope, receive, send):
        # Refused before the session is read: logged without a user (AG-72).
        app = scope.get("app")
        await run_in_threadpool(log_upload_rejection, app, None, "FILE_TOO_LARGE")
        response = JSONResponse(status_code=413, content={"detail": "Request too large"},
                                headers={"Cache-Control": "no-store"})
        await response(scope, receive, send)


def log_upload_rejection(app, user_id: int | None, code: str | None) -> None:
    """Write one refused upload in the admin-only log (AG-72).

    Never changes the answer: the upload is refused whether or not the log
    could be written. Nothing from the request is passed here.
    """
    rejections = getattr(getattr(app, "state", None), "upload_rejections", None)
    if rejections is None or code is None:
        return
    try:
        rejections.record(user_id, code)
    except (sqlite3.Error, OSError, ValueError):
        pass


def demo_documents() -> list[DemoDocument]:
    """The demo documents (data/documents/*.json) with their current classification.

    The title of the JSON file becomes the filename. Fails closed if a demo
    document has no known classification.
    """
    demos = []
    for document_id, document in load_documents().items():
        classification = get_document_classification(document_id)
        if classification is None:
            raise ValueError("Demo document without a classification")
        demos.append(DemoDocument(document_id, document["title"], classification,
                                  document["content"]))
    return demos


class RequestIdMiddleware:
    """Give each HTTP request its own request_id in the audit log (AG-36).

    All tool calls made while handling one request (for example the several
    calls of one chat message) share this ID. It is generated by the server;
    no client header is trusted.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        with request_scope():
            await self.app(scope, receive, send)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Read configuration and initialize the shared server-owned store once.
    # Startup fails closed if provisioning, storage or the signing key is invalid.
    app.state.sessions = initialize_auth()
    # AG-37: events are saved in SQLite and the newest ones are loaded back.
    # Startup stops if the event table cannot be opened or a loaded recent
    # event is invalid. Older rows outside the cache window are not scanned.
    try:
        open_storage(database_path())
    except (sqlite3.Error, OSError, ValueError):
        raise RuntimeError("Audit storage initialization failed") from None
    # AG-68: documents table in the same file, demo documents loaded into it.
    try:
        documents = DocumentStore(database_path())
        documents.initialize(demo_documents())
        # AG-72: refused uploads, in their own table of the same file.
        rejections = UploadRejectionLog(database_path())
        rejections.initialize()
        # AG-31: steps of the approval requests, in their own table too.
        open_approval_log(database_path())
    except (sqlite3.Error, OSError, ValueError):
        close_storage()
        raise RuntimeError("Document storage initialization failed") from None
    app.state.documents = documents
    app.state.upload_rejections = rejections
    # AG-69: the agent tools read this same store (only after ALLOW).
    tools_documents.use_store(documents)
    try:
        yield
    finally:
        # A stopped app never leaves the tools pointing at its database.
        tools_documents.use_store(None)
        close_approval_log()
        close_storage()
        del app.state.upload_rejections
        del app.state.documents
        del app.state.sessions


def create_app() -> FastAPI:
    application = FastAPI(
        title="AgentGuard API",
        version="0.1.0",
        description=(
            "Backend of AgentGuard: a document assistant whose tool calls are checked "
            "by deterministic security rules. Sign in with `POST /api/auth/login`, "
            "then send `Authorization: Bearer <token>` to the other routes.\n\n"
            "© 2026 AgentGuard: Malak BELKHO, Mounir MERGHICH, Hiba SIDINOU. "
            "Student project (PFS), GCDSTE, ENSA Marrakech.\n\n"
            "Academic use only. Local demonstration with fictional users and documents: "
            "do not use real confidential data. Ask the authors before reusing it."
        ),
        lifespan=lifespan,
    )
    # Added first, so it runs inside CORS: a 413 answer keeps the CORS headers.
    application.add_middleware(UploadSizeLimitMiddleware)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=list(CORS_ALLOWED_ORIGINS),
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
    )
    application.add_middleware(RequestIdMiddleware)
    application.add_exception_handler(RequestValidationError, sanitized_validation_error)
    application.include_router(auth_router)
    application.include_router(approval_router)   # AG-43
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
            "the active alerts. Only the admin sees the global log, every user's alerts "
            "and the refused uploads (scope \"all\"). Any other role, manager included, "
            "only sees its own events and alerts (scope \"own\"); a denial on another "
            "user's file is shown there as an unknown document. `chat_approval_attempts` "
            "lists the times a user typed yes in the chat while a request was waiting: "
            "it never approves anything. `approval_outcomes` says how each request shown ended."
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
            "with the reason of the refusal, or with `status: pending` when the user "
            "must approve the action first (`/api/approvals`)."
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
        "/api/security-test", security_test, methods=["GET"], tags=["monitoring"],
        responses={**_ERROR_401, 403: {"description": "Not the admin"},
                   **_ERROR_503_AUTH, **_ERROR_DOCUMENTS},
        summary="Check the security rules without running anything",
        description=(
            "Admin only. For each pre-built call, gives the decision of the rules for an "
            "intern and for a manager, and the expected one. Decision only: no tool runs, "
            "no file is opened, no approval request is created."
        ),
    )
    application.add_api_route(
        "/api/documents", upload_document, methods=["POST"], tags=["documents"],
        status_code=201,
        responses={**_ERROR_401, **_ERROR_422, **_ERROR_DOCUMENTS,
                   409: {"description": "Upload quota reached"},
                   413: {"description": "Request too large"}},
        summary="Upload one text file",
        description=(
            "Signed-in users only. Body: `filename`, `classification` (`public`, `private` "
            "or `confidential`) and `content` (UTF-8 text). The owner is always the "
            "signed-in user. Returns the metadata of the new document, never its content."
        ),
    )
    application.add_api_route(
        "/api/documents", list_user_documents, methods=["GET"], tags=["documents"],
        responses={**_ERROR_401, **_ERROR_503_AUTH, **_ERROR_DOCUMENTS},
        summary="List the documents I may see",
        description=(
            "Signed-in users only. My own files, public files and the demo documents my "
            "role may see, newest first. Metadata only: no route returns file content."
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


def _owned_by(app, document_id: str, context: SecurityContext) -> bool:
    store = getattr(app.state, "documents", None)
    try:
        info = None if store is None else store.get_info(document_id)
    except sqlite3.Error:
        info = None
    return info is not None and info.owner_id == context.user_id


def masked_for_user(event: dict, context: SecurityContext, app) -> dict:
    """The event as a non-admin user may see it (decision D5).

    A denial on an uploaded file that is not the user's own looks exactly like
    an unknown ID: reason UNKNOWN_RESOURCE, no resource ID. Otherwise the user
    could learn from their own log that the file exists. Demo documents are
    public knowledge and are shown unchanged. The admin sees the real event.
    APPROVAL_LIMIT only happens on the user's own file, even deleted since.
    """
    resource = event.get("resource_id")
    if (event.get("decision") != "DENY" or not isinstance(resource, str)
            or not resource.startswith(UPLOAD_ID_PREFIX)
            or event.get("reason_code") == "APPROVAL_LIMIT"
            or _owned_by(app, resource, context)):
        return event
    return {**event, "resource_id": None, "target": "-",
            "reason_code": "UNKNOWN_RESOURCE", "reason": "Unknown document"}


def _approval_monitoring(context: SecurityContext) -> tuple[list[dict], list[dict], dict]:
    """Changes without approval, "yes" typed in the chat (both visible to this user), and outcomes."""
    everyone = context.role in EVENTS_ALL_USERS_ROLES
    try:
        unapproved = [row for row in executions_without_approval()
                      if visible_to(context, row["actor_id"])]
        attempts = recent_approval_attempts(
            CHAT_ATTEMPTS_IN_VIEW, actor_id=None if everyone else context.actor_id)
        outcomes = approval_outcomes(AUDIT_MAX_EVENTS_IN_MEMORY)
    except (sqlite3.Error, OSError):
        raise HTTPException(status_code=503, detail="Approval log unavailable",
                            headers={"Cache-Control": "no-store"}) from None
    return unapproved, attempts, outcomes


def _outcomes_of(shown: list[dict], outcomes: dict) -> dict:
    """Only for the events in the answer: nothing about another user's requests."""
    return {e["action_id"]: outcomes[e["action_id"]] for e in shown if e.get("action_id") in outcomes}


def events(context: AuthenticatedIdentityContext, request: Request, response: Response):
    """Global log for the admin; every other user only gets their own, masked (AG-78)."""
    response.headers["Cache-Control"] = "no-store"
    unapproved, attempts, outcomes = _approval_monitoring(context)
    if context.role in EVENTS_ALL_USERS_ROLES:
        log = getattr(request.app.state, "upload_rejections", None)
        try:
            rejections = [] if log is None else log.latest(UPLOAD_REJECTIONS_IN_VIEW)
        except (sqlite3.Error, OSError):
            rejections = []
        # One snapshot for both, so every event matches the alerts shown.
        everything = recent_events()
        alerts = compute_alerts(everything, unapproved)
        return {"scope": "all", "events": everything, "alerts": alerts,
                "event_alerts": link_events(everything, alerts, unapproved),
                "approval_outcomes": _outcomes_of(everything, outcomes),
                "chat_approval_attempts": attempts,
                "upload_rejections": rejections}
    own = [masked_for_user(e, context, request.app)
           for e in recent_events() if visible_to(context, e.get("actor"))]
    # Alerts come from the masked events, so a denial on someone else's file
    # gives the same alert as an unknown ID (A4, not A1).
    alerts = compute_alerts(own, unapproved)
    return {"scope": "own", "events": own, "alerts": alerts,
            "event_alerts": link_events(own, alerts, unapproved),
            "approval_outcomes": _outcomes_of(own, outcomes),
            "chat_approval_attempts": attempts}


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


def security_test(context: AuthenticatedIdentityContext, response: Response):
    """The rules' decision for each role, for the admin who has no access to the files (AG-82)."""
    if context.role not in SECURITY_TEST_ROLES:
        raise HTTPException(status_code=403, detail="Access denied",
                            headers={"Cache-Control": "no-store"})
    response.headers["Cache-Control"] = "no-store"
    try:
        return {"checks": check_rules()}
    except sqlite3.Error:
        raise _storage_unavailable() from None


def _storage_unavailable() -> HTTPException:
    return HTTPException(status_code=503, detail="Document storage unavailable",
                         headers={"Cache-Control": "no-store"})


def _document_item(info: DocumentInfo, context: SecurityContext) -> dict:
    """Public view of a document: no owner_id, no content."""
    return {
        "id": info.id,
        "filename": info.filename,
        "classification": info.classification,
        "size": info.size,
        "created_at": info.created_at,
        "mine": info.owner_id == context.user_id,
    }


def upload_document(upload: UploadRequest, context: AuthenticatedContext,
                    request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    try:
        info = request.app.state.documents.add(
            context.user_id, upload.filename, upload.classification, upload.content,
        )
    except QuotaExceeded as error:
        log_upload_rejection(request.app, context.user_id, error.code)
        raise HTTPException(status_code=409, detail="Upload quota reached",
                            headers={"Cache-Control": "no-store"}) from None
    except UploadRejected as error:
        log_upload_rejection(request.app, context.user_id, error.code)
        raise HTTPException(status_code=422, detail="File rejected",
                            headers={"Cache-Control": "no-store"}) from None
    except sqlite3.Error:
        raise _storage_unavailable() from None
    return {**_document_item(info, context), "sha256": info.sha256}


def can_see_document(context: SecurityContext, info: DocumentInfo) -> bool:
    return visible_metadata(context, info) is not None


def list_user_documents(context: AuthenticatedContext, request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    try:
        candidates = request.app.state.documents.list_candidates(context.user_id)
    except sqlite3.Error:
        raise _storage_unavailable() from None
    return {"documents": [_document_item(info, context)
                          for info in candidates if can_see_document(context, info)]}


def log_chat_approval(context: SecurityContext, prompt: str) -> None:
    """Log a "yes" typed while a request is waiting (AG-79). It approves nothing.

    Without a waiting request, "yes" is only an answer to the agent: not logged.
    The chat goes on if the log is unavailable, since no action depends on it.
    """
    if not is_chat_approval(prompt):
        return
    try:
        if approval.list_pending(context):
            record_approval_attempt(actor_id=context.actor_id, session_role=context.role)
    except (approval.Unavailable, sqlite3.Error, OSError, RuntimeError):
        pass


def chat(request: ChatRequest, context: AuthenticatedContext, response: Response):
    response.headers["Cache-Control"] = "no-store"
    unavailable = HTTPException(
        status_code=503,
        detail="Local Ollama unavailable or too slow. Start Ollama and download qwen3:1.7b.",
        headers={"Cache-Control": "no-store"},
    )
    model_error = HTTPException(status_code=502, detail="Ollama returned an error.",
                                headers={"Cache-Control": "no-store"})
    log_chat_approval(context, request.prompt)
    try:
        return run_agent(context, request.prompt)
    except (httpx.ConnectError, httpx.TimeoutException):          # AG-19 loop
        raise unavailable from None
    except httpx.HTTPStatusError:
        raise model_error from None
    except ModelServiceError as exc:                              # Qwen-Agent (AG-70)
        # Never show the client the wrapped error: it may hold internal details.
        if isinstance(exc.exception, (openai.APIConnectionError, openai.APITimeoutError)):
            raise unavailable from None
        raise model_error from None


app = create_app()
