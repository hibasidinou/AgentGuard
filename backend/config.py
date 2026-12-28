"""Shared AgentGuard settings (AG-12).

One place for paths, URLs, limits and thresholds. Other modules import
values from here instead of writing them directly in their code.

Values that may differ per machine come from environment variables (see
`.env.example`); the others are project decisions and are changed here,
through a reviewed Pull Request.

Secrets are never stored in this file: only the *name* of the variable
that holds them.

Reference machine for local runs: 16 GB RAM, CPU only (no GPU), which is
why the default model is the small `qwen3:1.7b`.
"""
import os
from pathlib import Path

# Repository root: backend/config.py -> backend/ -> repository root.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
LOG_DIR = PROJECT_ROOT / "logs"


def _env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    """Read a whole number from the environment, or use the default.

    An invalid value stops the application at startup instead of being
    silently replaced (fail closed).
    """
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} must be a whole number") from None
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


# --- Local LLM (Ollama + Qwen3) ---------------------------------------------
OLLAMA_URL = os.environ.get("OLLAMA_URL") or "http://localhost:11434/api/chat"
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL") or "qwen3:1.7b"
# A CPU-only machine can be slow on the first answer, hence the long timeout.
OLLAMA_TIMEOUT_SECONDS = _env_int("OLLAMA_TIMEOUT_SECONDS", 120, 1, 600)

# --- Agent limits (bounded loop) ---------------------------------------------
AGENT_MAX_MODEL_TURNS = 3
AGENT_MAX_TOOL_CALLS_PER_TURN = 3

# --- SQLite database ---------------------------------------------------------
DB_PATH_ENV = "AGENTGUARD_DB_PATH"
DEFAULT_DB_PATH = DATA_DIR / "agentguard.db"


def database_path() -> Path:
    """Path of the SQLite database.

    Read again on every call (not once at import) so that tests can point
    the application to a temporary database. Relative paths are resolved
    against the repository root.
    """
    configured = os.environ.get(DB_PATH_ENV)
    if not configured:
        return DEFAULT_DB_PATH
    path = Path(configured).expanduser()
    return path if path.is_absolute() else PROJECT_ROOT / path


# --- Authentication ----------------------------------------------------------
# Name of the variable holding the JWT signing key. The key itself only lives
# in the local `.env` file and is read by the session service when needed.
JWT_SECRET_ENV = "AGENTGUARD_JWT_SECRET"
SESSION_TTL_SECONDS = 1800  # 30 minutes

# --- HTTP API ----------------------------------------------------------------
CHAT_PROMPT_MAX_LENGTH = 3000
# Only the local React dashboard (Vite dev server) may call the API.
CORS_ALLOWED_ORIGINS = ("http://localhost:5173", "http://127.0.0.1:5173")

# --- Uploaded documents (AG-68, values to confirm in H1) ----------------------
DOCUMENT_MAX_BYTES = 64 * 1024              # one file, UTF-8 encoded
DOCUMENT_FILENAME_MAX_LENGTH = 100          # characters, after trim and NFC
DOCUMENT_MAX_FILES_PER_USER = 20
DOCUMENT_MAX_TOTAL_BYTES_PER_USER = 1024 * 1024
# Whole upload request, refused before JSON parsing (JSON escaping can grow
# the text, hence the margin above DOCUMENT_MAX_BYTES).
DOCUMENT_UPLOAD_MAX_REQUEST_BYTES = 256 * 1024

# --- Monitoring and alerts ---------------------------------------------------
AUDIT_MAX_EVENTS_IN_MEMORY = 500
# Rule A2 (AG-38): at least 3 denials by the same user within 2 minutes.
ALERT_REPEATED_DENIALS_COUNT = 3
ALERT_REPEATED_DENIALS_WINDOW_SECONDS = 120
# Rule A5 (AG-79): at least 5 approval requests by the same user within 10
# minutes (the lifetime of a request), or the limit of pending requests reached.
ALERT_APPROVAL_REQUESTS_COUNT = 5
ALERT_APPROVAL_REQUESTS_WINDOW_SECONDS = 600
# Priority levels (AG-39): an alert goes one level up when its count reaches
# each of these numbers (see backend/monitoring/severity.py).
ALERT_LEVEL_STEP_COUNTS = (5, 10)

# --- Tests and evaluation ----------------------------------------------------
RANDOM_SEED = 42
