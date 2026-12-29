"""Runtime configuration for Second Opinion.

Every tunable value is read from the environment here so the same code runs
locally, in tests, and on the Fly.io Sprite.
"""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _env_path(name: str, default: Path) -> Path:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    return Path(raw).expanduser()


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


TITLE = "Second Opinion"

DATA_DIR = _env_path("SECOND_OPINION_DATA_DIR", BASE_DIR / "data")
DB_PATH = _env_path("SECOND_OPINION_DB", DATA_DIR / "cases.sqlite3")
AUDIO_DIR = _env_path("SECOND_OPINION_AUDIO_DIR", DATA_DIR / "audio")

HOST = os.environ.get("HOST", "0.0.0.0").strip() or "0.0.0.0"
PORT = _env_int("PORT", 8080)

MAX_MESSAGE_CHARS = _env_int("SECOND_OPINION_MAX_MESSAGE_CHARS", 8000)
MAX_API_BODY_BYTES = _env_int("SECOND_OPINION_MAX_API_BODY_BYTES", 64 * 1024)
CASE_LIST_LIMIT = _env_int("SECOND_OPINION_CASE_LIST_LIMIT", 50)

# Per-IP rate limit for POST /check and POST /api/v1/check.
RATE_LIMIT_MAX_REQUESTS = _env_int("RATE_LIMIT_MAX_REQUESTS", 20)
RATE_LIMIT_WINDOW_SECONDS = _env_int("RATE_LIMIT_WINDOW_SECONDS", 60)

# Link and domain checks.
MAX_URLS = _env_int("SECOND_OPINION_MAX_URLS", 3)
DNS_TIMEOUT_SECONDS = _env_float("SECOND_OPINION_DNS_TIMEOUT_SECONDS", 3.0)
FETCH_TIMEOUT_SECONDS = _env_float("SECOND_OPINION_FETCH_TIMEOUT_SECONDS", 5.0)
FETCH_TOTAL_TIMEOUT_SECONDS = _env_float(
    "SECOND_OPINION_FETCH_TOTAL_TIMEOUT_SECONDS", 10.0
)
FETCH_MAX_REDIRECTS = _env_int("SECOND_OPINION_FETCH_MAX_REDIRECTS", 5)
FETCH_MAX_BYTES = _env_int("SECOND_OPINION_FETCH_MAX_BYTES", 256 * 1024)
FETCH_USER_AGENT = os.environ.get(
    "SECOND_OPINION_FETCH_USER_AGENT", "second-opinion/0.2"
)
RDAP_TIMEOUT_SECONDS = _env_float("SECOND_OPINION_RDAP_TIMEOUT_SECONDS", 6.0)
RDAP_CACHE_SECONDS = _env_int("SECOND_OPINION_RDAP_CACHE_SECONDS", 3600)
RDAP_YOUNG_STRONG_DAYS = _env_int("SECOND_OPINION_RDAP_YOUNG_STRONG_DAYS", 60)
RDAP_YOUNG_WEAK_DAYS = _env_int("SECOND_OPINION_RDAP_YOUNG_WEAK_DAYS", 180)

# Fly Sprites gateway (connectors). Provider keys never live on the Sprite.
SPRITE_GATEWAY_URL = os.environ.get(
    "SPRITE_GATEWAY_URL", "http://sprite.internal/v1/gateway"
).rstrip("/")
CONNECTOR_IDS = {
    "box": os.environ.get("CONNECTOR_BOX_ID", "").strip(),
    "pinecone": os.environ.get("CONNECTOR_PINECONE_ID", "").strip(),
    "deepgram": os.environ.get("CONNECTOR_DEEPGRAM_ID", "").strip(),
}
BOX_FOLDER_NAME = os.environ.get("SECOND_OPINION_BOX_FOLDER", "SecondOpinion")
CONNECTOR_TIMEOUT_SECONDS = _env_float("CONNECTOR_TIMEOUT_SECONDS", 20.0)
CONNECTOR_MAX_RESPONSE_BYTES = _env_int(
    "CONNECTOR_MAX_RESPONSE_BYTES", 4 * 1024 * 1024
)

PINECONE_INDEX = os.environ.get("PINECONE_INDEX", "second-opinion-patterns")
PINECONE_NAMESPACE = os.environ.get("PINECONE_NAMESPACE", "scam-patterns")
PINECONE_API_VERSION = os.environ.get("PINECONE_API_VERSION", "2026-10")
PINECONE_EMBED_MODEL = os.environ.get(
    "PINECONE_EMBED_MODEL", "multilingual-e5-large"
)
PINECONE_VECTOR_FIELD = "embedding"
PINECONE_TOP_K = _env_int("PINECONE_TOP_K", 3)
PINECONE_SIGNAL_SCORE = _env_float("PINECONE_SIGNAL_SCORE", 0.81)
PINECONE_STRONG_SCORE = _env_float("PINECONE_STRONG_SCORE", 0.86)
DEEPGRAM_TTS_MODEL = os.environ.get("DEEPGRAM_TTS_MODEL", "aura-asteria-en")

# Model layer: OpenCode Go. The model can never add, remove, or contradict a reason.
OPENCODE_API_KEY = (
    os.environ.get("OPENCODE_API_KEY")
    or os.environ.get("OPENCODE_GO_API_KEY")
    or ""
).strip()
OPENCODE_GO_BASE_URL = os.environ.get(
    "OPENCODE_GO_BASE_URL", "https://opencode.ai/inference/go/openai/v1"
).rstrip("/")
OPENCODE_GO_MODEL = os.environ.get("OPENCODE_GO_MODEL", "deepseek-v4.1-flash")
OPENCODE_TIMEOUT_SECONDS = _env_float("OPENCODE_TIMEOUT_SECONDS", 15.0)
OPENCODE_MAX_TOKENS = _env_int("OPENCODE_MAX_TOKENS", 256)
OPENCODE_MAX_RESPONSE_BYTES = _env_int("OPENCODE_MAX_RESPONSE_BYTES", 64 * 1024)
OPENCODE_USER_AGENT = "second-opinion/0.2"
