import logging
import os

from dotenv import load_dotenv

load_dotenv()

_logger = logging.getLogger("phishshield.config")
_DEFAULT_DEV_SALT = "phishshield-local-dev-salt"

DATABASE_PATH = os.getenv("DATABASE_PATH", "database/phishshield.db")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen3.5:9b")
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
ENABLE_LLM_EXPLANATIONS = os.getenv("ENABLE_LLM_EXPLANATIONS", "false").lower() == "true"
RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT_PER_MINUTE", "10"))
IP_HASH_SALT = os.getenv("IP_HASH_SALT", _DEFAULT_DEV_SALT)
_IS_PRODUCTION = os.getenv("ENV", "").lower() == "production" or os.getenv("RENDER", "").lower() == "true"
if _IS_PRODUCTION and IP_HASH_SALT == _DEFAULT_DEV_SALT:
    raise RuntimeError("IP_HASH_SALT must be set to a unique secret in production.")
TRUST_PROXY_HEADERS = os.getenv("TRUST_PROXY_HEADERS", "false").lower() == "true"
STORE_SCAN_CONTENT = os.getenv("STORE_SCAN_CONTENT", "false").lower() == "true"
SCAN_RETENTION_DAYS = int(os.getenv("SCAN_RETENTION_DAYS", "30"))
CORS_ALLOW_ORIGINS = [
    origin.strip()
    for origin in os.getenv("CORS_ALLOW_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
    if origin.strip()
]
# In production, prefer pinning CORS_ALLOW_ORIGINS to your exact frontend domain and extension ID.
CORS_ALLOW_ORIGIN_REGEX = os.getenv(
    "CORS_ALLOW_ORIGIN_REGEX",
    r"^(chrome-extension://.*|https://.*\.vercel\.app|https://.*\.netlify\.app)$",
)

if TRUST_PROXY_HEADERS and IP_HASH_SALT == _DEFAULT_DEV_SALT:
    _logger.warning(
        "IP_HASH_SALT is using the default local-dev salt while TRUST_PROXY_HEADERS=true. "
        "Set a unique secret IP_HASH_SALT in production."
    )
