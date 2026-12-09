"""Application settings, read from environment variables (or a .env file)."""

import os
from pathlib import Path

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass


BACKEND_DIR = Path(__file__).resolve().parents[2]


def _as_bool(value):
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


# SQLite by default so the project runs without extra setup.
# For PostgreSQL use e.g.
#   postgresql+psycopg://user:password@localhost:5432/auditor
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    f"sqlite:///{BACKEND_DIR / 'auditor.db'}"
)

# Allow scanning folders on the server's own disk (useful for the
# sample repositories during development). Disabled by default because
# it lets any API user point the scanners at arbitrary server paths.
ALLOW_LOCAL_REPOSITORIES = _as_bool(
    os.getenv("ALLOW_LOCAL_REPOSITORIES", "false")
)

CLONE_TIMEOUT_SECONDS = int(os.getenv("CLONE_TIMEOUT_SECONDS", "600"))

# Only the most recent commits are cloned, so large or old repositories
# can still be scanned on a slow connection. Gitleaks checks this many
# commits of history. Set to 0 to clone the full history.
CLONE_DEPTH = int(os.getenv("CLONE_DEPTH", "50"))

# Files larger than this (e.g. images, videos, ML models) are not
# downloaded. They cannot contain workflows or dependency manifests and
# are not worth scanning for secrets. Uses Git's size syntax: 500k, 1m.
CLONE_MAX_FILE_SIZE = os.getenv("CLONE_MAX_FILE_SIZE", "1m")

# Origins allowed to call the API from a browser (the React dashboard).
FRONTEND_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "FRONTEND_ORIGINS",
        "http://localhost:5173,http://localhost:3000"
    ).split(",")
    if origin.strip()
]


# --- Authentication ---------------------------------------------------

# Key used to sign login and report-link tokens. Anyone who has
# it can log in as any user, so it lives only in backend/.env (which is
# git-ignored). Generate one with:
#   python -c "import secrets; print(secrets.token_urlsafe(48))"
SECRET_KEY = os.getenv("SECRET_KEY", "")

ACCESS_TOKEN_MINUTES = int(os.getenv("ACCESS_TOKEN_MINUTES", "60"))
# Session length when "Remember me" is ticked at login.
REMEMBER_ME_DAYS = int(os.getenv("REMEMBER_ME_DAYS", "7"))

PASSWORD_MIN_LENGTH = 10

# Login attempts allowed per client IP (slowapi syntax).
LOGIN_RATE_LIMIT = os.getenv("LOGIN_RATE_LIMIT", "5/minute")
