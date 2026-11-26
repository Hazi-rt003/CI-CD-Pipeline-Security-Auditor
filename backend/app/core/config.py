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

CLONE_TIMEOUT_SECONDS = int(os.getenv("CLONE_TIMEOUT_SECONDS", "300"))

# Origins allowed to call the API from a browser (the React dashboard).
FRONTEND_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "FRONTEND_ORIGINS",
        "http://localhost:5173,http://localhost:3000"
    ).split(",")
    if origin.strip()
]
