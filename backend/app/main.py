from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.api.auth_routes import limiter, router as auth_router
from app.api.routes import router
from app.auth.security import require_secret_key
from app.core.config import FRONTEND_ORIGINS
from app.database.session import init_db
from app.services.scan_service import fail_interrupted_scans


@asynccontextmanager
async def lifespan(app):
    require_secret_key()
    init_db()
    fail_interrupted_scans()
    yield


app = FastAPI(
    title="CI/CD Pipeline Security Auditor",
    description="An automated tool for identifying security weaknesses in CI/CD pipelines.",
    version="1.0.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.include_router(auth_router)
app.include_router(router)


@app.get("/")
def home():
    return {
        "message": "Welcome to the CI/CD Pipeline Security Auditor",
        "status": "running"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "application": "CI/CD Security Auditor"
    }
