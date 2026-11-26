from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.core.config import DATABASE_URL

# SQLite connections are used from the background scan thread as well
# as request threads, so the same-thread check must be disabled.
connect_args = (
    {"check_same_thread": False}
    if DATABASE_URL.startswith("sqlite")
    else {}
)

engine = create_engine(DATABASE_URL, connect_args=connect_args)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    expire_on_commit=False
)


class Base(DeclarativeBase):
    pass


def get_db():
    """FastAPI dependency that provides a database session per request."""

    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()


def init_db():
    """Create all tables that do not exist yet."""

    from app.database import models  # noqa: F401  (registers the models)

    Base.metadata.create_all(bind=engine)
