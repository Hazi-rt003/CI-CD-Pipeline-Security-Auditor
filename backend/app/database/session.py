from sqlalchemy import create_engine, inspect, text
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
    add_missing_columns()


def add_missing_columns():
    """Upgrade databases created before user accounts were added.

    create_all() only creates missing tables, not missing columns, so
    the scans.user_id column is added here. Existing scans keep a NULL
    owner and are hidden from every user.
    """

    columns = {column["name"] for column in inspect(engine).get_columns("scans")}

    if "user_id" not in columns:
        with engine.begin() as connection:
            connection.execute(text(
                "ALTER TABLE scans ADD COLUMN user_id INTEGER "
                "REFERENCES users(id)"
            ))
            connection.execute(text(
                "CREATE INDEX IF NOT EXISTS ix_scans_user_id ON scans (user_id)"
            ))
