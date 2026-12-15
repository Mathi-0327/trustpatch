"""SQLAlchemy engine and session management (SQLite + Supabase PostgreSQL)."""

from collections.abc import Generator
from functools import lru_cache

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.db.tables import Base


def normalize_database_url(database_url: str) -> str:
    """Normalise Postgres URLs from Supabase/Render to use psycopg v3 driver."""
    url = database_url.strip()
    if url.startswith("postgres://"):
        url = "postgresql+psycopg://" + url[len("postgres://") :]
    elif url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://") :]

    if url.startswith("postgresql+psycopg://") and "sslmode=" not in url:
        is_local = "localhost" in url or "127.0.0.1" in url
        if not is_local:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}sslmode=require"
    return url


def create_db_engine(database_url: str) -> Engine:
    """Create SQLAlchemy engine with SQLite FK support or Postgres pool pre-ping."""
    norm_url = normalize_database_url(database_url)
    is_sqlite = norm_url.startswith("sqlite")
    kwargs: dict[str, object] = {"future": True}
    if is_sqlite:
        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in norm_url:
            kwargs["poolclass"] = StaticPool
    else:
        kwargs["pool_pre_ping"] = True
        kwargs["pool_recycle"] = 300

    engine = create_engine(norm_url, **kwargs)

    if is_sqlite:

        @event.listens_for(engine, "connect")
        def _enable_sqlite_fk(dbapi_conn: object, _conn_record: object) -> None:
            cursor = dbapi_conn.cursor()  # type: ignore[attr-defined]
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    """Return cached singleton database engine."""
    settings = get_settings()
    return create_db_engine(settings.database_url)


def init_db(engine: Engine | None = None) -> None:
    """Create all database tables if they do not exist."""
    target = engine or get_engine()
    Base.metadata.create_all(bind=target)


def get_session_factory(engine: Engine | None = None) -> sessionmaker[Session]:
    """Return configured SQLAlchemy sessionmaker."""
    target = engine or get_engine()
    return sessionmaker(bind=target, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db_session() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy session."""
    factory = get_session_factory()
    session = factory()
    try:
        yield session
    finally:
        session.close()
