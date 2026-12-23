
from collections.abc import Generator
import os

from dotenv import load_dotenv
from sqlalchemy import URL, create_engine
from sqlalchemy.orm import Session, sessionmaker

load_dotenv()

DB_USER = os.getenv("DB_USER")
DB_PASSWORD = os.getenv("DB_PASSWORD")
DB_HOST = os.getenv("DB_HOST", "localhost")
DB_PORT = int(os.getenv("DB_PORT", "5432"))
DB_NAME = os.getenv("DB_NAME")

DATABASE_URL_ENV = os.getenv("DATABASE_URL")
if DATABASE_URL_ENV:
    if DATABASE_URL_ENV.startswith("postgres://"):
        DATABASE_URL_ENV = "postgresql+psycopg://" + DATABASE_URL_ENV[len("postgres://") :]
    elif DATABASE_URL_ENV.startswith("postgresql://"):
        DATABASE_URL_ENV = "postgresql+psycopg://" + DATABASE_URL_ENV[len("postgresql://") :]
    DATABASE_URL: URL | str = DATABASE_URL_ENV
elif all([DB_USER, DB_PASSWORD, DB_NAME]):
    DATABASE_URL = URL.create(
        drivername="postgresql+psycopg",
        username=DB_USER,
        password=DB_PASSWORD,
        host=DB_HOST,
        port=DB_PORT,
        database=DB_NAME,
    )
else:
    DATABASE_URL = "sqlite:///./supplychain_sentinel.db"

is_sqlite = str(DATABASE_URL).startswith("sqlite")
connect_args = {"check_same_thread": False} if is_sqlite else {}

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=not is_sqlite,
    connect_args=connect_args,
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)


def get_db() -> Generator[Session, None, None]:
    """Yield a request-scoped database session and always close it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
