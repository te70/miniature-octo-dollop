from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from server.models import Base

# SQLite database stored in the server directory
DATABASE_URL = "sqlite:///./c2_server.db"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}  # Needed for SQLite + FastAPI
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db():
    """Create all tables if they don't exist."""
    Base.metadata.create_all(bind=engine)


def get_db():
    """
    FastAPI dependency that provides a database session per request
    and ensures it's closed after the request completes.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()