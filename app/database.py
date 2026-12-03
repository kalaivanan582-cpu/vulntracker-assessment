from sqlalchemy import create_engine, text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

from config import DATABASE_URL

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _escape_like(value: str) -> str:
    """Make LIKE wildcards in user input literal (used with ESCAPE '\\')."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def search_scans_by_query(db, query: str, owner_id: int) -> list:
    """Search one user's scans. User input only ever travels as a bound parameter."""
    sql = text(
        "SELECT id, title, description, severity, status, cve_id, "
        "affected_component, owner_id, created_at FROM scan_results "
        "WHERE owner_id = :owner_id AND ("
        "title LIKE :pattern ESCAPE '\\' OR "
        "description LIKE :pattern ESCAPE '\\' OR "
        "cve_id LIKE :pattern ESCAPE '\\')"
    )
    result = db.execute(sql, {"owner_id": owner_id, "pattern": f"%{_escape_like(query)}%"})
    return [dict(row._mapping) for row in result]
