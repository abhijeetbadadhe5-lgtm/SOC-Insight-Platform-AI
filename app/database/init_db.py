from app.database.base import Base
from app.database.session import engine, SessionLocal
from app.utils.logger import app_logger


def create_tables():
    Base.metadata.create_all(bind=engine)
    app_logger.info("Database tables created")


def drop_tables():
    Base.metadata.drop_all(bind=engine)
    app_logger.info("Database tables dropped")


def check_db_connection() -> bool:
    try:
        db = SessionLocal()
        from sqlalchemy import text
        db.execute(text("SELECT 1"))
        db.close()
        return True
    except Exception as e:
        app_logger.error(f"Database connection failed: {e}")
        return False


def get_table_names() -> list:
    from sqlalchemy import inspect
    inspector = inspect(engine)
    return inspector.get_table_names()


def get_table_row_counts() -> dict:
    counts = {}
    try:
        db = SessionLocal()
        from sqlalchemy import text
        for table in get_table_names():
            result = db.execute(text(f"SELECT COUNT(*) FROM {table}"))
            counts[table] = result.scalar()
        db.close()
    except Exception as e:
        app_logger.error(f"Error getting row counts: {e}")
    return counts


def init_db():
    app_logger.info("Initializing database...")
    create_tables()
    if check_db_connection():
        app_logger.info("Database initialized successfully")
        tables = get_table_names()
        app_logger.info(f"Tables: {tables}")
    else:
        app_logger.error("Database initialization failed")