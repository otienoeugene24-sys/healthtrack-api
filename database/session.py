from sqlmodel import SQLModel, Session, create_engine

# SQLite file DB - fine for lab/dev purposes. Swap for Postgres URL in production.
DATABASE_URL = "sqlite:///./healthtrack.db"

connect_args = {"check_same_thread": False}
engine = create_engine(DATABASE_URL, echo=False, connect_args=connect_args)


def create_db_and_tables():
    """Import all models here so SQLModel.metadata knows about every table,
    then create them if they don't already exist."""
    from models.user import User  # noqa: F401
    from models.patient import Patient  # noqa: F401
    from models.blacklist import TokenBlacklist  # noqa: F401

    SQLModel.metadata.create_all(engine)


def get_session():
    with Session(engine) as session:
        yield session