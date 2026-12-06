from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine


def upgrade_database(database_url: str) -> None:
    config = Config(str(Path(__file__).resolve().parent.parent / "alembic.ini"))
    engine = create_engine(database_url, pool_pre_ping=True)
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
