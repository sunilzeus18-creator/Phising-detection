import os

from alembic import context
from sqlalchemy import engine_from_config, pool

from app.storage import Base

config = context.config
target_metadata = Base.metadata


def run_migrations_offline():
    url = os.getenv("DATABASE_ADMIN_URL") or os.getenv("DATABASE_URL", "sqlite:///./phishguard.db")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    connection = config.attributes.get("connection")
    if connection is not None:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()
        return

    section = config.get_section(config.config_ini_section)
    section["sqlalchemy.url"] = os.getenv("DATABASE_ADMIN_URL") or os.getenv(
        "DATABASE_URL", "sqlite:///./phishguard.db"
    )
    connectable = engine_from_config(section, prefix="sqlalchemy.", poolclass=pool.NullPool)
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
