from logging.config import fileConfig

from alembic import context
from app import models
from app.db.base import Base
from app.db.session import DATABASE_URL, engine

config = context.config
if config.config_file_name is not None and config.get_section("loggers") is not None:
    fileConfig(config.config_file_name)

_registered_model_tables = {
    model.__tablename__
    for model in (
        models.Supplier,
        models.Component,
        models.SupplierComponent,
        models.User,
    )
}
if not _registered_model_tables <= Base.metadata.tables.keys():
    raise RuntimeError("Application models are not registered with Base")

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=DATABASE_URL,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    with engine.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
