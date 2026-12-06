"""Alembic environment. Migrations run as the owner role (ACIP_DATABASE_ADMIN_URL)."""
from alembic import context
from sqlalchemy import create_engine

from apps.api.settings import Settings

url = context.get_x_argument(as_dictionary=True).get("url") or Settings().database_admin_url


def run() -> None:
    engine = create_engine(url)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=None)
        with context.begin_transaction():
            context.run_migrations()


run()
