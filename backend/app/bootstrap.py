import os

from .migrations import upgrade_database

ADMIN_URL = os.getenv("DATABASE_ADMIN_URL")
if not ADMIN_URL:
    raise RuntimeError("DATABASE_ADMIN_URL is required for database bootstrap")

upgrade_database(ADMIN_URL)
