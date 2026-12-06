from alembic import op
import sqlalchemy as sa

revision = "0001_auth_ownership"
down_revision = None
branch_labels = None
depends_on = None


def _tables(bind):
    return set(sa.inspect(bind).get_table_names())


def _columns(bind, table_name):
    return {column["name"] for column in sa.inspect(bind).get_columns(table_name)}


def _indexes(bind, table_name):
    return {index["name"] for index in sa.inspect(bind).get_indexes(table_name)}


def _create_index_if_missing(bind, table_name, name, columns, unique=False):
    if name not in _indexes(bind, table_name):
        op.create_index(name, table_name, columns, unique=unique)


def upgrade():
    bind = op.get_bind()
    tables = _tables(bind)

    if "users" not in tables:
        op.create_table(
            "users",
            sa.Column("id", sa.String(length=32), primary_key=True),
            sa.Column("email", sa.String(length=128), nullable=False),
            sa.Column("password_hash", sa.String(length=512), nullable=False),
            sa.Column("role", sa.String(length=20), nullable=False, server_default="user"),
            sa.Column("token_version", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
    _create_index_if_missing(bind, "users", "ix_users_email", ["email"], unique=True)

    if "scans" not in tables:
        op.create_table(
            "scans",
            sa.Column("id", sa.String(length=32), primary_key=True),
            sa.Column("user_id", sa.String(length=32), sa.ForeignKey("users.id", name="fk_scans_user_id_users"), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("verdict", sa.String(length=20), nullable=False),
            sa.Column("risk_score", sa.Integer(), nullable=False),
            sa.Column("payload", sa.Text(), nullable=False),
        )
    elif "user_id" not in _columns(bind, "scans"):
        with op.batch_alter_table("scans") as batch:
            batch.add_column(
                sa.Column("user_id", sa.String(length=32), sa.ForeignKey("users.id", name="fk_scans_user_id_users"), nullable=True)
            )
    _create_index_if_missing(bind, "scans", "ix_scans_user_id", ["user_id"])

    if "feedback" not in tables:
        op.create_table(
            "feedback",
            sa.Column("id", sa.String(length=32), primary_key=True),
            sa.Column("user_id", sa.String(length=32), sa.ForeignKey("users.id", name="fk_feedback_user_id_users"), nullable=True),
            sa.Column("scan_id", sa.String(length=32), sa.ForeignKey("scans.id"), nullable=False),
            sa.Column("note", sa.Text(), nullable=False, server_default=""),
        )
    elif "user_id" not in _columns(bind, "feedback"):
        with op.batch_alter_table("feedback") as batch:
            batch.add_column(
                sa.Column("user_id", sa.String(length=32), sa.ForeignKey("users.id", name="fk_feedback_user_id_users"), nullable=True)
            )
    _create_index_if_missing(bind, "feedback", "ix_feedback_user_id", ["user_id"])
    _create_index_if_missing(bind, "feedback", "ix_feedback_scan_id", ["scan_id"])

    if "refresh_tokens" not in tables:
        op.create_table(
            "refresh_tokens",
            sa.Column("token_hash", sa.String(length=64), primary_key=True),
            sa.Column("user_id", sa.String(length=32), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("family_id", sa.String(length=32), nullable=False),
            sa.Column("expires_at", sa.DateTime(), nullable=False),
            sa.Column("used_at", sa.DateTime(), nullable=True),
            sa.Column("revoked_at", sa.DateTime(), nullable=True),
        )
    _create_index_if_missing(bind, "refresh_tokens", "ix_refresh_tokens_user_id", ["user_id"])
    _create_index_if_missing(bind, "refresh_tokens", "ix_refresh_tokens_family_id", ["family_id"])


def downgrade():
    raise NotImplementedError("This security migration is intentionally irreversible.")
