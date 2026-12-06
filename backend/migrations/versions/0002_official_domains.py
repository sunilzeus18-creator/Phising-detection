from alembic import op
import sqlalchemy as sa

revision = "0002_official_domains"
down_revision = "0001_auth_ownership"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    if "official_domains" not in sa.inspect(bind).get_table_names():
        op.create_table(
            "official_domains",
            sa.Column("brand_key", sa.String(length=64), primary_key=True),
            sa.Column("brand", sa.String(length=100), nullable=False),
            sa.Column("official_domain", sa.String(length=253), nullable=False),
            sa.Column("alternate_domains", sa.JSON(), nullable=False),
            sa.Column("approved_subdomains", sa.JSON(), nullable=False),
            sa.Column("aliases", sa.JSON(), nullable=False),
            sa.Column("category", sa.String(length=40), nullable=False),
            sa.Column("source", sa.String(length=512), nullable=False),
            sa.Column("last_verified_at", sa.String(length=40), nullable=True),
            sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
        )


def downgrade():
    raise NotImplementedError("This security reference migration is intentionally irreversible.")
