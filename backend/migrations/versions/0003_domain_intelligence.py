from alembic import op
import sqlalchemy as sa

revision = "0003_domain_intelligence"
down_revision = "0002_official_domains"
branch_labels = None
depends_on = None


def _tables(bind):
    return set(sa.inspect(bind).get_table_names())


def _indexes(bind, table_name):
    return {index["name"] for index in sa.inspect(bind).get_indexes(table_name)}


def _create_index_if_missing(bind, table_name, name, columns, unique=False):
    if name not in _indexes(bind, table_name):
        op.create_index(name, table_name, columns, unique=unique)


def upgrade():
    bind = op.get_bind()
    tables = _tables(bind)

    if "domain_intelligence" not in tables:
        op.create_table(
            "domain_intelligence",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("domain", sa.String(length=253), nullable=False),
            sa.Column("normalized_domain", sa.String(length=253), nullable=False),
            sa.Column("registrable_domain", sa.String(length=253), nullable=True),
            sa.Column("unicode_domain", sa.String(length=253), nullable=True),
            sa.Column("brand_name", sa.String(length=128), nullable=True),
            sa.Column("legitimate_domain", sa.String(length=253), nullable=True),
            sa.Column("classification", sa.String(length=32), nullable=False),
            sa.Column("attack_technique", sa.String(length=64), nullable=True),
            sa.Column("risk_level", sa.String(length=16), nullable=False),
            sa.Column("source", sa.String(length=64), nullable=False),
            sa.Column("source_reference", sa.String(length=512), nullable=True),
            sa.Column("original_label", sa.String(length=64), nullable=True),
            sa.Column("verification_status", sa.String(length=64), nullable=False),
            sa.Column("evidence", sa.Text(), nullable=True),
            sa.Column("first_seen", sa.DateTime(), nullable=True),
            sa.Column("last_seen", sa.DateTime(), nullable=True),
            sa.Column("imported_at", sa.DateTime(), nullable=False),
            sa.UniqueConstraint("normalized_domain", name="uq_domain_intel_normalized_domain"),
        )
    _create_index_if_missing(bind, "domain_intelligence", "ix_domain_intel_registrable_domain", ["registrable_domain"])
    _create_index_if_missing(bind, "domain_intelligence", "ix_domain_intel_classification", ["classification"])
    _create_index_if_missing(bind, "domain_intelligence", "ix_domain_intel_risk_level", ["risk_level"])
    _create_index_if_missing(bind, "domain_intelligence", "ix_domain_intel_source", ["source"])
    _create_index_if_missing(bind, "domain_intelligence", "ix_domain_intel_brand_name", ["brand_name"])
    _create_index_if_missing(bind, "domain_intelligence", "ix_domain_intel_class_source", ["classification", "source"])

    if "dataset_import_runs" not in tables:
        op.create_table(
            "dataset_import_runs",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("source", sa.String(length=64), nullable=False),
            sa.Column("status", sa.String(length=32), nullable=False),
            sa.Column("dataset_file", sa.String(length=512), nullable=True),
            sa.Column("total_rows", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("imported_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("updated_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("skipped_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("error_message", sa.Text(), nullable=True),
            sa.Column("started_at", sa.DateTime(), nullable=False),
            sa.Column("finished_at", sa.DateTime(), nullable=True),
        )
    _create_index_if_missing(bind, "dataset_import_runs", "ix_dataset_import_runs_source", ["source"])


def downgrade():
    raise NotImplementedError("This domain intelligence migration is intentionally irreversible.")
