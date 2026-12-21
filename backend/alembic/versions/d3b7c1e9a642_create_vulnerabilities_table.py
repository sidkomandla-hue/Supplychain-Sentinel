"""create vulnerabilities table

Revision ID: d3b7c1e9a642
Revises: a89e937465d2
Create Date: 2026-11-09 11:08:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d3b7c1e9a642"
down_revision: Union[str, None] = "a89e937465d2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "vulnerabilities",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("component_id", sa.Uuid(), nullable=False),
        sa.Column("cve_id", sa.String(length=50), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=20), nullable=False),
        sa.Column("cvss_score", sa.Float(), nullable=False),
        sa.Column("fixed_version", sa.String(length=50), nullable=True),
        sa.Column("advisory_url", sa.String(length=500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["component_id"],
            ["components.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_vulnerabilities_component_id",
        "vulnerabilities",
        ["component_id"],
        unique=False,
    )
    op.create_index(
        "ix_vulnerabilities_cve_id",
        "vulnerabilities",
        ["cve_id"],
        unique=False,
    )
    op.create_index(
        "ix_vulnerabilities_severity",
        "vulnerabilities",
        ["severity"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_vulnerabilities_severity", table_name="vulnerabilities")
    op.drop_index("ix_vulnerabilities_cve_id", table_name="vulnerabilities")
    op.drop_index("ix_vulnerabilities_component_id", table_name="vulnerabilities")
    op.drop_table("vulnerabilities")
