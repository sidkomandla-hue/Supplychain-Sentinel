"""replace user admin flag with roles

Revision ID: 2a7c9f4e1b63
Revises: 8f1b6d2a4c90
Create Date: 2026-11-12 19:03:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "2a7c9f4e1b63"
down_revision: Union[str, None] = "8f1b6d2a4c90"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column(
            "role",
            sa.String(length=16),
            nullable=True,
        ),
    )
    op.execute(
        sa.text(
            "UPDATE users SET role = CASE WHEN is_admin IS TRUE "
            "THEN 'admin' ELSE 'analyst' END"
        )
    )
    op.drop_column("users", "is_admin")
    with op.batch_alter_table("users") as batch_op:
        batch_op.alter_column("role", existing_type=sa.String(length=16), nullable=False)
        batch_op.create_check_constraint(
            "user_role",
            "role IN ('admin', 'analyst', 'viewer')",
        )


def downgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_constraint("user_role", type_="check")
    op.add_column(
        "users",
        sa.Column(
            "is_admin",
            sa.Boolean(),
            nullable=True,
        ),
    )
    op.execute(sa.text("UPDATE users SET is_admin = (role = 'admin')"))
    op.drop_column("users", "role")
    with op.batch_alter_table("users") as batch_op:
        batch_op.alter_column("is_admin", existing_type=sa.Boolean(), nullable=False)
