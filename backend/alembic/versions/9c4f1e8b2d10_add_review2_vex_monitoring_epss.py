"""add review2 vex, threat feeds, monitoring alerts, webhooks, and epss/kev columns

Revision ID: 9c4f1e8b2d10
Revises: 4d8c2a6f1b90
Create Date: 2026-12-01 11:20:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "9c4f1e8b2d10"
down_revision: Union[str, None] = "4d8c2a6f1b90"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    existing_tables = set(sa.inspect(bind).get_table_names())

    # Ensure Review 1 evidence_records & risk_audit_snapshots tables exist before VEX FK
    if "evidence_records" not in existing_tables:
        op.create_table(
            "evidence_records",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("supplier_id", sa.Uuid(), nullable=True),
            sa.Column("component_id", sa.Uuid(), nullable=True),
            sa.Column("evidence_type", sa.String(length=64), nullable=False),
            sa.Column("title", sa.String(length=255), nullable=False),
            sa.Column("file_path", sa.String(length=512), nullable=False),
            sa.Column("sha256_checksum", sa.String(length=64), nullable=False),
            sa.Column("file_size_bytes", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("submitted_by", sa.String(length=128), nullable=False, server_default="system"),
            sa.Column("validity_days_ttl", sa.Integer(), nullable=False, server_default="90"),
            sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("integrity_status", sa.String(length=32), nullable=False, server_default="VERIFIED_AUTHENTIC"),
            sa.ForeignKeyConstraint(["supplier_id"], ["suppliers.id"], ondelete="SET NULL"),
            sa.ForeignKeyConstraint(["component_id"], ["components.id"], ondelete="SET NULL"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_evidence_records_supplier_id", "evidence_records", ["supplier_id"])
        op.create_index("ix_evidence_records_component_id", "evidence_records", ["component_id"])

    if "risk_audit_snapshots" not in existing_tables:
        op.create_table(
            "risk_audit_snapshots",
            sa.Column("id", sa.Uuid(), nullable=False),
            sa.Column("entity_type", sa.String(length=32), nullable=False),
            sa.Column("entity_id", sa.Uuid(), nullable=False),
            sa.Column("risk_score", sa.Float(), nullable=False),
            sa.Column("confidence_score", sa.Float(), nullable=False),
            sa.Column("freshness_score", sa.Float(), nullable=False),
            sa.Column("quadrant", sa.String(length=64), nullable=False),
            sa.Column("trigger_event", sa.String(length=128), nullable=False),
            sa.Column("explanation_narrative", sa.Text(), nullable=False),
            sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_risk_audit_snapshots_entity_id", "risk_audit_snapshots", ["entity_id"])

    # Extend vulnerabilities with EPSS probability, CISA KEV flag, and feed source
    op.add_column("vulnerabilities", sa.Column("epss_score", sa.Float(), nullable=True))
    op.add_column("vulnerabilities", sa.Column("epss_percentile", sa.Float(), nullable=True))
    op.add_column(
        "vulnerabilities",
        sa.Column("is_kev", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column(
        "vulnerabilities",
        sa.Column("source", sa.String(length=32), nullable=False, server_default="KB"),
    )

    # VEX exploitability statements
    op.create_table(
        "vex_statements",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("supplier_id", sa.Uuid(), nullable=True),
        sa.Column("component_id", sa.Uuid(), nullable=True),
        sa.Column("evidence_id", sa.Uuid(), nullable=True),
        sa.Column("cve_id", sa.String(length=64), nullable=False),
        sa.Column("product_name", sa.String(length=255), nullable=False),
        sa.Column("vex_format", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("justification", sa.String(length=128), nullable=True),
        sa.Column("impact_statement", sa.Text(), nullable=True),
        sa.Column("action_statement", sa.Text(), nullable=True),
        sa.Column("document_id", sa.String(length=255), nullable=True),
        sa.Column("author", sa.String(length=255), nullable=True),
        sa.Column("sha256_checksum", sa.String(length=64), nullable=True),
        sa.Column("stated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["supplier_id"], ["suppliers.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["component_id"], ["components.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence_records.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_vex_statements_cve_id", "vex_statements", ["cve_id"])
    op.create_index("ix_vex_statements_component_id", "vex_statements", ["component_id"])
    op.create_index("ix_vex_statements_supplier_id", "vex_statements", ["supplier_id"])
    op.create_index("ix_vex_statements_status", "vex_statements", ["status"])

    # Feed sync telemetry
    op.create_table(
        "feed_sync_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("feed_source", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("components_checked", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cves_ingested", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("epss_enriched", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("details", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_feed_sync_runs_started_at", "feed_sync_runs", ["started_at"])

    # Outbound webhook subscriptions
    op.create_table(
        "webhook_subscriptions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=150), nullable=False),
        sa.Column("target_url", sa.String(length=500), nullable=False),
        sa.Column("secret_token", sa.String(length=255), nullable=True),
        sa.Column("min_trust_threshold", sa.Float(), nullable=False, server_default="70.0"),
        sa.Column("alert_on_tamper", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("alert_on_critical_cve", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )

    # Threat alerts ledger
    op.create_table(
        "threat_alerts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("alert_type", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=20), nullable=False),
        sa.Column("supplier_id", sa.Uuid(), nullable=True),
        sa.Column("component_id", sa.Uuid(), nullable=True),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=True),
        sa.Column("webhook_delivery_status", sa.String(length=32), nullable=False),
        sa.Column("acknowledged", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["supplier_id"], ["suppliers.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["component_id"], ["components.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_threat_alerts_severity", "threat_alerts", ["severity"])
    op.create_index("ix_threat_alerts_created_at", "threat_alerts", ["created_at"])
    op.create_index("ix_threat_alerts_supplier_id", "threat_alerts", ["supplier_id"])


def downgrade() -> None:
    op.drop_index("ix_threat_alerts_supplier_id", table_name="threat_alerts")
    op.drop_index("ix_threat_alerts_created_at", table_name="threat_alerts")
    op.drop_index("ix_threat_alerts_severity", table_name="threat_alerts")
    op.drop_table("threat_alerts")
    op.drop_table("webhook_subscriptions")
    op.drop_index("ix_feed_sync_runs_started_at", table_name="feed_sync_runs")
    op.drop_table("feed_sync_runs")
    op.drop_index("ix_vex_statements_status", table_name="vex_statements")
    op.drop_index("ix_vex_statements_supplier_id", table_name="vex_statements")
    op.drop_index("ix_vex_statements_component_id", table_name="vex_statements")
    op.drop_index("ix_vex_statements_cve_id", table_name="vex_statements")
    op.drop_table("vex_statements")
    op.drop_column("vulnerabilities", "source")
    op.drop_column("vulnerabilities", "is_kev")
    op.drop_column("vulnerabilities", "epss_percentile")
    op.drop_column("vulnerabilities", "epss_score")
