"""review_events table and BLOCK agent attribution (Stage D1)

Revision ID: 3ce3a9e36bb4
Revises: 1c4c4d54a307
Create Date: 2026-12-01

Adds:
  • review_events — append-only record of quarantine review actions
    (approve → released | refused, reject → rejected).
  • security_audit_events.agent_id / agent_key_id / correlation_id — nullable
    attribution for agent-originated ingestion BLOCKs. Existing rows stay NULL
    (no backfill). The existing decision='block' CHECK is untouched.

Append-only enforcement (PostgreSQL triggers)
  • INSERT is permitted; a BEFORE INSERT trigger forces created_at = now(), so
    the application cannot back-date an event.
  • UPDATE and DELETE raise SQLSTATE 42501 (insufficient_privilege).
  • LIMITATIONS — row triggers do NOT fire on TRUNCATE, and they cannot stop
    the table owner or a superuser from disabling or dropping triggers,
    dropping/truncating the table, using session_replication_role = replica,
    or restoring an altered dump. These triggers prevent application
    mistakes, not privileged tampering. In production the application role
    must not own this table and must not hold TRUNCATE, UPDATE or DELETE on it
    (grant only INSERT, SELECT).

Downgrade policy
  Refuses (raises before any DDL) if review_events has any row or any
  attribution column holds non-NULL data, so audit history is never silently
  destroyed. Checks run under ACCESS EXCLUSIVE locks.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "3ce3a9e36bb4"
down_revision: Union[str, Sequence[str], None] = "1c4c4d54a307"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

USERNAME_RE = r"^[A-Za-z0-9_.-]{1,64}$"
AGENT_ID_RE = r"^[a-z0-9][a-z0-9_.-]{0,63}$"
KEY_ID_RE = r"^[A-Za-z0-9]{6,32}$"
CORRELATION_RE = r"^[0-9a-f]{32}$"


def upgrade() -> None:
    # ── review_events ────────────────────────────────────────────────
    op.create_table(
        "review_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True,
                  server_default=sa.text("gen_random_uuid()")),
        sa.Column("memory_id", sa.String(36), nullable=False),
        sa.Column("memory_user_id", sa.String(256), nullable=False),
        sa.Column("action", sa.String(10), nullable=False),
        sa.Column("outcome", sa.String(10), nullable=False),
        sa.Column("actor_username", sa.String(64), nullable=False),
        sa.Column("actor_role", sa.String(20), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("original_risk_score", sa.SmallInteger(), nullable=False),
        sa.Column("original_risk_level", sa.String(20), nullable=False),  # no value CHECK: legacy values preserved
        sa.Column("rescan_decision", sa.String(20), nullable=True),
        sa.Column("rescan_risk_score", sa.SmallInteger(), nullable=True),
        sa.Column("correlation_id", sa.CHAR(32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.CheckConstraint("action IN ('approve', 'reject')", name="ck_review_events_action"),
        sa.CheckConstraint("outcome IN ('released', 'rejected', 'refused')", name="ck_review_events_outcome"),
        sa.CheckConstraint(
            "(action = 'approve' AND outcome IN ('released', 'refused')) "
            "OR (action = 'reject' AND outcome = 'rejected')",
            name="ck_review_events_action_outcome",
        ),
        sa.CheckConstraint(f"actor_username ~ '{USERNAME_RE}'", name="ck_review_events_actor_username"),
        sa.CheckConstraint("actor_role = 'admin'", name="ck_review_events_actor_role"),
        sa.CheckConstraint(
            "reason IS NULL OR char_length(reason) BETWEEN 1 AND 1000", name="ck_review_events_reason_length"
        ),
        sa.CheckConstraint(
            "action <> 'approve' OR (reason IS NOT NULL AND char_length(reason) >= 10)",
            name="ck_review_events_approve_reason",
        ),
        sa.CheckConstraint(
            "original_risk_score BETWEEN 0 AND 100", name="ck_review_events_original_score"
        ),
        sa.CheckConstraint(
            "rescan_decision IS NULL OR rescan_decision IN ('allow', 'flag', 'quarantine', 'block')",
            name="ck_review_events_rescan_decision",
        ),
        sa.CheckConstraint(
            "rescan_risk_score IS NULL OR rescan_risk_score BETWEEN 0 AND 100",
            name="ck_review_events_rescan_score",
        ),
        sa.CheckConstraint(
            "(rescan_decision IS NULL) = (rescan_risk_score IS NULL)", name="ck_review_events_rescan_pair"
        ),
        sa.CheckConstraint(
            "(action = 'approve') = (rescan_decision IS NOT NULL)", name="ck_review_events_rescan_presence"
        ),
        sa.CheckConstraint(
            "outcome <> 'refused' OR rescan_decision = 'block'", name="ck_review_events_refused_block"
        ),
        sa.CheckConstraint(
            "outcome <> 'released' OR rescan_decision <> 'block'", name="ck_review_events_released_not_block"
        ),
        sa.CheckConstraint(f"correlation_id ~ '{CORRELATION_RE}'", name="ck_review_events_correlation_id"),
    )
    op.create_index("idx_review_events_memory_created", "review_events", ["memory_id", "created_at"])
    op.create_index("idx_review_events_actor_created", "review_events", ["actor_username", "created_at"])
    op.create_index("idx_review_events_created", "review_events", ["created_at"])
    op.create_index("idx_review_events_outcome_created", "review_events", ["outcome", "created_at"])
    op.create_index(
        "uq_review_events_final_outcome", "review_events", ["memory_id"], unique=True,
        postgresql_where=sa.text("outcome IN ('released', 'rejected')"),
    )

    op.execute(
        """
        CREATE FUNCTION review_events_append_only() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'review_events is append-only: % is not permitted', TG_OP
                USING ERRCODE = '42501';
        END
        $$;
        """
    )
    op.execute(
        """
        CREATE FUNCTION review_events_set_created_at() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            NEW.created_at := now();
            RETURN NEW;
        END
        $$;
        """
    )
    op.execute(
        "CREATE TRIGGER trg_review_events_no_update_delete BEFORE UPDATE OR DELETE ON review_events "
        "FOR EACH ROW EXECUTE FUNCTION review_events_append_only();"
    )
    op.execute(
        "CREATE TRIGGER trg_review_events_created_at BEFORE INSERT ON review_events "
        "FOR EACH ROW EXECUTE FUNCTION review_events_set_created_at();"
    )

    # ── security_audit_events attribution (nullable; no backfill) ────
    op.add_column("security_audit_events", sa.Column("agent_id", sa.String(64), nullable=True))
    op.add_column("security_audit_events", sa.Column("agent_key_id", sa.String(32), nullable=True))
    op.add_column("security_audit_events", sa.Column("correlation_id", sa.CHAR(32), nullable=True))
    op.create_check_constraint(
        "ck_audit_agent_id_format", "security_audit_events",
        f"agent_id IS NULL OR (agent_id COLLATE \"C\") ~ '{AGENT_ID_RE}'",
    )
    op.create_check_constraint(
        "ck_audit_agent_key_id_format", "security_audit_events",
        f"agent_key_id IS NULL OR (agent_key_id COLLATE \"C\") ~ '{KEY_ID_RE}'",
    )
    op.create_check_constraint(
        "ck_audit_correlation_id_format", "security_audit_events",
        f"correlation_id IS NULL OR correlation_id ~ '{CORRELATION_RE}'",
    )
    op.create_check_constraint(
        "ck_audit_key_requires_agent", "security_audit_events",
        "agent_key_id IS NULL OR agent_id IS NOT NULL",
    )
    op.create_index("idx_audit_agent_created", "security_audit_events", ["agent_id", "created_at"])
    op.create_index("idx_audit_correlation", "security_audit_events", ["correlation_id"])


def downgrade() -> None:
    # Lock both tables so no row can appear between the checks and the DDL.
    op.execute("LOCK TABLE review_events IN ACCESS EXCLUSIVE MODE")
    op.execute("LOCK TABLE security_audit_events IN ACCESS EXCLUSIVE MODE")
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM review_events) THEN
                RAISE EXCEPTION 'Refusing downgrade: review_events contains audit records'
                    USING ERRCODE = '55000';
            END IF;
            IF EXISTS (
                SELECT 1 FROM security_audit_events
                WHERE agent_id IS NOT NULL OR agent_key_id IS NOT NULL OR correlation_id IS NOT NULL
            ) THEN
                RAISE EXCEPTION 'Refusing downgrade: security_audit_events contains agent attribution data'
                    USING ERRCODE = '55000';
            END IF;
        END
        $$;
        """
    )

    op.drop_index("idx_audit_correlation", table_name="security_audit_events")
    op.drop_index("idx_audit_agent_created", table_name="security_audit_events")
    op.drop_constraint("ck_audit_key_requires_agent", "security_audit_events", type_="check")
    op.drop_constraint("ck_audit_correlation_id_format", "security_audit_events", type_="check")
    op.drop_constraint("ck_audit_agent_key_id_format", "security_audit_events", type_="check")
    op.drop_constraint("ck_audit_agent_id_format", "security_audit_events", type_="check")
    op.drop_column("security_audit_events", "correlation_id")
    op.drop_column("security_audit_events", "agent_key_id")
    op.drop_column("security_audit_events", "agent_id")

    op.execute("DROP TRIGGER trg_review_events_created_at ON review_events")
    op.execute("DROP TRIGGER trg_review_events_no_update_delete ON review_events")
    op.execute("DROP FUNCTION review_events_set_created_at()")
    op.execute("DROP FUNCTION review_events_append_only()")
    op.drop_index("uq_review_events_final_outcome", table_name="review_events")
    op.drop_index("idx_review_events_outcome_created", table_name="review_events")
    op.drop_index("idx_review_events_created", table_name="review_events")
    op.drop_index("idx_review_events_actor_created", table_name="review_events")
    op.drop_index("idx_review_events_memory_created", table_name="review_events")
    op.drop_table("review_events")
