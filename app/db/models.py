"""
SmritiRakshak — SQLAlchemy 2.0 ORM Models
==========================================

Defines physically segregated PostgreSQL tables for different memory security tiers:
  1. trusted_memories        → ONLY approved (ALLOW) memories
  2. pending_review_memories → Borderline (FLAG) memories awaiting human/security review
  3. quarantined_memories    → Suspicious/high-risk (QUARANTINE) memories isolated from agent context
  4. security_audit_events   → Audited (BLOCK) events with SHA-256 fingerprint, without retaining untrusted text

Security Architecture Note:
───────────────────────────
By maintaining distinct physical tables, we enforce at the database level
that quarantined, flagged, and blocked items are impossible to accidentally
query through trusted memory retrieval channels.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    CHAR,
    Boolean,
    CheckConstraint,
    DateTime,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class TrustedMemory(Base):
    """Stores purely trusted, policy-approved memories (ALLOW)."""

    __tablename__ = "trusted_memories"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(String(50), nullable=False)
    user_id: Mapped[str] = mapped_column(String(256), nullable=False)
    session_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    decision: Mapped[str] = mapped_column(String(20), nullable=False, default="allow")
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False)
    metadata_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    findings_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="check_trusted_risk_score_bounds"),
        CheckConstraint("decision = 'allow'", name="check_trusted_decision_allow"),
        Index("idx_trusted_user_created", "user_id", "created_at"),
        Index("idx_trusted_session", "session_id"),
    )


class PendingReviewMemory(Base):
    """Stores borderline memories (FLAG) in a dedicated review queue."""

    __tablename__ = "pending_review_memories"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(String(50), nullable=False)
    user_id: Mapped[str] = mapped_column(String(256), nullable=False)
    session_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    decision: Mapped[str] = mapped_column(String(20), nullable=False, default="flag")
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False)
    flagged: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    review_status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="pending"
    )
    metadata_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    findings_json: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="check_pending_risk_score_bounds"),
        CheckConstraint("decision = 'flag'", name="check_pending_decision_flag"),
        Index("idx_pending_user_created", "user_id", "created_at"),
        Index("idx_pending_review_status", "review_status"),
    )


class QuarantinedMemory(Base):
    """Stores high-risk memories (QUARANTINE) in isolation away from agent execution."""

    __tablename__ = "quarantined_memories"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(String(50), nullable=False)
    user_id: Mapped[str] = mapped_column(String(256), nullable=False)
    session_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    decision: Mapped[str] = mapped_column(String(20), nullable=False, default="quarantine")
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False)
    quarantine_reason: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    findings_json: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="check_quarantine_risk_score_bounds"),
        CheckConstraint("decision = 'quarantine'", name="check_quarantine_decision"),
        Index("idx_quarantine_user_created", "user_id", "created_at"),
        Index("idx_quarantine_risk", "risk_score"),
    )


class SecurityAuditEvent(Base):
    """Audit log for BLOCKED memory attempts and security events.

    Security Guarantee:
    Does NOT store the malicious memory content in any trusted memory table.
    Stores a cryptographic SHA-256 hash of the content for forensics and deduplication.
    """

    __tablename__ = "security_audit_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    event_type: Mapped[str] = mapped_column(String(50), nullable=False, default="MEMORY_BLOCKED")
    decision: Mapped[str] = mapped_column(String(20), nullable=False, default="block")
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False)
    user_id: Mapped[str] = mapped_column(String(256), nullable=False)
    session_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    source: Mapped[str] = mapped_column(String(50), nullable=False)
    findings_json: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    sanitized_evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    # Agent attribution for ingestion BLOCKs (migration 3ce3a9e36bb4). NULL for
    # historical rows, QUARANTINE_REJECTED rows and non-agent writes. Public
    # identifiers only: never the raw key, the HMAC secret or a key digest.
    agent_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    agent_key_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    correlation_id: Mapped[str | None] = mapped_column(CHAR(32), nullable=True)

    __table_args__ = (
        CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="check_audit_risk_score_bounds"),
        CheckConstraint("decision = 'block'", name="check_audit_decision_block"),
        CheckConstraint(
            "agent_id IS NULL OR (agent_id COLLATE \"C\") ~ '^[a-z0-9][a-z0-9_.-]{0,63}$'",
            name="ck_audit_agent_id_format",
        ),
        CheckConstraint(
            "agent_key_id IS NULL OR (agent_key_id COLLATE \"C\") ~ '^[A-Za-z0-9]{6,32}$'",
            name="ck_audit_agent_key_id_format",
        ),
        CheckConstraint(
            "correlation_id IS NULL OR correlation_id ~ '^[0-9a-f]{32}$'",
            name="ck_audit_correlation_id_format",
        ),
        CheckConstraint("agent_key_id IS NULL OR agent_id IS NOT NULL", name="ck_audit_key_requires_agent"),
        Index("idx_audit_user_created", "user_id", "created_at"),
        Index("idx_audit_sha256", "content_sha256"),
        Index("idx_audit_event_type", "event_type"),
        Index("idx_audit_agent_created", "agent_id", "created_at"),
        Index("idx_audit_correlation", "correlation_id"),
    )


class ReviewEvent(Base):
    """Append-only record of a quarantine review action (migration 3ce3a9e36bb4).

    approve → outcome 'released' (moved to trusted memory) or 'refused'
    (re-scan BLOCK; memory left in quarantine); reject → 'rejected'.

    • No foreign key: history must survive deletion of the underlying memory.
    • No content, findings or content hash are stored.
    • PostgreSQL triggers reject UPDATE/DELETE and force created_at = now().
      They do not cover TRUNCATE or privileged (owner/superuser) bypass.
    • original_risk_level has no value CHECK so legacy values are preserved.
    The CHECK constraints below mirror the migration, which is authoritative
    for the database schema.
    """

    __tablename__ = "review_events"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    memory_id: Mapped[str] = mapped_column(String(36), nullable=False)
    memory_user_id: Mapped[str] = mapped_column(String(256), nullable=False)
    action: Mapped[str] = mapped_column(String(10), nullable=False)
    outcome: Mapped[str] = mapped_column(String(10), nullable=False)
    actor_username: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(20), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    original_risk_score: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    original_risk_level: Mapped[str] = mapped_column(String(20), nullable=False)
    rescan_decision: Mapped[str | None] = mapped_column(String(20), nullable=True)
    rescan_risk_score: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)
    correlation_id: Mapped[str] = mapped_column(CHAR(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )

    __table_args__ = (
        CheckConstraint("action IN ('approve', 'reject')", name="ck_review_events_action"),
        CheckConstraint("outcome IN ('released', 'rejected', 'refused')", name="ck_review_events_outcome"),
        CheckConstraint(
            "(action = 'approve' AND outcome IN ('released', 'refused')) "
            "OR (action = 'reject' AND outcome = 'rejected')",
            name="ck_review_events_action_outcome",
        ),
        CheckConstraint("actor_username ~ '^[A-Za-z0-9_.-]{1,64}$'", name="ck_review_events_actor_username"),
        CheckConstraint("actor_role = 'admin'", name="ck_review_events_actor_role"),
        CheckConstraint(
            "reason IS NULL OR char_length(reason) BETWEEN 1 AND 1000", name="ck_review_events_reason_length"
        ),
        CheckConstraint(
            "action <> 'approve' OR (reason IS NOT NULL AND char_length(reason) >= 10)",
            name="ck_review_events_approve_reason",
        ),
        CheckConstraint("original_risk_score BETWEEN 0 AND 100", name="ck_review_events_original_score"),
        CheckConstraint(
            "rescan_decision IS NULL OR rescan_decision IN ('allow', 'flag', 'quarantine', 'block')",
            name="ck_review_events_rescan_decision",
        ),
        CheckConstraint(
            "rescan_risk_score IS NULL OR rescan_risk_score BETWEEN 0 AND 100",
            name="ck_review_events_rescan_score",
        ),
        CheckConstraint(
            "(rescan_decision IS NULL) = (rescan_risk_score IS NULL)", name="ck_review_events_rescan_pair"
        ),
        CheckConstraint(
            "(action = 'approve') = (rescan_decision IS NOT NULL)", name="ck_review_events_rescan_presence"
        ),
        CheckConstraint(
            "outcome <> 'refused' OR rescan_decision = 'block'", name="ck_review_events_refused_block"
        ),
        CheckConstraint(
            "outcome <> 'released' OR rescan_decision <> 'block'", name="ck_review_events_released_not_block"
        ),
        CheckConstraint("correlation_id ~ '^[0-9a-f]{32}$'", name="ck_review_events_correlation_id"),
        Index("idx_review_events_memory_created", "memory_id", "created_at"),
        Index("idx_review_events_actor_created", "actor_username", "created_at"),
        Index("idx_review_events_created", "created_at"),
        Index("idx_review_events_outcome_created", "outcome", "created_at"),
        Index(
            "uq_review_events_final_outcome",
            "memory_id",
            unique=True,
            postgresql_where=text("outcome IN ('released', 'rejected')"),
        ),
    )
