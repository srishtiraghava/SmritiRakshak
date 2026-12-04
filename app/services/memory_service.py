"""
SmritiRakshak — Memory Security Service
========================================

Orchestrates the end-to-end memory inspection and storage workflow:
  1. Input validation (via MemoryInput schema)
  2. Threat detection (via detector.scan_content)
  3. Risk scoring (via risk_scorer.calculate_risk)
  4. Policy enforcement (via policy_engine.evaluate_risk_assessment)
  5. Segregated storage based on decision:
     - ALLOW      → Trusted memory repository
     - FLAG       → Pending-review repository (flagged, not trusted)
     - QUARANTINE → Isolated quarantine repository
     - BLOCK      → Rejected / audit repository (never in trusted)

Storage Backends:
─────────────────
• In-Memory (default): Dictionary-based repos for testing and dev.
• PostgreSQL (when a SQLAlchemy session is provided): Persists to
  segregated PostgreSQL tables via MemoryRepository.

Security Guarantees:
────────────────────
• Fail-closed: Any unexpected runtime exception during detection or
  processing results in a BLOCK decision and no trusted write.
• Zero Secret Leakage: Safe explanations and findings with redacted
  evidence are returned; no credentials or stack traces are emitted.
• Complete Separation of Tiers: Flagged and quarantined memories are
  physically kept in separate repositories and never returned by
  trusted memory queries.
• DB Failure Isolation: If the database write fails, the transaction is
    rolled back and the request fails closed with a BLOCK response.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from sqlalchemy.orm import Session

from app.schemas.memory import (
    Decision,
    DetectorFinding,
    MemoryInput,
    MemoryProcessingResponse,
    RiskLevel,
    Severity,
    approval_reason_problem,
    normalize_reviewer_notes,
)
from app.security.detector import scan_content
from app.security.policy_engine import evaluate_risk_assessment
from app.security.risk_scorer import calculate_risk

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AuditAttribution:
    """Server-derived attribution for an ingestion BLOCK audit event (Stage D3).

    Built ONLY from the authenticated agent principal and the route's
    correlation ID — never from request metadata. Contains public identifiers
    only (agent id, public key id, correlation id): never a raw key, the HMAC
    secret or a key digest.
    """

    agent_id: str
    agent_key_id: str
    correlation_id: str


class ReviewStatus(str, Enum):
    """Outcome category of a quarantine review request."""

    RESOLVED = "resolved"
    NOT_FOUND = "not_found"
    REFUSED = "refused"      # approval refused because the re-scan BLOCKed
    INVALID = "invalid"


@dataclass(frozen=True)
class ReviewOutcome:
    """Result of MemoryService.review_quarantined_memory."""

    status: ReviewStatus
    message: str
    rescan_decision: Decision | None = None
    rescan_risk_score: int | None = None


@dataclass
class StoredMemory:
    """Represents a memory entry stored in one of the repositories."""

    id: str
    content: str
    source: str
    user_id: str
    session_id: str | None
    metadata: dict[str, Any] | None
    decision: Decision
    risk_score: int
    risk_level: RiskLevel
    flagged: bool
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class MemoryService:
    """Coordinates memory security evaluation and segregated storage.

    Supports two storage modes:
    1. In-memory dicts (default) — for backward compatibility and testing.
    2. PostgreSQL via MemoryRepository — when a SQLAlchemy Session is
       passed to process_memory().
    """

    def __init__(self) -> None:
        # Segregated in-memory repositories
        self._trusted_repo: dict[str, StoredMemory] = {}
        self._pending_review_repo: dict[str, StoredMemory] = {}
        self._quarantine_repo: dict[str, StoredMemory] = {}
        self._blocked_repo: dict[str, StoredMemory] = {}

    def clear(self) -> None:
        """Clear all repositories (primarily for test isolation)."""
        self._trusted_repo.clear()
        self._pending_review_repo.clear()
        self._quarantine_repo.clear()
        self._blocked_repo.clear()

    # ─────────────────────────────────────────────────────────────────
    # Public Workflow Entry Point
    # ─────────────────────────────────────────────────────────────────

    def process_memory(
        self,
        memory_entry: MemoryInput | dict[str, Any],
        db_session: Session | None = None,
        provenance: dict[str, Any] | None = None,
        audit_context: AuditAttribution | None = None,
    ) -> MemoryProcessingResponse:
        """Execute the full 5-step security pipeline on an incoming memory entry.

        Parameters
        ----------
        memory_entry : MemoryInput | dict
            The incoming memory payload. Validated via MemoryInput schema.
        db_session : Session | None
            Optional SQLAlchemy session. When provided, the memory is
            persisted to PostgreSQL; otherwise, stored in-memory.
        provenance : dict | None
            Server-derived provenance (e.g. ``ingested_by`` from the
            authenticated agent). Merged into the stored metadata *after*
            validation, so callers can never supply these keys themselves
            (MemoryInput rejects reserved keys). Never taken from the request.
        audit_context : AuditAttribution | None
            Authenticated agent attribution persisted on MEMORY_BLOCKED audit
            events (agent_id, agent_key_id, correlation_id). None for internal /
            non-agent callers, which leaves those columns NULL.

        Returns
        -------
        MemoryProcessingResponse
            The structured security decision and metadata.
        """
        # Step 1: Validate input
        try:
            if isinstance(memory_entry, dict):
                validated_input = MemoryInput(**memory_entry)
            elif isinstance(memory_entry, MemoryInput):
                validated_input = memory_entry
            else:
                raise TypeError(
                    f"Expected MemoryInput or dict, got {type(memory_entry).__name__}"
                )
        except Exception as validation_err:
            # Let validation errors raise or fail closed
            raise validation_err

        if provenance:
            # model_copy skips re-validation on purpose: the reserved keys being
            # added here are server-owned and must not trip the caller-facing check.
            merged_metadata = {**(validated_input.metadata or {}), **provenance}
            validated_input = validated_input.model_copy(update={"metadata": merged_metadata})

        # Steps 2-5: Detection, Scoring, Policy, Storage (with fail-closed protection)
        try:
            # Step 2: Threat Detection
            findings = scan_content(validated_input.content)

            # Step 3: Risk Scoring
            risk_assessment = calculate_risk(findings)

            # Step 4: Policy Enforcement
            policy_decision = evaluate_risk_assessment(risk_assessment)

            # Step 5: Segregated Storage
            decision = policy_decision.decision
            entry_id = f"mem-{uuid.uuid4().hex[:12]}"
            now = datetime.now(timezone.utc)

            stored_record = StoredMemory(
                id=entry_id,
                content=validated_input.content,
                source=validated_input.source.value,
                user_id=validated_input.user_id,
                session_id=validated_input.session_id,
                metadata=validated_input.metadata,
                decision=decision,
                risk_score=risk_assessment.risk_score,
                risk_level=risk_assessment.risk_level,
                flagged=(decision == Decision.FLAG),
                created_at=now,
            )

            response_memory_id: str | None = None
            is_flagged = False

            if decision == Decision.ALLOW:
                if db_session is None:
                    self._trusted_repo[entry_id] = stored_record
                response_memory_id = entry_id
                is_flagged = False

            elif decision == Decision.FLAG:
                if db_session is None:
                    self._pending_review_repo[entry_id] = stored_record
                response_memory_id = entry_id
                is_flagged = True

            elif decision == Decision.QUARANTINE:
                if db_session is None:
                    self._quarantine_repo[entry_id] = stored_record
                response_memory_id = None
                is_flagged = False

            else:
                if db_session is None and decision == Decision.BLOCK:
                    self._blocked_repo[entry_id] = stored_record
                response_memory_id = None
                is_flagged = False

            # If a database session is provided, persist to PostgreSQL
            if db_session is not None:
                self._persist_to_db(
                    db_session=db_session,
                    decision=decision,
                    entry_id=entry_id,
                    validated_input=validated_input,
                    risk_score=risk_assessment.risk_score,
                    risk_level=risk_assessment.risk_level.value,
                    findings=findings,
                    reason=policy_decision.reason,
                    audit_context=audit_context,
                )

            return MemoryProcessingResponse(
                memory_id=response_memory_id,
                decision=decision,
                reason=policy_decision.reason,
                risk_score=risk_assessment.risk_score,
                risk_level=risk_assessment.risk_level,
                findings=policy_decision.findings,
                flagged=is_flagged,
                timestamp=now,
            )

        except Exception as exc:
            # Fail closed on any unexpected processing or detector failure
            return MemoryProcessingResponse(
                memory_id=None,
                decision=Decision.BLOCK,
                reason="Security inspection failed due to internal error. Entry rejected under fail-closed policy.",
                risk_score=100,
                risk_level=RiskLevel.CRITICAL,
                findings=[
                    DetectorFinding(
                        detector_name="system_fail_closed_error",
                        category="system_error",
                        severity=Severity.CRITICAL,
                        description="Internal security processing failure. Content was not trusted.",
                        evidence="(redacted: error occurred during evaluation)",
                        risk_points=100,
                    )
                ],
                flagged=False,
                timestamp=datetime.now(timezone.utc),
            )

    # ─────────────────────────────────────────────────────────────────
    # PostgreSQL Persistence (only called when db_session is provided)
    # ─────────────────────────────────────────────────────────────────

    def _persist_to_db(
        self,
        db_session: Session,
        decision: Decision,
        entry_id: str,
        validated_input: MemoryInput,
        risk_score: int,
        risk_level: str,
        findings: list[DetectorFinding],
        reason: str,
        audit_context: AuditAttribution | None = None,
    ) -> None:
        """Write to PostgreSQL via MemoryRepository. Fail-closed on error.

        If the DB write fails, roll back and let the caller fail closed.
        Only the BLOCK branch uses ``audit_context`` (written in the same INSERT).
        """
        # Import here to avoid circular imports and keep the in-memory
        # path free of database dependencies
        from app.db.repository import MemoryRepository

        try:
            if decision == Decision.ALLOW:
                MemoryRepository.save_trusted_memory(
                    session=db_session,
                    memory_id=entry_id,
                    content=validated_input.content,
                    source=validated_input.source.value,
                    user_id=validated_input.user_id,
                    session_id=validated_input.session_id,
                    risk_score=risk_score,
                    risk_level=risk_level,
                    metadata_json=validated_input.metadata,
                    findings=findings,
                )

            elif decision == Decision.FLAG:
                MemoryRepository.save_pending_review_memory(
                    session=db_session,
                    memory_id=entry_id,
                    content=validated_input.content,
                    source=validated_input.source.value,
                    user_id=validated_input.user_id,
                    session_id=validated_input.session_id,
                    risk_score=risk_score,
                    risk_level=risk_level,
                    metadata_json=validated_input.metadata,
                    findings=findings,
                )

            elif decision == Decision.QUARANTINE:
                MemoryRepository.save_quarantined_memory(
                    session=db_session,
                    memory_id=entry_id,
                    content=validated_input.content,
                    source=validated_input.source.value,
                    user_id=validated_input.user_id,
                    session_id=validated_input.session_id,
                    risk_score=risk_score,
                    risk_level=risk_level,
                    quarantine_reason=reason,
                    metadata_json=validated_input.metadata,
                    findings=findings,
                )

            elif decision == Decision.BLOCK:
                MemoryRepository.save_security_audit_event(
                    session=db_session,
                    event_id=entry_id,
                    reason=reason,
                    risk_score=risk_score,
                    risk_level=risk_level,
                    user_id=validated_input.user_id,
                    session_id=validated_input.session_id,
                    source=validated_input.source.value,
                    findings=findings,
                    content=validated_input.content,
                    agent_id=audit_context.agent_id if audit_context else None,
                    agent_key_id=audit_context.agent_key_id if audit_context else None,
                    correlation_id=audit_context.correlation_id if audit_context else None,
                )

            db_session.commit()

        except Exception as exc:
            db_session.rollback()
            # No exc_info: database exceptions embed bound SQL parameters, which
            # would include memory content and detector evidence.
            logger.error(
                "Database persistence failed (memory=%s, decision=%s, correlation_id=%s, error=%s). "
                "Request will fail closed.",
                entry_id,
                decision.value,
                audit_context.correlation_id if audit_context else "-",
                type(exc).__name__,
            )
            raise

    # ─────────────────────────────────────────────────────────────────
    # Quarantine Review (PostgreSQL)
    # ─────────────────────────────────────────────────────────────────

    def review_quarantined_memory(
        self,
        db_session: Session,
        memory_id: str,
        action: str,
        reviewer_username: str,
        reviewer_role: str,
        reviewer_notes: str | None = None,
        correlation_id: str | None = None,
    ) -> "ReviewOutcome":
        """Resolve a quarantined memory on behalf of an authenticated reviewer.

        Approve
            The stored content is re-scanned through the *current* pipeline
            (scan_content → calculate_risk → evaluate_risk_assessment). The
            previous quarantine decision is never trusted on its own:
            • re-scan BLOCK → approval is refused; the item stays in quarantine
              and an ``approve / refused`` review event is recorded.
            • otherwise the item is released to trusted memory and an
              ``approve / released`` review event is recorded.
        Reject
            The item is removed from quarantine, a QUARANTINE_REJECTED audit
            event is recorded (unchanged behaviour) and a ``reject / rejected``
            review event is recorded.

        Transactions (Stage D2)
            This method owns the transaction and commits exactly once per path.
            The repository review helpers only add/delete rows. The review event
            and the memory transition commit together or not at all:
            • released / rejected: any failure rolls back everything (quarantine
              row kept, no trusted row, no audit row, no event) and re-raises.
            • refused: if recording the refused event fails, the transaction is
              rolled back (quarantine row untouched) and REFUSED is still
              returned; the failure is logged safely.

        Reviewer identity always comes from the authenticated principal, never
        from the request body. Logs never contain the reviewer reason, memory
        content, findings or SQL parameters (no exc_info on database errors).
        """
        from app.db.repository import MemoryRepository

        correlation_id = correlation_id or uuid.uuid4().hex

        # Defence in depth: the request schema already enforces this, but the
        # service must never promote content without an explicit justification,
        # regardless of caller. Checked before any row lock is taken.
        reviewer_notes = normalize_reviewer_notes(reviewer_notes)
        if action == "approve":
            problem = approval_reason_problem(reviewer_notes)
            if problem is not None:
                return ReviewOutcome(ReviewStatus.INVALID, f"Approval refused: {problem}.")

        try:
            item = MemoryRepository.get_quarantined_memory_for_update(db_session, memory_id)
            if item is None:
                db_session.rollback()
                return ReviewOutcome(ReviewStatus.NOT_FOUND, f"Quarantined memory '{memory_id}' not found.")

            event_base = dict(
                memory_id=item.id,
                memory_user_id=item.user_id,
                actor_username=reviewer_username,
                actor_role=reviewer_role,
                reason=reviewer_notes,
                original_risk_score=item.risk_score,
                original_risk_level=item.risk_level,  # copied exactly (legacy values preserved)
                correlation_id=correlation_id,
            )

            if action == "approve":
                findings = scan_content(item.content)
                assessment = calculate_risk(findings)
                rescan = evaluate_risk_assessment(assessment)

                if rescan.decision == Decision.BLOCK:
                    # Record the refusal while still holding the row lock. The
                    # quarantined row is only read, never modified.
                    MemoryRepository.add_review_event(
                        db_session,
                        action="approve",
                        outcome="refused",
                        rescan_decision=rescan.decision.value,
                        rescan_risk_score=assessment.risk_score,
                        **event_base,
                    )
                    try:
                        db_session.commit()
                    except Exception as exc:
                        db_session.rollback()
                        logger.error(
                            "Failed to record refused approval (memory=%s, correlation_id=%s, error=%s).",
                            memory_id, correlation_id, type(exc).__name__,
                        )
                    logger.warning(
                        "Approval of %s by %s refused: re-scan decision BLOCK (score=%s, correlation_id=%s).",
                        memory_id, reviewer_username, assessment.risk_score, correlation_id,
                    )
                    return ReviewOutcome(
                        ReviewStatus.REFUSED,
                        f"Approval refused: re-scan of memory '{memory_id}' produced a BLOCK decision "
                        f"(risk score {assessment.risk_score}). It remains in quarantine.",
                        rescan_decision=rescan.decision,
                        rescan_risk_score=assessment.risk_score,
                    )

                MemoryRepository.approve_quarantined_memory(
                    session=db_session,
                    item=item,
                    reviewer_username=reviewer_username,
                    reviewer_role=reviewer_role,
                    rescan_risk_score=assessment.risk_score,
                    rescan_risk_level=assessment.risk_level.value,
                    rescan_decision=rescan.decision.value,
                    rescan_findings=assessment.contributing_findings,
                    reviewer_notes=reviewer_notes,
                )
                MemoryRepository.add_review_event(
                    db_session,
                    action="approve",
                    outcome="released",
                    rescan_decision=rescan.decision.value,
                    rescan_risk_score=assessment.risk_score,
                    **event_base,
                )
                db_session.commit()  # the single commit for this path
                logger.info(
                    "Memory %s approved from quarantine by %s (re-scan decision=%s, score=%s, correlation_id=%s).",
                    memory_id, reviewer_username, rescan.decision.value, assessment.risk_score, correlation_id,
                )
                return ReviewOutcome(
                    ReviewStatus.RESOLVED,
                    f"Memory '{memory_id}' re-scanned (decision: {rescan.decision.value}, "
                    f"risk score {assessment.risk_score}) and released to trusted memory repository.",
                    rescan_decision=rescan.decision,
                    rescan_risk_score=assessment.risk_score,
                )

            if action == "reject":
                MemoryRepository.reject_quarantined_memory(
                    session=db_session,
                    item=item,
                    reviewer_username=reviewer_username,
                    reviewer_notes=reviewer_notes,
                )
                MemoryRepository.add_review_event(
                    db_session,
                    action="reject",
                    outcome="rejected",
                    rescan_decision=None,
                    rescan_risk_score=None,
                    **event_base,
                )
                db_session.commit()  # the single commit for this path
                logger.info(
                    "Memory %s rejected from quarantine by %s (correlation_id=%s).",
                    memory_id, reviewer_username, correlation_id,
                )
                return ReviewOutcome(
                    ReviewStatus.RESOLVED,
                    f"Memory '{memory_id}' permanently rejected and logged to audit trail.",
                )

            db_session.rollback()
            return ReviewOutcome(ReviewStatus.INVALID, f"Unknown action: '{action}'")

        except Exception as exc:
            db_session.rollback()
            # No exc_info: database exceptions embed bound SQL parameters, which
            # would include memory content and the reviewer reason.
            logger.error(
                "Quarantine review failed (memory=%s, correlation_id=%s, error=%s).",
                memory_id, correlation_id, type(exc).__name__,
            )
            raise

    # ─────────────────────────────────────────────────────────────────
    # Repository Access Queries (In-Memory)
    # ─────────────────────────────────────────────────────────────────

    def get_trusted_memories(self, user_id: str | None = None) -> list[StoredMemory]:
        """Retrieve memories from the trusted repository only (ALLOW).

        Flagged, quarantined, and blocked memories are strictly excluded.
        """
        records = list(self._trusted_repo.values())
        if user_id is not None:
            records = [r for r in records if r.user_id == user_id]
        return records

    def get_pending_memories(self, user_id: str | None = None) -> list[StoredMemory]:
        """Retrieve memories pending security review (FLAG)."""
        records = list(self._pending_review_repo.values())
        if user_id is not None:
            records = [r for r in records if r.user_id == user_id]
        return records

    def get_quarantined_memories(self, user_id: str | None = None) -> list[StoredMemory]:
        """Retrieve quarantined memories (QUARANTINE)."""
        records = list(self._quarantine_repo.values())
        if user_id is not None:
            records = [r for r in records if r.user_id == user_id]
        return records

    def get_blocked_memories(self, user_id: str | None = None) -> list[StoredMemory]:
        """Retrieve blocked memories (BLOCK)."""
        records = list(self._blocked_repo.values())
        if user_id is not None:
            records = [r for r in records if r.user_id == user_id]
        return records

    def get_trusted_memory_by_id(self, memory_id: str) -> StoredMemory | None:
        """Fetch a specific trusted memory by ID.

        Returns None if not found or if stored in review/quarantine/blocked tiers.
        """
        return self._trusted_repo.get(memory_id)


# Global singleton instance for app-wide use
memory_service = MemoryService()
